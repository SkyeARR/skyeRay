//! HTTPS JSON-RPC. Plaintext is not this type.
//!
//! The live path uses rustls. Certificate roots are the webpki set. The
//! request body is built with `serde_json`, not string splicing of a payload
//! into a shell. Errors returned from here do not include the request body.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::ClientConnection;
use rustls::RootCertStore;
use rustls::StreamOwned;
use rustls::pki_types::ServerName;

use crate::parse_rpc_envelope;
use crate::RpcClientError;
use crate::MAX_BODY;

/// One TLS endpoint. `connect` accepts only `https://host:port`.
#[derive(Clone, Debug)]
pub struct HttpsEndpoint {
    host: String,
    port: u16,
    timeout: Duration,
}

impl HttpsEndpoint {
    /// Parse an `https://` origin with no path, query, or userinfo.
    pub fn connect(endpoint: &str) -> Result<Self, RpcClientError> {
        let rest = endpoint.strip_prefix("https://").ok_or(RpcClientError::Refused(
            "live rpc requires https://",
        ))?;
        if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
            return Err(RpcClientError::Refused(
                "https endpoint must be host and port only",
            ));
        }
        let (host, port_text) = rest
            .rsplit_once(':')
            .ok_or(RpcClientError::Refused("https endpoint needs a port"))?;
        if host.is_empty() || host.len() > 253 || host.contains(' ') {
            return Err(RpcClientError::Refused("host rejected"));
        }
        let port: u16 = port_text
            .parse()
            .map_err(|_| RpcClientError::Refused("port rejected"))?;
        if port == 0 {
            return Err(RpcClientError::Refused("port rejected"));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            timeout: Duration::from_secs(5),
        })
    }

    /// POST one JSON-RPC call and return the result string.
    pub fn call(&self, method: &str, params_json: &str) -> Result<String, RpcClientError> {
        if !method_ok(method) {
            return Err(RpcClientError::Refused("method rejected"));
        }
        let params: serde_json::Value = serde_json::from_str(params_json)
            .map_err(|_| RpcClientError::Refused("params are not json"))?;
        if !params.is_array() {
            return Err(RpcClientError::Refused("params must be a json array"));
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let text = serde_json::to_string(&body)
            .map_err(|_| RpcClientError::Refused("request was not encoded"))?;
        if text.len() > MAX_BODY {
            return Err(RpcClientError::Refused("request is too large"));
        }
        let response = https_post(&self.host, self.port, &text, self.timeout)?;
        let outcome = parse_rpc_envelope(&response)?;
        outcome
            .result
            .ok_or_else(|| RpcClientError::Unavailable(outcome.error.unwrap_or_else(|| "empty result".into())))
    }
}

fn method_ok(method: &str) -> bool {
    let mut chars = method.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    method.len() <= 64
        && method
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn https_post(host: &str, port: u16, body: &str, timeout: Duration) -> Result<Vec<u8>, RpcClientError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = server_name(host)?;
    let connection = ClientConnection::new(Arc::new(config), name)
        .map_err(|_| RpcClientError::Unavailable("tls setup failed".into()))?;
    let tcp = TcpStream::connect((host, port))
        .map_err(|_| RpcClientError::Unavailable("tcp connect failed".into()))?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|_| RpcClientError::Unavailable("timeout setup failed".into()))?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|_| RpcClientError::Unavailable("timeout setup failed".into()))?;
    let mut stream = StreamOwned::new(connection, tcp);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| RpcClientError::Unavailable("tls write failed".into()))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if raw.len() > MAX_BODY + 4096 {
            return Err(RpcClientError::Refused("response is too large"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(RpcClientError::Unavailable("tls read failed".into())),
        }
    }
    split_body(&raw)
}

fn server_name(host: &str) -> Result<ServerName<'static>, RpcClientError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_owned()).map_err(|_| RpcClientError::Refused("sni rejected"))
}

pub(crate) fn split_body(raw: &[u8]) -> Result<Vec<u8>, RpcClientError> {
    let marker = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| RpcClientError::Unavailable("response has no header end".into()))?;
    let header = std::str::from_utf8(&raw[..marker])
        .map_err(|_| RpcClientError::Unavailable("headers are not utf-8".into()))?;
    let status = header
        .lines()
        .next()
        .ok_or_else(|| RpcClientError::Unavailable("no status".into()))?;
    if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
        return Err(RpcClientError::Unavailable("rpc did not return 200".into()));
    }
    let body = &raw[marker + 4..];
    if body.len() > MAX_BODY {
        return Err(RpcClientError::Refused("response is too large"));
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_and_userinfo_are_refused() {
        assert!(HttpsEndpoint::connect("http://127.0.0.1:8545").is_err());
        assert!(HttpsEndpoint::connect("https://user:pass@rpc.example:443").is_err());
        assert!(HttpsEndpoint::connect("https://rpc.example:443/path").is_err());
        let endpoint = match HttpsEndpoint::connect("https://rpc.example:443") {
            Ok(endpoint) => endpoint,
            Err(err) => {
                eprintln!("{err:?}");
                std::process::exit(101);
            }
        };
        assert_eq!(endpoint.host, "rpc.example");
        assert_eq!(endpoint.port, 443);
    }
}
