//! HTTPS GET for a pinned model source. Same rustls 0.23 branch as the JSON-RPC codec.
//!
//! This fetch is not the venue client. It does not use the desk vault, and it
//! refuses redirects, chunked bodies, and any status other than `200`.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use port_bundle::BundleError;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const MAX_FILE: usize = 64 * 1024 * 1024;
const HEADER_CAP: usize = 8 * 1024;
const DEADLINE: Duration = Duration::from_secs(30);

/// Split `https://host[:port]/prefix` into origin parts. Userinfo, query, and fragment are refused.
pub(crate) fn split_source(url: &str) -> Result<(String, u16, String), BundleError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(BundleError::Refused("source_repo must be https"))?;
    if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.contains(' ') {
        return Err(BundleError::Refused("inscription source_repo rejected"));
    }
    let (authority, prefix) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    if authority.is_empty() || !authority.is_ascii() {
        return Err(BundleError::Refused("inscription source_repo rejected"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port_text)) if !host.contains(':') => {
            let port = port_text
                .parse::<u16>()
                .map_err(|_| BundleError::Refused("inscription source_repo rejected"))?;
            if port == 0 {
                return Err(BundleError::Refused("inscription source_repo rejected"));
            }
            (host, port)
        }
        _ => (authority, 443),
    };
    if host.is_empty() || host.contains('/') {
        return Err(BundleError::Refused("inscription source_repo rejected"));
    }
    if prefix.contains("..") || prefix.contains('\\') {
        return Err(BundleError::Refused("inscription source_repo rejected"));
    }
    Ok((host.to_owned(), port, prefix))
}

/// GET `prefix/name` from the pinned host. The body is returned only for status `200`.
pub(crate) fn https_get_file(host: &str, port: u16, path: &str) -> Result<Vec<u8>, BundleError> {
    if !path.starts_with('/') || path.contains("..") || path.len() > 256 || !path.is_ascii() {
        return Err(BundleError::Refused("download path rejected"));
    }
    let deadline = Instant::now() + DEADLINE;
    let addr = resolve(host, port, deadline)?;
    let tcp = TcpStream::connect_timeout(&addr, remaining(deadline)?)
        .map_err(|_| BundleError::Refused("download dial failed"))?;
    tcp.set_read_timeout(Some(remaining(deadline)?))
        .map_err(|_| BundleError::Refused("download deadline failed"))?;
    tcp.set_write_timeout(Some(remaining(deadline)?))
        .map_err(|_| BundleError::Refused("download deadline failed"))?;
    let name = ServerName::try_from(host.to_owned())
        .map_err(|_| BundleError::Refused("download host rejected"))?;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connection = ClientConnection::new(Arc::new(config), name)
        .map_err(|_| BundleError::Refused("download tls setup failed"))?;
    let mut stream = StreamOwned::new(connection, tcp);
    let host_header = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/octet-stream\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| BundleError::Refused("download write failed"))?;
    match stream.conn.alpn_protocol() {
        None | Some(b"http/1.1") => {}
        Some(_) => return Err(BundleError::Refused("download alpn was not http/1.1")),
    }
    read_body(&mut stream, deadline)
}

fn resolve(host: &str, port: u16, deadline: Instant) -> Result<std::net::SocketAddr, BundleError> {
    let host = host.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let found = (host.as_str(), port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next());
        let _ = tx.send(found);
    });
    match rx.recv_timeout(remaining(deadline)?) {
        Ok(Some(addr)) => Ok(addr),
        Ok(None) => Err(BundleError::Refused("download dns failed")),
        Err(_) => Err(BundleError::Refused("download deadline exceeded")),
    }
}

fn remaining(deadline: Instant) -> Result<Duration, BundleError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(BundleError::Refused("download deadline exceeded"))
}

fn read_body(stream: &mut impl Read, deadline: Instant) -> Result<Vec<u8>, BundleError> {
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    while !header.windows(4).any(|window| window == b"\r\n\r\n") {
        if header.len() >= HEADER_CAP || Instant::now() > deadline {
            return Err(BundleError::Refused("download header rejected"));
        }
        stream
            .read_exact(&mut byte)
            .map_err(|_| BundleError::Refused("download header unreadable"))?;
        header.push(byte[0]);
    }
    let text = std::str::from_utf8(&header).map_err(|_| BundleError::Refused("download header rejected"))?;
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut parts = status.split(' ');
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if (version != "HTTP/1.1" && version != "HTTP/1.0") || code != "200" {
        return Err(BundleError::Refused("download status rejected"));
    }
    let mut length = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(BundleError::Refused("download header rejected"));
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(BundleError::Refused("download transfer encoding rejected"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(BundleError::Refused("download content length rejected"));
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| BundleError::Refused("download content length rejected"))?;
            if parsed == 0 || parsed > MAX_FILE {
                return Err(BundleError::Refused("download body length rejected"));
            }
            length = Some(parsed);
        }
    }
    let length = length.ok_or(BundleError::Refused("download content length missing"))?;
    let mut body = vec![0u8; length];
    let mut filled = 0;
    while filled < length {
        if Instant::now() > deadline {
            return Err(BundleError::Refused("download deadline exceeded"));
        }
        let read = stream
            .read(&mut body[filled..])
            .map_err(|_| BundleError::Refused("download body unreadable"))?;
        if read == 0 {
            return Err(BundleError::Refused("download body truncated"));
        }
        filled += read;
    }
    Ok(body)
}
