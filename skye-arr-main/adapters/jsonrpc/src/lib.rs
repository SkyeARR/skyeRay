//! JSON-RPC adapters. Auxiliary raw JSON.
//!
//! The typed lane is `adapter-sdk`: Alloy, `solana-rpc-client`, and
//! `rust-bitcoin` / `bitcoincore-rpc`, behind `Provider::new(lane).send`.
//! This crate stays for the desk and the order book when they need the
//! raw body. [`HttpJsonRpc`] speaks plaintext `http://` and is the loopback unit-test
//! client. The live path is [`live_broadcast`], which accepts only `https://`
//! and uses rustls. Sends retry the same bytes and fail over to the next
//! configured provider. Reads use the per-chain check in `consensus`.

#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod consensus;
mod desk;
mod orders;
mod rate_budget;
mod tls;
mod venue;

use std::io::Write;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde::Deserialize;

pub use consensus::Audit;
pub use consensus::ConsensusError;
pub use consensus::ProviderReply;
pub use consensus::SOLANA_MAX_SLOT_LAG;
pub use consensus::SolanaAdmission;
pub use consensus::SolanaPeerView;
pub use consensus::admit_solana_peers;
pub use consensus::bitcoin_read;
pub use consensus::ethereum_read;
pub use consensus::ordinals_majority;
pub use consensus::rotate_write;
pub use consensus::solana_commitment_is_final;
pub use desk::BroadcastError;
pub use desk::BroadcastOutcome;
pub use desk::CircuitBreaker;
pub use desk::ReadProvider;
pub use desk::RpcCall;
pub use desk::TlsTransport;
pub use desk::append_audit;
pub use desk::guarded_broadcast;
pub use desk::eth_gas_price;
pub use desk::eth_pending_nonce;
pub use desk::live_balance;
pub use desk::live_broadcast;
pub use desk::live_health;
pub use desk::LiveBalance;
pub use desk::LiveRead;
pub use desk::production_broadcast;
pub use desk::reconcile_receipt;
pub use desk::sol_latest_blockhash;
pub use desk::solana_status_is_final;
pub use orders::cancel_order;
pub use orders::order_status;
pub use orders::place_order;
pub use orders::venue_keys_present;
pub use orders::VenueAck;
pub use orders::VenueOrder;
pub use rate_budget::Pathway;
pub use rate_budget::calls_per_window;
pub use rate_budget::default_dial_url;
pub use rate_budget::default_pathway;
pub use rate_budget::default_read_urls;
pub use rate_budget::distinct_rates;
pub use rate_budget::reset_wait;
pub use rate_budget::sustainable_scaled;
pub use rate_budget::urls_needed;
pub use tls::ALLOWED_METHODS;
pub use tls::HttpsEndpoint;
pub use tls::RpcMethod;
pub use venue::BLOCKSTREAM_ORIGIN;
pub use venue::DeadlineSplit;
pub use venue::HeightBound;
pub use venue::MEMPOOL_ORIGIN;
pub use venue::TIP_HASH_PATH;
pub use venue::TIP_PATH;
pub use venue::TipAudit;
pub use venue::TipRead;
pub use venue::VenueError;
pub use venue::agree_heights;
pub use venue::agree_u64;
pub use venue::agree_tips;
pub use venue::assemble_tip;
pub use venue::failure_artifact;
pub use venue::parse_tip_hash;
pub use venue::parse_tip_height;
pub use venue::read_bitcoin_tip;
pub use venue::split_deadline;
pub use venue::submit_refused;

pub(crate) const MAX_BODY: usize = 64 * 1024;

/// A parsed JSON-RPC outcome. Exactly one of result or error is set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcOutcome {
    /// `result` when the call succeeded.
    pub result: Option<String>,
    /// Error message when the call failed.
    pub error: Option<String>,
}

/// Why a call or a parse failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RpcClientError {
    /// The request was rejected locally.
    Refused(&'static str),
    /// The endpoint or the document failed.
    Unavailable(String),
    /// The total deadline elapsed. This does not prove a transaction was rejected.
    Timeout(&'static str),
}

#[derive(Debug, Deserialize)]
struct Envelope {
    #[serde(default)]
    jsonrpc: Option<String>,
    result: Option<serde_json::Value>,
    error: Option<serde_json::Value>,
}

/// Public error text. Dynamic transport strings stay off this path (CWE-209).
pub fn closed_error_text(err: &RpcClientError) -> &'static str {
    match err {
        RpcClientError::Refused(text) | RpcClientError::Timeout(text) => text,
        RpcClientError::Unavailable(_) => "unavailable",
    }
}

/// Which chain a live broadcast is for. The memory boot does not use this.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Venue {
    /// `eth_sendRawTransaction`.
    Ethereum,
    /// `sendrawtransaction`.
    Bitcoin,
    /// `sendTransaction`.
    Solana,
}

/// Parse `ethereum`, `bitcoin`, or `solana`.
pub fn venue(value: &str) -> Result<Venue, RpcClientError> {
    match value {
        "ethereum" => Ok(Venue::Ethereum),
        "bitcoin" => Ok(Venue::Bitcoin),
        "solana" => Ok(Venue::Solana),
        _ => Err(RpcClientError::Refused(
            "venue must be ethereum, bitcoin, or solana",
        )),
    }
}

/// HTTP JSON-RPC client.
#[derive(Clone, Debug)]
pub struct HttpJsonRpc {
    host: String,
    port: u16,
    timeout: Duration,
}

impl HttpJsonRpc {
    /// Parse `http://host:port`.
    pub fn connect(endpoint: &str) -> Result<Self, RpcClientError> {
        let (host, port) = parse_origin(endpoint)?;
        Ok(Self {
            host,
            port,
            timeout: Duration::from_secs(5),
        })
    }

    /// `eth_chainId` (or any method with no params).
    pub fn chain_id(&self) -> Result<String, RpcClientError> {
        let outcome = self.call("eth_chainId", "[]")?;
        outcome
            .result
            .ok_or(RpcClientError::Unavailable("chain id missing".into()))
    }

    /// `eth_sendRawTransaction`. `raw_hex` must be `0x` plus even hex.
    pub fn send_raw_transaction(&self, raw_hex: &str) -> Result<String, RpcClientError> {
        self.broadcast(Venue::Ethereum, raw_hex)
    }

    /// `sendrawtransaction`. Hex may omit the `0x` prefix.
    pub fn send_bitcoin_transaction(&self, raw_hex: &str) -> Result<String, RpcClientError> {
        self.broadcast(Venue::Bitcoin, raw_hex)
    }

    /// `sendTransaction`. The payload is base64, not a shell string.
    pub fn send_solana_transaction(&self, raw_b64: &str) -> Result<String, RpcClientError> {
        self.broadcast(Venue::Solana, raw_b64)
    }

    /// Send on one venue. Dry-run callers must not call this.
    pub fn broadcast(&self, venue: Venue, payload: &str) -> Result<String, RpcClientError> {
        let (method, params) = match venue {
            Venue::Ethereum => {
                if !hex_payload(payload) {
                    return Err(RpcClientError::Refused("raw transaction is not hex"));
                }
                let params = serde_json::to_string(&serde_json::json!([payload]))
                    .map_err(|_| RpcClientError::Refused("request was not encoded"))?;
                ("eth_sendRawTransaction", params)
            }
            Venue::Bitcoin => {
                let hex_body = payload.strip_prefix("0x").unwrap_or(payload);
                if !bare_hex(hex_body) {
                    return Err(RpcClientError::Refused("bitcoin transaction is not hex"));
                }
                let params = serde_json::to_string(&serde_json::json!([hex_body]))
                    .map_err(|_| RpcClientError::Refused("request was not encoded"))?;
                ("sendrawtransaction", params)
            }
            Venue::Solana => {
                if !b64_payload(payload) {
                    return Err(RpcClientError::Refused("solana transaction is not base64"));
                }
                (
                    "sendTransaction",
                    tls::sol_send_params(payload).map_err(|_| {
                        RpcClientError::Refused("solana transaction was not encoded")
                    })?,
                )
            }
        };
        let outcome = self.call(method, &params)?;
        outcome.result.ok_or(RpcClientError::Unavailable(
            outcome.error.unwrap_or_else(|| "empty result".into()),
        ))
    }

    fn call(&self, method: &str, params_json: &str) -> Result<RpcOutcome, RpcClientError> {
        let method = tls::RpcMethod::parse(method)?;
        let body = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":{params_json}}}",
            method.as_str()
        );
        let response = http_post(&self.host, self.port, &body, self.timeout)?;
        parse_rpc_envelope(&response)
    }
}

/// Parse a JSON-RPC response. Fuzz target: must not panic.
pub fn parse_rpc_envelope(bytes: &[u8]) -> Result<RpcOutcome, RpcClientError> {
    if bytes.is_empty() || bytes.len() > MAX_BODY {
        return Err(RpcClientError::Refused("rpc body length rejected"));
    }
    let envelope: Envelope = serde_json::from_slice(bytes)
        .map_err(|_| RpcClientError::Unavailable("rpc document rejected".into()))?;
    if envelope.jsonrpc.as_deref() != Some("2.0") && envelope.jsonrpc.is_some() {
        return Err(RpcClientError::Refused("jsonrpc version rejected"));
    }
    match (envelope.result, envelope.error) {
        (Some(value), None) => Ok(RpcOutcome {
            result: Some(value_string(&value)?),
            error: None,
        }),
        (None, Some(value)) => Ok(RpcOutcome {
            result: None,
            error: Some(value_string(&value)?),
        }),
        _ => Err(RpcClientError::Refused(
            "rpc document needs exactly one of result or error",
        )),
    }
}

/// Fuzz entry. Parser failures are ignored. Panics are not.
pub fn fuzz_rpc(data: &[u8]) {
    let _ = parse_rpc_envelope(data);
    let _ = venue::parse_tip_height(data);
    let _ = venue::parse_tip_hash(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_origin(text);
        let _ = hex_payload(text);
    }
}

fn value_string(value: &serde_json::Value) -> Result<String, RpcClientError> {
    match value {
        serde_json::Value::String(text) => {
            if text.len() > 4096 {
                return Err(RpcClientError::Refused("rpc string is too long"));
            }
            Ok(text.clone())
        }
        other => {
            let text = other.to_string();
            if text.len() > 4096 {
                return Err(RpcClientError::Refused("rpc value is too long"));
            }
            Ok(text)
        }
    }
}

fn hex_payload(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("0x") else {
        return false;
    };
    bare_hex(rest)
}

fn bare_hex(rest: &str) -> bool {
    !rest.is_empty()
        && rest.len().is_multiple_of(2)
        && rest.len() <= 16_384
        && rest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn b64_payload(value: &str) -> bool {
    (8..=4096).contains(&value.len())
        && value.len().is_multiple_of(4)
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'='
        })
}

fn parse_origin(endpoint: &str) -> Result<(String, u16), RpcClientError> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or(RpcClientError::Refused(
            "only http:// endpoints are accepted",
        ))?;
    if rest.contains('@') || rest.contains('/') || rest.contains('?') {
        return Err(RpcClientError::Refused(
            "endpoint must be host and port only",
        ));
    }
    let (host, port_text) = rest
        .rsplit_once(':')
        .ok_or(RpcClientError::Refused("endpoint needs a port"))?;
    if host.is_empty() || host.len() > 253 {
        return Err(RpcClientError::Refused("host rejected"));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| RpcClientError::Refused("port rejected"))?;
    if port == 0 {
        return Err(RpcClientError::Refused("port rejected"));
    }
    Ok((host.to_owned(), port))
}

fn http_post(
    host: &str,
    port: u16,
    body: &str,
    timeout: Duration,
) -> Result<Vec<u8>, RpcClientError> {
    let tcp = TcpStream::connect((host, port))
        .map_err(|_| RpcClientError::Unavailable("transport failed".into()))?;
    let deadline = Instant::now() + timeout;
    let mut stream = tls::DeadlineIo::new(tcp, deadline);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| RpcClientError::Unavailable("transport failed".into()))?;
    tls::read_http_message(&mut stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn fail(msg: &str) -> ! {
        eprintln!("{msg}");
        panic!("test failed");
    }

    #[test]
    fn parser_requires_one_outcome() {
        let ok_body = br#"{"jsonrpc":"2.0","id":1,"result":"0xabc"}"#;
        let parsed = match parse_rpc_envelope(ok_body) {
            Ok(parsed) => parsed,
            Err(err) => fail(&format!("{err:?}")),
        };
        assert_eq!(parsed.result.as_deref(), Some("0xabc"));
        assert!(parse_rpc_envelope(br#"{"jsonrpc":"2.0","result":"0x1","error":"no"}"#).is_err());
        fuzz_rpc(&[0, 1, 2, 255]);
        fuzz_rpc(b"");
    }

    #[test]
    fn send_raw_reaches_a_local_endpoint_and_dry_inputs_do_not() {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => listener,
            Err(err) => fail(&err.to_string()),
        };
        let port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => fail(&err.to_string()),
        };
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let body = br#"{"jsonrpc":"2.0","id":1,"result":"0xhash"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.write_all(body);
        });
        let client = match HttpJsonRpc::connect(&format!("http://127.0.0.1:{port}")) {
            Ok(client) => client,
            Err(err) => fail(&format!("{err:?}")),
        };
        assert!(client.send_raw_transaction("nope").is_err());
        let hash = match client.send_raw_transaction("0xabcd") {
            Ok(hash) => hash,
            Err(err) => fail(&format!("{err:?}")),
        };
        assert_eq!(hash, "0xhash");
    }

    #[test]
    fn unavailable_does_not_publish_the_transport_string() {
        let leaked =
            RpcClientError::Unavailable("connect /tmp/secret.pem: permission denied".into());
        let public = closed_error_text(&leaked);
        assert_eq!(public, "unavailable");
        assert!(!public.contains("secret"));
        assert!(!public.contains('/'));
        assert_eq!(
            closed_error_text(&RpcClientError::Refused("live rpc requires https://")),
            "live rpc requires https://"
        );
    }
}
