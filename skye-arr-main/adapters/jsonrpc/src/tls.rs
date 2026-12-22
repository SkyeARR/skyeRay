//! HTTPS JSON-RPC. Plaintext is not this type.
//!
//! The live path uses rustls 0.23 with the webpki (Mozilla) root set. The
//! request body is `serde_json`, not a shell splice. Errors from here do not
//! include the request body or a transaction payload.
//!
//! One deadline covers DNS, dial, the TLS handshake, the write, and the read.
//! A timeout is [`RpcClientError::Timeout`]. It is not proof that a submitted
//! transaction was rejected.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use rustls::ClientConnection;
use rustls::RootCertStore;
use rustls::StreamOwned;
use rustls::pki_types::ServerName;

use crate::MAX_BODY;
use crate::RpcClientError;
use crate::parse_rpc_envelope;

const HEADER_CAP: usize = 8 * 1024;
const DEADLINE_MIN: Duration = Duration::from_secs(1);
const DEADLINE_MAX: Duration = Duration::from_secs(30);

/// JSON-RPC methods the adapters are allowed to send.
///
/// This is the outer gate. Typed helpers below are the only supported way to
/// build a live call. `admin_*`, `debug_*`, `personal_*`, `miner_*`,
/// `txpool_*`, `eth_subscribe`, and `eth_sendTransaction` are not in this set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcMethod {
    /// `eth_sendRawTransaction`. Retries resubmit the same signed bytes.
    EthSendRawTransaction,
    /// `eth_getBalance`.
    EthGetBalance,
    /// `eth_call`.
    EthCall,
    /// `eth_blockNumber`.
    EthBlockNumber,
    /// `eth_getTransactionReceipt`. Confirmation is by this hash, not by assuming a timeout failed.
    EthGetTransactionReceipt,
    /// `eth_chainId`. Ethereum preflight reads this.
    EthChainId,
    /// `eth_getTransactionCount`. Account nonce for the next send.
    EthGetTransactionCount,
    /// `eth_gasPrice`. Fee read before a type-2 build.
    EthGasPrice,
    /// Bitcoin `sendrawtransaction`.
    BtcSendRawTransaction,
    /// Bitcoin `getbestblockhash`.
    BtcGetBestBlockHash,
    /// Bitcoin `getrawtransaction`. Receipt equivalent for a timeout.
    BtcGetRawTransaction,
    /// Bitcoin `getblockchaininfo`. The live path reads `chain` and allows only signet.
    BtcGetBlockchainInfo,
    /// Bitcoin `getblockcount`. Confirmation depth.
    BtcGetBlockCount,
    /// Solana `sendTransaction`.
    SolSendTransaction,
    /// Solana `getGenesisHash`.
    SolGetGenesisHash,
    /// Solana `getHealth`.
    SolGetHealth,
    /// Solana `getSlot`.
    SolGetSlot,
    /// Solana `getSignatureStatuses`.
    SolGetSignatureStatuses,
    /// Solana `getLatestBlockhash`. Recent blockhash for a new transaction.
    SolGetLatestBlockhash,
    /// Solana `getBalance`. Read-only lamport balance for the desk wallet.
    SolGetBalance,
}

/// Every method [`RpcMethod::parse`] will accept, and no others.
pub const ALLOWED_METHODS: &[RpcMethod] = &[
    RpcMethod::EthSendRawTransaction,
    RpcMethod::EthGetBalance,
    RpcMethod::EthCall,
    RpcMethod::EthBlockNumber,
    RpcMethod::EthGetTransactionReceipt,
    RpcMethod::EthChainId,
    RpcMethod::EthGetTransactionCount,
    RpcMethod::EthGasPrice,
    RpcMethod::BtcSendRawTransaction,
    RpcMethod::BtcGetBestBlockHash,
    RpcMethod::BtcGetRawTransaction,
    RpcMethod::BtcGetBlockchainInfo,
    RpcMethod::BtcGetBlockCount,
    RpcMethod::SolSendTransaction,
    RpcMethod::SolGetGenesisHash,
    RpcMethod::SolGetHealth,
    RpcMethod::SolGetSlot,
    RpcMethod::SolGetSignatureStatuses,
    RpcMethod::SolGetLatestBlockhash,
    RpcMethod::SolGetBalance,
];

impl RpcMethod {
    /// Wire name. This is the only string placed in the JSON-RPC `method` field.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EthSendRawTransaction => "eth_sendRawTransaction",
            Self::EthGetBalance => "eth_getBalance",
            Self::EthCall => "eth_call",
            Self::EthBlockNumber => "eth_blockNumber",
            Self::EthGetTransactionReceipt => "eth_getTransactionReceipt",
            Self::EthChainId => "eth_chainId",
            Self::EthGetTransactionCount => "eth_getTransactionCount",
            Self::EthGasPrice => "eth_gasPrice",
            Self::BtcSendRawTransaction => "sendrawtransaction",
            Self::BtcGetBestBlockHash => "getbestblockhash",
            Self::BtcGetRawTransaction => "getrawtransaction",
            Self::BtcGetBlockchainInfo => "getblockchaininfo",
            Self::BtcGetBlockCount => "getblockcount",
            Self::SolSendTransaction => "sendTransaction",
            Self::SolGetGenesisHash => "getGenesisHash",
            Self::SolGetHealth => "getHealth",
            Self::SolGetSlot => "getSlot",
            Self::SolGetSignatureStatuses => "getSignatureStatuses",
            Self::SolGetLatestBlockhash => "getLatestBlockhash",
            Self::SolGetBalance => "getBalance",
        }
    }

    /// Accept a wire name when it matches one of [`ALLOWED_METHODS`], ignoring ASCII case.
    ///
    /// The JSON-RPC body still uses [`RpcMethod::as_str`], so `ETH_SENDRAWTRANSACTION`
    /// is sent as `eth_sendRawTransaction`. `eth_sendTransaction` does not match
    /// `eth_sendRawTransaction`. `eth_RawTransaction` is not a method.
    pub fn parse(method: &str) -> Result<Self, RpcClientError> {
        ALLOWED_METHODS
            .iter()
            .copied()
            .find(|item| item.as_str().eq_ignore_ascii_case(method))
            .ok_or(RpcClientError::Refused("method rejected"))
    }
}

/// One TLS endpoint. `connect` accepts only `https://host:port`.
#[derive(Clone, Debug)]
pub struct HttpsEndpoint {
    host: String,
    host_header: String,
    port: u16,
    timeout: Duration,
}

impl HttpsEndpoint {
    /// Parse an `https://` origin with no path, query, userinfo, or fragment.
    pub fn connect(endpoint: &str) -> Result<Self, RpcClientError> {
        let (host, port) = split_origin(endpoint)?;
        let (_name, host_header) = presentation(&host)?;
        Ok(Self {
            host,
            host_header,
            port,
            timeout: Duration::from_secs(5),
        })
    }

    /// Replace the total deadline. The bound is 1 second through 30 seconds.
    pub fn with_deadline(mut self, timeout: Duration) -> Result<Self, RpcClientError> {
        if timeout < DEADLINE_MIN || timeout > DEADLINE_MAX {
            return Err(RpcClientError::Refused("deadline outside 1..=30 seconds"));
        }
        self.timeout = timeout;
        Ok(self)
    }

    /// POST one allowlisted JSON-RPC call and return the result string.
    pub fn call(&self, method: &str, params_json: &str) -> Result<String, RpcClientError> {
        let method = RpcMethod::parse(method)?;
        self.call_method(method, params_json)
    }

    /// `eth_call`. `params_json` must already be a JSON array.
    pub fn eth_call(&self, params_json: &str) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::EthCall, params_json)
    }

    /// `eth_getBalance`.
    pub fn eth_get_balance(&self, params_json: &str) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::EthGetBalance, params_json)
    }

    /// `eth_blockNumber`.
    pub fn eth_block_number(&self) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::EthBlockNumber, "[]")
    }

    /// `eth_chainId`.
    pub fn eth_chain_id(&self) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::EthChainId, "[]")
    }

    /// GET one path on this origin. Same rustls HTTP/1.1 codec as [`Self::call`].
    ///
    /// `path` must be absolute, without a fragment or `..`. A query is allowed
    /// so a ticker or signed venue path can be named. This is not a second HTTP stack.
    pub fn get(&self, path: &str) -> Result<Vec<u8>, RpcClientError> {
        self.get_with_headers(path, &[])
    }

    /// GET with extra request headers. Header names and values must be ASCII
    /// and must not contain CR or LF.
    pub fn get_with_headers(
        &self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<Vec<u8>, RpcClientError> {
        validate_get_path(path)?;
        validate_headers(headers)?;
        crate::rate_budget::admit_host(&self.host, "GET", crate::rate_budget::unix_now())?;
        https_get_headers(&self.host, &self.host_header, self.port, path, headers, self.timeout)
    }

    /// DELETE one path with extra headers. Binance cancel uses this.
    pub fn delete_with_headers(
        &self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<Vec<u8>, RpcClientError> {
        validate_get_path(path)?;
        validate_headers(headers)?;
        crate::rate_budget::admit_host(&self.host, "DELETE", crate::rate_budget::unix_now())?;
        https_delete_headers(&self.host, &self.host_header, self.port, path, headers, self.timeout)
    }

    /// POST a JSON body to `path` with extra headers. Used by venue orders and
    /// the model provider. The body is not written to an error string.
    pub fn post_json(
        &self,
        path: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> Result<Vec<u8>, RpcClientError> {
        validate_get_path(path)?;
        validate_headers(headers)?;
        if body.len() > MAX_BODY {
            return Err(RpcClientError::Refused("request is too large"));
        }
        crate::rate_budget::admit_host(&self.host, "POST", crate::rate_budget::unix_now())?;
        https_post_path(
            &self.host,
            &self.host_header,
            self.port,
            path,
            body,
            headers,
            self.timeout,
        )
    }

    /// `eth_sendRawTransaction`. The raw hex is one JSON string, not a re-signed transaction.
    pub fn eth_send_raw_transaction(&self, raw_hex: &str) -> Result<String, RpcClientError> {
        let params = json_string_array(raw_hex)?;
        self.call_method(RpcMethod::EthSendRawTransaction, &params)
    }

    /// `eth_getTransactionReceipt` for a transaction hash.
    pub fn eth_get_transaction_receipt(&self, tx_hash: &str) -> Result<String, RpcClientError> {
        let params = json_string_array(tx_hash)?;
        self.call_method(RpcMethod::EthGetTransactionReceipt, &params)
    }

    /// Bitcoin `sendrawtransaction`.
    pub fn btc_send_raw_transaction(&self, raw_hex: &str) -> Result<String, RpcClientError> {
        let params = json_string_array(raw_hex)?;
        self.call_method(RpcMethod::BtcSendRawTransaction, &params)
    }

    /// Solana `sendTransaction`.
    ///
    /// Params shape: `["<base64-tx>", {"encoding": "base64"}]`.
    /// Without the encoding object the node defaults to base58 and rejects a base64 payload.
    pub fn sol_send_transaction(&self, raw_b64: &str) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::SolSendTransaction, &sol_send_params(raw_b64)?)
    }

    /// Solana `getGenesisHash`. Params: `[]`.
    pub fn sol_get_genesis_hash(&self) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::SolGetGenesisHash, "[]")
    }

    /// Solana `getHealth`. Params: `[]`.
    pub fn sol_get_health(&self) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::SolGetHealth, "[]")
    }

    /// Solana `getSlot`. Params: `[]`.
    pub fn sol_get_slot(&self) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::SolGetSlot, "[]")
    }

    /// Solana `getSignatureStatuses`.
    ///
    /// Params shape: `[["<signature>"], {"searchTransactionHistory": true}]`.
    pub fn sol_get_signature_statuses(&self, signature: &str) -> Result<String, RpcClientError> {
        let params = serde_json::to_string(&serde_json::json!([
            [signature],
            {"searchTransactionHistory": true}
        ]))
        .map_err(|_| RpcClientError::Refused("request was not encoded"))?;
        self.call_method(RpcMethod::SolGetSignatureStatuses, &params)
    }

    /// Solana `getBalance`. Params: `["<address>"]`.
    pub fn sol_get_balance(&self, address: &str) -> Result<String, RpcClientError> {
        let params = json_string_array(address)?;
        self.call_method(RpcMethod::SolGetBalance, &params)
    }

    /// Bitcoin `getbestblockhash`. Params: `[]`.
    pub fn btc_get_best_block_hash(&self) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::BtcGetBestBlockHash, "[]")
    }

    /// Bitcoin `getblockcount`. Params: `[]`.
    pub fn btc_get_block_count(&self) -> Result<String, RpcClientError> {
        self.call_method(RpcMethod::BtcGetBlockCount, "[]")
    }

    /// Bitcoin `getrawtransaction`. Params: `["<txid>"]`.
    pub fn btc_get_raw_transaction(&self, txid: &str) -> Result<String, RpcClientError> {
        let params = json_string_array(txid)?;
        self.call_method(RpcMethod::BtcGetRawTransaction, &params)
    }

    fn call_method(&self, method: RpcMethod, params_json: &str) -> Result<String, RpcClientError> {
        crate::rate_budget::admit_host(
            &self.host,
            method.as_str(),
            crate::rate_budget::unix_now(),
        )?;
        let params: serde_json::Value = serde_json::from_str(params_json)
            .map_err(|_| RpcClientError::Refused("params are not json"))?;
        if !params.is_array() {
            return Err(RpcClientError::Refused("params must be a json array"));
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method.as_str(),
            "params": params,
        });
        let text = serde_json::to_string(&body)
            .map_err(|_| RpcClientError::Refused("request was not encoded"))?;
        if text.len() > MAX_BODY {
            return Err(RpcClientError::Refused("request is too large"));
        }
        let response = https_post(
            &self.host,
            &self.host_header,
            self.port,
            &text,
            self.timeout,
        )?;
        let outcome = parse_rpc_envelope(&response)?;
        outcome.result.ok_or_else(|| {
            RpcClientError::Unavailable(outcome.error.unwrap_or_else(|| "empty result".into()))
        })
    }
}

fn json_string_array(value: &str) -> Result<String, RpcClientError> {
    serde_json::to_string(&serde_json::json!([value]))
        .map_err(|_| RpcClientError::Refused("request was not encoded"))
}

/// Params for Solana `sendTransaction`: base64 bytes plus the encoding option.
pub(crate) fn sol_send_params(raw_b64: &str) -> Result<String, RpcClientError> {
    serde_json::to_string(&serde_json::json!([raw_b64, {"encoding": "base64"}]))
        .map_err(|_| RpcClientError::Refused("request was not encoded"))
}

/// Parse, validate, and re-encode an `https://` origin.
///
/// The returned string is the only form `split_origin` accepts further.
/// A second call on that string returns the same bytes. Userinfo, paths,
/// queries, fragments, backslashes, and encoded traversal are refused.
pub(crate) fn canonical_https_origin(input: &str) -> Result<String, RpcClientError> {
    if input.len() > 300 || input.bytes().any(is_ctl) {
        return Err(RpcClientError::Refused("host rejected"));
    }
    let rest = strip_https(input).ok_or(RpcClientError::Refused("live rpc requires https://"))?;
    if rest.is_empty()
        || rest
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\' | b' '))
    {
        return Err(RpcClientError::Refused(
            "https endpoint must be host and port only",
        ));
    }
    let folded = rest.to_ascii_lowercase();
    if folded.contains("%252e")
        || folded.contains("%2e%2e")
        || folded.contains("%2f")
        || folded.contains("%5c")
        || folded.contains("%00")
        || folded.contains("..")
    {
        return Err(RpcClientError::Refused("host rejected"));
    }
    let (host, port) = host_and_port(&folded)?;
    if host.bytes().any(|byte| byte == b'%') {
        return Err(RpcClientError::Refused("host rejected"));
    }
    validate_dns_or_ip(&host)?;
    Ok(format!("https://{host}:{port}"))
}

fn strip_https(input: &str) -> Option<&str> {
    let bytes = input.as_bytes();
    let prefix = b"https://";
    if bytes.len() < prefix.len() {
        return None;
    }
    if !bytes[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    Some(&input[prefix.len()..])
}

fn host_and_port(rest: &str) -> Result<(String, u16), RpcClientError> {
    let (host, port_text) = if let Some(inner) = rest.strip_prefix('[') {
        let (addr, tail) = inner
            .split_once(']')
            .ok_or(RpcClientError::Refused("host rejected"))?;
        if !tail.starts_with(':') || addr.is_empty() {
            return Err(RpcClientError::Refused("https endpoint needs a port"));
        }
        let ip: Ipv6Addr = addr
            .parse()
            .map_err(|_| RpcClientError::Refused("host rejected"))?;
        (format!("[{ip}]"), &tail[1..])
    } else {
        if rest.contains('[') || rest.contains(']') {
            return Err(RpcClientError::Refused("host rejected"));
        }
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or(RpcClientError::Refused("https endpoint needs a port"))?;
        (host.to_owned(), port)
    };
    if port_text.is_empty()
        || port_text.len() > 5
        || !port_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(RpcClientError::Refused("port rejected"));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| RpcClientError::Refused("port rejected"))?;
    if port == 0 {
        return Err(RpcClientError::Refused("port rejected"));
    }
    Ok((host, port))
}

fn validate_dns_or_ip(host: &str) -> Result<(), RpcClientError> {
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner
            .strip_suffix(']')
            .ok_or(RpcClientError::Refused("host rejected"))?;
        let _ip: Ipv6Addr = inner
            .parse()
            .map_err(|_| RpcClientError::Refused("host rejected"))?;
        return Ok(());
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return Err(RpcClientError::Refused("host rejected"));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(RpcClientError::Refused("host rejected"));
        }
    }
    Ok(())
}

fn split_origin(endpoint: &str) -> Result<(String, u16), RpcClientError> {
    let canonical = canonical_https_origin(endpoint)?;
    let again = canonical_https_origin(&canonical)?;
    if again != canonical {
        return Err(RpcClientError::Refused("host rejected"));
    }
    let rest = canonical
        .strip_prefix("https://")
        .ok_or(RpcClientError::Refused("live rpc requires https://"))?;
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(RpcClientError::Refused(
            "https endpoint must be host and port only",
        ));
    }
    let (host, port_text) = if let Some(inner) = rest.strip_prefix('[') {
        let (addr, tail) = inner
            .split_once(']')
            .ok_or(RpcClientError::Refused("host rejected"))?;
        if !tail.starts_with(':') || addr.is_empty() {
            return Err(RpcClientError::Refused("https endpoint needs a port"));
        }
        let ip: Ipv6Addr = addr
            .parse()
            .map_err(|_| RpcClientError::Refused("host rejected"))?;
        (ip.to_string(), &tail[1..])
    } else {
        if rest.contains('[') || rest.contains(']') {
            return Err(RpcClientError::Refused("host rejected"));
        }
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or(RpcClientError::Refused("https endpoint needs a port"))?;
        (host.to_owned(), port)
    };
    if host.is_empty() || host.len() > 253 || host.contains(' ') || host.bytes().any(is_ctl) {
        return Err(RpcClientError::Refused("host rejected"));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| RpcClientError::Refused("port rejected"))?;
    if port == 0 {
        return Err(RpcClientError::Refused("port rejected"));
    }
    Ok((host, port))
}

fn is_ctl(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

/// `ServerName` is built here, before any `format!` that puts the host in a header.
fn presentation(host: &str) -> Result<(ServerName<'static>, String), RpcClientError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let header = match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        if header.bytes().any(is_ctl) || header.contains(' ') {
            return Err(RpcClientError::Refused("host rejected"));
        }
        return Ok((ServerName::IpAddress(ip.into()), header));
    }
    let name = ServerName::try_from(host.to_owned())
        .map_err(|_| RpcClientError::Refused("sni rejected"))?;
    if host.bytes().any(is_ctl) || host.contains(' ') || host.contains(':') {
        return Err(RpcClientError::Refused("host rejected"));
    }
    Ok((name, host.to_owned()))
}

fn https_post(
    host: &str,
    host_header: &str,
    port: u16,
    body: &str,
    timeout: Duration,
) -> Result<Vec<u8>, RpcClientError> {
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    https_exchange(host, host_header, port, &request, timeout)
}

fn https_get_headers(
    host: &str,
    host_header: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<Vec<u8>, RpcClientError> {
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n"
    );
    append_headers(&mut request, headers);
    request.push_str("\r\n");
    https_exchange(host, host_header, port, &request, timeout)
}

fn https_delete_headers(
    host: &str,
    host_header: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<Vec<u8>, RpcClientError> {
    let mut request = format!(
        "DELETE {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n"
    );
    append_headers(&mut request, headers);
    request.push_str("\r\n");
    https_exchange(host, host_header, port, &request, timeout)
}

fn https_post_path(
    host: &str,
    host_header: &str,
    port: u16,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<Vec<u8>, RpcClientError> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    append_headers(&mut request, headers);
    request.push_str("\r\n");
    request.push_str(body);
    https_exchange(host, host_header, port, &request, timeout)
}

fn append_headers(request: &mut String, headers: &[(&str, &str)]) {
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
}

fn validate_headers(headers: &[(&str, &str)]) -> Result<(), RpcClientError> {
    if headers.len() > 8 {
        return Err(RpcClientError::Refused("too many headers"));
    }
    for (name, value) in headers {
        if name.is_empty()
            || name.len() > 64
            || value.len() > 512
            || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(RpcClientError::Refused("header rejected"));
        }
    }
    Ok(())
}

fn validate_get_path(path: &str) -> Result<(), RpcClientError> {
    if !path.starts_with('/')
        || path.len() > 256
        || path.contains("..")
        || path.contains('#')
        || path.contains(' ')
        || path.contains('\\')
        || !path.is_ascii()
        || path.bytes().any(is_ctl)
    {
        return Err(RpcClientError::Refused("get path rejected"));
    }
    Ok(())
}

fn https_exchange(
    host: &str,
    host_header: &str,
    port: u16,
    request: &str,
    timeout: Duration,
) -> Result<Vec<u8>, RpcClientError> {
    let deadline = Instant::now() + timeout;
    let (name, header) = presentation(host)?;
    if header != host_header {
        return Err(RpcClientError::Refused("host rejected"));
    }
    let addrs = resolve(host, port, deadline)?;
    let tcp = dial(&addrs, deadline)?;
    let tcp = DeadlineIo::new(tcp, deadline);
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut config = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|_| RpcClientError::Unavailable("tls setup failed".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connection = ClientConnection::new(Arc::new(config), name)
        .map_err(|_| RpcClientError::Unavailable("tls setup failed".into()))?;
    let mut stream = StreamOwned::new(connection, tcp);
    stream
        .write_all(request.as_bytes())
        .map_err(|err| classify_io(&err))?;
    match stream.conn.alpn_protocol() {
        None | Some(b"http/1.1") => {}
        Some(_) => return Err(RpcClientError::Refused("alpn was not http/1.1")),
    }
    read_http_message(&mut stream)
}

fn resolve(host: &str, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>, RpcClientError> {
    let host = host.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let found = (host.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>());
        let _ = tx.send(found);
    });
    let wait = remaining(deadline)?;
    match rx.recv_timeout(wait) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(RpcClientError::Unavailable(
            "dns returned no address".into(),
        )),
        Ok(Err(_)) => Err(RpcClientError::Unavailable("dns failed".into())),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(RpcClientError::Timeout("request deadline exceeded"))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(RpcClientError::Unavailable("dns failed".into()))
        }
    }
}

fn dial(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream, RpcClientError> {
    let mut last = RpcClientError::Timeout("request deadline exceeded");
    let total = addrs.len();
    for (index, addr) in addrs.iter().enumerate() {
        let left = remaining(deadline)?;
        let wait = per_addr_wait(left, total - index);
        match TcpStream::connect_timeout(addr, wait) {
            Ok(stream) => return Ok(stream),
            Err(err) => last = classify_io(&err),
        }
    }
    Err(last)
}

/// Share of the deadline for one resolved address.
///
/// `per_addr = remaining / addresses_left`, floored at 1s and capped at the
/// time still left. The last address receives whatever remains.
pub(crate) fn per_addr_wait(left: Duration, addresses_left: usize) -> Duration {
    if addresses_left <= 1 {
        return left;
    }
    let share = left / (addresses_left as u32);
    share.max(Duration::from_secs(1)).min(left)
}

fn remaining(deadline: Instant) -> Result<Duration, RpcClientError> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(left) if !left.is_zero() => Ok(left),
        _ => Err(RpcClientError::Timeout("request deadline exceeded")),
    }
}

fn classify_io(err: &std::io::Error) -> RpcClientError {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            RpcClientError::Timeout("request deadline exceeded")
        }
        _ => RpcClientError::Unavailable("tls transport failed".into()),
    }
}

#[cfg(test)]
static PUNCHES: AtomicU32 = AtomicU32::new(0);

fn note_punch() {
    #[cfg(test)]
    {
        PUNCHES.fetch_add(1, Ordering::Relaxed);
    }
}

fn punch_budget(deadline: Instant) -> std::io::Result<Duration> {
    note_punch();
    match deadline.checked_duration_since(Instant::now()) {
        Some(left) if !left.is_zero() => Ok(left),
        _ => Err(std::io::Error::new(
            ErrorKind::TimedOut,
            "request deadline exceeded",
        )),
    }
}

trait ApplyTimeout {
    fn apply_timeout(&self, left: Duration) -> std::io::Result<()>;
}

impl ApplyTimeout for TcpStream {
    fn apply_timeout(&self, left: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(left))?;
        self.set_write_timeout(Some(left))?;
        Ok(())
    }
}

/// Recomputes the socket timeout from `deadline` before every read and write.
///
/// rustls drives the handshake, the request, and the response through this
/// type, so each syscall sees the time still left rather than the original budget.
pub(crate) struct DeadlineIo<T> {
    inner: T,
    deadline: Instant,
}

impl<T> DeadlineIo<T> {
    pub(crate) fn new(inner: T, deadline: Instant) -> Self {
        Self { inner, deadline }
    }

    fn punch(&self) -> std::io::Result<()>
    where
        T: ApplyTimeout,
    {
        let left = punch_budget(self.deadline)?;
        self.inner.apply_timeout(left)
    }
}

impl<T: Read + ApplyTimeout> Read for DeadlineIo<T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.punch()?;
        self.inner.read(buf)
    }
}

impl<T: Write + ApplyTimeout> Write for DeadlineIo<T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.punch()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.punch()?;
        self.inner.flush()
    }
}

/// Read one HTTP/1.1 response. Chunked bodies are decoded up to [`MAX_BODY`].
pub(crate) fn read_http_message<R: Read>(reader: &mut R) -> Result<Vec<u8>, RpcClientError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if buf.len() > HEADER_CAP {
            return Err(RpcClientError::Refused("response headers are too large"));
        }
        match reader.read(&mut tmp) {
            Ok(0) => {
                return Err(RpcClientError::Unavailable(
                    "response has no header end".into(),
                ));
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(err) => return Err(classify_io(&err)),
        }
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
    };
    let header = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| RpcClientError::Unavailable("headers are not utf-8".into()))?;
    let declared = header_policy(header)?;
    let mut body = buf[header_end + 4..].to_vec();
    match declared {
        BodyFraming::Length(len) => read_exact_body(reader, &mut body, len),
        BodyFraming::Chunked => read_chunked_body(reader, &mut body),
        BodyFraming::Eof => read_until_eof(reader, &mut body),
    }
}

enum BodyFraming {
    Length(usize),
    Chunked,
    Eof,
}

fn header_policy(header: &str) -> Result<BodyFraming, RpcClientError> {
    let mut lines = header.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| RpcClientError::Unavailable("no status".into()))?;
    // Parse as tokens. `starts_with("HTTP/1.1 200")` accepts `HTTP/1.1 2000 OK`.
    let tokens: Vec<&str> = status.split_whitespace().collect();
    if tokens.len() < 2
        || (tokens[0] != "HTTP/1.1" && tokens[0] != "HTTP/1.0")
        || tokens[1] != "200"
    {
        return Err(RpcClientError::Unavailable("rpc did not return 200".into()));
    }
    let mut content_length = None;
    let mut saw_length = false;
    let mut transfer = false;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(RpcClientError::Unavailable("malformed header".into()));
        };
        let value = value.trim();
        if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            transfer = true;
            if value.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        } else if name.trim().eq_ignore_ascii_case("content-length") {
            if saw_length {
                return Err(RpcClientError::Refused("duplicate content-length"));
            }
            saw_length = true;
            let len: usize = value
                .parse()
                .map_err(|_| RpcClientError::Refused("content-length rejected"))?;
            content_length = Some(len);
        }
    }
    if transfer && saw_length {
        return Err(RpcClientError::Refused(
            "content-length and transfer-encoding",
        ));
    }
    if chunked {
        return Ok(BodyFraming::Chunked);
    }
    if transfer {
        return Err(RpcClientError::Refused("transfer-encoding is rejected"));
    }
    if let Some(len) = content_length {
        if len > MAX_BODY {
            return Err(RpcClientError::Refused("response is too large"));
        }
        return Ok(BodyFraming::Length(len));
    }
    Ok(BodyFraming::Eof)
}

fn read_chunked_body<R: Read>(reader: &mut R, raw: &mut Vec<u8>) -> Result<Vec<u8>, RpcClientError> {
    let mut decoded = Vec::new();
    loop {
        let line = read_chunk_line(reader, raw)?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| RpcClientError::Refused("chunk size rejected"))?;
        if size == 0 {
            return Ok(decoded);
        }
        if decoded.len().saturating_add(size) > MAX_BODY {
            return Err(RpcClientError::Refused("response is too large"));
        }
        let chunk = read_chunk_bytes(reader, raw, size)?;
        decoded.extend_from_slice(&chunk);
        let crlf = read_chunk_bytes(reader, raw, 2)?;
        if crlf != b"\r\n" {
            return Err(RpcClientError::Refused("chunk framing rejected"));
        }
    }
}

fn read_chunk_line<R: Read>(reader: &mut R, raw: &mut Vec<u8>) -> Result<String, RpcClientError> {
    loop {
        if let Some(pos) = raw.windows(2).position(|window| window == b"\r\n") {
            let line = std::str::from_utf8(&raw[..pos])
                .map_err(|_| RpcClientError::Refused("chunk size rejected"))?
                .to_owned();
            raw.drain(..pos + 2);
            if line.len() > 32 {
                return Err(RpcClientError::Refused("chunk size rejected"));
            }
            return Ok(line);
        }
        if raw.len() > 32 {
            return Err(RpcClientError::Refused("chunk size rejected"));
        }
        let mut tmp = [0u8; 64];
        match reader.read(&mut tmp) {
            Ok(0) => {
                return Err(RpcClientError::Unavailable(
                    "chunked body ended early".into(),
                ));
            }
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(err) => return Err(classify_io(&err)),
        }
    }
}

fn read_chunk_bytes<R: Read>(
    reader: &mut R,
    raw: &mut Vec<u8>,
    need: usize,
) -> Result<Vec<u8>, RpcClientError> {
    while raw.len() < need {
        let mut tmp = [0u8; 1024];
        match reader.read(&mut tmp) {
            Ok(0) => {
                return Err(RpcClientError::Unavailable(
                    "chunked body ended early".into(),
                ));
            }
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(err) => return Err(classify_io(&err)),
        }
    }
    Ok(raw.drain(..need).collect())
}

fn read_exact_body<R: Read>(
    reader: &mut R,
    body: &mut Vec<u8>,
    len: usize,
) -> Result<Vec<u8>, RpcClientError> {
    if body.len() > len || body.len() > MAX_BODY {
        return Err(RpcClientError::Refused("body longer than content-length"));
    }
    while body.len() < len {
        let need = len - body.len();
        let mut tmp = vec![0u8; need.min(1024)];
        match reader.read(&mut tmp) {
            Ok(0) => return Err(RpcClientError::Refused("body shorter than content-length")),
            Ok(n) => {
                if body.len() + n > len || body.len() + n > MAX_BODY {
                    return Err(RpcClientError::Refused("body longer than content-length"));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            Err(err) => return Err(classify_io(&err)),
        }
    }
    if body.len() != len {
        return Err(RpcClientError::Refused("body longer than content-length"));
    }
    // Content-Length is the framing. Do not read one more byte: a peer that
    // ignores `Connection: close` would block until the request deadline and
    // a valid response would be reported as Timeout.
    Ok(std::mem::take(body))
}

fn read_until_eof<R: Read>(reader: &mut R, body: &mut Vec<u8>) -> Result<Vec<u8>, RpcClientError> {
    if body.len() > MAX_BODY {
        return Err(RpcClientError::Refused("response is too large"));
    }
    let mut tmp = [0u8; 1024];
    loop {
        match reader.read(&mut tmp) {
            Ok(0) => return Ok(std::mem::take(body)),
            Ok(n) => {
                if body.len() + n > MAX_BODY {
                    return Err(RpcClientError::Refused("response is too large"));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            Err(err) => return Err(classify_io(&err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn message(raw: &[u8]) -> Result<Vec<u8>, RpcClientError> {
        read_http_message(&mut Cursor::new(raw))
    }

    #[test]
    fn plaintext_userinfo_path_and_deadline_are_refused() {
        assert!(HttpsEndpoint::connect("http://127.0.0.1:8545").is_err());
        assert!(HttpsEndpoint::connect("https://user:pass@rpc.example:443").is_err());
        assert!(HttpsEndpoint::connect("https://rpc.example:443/path").is_err());
        assert!(HttpsEndpoint::connect("https://rpc.example:443?x=1").is_err());
        let endpoint = match HttpsEndpoint::connect("https://rpc.example:443") {
            Ok(endpoint) => endpoint,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(endpoint.host, "rpc.example");
        assert_eq!(endpoint.host_header, "rpc.example");
        assert_eq!(endpoint.port, 443);
        let once = canonical_https_origin("HTTPS://Example.COM:0443").expect("canon");
        assert_eq!(once, "https://example.com:443");
        assert_eq!(canonical_https_origin(&once).expect("again"), once);
        assert!(canonical_https_origin("https://user@example.com:443").is_err());
        assert!(canonical_https_origin("https://example.com:443/%2e%2e").is_err());
        assert!(canonical_https_origin("https://ex%252eample.com:443").is_err());
        assert!(canonical_https_origin("https://example.com:443/path").is_err());
        let (host, port) = split_origin("HTTPS://Example.COM:0443").expect("split");
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        assert!(
            endpoint
                .clone()
                .with_deadline(Duration::from_millis(500))
                .is_err()
        );
        assert!(
            endpoint
                .clone()
                .with_deadline(Duration::from_secs(31))
                .is_err()
        );
        assert!(endpoint.with_deadline(Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn ipv6_host_header_is_bracketed_from_the_parsed_address() {
        let endpoint = match HttpsEndpoint::connect("https://[2001:db8::1]:8545") {
            Ok(endpoint) => endpoint,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(endpoint.host_header, "[2001:db8::1]");
        assert_eq!(endpoint.port, 8545);
        assert!(HttpsEndpoint::connect("https://[::1]:443/rpc").is_err());
    }

    #[test]
    fn method_allowlist_rejects_admin_debug_and_send_transaction() {
        assert!(RpcMethod::parse("eth_call").is_ok());
        assert!(RpcMethod::parse("eth_sendRawTransaction").is_ok());
        assert!(RpcMethod::parse("eth_getTransactionReceipt").is_ok());
        assert!(RpcMethod::parse("sendrawtransaction").is_ok());
        assert!(RpcMethod::parse("getHealth").is_ok());
        assert!(RpcMethod::parse("getblockchaininfo").is_ok());
        assert!(RpcMethod::parse("eth_getTransactionCount").is_ok());
        assert!(RpcMethod::parse("getLatestBlockhash").is_ok());
        assert!(RpcMethod::parse("getBalance").is_ok());
        assert_eq!(
            RpcMethod::parse("ETH_SENDRAWTRANSACTION").map(|item| item.as_str()),
            Ok("eth_sendRawTransaction")
        );
        assert_eq!(
            RpcMethod::parse("SendRawTransaction").map(|item| item.as_str()),
            Ok("sendrawtransaction")
        );
        assert_eq!(
            RpcMethod::parse("sendtransaction").map(|item| item.as_str()),
            Ok("sendTransaction")
        );
        assert!(RpcMethod::parse("eth_RawTransaction").is_err());
        assert!(RpcMethod::parse("ETH_SENDTRANSACTION").is_err());
        for method in [
            "admin_addPeer",
            "debug_traceTransaction",
            "personal_unlockAccount",
            "eth_sendTransaction",
            "miner_start",
            "txpool_content",
            "eth_subscribe",
            "eth_getBlockByNumber",
        ] {
            assert!(RpcMethod::parse(method).is_err(), "{method}");
        }
        let endpoint = match HttpsEndpoint::connect("https://rpc.example:443") {
            Ok(endpoint) => endpoint,
            Err(err) => panic!("{err:?}"),
        };
        assert!(endpoint.call("eth_sendTransaction", "[]").is_err());
        assert!(endpoint.call("admin_nodeInfo", "[]").is_err());
    }

    #[test]
    fn content_length_is_exact_and_chunked_is_not_json() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        let body = match message(ok) {
            Ok(body) => body,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(body, b"hello");
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi";
        assert!(matches!(
            message(short),
            Err(RpcClientError::Refused("body shorter than content-length"))
        ));
        let long = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhello";
        assert!(matches!(
            message(long),
            Err(RpcClientError::Refused("body longer than content-length"))
        ));
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let body = match message(chunked) {
            Ok(body) => body,
            Err(err) => panic!("chunked body was rejected: {err:?}"),
        };
        assert_eq!(body, b"hello");
        let mixed = b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\nTransfer-Encoding: chunked\r\n\r\nZ";
        assert!(matches!(
            message(mixed),
            Err(RpcClientError::Refused(
                "content-length and transfer-encoding"
            ))
        ));
        let eof = b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\"}";
        let body = match message(eof) {
            Ok(body) => body,
            Err(err) => panic!("{err:?}"),
        };
        assert!(body.starts_with(b"{"));
    }

    struct OneByte<'a>(&'a [u8], usize);

    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.1 >= self.0.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.0[self.1];
            self.1 += 1;
            Ok(1)
        }
    }

    impl ApplyTimeout for OneByte<'_> {
        fn apply_timeout(&self, _left: Duration) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn deadline_is_recomputed_before_each_read() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        PUNCHES.store(0, Ordering::Relaxed);
        let mut io = DeadlineIo::new(OneByte(raw, 0), Instant::now() + Duration::from_secs(5));
        let body = match read_http_message(&mut io) {
            Ok(body) => body,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(body, b"hello");
        let punches = PUNCHES.load(Ordering::Relaxed);
        assert!(punches > 1, "timeout was armed {punches} time(s)");
    }

    #[test]
    fn exact_content_length_does_not_wait_for_another_byte() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let mut reader = OneByte(raw, 0);
        let body = match read_http_message(&mut reader) {
            Ok(body) => body,
            Err(err) => panic!("trailing byte was treated as a framing error: {err:?}"),
        };
        assert_eq!(body, b"hello");
    }

    #[test]
    fn status_line_requires_the_token_200() {
        let bad = b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(message(bad), Err(RpcClientError::Unavailable(_))));
        let good = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert!(message(good).is_ok());
    }

    #[test]
    fn dial_budget_is_split_and_the_last_address_keeps_the_rest() {
        assert_eq!(
            per_addr_wait(Duration::from_secs(5), 2),
            Duration::from_millis(2500)
        );
        assert_eq!(
            per_addr_wait(Duration::from_secs(5), 1),
            Duration::from_secs(5)
        );
        assert_eq!(
            per_addr_wait(Duration::from_millis(1500), 3),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn solana_send_params_include_base64_encoding() {
        let params = match sol_send_params("aGVsbG8") {
            Ok(params) => params,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(params, r#"["aGVsbG8",{"encoding":"base64"}]"#);
    }
}
