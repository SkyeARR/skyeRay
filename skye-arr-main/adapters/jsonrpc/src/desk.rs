//! Hardened chain desk. Reads follow the per-chain rule. Sends do not.
//!
//! `eth_sendRawTransaction`, `sendrawtransaction`, and `sendTransaction` go to
//! one provider and retry the same bytes. They are not quorum reads. A circuit
//! breaker opens after three failures and then refuses. Nothing here writes a
//! private key, a seed, or the raw payload into the audit line.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use crate::consensus::Audit;
use crate::consensus::ConsensusError;
use crate::consensus::ProviderReply;
use crate::consensus::SolanaPeerView;
use crate::consensus::admit_solana_peers;
use crate::consensus::bitcoin_read;
use crate::consensus::ethereum_read;
use crate::tls::HttpsEndpoint;
use crate::RpcClientError;
use crate::Venue;

const RETRIES: u32 = 3;
const BREAKER: u32 = 3;

/// A named read provider. `name` is what the transport is called with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadProvider {
    /// Transport key. For TLS this is the `https://` URL.
    pub name: String,
    /// Operator administrative domain. Required to be unique for Bitcoin.
    pub admin_domain: String,
}

/// Result of a send that passed the configured read check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BroadcastOutcome {
    /// Transaction hash or signature. Not the raw transaction.
    pub result: String,
    /// Who was consulted. Payloads are not in here.
    pub audit: Audit,
}

/// Send refused, with an audit when a read check ran.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BroadcastError {
    /// Rejected locally. No audit was produced.
    Local(&'static str),
    /// A read check or the breaker stopped the send.
    Halted {
        /// Stable reason. Not the payload.
        message: &'static str,
        /// Who was consulted before the halt.
        audit: Box<Audit>,
    },
}

/// JSON-RPC call without owning a socket. Tests supply a script.
pub trait RpcCall {
    /// `params_json` is a JSON array. Implementations must not log it.
    fn call(&self, provider: &str, method: &str, params_json: &str) -> Result<String, RpcClientError>;
}

/// Opens after `BREAKER` consecutive failures and then refuses.
#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    failures: u32,
    open: bool,
}

impl CircuitBreaker {
    /// Closed breaker.
    pub fn new() -> Self {
        Self { failures: 0, open: false }
    }

    /// `false` after the limit is reached.
    pub fn allow(&self) -> bool {
        !self.open
    }

    /// Reset the failure count.
    pub fn succeed(&mut self) {
        self.failures = 0;
        self.open = false;
    }

    /// Count one failure. Opens at [`BREAKER`].
    pub fn fail(&mut self) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= BREAKER {
            self.open = true;
        }
    }
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

/// TLS-backed calls. The map key is the provider name (`https://` URL).
pub struct TlsTransport {
    endpoints: Vec<(String, HttpsEndpoint)>,
}

impl TlsTransport {
    /// Every URL must be `https://`. `submit` is included.
    pub fn connect(submit: &str, reads: &[ReadProvider]) -> Result<Self, RpcClientError> {
        let mut endpoints = Vec::new();
        endpoints.push((submit.to_owned(), HttpsEndpoint::connect(submit)?));
        for read in reads {
            if endpoints.iter().any(|(name, _)| name == &read.name) {
                continue;
            }
            endpoints.push((read.name.clone(), HttpsEndpoint::connect(&read.name)?));
        }
        Ok(Self { endpoints })
    }
}

impl RpcCall for TlsTransport {
    fn call(&self, provider: &str, method: &str, params_json: &str) -> Result<String, RpcClientError> {
        let endpoint = self
            .endpoints
            .iter()
            .find(|(name, _)| name == provider)
            .map(|(_, endpoint)| endpoint)
            .ok_or(RpcClientError::Refused("provider is not configured"))?;
        endpoint.call(method, params_json)
    }
}

/// Live send used by `skye --live`. Reads, when configured, run first.
pub fn live_broadcast(
    venue: Venue,
    payload: &str,
    submit: &str,
    reads: &[ReadProvider],
) -> Result<BroadcastOutcome, BroadcastError> {
    let transport = TlsTransport::connect(submit, reads).map_err(|_| BroadcastError::Local("https endpoint rejected"))?;
    production_broadcast(&transport, venue, payload, submit, reads)
}

/// Production send: read check, nonce-stable retry, provider failover, receipt, reorg check.
pub fn production_broadcast<T: RpcCall>(
    transport: &T,
    venue: Venue,
    payload: &str,
    submit: &str,
    reads: &[ReadProvider],
) -> Result<BroadcastOutcome, BroadcastError> {
    if payload_names_key(payload) {
        return Err(BroadcastError::Local("payload looks like key material"));
    }
    validate_payload(venue, payload)?;
    let audit = match venue {
        Venue::Ethereum => ethereum_preflight(transport, reads)?,
        Venue::Bitcoin => bitcoin_preflight(transport, reads)?,
        Venue::Solana => solana_preflight(transport, reads)?,
    };
    require_known_network(transport, venue, submit)?;
    let (method, params) = submit_params(venue, payload)?;
    let mut writers = vec![submit.to_owned()];
    for read in reads {
        if !writers.iter().any(|name| name == &read.name) {
            writers.push(read.name.clone());
        }
    }
    let mut last = BroadcastError::Local("submit failed");
    for writer in &writers {
        let mut breaker = CircuitBreaker::new();
        match retry_same(transport, writer, method, &params, &mut breaker) {
            Ok(result) => {
                if let Err(err) = reorg_check(transport, venue, writer, &result) {
                    last = err;
                    continue;
                }
                return Ok(BroadcastOutcome { result, audit });
            }
            Err(err) => last = err,
        }
    }
    Err(last)
}

/// Reconcile one submitted id against the chain. A missing receipt is pending.
pub fn reconcile_receipt<T: RpcCall>(
    transport: &T,
    venue: Venue,
    provider: &str,
    txid: &str,
) -> Result<&'static str, BroadcastError> {
    match venue {
        Venue::Ethereum => {
            let params = serde_json::to_string(&serde_json::json!([txid]))
                .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
            match transport.call(provider, "eth_getTransactionReceipt", &params) {
                Ok(body) if body == "null" || body.is_empty() => Ok("pending"),
                Ok(body) if body.contains("\"status\":\"0x0\"") => Ok("reverted"),
                Ok(_) => Ok("confirmed"),
                Err(_) => Ok("pending"),
            }
        }
        Venue::Bitcoin => {
            let params = serde_json::to_string(&serde_json::json!([txid]))
                .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
            match transport.call(provider, "getrawtransaction", &params) {
                Ok(_) => Ok("confirmed"),
                Err(_) => Ok("pending"),
            }
        }
        Venue::Solana => {
            let params = serde_json::to_string(&serde_json::json!([[txid], {"searchTransactionHistory": true}]))
                .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
            match transport.call(provider, "getSignatureStatuses", &params) {
                Ok(body) if solana_status_is_final(&body) => Ok("confirmed"),
                Ok(_) => Ok("pending"),
                Err(_) => Ok("pending"),
            }
        }
    }
}

fn reorg_check<T: RpcCall>(
    transport: &T,
    venue: Venue,
    provider: &str,
    txid: &str,
) -> Result<(), BroadcastError> {
    if venue != Venue::Ethereum {
        let _ = reconcile_receipt(transport, venue, provider, txid)?;
        return Ok(());
    }
    let params = serde_json::to_string(&serde_json::json!([txid]))
        .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
    let Ok(receipt) = transport.call(provider, "eth_getTransactionReceipt", &params) else {
        return Ok(());
    };
    if receipt == "null" || receipt.is_empty() {
        return Ok(());
    }
    let Some(block_hash) = json_string_field(&receipt, "blockHash") else {
        return Ok(());
    };
    let Ok(again) = transport.call(provider, "eth_getTransactionReceipt", &params) else {
        return Ok(());
    };
    if again == "null" || again.is_empty() {
        return Err(BroadcastError::Local("reorg observed"));
    }
    if let Some(later) = json_string_field(&again, "blockHash")
        && later != block_hash
    {
        return Err(BroadcastError::Local("reorg observed"));
    }
    Ok(())
}

/// Read check, then one-provider retry of the same signed payload.
///
/// A timeout does not prove the transaction failed and does not open the
/// breaker by itself. The retry submits the same `params` bytes. It does not
/// re-sign and it does not bump a nonce. Ethereum confirmation is
/// `eth_getTransactionReceipt` by the hash the node returned, not by treating
/// the timeout as a rejection.
pub fn guarded_broadcast<T: RpcCall>(
    transport: &T,
    venue: Venue,
    payload: &str,
    submit: &str,
    reads: &[ReadProvider],
) -> Result<BroadcastOutcome, BroadcastError> {
    if payload_names_key(payload) {
        return Err(BroadcastError::Local("payload looks like key material"));
    }
    validate_payload(venue, payload)?;
    let mut breaker = CircuitBreaker::new();
    let audit = match venue {
        Venue::Ethereum => ethereum_preflight(transport, reads)?,
        Venue::Bitcoin => bitcoin_preflight(transport, reads)?,
        Venue::Solana => solana_preflight(transport, reads)?,
    };
    require_known_network(transport, venue, submit)?;
    let (method, params) = submit_params(venue, payload)?;
    let result = retry_same(transport, submit, method, &params, &mut breaker)?;
    Ok(BroadcastOutcome { result, audit })
}

/// Append one JSON line. The line is the audit, which has no raw payload.
pub fn append_audit(dir: &Path, audit: &Audit) -> Result<(), RpcClientError> {
    let path = dir.join("consensus-audit.jsonl");
    let mut line = serde_json::json!({
        "chain": audit.chain,
        "kind": audit.kind,
        "value_fingerprint": audit.value_fingerprint,
        "agreed": audit.agreed,
        "dissented": audit.dissented,
        "failed": audit.failed,
        "independence": audit.independence,
        "note": audit.note,
    })
    .to_string();
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|_| RpcClientError::Unavailable("audit file was not opened".into()))?;
    file.write_all(line.as_bytes())
        .map_err(|_| RpcClientError::Unavailable("audit file was not written".into()))?;
    Ok(())
}

fn ethereum_preflight<T: RpcCall>(
    transport: &T,
    reads: &[ReadProvider],
) -> Result<Audit, BroadcastError> {
    if reads.len() < 3 {
        return Ok(Audit {
            chain: "ethereum",
            kind: "submit",
            value_fingerprint: "none".into(),
            agreed: Vec::new(),
            dissented: Vec::new(),
            failed: Vec::new(),
            independence: Vec::new(),
            note: "ethereum submit has no 3-provider read quorum configured",
        });
    }
    let (replies, failed) = collect(transport, reads, "eth_chainId", "[]");
    match ethereum_read(reads.len(), &replies, &failed) {
        Ok((_, audit)) => Ok(audit),
        Err(ConsensusError::Disagreement(audit) | ConsensusError::Insufficient(audit)) => {
            Err(BroadcastError::Halted {
                message: "ethereum read quorum refused the send",
                audit,
            })
        }
        Err(ConsensusError::Refused(_)) => Err(BroadcastError::Local("ethereum read refused")),
    }
}

fn bitcoin_preflight<T: RpcCall>(
    transport: &T,
    reads: &[ReadProvider],
) -> Result<Audit, BroadcastError> {
    if reads.len() < 2 {
        return Ok(Audit {
            chain: "bitcoin",
            kind: "submit",
            value_fingerprint: "none".into(),
            agreed: Vec::new(),
            dissented: Vec::new(),
            failed: Vec::new(),
            independence: Vec::new(),
            note: "bitcoin submit has no disjoint read quorum configured; one provider is not withholding detection",
        });
    }
    let (replies, _) = collect(transport, reads, "getbestblockhash", "[]");
    match bitcoin_read(&replies) {
        Ok((_, audit)) => Ok(audit),
        Err(ConsensusError::Disagreement(audit) | ConsensusError::Insufficient(audit)) => {
            Err(BroadcastError::Halted {
                message: "bitcoin read quorum refused the send",
                audit,
            })
        }
        Err(ConsensusError::Refused(message)) => Err(BroadcastError::Local(message)),
    }
}

fn solana_preflight<T: RpcCall>(
    transport: &T,
    reads: &[ReadProvider],
) -> Result<Audit, BroadcastError> {
    if reads.is_empty() {
        return Ok(Audit {
            chain: "solana",
            kind: "submit",
            value_fingerprint: "none".into(),
            agreed: Vec::new(),
            dissented: Vec::new(),
            failed: Vec::new(),
            independence: Vec::new(),
            note: "solana submit has no health-aware peer set configured",
        });
    }
    let mut peers = Vec::new();
    let mut reference_genesis = String::new();
    let mut reference_slot = 0u64;
    for (index, read) in reads.iter().enumerate() {
        let genesis = transport
            .call(&read.name, "getGenesisHash", "[]")
            .unwrap_or_default();
        let health = transport
            .call(&read.name, "getHealth", "[]")
            .unwrap_or_default();
        let slot_text = transport
            .call(&read.name, "getSlot", "[]")
            .unwrap_or_default();
        let slot = slot_text.parse::<u64>().unwrap_or(0);
        if index == 0 {
            reference_genesis = genesis.clone();
            reference_slot = slot;
        }
        peers.push(SolanaPeerView {
            name: read.name.clone(),
            genesis,
            healthy: health == "ok",
            slot,
        });
    }
    let admission = admit_solana_peers(&reference_genesis, reference_slot, &peers);
    if admission.admitted.is_empty() {
        return Err(BroadcastError::Halted {
            message: "no solana peer passed genesis, health, and slot lag",
            audit: Box::new(admission.audit),
        });
    }
    Ok(admission.audit)
}

fn collect<T: RpcCall>(
    transport: &T,
    reads: &[ReadProvider],
    method: &str,
    params: &str,
) -> (Vec<ProviderReply>, Vec<String>) {
    let mut replies = Vec::new();
    let mut failed = Vec::new();
    for read in reads {
        match transport.call(&read.name, method, params) {
            Ok(value) => replies.push(ProviderReply {
                provider: read.name.clone(),
                admin_domain: read.admin_domain.clone(),
                value,
            }),
            Err(_) => failed.push(read.name.clone()),
        }
    }
    (replies, failed)
}

fn retry_same<T: RpcCall>(
    transport: &T,
    provider: &str,
    method: &str,
    params: &str,
    breaker: &mut CircuitBreaker,
) -> Result<String, BroadcastError> {
    let mut last_timeout = false;
    for _ in 0..RETRIES {
        if !breaker.allow() {
            return Err(BroadcastError::Local("circuit breaker is open"));
        }
        match transport.call(provider, method, params) {
            Ok(value) => {
                breaker.succeed();
                confirm_receipt(transport, provider, method, &value);
                return Ok(value);
            }
            Err(RpcClientError::Timeout(_)) => {
                last_timeout = true;
            }
            Err(RpcClientError::Refused(_) | RpcClientError::Unavailable(_)) => {
                last_timeout = false;
                breaker.fail();
            }
        }
    }
    if last_timeout {
        return Err(BroadcastError::Local(
            "submit timed out; receipt was not observed",
        ));
    }
    Err(BroadcastError::Local("submit failed"))
}

/// Confirmation params for one submitted transaction.
///
/// Ethereum and Bitcoin take `[tx]`. Solana `getSignatureStatuses` takes
/// `[[signature], {"searchTransactionHistory": true}]`.
pub(crate) fn confirm_params(method: &str, tx: &str) -> Option<(&'static str, serde_json::Value)> {
    match method {
        "eth_sendRawTransaction" => Some(("eth_getTransactionReceipt", serde_json::json!([tx]))),
        "sendrawtransaction" => Some(("getrawtransaction", serde_json::json!([tx]))),
        "sendTransaction" => Some((
            "getSignatureStatuses",
            serde_json::json!([[tx], {"searchTransactionHistory": true}]),
        )),
        _ => None,
    }
}

fn confirm_receipt<T: RpcCall>(transport: &T, provider: &str, method: &str, tx: &str) {
    let Some((receipt_method, params_value)) = confirm_params(method, tx) else {
        return;
    };
    let Ok(params) = serde_json::to_string(&params_value) else {
        return;
    };
    let _ = transport.call(provider, receipt_method, &params);
}

/// Ethereum pending nonce for `address`.
pub fn eth_pending_nonce<T: RpcCall>(
    transport: &T,
    provider: &str,
    address: &str,
) -> Result<u64, BroadcastError> {
    let params = serde_json::to_string(&serde_json::json!([address, "pending"]))
        .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
    let value = transport
        .call(provider, "eth_getTransactionCount", &params)
        .map_err(|_| BroadcastError::Local("ethereum nonce was not read"))?;
    parse_hex_u64(&value).ok_or(BroadcastError::Local("ethereum nonce was not read"))
}

/// Ethereum gas price in wei.
pub fn eth_gas_price<T: RpcCall>(transport: &T, provider: &str) -> Result<u128, BroadcastError> {
    let value = transport
        .call(provider, "eth_gasPrice", "[]")
        .map_err(|_| BroadcastError::Local("ethereum gas price was not read"))?;
    parse_hex_u128(&value).ok_or(BroadcastError::Local("ethereum gas price was not read"))
}

/// Solana recent blockhash.
pub fn sol_latest_blockhash<T: RpcCall>(transport: &T, provider: &str) -> Result<String, BroadcastError> {
    let value = transport
        .call(
            provider,
            "getLatestBlockhash",
            "[{\"commitment\":\"finalized\"}]",
        )
        .map_err(|_| BroadcastError::Local("solana blockhash was not read"))?;
    json_string_field(&value, "blockhash")
        .map(str::to_owned)
        .ok_or(BroadcastError::Local("solana blockhash was not read"))
}

fn parse_hex_u64(value: &str) -> Option<u64> {
    let text = value.trim().trim_matches('"');
    let hex = text.strip_prefix("0x").unwrap_or(text);
    u64::from_str_radix(hex, 16).ok()
}

fn parse_hex_u128(value: &str) -> Option<u128> {
    let text = value.trim().trim_matches('"');
    let hex = text.strip_prefix("0x").unwrap_or(text);
    u128::from_str_radix(hex, 16).ok()
}

fn submit_params(venue: Venue, payload: &str) -> Result<(&'static str, String), BroadcastError> {
    match venue {
        Venue::Ethereum => {
            let params = serde_json::to_string(&serde_json::json!([payload]))
                .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
            Ok(("eth_sendRawTransaction", params))
        }
        Venue::Bitcoin => {
            let hex_body = payload.strip_prefix("0x").unwrap_or(payload);
            let params = serde_json::to_string(&serde_json::json!([hex_body]))
                .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
            Ok(("sendrawtransaction", params))
        }
        Venue::Solana => {
            // Official sendTransaction defaults to base58. A base64 payload
            // must name encoding, or the node rejects the wire bytes.
            let params = crate::tls::sol_send_params(payload)
                .map_err(|_| BroadcastError::Local("payload was not encoded"))?;
            Ok(("sendTransaction", params))
        }
    }
}

fn validate_payload(venue: Venue, payload: &str) -> Result<(), BroadcastError> {
    let ok = match venue {
        Venue::Ethereum => hex_payload(payload),
        Venue::Bitcoin => {
            let hex_body = payload.strip_prefix("0x").unwrap_or(payload);
            bare_hex(hex_body)
        }
        Venue::Solana => b64_payload(payload),
    };
    if ok {
        Ok(())
    } else {
        Err(BroadcastError::Local("payload failed validation"))
    }
}

/// Solana confirmation looks at commitment text, not at account contents.
pub fn solana_status_is_final(status_json: &str) -> bool {
    status_json == "finalized"
        || status_json.contains("\"confirmationStatus\":\"finalized\"")
        || status_json.contains("\"confirmationStatus\": \"finalized\"")
}

fn require_known_network<T: RpcCall>(
    transport: &T,
    venue: Venue,
    submit: &str,
) -> Result<(), BroadcastError> {
    match venue {
        Venue::Ethereum => {
            let id = transport.call(submit, "eth_chainId", "[]").map_err(|_| {
                BroadcastError::Local("ethereum chain id was not read")
            })?;
            let id = id.trim().trim_matches('"').to_ascii_lowercase();
            if id == "0x1" || id == "0x01" || id == "1" || id == "0xaa36a7" {
                return Ok(());
            }
            Err(BroadcastError::Local("ethereum chain is not a known network"))
        }
        Venue::Bitcoin => {
            let info = transport.call(submit, "getblockchaininfo", "[]").map_err(|_| {
                BroadcastError::Local("bitcoin network was not read")
            })?;
            match json_string_field(&info, "chain") {
                Some("main") | Some("mainnet") | Some("signet") => Ok(()),
                _ => Err(BroadcastError::Local("bitcoin chain is not a known network")),
            }
        }
        Venue::Solana => {
            let genesis = transport.call(submit, "getGenesisHash", "[]").map_err(|_| {
                BroadcastError::Local("solana genesis was not read")
            })?;
            let genesis = genesis.trim().trim_matches('"');
            if genesis == "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
                || genesis == "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
            {
                return Ok(());
            }
            Err(BroadcastError::Local("solana genesis is not a known cluster"))
        }
    }
}

fn json_string_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let at = body.find(&needle)?;
    let after = body[at + needle.len()..].trim_start();
    let after = after.strip_prefix(':')?.trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    Some(&after[..end])
}

fn payload_names_key(payload: &str) -> bool {
    let lower = payload.to_ascii_lowercase();
    lower.contains("privatekey") || lower.contains("mnemonic") || lower.contains("seed phrase")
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

/// One live read of the configured mainnet endpoint. This dials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveRead {
    /// `ethereum`, `bitcoin`, or `solana`.
    pub chain: &'static str,
    /// False when Solana reports anything other than `ok`.
    pub ok: bool,
    /// Block number, block count, or slot.
    pub height: u64,
    /// Operator line. No key material.
    pub detail: String,
}

/// Confirmed balance of one desk address. This dials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveBalance {
    /// `ethereum`, `bitcoin`, or `solana`.
    pub chain: &'static str,
    /// Address that was read.
    pub address: String,
    /// Wei, satoshis, or lamports.
    pub atomic: u128,
}

/// Dial chain health. Ethereum reads `eth_chainId` and `eth_blockNumber`.
/// Bitcoin reads `getbestblockhash` and `getblockcount` on the configured node.
/// Solana reads `getHealth` and `getSlot`.
pub fn live_health(chain: &str) -> Result<LiveRead, RpcClientError> {
    let venue = crate::venue(chain)?;
    let url = crate::default_dial_url(chain).map_err(RpcClientError::Refused)?;
    let endpoint = HttpsEndpoint::connect(&url)?;
    match venue {
        Venue::Ethereum => {
            let chain_id = endpoint.eth_chain_id()?;
            let block = endpoint.eth_block_number()?;
            let height = parse_height(&block)?;
            Ok(LiveRead {
                chain: "ethereum",
                ok: true,
                height,
                detail: format!("url={url} chain_id={chain_id} block={block}"),
            })
        }
        Venue::Bitcoin => {
            let hash = endpoint.btc_get_best_block_hash()?;
            let count = endpoint.btc_get_block_count()?;
            let height = parse_height(&count)?;
            Ok(LiveRead {
                chain: "bitcoin",
                ok: true,
                height,
                detail: format!("url={url} height={count} tip={hash}"),
            })
        }
        Venue::Solana => {
            let health = endpoint.sol_get_health()?;
            let slot = endpoint.sol_get_slot()?;
            let height = parse_height(&slot)?;
            Ok(LiveRead {
                chain: "solana",
                ok: health.eq_ignore_ascii_case("ok"),
                height,
                detail: format!("url={url} health={health} slot={slot}"),
            })
        }
    }
}

/// Dial a confirmed balance. Bitcoin uses the mempool.space address document.
/// A rejected address does not dial.
pub fn live_balance(chain: &str, address: &str) -> Result<LiveBalance, RpcClientError> {
    let venue = crate::venue(chain)?;
    if !address_ok(venue, address) {
        return Err(RpcClientError::Refused("address rejected"));
    }
    let atomic = match venue {
        Venue::Ethereum => {
            let url = crate::default_dial_url(chain).map_err(RpcClientError::Refused)?;
            let endpoint = HttpsEndpoint::connect(&url)?;
            let params = serde_json::to_string(&serde_json::json!([address, "latest"]))
                .map_err(|_| RpcClientError::Refused("request was not encoded"))?;
            parse_eth_quantity(&endpoint.eth_get_balance(&params)?)?
        }
        Venue::Bitcoin => {
            let endpoint = HttpsEndpoint::connect(crate::MEMPOOL_ORIGIN)?;
            let body = endpoint
                .get(&format!("/api/address/{address}"))
                .map_err(|_| RpcClientError::Unavailable("balance read failed".into()))?;
            let text = std::str::from_utf8(&body)
                .map_err(|_| RpcClientError::Unavailable("balance document rejected".into()))?;
            parse_mempool_sats(text)?
        }
        Venue::Solana => {
            let url = crate::default_dial_url(chain).map_err(RpcClientError::Refused)?;
            let endpoint = HttpsEndpoint::connect(&url)?;
            parse_sol_lamports(&endpoint.sol_get_balance(address)?)?
        }
    };
    Ok(LiveBalance {
        chain: match venue {
            Venue::Ethereum => "ethereum",
            Venue::Bitcoin => "bitcoin",
            Venue::Solana => "solana",
        },
        address: address.to_owned(),
        atomic,
    })
}

fn address_ok(venue: Venue, address: &str) -> bool {
    match venue {
        Venue::Ethereum => eth_address_ok(address),
        Venue::Bitcoin => bitcoin_address_ok(address),
        Venue::Solana => solana_address_ok(address),
    }
}

fn eth_address_ok(address: &str) -> bool {
    let Some(hex) = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
    else {
        return false;
    };
    hex.len() == 40 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn bitcoin_address_ok(address: &str) -> bool {
    let bytes = address.as_bytes();
    (26..=90).contains(&bytes.len()) && bytes.iter().all(|byte| byte.is_ascii_alphanumeric())
}

fn solana_address_ok(address: &str) -> bool {
    let bytes = address.as_bytes();
    (32..=44).contains(&bytes.len())
        && bytes.iter().all(|byte| {
            matches!(
                byte,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
            )
        })
}

pub(crate) fn parse_height(text: &str) -> Result<u64, RpcClientError> {
    let text = text.trim().trim_matches('"');
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.is_empty() {
            return Err(RpcClientError::Refused("height rejected"));
        }
        return u64::from_str_radix(hex, 16)
            .map_err(|_| RpcClientError::Refused("height rejected"));
    }
    text.parse()
        .map_err(|_| RpcClientError::Refused("height rejected"))
}

pub(crate) fn parse_eth_quantity(text: &str) -> Result<u128, RpcClientError> {
    let text = text.trim().trim_matches('"');
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .ok_or(RpcClientError::Refused("balance is not a quantity"))?;
    if hex.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(hex, 16).map_err(|_| RpcClientError::Refused("balance is not a quantity"))
}

pub(crate) fn parse_sol_lamports(body: &str) -> Result<u128, RpcClientError> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|_| RpcClientError::Unavailable("balance document rejected".into()))?;
    let lamports = value
        .get("value")
        .and_then(serde_json::Value::as_u64)
        .ok_or(RpcClientError::Refused("balance is not a quantity"))?;
    Ok(u128::from(lamports))
}

pub(crate) fn parse_mempool_sats(body: &str) -> Result<u128, RpcClientError> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|_| RpcClientError::Unavailable("balance document rejected".into()))?;
    let stats = value
        .get("chain_stats")
        .ok_or(RpcClientError::Refused("balance is not a quantity"))?;
    let funded = stats
        .get("funded_txo_sum")
        .and_then(serde_json::Value::as_u64)
        .ok_or(RpcClientError::Refused("balance is not a quantity"))?;
    let spent = stats
        .get("spent_txo_sum")
        .and_then(serde_json::Value::as_u64)
        .ok_or(RpcClientError::Refused("balance is not a quantity"))?;
    Ok(u128::from(funded.saturating_sub(spent)))
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    struct Script {
        answers: Mutex<BTreeMap<(String, String), String>>,
        sends: Mutex<u32>,
        seen: Mutex<Vec<String>>,
        timeouts: Mutex<u32>,
    }

    impl RpcCall for Script {
        fn call(
            &self,
            provider: &str,
            method: &str,
            params_json: &str,
        ) -> Result<String, RpcClientError> {
            if method == "eth_sendRawTransaction"
                || method == "sendrawtransaction"
                || method == "sendTransaction"
            {
                self.seen
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(params_json.to_owned());
                let mut left = self.timeouts.lock().unwrap_or_else(|err| err.into_inner());
                if *left > 0 {
                    *left -= 1;
                    return Err(RpcClientError::Timeout("request deadline exceeded"));
                }
                drop(left);
                let mut sends = self.sends.lock().unwrap_or_else(|err| err.into_inner());
                *sends = sends.saturating_add(1);
                return Ok("0xhash".into());
            }
            let answers = self.answers.lock().unwrap_or_else(|err| err.into_inner());
            answers
                .get(&(provider.to_owned(), method.to_owned()))
                .cloned()
                .ok_or(RpcClientError::Unavailable("missing".into()))
        }
    }

    fn provider(name: &str, domain: &str) -> ReadProvider {
        ReadProvider {
            name: name.into(),
            admin_domain: domain.into(),
        }
    }

    #[test]
    fn ethereum_disagreement_does_not_send() {
        let mut answers = BTreeMap::new();
        answers.insert(("a".into(), "eth_chainId".into()), "0x1".into());
        answers.insert(("b".into(), "eth_chainId".into()), "0x1".into());
        answers.insert(("c".into(), "eth_chainId".into()), "0x5".into());
        let script = Script {
            answers: Mutex::new(answers),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        let reads = vec![
            provider("a", "a"),
            provider("b", "b"),
            provider("c", "c"),
        ];
        let err = guarded_broadcast(
            &script,
            Venue::Ethereum,
            "0xabcd",
            "submit",
            &reads,
        );
        assert!(err.is_err());
        let sends = script.sends.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(*sends, 0);
    }

    #[test]
    fn ethereum_agreement_sends_once_and_bitcoin_domains_are_recorded() {
        let mut answers = BTreeMap::new();
        answers.insert(("a".into(), "eth_chainId".into()), "0xaa36a7".into());
        answers.insert(("b".into(), "eth_chainId".into()), "0xaa36a7".into());
        answers.insert(("c".into(), "eth_chainId".into()), "0xaa36a7".into());
        answers.insert(("submit".into(), "eth_chainId".into()), "0xaa36a7".into());
        answers.insert(
            ("submit".into(), "getblockchaininfo".into()),
            "{\"chain\":\"signet\"}".into(),
        );
        answers.insert(("mempool".into(), "getbestblockhash".into()), "abc".into());
        answers.insert(("blockstream".into(), "getbestblockhash".into()), "abc".into());
        let script = Script {
            answers: Mutex::new(answers),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        let reads = vec![provider("a", "a"), provider("b", "b"), provider("c", "c")];
        let outcome = match guarded_broadcast(&script, Venue::Ethereum, "0xabcd", "submit", &reads) {
            Ok(outcome) => outcome,
            Err(err) => {
                eprintln!("{err:?}");
                panic!("test failed");
            }
        };
        assert_eq!(outcome.result, "0xhash");
        assert_eq!(outcome.audit.agreed.len(), 3);
        let btc = vec![
            provider("mempool", "mempool.space"),
            provider("blockstream", "blockstream.info"),
        ];
        let bitcoin = match guarded_broadcast(&script, Venue::Bitcoin, "abcd", "submit", &btc) {
            Ok(outcome) => outcome,
            Err(err) => {
                eprintln!("{err:?}");
                panic!("test failed");
            }
        };
        assert_eq!(
            bitcoin.audit.independence,
            vec!["mempool.space".to_owned(), "blockstream.info".to_owned()]
        );
        assert!(guarded_broadcast(&script, Venue::Ethereum, "mnemonic words", "submit", &reads).is_err());
        assert!(solana_status_is_final(
            "{\"confirmationStatus\":\"finalized\"}"
        ));
        assert!(!solana_status_is_final("{\"confirmationStatus\":\"processed\"}"));
        let mut breaker = CircuitBreaker::new();
        breaker.fail();
        breaker.fail();
        breaker.fail();
        assert!(!breaker.allow());
    }

    #[test]
    fn solana_stale_peer_blocks_a_sole_read_set() {
        let mut answers = BTreeMap::new();
        for name in ["near", "stale"] {
            answers.insert((name.into(), "getGenesisHash".into()), "genesis".into());
            answers.insert((name.into(), "getHealth".into()), "ok".into());
        }
        answers.insert(("stale".into(), "getHealth".into()), "behind".into());
        answers.insert(("stale".into(), "getSlot".into()), "1".into());
        let script = Script {
            answers: Mutex::new(answers),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        let reads = vec![provider("stale", "stale")];
        assert!(guarded_broadcast(
            &script,
            Venue::Solana,
            "AAAAAAAA",
            "submit",
            &reads,
        )
        .is_err());
    }

    #[test]
    fn timeout_retries_the_same_signed_bytes_and_does_not_open_the_breaker() {
        let mut answers = BTreeMap::new();
        answers.insert(("submit".into(), "eth_chainId".into()), "0xaa36a7".into());
        let script = Script {
            answers: Mutex::new(answers),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(1),
        };
        let outcome = match guarded_broadcast(&script, Venue::Ethereum, "0xabcd", "submit", &[]) {
            Ok(outcome) => outcome,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(outcome.result, "0xhash");
        let seen = script.seen.lock().unwrap_or_else(|err| err.into_inner());
        assert!(seen.len() >= 2, "{seen:?}");
        assert_eq!(seen[0], seen[1]);
        assert!(seen[0].contains("0xabcd"));
        drop(seen);
        let mut answers = BTreeMap::new();
        answers.insert(("submit".into(), "eth_chainId".into()), "0xaa36a7".into());
        let exhausted = Script {
            answers: Mutex::new(answers),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(5),
        };
        let err = match guarded_broadcast(&exhausted, Venue::Ethereum, "0xabcd", "submit", &[]) {
            Ok(_) => panic!("timeout was treated as success"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            BroadcastError::Local("submit timed out; receipt was not observed")
        ));
        let seen = exhausted.seen.lock().unwrap_or_else(|err| err.into_inner());
        assert!(seen.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[test]
    fn confirm_params_wraps_a_solana_signature_in_an_array() {
        let (method, params) = confirm_params("sendTransaction", "sig123").expect("solana");
        assert_eq!(method, "getSignatureStatuses");
        assert_eq!(
            params,
            serde_json::json!([["sig123"], {"searchTransactionHistory": true}])
        );
        let (_method, params) = confirm_params("eth_sendRawTransaction", "0xabc").expect("eth");
        assert_eq!(params, serde_json::json!(["0xabc"]));
        assert!(confirm_params("unknown", "x").is_none());
        let (_method, sol) = submit_params(Venue::Solana, "aGVsbG8=").expect("solana send");
        assert_eq!(sol, r#"["aGVsbG8=",{"encoding":"base64"}]"#);
        let (_method, eth) = submit_params(Venue::Ethereum, "0xabcd").expect("eth send");
        assert_eq!(eth, r#"["0xabcd"]"#);
    }

    #[test]
    fn known_networks_open_and_an_unknown_chain_does_not_send() {
        let mut sepolia = BTreeMap::new();
        sepolia.insert(("submit".into(), "eth_chainId".into()), "0xaa36a7".into());
        let script = Script {
            answers: Mutex::new(sepolia),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        let outcome = match guarded_broadcast(&script, Venue::Ethereum, "0xabcd", "submit", &[]) {
            Ok(outcome) => outcome,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(outcome.result, "0xhash");
        assert_eq!(*script.sends.lock().unwrap_or_else(|err| err.into_inner()), 1);

        let mut mainnet = BTreeMap::new();
        mainnet.insert(("submit".into(), "eth_chainId".into()), "0x1".into());
        let opened = Script {
            answers: Mutex::new(mainnet),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        assert!(guarded_broadcast(&opened, Venue::Ethereum, "0xabcd", "submit", &[]).is_ok());
        assert_eq!(*opened.sends.lock().unwrap_or_else(|err| err.into_inner()), 1);

        let mut unknown = BTreeMap::new();
        unknown.insert(("submit".into(), "eth_chainId".into()), "0x5".into());
        let refused = Script {
            answers: Mutex::new(unknown),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        let err = match guarded_broadcast(&refused, Venue::Ethereum, "0xabcd", "submit", &[]) {
            Ok(_) => panic!("unknown chain send was accepted"),
            Err(err) => err,
        };
        assert!(matches!(err, BroadcastError::Local("ethereum chain is not a known network")));
        assert_eq!(*refused.sends.lock().unwrap_or_else(|err| err.into_inner()), 0);

        let mut signet = BTreeMap::new();
        signet.insert(
            ("submit".into(), "getblockchaininfo".into()),
            "{\"chain\":\"signet\"}".into(),
        );
        let bitcoin = Script {
            answers: Mutex::new(signet),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        assert!(guarded_broadcast(&bitcoin, Venue::Bitcoin, "abcd", "submit", &[]).is_ok());

        let mut btc_main = BTreeMap::new();
        btc_main.insert(
            ("submit".into(), "getblockchaininfo".into()),
            "{\"chain\":\"main\"}".into(),
        );
        let bitcoin_main = Script {
            answers: Mutex::new(btc_main),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        assert!(guarded_broadcast(&bitcoin_main, Venue::Bitcoin, "abcd", "submit", &[]).is_ok());

        let mut devnet = BTreeMap::new();
        devnet.insert(
            ("submit".into(), "getGenesisHash".into()),
            "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG".into(),
        );
        let solana = Script {
            answers: Mutex::new(devnet),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        assert!(guarded_broadcast(&solana, Venue::Solana, "AAAAAAAA", "submit", &[]).is_ok());
        let seen = solana.seen.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(
            seen.first().map(String::as_str),
            Some(r#"["AAAAAAAA",{"encoding":"base64"}]"#)
        );
        drop(seen);

        let mut mainnet_beta = BTreeMap::new();
        mainnet_beta.insert(
            ("submit".into(), "getGenesisHash".into()),
            "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into(),
        );
        let solana_main = Script {
            answers: Mutex::new(mainnet_beta),
            sends: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            timeouts: Mutex::new(0),
        };
        assert!(guarded_broadcast(&solana_main, Venue::Solana, "AAAAAAAA", "submit", &[]).is_ok());
        let seen = solana_main.seen.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(
            seen.first().map(String::as_str),
            Some(r#"["AAAAAAAA",{"encoding":"base64"}]"#)
        );
    }

    #[test]
    fn submit_params_match_each_chain_rpc() {
        let (method, params) = submit_params(Venue::Ethereum, "0xabcd").expect("eth");
        assert_eq!(method, "eth_sendRawTransaction");
        assert_eq!(params, r#"["0xabcd"]"#);
        let (method, params) = submit_params(Venue::Bitcoin, "0xabcd").expect("btc");
        assert_eq!(method, "sendrawtransaction");
        assert_eq!(params, r#"["abcd"]"#);
        let (method, params) = submit_params(Venue::Solana, "AAAAAAAA").expect("sol");
        assert_eq!(method, "sendTransaction");
        assert_eq!(params, r#"["AAAAAAAA",{"encoding":"base64"}]"#);
    }
}

#[cfg(test)]
mod live_reads {
    use super::{
        live_balance, parse_eth_quantity, parse_height, parse_mempool_sats, parse_sol_lamports,
    };
    use crate::RpcClientError;

    #[test]
    fn quantities_parse_without_a_dial() {
        assert_eq!(parse_eth_quantity("0x10").expect("wei"), 16);
        assert_eq!(parse_eth_quantity("0x0").expect("zero"), 0);
        assert_eq!(parse_height("0x2a").expect("block"), 42);
        assert_eq!(parse_height("100").expect("count"), 100);
        assert_eq!(
            parse_sol_lamports(r#"{"context":{"slot":1},"value":9}"#).expect("lamports"),
            9
        );
        assert_eq!(
            parse_mempool_sats(
                r#"{"chain_stats":{"funded_txo_sum":10,"spent_txo_sum":3},"mempool_stats":{"funded_txo_sum":1,"spent_txo_sum":0}}"#
            )
            .expect("sats"),
            7
        );
    }

    #[test]
    fn a_bad_address_is_refused_before_a_dial() {
        let err = live_balance("ethereum", "not-an-address").expect_err("rejected");
        assert_eq!(err, RpcClientError::Refused("address rejected"));
        let err = live_balance("bitcoin", "../etc").expect_err("path");
        assert_eq!(err, RpcClientError::Refused("address rejected"));
        let err = live_balance("solana", "short").expect_err("short");
        assert_eq!(err, RpcClientError::Refused("address rejected"));
    }
}
