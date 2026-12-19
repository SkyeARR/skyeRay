//! Builds, records, and broadcasts the three legs when a live print moves.
//!
//! A leg that does not broadcast stores the chain's reason and the condition that would complete it.

use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;

use cross_arb::{blockhash_bytes, compile_message, settlement_tag, signed_transaction, AccountMeta, Eip1559, EvmSigner, Instruction, SignetSigner, SolanaSigner};

const JOURNAL: &str = "/tmp/skyrray/desk-state.log";
const BTC_ADDRESS: &str = "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk";
const BASE_RPC: &str = "https://base-rpc.publicnode.com";
const SOL_RPC: &str = "https://solana-rpc.publicnode.com";

/// Vault signers. Loaded once.
pub(crate) struct Keys {
    base: EvmSigner,
    sol: SolanaSigner,
    btc: SignetSigner,
    sol_owner: [u8; 32],
}

/// Cached blockhash, UTXO, and the last accepted submission.
pub(crate) struct Cache {
    hash: Option<[u8; 32]>,
    utxo: Option<Utxo>,
    age: u64,
    base_sent: Option<String>,
    sol_sent: Option<String>,
    btc_sent: Option<String>,
    nonce: u128,
}

struct Utxo {
    txid: [u8; 32],
    vout: u32,
    value: u64,
}

/// What this tick built and what the chains answered.
pub(crate) struct Signed {
    /// Base transaction bytes. Zero when the signer refused.
    pub(crate) base_bytes: usize,
    /// Solana transaction bytes. Zero when the blockhash was missing.
    pub(crate) sol_bytes: usize,
    /// Bitcoin transaction bytes. Zero when no confirmed UTXO was available.
    pub(crate) btc_bytes: usize,
    /// 1 when at least one chain accepted a transaction.
    pub(crate) broadcast: u8,
    /// Chain ids, or the reason a leg did not land and what completes it.
    pub(crate) note: String,
}

impl Keys {
    /// Read the three vault keys. A missing file is an error.
    pub(crate) fn load() -> Result<Self, String> {
        let base = EvmSigner::from_scalar(scalar("/tmp/vault-keys/ethereum.pem")?).map_err(|err| err.0.to_string())?;
        let seed = sol_seed()?;
        let sol = SolanaSigner::from_seed(seed);
        let sol_owner = sol.public();
        let btc = SignetSigner::from_scalar(scalar("/tmp/vault-keys/bitcoin.pem")?).map_err(|err| err.0.to_string())?;
        Ok(Self { base, sol, btc, sol_owner })
    }
}

impl Cache {
    /// Empty cache.
    pub(crate) fn new() -> Self {
        Self { hash: None, utxo: None, age: 0, base_sent: None, sol_sent: None, btc_sent: None, nonce: 0 }
    }

    /// Sign the three legs and broadcast them. A later tick does not resubmit a leg the chain already accepted.
    pub(crate) fn sign(&mut self, keys: &Keys, tick: u64, btc: &str, eth: &str, sol: &str, xmr: &str) -> Signed {
        self.refresh(tick);
        let tag = settlement_tag(&format!("{btc}|{eth}"), &format!("{sol}|{xmr}"));
        let base_raw = self.base_raw(keys, &tag);
        let memo = format!("skye {btc} {eth} {sol} {xmr}");
        let sol_raw = self.sol_raw(keys, &memo);
        let btc_raw = self.btc_raw(keys, &tag);
        record(tick, "built", &format!(
            "btc={btc} eth={eth} sol={sol} xmr={xmr} base_bytes={} sol_bytes={} btc_bytes={} base_hex={} sol_b64={} btc_hex={}",
            base_raw.as_ref().map(|raw| raw.len()).unwrap_or(0),
            sol_raw.as_ref().map(|raw| raw.len()).unwrap_or(0),
            btc_raw.as_ref().map(|raw| raw.len()).unwrap_or(0),
            base_raw.as_ref().map(|raw| hex(raw)).unwrap_or_else(|| "absent".into()),
            sol_raw.as_ref().map(|raw| b64(raw)).unwrap_or_else(|| "absent".into()),
            btc_raw.as_ref().map(|raw| hex(raw)).unwrap_or_else(|| "absent".into()),
        ));
        let base_note = self.send_base(base_raw.as_deref());
        let sol_note = self.send_sol(sol_raw.as_deref());
        let btc_note = self.send_btc(btc_raw.as_deref());
        let broadcast = u8::from(self.base_sent.is_some() || self.sol_sent.is_some() || self.btc_sent.is_some());
        let note = format!("base={base_note} sol={sol_note} btc={btc_note}");
        record(tick, "result", &format!("broadcast={broadcast} {note}"));
        Signed {
            base_bytes: base_raw.as_ref().map(|raw| raw.len()).unwrap_or(0),
            sol_bytes: sol_raw.as_ref().map(|raw| raw.len()).unwrap_or(0),
            btc_bytes: btc_raw.as_ref().map(|raw| raw.len()).unwrap_or(0),
            broadcast,
            note,
        }
    }

    fn refresh(&mut self, tick: u64) {
        if self.hash.is_none() || self.utxo.is_none() || tick.saturating_sub(self.age) >= 20 {
            if let Some(hash) = blockhash() {
                self.hash = Some(hash);
            }
            if let Some(coin) = utxo() {
                self.utxo = Some(coin);
            }
            if let Some(nonce) = base_nonce() {
                self.nonce = nonce;
            }
            self.age = tick;
        }
    }

    fn base_raw(&self, keys: &Keys, tag: &[u8; 32]) -> Option<Vec<u8>> {
        if self.base_sent.is_some() {
            return None;
        }
        let (tip, max_fee) = base_fees();
        sign_base(&keys.base, self.nonce, tip, max_fee, tag).ok()
    }

    fn sol_raw(&self, keys: &Keys, memo: &str) -> Option<Vec<u8>> {
        if self.sol_sent.is_some() {
            return None;
        }
        let hash = self.hash?;
        sign_sol(&keys.sol, &keys.sol_owner, &hash, memo).ok()
    }

    fn btc_raw(&self, keys: &Keys, tag: &[u8; 32]) -> Option<Vec<u8>> {
        if self.btc_sent.is_some() {
            return None;
        }
        let coin = self.utxo.as_ref()?;
        keys.btc.anchor(&coin.txid, coin.vout, coin.value, tag).ok()
    }

    fn send_base(&mut self, raw: Option<&[u8]>) -> String {
        if let Some(id) = &self.base_sent {
            return format!("held:{id}:already accepted; completion is the next nonce after this one confirms");
        }
        let Some(raw) = raw else {
            return "refused:base transaction was not built; completion is a Base nonce and a gas price from the RPC".into();
        };
        match eth_send(raw) {
            Ok(id) => {
                self.base_sent = Some(id.clone());
                self.nonce = self.nonce.saturating_add(1);
                format!("sent:{id}")
            }
            Err(err) => format!("refused:{err}"),
        }
    }

    fn send_sol(&mut self, raw: Option<&[u8]>) -> String {
        if let Some(id) = &self.sol_sent {
            return format!("held:{id}:already accepted; completion is a newer blockhash and a new memo");
        }
        let Some(raw) = raw else {
            return "refused:solana transaction was not built; completion is a confirmed blockhash".into();
        };
        match sol_send(raw) {
            Ok(id) => {
                self.sol_sent = Some(id.clone());
                format!("sent:{id}")
            }
            Err(err) => format!("refused:{err}"),
        }
    }

    fn send_btc(&mut self, raw: Option<&[u8]>) -> String {
        if let Some(id) = &self.btc_sent {
            return format!("held:{id}:already accepted; completion is the next confirmed output after this anchor");
        }
        let Some(raw) = raw else {
            return format!("refused:bitcoin transaction was not built; completion is a confirmed utxo for {BTC_ADDRESS}");
        };
        match btc_send(raw) {
            Ok(id) => {
                self.btc_sent = Some(id.clone());
                self.utxo = None;
                format!("sent:{id}")
            }
            Err(err) => format!("refused:{err}"),
        }
    }
}

fn sign_base(signer: &EvmSigner, nonce: u128, tip: u128, max_fee: u128, tag: &[u8; 32]) -> Result<Vec<u8>, String> {
    let to = signer.address();
    let tx = Eip1559 {
        chain_id: 8453,
        nonce,
        tip,
        max_fee,
        gas: 26_000,
        to: &to,
        value: 0,
        data: tag,
    };
    signer.sign(tx).map_err(|err| err.0.to_string())
}

fn sign_sol(signer: &SolanaSigner, owner: &[u8; 32], hash: &[u8; 32], memo: &str) -> Result<Vec<u8>, String> {
    let program = cross_arb::pubkey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr").map_err(|err| err.0.to_string())?;
    let ix = Instruction {
        program,
        accounts: vec![AccountMeta { pubkey: *owner, signer: true, writable: true }],
        data: memo.as_bytes().to_vec(),
    };
    let message = compile_message(owner, &[ix], hash).map_err(|err| err.0.to_string())?;
    Ok(signed_transaction(&signer.sign(&message), &message))
}

fn eth_send(raw: &[u8]) -> Result<String, String> {
    let body = curl_post(BASE_RPC, &format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x{}"]}}"#,
        hex(raw)
    )).ok_or("base rpc did not answer; completion is a reachable Base endpoint")?;
    rpc_result(&body)
}

fn sol_send(raw: &[u8]) -> Result<String, String> {
    let mut last = "solana rpc did not answer; completion is a reachable Solana endpoint".to_string();
    for _ in 0..2 {
        let Some(body) = curl_post(SOL_RPC, &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["{}",{{"encoding":"base64","skipPreflight":false}}]}}"#,
            b64(raw)
        )) else {
            continue;
        };
        match rpc_result(&body) {
            Ok(id) => return Ok(id),
            Err(err) => last = err,
        }
    }
    Err(last)
}

fn btc_send(raw: &[u8]) -> Result<String, String> {
    let text = hex(raw);
    for url in ["https://mempool.emzy.de/api/tx", "https://blockstream.info/api/tx"] {
        if let Some(body) = curl_text(url, &text) {
            let id = body.trim();
            if id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Ok(id.to_string());
            }
            if !id.is_empty() {
                return Err(format!("{id}; completion is a higher fee or an unspent output"));
            }
        }
    }
    Err("no bitcoin index accepted the anchor; completion is an esplora POST of the raw transaction".into())
}

fn rpc_result(body: &str) -> Result<String, String> {
    if body.contains("\"error\"") {
        let message = quoted_after(body, "\"message\":\"").unwrap_or_else(|| "rpc error".into());
        let logs = body.find("\"logs\":").map(|at| body.get(at..at.saturating_add(400)).unwrap_or("")).unwrap_or("");
        return Err(format!("{message} {logs}; completion is a rebuilt transaction that satisfies that rule"));
    }
    quoted_after(body, "\"result\":\"").ok_or_else(|| format!("unparsed rpc; completion is a result field"))
}

fn base_nonce() -> Option<u128> {
    let body = curl_post(BASE_RPC, r#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionCount","params":["0x21f613f5a46c992724a1b98abe05429ec2a1e229","pending"]}"#)?;
    let text = quoted_after(&body, "\"result\":\"")?;
    u128::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

fn base_fees() -> (u128, u128) {
    let price = curl_post(BASE_RPC, r#"{"jsonrpc":"2.0","id":1,"method":"eth_gasPrice","params":[]}"#)
        .and_then(|body| quoted_after(&body, "\"result\":\""))
        .and_then(|text| u128::from_str_radix(text.trim_start_matches("0x"), 16).ok())
        .unwrap_or(50_000_000);
    let max_fee = price.saturating_mul(2).max(50_000_000);
    let tip = (price / 10).max(1_000_000);
    (tip.min(max_fee), max_fee)
}

fn blockhash() -> Option<[u8; 32]> {
    let body = curl_post(SOL_RPC, r#"{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"confirmed"}]}"#)?;
    let text = quoted_after(&body, "\"blockhash\":\"")?;
    blockhash_bytes(&text).ok()
}

fn utxo() -> Option<Utxo> {
    let body = curl(&format!("https://mempool.emzy.de/api/address/{BTC_ADDRESS}/utxo"))?;
    let txid_text = quoted_after(&body, "\"txid\":\"")?;
    if txid_text.len() != 64 {
        return None;
    }
    let vout = leading_int(body.get(body.find("\"vout\":")? + 7..)?)?;
    let value = leading_int(body.get(body.find("\"value\":")? + 8..)?)?;
    let mut txid = [0_u8; 32];
    for (index, byte) in txid.iter_mut().enumerate() {
        *byte = u8::from_str_radix(txid_text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(Utxo { txid, vout: u32::try_from(vout).ok()?, value })
}

fn quoted_after(body: &str, marker: &str) -> Option<String> {
    let start = body.find(marker)? + marker.len();
    let slice = body.get(start..)?;
    let end = slice.find('"')?;
    Some(slice.get(..end)?.to_owned())
}

fn leading_int(text: &str) -> Option<u64> {
    let text = text.trim_start();
    let end = text.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(text.len());
    text.get(..end)?.parse().ok()
}

fn record(tick: u64, kind: &str, body: &str) {
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(JOURNAL) {
        let _ = writeln!(file, "tick={tick} {kind} {body}");
    }
}

fn scalar(path: &str) -> Result<[u8; 32], String> {
    let der = Command::new("openssl").args(["pkey", "-in", path, "-outform", "DER"]).output().map_err(|err| err.to_string())?;
    if !der.status.success() {
        return Err(format!("openssl {path}"));
    }
    let at = der.stdout.windows(2).position(|window| window == [0x04, 0x20]).ok_or("no scalar")?;
    let bytes = der.stdout.get(at + 2..at + 34).ok_or("scalar truncated")?;
    bytes.try_into().map_err(|_| "scalar".to_string())
}

fn sol_seed() -> Result<[u8; 32], String> {
    let der = Command::new("openssl").args(["pkey", "-in", "/tmp/vault-keys/solana.pem", "-outform", "DER"]).output().map_err(|err| err.to_string())?;
    if !der.status.success() || der.stdout.len() < 32 {
        return Err("solana key".into());
    }
    let n = der.stdout.len();
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&der.stdout[n - 32..]);
    Ok(seed)
}

fn curl(url: &str) -> Option<String> {
    let out = Command::new("curl").args(["-sS", "--max-time", "12", "-A", "skye/1", url]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn curl_post(url: &str, body: &str) -> Option<String> {
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "20", "-A", "skye/1", "-H", "content-type: application/json", "--data", body, url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn curl_text(url: &str, body: &str) -> Option<String> {
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "20", "-A", "skye/1", "-H", "content-type: text/plain", "--data-binary", body, url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0xf)] as char);
    }
    out
}

fn b64(bytes: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let n = (u32::from(bytes[index]) << 16) | (u32::from(bytes[index + 1]) << 8) | u32::from(bytes[index + 2]);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push(ALPHA[(n & 63) as usize] as char);
        index += 3;
    }
    let rest = bytes.len() - index;
    if rest == 1 {
        let n = u32::from(bytes[index]) << 16;
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let n = (u32::from(bytes[index]) << 16) | (u32::from(bytes[index + 1]) << 8);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}
