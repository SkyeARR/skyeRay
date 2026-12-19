//! Bitcoin reads and broadcasts through Esplora, or Bitcoin Core when a cookie exists.
//!
//! Ethereum and Solana URLs are refused. A missing Core cookie is not a reason
//! to dial another chain. Amounts are satoshis. `POST /tx` is the only send.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use crate::utxo_rpc_adapter::{RpcError, RpcTransport};

/// Blockstream Esplora. Mainnet is `/api`. Signet is `/signet/api`.
#[derive(Clone, Debug)]
pub struct Esplora {
    base: String,
}

impl Esplora {
    /// Public Esplora for `mainnet` or `signet`. Any other name is refused.
    pub fn network(name: &str) -> Result<Self, RpcError> {
        let base = match name {
            "mainnet" | "bitcoin" => "https://blockstream.info/api",
            "signet" => "https://blockstream.info/signet/api",
            "ethereum" | "sepolia" | "mainnet.infura.io" | "solana" | "solana-mainnet" => {
                return Err(RpcError("bitcoin does not dial ethereum or solana".into()));
            }
            other => return Err(RpcError(format!("unknown bitcoin network {other}"))),
        };
        Ok(Self { base: base.to_owned() })
    }

    /// Confirmed satoshis: funded minus spent. Mempool outputs are not included.
    pub fn confirmed_sats(body: &str) -> Result<u64, RpcError> {
        let value: Value = serde_json::from_str(body).map_err(|_| RpcError("esplora address json".into()))?;
        let funded = value["chain_stats"]["funded_txo_sum"].as_u64().ok_or_else(|| RpcError("funded sum".into()))?;
        let spent = value["chain_stats"]["spent_txo_sum"].as_u64().ok_or_else(|| RpcError("spent sum".into()))?;
        funded.checked_sub(spent).ok_or_else(|| RpcError("spent exceeds funded".into()))
    }

    /// Sum of UTXO values. Each `value` is already satoshis.
    pub fn utxo_sats(body: &str) -> Result<u64, RpcError> {
        let value: Value = serde_json::from_str(body).map_err(|_| RpcError("esplora utxo json".into()))?;
        let rows = value.as_array().ok_or_else(|| RpcError("utxo list".into()))?;
        let mut total = 0_u64;
        for row in rows {
            let sats = row["value"].as_u64().ok_or_else(|| RpcError("utxo value".into()))?;
            total = total.checked_add(sats).ok_or_else(|| RpcError("utxo sum overflow".into()))?;
        }
        Ok(total)
    }

    /// Satoshis per vbyte for a confirmation target. Esplora sends a JSON number.
    pub fn fee_sat_vb(body: &str, target: &str) -> Result<u64, RpcError> {
        let value: Value = serde_json::from_str(body).map_err(|_| RpcError("fee json".into()))?;
        let number = value.get(target).and_then(Value::as_number).ok_or_else(|| RpcError("fee target".into()))?;
        let text = number.to_string();
        let (whole, frac) = text.split_once('.').unwrap_or((text.as_str(), ""));
        let mut sats: u64 = whole.parse().map_err(|_| RpcError("fee rate".into()))?;
        if frac.chars().any(|byte| byte != '0') {
            sats = sats.saturating_add(1);
        }
        if sats == 0 {
            return Err(RpcError("fee rate".into()));
        }
        Ok(sats)
    }
}

impl RpcTransport for Esplora {
    fn address_balance(&self, address: &str, timeout: Duration) -> Result<u64, RpcError> {
        require_bitcoin(address)?;
        let body = get(&format!("{}/address/{address}", self.base), timeout)?;
        Self::confirmed_sats(&body)
    }

    fn block_height(&self, timeout: Duration) -> Result<u64, RpcError> {
        let body = get(&format!("{}/blocks/tip/height", self.base), timeout)?;
        body.trim().parse().map_err(|_| RpcError("tip height".into()))
    }

    fn broadcast(&self, signed: &str, timeout: Duration) -> Result<String, RpcError> {
        let txid = post(&format!("{}/tx", self.base), signed.trim(), timeout)?;
        if txid.len() != 64 || !txid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(RpcError(format!("esplora rejected {txid}")));
        }
        Ok(txid)
    }

    fn confirmed(&self, txid: &str, timeout: Duration) -> Result<bool, RpcError> {
        let body = get(&format!("{}/tx/{txid}", self.base), timeout)?;
        let value: Value = serde_json::from_str(&body).map_err(|_| RpcError("tx json".into()))?;
        Ok(value["status"]["confirmed"].as_bool().unwrap_or(false))
    }
}

/// Bitcoin Core is usable only with a cookie file. No cookie means no dial.
pub fn core_cookie() -> Result<String, RpcError> {
    let path = std::env::var("SKYE_BITCOIN_COOKIE").unwrap_or_default();
    if path.is_empty() || !Path::new(&path).is_file() {
        return Err(RpcError(
            "no bitcoin core cookie; core is not dialed and ethereum or solana is not a substitute".into(),
        ));
    }
    Ok(path)
}

fn require_bitcoin(address: &str) -> Result<(), RpcError> {
    if address.starts_with("bc1") || address.starts_with("tb1") {
        Ok(())
    } else {
        Err(RpcError("not a bitcoin address".into()))
    }
}

fn get(url: &str, timeout: Duration) -> Result<String, RpcError> {
    curl(url, None, timeout)
}

fn post(url: &str, body: &str, timeout: Duration) -> Result<String, RpcError> {
    curl(url, Some(body), timeout)
}

fn curl(url: &str, body: Option<&str>, timeout: Duration) -> Result<String, RpcError> {
    let seconds = timeout.as_secs().clamp(1, 30).to_string();
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "--max-time", &seconds, "-A", "skye-esplora"]);
    if let Some(body) = body {
        cmd.args(["-H", "content-type: text/plain", "--data-binary", body]);
    }
    cmd.arg(url);
    let out = cmd.output().map_err(|err| RpcError(err.to_string()))?;
    if !out.status.success() {
        return Err(RpcError(String::from_utf8_lossy(&out.stderr).trim().to_string()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_and_solana_are_refused_and_the_funded_utxo_parses() {
        assert!(Esplora::network("ethereum").is_err());
        assert!(Esplora::network("solana").is_err());
        assert!(Esplora::network("sepolia").is_err());
        assert!(Esplora::network("mainnet").is_ok());
        let address = r#"{"chain_stats":{"funded_txo_sum":40118,"spent_txo_sum":0},"mempool_stats":{"funded_txo_sum":0,"spent_txo_sum":0}}"#;
        assert_eq!(Esplora::confirmed_sats(address).ok(), Some(40_118));
        let utxo = r#"[{"txid":"2ae2ed9c960e2483a3472afa69dd62b2c2d2356301e2cc58c65c931a26486a15","vout":82,"value":40118}]"#;
        assert_eq!(Esplora::utxo_sats(utxo).ok(), Some(40_118));
        assert_eq!(Esplora::fee_sat_vb(r#"{"6":1.2}"#, "6").ok(), Some(2));
    }
}
