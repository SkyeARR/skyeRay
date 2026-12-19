//! Builds and signs the three legs. Nothing in this file is broadcast.

use std::process::Command;

use cross_arb::{blockhash_bytes, compile_message, settlement_tag, signed_transaction, AccountMeta, Eip1559, EvmSigner, Instruction, SignetSigner, SolanaSigner};

/// Vault signers. Loaded once.
pub(crate) struct Keys {
    base: EvmSigner,
    sol: SolanaSigner,
    btc: SignetSigner,
    sol_owner: [u8; 32],
}

/// Cached blockhash and the one confirmed UTXO, if the index answered.
pub(crate) struct Cache {
    hash: Option<[u8; 32]>,
    utxo: Option<Utxo>,
    age: u64,
}

struct Utxo {
    txid: [u8; 32],
    vout: u32,
    value: u64,
}

/// What this tick actually signed.
pub(crate) struct Signed {
    /// Base transaction bytes. Zero when the signer refused.
    pub(crate) base_bytes: usize,
    /// Solana transaction bytes. Zero when the blockhash was missing.
    pub(crate) sol_bytes: usize,
    /// Bitcoin transaction bytes. Zero when no confirmed UTXO was available.
    pub(crate) btc_bytes: usize,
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
        Self { hash: None, utxo: None, age: 0 }
    }

    /// Sign the three legs for this price tag. Refresh the blockhash and UTXO every 20 ticks.
    pub(crate) fn sign(&mut self, keys: &Keys, tick: u64, btc: &str, eth: &str, sol: &str, xmr: &str) -> Signed {
        if self.hash.is_none() || self.utxo.is_none() || tick.saturating_sub(self.age) >= 20 {
            if let Some(hash) = blockhash() {
                self.hash = Some(hash);
            }
            if let Some(coin) = utxo() {
                self.utxo = Some(coin);
            }
            self.age = tick;
        }
        let tag = settlement_tag(&format!("{btc}|{eth}"), &format!("{sol}|{xmr}"));
        let base_bytes = sign_base(&keys.base, &tag).map(|raw| raw.len()).unwrap_or(0);
        let sol_bytes = self.hash.and_then(|hash| sign_sol(&keys.sol, &keys.sol_owner, &hash, &tag).ok()).map(|raw| raw.len()).unwrap_or(0);
        let btc_bytes = self.utxo.as_ref().and_then(|coin| keys.btc.anchor(&coin.txid, coin.vout, coin.value, &tag).ok()).map(|raw| raw.len()).unwrap_or(0);
        Signed { base_bytes, sol_bytes, btc_bytes }
    }
}

fn sign_base(signer: &EvmSigner, tag: &[u8; 32]) -> Result<Vec<u8>, String> {
    let to = signer.address();
    let tx = Eip1559 {
        chain_id: 8453,
        nonce: 0,
        tip: 1_000_000,
        max_fee: 100_000_000,
        gas: 26_000,
        to: &to,
        value: 0,
        data: tag,
    };
    signer.sign(tx).map_err(|err| err.0.to_string())
}

fn sign_sol(signer: &SolanaSigner, owner: &[u8; 32], hash: &[u8; 32], tag: &[u8; 32]) -> Result<Vec<u8>, String> {
    let program = cross_arb::pubkey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr").map_err(|err| err.0.to_string())?;
    let ix = Instruction {
        program,
        accounts: vec![AccountMeta { pubkey: *owner, signer: true, writable: false }],
        data: tag.to_vec(),
    };
    let message = compile_message(owner, &[ix], hash).map_err(|err| err.0.to_string())?;
    Ok(signed_transaction(&signer.sign(&message), &message))
}

fn blockhash() -> Option<[u8; 32]> {
    let body = curl_post(
        "https://solana-rpc.publicnode.com",
        r#"{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"confirmed"}]}"#,
    )?;
    let marker = "\"blockhash\":\"";
    let start = body.find(marker)? + marker.len();
    let slice = body.get(start..)?;
    let end = slice.find('"')?;
    blockhash_bytes(slice.get(..end)?).ok()
}

fn utxo() -> Option<Utxo> {
    let body = curl("https://mempool.emzy.de/api/address/bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk/utxo")?;
    let txid_at = body.find("\"txid\":\"")? + 8;
    let txid_text = body.get(txid_at..)?.get(..64)?;
    let vout_at = body.find("\"vout\":")? + 7;
    let vout = leading_int(body.get(vout_at..)?)?;
    let value_at = body.find("\"value\":")? + 8;
    let value = leading_int(body.get(value_at..)?)?;
    let mut txid = [0_u8; 32];
    for (index, byte) in txid.iter_mut().enumerate() {
        *byte = u8::from_str_radix(txid_text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(Utxo { txid, vout: u32::try_from(vout).ok()?, value })
}

fn leading_int(text: &str) -> Option<u64> {
    let text = text.trim_start();
    let end = text.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(text.len());
    text.get(..end)?.parse().ok()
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
    let out = Command::new("curl").args(["-sS", "--max-time", "8", "-A", "skye/1", url]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn curl_post(url: &str, body: &str) -> Option<String> {
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "8", "-A", "skye/1", "-H", "content-type: application/json", "--data", body, url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}
