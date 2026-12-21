//! Plan-to-transaction builders for Ethereum, Bitcoin, and Solana.
//!
//! This module encodes chain-native bytes. It does not hold a private key and
//! it does not dial. The caller supplies nonce, fees, UTXOs, and the recent
//! blockhash, then signs the digest through the production signer.

use alloy_primitives::keccak256;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::ecdsa::Signature as BtcSignature;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use std::str::FromStr;

/// Why a builder refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildError {
    /// A field was missing or malformed.
    Invalid(&'static str),
}

/// One spendable Bitcoin output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Utxo {
    /// Previous transaction id, big-endian hex.
    pub txid: String,
    /// Output index.
    pub vout: u32,
    /// Value in satoshis.
    pub value_sats: u64,
}

/// Inputs the builders need besides the plan preimage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxRequest {
    /// `ethereum`, `bitcoin`, or `solana`.
    pub chain: String,
    /// Desk address for that chain.
    pub from: String,
    /// Ethereum nonce. Ignored on other chains.
    pub nonce: u64,
    /// Ethereum max fee per gas, wei.
    pub max_fee: u128,
    /// Ethereum priority fee, wei.
    pub tip: u128,
    /// Ethereum gas limit.
    pub gas: u64,
    /// Solana recent blockhash, base58.
    pub blockhash: String,
    /// Bitcoin inputs. Empty refuses a Bitcoin build.
    pub utxos: Vec<Utxo>,
    /// Plan preimage recorded in the transaction.
    pub plan: Vec<u8>,
}

/// Unsigned chain transaction and the bytes the signer covers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsignedChainTx {
    /// Chain name.
    pub chain: String,
    /// Bytes the signer covers. Ethereum and Bitcoin use a 32-byte digest.
    /// Solana uses the serialized message.
    pub signing_payload: Vec<u8>,
    /// Opaque unsigned encoding used by [`assemble_signed`].
    pub unsigned: Vec<u8>,
}

/// Build an unsigned chain transaction from a plan.
pub fn build_unsigned_chain_tx(request: &TxRequest) -> Result<UnsignedChainTx, BuildError> {
    if request.plan.is_empty() || request.plan.len() > 512 {
        return Err(BuildError::Invalid("plan preimage length"));
    }
    match request.chain.as_str() {
        "ethereum" => build_ethereum(request),
        "bitcoin" => build_bitcoin(request),
        "solana" => build_solana(request),
        _ => Err(BuildError::Invalid("chain")),
    }
}

/// Attach a signature and return the submit payload bytes.
///
/// Ethereum wants 65 bytes `r || s || v`. Bitcoin wants 64-byte compact
/// `r || s` plus the compressed public key. Solana wants 64-byte Ed25519.
pub fn assemble_signed(
    unsigned: &UnsignedChainTx,
    signature: &[u8],
    public_key: &[u8],
) -> Result<Vec<u8>, BuildError> {
    match unsigned.chain.as_str() {
        "ethereum" => assemble_ethereum(unsigned, signature, public_key),
        "bitcoin" => assemble_bitcoin(unsigned, signature, public_key),
        "solana" => assemble_solana(unsigned, signature),
        _ => Err(BuildError::Invalid("chain")),
    }
}

fn build_ethereum(request: &TxRequest) -> Result<UnsignedChainTx, BuildError> {
    let to = parse_eth_address(&request.from)?;
    let data = plan_tag(&request.plan);
    let gas = if request.gas == 0 {
        100_000
    } else {
        request.gas
    };
    let max_fee = if request.max_fee == 0 {
        30_000_000_000
    } else {
        request.max_fee
    };
    let tip = if request.tip == 0 {
        1_000_000_000
    } else {
        request.tip
    };
    let fields = eth_fields(request, tip, max_fee, gas, &to, &data);
    let mut payload = vec![0x02];
    payload.extend(rlp_list(&fields));
    let digest = keccak256(&payload);
    Ok(UnsignedChainTx {
        chain: "ethereum".into(),
        signing_payload: digest.to_vec(),
        unsigned: payload,
    })
}

fn assemble_ethereum(
    unsigned: &UnsignedChainTx,
    signature: &[u8],
    public_key: &[u8],
) -> Result<Vec<u8>, BuildError> {
    let (compact, v) = ethereum_sig(unsigned, signature, public_key)?;
    let mut fields = decode_eth_unsigned(&unsigned.unsigned)?;
    fields.push(rlp_uint(u128::from(v)));
    fields.push(rlp_be(&compact[..32]));
    fields.push(rlp_be(&compact[32..]));
    let mut out = vec![0x02];
    out.extend(rlp_list(&fields));
    Ok(out)
}

fn build_bitcoin(request: &TxRequest) -> Result<UnsignedChainTx, BuildError> {
    let utxo = request
        .utxos
        .first()
        .ok_or(BuildError::Invalid("bitcoin utxo required"))?;
    let txid = Txid::from_str(&utxo.txid).map_err(|_| BuildError::Invalid("bitcoin txid"))?;
    let address = Address::from_str(&request.from)
        .map_err(|_| BuildError::Invalid("bitcoin address"))?
        .require_network(bitcoin::Network::Bitcoin)
        .map_err(|_| BuildError::Invalid("bitcoin network"))?;
    let script = address.script_pubkey();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid,
                vout: utxo.vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(utxo.value_sats.saturating_sub(500)),
            script_pubkey: script.clone(),
        }],
    };
    if utxo.value_sats <= 500 {
        return Err(BuildError::Invalid("bitcoin utxo dust"));
    }
    let mut cache = SighashCache::new(&tx);
    let sighash = cache
        .p2wpkh_signature_hash(
            0,
            &script,
            Amount::from_sat(utxo.value_sats),
            EcdsaSighashType::All,
        )
        .map_err(|_| BuildError::Invalid("bitcoin sighash"))?;
    let tx_bytes = bitcoin::consensus::serialize(&tx);
    let mut unsigned = Vec::new();
    unsigned.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
    unsigned.extend_from_slice(&tx_bytes);
    unsigned.extend_from_slice(script.as_bytes());
    unsigned.extend_from_slice(&utxo.value_sats.to_le_bytes());
    Ok(UnsignedChainTx {
        chain: "bitcoin".into(),
        signing_payload: sighash.to_byte_array().to_vec(),
        unsigned,
    })
}

fn assemble_bitcoin(
    unsigned: &UnsignedChainTx,
    signature: &[u8],
    public_key: &[u8],
) -> Result<Vec<u8>, BuildError> {
    if signature.len() != 64 || (public_key.len() != 33 && public_key.len() != 32) {
        return Err(BuildError::Invalid("bitcoin signature length"));
    }
    if unsigned.unsigned.len() < 4 + 8 {
        return Err(BuildError::Invalid("bitcoin unsigned"));
    }
    let tx_len = u32::from_le_bytes(
        unsigned.unsigned[..4]
            .try_into()
            .map_err(|_| BuildError::Invalid("bitcoin unsigned"))?,
    ) as usize;
    if unsigned.unsigned.len() < 4 + tx_len + 8 {
        return Err(BuildError::Invalid("bitcoin unsigned"));
    }
    let tx_bytes = &unsigned.unsigned[4..4 + tx_len];
    let mut tx: Transaction =
        bitcoin::consensus::deserialize(tx_bytes).map_err(|_| BuildError::Invalid("bitcoin tx"))?;
    let compressed = CompressedPublicKey::from_slice(if public_key.len() == 33 {
        public_key
    } else {
        return Err(BuildError::Invalid("bitcoin public key"));
    })
    .map_err(|_| BuildError::Invalid("bitcoin public key"))?;
    let mut der = BtcSignature::from_compact(signature)
        .map_err(|_| BuildError::Invalid("bitcoin signature"))?
        .serialize_der()
        .to_vec();
    der.push(EcdsaSighashType::All as u8);
    tx.input[0].witness = Witness::from_slice(&[der, compressed.to_bytes().to_vec()]);
    Ok(bitcoin::consensus::serialize(&tx))
}

fn build_solana(request: &TxRequest) -> Result<UnsignedChainTx, BuildError> {
    let payer = decode_b58_32(&request.from)?;
    let blockhash = decode_b58_32(&request.blockhash)?;
    let memo = decode_b58_32("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")?;
    let mut message = Vec::new();
    message.extend_from_slice(&[1, 0, 1]);
    push_compact(&mut message, 2);
    message.extend_from_slice(&payer);
    message.extend_from_slice(&memo);
    message.extend_from_slice(&blockhash);
    push_compact(&mut message, 1);
    message.push(1);
    push_compact(&mut message, 0);
    let data = plan_tag(&request.plan);
    push_compact(&mut message, data.len());
    message.extend_from_slice(&data);
    Ok(UnsignedChainTx {
        chain: "solana".into(),
        signing_payload: message.clone(),
        unsigned: message,
    })
}

fn assemble_solana(unsigned: &UnsignedChainTx, signature: &[u8]) -> Result<Vec<u8>, BuildError> {
    if signature.len() != 64 {
        return Err(BuildError::Invalid("solana signature length"));
    }
    let mut out = Vec::new();
    push_compact(&mut out, 1);
    out.extend_from_slice(signature);
    out.extend_from_slice(&unsigned.unsigned);
    Ok(out)
}

fn ethereum_sig(
    unsigned: &UnsignedChainTx,
    signature: &[u8],
    public_key: &[u8],
) -> Result<([u8; 64], u8), BuildError> {
    if signature.len() == 65 && signature[64] <= 1 && public_key.is_empty() {
        let mut compact = [0u8; 64];
        compact.copy_from_slice(&signature[..64]);
        return Ok((compact, signature[64]));
    }
    let (compact, given) = if signature.len() == 65 && signature[64] <= 1 {
        let mut compact = [0u8; 64];
        compact.copy_from_slice(&signature[..64]);
        (compact, Some(signature[64]))
    } else if signature.len() == 64 && unsigned.signing_payload.len() == 32 {
        let mut compact = [0u8; 64];
        compact.copy_from_slice(signature);
        (compact, None)
    } else {
        return Err(BuildError::Invalid("ethereum signature length"));
    };
    if public_key.is_empty() {
        let digest: [u8; 32] = unsigned
            .signing_payload
            .as_slice()
            .try_into()
            .map_err(|_| BuildError::Invalid("ethereum digest"))?;
        let sig = k256::ecdsa::Signature::from_slice(&compact)
            .map_err(|_| BuildError::Invalid("ethereum signature"))?;
        for recid in 0u8..2 {
            let recovery = k256::ecdsa::RecoveryId::from_byte(recid)
                .ok_or(BuildError::Invalid("ethereum recovery id"))?;
            if k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, recovery).is_ok() {
                return Ok((compact, recid));
            }
        }
        return Err(BuildError::Invalid("ethereum recovery id"));
    }
    let digest: [u8; 32] = unsigned
        .signing_payload
        .as_slice()
        .try_into()
        .map_err(|_| BuildError::Invalid("ethereum digest"))?;
    let sig = k256::ecdsa::Signature::from_slice(&compact)
        .map_err(|_| BuildError::Invalid("ethereum signature"))?;
    let wanted = sec1_point(public_key)?;
    let candidates = match given {
        Some(recid) => vec![recid],
        None => vec![0, 1],
    };
    for recid in candidates {
        let recovery = k256::ecdsa::RecoveryId::from_byte(recid)
            .ok_or(BuildError::Invalid("ethereum recovery id"))?;
        let Ok(key) = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, recovery)
        else {
            continue;
        };
        if key.to_encoded_point(false).as_bytes() == wanted.as_slice() {
            return Ok((compact, recid));
        }
    }
    Err(BuildError::Invalid(
        "ethereum recovery did not match the cached public key",
    ))
}

fn sec1_point(public_key: &[u8]) -> Result<Vec<u8>, BuildError> {
    let bytes = if public_key.len() == 64 {
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(public_key);
        sec1
    } else {
        public_key.to_vec()
    };
    let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes)
        .map_err(|_| BuildError::Invalid("ethereum public key"))?;
    Ok(key.to_encoded_point(false).as_bytes().to_vec())
}

/// Refuse a live send whose key does not control the desk address.
///
/// Ethereum uses the last 20 bytes of keccak256 over the uncompressed point
/// without the `04` prefix. Bitcoin uses the compressed point as p2wpkh.
/// Solana compares the 32-byte Ed25519 point with the base58 address.
pub fn controls_address(chain: &str, public_key: &[u8], address: &str) -> Result<(), BuildError> {
    match chain {
        "ethereum" => {
            let point = sec1_point(public_key)?;
            if point.len() != 65 || point.first() != Some(&0x04) {
                return Err(BuildError::Invalid("ethereum public key"));
            }
            let hash = keccak256(&point[1..]);
            let want = parse_eth_address(address)?;
            if hash[12..] != want {
                return Err(BuildError::Invalid(
                    "chain key does not control the desk address",
                ));
            }
            Ok(())
        }
        "bitcoin" => {
            if public_key.len() != 33 {
                return Err(BuildError::Invalid("bitcoin public key"));
            }
            let key = CompressedPublicKey::from_slice(public_key)
                .map_err(|_| BuildError::Invalid("bitcoin public key"))?;
            let derived = Address::p2wpkh(&key, bitcoin::Network::Bitcoin);
            if derived.to_string().eq_ignore_ascii_case(address) {
                Ok(())
            } else {
                Err(BuildError::Invalid(
                    "chain key does not control the desk address",
                ))
            }
        }
        "solana" => {
            if public_key.len() != 32 {
                return Err(BuildError::Invalid("solana public key"));
            }
            let want = decode_b58_32(address)?;
            if public_key == want {
                Ok(())
            } else {
                Err(BuildError::Invalid(
                    "chain key does not control the desk address",
                ))
            }
        }
        _ => Err(BuildError::Invalid("chain")),
    }
}

fn plan_tag(plan: &[u8]) -> Vec<u8> {
    let digest = keccak256(plan);
    digest.to_vec()
}

fn parse_eth_address(value: &str) -> Result<[u8; 20], BuildError> {
    let hex = value.strip_prefix("0x").unwrap_or(value);
    if hex.len() != 40 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BuildError::Invalid("ethereum address"));
    }
    let mut out = [0u8; 20];
    for (index, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let text =
            std::str::from_utf8(chunk).map_err(|_| BuildError::Invalid("ethereum address"))?;
        out[index] =
            u8::from_str_radix(text, 16).map_err(|_| BuildError::Invalid("ethereum address"))?;
    }
    Ok(out)
}

fn eth_fields(
    request: &TxRequest,
    tip: u128,
    max_fee: u128,
    gas: u64,
    to: &[u8; 20],
    data: &[u8],
) -> Vec<Vec<u8>> {
    vec![
        rlp_uint(1),
        rlp_uint(u128::from(request.nonce)),
        rlp_uint(tip),
        rlp_uint(max_fee),
        rlp_uint(u128::from(gas)),
        rlp_bytes(to),
        rlp_uint(0),
        rlp_bytes(data),
        rlp_list(&[]),
    ]
}

fn decode_eth_unsigned(payload: &[u8]) -> Result<Vec<Vec<u8>>, BuildError> {
    if payload.first() != Some(&0x02) {
        return Err(BuildError::Invalid("ethereum type"));
    }
    // Rebuild from the stored unsigned payload by decoding the nine fields.
    let list = rlp_decode_list(&payload[1..])?;
    if list.len() != 9 {
        return Err(BuildError::Invalid("ethereum fields"));
    }
    Ok(list)
}

fn rlp_uint(value: u128) -> Vec<u8> {
    if value == 0 {
        return vec![0x80];
    }
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(15);
    rlp_bytes(&bytes[start..])
}

fn rlp_be(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    if start == bytes.len() {
        vec![0x80]
    } else {
        rlp_bytes(&bytes[start..])
    }
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    let mut out = rlp_len(0x80, bytes.len());
    out.extend_from_slice(bytes);
    out
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    for item in items {
        payload.extend_from_slice(item);
    }
    let mut out = rlp_len(0xc0, payload.len());
    out.extend(payload);
    out
}

fn rlp_len(offset: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        vec![offset + len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
        let mut out = vec![offset + 55 + (8 - start) as u8];
        out.extend_from_slice(&bytes[start..]);
        out
    }
}

fn rlp_decode_list(input: &[u8]) -> Result<Vec<Vec<u8>>, BuildError> {
    let (payload, _) = rlp_payload(input, 0xc0)?;
    let mut items = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (item, next) = rlp_item(rest)?;
        items.push(item);
        rest = next;
    }
    Ok(items)
}

fn rlp_item(input: &[u8]) -> Result<(Vec<u8>, &[u8]), BuildError> {
    let first = *input.first().ok_or(BuildError::Invalid("rlp"))?;
    if first < 0x80 {
        return Ok((vec![first], &input[1..]));
    }
    if first < 0xc0 {
        let (payload, rest) = rlp_payload(input, 0x80)?;
        let mut encoded = rlp_bytes(payload);
        if payload.len() == 1 && payload[0] < 0x80 {
            encoded = payload.to_vec();
        }
        return Ok((encoded, rest));
    }
    let (payload, rest) = rlp_payload(input, 0xc0)?;
    let mut encoded = rlp_len(0xc0, payload.len());
    encoded.extend_from_slice(payload);
    Ok((encoded, rest))
}

fn rlp_payload(input: &[u8], offset: u8) -> Result<(&[u8], &[u8]), BuildError> {
    let first = *input.first().ok_or(BuildError::Invalid("rlp"))?;
    if first < offset {
        return Err(BuildError::Invalid("rlp"));
    }
    if first < offset + 56 {
        let len = (first - offset) as usize;
        if input.len() < 1 + len {
            return Err(BuildError::Invalid("rlp"));
        }
        return Ok((&input[1..1 + len], &input[1 + len..]));
    }
    let len_of_len = (first - offset - 55) as usize;
    if input.len() < 1 + len_of_len {
        return Err(BuildError::Invalid("rlp"));
    }
    let mut len = 0usize;
    for byte in &input[1..1 + len_of_len] {
        len = (len << 8) | usize::from(*byte);
    }
    let start = 1 + len_of_len;
    if input.len() < start + len {
        return Err(BuildError::Invalid("rlp"));
    }
    Ok((&input[start..start + len], &input[start + len..]))
}

fn push_compact(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decode_b58_32(value: &str) -> Result<[u8; 32], BuildError> {
    let bytes = decode_b58(value).ok_or(BuildError::Invalid("base58"))?;
    if bytes.len() > 32 {
        return Err(BuildError::Invalid("base58 length"));
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

fn decode_b58(value: &str) -> Option<Vec<u8>> {
    const ALPH: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = vec![0u8];
    for ch in value.bytes() {
        let digit = ALPH.iter().position(|item| *item == ch)? as u32;
        let mut carry = digit;
        for byte in bytes.iter_mut().rev() {
            let next = u32::from(*byte) * 58 + carry;
            *byte = (next & 0xff) as u8;
            carry = next >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = value.bytes().take_while(|byte| *byte == b'1').count();
    let mut out = vec![0u8; zeros];
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    out.extend_from_slice(&bytes[start..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;
    use bitcoin::{Address, CompressedPublicKey};

    fn eth_request() -> TxRequest {
        TxRequest {
            chain: "ethereum".into(),
            from: "0x21f613f5a46c992724a1b98abe05429ec2a1e229".into(),
            nonce: 7,
            max_fee: 30_000_000_000,
            tip: 1_000_000_000,
            gas: 100_000,
            blockhash: String::new(),
            utxos: Vec::new(),
            plan: b"desk-plan".to_vec(),
        }
    }

    #[test]
    fn ethereum_plan_builds_a_type2_payload() {
        let unsigned = build_unsigned_chain_tx(&eth_request()).expect("eth");
        assert_eq!(unsigned.unsigned[0], 0x02);
        assert_eq!(unsigned.signing_payload.len(), 32);
        let mut sig = [0u8; 65];
        sig[0] = 1;
        sig[32] = 1;
        let signed = assemble_signed(&unsigned, &sig, &[]).expect("signed");
        assert_eq!(signed[0], 0x02);
        assert!(signed.len() > unsigned.unsigned.len());
    }

    #[test]
    fn the_chain_key_must_control_the_address() {
        let signing = k256::ecdsa::SigningKey::from_slice(&[9u8; 32]).expect("key");
        let point = signing.verifying_key().to_encoded_point(false);
        let hash = keccak256(&point.as_bytes()[1..]);
        let mut eth = [0u8; 20];
        eth.copy_from_slice(&hash[12..]);
        let eth_text = format!("0x{}", hex_encode(&eth));
        assert!(controls_address("ethereum", point.as_bytes(), &eth_text).is_ok());
        assert!(
            controls_address(
                "ethereum",
                point.as_bytes(),
                "0x21f613f5a46c992724a1b98abe05429ec2a1e229"
            )
            .is_err()
        );
        let compressed = signing.verifying_key().to_encoded_point(true);
        let key = CompressedPublicKey::from_slice(compressed.as_bytes()).expect("compressed");
        let btc = Address::p2wpkh(&key, bitcoin::Network::Bitcoin).to_string();
        assert!(controls_address("bitcoin", compressed.as_bytes(), &btc).is_ok());
        assert!(
            controls_address(
                "bitcoin",
                compressed.as_bytes(),
                "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk"
            )
            .is_err()
        );
        assert!(controls_address("solana", &[0u8; 32], "11111111111111111111111111111111").is_ok());
        assert!(
            controls_address("solana", &[1u8; 32], "11111111111111111111111111111111").is_err()
        );
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    #[test]
    fn bitcoin_without_a_utxo_is_refused() {
        let mut request = eth_request();
        request.chain = "bitcoin".into();
        request.from = "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk".into();
        assert!(build_unsigned_chain_tx(&request).is_err());
    }

    #[test]
    fn bitcoin_plan_builds_from_one_utxo() {
        let mut request = eth_request();
        request.chain = "bitcoin".into();
        request.from = "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk".into();
        request.utxos = vec![Utxo {
            txid: "11".repeat(32),
            vout: 0,
            value_sats: 50_000,
        }];
        let unsigned = build_unsigned_chain_tx(&request).expect("btc");
        assert_eq!(unsigned.signing_payload.len(), 32);
        assert!(!unsigned.unsigned.is_empty());
    }

    #[test]
    fn solana_plan_builds_a_memo_message() {
        let mut request = eth_request();
        request.chain = "solana".into();
        request.from = "3ConHTxCtHdzyCEsUJ8Yd6zBMHxWVdXnsz8TTqQwueik".into();
        request.blockhash = "11111111111111111111111111111111".into();
        let unsigned = build_unsigned_chain_tx(&request).expect("sol");
        assert!(!unsigned.signing_payload.is_empty());
        let signed = assemble_signed(&unsigned, &[7u8; 64], &[]).expect("signed");
        assert!(signed.len() > unsigned.unsigned.len());
    }
}
