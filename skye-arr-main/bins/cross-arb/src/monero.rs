//! Monero address and one-time output builder. Mainnet is network byte `0x12`.

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use sha3::{Digest, Keccak256};

use crate::ArbError;

const MAINNET: u8 = 0x12;
const STAGENET: u8 = 0x18;
const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Standard stagenet address. The view key is Keccak of the spend scalar.
pub fn stagenet_address(seed: &[u8; 32]) -> Result<String, ArbError> {
    let spend = Scalar::from_bytes_mod_order(*seed);
    let view = Scalar::from_bytes_mod_order(keccak(&spend.to_bytes()));
    keyed_address(STAGENET, &spend, &view)
}

/// Mainnet address from the spend and view scalars.
pub fn mainnet_address(spend: &[u8; 32], view: &[u8; 32]) -> Result<String, ArbError> {
    keyed_address(MAINNET, &Scalar::from_bytes_mod_order(*spend), &Scalar::from_bytes_mod_order(*view))
}

/// Public keys for a spend scalar and a view scalar.
pub fn public_keys(spend: &[u8; 32], view: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let spend = &Scalar::from_bytes_mod_order(*spend) * ED25519_BASEPOINT_TABLE;
    let view = &Scalar::from_bytes_mod_order(*view) * ED25519_BASEPOINT_TABLE;
    (spend.compress().to_bytes(), view.compress().to_bytes())
}

/// Transaction public key and the one-time output key for output index 0.
pub fn one_time_output(view_pub: &[u8; 32], spend_pub: &[u8; 32], tx_secret: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), ArbError> {
    let secret = Scalar::from_bytes_mod_order(*tx_secret);
    let tx_pub = (&secret * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let view = CompressedEdwardsY(*view_pub).decompress().ok_or(ArbError("view point"))?;
    let spend = CompressedEdwardsY(*spend_pub).decompress().ok_or(ArbError("spend point"))?;
    let shared = (secret * view).compress().to_bytes();
    let mut material = Vec::with_capacity(33);
    material.extend(shared);
    material.push(0);
    let hs = Scalar::from_bytes_mod_order(keccak(&material));
    let once = &hs * ED25519_BASEPOINT_TABLE + spend;
    Ok((tx_pub, once.compress().to_bytes()))
}

fn keyed_address(network: u8, spend: &Scalar, view: &Scalar) -> Result<String, ArbError> {
    if network != MAINNET && network != STAGENET {
        return Err(ArbError("monero network"));
    }
    let spend_pub = (spend * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let view_pub = (view * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let mut payload = Vec::with_capacity(69);
    payload.push(network);
    payload.extend(spend_pub);
    payload.extend(view_pub);
    let checksum = keccak(&payload);
    payload.extend(&checksum[..4]);
    Ok(encode(&payload))
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(&Keccak256::digest(bytes));
    out
}

fn encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index + 8 <= data.len() {
        out.push_str(&encode_block(&data[index..index + 8]));
        index += 8;
    }
    if index < data.len() {
        out.push_str(&encode_block(&data[index..]));
    }
    out
}

fn encode_block(block: &[u8]) -> String {
    let mut num = 0_u128;
    for byte in block {
        num = num * 256 + u128::from(*byte);
    }
    let len = block_len(block.len());
    let mut chars = vec![b'1'; len];
    for slot in (0..len).rev() {
        let digit = usize::try_from(num % 58).unwrap_or(0);
        chars[slot] = ALPHABET[digit];
        num /= 58;
    }
    String::from_utf8(chars).unwrap_or_default()
}

fn block_len(size: usize) -> usize {
    const LENS: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    LENS[size.min(8)]
}

#[cfg(test)]
mod tests {
    use super::{encode_block, stagenet_address};

    #[test]
    fn base58_block_and_stagenet_checksum() -> Result<(), String> {
        if encode_block(&[0xff]) != "5Q" || encode_block(&[0x00]) != "11" {
            return Err("block".into());
        }
        let mut seed = [0_u8; 32];
        seed[31] = 7;
        let address = stagenet_address(&seed).map_err(|err| err.0.to_string())?;
        if address.len() != 95 || !address.starts_with('5') {
            return Err(address);
        }
        let raw = decode(&address)?;
        if raw.len() != 69 || raw[0] != 0x18 {
            return Err(format!("payload {}", raw.len()));
        }
        let checksum = super::keccak(&raw[..65]);
        if checksum[..4] != raw[65..] {
            return Err("checksum".into());
        }
        let zero = super::Scalar::from_bytes_mod_order([1_u8; 32]);
        if super::keyed_address(0, &zero, &zero).is_ok() {
            return Err("unknown network was encoded".into());
        }
        let spend = [9_u8; 32];
        let view = [3_u8; 32];
        let mainnet = super::mainnet_address(&spend, &view).map_err(|err| err.0.to_string())?;
        if mainnet.len() != 95 || !mainnet.starts_with('4') {
            return Err(mainnet);
        }
        let (spend_pub, view_pub) = super::public_keys(&spend, &view);
        let (_tx, once) = super::one_time_output(&view_pub, &spend_pub, &[1_u8; 32]).map_err(|err| err.0.to_string())?;
        if super::CompressedEdwardsY(once).decompress().is_none() {
            return Err("one-time point".into());
        }
        if stagenet_address(&seed).map_err(|err| err.0.to_string())? != address {
            return Err("unstable".into());
        }
        Ok(())
    }

    fn decode(text: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let bytes = text.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            let rest = bytes.len() - index;
            let take = if rest >= 11 { 11 } else { rest };
            out.extend(decode_block(std::str::from_utf8(&bytes[index..index + take]).map_err(|_| "utf")?)?);
            index += take;
        }
        Ok(out)
    }

    fn decode_block(text: &str) -> Result<Vec<u8>, String> {
        let size = match text.len() {
            2 => 1,
            3 => 2,
            5 => 3,
            6 => 4,
            7 => 5,
            9 => 6,
            10 => 7,
            11 => 8,
            _ => return Err("block len".into()),
        };
        let mut num = 0_u128;
        for byte in text.bytes() {
            let digit = super::ALPHABET.iter().position(|item| *item == byte).ok_or("digit")?;
            num = num * 58 + u128::try_from(digit).map_err(|_| "digit")?;
        }
        let mut block = vec![0_u8; size];
        for slot in (0..size).rev() {
            block[slot] = u8::try_from(num % 256).map_err(|_| "byte")?;
            num /= 256;
        }
        if num != 0 {
            return Err("overflow".into());
        }
        Ok(block)
    }
}
