//! Stagenet Monero rail. Mainnet network bytes are refused.

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use sha3::{Digest, Keccak256};

use crate::ArbError;

const STAGENET: u8 = 0x18;
const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Standard stagenet address derived from `seed`. Mainnet encoding is not produced.
pub fn stagenet_address(seed: &[u8; 32]) -> Result<String, ArbError> {
    monero_address(STAGENET, seed)
}

fn monero_address(network: u8, seed: &[u8; 32]) -> Result<String, ArbError> {
    if network != STAGENET {
        return Err(ArbError("mainnet monero spend is refused"));
    }
    let spend = Scalar::from_bytes_mod_order(*seed);
    let view = Scalar::from_bytes_mod_order(keccak(&spend.to_bytes()));
    let spend_pub = (&spend * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let view_pub = (&view * ED25519_BASEPOINT_TABLE).compress().to_bytes();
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
        if super::monero_address(0x12, &seed).is_ok() {
            return Err("mainnet was encoded".into());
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
