//! Sepolia signer for Uniswap's SwapRouter02.
//!
//! The published router is `0x3bFA4769FB09eefC5a80d6E87c3B9C650f7Ae48E`.
//! Its `pay` function wraps ETH already held by the router when `tokenIn` is
//! WETH. Otherwise it calls `transferFrom` on the token and reverts with
//! `STF`. Permit2 is not the pull path of this deployment. A native-value
//! `exactInputSingle` is the call that the bytecode accepts.

use k256::ecdsa::SigningKey;
use sha3::{Digest, Keccak256};

use crate::ArbError;

const CHAIN_ID: u128 = 11_155_111;

/// Sepolia signer for one funded account.
pub struct EvmSigner {
    key: SigningKey,
}

/// One type-2 transaction before it is signed.
pub struct Eip1559<'a> {
    /// Account nonce.
    pub nonce: u128,
    /// Priority fee, wei.
    pub tip: u128,
    /// Maximum fee, wei.
    pub max_fee: u128,
    /// Gas limit.
    pub gas: u128,
    /// Destination.
    pub to: &'a str,
    /// Wei sent with the call.
    pub value: u128,
    /// Calldata.
    pub data: &'a [u8],
}

impl EvmSigner {
    /// Load a 32-byte scalar.
    pub fn from_scalar(scalar: [u8; 32]) -> Result<Self, ArbError> {
        SigningKey::from_slice(&scalar).map(|key| Self { key }).map_err(|_| ArbError("evm scalar"))
    }

    /// Checksum-free address, `0x` plus 40 hex characters.
    #[must_use]
    pub fn address(&self) -> String {
        let point = self.key.verifying_key().to_encoded_point(false);
        let hash = Keccak256::digest(&point.as_bytes()[1..]);
        format!("0x{}", hex(&hash[12..]))
    }

    /// Sign a type-2 transaction.
    pub fn sign(&self, tx: Eip1559<'_>) -> Result<Vec<u8>, ArbError> {
        let to_bytes = hex_bytes(tx.to)?;
        let fields = fields(tx.nonce, tx.tip, tx.max_fee, tx.gas, &to_bytes, tx.value, tx.data);
        let mut payload = vec![0x02];
        payload.extend(rlp_list(&fields));
        let digest = Keccak256::digest(&payload);
        let (sig, recid) = self.key.sign_prehash_recoverable(digest.as_slice()).map_err(|_| ArbError("evm sign"))?;
        let compact = sig.to_bytes();
        let mut signed = fields;
        signed.extend(rlp_uint(u128::from(recid.to_byte())));
        signed.extend(rlp_be(&compact[..32]));
        signed.extend(rlp_be(&compact[32..]));
        let mut out = vec![0x02];
        out.extend(rlp_list(&signed));
        Ok(out)
    }
}

/// Calldata for SwapRouter02 `exactInputSingle` without a deadline word.
#[must_use]
pub fn exact_input_single(token_in: &str, token_out: &str, fee: u32, recipient: &str, amount_in: u128, min_out: u128) -> Vec<u8> {
    let selector = selector("exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))");
    let mut out = selector.to_vec();
    out.extend(word_address(token_in));
    out.extend(word_address(token_out));
    out.extend(word_uint(u128::from(fee)));
    out.extend(word_address(recipient));
    out.extend(word_uint(amount_in));
    out.extend(word_uint(min_out));
    out.extend(word_uint(0));
    out
}

/// `approve(address,uint256)` for the WETH allowance to Permit2.
#[must_use]
pub fn erc20_approve(spender: &str, amount: u128) -> Vec<u8> {
    let mut out = selector("approve(address,uint256)").to_vec();
    out.extend(word_address(spender));
    out.extend(word_uint(amount));
    out
}

/// Permit2 `approve(address,address,uint160,uint48)`.
///
/// Not used for this SwapRouter02. The deployment reverts `STF` unless the
/// router itself holds the WETH allowance or the call carries ETH.
#[must_use]
pub fn permit2_approve(token: &str, spender: &str, amount: u128, expiration: u128) -> Vec<u8> {
    let mut out = selector("approve(address,address,uint160,uint48)").to_vec();
    out.extend(word_address(token));
    out.extend(word_address(spender));
    out.extend(word_uint(amount));
    out.extend(word_uint(expiration));
    out
}

fn fields(nonce: u128, tip: u128, max_fee: u128, gas: u128, to: &[u8], value: u128, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(rlp_uint(CHAIN_ID));
    out.extend(rlp_uint(nonce));
    out.extend(rlp_uint(tip));
    out.extend(rlp_uint(max_fee));
    out.extend(rlp_uint(gas));
    out.extend(rlp_bytes(to));
    out.extend(rlp_uint(value));
    out.extend(rlp_bytes(data));
    out.extend(rlp_list(&[]));
    out
}

fn selector(signature: &str) -> [u8; 4] {
    let digest = Keccak256::digest(signature.as_bytes());
    let mut out = [0_u8; 4];
    out.copy_from_slice(&digest[..4]);
    out
}

fn word_address(text: &str) -> [u8; 32] {
    let bytes = hex_bytes(text).unwrap_or_default();
    let mut word = [0_u8; 32];
    if bytes.len() == 20 {
        word[12..].copy_from_slice(&bytes);
    }
    word
}

fn word_uint(value: u128) -> [u8; 32] {
    let mut word = [0_u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn rlp_uint(value: u128) -> Vec<u8> {
    if value == 0 {
        return vec![0x80];
    }
    rlp_be(&value.to_be_bytes())
}

fn rlp_be(bytes: &[u8]) -> Vec<u8> {
    let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|byte| *byte == 0).collect();
    if trimmed.is_empty() {
        vec![0x80]
    } else {
        rlp_bytes(&trimmed)
    }
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    let mut out = rlp_header(0x80, bytes.len());
    out.extend(bytes);
    out
}

fn rlp_list(payload: &[u8]) -> Vec<u8> {
    let mut out = rlp_header(0xc0, payload.len());
    out.extend(payload);
    out
}

fn rlp_header(offset: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        vec![offset + u8::try_from(len).unwrap_or(55)]
    } else {
        let size = len.to_be_bytes();
        let size: Vec<u8> = size.into_iter().skip_while(|byte| *byte == 0).collect();
        let mut out = vec![offset + 55 + u8::try_from(size.len()).unwrap_or(0)];
        out.extend(size);
        out
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0xf)] as char);
    }
    out
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, ArbError> {
    let text = text.trim_start_matches("0x");
    if text.len() % 2 != 0 {
        return Err(ArbError("hex"));
    }
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let pair = std::str::from_utf8(&bytes[index..index + 2]).map_err(|_| ArbError("hex"))?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| ArbError("hex"))?);
        index += 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{exact_input_single, selector};

    #[test]
    fn router_selector_is_the_published_one() -> Result<(), String> {
        let got = selector("exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))");
        if got != [0x04, 0xe4, 0x5a, 0xaf] {
            return Err(format!("{got:02x?}"));
        }
        let call = exact_input_single(
            "0xfff9976782d46cc05630d1f6ebab18b2324d6b14",
            "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238",
            500,
            "0x86c66c80bebd1b8c425f9a2ec8e80e75dc4aa7e5",
            50_000_000_000_000,
            1,
        );
        if call.len() != 4 + 32 * 7 {
            return Err(format!("{}", call.len()));
        }
        Ok(())
    }
}
