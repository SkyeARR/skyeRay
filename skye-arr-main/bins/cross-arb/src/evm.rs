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

/// Sepolia signer for one funded account.
pub struct EvmSigner {
    key: SigningKey,
}

/// One type-2 transaction before it is signed.
pub struct Eip1559<'a> {
    /// EIP-155 chain id. Sepolia is 11155111, Base is 8453, mainnet is 1.
    pub chain_id: u128,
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
        let fields = fields(&tx, &to_bytes);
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

/// `transfer(address,uint256)` for a stablecoin.
#[must_use]
pub fn erc20_transfer(to: &str, amount: u128) -> Vec<u8> {
    let mut out = selector("transfer(address,uint256)").to_vec();
    out.extend(word_address(to));
    out.extend(word_uint(amount));
    out
}

/// QuoterV2 `quoteExactInputSingle` calldata. The first returned word is the amount out.
#[must_use]
pub fn quote_exact_input(token_in: &str, token_out: &str, amount_in: u128, fee: u32) -> Vec<u8> {
    let mut out = selector("quoteExactInputSingle((address,address,uint256,uint24,uint160))").to_vec();
    out.extend(word_address(token_in));
    out.extend(word_address(token_out));
    out.extend(word_uint(amount_in));
    out.extend(word_uint(u128::from(fee)));
    out.extend(word_uint(0));
    out
}

/// True only when the asset that comes back clears 10% after the input and the gas.
#[must_use]
pub fn round_trip_clears(amount_in: u128, amount_back: u128, gas_wei: u128) -> bool {
    let cost = amount_in.saturating_add(gas_wei);
    amount_back.saturating_mul(100) >= cost.saturating_mul(110)
}

/// USDC (6 decimals) that repays the sats spent, plus 10%, at a BTC/USD price with 8 decimals.
#[must_use]
pub fn basis_target_usdc(paid_sats: u128, btc_usd_e8: u128) -> u128 {
    paid_sats.saturating_mul(btc_usd_e8) / 10_000_000_000 * 110 / 100
}

/// True when the quoted USDC covers that target.
#[must_use]
pub fn basis_clears(paid_sats: u128, btc_usd_e8: u128, usdc_e6: u128) -> bool {
    let target = basis_target_usdc(paid_sats, btc_usd_e8);
    target > 0 && usdc_e6 >= target
}
/// `approve(address,uint256)` for an ERC-20 allowance.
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

fn fields(tx: &Eip1559<'_>, to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(rlp_uint(tx.chain_id));
    out.extend(rlp_uint(tx.nonce));
    out.extend(rlp_uint(tx.tip));
    out.extend(rlp_uint(tx.max_fee));
    out.extend(rlp_uint(tx.gas));
    out.extend(rlp_bytes(to));
    out.extend(rlp_uint(tx.value));
    out.extend(rlp_bytes(tx.data));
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
    if !text.len().is_multiple_of(2) {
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
    use super::{basis_clears, basis_target_usdc, erc20_transfer, exact_input_single, quote_exact_input, round_trip_clears, selector, Eip1559, EvmSigner};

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

    #[test]
    fn stable_transfer_and_base_chain_id() -> Result<(), String> {
        let data = erc20_transfer("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 1_000_000);
        if data[..4] != [0xa9, 0x05, 0x9c, 0xbb] {
            return Err(format!("{:02x?}", &data[..4]));
        }
        let quote = quote_exact_input(
            "0x4200000000000000000000000000000000000006",
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            1_000_000_000_000_000,
            500,
        );
        if quote[..4] != [0xc6, 0xa5, 0x02, 0x6a] {
            return Err(format!("{:02x?}", &quote[..4]));
        }
        let mut scalar = [0_u8; 32];
        scalar[31] = 1;
        let signer = EvmSigner::from_scalar(scalar).map_err(|err| err.0.to_string())?;
        let raw = signer.sign(Eip1559 {
            chain_id: 8_453,
            nonce: 0,
            tip: 1,
            max_fee: 2,
            gas: 60_000,
            to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            value: 0,
            data: &data,
        }).map_err(|err| err.0.to_string())?;
        if raw.first() != Some(&0x02) || !raw.windows(3).any(|window| window == [0x82, 0x21, 0x05]) {
            return Err(format!("base encoding {}", raw.len()));
        }
        if round_trip_clears(1_000, 999, 0) || !round_trip_clears(1_000, 1_200, 0) {
            return Err("gate".into());
        }
        let target = basis_target_usdc(11_730, 4_666_199_961_939);
        if basis_clears(11_730, 4_666_199_961_939, target - 1) || !basis_clears(11_730, 4_666_199_961_939, target) {
            return Err(format!("basis {target}"));
        }
        Ok(())
    }
}
