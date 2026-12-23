//! Circle USDC reads and an approval encoding. Nothing here transfers or approves on a chain.
//!
//! Addresses are the ones Circle published at
//! `https://developers.circle.com/stablecoins/usdc-contract-addresses`.
//! `eth_call` is built with `alloy_contract::Interface`. `broadcast_usdc_approval`
//! refuses, so the calldata cannot leave this process as a transaction.

use alloy_contract::Interface;
use alloy_dyn_abi::DynSolValue;
use alloy_json_abi::JsonAbi;
use alloy_primitives::{Address, U256};

use crate::SdkError;

/// Circle USDC on Ethereum mainnet. Known. Not dialed and not spent.
pub const ETHEREUM_MAINNET_USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
/// Circle USDC on Ethereum Sepolia.
pub const SEPOLIA_USDC: &str = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
/// Circle USDC on Base mainnet.
pub const BASE_MAINNET_USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
/// Circle USDC on Base Sepolia.
pub const BASE_SEPOLIA_USDC: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
/// Circle USDC fungible asset on Aptos mainnet.
pub const APTOS_MAINNET_USDC: &str = "0xbae207659db88bea0cbead6da0ed00aac12edcdda169e591cd41c94180b46f3b";
/// Circle USDC fungible asset on Aptos testnet.
pub const APTOS_TESTNET_USDC: &str = "0x69091fbab5f7d635ee7ac5098cf0c1efbe31d68fec0f2cd565e8d168daf52832";
/// Circle USDC mint on Solana mainnet. Quote only.
pub const SOLANA_MAINNET_USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
/// Circle USDC mint on Solana devnet.
pub const SOLANA_DEVNET_USDC: &str = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

/// USDC uses 6 decimals. 1000 USDC is `1_000_000_000` atomic units.
pub const USDC_DECIMALS: u8 = 6;
/// The quote this desk names. Not a transfer amount that gets sent.
pub const QUOTE_WHOLE: u64 = 1_000;
/// `QUOTE_WHOLE` in atomic units.
pub const QUOTE_ATOMIC: u128 = 1_000_000_000;
/// Sepolia chain id.
pub const SEPOLIA_CHAIN_ID: u64 = 11_155_111;

/// One read of the Sepolia USDC contract plus the 1000 USDC notional.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsdcQuote {
    /// EIP-155 id. Sepolia.
    pub chain_id: u64,
    /// Circle contract. Not taken from a caller string.
    pub contract: &'static str,
    /// Whole tokens the quote prices.
    pub whole: u64,
    /// Atomic units of `whole`.
    pub amount_atomic: u128,
    /// Token decimals.
    pub decimals: u8,
    /// JSON-RPC `eth_call` body. A read.
    pub body: String,
    /// Always false. This quote is not a transaction.
    pub broadcast: bool,
}

/// Encoded `approve` that this process will not submit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsdcApproval {
    /// Chain the calldata would target. Not a dial.
    pub chain_id: u64,
    /// Circle contract for that chain. Sepolia only in this pass.
    pub token: &'static str,
    /// Spender, EIP-55 not required. Hex, 20 bytes.
    pub spender: String,
    /// Allowance the calldata names. Not submitted.
    pub amount_atomic: u128,
    /// ABI calldata including the selector.
    pub calldata: String,
    /// Always false.
    pub broadcast: bool,
}

/// Whole USDC to atomic units. The arithmetic is [`domain_foundation::prepare_usdc`].
pub fn prepare_usdc(whole: u64) -> Result<u128, SdkError> {
    domain_foundation::prepare_usdc(whole).ok_or(SdkError::Refused("usdc whole"))
}

/// Exact `eth_call` for a 1000 USDC read on Sepolia.
///
/// The call is `balanceOf(address(0))` on Circle's Sepolia USDC. The notional
/// is [`QUOTE_ATOMIC`]. `balanceOf` does not move tokens. The zero address is
/// the desk's fixed read, not a caller-supplied account.
pub fn sepolia_usdc_quote_1000() -> Result<UsdcQuote, SdkError> {
    let data = encode("balanceOf", &[DynSolValue::Address(Address::ZERO)])?;
    let data_hex = hex_0x(&data);
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{SEPOLIA_USDC}","data":"{data_hex}"}},"latest"]}}"#
    );
    Ok(UsdcQuote {
        chain_id: SEPOLIA_CHAIN_ID,
        contract: SEPOLIA_USDC,
        whole: QUOTE_WHOLE,
        amount_atomic: QUOTE_ATOMIC,
        decimals: USDC_DECIMALS,
        body,
        broadcast: false,
    })
}

/// ABI-encode `approve(spender, amount)` for Sepolia USDC. Does not submit it.
pub fn encode_usdc_approval(spender_hex: &str, amount_atomic: u128) -> Result<UsdcApproval, SdkError> {
    if amount_atomic == 0 || amount_atomic > QUOTE_ATOMIC {
        return Err(SdkError::Refused("approval amount"));
    }
    let spender: Address = spender_hex
        .parse()
        .map_err(|_| SdkError::Refused("spender"))?;
    let data = encode(
        "approve",
        &[
            DynSolValue::Address(spender),
            DynSolValue::Uint(U256::from(amount_atomic), 256),
        ],
    )?;
    Ok(UsdcApproval {
        chain_id: SEPOLIA_CHAIN_ID,
        token: SEPOLIA_USDC,
        spender: hex_0x(spender.as_slice()),
        amount_atomic,
        calldata: hex_0x(&data),
        broadcast: false,
    })
}

/// Refuse to broadcast an approval. Monero is still the only spend-shaped path, and it refuses too.
pub fn broadcast_usdc_approval(approval: &UsdcApproval) -> Result<(), SdkError> {
    let _ = approval;
    Err(SdkError::Refused("usdc approval is not broadcast"))
}

fn encode(name: &str, args: &[DynSolValue]) -> Result<Vec<u8>, SdkError> {
    let abi = JsonAbi::parse([
        "function balanceOf(address) external view returns (uint256)",
        "function approve(address,uint256) external returns (bool)",
    ])
    .map_err(|_| SdkError::Refused("abi"))?;
    Interface::new(abi)
        .encode_input(name, args)
        .map_err(|_| SdkError::Refused("encode"))
}

fn hex_0x(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sepolia_quote_is_the_exact_eth_call_for_1000_usdc() {
        let quote = sepolia_usdc_quote_1000().expect("quote");
        assert_eq!(quote.chain_id, 11_155_111);
        assert_eq!(quote.contract, SEPOLIA_USDC);
        assert_eq!(quote.amount_atomic, 1_000_000_000);
        assert!(!quote.broadcast);
        assert_eq!(
            quote.body,
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238","data":"0x70a082310000000000000000000000000000000000000000000000000000000000000000"},"latest"]}"#
        );
        assert!(quote.body.contains("eth_call"));
        assert!(!quote.body.contains("eth_send"));
    }

    #[test]
    fn approval_encodes_and_does_not_broadcast() {
        let approval = encode_usdc_approval("0x0000000000000000000000000000000000000001", 1_000_000_000)
            .expect("approval");
        assert!(approval.calldata.starts_with("0x095ea7b3"));
        assert!(!approval.broadcast);
        assert_eq!(
            broadcast_usdc_approval(&approval),
            Err(SdkError::Refused("usdc approval is not broadcast"))
        );
        assert!(encode_usdc_approval("0x0000000000000000000000000000000000000001", 0).is_err());
        assert!(ETHEREUM_MAINNET_USDC.starts_with("0xA0b8"));
        assert_eq!(SOLANA_DEVNET_USDC.len(), 44);
    }

    #[test]
    fn prepare_usdc_is_the_foundation_function() {
        assert_eq!(prepare_usdc(1_000).expect("1000"), domain_foundation::prepare_usdc(1_000).expect("foundation"));
        assert_eq!(prepare_usdc(1_000).expect("atomic"), QUOTE_ATOMIC);
        assert!(prepare_usdc(0).is_err());
    }
}
