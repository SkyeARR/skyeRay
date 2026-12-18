//! Monero plug-in. View-only identity. Spend is refused.
//!
//! A Monero spend needs a wallet-rpc (or an equivalent scanner): CLSAG ring
//! signatures, decoy selection, and key images. This crate does not link
//! those. Registering it is the adapter seam. `ChainRef::parse("monero")`
//! stays an error so `run_plan_limited` cannot dispatch a spend.
//!
//! Posture: `spend` always returns [`SpendError::Refused`]. Nothing here
//! broadcasts. Address shape is not a checksum and not a balance.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

/// Crate version.
pub const VERSION: &str = "0.1.0";
/// Registry name.
pub const CHAIN: &str = "monero";

/// Why a spend did not start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpendError {
    /// Ring signatures and wallet-rpc are not bound.
    Refused,
}

/// Always refuses. There is no success path in this crate.
pub fn spend() -> Result<(), SpendError> {
    Err(SpendError::Refused)
}

/// Coarse shape of a standard or subaddress. Not a base58 checksum.
///
/// Mainnet standard addresses start with `4` and are 95 characters.
/// Subaddresses start with `8`. Integrated addresses are 106 characters
/// and also start with `4`. Testnet and stagenet use other prefixes and
/// return false here on purpose.
pub fn standard_address_shape(address: &str) -> bool {
    let len = address.len();
    if len != 95 && len != 106 {
        return false;
    }
    let Some(first) = address.as_bytes().first() else {
        return false;
    };
    if *first != b'4' && *first != b'8' {
        return false;
    }
    address.bytes().all(|byte| {
        matches!(byte, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_is_refused_and_shape_is_not_a_checksum() {
        assert_eq!(spend(), Err(SpendError::Refused));
        assert_eq!(CHAIN, "monero");
        let mainnet = format!("4{}", "2".repeat(94));
        assert!(standard_address_shape(&mainnet));
        assert!(!standard_address_shape("4"));
        assert!(!standard_address_shape(&format!("9{}", "2".repeat(94))));
    }
}
