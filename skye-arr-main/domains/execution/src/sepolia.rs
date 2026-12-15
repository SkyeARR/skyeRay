//! Ethereum Sepolia reference adapter. Chain id is 11155111. Mainnet is refused.
//!
//! Submit stays closed until ADR-0010 is signed and the WO-7 testnet cycle is
//! recorded offline. This type does not open a socket.

use domain_foundation::{ADR_0010_SIGNED, TESTNET_CYCLE_RECORDED};

/// Sepolia chain id. Not mainnet.
pub const SEPOLIA_CHAIN_ID: u64 = 11_155_111;

/// Why Sepolia submit did not leave the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SepoliaError {
    /// Chain id was mainnet, unset, or not Sepolia.
    Chain,
    /// Empty payload.
    Empty,
    /// The owner has not signed ADR-0010, or WO-7 is not recorded.
    Closed,
}

/// Single-provider submit shape. Always [`SepoliaError::Closed`] in this build
/// when the chain id is Sepolia, because the gates are false.
pub fn submit(chain_id: u64, raw: &[u8]) -> Result<(), SepoliaError> {
    if chain_id == 1 || chain_id == 0 || chain_id != SEPOLIA_CHAIN_ID {
        return Err(SepoliaError::Chain);
    }
    if raw.is_empty() {
        return Err(SepoliaError::Empty);
    }
    if !ADR_0010_SIGNED || !TESTNET_CYCLE_RECORDED {
        return Err(SepoliaError::Closed);
    }
    Err(SepoliaError::Closed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sepolia_stays_closed_and_mainnet_is_a_different_error() {
        assert_eq!(submit(1, b"raw"), Err(SepoliaError::Chain));
        assert_eq!(submit(SEPOLIA_CHAIN_ID, b"raw"), Err(SepoliaError::Closed));
        let plan = include_str!("../../../docs/testnet-cycle.md");
        assert!(plan.contains("11155111"));
        assert!(plan.contains("no mainnet"));
        assert!(!plan.contains("chain_id: 1"));
        assert!(!has_hex_address(plan));
    }

    fn has_hex_address(text: &str) -> bool {
        let bytes = text.as_bytes();
        let mut index = 0;
        while index + 42 <= bytes.len() {
            if bytes[index] == b'0' && bytes[index + 1] == b'x' {
                let hex = &bytes[index + 2..index + 42];
                if hex.iter().all(|byte| byte.is_ascii_hexdigit()) {
                    return true;
                }
            }
            index += 1;
        }
        false
    }
}
