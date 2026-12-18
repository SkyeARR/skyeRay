//! Ethereum Sepolia reference adapter. Chain id is 11155111.
//! This module does not dial. Mainnet dials through the JSON-RPC adapter.
//!
//! This module does not open a socket. The live write path is
//! `adapter_jsonrpc::guarded_broadcast`, which accepts mainnet and the recorded
//! test networks and refuses an unknown chain. A non-empty Sepolia payload still
//! returns [`SepoliaError::Closed`] here because the domain has no transport.

/// Sepolia chain id. Not mainnet.
pub const SEPOLIA_CHAIN_ID: u64 = 11_155_111;
/// Confirmations treated as Ethereum finality on the first cycle.
pub const ETHEREUM_FINALITY_CONFIRMATIONS: u64 = 12;
/// Confirmations treated as Bitcoin finality on the first cycle.
pub const BITCOIN_FINALITY_CONFIRMATIONS: u64 = 6;
/// Solana commitment treated as finality on the first cycle.
pub const SOLANA_FINALITY: &str = "finalized";

/// The three chain identities of the first cycle. Mainnet cannot be constructed here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestnetCycleRecord {
    /// Sepolia.
    pub ethereum: crate::plan_runner::ChainRef,
    /// Signet.
    pub bitcoin: crate::plan_runner::ChainRef,
    /// Devnet.
    pub solana: crate::plan_runner::ChainRef,
}

/// First-cycle identities. These stay the recorded testnet spends.
pub fn first_cycle() -> Result<TestnetCycleRecord, crate::plan_runner::RunError> {
    Ok(TestnetCycleRecord {
        ethereum: crate::plan_runner::ChainRef::parse("ethereum", "11155111")?,
        bitcoin: crate::plan_runner::ChainRef::parse("bitcoin", "signet")?,
        solana: crate::plan_runner::ChainRef::parse("solana", "devnet")?,
    })
}

/// Why Sepolia submit did not leave the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SepoliaError {
    /// Chain id was mainnet, unset, or not Sepolia.
    Chain,
    /// Empty payload.
    Empty,
    /// This module has no socket. The adapter is the write path.
    Closed,
}

/// Sepolia submit shape. Always [`SepoliaError::Closed`] for a non-empty
/// Sepolia payload: this module has no socket. Any other chain id, including
/// mainnet, is [`SepoliaError::Chain`] because this function is the Sepolia
/// reference, not the mainnet dial.
pub fn submit(chain_id: u64, raw: &[u8]) -> Result<(), SepoliaError> {
    if chain_id == 1 || chain_id == 0 || chain_id != SEPOLIA_CHAIN_ID {
        return Err(SepoliaError::Chain);
    }
    if raw.is_empty() {
        return Err(SepoliaError::Empty);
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
        assert!(plan.contains("signet"));
        assert!(plan.contains("devnet"));
        assert!(plan.contains("12 confirmations"));
        assert!(plan.contains("6 confirmations"));
        assert!(plan.contains("finalized"));
        assert!(plan.contains("no mainnet"));
        assert!(!plan.contains("chain_id: 1"));
        assert!(!plan.contains("5eykt4Us"));
        assert!(!has_hex_address(plan));
        let cycle = first_cycle().expect("cycle");
        assert!(matches!(cycle.ethereum, crate::plan_runner::ChainRef::Evm { chain_id: SEPOLIA_CHAIN_ID, .. }));
        assert!(crate::plan_runner::ChainRef::parse("ethereum", "1").is_ok());
        assert!(crate::plan_runner::ChainRef::parse("bitcoin", "mainnet").is_ok());
        assert!(crate::plan_runner::ChainRef::parse("solana", "mainnet-beta").is_ok());
        assert_eq!(ETHEREUM_FINALITY_CONFIRMATIONS, 12);
        assert_eq!(BITCOIN_FINALITY_CONFIRMATIONS, 6);
        assert_eq!(SOLANA_FINALITY, "finalized");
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

    #[test]
    fn three_chain_dry_run_builds_unsigned_and_does_not_broadcast() {
        let cycle = first_cycle().expect("cycle");
        let now = 1_700_000_000u64;
        let specs = [
            ("ethereum", cycle.ethereum.clone()),
            ("bitcoin", cycle.bitcoin.clone()),
            ("solana", cycle.solana.clone()),
        ];
        for (index, (venue, chain)) in specs.into_iter().enumerate() {
            let plan = crate::plan_runner::Plan {
                venue: venue.into(),
                chain,
                asset_pair: "TEST".into(),
                side: crate::plan_runner::Side::Buy,
                size: 1,
                limit_price: 1,
                expiry_unix: 1_900_000_000,
                idempotency_key: format!("dry-{index}"),
                plan_hash_version: crate::plan_runner::PLAN_HASH_VERSION,
            };
            let unsigned = crate::lifecycle::build_unsigned(&plan, now).expect(venue);
            assert_eq!(unsigned.preimage, plan.canonical_bytes());
        }
        assert!(crate::plan_runner::ChainRef::parse("solana", "0").is_err());
        assert!(crate::plan_runner::ChainRef::parse("ethereum", "1").is_ok());
        assert!(crate::plan_runner::ChainRef::parse("ethereum", "5").is_err());
        let bitcoin = crate::plan_runner::ChainRef::parse("bitcoin", "signet").expect("signet");
        let (digest, kind) = crate::lifecycle::signing_digest(&bitcoin, b"sighash-preimage");
        assert_eq!(kind, crate::lifecycle::SigningDigestKind::DoubleSha256);
        assert_ne!(crate::lifecycle::bitcoin_txid(b"signed-raw-tx"), digest);
        assert_eq!(crate::lifecycle::broadcast_now(true), Err(crate::lifecycle::LifecycleError::LiveClosed));
        assert_eq!(crate::lifecycle::broadcast_now(false), Err(crate::lifecycle::LifecycleError::LiveClosed));
    }
}
