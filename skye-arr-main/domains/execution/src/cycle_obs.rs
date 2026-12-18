//! Observed testnet facts. Flags are open only while all three spend ids are present.
//!
//! This module does not open a socket and does not store a private key.

/// The observation file. Hashes are the ones the public endpoints returned.
pub const OBSERVATION: &str = include_str!("../../../docs/work/testnet-observation.toml");

/// Read one quoted field. Missing keys are `None`.
pub fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (found, value) = line.split_once('=')?;
        if found.trim() == key {
            return Some(value.trim().trim_matches('"'));
        }
    }
    None
}

fn present(value: &str) -> bool {
    !value.is_empty() && value != "none"
}

/// True only when ethereum, bitcoin, and the solana spend are all present.
pub fn three_chain_recorded(text: &str) -> bool {
    match (
        field(text, "ethereum_tx"),
        field(text, "bitcoin_tx"),
        field(text, "solana_spend_tx"),
    ) {
        (Some(ethereum), Some(bitcoin), Some(solana)) => {
            present(ethereum) && present(bitcoin) && present(solana)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_chain_spend_is_recorded_and_flags_are_open() {
        assert!(three_chain_recorded(OBSERVATION));
        const _: () = assert!(domain_foundation::ADR_0010_SIGNED);
        const _: () = assert!(domain_foundation::TESTNET_CYCLE_RECORDED);
        assert_eq!(
            field(OBSERVATION, "solana_spend_tx"),
            Some("nQMmGUHXP3VhFsoMHa1B8Yw46cdVfWbPFBpG4NyzqtT9W23RuJeu1Gnh4VKMTUgZdK71GMbBqTY84y3UxUTwuxD")
        );
        assert_eq!(
            field(OBSERVATION, "solana_address"),
            Some("yVaskyYvgd1VKHKAYdgAQbT2UvhCxw26PBy2va97GHz")
        );
        assert_eq!(field(OBSERVATION, "solana_spend_commitment"), Some("finalized"));
        assert_eq!(
            field(OBSERVATION, "ethereum_tx"),
            Some("0xd7fa13b8ae1336599b290de9ac96f45c94557ae60c99685263bf09014588bb81")
        );
        assert_eq!(
            field(OBSERVATION, "ethereum_address"),
            Some("0x86c66c80bebd1b8c425f9a2ec8e80e75dc4aa7e5")
        );
        assert_eq!(field(OBSERVATION, "ethereum_chain_id"), Some("11155111"));
        assert_eq!(field(OBSERVATION, "ethereum_status"), Some("success"));
        assert_eq!(
            field(OBSERVATION, "bitcoin_tx"),
            Some("f094e09387822ea05fcd3f78340cbc123f5cf2008e82d66d2e913726e47e6719")
        );
        assert_eq!(
            field(OBSERVATION, "bitcoin_address"),
            Some("tb1qvutt4fse2j8c765awspdt6e4sa9hzr2z5d9srx")
        );
        assert_eq!(field(OBSERVATION, "bitcoin_network"), Some("signet"));
        assert_eq!(field(OBSERVATION, "bitcoin_acceptance"), Some("confirmed"));
        assert_eq!(field(OBSERVATION, "bitcoin_block"), Some("335607"));
        assert!(!OBSERVATION.contains("mainnet-beta"));
        assert!(!OBSERVATION.contains("chain_id: 1"));
        assert!(!OBSERVATION.contains("5eykt4Us"));
        let opened = "ethereum_tx = \"eth-observed\"\nbitcoin_tx = \"btc-observed\"\nsolana_spend_tx = \"sol-observed\"\n";
        assert!(three_chain_recorded(opened));
        let missing = "ethereum_tx = \"none\"\nbitcoin_tx = \"btc-observed\"\nsolana_spend_tx = \"sol-observed\"\n";
        assert!(!three_chain_recorded(missing));
        let first = crate::plan_runner::ticket_jcs("t", "ab", "owner", 9).expect("jcs");
        let second = crate::plan_runner::ticket_jcs("t", "ab", "owner", 9).expect("jcs");
        assert_eq!(first, second);
        assert_eq!(
            first,
            br#"{"expires_at":9,"operator_id":"owner","plan_hash":"ab","ticket_id":"t"}"#
        );
        let agility = include_str!("../../../docs/work/agility-round.toml");
        assert!(agility.contains("0xec911e036090efc3fc0f6cf25d2ebf50082e32732e8d4964153951b4aca5b290"));
        assert!(agility.contains("0x863ca2fd84576bf07cff5bec0fadede3a8bd8e208251adef39c952ee662337ab"));
        assert!(agility.contains("8ece849df0300d23bee1c7b0bad2fda925c245b202b8f90e3d4a42d8559b88bc"));
        assert!(agility.contains("8de96a404f0d9e3c75f0620509da1e8a63b7145aea79de0523784cdd989bca2e"));
        assert!(agility.contains("339MfhXP29L1rqkvbDiS5bsJygaJs1dKuWUXFcujHEjaaVXkFdiYLjsTY7bnJEk4BuYSyvdCwhQUfMDTWYPt6CoQ"));
        assert!(agility.contains("finalized"));
        assert!(agility.contains("mempool"));
        assert!(!agility.contains("BEGIN PRIVATE"));
    }
}
