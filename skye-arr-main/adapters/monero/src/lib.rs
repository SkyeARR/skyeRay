//! Monero plug-in. CLSAG is linked. A spend is built only after admission.
//!
//! Ring signatures are CLSAG (Goodall / Noether), consensus since the
//! October 2020 hard fork, with ring size 16. This crate binds
//! `monero-clsag` 0.1.0 (monero-oxide). `Clsag::read` is called so the
//! codec is actually linked. `Clsag::sign` is not called: a signature
//! needs decoys, Pedersen commitments, and a key image, and this desk
//! does not assemble a ring.
//!
//! Wallets use the `monero` 0.22 address codec. A standard address is
//! the network byte, the 32-byte spend public key, the 32-byte view
//! public key, and a 4-byte Keccak checksum, then Monero base58.
//! The view secret is `sc_reduce32(Keccak-256(spend secret))`, which is
//! the ordinary deterministic wallet. Keys are not written by the
//! library. The desk command prints them once. [`spend`] returns
//! [`SpendError::Refused`] until a non-zero venue price, a non-zero
//! chain balance, and a spend amount inside that balance are admitted.
//! The returned plan does not broadcast.
//!
//! `ChainRef::parse("monero")` stays an error so `run_plan_limited`
//! cannot dispatch a spend.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use curve25519_dalek::scalar::Scalar;
use monero::{Address, KeyPair, Network, PrivateKey, PublicKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::{Digest, Keccak256};
use zeroize::Zeroize;

/// Crate version.
pub const VERSION: &str = "0.1.0";
/// Registry name.
pub const CHAIN: &str = "monero";
/// Consensus ring size since the CLSAG hard fork. The codec is asked for this many decoys.
pub const RING_SIZE: usize = 16;

/// Why a spend did not start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpendError {
    /// Price, balance, or amount was not admitted. The desk still does not spend.
    Refused,
}

/// Venue price and chain balance the desk has already admitted.
///
/// Atomic units are piconero. `venue_price_sats` is satoshis per 1 XMR.
/// A zero field is not an admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpendAdmission {
    /// Satoshis per 1 XMR. Zero is not a venue price.
    pub venue_price_sats: u64,
    /// Confirmed balance in piconero. Zero is not a chain balance.
    pub chain_balance_atomic: u64,
    /// Piconero this spend would move. Must be non-zero and within the balance.
    pub spend_atomic: u64,
}

/// A wired spend. `broadcast` stays false: this process does not relay a ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpendPlan {
    /// Admitted satoshis per 1 XMR.
    pub venue_price_sats: u64,
    /// Piconero the plan would move.
    pub spend_atomic: u64,
    /// Always false. No input ring is scanned and nothing is relayed.
    pub broadcast: bool,
}

/// Build a spend when the venue price and the chain balance are admitted.
///
/// Unadmitted zeros and an amount above the balance stay [`SpendError::Refused`].
/// The CLSAG reader is required to be linked. This does not call `Clsag::sign`
/// and does not relay.
pub fn spend(admission: &SpendAdmission) -> Result<SpendPlan, SpendError> {
    if admission.venue_price_sats == 0
        || admission.chain_balance_atomic == 0
        || admission.spend_atomic == 0
        || admission.spend_atomic > admission.chain_balance_atomic
        || !clsag_codec_is_bound()
    {
        return Err(SpendError::Refused);
    }
    Ok(SpendPlan {
        venue_price_sats: admission.venue_price_sats,
        spend_atomic: admission.spend_atomic,
        broadcast: false,
    })
}

/// True when the CLSAG reader rejects a short buffer at the consensus ring size.
///
/// This calls [`monero_clsag::Clsag::read`]. It does not sign.
pub fn clsag_codec_is_bound() -> bool {
    monero_clsag::Clsag::read(RING_SIZE, &mut &[][..]).is_err()
}

/// Coarse shape of a standard or subaddress. Not a base58 checksum.
///
/// Mainnet standard addresses start with `4` and are 95 characters.
/// Subaddresses start with `8`. Integrated addresses are 106 characters
/// and also start with `4`. Testnet and stagenet use other prefixes and
/// return false here on purpose. [`generate_standard`] checks the checksum
/// through the `monero` crate.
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

/// A generated standard wallet. Secrets are hex. Drop zeroes them.
pub struct Wallet {
    /// `mainnet`, `stagenet`, or `testnet`.
    pub network: &'static str,
    /// Standard address. Checksummed by the `monero` crate.
    pub address: String,
    /// Spend secret, 64 hex characters.
    pub spend_hex: String,
    /// View secret, 64 hex characters. Keccak of the spend secret, then reduced.
    pub view_hex: String,
}

impl Drop for Wallet {
    fn drop(&mut self) {
        self.spend_hex.zeroize();
        self.view_hex.zeroize();
    }
}

/// Why a wallet was not built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalletError {
    /// The scalar reduce did not yield a key the address codec accepts.
    Scalar,
}

/// Fresh mainnet standard wallet.
pub fn generate_mainnet() -> Result<Wallet, WalletError> {
    generate_standard(Network::Mainnet)
}

/// Fresh mainnet, stagenet, or testnet standard wallet.
pub fn generate_standard(network: Network) -> Result<Wallet, WalletError> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let wallet = wallet_from_seed(network, &seed);
    seed.zeroize();
    wallet
}

/// Deterministic standard wallet. `seed` is reduced with `sc_reduce32`, not rejected.
pub fn wallet_from_seed(network: Network, seed: &[u8; 32]) -> Result<Wallet, WalletError> {
    let spend = reduce32(*seed);
    let mut view_preimage = [0u8; 32];
    view_preimage.copy_from_slice(spend.as_bytes());
    let digest = Keccak256::digest(view_preimage);
    view_preimage.zeroize();
    let mut view_bytes = [0u8; 32];
    view_bytes.copy_from_slice(&digest);
    let view = reduce32(view_bytes);
    view_bytes.zeroize();
    let public_spend = PublicKey::from_private_key(&spend);
    let public_view = PublicKey::from_private_key(&view);
    let address = Address::standard(network, public_spend, public_view);
    let spend_hex = hex_bytes(spend.as_bytes());
    let view_hex = hex_bytes(view.as_bytes());
    let pair = KeyPair { view, spend };
    let from_pair = Address::from_keypair(network, &pair);
    if from_pair.to_string() != address.to_string() {
        return Err(WalletError::Scalar);
    }
    Ok(Wallet {
        network: network_name(network),
        address: address.to_string(),
        spend_hex,
        view_hex,
    })
}

fn reduce32(bytes: [u8; 32]) -> PrivateKey {
    PrivateKey::from_scalar(Scalar::from_bytes_mod_order(bytes))
}

fn network_name(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Stagenet => "stagenet",
        Network::Testnet => "testnet",
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn spend_is_refused_without_admission_and_clsag_reader_is_linked() {
        let bare = SpendAdmission {
            venue_price_sats: 0,
            chain_balance_atomic: 0,
            spend_atomic: 0,
        };
        assert_eq!(spend(&bare), Err(SpendError::Refused));
        let price_only = SpendAdmission {
            venue_price_sats: 8_000,
            chain_balance_atomic: 0,
            spend_atomic: 1,
        };
        assert_eq!(spend(&price_only), Err(SpendError::Refused));
        let balance_only = SpendAdmission {
            venue_price_sats: 0,
            chain_balance_atomic: 2,
            spend_atomic: 1,
        };
        assert_eq!(spend(&balance_only), Err(SpendError::Refused));
        let over = SpendAdmission {
            venue_price_sats: 8_000,
            chain_balance_atomic: 1,
            spend_atomic: 2,
        };
        assert_eq!(spend(&over), Err(SpendError::Refused));
        assert_eq!(CHAIN, "monero");
        assert!(clsag_codec_is_bound());
        let mainnet = format!("4{}", "2".repeat(94));
        assert!(standard_address_shape(&mainnet));
        assert!(!standard_address_shape("4"));
        assert!(!standard_address_shape(&format!("9{}", "2".repeat(94))));
    }

    #[test]
    fn admitted_price_and_balance_wire_a_spend_that_does_not_broadcast() {
        let admitted = SpendAdmission {
            venue_price_sats: 8_000,
            chain_balance_atomic: 2_000_000_000_000,
            spend_atomic: 1_000_000_000_000,
        };
        let plan = spend(&admitted).expect("admitted spend");
        assert_eq!(plan.venue_price_sats, 8_000);
        assert_eq!(plan.spend_atomic, 1_000_000_000_000);
        assert!(!plan.broadcast);
    }

    #[test]
    fn a_seed_builds_a_checksummed_mainnet_address_and_a_deterministic_view_key() {
        let seed = [0x11u8; 32];
        let wallet = wallet_from_seed(Network::Mainnet, &seed).expect("wallet");
        assert_eq!(wallet.network, "mainnet");
        assert!(standard_address_shape(&wallet.address));
        assert!(wallet.address.starts_with('4'));
        assert_eq!(wallet.address.len(), 95);
        assert_eq!(wallet.spend_hex.len(), 64);
        assert_eq!(wallet.view_hex.len(), 64);
        let parsed = Address::from_str(&wallet.address).expect("checksum");
        assert_eq!(parsed.network, Network::Mainnet);
        let again = wallet_from_seed(Network::Mainnet, &seed).expect("again");
        assert_eq!(again.address, wallet.address);
        assert_eq!(again.view_hex, wallet.view_hex);
        let stagenet = wallet_from_seed(Network::Stagenet, &seed).expect("stagenet");
        assert_ne!(stagenet.address, wallet.address);
        assert!(!standard_address_shape(&stagenet.address));
    }
}
