//! Unsigned transaction lifecycle. This module does not hold a key and does not send.
//!
//! The preimage is [`Plan::canonical_bytes`]. Solana signatures are Ed25519.
//! Bitcoin ECDSA is secp256k1 over double SHA-256, verified by `aws-lc-rs`.
//! BIP-340 Schnorr is refused: the locked `aws-lc-rs` 1.19 has no Schnorr verify.
//! Ethereum verifies secp256k1 over the Keccak-256 digest itself, not a second hash.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::plan_runner::{ChainRef, Plan, RunError};

/// How the signing digest is derived from the preimage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningDigestKind {
    /// SHA-256. Solana signs these 32 bytes.
    Sha256,
    /// Keccak-256. Ethereum transaction hash. Not SHA3-256.
    Keccak256,
    /// SHA-256 of SHA-256. Bitcoin ECDSA sighash.
    DoubleSha256,
}

/// Which Bitcoin signature this call is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BitcoinSigKind {
    /// secp256k1 ECDSA, 64-byte fixed `r || s`.
    Ecdsa,
    /// BIP-340. Refused. The locked `aws-lc-rs` has no Schnorr verify.
    Schnorr,
}

/// Bytes that are not yet a chain transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsignedTx {
    /// Chain copied from the plan.
    pub chain: ChainRef,
    /// [`Plan::canonical_bytes`].
    pub preimage: Vec<u8>,
    /// SHA-256 of `preimage`. Not the chain signing digest for every chain.
    pub pre_digest: [u8; 32],
    /// Encoder version copied from the plan.
    pub plan_hash_version: u32,
}

/// A signature that verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedTx {
    /// Digest the algorithm covered.
    pub signing_digest: [u8; 32],
    /// Which derivation produced `signing_digest`.
    pub kind: SigningDigestKind,
}

/// Stored idempotency row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyRecord {
    /// Caller key.
    pub key: String,
    /// Hex SHA-256 of the stored preimage.
    pub preimage_hash: String,
    /// Exact bytes.
    pub bytes: Vec<u8>,
}

/// Both hashes when a retry does not match.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefusalArtifact {
    /// Idempotency key.
    pub key: String,
    /// Hash already stored.
    pub stored_hash: String,
    /// Hash that was refused.
    pub rejected_hash: String,
}

/// Memory of idempotency keys. Capped.
#[derive(Clone, Debug, Default)]
pub struct Idempotency {
    entries: Vec<IdempotencyRecord>,
}

/// Maximum stored keys. A further insert is refused.
pub const IDEMPOTENCY_CAP: usize = 64;

/// Why a lifecycle step stopped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    /// Plan validation failed.
    Invalid,
    /// The plan was expired.
    Expired,
    /// Same key, different bytes.
    DifferentBytes(RefusalArtifact),
    /// The store is full.
    Cap,
    /// Signature length, key, or digest did not verify.
    Signature,
    /// The algorithm is not linked. The call does not pretend it verified.
    AlgorithmUnlinked,
    /// ADR-0010 is unsigned, the testnet cycle is not recorded, or no adapter was supplied.
    LiveClosed,
}

/// Build the unsigned preimage from the one plan encoder.
pub fn build_unsigned(plan: &Plan, now: u64) -> Result<UnsignedTx, LifecycleError> {
    plan.validate(now).map_err(map_plan)?;
    let preimage = plan.canonical_bytes();
    let pre_digest = sha256(&preimage);
    Ok(UnsignedTx {
        chain: plan.chain.clone(),
        preimage,
        pre_digest,
        plan_hash_version: plan.plan_hash_version,
    })
}

/// Chain signing digest. Distinct from [`bitcoin_txid`], which hashes signed bytes.
pub fn signing_digest(chain: &ChainRef, preimage: &[u8]) -> ([u8; 32], SigningDigestKind) {
    match chain {
        ChainRef::Evm { .. } => (keccak256(preimage), SigningDigestKind::Keccak256),
        ChainRef::Solana { .. } | ChainRef::Mock => (sha256(preimage), SigningDigestKind::Sha256),
        ChainRef::Bitcoin { .. } => (sha256(&sha256(preimage)), SigningDigestKind::DoubleSha256),
        ChainRef::UsdcBaseAptos { rail } => match rail {
            crate::plan_runner::UsdcRail::Base { .. } => {
                (keccak256(preimage), SigningDigestKind::Keccak256)
            }
            crate::plan_runner::UsdcRail::Aptos { .. } => (sha256(preimage), SigningDigestKind::Sha256),
        },
    }
}

/// Double-SHA-256 of a signed Bitcoin transaction. Not the signing digest.
pub fn bitcoin_txid(signed_raw: &[u8]) -> [u8; 32] {
    sha256(&sha256(signed_raw))
}

/// The owner directed on 2026-12-16 that a separate signature artifact is not required.
/// secp256k1 verification is linked. This is not a hybrid seal and not a live-send flag.
pub const ADR_0015_OWNER_SIGNED: bool = true;

/// Verify a chain signature. Returns the desk commitment digest.
///
/// Bitcoin ECDSA is checked with `aws-lc-rs` (`ECDSA_P256K1_SHA256_FIXED`), which
/// hashes once, so the caller passes a single SHA-256 and the check is double SHA-256.
/// Schnorr returns [`LifecycleError::AlgorithmUnlinked`]. Ethereum checks secp256k1
/// over the Keccak-256 digest bytes, with no second hash. Solana checks Ed25519
/// over the preimage itself. The returned digest is still SHA-256 of that preimage;
/// it is not a second hash inside the signature.
pub fn verify_chain_signature(
    chain: &ChainRef,
    preimage: &[u8],
    signature: &[u8],
    pubkey: &[u8],
    bitcoin: BitcoinSigKind,
) -> Result<SignedTx, LifecycleError> {
    let (digest, kind) = signing_digest(chain, preimage);
    match chain {
        ChainRef::Solana { .. } => verify_ed25519_message(preimage, signature, pubkey)?,
        ChainRef::Bitcoin { .. } => match bitcoin {
            BitcoinSigKind::Schnorr => {
                if signature.len() != 64 || pubkey.len() != 32 {
                    return Err(LifecycleError::Signature);
                }
                return Err(LifecycleError::AlgorithmUnlinked);
            }
            BitcoinSigKind::Ecdsa => {
                verify_secp256k1_sha256(&sha256(preimage), signature, pubkey)?;
            }
        },
        ChainRef::Evm { .. } => {
            let raw = match signature.len() {
                64 => signature,
                65 => &signature[..64],
                _ => return Err(LifecycleError::Signature),
            };
            verify_secp256k1_digest(&digest, raw, pubkey)?;
        }
        ChainRef::Mock => return Err(LifecycleError::Signature),
        ChainRef::UsdcBaseAptos { .. } => return Err(LifecycleError::LiveClosed),
    }
    Ok(SignedTx { signing_digest: digest, kind })
}

/// Remember `bytes` for `key`. Same bytes return the stored row. Different bytes name both hashes.
pub fn remember(store: &mut Idempotency, key: &str, bytes: &[u8]) -> Result<IdempotencyRecord, LifecycleError> {
    if key.is_empty() || bytes.is_empty() {
        return Err(LifecycleError::Invalid);
    }
    if let Some(previous) = store.entries.iter().find(|row| row.key == key) {
        if previous.bytes.as_slice() != bytes {
            return Err(LifecycleError::DifferentBytes(RefusalArtifact {
                key: key.to_owned(),
                stored_hash: previous.preimage_hash.clone(),
                rejected_hash: hex_sha256(bytes),
            }));
        }
        return Ok(previous.clone());
    }
    if store.entries.len() >= IDEMPOTENCY_CAP {
        return Err(LifecycleError::Cap);
    }
    let row = IdempotencyRecord {
        key: key.to_owned(),
        preimage_hash: hex_sha256(bytes),
        bytes: bytes.to_owned(),
    };
    store.entries.push(row.clone());
    Ok(row)
}

/// Whether a future adapter would be allowed to submit. This function does not submit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BroadcastGate {
    /// All three conditions hold. This module still has no socket.
    Open,
    /// At least one condition failed.
    Closed,
}

/// Open only when the owner flags are true and an adapter exists.
pub fn broadcast_decision(signed: bool, recorded: bool, adapter_present: bool) -> BroadcastGate {
    if signed && recorded && adapter_present {
        BroadcastGate::Open
    } else {
        BroadcastGate::Closed
    }
}

/// Both arms refuse: this module has no socket even when [`broadcast_decision`] is open.
/// The gate itself is [`broadcast_decision`].
#[allow(clippy::match_same_arms)]
pub fn broadcast_now(adapter_present: bool) -> Result<(), LifecycleError> {
    match broadcast_decision(
        domain_foundation::ADR_0010_SIGNED,
        domain_foundation::TESTNET_CYCLE_RECORDED,
        adapter_present,
    ) {
        BroadcastGate::Closed => Err(LifecycleError::LiveClosed),
        BroadcastGate::Open => Err(LifecycleError::LiveClosed),
    }
}

fn map_plan(err: RunError) -> LifecycleError {
    match err {
        RunError::Expired => LifecycleError::Expired,
        _ => LifecycleError::Invalid,
    }
}

fn verify_ed25519_message(message: &[u8], signature: &[u8], pubkey: &[u8]) -> Result<(), LifecycleError> {
    if message.is_empty() || signature.len() != 64 || pubkey.len() != 32 {
        return Err(LifecycleError::Signature);
    }
    let mut pk = [0u8; 32];
    let mut sig = [0u8; 64];
    pk.copy_from_slice(pubkey);
    sig.copy_from_slice(signature);
    let key = VerifyingKey::from_bytes(&pk).map_err(|_| LifecycleError::Signature)?;
    let signature = EdSignature::from_bytes(&sig);
    key.verify_strict(message, &signature).map_err(|_| LifecycleError::Signature)
}

fn verify_secp256k1_sha256(message: &[u8], signature: &[u8], pubkey: &[u8]) -> Result<(), LifecycleError> {
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256K1_SHA256_FIXED};
    if signature.len() != 64 || (pubkey.len() != 33 && pubkey.len() != 65) {
        return Err(LifecycleError::Signature);
    }
    let key = UnparsedPublicKey::new(&ECDSA_P256K1_SHA256_FIXED, pubkey);
    key.verify(message, signature).map_err(|_| LifecycleError::Signature)
}

fn verify_secp256k1_digest(digest: &[u8; 32], signature: &[u8], pubkey: &[u8]) -> Result<(), LifecycleError> {
    use aws_lc_rs::digest::{self, Digest};
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256K1_SHA256_FIXED};
    if signature.len() != 64 || (pubkey.len() != 33 && pubkey.len() != 65) {
        return Err(LifecycleError::Signature);
    }
    let imported = Digest::import_less_safe(digest, &digest::SHA256).map_err(|_| LifecycleError::Signature)?;
    let key = UnparsedPublicKey::new(&ECDSA_P256K1_SHA256_FIXED, pubkey);
    key.verify_digest(&imported, signature).map_err(|_| LifecycleError::Signature)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let digest = Keccak256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Ethereum account address. Keccak-256 of the 64-byte uncompressed public key
/// (no `0x04` prefix); the last 20 bytes. This is not the ADR-0015 signing digest.
/// ADR 0018 owns address derivation. `sha3::Keccak256` is the hash. No extra crate.
pub fn ethereum_address(xy: &[u8; 64]) -> [u8; 20] {
    let digest = keccak256(xy);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[12..]);
    out
}

fn hex_sha256(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Sign a digest the library must not hash again. Test-only. The key does not leave this function.
#[cfg(test)]
fn sign_secp256k1_digest(digest: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), LifecycleError> {
    use aws_lc_rs::digest::{self, Digest};
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256K1_SHA256_FIXED_SIGNING};
    let key = EcdsaKeyPair::generate(&ECDSA_P256K1_SHA256_FIXED_SIGNING).map_err(|_| LifecycleError::Signature)?;
    let imported = Digest::import_less_safe(digest, &digest::SHA256).map_err(|_| LifecycleError::Signature)?;
    let signature = key.sign_digest(&imported).map_err(|_| LifecycleError::Signature)?;
    Ok((signature.as_ref().to_vec(), key.public_key().as_ref().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan_runner::{ChainRef, Plan, Side, PLAN_HASH_VERSION};
    use ed25519_dalek::Signer;

    fn plan(chain: ChainRef) -> Plan {
        Plan {
            venue: "mock".into(),
            chain,
            asset_pair: "ETH-USD".into(),
            side: Side::Buy,
            size: 1,
            limit_price: 1,
            expiry_unix: 1_900_000_000,
            idempotency_key: "life-1".into(),
            plan_hash_version: PLAN_HASH_VERSION,
        }
    }

    #[test]
    fn preimage_is_the_plan_encoder_and_mainnet_builds_unsigned() {
        let plan = plan(ChainRef::Evm { chain_id: 11_155_111, nonce: 4 });
        let tx = build_unsigned(&plan, 1_700_000_000).expect("unsigned");
        assert_eq!(tx.preimage, plan.canonical_bytes());
        assert_eq!(tx.plan_hash_version, PLAN_HASH_VERSION);
        let (digest, kind) = signing_digest(&plan.chain, &tx.preimage);
        assert_eq!(kind, SigningDigestKind::Keccak256);
        assert_ne!(digest, tx.pre_digest);
        let mut mainnet = plan.clone();
        mainnet.chain = ChainRef::Evm { chain_id: 1, nonce: 0 };
        assert!(build_unsigned(&mainnet, 1_700_000_000).is_ok());
        let mut expired = plan.clone();
        expired.expiry_unix = 10;
        assert_eq!(build_unsigned(&expired, 1_700_000_000), Err(LifecycleError::Expired));
    }

    #[test]
    fn same_bytes_retry_and_different_bytes_name_both_hashes() {
        let mut store = Idempotency::default();
        let row = remember(&mut store, "life-1", b"same").expect("store");
        let again = remember(&mut store, "life-1", b"same").expect("retry");
        assert_eq!(row, again);
        match remember(&mut store, "life-1", b"other") {
            Err(LifecycleError::DifferentBytes(artifact)) => {
                assert_eq!(artifact.stored_hash, row.preimage_hash);
                assert_ne!(artifact.rejected_hash, artifact.stored_hash);
            }
            other => panic!("expected both hashes, got {other:?}"),
        }
    }

    #[test]
    fn solana_and_bitcoin_reject_tamper_wrong_key_and_wrong_digest() {
        let seed = [7u8; 32];
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let digest = [9u8; 32];
        let signature = signing.sign(&digest);
        let chain = ChainRef::Solana {
            genesis_hash_prefix: crate::plan_runner::SOLANA_DEVNET_GENESIS_PREFIX,
            recent_blockhash: "x".repeat(32),
        };
        let pubkey = signing.verifying_key().to_bytes();
        assert!(verify_ed25519_message(&digest, &signature.to_bytes(), &pubkey).is_ok());
        let mut bad = signature.to_bytes();
        bad[0] ^= 1;
        assert!(verify_ed25519_message(&digest, &bad, &pubkey).is_err());
        assert!(verify_ed25519_message(&digest, &signature.to_bytes(), &[8u8; 32]).is_err());
        let mut other = digest;
        other[0] ^= 1;
        assert!(verify_ed25519_message(&other, &signature.to_bytes(), &pubkey).is_err());

        let bitcoin = ChainRef::Bitcoin { network: crate::plan_runner::BitcoinNet::Signet };
        let message = b"sighash-preimage";
        assert_eq!(
            verify_chain_signature(&bitcoin, message, &[7u8; 64], &[2u8; 32], BitcoinSigKind::Schnorr),
            Err(LifecycleError::AlgorithmUnlinked)
        );
        let (sig, pk) = sign_secp256k1_digest(&sha256(&sha256(message))).expect("sign");
        let (other_sig, other_pk) = sign_secp256k1_digest(&sha256(&sha256(message))).expect("other");
        let verified = verify_chain_signature(&bitcoin, message, &sig, &pk, BitcoinSigKind::Ecdsa).expect("ecdsa");
        assert_eq!(verified.kind, SigningDigestKind::DoubleSha256);
        assert_eq!(verified.signing_digest, sha256(&sha256(message)));
        let mut flipped = sig.clone();
        flipped[0] ^= 1;
        assert_eq!(
            verify_chain_signature(&bitcoin, message, &flipped, &pk, BitcoinSigKind::Ecdsa),
            Err(LifecycleError::Signature)
        );
        assert_eq!(
            verify_chain_signature(&bitcoin, message, &sig, &other_pk, BitcoinSigKind::Ecdsa),
            Err(LifecycleError::Signature)
        );
        assert_eq!(
            verify_chain_signature(&bitcoin, b"other-preimage", &sig, &pk, BitcoinSigKind::Ecdsa),
            Err(LifecycleError::Signature)
        );
        let _ = other_sig;

        let evm = ChainRef::Evm { chain_id: 11_155_111, nonce: 1 };
        let (evm_digest, _) = signing_digest(&evm, message);
        let (evm_sig, evm_pk) = sign_secp256k1_digest(&evm_digest).expect("evm sign");
        let (evm_other_sig, evm_other_pk) = sign_secp256k1_digest(&evm_digest).expect("evm other");
        assert!(verify_chain_signature(&evm, message, &evm_sig, &evm_pk, BitcoinSigKind::Ecdsa).is_ok());
        let mut evm_bad = evm_sig.clone();
        evm_bad[1] ^= 1;
        assert!(verify_chain_signature(&evm, message, &evm_bad, &evm_pk, BitcoinSigKind::Ecdsa).is_err());
        assert!(verify_chain_signature(&evm, message, &evm_sig, &evm_other_pk, BitcoinSigKind::Ecdsa).is_err());
        assert!(verify_chain_signature(&evm, b"other-preimage", &evm_sig, &evm_pk, BitcoinSigKind::Ecdsa).is_err());
        let _ = (chain, evm_other_sig);
    }

    #[test]
    fn solana_signature_covers_the_message_not_a_sha256_wrapper() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let message = b"solana-wire-message-not-a-digest";
        let signature = signing.sign(message);
        let chain = ChainRef::Solana {
            genesis_hash_prefix: crate::plan_runner::SOLANA_DEVNET_GENESIS_PREFIX,
            recent_blockhash: "x".repeat(32),
        };
        let pubkey = signing.verifying_key().to_bytes();
        assert!(verify_chain_signature(&chain, message, &signature.to_bytes(), &pubkey, BitcoinSigKind::Ecdsa).is_ok());
        let over_hash = signing.sign(&sha256(message));
        assert!(verify_chain_signature(&chain, message, &over_hash.to_bytes(), &pubkey, BitcoinSigKind::Ecdsa).is_err());
    }

    #[test]
    fn secp256k1_tamper_wrong_key_and_wrong_digest_fail() {
        assert!(std::hint::black_box(ADR_0015_OWNER_SIGNED));
        let message = b"sighash-preimage";
        let chain = ChainRef::Bitcoin { network: crate::plan_runner::BitcoinNet::Signet };
        let (sig, pk) = sign_secp256k1_digest(&sha256(&sha256(message))).expect("sign");
        assert!(verify_chain_signature(&chain, message, &sig, &pk, BitcoinSigKind::Ecdsa).is_ok());
        let mut flipped = sig.clone();
        flipped[0] ^= 1;
        assert!(verify_chain_signature(&chain, message, &flipped, &pk, BitcoinSigKind::Ecdsa).is_err());
        let (_other, other_pk) = sign_secp256k1_digest(&[3u8; 32]).expect("other");
        assert!(verify_chain_signature(&chain, message, &sig, &other_pk, BitcoinSigKind::Ecdsa).is_err());
        assert!(verify_chain_signature(&chain, b"not-the-same", &sig, &pk, BitcoinSigKind::Ecdsa).is_err());
    }

    #[test]
    fn broadcast_stays_closed_when_either_flag_is_false() {
        assert_eq!(broadcast_decision(false, true, true), BroadcastGate::Closed);
        assert_eq!(broadcast_decision(true, false, true), BroadcastGate::Closed);
        assert_eq!(broadcast_decision(true, true, false), BroadcastGate::Closed);
        assert_eq!(broadcast_decision(true, true, true), BroadcastGate::Open);
        assert_eq!(broadcast_now(true), Err(LifecycleError::LiveClosed));
    }

    #[test]
    fn known_chains_sign_and_bitcoin_txid_is_not_the_digest() {
        assert!(ChainRef::parse("solana", "0").is_err());
        assert!(ChainRef::parse("ethereum", "1").is_ok());
        assert!(ChainRef::parse("bitcoin", "mainnet").is_ok());
        let bitcoin = ChainRef::parse("bitcoin", "signet").expect("signet");
        let (digest, kind) = signing_digest(&bitcoin, b"sighash-preimage");
        assert_eq!(kind, SigningDigestKind::DoubleSha256);
        assert_ne!(bitcoin_txid(b"signed-raw-tx"), digest);
        let evm = ChainRef::parse("ethereum", "11155111").expect("sepolia");
        let (evm_digest, evm_kind) = signing_digest(&evm, b"sighash-preimage");
        assert_eq!(evm_kind, SigningDigestKind::Keccak256);
        assert_ne!(evm_digest, sha256(b"sighash-preimage"));
        let solana = ChainRef::parse("solana", "devnet").expect("devnet");
        let (sol_digest, sol_kind) = signing_digest(&solana, b"sighash-preimage");
        assert_eq!(sol_kind, SigningDigestKind::Sha256);
        assert_eq!(sol_digest.len(), 32);
    }

    #[test]
    fn keccak256_empty_and_generator_address_match_the_ethereum_vectors() {
        assert_eq!(
            keccak256(b"").as_slice(),
            hex_bytes("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470").as_slice()
        );
        let xy = hex_bytes(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        );
        let mut key = [0u8; 64];
        key.copy_from_slice(&xy);
        assert_eq!(
            ethereum_address(&key).as_slice(),
            hex_bytes("7e5f4552091a69125d5dfcb7b8c2659029395bdf").as_slice()
        );
        assert_ne!(keccak256(&key), sha256(&key));
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let mut index = 0;
        while index + 1 < bytes.len() {
            let hi = hex_nibble(bytes[index]);
            let lo = hex_nibble(bytes[index + 1]);
            out.push((hi << 4) | lo);
            index += 2;
        }
        out
    }

    fn hex_nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => 0,
        }
    }
}
