//! Unsigned transaction lifecycle. This module does not hold a key and does not send.
//!
//! Build bytes from a [`Plan`], accept a signature produced in another process,
//! and remember idempotency keys. The same bytes may be retried. Different
//! bytes under the same key are refused. Network submit stays closed until
//! ADR-0010 is signed and the testnet cycle is recorded.

use sha2::{Digest, Sha256};

use crate::plan_runner::{Plan, RunError, Side};

/// Bytes that are not yet signed. No private key is stored beside them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsignedTx {
    /// Chain id copied from the plan. Ethereum must be Sepolia.
    pub chain_id: u64,
    /// Account nonce copied from the plan.
    pub nonce: u64,
    /// Canonical payload. The signer process covers `digest`, not this struct.
    pub bytes: Vec<u8>,
    /// SHA-256 of `bytes`.
    pub digest: [u8; 32],
}

/// Memory of idempotency key to exact bytes. Not a network pool.
#[derive(Clone, Debug, Default)]
pub struct Idempotency {
    entries: Vec<(String, Vec<u8>)>,
}

/// Why a lifecycle step stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    /// Plan failed [`Plan::validate`].
    Invalid,
    /// The same key was reused with different bytes.
    DifferentBytes,
    /// Signature length is not a detached signature over the digest.
    Signature,
    /// ADR-0010 is not signed, or the testnet cycle is not recorded.
    LiveClosed,
}

/// Build the unsigned payload. Ethereum chain id 1 is refused by [`Plan::validate`].
pub fn build_unsigned(plan: &Plan, now: u64) -> Result<UnsignedTx, LifecycleError> {
    plan.validate(now).map_err(|_| LifecycleError::Invalid)?;
    let side = match plan.side {
        Side::Buy => "buy",
        Side::Sell => "sell",
    };
    let text = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        plan.venue,
        plan.chain,
        plan.chain_id,
        plan.nonce,
        plan.asset_pair,
        side,
        plan.size,
        plan.limit_price,
        plan.expiry_unix,
        plan.idempotency_key
    );
    let bytes = text.into_bytes();
    let digest = sha256(&bytes);
    Ok(UnsignedTx {
        chain_id: plan.chain_id,
        nonce: plan.nonce,
        bytes,
        digest,
    })
}

/// Record a signature produced elsewhere. This function has no key parameter.
pub fn accept_external_signature(digest: &[u8; 32], signature: &[u8]) -> Result<[u8; 32], LifecycleError> {
    if digest == &[0; 32] || signature.len() < 64 {
        return Err(LifecycleError::Signature);
    }
    Ok(*digest)
}

/// Remember `bytes` for `key`. Same bytes succeed. Different bytes fail.
pub fn remember(store: &mut Idempotency, key: &str, bytes: &[u8]) -> Result<(), LifecycleError> {
    if key.is_empty() || bytes.is_empty() {
        return Err(LifecycleError::Invalid);
    }
    if let Some((_, previous)) = store.entries.iter().find(|(id, _)| id == key) {
        if previous.as_slice() != bytes {
            return Err(LifecycleError::DifferentBytes);
        }
        return Ok(());
    }
    store.entries.push((key.to_owned(), bytes.to_owned()));
    Ok(())
}

/// Network submit. Closed in this build: there is no socket here.
/// [`domain_foundation::ADR_0010_SIGNED`] and [`domain_foundation::TESTNET_CYCLE_RECORDED`]
/// are the gates [`crate::sepolia::submit`] checks.
pub fn broadcast_refused(chain_id: u64) -> Result<(), LifecycleError> {
    let _ = (chain_id, domain_foundation::ADR_0010_SIGNED, domain_foundation::TESTNET_CYCLE_RECORDED);
    Err(LifecycleError::LiveClosed)
}

/// Map a plan error into the lifecycle error used by [`build_unsigned`].
pub fn plan_error_is_invalid(err: RunError) -> LifecycleError {
    let _ = err;
    LifecycleError::Invalid
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan_runner::Side;

    fn plan() -> Plan {
        Plan {
            venue: "mock".into(),
            chain: "ethereum".into(),
            chain_id: 11155111,
            nonce: 4,
            asset_pair: "ETH-USD".into(),
            side: Side::Buy,
            size: 1,
            limit_price: 1,
            expiry_unix: 1_900_000_000,
            idempotency_key: "life-1".into(),
        }
    }

    #[test]
    fn same_bytes_retry_and_different_bytes_are_refused() {
        let tx = build_unsigned(&plan(), 1_700_000_000).expect("unsigned");
        assert_eq!(tx.chain_id, 11155111);
        assert_eq!(tx.nonce, 4);
        let mut store = Idempotency::default();
        assert!(remember(&mut store, "life-1", &tx.bytes).is_ok());
        assert!(remember(&mut store, "life-1", &tx.bytes).is_ok());
        let mut other = tx.bytes.clone();
        other.push(1);
        assert_eq!(remember(&mut store, "life-1", &other), Err(LifecycleError::DifferentBytes));
        assert!(accept_external_signature(&tx.digest, &[7u8; 64]).is_ok());
        assert!(accept_external_signature(&tx.digest, &[7u8; 8]).is_err());
        assert_eq!(broadcast_refused(11155111), Err(LifecycleError::LiveClosed));
    }

    #[test]
    fn mainnet_chain_id_does_not_build() {
        let mut mainnet = plan();
        mainnet.chain_id = 1;
        assert_eq!(build_unsigned(&mainnet, 1_700_000_000), Err(LifecycleError::Invalid));
    }
}
