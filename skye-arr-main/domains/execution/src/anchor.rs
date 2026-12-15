//! Hash-linked records. Canonical form is sorted `key=value` lines, not a new JSON stack.
//!
//! An offline verifier re-derives each hash from `prev` and the body. This
//! module does not talk to Rekor. The inclusion-proof field is present and
//! empty until the owner accepts ADR-0011.

use sha2::{Digest, Sha256};

/// One link. `hash` is SHA-256 of `prev` concatenated with the canonical body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Link {
    /// Role sequence number. It must increase by one.
    pub sequence: u64,
    /// Epoch bound to the key that will sign the tree head. This module does not hold that key.
    pub epoch: u64,
    /// Role name.
    pub role: String,
    /// Canonical body.
    pub body: String,
    /// Previous link hash, or 32 zero bytes for the first link.
    pub prev: [u8; 32],
    /// This link's hash.
    pub hash: [u8; 32],
    /// Rekor inclusion proof. Empty while ADR-0011 is proposed.
    pub inclusion_proof: Vec<u8>,
}

/// Append-only chain.
#[derive(Clone, Debug, Default)]
pub struct Chain {
    /// Links in order.
    pub links: Vec<Link>,
}

/// Why verification failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorError {
    /// Body or role was empty, or the sequence did not advance.
    Invalid,
    /// A stored hash does not match the recomputed hash.
    Hash,
    /// An inclusion proof was non-empty. This build cannot check Rekor.
    Proof,
}

/// Canonical body: sorted `key=value` lines joined by `\n`.
pub fn canonicalize(pairs: &[(&str, &str)]) -> Result<String, AnchorError> {
    if pairs.is_empty() {
        return Err(AnchorError::Invalid);
    }
    let mut rows: Vec<(&str, &str)> = pairs.to_vec();
    rows.sort_by(|left, right| left.0.cmp(right.0).then(left.1.cmp(right.1)));
    let mut out = String::new();
    for (index, (key, value)) in rows.iter().enumerate() {
        if key.is_empty() || key.contains('=') || key.contains('\n') || value.contains('\n') {
            return Err(AnchorError::Invalid);
        }
        if index > 0 {
            out.push('\n');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(value);
    }
    Ok(out)
}

/// Append one link. The inclusion proof must be empty.
pub fn append(chain: &mut Chain, role: &str, epoch: u64, body: String) -> Result<[u8; 32], AnchorError> {
    if role.is_empty() || body.is_empty() {
        return Err(AnchorError::Invalid);
    }
    let sequence = chain.links.len() as u64;
    let prev = chain.links.last().map(|link| link.hash).unwrap_or([0u8; 32]);
    let hash = link_hash(&prev, role, epoch, sequence, &body);
    chain.links.push(Link {
        sequence,
        epoch,
        role: role.to_owned(),
        body,
        prev,
        hash,
        inclusion_proof: Vec::new(),
    });
    Ok(hash)
}

/// Re-derive every hash. A non-empty inclusion proof fails closed.
pub fn verify(chain: &Chain) -> Result<(), AnchorError> {
    let mut prev = [0u8; 32];
    for (index, link) in chain.links.iter().enumerate() {
        if link.sequence != index as u64 || link.prev != prev || !link.inclusion_proof.is_empty() {
            return Err(if link.inclusion_proof.is_empty() { AnchorError::Hash } else { AnchorError::Proof });
        }
        let expect = link_hash(&link.prev, &link.role, link.epoch, link.sequence, &link.body);
        if expect != link.hash {
            return Err(AnchorError::Hash);
        }
        prev = link.hash;
    }
    Ok(())
}

fn link_hash(prev: &[u8; 32], role: &str, epoch: u64, sequence: u64, body: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev);
    hasher.update(role.as_bytes());
    hasher.update(epoch.to_le_bytes());
    hasher.update(sequence.to_le_bytes());
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_rederives_the_chain_and_rejects_a_tampered_body() {
        let body = canonicalize(&[("b", "2"), ("a", "1")]).expect("canon");
        assert_eq!(body, "a=1\nb=2");
        let mut chain = Chain::default();
        append(&mut chain, "custom", 1, body).expect("append");
        assert!(verify(&chain).is_ok());
        chain.links[0].body.push('x');
        assert_eq!(verify(&chain), Err(AnchorError::Hash));
    }
}
