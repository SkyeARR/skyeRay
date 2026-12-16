//! Hash-linked records. The link hash is versioned and length-prefixed.
//!
//! [`verify_links`] re-derives the chain. [`verify_anchored`] also requires a
//! signed tree head. A non-empty inclusion proof fails closed. This module
//! does not talk to Rekor.

use sha2::{Digest, Sha256};

/// Roles that may appear on a link.
pub const ROLES: &[&str] = &["assess", "pattern", "reflect", "adaptive", "custom", "treasury"];

/// One link.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Link {
    /// Sequence. Must increase by one.
    pub sequence: u64,
    /// Epoch. It may increase only on a rotation link.
    pub epoch: u64,
    /// Role name.
    pub role: String,
    /// Canonical body.
    pub body: String,
    /// True only when this link is the epoch rotation.
    pub rotation: bool,
    /// Previous link hash, or 32 zero bytes for the first link.
    pub prev: [u8; 32],
    /// This link's hash.
    pub hash: [u8; 32],
    /// Inclusion proof. Must stay empty.
    pub inclusion_proof: Vec<u8>,
}

/// Append-only chain.
#[derive(Clone, Debug, Default)]
pub struct Chain {
    /// Links in order.
    pub links: Vec<Link>,
}

/// Signed tip. The inclusion proof is still empty in this build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedHead {
    /// Hash of the last link.
    pub head: [u8; 32],
    /// Hex digest the operator seal covered. Empty means the head is not signed.
    pub seal_digest_hex: String,
}

/// Why verification failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorError {
    /// Body, role, or sequence was rejected.
    Invalid,
    /// A stored hash, previous hash, or sequence does not re-derive.
    Hash,
    /// An inclusion proof was non-empty.
    Proof,
    /// The signed head does not match the last link, or the seal digest is empty.
    Head,
}

/// Canonical body: sorted `key=value` lines. Rejects CR and duplicate keys.
pub fn canonicalize(pairs: &[(&str, &str)]) -> Result<String, AnchorError> {
    if pairs.is_empty() {
        return Err(AnchorError::Invalid);
    }
    let mut rows: Vec<(&str, &str)> = pairs.to_vec();
    rows.sort_by(|left, right| left.0.cmp(right.0).then(left.1.cmp(right.1)));
    let mut previous = "";
    let mut out = String::new();
    for (index, (key, value)) in rows.iter().enumerate() {
        if key.is_empty() || !key.bytes().all(key_byte) || key.contains('=') || value.contains('\n') || value.contains('\r') {
            return Err(AnchorError::Invalid);
        }
        if *key == previous {
            return Err(AnchorError::Invalid);
        }
        previous = key;
        if index > 0 {
            out.push('\n');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(value);
    }
    Ok(out)
}

/// Append one link in the current epoch.
pub fn append(chain: &mut Chain, role: &str, body: String) -> Result<[u8; 32], AnchorError> {
    let epoch = chain.links.last().map(|link| link.epoch).unwrap_or(0);
    push(chain, role, epoch, body, false)
}

/// The only epoch change. `epoch` must be strictly greater than the previous epoch.
pub fn append_rotation(chain: &mut Chain, role: &str, epoch: u64, body: String) -> Result<[u8; 32], AnchorError> {
    let previous = chain.links.last().map(|link| link.epoch).unwrap_or(0);
    if epoch <= previous {
        return Err(AnchorError::Invalid);
    }
    push(chain, role, epoch, body, true)
}

/// Re-derive every link. Does not require a signed head.
pub fn verify_links(chain: &Chain) -> Result<(), AnchorError> {
    let mut prev = [0u8; 32];
    let mut epoch = 0u64;
    for (index, link) in chain.links.iter().enumerate() {
        if !link.inclusion_proof.is_empty() {
            return Err(AnchorError::Proof);
        }
        if link.sequence != index as u64 || link.prev != prev || !ROLES.contains(&link.role.as_str()) {
            return Err(AnchorError::Hash);
        }
        if link.rotation {
            if link.epoch <= epoch {
                return Err(AnchorError::Invalid);
            }
        } else if link.epoch != epoch {
            return Err(AnchorError::Invalid);
        }
        let expect = link_hash(&link.prev, &link.role, link.epoch, link.sequence, &link.body, link.rotation);
        if expect != link.hash {
            return Err(AnchorError::Hash);
        }
        prev = link.hash;
        epoch = link.epoch;
    }
    Ok(())
}

/// [`verify_links`] plus a signed head over the last hash.
pub fn verify_anchored(chain: &Chain, head: &SignedHead) -> Result<(), AnchorError> {
    verify_links(chain)?;
    let Some(last) = chain.links.last() else {
        return Err(AnchorError::Head);
    };
    if head.head != last.hash || head.seal_digest_hex.len() != 64 {
        return Err(AnchorError::Head);
    }
    Ok(())
}

fn push(chain: &mut Chain, role: &str, epoch: u64, body: String, rotation: bool) -> Result<[u8; 32], AnchorError> {
    if !ROLES.contains(&role) || body.is_empty() || body.contains('\r') {
        return Err(AnchorError::Invalid);
    }
    let sequence = chain.links.len() as u64;
    let prev = chain.links.last().map(|link| link.hash).unwrap_or([0u8; 32]);
    let hash = link_hash(&prev, role, epoch, sequence, &body, rotation);
    chain.links.push(Link {
        sequence,
        epoch,
        role: role.to_owned(),
        body,
        rotation,
        prev,
        hash,
        inclusion_proof: Vec::new(),
    });
    Ok(hash)
}

fn link_hash(prev: &[u8; 32], role: &str, epoch: u64, sequence: u64, body: &str, rotation: bool) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"skye-anchor/v2");
    hasher.update((role.len() as u32).to_le_bytes());
    hasher.update(role.as_bytes());
    hasher.update((body.len() as u32).to_le_bytes());
    hasher.update(body.as_bytes());
    hasher.update(prev);
    hasher.update(epoch.to_le_bytes());
    hasher.update(sequence.to_le_bytes());
    hasher.update([u8::from(rotation)]);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixes_stop_a_shifted_field_collision() {
        let left = link_hash(&[0; 32], "ab", 0, 0, "c", false);
        let right = link_hash(&[0; 32], "a", 0, 0, "bc", false);
        assert_ne!(left, right);
    }

    #[test]
    fn verifier_rejects_tamper_gap_epoch_and_proof() {
        let body = canonicalize(&[("b", "2"), ("a", "1")]).expect("canon");
        assert_eq!(body, "a=1\nb=2");
        assert!(canonicalize(&[("a\r", "1")]).is_err());
        let mut chain = Chain::default();
        append(&mut chain, "custom", body).expect("append");
        assert!(verify_links(&chain).is_ok());
        chain.links[0].body.push('x');
        assert_eq!(verify_links(&chain), Err(AnchorError::Hash));
        chain.links[0].body.pop();
        chain.links[0].hash = link_hash(&chain.links[0].prev, &chain.links[0].role, chain.links[0].epoch, chain.links[0].sequence, &chain.links[0].body, false);
        assert!(verify_links(&chain).is_ok());
        chain.links[0].sequence = 2;
        assert_eq!(verify_links(&chain), Err(AnchorError::Hash));
        chain.links[0].sequence = 0;
        chain.links[0].epoch = 3;
        chain.links[0].rotation = false;
        chain.links[0].hash = link_hash(&chain.links[0].prev, &chain.links[0].role, 3, 0, &chain.links[0].body, false);
        assert_eq!(verify_links(&chain), Err(AnchorError::Invalid));
        chain.links[0].epoch = 0;
        chain.links[0].hash = link_hash(&[0; 32], "custom", 0, 0, &chain.links[0].body, false);
        chain.links[0].inclusion_proof = vec![1];
        assert_eq!(verify_links(&chain), Err(AnchorError::Proof));
    }

    #[test]
    fn anchored_verify_requires_a_signed_head() {
        let mut chain = Chain::default();
        let hash = append(&mut chain, "treasury", "epoch=0".into()).expect("append");
        assert_eq!(verify_anchored(&chain, &SignedHead { head: hash, seal_digest_hex: String::new() }), Err(AnchorError::Head));
        assert!(verify_anchored(&chain, &SignedHead { head: hash, seal_digest_hex: "ab".repeat(32) }).is_ok());
        assert_eq!(append(&mut chain, "nope", "x".into()), Err(AnchorError::Invalid));
        assert!(append_rotation(&mut chain, "custom", 1, "rotate".into()).is_ok());
        assert!(verify_links(&chain).is_ok());
    }
}
