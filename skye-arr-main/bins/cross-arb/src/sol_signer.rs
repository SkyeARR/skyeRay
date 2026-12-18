//! Ed25519 signer for Solana messages. The seed never leaves this type.

use ed25519_dalek::{Signer, SigningKey};

/// Signs one legacy Solana message.
pub struct SolanaSigner {
    key: SigningKey,
}

impl SolanaSigner {
    /// Build a signer from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { key: SigningKey::from_bytes(&seed) }
    }

    /// Public key bytes.
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Signature over the exact message bytes that go on the wire.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::SolanaSigner;

    #[test]
    fn signature_verifies() -> Result<(), String> {
        let signer = SolanaSigner::from_seed([9_u8; 32]);
        let message = b"skye-arb";
        let signature = signer.sign(message);
        let key = ed25519_dalek::VerifyingKey::from_bytes(&signer.public()).map_err(|_| "key")?;
        key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
            .map_err(|_| "verify".to_string())
    }
}
