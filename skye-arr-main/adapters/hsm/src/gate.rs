//! Policy in front of the token. The token stays policy-agnostic.
//!
//! A chain sign is forwarded only after the configured number of distinct,
//! unexpired approver fingerprints are present and the velocity cap has room.
//! The default count is 1: one owner. Count 2 is the institutional quorum.
//! Ed25519 + ML-DSA-65 on a seal are two algorithms for that one owner, not
//! this counter. The audit row is the label, the digest, and the signature.
//! It does not contain a PIN or a private key.

use port_signer::SignerError;

/// One short-lived approver grant. `fingerprint` is a SHA-256 of a certificate, not the certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    /// Policy name, for example `desk-risk`.
    pub name: String,
    /// 32-byte certificate fingerprint.
    pub fingerprint: [u8; 32],
    /// Unix expiry. A grant at or before `now` is ignored.
    pub expires_unix: u64,
}

/// One accepted `C_Sign`. No key bytes and no PIN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRow {
    /// Key label that signed.
    pub label: String,
    /// Replica index. Zero is the module this process opened first.
    pub replica: usize,
    /// Digest presented to `CKM_ECDSA`, or the Ed25519 message.
    pub digest: Vec<u8>,
    /// Signature bytes returned to the caller.
    pub signature: Vec<u8>,
    /// Running count of accepted sign calls on this gate.
    pub counter: u64,
}

/// Middleware counter and quorum.
#[derive(Debug)]
pub(crate) struct Gate {
    grants: Vec<Grant>,
    window: Vec<u64>,
    cap: u32,
    window_secs: u64,
    audit: Vec<AuditRow>,
    counter: u64,
    required: usize,
}

impl Gate {
    /// One approver, 30 admits per 60 seconds. Call `with_required(2)` for two people.
    pub(crate) fn new() -> Self {
        Self {
            grants: Vec::new(),
            window: Vec::new(),
            cap: 30,
            window_secs: 60,
            audit: Vec::new(),
            counter: 0,
            required: 1,
        }
    }

    /// `2` is two people. Any other value is one owner.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_required(mut self, required: usize) -> Self {
        self.set_required(required);
        self
    }

    /// `2` is two people. Any other value is one owner.
    pub(crate) fn set_required(&mut self, required: usize) {
        self.required = if required == 2 { 2 } else { 1 };
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_cap(mut self, cap: u32, window_secs: u64) -> Self {
        self.cap = cap;
        self.window_secs = window_secs;
        self
    }

    /// Record one grant. The same fingerprint replaces the previous name and expiry.
    pub(crate) fn present(
        &mut self,
        name: &str,
        fingerprint: &[u8],
        expires_unix: u64,
    ) -> Result<(), SignerError> {
        if name.is_empty() || name.len() > 64 || fingerprint.len() != 32 {
            return Err(SignerError::Refused("approver grant is not a fingerprint"));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(fingerprint);
        if let Some(existing) = self
            .grants
            .iter_mut()
            .find(|grant| grant.fingerprint == bytes)
        {
            existing.name = name.to_owned();
            existing.expires_unix = expires_unix;
            return Ok(());
        }
        self.grants.push(Grant {
            name: name.to_owned(),
            fingerprint: bytes,
            expires_unix,
        });
        Ok(())
    }

    /// Quorum is `required` distinct names and the same number of fingerprints.
    ///
    /// A grant whose expiry is less than or equal to `now` does not count.
    /// The admit is counted against the velocity cap only after the quorum passes.
    pub(crate) fn admit(&mut self, now: u64) -> Result<(), SignerError> {
        let mut names = Vec::new();
        let mut prints = Vec::new();
        for grant in &self.grants {
            if grant.expires_unix <= now {
                continue;
            }
            if !names.iter().any(|name: &String| name == &grant.name) {
                names.push(grant.name.clone());
            }
            if !prints.contains(&grant.fingerprint) {
                prints.push(grant.fingerprint);
            }
        }
        if names.len() < self.required || prints.len() < self.required {
            return Err(SignerError::Refused("hsm quorum"));
        }
        let start = now.saturating_sub(self.window_secs);
        self.window.retain(|stamp| *stamp > start);
        if self.window.len() >= self.cap as usize {
            return Err(SignerError::Refused("hsm velocity cap"));
        }
        self.window.push(now);
        Ok(())
    }

    /// Append the row after a signature is accepted. The caller must not pass a private key.
    pub(crate) fn record(&mut self, label: &str, replica: usize, digest: &[u8], signature: &[u8]) {
        self.counter = self.counter.saturating_add(1);
        self.audit.push(AuditRow {
            label: label.to_owned(),
            replica,
            digest: digest.to_vec(),
            signature: signature.to_vec(),
            counter: self.counter,
        });
    }

    /// Rows in call order.
    pub(crate) fn rows(&self) -> &[AuditRow] {
        &self.audit
    }
}

impl Default for Gate {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(name: &str, byte: u8, exp: u64) -> (&str, [u8; 32], u64) {
        let mut fingerprint = [0u8; 32];
        fingerprint[0] = byte;
        (name, fingerprint, exp)
    }

    #[test]
    fn two_distinct_unexpired_grants_are_required() {
        let mut gate = Gate::new().with_required(2).with_cap(2, 60);
        let (name, print, exp) = grant("desk-risk", 1, 100);
        gate.present(name, &print, exp).expect("grant");
        assert!(gate.admit(50).is_err());
        let (name, print, exp) = grant("desk-safety", 1, 100);
        gate.present(name, &print, exp)
            .expect("same print replaces the name");
        assert!(gate.admit(50).is_err());
        let (name, print, exp) = grant("desk-risk", 1, 100);
        gate.present(name, &print, exp).expect("restore");
        let (name, print, exp) = grant("desk-safety", 4, 40);
        gate.present(name, &print, exp).expect("expired");
        assert!(gate.admit(50).is_err());
        let (name, print, exp) = grant("desk-safety", 4, 100);
        gate.present(name, &print, exp).expect("second");
        assert!(gate.admit(50).is_ok());
        assert!(gate.admit(50).is_ok());
        assert!(matches!(
            gate.admit(50),
            Err(SignerError::Refused("hsm velocity cap"))
        ));
        assert!(gate.present("desk-risk", &[1, 2, 3], 100).is_err());
        assert!(gate.rows().is_empty());
    }

    #[test]
    fn one_name_with_two_fingerprints_is_not_a_quorum() {
        let mut gate = Gate::new().with_required(2);
        let (name, print, exp) = grant("desk-risk", 1, 100);
        gate.present(name, &print, exp).expect("first");
        let (name, print, exp) = grant("desk-risk", 2, 100);
        gate.present(name, &print, exp).expect("same name");
        assert!(matches!(
            gate.admit(50),
            Err(SignerError::Refused("hsm quorum"))
        ));
    }

    #[test]
    fn one_owner_is_enough_when_the_policy_says_one() {
        let mut gate = Gate::new();
        let (name, print, exp) = grant("desk-owner", 1, 100);
        gate.present(name, &print, exp).expect("grant");
        assert!(gate.admit(50).is_ok());
    }
}
