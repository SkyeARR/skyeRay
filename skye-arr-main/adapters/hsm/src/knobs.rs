//! Every HSM dial, label, pool size, and approver fingerprint is read here.
//!
//! The rest of the crate asks this module. It does not call `std::env` for
//! `SKYE_PKCS11_*` or the approver fingerprint variables.

use std::path::{Path, PathBuf};

use port_signer::SignerError;

/// What the operator set for the token. The PIN is not stored here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HsmKnobs {
    /// `SKYE_PKCS11_MODULE`, then any extra paths from `SKYE_PKCS11_MODULES`.
    pub modules: Vec<PathBuf>,
    /// Session count on one module. Clamped to 1..=16. Default 4.
    pub pool: usize,
    /// secp256k1 key label. Default `skye-desk-secp256k1`.
    pub secp_label: String,
    /// Ed25519 key label. Default `skye-desk-ed25519`.
    pub ed25519_label: String,
    /// Optional token label. `skye-desk` is the default match when this is empty.
    pub token_label: Option<String>,
}

/// Two certificate fingerprints and the unix time they both expire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApproverFingerprints {
    /// `SKYE_APPROVER_A_FP`, 32 bytes.
    pub first: [u8; 32],
    /// `SKYE_APPROVER_B_FP`, 32 bytes. Must differ from `first`.
    pub second: [u8; 32],
    /// `SKYE_APPROVER_EXPIRY`. A grant at or before this instant does not count.
    pub expires_unix: u64,
}

impl HsmKnobs {
    /// Read the token settings. A missing module leaves the token closed.
    ///
    /// The PIN stays in `pin_from_env` so this value can be logged.
    pub fn from_env() -> Result<Self, SignerError> {
        let module = std::env::var("SKYE_PKCS11_MODULE")
            .map_err(|_| SignerError::Refused("hsm://desk/signer token is not open"))?;
        if module.trim().is_empty() {
            return Err(SignerError::Refused("hsm://desk/signer token is not open"));
        }
        Ok(Self {
            modules: module_paths(&module),
            pool: pool_from_env()?,
            secp_label: label_from_env("SKYE_PKCS11_SECP_LABEL", b"skye-desk-secp256k1")?,
            ed25519_label: label_from_env("SKYE_PKCS11_ED25519_LABEL", b"skye-desk-ed25519")?,
            token_label: token_label_from_env(),
        })
    }
}

/// One sentence an operator can read. No path is required to be present, and the PIN is not printed.
pub fn provision_sentence() -> String {
    let module = std::env::var("SKYE_PKCS11_MODULE").unwrap_or_default();
    let module_present = !module.is_empty() && Path::new(&module).is_file();
    let pin_present = pin_is_set();
    let secp = label_from_env("SKYE_PKCS11_SECP_LABEL", b"skye-desk-secp256k1")
        .unwrap_or_else(|_| "skye-desk-secp256k1".to_owned());
    let ed = label_from_env("SKYE_PKCS11_ED25519_LABEL", b"skye-desk-ed25519")
        .unwrap_or_else(|_| "skye-desk-ed25519".to_owned());
    if module_present && pin_present {
        format!(
            "The token module is on disk and a PIN is set. The desk signs with {secp} and {ed} only after two different approvers agree. The session stays closed until a sign."
        )
    } else if module_present {
        "The token module is on disk, but no PIN is set, so the desk will not sign.".to_owned()
    } else {
        "The token is not provisioned, so the desk will not sign.".to_owned()
    }
}

/// User PIN. The caller zeroizes it. An empty PIN is a closed token.
pub(crate) fn pin_from_env() -> Result<String, SignerError> {
    let pin = std::env::var("SKYE_PKCS11_PIN")
        .map_err(|_| SignerError::Refused("hsm://desk/signer token is not open"))?;
    if pin.is_empty() {
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    Ok(pin)
}

/// `Some` when `SKYE_PKCS11_TOKEN_LABEL` is set and not blank.
pub(crate) fn token_label_from_env() -> Option<String> {
    std::env::var("SKYE_PKCS11_TOKEN_LABEL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Label override, or the default when the variable is unset.
pub(crate) fn label_from_env(var: &str, default_label: &[u8]) -> Result<String, SignerError> {
    match std::env::var(var) {
        Ok(value) if label_ok(&value) => Ok(value),
        Ok(_) => Err(SignerError::Refused("hsm label rejected")),
        Err(_) => Ok(String::from_utf8_lossy(default_label).into_owned()),
    }
}

/// Pool size. Unset means 4. A value that is not a number is refused, not guessed.
pub(crate) fn pool_from_env() -> Result<usize, SignerError> {
    match std::env::var("SKYE_PKCS11_POOL") {
        Ok(text) => match text.trim().parse::<usize>() {
            Ok(value) => Ok(value.clamp(1, 16)),
            Err(_) => Err(SignerError::Refused("hsm pool size rejected")),
        },
        Err(_) => Ok(4),
    }
}

/// Fingerprints the middleware quorum will require before `C_Sign`.
pub fn approver_fingerprints() -> Result<ApproverFingerprints, SignerError> {
    let expires_unix = std::env::var("SKYE_APPROVER_EXPIRY")
        .map_err(|_| SignerError::Refused("approver expiry is required"))?
        .parse::<u64>()
        .map_err(|_| SignerError::Refused("approver expiry is not a unix time"))?;
    let first = fingerprint("SKYE_APPROVER_A_FP")?;
    let second = fingerprint("SKYE_APPROVER_B_FP")?;
    if first == second {
        return Err(SignerError::Refused(
            "approver fingerprints are not distinct",
        ));
    }
    Ok(ApproverFingerprints {
        first,
        second,
        expires_unix,
    })
}

fn pin_is_set() -> bool {
    std::env::var("SKYE_PKCS11_PIN")
        .ok()
        .is_some_and(|value| !value.is_empty())
}

fn fingerprint(name: &str) -> Result<[u8; 32], SignerError> {
    let text = std::env::var(name)
        .map_err(|_| SignerError::Refused("approver fingerprint is required"))?;
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SignerError::Refused(
            "approver fingerprint is not sha256 hex",
        ));
    }
    let mut out = [0u8; 32];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let word = std::str::from_utf8(chunk)
            .map_err(|_| SignerError::Refused("approver fingerprint is not sha256 hex"))?;
        out[index] = u8::from_str_radix(word, 16)
            .map_err(|_| SignerError::Refused("approver fingerprint is not sha256 hex"))?;
    }
    Ok(out)
}

pub(crate) fn label_ok(label: &str) -> bool {
    (1..=32).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn module_paths(primary: &str) -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from(primary.trim())];
    if let Ok(more) = std::env::var("SKYE_PKCS11_MODULES") {
        for part in more.split(',') {
            let path = PathBuf::from(part.trim());
            if path.as_os_str().is_empty() || paths.iter().any(|have| same_module(have, &path)) {
                continue;
            }
            paths.push(path);
        }
    }
    paths
}

fn same_module(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(key: &str, value: &str) {
        // SAFETY: test-only. These variables are not read by another thread in this module.
        unsafe { std::env::set_var(key, value) }
    }

    fn unset(key: &str) {
        // SAFETY: test-only. These variables are not read by another thread in this module.
        unsafe { std::env::remove_var(key) }
    }

    #[test]
    fn a_bad_label_is_refused_and_the_default_is_kept() {
        let previous = std::env::var("SKYE_PKCS11_SECP_LABEL").ok();
        unset("SKYE_PKCS11_SECP_LABEL");
        let label =
            label_from_env("SKYE_PKCS11_SECP_LABEL", b"skye-desk-secp256k1").expect("default");
        assert_eq!(label, "skye-desk-secp256k1");
        set("SKYE_PKCS11_SECP_LABEL", "not a label");
        assert!(label_from_env("SKYE_PKCS11_SECP_LABEL", b"skye-desk-secp256k1").is_err());
        set("SKYE_PKCS11_SECP_LABEL", "desk-next");
        assert_eq!(
            label_from_env("SKYE_PKCS11_SECP_LABEL", b"skye-desk-secp256k1").expect("override"),
            "desk-next"
        );
        match previous {
            Some(value) => set("SKYE_PKCS11_SECP_LABEL", &value),
            None => unset("SKYE_PKCS11_SECP_LABEL"),
        }
    }

    #[test]
    fn identical_fingerprints_are_not_a_quorum() {
        set("SKYE_APPROVER_EXPIRY", "100");
        set("SKYE_APPROVER_A_FP", &"11".repeat(32));
        set("SKYE_APPROVER_B_FP", &"11".repeat(32));
        assert!(matches!(
            approver_fingerprints(),
            Err(SignerError::Refused(
                "approver fingerprints are not distinct"
            ))
        ));
        set("SKYE_APPROVER_B_FP", &"22".repeat(32));
        let grants = approver_fingerprints().expect("distinct");
        assert_ne!(grants.first, grants.second);
        assert_eq!(grants.expires_unix, 100);
        unset("SKYE_APPROVER_EXPIRY");
        unset("SKYE_APPROVER_A_FP");
        unset("SKYE_APPROVER_B_FP");
    }

    #[test]
    fn a_pool_that_is_not_a_number_is_refused() {
        let previous = std::env::var("SKYE_PKCS11_POOL").ok();
        set("SKYE_PKCS11_POOL", "many");
        assert!(pool_from_env().is_err());
        set("SKYE_PKCS11_POOL", "0");
        assert_eq!(pool_from_env().expect("clamped"), 1);
        set("SKYE_PKCS11_POOL", "99");
        assert_eq!(pool_from_env().expect("clamped"), 16);
        match previous {
            Some(value) => set("SKYE_PKCS11_POOL", &value),
            None => unset("SKYE_PKCS11_POOL"),
        }
    }
}
