//! Manifest contract for a local model bundle.
//!
//! The trust root is the SHA-256 of each file in the manifest. This crate
//! does not fetch, compile, or execute anything.

#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::fmt;

/// One file the manifest names. `sha256` is lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestFile {
    /// Relative file name. No `..` and no absolute path.
    pub name: String,
    /// Expected SHA-256, 64 hex characters.
    pub sha256: String,
}

/// A verified-before-use bundle description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    /// Inscription or content id. Not a command.
    pub id: String,
    /// Files that must match before a runner may start.
    pub files: Vec<ManifestFile>,
}

/// Why a bundle was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BundleError {
    /// The manifest or the prompt was rejected before any process started.
    Refused(&'static str),
    /// A hash did not match or a file was missing.
    Mismatch(String),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => write!(f, "refused: {reason}"),
            Self::Mismatch(reason) => write!(f, "mismatch: {reason}"),
        }
    }
}

impl std::error::Error for BundleError {}

/// Verify, then complete a prompt. Implementations must not use a shell.
pub trait BundleRunner: Send + Sync {
    /// Check every manifest hash. Fail closed on the first mismatch.
    fn verify(&self) -> Result<(), BundleError>;

    /// Run only after [`Self::verify`] would succeed. Bound time and output.
    fn complete(&self, prompt: &str) -> Result<String, BundleError>;
}
