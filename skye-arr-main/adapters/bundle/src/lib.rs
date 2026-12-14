//! Local model bundle. The manifest hash is the trust root.
//!
//! This adapter does not download an inscription and does not pass model
//! output to a shell. `cc` is invoked only as an argument vector, and only
//! when the caller asks to compile a `ordinance.c` whose hash already matches.
//! If `cc` is missing, use a pre-built `ordinance` whose hash is in the manifest.
//! The compile line, when an operator runs it by hand, is
//! `cc -std=c99 -O2 -ffp-contract=off -o ordinance ordinance.c -lm`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use port_bundle::{BundleError, BundleRunner, Manifest, ManifestFile};
use sha2::{Digest, Sha256};

const MAX_MANIFEST: usize = 64 * 1024;
const MAX_PROMPT: usize = 1024;
const MAX_OUTPUT: usize = 64 * 1024;
const MAX_FILES: usize = 32;

/// Documented compile invocation. Not passed to a shell.
pub const ORDINANCE_CC: &[&str] = &[
    "cc",
    "-std=c99",
    "-O2",
    "-ffp-contract=off",
    "-o",
    "ordinance",
    "ordinance.c",
    "-lm",
];

/// Parsed manifest plus the directory it must match.
pub struct LocalBundle {
    root: PathBuf,
    manifest: Manifest,
    binary: PathBuf,
    model: PathBuf,
    tokenizer: PathBuf,
    timeout: Duration,
}

impl LocalBundle {
    /// `binary`, `model`, and `tokenizer` are paths inside `root` after verify.
    pub fn open(
        root: impl Into<PathBuf>,
        manifest_bytes: &[u8],
        timeout: Duration,
    ) -> Result<Self, BundleError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(BundleError::Refused("timeout rejected"));
        }
        let manifest = parse_manifest(manifest_bytes)?;
        let root = root.into();
        Ok(Self {
            binary: root.join("ordinance"),
            model: root.join("model.bin"),
            tokenizer: root.join("tokenizer.bin"),
            root,
            manifest,
            timeout,
        })
    }
}

impl BundleRunner for LocalBundle {
    fn verify(&self) -> Result<(), BundleError> {
        verify_tree(&self.root, &self.manifest)
    }

    fn complete(&self, prompt: &str) -> Result<String, BundleError> {
        self.verify()?;
        check_prompt(prompt)?;
        for path in [&self.binary, &self.model, &self.tokenizer] {
            if !path.starts_with(&self.root) {
                return Err(BundleError::Refused("runner path escaped the bundle"));
            }
        }
        run_bounded(
            &self.binary,
            &[&self.model, &self.tokenizer],
            prompt,
            self.timeout,
        )
    }
}

/// Parse a manifest. Fuzz target: must not panic.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, BundleError> {
    if bytes.is_empty() || bytes.len() > MAX_MANIFEST {
        return Err(BundleError::Refused("manifest length rejected"));
    }
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| BundleError::Refused("manifest is not json"))?;
    let id = value
        .get("id")
        .and_then(|item| item.as_str())
        .ok_or(BundleError::Refused("manifest id missing"))?;
    if !inscription_id(id) {
        return Err(BundleError::Refused("manifest id rejected"));
    }
    let files = value
        .get("files")
        .and_then(|item| item.as_array())
        .ok_or(BundleError::Refused("manifest files missing"))?;
    if files.is_empty() || files.len() > MAX_FILES {
        return Err(BundleError::Refused("manifest file count rejected"));
    }
    let mut parsed = Vec::with_capacity(files.len());
    for file in files {
        let name = file
            .get("name")
            .and_then(|item| item.as_str())
            .ok_or(BundleError::Refused("manifest file name missing"))?;
        let sha256 = file
            .get("sha256")
            .and_then(|item| item.as_str())
            .ok_or(BundleError::Refused("manifest hash missing"))?;
        if !relative_name(name) || !sha256_hex(sha256) {
            return Err(BundleError::Refused("manifest file rejected"));
        }
        parsed.push(ManifestFile {
            name: name.to_owned(),
            sha256: sha256.to_owned(),
        });
    }
    Ok(Manifest {
        id: id.to_owned(),
        files: parsed,
    })
}

/// Hash every named file. Stop on the first mismatch. Do not follow `..`.
pub fn verify_tree(root: &Path, manifest: &Manifest) -> Result<(), BundleError> {
    for file in &manifest.files {
        if !relative_name(&file.name) {
            return Err(BundleError::Refused("manifest file rejected"));
        }
        let path = root.join(&file.name);
        let bytes = fs::read(&path).map_err(|_| BundleError::Mismatch(file.name.clone()))?;
        if bytes.len() > 64 * 1024 * 1024 {
            return Err(BundleError::Refused("bundle file is too large"));
        }
        let digest = hex_encode(&Sha256::digest(&bytes));
        if digest != file.sha256 {
            return Err(BundleError::Mismatch(file.name.clone()));
        }
    }
    Ok(())
}

/// Compile `ordinance.c` with the fixed argument vector when its hash matches.
/// Does not use a shell. A missing `cc` is an error, not a fallback exec.
pub fn compile_ordinance(root: &Path, manifest: &Manifest) -> Result<(), BundleError> {
    verify_tree(root, manifest)?;
    if !manifest.files.iter().any(|file| file.name == "ordinance.c") {
        return Err(BundleError::Refused("ordinance.c is not in the manifest"));
    }
    let mut command = Command::new("cc");
    command
        .current_dir(root)
        .args(["-std=c99", "-O2", "-ffp-contract=off", "-o", "ordinance", "ordinance.c", "-lm"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| BundleError::Refused("cc is unavailable; use a hash-matching ordinance binary"))?;
    let finished = wait_child(&mut child, Duration::from_secs(20))?;
    if !finished.success() {
        return Err(BundleError::Refused("cc failed"));
    }
    Ok(())
}

/// Reject prompts that could be read as shell syntax. The runner still does
/// not invoke a shell.
pub fn check_prompt(prompt: &str) -> Result<(), BundleError> {
    if prompt.is_empty() || prompt.len() > MAX_PROMPT {
        return Err(BundleError::Refused("prompt length rejected"));
    }
    if prompt.bytes().any(|byte| {
        matches!(byte, b'\0' | b'\n' | b'\r' | b';' | b'|' | b'&' | b'$' | b'`' | b'<' | b'>' | b'\\' )
    }) {
        return Err(BundleError::Refused("prompt contains a shell character"));
    }
    Ok(())
}

/// Fuzz entry for manifest bytes.
pub fn fuzz_manifest(data: &[u8]) {
    let _ = parse_manifest(data);
}

/// Fuzz entry for prompt bytes.
pub fn fuzz_prompt(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = check_prompt(text);
    }
}

fn run_bounded(
    binary: &Path,
    args: &[&Path],
    prompt: &str,
    timeout: Duration,
) -> Result<String, BundleError> {
    let mut command = Command::new(binary);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for arg in args {
        command.arg(arg);
    }
    command.arg(prompt);
    let mut child = command
        .spawn()
        .map_err(|_| BundleError::Refused("runner did not start"))?;
    let status = wait_child(&mut child, timeout)?;
    if !status.success() {
        return Err(BundleError::Refused("runner failed"));
    }
    let mut stdout = child
        .stdout
        .take()
        .ok_or(BundleError::Refused("runner has no output"))?;
    let mut output = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if output.len() > MAX_OUTPUT {
            return Err(BundleError::Refused("runner output is too large"));
        }
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => output.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(BundleError::Refused("runner output unreadable")),
        }
    }
    String::from_utf8(output).map_err(|_| BundleError::Refused("runner output is not utf-8"))
}

fn wait_child(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus, BundleError> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(BundleError::Refused("runner timed out"));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => return Err(BundleError::Refused("runner wait failed")),
        }
    }
}

fn inscription_id(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'i')
}

fn relative_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.contains('/')
        && !value.contains('\\')
        && value != "."
        && value != ".."
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
        })
}

fn sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn hex_encode(bytes: &[u8]) -> String {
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

    fn fail(msg: &str) -> ! {
        eprintln!("{msg}");
        std::process::exit(101);
    }

    #[test]
    fn hash_mismatch_refuses_and_a_shell_prompt_refuses() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => fail(&err.to_string()),
        };
        let body = b"model-bytes";
        if fs::write(dir.path().join("model.bin"), body).is_err() {
            fail("write");
        }
        let digest = hex_encode(&Sha256::digest(body));
        let manifest = format!(
            "{{\"id\":\"49044121279e75df71b733fb3755c2dcb6aa7fd7\",\"files\":[{{\"name\":\"model.bin\",\"sha256\":\"{digest}\"}}]}}"
        );
        let parsed = match parse_manifest(manifest.as_bytes()) {
            Ok(parsed) => parsed,
            Err(err) => fail(&err.to_string()),
        };
        if verify_tree(dir.path(), &parsed).is_err() {
            fail("expected match");
        }
        if fs::write(dir.path().join("model.bin"), b"tampered!!").is_err() {
            fail("tamper");
        }
        assert!(verify_tree(dir.path(), &parsed).is_err());
        assert!(check_prompt("hello").is_ok());
        assert!(check_prompt("hello; rm").is_err());
        fuzz_manifest(b"{");
        fuzz_prompt(b"ok");
        let _ = ORDINANCE_CC;
    }
}
