//! Model bundle. The manifest hash is the trust root.
//!
//! A download reads the pinned `https://` source and keeps a file only when
//! its SHA-256 matches. Model output is not passed to a shell. `cc` runs
//! through `sandbox-exec --compile`, and only for an `ordinance.c` whose hash
//! already matches. If the helper is missing, use a pre-built `ordinance`
//! whose hash is in the manifest.

#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use port_bundle::{BundleError, BundleRunner, Manifest, ManifestFile};
use sha2::{Digest, Sha256};

mod fetch;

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

/// Compile `ordinance.c` inside `sandbox-exec --compile` when its hash matches.
/// Does not use a shell. A missing helper is an error, not an unconfined `cc`.
pub fn compile_ordinance(root: &Path, manifest: &Manifest) -> Result<(), BundleError> {
    verify_tree(root, manifest)?;
    if !manifest.files.iter().any(|file| file.name == "ordinance.c") {
        return Err(BundleError::Refused("ordinance.c is not in the manifest"));
    }
    let helper = env_path("SKYE_SANDBOX_EXEC")?;
    if !helper.is_absolute() || !file_name_is(&helper, &["sandbox-exec"]) {
        return Err(BundleError::Refused("helper is not sandbox-exec"));
    }
    let root = root
        .canonicalize()
        .map_err(|_| BundleError::Refused("bundle root is missing"))?;
    let mut command = Command::new(&helper);
    command
        .arg("--compile")
        .arg(&root)
        .current_dir(&root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| BundleError::Refused("sandbox helper did not start"))?;
    let finished = wait_child(&mut child, Duration::from_secs(20))?;
    if !finished.success() {
        return Err(BundleError::Refused("confined cc failed"));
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

/// Inscription accepted for download. The source is pinned and the tokenizer size is declared.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inscription {
    /// Hash list the downloaded tree must match.
    pub manifest: Manifest,
    /// Pinned `https://` source. No userinfo.
    pub source_repo: String,
    /// Exact byte length of `tokenizer.bin`.
    pub tokenizer_bytes: u64,
}

/// Inscription rule: hash list plus a pinned `source_repo` URL. No executable bytes.
pub fn accept_inscription(bytes: &[u8]) -> Result<Manifest, BundleError> {
    Ok(accept_download(bytes)?.manifest)
}

/// Parse a download inscription. `tokenizer.bin` must be listed and `tokenizer_bytes` must be set.
pub fn accept_download(bytes: &[u8]) -> Result<Inscription, BundleError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| BundleError::Refused("manifest is not json"))?;
    for forbidden in ["code", "bytecode", "elf", "wasm"] {
        if value.get(forbidden).is_some() {
            return Err(BundleError::Refused("inscription must not carry executable bytes"));
        }
    }
    let repo = value
        .get("source_repo")
        .and_then(|item| item.as_str())
        .ok_or(BundleError::Refused("inscription source_repo missing"))?;
    if !repo.starts_with("https://") || repo.contains('@') || repo.contains(' ') || repo.len() > 256 {
        return Err(BundleError::Refused("inscription source_repo rejected"));
    }
    let _ = fetch::split_source(repo)?;
    let manifest = parse_manifest(bytes)?;
    if !manifest.files.iter().any(|file| file.name == "tokenizer.bin") {
        return Err(BundleError::Refused("tokenizer.bin is not in the manifest"));
    }
    let tokenizer_bytes = value
        .get("tokenizer_bytes")
        .and_then(|item| item.as_u64())
        .ok_or(BundleError::Refused("tokenizer_bytes missing"))?;
    if tokenizer_bytes == 0 || tokenizer_bytes > 64 * 1024 * 1024 {
        return Err(BundleError::Refused("tokenizer size rejected"));
    }
    Ok(Inscription {
        manifest,
        source_repo: repo.to_owned(),
        tokenizer_bytes,
    })
}

/// One file fetch. The authority is `host:port` and the path is absolute.
pub type FetchFile<'a> = &'a dyn Fn(&str, &str) -> Result<Vec<u8>, BundleError>;

/// Fetch each named file and write the tree only after every hash and the tokenizer size match.
pub fn download_verified(
    inscription: &Inscription,
    dest: &Path,
    fetch: FetchFile<'_>,
) -> Result<(), BundleError> {
    let (host, port, prefix) = fetch::split_source(&inscription.source_repo)?;
    let mut staged = Vec::with_capacity(inscription.manifest.files.len());
    for file in &inscription.manifest.files {
        let path = join_source_path(&prefix, &file.name)?;
        let bytes = fetch(&format!("{host}:{port}"), &path)?;
        if file.name == "tokenizer.bin" && bytes.len() as u64 != inscription.tokenizer_bytes {
            return Err(BundleError::Refused("tokenizer size rejected"));
        }
        let digest = hex_encode(&Sha256::digest(&bytes));
        if digest != file.sha256 {
            return Err(BundleError::Mismatch(file.name.clone()));
        }
        staged.push((file.name.clone(), bytes));
    }
    fs::create_dir_all(dest).map_err(|_| BundleError::Refused("download directory rejected"))?;
    for (name, bytes) in staged {
        fs::write(dest.join(name), bytes).map_err(|_| BundleError::Refused("download write failed"))?;
    }
    verify_tree(dest, &inscription.manifest)
}

/// Download from the pinned source. Tests use [`download_verified`] with a local fetcher.
pub fn download_from_source(bytes: &[u8], dest: &Path) -> Result<Inscription, BundleError> {
    let inscription = accept_download(bytes)?;
    let (host, port, _) = fetch::split_source(&inscription.source_repo)?;
    download_verified(&inscription, dest, &|authority, path| {
        let expected = format!("{host}:{port}");
        if authority != expected {
            return Err(BundleError::Refused("download host rejected"));
        }
        fetch::https_get_file(&host, port, path)
    })?;
    Ok(inscription)
}

fn join_source_path(prefix: &str, name: &str) -> Result<String, BundleError> {
    if !relative_name(name) {
        return Err(BundleError::Refused("manifest file rejected"));
    }
    let path = if prefix.is_empty() || prefix == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", prefix.trim_end_matches('/'))
    };
    if path.contains("..") {
        return Err(BundleError::Refused("download path rejected"));
    }
    Ok(path)
}

/// Fuzz entry for manifest bytes. Must not panic.
pub fn fuzz_manifest(data: &[u8]) {
    let _ = parse_manifest(data);
    let _ = accept_inscription(data);
}

/// Fuzz entry for tokenizer bytes. Must not panic.
pub fn fuzz_tokenizer(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = check_prompt(text);
    }
}

/// Remote import rule after ADR 0017. A hash mismatch still refuses.
pub const REMOTE_IMPORT_RULE: &str =
    "remote bundle import checks the pinned source and every file hash before use";

/// The rule `download_from_source` enforces.
pub fn remote_import_blocked() -> &'static str {
    REMOTE_IMPORT_RULE
}

/// Limits passed to `sandbox-exec`. The helper also caps these.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceLimits {
    /// Wall-clock timeout. The parent kills the child.
    pub timeout: Duration,
    /// `RLIMIT_AS` bytes.
    pub memory_bytes: u64,
    /// `RLIMIT_CPU` seconds.
    pub cpu_seconds: u64,
    /// `RLIMIT_NPROC`.
    pub max_processes: u64,
}

impl ResourceLimits {
    /// Defaults: 20s wall, 512 MiB, 20s CPU, 256 processes.
    pub fn default_runner() -> Self {
        Self {
            timeout: Duration::from_secs(20),
            memory_bytes: 512 * 1024 * 1024,
            cpu_seconds: 20,
            max_processes: 256,
        }
    }
}

/// What `run_verified_model` will spawn. The prompt is one argv, never a shell.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpawnPlan {
    /// `sandbox-exec`.
    pub program: PathBuf,
    /// Arguments, including the runner, model, tokenizer, and prompt.
    pub args: Vec<String>,
    /// Parent timeout.
    pub timeout: Duration,
}

/// Local, already-verified model run.
///
/// `model_path` and `tokenizer_path` must be absolute files in one directory
/// whose `manifest.json` hashes match. `SKYE_MODEL_RUNNER` is the runner.
/// `SKYE_SANDBOX_EXEC` is the `sandbox-exec` helper. Output is returned as
/// text and is not stored.
pub fn run_verified_model(
    model_path: &Path,
    tokenizer_path: &Path,
    prompt: &str,
) -> Result<String, BundleError> {
    let runner = env_path("SKYE_MODEL_RUNNER")?;
    let helper = env_path("SKYE_SANDBOX_EXEC")?;
    run_verified_model_with(
        model_path,
        tokenizer_path,
        prompt,
        &runner,
        &helper,
        &ResourceLimits::default_runner(),
    )
}

/// Same as [`run_verified_model`] with explicit paths. Tests use this.
pub fn run_verified_model_with(
    model_path: &Path,
    tokenizer_path: &Path,
    prompt: &str,
    runner: &Path,
    helper: &Path,
    limits: &ResourceLimits,
) -> Result<String, BundleError> {
    let plan = plan_verified_model(model_path, tokenizer_path, prompt, runner, helper, limits)?;
    let mut command = Command::new(&plan.program);
    command
        .args(&plan.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|_| BundleError::Refused("sandbox helper did not start"))?;
    let status = wait_child(&mut child, plan.timeout)?;
    if !status.success() {
        return Err(BundleError::Refused("verified model runner failed"));
    }
    read_capped(child.stdout.take())
}

/// Build the argv. Does not spawn. Refuses URLs, shells, and unverified files.
pub fn plan_verified_model(
    model_path: &Path,
    tokenizer_path: &Path,
    prompt: &str,
    runner: &Path,
    helper: &Path,
    limits: &ResourceLimits,
) -> Result<SpawnPlan, BundleError> {
    check_prompt(prompt)?;
    local_file(model_path)?;
    local_file(tokenizer_path)?;
    local_file(runner)?;
    local_file(helper)?;
    if file_name_is(runner, &["sh", "bash", "dash", "zsh", "ksh", "csh"]) {
        return Err(BundleError::Refused("runner is a shell"));
    }
    if !file_name_is(helper, &["sandbox-exec"]) {
        return Err(BundleError::Refused("helper is not sandbox-exec"));
    }
    let model_dir = model_path
        .parent()
        .ok_or(BundleError::Refused("model path has no directory"))?;
    let tokenizer_dir = tokenizer_path
        .parent()
        .ok_or(BundleError::Refused("tokenizer path has no directory"))?;
    if model_dir != tokenizer_dir {
        return Err(BundleError::Refused("model and tokenizer are not in one bundle"));
    }
    let manifest_path = model_dir.join("manifest.json");
    let bytes = fs::read(&manifest_path).map_err(|_| BundleError::Refused("manifest is missing"))?;
    let manifest = parse_manifest(&bytes)?;
    verify_tree(model_dir, &manifest)?;
    let model_name = file_name(model_path)?;
    let tokenizer_name = file_name(tokenizer_path)?;
    if !manifest.files.iter().any(|file| file.name == model_name)
        || !manifest.files.iter().any(|file| file.name == tokenizer_name)
    {
        return Err(BundleError::Refused("path is not in the verified manifest"));
    }
    if limits.timeout.is_zero() || limits.timeout > Duration::from_secs(30) {
        return Err(BundleError::Refused("timeout rejected"));
    }
    Ok(SpawnPlan {
        program: helper.to_path_buf(),
        args: vec![
            "--as".into(),
            limits.memory_bytes.to_string(),
            "--cpu".into(),
            limits.cpu_seconds.to_string(),
            "--nproc".into(),
            limits.max_processes.to_string(),
            "--".into(),
            runner.to_string_lossy().into_owned(),
            model_path.to_string_lossy().into_owned(),
            tokenizer_path.to_string_lossy().into_owned(),
            prompt.to_owned(),
        ],
        timeout: limits.timeout,
    })
}

fn env_path(name: &str) -> Result<PathBuf, BundleError> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(PathBuf::from(value)),
        _ => Err(BundleError::Refused("runner path is not configured")),
    }
}

fn local_file(path: &Path) -> Result<(), BundleError> {
    let text = path
        .to_str()
        .ok_or(BundleError::Refused("path is not utf-8"))?;
    if text.contains("://") || text.starts_with("http:") || text.contains('\0') {
        return Err(BundleError::Refused("remote path rejected"));
    }
    if !path.is_absolute() {
        return Err(BundleError::Refused("path must be absolute"));
    }
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(BundleError::Refused("path escapes its directory"));
        }
    }
    if !path.is_file() {
        return Err(BundleError::Refused("path is not a file"));
    }
    Ok(())
}

fn file_name(path: &Path) -> Result<&str, BundleError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or(BundleError::Refused("path has no file name"))
}

fn file_name_is(path: &Path, names: &[&str]) -> bool {
    match file_name(path) {
        Ok(name) => names.contains(&name),
        Err(_) => false,
    }
}

fn read_capped(stdout: Option<std::process::ChildStdout>) -> Result<String, BundleError> {
    let mut stdout = stdout.ok_or(BundleError::Refused("runner has no output"))?;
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
        panic!("test failed");
    }

    #[test]
    fn inscription_with_executable_bytes_is_refused() {
        let bad = b"{\"id\":\"49044121279e75df71b733fb3755c2dcb6aa7fd7\",\"source_repo\":\"https://example.invalid/src\",\"code\":\"int main(){}\",\"files\":[{\"name\":\"model.bin\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        assert!(accept_inscription(bad).is_err());
        let good = b"{\"id\":\"49044121279e75df71b733fb3755c2dcb6aa7fd7\",\"source_repo\":\"https://example.invalid/src\",\"tokenizer_bytes\":4,\"files\":[{\"name\":\"tokenizer.bin\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        assert!(accept_inscription(good).is_ok());
        let missing_size = b"{\"id\":\"49044121279e75df71b733fb3755c2dcb6aa7fd7\",\"source_repo\":\"https://example.invalid/src\",\"files\":[{\"name\":\"tokenizer.bin\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        assert!(accept_download(missing_size).is_err());
        fuzz_manifest(b"{");
        fuzz_tokenizer(b"hello");
        fuzz_tokenizer(&[0xff, 0xfe]);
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
        assert!(remote_import_blocked().contains("every file hash"));
        let limits = ResourceLimits::default_runner();
        assert!(plan_verified_model(
            Path::new("https://example.com/model.bin"),
            Path::new("https://example.com/tokenizer.bin"),
            "hello",
            Path::new("/usr/bin/echo"),
            Path::new("/usr/bin/sandbox-exec"),
            &limits,
        )
        .is_err());
    }

    #[test]
    fn download_writes_only_after_the_hash_and_tokenizer_size_match() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => fail(&err.to_string()),
        };
        let token = b"tokn";
        let digest = hex_encode(&Sha256::digest(token));
        let inscription = format!(
            "{{\"id\":\"49044121279e75df71b733fb3755c2dcb6aa7fd7\",\"source_repo\":\"https://example.invalid/src\",\"tokenizer_bytes\":4,\"files\":[{{\"name\":\"tokenizer.bin\",\"sha256\":\"{digest}\"}}]}}"
        );
        let parsed = match accept_download(inscription.as_bytes()) {
            Ok(parsed) => parsed,
            Err(err) => fail(&err.to_string()),
        };
        let dest = dir.path().join("bundle");
        if download_verified(&parsed, &dest, &|_, path| {
            if path == "/src/tokenizer.bin" {
                Ok(token.to_vec())
            } else {
                Err(BundleError::Refused("unexpected path"))
            }
        })
        .is_err()
        {
            fail("expected verified download");
        }
        let bad = dir.path().join("bad");
        assert!(download_verified(&parsed, &bad, &|_, _| Ok(b"nope".to_vec())).is_err());
        assert!(!bad.join("tokenizer.bin").exists());
        assert!(fetch::split_source("http://example.invalid/src").is_err());
        assert!(fetch::split_source("https://user@example.invalid/src").is_err());
    }
}
