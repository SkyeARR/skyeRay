//! Probe tool. Not an MCP tool and not a signer.
//!
//! `python_probe` runs one fixed script by id. The path is not a caller string.
//! Arguments that are addresses must match a testnet address shape. The process
//! is `python3` plus the script path. There is no shell.
//!
//! Landlock and seccomp are applied by the `probe-sandbox` binary, not by this
//! library, so a unit test does not confine the test runner. Bubblewrap is
//! optional and is not the isolation claim. The boundary stays the process layer.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Floor rows. The same ids as `policy/probe-floor.json`.
pub const PROBE_FLOOR: &[&str] = &[
    "probe-no-repo",
    "probe-no-keys",
    "probe-net-proxy",
    "probe-timeout",
    "probe-output-cap",
];

/// Default stdout cap. Larger reads are truncated and flagged.
pub const OUTPUT_CAP: usize = 4096;

/// Faucet hostnames the egress proxy may dial. Not mainnet RPC hosts.
pub const FAUCET_HOSTS: &[&str] = &[
    "faucet.solana.com",
    "faucets.pk910.de",
    "sepolia-faucet.pk910.de",
    "signet.bublina.eu.org",
    "signet257.bublina.eu.org",
];

#[cfg(test)]
const ALLOWLIST_SHA256: &str = "5f34d1ea7414067ca2daf0dd1a98658539df117f5b420c53455c4faa1c3f7b70";

/// Fixed scripts. A caller cannot substitute a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptId {
    /// Prints the address.
    Echo,
    /// Sleeps. Used to prove the timeout cap.
    Sleep,
    /// Prints more than [`OUTPUT_CAP`].
    Blob,
    /// Reports whether `HTTPS_PROXY` is set. Does not claim a drip.
    FaucetStatus,
    /// Does not fetch a chain tip. Chain RPC hosts are not on the faucet allowlist.
    ChainTip,
}

/// Why `python_probe` did not return a result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeError {
    /// The address argument failed the regex.
    Address,
    /// The hook or the argv named a shell.
    Shell,
    /// The script id is not in the fixed table.
    Script,
    /// `before_execute` refused the request.
    Hook,
    /// The interpreter was missing or not absolute.
    Spawn,
    /// Reading the child failed.
    Io,
}

/// What one probe run produced. A timeout is a result, not a panic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeResult {
    /// Script that ran.
    pub script: ScriptId,
    /// Child status, or `-1` when the parent killed it at the deadline.
    pub status: i32,
    /// Stdout, capped.
    pub stdout: String,
    /// True when stdout was longer than the cap.
    pub truncated: bool,
    /// SHA-256 of `policy/probe-allowlist.txt`.
    pub allowlist_sha256: String,
    /// True when the parent hit the deadline.
    pub timed_out: bool,
}

/// Request the hook sees before any exec.
#[derive(Clone, Debug)]
pub struct ExecRequest {
    /// Interpreter. Must be absolute and must not be a shell.
    pub argv0: String,
    /// Absolute path of a fixed script.
    pub script: PathBuf,
    /// Validated address argument.
    pub args: Vec<String>,
    /// `--deny-network`. Direct sockets are not granted.
    pub deny_network: bool,
    /// Directory the probe may write. Not the repo and not a key directory.
    pub workspace: PathBuf,
}

/// Middleware invoked immediately before exec.
pub trait BeforeExecute {
    /// Refuse the request or let it proceed.
    fn before_execute(&self, request: &ExecRequest) -> Result<(), ProbeError>;
}

/// Default hook. Rejects shells and a proxy combined with `--deny-network`.
#[derive(Clone, Copy, Debug)]
pub struct ProbePolicy;

impl BeforeExecute for ProbePolicy {
    fn before_execute(&self, request: &ExecRequest) -> Result<(), ProbeError> {
        if is_shell(&request.argv0) {
            return Err(ProbeError::Shell);
        }
        if !Path::new(&request.argv0).is_absolute() {
            return Err(ProbeError::Spawn);
        }
        if request.script.as_os_str().is_empty() {
            return Ok(());
        }
        let known = [
            ScriptId::Echo,
            ScriptId::Sleep,
            ScriptId::Blob,
            ScriptId::FaucetStatus,
            ScriptId::ChainTip,
        ]
        .into_iter()
        .any(|id| request.script == script_path(id));
        if !known {
            return Err(ProbeError::Script);
        }
        if request.deny_network && request.args.iter().any(|arg| arg.contains("://")) {
            return Err(ProbeError::Hook);
        }
        Ok(())
    }
}

/// Knobs for one run.
#[derive(Clone, Debug)]
pub struct ProbeOptions {
    /// Parent deadline.
    pub timeout: Duration,
    /// Stdout cap in bytes.
    pub output_cap: usize,
    /// When set, exported as `HTTPS_PROXY` and `HTTP_PROXY`.
    pub proxy: Option<String>,
    /// Workspace directory recorded on the request. Not used as a script path.
    pub workspace: PathBuf,
    /// `--deny-network`.
    pub deny_network: bool,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            output_cap: OUTPUT_CAP,
            proxy: None,
            workspace: PathBuf::from("/tmp"),
            deny_network: true,
        }
    }
}

impl ScriptId {
    fn file(self) -> &'static str {
        match self {
            ScriptId::Echo => "echo.py",
            ScriptId::Sleep => "sleep.py",
            ScriptId::Blob => "blob.py",
            ScriptId::FaucetStatus => "faucet_status.py",
            ScriptId::ChainTip => "chain_tip.py",
        }
    }
}

/// Parse a fixed script id. Anything else is refused.
pub fn parse_script_id(id: &str) -> Option<ScriptId> {
    match id {
        "echo" => Some(ScriptId::Echo),
        "sleep" => Some(ScriptId::Sleep),
        "blob" => Some(ScriptId::Blob),
        "faucet-status" => Some(ScriptId::FaucetStatus),
        "chain-tip" => Some(ScriptId::ChainTip),
        _ => None,
    }
}

/// Absolute path of a fixed script inside this crate.
pub fn script_path(id: ScriptId) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join(id.file())
}

/// True when `path`'s file name is a shell.
pub fn is_shell(path: &str) -> bool {
    matches!(
        Path::new(path).file_name().and_then(|name| name.to_str()),
        Some("sh" | "bash" | "dash" | "zsh" | "ksh" | "csh")
    )
}

/// Ethereum `0x` + 40 hex, Solana base58, or a signet bech32 address.
pub fn address_ok(address: &str) -> bool {
    eth_ok(address) || sol_ok(address) || signet_ok(address)
}

/// Canonical allowlist bytes. Sorted, one host per line, trailing newline.
pub fn allowlist_canonical() -> String {
    let mut text = String::new();
    for host in FAUCET_HOSTS {
        text.push_str(host);
        text.push('\n');
    }
    text
}

/// SHA-256 of the faucet allowlist artifact.
pub fn allowlist_sha256() -> String {
    sha256_hex(allowlist_canonical().as_bytes())
}

/// True when the elapsed time is past the cap.
pub fn timed_out(elapsed: Duration, limit: Duration) -> bool {
    elapsed > limit
}

/// Keep at most `cap` bytes. The flag is true when the input was longer.
pub fn cap_output(bytes: &[u8], cap: usize) -> (Vec<u8>, bool) {
    if bytes.len() > cap {
        (bytes[..cap].to_vec(), true)
    } else {
        (bytes.to_vec(), false)
    }
}

/// `/usr/bin/bwrap` exists. Absence is normal. This is not a container claim.
pub fn bubblewrap_available() -> bool {
    Path::new("/usr/bin/bwrap").is_file()
}

/// Optional bubblewrap prefix. `None` when `bwrap` is not installed.
/// `--unshare-net` is added only with `--deny-network`. The proxy mode does not unshare the net.
pub fn bubblewrap_argv(inner: &[String], deny_network: bool) -> Option<Vec<String>> {
    if !bubblewrap_available() {
        return None;
    }
    let mut argv = vec![
        "/usr/bin/bwrap".to_owned(),
        "--die-with-parent".to_owned(),
        "--ro-bind".to_owned(),
        "/usr".to_owned(),
        "/usr".to_owned(),
    ];
    if deny_network {
        argv.push("--unshare-net".to_owned());
    }
    argv.push("--".to_owned());
    argv.extend(inner.iter().cloned());
    Some(argv)
}

/// Host is on the allowlist. Comparison is ASCII case-insensitive. No suffix match.
pub fn host_allowed(host: &str, allow: &[&str]) -> bool {
    let host = host.trim();
    allow.iter().any(|item| host.eq_ignore_ascii_case(item))
}

/// `CONNECT host:port HTTP/1.1` or nothing.
pub fn parse_connect(request: &str) -> Option<(&str, u16)> {
    let line = request.lines().next()?;
    let mut parts = line.split_whitespace();
    if parts.next()? != "CONNECT" {
        return None;
    }
    let target = parts.next()?;
    let (host, port) = target.rsplit_once(':')?;
    let port = port.parse().ok()?;
    if host.is_empty() || host.contains('/') {
        return None;
    }
    Some((host, port))
}

/// One-shot allowlist proxy. Direct dials that are not on `allow` get HTTP 403.
pub struct Proxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Proxy {
    /// Bind `127.0.0.1:0` and serve until dropped.
    pub fn bind(allow: Vec<String>) -> Result<Self, ProbeError> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map_err(|_| ProbeError::Io)?;
        listener.set_nonblocking(false).map_err(|_| ProbeError::Io)?;
        let addr = listener.local_addr().map_err(|_| ProbeError::Io)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || proxy_loop(listener, allow, flag));
        Ok(Self {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    /// Local address of the listener.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Ok(stream) = TcpStream::connect(self.addr) {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn proxy_loop(listener: TcpListener, allow: Vec<String>, stop: Arc<AtomicBool>) {
    let _ = listener.set_nonblocking(true);
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut client, _)) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _ = serve_client(&mut client, &allow);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

fn serve_client(client: &mut TcpStream, allow: &[String]) -> Result<(), ()> {
    let _ = client.set_read_timeout(Some(Duration::from_millis(400)));
    let mut buf = [0u8; 1024];
    let n = client.read(&mut buf).map_err(|_| ())?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let Some((host, port)) = parse_connect(&text) else {
        let _ = client.write_all(b"HTTP/1.1 400\r\nContent-Length: 0\r\n\r\n");
        return Err(());
    };
    let allowed = allow.iter().any(|item| host.eq_ignore_ascii_case(item));
    if !allowed || port == 0 {
        let _ = client.write_all(b"HTTP/1.1 403\r\nContent-Length: 0\r\n\r\n");
        return Err(());
    }
    let mut upstream = dial(host, port)?;
    let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let _ = client.set_nonblocking(true);
    let _ = upstream.set_nonblocking(true);
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(500) {
        let mut a = [0u8; 1024];
        if let Ok(n) = client.read(&mut a) {
            if n == 0 {
                break;
            }
            let _ = upstream.write_all(&a[..n]);
        }
        let mut b = [0u8; 1024];
        if let Ok(n) = upstream.read(&mut b) {
            if n == 0 {
                break;
            }
            let _ = client.write_all(&b[..n]);
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn dial(host: &str, port: u16) -> Result<TcpStream, ()> {
    let addr = format!("{host}:{port}");
    let mut targets = addr.to_socket_addrs().map_err(|_| ())?;
    let target = targets.next().ok_or(())?;
    TcpStream::connect_timeout(&target, Duration::from_millis(400)).map_err(|_| ())
}

/// Run one fixed script. No shell. Output and time are capped.
pub fn python_probe<H: BeforeExecute>(
    hook: &H,
    id: ScriptId,
    address: &str,
    opts: &ProbeOptions,
) -> Result<ProbeResult, ProbeError> {
    if !address_ok(address) {
        return Err(ProbeError::Address);
    }
    let script = script_path(id);
    if !script.is_file() {
        return Err(ProbeError::Script);
    }
    let python = python3().ok_or(ProbeError::Spawn)?;
    let request = ExecRequest {
        argv0: python.clone(),
        script: script.clone(),
        args: vec![address.to_owned()],
        deny_network: opts.deny_network,
        workspace: opts.workspace.clone(),
    };
    hook.before_execute(&request)?;
    let mut command = Command::new(&python);
    command
        .arg(&script)
        .arg(address)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_remove("LD_PRELOAD");
    if let Some(proxy) = &opts.proxy {
        command.env("HTTPS_PROXY", proxy).env("HTTP_PROXY", proxy);
    } else {
        command.env_remove("HTTPS_PROXY").env_remove("HTTP_PROXY");
    }
    let mut child = command.spawn().map_err(|_| ProbeError::Spawn)?;
    let mut stdout = child.stdout.take().ok_or(ProbeError::Io)?;
    let cap = opts.output_cap;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        while buf.len() <= cap {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        buf
    });
    let start = Instant::now();
    let mut hit_deadline = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(code)) => break code.code().unwrap_or(-1),
            Ok(None) if timed_out(start.elapsed(), opts.timeout) => {
                hit_deadline = true;
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(_) => return Err(ProbeError::Io),
        }
    };
    let raw = reader.join().unwrap_or_default();
    let (capped, truncated) = cap_output(&raw, cap);
    let stdout = String::from_utf8_lossy(&capped).into_owned();
    Ok(ProbeResult {
        script: id,
        status,
        stdout,
        truncated,
        allowlist_sha256: allowlist_sha256(),
        timed_out: hit_deadline,
    })
}

fn python3() -> Option<String> {
    for path in ["/usr/local/bin/python3", "/usr/bin/python3"] {
        if Path::new(path).is_file() && !is_shell(path) {
            return Some(path.to_owned());
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn eth_ok(address: &str) -> bool {
    let Some(rest) = address.strip_prefix("0x") else {
        return false;
    };
    rest.len() == 40 && rest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn sol_ok(address: &str) -> bool {
    let bytes = address.as_bytes();
    (32..=44).contains(&bytes.len())
        && bytes.iter().all(|byte| {
            matches!(byte, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
        })
}

fn signet_ok(address: &str) -> bool {
    let Some(rest) = address.strip_prefix("tb1") else {
        return false;
    };
    (14..=90).contains(&rest.len())
        && rest
            .bytes()
            .all(|byte| b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn floor_ids_match_the_policy_file_and_the_allowlist_hash_is_stable() {
        let floor = include_str!("../../../policy/probe-floor.json");
        let schema = include_str!("../../../policy/probe-floor.schema.json");
        let artifact = include_str!("../../../policy/probe-allowlist.txt");
        for id in PROBE_FLOOR {
            assert!(floor.contains(id), "{id}");
            assert!(schema.contains(id), "{id}");
        }
        assert!(floor.contains("not the trading floor"));
        assert!(floor.contains("execveat"));
        assert_eq!(artifact, allowlist_canonical());
        assert_eq!(allowlist_sha256(), ALLOWLIST_SHA256);
        assert_eq!(allowlist_sha256(), sha256_hex(artifact.as_bytes()));
        assert!(host_allowed("Faucet.Solana.com", FAUCET_HOSTS));
        assert!(!host_allowed("evil.com", FAUCET_HOSTS));
        assert!(!host_allowed("faucet.solana.com.evil", FAUCET_HOSTS));
        assert!(!host_allowed("mainnet.solana.com", FAUCET_HOSTS));
        assert_eq!(
            parse_connect("CONNECT faucet.solana.com:443 HTTP/1.1\r\n\r\n"),
            Some(("faucet.solana.com", 443))
        );
        assert!(parse_connect("GET / HTTP/1.1\r\n").is_none());
        assert!(address_ok("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"));
        assert!(!address_ok("0x1234"));
        assert!(address_ok("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"));
        assert!(!address_ok("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assert!(address_ok("8naCDhMX3ZPkoJJUBF48cdpvhNNnzxXnX9aYM68WAgiz"));
        assert!(is_shell("/bin/bash"));
        assert!(!is_shell("/usr/bin/python3"));
        assert_eq!(bubblewrap_argv(&["/usr/bin/python3".into()], true).is_some(), bubblewrap_available());
        assert!(timed_out(Duration::from_millis(20), Duration::from_millis(10)));
        assert!(!timed_out(Duration::from_millis(5), Duration::from_millis(10)));
        let (capped, truncated) = cap_output(b"abcdef", 4);
        assert_eq!(capped, b"abcd");
        assert!(truncated);
        assert!(parse_script_id("nope").is_none());
        assert_eq!(parse_script_id("echo"), Some(ScriptId::Echo));
        assert!(floor.contains("probe-no-repo"));
    }

    #[test]
    fn hook_rejects_a_shell_and_python_probe_caps_output_and_time() {
        let policy = ProbePolicy;
        let shell = ExecRequest {
            argv0: "/bin/bash".into(),
            script: script_path(ScriptId::Echo),
            args: vec!["0x7e5f4552091a69125d5dfcb7b8c2659029395bdf".into()],
            deny_network: true,
            workspace: PathBuf::from("/tmp"),
        };
        assert_eq!(policy.before_execute(&shell), Err(ProbeError::Shell));
        let opts = ProbeOptions {
            timeout: Duration::from_secs(2),
            output_cap: 128,
            proxy: None,
            workspace: PathBuf::from("/tmp"),
            deny_network: true,
        };
        let err = python_probe(&policy, ScriptId::Echo, "not-an-address", &opts);
        assert_eq!(err, Err(ProbeError::Address));
        let echoed = python_probe(
            &policy,
            ScriptId::Echo,
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
            &opts,
        )
        .expect("echo");
        assert!(!echoed.timed_out);
        assert!(!echoed.truncated);
        assert!(echoed.stdout.contains("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"));
        assert_eq!(echoed.allowlist_sha256, ALLOWLIST_SHA256);
        let blob_opts = ProbeOptions {
            output_cap: 64,
            ..opts.clone()
        };
        let blob = python_probe(
            &policy,
            ScriptId::Blob,
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
            &blob_opts,
        )
        .expect("blob");
        assert!(blob.truncated);
        assert_eq!(blob.stdout.len(), 64);
        let sleep_opts = ProbeOptions {
            timeout: Duration::from_millis(200),
            ..opts
        };
        let slept = python_probe(
            &policy,
            ScriptId::Sleep,
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
            &sleep_opts,
        )
        .expect("sleep");
        assert!(slept.timed_out);
        assert_eq!(slept.status, -1);
    }

    #[test]
    fn proxy_refuses_an_unknown_host_and_relays_an_allowlisted_one() {
        let sink = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let proxy = Proxy::bind(vec!["127.0.0.1".into()]).unwrap();
        let mut denied = TcpStream::connect(proxy.addr()).unwrap();
        denied
            .write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
            .unwrap();
        let mut denied_buf = [0u8; 64];
        let n = denied.read(&mut denied_buf).unwrap();
        let denied_text = String::from_utf8_lossy(&denied_buf[..n]);
        assert!(denied_text.contains("403"), "{denied_text}");
        let mut client = TcpStream::connect(proxy.addr()).unwrap();
        let request = format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", sink_addr.port());
        client.write_all(request.as_bytes()).unwrap();
        let mut ok_buf = [0u8; 128];
        client.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let n = client.read(&mut ok_buf).unwrap();
        let ok_text = String::from_utf8_lossy(&ok_buf[..n]);
        assert!(ok_text.contains("200"), "{ok_text}");
        client.write_all(b"ping").unwrap();
        let (mut upstream, _) = sink.accept().unwrap();
        let mut got = [0u8; 4];
        upstream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        upstream.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
    }
}
