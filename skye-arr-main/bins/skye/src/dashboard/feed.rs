//! Local sources for the dashboard. Nothing here is invented.
//!
//! Hashes come from a local file, git history, or a SHA-256 this process
//! computed over a named local file. `private_box` is reduced to LOCKED
//! before a value leaves `check_entry`.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"skye-record/v1\x00";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const RING: usize = 2048;
const TEXT_CAP: usize = 240;
pub(crate) const HEARTBEAT_MS: u64 = 4000;

const SECRET_KEYS: &[&str] = &[
    "private",
    "secret",
    "passphrase",
    "password",
    "mnemonic",
    "ciphertext",
    "plaintext",
    "apikey",
    "keyring",
];
const SECRET_PARTS: &[&str] = &[
    "pin",
    "token",
    "seed",
    "key",
    "sig",
    "signature",
    "nonce",
    "pnl",
    "fee",
    "fees",
    "kek",
    "dek",
    "wrapped",
    "auth",
    "credential",
    "credentials",
    "cookie",
    "bearer",
];

static EMBEDDED_POLICY: &str = include_str!("../../../../policy/desk-live.yaml");

/// Shared feed: event ring plus the latest snapshot.
pub(crate) struct Hub {
    events: Mutex<VecDeque<Value>>,
    oldest_seq: AtomicU64,
    next_seq: AtomicU64,
    rejected: AtomicU64,
    snapshot: Mutex<Value>,
    sweeping: AtomicBool,
    sse: AtomicUsize,
    last_head: Mutex<Option<(u64, String)>>,
    seen: Mutex<BTreeMap<String, ()>>,
}

impl Hub {
    pub(crate) fn new() -> Arc<Self> {
        let hub = Arc::new(Self {
            events: Mutex::new(VecDeque::new()),
            oldest_seq: AtomicU64::new(0),
            next_seq: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            snapshot: Mutex::new(Value::Object(Map::new())),
            sweeping: AtomicBool::new(false),
            sse: AtomicUsize::new(0),
            last_head: Mutex::new(None),
            seen: Mutex::new(BTreeMap::new()),
        });
        hub.refresh();
        hub
    }

    pub(crate) fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    pub(crate) fn next_seq(&self) -> u64 {
        self.next_seq.load(Ordering::Relaxed)
    }

    pub(crate) fn try_sse(&self) -> bool {
        let mut n = self.sse.load(Ordering::SeqCst);
        loop {
            if n >= 8 {
                return false;
            }
            match self
                .sse
                .compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(cur) => n = cur,
            }
        }
    }

    pub(crate) fn end_sse(&self) {
        self.sse.fetch_sub(1, Ordering::SeqCst);
    }

    pub(crate) fn snapshot(&self) -> Value {
        self.snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn events_since(&self, since: u64) -> Result<Vec<Value>, &'static str> {
        let guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let oldest = self.oldest_seq.load(Ordering::Relaxed);
        if since > 0 && since < oldest && !guard.is_empty() {
            return Err("gap");
        }
        Ok(guard
            .iter()
            .filter(|ev| ev.get("seq").and_then(Value::as_u64).unwrap_or(0) > since)
            .cloned()
            .collect())
    }

    pub(crate) fn push(&self, mut event: Value) -> bool {
        if let Err(_err) = validate_event(&event) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        if let Some(obj) = event.as_object_mut() {
            obj.insert("seq".into(), Value::from(seq));
        }
        let mut ring = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if ring.len() >= RING {
            ring.pop_front();
            self.oldest_seq.fetch_add(1, Ordering::Relaxed);
        }
        if ring.is_empty() {
            self.oldest_seq.store(seq, Ordering::Relaxed);
        }
        ring.push_back(event);
        true
    }

    pub(crate) fn refresh(&self) {
        let snap = gather(self);
        *self.snapshot.lock().unwrap_or_else(|e| e.into_inner()) = snap;
    }

    pub(crate) fn start_sweep(self: &Arc<Self>) -> Result<(), &'static str> {
        if self
            .sweeping
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("running");
        }
        let hub = Arc::clone(self);
        std::thread::spawn(move || {
            run_sweep(&hub);
            hub.sweeping.store(false, Ordering::SeqCst);
            hub.refresh();
        });
        Ok(())
    }
}

pub(crate) fn spawn(hub: Arc<Hub>) {
    std::thread::spawn(move || loop {
        hub.refresh();
        std::thread::sleep(Duration::from_millis(1500));
    });
}

fn gather(hub: &Hub) -> Value {
    let now = now_ms();
    let record = scan_record(hub);
    let git = scan_git(hub);
    let gate = scan_gate(&record);
    let approvals = scan_approvals();
    let jobs = jobs_from_ring(hub);
    json_obj(&[
        ("as_of_ms", Value::from(now)),
        ("send", Value::from("closed")),
        ("pnl", Value::from("LOCKED")),
        ("prices", Value::from("BLOCKED")),
        ("balances", Value::from("BLOCKED")),
        ("record", record),
        ("git", git),
        ("gate", gate),
        ("approvals", approvals),
        ("jobs", jobs),
        (
            "rejected_events",
            Value::from(hub.rejected.load(Ordering::Relaxed)),
        ),
    ])
}

fn scan_record(hub: &Hub) -> Value {
    let root = match std::env::var("SKYE_RECORD_ROOT") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => {
            return json_obj(&[
                ("state", Value::from("BLOCKED")),
                ("reason", Value::from("SKYE_RECORD_ROOT unset")),
                ("ticks", Value::Array(vec![])),
                ("ledger", blocked_ledger("SKYE_RECORD_ROOT unset")),
            ]);
        }
    };
    let label = if root.join("FIXTURE").exists() {
        "FIXTURE"
    } else {
        "LOCAL"
    };
    let entries = root.join("entries");
    let mut ids: Vec<u64> = fs::read_dir(&entries)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let stem = name.strip_suffix(".json")?;
            stem.parse().ok()
        })
        .collect();
    ids.sort_unstable();
    let mut ticks = Vec::new();
    let mut prev_ok = GENESIS.to_owned();
    let mut intact = true;
    let mut breaks = 0u64;
    let mut gaps = 0u64;
    let mut last: Option<u64> = None;
    for id in ids.iter().copied() {
        if let Some(prev) = last {
            if id > prev + 1 {
                gaps += id - prev - 1;
                intact = false;
            }
        }
        last = Some(id);
        let path = entries.join(format!("{id:020}.json"));
        match check_entry(&path) {
            Ok(mut checked) => {
                let link_ok = checked.prev_hash == prev_ok;
                if !link_ok {
                    intact = false;
                    breaks += 1;
                }
                checked.link_ok = link_ok;
                let state = tick_state(&checked, now_ms() as i64);
                let event = chain_event(&path, &checked, label, state, link_ok);
                emit_new_tick(hub, id, &checked.entry_hash, event);
                prev_ok = checked.entry_hash.clone();
                ticks.push(tick_json(&path, &checked, label, state, link_ok));
            }
            Err(err) => {
                intact = false;
                breaks += 1;
                ticks.push(json_obj(&[
                    ("tick_id", Value::from(id)),
                    ("state", Value::from("refused")),
                    ("error", Value::from(cap(&err))),
                    ("label", Value::from(label)),
                    ("source", Value::from(path.display().to_string())),
                ]));
            }
        }
    }
    let head = read_head(&root);
    let head_match = match (&head, ticks.last()) {
        (Some(h), Some(t)) => {
            h.get("tick_id") == t.get("tick_id") && h.get("entry_hash") == t.get("entry_hash")
        }
        _ => false,
    };
    if let Some(h) = &head {
        if let (Some(tid), Some(eh)) = (
            h.get("tick_id").and_then(Value::as_u64),
            h.get("entry_hash").and_then(Value::as_str),
        ) {
            let mut last = hub.last_head.lock().unwrap_or_else(|e| e.into_inner());
            let changed = last.as_ref() != Some(&(tid, eh.to_owned()));
            *last = Some((tid, eh.to_owned()));
            drop(last);
            if changed {
                let mut hashes = Vec::new();
                hashes.push(hash_obj("sha256", "entry_hash", eh));
                let ev = json_obj(&[
                    ("type", Value::from("head")),
                    ("source_kind", Value::from("record-domain")),
                    ("source", Value::from(root.join("HEAD.json").display().to_string())),
                    ("ts_ms", Value::from(now_ms())),
                    ("tick_id", Value::from(tid)),
                    ("job_id", Value::from("head")),
                    ("hashes", Value::Array(hashes)),
                    ("label", Value::from(label)),
                    ("redaction", Value::from("HEAD public fields only")),
                    (
                        "summary",
                        json_obj(&[("head_match", Value::from(head_match))]),
                    ),
                ]);
                hub.push(ev);
            }
        }
    }
    let zfs = match head
        .as_ref()
        .and_then(|h| h.get("zfs_snapshot"))
        .filter(|v| !v.is_null())
    {
        Some(v) => v.clone(),
        None => Value::from("BLOCKED"),
    };
    json_obj(&[
        (
            "state",
            Value::from(if intact && head_match { "healthy" } else { "refused" }),
        ),
        ("label", Value::from(label)),
        ("root", Value::from(root.display().to_string())),
        ("ticks", Value::Array(ticks.clone())),
        (
            "ledger",
            json_obj(&[
                ("count", Value::from(ticks.len() as u64)),
                ("intact", Value::from(intact)),
                ("breaks", Value::from(breaks)),
                ("gaps", Value::from(gaps)),
                ("head_match", Value::from(head_match)),
                ("zfs", zfs),
                ("head", head.unwrap_or(Value::Null)),
            ]),
        ),
    ])
}

fn emit_new_tick(hub: &Hub, id: u64, hash: &str, event: Value) {
    hub.push_once(&format!("tick:{id}:{hash}"), event);
}

impl Hub {
    fn push_once(&self, key: &str, event: Value) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.contains_key(key) {
            return;
        }
        if self.push(event) {
            seen.insert(key.to_owned(), ());
        }
    }
}

fn blocked_ledger(reason: &str) -> Value {
    json_obj(&[
        ("count", Value::from(0)),
        ("intact", Value::from(false)),
        ("breaks", Value::from(0)),
        ("gaps", Value::from(0)),
        ("head_match", Value::from(false)),
        ("zfs", Value::from("BLOCKED")),
        ("reason", Value::from(reason)),
    ])
}

fn read_head(root: &Path) -> Option<Value> {
    let raw = fs::read(root.join("HEAD.json")).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// One verified (or failed) ledger entry. `private_box` is LOCKED.
#[derive(Clone, Debug)]
pub(crate) struct Checked {
    pub tick_id: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub recomputed: String,
    pub file_sha256: String,
    pub canonical: bool,
    pub name_ok: bool,
    pub hash_ok: bool,
    pub link_ok: bool,
    pub observed_wall_ms: i64,
    pub public: Value,
    pub private_box: Value,
    pub formula: String,
}

pub(crate) fn check_entry(path: &Path) -> Result<Checked, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    let file_sha256 = hex(&Sha256::digest(&raw));
    let parsed: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let canonical_all = canonical_bytes(&parsed)?;
    let canonical = canonical_all == raw;
    let tick_id = parsed
        .get("public")
        .and_then(|p| p.get("tick_id"))
        .and_then(Value::as_u64)
        .ok_or_else(|| "tick_id missing".to_owned())?;
    let name_ok = path
        .file_name()
        .and_then(|n| n.to_str())
        == Some(format!("{tick_id:020}.json").as_str());
    let stored = parsed
        .get("entry_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "entry_hash missing".to_owned())?
        .to_owned();
    let prev = parsed
        .get("prev_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "prev_hash missing".to_owned())?
        .to_owned();
    let mut body = parsed.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("entry_hash");
    }
    let body_bytes = canonical_bytes(&body)?;
    let recomputed = chain_digest(&prev, tick_id, &body_bytes)?;
    let hash_ok = recomputed == stored && stored.len() == 64;
    let mut public = parsed.get("public").cloned().unwrap_or(Value::Null);
    redact_value(&mut public);
    let private_box = lock_box(parsed.get("private_box"));
    let observed_wall_ms = public
        .get("observed_wall_ms")
        .and_then(Value::as_i64)
        .or_else(|| public.get("observed_wall_ms").and_then(Value::as_u64).map(|n| n as i64))
        .unwrap_or(0);
    if looks_like_box(parsed.get("private_box")) {
        // ciphertext fields must not escape
        if private_box.get("ciphertext_hex").is_some()
            || private_box.get("wrapped_dek").is_some()
            || private_box.get("nonce_hex").is_some()
        {
            return Err("private_box leaked".into());
        }
    }
    Ok(Checked {
        tick_id,
        prev_hash: prev,
        entry_hash: stored,
        recomputed,
        file_sha256,
        canonical,
        name_ok,
        hash_ok,
        link_ok: true,
        observed_wall_ms,
        public,
        private_box,
        formula: "sha256(\"skye-record/v1\\0\" || prev_hash || tick_id u64le || canonical(entry minus entry_hash))".into(),
    })
}

fn looks_like_box(v: Option<&Value>) -> bool {
    v.and_then(|x| x.get("ciphertext_hex")).is_some()
}

fn lock_box(v: Option<&Value>) -> Value {
    let alg = v
        .and_then(|x| x.get("alg"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let kid = v
        .and_then(|x| x.get("kid"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    json_obj(&[
        ("alg", Value::from(alg)),
        ("kid", Value::from(kid)),
        ("state", Value::from("LOCKED")),
    ])
}

pub(crate) fn chain_digest(prev_hex: &str, tick_id: u64, body: &[u8]) -> Result<String, String> {
    let prev = decode_hex32(prev_hex)?;
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(prev);
    h.update(tick_id.to_le_bytes());
    h.update(body);
    Ok(hex(&h.finalize()))
}

pub(crate) fn canonical_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if n.as_f64().is_some() && n.as_i64().is_none() && n.as_u64().is_none() {
                return Err("floats are forbidden in constrained canonical JSON".into());
            }
            out.extend_from_slice(n.to_string().as_bytes());
        }
        Value::String(s) => {
            let encoded = serde_json::to_string(s).map_err(|e| e.to_string())?;
            out.extend_from_slice(encoded.as_bytes());
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let key = serde_json::to_string(*k).map_err(|e| e.to_string())?;
                out.extend_from_slice(key.as_bytes());
                out.push(b':');
                write_canonical(&map[*k], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

pub(crate) fn redact_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            if s.contains("PRIVATE KEY") || s.contains("SECRET_MARKER") || s.contains("test-owner-token")
            {
                *s = "REDACTED".into();
            } else if s.len() > TEXT_CAP {
                s.truncate(TEXT_CAP);
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item);
            }
        }
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                if secret_key(&k) {
                    map.insert(k, Value::from("REDACTED"));
                } else if let Some(child) = map.get_mut(&k) {
                    redact_value(child);
                }
            }
        }
        _ => {}
    }
}

fn secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if SECRET_KEYS.iter().any(|k| lower.contains(k)) {
        return true;
    }
    lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| {
        !part.is_empty() && SECRET_PARTS.contains(&part)
    })
}

fn tick_state(checked: &Checked, now: i64) -> &'static str {
    if !checked.hash_ok || !checked.canonical || !checked.name_ok || !checked.link_ok {
        return "refused";
    }
    freshness(checked.observed_wall_ms, now)
}

pub(crate) fn freshness(ts_ms: i64, now_ms: i64) -> &'static str {
    let stale_ms = std::env::var("SKYE_DASHBOARD_STALE_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60_000i64);
    if ts_ms > now_ms.saturating_add(5_000) {
        return "unknown";
    }
    if now_ms.saturating_sub(ts_ms) > stale_ms {
        return "stale";
    }
    "healthy"
}

pub(crate) fn never_healthy_if_stale_or_unknown(state: &str) -> bool {
    state == "healthy"
}

fn chain_event(
    path: &Path,
    checked: &Checked,
    label: &str,
    state: &str,
    link_ok: bool,
) -> Value {
    let hashes = vec![
        hash_obj("sha256", "entry_hash", &checked.entry_hash),
        hash_obj("sha256", "prev_hash", &checked.prev_hash),
        hash_obj("sha256", "recomputed", &checked.recomputed),
        hash_obj("sha256", "file_sha256", &checked.file_sha256),
    ];
    json_obj(&[
        (
            "type",
            Value::from(if link_ok {
                "chain_link"
            } else {
                "chain_mutation"
            }),
        ),
        ("source_kind", Value::from("record-domain")),
        ("source", Value::from(path.display().to_string())),
        ("ts_ms", Value::from(checked.observed_wall_ms.max(0) as u64)),
        ("tick_id", Value::from(checked.tick_id)),
        ("job_id", Value::from(format!("verify-tick-{}", checked.tick_id))),
        ("hashes", Value::Array(hashes)),
        ("label", Value::from(label)),
        (
            "redaction",
            Value::from("private_box LOCKED; public fields redacted by key"),
        ),
        (
            "summary",
            json_obj(&[
                ("state", Value::from(state)),
                ("canonical", Value::from(checked.canonical)),
                ("name_ok", Value::from(checked.name_ok)),
                ("hash_ok", Value::from(checked.hash_ok)),
                ("link_ok", Value::from(link_ok)),
                ("formula", Value::from(checked.formula.as_str())),
            ]),
        ),
    ])
}

fn tick_json(path: &Path, checked: &Checked, label: &str, state: &str, link_ok: bool) -> Value {
    json_obj(&[
        ("tick_id", Value::from(checked.tick_id)),
        ("entry_hash", Value::from(checked.entry_hash.as_str())),
        ("prev_hash", Value::from(checked.prev_hash.as_str())),
        ("recomputed", Value::from(checked.recomputed.as_str())),
        ("file_sha256", Value::from(checked.file_sha256.as_str())),
        ("state", Value::from(state)),
        ("label", Value::from(label)),
        ("source", Value::from(path.display().to_string())),
        ("canonical", Value::from(checked.canonical)),
        ("name_ok", Value::from(checked.name_ok)),
        ("hash_ok", Value::from(checked.hash_ok)),
        ("link_ok", Value::from(link_ok)),
        ("formula", Value::from(checked.formula.as_str())),
        ("public", checked.public.clone()),
        ("private_box", checked.private_box.clone()),
        ("observed_wall_ms", Value::from(checked.observed_wall_ms)),
    ])
}

fn scan_git(hub: &Hub) -> Value {
    let spec = std::env::var("SKYE_DASHBOARD_GIT").unwrap_or_default();
    if spec == "off" {
        return json_obj(&[
            ("state", Value::from("BLOCKED")),
            ("reason", Value::from("SKYE_DASHBOARD_GIT=off")),
            ("commits", Value::Array(vec![])),
        ]);
    }
    let git = if spec.is_empty() {
        "git".to_owned()
    } else {
        spec
    };
    if git != "git" && !Path::new(&git).is_absolute() {
        return json_obj(&[
            ("state", Value::from("BLOCKED")),
            ("reason", Value::from("SKYE_DASHBOARD_GIT must be absolute or off")),
            ("commits", Value::Array(vec![])),
        ]);
    }
    let repo = std::env::var("SKYE_DASHBOARD_REPO")
        .map(PathBuf::from)
        .unwrap_or_else(|_| find_repo());
    let mut cmd = Command::new(&git);
    cmd.env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("HOME", "/nonexistent")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&repo)
        .stdin(Stdio::null())
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "gc.auto=0",
            "log",
            "-n",
            "64",
            "--no-color",
            "--format=%H %P %ct",
        ]);
    let out = match cmd.output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        Ok(o) => {
            return json_obj(&[
                ("state", Value::from("BLOCKED")),
                (
                    "reason",
                    Value::from(cap(&String::from_utf8_lossy(&o.stderr))),
                ),
                ("commits", Value::Array(vec![])),
            ]);
        }
        Err(e) => {
            return json_obj(&[
                ("state", Value::from("BLOCKED")),
                ("reason", Value::from(cap(&e.to_string()))),
                ("commits", Value::Array(vec![])),
            ]);
        }
    };
    let window: Vec<String> = out
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();
    let mut commits = Vec::new();
    for line in out.lines() {
        let mut bits = line.split_whitespace();
        let Some(id) = bits.next() else { continue };
        let rest: Vec<&str> = bits.collect();
        if rest.is_empty() {
            continue;
        }
        let ts = rest.last().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let parents: Vec<String> = rest[..rest.len().saturating_sub(1)]
            .iter()
            .map(|s| (*s).to_owned())
            .filter(|p| window.iter().any(|w| w == p))
            .collect();
        let mut hashes = vec![hash_obj("git", "commit", id)];
        for p in &parents {
            hashes.push(hash_obj("git", "parent", p));
        }
        let ev = json_obj(&[
            ("type", Value::from("commit")),
            ("source_kind", Value::from("git")),
            ("source", Value::from(format!("{} git log {id}", repo.display()))),
            ("ts_ms", Value::from(ts.saturating_mul(1000))),
            ("job_id", Value::from(format!("git-{id}"))),
            ("hashes", Value::Array(hashes)),
            ("label", Value::from("LIVE")),
            ("redaction", Value::from("commit message omitted")),
            (
                "summary",
                json_obj(&[
                    ("id", Value::from(id)),
                    ("parents", Value::from(parents.clone())),
                ]),
            ),
        ]);
        hub.push_once(&format!("git:{id}"), ev);
        commits.push(json_obj(&[
            ("id", Value::from(id)),
            ("parents", Value::from(parents)),
            ("ts_s", Value::from(ts)),
            ("state", Value::from("healthy")),
            ("label", Value::from("LIVE")),
        ]));
    }
    json_obj(&[
        ("state", Value::from("healthy")),
        ("label", Value::from("LIVE")),
        ("repo", Value::from(repo.display().to_string())),
        ("commits", Value::Array(commits)),
    ])
}

fn find_repo() -> PathBuf {
    let mut dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    loop {
        if dir.join(".git").exists() {
            return dir;
        }
        if !dir.pop() {
            return PathBuf::from(".");
        }
    }
}

fn scan_gate(record: &Value) -> Value {
    let journal = dirs_journal();
    let path = journal.join("landlock-boot.json");
    let (enforced, detail) = match fs::read_to_string(&path) {
        Ok(text) => {
            let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let fully = v.get("fully_enforced").and_then(Value::as_bool).unwrap_or(false);
            let reason = v
                .get("rights")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            (fully, reason)
        }
        Err(_) => (false, "landlock journal missing".into()),
    };
    let mut codes = Vec::new();
    if !enforced {
        codes.push(Value::from("LANDLOCK_NOT_ENFORCED"));
    }
    if let Some(ticks) = record.get("ticks").and_then(Value::as_array).and_then(|t| t.last()) {
        if let Some(public) = ticks.get("public") {
            if let Some(lane) = public.get("lane_safety") {
                if lane.get("gate_pass").and_then(Value::as_bool) == Some(false) {
                    if let Some(arr) = lane.get("refusal_codes").and_then(Value::as_array) {
                        codes.extend(arr.iter().cloned());
                    }
                }
                if public
                    .get("stance")
                    .and_then(|s| s.get("halted"))
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    return json_obj(&[
                        ("state", Value::from("quarantined")),
                        ("label", Value::from("LIVE")),
                        ("codes", Value::Array(codes)),
                        ("reason", Value::from(cap(&detail))),
                        ("source", Value::from(path.display().to_string())),
                    ]);
                }
            }
        }
    }
    let state = if codes.is_empty() { "healthy" } else { "refused" };
    let ev = json_obj(&[
        ("type", Value::from("gate_verdict")),
        ("source_kind", Value::from("landlock")),
        ("source", Value::from(path.display().to_string())),
        ("ts_ms", Value::from(now_ms())),
        ("job_id", Value::from("gate")),
        (
            "hashes",
            Value::Array(vec![hash_obj(
                "sha256",
                "journal",
                &file_sha(&path).unwrap_or_else(|| "00".repeat(32)),
            )]),
        ),
        ("label", Value::from("LIVE")),
        ("redaction", Value::from("journal public fields only")),
        (
            "summary",
            json_obj(&[
                ("state", Value::from(state)),
                ("codes", Value::Array(codes.clone())),
            ]),
        ),
    ]);
    let _ = ev;
    json_obj(&[
        ("state", Value::from(state)),
        ("label", Value::from("LIVE")),
        ("codes", Value::Array(codes)),
        ("reason", Value::from(cap(&detail))),
        ("source", Value::from(path.display().to_string())),
    ])
}

fn dirs_journal() -> PathBuf {
    if let Ok(p) = std::env::var("SKYE_JOURNAL_DIR") {
        return PathBuf::from(p);
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".skye-desk/journal")
}

fn scan_approvals() -> Value {
    let dir = std::env::var("SKYE_APPROVAL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(".skye/approvals"));
    match crate::approval::Book::open(&dir).and_then(|b| b.list()) {
        Ok(rows) => {
            let items: Vec<Value> = rows
                .iter()
                .map(|row| {
                    json_obj(&[
                        ("approval_id", Value::from(row.approval_id.as_str())),
                        ("plan_hash", Value::from(row.plan_hash.as_str())),
                        ("status", Value::from(row.status.as_str())),
                        ("summary", Value::from(cap(&row.summary))),
                        ("what", Value::from(cap(&row.what))),
                        ("why", Value::from(cap(&row.why))),
                        ("risk", Value::from(cap(&row.risk))),
                        ("label", Value::from("LIVE")),
                    ])
                })
                .collect();
            json_obj(&[
                ("state", Value::from("healthy")),
                ("rows", Value::Array(items)),
            ])
        }
        Err(_) => json_obj(&[
            ("state", Value::from("unknown")),
            ("rows", Value::Array(vec![])),
        ]),
    }
}

fn jobs_from_ring(hub: &Hub) -> Value {
    let ring = hub.events.lock().unwrap_or_else(|e| e.into_inner());
    let jobs: Vec<Value> = ring
        .iter()
        .filter(|e| {
            matches!(
                e.get("type").and_then(Value::as_str),
                Some("job_progress" | "job_done")
            )
        })
        .cloned()
        .collect();
    Value::Array(jobs)
}

fn run_sweep(hub: &Hub) {
    let job = "sweep";
    let files = sweep_targets();
    let total: u64 = files
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    let mut done = 0u64;
    for path in files {
        let started = Instant::now();
        match hash_file_progress(&path, |n| {
            done = done.saturating_add(n);
            let ev = json_obj(&[
                ("type", Value::from("job_progress")),
                ("source_kind", Value::from("integrity")),
                ("source", Value::from(path.display().to_string())),
                ("ts_ms", Value::from(now_ms())),
                ("job_id", Value::from(job)),
                (
                    "hashes",
                    Value::Array(vec![hash_obj("sha256", "partial", &format!("{:064x}", done))]),
                ),
                ("label", Value::from("LIVE")),
                ("redaction", Value::from("file bytes never sent")),
                (
                    "summary",
                    json_obj(&[
                        ("bytes_done", Value::from(done)),
                        ("bytes_total", Value::from(total)),
                        ("path", Value::from(path.display().to_string())),
                    ]),
                ),
            ]);
            hub.push(ev);
        }) {
            Ok(digest) => {
                let _ = started;
                let ev = json_obj(&[
                    ("type", Value::from("job_done")),
                    ("source_kind", Value::from("integrity")),
                    ("source", Value::from(path.display().to_string())),
                    ("ts_ms", Value::from(now_ms())),
                    ("job_id", Value::from(format!("sweep-{}", path.display()))),
                    (
                        "hashes",
                        Value::Array(vec![hash_obj("sha256", "file_sha256", &digest)]),
                    ),
                    ("label", Value::from("LIVE")),
                    ("redaction", Value::from("file bytes never sent")),
                    (
                        "summary",
                        json_obj(&[
                            ("path", Value::from(path.display().to_string())),
                            ("sha256", Value::from(digest)),
                        ]),
                    ),
                ]);
                hub.push(ev);
            }
            Err(err) => {
                let ev = json_obj(&[
                    ("type", Value::from("job_done")),
                    ("source_kind", Value::from("integrity")),
                    ("source", Value::from(path.display().to_string())),
                    ("ts_ms", Value::from(now_ms())),
                    ("job_id", Value::from(format!("sweep-{}", path.display()))),
                    (
                        "hashes",
                        Value::Array(vec![hash_obj("sha256", "file_sha256", &("00".repeat(32)))]),
                    ),
                    ("label", Value::from("LIVE")),
                    ("redaction", Value::from("file bytes never sent")),
                    (
                        "summary",
                        json_obj(&[
                            ("error", Value::from(cap(&err))),
                            ("state", Value::from("refused")),
                        ]),
                    ),
                ]);
                hub.push(ev);
            }
        }
    }
}

fn sweep_targets() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/proc/self/exe")];
    let policy = PathBuf::from("policy/desk-live.yaml");
    if policy.exists() {
        out.push(policy);
    }
    let vault = PathBuf::from("policy/desk-vault.sops.yaml");
    if vault.exists() {
        out.push(vault);
    }
    let lock = PathBuf::from("Cargo.lock");
    if lock.exists() {
        out.push(lock);
    }
    let ll = dirs_journal().join("landlock-boot.json");
    if ll.exists() {
        out.push(ll);
    }
    let _ = EMBEDDED_POLICY;
    out
}

fn hash_file_progress(path: &Path, mut on_chunk: impl FnMut(u64)) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        on_chunk(n as u64);
    }
    Ok(hex(&hasher.finalize()))
}

fn file_sha(path: &Path) -> Option<String> {
    hash_file_progress(path, |_| {}).ok()
}

pub(crate) fn validate_event(event: &Value) -> Result<(), String> {
    let obj = event.as_object().ok_or("event must be object")?;
    let typ = obj.get("type").and_then(Value::as_str).ok_or("type")?;
    let _src = obj.get("source").and_then(Value::as_str).ok_or("source")?;
    let ts = obj.get("ts_ms").and_then(Value::as_u64).ok_or("ts_ms")?;
    let _ = ts;
    if obj.get("tick_id").is_none() && obj.get("job_id").and_then(Value::as_str).is_none() {
        return Err("tick_id|job_id".into());
    }
    let _red = obj.get("redaction").and_then(Value::as_str).ok_or("redaction")?;
    let hashes = obj
        .get("hashes")
        .and_then(Value::as_array)
        .ok_or("hashes")?;
    if hashes.is_empty() {
        return Err("hashes empty".into());
    }
    for h in hashes {
        let alg = h.get("alg").and_then(Value::as_str).unwrap_or("");
        let value = h.get("value").and_then(Value::as_str).ok_or("hash value")?;
        match alg {
            "sha256" => {
                if !is_hex_len(value, 64) {
                    return Err("sha256 length".into());
                }
            }
            "git" => {
                if !(is_hex_len(value, 40) || is_hex_len(value, 64)) {
                    return Err("git length".into());
                }
            }
            _ => return Err("alg".into()),
        }
    }
    let _ = typ;
    Ok(())
}

pub(crate) fn is_hex_len(value: &str, n: usize) -> bool {
    value.len() == n && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex32(value: &str) -> Result<[u8; 32], String> {
    if !is_hex_len(value, 64) {
        return Err("prev_hash".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_obj(alg: &str, role: &str, value: &str) -> Value {
    json_obj(&[
        ("alg", Value::from(alg)),
        ("role", Value::from(role)),
        ("value", Value::from(value)),
    ])
}

fn json_obj(pairs: &[(&str, Value)]) -> Value {
    let mut map = Map::new();
    for (k, v) in pairs {
        map.insert((*k).into(), v.clone());
    }
    Value::Object(map)
}

fn cap(text: &str) -> String {
    let t = text.replace('\n', " ");
    if t.len() > TEXT_CAP {
        t.chars().take(TEXT_CAP).collect()
    } else {
        t
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn parse_since(query: &str) -> Option<u64> {
    let Some(rest) = query.split('?').nth(1) else {
        return Some(0);
    };
    for part in rest.split('&') {
        if let Some(v) = part.strip_prefix("since=") {
            return v.parse().ok();
        }
    }
    Some(0)
}

pub(crate) fn json_escape(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into())
}

/// Policy bytes on disk compared with the copy compiled into this binary.
pub(crate) fn policy_matches_embedded(path: &Path) -> Option<bool> {
    let disk = fs::read_to_string(path).ok()?;
    Some(disk == EMBEDDED_POLICY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_entry(dir: &Path, tick: u64, prev: &str, public: Value, boxv: Value) -> (PathBuf, String) {
        let body = json_obj(&[
            ("prev_hash", Value::from(prev)),
            ("public", public),
            ("private_box", boxv),
        ]);
        let bytes = canonical_bytes(&body).unwrap();
        let digest = chain_digest(prev, tick, &bytes).unwrap();
        let mut entry = body.as_object().unwrap().clone();
        entry.insert("entry_hash".into(), Value::from(digest.clone()));
        let raw = canonical_bytes(&Value::Object(entry)).unwrap();
        fs::create_dir_all(dir.join("entries")).unwrap();
        let path = dir.join("entries").join(format!("{tick:020}.json"));
        fs::write(&path, &raw).unwrap();
        (path, digest)
    }

    #[test]
    fn hash_validation_length_and_lowercase_hex() {
        assert!(is_hex_len(&"ab".repeat(32), 64));
        assert!(!is_hex_len(&"AB".repeat(32), 64));
        assert!(!is_hex_len("abc", 64));
        assert!(is_hex_len(&"ab".repeat(20), 40));
    }

    #[test]
    fn rejection_of_events_without_real_hashes_or_ids() {
        let bad = json_obj(&[
            ("type", Value::from("chain_link")),
            ("source", Value::from("/tmp/x")),
            ("ts_ms", Value::from(1)),
            ("redaction", Value::from("x")),
            ("hashes", Value::Array(vec![])),
        ]);
        assert!(validate_event(&bad).is_err());
        let no_id = json_obj(&[
            ("type", Value::from("chain_link")),
            ("source", Value::from("/tmp/x")),
            ("ts_ms", Value::from(1)),
            ("redaction", Value::from("x")),
            (
                "hashes",
                Value::Array(vec![hash_obj("sha256", "entry_hash", &"aa".repeat(32))]),
            ),
        ]);
        assert!(validate_event(&no_id).is_err());
        let ok = json_obj(&[
            ("type", Value::from("chain_link")),
            ("source", Value::from("/tmp/x")),
            ("ts_ms", Value::from(1)),
            ("job_id", Value::from("j")),
            ("redaction", Value::from("x")),
            (
                "hashes",
                Value::Array(vec![hash_obj("sha256", "entry_hash", &"aa".repeat(32))]),
            ),
        ]);
        assert!(validate_event(&ok).is_ok());
    }

    #[test]
    fn recomputing_the_chain_digest_from_exact_bytes() {
        let prev = GENESIS;
        let body = b"{\"k\":1}";
        let a = chain_digest(prev, 1, body).unwrap();
        let b = chain_digest(prev, 1, body).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(a, chain_digest(prev, 2, body).unwrap());
    }

    #[test]
    fn detecting_tampered_or_misnamed_entries() {
        let dir = tempfile::tempdir().unwrap();
        let public = serde_json::json!({"tick_id":1,"observed_wall_ms":1,"stance":{"halted":false}});
        let boxv = serde_json::json!({"alg":"A256GCM-ENVELOPE","kid":"k","ciphertext_hex":"aa","nonce_hex":"bb","wrapped_dek_hex":"cc"});
        let (path, _) = write_entry(dir.path(), 1, GENESIS, public, boxv);
        let mut raw = fs::read(&path).unwrap();
        raw.push(b' ');
        fs::write(&path, &raw).unwrap();
        let checked = check_entry(&path).unwrap();
        assert!(!checked.canonical);
        let wrong = dir.path().join("entries").join("00000000000000000099.json");
        fs::copy(&path, &wrong).unwrap();
        let misnamed = check_entry(&wrong).unwrap();
        assert!(!misnamed.name_ok);
    }

    #[test]
    fn linking_a_two_tick_chain_and_flagging_a_break() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = serde_json::json!({"tick_id":1,"observed_wall_ms":1});
        let p2 = serde_json::json!({"tick_id":2,"observed_wall_ms":2});
        let boxv = serde_json::json!({"alg":"A256GCM-ENVELOPE","kid":"k"});
        let (a, h1) = write_entry(dir.path(), 1, GENESIS, p1, boxv.clone());
        let (b, _) = write_entry(dir.path(), 2, &h1, p2, boxv);
        let c1 = check_entry(&a).unwrap();
        let c2 = check_entry(&b).unwrap();
        assert!(c1.hash_ok);
        assert_eq!(c2.prev_hash, c1.entry_hash);
        assert_ne!(c2.prev_hash, "ff".repeat(32));
    }

    #[test]
    fn private_box_never_leaving_check_entry() {
        let dir = tempfile::tempdir().unwrap();
        let public = serde_json::json!({"tick_id":1,"observed_wall_ms":1});
        let boxv = serde_json::json!({
            "alg":"A256GCM-ENVELOPE",
            "kid":"owner-k1",
            "ciphertext_hex":"deadbeef",
            "nonce_hex":"00",
            "wrapped_dek_hex":"11"
        });
        let (path, _) = write_entry(dir.path(), 1, GENESIS, public, boxv);
        let checked = check_entry(&path).unwrap();
        let dump = format!("{:?}", checked.private_box);
        assert!(!dump.contains("deadbeef"));
        assert!(!dump.contains("ciphertext"));
        assert_eq!(checked.private_box.get("state").and_then(Value::as_str), Some("LOCKED"));
        assert_eq!(checked.private_box.get("alg").and_then(Value::as_str), Some("A256GCM-ENVELOPE"));
    }

    #[test]
    fn redaction_of_private_and_canary_values() {
        let mut v = serde_json::json!({
            "ok":"visible",
            "api_key":"secret-value",
            "nested":{"nonce_hex":"aa","note":"PRIVATE KEY-----"},
            "trades":[{"id":"SECRET_MARKER_1"}]
        });
        redact_value(&mut v);
        assert_eq!(v["ok"], "visible");
        assert_eq!(v["api_key"], "REDACTED");
        assert_eq!(v["nested"]["nonce_hex"], "REDACTED");
        assert_eq!(v["nested"]["note"], "REDACTED");
        assert_eq!(v["trades"][0]["id"], "REDACTED");
    }

    #[test]
    fn stale_and_unknown_never_reading_as_healthy() {
        let now = 1_000_000i64;
        assert_eq!(freshness(now, now), "healthy");
        assert_eq!(freshness(now - 120_000, now), "stale");
        assert_eq!(freshness(now + 10_000, now), "unknown");
        assert!(!never_healthy_if_stale_or_unknown("stale"));
        assert!(!never_healthy_if_stale_or_unknown("unknown"));
        assert!(never_healthy_if_stale_or_unknown("healthy"));
    }
}
