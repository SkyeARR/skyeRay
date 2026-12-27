//! Pending approval records for one owner.
//!
//! The typed confirmation is the deliberate-action gate. The hybrid seal is the
//! cryptographic gate. This module checks the typed text against the pending
//! record. It does not verify Ed25519 or ML-DSA-65.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

/// One durable approval. `typed_confirmation` is empty until the owner binds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub approval_id: String,
    pub plan_hash: String,
    pub summary: String,
    pub what: String,
    pub why: String,
    pub risk: String,
    pub expires_at: u64,
    pub prev_approval_hash: String,
    pub typed_confirmation: String,
    pub status: String,
    pub payload: String,
}

/// Why a bind was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BindError {
    /// The id is not on disk.
    Missing,
    /// `expires_at` is not in the future.
    Expired,
    /// The text is empty, too long, or does not name this plan.
    Text,
    /// That exact text was already bound to a different plan hash.
    Reused,
    /// The record is not still pending.
    State,
    /// The directory could not be read or written.
    Io(String),
}

/// What the owner is being asked to confirm. Not a signature.
pub(crate) struct Ask<'a> {
    pub plan_hash: &'a str,
    pub summary: &'a str,
    pub what: &'a str,
    pub why: &'a str,
    pub risk: &'a str,
    pub expires_at: u64,
    pub prev_approval_hash: &'a str,
}

/// Directory of one JSON file per approval.
pub(crate) struct Book {
    dir: PathBuf,
}

impl Book {
    /// Create the directory. Files are mode 0600 after each write.
    pub(crate) fn open(dir: impl Into<PathBuf>) -> Result<Self, BindError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|err| BindError::Io(err.to_string()))?;
        Ok(Self { dir })
    }

    /// Insert a pending row. The id is the first 8 hex characters of the plan hash plus time.
    pub(crate) fn create(&self, ask: Ask<'_>) -> Result<Pending, BindError> {
        if !is_hex64(ask.plan_hash) {
            return Err(BindError::Text);
        }
        let now = unix_now();
        if ask.expires_at <= now {
            return Err(BindError::Expired);
        }
        let approval_id = format!("{}-{now}", &ask.plan_hash[..8]);
        let pending = Pending {
            approval_id,
            plan_hash: ask.plan_hash.to_owned(),
            summary: clip(ask.summary),
            what: clip(ask.what),
            why: clip(ask.why),
            risk: clip(ask.risk),
            expires_at: ask.expires_at,
            prev_approval_hash: ask.prev_approval_hash.to_owned(),
            typed_confirmation: String::new(),
            status: "pending".into(),
            payload: String::new(),
        };
        self.write(&pending)?;
        Ok(pending)
    }

    /// Bind the typed text into the canonical payload. Does not check a signature.
    pub(crate) fn bind(
        &self,
        approval_id: &str,
        typed: &str,
        now: u64,
    ) -> Result<Pending, BindError> {
        let mut pending = self.read(approval_id)?;
        if pending.status != "pending" {
            return Err(BindError::State);
        }
        if pending.expires_at <= now {
            return Err(BindError::Expired);
        }
        let typed = typed.trim();
        if !text_binds(typed, &pending.plan_hash) {
            return Err(BindError::Text);
        }
        if self.text_used_elsewhere(typed, &pending.plan_hash)? {
            return Err(BindError::Reused);
        }
        pending.typed_confirmation = typed.to_owned();
        pending.payload = canonical_payload(&pending);
        pending.status = "bound".into();
        self.write(&pending)?;
        Ok(pending)
    }

    /// Every record, pending first.
    pub(crate) fn list(&self) -> Result<Vec<Pending>, BindError> {
        let mut rows = Vec::new();
        let entries = fs::read_dir(&self.dir).map_err(|err| BindError::Io(err.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|err| BindError::Io(err.to_string()))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.ends_with(".json") {
                continue;
            }
            let id = name.trim_end_matches(".json");
            rows.push(self.read(id)?);
        }
        rows.sort_by(|left, right| left.approval_id.cmp(&right.approval_id));
        Ok(rows)
    }

    fn text_used_elsewhere(&self, typed: &str, plan_hash: &str) -> Result<bool, BindError> {
        for row in self.list()? {
            if row.typed_confirmation == typed && row.plan_hash != plan_hash {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn read(&self, approval_id: &str) -> Result<Pending, BindError> {
        if !id_ok(approval_id) {
            return Err(BindError::Missing);
        }
        let text = fs::read_to_string(self.path(approval_id)).map_err(|_| BindError::Missing)?;
        let mut pending = parse_record(&text).ok_or(BindError::Missing)?;
        if pending.status == "bound" {
            pending.payload = canonical_payload(&pending);
        }
        Ok(pending)
    }

    fn write(&self, pending: &Pending) -> Result<(), BindError> {
        if !id_ok(&pending.approval_id) {
            return Err(BindError::Io("bad approval id".into()));
        }
        let path = self.path(&pending.approval_id);
        let body = format_record(pending);
        fs::write(&path, body).map_err(|err| BindError::Io(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn path(&self, approval_id: &str) -> PathBuf {
        self.dir.join(format!("{approval_id}.json"))
    }
}

/// Canonical bytes the owner signs. Keys are fixed and sorted.
pub(crate) fn canonical_payload(pending: &Pending) -> String {
    format!(
        "{{\"approval_id\":{},\"expires_at\":{},\"plan_hash\":{},\"prev_approval_hash\":{},\"typed_confirmation\":{}}}",
        json_string(&pending.approval_id),
        pending.expires_at,
        json_string(&pending.plan_hash),
        json_string(&pending.prev_approval_hash),
        json_string(&pending.typed_confirmation),
    )
}

/// SHA-256 hex of a plan label. The dashboard shows this before asking for text.
pub(crate) fn plan_hash(label: &str) -> String {
    let digest = Sha256::digest(label.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Strict composer. Unknown words are an error. This does not decrypt.
pub(crate) fn compile_query(input: &str) -> Result<String, String> {
    let words: Vec<&str> = input.split_whitespace().collect();
    match words.as_slice() {
        ["pending"] => Ok("{\"op\":\"pending\"}".into()),
        ["show", "decisions"] => Ok("{\"op\":\"decisions\"}".into()),
        ["chain", "status"] => Ok("{\"op\":\"chain\"}".into()),
        ["slot", "lag", "above", number] => {
            let value: u64 = number
                .parse()
                .map_err(|_| format!("unknown term {number}"))?;
            Ok(format!("{{\"op\":\"slot_lag\",\"above\":{value}}}"))
        }
        [] => Err("empty query".into()),
        other => Err(format!("unknown term {}", other[0])),
    }
}

fn text_binds(typed: &str, plan_hash: &str) -> bool {
    if typed.len() < 8 || typed.len() > 160 {
        return false;
    }
    if typed.chars().any(|ch| ch.is_control()) {
        return false;
    }
    typed.contains(&plan_hash[..8])
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn id_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn clip(value: &str) -> String {
    value.chars().take(240).collect()
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn format_record(pending: &Pending) -> String {
    format!(
        "{{\"approval_id\":{},\"expires_at\":{},\"plan_hash\":{},\"prev_approval_hash\":{},\"risk\":{},\"status\":{},\"summary\":{},\"typed_confirmation\":{},\"what\":{},\"why\":{}}}\n",
        json_string(&pending.approval_id),
        pending.expires_at,
        json_string(&pending.plan_hash),
        json_string(&pending.prev_approval_hash),
        json_string(&pending.risk),
        json_string(&pending.status),
        json_string(&pending.summary),
        json_string(&pending.typed_confirmation),
        json_string(&pending.what),
        json_string(&pending.why),
    )
}

fn parse_record(text: &str) -> Option<Pending> {
    Some(Pending {
        approval_id: field(text, "approval_id")?,
        plan_hash: field(text, "plan_hash")?,
        summary: field(text, "summary")?,
        what: field(text, "what")?,
        why: field(text, "why")?,
        risk: field(text, "risk")?,
        expires_at: field(text, "expires_at")?.parse().ok()?,
        prev_approval_hash: field(text, "prev_approval_hash").unwrap_or_default(),
        typed_confirmation: field(text, "typed_confirmation").unwrap_or_default(),
        status: field(text, "status")?,
        payload: String::new(),
    })
}

fn field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let start = text.find(&needle)? + needle.len();
    let rest = text[start..].trim_start();
    if let Some(rest) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => out.push(chars.next()?),
                '"' => return Some(out),
                _ => out.push(ch),
            }
        }
        return None;
    }
    let end = rest.find([',', '}'])?;
    Some(rest[..end].trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn book() -> (tempfile::TempDir, Book) {
        let dir = tempfile::tempdir().expect("temp");
        let book = Book::open(dir.path()).expect("book");
        (dir, book)
    }

    #[test]
    fn typed_text_is_inside_the_payload_and_cannot_be_reused() {
        let (_dir, book) = book();
        let hash = plan_hash("desk-plan");
        let other = plan_hash("other-plan");
        let row = book
            .create(Ask {
                plan_hash: &hash,
                summary: "buy the plan",
                what: "buy",
                why: "edge",
                risk: "cap",
                expires_at: 9_000_000_000,
                prev_approval_hash: "",
            })
            .expect("create");
        let typed = format!("approve {} {}", &hash[..8], &other[..8]);
        let bound = book
            .bind(&row.approval_id, &typed, 1_700_000_000)
            .expect("bind");
        assert!(bound.payload.contains(&typed));
        assert!(bound.payload.contains(&hash));
        assert_eq!(bound.status, "bound");
        let second = book
            .create(Ask {
                plan_hash: &other,
                summary: "other",
                what: "buy",
                why: "edge",
                risk: "cap",
                expires_at: 9_000_000_000,
                prev_approval_hash: "",
            })
            .expect("second");
        assert_eq!(
            book.bind(&second.approval_id, &typed, 1_700_000_000),
            Err(BindError::Reused)
        );
        assert_eq!(
            book.bind(&second.approval_id, "approve nope", 1_700_000_000),
            Err(BindError::Text)
        );
        assert_eq!(
            book.bind(&row.approval_id, &typed, 1_700_000_000),
            Err(BindError::State)
        );
    }

    #[test]
    fn composer_rejects_unknown_words() {
        assert!(compile_query("show decisions").is_ok());
        assert!(compile_query("slot lag above 2").unwrap().contains("2"));
        assert!(compile_query("decrypt pnl").is_err());
    }

    #[test]
    fn the_tree_does_not_name_a_second_approver() {
        let needles = [
            concat!("SKYE_APPROVER_", "B"),
            concat!("SKYE_APPROVERS_", "REQUIRED"),
            concat!("approver_", "b"),
            concat!("approvers_", "required"),
            concat!("with_", "required"),
            concat!("two ", "approvers"),
            concat!("second ", "approver"),
        ];
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let mut hits = Vec::new();
        walk(&root, &needles, &mut hits);
        assert!(hits.is_empty(), "{hits:?}");
    }
}

fn walk(dir: &std::path::Path, needles: &[&str], hits: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if skip_dir(&name) {
            continue;
        }
        if path.is_dir() {
            walk(&path, needles, hits);
            continue;
        }
        let ext = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
        if !matches!(ext, "rs" | "toml" | "yaml" | "yml" | "md" | "sh" | "html" | "py") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for needle in needles {
            if text.contains(needle) {
                hits.push(format!("{}: {needle}", path.display()));
            }
        }
    }
}

fn skip_dir(name: &str) -> bool {
    if name == "target" || name == ".git" || name == ".skye" {
        return true;
    }
    name.starts_with('.') && name != ".verification" && name != ".github" && name != ".agents"
}
