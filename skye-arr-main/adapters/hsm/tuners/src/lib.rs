//! Flag list and spoken commands for the desk.
//!
//! The names live in `adapters/hsm/FLAGS.toml`. The action words live in
//! `adapters/hsm/phrases.toml`. Callers read them here.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroize;

static VENUE_SIDE: Mutex<Option<String>> = Mutex::new(None);

const FLAGS_TOML: &str = include_str!("../../FLAGS.toml");
const PHRASES_TOML: &str = include_str!("../../phrases.toml");

/// One flag from `FLAGS.toml`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flag {
    /// Environment name, `SKYE_...`.
    pub name: &'static str,
    /// What the operator is setting.
    pub purpose: &'static str,
}

/// Spoken desk action. `skye` and `ray` name the same action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Boot the resident loop on skye. Paper loop on ray.
    Run,
    /// Set the plan side to buy.
    Buy,
    /// Set the plan side to sell.
    Sell,
    /// One live send on skye. No order on ray.
    Trade,
    /// Set the hold and do not broadcast.
    Hold,
    /// Dial chain health and do not send.
    Health,
    /// Dial the desk address balance and do not send.
    Balance,
    /// Dial health, dial balance, then print the signer provision line.
    Check,
    /// Delete `.skye/hold` when it is present.
    Release,
}

/// Every flag in `FLAGS.toml`, in file order.
pub fn flags() -> Vec<Flag> {
    let mut out = Vec::new();
    for line in FLAGS_TOML.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, purpose)) = line.split_once('|') else {
            continue;
        };
        out.push(Flag {
            name: intern(name.trim()),
            purpose: intern(purpose.trim()),
        });
    }
    out
}

/// Read one listed flag. An unknown name returns nothing.
pub fn get(name: &str) -> Option<String> {
    if !known(name) {
        return None;
    }
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// True when the name is in `FLAGS.toml`.
pub fn known(name: &str) -> bool {
    flags().iter().any(|flag| flag.name == name)
}

/// PKCS#11 module path, when the operator set one.
pub fn pkcs11_module() -> Option<PathBuf> {
    get("SKYE_PKCS11_MODULE").map(PathBuf::from)
}

/// Extra module paths.
pub fn pkcs11_replicas() -> Vec<PathBuf> {
    let Some(raw) = get("SKYE_PKCS11_MODULES") else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// True when a PIN is set. The PIN is not returned to logs.
pub fn pkcs11_pin_present() -> bool {
    get("SKYE_PKCS11_PIN").is_some()
}

/// Borrow the PIN for one call, then clear it.
pub fn with_pin<T>(use_pin: impl FnOnce(&[u8]) -> T) -> Option<T> {
    let mut pin = get("SKYE_PKCS11_PIN")?.into_bytes();
    let value = use_pin(&pin);
    pin.zeroize();
    Some(value)
}

/// Session count, clamped to 1..=16. Default 4.
pub fn pkcs11_pool() -> usize {
    get("SKYE_PKCS11_POOL")
        .and_then(|value| value.parse().ok())
        .unwrap_or(4)
        .clamp(1, 16)
}

/// Key label, or the desk default.
pub fn label(name: &str, default_label: &str) -> String {
    get(name).unwrap_or_else(|| default_label.to_owned())
}

/// Token label. Default `skye-desk`.
pub fn token_label() -> String {
    get("SKYE_PKCS11_TOKEN_LABEL").unwrap_or_else(|| "skye-desk".to_owned())
}

/// The owner name. `SKYE_OWNER` wins. `SKYE_APPROVER_A` is the legacy name.
pub fn owner_name() -> Option<String> {
    get("SKYE_OWNER").or_else(|| get("SKYE_APPROVER_A"))
}

/// Owner certificate fingerprint, 32 bytes.
pub fn owner_fingerprint() -> Option<[u8; 32]> {
    let text = get("SKYE_OWNER_FP")?;
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let word = std::str::from_utf8(chunk).ok()?;
        out[index] = u8::from_str_radix(word, 16).ok()?;
    }
    Some(out)
}

/// Owner grant expiry.
pub fn owner_expiry() -> Option<u64> {
    get("SKYE_OWNER_EXPIRY")?.parse().ok()
}

/// True when the owner grant is present and still in the future.
pub fn owner_ready(now: u64) -> bool {
    match (owner_name(), owner_fingerprint(), owner_expiry()) {
        (Some(name), Some(_), Some(expiry)) => !name.is_empty() && name.len() <= 64 && expiry > now,
        _ => false,
    }
}

/// Unix time. A clock error is zero, which fails the owner expiry check.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Hold file. Present means do not send.
pub fn hold_path() -> PathBuf {
    get("SKYE_HOLD_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".skye/hold"))
}

/// True when the operator asked the desk to hold.
pub fn held() -> bool {
    get("SKYE_BROADCAST").as_deref() == Some("0") || hold_path().is_file()
}

/// Spoken buy or sell. The environment flag is the fallback.
pub fn set_venue_side(side: &str) {
    if let Ok(mut slot) = VENUE_SIDE.lock() {
        *slot = Some(side.to_owned());
    }
}

/// `BUY` or `SELL`.
pub fn venue_side() -> String {
    if let Ok(slot) = VENUE_SIDE.lock()
        && let Some(side) = slot.clone()
    {
        return side;
    }
    get("SKYE_VENUE_SIDE").unwrap_or_else(|| "BUY".into())
}

/// True when the process must not dial.
pub fn offline() -> bool {
    get("SKYE_OFFLINE").as_deref() == Some("1")
}

/// Write or remove the hold file for a spoken command.
pub fn set_hold(path: &Path, hold: bool) -> Result<(), String> {
    if hold {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        std::fs::write(path, b"hold\n").map_err(|err| err.to_string())
    } else if path.exists() {
        std::fs::remove_file(path).map_err(|err| err.to_string())
    } else {
        Ok(())
    }
}

/// Resolve a spoken command. Unknown words return nothing.
pub fn resolve(words: &[impl AsRef<str>]) -> Option<Action> {
    let spoken = tokenize(words);
    if spoken.is_empty() {
        return None;
    }
    for line in PHRASES_TOML.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('|').map(str::trim);
        let Some(action) = parts.next() else {
            continue;
        };
        let Some(_what) = parts.next() else {
            continue;
        };
        for phrase in parts {
            if tokenize(&[phrase]) == spoken {
                return action_of(action.trim());
            }
        }
    }
    None
}

/// Lowercase words. Punctuation is a separator.
pub fn tokenize(words: &[impl AsRef<str>]) -> Vec<String> {
    let mut out = Vec::new();
    for word in words {
        let mut current = String::new();
        for byte in word.as_ref().bytes() {
            if byte.is_ascii_alphanumeric() {
                current.push((byte as char).to_ascii_lowercase());
            } else if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
        }
        if !current.is_empty() {
            out.push(current);
        }
    }
    out
}

fn action_of(name: &str) -> Option<Action> {
    match name {
        "run" => Some(Action::Run),
        "buy" => Some(Action::Buy),
        "sell" => Some(Action::Sell),
        "trade" => Some(Action::Trade),
        "hold" => Some(Action::Hold),
        "health" => Some(Action::Health),
        "balance" => Some(Action::Balance),
        "check" => Some(Action::Check),
        "release" => Some(Action::Release),
        _ => None,
    }
}

fn intern(value: &str) -> &'static str {
    Box::leak(value.to_owned().into_boxed_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_file_lists_the_owner_and_the_token() {
        let names: Vec<_> = flags().into_iter().map(|flag| flag.name).collect();
        assert!(names.contains(&"SKYE_APPROVER_A_FP"));
        assert!(names.contains(&"SKYE_PKCS11_MODULE"));
        assert!(names.contains(&"SKYE_OFFLINE"));
        assert!(names.contains(&"SKYE_SIDE"));
        assert!(names.iter().all(|name| name.starts_with("SKYE_")));
        assert!(!known("NOT_A_FLAG"));
        assert!(get("NOT_A_FLAG").is_none());
    }

    #[test]
    fn skye_and_ray_share_the_action_words() {
        assert_eq!(resolve(&["skye", "run"]), Some(Action::Run));
        assert_eq!(resolve(&["ray", "buy"]), Some(Action::Buy));
        assert_eq!(resolve(&["RAY", "SELL"]), Some(Action::Sell));
        assert_eq!(resolve(&["skye", "trade"]), Some(Action::Trade));
        assert_eq!(resolve(&["do", "not", "send"]), Some(Action::Hold));
        assert_eq!(resolve(&["show", "health"]), Some(Action::Health));
        assert_eq!(resolve(&["run"]), Some(Action::Run));
        assert_eq!(resolve(&["buy"]), Some(Action::Buy));
        assert_eq!(resolve(&["balance"]), Some(Action::Balance));
        assert_eq!(resolve(&["check"]), Some(Action::Check));
        assert_eq!(resolve(&["release"]), Some(Action::Release));
        assert!(resolve(&["please", "hack"]).is_none());
    }
}
