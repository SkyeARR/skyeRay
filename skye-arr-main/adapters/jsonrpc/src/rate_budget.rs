//! Public-endpoint budget. The numbers come from [`VAULT_TEXT`].
//!
//! Sustainable rate is `(limit * safety) / window` with safety `1/2`, in
//! integer micro-requests per second (`req/s * 1_000_000`). A quota group is
//! one counter even when two URLs name it. "No published limit" is the desk
//! ceiling in the vault, not infinity. A call that would pass
//! `floor(limit * safety)` in the open window is refused before the dial.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::RpcClientError;

/// Compiled vault. The policy file is the source.
pub(crate) const VAULT_TEXT: &str = include_str!("../../../policy/desk-vault.sops.yaml");
/// Micro-requests. `5 req/s` is `5_000_000`.
pub(crate) const RATE_SCALE: u128 = 1_000_000;
const SAFETY_DEN: u128 = 2;

/// Where the desk points when the operator does not override it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pathway {
    /// `mainnet`.
    pub network: String,
    /// `hsm`. Key material is a reference, not bytes in this file.
    pub signer: String,
    /// `unopened` until a token is actually present.
    pub hsm_token: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Endpoint {
    host: String,
    chain: String,
    network: String,
    quota_group: String,
    limit_requests: u128,
    window_seconds: u64,
    method_limit_requests: Option<u128>,
    method_window_seconds: Option<u64>,
    dialable: bool,
}

struct Vault {
    pathway: Pathway,
    endpoints: Vec<Endpoint>,
}

thread_local! {
    static LEDGER: RefCell<BTreeMap<String, Bucket>> = const { RefCell::new(BTreeMap::new()) };
}

/// Default pathway. Mainnet, HSM yaml, token not claimed open.
pub fn default_pathway() -> Result<Pathway, &'static str> {
    Ok(parsed()?.pathway)
}

/// Dialable mainnet origins for `chain`, each with port 443.
pub fn default_read_urls(chain: &str) -> Result<Vec<String>, &'static str> {
    let vault = parsed()?;
    let urls = vault
        .endpoints
        .iter()
        .filter(|item| item.chain == chain && item.network == "mainnet" && item.dialable)
        .map(|item| format!("https://{}:443", item.host))
        .collect::<Vec<_>>();
    if urls.is_empty() {
        return Err("no dialable mainnet endpoint");
    }
    Ok(urls)
}

/// First dialable mainnet origin for `ethereum`, `bitcoin`, or `solana`, with port 443.
pub fn default_dial_url(chain: &str) -> Result<String, &'static str> {
    let vault = parsed()?;
    let host = vault
        .endpoints
        .iter()
        .find(|item| item.chain == chain && item.network == "mainnet" && item.dialable)
        .map(|item| item.host.as_str())
        .ok_or("no dialable mainnet endpoint")?;
    Ok(format!("https://{host}:443"))
}

/// `floor(limit * 1/2)`.
pub fn calls_per_window(limit_requests: u128) -> u128 {
    limit_requests / SAFETY_DEN
}

/// `(limit * 1_000_000) / (window * 2)`.
pub fn sustainable_scaled(limit_requests: u128, window_seconds: u64) -> Option<u128> {
    if window_seconds == 0 {
        return None;
    }
    limit_requests
        .checked_mul(RATE_SCALE)?
        .checked_div(u128::from(window_seconds).checked_mul(SAFETY_DEN)?)
}

/// `window - (now mod window)`. A zero window does not wait.
pub fn reset_wait(window_seconds: u64, now_seconds: u64) -> u64 {
    if window_seconds == 0 {
        return 0;
    }
    window_seconds - (now_seconds % window_seconds)
}

/// One rate per quota group. A repeated group does not add capacity.
pub fn distinct_rates(groups: &[(&str, u128)]) -> Vec<u128> {
    let mut seen = BTreeMap::<&str, u128>::new();
    for (group, rate) in groups {
        seen.entry(*group).or_insert(*rate);
    }
    seen.into_values().collect()
}

/// Smallest number of rates, largest first, whose sum reaches `demand`.
/// `None` when the set cannot.
pub fn urls_needed(rates: &[u128], demand: u128) -> Option<usize> {
    if demand == 0 {
        return Some(0);
    }
    let mut ordered = rates.to_vec();
    ordered.sort_unstable_by(|left, right| right.cmp(left));
    let mut sum = 0u128;
    for (index, rate) in ordered.iter().enumerate() {
        sum = sum.saturating_add(*rate);
        if sum >= demand {
            return Some(index + 1);
        }
    }
    None
}

/// Refuse the dial when this host is outside the vault or the window is spent.
pub(crate) fn admit_host(host: &str, method: &str, now_seconds: u64) -> Result<(), RpcClientError> {
    if let Some(endpoint) = infura_ceiling(host) {
        return admit_endpoint(&endpoint, method, now_seconds);
    }
    let vault = parsed().map_err(|_| RpcClientError::Refused("desk vault did not parse"))?;
    let endpoint = vault
        .endpoints
        .iter()
        .find(|item| item.host == host)
        .ok_or(RpcClientError::Refused("endpoint is not in the desk vault"))?;
    admit_endpoint(endpoint, method, now_seconds)
}

fn admit_endpoint(endpoint: &Endpoint, method: &str, now_seconds: u64) -> Result<(), RpcClientError> {
    let cap = calls_per_window(endpoint.limit_requests);
    let method_cap = endpoint.method_limit_requests.map(calls_per_window);
    let method_window = endpoint.method_window_seconds.unwrap_or(endpoint.window_seconds);
    LEDGER.with(|ledger| {
        let mut ledger = ledger.borrow_mut();
        let bucket = ledger.entry(endpoint.quota_group.clone()).or_default();
        bucket.roll(now_seconds, endpoint.window_seconds);
        if bucket.used >= cap {
            let wait = reset_wait(endpoint.window_seconds, now_seconds);
            return Err(RpcClientError::Unavailable(format!(
                "rate budget closed; wait {wait}s"
            )));
        }
        if let Some(method_cap) = method_cap {
            let slot = bucket.methods.entry(method.to_owned()).or_default();
            if now_seconds.saturating_sub(slot.0) >= method_window {
                *slot = (now_seconds, 0);
            }
            if slot.1 >= method_cap {
                let wait = reset_wait(method_window, now_seconds);
                return Err(RpcClientError::Unavailable(format!(
                    "method budget closed; wait {wait}s"
                )));
            }
            slot.1 = slot.1.saturating_add(1);
        }
        bucket.used = bucket.used.saturating_add(1);
        Ok(())
    })
}

#[derive(Default)]
struct Bucket {
    start: u64,
    used: u128,
    methods: BTreeMap<String, (u64, u128)>,
}

impl Bucket {
    fn roll(&mut self, now: u64, window: u64) {
        if window == 0 || now.saturating_sub(self.start) >= window || now < self.start {
            self.start = now;
            self.used = 0;
            self.methods.clear();
        }
    }
}

fn infura_ceiling(host: &str) -> Option<Endpoint> {
    if host != "mainnet.infura.io" {
        return None;
    }
    let configured = std::env::var("SKYE_INFURA_URL").ok()?;
    if host_of(&configured).as_deref() != Some(host) {
        return None;
    }
    Some(Endpoint {
        host: host.to_owned(),
        chain: "ethereum".into(),
        network: "mainnet".into(),
        quota_group: "infura-mainnet".into(),
        limit_requests: 10,
        window_seconds: 10,
        method_limit_requests: None,
        method_window_seconds: None,
        dialable: true,
    })
}

fn parsed() -> Result<Vault, &'static str> {
    static TABLE: OnceLock<Result<Vault, &'static str>> = OnceLock::new();
    match TABLE.get_or_init(|| parse_vault(VAULT_TEXT)) {
        Ok(vault) => Ok(vault.clone()),
        Err(err) => Err(*err),
    }
}

fn parse_vault(text: &str) -> Result<Vault, &'static str> {
    let mut network = String::new();
    let mut signer = String::new();
    let mut hsm_token = String::new();
    let mut chain = String::new();
    let mut net = String::new();
    let mut endpoints = Vec::new();
    let mut current: Option<Endpoint> = None;
    let mut section = "";
    for raw in text.lines() {
        let line = strip_comment(raw);
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with("pathway:") {
            finish(&mut current, &mut endpoints);
            section = "pathway";
            continue;
        }
        if line.starts_with("addresses:") || line.starts_with("secrets:") || line.starts_with("rate_budget:") {
            finish(&mut current, &mut endpoints);
            section = "other";
            continue;
        }
        if line.starts_with("endpoints:") {
            finish(&mut current, &mut endpoints);
            section = "endpoints";
            continue;
        }
        if section == "pathway" {
            if let Some((key, value)) = field(line) {
                match key {
                    "default_network" => network = value,
                    "signer" => signer = value,
                    "hsm_token" => hsm_token = value,
                    _ => {}
                }
            }
            continue;
        }
        if section != "endpoints" {
            continue;
        }
        if let Some(name) = section_name(line, 2) {
            finish(&mut current, &mut endpoints);
            chain = name;
            continue;
        }
        if let Some(name) = section_name(line, 4) {
            finish(&mut current, &mut endpoints);
            net = name;
            continue;
        }
        let trimmed = line.trim();
        if let Some(url) = trimmed.strip_prefix("- url:") {
            finish(&mut current, &mut endpoints);
            let url = clean(url);
            current = Some(Endpoint {
                host: host_of(&url).ok_or("desk vault did not parse")?,
                chain: chain.clone(),
                network: net.clone(),
                quota_group: String::new(),
                limit_requests: 0,
                window_seconds: 0,
                method_limit_requests: None,
                method_window_seconds: None,
                dialable: false,
            });
            continue;
        }
        if let Some(endpoint) = current.as_mut()
            && let Some((key, value)) = field(line)
        {
            match key {
                "quota_group" => endpoint.quota_group = value,
                "limit_requests" => {
                    endpoint.limit_requests = value.parse().map_err(|_| "desk vault did not parse")?;
                }
                "window_seconds" => {
                    endpoint.window_seconds = value.parse().map_err(|_| "desk vault did not parse")?;
                }
                "method_limit_requests" => {
                    endpoint.method_limit_requests =
                        Some(value.parse().map_err(|_| "desk vault did not parse")?);
                }
                "method_window_seconds" => {
                    endpoint.method_window_seconds =
                        Some(value.parse().map_err(|_| "desk vault did not parse")?);
                }
                "dialable" => endpoint.dialable = value == "yes",
                _ => {}
            }
        }
    }
    finish(&mut current, &mut endpoints);
    if network != "mainnet" || signer != "hsm" || hsm_token.is_empty() || endpoints.is_empty() {
        return Err("desk vault did not parse");
    }
    if endpoints.iter().any(|item| item.quota_group.is_empty() || item.window_seconds == 0 || item.host.is_empty()) {
        return Err("desk vault did not parse");
    }
    Ok(Vault {
        pathway: Pathway { network, signer, hsm_token },
        endpoints,
    })
}

fn finish(current: &mut Option<Endpoint>, endpoints: &mut Vec<Endpoint>) {
    if let Some(endpoint) = current.take() {
        endpoints.push(endpoint);
    }
}

fn section_name(line: &str, indent: usize) -> Option<String> {
    let prefix = " ".repeat(indent);
    let rest = line.strip_prefix(&prefix)?;
    if rest.starts_with(' ') || rest.starts_with('-') {
        return None;
    }
    let name = rest.strip_suffix(':')?.trim();
    if name.is_empty() || name.contains(' ') {
        return None;
    }
    Some(name.to_owned())
}

fn field(line: &str) -> Option<(&str, String)> {
    let trimmed = line.trim().strip_prefix("- ").unwrap_or(line.trim());
    if trimmed.starts_with('-') {
        return None;
    }
    let (key, value) = trimmed.split_once(':')?;
    let key = key.trim();
    if key.is_empty() || key.contains(' ') {
        return None;
    }
    Some((key, clean(value)))
}

fn clean(value: &str) -> String {
    let value = value.trim().trim_matches('"');
    value.to_owned()
}

fn strip_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        ""
    } else {
        line
    }
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#', ':']).next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

/// Unix seconds. A clock before the epoch counts as zero.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

impl Clone for Vault {
    fn clone(&self) -> Self {
        Self {
            pathway: self.pathway.clone(),
            endpoints: self.endpoints.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solana_official_rate_is_five_per_second_and_groups_do_not_double() {
        assert_eq!(sustainable_scaled(100, 10), Some(5_000_000));
        assert_eq!(sustainable_scaled(40, 10), Some(2_000_000));
        assert_eq!(calls_per_window(100), 50);
        assert_eq!(calls_per_window(40), 20);
        assert_eq!(sustainable_scaled(25, 1), Some(12_500_000));
        assert_eq!(sustainable_scaled(5, 1), Some(2_500_000));
        assert_eq!(sustainable_scaled(200, 86_400), Some(1_157));
        assert_eq!(sustainable_scaled(10, 10), Some(500_000));
        assert_eq!(reset_wait(10, 3), 7);
        assert_eq!(reset_wait(10, 10), 10);
        let doubled = distinct_rates(&[("solana-labs", 5_000_000), ("solana-labs", 5_000_000)]);
        assert_eq!(doubled, vec![5_000_000]);
        let rates = distinct_rates(&[
            ("solana-labs", 5_000_000),
            ("solana-publicnode", 500_000),
        ]);
        assert_eq!(urls_needed(&rates, 5_000_000), Some(1));
        assert_eq!(urls_needed(&rates, 5_000_001), Some(2));
        assert_eq!(urls_needed(&rates, 6_000_000), None);
        assert_eq!(urls_needed(&rates, 0), Some(0));
        assert!(VAULT_TEXT.contains("sustainable_rps"));
        assert!(VAULT_TEXT.contains("expected_value(call) > token_cost_per_call"));
        assert!(!VAULT_TEXT.contains("infura.io/v3/"));
        assert!(!VAULT_TEXT.contains("BEGIN PRIVATE"));
    }

    #[test]
    fn default_pathway_is_mainnet_hsm_and_unknown_hosts_do_not_dial() {
        let pathway = default_pathway().expect("vault");
        assert_eq!(pathway.network, "mainnet");
        assert_eq!(pathway.signer, "hsm");
        assert_eq!(pathway.hsm_token, "unopened");
        assert_eq!(
            default_dial_url("ethereum").expect("eth"),
            "https://ethereum-rpc.publicnode.com:443"
        );
        assert_eq!(
            default_dial_url("solana").expect("sol"),
            "https://api.mainnet-beta.solana.com:443"
        );
        assert_eq!(
            default_dial_url("bitcoin").expect("btc"),
            "https://bitcoin-rpc.publicnode.com:443"
        );
        let vault = parsed().expect("vault");
        assert!(vault.endpoints.iter().any(|item| item.host == "1rpc.io" && !item.dialable));
        assert!(vault.endpoints.iter().any(|item| item.host == "solana.leorpc.com" && !item.dialable));
        assert!(vault.endpoints.iter().any(|item| {
            item.host == "api.mainnet-beta.solana.com" && item.quota_group == "solana-labs" && item.limit_requests == 100
        }));
        assert!(admit_host("rpc.example", "eth_chainId", 1_700_000_000).is_err());
        assert!(admit_host("ethereum-rpc.publicnode.com", "eth_chainId", 1_700_000_000).is_ok());
        assert!(VAULT_TEXT.contains("0x21f613f5a46c992724a1b98abe05429ec2a1e229"));
        assert!(VAULT_TEXT.contains("bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk"));
        assert!(VAULT_TEXT.contains("hsm://desk/signer"));
    }

    #[test]
    fn a_window_closes_at_the_safety_floor_and_a_method_cap_is_tighter() {
        let host = "solana-rpc.publicnode.com";
        let now = 1_900_000_000;
        for _ in 0..5 {
            assert!(admit_host(host, "getSlot", now).is_ok());
        }
        let closed = admit_host(host, "getSlot", now);
        assert!(closed.is_err());
        assert!(admit_host(host, "getSlot", now + 10).is_ok());

        let sol = "api.mainnet-beta.solana.com";
        let at = 2_000_000_000;
        for _ in 0..20 {
            assert!(admit_host(sol, "getSlot", at).is_ok());
        }
        assert!(admit_host(sol, "getSlot", at).is_err());
        assert!(admit_host(sol, "getBalance", at).is_ok());
    }
}
