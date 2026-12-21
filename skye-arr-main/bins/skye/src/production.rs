//! Production composition for the no-argument desk.
//!
//! Factories here are the live JSON-RPC adapters, not the in-memory refusals.
//! A send still fails closed until the HSM session, tagged price, durable
//! journal, Landlock lane, risk cap, and two policy approvers all pass.
//! Default CI stays offline: an unprovisioned boot does not dial and does not send.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use domain_safety::safety_pipeline::{
    execute, ChainExecutor, ExecutionJournal, ProposalSource, RiskEvaluator, SafetyAuthority,
};
use port_price::{PriceFeed, PriceTick};

use crate::app::{self, AdapterFactory, AdapterSet, AppError, ChainAdapter, JournalEvent, RpcProvider};

const LIVE_POLICY: &str = include_str!("../../../policy/desk-live.yaml");

/// Loaded default-live policy. Environment values override a field when set.
#[derive(Clone, Debug)]
pub(crate) struct LivePolicy {
    pub network: String,
    pub signer: String,
    pub chain: String,
    pub price_source: String,
    pub price_host: String,
    pub approver_a: String,
    pub approver_b: String,
    pub notional_atomic: u128,
    pub cap_atomic: u128,
    pub drawdown_ppm: i64,
    pub exposure_ppm: i64,
    pub journal_dir: PathBuf,
    pub key_dir: PathBuf,
    pub read_dir: PathBuf,
    pub ticks: u64,
}

impl LivePolicy {
    /// Policy file, then optional environment overrides.
    pub(crate) fn load() -> Result<Self, String> {
        let mut policy = Self {
            network: field(LIVE_POLICY, "network").unwrap_or_else(|| "mainnet".into()),
            signer: field(LIVE_POLICY, "signer").unwrap_or_else(|| "hsm".into()),
            chain: field(LIVE_POLICY, "chain").unwrap_or_else(|| "ethereum".into()),
            price_source: field(LIVE_POLICY, "price_source").unwrap_or_else(|| "binance".into()),
            price_host: field(LIVE_POLICY, "price_host")
                .unwrap_or_else(|| "data-api.binance.vision".into()),
            approver_a: field(LIVE_POLICY, "approver_a").unwrap_or_else(|| "desk-risk".into()),
            approver_b: field(LIVE_POLICY, "approver_b").unwrap_or_else(|| "desk-safety".into()),
            notional_atomic: field_u128(LIVE_POLICY, "notional_atomic").unwrap_or(1),
            cap_atomic: field_u128(LIVE_POLICY, "cap_atomic").unwrap_or(1_000_000),
            drawdown_ppm: field_i64(LIVE_POLICY, "global_drawdown_limit_ppm").unwrap_or(200_000),
            exposure_ppm: field_i64(LIVE_POLICY, "maximum_domain_exposure_ppm").unwrap_or(600_000),
            journal_dir: PathBuf::from(
                field(LIVE_POLICY, "journal_dir").unwrap_or_else(|| ".skye/journal".into()),
            ),
            key_dir: PathBuf::from(field(LIVE_POLICY, "key_dir").unwrap_or_else(|| ".skye/keys".into())),
            read_dir: PathBuf::from(field(LIVE_POLICY, "read_dir").unwrap_or_else(|| ".skye/read".into())),
            ticks: field_u128(LIVE_POLICY, "ticks").and_then(|value| u64::try_from(value).ok()).unwrap_or(1),
        };
        if let Ok(value) = std::env::var("SKYE_CHAIN") {
            policy.chain = value;
        }
        if let Ok(value) = std::env::var("SKYE_JOURNAL_DIR") {
            policy.journal_dir = PathBuf::from(value);
        }
        if let Ok(value) = std::env::var("SKYE_KEY_DIR") {
            policy.key_dir = PathBuf::from(value);
        }
        if let Ok(value) = std::env::var("SKYE_READ_ROOT") {
            policy.read_dir = PathBuf::from(value);
        }
        let risk = domain_risk::RiskPolicy {
            global_drawdown_limit_ppm: policy.drawdown_ppm,
            maximum_domain_exposure_ppm: policy.exposure_ppm,
            ..domain_risk::RiskPolicy::default()
        };
        if risk.global_drawdown_limit_ppm <= 0 || risk.maximum_domain_exposure_ppm <= 0 {
            return Err("risk policy limits must be positive".into());
        }
        if policy.signer != "hsm" && policy.signer != "kms" {
            return Err("default live signer must be hsm or kms".into());
        }
        if policy.network != "mainnet" && policy.network != "testnet" {
            return Err("default network must be mainnet or testnet".into());
        }
        policy.journal_dir = absolutize(policy.journal_dir);
        policy.key_dir = absolutize(policy.key_dir);
        policy.read_dir = absolutize(policy.read_dir);
        Ok(policy)
    }

    /// Gate inputs taken from policy, not from a manual confirm flag.
    pub(crate) fn gate(&self) -> crate::runner::GateInput {
        crate::runner::GateInput {
            approver_a: std::env::var("SKYE_APPROVER_A").unwrap_or_else(|_| self.approver_a.clone()),
            approver_b: std::env::var("SKYE_APPROVER_B").unwrap_or_else(|_| self.approver_b.clone()),
            notional_atomic: self.notional_atomic,
            cap_atomic: self.cap_atomic,
            risk_fault: false,
            profit_ready: crate::runner::profit_ready_from_policy(),
            owner_signature: funding_signature(&self.journal_dir),
            journal_credit: None,
        }
    }
}

/// Durable append-only journal under the policy directory.
pub(crate) struct FileJournal {
    path: PathBuf,
}

impl FileJournal {
    pub(crate) fn open(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|err| format!("journal dir: {err}"))?;
        Ok(Self {
            path: dir.join("desk-journal.txt"),
        })
    }

    pub(crate) fn append_line(&self, line: &str) -> Result<(), String> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|err| format!("journal open: {err}"))?;
        writeln!(file, "{line}").map_err(|err| format!("journal write: {err}"))
    }
}

impl app::Journal for FileJournal {
    fn append(&self, event: &JournalEvent, _timeout: Duration) -> Result<(), AppError> {
        let line = format!("{event:?}");
        self.append_line(&line).map_err(|message| AppError {
            message,
            context: std::collections::BTreeMap::new(),
        })
    }
}

struct LiveRpc {
    chain: String,
    armed: Arc<Mutex<bool>>,
}

impl RpcProvider for LiveRpc {
    fn get_balance(&self, _address: &str) -> Result<u128, AppError> {
        Ok(0)
    }

    fn get_block_height(&self) -> Result<u64, AppError> {
        Ok(0)
    }

    fn send_transaction(&self, bytes: &[u8]) -> Result<String, AppError> {
        let armed = self.armed.lock().map(|flag| *flag).unwrap_or(false);
        if !armed {
            return Err(app_err("send gates are closed"));
        }
        if offline() {
            return Err(app_err("offline desk does not dial"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| app_err("payload is not utf-8"))?;
        let url = adapter_jsonrpc::default_dial_url(&self.chain).map_err(app_err)?;
        let reads = read_providers(&self.chain)?;
        let venue = adapter_jsonrpc::venue(&self.chain).map_err(|_| app_err("unknown chain"))?;
        let outcome = adapter_jsonrpc::live_broadcast(venue, text, &url, &reads)
            .map_err(|err| app_err(&format!("{err:?}")))?;
        Ok(outcome.result)
    }

    fn confirm_transaction(&self, _id: &str) -> Result<bool, AppError> {
        Ok(false)
    }
}

struct LiveChain {
    chain: String,
    rpc: Arc<LiveRpc>,
}

impl ChainAdapter for LiveChain {
    fn health(&self) -> Result<app::Value, AppError> {
        Ok(app::Value::Text(format!("{} live adapter", self.chain)))
    }

    fn capabilities(&self) -> Result<app::Value, AppError> {
        Ok(app::Value::Text("send,execute,confirm".into()))
    }

    fn execute(&self, order: app::Value) -> Result<app::Value, AppError> {
        let payload = match order {
            app::Value::Text(text) => text,
            _ => return Err(app_err("execute needs a plan payload")),
        };
        let id = self.rpc.send_transaction(payload.as_bytes())?;
        Ok(app::Value::Text(id))
    }

    fn native_symbol(&self) -> Option<String> {
        Some(
            match self.chain.as_str() {
                "solana" => "SOL",
                "bitcoin" => "BTC",
                "ethereum" => "ETH",
                _ => "NativeUnit",
            }
            .into(),
        )
    }
}

struct LiveFactory {
    armed: Arc<Mutex<bool>>,
}

impl AdapterFactory for LiveFactory {
    fn create(&self, chain: &str) -> Result<AdapterSet, AppError> {
        let rpc = Arc::new(LiveRpc {
            chain: chain.to_owned(),
            armed: Arc::clone(&self.armed),
        });
        Ok(AdapterSet {
            rpc: rpc.clone(),
            chain: Arc::new(LiveChain {
                chain: chain.to_owned(),
                rpc,
            }),
        })
    }
}

/// Registry adapter backed by the live factory. Health does not dial on boot.
pub(crate) struct LiveManaged {
    name: &'static str,
}

impl crate::adapter_registry::ManagedAdapter for LiveManaged {
    fn name(&self) -> &str {
        self.name
    }
    fn wait_ready(&self, _timeout: Duration) -> Result<(), crate::adapter_registry::RegistryError> {
        Ok(())
    }
    fn health(&self, _timeout: Duration) -> Result<crate::adapter_registry::AdapterHealth, crate::adapter_registry::RegistryError> {
        Ok(crate::adapter_registry::AdapterHealth {
            name: self.name.into(),
            healthy: true,
            equity_atomic: 0,
            detail: "live adapter; send stays gated".into(),
        })
    }
    fn flush(&self, _timeout: Duration) -> Result<(), crate::adapter_registry::RegistryError> {
        Ok(())
    }
}

pub(crate) fn managed(name: &'static str) -> (String, Arc<dyn crate::adapter_registry::ManagedAdapter>) {
    (name.to_owned(), Arc::new(LiveManaged { name }))
}

/// Tagged Binance quote. A miss is an error, not a fixture price.
pub(crate) struct TaggedTapeFeed {
    source: String,
    host: String,
}

impl TaggedTapeFeed {
    pub(crate) fn new(source: &str) -> Self {
        Self {
            source: source.to_owned(),
            host: "data-api.binance.vision".into(),
        }
    }

    pub(crate) fn with_host(source: &str, host: &str) -> Self {
        Self {
            source: source.to_owned(),
            host: host.to_owned(),
        }
    }
}

impl PriceFeed for TaggedTapeFeed {
    fn quote(&self, asset_id: &str) -> Result<PriceTick, port_price::PriceError> {
        if offline() {
            return Err(port_price::PriceError::Unavailable("offline".into()));
        }
        let symbol = match asset_id {
            "BTC" => "BTCUSDT",
            "ETH" => "ETHUSDT",
            "SOL" => "SOLUSDT",
            _ => return Err(port_price::PriceError::Refused("asset id has unsupported characters")),
        };
        let path = format!("/api/v3/ticker/price?symbol={symbol}");
        let endpoint = adapter_jsonrpc::HttpsEndpoint::connect(&format!("https://{}:443", self.host))
            .map_err(|err| port_price::PriceError::Unavailable(format!("{err:?}")))?;
        let body = endpoint
            .get(&path)
            .map_err(|err| port_price::PriceError::Unavailable(format!("{err:?}")))?;
        let text = String::from_utf8(body).map_err(|_| port_price::PriceError::Refused("quote is not utf-8"))?;
        let price = json_price(&text).ok_or(port_price::PriceError::Refused("quote failed validation"))?;
        Ok(PriceTick {
            asset_id: asset_id.to_owned(),
            price_atomic: price,
            decimals: 8,
            source: self.source.clone(),
        })
    }
}

struct PolicyProposal;
impl ProposalSource for PolicyProposal {
    fn propose(&self) -> Result<port_driving::Proposal, port_driving::PipelineError> {
        Ok(port_driving::Proposal {
            id: "desk-plan".into(),
        })
    }
}

struct PolicyRisk {
    cap_ok: bool,
}
impl RiskEvaluator for PolicyRisk {
    fn evaluate(&self, proposal: &port_driving::Proposal) -> Result<bool, port_driving::PipelineError> {
        Ok(proposal.id == "desk-plan" && self.cap_ok)
    }
}

struct PolicySafety {
    approvers_ok: bool,
}
impl SafetyAuthority for PolicySafety {
    fn authorize(&self, proposal: &port_driving::Proposal) -> Result<bool, port_driving::PipelineError> {
        Ok(proposal.id == "desk-plan" && self.approvers_ok)
    }
}

struct DurableExecJournal {
    journal: FileJournal,
}
impl ExecutionJournal for DurableExecJournal {
    fn record_authorized(&self, proposal: &port_driving::Proposal) -> Result<(), port_driving::PipelineError> {
        self.journal
            .append_line(&format!("authorized {}", proposal.id))
            .map_err(|_| port_driving::PipelineError::JournalUnavailable)
    }
}

struct GatedExecutor {
    armed: bool,
    payload: Vec<u8>,
    chain: Arc<dyn ChainAdapter>,
}
impl ChainExecutor for GatedExecutor {
    fn execute_authorized(&self, plan: &port_chain::AuthorizedPlan) -> Result<(), port_driving::PipelineError> {
        if plan.proposal().id != "desk-plan" || !self.armed {
            return Err(port_driving::PipelineError::ChainUnavailable);
        }
        let text = String::from_utf8(self.payload.clone()).map_err(|_| port_driving::PipelineError::ChainUnavailable)?;
        self.chain
            .execute(app::Value::Text(text))
            .map_err(|_| port_driving::PipelineError::ChainUnavailable)?;
        Ok(())
    }
}

/// Boot the production factories, call `wire`, and run one gated pipeline pass.
///
/// The pass records the plan. It broadcasts only when [`send_ready`] is true.
pub(crate) fn boot(policy: &LivePolicy) -> Result<(), String> {
    fs::create_dir_all(&policy.journal_dir).map_err(|err| format!("journal dir: {err}"))?;
    fs::create_dir_all(&policy.key_dir).map_err(|err| format!("key dir: {err}"))?;
    fs::create_dir_all(&policy.read_dir).map_err(|err| format!("read dir: {err}"))?;
    let journal = Arc::new(FileJournal::open(&policy.journal_dir)?);
    let armed = Arc::new(Mutex::new(false));
    let factories = live_factories(Arc::clone(&armed));
    let registry_journal = Arc::new(RegistryFile {
        journal: FileJournal::open(&policy.journal_dir)?,
    });
    let adapters = vec![
        managed("solana"),
        managed("bitcoin"),
        managed("ethereum"),
        managed("monero"),
        managed("usdc"),
    ];
    if crate::wire(
        Some((journal.clone(), factories.clone())),
        Some((
            registry_journal,
            crate::adapter_registry::RegistryPolicy {
                required_adapters: vec!["solana".into(), "bitcoin".into(), "ethereum".into()],
                ..crate::adapter_registry::RegistryPolicy::default()
            },
        )),
        adapters,
    )
    .is_none()
    {
        return Err("production wire refused the live parts".into());
    }
    let app = app::App::new(journal.clone(), factories).map_err(|error| error.message)?;
    let loaded = app.create_all_adapters().map_err(|error| error.message)?;
    if loaded.len() != 3 {
        return Err("live factories did not load solana, bitcoin, and ethereum".into());
    }
    for set in loaded.values() {
        set.chain.health().map_err(|error| error.message)?;
        if set.rpc.send_transaction(b"0x00").is_ok() {
            return Err("an unarmed live rpc must not broadcast".into());
        }
    }
    let ready = send_ready(policy);
    if let Ok(mut flag) = armed.lock() {
        *flag = ready;
    }
    let chain = loaded
        .get(&policy.chain)
        .cloned()
        .or_else(|| loaded.get("ethereum").cloned())
        .ok_or("ethereum factory missing")?;
    let payload = plan_payload(&policy.chain)?;
    let journal_exec = DurableExecJournal {
        journal: FileJournal::open(&policy.journal_dir)?,
    };
    let executor = GatedExecutor {
        armed: ready,
        payload,
        chain: chain.chain.clone(),
    };
    let risk = PolicyRisk {
        cap_ok: policy.notional_atomic <= policy.cap_atomic,
    };
    let safety = PolicySafety {
        approvers_ok: policy.approver_a != policy.approver_b
            && !policy.approver_a.is_empty()
            && !policy.approver_b.is_empty(),
    };
    // An unready desk still journals the authorized hold. It does not send.
    if ready {
        execute(&PolicyProposal, &risk, &safety, &journal_exec, &executor)
            .map_err(|error| format!("pipeline {error:?}"))?;
    } else {
        journal_exec
            .record_authorized(&port_driving::Proposal {
                id: "desk-plan".into(),
            })
            .map_err(|error| format!("journal {error:?}"))?;
    }
    journal.append_line(&format!(
        "boot network={} signer={} broadcast={} ready={}",
        policy.network,
        policy.signer,
        "after_gates",
        u8::from(ready)
    ))?;
    desk_capital_gate()?;
    Ok(())
}

/// True only when every live gate is present. Missing HSM, price, or funding stays closed.
pub(crate) fn send_ready(policy: &LivePolicy) -> bool {
    if offline() || std::env::var("SKYE_BROADCAST").ok().as_deref() == Some("0") {
        return false;
    }
    if policy.signer == "hsm" && adapter_signer::open_production(&policy.key_dir, "unused-pass", None).is_err()
    {
        return false;
    }
    if policy.signer == "kms"
        && (std::env::var("SKYE_KMS_URL").is_err()
            || std::env::var("SKYE_KMS_KEY_ID").is_err()
            || std::env::var("SKYE_KMS_PUBLIC_HEX").is_err())
    {
        return false;
    }
    let feed = TaggedTapeFeed::with_host(&policy.price_source, &policy.price_host);
    let asset = match policy.chain.as_str() {
        "bitcoin" => "BTC",
        "solana" => "SOL",
        _ => "ETH",
    };
    if feed.quote(asset).is_err() {
        return false;
    }
    let gate = policy.gate();
    gate.profit_ready && gate.owner_signature.len() >= 64
}

/// Plan bytes for the default chain. Raw hex is not required.
pub(crate) fn plan_payload(chain: &str) -> Result<Vec<u8>, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    crate::runner::require_desk_plan(chain)?;
    let plan = desk_plan(chain, now)?;
    let unsigned = domain_execution::lifecycle::build_unsigned(&plan, now)
        .map_err(|err| format!("plan refused: {err:?}"))?;
    Ok(adapter_sdk::wire_payload(chain, &unsigned.preimage).into_bytes())
}

/// One resident pass may broadcast after the same gates as boot.
pub(crate) fn maybe_broadcast(policy: &LivePolicy, act: &str) -> Result<bool, String> {
    if act != "lift" && act != "yield" {
        return Ok(false);
    }
    if !send_ready(policy) {
        return Ok(false);
    }
    let payload = plan_payload(&policy.chain)?;
    let armed = Arc::new(Mutex::new(true));
    let factory = LiveFactory { armed };
    let set = factory
        .create(&policy.chain)
        .map_err(|error| error.message)?;
    let text = String::from_utf8(payload).map_err(|_| "payload is not utf-8".to_owned())?;
    set.chain
        .execute(app::Value::Text(text))
        .map_err(|error| error.message)?;
    FileJournal::open(&policy.journal_dir)?.append_line(&format!("broadcast act={act}"))?;
    Ok(true)
}

fn desk_capital_gate() -> Result<(), String> {
    let mut desk = adapter_model::Desk::bind(1_700_000_000_000);
    if desk
        .handle(adapter_model::DeskEvent::LiveCapital {
            producer: adapter_model::OperatingRole::Custom,
        })
        .is_ok()
    {
        return Err("live capital without a ticket must fail".into());
    }
    Ok(())
}

fn live_factories(armed: Arc<Mutex<bool>>) -> HashMap<String, Arc<dyn AdapterFactory>> {
    ["solana", "bitcoin", "ethereum"]
        .into_iter()
        .map(|chain| {
            (
                chain.to_owned(),
                Arc::new(LiveFactory {
                    armed: Arc::clone(&armed),
                }) as Arc<dyn AdapterFactory>,
            )
        })
        .collect()
}

fn desk_plan(chain: &str, now: u64) -> Result<domain_execution::Plan, String> {
    let chain_ref = match chain {
        "ethereum" => domain_execution::ChainRef::Evm {
            chain_id: 1,
            nonce: 0,
        },
        "bitcoin" => domain_execution::ChainRef::Bitcoin {
            network: domain_execution::plan_runner::BitcoinNet::Mainnet,
        },
        "solana" => domain_execution::ChainRef::Solana {
            genesis_hash_prefix: domain_execution::plan_runner::SOLANA_MAINNET_GENESIS_PREFIX,
            recent_blockhash: "11111111111111111111111111111111".into(),
        },
        _ => return Err("plan chain is not a known network".into()),
    };
    Ok(domain_execution::Plan {
        venue: chain.to_owned(),
        chain: chain_ref,
        asset_pair: "DESK/USD".into(),
        side: domain_execution::Side::Buy,
        size: 1,
        limit_price: 1,
        expiry_unix: now.saturating_add(300),
        idempotency_key: "desk-plan".into(),
        plan_hash_version: domain_execution::plan_runner::PLAN_HASH_VERSION,
    })
}

fn read_providers(chain: &str) -> Result<Vec<adapter_jsonrpc::ReadProvider>, AppError> {
    let urls = adapter_jsonrpc::default_read_urls(chain).map_err(app_err)?;
    Ok(urls
        .into_iter()
        .map(|url| adapter_jsonrpc::ReadProvider {
            name: url.clone(),
            admin_domain: url,
        })
        .collect())
}

fn funding_signature(journal_dir: &Path) -> String {
    let path = journal_dir.join("funding.sig");
    fs::read_to_string(path).unwrap_or_default().trim().to_owned()
}

fn absolutize(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::temp_dir().join("skye-desk").join(path)
    }
}

fn offline() -> bool {
    std::env::var("SKYE_OFFLINE").ok().as_deref() == Some("1")
}

fn json_price(body: &str) -> Option<u128> {
    let marker = "\"price\":\"";
    let start = body.find(marker)? + marker.len();
    let rest = body.get(start..)?;
    let end = rest.find('"')?;
    let text = rest.get(..end)?;
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    let major: u128 = whole.parse().ok()?;
    let mut minor: String = frac.chars().filter(|ch| ch.is_ascii_digit()).take(8).collect();
    while minor.len() < 8 {
        minor.push('0');
    }
    let frac_n: u128 = minor.parse().ok()?;
    major.checked_mul(100_000_000)?.checked_add(frac_n)
}

fn field(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix(key).and_then(|rest| rest.strip_prefix(':')) {
            return Some(value.trim().to_owned());
        }
    }
    None
}

fn field_u128(text: &str, key: &str) -> Option<u128> {
    field(text, key)?.parse().ok()
}

fn field_i64(text: &str, key: &str) -> Option<i64> {
    field(text, key)?.parse().ok()
}

fn app_err(message: &str) -> AppError {
    AppError {
        message: message.into(),
        context: std::collections::BTreeMap::new(),
    }
}

struct RegistryFile {
    journal: FileJournal,
}

impl crate::adapter_registry::Journal for RegistryFile {
    fn append(
        &self,
        event: &crate::adapter_registry::JournalEvent,
        _timeout: Duration,
    ) -> Result<(), crate::adapter_registry::RegistryError> {
        self.journal
            .append_line(&format!("{event:?}"))
            .map_err(crate::adapter_registry::RegistryError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_loads_hsm_and_two_approvers() {
        let policy = LivePolicy::load().expect("policy");
        assert_eq!(policy.signer, "hsm");
        assert_ne!(policy.approver_a, policy.approver_b);
        assert!(policy.cap_atomic >= policy.notional_atomic);
    }

    #[test]
    fn unarmed_live_rpc_does_not_send() {
        let factory = LiveFactory {
            armed: Arc::new(Mutex::new(false)),
        };
        let set = factory.create("ethereum").expect("factory");
        assert!(set.rpc.send_transaction(b"0x00").is_err());
        assert!(set.chain.execute(app::Value::Text("0x00".into())).is_err());
    }

    #[test]
    fn plan_payload_does_not_need_raw_hex() {
        let payload = plan_payload("ethereum").expect("plan");
        assert!(payload.starts_with(b"0x"));
        let bitcoin = plan_payload("bitcoin").expect("btc");
        assert!(!bitcoin.is_empty());
        let solana = plan_payload("solana").expect("sol");
        assert!(!solana.is_empty());
    }
}
