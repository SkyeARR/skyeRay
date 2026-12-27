//! Trading runner. Dry-run is the path tests use. Live mode calls the
//! broadcast callback only after risk, safety, the journal, and the signer.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

#[cfg(test)]
use adapter_price::FixturePriceFeed;
use domain_capital::{ExecutionMode, LiveCapital};
use domain_safety::safety_pipeline::{
    ChainExecutor, ExecutionJournal, ProposalSource, RiskEvaluator, SafetyAuthority, execute,
};
use port_chain::AuthorizedPlan;
use port_driving::{PipelineError, Proposal};
use port_price::PriceFeed;
use port_signer::PortSigner;

const PLAN_ID: &str = "desk-plan";

static PLAN_SIDE: AtomicU8 = AtomicU8::new(0);

/// `SKYE BUY` / `RAY BUY` and `SKYE SELL` / `RAY SELL` set this.
/// It does not touch the environment and it does not broadcast.
pub(crate) fn set_plan_side(side: domain_execution::Side) {
    PLAN_SIDE.store(
        match side {
            domain_execution::Side::Buy => 1,
            domain_execution::Side::Sell => 2,
        },
        Ordering::SeqCst,
    );
}

pub(crate) fn plan_side() -> domain_execution::Side {
    match PLAN_SIDE.load(Ordering::SeqCst) {
        2 => domain_execution::Side::Sell,
        1 => domain_execution::Side::Buy,
        _ => match std::env::var("SKYE_SIDE").ok().as_deref() {
            Some("sell") | Some("SELL") => domain_execution::Side::Sell,
            _ => domain_execution::Side::Buy,
        },
    }
}

/// Build the desk plan and refuse it when a required field is missing or expired.
pub(crate) fn require_desk_plan(chain_name: &str) -> Result<(), String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let chain = match chain_name {
        "ethereum" => domain_execution::ChainRef::Evm {
            chain_id: 1,
            nonce: 0,
        },
        "bitcoin" => domain_execution::ChainRef::Bitcoin {
            network: domain_execution::plan_runner::BitcoinNet::Mainnet,
        },
        "solana" => domain_execution::ChainRef::Solana {
            genesis_hash_prefix: domain_execution::plan_runner::SOLANA_MAINNET_GENESIS_PREFIX,
            recent_blockhash: std::env::var("SKYE_SOL_BLOCKHASH")
                .unwrap_or_else(|_| "11111111111111111111111111111111".into()),
        },
        _ => return Err("plan chain is not a known network".into()),
    };
    let size = std::env::var("SKYE_PLAN_SIZE")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1);
    let limit_price = std::env::var("SKYE_PLAN_LIMIT")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1);
    let expiry_unix = std::env::var("SKYE_PLAN_EXPIRY")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(now.saturating_add(300));
    let idempotency_key =
        std::env::var("SKYE_IDEMPOTENCY_KEY").unwrap_or_else(|_| PLAN_ID.to_owned());
    let plan = domain_execution::Plan {
        venue: chain_name.to_owned(),
        chain,
        asset_pair: std::env::var("SKYE_ASSET_PAIR").unwrap_or_else(|_| "DESK/USD".into()),
        side: plan_side(),
        size,
        limit_price,
        expiry_unix,
        idempotency_key,
        plan_hash_version: domain_execution::plan_runner::PLAN_HASH_VERSION,
    };
    plan.validate(now)
        .map_err(|err| format!("plan refused: {err:?}"))
}

#[cfg(test)]
mod plan_tests {
    use super::{require_desk_plan, set_plan_side};

    #[test]
    fn desk_plan_accepts_the_default_networks() {
        assert!(require_desk_plan("ethereum").is_ok());
        assert!(require_desk_plan("bitcoin").is_ok());
        assert!(require_desk_plan("solana").is_ok());
        assert!(require_desk_plan("mock").is_err());
    }

    #[test]
    fn a_sell_side_still_validates() {
        set_plan_side(domain_execution::Side::Sell);
        assert!(require_desk_plan("ethereum").is_ok());
        set_plan_side(domain_execution::Side::Buy);
    }
}

#[derive(Debug)]
pub(crate) struct DeskOutcome {
    pub sent_attempts: usize,
    pub price_atomic: u128,
    pub key_id: String,
}

/// Owner gate and the notional cap. An empty owner is a safety denial.
/// `approvers_required` 1 is one person. 2 still demands two distinct names.
pub(crate) struct GateInput {
    /// Operator name. One is enough when `approvers_required` is 1.
    pub approver_a: String,
    /// Second name. Used only when `approvers_required` is 2.
    pub approver_b: String,
    /// 1 or 2. Zero is not a value this struct accepts from policy.
    pub approvers_required: u8,
    /// Size the risk check compares with the cap.
    pub notional_atomic: u128,
    /// Maximum notional. A larger size is a risk rejection.
    pub cap_atomic: u128,
    /// When true, risk returns unavailable instead of a boolean.
    pub risk_fault: bool,
    /// Live send requires the 10% all-in gate and a frozen decision hash.
    /// Dry-run ignores this flag.
    pub profit_ready: bool,
    /// Owner funding signature, hex. Live refuses when this is missing.
    pub owner_signature: String,
    /// Journal credit for the epoch. `None` uses the notional, which balances.
    /// A different credit freezes the desk before broadcast.
    pub journal_credit: Option<u64>,
}

impl GateInput {
    /// Environment values. A missing name stays empty and fails closed.
    pub(crate) fn from_env() -> Self {
        Self {
            approver_a: std::env::var("SKYE_OWNER")
                .or_else(|_| std::env::var("SKYE_APPROVER_A"))
                .unwrap_or_default(),
            approver_b: std::env::var("SKYE_APPROVER_B").unwrap_or_default(),
            approvers_required: match std::env::var("SKYE_APPROVERS_REQUIRED") {
                Ok(value) if value == "2" => 2,
                _ => 1,
            },
            notional_atomic: env_u128("SKYE_NOTIONAL_ATOMIC").unwrap_or(1),
            cap_atomic: env_u128("SKYE_CAP_ATOMIC").unwrap_or(u128::MAX / 4),
            risk_fault: false,
            profit_ready: profit_from_env(),
            owner_signature: std::env::var("SKYE_OWNER_SIG").unwrap_or_default(),
            journal_credit: env_u128("SKYE_JOURNAL_CREDIT")
                .and_then(|value| u64::try_from(value).ok()),
        }
    }

    fn open_pair(&self) -> bool {
        let name = self.approver_a.trim();
        let other = self.approver_b.trim();
        let name_ok = !name.is_empty() && name.len() <= 64;
        if self.approvers_required <= 1 {
            return name_ok;
        }
        name_ok && !other.is_empty() && other.len() <= 64 && name != other
    }
}

/// Opens after three consecutive gate failures and then refuses.
pub(crate) struct GateBreaker {
    consecutive: u8,
}

impl GateBreaker {
    /// Closed breaker.
    pub(crate) fn new() -> Self {
        Self { consecutive: 0 }
    }

    fn open(&self) -> bool {
        self.consecutive >= 3
    }

    fn success(&mut self) {
        self.consecutive = 0;
    }

    fn fail(&mut self) {
        self.consecutive = self.consecutive.saturating_add(1);
    }
}

struct CompoundRisk {
    price_ok: bool,
    notional: u128,
    cap: u128,
    fault: bool,
    mode: ExecutionMode,
    profit_ok: bool,
}

impl RiskEvaluator for CompoundRisk {
    fn evaluate(&self, proposal: &Proposal) -> Result<bool, PipelineError> {
        if proposal.id != PLAN_ID {
            return Ok(false);
        }
        if self.fault {
            return Err(PipelineError::RiskUnavailable);
        }
        if !self.price_ok || self.notional > self.cap {
            return Ok(false);
        }
        if self.mode == ExecutionMode::Live && !self.profit_ok {
            return Ok(false);
        }
        Ok(true)
    }
}

struct DualSafety {
    approvers_ok: bool,
}

impl SafetyAuthority for DualSafety {
    fn authorize(&self, proposal: &Proposal) -> Result<bool, PipelineError> {
        Ok(proposal.id == PLAN_ID && self.approvers_ok)
    }
}

struct FixedProposal;
impl ProposalSource for FixedProposal {
    fn propose(&self) -> Result<Proposal, PipelineError> {
        Ok(Proposal {
            id: PLAN_ID.to_owned(),
        })
    }
}

struct MemoryJournal(Mutex<Vec<String>>);
impl ExecutionJournal for MemoryJournal {
    fn record_authorized(&self, proposal: &Proposal) -> Result<(), PipelineError> {
        match self.0.lock() {
            Ok(mut ids) => {
                ids.push(proposal.id.clone());
                Ok(())
            }
            Err(_) => Err(PipelineError::JournalUnavailable),
        }
    }
}

/// Caller-supplied broadcast. The mutex lets `ChainExecutor` share the closure.
type BroadcastHook<'a> = Mutex<&'a mut dyn FnMut(&[u8]) -> Result<(), String>>;

struct CallbackExec<'a> {
    payload: &'a [u8],
    calls: &'a AtomicUsize,
    callback: BroadcastHook<'a>,
}

impl ChainExecutor for CallbackExec<'_> {
    fn execute_authorized(&self, plan: &AuthorizedPlan) -> Result<(), PipelineError> {
        if plan.proposal().id != PLAN_ID {
            return Err(PipelineError::ChainUnavailable);
        }
        let mut callback = self
            .callback
            .lock()
            .map_err(|_| PipelineError::ChainUnavailable)?;
        (*callback)(self.payload).map_err(|_| PipelineError::ChainUnavailable)?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

pub(crate) fn run_plan(
    mode: ExecutionMode,
    signer: impl PortSigner,
    price: &(impl PriceFeed + ?Sized),
    asset: &str,
    payload: &[u8],
    pass: &mut GatePass<'_>,
    broadcast: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<DeskOutcome, String> {
    if pass.breaker.open() {
        return Err("circuit breaker is open".into());
    }
    treasury_before_send(mode, pass.gate)?;
    let quote = price
        .quote(asset)
        .map_err(|err| format!("price feed refused: {err:?}"))?;
    let key_id = signer
        .key_id()
        .map_err(|err| format!("signer refused: {err:?}"))?;
    let calls = AtomicUsize::new(0);
    let executor = CallbackExec {
        payload,
        calls: &calls,
        callback: Mutex::new(broadcast),
    };
    let capital = match mode {
        ExecutionMode::DryRun => LiveCapital::dry_run(executor, signer),
        ExecutionMode::Live => LiveCapital::live(executor, signer),
    };
    let risk = CompoundRisk {
        price_ok: price_ok(mode, &quote.source),
        notional: pass.gate.notional_atomic,
        cap: pass.gate.cap_atomic,
        fault: pass.gate.risk_fault,
        mode,
        profit_ok: pass.gate.profit_ready,
    };
    let safety = DualSafety {
        approvers_ok: pass.gate.open_pair(),
    };
    let ran = execute(
        &FixedProposal,
        &risk,
        &safety,
        &MemoryJournal(Mutex::new(Vec::new())),
        &capital,
    );
    if ran.is_err() {
        pass.breaker.fail();
        return Err(format!("pipeline {ran:?}"));
    }
    pass.breaker.success();
    let records = capital.records();
    if records.len() != 1 || records[0].proposal_id != PLAN_ID {
        return Err("runner did not record the authorized plan".into());
    }
    if records[0].sent != (mode == ExecutionMode::Live) {
        return Err("broadcast bit does not match the execution mode".into());
    }
    Ok(DeskOutcome {
        sent_attempts: calls.load(Ordering::SeqCst),
        price_atomic: quote.price_atomic,
        key_id,
    })
}

fn price_ok(mode: ExecutionMode, source: &str) -> bool {
    if source.is_empty() || source == "untagged" {
        return false;
    }
    if mode == ExecutionMode::Live {
        return source != "fixture" && source != "secondary";
    }
    true
}

fn env_u128(name: &str) -> Option<u128> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
}

/// Live funding check. Dry-run does not spend, so it skips the ledger.
///
/// The owner signature has to be hex of at least 32 bytes. A journal credit
/// that is not the funded amount freezes the desk. `dispatch_spend` still
/// refuses a frozen reconciliation and a notional above the cap.
fn treasury_before_send(mode: ExecutionMode, gate: &GateInput) -> Result<(), String> {
    if mode != ExecutionMode::Live {
        return Ok(());
    }
    let amount = u64::try_from(gate.notional_atomic)
        .map_err(|_| "notional does not fit the ledger".to_owned())?;
    let cap =
        u64::try_from(gate.cap_atomic).map_err(|_| "cap does not fit the ledger".to_owned())?;
    let credit = gate.journal_credit.unwrap_or(amount);
    let funding = domain_capital::treasury::FundingRecord {
        epoch: 1,
        amount,
        cap,
        owner_signature: gate.owner_signature.clone(),
    };
    let journal = [domain_capital::treasury::JournalEntry {
        epoch: 1,
        debit: 0,
        credit,
        memo: "funding".to_owned(),
    }];
    let recon = domain_capital::treasury::reconcile(1, &[funding], &journal)
        .map_err(|_| "treasury refused the funding record".to_owned())?;
    domain_capital::treasury::dispatch_spend(&recon, 0, amount, cap)
        .map_err(|_| "treasury refused the spend".to_owned())?;
    Ok(())
}

/// Policy profit bit used by the default desk. Environment values still win.
pub(crate) fn profit_ready_from_policy() -> bool {
    if profit_from_env() {
        return true;
    }
    let costs = domain_execution::session_cast::Costs {
        buy_in: 100,
        send_fee: 1,
        receive_fee: 1,
        api: 1,
        compute: 1,
        token_spend: 0,
    };
    domain_execution::session_cast::signer_ready(200, &costs, true, "policy")
}

/// Live profit bit. Missing cost inputs or an unlocked hash stay false.
fn profit_from_env() -> bool {
    let Some(gross) = env_u128("SKYE_GROSS_ATOMIC") else {
        return false;
    };
    let Some(buy_in) = env_u128("SKYE_BUY_IN") else {
        return false;
    };
    let Some(send_fee) = env_u128("SKYE_SEND_FEE") else {
        return false;
    };
    let Some(receive_fee) = env_u128("SKYE_RECV_FEE") else {
        return false;
    };
    let Some(api) = env_u128("SKYE_API") else {
        return false;
    };
    let Some(compute) = env_u128("SKYE_COMPUTE") else {
        return false;
    };
    let token_spend = env_u128("SKYE_TOKENS").unwrap_or(0);
    let decision = std::env::var("SKYE_DECISION").unwrap_or_default();
    let observed = std::env::var("SKYE_OBSERVED").unwrap_or_default();
    let decision = decision.trim();
    let observed = observed.trim();
    let locked = !decision.is_empty() && decision == observed;
    let note = std::env::var("SKYE_MODEL_NOTE").unwrap_or_default();
    let costs = domain_execution::session_cast::Costs {
        buy_in,
        send_fee,
        receive_fee,
        api,
        compute,
        token_spend,
    };
    domain_execution::session_cast::signer_ready(gross, &costs, locked, &note)
}

/// Gate inputs plus the breaker. One argument so `run_plan` stays within the cap.
pub(crate) struct GatePass<'a> {
    /// Approvers, notional, and the fault bit.
    pub gate: &'a GateInput,
    /// Consecutive failures.
    pub breaker: &'a mut GateBreaker,
}

#[cfg(test)]
fn eth_fixture() -> FixturePriceFeed {
    FixturePriceFeed::new("ETH", 250_000, 8, "fixture")
}

#[cfg(test)]
fn tagged_eth() -> FixturePriceFeed {
    FixturePriceFeed::new("ETH", 250_000, 8, "chainlink")
}

#[cfg(test)]
fn open_gate() -> GateInput {
    GateInput {
        approver_a: "alice".into(),
        approver_b: "bob".into(),
        approvers_required: 1,
        notional_atomic: 1,
        cap_atomic: 10,
        risk_fault: false,
        profit_ready: true,
        owner_signature: "ab".repeat(32),
        journal_credit: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adapter_signer::{SoftwareSigner, TRADING_DOMAIN};
    use std::sync::atomic::AtomicBool;

    fn fail(msg: &str) -> ! {
        eprintln!("{msg}");
        panic!("test failed");
    }

    #[test]
    fn dry_run_signs_and_does_not_broadcast() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => fail(&err.to_string()),
        };
        let signer = match SoftwareSigner::generate(dir.path(), "passphrase-1") {
            Ok(signer) => signer,
            Err(err) => fail(&format!("{err:?}")),
        };
        let called = AtomicBool::new(false);
        let mut broadcast = |_bytes: &[u8]| {
            called.store(true, Ordering::SeqCst);
            Err("dry-run must not broadcast".into())
        };
        let gate = open_gate();
        let mut breaker = GateBreaker::new();
        let mut pass = GatePass {
            gate: &gate,
            breaker: &mut breaker,
        };
        let outcome = match run_plan(
            ExecutionMode::DryRun,
            signer_handle(&signer),
            &eth_fixture(),
            "ETH",
            b"",
            &mut pass,
            &mut broadcast,
        ) {
            Ok(outcome) => outcome,
            Err(err) => fail(&err),
        };
        assert!(!called.load(Ordering::SeqCst));
        assert_eq!(outcome.sent_attempts, 0);
        assert_eq!(outcome.price_atomic, 250_000);
        assert!(!outcome.key_id.is_empty());
        let _ = TRADING_DOMAIN;
    }

    #[test]
    fn live_mode_sends_only_when_the_cycle_flags_are_true() {
        const _: () = assert!(domain_capital::ADR_0010_SIGNED);
        const _: () = assert!(domain_capital::TESTNET_CYCLE_RECORDED);
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => fail(&err.to_string()),
        };
        let signer = match SoftwareSigner::generate(dir.path(), "passphrase-1") {
            Ok(signer) => signer,
            Err(err) => fail(&format!("{err:?}")),
        };
        let called = AtomicBool::new(false);
        let mut broadcast = |_bytes: &[u8]| {
            called.store(true, Ordering::SeqCst);
            Ok(())
        };
        let gate = open_gate();
        let mut breaker = GateBreaker::new();
        let mut pass = GatePass {
            gate: &gate,
            breaker: &mut breaker,
        };
        let outcome = match run_plan(
            ExecutionMode::Live,
            signer_handle(&signer),
            &tagged_eth(),
            "ETH",
            b"0xabcd",
            &mut pass,
            &mut broadcast,
        ) {
            Ok(outcome) => outcome,
            Err(err) => fail(&err),
        };
        assert!(called.load(Ordering::SeqCst));
        assert_eq!(outcome.sent_attempts, 1);

        let mut denied = |_bytes: &[u8]| {
            fail("safety denial must not broadcast");
        };
        let mut same = open_gate();
        same.approver_a.clear();
        let mut denied_breaker = GateBreaker::new();
        let mut denied_pass = GatePass {
            gate: &same,
            breaker: &mut denied_breaker,
        };
        let denied_run = run_plan(
            ExecutionMode::Live,
            signer_handle(&signer),
            &tagged_eth(),
            "ETH",
            b"0xabcd",
            &mut denied_pass,
            &mut denied,
        );
        assert!(denied_run.is_err());

        let mut risk = |_bytes: &[u8]| {
            fail("risk rejection must not broadcast");
        };
        let risk_gate = open_gate();
        let mut risk_breaker = GateBreaker::new();
        let mut risk_pass = GatePass {
            gate: &risk_gate,
            breaker: &mut risk_breaker,
        };
        let risk_run = run_plan(
            ExecutionMode::Live,
            signer_handle(&signer),
            &eth_fixture(),
            "ETH",
            b"0xabcd",
            &mut risk_pass,
            &mut risk,
        );
        assert!(risk_run.is_err());

        let mut fault_gate = open_gate();
        fault_gate.risk_fault = true;
        let mut fault_breaker = GateBreaker::new();
        let mut fault_pass = GatePass {
            gate: &fault_gate,
            breaker: &mut fault_breaker,
        };
        let mut fault_send = |_bytes: &[u8]| {
            fail("evaluator error must not broadcast");
        };
        let fault = run_plan(
            ExecutionMode::Live,
            signer_handle(&signer),
            &tagged_eth(),
            "ETH",
            b"0xabcd",
            &mut fault_pass,
            &mut fault_send,
        );
        assert!(fault.is_err());

        let loop_gate = open_gate();
        let mut breaker = GateBreaker::new();
        let mut ignored = |_bytes: &[u8]| {
            fail("open breaker must not broadcast");
        };
        for _ in 0..3 {
            let mut pass = GatePass {
                gate: &loop_gate,
                breaker: &mut breaker,
            };
            let _ = run_plan(
                ExecutionMode::Live,
                signer_handle(&signer),
                &eth_fixture(),
                "ETH",
                b"0xabcd",
                &mut pass,
                &mut ignored,
            );
        }
        let mut pass = GatePass {
            gate: &loop_gate,
            breaker: &mut breaker,
        };
        let blocked = run_plan(
            ExecutionMode::Live,
            signer_handle(&signer),
            &tagged_eth(),
            "ETH",
            b"0xabcd",
            &mut pass,
            &mut ignored,
        );
        assert!(blocked.is_err());
        assert!(blocked.expect_err("breaker").contains("circuit breaker"));
    }

    #[test]
    fn sub_ten_percent_does_not_broadcast() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => fail(&err.to_string()),
        };
        let signer = match SoftwareSigner::generate(dir.path(), "passphrase-1") {
            Ok(signer) => signer,
            Err(err) => fail(&format!("{err:?}")),
        };
        let called = AtomicBool::new(false);
        let mut broadcast = |_bytes: &[u8]| {
            called.store(true, Ordering::SeqCst);
            Ok(())
        };
        let mut gate = open_gate();
        gate.profit_ready = false;
        let mut breaker = GateBreaker::new();
        let mut pass = GatePass {
            gate: &gate,
            breaker: &mut breaker,
        };
        let refused = run_plan(
            ExecutionMode::Live,
            signer_handle(&signer),
            &tagged_eth(),
            "ETH",
            b"0xabcd",
            &mut pass,
            &mut broadcast,
        );
        assert!(refused.is_err());
        assert!(!called.load(Ordering::SeqCst));

        let mut dry = |_bytes: &[u8]| {
            called.store(true, Ordering::SeqCst);
            Err("dry-run must not broadcast".into())
        };
        let mut dry_breaker = GateBreaker::new();
        let mut dry_pass = GatePass {
            gate: &gate,
            breaker: &mut dry_breaker,
        };
        let dry_run = run_plan(
            ExecutionMode::DryRun,
            signer_handle(&signer),
            &eth_fixture(),
            "ETH",
            b"",
            &mut dry_pass,
            &mut dry,
        );
        assert!(dry_run.is_ok());
        assert!(!called.load(Ordering::SeqCst));
    }

    #[test]
    fn a_missing_owner_signature_or_a_frozen_journal_does_not_broadcast() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => fail(&err.to_string()),
        };
        let signer = match SoftwareSigner::generate(dir.path(), "passphrase-1") {
            Ok(signer) => signer,
            Err(err) => fail(&format!("{err:?}")),
        };
        let called = AtomicBool::new(false);
        let mut broadcast = |_bytes: &[u8]| {
            called.store(true, Ordering::SeqCst);
            Ok(())
        };
        let mut gate = open_gate();
        gate.owner_signature.clear();
        let mut breaker = GateBreaker::new();
        let mut pass = GatePass {
            gate: &gate,
            breaker: &mut breaker,
        };
        assert!(
            run_plan(
                ExecutionMode::Live,
                signer_handle(&signer),
                &tagged_eth(),
                "ETH",
                b"0xabcd",
                &mut pass,
                &mut broadcast,
            )
            .is_err()
        );
        assert!(!called.load(Ordering::SeqCst));

        gate.owner_signature = "ab".repeat(32);
        gate.journal_credit = Some(0);
        let mut breaker = GateBreaker::new();
        let mut pass = GatePass {
            gate: &gate,
            breaker: &mut breaker,
        };
        assert!(
            run_plan(
                ExecutionMode::Live,
                signer_handle(&signer),
                &tagged_eth(),
                "ETH",
                b"0xabcd",
                &mut pass,
                &mut broadcast,
            )
            .is_err()
        );
        assert!(!called.load(Ordering::SeqCst));
    }

    /// The software signer is not `Clone`. The runner takes the trait by value,
    /// so tests share it through a reference wrapper.
    struct Handle<'a>(&'a SoftwareSigner);
    impl PortSigner for Handle<'_> {
        fn key_id(&self) -> Result<String, port_signer::SignerError> {
            self.0.key_id()
        }
        fn phase(&self) -> Result<port_signer::KeyPhase, port_signer::SignerError> {
            self.0.phase()
        }
        fn public_key(&self) -> Result<Vec<u8>, port_signer::SignerError> {
            self.0.public_key()
        }
        fn sign(&self, domain: &[u8], message: &[u8]) -> Result<Vec<u8>, port_signer::SignerError> {
            self.0.sign(domain, message)
        }
        fn rotate(
            &self,
            passphrase: &str,
        ) -> Result<port_signer::KeyRecord, port_signer::SignerError> {
            self.0.rotate(passphrase)
        }
        fn destroy(&self) -> Result<(), port_signer::SignerError> {
            self.0.destroy()
        }
    }

    fn signer_handle(signer: &SoftwareSigner) -> Handle<'_> {
        Handle(signer)
    }
}
