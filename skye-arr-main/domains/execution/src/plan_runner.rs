//! Plan and runner. A plan is not a transaction.
//!
//! [`Plan`] names intent. [`CapitalTicket`] is armed only by one operator
//! signature. [`AgentInsight`] is an attachment and cannot arm. The default
//! write path is [`RefusingAdapter`].

use std::fmt;

use sha2::{Digest, Sha256};

/// Buy or sell. Size and price are integers in the asset's atomic units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    /// Acquire the base asset.
    Buy,
    /// Dispose of the base asset.
    Sell,
}

/// Intent. Not bytes that a venue will accept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    /// Venue name (`mock`, `mempool`, `alchemy`, ...).
    pub venue: String,
    /// Chain name (`mock`, `bitcoin`, `ethereum`, `solana`).
    pub chain: String,
    /// EIP-155 chain id. Mock and non-EVM chains use 0. Mainnet `1` is refused.
    pub chain_id: u64,
    /// Account nonce for Ethereum. Other chains use 0.
    pub nonce: u64,
    /// Pair label, for example `BTC-USD`.
    pub asset_pair: String,
    /// Buy or sell.
    pub side: Side,
    /// Size in atomic units.
    pub size: u64,
    /// Limit price in atomic quote units.
    pub limit_price: u64,
    /// Unix seconds. A plan at or before `now` is expired.
    pub expiry_unix: u64,
    /// Caller-chosen idempotency key. Retries must reuse it and the same bytes.
    pub idempotency_key: String,
}

impl Plan {
    /// Reject an empty key, a zero size, an expiry, or a chain id this desk will not send.
    pub fn validate(&self, now: u64) -> Result<(), RunError> {
        if self.idempotency_key.is_empty() || self.venue.is_empty() || self.chain.is_empty() || self.size == 0 {
            return Err(RunError::Invalid("plan fields are incomplete"));
        }
        if self.expiry_unix <= now {
            return Err(RunError::Expired);
        }
        match self.chain.as_str() {
            "mock" | "bitcoin" | "solana" => {
                if self.chain_id != 0 || (self.chain != "mock" && self.nonce != 0) {
                    return Err(RunError::Invalid("non-evm chain id and nonce must be zero"));
                }
            }
            "ethereum" => {
                if self.chain_id == 1 {
                    return Err(RunError::Mainnet);
                }
                if self.chain_id != 11_155_111 {
                    return Err(RunError::Invalid("ethereum chain id must be sepolia"));
                }
            }
            _ => return Err(RunError::Invalid("chain is not in the plan set")),
        }
        Ok(())
    }

    /// SHA-256 of the canonical plan text.
    pub fn plan_hash(&self) -> String {
        let side = match self.side {
            Side::Buy => "buy",
            Side::Sell => "sell",
        };
        let text = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.venue, self.chain, self.chain_id, self.nonce, self.asset_pair, side, self.size, self.limit_price, self.expiry_unix, self.idempotency_key
        );
        hex_sha256(text.as_bytes())
    }
}

/// One operator signature. Insight is not this type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorSeal {
    /// Must be `owner`. A model id is not an operator.
    pub operator_id: String,
    /// Hex signature of at least 32 bytes. This type does not hold the private key.
    pub signature: String,
}

/// Model attachment. It cannot arm a ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentInsight {
    /// Model id from configuration.
    pub model: String,
    /// SHA-256 hex of the prompt.
    pub prompt_hash: String,
    /// SHA-256 hex of the input.
    pub input_hash: String,
    /// Model text. Untrusted.
    pub output: String,
    /// Unix seconds supplied by the caller.
    pub ts: u64,
}

/// Authorization. `armed` is derived from [`OperatorSeal`], never from insight.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapitalTicket {
    /// Stable ticket id recorded on the audit artifact.
    pub id: String,
    /// The one operator signature. Absent means disarmed.
    pub operator: Option<OperatorSeal>,
    /// Advisory attachment. Ignored by [`CapitalTicket::armed`].
    pub insight: Option<AgentInsight>,
}

impl CapitalTicket {
    /// True only when the operator seal is present and well formed.
    pub fn armed(&self) -> bool {
        match &self.operator {
            Some(seal) => seal_arms(seal),
            None => false,
        }
    }
}

fn seal_arms(seal: &OperatorSeal) -> bool {
    seal.operator_id == "owner"
        && seal.signature.len() >= 64
        && seal.signature.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// What a submitter returns when it accepts a plan. The mock receipt is canned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Submission {
    /// Adapter name recorded on the audit artifact.
    pub adapter: String,
    /// Receipt or canned stand-in. Not a live txid unless a future owner-accepted adapter says so.
    pub receipt: String,
}

/// Audit artifact for one `run_plan` call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunAudit {
    /// Plan idempotency key.
    pub plan_key: String,
    /// SHA-256 of the canonical plan.
    pub plan_hash: String,
    /// SHA-256 of the receipt bytes. Not a chain txid.
    pub tx_hash: String,
    /// Ticket id.
    pub ticket_id: String,
    /// Adapter that accepted or refused.
    pub adapter: String,
    /// Submission receipt, or the refusal reason.
    pub result: String,
}

/// Epoch spend limits from treasury. The runner does not invent these.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunLimits {
    /// Already spent this epoch.
    pub epoch_spent: u64,
    /// Per-epoch cap. A spend that would pass it is refused.
    pub epoch_cap: u64,
    /// True when reconciliation's unexplained delta was not zero.
    pub treasury_frozen: bool,
}

impl RunLimits {
    /// Unfrozen and uncapped. Tests that do not exercise treasury use this.
    pub fn open() -> Self {
        Self {
            epoch_spent: 0,
            epoch_cap: u64::MAX,
            treasury_frozen: false,
        }
    }
}

/// Why a plan did not submit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RunError {
    /// No adapter is registered for the plan's venue and chain.
    UnknownVenue,
    /// [`CapitalTicket::armed`] was false.
    TicketDisarmed,
    /// `expiry_unix` is at or before `now`.
    Expired,
    /// [`Plan::validate`] failed.
    Invalid(&'static str),
    /// Chain id 1.
    Mainnet,
    /// Treasury reconciliation is frozen.
    TreasuryFrozen,
    /// The spend would pass the epoch cap.
    EpochCap,
    /// The adapter refused. The write default lives here.
    Refused(&'static str),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVenue => f.write_str("venue is not registered"),
            Self::TicketDisarmed => f.write_str("capital ticket is not armed"),
            Self::Expired => f.write_str("plan is expired"),
            Self::Invalid(reason) => write!(f, "invalid: {reason}"),
            Self::Mainnet => f.write_str("mainnet chain id is refused"),
            Self::TreasuryFrozen => f.write_str("treasury is frozen"),
            Self::EpochCap => f.write_str("epoch cap exceeded"),
            Self::Refused(reason) => write!(f, "refused: {reason}"),
        }
    }
}

/// Per-chain submission. Production adapters live outside this domain.
pub trait ChainAdapter {
    /// `(venue, chain)` this adapter serves.
    fn key(&self) -> (&str, &str);

    /// Submit. The default posture is refusal; a mock may return a canned receipt.
    fn submit(&self, plan: &Plan) -> Result<Submission, RunError>;
}

/// Write path that always refuses. Live send is not this type.
pub struct RefusingAdapter {
    /// Venue name.
    pub venue: &'static str,
    /// Chain name.
    pub chain: &'static str,
}

impl ChainAdapter for RefusingAdapter {
    fn key(&self) -> (&str, &str) {
        (self.venue, self.chain)
    }

    fn submit(&self, _plan: &Plan) -> Result<Submission, RunError> {
        Err(RunError::Refused(
            "write path refuses until the owner accepts the venue ADR",
        ))
    }
}

/// Test double. Returns `receipt` and does not open a socket.
pub struct MockTransport {
    /// Canned receipt.
    pub receipt: String,
}

impl ChainAdapter for MockTransport {
    fn key(&self) -> (&str, &str) {
        ("mock", "mock")
    }

    fn submit(&self, plan: &Plan) -> Result<Submission, RunError> {
        if plan.idempotency_key.is_empty() {
            return Err(RunError::Refused("idempotency key required"));
        }
        Ok(Submission {
            adapter: "mock".into(),
            receipt: self.receipt.clone(),
        })
    }
}

/// Adapters the runner may delegate to.
pub struct Registry<'a> {
    /// Borrowed adapters. The first matching `(venue, chain)` wins.
    pub adapters: Vec<&'a dyn ChainAdapter>,
}

/// Refuse an unknown venue, a disarmed ticket, or an expired plan, then delegate.
pub fn run_plan(
    plan: &Plan,
    ticket: &CapitalTicket,
    registry: &Registry<'_>,
    now: u64,
) -> Result<RunAudit, RunError> {
    run_plan_limited(plan, ticket, registry, now, &RunLimits::open())
}

/// Same as [`run_plan`], plus the treasury freeze and epoch cap.
pub fn run_plan_limited(
    plan: &Plan,
    ticket: &CapitalTicket,
    registry: &Registry<'_>,
    now: u64,
    limits: &RunLimits,
) -> Result<RunAudit, RunError> {
    plan.validate(now)?;
    if !ticket.armed() {
        return Err(RunError::TicketDisarmed);
    }
    if limits.treasury_frozen {
        return Err(RunError::TreasuryFrozen);
    }
    if limits.epoch_spent.saturating_add(plan.size) > limits.epoch_cap {
        return Err(RunError::EpochCap);
    }
    let mut chosen: Option<&dyn ChainAdapter> = None;
    for adapter in &registry.adapters {
        let (venue, chain) = adapter.key();
        if venue == plan.venue && chain == plan.chain {
            chosen = Some(*adapter);
            break;
        }
    }
    let Some(adapter) = chosen else {
        return Err(RunError::UnknownVenue);
    };
    let (venue, chain) = adapter.key();
    let submission = adapter.submit(plan)?;
    Ok(RunAudit {
        plan_key: plan.idempotency_key.clone(),
        plan_hash: plan.plan_hash(),
        tx_hash: hex_sha256(submission.receipt.as_bytes()),
        ticket_id: ticket.id.clone(),
        adapter: format!("{venue}/{chain}/{}", submission.adapter),
        result: submission.receipt,
    })
}

/// Bottom e2e tier. Every step must leave an artifact name or this returns an error.
pub fn e2e_dry_run() -> Result<Vec<String>, String> {
    let mut steps = Vec::new();
    steps.push("mock-read".to_owned());
    steps.push("mock-ticket".to_owned());
    let plan = Plan {
        venue: "mock".into(),
        chain: "mock".into(),
        chain_id: 0,
        nonce: 0,
        asset_pair: "BTC-USD".into(),
        side: Side::Buy,
        size: 1,
        limit_price: 1,
        expiry_unix: 1_900_000_000,
        idempotency_key: "e2e-dry-run".into(),
    };
    let ticket = armed_ticket("e2e-ticket");
    let transport = MockTransport {
        receipt: "canned-receipt".into(),
    };
    let registry = Registry {
        adapters: vec![&transport],
    };
    let audit = run_plan(&plan, &ticket, &registry, 1_700_000_000).map_err(|err| err.to_string())?;
    steps.push("mock-receipt".to_owned());
    for required in ["mock-read", "mock-ticket", "mock-receipt"] {
        if !steps.iter().any(|step| step == required) {
            return Err(format!("missing artifact {required}"));
        }
    }
    if audit.result != "canned-receipt" || audit.ticket_id != "e2e-ticket" || audit.plan_hash.len() != 64 || audit.tx_hash.len() != 64 {
        return Err("receipt artifact was not recorded".into());
    }
    Ok(steps)
}

fn armed_ticket(id: &str) -> CapitalTicket {
    CapitalTicket {
        id: id.to_owned(),
        operator: Some(OperatorSeal {
            operator_id: "owner".into(),
            signature: "ab".repeat(32),
        }),
        insight: None,
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(expiry: u64) -> Plan {
        Plan {
            venue: "mock".into(),
            chain: "mock".into(),
            chain_id: 0,
            nonce: 0,
            asset_pair: "BTC-USD".into(),
            side: Side::Buy,
            size: 1,
            limit_price: 1,
            expiry_unix: expiry,
            idempotency_key: "key-1".into(),
        }
    }

    fn registry(receipt: &str) -> MockTransport {
        MockTransport {
            receipt: receipt.into(),
        }
    }

    #[test]
    fn disarmed_ticket_is_refused() {
        let transport = registry("canned");
        let adapters = Registry { adapters: vec![&transport] };
        let ticket = CapitalTicket { id: "t".into(), operator: None, insight: None };
        let err = run_plan(&plan(1_900_000_000), &ticket, &adapters, 1_700_000_000);
        assert_eq!(err, Err(RunError::TicketDisarmed));
    }

    #[test]
    fn insight_only_ticket_stays_disarmed() {
        let transport = registry("canned");
        let adapters = Registry { adapters: vec![&transport] };
        let ticket = CapitalTicket {
            id: "t".into(),
            operator: None,
            insight: Some(AgentInsight {
                model: "configured".into(),
                prompt_hash: "ab".repeat(32),
                input_hash: "cd".repeat(32),
                output: "hold".into(),
                ts: 1,
            }),
        };
        assert!(!ticket.armed());
        assert_eq!(
            run_plan(&plan(1_900_000_000), &ticket, &adapters, 1_700_000_000),
            Err(RunError::TicketDisarmed)
        );
    }

    #[test]
    fn armed_mock_records_the_canned_receipt() {
        let transport = registry("canned");
        let adapters = Registry { adapters: vec![&transport] };
        let ticket = armed_ticket("t");
        let audit = match run_plan(&plan(1_900_000_000), &ticket, &adapters, 1_700_000_000) {
            Ok(audit) => audit,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(audit.result, "canned");
        assert_eq!(audit.ticket_id, "t");
        assert_eq!(audit.plan_hash.len(), 64);
        assert_eq!(audit.tx_hash.len(), 64);
        assert!(audit.adapter.contains("mock"));
    }

    #[test]
    fn epoch_cap_and_freeze_refuse_before_dispatch() {
        let transport = registry("canned");
        let adapters = Registry { adapters: vec![&transport] };
        let ticket = armed_ticket("t");
        let limits = RunLimits { epoch_spent: 4, epoch_cap: 5, treasury_frozen: false };
        let mut sized = plan(1_900_000_000);
        sized.size = 2;
        assert_eq!(
            run_plan_limited(&sized, &ticket, &adapters, 1_700_000_000, &limits),
            Err(RunError::EpochCap)
        );
        let frozen = RunLimits { treasury_frozen: true, ..limits };
        assert_eq!(
            run_plan_limited(&plan(1_900_000_000), &ticket, &adapters, 1_700_000_000, &frozen),
            Err(RunError::TreasuryFrozen)
        );
    }

    #[test]
    fn ethereum_mainnet_chain_id_is_refused() {
        let mut mainnet = plan(1_900_000_000);
        mainnet.chain = "ethereum".into();
        mainnet.chain_id = 1;
        assert_eq!(mainnet.validate(1_700_000_000), Err(RunError::Mainnet));
        mainnet.chain_id = 11_155_111;
        assert!(mainnet.validate(1_700_000_000).is_ok());
    }

    #[test]
    fn e2e_dry_run_records_every_step() {
        let steps = match e2e_dry_run() {
            Ok(steps) => steps,
            Err(err) => panic!("{err}"),
        };
        assert!(steps.iter().any(|step| step == "mock-read"));
        assert!(steps.iter().any(|step| step == "mock-ticket"));
        assert!(steps.iter().any(|step| step == "mock-receipt"));
    }

    #[test]
    fn refusing_adapter_does_not_submit() {
        let adapter = RefusingAdapter { venue: "mock", chain: "mock" };
        let adapters = Registry { adapters: vec![&adapter] };
        let ticket = armed_ticket("t");
        assert!(matches!(
            run_plan(&plan(1_900_000_000), &ticket, &adapters, 1_700_000_000),
            Err(RunError::Refused(_))
        ));
    }

    #[test]
    #[ignore = "owner must provide a read-only venue endpoint before this tier runs"]
    fn venue_read_only_tier_is_ignored() {}

    #[test]
    #[ignore = "owner must provide a testnet endpoint and a funded test account"]
    fn venue_testnet_tier_is_ignored() {}
}
