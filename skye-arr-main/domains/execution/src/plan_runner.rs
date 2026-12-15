//! Plan and runner. A plan is not a transaction.
//!
//! EIP-4337 separates `UserOperation` from the bundler's call to `EntryPoint`.
//! The same split applies here: [`Plan`] names intent, [`CapitalTicket`] is the
//! armed authorization, and a chain adapter submits. The default write path is
//! [`RefusingAdapter`], which returns [`RunError::Refused`]. No live send.

use std::fmt;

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

/// Two control votes, reduced to one armed bit. An unarmed ticket cannot submit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapitalTicket {
    /// Stable ticket id recorded on the audit artifact.
    pub id: String,
    /// `true` only after both control votes. The runner refuses otherwise.
    pub armed: bool,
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
    /// Ticket id.
    pub ticket_id: String,
    /// Adapter that accepted or refused.
    pub adapter: String,
    /// Submission receipt, or the refusal reason.
    pub result: String,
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
    /// The adapter refused. The write default lives here.
    Refused(&'static str),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVenue => f.write_str("venue is not registered"),
            Self::TicketDisarmed => f.write_str("capital ticket is not armed"),
            Self::Expired => f.write_str("plan is expired"),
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
    if !ticket.armed {
        return Err(RunError::TicketDisarmed);
    }
    if plan.expiry_unix <= now {
        return Err(RunError::Expired);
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
        asset_pair: "BTC-USD".into(),
        side: Side::Buy,
        size: 1,
        limit_price: 1,
        expiry_unix: 1_900_000_000,
        idempotency_key: "e2e-dry-run".into(),
    };
    let ticket = CapitalTicket {
        id: "e2e-ticket".into(),
        armed: true,
    };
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
    if audit.result != "canned-receipt" || audit.ticket_id != "e2e-ticket" {
        return Err("receipt artifact was not recorded".into());
    }
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(expiry: u64) -> Plan {
        Plan {
            venue: "mock".into(),
            chain: "mock".into(),
            asset_pair: "BTC-USD".into(),
            side: Side::Buy,
            size: 1,
            limit_price: 1,
            expiry_unix: expiry,
            idempotency_key: "key-1".into(),
        }
    }

    #[test]
    fn disarmed_ticket_is_refused() {
        let transport = MockTransport {
            receipt: "canned".into(),
        };
        let registry = Registry {
            adapters: vec![&transport],
        };
        let ticket = CapitalTicket {
            id: "t".into(),
            armed: false,
        };
        let err = run_plan(&plan(1_900_000_000), &ticket, &registry, 1_700_000_000);
        assert_eq!(err, Err(RunError::TicketDisarmed));
    }

    #[test]
    fn armed_mock_records_the_canned_receipt() {
        let transport = MockTransport {
            receipt: "canned".into(),
        };
        let registry = Registry {
            adapters: vec![&transport],
        };
        let ticket = CapitalTicket {
            id: "t".into(),
            armed: true,
        };
        let audit = match run_plan(&plan(1_900_000_000), &ticket, &registry, 1_700_000_000) {
            Ok(audit) => audit,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(audit.result, "canned");
        assert_eq!(audit.ticket_id, "t");
        assert!(audit.adapter.contains("mock"));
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
        let adapter = RefusingAdapter {
            venue: "mock",
            chain: "mock",
        };
        let registry = Registry {
            adapters: vec![&adapter],
        };
        let ticket = CapitalTicket {
            id: "t".into(),
            armed: true,
        };
        assert!(matches!(
            run_plan(&plan(1_900_000_000), &ticket, &registry, 1_700_000_000),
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
