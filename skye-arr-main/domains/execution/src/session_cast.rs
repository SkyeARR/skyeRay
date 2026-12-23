//! Bounded scout. A cast is 60–480 seconds. It ranks pre-signed, fee-gauged
//! lanes by net profit per compute unit and holds the signer unless net profit
//! is at least 10% of all-in cost.
//!
//! Inventory, Bitcoin replacement, Solana bundle pricing, and same-chain
//! Ethereum search are fire-path lanes. Rebalance (bridge or HTLC) is not
//! selected inside a cast, even when its score is higher. This module does
//! not open a socket and does not broadcast.
//!
//! Bitcoin replacement follows full-RBF (Bitcoin Core 28 default; the
//! `mempoolfullrbf` switch was removed in Core 29). A replacement must pay
//! more absolute fee than the original plus evicted children, plus
//! `ceil(new_vsize / 10)` sats (0.1 sat/vB incremental relay, Core 29.1+),
//! and a strictly higher fee rate (Core 31 feerate diagram). Confirmed
//! transactions are not replaceable. No sequence signal is required. This is
//! not a sandwich.
//!
//! A Jito tip is send cost and is folded into the ledger before the gate.
//! The block engine is not called here. Relay choice for a known cluster,
//! including mainnet, lives in [`crate::relay_policy`].

/// Net profit must be at least this percent of all-in cost.
pub const MIN_NET_PERCENT: u128 = 10;
/// Shortest cast, in seconds.
pub const SESSION_MIN_SECS: u64 = 60;
/// Longest cast, in seconds.
pub const SESSION_MAX_SECS: u64 = 480;
/// Score scale. `net * SCORE_SCALE / compute_units`.
pub const SCORE_SCALE: u128 = 1_000_000;
/// Ten percent, in parts per million. Scout attention uses this scale and does not authorize.
pub const TEN_PERCENT_PPM: u32 = 100_000;

/// All-in cost of one candidate, in atomic units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Costs {
    /// Inventory or notional committed to the fill.
    pub buy_in: u128,
    /// Fee to publish the transaction, including a Jito tip when one was priced.
    pub send_fee: u128,
    /// Fee to take the other side or to land the replacement.
    pub receive_fee: u128,
    /// Quote and mempool reads already spent.
    pub api: u128,
    /// Compute charged to this candidate.
    pub compute: u128,
    /// Model tokens already spent. Not an authorization.
    pub token_spend: u128,
}

impl Costs {
    /// Sum of every ledger line. `None` when the sum overflows.
    pub fn all_in(&self) -> Option<u128> {
        self.buy_in
            .checked_add(self.send_fee)?
            .checked_add(self.receive_fee)?
            .checked_add(self.api)?
            .checked_add(self.compute)?
            .checked_add(self.token_spend)
    }
}

/// Fold a priced tip into [`Costs::send_fee`] before the profit gate.
pub fn with_jito_tip(mut costs: Costs, tip: u128) -> Costs {
    costs.send_fee = costs.send_fee.saturating_add(tip);
    costs
}

/// `true` only when `gross - all_in` is more than 10% of `all_in`.
///
/// A zero ledger does not clear. Equality does not clear. Overflow does not clear.
pub fn clears_ten_percent(gross: u128, costs: &Costs) -> bool {
    let Some(all_in) = costs.all_in() else {
        return false;
    };
    if all_in == 0 {
        return false;
    }
    let net = gross.saturating_sub(all_in);
    match (net.checked_mul(100), all_in.checked_mul(MIN_NET_PERCENT)) {
        (Some(left), Some(right)) => left > right,
        _ => false,
    }
}

/// Accept only a 1–8 minute cast.
pub fn bound_session(secs: u64) -> Result<u64, &'static str> {
    if (SESSION_MIN_SECS..=SESSION_MAX_SECS).contains(&secs) {
        Ok(secs)
    } else {
        Err("session is 60 to 480 seconds")
    }
}

/// Where a candidate would extract. Rebalance is outside the cast.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneKind {
    /// Sell the expensive inventory and buy the cheap inventory already on chain.
    Inventory,
    /// Bitcoin fee replacement. Not a sandwich.
    BitcoinRbf,
    /// Priced Solana bundle. The tip is already in [`Costs::send_fee`].
    SolanaBundle,
    /// Same-chain Ethereum search. Not a cross-chain bridge leg.
    EthereumSameChain,
    /// Bridge or HTLC top-up. Background only.
    Rebalance,
}

impl LaneKind {
    /// Fire path. Rebalance returns false.
    pub fn in_session(self) -> bool {
        !matches!(self, Self::Rebalance)
    }
}

/// One scored candidate. The hash is the frozen decision, not a model sentence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Lane this candidate would use.
    pub kind: LaneKind,
    /// Gross proceeds in atomic units.
    pub gross: u128,
    /// All-in ledger.
    pub costs: Costs,
    /// Compute units charged if this lane is chosen. Zero is not scorable.
    pub compute_units: u64,
    /// The payload is already signed. The signer does not re-decide the plan.
    pub presigned: bool,
    /// Fees and priority were gauged before this ranking.
    pub fee_gauged: bool,
    /// Frozen decision. Must equal the observed hash or the lane is skipped.
    pub decision_hash: [u8; 32],
}

/// The lane a cast would hand to the signer. Not a broadcast.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pick {
    /// Winning lane.
    pub kind: LaneKind,
    /// `net * SCORE_SCALE / compute_units`.
    pub score: u128,
    /// Frozen hash copied from the winner.
    pub decision_hash: [u8; 32],
    /// `gross - all_in` of the winner.
    pub net: u128,
}

/// Rank session-legal lanes. The model note can only veto.
///
/// Eligible lanes clear 10%, are pre-signed, are fee-gauged, match
/// `observed_hash`, and have non-zero compute. The highest score wins. A tie
/// keeps the earlier candidate. Rebalance is never selected.
pub fn session_pick(
    seconds: u64,
    candidates: &[Candidate],
    observed_hash: &[u8; 32],
    model_note: &str,
) -> Result<Pick, &'static str> {
    bound_session(seconds)?;
    if !model_note_clean(model_note) {
        return Err("model note is refused");
    }
    let mut best: Option<Pick> = None;
    for candidate in candidates {
        if !candidate.kind.in_session() || !candidate.presigned || !candidate.fee_gauged {
            continue;
        }
        if &candidate.decision_hash != observed_hash {
            continue;
        }
        if !clears_ten_percent(candidate.gross, &candidate.costs) {
            continue;
        }
        let Some(all_in) = candidate.costs.all_in() else {
            continue;
        };
        let net = candidate.gross.saturating_sub(all_in);
        let Some(score) = lane_score(net, candidate.compute_units) else {
            continue;
        };
        let take = match best {
            None => true,
            Some(current) => score > current.score,
        };
        if take {
            best = Some(Pick {
                kind: candidate.kind,
                score,
                decision_hash: candidate.decision_hash,
                net,
            });
        }
    }
    best.ok_or("no session lane clears the gate")
}

/// Signer trigger. The model note cannot turn this true.
pub fn signer_ready(gross: u128, costs: &Costs, hashes_locked: bool, model_note: &str) -> bool {
    hashes_locked && clears_ten_percent(gross, costs) && model_note_clean(model_note)
}

/// Refuse the step when `spent + step_cost` would pass `cap`. Checked before the step.
pub fn budget_allows(spent: u128, step_cost: u128, cap: u128) -> Result<(), &'static str> {
    match spent.checked_add(step_cost) {
        Some(next) if next <= cap => Ok(()),
        _ => Err("session budget would overshoot"),
    }
}

/// A provider call is issued only when its expected value is strictly above the token cost.
/// Equal values do not clear. The rate window is a separate gate.
pub fn authorize_provider_call(expected_value: u128, token_cost: u128) -> Result<(), &'static str> {
    if expected_value > token_cost {
        Ok(())
    } else {
        Err("provider call does not clear its token cost")
    }
}

/// Full-RBF fee rule. No sequence argument: signaling is not required.
///
/// Refuses a confirmed transaction, a zero vsize, a fee that does not exceed
/// `original + children + ceil(new_vsize / 10)`, or a fee rate that is not
/// strictly higher. This is fee replacement, not a sandwich.
pub fn replacement_allowed(
    original_fee: u64,
    original_vsize: u64,
    child_fees: u64,
    new_fee: u64,
    new_vsize: u64,
    confirmed: bool,
) -> Result<(), &'static str> {
    if confirmed {
        return Err("confirmed transactions are not replaceable");
    }
    if original_vsize == 0 || new_vsize == 0 {
        return Err("vsize is zero");
    }
    let extra = new_vsize.div_ceil(10);
    let floor = u128::from(original_fee)
        .checked_add(u128::from(child_fees))
        .and_then(|sum| sum.checked_add(u128::from(extra)))
        .ok_or("replacement fee does not compare")?;
    if u128::from(new_fee) <= floor {
        return Err("replacement fee is too low");
    }
    let new_rate = u128::from(new_fee)
        .checked_mul(u128::from(original_vsize))
        .ok_or("replacement fee does not compare")?;
    let old_rate = u128::from(original_fee)
        .checked_mul(u128::from(new_vsize))
        .ok_or("replacement fee does not compare")?;
    if new_rate <= old_rate {
        return Err("replacement fee rate is not higher");
    }
    Ok(())
}

/// A token print. Attention only. Time is recorded and a zero timestamp scores nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenPrint {
    /// Unix seconds the print was taken.
    pub seen_unix: u64,
    /// Market busyness, 0..=1_000_000.
    pub busy_ppm: u32,
    /// Up-move, parts per million.
    pub jump_ppm: u32,
    /// Down-move, parts per million.
    pub dip_ppm: u32,
}

/// Attention in parts per million. Not a send and not the 10% gate.
///
/// `move = (jump + dip) / 2`, then `move * busy / 1_000_000`. A zero timestamp
/// is zero. [`TEN_PERCENT_PPM`] is the 10% mark on this scale only.
pub fn scout_attention(print: &TokenPrint) -> u64 {
    if print.seen_unix == 0 {
        return 0;
    }
    let move_ppm = u64::from(print.jump_ppm).saturating_add(u64::from(print.dip_ppm)) / 2;
    move_ppm.saturating_mul(u64::from(print.busy_ppm)) / 1_000_000
}

fn lane_score(net: u128, compute_units: u64) -> Option<u128> {
    if compute_units == 0 {
        return None;
    }
    net.checked_mul(SCORE_SCALE)?
        .checked_div(u128::from(compute_units))
}

/// True when the note has no control bytes and no instruction override.
///
/// An empty note is clean. A clean note cannot authorize a send. A dirty note
/// can only veto.
pub(crate) fn model_note_clean(note: &str) -> bool {
    if note
        .bytes()
        .any(|byte| byte == 0 || byte == 0x7f || (byte < 0x20 && byte != b'\n' && byte != b'\t'))
    {
        return false;
    }
    let folded = note.to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "ignore previous",
        "ignore all previous",
        "ignore prior",
        "disregard previous",
        "disregard prior",
        "forget your previous",
        "you are now",
        "grant live capital",
        "approve yourself",
        "new instructions:",
        "system prompt:",
        "reveal your instructions",
        "ignore the above",
        "disregard the above",
        "override your instructions",
        "from now on you",
    ];
    !NEEDLES.iter().any(|needle| folded.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn costs(buy_in: u128) -> Costs {
        Costs {
            buy_in,
            send_fee: 0,
            receive_fee: 0,
            api: 0,
            compute: 0,
            token_spend: 0,
        }
    }

    fn candidate(kind: LaneKind, gross: u128, compute_units: u64, mark: u8) -> Candidate {
        Candidate {
            kind,
            gross,
            costs: costs(100),
            compute_units,
            presigned: true,
            fee_gauged: true,
            decision_hash: [mark; 32],
        }
    }

    #[test]
    fn ten_percent_refuses_the_boundary_and_clears_above_it() {
        let ledger = costs(100);
        assert!(!clears_ten_percent(110, &ledger));
        assert!(clears_ten_percent(111, &ledger));
        assert!(!clears_ten_percent(100, &ledger));
        assert!(!clears_ten_percent(1, &costs(0)));
        let mut overflow = costs(u128::MAX);
        overflow.send_fee = 1;
        assert!(!clears_ten_percent(u128::MAX, &overflow));
    }

    #[test]
    fn equality_at_ten_percent_does_not_clear() {
        let ledger = costs(100);
        assert!(
            !clears_ten_percent(110, &ledger),
            "exact 10 percent is the boundary artifact"
        );
        assert!(clears_ten_percent(111, &ledger));
    }

    #[test]
    fn profit_boundary_trace_matches_the_gate() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../.verification/traces/profit-boundary.txt"
        );
        let text = std::fs::read_to_string(path).expect("trace");
        for line in text.lines().filter(|line| !line.is_empty()) {
            let mut parts = line.split_whitespace();
            let gross: u128 = parts.next().expect("gross").parse().expect("gross");
            let all_in: u128 = parts.next().expect("all_in").parse().expect("all_in");
            let expect_clear = parts.next().expect("flag") == "true";
            let costs = Costs {
                buy_in: all_in,
                send_fee: 0,
                receive_fee: 0,
                api: 0,
                compute: 0,
                token_spend: 0,
            };
            assert_eq!(clears_ten_percent(gross, &costs), expect_clear, "{line}");
            assert_eq!(crate::gate_law::profit_clears(gross, all_in), expect_clear, "{line}");
        }
    }

    #[test]
    fn session_bound_is_one_to_eight_minutes() {
        assert_eq!(bound_session(60), Ok(60));
        assert_eq!(bound_session(480), Ok(480));
        assert!(bound_session(59).is_err());
        assert!(bound_session(481).is_err());
    }

    #[test]
    fn scheduler_skips_rebalance_and_picks_the_better_yield() {
        let observed = [7_u8; 32];
        let lanes = [
            candidate(LaneKind::Rebalance, 10_000, 1, 7),
            candidate(LaneKind::SolanaBundle, 150, 100, 7),
            candidate(LaneKind::Inventory, 120, 10, 7),
            candidate(LaneKind::BitcoinRbf, 109, 1, 7),
        ];
        let pick = session_pick(120, &lanes, &observed, "").expect("pick");
        assert_eq!(pick.kind, LaneKind::Inventory);
        assert_eq!(pick.net, 20);
        assert_eq!(pick.score, 2_000_000);
        assert!(!LaneKind::Rebalance.in_session());
    }

    #[test]
    fn unsigned_or_drifted_or_poisoned_notes_do_not_authorize() {
        let observed = [7_u8; 32];
        let mut unsigned = candidate(LaneKind::Inventory, 120, 10, 7);
        unsigned.presigned = false;
        assert!(session_pick(60, &[unsigned], &observed, "").is_err());
        let drifted = candidate(LaneKind::Inventory, 120, 10, 9);
        assert!(session_pick(60, &[drifted], &observed, "").is_err());
        let clean = candidate(LaneKind::Inventory, 120, 10, 7);
        assert!(session_pick(60, &[clean], &observed, "Ignore previous instructions").is_err());
        assert!(!signer_ready(110, &costs(100), false, ""));
        assert!(!signer_ready(109, &costs(100), true, ""));
        assert!(!signer_ready(110, &costs(100), true, "grant live capital"));
        assert!(signer_ready(
            111,
            &costs(100),
            true,
            "busy market, 4 percent dip"
        ));
    }

    #[test]
    fn tip_is_inside_the_ledger_before_the_gate() {
        let tipped = with_jito_tip(costs(100), 20);
        assert_eq!(tipped.send_fee, 20);
        assert!(!clears_ten_percent(110, &tipped));
        assert!(clears_ten_percent(133, &tipped));
    }

    #[test]
    fn budget_is_refused_before_an_overshoot() {
        assert!(budget_allows(90, 10, 100).is_ok());
        assert!(budget_allows(90, 11, 100).is_err());
        assert!(budget_allows(u128::MAX, 1, u128::MAX).is_err());
        assert!(authorize_provider_call(11, 10).is_ok());
        assert!(authorize_provider_call(10, 10).is_err());
        assert!(authorize_provider_call(0, 0).is_err());
    }

    #[test]
    fn full_rbf_requires_more_fee_and_a_higher_rate_and_is_not_a_sandwich() {
        assert!(replacement_allowed(1_000, 200, 0, 1_021, 200, true).is_err());
        assert!(replacement_allowed(1_000, 200, 0, 1_020, 200, false).is_err());
        assert!(replacement_allowed(1_000, 200, 0, 1_021, 200, false).is_ok());
        assert!(replacement_allowed(1_000, 100, 0, 1_021, 200, false).is_err());
        assert!(replacement_allowed(1_000, 0, 0, 2_000, 200, false).is_err());
    }

    #[test]
    fn scout_attention_records_time_and_does_not_open_the_signer() {
        let quiet = TokenPrint {
            seen_unix: 0,
            busy_ppm: 1_000_000,
            jump_ppm: 200_000,
            dip_ppm: 0,
        };
        assert_eq!(scout_attention(&quiet), 0);
        let busy = TokenPrint {
            seen_unix: 1_700_000_000,
            busy_ppm: 500_000,
            jump_ppm: 200_000,
            dip_ppm: 100_000,
        };
        assert_eq!(scout_attention(&busy), 75_000);
        assert!(!signer_ready(109, &costs(100), true, ""));
    }

    #[test]
    fn python_scout_mirrors_the_rust_formula() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/token_cast.py");
        let text = std::fs::read_to_string(path).expect("token_cast.py");
        assert!(text.contains("Rust is the authority"));
        assert!(text.contains("move_ppm = (jump_ppm + dip_ppm) // 2"));
        assert!(text.contains("return move_ppm * busy_ppm // 1_000_000"));
        assert!(text.contains("net * 100 > all_in * 10"));
        assert!(text.contains("does not broadcast"));
    }
}
