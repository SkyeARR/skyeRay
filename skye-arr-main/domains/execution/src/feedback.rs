//! Bounded feedback. A model may propose a delta. Only an owner signature applies it.
//!
//! Policy constants do not move without that signature. A rollback artifact
//! restores the previous constant. There is no self-modification path.

/// Proposal. Evidence is a list of artifact hashes, not a narrative.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeedbackProposal {
    /// Epoch the delta belongs to.
    pub epoch: u64,
    /// Signed change to one integer policy constant. Bounded by [`MAX_DELTA`].
    pub delta: i64,
    /// SHA-256 hex of the evidence artifacts.
    pub evidence: Vec<String>,
    /// SHA-256 hex of the held-out evaluation. Must also appear in `evidence`.
    pub held_out_evaluation: String,
    /// Owner signature. Empty means the proposal is not applied.
    pub owner_signature: String,
}

/// What was applied, or the refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FeedbackDecision {
    /// The constant changed and the previous value was kept for rollback.
    Applied {
        /// Value after the delta.
        next: i64,
        /// Rollback artifact name.
        rollback: String,
    },
    /// The proposal was stored and not applied.
    Held,
}

/// Why a proposal was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedbackError {
    /// `|delta|` exceeded [`MAX_DELTA`] or evidence was empty.
    Bound,
    /// A hash was not 64 hex characters.
    Evidence,
}

/// Largest absolute delta one epoch may apply.
pub const MAX_DELTA: i64 = 100;

/// Apply `delta` only when the owner signed and the bound holds.
pub fn apply_proposal(current: i64, proposal: &FeedbackProposal) -> Result<FeedbackDecision, FeedbackError> {
    if proposal.delta.abs() > MAX_DELTA || proposal.evidence.is_empty() {
        return Err(FeedbackError::Bound);
    }
    if !hash_ok(&proposal.held_out_evaluation) || !proposal.evidence.iter().any(|hash| hash == &proposal.held_out_evaluation) {
        return Err(FeedbackError::Evidence);
    }
    for hash in &proposal.evidence {
        if !hash_ok(hash) {
            return Err(FeedbackError::Evidence);
        }
    }
    if !owner_signed(&proposal.owner_signature) {
        return Ok(FeedbackDecision::Held);
    }
    let next = current.saturating_add(proposal.delta);
    Ok(FeedbackDecision::Applied {
        next,
        rollback: format!("rollback-epoch-{}-from-{current}", proposal.epoch),
    })
}

/// Restore the constant named by a rollback artifact. The model cannot call this.
pub fn rollback(artifact: &str, previous: i64) -> Result<i64, FeedbackError> {
    if !artifact.starts_with("rollback-epoch-") {
        return Err(FeedbackError::Bound);
    }
    Ok(previous)
}

fn hash_ok(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn owner_signed(signature: &str) -> bool {
    signature.len() >= 64 && signature.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proposal(delta: i64, signature: &str) -> FeedbackProposal {
        FeedbackProposal {
            epoch: 3,
            delta,
            evidence: vec!["ab".repeat(32)],
            held_out_evaluation: "ab".repeat(32),
            owner_signature: signature.into(),
        }
    }

    #[test]
    fn unsigned_proposal_does_not_move_the_constant_and_the_bound_holds() {
        let held = apply_proposal(10, &proposal(5, "")).expect("held");
        assert_eq!(held, FeedbackDecision::Held);
        let applied = apply_proposal(10, &proposal(5, &"cd".repeat(32))).expect("applied");
        match applied {
            FeedbackDecision::Applied { next, rollback } => {
                assert_eq!(next, 15);
                assert_eq!(super::rollback(&rollback, 10).expect("rollback"), 10);
            }
            FeedbackDecision::Held => panic!("owner signature must apply"),
        }
        assert_eq!(apply_proposal(10, &proposal(MAX_DELTA + 1, &"cd".repeat(32))), Err(FeedbackError::Bound));
        let mut missing = proposal(5, &"cd".repeat(32));
        missing.held_out_evaluation = "ef".repeat(32);
        assert_eq!(apply_proposal(10, &missing), Err(FeedbackError::Evidence));
    }
}
