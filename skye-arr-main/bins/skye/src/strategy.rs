//! One desk loop. `skye run` and `ray run` differ by the `Strategy` value.

/// Order book the desk reads. The loop does not fetch it.
pub struct Book;

/// Risk bits the strategy may see. Gates are computed by the caller.
pub struct RiskState {
    /// Owner signature and journal credit already passed.
    pub gates_clear: bool,
}

/// What the strategy allows the loop to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Do not sign and do not broadcast.
    Hold,
    /// The live desk may enter the runner.
    Send,
}

/// The desk decision. Paper and live are different types.
pub trait Strategy {
    /// Decide from the book and the risk state. Paper ignores both and holds.
    fn decide(&self, book: &Book, risk: &RiskState) -> Decision;
}

/// Live desk strategy. Sends only when the caller marks the gates clear.
pub(crate) struct LiveStrategy;

/// Paper desk strategy. Never signs and never broadcasts.
pub(crate) struct PaperStrategy;

impl Strategy for LiveStrategy {
    fn decide(&self, _book: &Book, risk: &RiskState) -> Decision {
        if risk.gates_clear {
            Decision::Send
        } else {
            Decision::Hold
        }
    }
}

impl Strategy for PaperStrategy {
    fn decide(&self, _book: &Book, _risk: &RiskState) -> Decision {
        Decision::Hold
    }
}

/// The only run loop. Callers construct `LiveStrategy` or `PaperStrategy`.
pub(crate) fn run_loop(strategy: &dyn Strategy, risk: &RiskState) -> Decision {
    strategy.decide(&Book, risk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paper_holds_even_when_gates_are_clear() {
        let risk = RiskState { gates_clear: true };
        assert_eq!(run_loop(&PaperStrategy, &risk), Decision::Hold);
    }

    #[test]
    fn live_sends_only_when_gates_are_clear() {
        assert_eq!(
            run_loop(&LiveStrategy, &RiskState { gates_clear: false }),
            Decision::Hold
        );
        assert_eq!(
            run_loop(&LiveStrategy, &RiskState { gates_clear: true }),
            Decision::Send
        );
    }
}
