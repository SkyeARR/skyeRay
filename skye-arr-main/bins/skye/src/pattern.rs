//! Known ascending leg patterns. Quote, call, build, sign, and submit stay closed until one recurs.
//!
//! An up leg is the only market that rose on that tick. Three legs match a known pattern when they
//! arrive in that order and each rise is larger than the one before it. The first completion is
//! only a sighting. The second arms the desk. Nothing here writes an OP_RETURN or a memo.

/// The four markets, in catalog order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leg {
    Btc,
    Eth,
    Sol,
    Xmr,
}

/// A stage that is closed until the pattern has recurred and the earlier stages have passed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Read a price for the armed pattern.
    Quote,
    /// Call the route that the quote named.
    Call,
    /// Build the route. This is not a memo.
    Mev,
    /// Assemble the transaction.
    Build,
    /// Sign the assembled transaction.
    Sign,
    /// Submit the signed transaction.
    Submit,
}

/// What a stage may return after the gate is open. The label is text. The body is not a tag.
pub(crate) struct Record {
    /// Desk label.
    pub(crate) label: &'static str,
    /// The pattern that armed the desk.
    pub(crate) pattern: &'static str,
    /// The stage that just verified.
    pub(crate) stage: &'static str,
}

/// One tick of last-trade changes. Prices and deltas are scaled by 1e8.
pub(crate) struct Move {
    /// BTC last and its change.
    pub(crate) btc: (i64, i64),
    /// ETH last and its change.
    pub(crate) eth: (i64, i64),
    /// SOL last and its change.
    pub(crate) sol: (i64, i64),
    /// XMR last and its change.
    pub(crate) xmr: (i64, i64),
}

const KNOWN: [(&[Leg], &str); 4] = [
    (&[Leg::Btc, Leg::Eth, Leg::Sol], "btc-eth-sol"),
    (&[Leg::Eth, Leg::Sol, Leg::Xmr], "eth-sol-xmr"),
    (&[Leg::Btc, Leg::Sol, Leg::Xmr], "btc-sol-xmr"),
    (&[Leg::Sol, Leg::Eth, Leg::Btc], "sol-eth-btc"),
];

/// Remembers sightings. Armed only after the same known pattern completes twice.
pub(crate) struct Patterns {
    legs: Vec<(Leg, i64)>,
    seen: [u8; 4],
    armed: Option<usize>,
    verified: u8,
}

impl Patterns {
    /// No sightings.
    pub(crate) fn new() -> Self {
        Self { legs: Vec::new(), seen: [0; 4], armed: None, verified: 0 }
    }

    /// Take one tick. Returns the pattern name once it has been seen, and whether the desk is armed.
    pub(crate) fn observe(&mut self, tick: Move) -> (&'static str, u8, bool) {
        if let Some((leg, bps)) = clean_leg(&tick) {
            self.legs.push((leg, bps));
            if self.legs.len() > 3 {
                self.legs.remove(0);
            }
            if self.legs.len() == 3 {
                if let Some(index) = known(&self.legs) {
                    self.seen[index] = self.seen[index].saturating_add(1);
                    if self.seen[index] >= 2 {
                        self.armed = Some(index);
                    }
                    self.legs.clear();
                    return (KNOWN[index].1, self.seen[index], self.armed == Some(index));
                }
            }
        }
        match self.armed {
            Some(index) => (KNOWN[index].1, self.seen[index], true),
            None => ("none", 0, false),
        }
    }

    /// Verify the next stage. Refuses until the same ascending pattern has recurred.
    pub(crate) fn verify(&mut self, stage: Stage) -> Result<Record, &'static str> {
        let index = self.armed.ok_or("ascending leg pattern has not recurred")?;
        let need = match stage {
            Stage::Quote => 0,
            Stage::Call => 1,
            Stage::Mev => 2,
            Stage::Build => 3,
            Stage::Sign => 4,
            Stage::Submit => 5,
        };
        if self.verified != need {
            return Err("earlier stage is not verified");
        }
        self.verified = self.verified.saturating_add(1);
        Ok(Record { label: "skye", pattern: KNOWN[index].1, stage: stage_name(stage) })
    }
}

fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::Quote => "quote",
        Stage::Call => "call",
        Stage::Mev => "mev",
        Stage::Build => "build",
        Stage::Sign => "sign",
        Stage::Submit => "submit",
    }
}

fn clean_leg(tick: &Move) -> Option<(Leg, i64)> {
    let rows = [(Leg::Btc, tick.btc), (Leg::Eth, tick.eth), (Leg::Sol, tick.sol), (Leg::Xmr, tick.xmr)];
    let mut up: Option<(Leg, i64)> = None;
    for (leg, (price, delta)) in rows {
        let bps = rise_bps(price, delta)?;
        if bps > 0 {
            if up.is_some() {
                return None;
            }
            up = Some((leg, bps));
        }
    }
    up
}

fn rise_bps(price: i64, delta: i64) -> Option<i64> {
    if price <= 0 {
        return None;
    }
    Some(i64::try_from(i128::from(delta).saturating_mul(10_000).saturating_div(i128::from(price))).unwrap_or(0))
}

fn known(legs: &[(Leg, i64)]) -> Option<usize> {
    if legs.len() != 3 || !(legs[0].1 < legs[1].1 && legs[1].1 < legs[2].1) {
        return None;
    }
    KNOWN.iter().position(|(order, _)| order[0] == legs[0].0 && order[1] == legs[1].0 && order[2] == legs[2].0)
}

#[cfg(test)]
mod tests {
    use super::{Move, Patterns, Stage};

    fn up(btc: i64, eth: i64, sol: i64, xmr: i64) -> Move {
        Move { btc: (10_000, btc), eth: (10_000, eth), sol: (10_000, sol), xmr: (10_000, xmr) }
    }

    #[test]
    fn one_ascent_does_not_arm_and_the_repeat_does() {
        let mut desk = Patterns::new();
        assert_eq!(desk.observe(up(10, 0, 0, 0)).0, "none");
        assert_eq!(desk.observe(up(0, 20, 0, 0)).0, "none");
        assert_eq!(desk.observe(up(0, 0, 30, 0)), ("btc-eth-sol", 1, false));
        assert_eq!(desk.observe(up(10, 0, 0, 0)).0, "none");
        assert_eq!(desk.observe(up(0, 20, 0, 0)).0, "none");
        assert_eq!(desk.observe(up(0, 0, 40, 0)), ("btc-eth-sol", 2, true));
        assert!(desk.verify(Stage::Quote).is_ok());
        assert!(desk.verify(Stage::Submit).is_err());
        assert!(desk.verify(Stage::Call).is_ok());
        assert!(desk.verify(Stage::Mev).is_ok());
        assert!(desk.verify(Stage::Build).is_ok());
        assert!(desk.verify(Stage::Sign).is_ok());
        let record = desk.verify(Stage::Submit).unwrap();
        assert_eq!(record.label, "skye");
        assert_eq!(record.pattern, "btc-eth-sol");
        assert_eq!(record.stage, "submit");
    }

    #[test]
    fn a_flat_or_unknown_sequence_never_opens_the_desk() {
        let mut desk = Patterns::new();
        assert!(desk.verify(Stage::Quote).is_err());
        let (name, _, armed) = desk.observe(up(10, 5, 0, 0));
        assert_eq!(name, "none");
        assert!(!armed);
        for tick in [up(30, 0, 0, 0), up(0, 20, 0, 0), up(0, 0, 10, 0)] {
            assert!(!desk.observe(tick).2);
        }
        assert!(desk.verify(Stage::Quote).is_err());
    }
}
