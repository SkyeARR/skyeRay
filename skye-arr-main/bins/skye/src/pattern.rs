//! Holder legs. A price print is not a leg and cannot seal or revise this desk.
//!
//! A serious holder has a balance and either tokens or a unique nft. Thirteen serious holders
//! leaving in an orderly way seal `orderly-dozen`. A silent exit is kept and does not count.
//! A group exit is a jam and does not count. A wallet that is in profit, quiet, and buying
//! heavily is underlined on the card as an exit tell. The sealed card cannot be replaced.
//! Call, post, build, and sign have to be ready before the first raise. Submit is allowed
//! only after that, and only before the ttl. Nothing here is broadcast.

/// Thirteen serious holders leaving in order.
pub(crate) const DOZEN: u8 = 13;
const HIGH_BUYS: u32 = 8;
const TTL: u64 = 60;

/// How a holder left. A jam is not a leg.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Conduct {
    /// Left alone. Recorded, not counted.
    Silent,
    /// Left inside a burst of other transactions. Ignored.
    Group,
    /// Left in sequence, without a jam.
    Orderly,
}

/// One other wallet. The fields are its behavior, not a market price.
#[derive(Clone, Copy)]
pub(crate) struct Holder {
    /// Balance still in the wallet before the event.
    pub(crate) balance: u128,
    /// Fungible token positions.
    pub(crate) tokens: u32,
    /// Unique nfts. Zero means none.
    pub(crate) nfts: u32,
    /// Buys in the recent window.
    pub(crate) buys: u32,
    /// The wallet is ahead of its entries.
    pub(crate) in_profit: bool,
    /// The wallet has gone quiet.
    pub(crate) hush: bool,
}

/// A fact about other holders. A raise is the later move, not the decision.
#[derive(Clone, Copy)]
pub(crate) enum Fact {
    /// A holder left.
    Exit {
        /// How they left.
        conduct: Conduct,
        /// What they held.
        holder: Holder,
    },
    /// A heavy buy by a wallet that may already be quiet and in profit.
    Buy {
        /// The wallet that bought.
        holder: Holder,
    },
    /// The first aggressive lift. It is late if preparation has not happened.
    Raise,
}

/// The card written at the seal. Its fields do not change after that.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Card {
    /// The only answer this desk will give.
    pub(crate) answer: &'static str,
    /// Serious orderly exits at the seal.
    pub(crate) orderly: u8,
    /// Silent exits recorded and not counted.
    pub(crate) silent: u8,
    /// Underlined hush-and-profit tells at the seal.
    pub(crate) hush: u8,
    /// Underlined unusual buy counts at the seal.
    pub(crate) unusual: u8,
    /// Group exits seen and ignored.
    pub(crate) jammed: u8,
}

/// Sealed holder desk.
pub(crate) struct Desk {
    orderly: u8,
    silent: u8,
    jammed: u8,
    hush: u8,
    unusual: u8,
    card: Option<Card>,
    ready: bool,
    late: bool,
    ttl: u64,
}

impl Desk {
    /// Empty card.
    pub(crate) fn new() -> Self {
        Self { orderly: 0, silent: 0, jammed: 0, hush: 0, unusual: 0, card: None, ready: false, late: false, ttl: 0 }
    }

    /// Record a holder fact. A sealed answer is left as it was.
    pub(crate) fn note(&mut self, fact: Fact) -> &'static str {
        match fact {
            Fact::Raise => {
                if !self.ready {
                    self.late = true;
                }
                "raise"
            }
            Fact::Exit { conduct, holder } => self.exit(conduct, holder),
            Fact::Buy { holder } => self.buy(holder),
        }
    }

    /// Mark call, post, build, and sign ready. Refuses after a raise, and before a seal.
    pub(crate) fn prepare(&mut self, now: u64) -> Result<&'static str, &'static str> {
        if self.card.is_none() {
            return Err("not sealed");
        }
        if self.late {
            return Err("raise already completed; preparing now is theater");
        }
        if self.ready {
            return Ok(self.card.map(|card| card.answer).unwrap_or("orderly-dozen"));
        }
        self.ready = true;
        self.ttl = now.saturating_add(TTL);
        self.card.map(|card| card.answer).ok_or("not sealed")
    }

    /// Allow a submit only while the preparation is still inside its ttl.
    pub(crate) fn submit(&mut self, now: u64) -> Result<&'static str, &'static str> {
        let card = self.card.ok_or("not sealed")?;
        if self.late {
            return Err("raise already completed; preparing now is theater");
        }
        if !self.ready {
            return Err("not ready");
        }
        if now > self.ttl {
            return Err("ttl elapsed");
        }
        Ok(card.answer)
    }

    /// A sealed answer stays. There is no second answer.
    pub(crate) fn revise(&mut self, answer: &str) -> Result<(), &'static str> {
        if self.card.is_some() {
            let _ = answer;
            return Err("sealed answer cannot be reverted");
        }
        Err("not sealed")
    }

    /// The sealed card, if the dozen has completed.
    pub(crate) fn card(&self) -> Option<Card> {
        self.card
    }

    fn exit(&mut self, conduct: Conduct, holder: Holder) -> &'static str {
        if self.card.is_some() {
            return "sealed";
        }
        match conduct {
            Conduct::Group => {
                self.jammed = self.jammed.saturating_add(1);
                "jam ignored"
            }
            Conduct::Silent => {
                self.silent = self.silent.saturating_add(1);
                "silent recorded"
            }
            Conduct::Orderly => {
                if !serious(holder) {
                    return "dust ignored";
                }
                self.underline(holder);
                self.orderly = self.orderly.saturating_add(1);
                if self.orderly >= DOZEN {
                    self.seal();
                    return "sealed";
                }
                "orderly"
            }
        }
    }

    fn buy(&mut self, holder: Holder) -> &'static str {
        if self.card.is_some() {
            return "sealed";
        }
        if holder.buys >= HIGH_BUYS {
            self.unusual = self.unusual.saturating_add(1);
        }
        self.underline(holder);
        if holder.buys >= HIGH_BUYS { "unusual buy" } else { "buy" }
    }

    fn underline(&mut self, holder: Holder) {
        if serious(holder) && holder.in_profit && holder.hush {
            self.hush = self.hush.saturating_add(1);
        }
    }

    fn seal(&mut self) {
        if self.card.is_some() {
            return;
        }
        self.card = Some(Card {
            answer: "orderly-dozen",
            orderly: self.orderly,
            silent: self.silent,
            hush: self.hush,
            unusual: self.unusual,
            jammed: self.jammed,
        });
    }
}

fn serious(holder: Holder) -> bool {
    holder.balance > 0 && (holder.tokens > 0 || holder.nfts > 0)
}

#[cfg(test)]
mod tests {
    use super::{Card, Conduct, Desk, Fact, Holder, DOZEN};

    fn serious() -> Holder {
        Holder { balance: 1_000, tokens: 4, nfts: 1, buys: 0, in_profit: false, hush: false }
    }

    fn hush_buyer() -> Holder {
        Holder { balance: 50_000, tokens: 20, nfts: 3, buys: 9, in_profit: true, hush: true }
    }

    fn dozen(desk: &mut Desk) {
        for _ in 0..DOZEN {
            desk.note(Fact::Exit { conduct: Conduct::Orderly, holder: serious() });
        }
    }

    #[test]
    fn thirteen_orderly_exits_seal_once_and_cannot_be_rewritten() {
        let mut desk = Desk::new();
        for _ in 0..12 {
            assert_eq!(desk.note(Fact::Exit { conduct: Conduct::Orderly, holder: serious() }), "orderly");
        }
        assert!(desk.card().is_none());
        assert_eq!(desk.note(Fact::Exit { conduct: Conduct::Orderly, holder: serious() }), "sealed");
        assert_eq!(
            desk.card(),
            Some(Card { answer: "orderly-dozen", orderly: 13, silent: 0, hush: 0, unusual: 0, jammed: 0 })
        );
        assert_eq!(desk.revise("hush-exit"), Err("sealed answer cannot be reverted"));
        assert_eq!(desk.note(Fact::Exit { conduct: Conduct::Orderly, holder: serious() }), "sealed");
        assert_eq!(desk.card().unwrap().orderly, 13);
        assert_eq!(desk.card().unwrap().answer, "orderly-dozen");
    }

    #[test]
    fn jams_silence_and_dust_do_not_count_and_tells_stay_on_the_card() {
        let mut desk = Desk::new();
        assert_eq!(desk.note(Fact::Exit { conduct: Conduct::Group, holder: serious() }), "jam ignored");
        assert_eq!(desk.note(Fact::Exit { conduct: Conduct::Silent, holder: serious() }), "silent recorded");
        let dust = Holder { balance: 0, tokens: 0, nfts: 0, buys: 0, in_profit: false, hush: false };
        assert_eq!(desk.note(Fact::Exit { conduct: Conduct::Orderly, holder: dust }), "dust ignored");
        assert_eq!(desk.note(Fact::Buy { holder: hush_buyer() }), "unusual buy");
        dozen(&mut desk);
        let card = desk.card().unwrap();
        assert_eq!(card.answer, "orderly-dozen");
        assert_eq!(card.orderly, 13);
        assert_eq!(card.silent, 1);
        assert_eq!(card.jammed, 1);
        assert_eq!(card.unusual, 1);
        assert_eq!(card.hush, 1);
    }

    #[test]
    fn preparation_is_before_the_raise_and_submit_dies_with_the_ttl() {
        let mut desk = Desk::new();
        assert_eq!(desk.prepare(0), Err("not sealed"));
        dozen(&mut desk);
        assert_eq!(desk.note(Fact::Raise), "raise");
        assert_eq!(desk.prepare(10), Err("raise already completed; preparing now is theater"));
        assert_eq!(desk.submit(10), Err("raise already completed; preparing now is theater"));

        let mut ready = Desk::new();
        dozen(&mut ready);
        assert_eq!(ready.prepare(10), Ok("orderly-dozen"));
        assert_eq!(ready.submit(70), Ok("orderly-dozen"));
        assert_eq!(ready.submit(71), Err("ttl elapsed"));
        assert_eq!(ready.card().unwrap().answer, "orderly-dozen");
    }
}
