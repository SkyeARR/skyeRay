//! Desk loop. A tick is the old closed signal. A pass reads a market and decides.
//!
//! Shutdown rejects later ticks and passes. Health and metrics are plain text.
//! Replay counts tick lines and pass lines. A pass records the decision. Broadcast is a later live step.

/// One open pass. Built only by [`DeskLoop::hold_tick`]. `id` is never zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tick {
    id: u64,
}

impl Tick {
    /// Pass number this tick will record. Never zero.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn id(self) -> u64 {
        self.id
    }

    /// True when this value was held from a live loop.
    pub(crate) fn held(self) -> bool {
        self.id > 0
    }

    /// A tick no loop opened. Tests use this to kill a deleted gate.
    #[cfg(test)]
    pub(crate) fn unheld() -> Self {
        Self { id: 0 }
    }
}

/// One chain balance on this pass. Atomic units of that chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Balance {
    /// `bitcoin`, `ethereum`, `base`, `solana`, or `usdc`.
    pub chain: &'static str,
    /// Confirmed atomic units. Zero is a reading, not a missing row.
    pub atomic: u128,
}
#[derive(Clone, Debug)]
pub(crate) struct DeskLoop {
    ticks: u64,
    sent: u64,
    executions: u64,
    last_act: &'static str,
    journal: Vec<String>,
    stopped: bool,
}

/// One sensor reading. Zero means that sensor did not answer on this pass.
pub(crate) struct Reading {
    /// Market name, at most 16 bytes.
    pub pair: &'static str,
    /// Satoshis per XMR. Zero when the price feed missed.
    pub spot_sats: u64,
    /// Best bid, satoshis per XMR. Zero when the book missed.
    pub bid_sats: u64,
    /// Best ask, satoshis per XMR. Zero when the book missed.
    pub ask_sats: u64,
    /// Confirmed Bitcoin balance in satoshis.
    pub btc_sats: u64,
    /// Ethereum mainnet balance in wei.
    pub eth_wei: u128,
    /// Base balance in wei.
    pub base_wei: u128,
    /// Solana balance in lamports.
    pub sol_lamports: u64,
    /// Mainnet USDC balance in atomic units.
    pub usdc_atomic: u64,
    /// Last seen trade, satoshis per XMR. Zero when no trade was read.
    pub tx_sats: u64,
    /// Trade versus spot, in basis points. Zero when there is no trade.
    pub yield_bps: i64,
    /// Why this tick opened a debug record. `0` means it did not.
    pub debug: &'static str,
}

impl DeskLoop {
    /// Empty loop.
    pub(crate) fn new() -> Self {
        Self {
            ticks: 0,
            sent: 0,
            executions: 0,
            last_act: "none",
            journal: Vec::new(),
            stopped: false,
        }
    }

    /// The tick the next pass will record. Shutdown has no tick.
    pub(crate) fn hold_tick(&self) -> Result<Tick, &'static str> {
        if self.stopped {
            return Err("stopped");
        }
        Ok(Tick {
            id: self.ticks.saturating_add(1),
        })
    }

    /// One closed signal. The unit test uses this. `--run` uses [`Self::pass`].
    #[cfg(test)]
    pub(crate) fn tick(&mut self, signal: &str, gate_open: bool) -> Result<(), &'static str> {
        if self.stopped {
            return Err("stopped");
        }
        if signal.is_empty() || signal.len() > 64 {
            return Err("signal rejected");
        }
        self.ticks = self.ticks.saturating_add(1);
        let gate = if gate_open { "open" } else { "closed" };
        self.journal
            .push(format!("tick={} signal={signal} gate={gate} send=refused", self.ticks));
        Ok(())
    }

    /// One market pass. The act is `hold`, `stand`, `lift`, or `yield`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn pass(&mut self, reading: &Reading) -> Result<&'static str, &'static str> {
        self.pass_broadcast(reading, false)
    }

    /// One market pass. `broadcast` is recorded only after the live gates sent.
    pub(crate) fn pass_broadcast(&mut self, reading: &Reading, broadcast: bool) -> Result<&'static str, &'static str> {
        if self.stopped {
            return Err("stopped");
        }
        if reading.pair.is_empty() || reading.pair.len() > 16 {
            return Err("signal rejected");
        }
        let balances = balances_for_pass(reading);
        if balances_admit(&balances).is_err() {
            return Err("balances");
        }
        self.ticks = self.ticks.saturating_add(1);
        self.executions = self.executions.saturating_add(1);
        let act = decide(reading.spot_sats, reading.bid_sats, reading.yield_bps, reading.tx_sats != 0);
        self.last_act = act;
        if broadcast {
            self.sent = self.sent.saturating_add(1);
        }
        let range = u8::from(in_ten_percent(reading.yield_bps));
        let sent = u8::from(broadcast);
        self.journal.push(format!(
            "pass={} pair={} spot={} bid={} ask={} btc={} eth={} base={} sol={} usdc={} tx={} yield_bps={} range={range} act={act} debug={} broadcast={sent}",
            self.ticks, reading.pair, reading.spot_sats, reading.bid_sats, reading.ask_sats, reading.btc_sats, reading.eth_wei, reading.base_wei, reading.sol_lamports, reading.usdc_atomic, reading.tx_sats, reading.yield_bps, reading.debug
        ));
        Ok(act)
    }

    /// No further ticks. The journal records the stop.
    pub(crate) fn shutdown(&mut self) {
        if !self.stopped {
            self.stopped = true;
            self.journal.push("shutdown".to_owned());
        }
    }

    /// JSON object. `ok` is false after shutdown.
    pub(crate) fn health(&self) -> String {
        format!(
            "{{\"ok\":{},\"ticks\":{},\"executions\":{},\"broadcasts\":{},\"act\":\"{}\"}}",
            !self.stopped,
            self.ticks,
            self.executions,
            self.sent,
            self.last_act
        )
    }

    /// Prometheus text exposition.
    pub(crate) fn metrics(&self) -> String {
        format!(
            "skye_ticks_total {}\nskye_executions_total {}\nskye_broadcasts_total {}\nskye_sends_total {}\n",
            self.ticks, self.executions, self.sent, self.sent
        )
    }

    /// Tick lines in the journal.
    pub(crate) fn journal(&self) -> &[String] {
        &self.journal
    }
}

/// The five balances on this reading. Never an empty slice.
pub(crate) fn balances_for_pass(reading: &Reading) -> [Balance; 5] {
    [
        Balance {
            chain: "bitcoin",
            atomic: u128::from(reading.btc_sats),
        },
        Balance {
            chain: "ethereum",
            atomic: reading.eth_wei,
        },
        Balance {
            chain: "base",
            atomic: reading.base_wei,
        },
        Balance {
            chain: "solana",
            atomic: u128::from(reading.sol_lamports),
        },
        Balance {
            chain: "usdc",
            atomic: u128::from(reading.usdc_atomic),
        },
    ]
}

/// Admit the rows the pass actually read. An empty slice is not a cadence.
pub(crate) fn balances_admit(balances: &[Balance]) -> Result<usize, &'static str> {
    if balances.is_empty() || balances.iter().any(|row| row.chain.is_empty()) {
        return Err("empty balances");
    }
    Ok(balances.len())
}

/// `hold` without a spot, `yield` when a trade is at least 10% from spot, `lift` when the bid is through the 800 bps offer, otherwise `stand`.
pub(crate) fn decide(spot_sats: u64, bid_sats: u64, yield_bps: i64, saw_tx: bool) -> &'static str {
    if spot_sats == 0 {
        return "hold";
    }
    if saw_tx && in_ten_percent(yield_bps) {
        return "yield";
    }
    let rate = spot_sats.saturating_mul(10_800) / 10_000;
    if bid_sats == 0 {
        return "stand";
    }
    if bid_sats >= rate { "lift" } else { "stand" }
}

/// True when a trade is at least 1000 bps from spot, either side.
pub(crate) fn in_ten_percent(yield_bps: i64) -> bool {
    yield_bps.unsigned_abs() >= 1_000
}

/// Trade price versus spot, in basis points of spot.
#[cfg(test)]
pub(crate) fn yield_bps(spot_sats: u64, tx_sats: u64) -> i64 {
    if spot_sats == 0 || tx_sats == 0 {
        return 0;
    }
    let earned = i128::from(tx_sats) - i128::from(spot_sats);
    i64::try_from(earned * 10_000 / i128::from(spot_sats)).unwrap_or(0)
}

/// Count tick lines and pass lines. A shutdown line is neither.
pub(crate) fn replay(lines: &[String]) -> u64 {
    lines
        .iter()
        .filter(|line| line.starts_with("tick=") || line.starts_with("pass="))
        .count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_stops_the_loop_and_replay_matches_the_journal() {
        let mut desk = DeskLoop::new();
        assert!(desk.tick("eth", true).is_ok());
        assert!(desk.tick("btc", false).is_ok());
        desk.shutdown();
        assert!(desk.tick("sol", true).is_err());
        assert!(desk.health().contains("\"ok\":false"));
        assert!(desk.metrics().contains("skye_ticks_total 2"));
        assert!(desk.metrics().contains("skye_sends_total 0"));
        assert_eq!(replay(desk.journal()), 2);
        assert!(desk.journal().iter().all(|line| !line.contains("send=ok")));
    }

    #[test]
    fn a_pass_decides_from_the_reading_and_does_not_broadcast() {
        let mut desk = DeskLoop::new();
        let hold = Reading { pair: "xmr_btc", spot_sats: 0, bid_sats: 0, ask_sats: 0, btc_sats: 1, eth_wei: 0, base_wei: 0, sol_lamports: 0, usdc_atomic: 0, tx_sats: 0, yield_bps: 0, debug: "0" };
        assert_eq!(desk.pass(&hold).ok(), Some("hold"));
        let stand = Reading { pair: "xmr_btc", spot_sats: 100_000, bid_sats: 100_000, ask_sats: 101_000, btc_sats: 1, eth_wei: 2, base_wei: 9, sol_lamports: 3, usdc_atomic: 4, tx_sats: 100_500, yield_bps: 50, debug: "0" };
        assert_eq!(desk.pass(&stand).ok(), Some("stand"));
        let lift = Reading { pair: "bisq", spot_sats: 100_000, bid_sats: 108_000, ask_sats: 109_000, btc_sats: 1, eth_wei: 0, base_wei: 0, sol_lamports: 0, usdc_atomic: 0, tx_sats: 0, yield_bps: 0, debug: "0" };
        assert_eq!(desk.pass(&lift).ok(), Some("lift"));
        let rich = Reading { pair: "trades", spot_sats: 100_000, bid_sats: 100_000, ask_sats: 101_000, btc_sats: 1, eth_wei: 0, base_wei: 0, sol_lamports: 0, usdc_atomic: 0, tx_sats: 112_000, yield_bps: 1_200, debug: "range" };
        assert_eq!(desk.pass(&rich).ok(), Some("yield"));
        assert!(in_ten_percent(yield_bps(100_000, 112_000)));
        assert!(!in_ten_percent(50));
        desk.shutdown();
        assert!(desk.pass(&stand).is_err());
        assert_eq!(replay(desk.journal()), 4);
        assert!(desk.metrics().contains("skye_executions_total 4"));
        assert!(desk.metrics().contains("skye_broadcasts_total 0"));
        assert!(desk.journal().iter().any(|line| line.contains("debug=range")));
    }

    #[test]
    fn a_pass_admits_the_reading_balances_and_holds_a_tick() {
        let reading = Reading {
            pair: "xmr_btc",
            spot_sats: 1,
            bid_sats: 0,
            ask_sats: 1,
            btc_sats: 5,
            eth_wei: 6,
            base_wei: 7,
            sol_lamports: 8,
            usdc_atomic: 9,
            tx_sats: 0,
            yield_bps: 0,
            debug: "0",
        };
        let rows = balances_for_pass(&reading);
        assert_eq!(rows.len(), 5);
        assert!(balances_admit(&[]).is_err());
        assert_eq!(balances_admit(&rows), Ok(5));
        assert_eq!(rows[0].atomic, 5);
        assert_eq!(rows[4].atomic, 9);
        let desk = DeskLoop::new();
        let tick = desk.hold_tick().expect("tick");
        assert!(tick.held());
        assert_eq!(tick.id(), 1);
        let mut desk = desk;
        assert_eq!(desk.pass(&reading).ok(), Some("stand"));
        assert!(desk.hold_tick().expect("next").id() == 2);
        desk.shutdown();
        assert!(desk.hold_tick().is_err());
    }
}