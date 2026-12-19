//! Desk loop. A tick is the old closed signal. A pass reads a market and decides.
//!
//! Shutdown rejects later ticks and passes. Health and metrics are plain text.
//! Replay counts tick lines and pass lines. A pass does not broadcast.

/// In-memory resident state.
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
    /// Confirmed wallet balance in satoshis.
    pub balance_sats: u64,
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

    /// One market pass. The act is `hold`, `stand`, or `lift`. Nothing is broadcast.
    pub(crate) fn pass(&mut self, reading: &Reading) -> Result<&'static str, &'static str> {
        if self.stopped {
            return Err("stopped");
        }
        if reading.pair.is_empty() || reading.pair.len() > 16 {
            return Err("signal rejected");
        }
        self.ticks = self.ticks.saturating_add(1);
        self.executions = self.executions.saturating_add(1);
        let act = decide(reading.spot_sats, reading.bid_sats);
        self.last_act = act;
        self.journal.push(format!(
            "pass={} pair={} spot={} bid={} balance={} act={act} broadcast=0",
            self.ticks, reading.pair, reading.spot_sats, reading.bid_sats, reading.balance_sats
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

/// `hold` when the price is missing, `lift` when the bid is through the 800 bps offer, otherwise `stand`.
pub(crate) fn decide(spot_sats: u64, bid_sats: u64) -> &'static str {
    if spot_sats == 0 {
        return "hold";
    }
    let rate = spot_sats.saturating_mul(10_800) / 10_000;
    if bid_sats == 0 {
        return "stand";
    }
    if bid_sats >= rate { "lift" } else { "stand" }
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
        let hold = Reading { pair: "xmr_btc", spot_sats: 0, bid_sats: 0, balance_sats: 1 };
        assert_eq!(desk.pass(&hold).ok(), Some("hold"));
        let stand = Reading { pair: "xmr_btc", spot_sats: 100_000, bid_sats: 100_000, balance_sats: 1 };
        assert_eq!(desk.pass(&stand).ok(), Some("stand"));
        let lift = Reading { pair: "bisq", spot_sats: 100_000, bid_sats: 108_000, balance_sats: 1 };
        assert_eq!(desk.pass(&lift).ok(), Some("lift"));
        desk.shutdown();
        assert!(desk.pass(&stand).is_err());
        assert_eq!(replay(desk.journal()), 3);
        assert!(desk.metrics().contains("skye_executions_total 3"));
        assert!(desk.metrics().contains("skye_broadcasts_total 0"));
        assert!(desk.journal().iter().all(|line| line.contains("broadcast=0") || line == "shutdown"));
    }
}