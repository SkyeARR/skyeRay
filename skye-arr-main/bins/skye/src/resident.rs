//! Bounded desk loop. It journals every tick and does not broadcast.
//!
//! Shutdown rejects later ticks. Health and metrics are plain text so a probe
//! can read them without a parser crate. Replay counts tick lines only.

/// In-memory resident state. `sent` stays zero: this loop has no socket.
#[derive(Clone, Debug)]
pub(crate) struct DeskLoop {
    ticks: u64,
    sent: u64,
    journal: Vec<String>,
    stopped: bool,
}

impl DeskLoop {
    /// Empty loop.
    pub(crate) fn new() -> Self {
        Self {
            ticks: 0,
            sent: 0,
            journal: Vec::new(),
            stopped: false,
        }
    }

    /// One signal. `gate_open` is recorded. It does not send.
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
            "{{\"ok\":{},\"ticks\":{},\"sent\":{}}}",
            !self.stopped,
            self.ticks,
            self.sent
        )
    }

    /// Prometheus text exposition.
    pub(crate) fn metrics(&self) -> String {
        format!(
            "skye_ticks_total {}\nskye_sends_total {}\n",
            self.ticks, self.sent
        )
    }

    /// Tick lines in the journal.
    pub(crate) fn journal(&self) -> &[String] {
        &self.journal
    }
}

/// Count tick lines. A shutdown line is not a tick.
pub(crate) fn replay(lines: &[String]) -> u64 {
    lines.iter().filter(|line| line.starts_with("tick=")).count() as u64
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
}
