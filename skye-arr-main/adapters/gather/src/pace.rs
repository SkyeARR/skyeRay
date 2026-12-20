//! Per-host budget and a process-wide connection cap.
//!
//! Market hosts pay the whole bucket (one request a second). Kraken's public
//! ceiling is that same one call a second. CoinGecko's keyless API is
//! 10–30 calls a minute, so that host also waits six seconds. Other hosts pay
//! one token of a five-token bucket. That is a ceiling, not a way around the
//! venue's own counter. `oanda-rs` paces before the call the same way; this
//! function is the desk's copy of that shape on `tokio-rate-limit`.

use crate::GatherError;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio_rate_limit::RateLimiter;
use tokio_rate_limit::algorithm::TokenBucket;

const CAP: usize = 4;
const SLOW_GAP: Duration = Duration::from_secs(6);
const MARKET: &[&str] = &[
    "api.exchange.coinbase.com",
    "api.binance.com",
    "data-api.binance.vision",
    "api.kraken.com",
    "markets.bisq.network",
    "api.monerometrics.net",
];
const SLOW: &[&str] = &["api.coingecko.com"];

/// Held across the dial. Dropping it frees the connection slot.
#[must_use = "dropping the permit releases the connection slot before the request"]
pub struct Permit {
    slots: Arc<Slots>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut open = self
            .slots
            .open
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        *open = open.saturating_sub(1);
        self.slots.cv.notify_one();
    }
}

struct Slots {
    limit: usize,
    open: Mutex<usize>,
    cv: Condvar,
}

/// Sync pacer shared by the live `curl` readers.
pub(crate) struct DeskPace {
    limiter: RateLimiter<TokenBucket<String>>,
    slots: Arc<Slots>,
    slow: Mutex<HashMap<String, Instant>>,
}

impl DeskPace {
    /// Five tokens, refilled at five a second. Market hosts spend all five.
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limiter: RateLimiter::from_algorithm(TokenBucket::new(5, 5)),
            slots: Arc::new(Slots {
                limit,
                open: Mutex::new(0),
                cv: Condvar::new(),
            }),
            slow: Mutex::new(HashMap::new()),
        }
    }

    /// Wait for a token, then take a connection slot.
    pub(crate) fn admit_for(&self, host: &str, wait: Duration) -> Result<Permit, GatherError> {
        self.wait_rate(host, wait)?;
        self.acquire(wait)?;
        Ok(Permit {
            slots: Arc::clone(&self.slots),
        })
    }

    fn wait_rate(&self, host: &str, budget: Duration) -> Result<(), GatherError> {
        let cost = if MARKET.contains(&host) { 5 } else { 1 };
        let start = Instant::now();
        loop {
            let decision = self.limiter.check_with_cost(host, cost);
            if decision.permitted {
                break;
            }
            let pause = decision.retry_after.unwrap_or(Duration::from_millis(20));
            let pause = pause
                .max(Duration::from_millis(1))
                .min(Duration::from_secs(2));
            if start.elapsed().saturating_add(pause) > budget {
                return Err(GatherError::RateLimited);
            }
            std::thread::sleep(pause);
        }
        if SLOW.contains(&host) {
            self.wait_gap(host, budget.saturating_sub(start.elapsed()))?;
        }
        Ok(())
    }

    /// CoinGecko's keyless ceiling is well under one call a second.
    fn wait_gap(&self, host: &str, budget: Duration) -> Result<(), GatherError> {
        let mut slow = self.slow.lock().unwrap_or_else(|err| err.into_inner());
        let now = Instant::now();
        if let Some(prev) = slow.get(host).copied() {
            let due = prev + SLOW_GAP;
            if let Some(pause) = due.checked_duration_since(now) {
                if pause > budget {
                    return Err(GatherError::RateLimited);
                }
                drop(slow);
                std::thread::sleep(pause);
                let mut slow = self.slow.lock().unwrap_or_else(|err| err.into_inner());
                slow.insert(host.to_owned(), Instant::now());
                return Ok(());
            }
        }
        slow.insert(host.to_owned(), now);
        Ok(())
    }

    fn acquire(&self, budget: Duration) -> Result<(), GatherError> {
        let mut open = self
            .slots
            .open
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let start = Instant::now();
        while *open >= self.slots.limit {
            let left = budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(GatherError::ConnectionCap);
            }
            let (guard, status) = self
                .slots
                .cv
                .wait_timeout(open, left)
                .unwrap_or_else(|err| err.into_inner());
            open = guard;
            if status.timed_out() && *open >= self.slots.limit {
                return Err(GatherError::ConnectionCap);
            }
        }
        *open += 1;
        Ok(())
    }
}

fn global() -> &'static DeskPace {
    use std::sync::LazyLock;
    static PACE: LazyLock<DeskPace> = LazyLock::new(|| DeskPace::new(CAP));
    &PACE
}

/// Host of an `http` or `https` URL. Userinfo, spaces, and blank hosts are refused.
pub fn host_key(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    if rest
        .bytes()
        .any(|byte| matches!(byte, b'\n' | b'\r' | 0 | b' '))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return None;
    }
    Some(host)
}

/// Admit one dial on the process-wide pacer. The permit must be held until the dial returns.
pub fn admit(host: &str) -> Result<Permit, GatherError> {
    global().admit_for(host, Duration::from_secs(8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_market_host_spends_the_bucket_and_another_host_does_not() {
        let pace = DeskPace::new(4);
        assert!(
            pace.admit_for("api.exchange.coinbase.com", Duration::from_millis(20))
                .is_ok()
        );
        assert!(matches!(
            pace.admit_for("api.exchange.coinbase.com", Duration::from_millis(30)),
            Err(GatherError::RateLimited)
        ));
        assert!(
            pace.admit_for("base-rpc.publicnode.com", Duration::from_millis(20))
                .is_ok()
        );
        assert!(
            pace.admit_for("api.coingecko.com", Duration::from_millis(20))
                .is_ok()
        );
        assert!(matches!(
            pace.admit_for("api.coingecko.com", Duration::from_millis(30)),
            Err(GatherError::RateLimited)
        ));
    }

    #[test]
    fn the_fifth_slot_is_refused_while_four_are_held() {
        let pace = DeskPace::new(4);
        let _held = [
            pace.admit_for("a.example", Duration::from_millis(50))
                .unwrap(),
            pace.admit_for("b.example", Duration::from_millis(50))
                .unwrap(),
            pace.admit_for("c.example", Duration::from_millis(50))
                .unwrap(),
            pace.admit_for("d.example", Duration::from_millis(50))
                .unwrap(),
        ];
        assert!(matches!(
            pace.admit_for("e.example", Duration::from_millis(40)),
            Err(GatherError::ConnectionCap)
        ));
    }

    #[test]
    fn the_host_is_the_authority_without_a_user_or_a_port() {
        assert_eq!(
            host_key("https://api.exchange.coinbase.com/products/BTC-USD/book?level=1"),
            Some("api.exchange.coinbase.com")
        );
        assert_eq!(
            host_key("http://stagenet.xmr-tw.org:38081/json_rpc"),
            Some("stagenet.xmr-tw.org")
        );
        assert!(host_key("https://user:secret@api.binance.com/").is_none());
        assert!(host_key("file:///tmp/book").is_none());
    }
}
