//! Fresh Coinbase and Binance last trades for the native coins. A miss does not reuse the previous print.

use std::process::Command;

/// One ticker response. Deltas are against the previous successful response only.
pub(crate) struct Quote {
    /// Last BTCUSD, scaled by 1e8.
    pub(crate) btc: i64,
    /// Last XMRUSD, scaled by 1e8.
    pub(crate) xmr: i64,
    /// Change in the BTC last trade.
    pub(crate) btc_d: i64,
    /// Change in the ETH last trade.
    pub(crate) eth_d: i64,
    /// Change in the SOL last trade.
    pub(crate) sol_d: i64,
    /// Change in the XMR last trade.
    pub(crate) xmr_d: i64,
    /// New trades since the previous response, summed across the four books.
    pub(crate) prints: u64,
    /// Exchange text for the four lasts, in order.
    pub(crate) text: [String; 4],
}

/// Previous lasts and trade counts.
pub(crate) struct Tape {
    last: Option<[i64; 4]>,
    trades: Option<[u64; 4]>,
}

impl Tape {
    /// Empty tape.
    pub(crate) fn new() -> Self {
        Self {
            last: None,
            trades: None,
        }
    }

    /// One live ticker. `None` means this tick has no price.
    pub(crate) fn fetch(&mut self) -> Option<Quote> {
        let body = curl(
            "https://api.binance.com/api/v3/ticker/24hr?symbols=%5B%22BTCUSDT%22,%22ETHUSDT%22,%22SOLUSDT%22,%22XMRUSDT%22%5D",
        )?;
        let btc = field(&body, "BTCUSDT")?;
        let eth = field(&body, "ETHUSDT")?;
        let sol = field(&body, "SOLUSDT")?;
        let xmr = field(&body, "XMRUSDT")?;
        let px = [btc.0, eth.0, sol.0, xmr.0];
        let counts = [btc.2, eth.2, sol.2, xmr.2];
        let (deltas, prints) = match (self.last, self.trades) {
            (Some(prev), Some(seen)) => {
                let deltas = [
                    px[0] - prev[0],
                    px[1] - prev[1],
                    px[2] - prev[2],
                    px[3] - prev[3],
                ];
                let prints = counts
                    .iter()
                    .zip(seen)
                    .map(|(now, then)| now.saturating_sub(then))
                    .sum();
                (deltas, prints)
            }
            _ => ([0; 4], 0),
        };
        self.last = Some(px);
        self.trades = Some(counts);
        Some(Quote {
            btc: px[0],
            xmr: px[3],
            btc_d: deltas[0],
            eth_d: deltas[1],
            sol_d: deltas[2],
            xmr_d: deltas[3],
            prints,
            text: [btc.1, eth.1, sol.1, xmr.1],
        })
    }
}

fn field(body: &str, symbol: &str) -> Option<(i64, String, u64)> {
    let key = format!("\"symbol\":\"{symbol}\"");
    let start = body.find(&key)?;
    let rest = body.get(start..)?;
    let end = rest
        .get(key.len()..)
        .and_then(|slice| slice.find("\"symbol\""))
        .unwrap_or(rest.len());
    let window = rest.get(..end)?;
    let price = quoted_after(window, "\"lastPrice\":\"")?;
    let trades = int_after(window, "\"count\":")?;
    Some((scale(&price)?, price, trades))
}

fn quoted_after(body: &str, marker: &str) -> Option<String> {
    let start = body.find(marker)? + marker.len();
    let slice = body.get(start..)?;
    let end = slice.find('"')?;
    Some(slice.get(..end)?.to_owned())
}

fn int_after(body: &str, marker: &str) -> Option<u64> {
    let start = body.find(marker)? + marker.len();
    let slice = body.get(start..)?.trim_start();
    let end = slice
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(slice.len());
    slice.get(..end)?.parse().ok()
}

fn scale(text: &str) -> Option<i64> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let major: i64 = whole.parse().ok()?;
    let mut minor_text: String = frac
        .chars()
        .filter(|ch| ch.is_ascii_digit())
        .take(8)
        .collect();
    while minor_text.len() < 8 {
        minor_text.push('0');
    }
    let minor: i64 = minor_text.parse().ok()?;
    major.checked_mul(100_000_000)?.checked_add(minor)
}

fn curl(url: &str) -> Option<String> {
    let host = adapter_gather::host_key(url)?;
    let _permit = adapter_gather::admit(host).ok()?;
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "8", "-A", "skye/1", url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let body = String::from_utf8_lossy(&out.stdout).into_owned();
    if body.contains("\"code\":") {
        return None;
    }
    Some(body)
}
