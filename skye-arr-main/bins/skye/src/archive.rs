//! Local public-trade tape.
//!
//! Kraken's public Trades call returns at most [`VENUE_PAGE`] rows and, per
//! Kraken Support ("What are the API rate limits?", updated 2026-12-14), a
//! pace of about one call a second stays inside the public limit for Trades
//! and OHLC (the limit is per IP and pair). There is no official Kraken Rust
//! SDK. `kraken-async-rs` and `krakenrs` are third-party clients and still
//! stop at that page. `rustrade-data` streams a live book. `nautilus_trader`
//! is Python. `market-maker-rs`, `oxarchive`, `chainrpc`, and `digdigdig3`
//! are not crates this desk can depend on. `oanda-rs` is only a rate-limit
//! example: one in-flight call and [`PUBLIC_GAP_MS`] between pulls.
//!
//! The file is the archive. A later page is merged by price, volume, and
//! time, so the store can grow past one response. The fit still uses only
//! the newest [`FIT_CAP`] rows. Nothing here submits an order.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Rows in one Kraken public Trades response. The file is not held to this.
pub(crate) const VENUE_PAGE: usize = 1_000;
/// Newest rows handed to the intensity fit. The file may be longer.
pub(crate) const FIT_CAP: usize = 20_000;
/// Milliseconds between public Trades pulls. One per second is the published pace.
pub(crate) const PUBLIC_GAP_MS: u64 = 1_100;
/// Simultaneous public Trades calls from this thread.
pub(crate) const CONNECTION_CAP: u8 = 1;

thread_local! {
    static FLIGHTS: Cell<u8> = const { Cell::new(0) };
}

/// One public print. Bits of these three fields are the identity.
#[derive(Clone, Copy)]
pub(crate) struct Print {
    /// Trade price.
    pub(crate) price: f64,
    /// Trade size.
    pub(crate) volume: f64,
    /// Exchange timestamp, seconds.
    pub(crate) time: f64,
}

/// One parsed Trades body.
pub(crate) struct Page {
    /// Prints in the body, at most [`VENUE_PAGE`].
    pub(crate) prints: Vec<Print>,
    /// `last` cursor. Zero when the body did not carry one.
    pub(crate) last: u64,
}

/// Gap check. The connection cap is [`Flight`], not this type.
pub(crate) struct CallBudget {
    /// Milliseconds of the previous pull. Zero means none yet.
    pub(crate) last_ms: u64,
}

/// Holds one slot of [`CONNECTION_CAP`] until dropped.
pub(crate) struct Flight;

impl CallBudget {
    /// `Ok` when `now_ms` is at least [`PUBLIC_GAP_MS`] after the previous pull.
    pub(crate) fn admit(&self, now_ms: u64) -> Result<(), u64> {
        if self.last_ms == 0 {
            return Ok(());
        }
        let ready = self.last_ms.saturating_add(PUBLIC_GAP_MS);
        if now_ms >= ready {
            Ok(())
        } else {
            Err(ready - now_ms)
        }
    }
}

impl Flight {
    /// `None` when this thread already holds [`CONNECTION_CAP`] flights.
    pub(crate) fn try_open() -> Option<Self> {
        FLIGHTS.with(|cell| {
            if cell.get() >= CONNECTION_CAP {
                return None;
            }
            cell.set(cell.get().saturating_add(1));
            Some(Self)
        })
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        FLIGHTS.with(|cell| cell.set(cell.get().saturating_sub(1)));
    }
}

/// Unix milliseconds. Zero when the clock is before the epoch.
pub(crate) fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|span| u64::try_from(span.as_millis()).ok()).unwrap_or(0)
}

/// Nanosecond cursor `lookback_secs` before `now_ms`. This is the first `since`.
pub(crate) fn nanos_before(now_ms: u64, lookback_secs: u64) -> u64 {
    now_ms.saturating_mul(1_000_000).saturating_sub(lookback_secs.saturating_mul(1_000_000_000))
}

/// Public Trades URL. `None` when `pair` is not a short alphanumeric name.
pub(crate) fn trades_url(pair: &str, since: Option<u64>) -> Option<String> {
    if pair.is_empty() || pair.len() > 16 || !pair.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    let mut url = format!("https://api.kraken.com/0/public/Trades?pair={pair}&count={VENUE_PAGE}");
    if let Some(since) = since {
        url.push_str(&format!("&since={since}"));
    }
    Some(url)
}

/// A full page is the venue cap. The archive is not full just because one page is.
pub(crate) fn venue_capped(page_len: usize) -> bool {
    page_len >= VENUE_PAGE
}

/// Parse a Trades body. `None` when Kraken returned an error array.
pub(crate) fn parse_page(body: &str) -> Option<Page> {
    if body.contains("\"error\":[") && !body.contains("\"error\":[]") {
        return None;
    }
    let mut prints = Vec::new();
    let mut cursor = 0usize;
    while prints.len() < VENUE_PAGE {
        let Some(rel) = body.get(cursor..).and_then(|slice| slice.find("[\"")) else {
            break;
        };
        let at = cursor + rel + 2;
        let Some(price_end) = body.get(at..).and_then(|slice| slice.find('"')) else {
            break;
        };
        let price = body.get(at..at + price_end).unwrap_or("").parse::<f64>().unwrap_or(0.0);
        let tail = body.get(at + price_end + 1..).unwrap_or("");
        if !tail.starts_with(",\"") {
            cursor = at + 1;
            continue;
        }
        let volume_body = tail.get(2..).unwrap_or("");
        let Some(volume_end) = volume_body.find('"') else {
            break;
        };
        let volume = volume_body.get(..volume_end).unwrap_or("").parse::<f64>().unwrap_or(0.0);
        let after = volume_body.get(volume_end + 1..).unwrap_or("");
        if !after.starts_with(',') {
            cursor = at + 1;
            continue;
        }
        let time_text = after.get(1..).unwrap_or("");
        let time_end = time_text.find(|ch: char| ch != '.' && !ch.is_ascii_digit()).unwrap_or(time_text.len());
        let time = time_text.get(..time_end).unwrap_or("").parse::<f64>().unwrap_or(0.0);
        if price > 0.0 && time > 0.0 && price.is_finite() && time.is_finite() {
            prints.push(Print { price, volume, time });
        }
        let next = at + price_end + 1;
        cursor = if next > cursor { next } else { cursor + 1 };
    }
    if prints.is_empty() && !body.contains("[\"") {
        return None;
    }
    Some(Page { prints, last: last_cursor(body).unwrap_or(0) })
}

/// Append prints that are not already in `into`. Returns how many were new.
pub(crate) fn merge(into: &mut Vec<Print>, page: &[Print]) -> usize {
    let mut seen: BTreeSet<(u64, u64, u64)> = into.iter().copied().map(key).collect();
    let before = into.len();
    for row in page {
        if !row.price.is_finite() || !row.volume.is_finite() || !row.time.is_finite() || row.price <= 0.0 || row.time <= 0.0 {
            continue;
        }
        if seen.insert(key(*row)) {
            into.push(*row);
        }
    }
    into.len().saturating_sub(before)
}

/// Newest [`FIT_CAP`] prints, ordered by time. A short tape is returned as stored.
pub(crate) fn fit_window(rows: &[Print]) -> Vec<Print> {
    if rows.len() <= FIT_CAP {
        return rows.to_vec();
    }
    let mut ordered = rows.to_vec();
    ordered.sort_by(|left, right| left.time.total_cmp(&right.time));
    let skip = ordered.len() - FIT_CAP;
    ordered.split_off(skip)
}

/// Load a tape. A missing file is empty. A bad line is skipped.
pub(crate) fn load(path: &Path) -> Vec<Print> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(price) = parts.next().and_then(|text| u64::from_str_radix(text, 16).ok()) else {
            continue;
        };
        let Some(volume) = parts.next().and_then(|text| u64::from_str_radix(text, 16).ok()) else {
            continue;
        };
        let Some(time) = parts.next().and_then(|text| u64::from_str_radix(text, 16).ok()) else {
            continue;
        };
        let row = Print { price: f64::from_bits(price), volume: f64::from_bits(volume), time: f64::from_bits(time) };
        if row.price > 0.0 && row.time > 0.0 && row.price.is_finite() && row.time.is_finite() {
            out.push(row);
        }
    }
    out
}

/// Merge `page` into the file. The write is a temp file renamed into place.
pub(crate) fn append(path: &Path, page: &[Print]) -> io::Result<usize> {
    let mut rows = load(path);
    let added = merge(&mut rows, page);
    if added == 0 {
        return Ok(0);
    }
    write_rows(path, &rows)?;
    Ok(added)
}

/// Cursor beside the tape: `<path>.cursor`.
pub(crate) fn cursor_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.cursor", path.display()))
}

/// `(last_pull_ms, since)`. A missing file is `(0, None)`.
pub(crate) fn read_cursor(path: &Path) -> (u64, Option<u64>) {
    let Ok(text) = fs::read_to_string(path) else {
        return (0, None);
    };
    let mut parts = text.split_whitespace();
    let last_ms = parts.next().and_then(|text| text.parse().ok()).unwrap_or(0);
    let since = parts.next().and_then(|text| text.parse::<u64>().ok()).filter(|value| *value > 0);
    (last_ms, since)
}

/// Record the pull time and the next `since`.
pub(crate) fn write_cursor(path: &Path, last_ms: u64, since: Option<u64>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let since = since.unwrap_or(0);
    fs::write(path, format!("{last_ms} {since}\n"))
}

fn write_rows(path: &Path, rows: &[Print]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let mut body = String::new();
    for row in rows {
        body.push_str(&format!("{:x} {:x} {:x}\n", row.price.to_bits(), row.volume.to_bits(), row.time.to_bits()));
    }
    fs::write(&tmp, body)?;
    fs::rename(&tmp, path)
}

fn key(row: Print) -> (u64, u64, u64) {
    (row.price.to_bits(), row.volume.to_bits(), row.time.to_bits())
}

fn last_cursor(body: &str) -> Option<u64> {
    let at = body.rfind("\"last\"")?;
    let rest = body.get(at + 6..)?.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let end = rest.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest.get(..end)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{append, cursor_path, fit_window, load, merge, nanos_before, parse_page, read_cursor, trades_url, venue_capped, write_cursor, CallBudget, Flight, Print, CONNECTION_CAP, FIT_CAP, PUBLIC_GAP_MS, VENUE_PAGE};

    fn row(price: f64, time: f64) -> Print {
        Print { price, volume: 0.1, time }
    }

    #[test]
    fn a_page_is_capped_and_the_file_is_not() {
        let mut tape = Vec::new();
        let mut first = Vec::new();
        let mut second = Vec::new();
        for index in 0..VENUE_PAGE {
            first.push(row(10_000.0 + f64::from(u16::try_from(index).unwrap_or(0)) * 0.01, 1_700_000_000.0 + f64::from(u16::try_from(index).unwrap_or(0))));
        }
        for index in 0..VENUE_PAGE {
            let n = index + VENUE_PAGE;
            second.push(row(10_000.0 + f64::from(u16::try_from(n).unwrap_or(0)) * 0.01, 1_700_000_000.0 + f64::from(u16::try_from(n).unwrap_or(0))));
        }
        assert!(venue_capped(first.len()));
        assert_eq!(merge(&mut tape, &first), VENUE_PAGE);
        assert_eq!(merge(&mut tape, &first), 0);
        assert_eq!(merge(&mut tape, &second), VENUE_PAGE);
        assert!(tape.len() > VENUE_PAGE);
        let window = fit_window(&tape);
        assert_eq!(window.len(), tape.len().min(FIT_CAP));
    }

    #[test]
    fn the_budget_waits_and_the_second_flight_is_refused() {
        let budget = CallBudget { last_ms: 5_000 };
        assert!(budget.admit(5_000).is_err());
        assert_eq!(budget.admit(5_000 + PUBLIC_GAP_MS - 1).unwrap_err(), 1);
        assert!(budget.admit(5_000 + PUBLIC_GAP_MS).is_ok());
        assert!(CallBudget { last_ms: 0 }.admit(1).is_ok());
        let first = Flight::try_open();
        assert!(first.is_some());
        assert!(Flight::try_open().is_none());
        drop(first);
        assert!(Flight::try_open().is_some());
        assert_eq!(CONNECTION_CAP, 1);
    }

    #[test]
    fn pages_round_trip_and_the_url_stays_on_the_public_host() {
        let body = r#"{"error":[],"result":{"XXBTZUSD":[["10000.1","0.2",1700000000.5,"b","m",""],["10001.0","0.1",1700000001.0,"s","l",""]],"last":"1700000001000000000"}}"#;
        assert!(parse_page(body).as_ref().is_some_and(|page| page.prints.len() == 2 && page.last == 1_700_000_001_000_000_000));
        let Some(page) = parse_page(body) else {
            return;
        };
        assert!(parse_page(r#"{"error":["EGeneral:Invalid arguments"]}"#).is_none());
        let Some(url) = trades_url("XBTUSD", Some(page.last)) else {
            return;
        };
        assert_eq!(url, "https://api.kraken.com/0/public/Trades?pair=XBTUSD&count=1000&since=1700000001000000000");
        assert!(trades_url("XBT/USD", None).is_none());
        assert!(trades_url("https://evil.example", None).is_none());
        let dir = std::env::temp_dir().join(format!("skye-tape-{}", now_nonce()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let path = dir.join("xbt.tape");
        assert_eq!(append(&path, &page.prints).ok(), Some(2));
        assert_eq!(append(&path, &page.prints).ok(), Some(0));
        let loaded = load(&path);
        assert_eq!(loaded.len(), 2);
        assert!(loaded[0].price > 10_000.0 && loaded[0].price < 10_002.0);
        let cursor = cursor_path(&path);
        assert!(write_cursor(&cursor, 9, Some(page.last)).is_ok());
        assert_eq!(read_cursor(&cursor), (9, Some(page.last)));
        assert_eq!(nanos_before(1_700_000_000_000, 3_600), 1_700_000_000_000u64.saturating_mul(1_000_000) - 3_600 * 1_000_000_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn now_nonce() -> u64 {
        super::now_ms()
    }
}
