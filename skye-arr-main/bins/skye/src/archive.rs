//! Local public-trade tape.
//!
//! The official Rust SDK is `kraken-sdk` 0.2.0 from
//! `github.com/krakenfx/kraken-api-sdk` tag `v0.2.0`
//! (<https://docs.kraken.com/home/sdks/rust>). It is not the crates.io crate
//! of the same name (0.1.1, a different author). The official crate is a git
//! dependency, and `deny.toml` sets `unknown-git = "deny"`, so this binary
//! does not link it. What follows is the behavior that crate and the
//! historical-data guide actually specify.
//!
//! Public `Trades` returns at most [`VENUE_PAGE`] rows. The next call passes
//! `last` through unchanged as `since` ([`next_since`]). The next page may
//! repeat the last trade. A non-zero trade id is the identity, so the repeat
//! is dropped. Do not add 1 to `last`. Kraken's historical-data guide says to
//! wait 1–2 seconds between bulk Trades calls. The SDK reports a rate-limit
//! warning and does not sleep. This desk waits [`PUBLIC_GAP_MS`].
//!
//! `kraken-async-rs` `get_trades_history` pages an account's own fills
//! (`start` / `end` / `ofs`). That is not this public tape.
//!
//! [`book_crc32`] is the Spot WS v2 checksum: strip `.` and leading zeros,
//! asks then bids, IEEE CRC-32. The worked example in that SDK hashes to
//! `3310070434`. Nothing here submits an order.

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
/// Milliseconds between public Trades pulls. The historical-data guide says 1–2 seconds.
pub(crate) const PUBLIC_GAP_MS: u64 = 1_500;
/// Simultaneous public Trades calls from this thread.
pub(crate) const CONNECTION_CAP: u8 = 1;

thread_local! {
    static FLIGHTS: Cell<u8> = const { Cell::new(0) };
}

/// One public print. A non-zero `id` is the identity. Otherwise price, size, and time are.
#[derive(Clone, Copy)]
pub(crate) struct Print {
    /// Trade price.
    pub(crate) price: f64,
    /// Trade size.
    pub(crate) volume: f64,
    /// Exchange timestamp, seconds.
    pub(crate) time: f64,
    /// Venue trade id. Zero when the row did not carry one.
    pub(crate) id: u64,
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

/// `last` passed straight through. `None` when there is no cursor. Never `last + 1`.
pub(crate) fn next_since(last: u64) -> Option<u64> {
    if last == 0 { None } else { Some(last) }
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
        let id = trade_id(time_text);
        if price > 0.0 && time > 0.0 && price.is_finite() && time.is_finite() {
            prints.push(Print { price, volume, time, id });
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
        let id = parts.next().and_then(|text| text.parse::<u64>().ok()).unwrap_or(0);
        let row = Print { price: f64::from_bits(price), volume: f64::from_bits(volume), time: f64::from_bits(time), id };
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
        body.push_str(&format!("{:x} {:x} {:x} {}\n", row.price.to_bits(), row.volume.to_bits(), row.time.to_bits(), row.id));
    }
    fs::write(&tmp, body)?;
    fs::rename(&tmp, path)
}

fn key(row: Print) -> (u64, u64, u64) {
    if row.id != 0 {
        (0, row.id, 0)
    } else {
        (row.price.to_bits(), row.volume.to_bits(), row.time.to_bits())
    }
}

fn trade_id(after_time: &str) -> u64 {
    let Some(close) = after_time.find(']') else {
        return 0;
    };
    let inside = after_time.get(..close).unwrap_or("");
    let Some(token) = inside.rsplit(',').next() else {
        return 0;
    };
    let token = token.trim().trim_matches('"');
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    token.parse().unwrap_or(0)
}

/// Spot WS v2 book checksum. Asks first, then bids. Wire strings, not reformatted numbers.
pub(crate) fn book_crc32<'a, A, B>(asks: A, bids: B) -> u32
where
    A: IntoIterator<Item = (&'a str, &'a str)>,
    B: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut crc = 0xFFFF_FFFF_u32;
    for (price, qty) in asks {
        crc = crc_feed(crc, price);
        crc = crc_feed(crc, qty);
    }
    for (price, qty) in bids {
        crc = crc_feed(crc, price);
        crc = crc_feed(crc, qty);
    }
    !crc
}

fn crc_feed(mut crc: u32, text: &str) -> u32 {
    let mut leading = true;
    for byte in text.bytes() {
        if byte == b'.' {
            continue;
        }
        if leading && byte == b'0' {
            continue;
        }
        leading = false;
        crc = crc_byte(crc, byte);
    }
    crc
}

fn crc_byte(mut crc: u32, byte: u8) -> u32 {
    crc ^= u32::from(byte);
    let mut bit = 0;
    while bit < 8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        bit += 1;
    }
    crc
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
        Print { price, volume: 0.1, time, id: 0 }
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

    #[test]
    fn the_cursor_is_not_incremented_and_a_repeated_trade_id_is_dropped() {
        assert_eq!(super::next_since(1_700), Some(1_700));
        assert_ne!(super::next_since(1_700), Some(1_701));
        assert!(super::next_since(0).is_none());
        let body = r#"{"error":[],"result":{"XXBTZUSD":[["37200.00000","0.05000000",1700000001.1234,"b","l","",12345678],["37201.0","0.1",1700000002.0,"s","l","",12345679]],"last":"1700000002000000000"}}"#;
        assert!(parse_page(body).as_ref().is_some_and(|page| page.prints.len() == 2 && page.prints[0].id == 12_345_678 && page.prints[1].id == 12_345_679));
        let Some(page) = parse_page(body) else {
            return;
        };
        let mut tape = page.prints.clone();
        let repeated = [
            Print { price: 1.0, volume: 9.0, time: 9.0, id: 12_345_678 },
            Print { price: 37_202.0, volume: 0.2, time: 1_700_000_003.0, id: 12_345_680 },
        ];
        assert_eq!(merge(&mut tape, &repeated), 1);
        assert_eq!(tape.len(), 3);
        let canon = "45285210000045286415457195345286615457110945289615456091145290215890660452918154553491452947445474945296135380000452975994554245299518772827452835100000004528341545820154528211000000045281010000000452803154592586452790799000045277633101034527753000000045277315460273745276615445238";
        assert_eq!(canon.len(), 281);
        assert_eq!(super::book_crc32([(canon, "")], []), 3_310_070_434);
        let asks = [("45285.21000000", "1.5"), ("45286.41545719", "53")];
        let bids = [("45282.11000000", "0.45"), ("45281.01000000", "0.0001")];
        let folded = super::book_crc32(asks, []);
        let both = super::book_crc32(asks, bids);
        assert_ne!(folded, both);
        assert_eq!(both, super::book_crc32(asks, bids));
    }

    fn now_nonce() -> u64 {
        super::now_ms()
    }
}
