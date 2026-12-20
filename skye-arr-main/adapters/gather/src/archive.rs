//! Local book and trade archive.
//!
//! Append-only text. There is no row cap and no vendor tier. Replay returns
//! every line that was written. A public REST book is only the top the venue
//! still serves; a line written here is the copy the desk keeps.

use crate::GatherError;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// One stored observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BookRow {
    /// Top of book. Prices are 1e8 so the file does not store a binary float.
    Book {
        /// Venue token, for example `coinbase`.
        venue: String,
        /// Symbol token, for example `BTCUSD`.
        symbol: String,
        /// Bid times 1e8.
        bid_e8: i64,
        /// Ask times 1e8.
        ask_e8: i64,
        /// Displayed bid size, whole units.
        bid_sz: u64,
        /// Displayed ask size, whole units.
        ask_sz: u64,
    },
    /// One public trade from a paged response.
    Trade {
        /// Venue token.
        venue: String,
        /// Symbol token.
        symbol: String,
        /// Price text.
        price: String,
        /// Volume text.
        volume: String,
        /// Time text.
        time: String,
        /// Cursor that page asked the next call to use.
        cursor: String,
    },
}

/// A file of [`BookRow`] lines.
pub struct BookArchive {
    path: PathBuf,
    lock: Mutex<()>,
}

impl BookArchive {
    /// Create the file if it is missing. Parents are created.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GatherError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    /// Append one top. Tokens are ASCII letters and digits only.
    pub fn append_book(
        &self,
        venue: &str,
        symbol: &str,
        bid_e8: i64,
        ask_e8: i64,
        bid_sz: u64,
        ask_sz: u64,
    ) -> Result<(), GatherError> {
        if !token(venue) || !token(symbol) {
            return Err(GatherError::Archive("token".into()));
        }
        self.write_line(&format!(
            "book {venue} {symbol} {bid_e8} {ask_e8} {bid_sz} {ask_sz}"
        ))
    }

    /// Append one trade. Price, volume, time, and cursor cannot contain spaces.
    pub fn append_trade(
        &self,
        venue: &str,
        symbol: &str,
        price: &str,
        volume: &str,
        time: &str,
        cursor: &str,
    ) -> Result<(), GatherError> {
        if !token(venue)
            || !token(symbol)
            || !loose_token(price)
            || !loose_token(volume)
            || !loose_token(time)
            || !loose_token(cursor)
        {
            return Err(GatherError::Archive("token".into()));
        }
        self.write_line(&format!(
            "trade {venue} {symbol} {price} {volume} {time} {cursor}"
        ))
    }

    /// Every well-formed line, in write order. A short line is an error, not a skipped row.
    pub fn replay(&self) -> Result<Vec<BookRow>, GatherError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let text = fs::read_to_string(&self.path)?;
        let mut rows = Vec::new();
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            rows.push(parse_line(line)?);
        }
        Ok(rows)
    }

    fn write_line(&self, line: &str) -> Result<(), GatherError> {
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        Ok(())
    }
}

fn token(text: &str) -> bool {
    !text.is_empty() && text.len() <= 24 && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn loose_token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn parse_line(line: &str) -> Result<BookRow, GatherError> {
    let mut parts = line.split(' ');
    match parts.next() {
        Some("book") => {
            let venue = owned(parts.next())?;
            let symbol = owned(parts.next())?;
            let bid_e8 = parse_i64(parts.next())?;
            let ask_e8 = parse_i64(parts.next())?;
            let bid_sz = parse_u64(parts.next())?;
            let ask_sz = parse_u64(parts.next())?;
            if parts.next().is_some() {
                return Err(GatherError::Archive("book".into()));
            }
            Ok(BookRow::Book {
                venue,
                symbol,
                bid_e8,
                ask_e8,
                bid_sz,
                ask_sz,
            })
        }
        Some("trade") => Ok(BookRow::Trade {
            venue: owned(parts.next())?,
            symbol: owned(parts.next())?,
            price: owned(parts.next())?,
            volume: owned(parts.next())?,
            time: owned(parts.next())?,
            cursor: owned(parts.next())?,
        }),
        _ => Err(GatherError::Archive("kind".into())),
    }
}

fn owned(text: Option<&str>) -> Result<String, GatherError> {
    text.map(str::to_string)
        .ok_or_else(|| GatherError::Archive("field".into()))
}

fn parse_i64(text: Option<&str>) -> Result<i64, GatherError> {
    text.and_then(|value| value.parse().ok())
        .ok_or_else(|| GatherError::Archive("i64".into()))
}

fn parse_u64(text: Option<&str>) -> Result<u64, GatherError> {
    text.and_then(|value| value.parse().ok())
        .ok_or_else(|| GatherError::Archive("u64".into()))
}

fn scale_e8(px: f64) -> Option<i64> {
    if !px.is_finite() || px < 0.0 {
        return None;
    }
    let scaled = (px * 100_000_000.0).round();
    if scaled > i64::MAX as f64 {
        return None;
    }
    Some(scaled as i64)
}

/// One top from the live depth read. `SKYE_BOOK_ARCHIVE` points at the file.
pub fn record_top(
    path: impl AsRef<Path>,
    venue: &str,
    symbol: &str,
    bid: f64,
    ask: f64,
    bid_sz: u64,
    ask_sz: u64,
) -> Result<(), GatherError> {
    if !token(venue) || !token(symbol) {
        return Err(GatherError::Archive("token".into()));
    }
    let bid_e8 = scale_e8(bid).ok_or_else(|| GatherError::Archive("bid".into()))?;
    let ask_e8 = scale_e8(ask).ok_or_else(|| GatherError::Archive("ask".into()))?;
    BookArchive::open(path)?.append_book(venue, symbol, bid_e8, ask_e8, bid_sz, ask_sz)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_returns_every_line_past_a_two_row_vendor_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("book.log");
        let archive = BookArchive::open(&path).unwrap();
        for n in 0..5 {
            archive
                .append_book(
                    "coinbase",
                    "BTCUSD",
                    100_0000_0000 + n,
                    101_0000_0000 + n,
                    1,
                    2,
                )
                .unwrap();
        }
        archive
            .append_trade("coinbase", "BTCUSD", "100.5", "0.01", "1700000000.1", "10")
            .unwrap();
        let rows = archive.replay().unwrap();
        assert_eq!(rows.len(), 6);
        assert!(matches!(rows[5], BookRow::Trade { ref cursor, .. } if cursor == "10"));
    }
}
