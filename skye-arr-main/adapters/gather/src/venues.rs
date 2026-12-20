//! Public trades for Coinbase, Binance, and Kraken, one page at a time.
//!
//! Coinbase walks older prints with `after=<trade id>`. Binance walks forward
//! with `fromId=<aggregate id>` on the market-data host. Kraken walks forward
//! with `since=<last>` on `/0/public/Trades`, at most 1000 prints a call.
//! Paging stops when the page is empty or the cursor does not advance.
//! `max_pages: None` walks until the venue stops, not until a third-party
//! archive plan stops. Kraken depth is a live book, not history. Older books
//! than the venue still serves are what [`crate::BookArchive`] recorded.
//!
//! None of these calls needs an API key. CoinGecko is a price line, not a tape.

use crate::GatherError;
use crate::pace::host_key;
use serde_json::Value;
use std::future::Future;
use std::process::Command;
use std::time::Duration;

/// Venue the desk pages. CoinGecko is a price line in `lines`, not a tape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Venue {
    /// `api.exchange.coinbase.com` public products.
    Coinbase,
    /// `data-api.binance.vision` public market data. This host does not trade.
    Binance,
    /// `api.kraken.com` public trades. The path is `/0/public/` only.
    Kraken,
}

/// Books the public URLs may name. The symbol is chosen here, not from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Book {
    /// BTC against USD or USDT.
    Btc,
    /// ETH against USD or USDT.
    Eth,
    /// SOL against USD or USDT.
    Sol,
    /// XMR against USDT. Coinbase does not list this book.
    Xmr,
}

impl Book {
    fn coinbase(self) -> Result<&'static str, GatherError> {
        match self {
            Self::Btc => Ok("BTC-USD"),
            Self::Eth => Ok("ETH-USD"),
            Self::Sol => Ok("SOL-USD"),
            Self::Xmr => Err(GatherError::Pair),
        }
    }

    fn binance(self) -> &'static str {
        match self {
            Self::Btc => "BTCUSDT",
            Self::Eth => "ETHUSDT",
            Self::Sol => "SOLUSDT",
            Self::Xmr => "XMRUSDT",
        }
    }

    fn kraken(self) -> &'static str {
        match self {
            Self::Btc => "XBTUSD",
            Self::Eth => "ETHUSD",
            Self::Sol => "SOLUSD",
            Self::Xmr => "XMRUSD",
        }
    }
}

/// One public trade. Prices stay text so a page does not round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicTrade {
    /// Price as the venue printed it.
    pub price: String,
    /// Volume as the venue printed it.
    pub volume: String,
    /// Trade time as the venue printed it.
    pub time: String,
}

/// Async budget for a page loop. One permit a second, from `async-throttle-rs`.
pub struct PagePace {
    bucket: async_throttle_rs::TokenBucket,
}

impl PagePace {
    /// Public paging budget: one page a second, shared by both venues.
    pub fn public() -> Self {
        Self {
            bucket: async_throttle_rs::TokenBucket::new(Duration::from_secs(1), 1),
        }
    }

    /// Take the next page permit.
    pub async fn before_page(&self) {
        self.bucket.acquire().await;
    }
}

/// Public trades URL. `cursor` is digits only, so it cannot change the query shape.
pub fn trades_url(venue: Venue, book: Book, cursor: Option<&str>) -> Result<String, GatherError> {
    if let Some(id) = cursor
        && (id.is_empty() || id.len() > 32 || !id.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(GatherError::Page("cursor".into()));
    }
    let mut url = match venue {
        Venue::Coinbase => format!(
            "https://api.exchange.coinbase.com/products/{}/trades?limit=100",
            book.coinbase()?
        ),
        Venue::Binance => format!(
            "https://data-api.binance.vision/api/v3/aggTrades?symbol={}&limit=1000",
            book.binance()
        ),
        Venue::Kraken => format!(
            "https://api.kraken.com/0/public/Trades?pair={}&count=1000",
            book.kraken()
        ),
    };
    if let Some(id) = cursor {
        match venue {
            Venue::Coinbase => url.push_str("&after="),
            Venue::Binance => url.push_str("&fromId="),
            Venue::Kraken => url.push_str("&since="),
        }
        url.push_str(id);
    }
    Ok(url)
}

/// Parse one trades page. The cursor is the id the next call should pass.
pub fn parse_trades_page(
    venue: Venue,
    body: &str,
) -> Result<(Vec<PublicTrade>, String), GatherError> {
    let value: Value = serde_json::from_str(body).map_err(|_| GatherError::Page("json".into()))?;
    if venue == Venue::Kraken {
        return kraken_page(&value);
    }
    let venue_error = value.get("code").is_some()
        || (value.get("message").and_then(Value::as_str).is_some() && value.as_array().is_none());
    if venue_error {
        return Err(GatherError::Page("venue".into()));
    }
    let rows = value
        .as_array()
        .ok_or_else(|| GatherError::Page("rows".into()))?;
    let mut trades = Vec::with_capacity(rows.len());
    let mut cursor = String::new();
    for row in rows {
        let (trade, id) = match venue {
            Venue::Coinbase => coinbase_row(row)?,
            Venue::Binance => binance_row(row)?,
            Venue::Kraken => return Err(GatherError::Page("rows".into())),
        };
        cursor = match venue {
            Venue::Coinbase => oldest_id(&cursor, &id),
            Venue::Binance => next_id(&id)?,
            Venue::Kraken => return Err(GatherError::Page("rows".into())),
        };
        trades.push(trade);
    }
    Ok((trades, cursor))
}

fn kraken_page(value: &Value) -> Result<(Vec<PublicTrade>, String), GatherError> {
    let errors = value
        .get("error")
        .and_then(Value::as_array)
        .ok_or_else(|| GatherError::Page("venue".into()))?;
    if !errors.is_empty() {
        return Err(GatherError::Page("venue".into()));
    }
    let result = value
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| GatherError::Page("rows".into()))?;
    let cursor = json_digits(
        result
            .get("last")
            .ok_or_else(|| GatherError::Page("id".into()))?,
    )?;
    let rows = result
        .values()
        .find_map(Value::as_array)
        .ok_or_else(|| GatherError::Page("rows".into()))?;
    let mut trades = Vec::with_capacity(rows.len());
    for row in rows {
        let cols = row
            .as_array()
            .ok_or_else(|| GatherError::Page("rows".into()))?;
        if cols.len() < 3 {
            return Err(GatherError::Page("rows".into()));
        }
        trades.push(PublicTrade {
            price: json_token(&cols[0])?,
            volume: json_token(&cols[1])?,
            time: json_time(&cols[2])?,
        });
    }
    Ok((trades, cursor))
}

fn coinbase_row(row: &Value) -> Result<(PublicTrade, String), GatherError> {
    let id = json_digits(
        row.get("trade_id")
            .ok_or_else(|| GatherError::Page("id".into()))?,
    )?;
    let trade = PublicTrade {
        price: json_token(
            row.get("price")
                .ok_or_else(|| GatherError::Page("price".into()))?,
        )?,
        volume: json_token(
            row.get("size")
                .ok_or_else(|| GatherError::Page("size".into()))?,
        )?,
        time: json_time(
            row.get("time")
                .ok_or_else(|| GatherError::Page("time".into()))?,
        )?,
    };
    Ok((trade, id))
}

fn binance_row(row: &Value) -> Result<(PublicTrade, String), GatherError> {
    let id = json_digits(row.get("a").ok_or_else(|| GatherError::Page("id".into()))?)?;
    let trade = PublicTrade {
        price: json_token(
            row.get("p")
                .ok_or_else(|| GatherError::Page("price".into()))?,
        )?,
        volume: json_token(
            row.get("q")
                .ok_or_else(|| GatherError::Page("size".into()))?,
        )?,
        time: json_digits(
            row.get("T")
                .ok_or_else(|| GatherError::Page("time".into()))?,
        )?,
    };
    Ok((trade, id))
}

/// Coinbase pages toward older ids, so the cursor is the smallest id on the page.
fn oldest_id(current: &str, id: &str) -> String {
    match current.parse::<u128>().ok() {
        Some(have) => match id.parse::<u128>().ok() {
            Some(next) if next < have => id.to_string(),
            _ => current.to_string(),
        },
        None => id.to_string(),
    }
}

fn next_id(id: &str) -> Result<String, GatherError> {
    let parsed: u128 = id.parse().map_err(|_| GatherError::Page("id".into()))?;
    parsed
        .checked_add(1)
        .map(|value| value.to_string())
        .ok_or_else(|| GatherError::Page("id".into()))
}

fn json_token(value: &Value) -> Result<String, GatherError> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return Err(GatherError::Page("token".into())),
    };
    if !decimal_token(&text) {
        return Err(GatherError::Page("token".into()));
    }
    Ok(text)
}

fn json_digits(value: &Value) -> Result<String, GatherError> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return Err(GatherError::Page("id".into())),
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GatherError::Page("id".into()));
    }
    Ok(text)
}

fn json_time(value: &Value) -> Result<String, GatherError> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return Err(GatherError::Page("time".into())),
    };
    if text.is_empty()
        || text.len() > 40
        || !text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'.' | b'T' | b'Z')
        })
    {
        return Err(GatherError::Page("time".into()));
    }
    Ok(text)
}

fn decimal_token(text: &str) -> bool {
    let mut dots = 0;
    if text.is_empty() || text.len() > 64 {
        return false;
    }
    for byte in text.bytes() {
        if byte == b'.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else if !byte.is_ascii_digit() {
            return false;
        }
    }
    true
}

/// Walk the cursor until it stalls, the page is empty, or `max_pages` is hit.
pub fn page_trades<F>(
    venue: Venue,
    book: Book,
    start: Option<&str>,
    max_pages: Option<u32>,
    mut fetch: F,
) -> Result<Vec<PublicTrade>, GatherError>
where
    F: FnMut(&str) -> Result<String, GatherError>,
{
    walk(venue, book, start, max_pages, |url| fetch(url))
}

fn walk<F>(
    venue: Venue,
    book: Book,
    start: Option<&str>,
    max_pages: Option<u32>,
    mut fetch: F,
) -> Result<Vec<PublicTrade>, GatherError>
where
    F: FnMut(&str) -> Result<String, GatherError>,
{
    let mut cursor = start.map(str::to_string);
    let mut seen: Option<String> = None;
    let mut out = Vec::new();
    let mut pages = 0_u32;
    loop {
        if max_pages.is_some_and(|cap| pages >= cap) {
            break;
        }
        let url = trades_url(venue, book, cursor.as_deref())?;
        let body = fetch(&url)?;
        let (trades, next) = parse_trades_page(venue, &body)?;
        pages = pages.saturating_add(1);
        if trades.is_empty() || next.is_empty() || seen.as_deref() == Some(next.as_str()) {
            if seen.is_none() {
                out.extend(trades);
            }
            break;
        }
        seen = Some(next.clone());
        cursor = Some(next);
        out.extend(trades);
    }
    Ok(out)
}

/// Same walk, waiting on [`PagePace`] before each page.
pub async fn page_trades_paced<F, Fut>(
    venue: Venue,
    book: Book,
    start: Option<&str>,
    max_pages: Option<u32>,
    pace: &PagePace,
    mut fetch: F,
) -> Result<Vec<PublicTrade>, GatherError>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<String, GatherError>>,
{
    let mut cursor = start.map(str::to_string);
    let mut seen: Option<String> = None;
    let mut out = Vec::new();
    let mut pages = 0_u32;
    loop {
        if max_pages.is_some_and(|cap| pages >= cap) {
            break;
        }
        let url = trades_url(venue, book, cursor.as_deref())?;
        pace.before_page().await;
        let body = fetch(url).await?;
        let (trades, next) = parse_trades_page(venue, &body)?;
        pages = pages.saturating_add(1);
        if trades.is_empty() || next.is_empty() || seen.as_deref() == Some(next.as_str()) {
            if seen.is_none() {
                out.extend(trades);
            }
            break;
        }
        seen = Some(next.clone());
        cursor = Some(next);
        out.extend(trades);
    }
    Ok(out)
}

/// One paced GET on the process-wide budget.
pub fn public_get(url: &str) -> Result<String, GatherError> {
    let host = host_key(url).ok_or(GatherError::Host)?;
    let _permit = crate::admit(host)?;
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "12", "-A", "skye/1", url])
        .output()?;
    if !out.status.success() {
        return Err(GatherError::Page("curl".into()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn coinbase(id: u64, price: &str) -> String {
        format!(
            r#"[{{"trade_id":{id},"price":"{price}","size":"0.010","time":"2026-01-01T00:00:00.1Z","side":"buy"}}]"#
        )
    }

    #[test]
    fn coinbase_pages_follow_the_oldest_id_and_stop_when_it_repeats() {
        let mut calls = 0_u32;
        let trades = page_trades(Venue::Coinbase, Book::Btc, None, None, |url| {
            calls += 1;
            if calls == 1 {
                assert_eq!(
                    url,
                    "https://api.exchange.coinbase.com/products/BTC-USD/trades?limit=100"
                );
                Ok(format!(
                    "[{},{}]",
                    coinbase(12, "100.5")
                        .trim_start_matches('[')
                        .trim_end_matches(']'),
                    coinbase(10, "101.0")
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                ))
            } else if calls == 2 {
                assert_eq!(
                    url,
                    "https://api.exchange.coinbase.com/products/BTC-USD/trades?limit=100&after=10"
                );
                Ok(coinbase(9, "101.5"))
            } else {
                assert_eq!(
                    url,
                    "https://api.exchange.coinbase.com/products/BTC-USD/trades?limit=100&after=9"
                );
                Ok(coinbase(9, "101.5"))
            }
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(trades.len(), 3);
        assert_eq!(trades[0].price, "100.5");
        assert_eq!(trades[2].price, "101.5");
    }

    #[test]
    fn binance_pages_use_the_next_aggregate_id() {
        let body = r#"[{"a":10,"p":"100.5","q":"0.01","T":1700000000000}]"#;
        let (trades, cursor) = parse_trades_page(Venue::Binance, body).unwrap();
        assert_eq!(trades[0].price, "100.5");
        assert_eq!(cursor, "11");
        let url = trades_url(Venue::Binance, Book::Xmr, Some("11")).unwrap();
        assert_eq!(
            url,
            "https://data-api.binance.vision/api/v3/aggTrades?symbol=XMRUSDT&limit=1000&fromId=11"
        );
        let kraken = r#"{"error":[],"result":{"XXBTZUSD":[["100.5","0.01",1700000000.1,"b","m",""]],"last":"1700000000100000000"}}"#;
        let (kraken_trades, kraken_cursor) = parse_trades_page(Venue::Kraken, kraken).unwrap();
        assert_eq!(kraken_trades[0].price, "100.5");
        assert_eq!(kraken_cursor, "1700000000100000000");
        let kraken_url = trades_url(Venue::Kraken, Book::Btc, Some("1700000000100000000")).unwrap();
        assert_eq!(
            kraken_url,
            "https://api.kraken.com/0/public/Trades?pair=XBTUSD&count=1000&since=1700000000100000000"
        );
        assert!(parse_trades_page(Venue::Kraken, r#"{"error":["EGeneral"],"result":{}}"#).is_err());
        assert!(trades_url(Venue::Coinbase, Book::Xmr, None).is_err());
        assert!(trades_url(Venue::Binance, Book::Btc, Some("1&symbol=ETHUSDT")).is_err());
    }

    #[tokio::test]
    async fn the_async_bucket_pages_until_the_cursor_stalls() {
        let pace = PagePace::public();
        let calls = AtomicUsize::new(0);
        let trades = page_trades_paced(Venue::Binance, Book::Btc, None, None, &pace, |_url| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move { Ok(r#"[{"a":10,"p":"100.5","q":"0.01","T":1700000000000}]"#.to_string()) }
        })
        .await
        .unwrap();
        assert_eq!(trades.len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
