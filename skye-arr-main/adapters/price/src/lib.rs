//! Price-feed adapter. Parses a fixed JSON document and can fetch it over HTTP.
//!
//! The HTTP transport speaks `http://` only, with a size cap and no redirects.
//! A failed parse does not become a price.

#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use port_price::{PriceError, PriceFeed, PriceTick};
use serde::Deserialize;

mod quorum;

pub use quorum::ProviderHealth;
pub use quorum::agreed;
pub use quorum::combine;
pub use quorum::provider_set;

const MAX_BODY: usize = 64 * 1024;

/// Quote document. Unknown fields are rejected.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PriceDocument {
    asset: String,
    price_atomic: String,
    decimals: u8,
    source: String,
}

/// In-memory feed. Used by the dry-run desk and by tests.
#[derive(Clone, Debug)]
pub struct FixturePriceFeed {
    tick: PriceTick,
}

impl FixturePriceFeed {
    /// One fixed quote. `price_atomic` is not a float.
    pub fn new(
        asset_id: impl Into<String>,
        price_atomic: u128,
        decimals: u8,
        source: impl Into<String>,
    ) -> Self {
        Self {
            tick: PriceTick {
                asset_id: asset_id.into(),
                price_atomic,
                decimals,
                source: source.into(),
            },
        }
    }
}

impl PriceFeed for FixturePriceFeed {
    fn quote(&self, asset_id: &str) -> Result<PriceTick, PriceError> {
        if asset_id != self.tick.asset_id {
            return Err(PriceError::Refused("asset is not on this fixture"));
        }
        Ok(self.tick.clone())
    }
}

/// HTTP feed. `endpoint` is `http://host:port` with no path and no userinfo.
#[derive(Clone, Debug)]
pub struct HttpPriceFeed {
    host: String,
    port: u16,
    timeout: Duration,
}

impl HttpPriceFeed {
    /// Parse an `http://host:port` endpoint.
    pub fn connect(endpoint: &str) -> Result<Self, PriceError> {
        let (host, port) = parse_http_origin(endpoint)?;
        Ok(Self {
            host,
            port,
            timeout: Duration::from_secs(3),
        })
    }
}

/// Two feeds. After `open_after` consecutive primary failures the breaker
/// opens and only the secondary is asked. A primary success closes it.
/// A quote whose asset does not match the request is a failure, not a price.
pub struct FallbackFeed<P, S> {
    primary: P,
    secondary: S,
    open_after: usize,
    failures: AtomicUsize,
}

impl<P, S> FallbackFeed<P, S> {
    /// `open_after` must be at least 1.
    pub fn new(primary: P, secondary: S, open_after: usize) -> Result<Self, PriceError> {
        if open_after == 0 || open_after > 32 {
            return Err(PriceError::Refused("breaker threshold rejected"));
        }
        Ok(Self {
            primary,
            secondary,
            open_after,
            failures: AtomicUsize::new(0),
        })
    }
}

impl<P, S> PriceFeed for FallbackFeed<P, S>
where
    P: PriceFeed,
    S: PriceFeed,
{
    fn quote(&self, asset_id: &str) -> Result<PriceTick, PriceError> {
        if !asset_token(asset_id) {
            return Err(PriceError::Refused("asset id has unsupported characters"));
        }
        if self.failures.load(Ordering::Relaxed) >= self.open_after {
            return checked(&self.secondary, asset_id);
        }
        match checked(&self.primary, asset_id) {
            Ok(tick) => {
                self.failures.store(0, Ordering::Relaxed);
                Ok(tick)
            }
            Err(err) => {
                let count = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
                if count >= self.open_after {
                    return checked(&self.secondary, asset_id);
                }
                Err(err)
            }
        }
    }
}

fn checked(feed: &impl PriceFeed, asset_id: &str) -> Result<PriceTick, PriceError> {
    let tick = feed.quote(asset_id)?;
    if tick.asset_id != asset_id || tick.decimals > 18 || tick.source.is_empty() {
        return Err(PriceError::Refused("quote failed validation"));
    }
    Ok(tick)
}

/// Fixture pair, or an HTTP primary with a fixture secondary.
pub enum DeskFeed {
    /// Both sides are fixtures. Used when no price URL is configured.
    Local(FallbackFeed<FixturePriceFeed, FixturePriceFeed>),
    /// HTTP primary. The fixture is the breaker secondary, not a vendor.
    Remote(FallbackFeed<HttpPriceFeed, FixturePriceFeed>),
}

impl PriceFeed for DeskFeed {
    fn quote(&self, asset_id: &str) -> Result<PriceTick, PriceError> {
        match self {
            Self::Local(inner) => inner.quote(asset_id),
            Self::Remote(inner) => inner.quote(asset_id),
        }
    }
}

/// Build the desk feed for one asset. `http` is `http://host:port` or absent.
pub fn desk_feed(asset_id: &str, http: Option<&str>) -> Result<DeskFeed, PriceError> {
    if !asset_token(asset_id) {
        return Err(PriceError::Refused("asset id has unsupported characters"));
    }
    let secondary = FixturePriceFeed::new(asset_id, 1, 8, "secondary");
    match http {
        None => {
            let primary = FixturePriceFeed::new(asset_id, 250_000, 8, "fixture");
            Ok(DeskFeed::Local(FallbackFeed::new(primary, secondary, 3)?))
        }
        Some(endpoint) => {
            let primary = HttpPriceFeed::connect(endpoint)?;
            Ok(DeskFeed::Remote(FallbackFeed::new(primary, secondary, 3)?))
        }
    }
}

impl PriceFeed for HttpPriceFeed {
    fn quote(&self, asset_id: &str) -> Result<PriceTick, PriceError> {
        if !asset_token(asset_id) {
            return Err(PriceError::Refused("asset id has unsupported characters"));
        }
        let path = format!("/price?asset={asset_id}");
        let body = http_get(&self.host, self.port, &path, self.timeout)?;
        let tick = parse_price_document(&body)?;
        if tick.asset_id != asset_id {
            return Err(PriceError::Refused("feed returned a different asset"));
        }
        Ok(tick)
    }
}

/// Parse a price document. This is a fuzz target: it must not panic.
pub fn parse_price_document(bytes: &[u8]) -> Result<PriceTick, PriceError> {
    if bytes.len() > MAX_BODY {
        return Err(PriceError::Refused("price document is too large"));
    }
    let document: PriceDocument = serde_json::from_slice(bytes)
        .map_err(|_| PriceError::Unavailable("price document rejected".into()))?;
    if !asset_token(&document.asset) || !asset_token(&document.source) {
        return Err(PriceError::Refused("asset or source is not a token"));
    }
    if document.decimals > 18 {
        return Err(PriceError::Refused("decimals above 18"));
    }
    if document.price_atomic.is_empty() || document.price_atomic.len() > 40 {
        return Err(PriceError::Refused("price length is invalid"));
    }
    if !document
        .price_atomic
        .bytes()
        .all(|byte| byte.is_ascii_digit())
    {
        return Err(PriceError::Refused("price is not an integer"));
    }
    let price_atomic = document
        .price_atomic
        .parse::<u128>()
        .map_err(|_| PriceError::Refused("price does not fit u128"))?;
    Ok(PriceTick {
        asset_id: document.asset,
        price_atomic,
        decimals: document.decimals,
        source: document.source,
    })
}

fn asset_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
        })
}

/// `http://host:port` only. HTTPS is refused rather than downgraded.
pub fn parse_http_origin(endpoint: &str) -> Result<(String, u16), PriceError> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or(PriceError::Refused("only http:// endpoints are accepted"))?;
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(PriceError::Refused("endpoint must be host and port only"));
    }
    let (host, port_text) = rest
        .rsplit_once(':')
        .ok_or(PriceError::Refused("endpoint needs a port"))?;
    if host.is_empty() || host.len() > 253 || host.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(PriceError::Refused("host rejected"));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| PriceError::Refused("port rejected"))?;
    if port == 0 {
        return Err(PriceError::Refused("port rejected"));
    }
    Ok((host.to_owned(), port))
}

fn http_get(host: &str, port: u16, path: &str, timeout: Duration) -> Result<Vec<u8>, PriceError> {
    let mut stream =
        TcpStream::connect((host, port)).map_err(|err| PriceError::Unavailable(err.to_string()))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| PriceError::Unavailable(err.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| PriceError::Unavailable(err.to_string()))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| PriceError::Unavailable(err.to_string()))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if raw.len() > MAX_BODY + 4096 {
            return Err(PriceError::Refused("response is too large"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(err) => return Err(PriceError::Unavailable(err.to_string())),
        }
    }
    split_http_body(&raw)
}

fn split_http_body(raw: &[u8]) -> Result<Vec<u8>, PriceError> {
    let marker = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(PriceError::Unavailable("response has no header end".into()))?;
    let header = std::str::from_utf8(&raw[..marker])
        .map_err(|_| PriceError::Unavailable("response headers are not utf-8".into()))?;
    let mut lines = header.lines();
    let status = lines
        .next()
        .ok_or(PriceError::Unavailable("response has no status".into()))?;
    let tokens: Vec<&str> = status.split_whitespace().collect();
    if tokens.len() < 2
        || (tokens[0] != "HTTP/1.1" && tokens[0] != "HTTP/1.0")
        || tokens[1] != "200"
    {
        return Err(PriceError::Unavailable(
            "price feed did not return 200".into(),
        ));
    }
    let body = &raw[marker + 4..];
    if body.len() > MAX_BODY {
        return Err(PriceError::Refused("response is too large"));
    }
    Ok(body.to_vec())
}

/// Feed a parser input. Used by the fuzz harness and by the corpus test.
pub fn fuzz_price(data: &[u8]) {
    let _ = parse_price_document(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_http_origin(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn fail(msg: &str) -> ! {
        eprintln!("{msg}");
        panic!("test failed");
    }

    #[test]
    fn parser_accepts_a_quote_and_rejects_junk() {
        let tick = match parse_price_document(
            br#"{"asset":"ETH","price_atomic":"250000","decimals":8,"source":"fixture"}"#,
        ) {
            Ok(tick) => tick,
            Err(err) => fail(&format!("{err:?}")),
        };
        assert_eq!(tick.price_atomic, 250_000);
        assert!(parse_price_document(b"").is_err());
        assert!(
            parse_price_document(
                br#"{"asset":"ETH","price_atomic":"1.5","decimals":8,"source":"x"}"#
            )
            .is_err()
        );
        assert!(parse_http_origin("https://example.com:443").is_err());
        let junk = [0xffu8; 64];
        fuzz_price(&junk);
        fuzz_price(b"http://");
    }

    struct Down;
    impl PriceFeed for Down {
        fn quote(&self, _: &str) -> Result<PriceTick, PriceError> {
            Err(PriceError::Unavailable("primary down".into()))
        }
    }

    #[test]
    fn breaker_opens_onto_the_secondary_feed() {
        let secondary = FixturePriceFeed::new("ETH", 9, 8, "secondary");
        let feed = match FallbackFeed::new(Down, secondary, 2) {
            Ok(feed) => feed,
            Err(err) => fail(&format!("{err:?}")),
        };
        assert!(feed.quote("ETH").is_err());
        let tick = match feed.quote("ETH") {
            Ok(tick) => tick,
            Err(err) => fail(&format!("{err:?}")),
        };
        assert_eq!(tick.price_atomic, 9);
        assert_eq!(tick.source, "secondary");
        assert!(FallbackFeed::<Down, FixturePriceFeed>::new(Down, FixturePriceFeed::new("ETH", 1, 8, "s"), 0).is_err());
    }

    #[test]
    fn http_feed_reads_a_local_quote() {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => listener,
            Err(err) => fail(&err.to_string()),
        };
        let port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => fail(&err.to_string()),
        };
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let body = br#"{"asset":"ETH","price_atomic":"42","decimals":8,"source":"local"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.write_all(body);
        });
        let feed = match HttpPriceFeed::connect(&format!("http://127.0.0.1:{port}")) {
            Ok(feed) => feed,
            Err(err) => fail(&format!("{err:?}")),
        };
        let tick = match feed.quote("ETH") {
            Ok(tick) => tick,
            Err(err) => fail(&format!("{err:?}")),
        };
        assert_eq!(tick.price_atomic, 42);
        assert!(feed.quote("BTC").is_err());
    }

    #[test]
    fn status_line_requires_the_token_200() {
        let bad = b"HTTP/1.1 2000 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert!(split_http_body(bad).is_err());
        let good = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert!(split_http_body(good).is_ok());
    }
}
