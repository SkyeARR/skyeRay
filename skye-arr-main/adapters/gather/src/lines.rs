//! Independent read-only dials. Each line is one fixed host and one public path.
//!
//! Coinbase, Binance's market-data host, CoinGecko, and Kraken are the price
//! lines for the wallet assets (BTC, ETH, SOL) and the desk books (XMR, USDC).
//! Binance is `data-api.binance.vision` because that host serves market data
//! only. Kraken is `/0/public/` and is paced at one call a second, which is
//! the public ceiling. CoinGecko's keyless API is 10–30 calls a minute, so
//! that host waits six seconds. Coinbase does not list XMR. The RPC lines are
//! the desk's existing public hosts and only the read methods from
//! [`crate::rpc_read_body`].
//!
//! A line does not take a key, does not build `/0/private/`, and does not send.

use crate::GatherError;
use crate::rpc::rpc_read_body;
use serde_json::Value;

/// Which fire line produced a print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fire {
    /// `api.exchange.coinbase.com` public products.
    Coinbase,
    /// `data-api.binance.vision` public market data. This host does not trade.
    Binance,
    /// `api.coingecko.com` keyless simple price.
    CoinGecko,
    /// `api.kraken.com` public market data.
    Kraken,
    /// A read-only JSON-RPC on a host the desk already dials.
    Rpc,
}

/// Asset the ticker lines may name. The symbol is chosen here, not from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asset {
    /// Bitcoin. Wallet address is the vault's `bitcoin` entry.
    Btc,
    /// Ether. Wallet address is the vault's `ethereum` entry.
    Eth,
    /// Solana. Wallet address is the vault's `solana` entry.
    Sol,
    /// Monero. A desk book. Coinbase does not list it.
    Xmr,
    /// USDC. Priced against USD. The Base balance sits on the ethereum address.
    Usdc,
}

/// Assets named by the vault addresses: bitcoin, ethereum, solana.
pub fn wallet_assets() -> [Asset; 3] {
    [Asset::Btc, Asset::Eth, Asset::Sol]
}

/// Wallet assets plus the Monero and USDC books the desk already quotes.
pub fn desk_assets() -> [Asset; 5] {
    [Asset::Btc, Asset::Eth, Asset::Sol, Asset::Xmr, Asset::Usdc]
}
/// Chain tip the RPC lines may ask for. The host list is fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    /// `bitcoin-rpc.publicnode.com`, `getblockcount`.
    Bitcoin,
    /// `ethereum-rpc.publicnode.com`, `eth_blockNumber`.
    Ethereum,
    /// `base-rpc.publicnode.com`, `eth_blockNumber`.
    Base,
    /// Solana's own host and `solana-rpc.publicnode.com`, `getSlot`.
    Solana,
}

/// One dial. The URL and the body are chosen here, not by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shot {
    /// Which line this dial belongs to.
    pub fire: Fire,
    /// Set on a ticker line. RPC lines leave this empty.
    pub asset: Option<Asset>,
    /// HTTPS URL with a fixed host and path.
    pub url: &'static str,
    /// JSON-RPC body when the line is a POST. Market lines are GET.
    pub body: Option<String>,
}

/// Ticker lines for one asset. XMR has no Coinbase product, so that line is absent.
pub fn ticker_shots(asset: Asset) -> Vec<Shot> {
    let mut shots = Vec::with_capacity(4);
    if let Some(product) = coinbase_product(asset) {
        shots.push(Shot {
            fire: Fire::Coinbase,
            asset: Some(asset),
            url: match product {
                "BTC-USD" => "https://api.exchange.coinbase.com/products/BTC-USD/ticker",
                "ETH-USD" => "https://api.exchange.coinbase.com/products/ETH-USD/ticker",
                "SOL-USD" => "https://api.exchange.coinbase.com/products/SOL-USD/ticker",
                _ => "https://api.exchange.coinbase.com/products/USDC-USD/ticker",
            },
            body: None,
        });
    }
    shots.push(Shot {
        fire: Fire::Binance,
        asset: Some(asset),
        url: binance_url(asset),
        body: None,
    });
    shots.push(Shot {
        fire: Fire::CoinGecko,
        asset: Some(asset),
        url: gecko_url(asset),
        body: None,
    });
    shots.push(Shot {
        fire: Fire::Kraken,
        asset: Some(asset),
        url: kraken_url(asset),
        body: None,
    });
    shots
}

fn coinbase_product(asset: Asset) -> Option<&'static str> {
    match asset {
        Asset::Btc => Some("BTC-USD"),
        Asset::Eth => Some("ETH-USD"),
        Asset::Sol => Some("SOL-USD"),
        Asset::Usdc => Some("USDC-USD"),
        Asset::Xmr => None,
    }
}

fn binance_url(asset: Asset) -> &'static str {
    match asset {
        Asset::Btc => "https://data-api.binance.vision/api/v3/ticker/price?symbol=BTCUSDT",
        Asset::Eth => "https://data-api.binance.vision/api/v3/ticker/price?symbol=ETHUSDT",
        Asset::Sol => "https://data-api.binance.vision/api/v3/ticker/price?symbol=SOLUSDT",
        Asset::Xmr => "https://data-api.binance.vision/api/v3/ticker/price?symbol=XMRUSDT",
        Asset::Usdc => "https://data-api.binance.vision/api/v3/ticker/price?symbol=USDCUSDT",
    }
}

fn gecko_url(asset: Asset) -> &'static str {
    match asset {
        Asset::Btc => {
            "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=usd&include_last_updated_at=true"
        }
        Asset::Eth => {
            "https://api.coingecko.com/api/v3/simple/price?ids=ethereum&vs_currencies=usd&include_last_updated_at=true"
        }
        Asset::Sol => {
            "https://api.coingecko.com/api/v3/simple/price?ids=solana&vs_currencies=usd&include_last_updated_at=true"
        }
        Asset::Xmr => {
            "https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd&include_last_updated_at=true"
        }
        Asset::Usdc => {
            "https://api.coingecko.com/api/v3/simple/price?ids=usd-coin&vs_currencies=usd&include_last_updated_at=true"
        }
    }
}

fn kraken_url(asset: Asset) -> &'static str {
    match asset {
        Asset::Btc => "https://api.kraken.com/0/public/Ticker?pair=XBTUSD",
        Asset::Eth => "https://api.kraken.com/0/public/Ticker?pair=ETHUSD",
        Asset::Sol => "https://api.kraken.com/0/public/Ticker?pair=SOLUSD",
        Asset::Xmr => "https://api.kraken.com/0/public/Ticker?pair=XMRUSD",
        Asset::Usdc => "https://api.kraken.com/0/public/Ticker?pair=USDCUSD",
    }
}

fn gecko_id(asset: Asset) -> &'static str {
    match asset {
        Asset::Btc => "bitcoin",
        Asset::Eth => "ethereum",
        Asset::Sol => "solana",
        Asset::Xmr => "monero",
        Asset::Usdc => "usd-coin",
    }
}

/// The four BTC price lines. Call them one at a time and keep each permit.
pub fn btc_shots() -> Vec<Shot> {
    ticker_shots(Asset::Btc)
}

/// Read-only chain tips. Two Solana hosts, one host on the other chains.
pub fn rpc_shots(chain: Chain) -> Result<Vec<Shot>, GatherError> {
    let (method, hosts): (&str, &[&str]) = match chain {
        Chain::Bitcoin => ("getblockcount", &["https://bitcoin-rpc.publicnode.com"]),
        Chain::Ethereum => ("eth_blockNumber", &["https://ethereum-rpc.publicnode.com"]),
        Chain::Base => ("eth_blockNumber", &["https://base-rpc.publicnode.com"]),
        Chain::Solana => (
            "getSlot",
            &[
                "https://api.mainnet-beta.solana.com",
                "https://solana-rpc.publicnode.com",
            ],
        ),
    };
    let body = rpc_read_body(method, "[]")?;
    Ok(hosts
        .iter()
        .map(|url| Shot {
            fire: Fire::Rpc,
            asset: None,
            url,
            body: Some(body.clone()),
        })
        .collect())
}

/// Balance read on a chain the desk already dials. The address is the params
/// array, and the method still has to pass [`rpc_read_body`].
pub fn rpc_balance(chain: Chain, address: &str) -> Result<Shot, GatherError> {
    if address.is_empty()
        || address.len() > 64
        || !address.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(GatherError::RpcRefused);
    }
    let (method, url, params) = match chain {
        Chain::Ethereum => (
            "eth_getBalance",
            "https://ethereum-rpc.publicnode.com",
            format!("[\"{address}\",\"latest\"]"),
        ),
        Chain::Base => (
            "eth_getBalance",
            "https://base-rpc.publicnode.com",
            format!("[\"{address}\",\"latest\"]"),
        ),
        Chain::Solana => (
            "getBalance",
            "https://solana-rpc.publicnode.com",
            format!("[\"{address}\"]"),
        ),
        Chain::Bitcoin => return Err(GatherError::RpcRefused),
    };
    let body = rpc_read_body(method, &params)?;
    Ok(Shot {
        fire: Fire::Rpc,
        asset: None,
        url,
        body: Some(body),
    })
}

/// Scale a printed decimal to 1e8. No binary float.
fn scale_e8(text: &str) -> Result<i64, GatherError> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GatherError::Page("price".into()));
    }
    let major: i64 = whole
        .parse()
        .map_err(|_| GatherError::Page("price".into()))?;
    let mut minor_text: String = frac
        .chars()
        .filter(|ch| ch.is_ascii_digit())
        .take(8)
        .collect();
    while minor_text.len() < 8 {
        minor_text.push('0');
    }
    let minor: i64 = minor_text
        .parse()
        .map_err(|_| GatherError::Page("price".into()))?;
    major
        .checked_mul(100_000_000)
        .and_then(|value| value.checked_add(minor))
        .ok_or_else(|| GatherError::Page("price".into()))
}

/// One BTC print from a fire line, scaled by 1e8.
///
/// `now` is unix seconds. CoinGecko is refused when `last_updated_at` is
/// more than ten minutes behind that clock.
pub fn parse_shot(fire: Fire, asset: Asset, body: &str, now: u64) -> Result<i64, GatherError> {
    match fire {
        Fire::Coinbase => scale_e8(&quoted(body, "\"price\":\"")?),
        Fire::Binance => {
            if body.contains("\"code\":") {
                return Err(GatherError::Page("venue".into()));
            }
            scale_e8(&quoted(body, "\"price\":\"")?)
        }
        Fire::CoinGecko => gecko_e8(asset, body, now),
        Fire::Kraken => kraken_last_e8(body),
        Fire::Rpc => Err(GatherError::Page("price".into())),
    }
}

/// Median of at least two positive prices. Refused when the high and the low
/// are more than 6% of the median apart, the same band as the price quorum.
pub fn agree(prices: &[i64]) -> Option<i64> {
    let mut positive: Vec<i64> = prices.iter().copied().filter(|price| *price > 0).collect();
    if positive.len() < 2 {
        return None;
    }
    positive.sort_unstable();
    let median = positive[positive.len() / 2];
    let spread = positive[positive.len() - 1].saturating_sub(positive[0]);
    if spread.saturating_mul(100) > median.saturating_mul(6) {
        return None;
    }
    Some(median)
}

fn quoted(body: &str, marker: &str) -> Result<String, GatherError> {
    let start = body
        .find(marker)
        .ok_or_else(|| GatherError::Page("price".into()))?
        + marker.len();
    let slice = body
        .get(start..)
        .ok_or_else(|| GatherError::Page("price".into()))?;
    let end = slice
        .find('"')
        .ok_or_else(|| GatherError::Page("price".into()))?;
    let text = slice
        .get(..end)
        .ok_or_else(|| GatherError::Page("price".into()))?;
    if text.is_empty() {
        return Err(GatherError::Page("price".into()));
    }
    Ok(text.to_owned())
}

fn gecko_e8(asset: Asset, body: &str, now: u64) -> Result<i64, GatherError> {
    let value: Value = serde_json::from_str(body).map_err(|_| GatherError::Page("json".into()))?;
    let coin = value
        .get(gecko_id(asset))
        .ok_or_else(|| GatherError::Page("price".into()))?;
    if let Some(updated) = coin.get("last_updated_at").and_then(Value::as_u64)
        && now.saturating_sub(updated) > 600
    {
        return Err(GatherError::Page("stale".into()));
    }
    let text = coin
        .get("usd")
        .and_then(Value::as_number)
        .map(ToString::to_string)
        .ok_or_else(|| GatherError::Page("price".into()))?;
    scale_e8(&text)
}

fn kraken_last_e8(body: &str) -> Result<i64, GatherError> {
    let value: Value = serde_json::from_str(body).map_err(|_| GatherError::Page("json".into()))?;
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
        .ok_or_else(|| GatherError::Page("price".into()))?;
    let last = result
        .values()
        .find_map(|item| item.get("c"))
        .and_then(Value::as_array)
        .and_then(|pair| pair.first())
        .ok_or_else(|| GatherError::Page("price".into()))?;
    let text = match last {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return Err(GatherError::Page("price".into())),
    };
    scale_e8(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_price_lines_and_the_rpc_lines_stay_public() {
        let shots = btc_shots();
        assert_eq!(shots.len(), 4);
        assert!(
            shots[0]
                .url
                .starts_with("https://api.exchange.coinbase.com/products/")
        );
        assert!(
            shots[1]
                .url
                .starts_with("https://data-api.binance.vision/api/v3/")
        );
        assert!(
            shots[2]
                .url
                .starts_with("https://api.coingecko.com/api/v3/simple/price?")
        );
        assert!(shots[3].url.contains("https://api.kraken.com/0/public/"));
        assert!(!shots[3].url.contains("/0/private/"));
        assert!(shots.iter().all(|shot| shot.asset == Some(Asset::Btc)));
        for asset in wallet_assets() {
            assert_eq!(ticker_shots(asset).len(), 4);
        }
        let xmr = ticker_shots(Asset::Xmr);
        assert!(xmr.iter().all(|shot| shot.fire != Fire::Coinbase));
        assert!(xmr.iter().any(|shot| shot.url.contains("XMRUSDT")));
        assert!(xmr.iter().any(|shot| shot.url.contains("pair=XMRUSD")));
        assert!(
            ticker_shots(Asset::Usdc)
                .iter()
                .any(|shot| shot.url.contains("USDC-USD"))
        );
        assert!(
            ticker_shots(Asset::Eth)
                .iter()
                .any(|shot| shot.url.contains("ids=ethereum"))
        );
        assert!(
            ticker_shots(Asset::Sol)
                .iter()
                .any(|shot| shot.url.contains("pair=SOLUSD"))
        );
        let sol = rpc_shots(Chain::Solana).unwrap();
        assert_eq!(sol.len(), 2);
        assert!(sol.iter().all(|shot| {
            shot.body
                .as_deref()
                .is_some_and(|body| body.contains("getSlot"))
        }));
        assert!(
            rpc_shots(Chain::Bitcoin).unwrap()[0]
                .body
                .as_deref()
                .unwrap()
                .contains("getblockcount")
        );
        let balance =
            rpc_balance(Chain::Base, "0x21f613f5a46c992724a1b98abe05429ec2a1e229").unwrap();
        assert!(balance.body.unwrap().contains("eth_getBalance"));
        assert!(rpc_balance(Chain::Bitcoin, "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk").is_err());
        assert!(rpc_balance(Chain::Base, "0x21\" ,\"eth_sendRawTransaction").is_err());
    }

    #[test]
    fn a_stale_index_or_a_wide_print_is_not_a_price() {
        let coinbase = r#"{"price":"100.5","bid":"100","ask":"101"}"#;
        assert_eq!(
            parse_shot(Fire::Coinbase, Asset::Btc, coinbase, 0).unwrap(),
            10_050_000_000
        );
        let binance = r#"{"symbol":"BTCUSDT","price":"100.50"}"#;
        assert_eq!(
            parse_shot(Fire::Binance, Asset::Btc, binance, 0).unwrap(),
            10_050_000_000
        );
        let gecko = r#"{"bitcoin":{"usd":100.5,"last_updated_at":1000}}"#;
        assert_eq!(
            parse_shot(Fire::CoinGecko, Asset::Btc, gecko, 1200).unwrap(),
            10_050_000_000
        );
        assert!(parse_shot(Fire::CoinGecko, Asset::Btc, gecko, 2000).is_err());
        let eth = r#"{"ethereum":{"usd":2000.0,"last_updated_at":1000}}"#;
        assert_eq!(
            parse_shot(Fire::CoinGecko, Asset::Eth, eth, 1000).unwrap(),
            200_000_000_000
        );
        let kraken = r#"{"error":[],"result":{"XXBTZUSD":{"c":["100.50000","0.1"]}}}"#;
        assert_eq!(
            parse_shot(Fire::Kraken, Asset::Btc, kraken, 0).unwrap(),
            10_050_000_000
        );
        assert!(
            parse_shot(
                Fire::Kraken,
                Asset::Btc,
                r#"{"error":["EGeneral"],"result":{}}"#,
                0
            )
            .is_err()
        );
        let agreed = agree(&[
            10_000_000_000,
            10_050_000_000,
            10_100_000_000,
            10_020_000_000,
        ]);
        assert_eq!(agreed, Some(10_050_000_000));
        assert!(agree(&[10_000_000_000, 12_000_000_000]).is_none());
        assert!(agree(&[10_000_000_000]).is_none());
    }
}
