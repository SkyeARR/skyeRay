//! Venue order placement and management.
//!
//! Binance spot and Coinbase Exchange REST. Keys come from the environment and
//! are never written to an error or a journal line. A missing key, an offline
//! desk, or a closed gate refuses. This module does not fall back to a public
//! market-data host.

use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::tls::HttpsEndpoint;
use crate::RpcClientError;

/// One venue order the desk can place.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VenueOrder {
    /// `binance` or `coinbase`.
    pub venue: String,
    /// Exchange symbol, for example `ETHUSDT` or `ETH-USD`.
    pub symbol: String,
    /// `BUY` or `SELL`.
    pub side: String,
    /// Base quantity as a decimal string.
    pub quantity: String,
    /// Limit price as a decimal string.
    pub price: String,
    /// Client id used for idempotent cancel and status.
    pub client_id: String,
}

/// Venue reply. The raw body is not stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VenueAck {
    /// Venue name.
    pub venue: String,
    /// Exchange order id or client id.
    pub order_id: String,
    /// Status text when the venue returned one.
    pub status: String,
}

/// Place a limit order. Refuses when keys are absent or the desk is offline.
pub fn place_order(order: &VenueOrder) -> Result<VenueAck, RpcClientError> {
    admit(order)?;
    match order.venue.as_str() {
        "binance" => binance_place(order),
        "coinbase" => coinbase_place(order),
        _ => Err(RpcClientError::Refused("venue must be binance or coinbase")),
    }
}

/// Read one order by client id.
pub fn order_status(venue: &str, symbol: &str, client_id: &str) -> Result<VenueAck, RpcClientError> {
    offline_guard()?;
    match venue {
        "binance" => binance_status(symbol, client_id),
        "coinbase" => coinbase_status(client_id),
        _ => Err(RpcClientError::Refused("venue must be binance or coinbase")),
    }
}

/// Cancel one order by client id.
pub fn cancel_order(venue: &str, symbol: &str, client_id: &str) -> Result<VenueAck, RpcClientError> {
    offline_guard()?;
    match venue {
        "binance" => binance_cancel(symbol, client_id),
        "coinbase" => coinbase_cancel(client_id),
        _ => Err(RpcClientError::Refused("venue must be binance or coinbase")),
    }
}

/// True when both venues have keys. Used by health, not as a send gate by itself.
pub fn venue_keys_present() -> bool {
    env_set("SKYE_BINANCE_KEY") && env_set("SKYE_BINANCE_SECRET")
        || env_set("SKYE_COINBASE_KEY")
            && env_set("SKYE_COINBASE_SECRET")
            && env_set("SKYE_COINBASE_PASSPHRASE")
}

fn admit(order: &VenueOrder) -> Result<(), RpcClientError> {
    offline_guard()?;
    if order.symbol.is_empty()
        || order.quantity.is_empty()
        || order.price.is_empty()
        || order.client_id.is_empty()
        || order.client_id.len() > 32
        || (order.side != "BUY" && order.side != "SELL")
    {
        return Err(RpcClientError::Refused("order fields rejected"));
    }
    Ok(())
}

fn offline_guard() -> Result<(), RpcClientError> {
    if std::env::var("SKYE_OFFLINE").ok().as_deref() == Some("1") {
        return Err(RpcClientError::Refused("offline desk does not dial a venue"));
    }
    Ok(())
}

fn binance_place(order: &VenueOrder) -> Result<VenueAck, RpcClientError> {
    let (key, secret) = binance_keys()?;
    let query = format!(
        "symbol={}&side={}&type=LIMIT&timeInForce=GTC&quantity={}&price={}&newClientOrderId={}&timestamp={}",
        order.symbol,
        order.side,
        order.quantity,
        order.price,
        order.client_id,
        unix_ms()?
    );
    let signed = format!("{query}&signature={}", hmac_hex(secret.as_bytes(), query.as_bytes()));
    let endpoint = HttpsEndpoint::connect("https://api.binance.com:443")?;
    let body = endpoint.post_json(
        &format!("/api/v3/order?{signed}"),
        "",
        &[("X-MBX-APIKEY", key.as_str())],
    )?;
    ack("binance", &body, &order.client_id)
}

fn binance_status(symbol: &str, client_id: &str) -> Result<VenueAck, RpcClientError> {
    let (key, secret) = binance_keys()?;
    let query = format!(
        "symbol={symbol}&origClientOrderId={client_id}&timestamp={}",
        unix_ms()?
    );
    let signed = format!("{query}&signature={}", hmac_hex(secret.as_bytes(), query.as_bytes()));
    let endpoint = HttpsEndpoint::connect("https://api.binance.com:443")?;
    let body = endpoint.get_with_headers(
        &format!("/api/v3/order?{signed}"),
        &[("X-MBX-APIKEY", key.as_str())],
    )?;
    ack("binance", &body, client_id)
}

fn binance_cancel(symbol: &str, client_id: &str) -> Result<VenueAck, RpcClientError> {
    let (key, secret) = binance_keys()?;
    let query = format!(
        "symbol={symbol}&origClientOrderId={client_id}&timestamp={}",
        unix_ms()?
    );
    let signed = format!("{query}&signature={}", hmac_hex(secret.as_bytes(), query.as_bytes()));
    let endpoint = HttpsEndpoint::connect("https://api.binance.com:443")?;
    let body = endpoint.delete_with_headers(
        &format!("/api/v3/order?{signed}"),
        &[("X-MBX-APIKEY", key.as_str())],
    )?;
    ack("binance", &body, client_id)
}

fn coinbase_place(order: &VenueOrder) -> Result<VenueAck, RpcClientError> {
    let body = format!(
        "{{\"type\":\"limit\",\"side\":\"{}\",\"product_id\":\"{}\",\"price\":\"{}\",\"size\":\"{}\",\"client_oid\":\"{}\"}}",
        order.side.to_ascii_lowercase(),
        order.symbol,
        order.price,
        order.quantity,
        order.client_id
    );
    coinbase_call("POST", "/orders", &body, &order.client_id)
}

fn coinbase_status(client_id: &str) -> Result<VenueAck, RpcClientError> {
    coinbase_call("GET", &format!("/orders/client:{client_id}"), "", client_id)
}

fn coinbase_cancel(client_id: &str) -> Result<VenueAck, RpcClientError> {
    coinbase_call("POST", &format!("/orders/client:{client_id}/cancel"), "", client_id)
}

fn coinbase_call(method: &str, path: &str, body: &str, client_id: &str) -> Result<VenueAck, RpcClientError> {
    let key = env_required("SKYE_COINBASE_KEY")?;
    let secret = env_required("SKYE_COINBASE_SECRET")?;
    let passphrase = env_required("SKYE_COINBASE_PASSPHRASE")?;
    let timestamp = unix_secs()?.to_string();
    let prehash = format!("{timestamp}{method}{path}{body}");
    let sign = hmac_b64(secret.as_bytes(), prehash.as_bytes());
    let endpoint = HttpsEndpoint::connect("https://api.exchange.coinbase.com:443")?;
    let headers = [
        ("CB-ACCESS-KEY", key.as_str()),
        ("CB-ACCESS-SIGN", sign.as_str()),
        ("CB-ACCESS-TIMESTAMP", timestamp.as_str()),
        ("CB-ACCESS-PASSPHRASE", passphrase.as_str()),
    ];
    let raw = if method == "GET" {
        endpoint.get_with_headers(path, &headers)?
    } else {
        endpoint.post_json(path, body, &headers)?
    };
    ack("coinbase", &raw, client_id)
}

fn ack(venue: &str, body: &[u8], fallback: &str) -> Result<VenueAck, RpcClientError> {
    let text = std::str::from_utf8(body).map_err(|_| RpcClientError::Unavailable("venue body".into()))?;
    if text.contains("\"code\"") && text.contains("\"msg\"") {
        return Err(RpcClientError::Unavailable("venue refused the order".into()));
    }
    let order_id = json_field(text, "orderId")
        .or_else(|| json_field(text, "id"))
        .unwrap_or_else(|| fallback.to_owned());
    let status = json_field(text, "status").unwrap_or_else(|| "accepted".into());
    Ok(VenueAck {
        venue: venue.to_owned(),
        order_id,
        status,
    })
}

fn binance_keys() -> Result<(String, String), RpcClientError> {
    Ok((env_required("SKYE_BINANCE_KEY")?, env_required("SKYE_BINANCE_SECRET")?))
}

fn env_required(name: &str) -> Result<String, RpcClientError> {
    std::env::var(name).map_err(|_| RpcClientError::Refused("venue api key is not set"))
}

fn env_set(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|value| !value.is_empty())
}

fn unix_ms() -> Result<u128, RpcClientError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .map_err(|_| RpcClientError::Refused("clock"))
}

fn unix_secs() -> Result<u64, RpcClientError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| RpcClientError::Refused("clock"))
}

fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    hex_encode(&hmac_sha256(key, message))
}

fn hmac_b64(key: &[u8], message: &[u8]) -> String {
    b64_encode(&hmac_sha256(key, message))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for index in 0..64 {
        ipad[index] ^= block[index];
        opad[index] ^= block[index];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let b0 = bytes[index];
        let b1 = bytes.get(index + 1).copied();
        let b2 = bytes.get(index + 2).copied();
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4)) as usize] as char);
        match (b1, b2) {
            (Some(b1), Some(b2)) => {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
            (Some(b1), None) => {
                out.push(TABLE[((b1 & 0x0f) << 2) as usize] as char);
                out.push('=');
            }
            _ => {
                out.push('=');
                out.push('=');
            }
        }
        index += 3;
    }
    out
}

fn json_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let at = body.find(&needle)?;
    let after = body[at + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    if let Some(text) = after.strip_prefix('"') {
        let end = text.find('"')?;
        return Some(text[..end].to_owned());
    }
    let end = after
        .find(|ch: char| !ch.is_ascii_alphanumeric())
        .unwrap_or(after.len());
    Some(after[..end].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_order_is_refused_before_a_dial() {
        let order = VenueOrder {
            venue: "binance".into(),
            symbol: String::new(),
            side: "BUY".into(),
            quantity: "0.01".into(),
            price: "1".into(),
            client_id: "desk1".into(),
        };
        assert!(admit(&order).is_err());
    }

    #[test]
    fn hmac_sha256_matches_the_rfc_vector() {
        let mac = hmac_hex(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            mac,
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }
}
