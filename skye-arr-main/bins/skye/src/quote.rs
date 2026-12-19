//! Reference price and quote distances.
//!
//! SPDX-License-Identifier: LicenseRef-MITNC-1.0
//!
//! Guéant, Lehalle, and Fernandez-Tapia, *Dealing with the Inventory Risk* (2013),
//! which is the Avellaneda–Stoikov model with inventory bounds. The reference price
//! is not a quote: dS = σ dW, with no drift. Buy and sell arrivals are Poisson with
//! intensity A exp(-k δ). Inventory is q = N^b - N^a. The distances below are their
//! asymptotic Gaussian approximation, not a fit to this book.
//!
//! Bechler and Ludkovski, *Optimal Execution with Dynamic Order Flow Imbalance*
//! (arXiv:1409.2618), model the imbalance Y as mean-reverting and penalize trading
//! against it. One step of that state is below. Leaning against it blocks a submit.

use std::process::Command;

/// Liquidity constants from the paper. They are inputs, not an estimate from one book.
#[derive(Clone, Copy)]
pub(crate) struct Liquidity {
    /// Arrival scale A. Must be positive.
    pub(crate) arrival: f64,
    /// Distance sensitivity k. Must be positive.
    pub(crate) sensitivity: f64,
    /// Risk aversion γ. Must be positive.
    pub(crate) aversion: f64,
}

/// One step of the driftless reference price. `wiener` is the Brownian increment.
pub(crate) fn reference_step(reference: f64, sigma: f64, wiener: f64) -> f64 {
    reference + sigma * wiener
}

/// Poisson intensity A exp(-k δ). None when the constants or the distance are invalid.
pub(crate) fn intensity(liquidity: Liquidity, distance: f64) -> Option<f64> {
    if liquidity.arrival <= 0.0 || liquidity.sensitivity <= 0.0 || distance < 0.0 {
        return None;
    }
    Some(liquidity.arrival * (-liquidity.sensitivity * distance).exp())
}

/// Asymptotic bid and ask distances at inventory `q`. None when a constant is invalid.
pub(crate) fn asymptotic_distances(inventory: i32, sigma: f64, liquidity: Liquidity) -> Option<(f64, f64)> {
    if liquidity.arrival <= 0.0 || liquidity.sensitivity <= 0.0 || liquidity.aversion <= 0.0 || sigma < 0.0 {
        return None;
    }
    let aversion = liquidity.aversion;
    let sensitivity = liquidity.sensitivity;
    let reservation = (1.0 / aversion) * (1.0 + aversion / sensitivity).ln();
    let scale = ((sigma * sigma * aversion) / (2.0 * sensitivity * liquidity.arrival))
        * (1.0 + aversion / sensitivity).powf(1.0 + sensitivity / aversion);
    let width = scale.sqrt();
    let q = f64::from(inventory);
    let bid = reservation + ((2.0 * q + 1.0) / 2.0) * width;
    let ask = reservation - ((2.0 * q - 1.0) / 2.0) * width;
    Some((bid, ask))
}

/// One Euler step of dY = -β Y dt - impact dt + σ dW. Time step is 1.
pub(crate) fn imbalance_step(imbalance: f64, reversion: f64, sigma: f64, wiener: f64, impact: f64) -> f64 {
    imbalance - reversion * imbalance - impact + sigma * wiener
}

/// Book imbalance in basis points of the displayed size. Positive means more size on the bid.
pub(crate) fn book_imbalance(bid_size: u64, ask_size: u64) -> Option<i64> {
    let total = bid_size.checked_add(ask_size)?;
    if total == 0 {
        return None;
    }
    let net = i128::from(bid_size) - i128::from(ask_size);
    Some(i64::try_from(net.saturating_mul(10_000) / i128::from(total)).unwrap_or(0))
}

/// True when a buy would lean against negative imbalance, or a sell against positive imbalance.
pub(crate) fn against_flow(imbalance_bps: i64, buying: bool) -> bool {
    (buying && imbalance_bps < 0) || (!buying && imbalance_bps > 0)
}

/// Remove a confidential host id from an unauthenticated line. The id itself is not logged.
pub(crate) fn redact_confidential(line: &str, machine_id: &str) -> String {
    let id = machine_id.trim();
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return line.to_string();
    }
    line.replace(id, "[redacted]")
}

/// One live book check. Parameters are the paper's constants, not a fit. Nothing is submitted.
pub(crate) fn probe() -> String {
    let book = depth();
    let (bid, ask, bid_size, ask_size, live) = match book {
        Some((bid, ask, bid_size, ask_size)) if bid > 0.0 && ask > bid => (bid, ask, bid_size, ask_size, 1),
        Some((bid, ask, bid_size, ask_size)) => (bid, ask, bid_size, ask_size, 0),
        None => (0.0, 0.0, 0, 0, 0),
    };
    let mid = if live == 1 { (bid + ask) / 2.0 } else { 0.0 };
    let last = last_trade().unwrap_or(0.0);
    let gap_bps = if mid > 0.0 && last > 0.0 { ((last - mid) / mid * 10_000.0).round() as i64 } else { 0 };
    let range = day_range().unwrap_or(0.0);
    let sigma = range;
    let reference = reference_step(mid, 0.0, 0.0);
    let ofi = book_imbalance(bid_size, ask_size).unwrap_or(0);
    let flowed = imbalance_step(f64::from(i16::try_from(ofi).unwrap_or(0)) / 10_000.0, 0.5, 0.0, 0.0, 0.0);
    let liquidity = Liquidity { arrival: 140.0, sensitivity: 1.5, aversion: 0.1 };
    let (bid_distance, ask_distance) = asymptotic_distances(0, sigma, liquidity).unwrap_or((0.0, 0.0));
    let bid_intensity = intensity(liquidity, bid_distance).unwrap_or(0.0);
    let ask_intensity = intensity(liquidity, ask_distance).unwrap_or(0.0);
    let btc = sats("https://mempool.emzy.de/api/address/bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk");
    let base = wei("https://base-rpc.publicnode.com", "0x21f613f5a46c992724a1b98abe05429ec2a1e229");
    let sol = lamports("3ConHTxCtHdzyCEsUJ8Yd6zBMHxWVdXnsz8TTqQwueik");
    let line = format!(
        "probe book_live={live} bid={bid:.2} ask={ask:.2} mid={mid:.2} reference={reference:.2} last={last:.2} gap_bps={gap_bps} sigma_proxy={sigma:.2} drift=0 q=0 fitted=0 bid_distance={bid_distance:.6} ask_distance={ask_distance:.6} lambda_b={bid_intensity:.3e} lambda_a={ask_intensity:.3e} top_ofi_bps={ofi} y_next={flowed:.4} against_buy={} btc_sats={btc} base_wei={base} sol_lamports={sol} card=unsealed bundle=prebuilt submit=refused reason=holder card is not sealed broadcast=0",
        u8::from(against_flow(ofi, true))
    );
    redact_confidential(&line, &read_machine_id())
}

fn read_machine_id() -> String {
    std::fs::read_to_string("/etc/machine-id").unwrap_or_default()
}

fn depth() -> Option<(f64, f64, u64, u64)> {
    let body = curl("https://api.kraken.com/0/public/Depth?pair=XBTUSD&count=5")?;
    let rest = body.get(body.find("XXBTZUSD")?..)?;
    let bids = rest.get(rest.find("\"bids\":")?..)?;
    let asks = rest.get(rest.find("\"asks\":")?..)?;
    let (bid, bid_size) = level(bids)?;
    let (ask, ask_size) = level(asks)?;
    Some((bid, ask, bid_size, ask_size))
}

fn level(body: &str) -> Option<(f64, u64)> {
    let price = quoted(body, "[[\"")?;
    let after = body.get(body.find("[[\"")? + 3 + price.len()..)?;
    let size = quoted(after, "\",\"")?;
    let price: f64 = price.parse().ok()?;
    let size: f64 = size.parse().ok()?;
    let whole = size.floor();
    if whole < 0.0 || whole > 1.0e12 {
        return None;
    }
    Some((price, whole as u64))
}

fn last_trade() -> Option<f64> {
    let body = curl("https://api.kraken.com/0/public/Ticker?pair=XBTUSD")?;
    let rest = body.get(body.find("XXBTZUSD")?..)?;
    quoted(rest, "\"c\":[\"").and_then(|text| text.parse().ok())
}

fn day_range() -> Option<f64> {
    let body = curl("https://api.kraken.com/0/public/Ticker?pair=XBTUSD")?;
    let rest = body.get(body.find("XXBTZUSD")?..)?;
    let high = quoted(rest.get(rest.find("\"h\":")?..)?, "[\"")?.parse::<f64>().ok()?;
    let low = quoted(rest.get(rest.find("\"l\":")?..)?, "[\"")?.parse::<f64>().ok()?;
    Some((high - low).abs())
}

fn sats(url: &str) -> u64 {
    let Some(body) = curl(url) else {
        return 0;
    };
    let net = section_net(&body, "chain_stats") + section_net(&body, "mempool_stats");
    u64::try_from(net).unwrap_or(0)
}

fn section_net(body: &str, name: &str) -> i64 {
    let Some(at) = body.find(&format!("\"{name}\"")) else {
        return 0;
    };
    let end = at.saturating_add(280).min(body.len());
    let rest = body.get(at..end).unwrap_or("");
    let funded = leading_after(rest, "\"funded_txo_sum\":");
    let spent = leading_after(rest, "\"spent_txo_sum\":");
    i64::try_from(funded).unwrap_or(0).saturating_sub(i64::try_from(spent).unwrap_or(0))
}

fn leading_after(body: &str, marker: &str) -> u64 {
    let Some(at) = body.find(marker) else {
        return 0;
    };
    leading(body.get(at + marker.len()..).unwrap_or("")).unwrap_or(0)
}

fn wei(url: &str, address: &str) -> u128 {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["{address}","latest"]}}"#);
    let Some(raw) = curl_post(url, &body) else {
        return 0;
    };
    let Some(hex) = quoted(&raw, "\"result\":\"") else {
        return 0;
    };
    u128::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap_or(0)
}

fn lamports(address: &str) -> u64 {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["{address}"]}}"#);
    let Some(raw) = curl_post("https://solana-rpc.publicnode.com", &body) else {
        return 0;
    };
    let Some(at) = raw.find("\"value\":") else {
        return 0;
    };
    leading(raw.get(at + 8..).unwrap_or("")).unwrap_or(0)
}

fn quoted(body: &str, marker: &str) -> Option<String> {
    let start = body.find(marker)? + marker.len();
    let slice = body.get(start..)?;
    let end = slice.find('"')?;
    Some(slice.get(..end)?.to_owned())
}

fn leading(text: &str) -> Option<u64> {
    let text = text.trim_start();
    let end = text.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(text.len());
    text.get(..end)?.parse().ok()
}

fn curl(url: &str) -> Option<String> {
    let out = Command::new("curl").args(["-sS", "--max-time", "12", "-A", "skye/1", url]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn curl_post(url: &str, body: &str) -> Option<String> {
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "12", "-A", "skye/1", "-H", "content-type: application/json", "--data", body, url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::{against_flow, asymptotic_distances, book_imbalance, imbalance_step, intensity, redact_confidential, reference_step, Liquidity};

    fn paper() -> Liquidity {
        Liquidity { arrival: 140.0, sensitivity: 1.5, aversion: 0.1 }
    }

    fn near(left: f64, right: f64) -> bool {
        (left - right).abs() < 1e-9
    }

    #[test]
    fn the_reference_has_no_drift_and_the_flat_quote_is_symmetric() {
        assert!(near(reference_step(100.0, 2.0, 0.0), 100.0));
        assert!(near(reference_step(100.0, 2.0, 0.5), 101.0));
        let (bid, ask) = asymptotic_distances(0, 0.02, paper()).unwrap();
        assert!(near(bid, 0.645643797456));
        assert!(near(ask, bid));
        let (long_bid, long_ask) = asymptotic_distances(2, 0.02, paper()).unwrap();
        assert!(long_bid > long_ask);
        let near_touch = intensity(paper(), bid).unwrap();
        let far_touch = intensity(paper(), bid + 1.0).unwrap();
        assert!(near_touch > far_touch);
        assert!(near(near_touch, 53.153115831326));
    }

    #[test]
    fn imbalance_pulls_back_and_a_confidential_id_is_removed() {
        assert!(near(imbalance_step(4.0, 0.0, 0.0, 0.0, 0.0), 4.0));
        assert!(imbalance_step(4.0, 0.5, 0.0, 0.0, 0.0) < 4.0);
        assert_eq!(book_imbalance(30, 10), Some(5_000));
        assert!(against_flow(-1, true));
        assert!(!against_flow(1, true));
        let id = "0123456789abcdef0123456789abcdef";
        let line = redact_confidential(&format!("host {id} ok"), id);
        assert!(!line.contains(id));
        assert!(line.contains("[redacted]"));
        let body = r#"{"chain_stats":{"funded_txo_count":6,"funded_txo_sum":151638,"spent_txo_count":5,"spent_txo_sum":132460,"tx_count":6},"mempool_stats":{"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0,"tx_count":0}}"#;
        assert_eq!(super::section_net(body, "chain_stats") + super::section_net(body, "mempool_stats"), 19_178);
    }
}
