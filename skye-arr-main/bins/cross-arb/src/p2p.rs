//! Peer-to-peer XMR quote. Prices are satoshis per 1 XMR.

use serde_json::Value;

use crate::ArbError;

/// One side of a Bisq `xmr_btc` book.
pub struct XmrBook {
    /// Number of buy offers.
    pub bids: usize,
    /// Number of sell offers.
    pub asks: usize,
    /// Highest bid, satoshis per XMR.
    pub bid_sats: u64,
    /// Lowest ask, satoshis per XMR.
    pub ask_sats: u64,
    /// Minimum XMR the cheapest ask will fill, in atomic units.
    pub ask_min_atomic: u64,
}

/// Read the best bid and ask from a Bisq offers document.
pub fn bisq_xmr_btc(body: &str) -> Result<XmrBook, ArbError> {
    let value: Value = serde_json::from_str(body).map_err(|_| ArbError("bisq json"))?;
    let book = &value["xmr_btc"];
    let bids = book["buys"].as_array().ok_or(ArbError("bisq bids"))?;
    let asks = book["sells"].as_array().ok_or(ArbError("bisq asks"))?;
    let bid_sats = extreme(bids, true)?;
    let (ask_sats, ask_min_atomic) = cheapest_ask(asks)?;
    Ok(XmrBook { bids: bids.len(), asks: asks.len(), bid_sats, ask_sats, ask_min_atomic })
}

/// Satoshis per XMR from a dollar price. `xmr_usd_e2` is cents.
pub fn spot_sats(xmr_usd_e2: u64, btc_usd: u64) -> Result<u64, ArbError> {
    if btc_usd == 0 {
        return Err(ArbError("btc price"));
    }
    Ok(xmr_usd_e2.saturating_mul(1_000_000) / btc_usd)
}

/// Price after a fee charged in basis points.
pub fn cost_sats(price_sats: u64, fee_bps: u64) -> u64 {
    price_sats.saturating_mul(10_000 + fee_bps) / 10_000
}

/// What a seller keeps after a fee charged in basis points.
pub fn proceeds_sats(price_sats: u64, fee_bps: u64) -> u64 {
    price_sats.saturating_mul(10_000_u64.saturating_sub(fee_bps)) / 10_000
}

/// Positive when `got` is above `basis`, in basis points of `basis`.
pub fn premium_bps(basis: u64, got: u64) -> i64 {
    if basis == 0 {
        return 0;
    }
    ((i128::from(got) - i128::from(basis)) * 10_000 / i128::from(basis)) as i64
}

/// Bisq's own maker recipe: bid 3% under spot, ask 3% over, two maker fees.
pub fn maker_round_bps(spot_sats: u64) -> i64 {
    let buy = spot_sats.saturating_mul(97) / 100;
    let sell = spot_sats.saturating_mul(103) / 100;
    premium_bps(cost_sats(buy, 15), proceeds_sats(sell, 15))
}

/// A published lot. The rate is spot. Nothing is added to the price.
pub struct FlatOffer {
    pub pay_sats: u64,
    pub receive_atomic: u64,
}

/// Bitcoin offered for XMR at `spot_sats` per XMR. The atomic amount is truncated, so the seller never receives less than the rate by a whole satoshi.
pub fn flat_offer(pay_sats: u64, spot_sats: u64) -> Result<FlatOffer, ArbError> {
    if pay_sats == 0 || spot_sats == 0 {
        return Err(ArbError("offer"));
    }
    let receive = u128::from(pay_sats).saturating_mul(1_000_000_000_000) / u128::from(spot_sats);
    if receive == 0 || receive > u128::from(u64::MAX) {
        return Err(ArbError("offer"));
    }
    Ok(FlatOffer { pay_sats, receive_atomic: receive as u64 })
}
/// Positive when `cost` is below `spot`, in basis points.
pub fn discount_bps(spot: u64, cost: u64) -> i64 {
    if spot == 0 {
        return 0;
    }
    ((i128::from(spot) - i128::from(cost)) * 10_000 / i128::from(spot)) as i64
}

/// Fills that already happened, not resting offers.
pub struct Tape {
    /// Trades in the document.
    pub fills: usize,
    /// Fills within 100 bps of the median. More than one means the price was paid again.
    pub repeats: usize,
    /// Median satoshis per XMR.
    pub median_sats: u64,
    /// Newest trade, unix seconds.
    pub newest_s: u64,
    /// Fills settled on chain.
    pub block_chains: usize,
    /// Fills settled by the instant chain method.
    pub instant: usize,
}

/// Median price and how many fills repeated it. Bisq does not name the buyer.
pub fn tape(body: &str) -> Result<Tape, ArbError> {
    let value: Value = serde_json::from_str(body).map_err(|_| ArbError("tape"))?;
    let rows = value.as_array().ok_or(ArbError("tape"))?;
    if rows.is_empty() {
        return Err(ArbError("tape"));
    }
    let mut prices = Vec::new();
    let mut newest = 0_u64;
    let mut block_chains = 0_usize;
    let mut instant = 0_usize;
    for row in rows {
        prices.push(scaled(row["price"].as_str().ok_or(ArbError("tape"))?, 8)?);
        let when = json_u64(&row["trade_date"]).unwrap_or(0);
        let secs = if when > 1_000_000_000_000 { when / 1000 } else { when };
        newest = newest.max(secs);
        match row["payment_method"].as_str().unwrap_or("") {
            "BLOCK_CHAINS" => block_chains += 1,
            "BLOCK_CHAINS_INSTANT" => instant += 1,
            _ => {}
        }
    }
    prices.sort_unstable();
    let median = prices[prices.len() / 2];
    let repeats = prices.iter().filter(|price| premium_bps(median, **price).unsigned_abs() <= 100).count();
    Ok(Tape { fills: prices.len(), repeats, median_sats: median, newest_s: newest, block_chains, instant })
}

fn json_u64(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

fn extreme(rows: &[Value], highest: bool) -> Result<u64, ArbError> {
    let mut best: Option<u64> = None;
    for row in rows {
        let price = scaled(row["price"].as_str().ok_or(ArbError("bisq price"))?, 8)?;
        best = Some(match best {
            Some(current) if highest => current.max(price),
            Some(current) => current.min(price),
            None => price,
        });
    }
    best.ok_or(ArbError("empty book"))
}

fn cheapest_ask(rows: &[Value]) -> Result<(u64, u64), ArbError> {
    let mut best: Option<(u64, u64)> = None;
    for row in rows {
        let price = scaled(row["price"].as_str().ok_or(ArbError("bisq price"))?, 8)?;
        let min = scaled(row["min_amount"].as_str().unwrap_or("0"), 12)?;
        if best.map(|(have, _)| price < have).unwrap_or(true) {
            best = Some((price, min));
        }
    }
    best.ok_or(ArbError("empty book"))
}

fn scaled(text: &str, places: u32) -> Result<u64, ArbError> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ArbError("amount"));
    }
    let mut frac: String = frac.chars().take(places as usize).filter(|ch| ch.is_ascii_digit()).collect();
    if frac.len() != text.split_once('.').map(|(_, rest)| rest.chars().filter(|ch| ch.is_ascii_digit()).count().min(places as usize)).unwrap_or(0) {
        return Err(ArbError("amount"));
    }
    while frac.len() < places as usize {
        frac.push('0');
    }
    let scale = 10_u64.checked_pow(places).ok_or(ArbError("amount"))?;
    let major: u64 = whole.parse().map_err(|_| ArbError("amount"))?;
    let minor: u64 = if frac.is_empty() { 0 } else { frac.parse().map_err(|_| ArbError("amount"))? };
    major.checked_mul(scale).and_then(|value| value.checked_add(minor)).ok_or(ArbError("amount"))
}

#[cfg(test)]
mod tests {
    use super::{bisq_xmr_btc, cost_sats, discount_bps, flat_offer, maker_round_bps, premium_bps, proceeds_sats, spot_sats, tape};

    #[test]
    fn a_cheap_ask_clears_and_the_live_shape_does_not() -> Result<(), String> {
        let body = r#"{"xmr_btc":{"buys":[{"price":"0.00790232","min_amount":"0.007"}],"sells":[{"price":"0.00801578","min_amount":"0.01"},{"price":"0.00900000","min_amount":"0.02"}]}}"#;
        let book = bisq_xmr_btc(body).map_err(|err| err.0.to_string())?;
        if book.bid_sats != 790_232 || book.ask_sats != 801_578 || book.ask_min_atomic != 10_000_000_000 {
            return Err(format!("{} {} {}", book.bid_sats, book.ask_sats, book.ask_min_atomic));
        }
        let spot = spot_sats(36_683, 46_911).map_err(|err| err.0.to_string())?;
        let cost = cost_sats(book.ask_sats, 115);
        if discount_bps(spot, cost) >= 1_000 {
            return Err("live ask cleared".into());
        }
        let joined = premium_bps(spot, proceeds_sats(book.bid_sats, 15));
        let round = maker_round_bps(spot);
        if joined <= 0 || round < 500 {
            return Err(format!("join={joined} round={round}"));
        }
        if discount_bps(200, cost_sats(50, 0)) < 1_000 {
            return Err("half price did not clear".into());
        }
        let offer = flat_offer(100_000, spot).map_err(|err| err.0.to_string())?;
        let back = u128::from(offer.pay_sats) * 1_000_000_000_000 / u128::from(offer.receive_atomic);
        if back < u128::from(spot) || back - u128::from(spot) > 1 {
            return Err(format!("rate drifted {back}"));
        }
        let filled = tape(r#"[{"price":"0.00780000","amount":"1","volume":"0.0078","payment_method":"BLOCK_CHAINS","trade_date":1797321600000},{"price":"0.00781000","amount":"1","volume":"0.0078","payment_method":"BLOCK_CHAINS_INSTANT","trade_date":1797321700000},{"price":"0.00990000","amount":"0.1","volume":"0.001","payment_method":"BLOCK_CHAINS","trade_date":1797321500000}]"#).map_err(|err| err.0.to_string())?;
        if filled.fills != 3 || filled.repeats != 2 || filled.block_chains != 2 || filled.instant != 1 || filled.newest_s != 1_797_321_700 {
            return Err(format!("tape {} {} {}", filled.fills, filled.repeats, filled.newest_s));
        }
        Ok(())
    }
}
