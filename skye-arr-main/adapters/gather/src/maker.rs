//! Inventory quotes from `market-maker-rs`.
//!
//! The live probe in `quote.rs` still uses the desk's own asymptotic
//! distances and its pinned numbers. This function is the linked crate's
//! Avellaneda-Stoikov quote, so a long inventory is not priced as a flat one.
//! It does not submit.

use crate::GatherError;
use market_maker_rs::Decimal;
use market_maker_rs::strategy::avellaneda_stoikov::calculate_optimal_quotes;

/// Bid and ask from the linked model. `mid` is a whole price, `inventory` is
/// signed base units (long positive). Volatility is 2 absolute price units
/// per square-root year, risk aversion 0.1, intensity 1.5, one hour left.
pub fn inventory_quotes(mid: i64, inventory: i64) -> Result<(String, String), GatherError> {
    if mid <= 0 {
        return Err(GatherError::Quote("mid".into()));
    }
    let (bid, ask) = calculate_optimal_quotes(
        Decimal::from(mid),
        Decimal::from(inventory),
        Decimal::new(1, 1),
        Decimal::from(2),
        3_600_000,
        Decimal::new(15, 1),
    )
    .map_err(|err| GatherError::Quote(err.to_string()))?;
    Ok((bid.to_string(), ask.to_string()))
}

/// Cross-venue edge in basis points after `cost_bps`. Prices are 1e8.
pub fn cross_chain_edge_bps(left_e8: i64, right_e8: i64, cost_bps: i64) -> Option<i64> {
    if left_e8 <= 0 || right_e8 <= 0 {
        return None;
    }
    let cheap = left_e8.min(right_e8);
    let rich = left_e8.max(right_e8);
    let gap = i128::from(rich - cheap)
        .checked_mul(10_000)?
        .checked_div(i128::from(cheap))?;
    let gap = i64::try_from(gap).ok()?;
    Some(gap.saturating_sub(cost_bps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_inventory_bids_under_a_flat_one() {
        let flat = inventory_quotes(1_000, 0).unwrap();
        let long = inventory_quotes(1_000, 5).unwrap();
        let flat_bid: Decimal = flat.0.parse().unwrap();
        let long_bid: Decimal = long.0.parse().unwrap();
        let flat_ask: Decimal = flat.1.parse().unwrap();
        assert!(long_bid < flat_bid);
        assert!(flat_bid < flat_ask);
    }

    #[test]
    fn one_percent_apart_is_one_hundred_basis_points_before_cost() {
        let left = 100_0000_0000;
        let right = 101_0000_0000;
        assert_eq!(cross_chain_edge_bps(left, right, 0), Some(100));
        assert_eq!(cross_chain_edge_bps(left, right, 160), Some(-60));
        assert_eq!(cross_chain_edge_bps(0, right, 0), None);
    }
}
