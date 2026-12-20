//! Three-provider price quorum. No network. Callers pass already-read quotes.
//!
//! ETH is Chainlink, Uniswap TWAP, and Coinbase. BTC is Coinbase, Binance, and
//! CoinGecko. The live BTC print also asks Kraken, on its own fire line. SOL is Pyth, Jupiter, and Birdeye. A set whose spread is more than
//! 6% of the median is refused. An outlier against two tight quotes is named
//! as a flash-loan print. An empty source is untagged and refused.

use port_price::{PriceError, PriceTick};

/// Providers required for one asset, in a fixed order.
pub fn provider_set(asset: &str) -> Option<[&'static str; 3]> {
    match asset {
        "ETH" => Some(["chainlink", "uniswap-twap", "coinbase"]),
        "BTC" => Some(["coinbase", "binance", "coingecko"]),
        "SOL" => Some(["pyth", "jupiter", "birdeye"]),
        _ => None,
    }
}

/// Failure counts. A provider that fails three times stays open.
#[derive(Clone, Debug, Default)]
pub struct ProviderHealth {
    fails: [u8; 3],
}

impl ProviderHealth {
    /// No failures.
    pub fn new() -> Self {
        Self { fails: [0; 3] }
    }

    /// Record one attempt. An open breaker stays open.
    pub fn observe(&mut self, index: usize, ok: bool) -> Result<(), PriceError> {
        if index > 2 {
            return Err(PriceError::Refused("provider index rejected"));
        }
        if self.fails[index] >= 3 {
            return Err(PriceError::Refused("provider breaker open"));
        }
        if ok {
            self.fails[index] = 0;
            return Ok(());
        }
        self.fails[index] = self.fails[index].saturating_add(1);
        if self.fails[index] >= 3 {
            Err(PriceError::Refused("provider breaker open"))
        } else {
            Err(PriceError::Unavailable("provider failed".into()))
        }
    }

    /// True after three failures.
    pub fn open(&self, index: usize) -> bool {
        index < 3 && self.fails[index] >= 3
    }
}

/// Median of three positive prices, or a refusal when they disagree.
pub fn agreed(prices: &[u128]) -> Result<u128, PriceError> {
    if prices.len() != 3 || prices.contains(&0) {
        return Err(PriceError::Refused("quorum wants three positive prices"));
    }
    let mut ordered = [prices[0], prices[1], prices[2]];
    ordered.sort_unstable();
    let median = ordered[1];
    if flash_outlier(ordered) {
        return Err(PriceError::Refused("flash-loan outlier"));
    }
    let spread = ordered[2].saturating_sub(ordered[0]);
    if spread.saturating_mul(100) > median.saturating_mul(6) {
        return Err(PriceError::Refused("quorum deviation"));
    }
    Ok(median)
}

/// Combine one asset's three named quotes into a tagged tick.
pub fn combine(
    asset: &str,
    names: &[&str],
    prices: &[u128],
    sources: &[&str],
) -> Result<PriceTick, PriceError> {
    let expected = provider_set(asset).ok_or(PriceError::Refused("asset has no quorum"))?;
    if names.len() != 3 || sources.len() != 3 {
        return Err(PriceError::Refused("quorum wants three providers"));
    }
    for (index, name) in names.iter().enumerate() {
        if *name != expected[index] {
            return Err(PriceError::Refused("provider set mismatch"));
        }
        if sources[index].is_empty() || sources[index] == "untagged" {
            return Err(PriceError::Refused("untagged price"));
        }
    }
    let price_atomic = agreed(prices)?;
    Ok(PriceTick {
        asset_id: asset.to_owned(),
        price_atomic,
        decimals: 8,
        source: "quorum".to_owned(),
    })
}

fn flash_outlier(ordered: [u128; 3]) -> bool {
    let tight = |left: u128, right: u128| {
        let (lo, hi) = if left < right {
            (left, right)
        } else {
            (right, left)
        };
        hi.saturating_sub(lo).saturating_mul(100) <= lo.saturating_mul(1)
    };
    let far = |price: u128, median: u128| {
        let (lo, hi) = if price < median {
            (price, median)
        } else {
            (median, price)
        };
        hi.saturating_sub(lo).saturating_mul(100) > median.saturating_mul(6)
    };
    (tight(ordered[0], ordered[1]) && far(ordered[2], ordered[1]))
        || (tight(ordered[1], ordered[2]) && far(ordered[0], ordered[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_venues_agree_and_a_manipulated_print_is_refused() {
        let tick = combine(
            "ETH",
            &["chainlink", "uniswap-twap", "coinbase"],
            &[2_500_000, 2_510_000, 2_490_000],
            &["chainlink", "uniswap-twap", "coinbase"],
        )
        .expect("quorum");
        assert_eq!(tick.source, "quorum");
        assert_eq!(tick.price_atomic, 2_500_000);
        assert!(matches!(
            agreed(&[2_500_000, 2_500_000, 9_000_000]),
            Err(PriceError::Refused("flash-loan outlier"))
        ));
        assert!(agreed(&[100, 200, 300]).is_err());
        assert!(
            combine(
                "ETH",
                &["chainlink", "uniswap-twap", "coinbase"],
                &[1, 1, 1],
                &["chainlink", "untagged", "coinbase"],
            )
            .is_err()
        );
        assert!(provider_set("BTC").is_some());
        assert!(provider_set("SOL").is_some());
        assert!(provider_set("DOGE").is_none());
    }

    #[test]
    fn a_provider_opens_after_three_failures() {
        let mut health = ProviderHealth::new();
        assert!(health.observe(0, false).is_err());
        assert!(health.observe(0, false).is_err());
        assert!(matches!(
            health.observe(0, false),
            Err(PriceError::Refused("provider breaker open"))
        ));
        assert!(health.open(0));
        assert!(health.observe(0, true).is_err());
        assert!(health.observe(1, true).is_ok());
    }
}
