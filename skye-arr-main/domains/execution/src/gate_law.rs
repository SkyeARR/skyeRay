//! Desk law the compiler can see.
//!
//! The 10% profit rule, the notional cap, and the integer Welford ceiling are
//! constants. [`Clearance::admit`] is a `const fn`. A loss, a notional breach,
//! or a variance above the ceiling is `None`, and [`sign_cleared`] accepts only
//! a [`Clearance`]. The module asserts below are compile errors if that law
//! drifts.
//!
//! The sample-variance path in the tri-leg gate still runs at runtime. It uses
//! `f64`, which a `const fn` cannot fold. The integer ceiling here is the part
//! the compiler checks. A forged clear decision is re-checked with
//! [`Clearance::admit`] before the signer.

use crate::session_cast::MIN_NET_PERCENT;

/// Net must be more than this percent of all-in. Same constant as the cast gate.
pub const PROFIT_NUM: u128 = MIN_NET_PERCENT;
/// Percent scale. `net * PROFIT_DEN > all_in * PROFIT_NUM`.
pub const PROFIT_DEN: u128 = 100;
/// Buy notional ceiling in atomic units. A plan cap cannot outrank this.
pub const NOTIONAL_CAP: u128 = 1_000_000_000_000;
/// Integer variance ceiling. The runtime band is still the Welford sample check.
pub const WELFORD_PPM: u64 = 1_000_000;

const _: () = assert!(PROFIT_NUM == 10);
const _: () = assert!(PROFIT_NUM * 10 == PROFIT_DEN);

/// Token produced only by [`Clearance::admit`]. Fields stay private.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Clearance {
    gross: u128,
    all_in: u128,
    notional: u128,
}

impl Clearance {
    /// `None` on a loss, a zero ledger, a notional breach, or a wide integer band.
    pub const fn admit(
        gross: u128,
        all_in: u128,
        notional: u128,
        variance_ppm: u64,
    ) -> Option<Self> {
        if notional == 0 || notional > NOTIONAL_CAP {
            return None;
        }
        if variance_ppm > WELFORD_PPM {
            return None;
        }
        if !profit_clears(gross, all_in) {
            return None;
        }
        Some(Self {
            gross,
            all_in,
            notional,
        })
    }

    /// Gross that cleared. Useful to journals. Not a transaction.
    pub const fn gross(self) -> u128 {
        self.gross
    }

    /// All-in cost that cleared.
    pub const fn all_in(self) -> u128 {
        self.all_in
    }

    /// Notional that cleared.
    pub const fn notional(self) -> u128 {
        self.notional
    }
}

/// Same comparison as [`crate::session_cast::clears_ten_percent`], without the fee struct.
pub const fn profit_clears(gross: u128, all_in: u128) -> bool {
    if all_in == 0 {
        return false;
    }
    let net = gross.saturating_sub(all_in);
    match (net.checked_mul(PROFIT_DEN), all_in.checked_mul(PROFIT_NUM)) {
        (Some(left), Some(right)) => left > right,
        _ => false,
    }
}

/// Sign only a clearance. There is no `Hold` argument to ignore.
pub const fn sign_cleared(clearance: Clearance) -> u128 {
    clearance.gross
}

const LOSS_SIGN: u128 = match Clearance::admit(500, 1031, 1_000, 0) {
    Some(token) => sign_cleared(token),
    None => 0,
};
const _: () = assert!(LOSS_SIGN == 0);

const CLEAR_SIGN: u128 = match Clearance::admit(1_200, 1031, 1_000, 0) {
    Some(token) => sign_cleared(token),
    None => 0,
};
const _: () = assert!(CLEAR_SIGN == 1_200);

const CAP_HELD: bool = Clearance::admit(1_200, 1031, NOTIONAL_CAP + 1, 0).is_none();
const _: () = assert!(CAP_HELD);

const BAND_HELD: bool = Clearance::admit(1_200, 1031, 1_000, WELFORD_PPM + 1).is_none();
const _: () = assert!(BAND_HELD);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_cast::{Costs, clears_ten_percent};

    #[test]
    fn the_const_law_matches_the_runtime_percent_gate() {
        let costs = Costs {
            buy_in: 1_000,
            send_fee: 10,
            receive_fee: 10,
            api: 10,
            compute: 1,
            token_spend: 0,
        };
        assert!(clears_ten_percent(1_200, &costs));
        assert!(!clears_ten_percent(500, &costs));
        let all_in = costs.all_in().expect("ledger");
        assert!(profit_clears(1_200, all_in));
        assert!(!profit_clears(500, all_in));
        assert!(Clearance::admit(1_200, all_in, 1_000, 0).is_some());
        assert!(Clearance::admit(500, all_in, 1_000, 0).is_none());
    }

    #[test]
    fn equality_at_ten_percent_does_not_profit_clear() {
        assert!(!profit_clears(110, 100));
        assert!(profit_clears(111, 100));
    }
}
