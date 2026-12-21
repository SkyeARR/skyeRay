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
pub(crate) fn asymptotic_distances(
    inventory: i32,
    sigma: f64,
    liquidity: Liquidity,
) -> Option<(f64, f64)> {
    if liquidity.arrival <= 0.0
        || liquidity.sensitivity <= 0.0
        || liquidity.aversion <= 0.0
        || sigma < 0.0
    {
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
pub(crate) fn imbalance_step(
    imbalance: f64,
    reversion: f64,
    sigma: f64,
    wiener: f64,
    impact: f64,
) -> f64 {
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

/// A log-linear fit of λ(δ) = A exp(-k δ). Fewer than three bins is not a fit.
#[derive(Clone, Copy)]
pub(crate) struct Fit {
    /// Arrival scale A.
    pub(crate) arrival: f64,
    /// Distance sensitivity k. Positive.
    pub(crate) sensitivity: f64,
    /// Bins that entered the regression.
    pub(crate) points: u8,
}

/// Ordinary least squares on ln λ = ln A - k δ. Rejects a non-positive k.
pub(crate) fn fit_intensity(points: &[(f64, f64)]) -> Option<Fit> {
    let usable: Vec<(f64, f64)> = points
        .iter()
        .copied()
        .filter(|(delta, lambda)| *delta >= 0.0 && *lambda > 0.0)
        .collect();
    if usable.len() < 3 {
        return None;
    }
    let usable_count = usable.len();
    let n = f64::from(u32::try_from(usable_count).unwrap_or(0));
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    let mut sum_xx = 0.0;
    let mut sum_xy = 0.0;
    for (delta, lambda) in usable {
        let y = lambda.ln();
        sum_x += delta;
        sum_y += y;
        sum_xx += delta * delta;
        sum_xy += delta * y;
    }
    let denom = n * sum_xx - sum_x * sum_x;
    if denom <= 0.0 {
        return None;
    }
    let slope = (n * sum_xy - sum_x * sum_y) / denom;
    let intercept = (sum_y - slope * sum_x) / n;
    let sensitivity = -slope;
    let arrival = intercept.exp();
    if sensitivity <= 0.0 || !arrival.is_finite() || arrival <= 0.0 {
        return None;
    }
    Some(Fit {
        arrival,
        sensitivity,
        points: u8::try_from(usable_count).unwrap_or(0),
    })
}

/// Same-book edge in basis points. Maker keeps the spread and pays two maker fees. Taker pays the spread and two taker fees.
pub(crate) fn same_chain_bps(
    bid: f64,
    ask: f64,
    maker_fee: i64,
    taker_fee: i64,
) -> Option<(i64, i64)> {
    if bid <= 0.0 || ask <= bid {
        return None;
    }
    let mid = (bid + ask) / 2.0;
    let spread = ((ask - bid) / mid * 10_000.0).round() as i64;
    Some((
        spread.saturating_sub(2 * maker_fee),
        -spread - 2 * taker_fee,
    ))
}

/// Same-asset edge across two venues, after a stated transfer-and-fee cost. The cheaper venue is the buy.
pub(crate) fn cross_chain_bps(left: f64, right: f64, cost_bps: i64) -> Option<i64> {
    if left <= 0.0 || right <= 0.0 {
        return None;
    }
    let cheap = left.min(right);
    let rich = left.max(right);
    let gap = (((rich - cheap) / cheap) * 10_000.0).round() as i64;
    Some(gap.saturating_sub(cost_bps))
}

/// Thousandths of a basis point, so a dime on a large mid does not round to zero.
pub(crate) fn bps_milli(mid: f64, distance: f64) -> Option<i64> {
    if mid <= 0.0 || distance < 0.0 || !distance.is_finite() {
        return None;
    }
    Some(((distance / mid) * 10_000_000.0).round() as i64)
}

/// Dollars per second left after the fee: λ times (distance − fee). A positive λ does not make this positive.
pub(crate) fn expected_fill_pnl(lambda: f64, distance: f64, fee: f64) -> Option<f64> {
    if lambda < 0.0
        || distance < 0.0
        || !lambda.is_finite()
        || !distance.is_finite()
        || !fee.is_finite()
    {
        return None;
    }
    Some(lambda * (distance - fee))
}

/// The gross, in thousandths of a basis point, has to exceed the fee. 1,000 bps is not this test.
pub(crate) fn covers_fees(gross_milli: i64, fee_bps: i64) -> bool {
    gross_milli > fee_bps.saturating_mul(1_000)
}

/// Basis points by which a 10% of notional hurdle exceeds the gross that is actually quoted.
pub(crate) fn hurdle_shortfall(gross_milli: i64) -> i64 {
    1_000 - gross_milli / 1_000
}

/// Submit only when the card is sealed and a fill clears its own fee. The 10% hurdle is a different unit and is reported beside this.
pub(crate) fn submit_gate(fee_covered: bool, sealed: bool) -> &'static str {
    match (sealed, fee_covered) {
        (true, true) => "submit",
        (false, true) => "card-unsealed",
        (true, false) => "fees-not-covered",
        (false, false) => "card-unsealed+fees-not-covered",
    }
}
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
    let (bid, ask, bid_size, ask_size, live, book_crc) = match book {
        Some((bid, ask, bid_size, ask_size, crc)) if bid > 0.0 && ask > bid => (bid, ask, bid_size, ask_size, 1, crc),
        Some((bid, ask, bid_size, ask_size, crc)) => (bid, ask, bid_size, ask_size, 0, crc),
        None => (0.0, 0.0, 0, 0, 0, 0),
    };
    let mid = if live == 1 { (bid + ask) / 2.0 } else { 0.0 };
    let (fired, _fires) = fire_last();
    let last = fired.unwrap_or(0.0);
    let gap_bps = if mid > 0.0 && last > 0.0 {
        ((last - mid) / mid * 10_000.0).round() as i64
    } else {
        0
    };
    let range = day_range().unwrap_or(0.0);
    let reference = reference_step(mid, 0.0, 0.0);
    let ofi = book_imbalance(bid_size, ask_size).unwrap_or(0);
    let flowed = imbalance_step(
        f64::from(i16::try_from(ofi).unwrap_or(0)) / 10_000.0,
        0.5,
        0.0,
        0.0,
        0.0,
    );
    let choice = live_choice();
    let sigma = if choice.sigma > 0.0 {
        choice.sigma
    } else {
        range
    };
    let exponential_kernel = choice.kernel == "poisson-exp" || choice.kernel == "log-linear";
    let dial = if exponential_kernel && sigma > 0.0 {
        let liquidity = Liquidity {
            arrival: choice.arrival,
            sensitivity: choice.sensitivity,
            aversion: 0.1,
        };
        asymptotic_distances(0, sigma, liquidity)
            .map(|(bid_distance, _)| bid_distance)
            .unwrap_or(0.0)
    } else {
        0.0
    };
    let posted = if exponential_kernel {
        intensity(
            Liquidity {
                arrival: choice.arrival,
                sensitivity: choice.sensitivity,
                aversion: 0.1,
            },
            choice.post.max(0.0),
        )
        .unwrap_or(0.0)
    } else if choice.kernel == "poisson-power" && choice.post >= 0.0 {
        choice.arrival * (1.0 + choice.post).powf(-choice.sensitivity)
    } else {
        0.0
    };
    let gross_milli = bps_milli(mid, (ask - bid).max(0.0)).unwrap_or(0);
    let post_milli = bps_milli(mid, choice.post.max(0.0)).unwrap_or(0);
    let fee_price = mid * 40.0 / 10_000.0;
    let pnl = expected_fill_pnl(posted, choice.post.max(0.0), fee_price).unwrap_or(0.0);
    let fee_covered = covers_fees(gross_milli, 80) || pnl > 0.0;
    let post_capture = post_milli / 1_000 - 40;
    let (same_maker, same_taker) = same_chain_bps(bid, ask, 40, 80).unwrap_or((0, 0));
    let other = other_mid();
    let other_px = other.unwrap_or(0.0);
    let cross = other
        .and_then(|price| cross_chain_bps(mid, price, 160))
        .unwrap_or(0);
    let edge = same_maker.max(cross).max(post_capture);
    let shortfall = hurdle_shortfall(gross_milli.max(post_milli));
    let gate = submit_gate(fee_covered, false);
    let submit = if gate == "submit" { "ready" } else { "refused" };
    let btc =
        sats("https://mempool.emzy.de/api/address/bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk");
    let base = wei(
        "https://base-rpc.publicnode.com",
        "0x21f613f5a46c992724a1b98abe05429ec2a1e229",
    );
    let sol = lamports("3ConHTxCtHdzyCEsUJ8Yd6zBMHxWVdXnsz8TTqQwueik");
    let line = format!(
        "probe book_live={live} bid={bid:.2} ask={ask:.2} mid={mid:.2} reference={reference:.2} last={last:.2} gap_bps={gap_bps} sigma_proxy={sigma:.2} drift=0 q=0 kernel={} A={:.6} k={:.6} bins={} post_usd={:.4} tape_rows={} fit_rows={} page_full={} venue_page=1000 book_crc={book_crc} lambda_post={posted:.3e} fee_usd={fee_price:.2} pnl_per_s={pnl:.6} gross_milli={gross_milli} post_milli={post_milli} post_capture_bps={post_capture} covers_fees={} hurdle_bps=1000 hurdle_short_bps={shortfall} maker_fee_bps=40 taker_fee_bps=80 dial_gamma=0.1 dial_usd={dial:.4} top_ofi_bps={ofi} y_next={flowed:.4} against_buy={} same_maker_bps={same_maker} same_taker_bps={same_taker} cross_bps={cross} other_mid={other_px:.2} edge_bps={edge} btc_sats={btc} base_wei={base} sol_lamports={sol} card=unsealed active=1 bundle=prebuilt submit={submit} reason={gate} broadcast=0",
        choice.kernel,
        choice.arrival,
        choice.sensitivity,
        choice.bins,
        choice.post,
        choice.tape_rows,
        choice.fit_rows,
        choice.page_full,
        u8::from(fee_covered),
        u8::from(against_flow(ofi, true))
    );
    redact_confidential(&line, &read_machine_id())
}

fn read_machine_id() -> String {
    std::fs::read_to_string("/etc/machine-id").unwrap_or_default()
}

struct Choice {
    kernel: &'static str,
    arrival: f64,
    sensitivity: f64,
    bins: u8,
    post: f64,
    sigma: f64,
    /// Rows in the local tape, or in the single response when no tape is set.
    tape_rows: u64,
    /// Rows that entered the fit. At most [`crate::archive::FIT_CAP`].
    fit_rows: u64,
    /// 1 when the last pull filled the venue page of 1000.
    page_full: u8,
}

struct Exposure {
    delta: f64,
    count: u32,
    total: f64,
}

fn live_choice() -> Choice {
    let mut page_note = 0u8;
    if let Ok(path) = std::env::var("SKYE_TAPE") {
        let path = std::path::PathBuf::from(path);
        if std::env::var("SKYE_TAPE_PULL").ok().as_deref() == Some("1")
            && let Some(full) = pull_tape(&path) {
                page_note = u8::from(full);
            }
        let stored = crate::archive::load(&path);
        let tape_rows = u64::try_from(stored.len()).unwrap_or(u64::MAX);
        if stored.len() >= 30 {
            let window = crate::archive::fit_window(&stored);
            let prints: Vec<(f64, f64)> = window.iter().map(|row| (row.price, row.time)).collect();
            let mut choice = choose_kernel(&prints);
            choice.tape_rows = tape_rows;
            choice.fit_rows = u64::try_from(prints.len()).unwrap_or(0);
            choice.page_full = page_note;
            return choice;
        }
    }
    let Some(body) = curl("https://api.kraken.com/0/public/Trades?pair=XBTUSD") else {
        return empty_choice();
    };
    let prints = trade_prints(&body);
    if prints.len() < 30 {
        let mut choice = empty_choice();
        choice.tape_rows = u64::try_from(prints.len()).unwrap_or(0);
        return choice;
    }
    let mut choice = choose_kernel(&prints);
    let rows = u64::try_from(prints.len()).unwrap_or(0);
    choice.tape_rows = rows;
    choice.fit_rows = rows;
    choice
}

/// One public page into `SKYE_TAPE`, at most once per [`crate::archive::PUBLIC_GAP_MS`].
/// `Some(true)` when that page filled the venue cap.
fn pull_tape(path: &std::path::Path) -> Option<bool> {
    let cursor = crate::archive::cursor_path(path);
    let (last_ms, since) = crate::archive::read_cursor(&cursor);
    let now = crate::archive::now_ms();
    crate::archive::CallBudget { last_ms }.admit(now).ok()?;
    let _flight = crate::archive::Flight::try_open()?;
    let lookback = std::env::var("SKYE_TAPE_LOOKBACK_SECS").ok().and_then(|text| text.parse::<u64>().ok()).unwrap_or(6 * 3_600);
    let since = since.or_else(|| Some(crate::archive::nanos_before(now, lookback)));
    let url = crate::archive::trades_url("XBTUSD", since)?;
    let body = curl(&url)?;
    let page = crate::archive::parse_page(&body)?;
    if page.prints.is_empty() {
        crate::archive::write_cursor(&cursor, now, since).ok()?;
        return Some(false);
    }
    crate::archive::append(path, &page.prints).ok()?;
    let previous = since.unwrap_or(0);
    let next = match crate::archive::next_since(page.last) {
        Some(cursor) if cursor > previous => cursor,
        _ => previous,
    };
    crate::archive::write_cursor(&cursor, now, Some(next)).ok()?;
    Some(crate::archive::venue_capped(page.prints.len()))
}

fn empty_choice() -> Choice {
    Choice { kernel: "none", arrival: 0.0, sensitivity: 0.0, bins: 0, post: 0.0, sigma: 0.0, tape_rows: 0, fit_rows: 0, page_full: 0 }
}

fn choose_kernel(prints: &[(f64, f64)]) -> Choice {
    let bins = exposures(prints);
    let sigma = path_sigma(prints).unwrap_or(0.0);
    let count = u8::try_from(bins.len()).unwrap_or(0);
    let exponential = poisson_exponential(&bins);
    let power = poisson_power(&bins);
    let empirical = empirical_post(&bins).unwrap_or(0.0);
    let points: Vec<(f64, f64)> = bins
        .iter()
        .filter(|bin| bin.total > 0.0 && bin.count > 0)
        .map(|bin| (bin.delta, f64::from(bin.count) / bin.total))
        .collect();
    let ordinary = fit_intensity(&points);
    match (exponential, power) {
        (Some((fit, left)), Some((_other, right))) if left >= right => Choice {
            kernel: "poisson-exp",
            arrival: fit.arrival,
            sensitivity: fit.sensitivity,
            bins: count,
            post: 1.0 / fit.sensitivity,
            sigma,
            tape_rows: 0,
            fit_rows: 0,
            page_full: 0,
        },
        (_, Some((fit, _))) => Choice {
            kernel: "poisson-power",
            arrival: fit.arrival,
            sensitivity: fit.sensitivity,
            bins: count,
            post: power_post(fit.sensitivity, empirical),
            sigma,
            tape_rows: 0,
            fit_rows: 0,
            page_full: 0,
        },
        (Some((fit, _)), None) => Choice {
            kernel: "poisson-exp",
            arrival: fit.arrival,
            sensitivity: fit.sensitivity,
            bins: count,
            post: 1.0 / fit.sensitivity,
            sigma,
            tape_rows: 0,
            fit_rows: 0,
            page_full: 0,
        },
        (None, None) => ordinary.map(|fit| Choice { kernel: "log-linear", arrival: fit.arrival, sensitivity: fit.sensitivity, bins: fit.points, post: 1.0 / fit.sensitivity, sigma, tape_rows: 0, fit_rows: 0, page_full: 0 }).unwrap_or(if empirical > 0.0 {
            Choice { kernel: "empirical", arrival: 0.0, sensitivity: 0.0, bins: count, post: empirical, sigma, tape_rows: 0, fit_rows: 0, page_full: 0 }
        } else {
            Choice { kernel: "none", arrival: 0.0, sensitivity: 0.0, bins: count, post: 0.0, sigma, tape_rows: 0, fit_rows: 0, page_full: 0 }
        }),
    }
}

fn power_post(sensitivity: f64, empirical: f64) -> f64 {
    if sensitivity > 1.0 {
        1.0 / (sensitivity - 1.0)
    } else {
        empirical
    }
}

fn exposures(prints: &[(f64, f64)]) -> Vec<Exposure> {
    let mut out = Vec::new();
    for delta in [0.1, 0.2, 0.5, 1.0, 2.0, 5.0] {
        if let Some((count, total)) = hit_exposure(prints, delta) {
            out.push(Exposure {
                delta,
                count,
                total,
            });
        }
    }
    out
}

/// Poisson MLE for λ = A exp(-k δ). Rejected unless it beats a flat intensity on the likelihood-ratio test.
fn poisson_exponential(bins: &[Exposure]) -> Option<(Fit, f64)> {
    scan_kernel(bins, true)
}

/// Poisson MLE for λ = A (1+δ)^(-k). Same likelihood-ratio bar. No regression.
fn poisson_power(bins: &[Exposure]) -> Option<(Fit, f64)> {
    scan_kernel(bins, false)
}

fn scan_kernel(bins: &[Exposure], exponential: bool) -> Option<(Fit, f64)> {
    let observations: f64 = bins.iter().map(|bin| f64::from(bin.count)).sum();
    if bins.len() < 3 || observations < 15.0 {
        return None;
    }
    let flat = likelihood(
        bins,
        observations / bins.iter().map(|bin| bin.total).sum::<f64>(),
        0.0,
        true,
    );
    let mut best_arrival = 0.0;
    let mut best_sensitivity = 0.0;
    let mut best = f64::NEG_INFINITY;
    let mut step = 0;
    while step < 40 {
        let sensitivity = if exponential {
            0.05 + f64::from(step) * 0.1
        } else {
            0.25 + f64::from(step) * 0.2
        };
        let weight: f64 = bins
            .iter()
            .map(|bin| bin.total * kernel(1.0, sensitivity, bin.delta, exponential))
            .sum();
        if weight > 0.0 {
            let arrival = observations / weight;
            let score = likelihood(bins, arrival, sensitivity, exponential);
            if score > best {
                best = score;
                best_arrival = arrival;
                best_sensitivity = sensitivity;
            }
        }
        step += 1;
    }
    if best_sensitivity <= 0.0 || best <= flat + 1.92 {
        return None;
    }
    Some((
        Fit {
            arrival: best_arrival,
            sensitivity: best_sensitivity,
            points: u8::try_from(bins.len()).unwrap_or(0),
        },
        best,
    ))
}

fn kernel(arrival: f64, sensitivity: f64, delta: f64, exponential: bool) -> f64 {
    if exponential {
        arrival * (-sensitivity * delta).exp()
    } else {
        arrival * (1.0 + delta).powf(-sensitivity)
    }
}

fn likelihood(bins: &[Exposure], arrival: f64, sensitivity: f64, exponential: bool) -> f64 {
    let mut score = 0.0;
    for bin in bins {
        let rate = kernel(arrival, sensitivity, bin.delta, exponential);
        if rate <= 0.0 {
            return f64::NEG_INFINITY;
        }
        score += f64::from(bin.count) * rate.ln() - rate * bin.total;
    }
    score
}

/// The measured distance that maximizes δ λ(δ). No parameter is fitted.
fn empirical_post(bins: &[Exposure]) -> Option<f64> {
    let mut best_delta = 0.0;
    let mut best_score = f64::MIN;
    for bin in bins {
        if bin.total <= 0.0 || bin.count == 0 {
            continue;
        }
        let score = bin.delta * f64::from(bin.count) / bin.total;
        if score > best_score {
            best_score = score;
            best_delta = bin.delta;
        }
    }
    if best_delta > 0.0 {
        Some(best_delta)
    } else {
        None
    }
}

fn path_sigma(prints: &[(f64, f64)]) -> Option<f64> {
    let mut seconds: Vec<(i64, f64)> = Vec::new();
    for (price, time) in prints {
        let second = time.floor() as i64;
        if let Some(last) = seconds.last_mut()
            && last.0 == second {
                last.1 = *price;
                continue;
            }
        seconds.push((second, *price));
    }
    let mut sum = 0.0;
    let mut sum_sq = 0.0;
    let mut count = 0u32;
    for pair in seconds.windows(2) {
        let dt = f64::from(u32::try_from(pair[1].0 - pair[0].0).unwrap_or(0));
        if dt <= 0.0 {
            continue;
        }
        let step = (pair[1].1 - pair[0].1) / dt.sqrt();
        sum += step;
        sum_sq += step * step;
        count = count.saturating_add(1);
    }
    if count < 10 {
        return None;
    }
    let n = f64::from(count);
    let mean = sum / n;
    let variance = (sum_sq / n - mean * mean).max(0.0);
    let sigma = variance.sqrt();
    if sigma.is_finite() && sigma > 0.0 {
        Some(sigma)
    } else {
        None
    }
}

fn hit_exposure(prints: &[(f64, f64)], delta: f64) -> Option<(u32, f64)> {
    if delta <= 0.0 {
        return None;
    }
    let mut count = 0u32;
    let mut total = 0.0;
    for (index, (price, time)) in prints.iter().enumerate() {
        let Some((_, hit)) = prints
            .get(index + 1..)
            .and_then(|rest| rest.iter().find(|(next, _)| (next - price).abs() >= delta))
        else {
            continue;
        };
        let wait = hit - time;
        if wait > 0.0 {
            count = count.saturating_add(1);
            total += wait;
        }
        if count == 200 {
            break;
        }
    }
    if count < 5 || total <= 0.0 {
        None
    } else {
        Some((count, total))
    }
}

fn trade_prints(body: &str) -> Vec<(f64, f64)> {
    if body.contains("\"p\":\"") {
        return agg_prints(body);
    }
    Vec::new()
}

fn agg_prints(body: &str) -> Vec<(f64, f64)> {
    let mut out = Vec::new();
    let mut cursor = 0;
    while out.len() < 1000 {
        let Some(rel) = body.get(cursor..).and_then(|slice| slice.find("\"p\":\"")) else {
            break;
        };
        let at = cursor + rel + 5;
        let Some(price_end) = body.get(at..).and_then(|slice| slice.find('"')) else {
            break;
        };
        let price = body
            .get(at..at + price_end)
            .unwrap_or("")
            .parse::<f64>()
            .unwrap_or(0.0);
        let tail = body.get(at + price_end..).unwrap_or("");
        let Some(mark) = tail.find("\"T\":") else {
            break;
        };
        let time_text = tail.get(mark + 4..).unwrap_or("").trim_start();
        let time_end = time_text
            .find(|ch: char| ch != '.' && !ch.is_ascii_digit())
            .unwrap_or(time_text.len());
        let raw = time_text
            .get(..time_end)
            .unwrap_or("")
            .parse::<f64>()
            .unwrap_or(0.0);
        let time = if raw > 100_000_000_000.0 {
            raw / 1000.0
        } else {
            raw
        };
        if price > 1_000.0 && price < 1_000_000.0 && time > 0.0 {
            out.push((price, time));
        }
        cursor = at + price_end + 1;
    }
    out
}

fn other_mid() -> Option<f64> {
    let body = curl("https://api.exchange.coinbase.com/products/BTC-USD/book?level=1")?;
    let bid = quoted(body.get(body.find("\"bids\"")?..)?, "[[\"")?
        .parse::<f64>()
        .ok()?;
    let ask = quoted(body.get(body.find("\"asks\"")?..)?, "[[\"")?
        .parse::<f64>()
        .ok()?;
    if bid <= 0.0 || ask <= bid {
        return None;
    }
    Some((bid + ask) / 2.0)
}

fn depth() -> Option<(f64, f64, u64, u64, u32)> {
    let body = curl("https://api.kraken.com/0/public/Depth?pair=XBTUSD&count=10")?;
    let rest = body.get(body.find("XXBTZUSD")?..)?;
    let bids = rest.get(rest.find("\"bids\":")?..)?;
    let asks = rest.get(rest.find("\"asks\":")?..)?;
    let (bid, bid_size, bid_px, bid_qty) = level(bids)?;
    let (ask, ask_size, ask_px, ask_qty) = level(asks)?;
    let crc = crate::archive::book_crc32([(ask_px.as_str(), ask_qty.as_str())], [(bid_px.as_str(), bid_qty.as_str())]);
    Some((bid, ask, bid_size, ask_size, crc))
}

fn level(body: &str) -> Option<(f64, u64, String, String)> {
    let price = quoted(body, "[[\"")?;
    let after = body.get(body.find("[[\"")? + 3 + price.len()..)?;
    let size = quoted(after, "\",\"")?;
    let parsed: f64 = price.parse().ok()?;
    let size_n: f64 = size.parse().ok()?;
    let whole = size_n.floor();
    if whole < 0.0 || whole > 1.0e12 {
        return None;
    }
    Some((parsed, whole as u64, price, size))
}

fn fire_last() -> (Option<f64>, u8) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let mut prices = Vec::new();
    for shot in adapter_gather::btc_shots() {
        let Some(body) = curl(shot.url) else {
            continue;
        };
        if let Ok(price) =
            adapter_gather::parse_shot(shot.fire, adapter_gather::Asset::Btc, &body, now)
        {
            prices.push(price);
        }
    }
    let count = u8::try_from(prices.len()).unwrap_or(0);
    let last = adapter_gather::agree(&prices).map(|price| price as f64 / 100_000_000.0);
    (last, count)
}

fn day_range() -> Option<f64> {
    let body = curl("https://api.exchange.coinbase.com/products/BTC-USD/stats")?;
    let high = quoted(&body, "\"high\":\"")?.parse::<f64>().ok()?;
    let low = quoted(&body, "\"low\":\"")?.parse::<f64>().ok()?;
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
    i64::try_from(funded)
        .unwrap_or(0)
        .saturating_sub(i64::try_from(spent).unwrap_or(0))
}

fn leading_after(body: &str, marker: &str) -> u64 {
    let Some(at) = body.find(marker) else {
        return 0;
    };
    leading(body.get(at + marker.len()..).unwrap_or("")).unwrap_or(0)
}

fn wei(url: &str, address: &str) -> u128 {
    let Ok(body) =
        adapter_gather::rpc_read_body("eth_getBalance", &format!("[\"{address}\",\"latest\"]"))
    else {
        return 0;
    };
    let Some(raw) = curl_post(url, &body) else {
        return 0;
    };
    let Some(hex) = quoted(&raw, "\"result\":\"") else {
        return 0;
    };
    u128::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap_or(0)
}

fn lamports(address: &str) -> u64 {
    let Ok(body) = adapter_gather::rpc_read_body("getBalance", &format!("[\"{address}\"]")) else {
        return 0;
    };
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
    let end = text
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(text.len());
    text.get(..end)?.parse().ok()
}

fn curl(url: &str) -> Option<String> {
    let host = adapter_gather::host_key(url)?;
    let _permit = adapter_gather::admit(host).ok()?;
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "12", "-A", "skye/1", url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn curl_post(url: &str, body: &str) -> Option<String> {
    let host = adapter_gather::host_key(url)?;
    let _permit = adapter_gather::admit(host).ok()?;
    let out = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "12",
            "-A",
            "skye/1",
            "-H",
            "content-type: application/json",
            "--data",
            body,
            url,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::{
        Liquidity, against_flow, asymptotic_distances, book_imbalance, imbalance_step, intensity,
        redact_confidential, reference_step,
    };

    fn paper() -> Liquidity {
        Liquidity {
            arrival: 140.0,
            sensitivity: 1.5,
            aversion: 0.1,
        }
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
        assert_eq!(
            super::section_net(body, "chain_stats") + super::section_net(body, "mempool_stats"),
            19_178
        );
        let fit = super::fit_intensity(&[
            (1.0, 10.0 * (-2.0_f64).exp()),
            (2.0, 10.0 * (-4.0_f64).exp()),
            (3.0, 10.0 * (-6.0_f64).exp()),
        ])
        .unwrap();
        assert!(near(fit.sensitivity, 2.0));
        assert!(near(fit.arrival, 10.0));
        assert!(super::fit_intensity(&[(1.0, 1.0), (2.0, 2.0), (3.0, 4.0)]).is_none());
        let (maker, taker) = super::same_chain_bps(100.0, 101.0, 25, 40).unwrap();
        assert_eq!((maker, taker), (50, -180));
        assert_eq!(super::cross_chain_bps(100.0, 110.0, 80), Some(920));
        assert_eq!(super::submit_gate(false, true), "fees-not-covered");
        assert_eq!(super::submit_gate(true, false), "card-unsealed");
        assert_eq!(super::submit_gate(true, true), "submit");
        assert_eq!(
            super::submit_gate(false, false),
            "card-unsealed+fees-not-covered"
        );
        assert!(super::expected_fill_pnl(0.096, 6.67, 187.0).unwrap() < 0.0);
        assert!(super::expected_fill_pnl(0.096, 200.0, 10.0).unwrap() > 0.0);
        let milli = super::bps_milli(46_831.0, 0.10).unwrap();
        assert!((milli - 21).abs() <= 1);
        assert!(!super::covers_fees(milli, 80));
        assert!(super::covers_fees(80_001, 80));
        assert_eq!(super::hurdle_shortfall(milli), 1_000);
        assert_eq!(super::hurdle_shortfall(1_420), 999);
        let flat = [
            super::Exposure {
                delta: 1.0,
                count: 20,
                total: 20.0,
            },
            super::Exposure {
                delta: 2.0,
                count: 20,
                total: 20.0,
            },
            super::Exposure {
                delta: 5.0,
                count: 20,
                total: 20.0,
            },
        ];
        assert!(super::poisson_exponential(&flat).is_none());
        let decay = [
            super::Exposure {
                delta: 0.2,
                count: 148,
                total: 50.0,
            },
            super::Exposure {
                delta: 0.5,
                count: 94,
                total: 50.0,
            },
            super::Exposure {
                delta: 1.0,
                count: 45,
                total: 50.0,
            },
            super::Exposure {
                delta: 2.0,
                count: 10,
                total: 50.0,
            },
        ];
        let exponential = super::poisson_exponential(&decay).unwrap().0;
        assert!((exponential.sensitivity - 1.5).abs() < 0.35);
        assert!((exponential.arrival - 4.0).abs() < 1.0);
        let power_bins = [
            super::Exposure {
                delta: 0.2,
                count: 174,
                total: 50.0,
            },
            super::Exposure {
                delta: 0.5,
                count: 111,
                total: 50.0,
            },
            super::Exposure {
                delta: 1.0,
                count: 63,
                total: 50.0,
            },
            super::Exposure {
                delta: 2.0,
                count: 28,
                total: 50.0,
            },
        ];
        let power = super::poisson_power(&power_bins).unwrap().0;
        assert!((power.sensitivity - 2.0).abs() < 0.45);
        assert!((super::power_post(power.sensitivity, 0.0) - 1.0).abs() < 0.5);
        let measured = [
            super::Exposure {
                delta: 0.1,
                count: 10,
                total: 10.0,
            },
            super::Exposure {
                delta: 0.5,
                count: 20,
                total: 20.0,
            },
            super::Exposure {
                delta: 1.0,
                count: 10,
                total: 100.0,
            },
        ];
        assert_eq!(super::empirical_post(&measured), Some(0.5));
        let sample = r#"[{"p":"10000.0","q":"1","T":10000},{"p":"10001.0","q":"1","T":11000},{"p":"10002.0","q":"1","T":13000},{"p":"10003.0","q":"1","T":16000},{"p":"10004.0","q":"1","T":20000},{"p":"10010.0","q":"1","T":30000}]"#;
        let prints = super::trade_prints(sample);
        assert_eq!(prints.len(), 6);
        let near = super::hit_exposure(&prints, 1.0).unwrap();
        let far = super::hit_exposure(&prints, 5.0).unwrap();
        assert!(f64::from(near.0) / near.1 > f64::from(far.0) / far.1);
    }
}
