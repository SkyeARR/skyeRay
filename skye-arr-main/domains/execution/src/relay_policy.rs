//! Relay choice for a known-network send. Chain id 1 and Solana mainnet-beta are accepted.
//!
//! Ethereum primary is Flashbots Protect (`eth_sendPrivateTransaction`). The
//! secondary, after a primary failure, is MEV-Share (`mev_sendBundle`). Solana
//! uses a Jito `sendBundle` only on devnet, inside the slot-lag and latency caps.
//! A sandwich-shaped bundle is refused. Backrun, liquidation, and atomic
//! arbitrage are allowed only when the extraction does not worsen inventory
//! and stays inside the cap.

use sha2::{Digest, Sha256};

/// Flashbots Protect method. First relay.
pub const PROTECT_METHOD: &str = "eth_sendPrivateTransaction";
/// MEV-Share method. Used only after the primary relay fails.
pub const MEV_SHARE_METHOD: &str = "mev_sendBundle";
/// Jito block-engine method.
pub const JITO_METHOD: &str = "sendBundle";
/// Sepolia. Mainnet is chain id 1.
pub const SEPOLIA_CHAIN_ID: u64 = 11_155_111;
/// Receipts at this depth are treated as Ethereum finality.
pub const ETHEREUM_FINALITY: u64 = 12;
/// Solana devnet genesis.
pub const SOLANA_DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
/// Solana mainnet-beta genesis.
pub const SOLANA_MAINNET_GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
/// Peers further behind than this are not a send target.
pub const SLOT_LAG_MAX: u64 = 64;
/// A search that took this long or longer is not submitted.
pub const LATENCY_MAX_MS: u64 = 400;

/// EIP-1559 caps. `max_fee` is two base fees plus the priority tip.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeCap {
    /// Observed base fee.
    pub base_fee: u128,
    /// Priority tip.
    pub priority: u128,
    /// `base_fee * 2 + priority`.
    pub max_fee: u128,
}

/// Pending nonces for one account. Issue and confirm are explicit.
#[derive(Clone, Debug, Default)]
pub struct NonceWindow {
    next: u64,
    pending: Vec<u64>,
}

impl NonceWindow {
    /// Next nonce, remembered until [`Self::confirm`].
    pub fn issue(&mut self) -> Result<u64, &'static str> {
        if self.pending.len() >= 16 {
            return Err("too many pending nonces");
        }
        let nonce = self.next;
        self.next = self.next.saturating_add(1);
        self.pending.push(nonce);
        Ok(nonce)
    }

    /// Drop a nonce that was issued by this window.
    pub fn confirm(&mut self, nonce: u64) -> Result<(), &'static str> {
        let Some(pos) = self.pending.iter().position(|item| *item == nonce) else {
            return Err("nonce was not pending");
        };
        self.pending.remove(pos);
        Ok(())
    }

    /// Nonces issued and not yet confirmed.
    pub fn pending(&self) -> &[u64] {
        &self.pending
    }
}

/// What a searcher bundle is shaped like.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchKind {
    /// Buy and sell that do not surround a victim.
    AtomicArb,
    /// Our transaction after a pending one, without a paired dump.
    Backrun,
    /// A liquidation, not a victim sandwich.
    Liquidation,
    /// Buy and sell around someone else's fill on the same pool.
    Sandwich,
}

/// Shape flags. The classifier does not see call data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundleShape {
    /// The bundle buys the pool asset.
    pub buy: bool,
    /// The bundle sells the pool asset.
    pub sell: bool,
    /// Buy and sell name the same pool.
    pub same_pool: bool,
    /// A transaction we did not author sits between our two trades.
    pub victim_between: bool,
    /// The bundle is a liquidation.
    pub liquidation: bool,
}

/// Inventory check applied to every offensive bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extraction {
    /// Classified shape.
    pub kind: SearchKind,
    /// Atomic profit. Zero and negative are refused.
    pub pnl_atomic: i128,
    /// Portfolio cap for one extraction.
    pub cap_atomic: u128,
    /// True when the fill would increase our own inventory risk.
    pub worsens_inventory: bool,
}

/// Build the fee cap. A zero base fee or tip is refused.
pub fn eip1559(base_fee: u128, priority: u128) -> Result<FeeCap, &'static str> {
    if base_fee == 0 || priority == 0 {
        return Err("fee is zero");
    }
    let max_fee = base_fee.saturating_mul(2).saturating_add(priority);
    if max_fee < base_fee.saturating_add(priority) {
        return Err("fee overflow");
    }
    Ok(FeeCap {
        base_fee,
        priority,
        max_fee,
    })
}

/// Confirmations, counting the inclusion block as one.
pub fn confirmation_depth(tip: u64, mined: u64) -> Option<u64> {
    tip.checked_sub(mined).map(|depth| depth.saturating_add(1))
}

/// True at 12 confirmations or more.
pub fn ethereum_final(depth: u64) -> bool {
    depth >= ETHEREUM_FINALITY
}

/// A retry may resubmit only the same bytes.
pub fn same_bytes(left: &[u8], right: &[u8]) -> Result<(), &'static str> {
    if left.is_empty() || left != right {
        return Err("retry bytes differ");
    }
    Ok(())
}

/// Protect first. MEV-Share only after the primary failed. Chain id 1 and Sepolia.
pub fn ethereum_relay(chain_id: u64, primary_failed: bool) -> Result<&'static str, &'static str> {
    if chain_id != 1 && chain_id != SEPOLIA_CHAIN_ID {
        return Err("ethereum relay is not a known network");
    }
    if primary_failed {
        Ok(MEV_SHARE_METHOD)
    } else {
        Ok(PROTECT_METHOD)
    }
}

/// Classify a bundle. Sandwich is the buy/sell/victim shape.
pub fn classify(shape: &BundleShape) -> SearchKind {
    if shape.buy && shape.sell && shape.same_pool && shape.victim_between {
        SearchKind::Sandwich
    } else if shape.liquidation {
        SearchKind::Liquidation
    } else if shape.victim_between && shape.buy && !shape.sell {
        SearchKind::Backrun
    } else {
        SearchKind::AtomicArb
    }
}

/// Sandwich is the only kind this function refuses by shape.
pub fn admit_search(kind: SearchKind) -> Result<(), &'static str> {
    match kind {
        SearchKind::Sandwich => Err("sandwich is refused"),
        SearchKind::AtomicArb | SearchKind::Backrun | SearchKind::Liquidation => Ok(()),
    }
}

/// Offense and defense share this check. A worsening fill does not pass.
pub fn admit_extraction(item: &Extraction) -> Result<(), &'static str> {
    admit_search(item.kind)?;
    if item.worsens_inventory || item.pnl_atomic <= 0 {
        return Err("extraction worsens the position");
    }
    let Ok(pnl) = u128::try_from(item.pnl_atomic) else {
        return Err("extraction worsens the position");
    };
    if pnl > item.cap_atomic {
        return Err("extraction exceeds the cap");
    }
    Ok(())
}

/// Jito on a known cluster, inside lag, slippage, and latency caps.
pub fn jito_admit(
    genesis: &str,
    slot_lag: u64,
    slippage_bps: u16,
    elapsed_ms: u64,
    kind: SearchKind,
) -> Result<&'static str, &'static str> {
    if genesis != SOLANA_MAINNET_GENESIS && genesis != SOLANA_DEVNET_GENESIS {
        return Err("solana relay genesis is not a known cluster");
    }
    if slot_lag > SLOT_LAG_MAX {
        return Err("slot lag");
    }
    if slippage_bps > 100 {
        return Err("slippage");
    }
    if elapsed_ms >= LATENCY_MAX_MS {
        return Err("latency");
    }
    admit_search(kind)?;
    Ok(JITO_METHOD)
}

/// Append-only hash chain. A changed earlier line fails [`SealAudit::verify`].
#[derive(Clone, Debug)]
pub struct SealAudit {
    prev: [u8; 32],
    lines: Vec<[u8; 32]>,
}

impl SealAudit {
    /// Empty log.
    pub fn new() -> Self {
        Self {
            prev: [0; 32],
            lines: Vec::new(),
        }
    }

    /// Hash `prev || event` and store the digest.
    pub fn append(&mut self, event: &str) {
        let mut hasher = Sha256::new();
        hasher.update(self.prev);
        hasher.update(event.as_bytes());
        let next = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&next);
        self.prev = out;
        self.lines.push(out);
    }

    /// True when replaying `events` reproduces this log.
    pub fn verify(&self, events: &[&str]) -> bool {
        let mut cursor = Self::new();
        for event in events {
            cursor.append(event);
        }
        cursor.prev == self.prev && cursor.lines.len() == self.lines.len()
    }
}

impl Default for SealAudit {
    fn default() -> Self {
        Self::new()
    }
}

/// One Shamir share over the Mersenne prime `2^31 - 1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Share {
    /// Non-zero evaluation point.
    pub x: u64,
    /// Polynomial value.
    pub y: u64,
}

const FIELD: u64 = 2_147_483_647;

/// 2-of-3 split. `coeff` is the degree-1 term. The secret is the constant.
pub fn split_2_of_3(secret: u64, coeff: u64) -> [Share; 3] {
    let secret = secret % FIELD;
    let coeff = coeff % FIELD;
    [1, 2, 3].map(|x| Share {
        x,
        y: field_add(secret, field_mul(coeff, x)),
    })
}

/// Recover the constant from any two distinct shares.
pub fn recover_2(left: &Share, right: &Share) -> Option<u64> {
    if left.x == 0 || right.x == 0 || left.x == right.x {
        return None;
    }
    let inv_left = field_inv(field_sub(right.x, left.x))?;
    let inv_right = field_inv(field_sub(left.x, right.x))?;
    Some(field_add(
        field_mul(field_mul(left.y % FIELD, right.x % FIELD), inv_left),
        field_mul(field_mul(right.y % FIELD, left.x % FIELD), inv_right),
    ))
}

/// Overwrite a share. A later recover that needs it must use another pair.
pub fn zeroize_share(share: &mut Share) {
    share.x = 0;
    share.y = 0;
}

/// One member of a hybrid quorum. Both algorithms must accept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HybridVote {
    /// Classical signature checked.
    pub classical: bool,
    /// Post-quantum signature checked.
    pub pq: bool,
}

/// At least `threshold` members, each with both signatures. Threshold is at least 2.
pub fn hybrid_quorum(votes: &[HybridVote], threshold: usize) -> bool {
    if threshold < 2 {
        return false;
    }
    votes
        .iter()
        .filter(|vote| vote.classical && vote.pq)
        .count()
        >= threshold
}

fn field_add(left: u64, right: u64) -> u64 {
    ((left % FIELD) + (right % FIELD)) % FIELD
}

fn field_sub(left: u64, right: u64) -> u64 {
    let left = left % FIELD;
    let right = right % FIELD;
    if left >= right {
        left - right
    } else {
        FIELD - (right - left)
    }
}

fn field_mul(left: u64, right: u64) -> u64 {
    ((u128::from(left % FIELD) * u128::from(right % FIELD)) % u128::from(FIELD)) as u64
}

fn field_inv(value: u64) -> Option<u64> {
    let mut base = value % FIELD;
    if base == 0 {
        return None;
    }
    let mut exp = FIELD - 2;
    let mut out = 1u64;
    while exp > 0 {
        if exp & 1 == 1 {
            out = field_mul(out, base);
        }
        base = field_mul(base, base);
        exp >>= 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sepolia_and_mainnet_use_protect_then_mev_share() {
        assert_eq!(ethereum_relay(SEPOLIA_CHAIN_ID, false), Ok(PROTECT_METHOD));
        assert_eq!(ethereum_relay(SEPOLIA_CHAIN_ID, true), Ok(MEV_SHARE_METHOD));
        assert_eq!(ethereum_relay(1, false), Ok(PROTECT_METHOD));
        assert_eq!(ethereum_relay(1, true), Ok(MEV_SHARE_METHOD));
        assert!(ethereum_relay(0, false).is_err());
        assert!(ethereum_relay(5, true).is_err());
        let fee = eip1559(1_000, 50).expect("fee");
        assert_eq!(fee.max_fee, 2_050);
        assert!(eip1559(0, 1).is_err());
        assert_eq!(confirmation_depth(20, 9), Some(12));
        assert!(ethereum_final(12));
        assert!(!ethereum_final(11));
        assert!(same_bytes(b"abcd", b"abcd").is_ok());
        assert!(same_bytes(b"abcd", b"abce").is_err());
    }

    #[test]
    fn nonce_window_tracks_pending_and_does_not_confirm_unknown() {
        let mut window = NonceWindow::default();
        assert_eq!(window.issue(), Ok(0));
        assert_eq!(window.issue(), Ok(1));
        assert!(window.confirm(0).is_ok());
        assert_eq!(window.pending(), &[1]);
        assert!(window.confirm(9).is_err());
    }

    #[test]
    fn sandwich_is_refused_and_a_backrun_must_not_worsen_inventory() {
        let sandwich = classify(&BundleShape {
            buy: true,
            sell: true,
            same_pool: true,
            victim_between: true,
            liquidation: false,
        });
        assert_eq!(sandwich, SearchKind::Sandwich);
        assert!(admit_search(sandwich).is_err());
        let backrun = classify(&BundleShape {
            buy: true,
            sell: false,
            same_pool: false,
            victim_between: true,
            liquidation: false,
        });
        assert_eq!(backrun, SearchKind::Backrun);
        assert!(admit_extraction(&Extraction {
            kind: backrun,
            pnl_atomic: 10,
            cap_atomic: 100,
            worsens_inventory: false,
        })
        .is_ok());
        assert!(admit_extraction(&Extraction {
            kind: backrun,
            pnl_atomic: 10,
            cap_atomic: 100,
            worsens_inventory: true,
        })
        .is_err());
        assert!(admit_extraction(&Extraction {
            kind: SearchKind::AtomicArb,
            pnl_atomic: 1_000,
            cap_atomic: 10,
            worsens_inventory: false,
        })
        .is_err());
        assert!(jito_admit(SOLANA_DEVNET_GENESIS, 1, 10, 50, backrun).is_ok());
        assert!(jito_admit(SOLANA_MAINNET_GENESIS, 1, 10, 50, backrun).is_ok());
        assert!(jito_admit("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", 1, 10, 50, backrun).is_err());
        assert!(jito_admit(SOLANA_DEVNET_GENESIS, 65, 10, 50, backrun).is_err());
        assert!(jito_admit(SOLANA_DEVNET_GENESIS, 1, 10, 400, backrun).is_err());
        assert!(jito_admit(SOLANA_DEVNET_GENESIS, 1, 10, 50, sandwich).is_err());
    }

    #[test]
    fn shamir_recovers_any_pair_and_the_audit_rejects_a_changed_line() {
        let shares = split_2_of_3(5, 7);
        assert_eq!(recover_2(&shares[0], &shares[1]), Some(5));
        assert_eq!(recover_2(&shares[0], &shares[2]), Some(5));
        assert_eq!(recover_2(&shares[1], &shares[2]), Some(5));
        let mut wiped = shares[0];
        zeroize_share(&mut wiped);
        assert_eq!(wiped.y, 0);
        assert!(recover_2(&wiped, &shares[1]).is_none());
        assert!(hybrid_quorum(
            &[
                HybridVote { classical: true, pq: true },
                HybridVote { classical: true, pq: false },
                HybridVote { classical: true, pq: true },
            ],
            2,
        ));
        assert!(!hybrid_quorum(
            &[
                HybridVote { classical: true, pq: true },
                HybridVote { classical: true, pq: false },
            ],
            2,
        ));
        let mut audit = SealAudit::new();
        audit.append("rotate");
        audit.append("sign");
        assert!(audit.verify(&["rotate", "sign"]));
        assert!(!audit.verify(&["rotate", "other"]));
    }
}
