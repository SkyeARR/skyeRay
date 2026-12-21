//! Read-only Bitcoin tip adapter.
//!
//! Two administratively disjoint providers, mempool.space and blockstream.info,
//! are read with [`crate::HttpsEndpoint`] (the existing rustls HTTP/1.1 codec).
//! Equal heights must share a hash. A skew of one block is accepted only when
//! that same hash is the common-height hash. A larger skew is a disagreement.
//! There is no majority. A failure artifact names both providers. The deadline
//! split is passed to the read. The write path is [`submit_refused`].

use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::tls::HttpsEndpoint;
use crate::RpcClientError;

/// mempool.space origin. Path is separate because [`HttpsEndpoint::connect`] rejects paths.
pub const MEMPOOL_ORIGIN: &str = "https://mempool.space:443";
/// blockstream.info origin.
pub const BLOCKSTREAM_ORIGIN: &str = "https://blockstream.info:443";
/// Plain-decimal block height both providers publish.
pub const TIP_PATH: &str = "/api/blocks/tip/height";
/// Block hash at the tip. A skew of one is accepted only when this hash matches.
pub const TIP_HASH_PATH: &str = "/api/blocks/tip/hash";

/// Inclusive height window. A tip outside it is not a disagreement between providers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeightBound {
    /// Lowest acceptable height.
    pub min: u64,
    /// Highest acceptable height.
    pub max: u64,
}

/// Connect time and read time. Neither share may be zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeadlineSplit {
    /// Milliseconds for DNS, dial, and the handshake.
    pub connect_ms: u64,
    /// Milliseconds for the HTTP read.
    pub read_ms: u64,
}

/// One provider's tip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipRead {
    /// Provider label recorded on the audit artifact.
    pub provider: String,
    /// Block height.
    pub height: u64,
    /// Lower-case hex block hash at that height.
    pub block_hash: String,
    /// SHA-256 of the height body and the hash body, in that order, concatenated with a comma.
    pub body_sha256: String,
}

/// Accepted tip. Both provider names are kept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipAudit {
    /// Height both providers returned.
    pub height: u64,
    /// Hash both providers returned.
    pub block_hash: String,
    /// Who answered, in call order.
    pub providers: Vec<String>,
    /// Body hashes, in call order.
    pub body_sha256: Vec<String>,
    /// Deadline split used for the read.
    pub deadline: DeadlineSplit,
}

/// Why a tip read was not accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VenueError {
    /// Local rejection, including the write default.
    Refused(&'static str),
    /// Heights or hashes differed. The artifact names both providers.
    Disagreement {
        /// `tip-failure-{left}-{right}`.
        artifact: String,
    },
    /// The agreed height was outside [`HeightBound`].
    OutOfBound {
        /// `tip-failure-{left}-{right}`.
        artifact: String,
    },
    /// Transport or parse failure. The string is not a payload.
    Unavailable(&'static str),
}

/// Split a total budget. Connect is one third, read is the rest. Neither is zero.
pub fn split_deadline(total_ms: u64) -> Result<DeadlineSplit, VenueError> {
    if total_ms < 2 {
        return Err(VenueError::Refused("deadline is too small to split"));
    }
    let connect_ms = total_ms / 3;
    let read_ms = total_ms - connect_ms;
    if connect_ms == 0 || read_ms == 0 {
        return Err(VenueError::Refused("deadline split left a zero share"));
    }
    Ok(DeadlineSplit { connect_ms, read_ms })
}

/// Parse a tip body. Digits only, no JSON, no unit suffix.
pub fn parse_tip_height(body: &[u8]) -> Result<u64, VenueError> {
    let text = std::str::from_utf8(body).map_err(|_| VenueError::Unavailable("tip body was not utf-8"))?;
    let text = text.trim();
    if text.is_empty() || text.len() > 16 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VenueError::Unavailable("tip body was not a block height"));
    }
    text.parse().map_err(|_| VenueError::Unavailable("tip body was not a block height"))
}

/// Parse a tip hash body. 64 hex characters.
pub fn parse_tip_hash(body: &[u8]) -> Result<String, VenueError> {
    let text = std::str::from_utf8(body).map_err(|_| VenueError::Unavailable("tip hash was not utf-8"))?;
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(VenueError::Unavailable("tip hash was not 64 hex characters"));
    }
    Ok(text.to_ascii_lowercase())
}

/// Build one [`TipRead`] from the two response bodies.
pub fn assemble_tip(provider: &str, height_body: &[u8], hash_body: &[u8]) -> Result<TipRead, VenueError> {
    if provider.is_empty() {
        return Err(VenueError::Refused("tip provider name is empty"));
    }
    Ok(TipRead {
        provider: provider.to_owned(),
        height: parse_tip_height(height_body)?,
        block_hash: parse_tip_hash(hash_body)?,
        body_sha256: format!("{},{}", hex_sha256(height_body), hex_sha256(hash_body)),
    })
}

/// Accept only when the providers differ, the heights match, and the hashes match.
pub fn agree_heights(left: TipRead, right: TipRead) -> Result<TipAudit, VenueError> {
    let deadline = split_deadline(1_500)?;
    agree_tips(left, right, HeightBound { min: 1, max: u64::MAX }, deadline)
}

/// Common-height hash check. `|Δ| == 1` is accepted only when the hashes match.
/// A larger skew is a disagreement. The height bound and the deadline still apply.
pub fn agree_tips(
    left: TipRead,
    right: TipRead,
    bound: HeightBound,
    deadline: DeadlineSplit,
) -> Result<TipAudit, VenueError> {
    let artifact = failure_artifact(&left.provider, &right.provider);
    if left.provider.is_empty() || right.provider.is_empty() || left.provider == right.provider {
        return Err(VenueError::Refused(
            "bitcoin tip readers must be administratively disjoint",
        ));
    }
    if deadline.connect_ms == 0 || deadline.read_ms == 0 {
        return Err(VenueError::Refused("deadline split left a zero share"));
    }
    let delta = left.height.abs_diff(right.height);
    let same_hash = left.block_hash == right.block_hash;
    if delta > 1 || !same_hash {
        return Err(VenueError::Disagreement { artifact });
    }
    let height = left.height.min(right.height);
    if height < bound.min || height > bound.max {
        return Err(VenueError::OutOfBound { artifact });
    }
    Ok(TipAudit {
        height,
        block_hash: left.block_hash,
        providers: vec![left.provider, right.provider],
        body_sha256: vec![left.body_sha256, right.body_sha256],
        deadline,
    })
}

/// `tip-failure-{left}-{right}`. Both names are required.
pub fn failure_artifact(left: &str, right: &str) -> String {
    format!("tip-failure-{left}-{right}")
}

/// Two providers must return the same integer. Disagreement is failure.
pub fn agree_u64(left: u64, right: u64, left_name: &str, right_name: &str) -> Result<u64, VenueError> {
    if left != right {
        return Err(VenueError::Disagreement {
            artifact: failure_artifact(left_name, right_name),
        });
    }
    Ok(left)
}

/// Write path. Always refuses. Live send is not implemented here.
pub fn submit_refused() -> Result<(), VenueError> {
    Err(VenueError::Refused(
        "bitcoin tip adapter does not submit; SKYE_LIVE_CONFIRM is unchanged",
    ))
}

/// Read both origins and require agreement. The deadline is passed to each read.
pub fn read_bitcoin_tip(bound: HeightBound) -> Result<TipAudit, VenueError> {
    let deadline = split_deadline(15_000)?;
    let left = read_one("mempool.space", MEMPOOL_ORIGIN, deadline)?;
    let right = read_one("blockstream.info", BLOCKSTREAM_ORIGIN, deadline)?;
    agree_tips(left, right, bound, deadline)
}

fn tip_timeout(deadline: DeadlineSplit) -> Result<Duration, VenueError> {
    if deadline.connect_ms == 0 || deadline.read_ms == 0 {
        return Err(VenueError::Refused("deadline split left a zero share"));
    }
    let timeout = Duration::from_millis(deadline.connect_ms.saturating_add(deadline.read_ms));
    if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(30) {
        return Err(VenueError::Refused("deadline outside 1..=30 seconds"));
    }
    Ok(timeout)
}

fn read_one(provider: &str, origin: &str, deadline: DeadlineSplit) -> Result<TipRead, VenueError> {
    let timeout = tip_timeout(deadline)?;
    let endpoint = HttpsEndpoint::connect(origin)
        .map_err(|err| map_rpc(provider, err))?
        .with_deadline(timeout)
        .map_err(|err| map_rpc(provider, err))?;
    let height_body = endpoint.get(TIP_PATH).map_err(|err| map_rpc(provider, err))?;
    let hash_body = endpoint.get(TIP_HASH_PATH).map_err(|err| map_rpc(provider, err))?;
    assemble_tip(provider, &height_body, &hash_body)
}

fn map_rpc(provider: &str, err: RpcClientError) -> VenueError {
    match err {
        RpcClientError::Refused(_) => VenueError::Refused("https endpoint refused the tip read"),
        RpcClientError::Timeout(_) | RpcClientError::Unavailable(_) => provider_unavailable(provider),
    }
}

fn provider_unavailable(provider: &str) -> VenueError {
    match provider {
        "mempool.space" => VenueError::Unavailable("mempool.space unavailable"),
        "blockstream.info" => VenueError::Unavailable("blockstream.info unavailable"),
        _ => VenueError::Unavailable("tip provider unavailable"),
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
mod tests {
    use super::*;

    fn tip(provider: &str, height: u64, hash: &str) -> TipRead {
        TipRead {
            provider: provider.into(),
            height,
            block_hash: hash.into(),
            body_sha256: "aa".into(),
        }
    }

    #[test]
    fn disagreement_names_both_providers_and_is_not_a_majority() {
        let err = agree_tips(
            tip("mempool.space", 100, &"ab".repeat(32)),
            tip("blockstream.info", 101, &"cd".repeat(32)),
            HeightBound { min: 1, max: 200 },
            DeadlineSplit { connect_ms: 1_000, read_ms: 2_000 },
        );
        match err {
            Err(VenueError::Disagreement { artifact }) => {
                assert!(artifact.contains("mempool.space"), "{artifact}");
                assert!(artifact.contains("blockstream.info"), "{artifact}");
            }
            other => panic!("expected disagreement, got {other:?}"),
        }
    }

    #[test]
    fn skew_of_one_requires_the_common_height_hash() {
        let bound = HeightBound { min: 1, max: 200 };
        let deadline = DeadlineSplit { connect_ms: 1_000, read_ms: 2_000 };
        let hash = "ab".repeat(32);
        let agreed = agree_tips(
            tip("mempool.space", 100, &hash),
            tip("blockstream.info", 101, &hash),
            bound,
            deadline,
        )
        .expect("skew of one with the same hash");
        assert_eq!(agreed.height, 100);
        assert_eq!(agreed.block_hash, hash);
        let skewed = agree_tips(
            tip("mempool.space", 100, &hash),
            tip("blockstream.info", 101, &"cd".repeat(32)),
            bound,
            deadline,
        );
        assert!(matches!(skewed, Err(VenueError::Disagreement { .. })));
        let wider = agree_tips(
            tip("mempool.space", 100, &hash),
            tip("blockstream.info", 102, &hash),
            bound,
            deadline,
        );
        assert!(matches!(wider, Err(VenueError::Disagreement { .. })));
    }

    #[test]
    fn matching_reads_agree_and_a_split_read_fails() {
        assert_eq!(agree_u64(10, 10, "a", "b").expect("agree"), 10);
        assert!(matches!(
            agree_u64(10, 11, "a", "b"),
            Err(VenueError::Disagreement { .. })
        ));
    }

    #[test]
    #[ignore = "read-only venue dial; set SKYE_E2E_READ=yes to run"]
    fn live_bitcoin_tip_read_when_operator_asks() {
        if std::env::var("SKYE_E2E_READ").ok().as_deref() != Some("yes") {
            return;
        }
        let bound = HeightBound {
            min: 1,
            max: 10_000_000,
        };
        read_bitcoin_tip(bound).expect("tip");
    }

    #[test]
    fn unavailable_names_the_provider_and_the_deadline_is_bounded() {
        assert!(matches!(
            provider_unavailable("mempool.space"),
            VenueError::Unavailable(text) if text.contains("mempool.space")
        ));
        assert!(matches!(
            map_rpc("blockstream.info", RpcClientError::Unavailable("down".into())),
            VenueError::Unavailable(text) if text.contains("blockstream.info")
        ));
        let budget = split_deadline(15_000).expect("split");
        assert_eq!(tip_timeout(budget).expect("timeout"), Duration::from_secs(15));
        assert!(tip_timeout(DeadlineSplit { connect_ms: 100, read_ms: 100 }).is_err());
    }

    #[test]
    fn matching_heights_with_different_hashes_disagree() {
        let err = agree_tips(
            tip("mempool.space", 100, &"ab".repeat(32)),
            tip("blockstream.info", 100, &"cd".repeat(32)),
            HeightBound { min: 1, max: 200 },
            DeadlineSplit { connect_ms: 5, read_ms: 10 },
        );
        assert!(matches!(err, Err(VenueError::Disagreement { .. })));
    }

    #[test]
    fn height_bound_and_deadline_split_are_enforced() {
        let err = agree_tips(
            tip("mempool.space", 100, &"ab".repeat(32)),
            tip("blockstream.info", 100, &"ab".repeat(32)),
            HeightBound { min: 1, max: 50 },
            DeadlineSplit { connect_ms: 5, read_ms: 10 },
        );
        match err {
            Err(VenueError::OutOfBound { artifact }) => {
                assert_eq!(artifact, "tip-failure-mempool.space-blockstream.info");
            }
            other => panic!("expected bound failure, got {other:?}"),
        }
        let split = split_deadline(1500).expect("split");
        assert!(split.connect_ms > 0 && split.read_ms > 0);
        assert_ne!(split.connect_ms, 1500);
        assert!(split_deadline(1).is_err());
        assert!(agree_tips(
            tip("mempool.space", 100, &"ab".repeat(32)),
            tip("blockstream.info", 100, &"ab".repeat(32)),
            HeightBound { min: 1, max: 200 },
            DeadlineSplit { connect_ms: 0, read_ms: 10 },
        ).is_err());
    }

    #[test]
    fn agreement_records_both_providers() {
        let audit = match agree_heights(
            tip("mempool.space", 100, &"ab".repeat(32)),
            tip("blockstream.info", 100, &"ab".repeat(32)),
        ) {
            Ok(audit) => audit,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(audit.height, 100);
        assert_eq!(audit.providers, ["mempool.space", "blockstream.info"]);
        assert_eq!(audit.body_sha256.len(), 2);
    }

    #[test]
    fn tip_body_is_digits_and_the_write_path_refuses() {
        assert_eq!(parse_tip_height(b"810000\n"), Ok(810000));
        assert!(parse_tip_height(b"810000a").is_err());
        assert_eq!(parse_tip_hash(&b"ab".repeat(32)), Ok("ab".repeat(32)));
        assert!(submit_refused().is_err());
    }
}
