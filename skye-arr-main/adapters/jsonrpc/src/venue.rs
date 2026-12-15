//! Read-only Bitcoin tip adapter.
//!
//! Two administratively disjoint providers, mempool.space and blockstream.info,
//! are read with [`crate::HttpsEndpoint`] (the existing rustls HTTP/1.1 codec).
//! Disagreement is an error. There is no majority. The write path is
//! [`submit_refused`].

use crate::tls::HttpsEndpoint;
use crate::RpcClientError;

/// mempool.space origin. Path is separate because [`HttpsEndpoint::connect`] rejects paths.
pub const MEMPOOL_ORIGIN: &str = "https://mempool.space:443";
/// blockstream.info origin.
pub const BLOCKSTREAM_ORIGIN: &str = "https://blockstream.info:443";
/// Plain-decimal block height both providers publish.
pub const TIP_PATH: &str = "/api/blocks/tip/height";

/// One provider's tip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipRead {
    /// Provider label recorded on the audit artifact.
    pub provider: String,
    /// Block height.
    pub height: u64,
}

/// Accepted tip. Both provider names are kept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipAudit {
    /// Height both providers returned.
    pub height: u64,
    /// Who answered, in call order.
    pub providers: Vec<String>,
}

/// Why a tip read was not accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VenueError {
    /// Local rejection, including the write default.
    Refused(&'static str),
    /// The two heights differed. Neither value is returned.
    Disagreement,
    /// Transport or parse failure. The string is not a payload.
    Unavailable(&'static str),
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

/// Accept only when the providers differ and the heights match.
///
/// Removing the height comparison would return a height when the providers
/// disagree. The unit test forbids that.
pub fn agree_heights(left: TipRead, right: TipRead) -> Result<TipAudit, VenueError> {
    if left.provider.is_empty() || right.provider.is_empty() || left.provider == right.provider {
        return Err(VenueError::Refused(
            "bitcoin tip readers must be administratively disjoint",
        ));
    }
    if left.height != right.height {
        return Err(VenueError::Disagreement);
    }
    Ok(TipAudit {
        height: left.height,
        providers: vec![left.provider, right.provider],
    })
}

/// Write path. Always refuses. Live send is not implemented here.
pub fn submit_refused() -> Result<(), VenueError> {
    Err(VenueError::Refused(
        "bitcoin tip adapter does not submit; SKYE_LIVE_CONFIRM is unchanged",
    ))
}

/// Read both origins and require agreement. This performs network I/O.
pub fn read_bitcoin_tip() -> Result<TipAudit, VenueError> {
    let left = read_one("mempool.space", MEMPOOL_ORIGIN)?;
    let right = read_one("blockstream.info", BLOCKSTREAM_ORIGIN)?;
    agree_heights(left, right)
}

fn read_one(provider: &str, origin: &str) -> Result<TipRead, VenueError> {
    let endpoint = HttpsEndpoint::connect(origin).map_err(map_rpc)?;
    let body = endpoint.get(TIP_PATH).map_err(map_rpc)?;
    let height = parse_tip_height(&body)?;
    Ok(TipRead {
        provider: provider.to_owned(),
        height,
    })
}

fn map_rpc(err: RpcClientError) -> VenueError {
    match err {
        RpcClientError::Refused(_) => VenueError::Refused("https endpoint refused the tip read"),
        RpcClientError::Timeout(_) => VenueError::Unavailable("tip read timed out"),
        RpcClientError::Unavailable(_) => VenueError::Unavailable("tip read failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disagreement_is_an_error_and_not_a_majority() {
        let left = TipRead {
            provider: "mempool.space".into(),
            height: 100,
        };
        let right = TipRead {
            provider: "blockstream.info".into(),
            height: 101,
        };
        assert_eq!(agree_heights(left, right), Err(VenueError::Disagreement));
    }

    #[test]
    fn agreement_records_both_providers() {
        let audit = match agree_heights(
            TipRead {
                provider: "mempool.space".into(),
                height: 100,
            },
            TipRead {
                provider: "blockstream.info".into(),
                height: 100,
            },
        ) {
            Ok(audit) => audit,
            Err(err) => panic!("{err:?}"),
        };
        assert_eq!(audit.height, 100);
        assert_eq!(audit.providers, ["mempool.space", "blockstream.info"]);
    }

    #[test]
    fn tip_body_is_digits_and_the_write_path_refuses() {
        assert_eq!(parse_tip_height(b"810000\n"), Ok(810000));
        assert!(parse_tip_height(b"810000a").is_err());
        assert!(submit_refused().is_err());
    }
}
