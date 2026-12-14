//! Per-chain read checks. These are not one shared "indexer majority".
//!
//! Ethereum and Bitcoin refuse to return a value when answers disagree.
//! Solana admission is health and slot lag, not a quorum and not authentication.
//! Ordinals majority is semantic indexer agreement, not Bitcoin consensus.

use std::collections::BTreeMap;

/// One provider's answer. `admin_domain` is an operator label, not a proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderReply {
    /// Stable provider name. Not a key.
    pub provider: String,
    /// Operator-declared administrative domain. Bitcoin requires these to differ.
    pub admin_domain: String,
    /// The comparable read result.
    pub value: String,
}

/// What a caller may write down. Values are fingerprints, not raw payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Audit {
    /// `ethereum`, `bitcoin`, `solana`, or `ordinals`.
    pub chain: &'static str,
    /// Which check produced the note.
    pub kind: &'static str,
    /// Short fingerprint of the accepted value, or `none`.
    pub value_fingerprint: String,
    /// Providers whose answer was the accepted one.
    pub agreed: Vec<String>,
    /// Providers whose answer differed.
    pub dissented: Vec<String>,
    /// Providers that did not answer.
    pub failed: Vec<String>,
    /// Administrative domains that were treated as independent.
    pub independence: Vec<String>,
    /// Fixed explanation. Not free-form model text.
    pub note: &'static str,
}

/// Why a read was not accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsensusError {
    /// The call was rejected before a result could be chosen.
    Refused(&'static str),
    /// Answers differed. The audit lists who said what, by fingerprint.
    Disagreement(Box<Audit>),
    /// Not enough answers to apply the chain's rule.
    Insufficient(Box<Audit>),
}

/// Solana peer observation. Admission is not a signature check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SolanaPeerView {
    /// Peer name.
    pub name: String,
    /// Genesis hash the peer reported.
    pub genesis: String,
    /// `getHealth` was `ok`.
    pub healthy: bool,
    /// Peer slot.
    pub slot: u64,
}

/// Peers a Solana read or write may use.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SolanaAdmission {
    /// Names that matched genesis, health, and the lag bound.
    pub admitted: Vec<String>,
    /// Names that were left out, and why is only in [`Audit::note`].
    pub rejected: Vec<String>,
    /// Audit of the admission. Not a quorum proof.
    pub audit: Audit,
}

/// Default Solana slot-lag bound. A peer further behind than this is not used.
pub const SOLANA_MAX_SLOT_LAG: u64 = 64;

/// Ethereum sensitive reads. At least three attempts and two identical answers.
/// A differing answer is an error. This does not return a silent majority.
pub fn ethereum_read(
    attempts: usize,
    replies: &[ProviderReply],
    failed: &[String],
) -> Result<(String, Audit), ConsensusError> {
    let audit = |fingerprint: String, agreed: Vec<String>, dissented: Vec<String>, note| Audit {
        chain: "ethereum",
        kind: "read-quorum",
        value_fingerprint: fingerprint,
        agreed,
        dissented,
        failed: failed.to_vec(),
        independence: domains(replies),
        note,
    };
    if attempts < 3 {
        return Err(ConsensusError::Insufficient(Box::new(audit(
            "none".into(),
            names(replies),
            Vec::new(),
            "ethereum reads query at least 3 providers",
        ))));
    }
    if replies.len() < 2 {
        return Err(ConsensusError::Insufficient(Box::new(audit(
            "none".into(),
            names(replies),
            Vec::new(),
            "ethereum reads need at least 2 answers",
        ))));
    }
    let first = &replies[0].value;
    let mut dissented = Vec::new();
    let mut agreed = Vec::new();
    for reply in replies {
        if &reply.value == first {
            agreed.push(reply.provider.clone());
        } else {
            dissented.push(reply.provider.clone());
        }
    }
    if !dissented.is_empty() {
        return Err(ConsensusError::Disagreement(Box::new(audit(
            "disagreement".into(),
            agreed,
            dissented,
            "ethereum providers disagreed; refusing to serve a majority",
        ))));
    }
    Ok((
        first.clone(),
        audit(
            fingerprint(first),
            agreed,
            Vec::new(),
            "ethereum providers returned the same value",
        ),
    ))
}

/// Bitcoin reads across administratively disjoint providers.
/// One provider plus local proof-of-work is not this check.
pub fn bitcoin_read(replies: &[ProviderReply]) -> Result<(String, Audit), ConsensusError> {
    let base = |fingerprint: String, agreed: Vec<String>, dissented: Vec<String>, note| Audit {
        chain: "bitcoin",
        kind: "read-quorum",
        value_fingerprint: fingerprint,
        agreed,
        dissented,
        failed: Vec::new(),
        independence: domains(replies),
        note,
    };
    if replies.len() < 2 {
        return Err(ConsensusError::Insufficient(Box::new(base(
            "none".into(),
            names(replies),
            Vec::new(),
            "bitcoin reads need at least 2 administratively disjoint providers",
        ))));
    }
    let mut seen = BTreeMap::<String, String>::new();
    for reply in replies {
        let domain = reply.admin_domain.trim();
        if domain.is_empty() {
            return Err(ConsensusError::Refused(
                "bitcoin provider is missing an administrative domain",
            ));
        }
        if seen.insert(domain.to_owned(), reply.provider.clone()).is_some() {
            return Err(ConsensusError::Refused(
                "bitcoin providers share an administrative domain",
            ));
        }
    }
    let first = &replies[0].value;
    let mut dissented = Vec::new();
    let mut agreed = Vec::new();
    for reply in replies {
        if &reply.value == first {
            agreed.push(reply.provider.clone());
        } else {
            dissented.push(reply.provider.clone());
        }
    }
    if !dissented.is_empty() {
        return Err(ConsensusError::Disagreement(Box::new(base(
            "disagreement".into(),
            agreed,
            dissented,
            "bitcoin providers disagreed; local proof-of-work is not a substitute",
        ))));
    }
    Ok((
        first.clone(),
        base(
            fingerprint(first),
            agreed,
            Vec::new(),
            "bitcoin providers are disjoint by operator declaration and agreed",
        ),
    ))
}

/// Admit Solana peers by genesis, health, and slot lag.
/// This is not cryptographic authentication and not a quorum.
pub fn admit_solana_peers(
    reference_genesis: &str,
    reference_slot: u64,
    peers: &[SolanaPeerView],
) -> SolanaAdmission {
    let mut admitted = Vec::new();
    let mut rejected = Vec::new();
    for peer in peers {
        let behind = reference_slot.saturating_sub(peer.slot);
        let ok = peer.healthy
            && !reference_genesis.is_empty()
            && peer.genesis == reference_genesis
            && behind <= SOLANA_MAX_SLOT_LAG;
        if ok {
            admitted.push(peer.name.clone());
        } else {
            rejected.push(peer.name.clone());
        }
    }
    SolanaAdmission {
        admitted: admitted.clone(),
        rejected: rejected.clone(),
        audit: Audit {
            chain: "solana",
            kind: "health-failover",
            value_fingerprint: fingerprint(reference_genesis),
            agreed: admitted,
            dissented: rejected,
            failed: Vec::new(),
            independence: Vec::new(),
            note: "solana admission is genesis, health, and slot lag; not a quorum and not authentication",
        },
    }
}

/// Next write peer. The signed bytes do not change when the peer changes.
pub fn rotate_write(peers: &[String], counter: u64) -> Option<&str> {
    if peers.is_empty() {
        return None;
    }
    let index = (counter % peers.len() as u64) as usize;
    peers.get(index).map(String::as_str)
}

/// Solana confirmation is a commitment of `finalized`, not an account vote.
pub fn solana_commitment_is_final(commitment: &str) -> bool {
    commitment == "finalized"
}

/// Ordinals manifest agreement across indexers.
/// Majority is semantic consensus. It is not Bitcoin consensus.
pub fn ordinals_majority(replies: &[ProviderReply]) -> Result<(String, Audit), ConsensusError> {
    let pack = |fingerprint: String, agreed: Vec<String>, dissented: Vec<String>, note| Audit {
        chain: "ordinals",
        kind: "indexer-majority",
        value_fingerprint: fingerprint,
        agreed,
        dissented,
        failed: Vec::new(),
        independence: domains(replies),
        note,
    };
    if replies.len() < 3 {
        return Err(ConsensusError::Insufficient(Box::new(pack(
            "none".into(),
            names(replies),
            Vec::new(),
            "ordinals checks query at least 3 indexers",
        ))));
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for reply in replies {
        *counts.entry(reply.value.as_str()).or_insert(0) += 1;
    }
    let mut best = "";
    let mut best_n = 0usize;
    let mut tied = false;
    for (value, count) in &counts {
        if *count > best_n {
            best = value;
            best_n = *count;
            tied = false;
        } else if *count == best_n {
            tied = true;
        }
    }
    if tied || best_n * 2 <= replies.len() {
        return Err(ConsensusError::Disagreement(Box::new(pack(
            "disagreement".into(),
            names(replies),
            Vec::new(),
            "ordinals indexers did not reach a majority; this is not Bitcoin consensus",
        ))));
    }
    let mut agreed = Vec::new();
    let mut dissented = Vec::new();
    for reply in replies {
        if reply.value == best {
            agreed.push(reply.provider.clone());
        } else {
            dissented.push(reply.provider.clone());
        }
    }
    Ok((
        best.to_owned(),
        pack(
            fingerprint(best),
            agreed,
            dissented,
            "ordinals majority is semantic indexer consensus, not Bitcoin consensus",
        ),
    ))
}

/// Short fingerprint safe to store. Not a key and not reversible here.
pub(crate) fn fingerprint(value: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn names(replies: &[ProviderReply]) -> Vec<String> {
    replies.iter().map(|reply| reply.provider.clone()).collect()
}

fn domains(replies: &[ProviderReply]) -> Vec<String> {
    let mut out = Vec::new();
    for reply in replies {
        if !reply.admin_domain.is_empty() && !out.contains(&reply.admin_domain) {
            out.push(reply.admin_domain.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(provider: &str, domain: &str, value: &str) -> ProviderReply {
        ProviderReply {
            provider: provider.into(),
            admin_domain: domain.into(),
            value: value.into(),
        }
    }

    #[test]
    fn ethereum_refuses_a_split_and_accepts_three_equal_answers() {
        let split = vec![
            reply("a", "rpc-a", "0x1"),
            reply("b", "rpc-b", "0x1"),
            reply("c", "rpc-c", "0x2"),
        ];
        assert!(matches!(
            ethereum_read(3, &split, &[]),
            Err(ConsensusError::Disagreement(_))
        ));
        let same = vec![
            reply("a", "rpc-a", "0x1"),
            reply("b", "rpc-b", "0x1"),
            reply("c", "rpc-c", "0x1"),
        ];
        let (value, audit) = match ethereum_read(3, &same, &["d".into()]) {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("{err:?}");
                std::process::exit(101);
            }
        };
        assert_eq!(value, "0x1");
        assert_eq!(audit.agreed.len(), 3);
        assert!(ethereum_read(2, &same[..2], &[]).is_err());
    }

    #[test]
    fn bitcoin_requires_disjoint_domains_and_ordinals_keep_a_dissent() {
        let shared = vec![reply("a", "same", "tip"), reply("b", "same", "tip")];
        assert!(matches!(
            bitcoin_read(&shared),
            Err(ConsensusError::Refused(_))
        ));
        let distinct = vec![
            reply("mempool", "mempool.space", "tip"),
            reply("blockstream", "blockstream.info", "tip"),
        ];
        assert!(bitcoin_read(&distinct).is_ok());
        let split = vec![
            reply("mempool", "mempool.space", "tip-a"),
            reply("blockstream", "blockstream.info", "tip-b"),
        ];
        assert!(bitcoin_read(&split).is_err());
        let indexers = vec![
            reply("ord-a", "a", "manifest"),
            reply("ord-b", "b", "manifest"),
            reply("ord-c", "c", "other"),
        ];
        let (value, audit) = match ordinals_majority(&indexers) {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("{err:?}");
                std::process::exit(101);
            }
        };
        assert_eq!(value, "manifest");
        assert_eq!(audit.dissented, vec!["ord-c".to_owned()]);
        assert!(audit.note.contains("not Bitcoin consensus"));
    }

    #[test]
    fn solana_lag_bound_is_not_a_quorum() {
        let peers = vec![
            SolanaPeerView {
                name: "near".into(),
                genesis: "g".into(),
                healthy: true,
                slot: 1000,
            },
            SolanaPeerView {
                name: "stale".into(),
                genesis: "g".into(),
                healthy: true,
                slot: 900,
            },
            SolanaPeerView {
                name: "sick".into(),
                genesis: "g".into(),
                healthy: false,
                slot: 1000,
            },
        ];
        let admission = admit_solana_peers("g", 1000, &peers);
        assert_eq!(admission.admitted, vec!["near".to_owned()]);
        assert!(admission.rejected.contains(&"stale".into()));
        assert!(!solana_commitment_is_final("confirmed"));
        assert!(solana_commitment_is_final("finalized"));
        let peers = ["one".into(), "two".into()];
        assert_eq!(rotate_write(&peers, 1), Some("two"));
        assert!(admission.audit.note.contains("not a quorum"));
    }
}
