//! Reflector v1.2-rust: forensic gate-evidence analyzer and temporary policy proposer.
//!
//! Gate evaluation reasons are untrusted journal text. They are normalized and
//! then restricted to an allowlist before they can affect a policy proposal.
//! Anything else is the bucket `untrusted`. The proposal text never includes
//! the raw reason.
//! Posture: Proposes a temporary policy from gate evidence. It does not install that policy and it does not send. skye does not call it.
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[doc = "VERSION."] pub const VERSION: &str = "1.2-rust";
#[doc = "PPM."] pub const PPM: u128 = 1_000_000;

const REASON_MAX_LEN: usize = 64;
const ALLOWED_REASONS: &[&str] = &["gas_fee_too_high", "unknown"];

#[derive(Clone, Debug)]
#[doc = "ReflectorPolicy."] pub struct ReflectorPolicy {
    #[doc = "Minimum samples."] pub minimum_samples: usize,
    #[doc = "Rejection threshold ppm."] pub rejection_threshold_ppm: u32,
    #[doc = "Proposal cooldown."] pub proposal_cooldown: Duration,
    #[doc = "Analysis window."] pub analysis_window: Duration,
    #[doc = "Minimum regime samples."] pub minimum_regime_samples: usize,
    #[doc = "Deep sleep duration."] pub deep_sleep_duration: Duration,
    #[doc = "Journal timeout."] pub journal_timeout: Duration,
}
impl Default for ReflectorPolicy {
    fn default() -> Self {
        Self {
            minimum_samples: 50,
            rejection_threshold_ppm: 900_000,
            proposal_cooldown: Duration::from_secs(600),
            analysis_window: Duration::from_secs(6 * 3600),
            minimum_regime_samples: 10,
            deep_sleep_duration: Duration::from_secs(30 * 60),
            journal_timeout: Duration::from_secs(2),
        }
    }
}

#[derive(Clone, Debug)]
#[doc = "Evaluation."] pub struct Evaluation {
    #[doc = "Regime."] pub regime: String,
    #[doc = "Action."] pub action: String,
    #[doc = "Reason."] pub reason: String,
    #[doc = "Wall ms."] pub wall_ms: u64,
}
#[doc = "EvidenceSource."] pub trait EvidenceSource: Send + Sync + 'static {
    #[doc = "Recent gate evaluations."] fn recent_gate_evaluations(&self, limit: usize, timeout: Duration) -> Result<Vec<Evaluation>, String>;
}
#[doc = "Journal."] pub trait Journal: Send + Sync + 'static {
    #[doc = "Append."] fn append(&self, event: &JournalEvent, timeout: Duration) -> Result<(), String>;
}

#[derive(Clone, Debug, Default)]
#[doc = "RegimeStats."] pub struct RegimeStats {
    #[doc = "Total."] pub total: u64,
    #[doc = "Rejected."] pub rejected: u64,
    #[doc = "Reasons."] pub reasons: BTreeMap<String, u64>,
}
#[derive(Clone, Debug)]
#[doc = "Proposal."] pub struct Proposal {
    #[doc = "Policy."] pub policy: String,
    #[doc = "Reason."] pub reason: String,
    #[doc = "Suggested duration ms."] pub suggested_duration_ms: u64,
    #[doc = "Regime."] pub regime: String,
    #[doc = "Rejection rate ppm."] pub rejection_rate_ppm: u32,
    #[doc = "Dominant reason."] pub dominant_reason: Option<(String, u64)>,
}
#[derive(Clone, Debug)]
#[doc = "Analysis."] pub struct Analysis {
    #[doc = "Total entries."] pub total_entries: usize,
    #[doc = "Note."] pub note: Option<String>,
    #[doc = "By regime."] pub by_regime: BTreeMap<String, RegimeStats>,
    #[doc = "Proposal."] pub proposal: Option<Proposal>,
    #[doc = "Wall ms."] pub wall_ms: u64,
    #[doc = "Mono ms."] pub mono_ms: u64,
}
#[derive(Clone, Debug)]
#[doc = "EnactedPolicy."] pub struct EnactedPolicy {
    #[doc = "Name."] pub name: String,
    #[doc = "Expires wall ms."] pub expires_wall_ms: u64,
}
#[derive(Clone, Debug, Default)]
#[doc = "ReflectorMetrics."] pub struct ReflectorMetrics {
    #[doc = "Analyses."] pub analyses: u64,
    #[doc = "Proposals made."] pub proposals_made: u64,
    #[doc = "Policies enacted."] pub policies_enacted: u64,
}
#[derive(Clone, Debug)]
#[doc = "JournalEvent."] pub enum JournalEvent {
    #[doc = "Initialized."] Initialized {
        #[doc = "Minimum samples."] minimum_samples: usize,
        #[doc = "Rejection threshold ppm."] rejection_threshold_ppm: u32,
        #[doc = "Proposal cooldown ms."] proposal_cooldown_ms: u64,
        #[doc = "Wall ms."] wall_ms: u64,
        #[doc = "Mono ms."] mono_ms: u64,
    },
    #[doc = "PolicyEnacted."] PolicyEnacted {
        #[doc = "Policy."] policy: String,
        #[doc = "Duration ms."] duration_ms: u64,
        #[doc = "Expires wall ms."] expires_wall_ms: u64,
        #[doc = "Wall ms."] wall_ms: u64,
        #[doc = "Mono ms."] mono_ms: u64,
    },
    #[doc = "Flushed."] Flushed {
        #[doc = "Metrics."] metrics: ReflectorMetrics,
        #[doc = "Wall ms."] wall_ms: u64,
        #[doc = "Mono ms."] mono_ms: u64,
    },
}
#[derive(Clone, Debug)]
#[doc = "ReflectorStatus."] pub struct ReflectorStatus {
    #[doc = "Component."] pub component: &'static str,
    #[doc = "Version."] pub version: &'static str,
    #[doc = "Healthy."] pub healthy: bool,
    #[doc = "Active policies."] pub active_policies: BTreeMap<String, u64>,
    #[doc = "Metrics."] pub metrics: ReflectorMetrics,
    #[doc = "Last proposal wall ms."] pub last_proposal_wall_ms: Option<u64>,
    #[doc = "Uptime ms."] pub uptime_ms: u64,
    #[doc = "Wall ms."] pub wall_ms: u64,
    #[doc = "Mono ms."] pub mono_ms: u64,
}

struct State {
    last_proposal: Option<Instant>,
    last_proposal_wall: Option<u64>,
    active: HashMap<String, u64>,
    metrics: ReflectorMetrics,
    shutting_down: bool,
    flush: Option<Result<(), String>>,
}

#[doc = "Reflector."] pub struct Reflector {
    source: Arc<dyn EvidenceSource>,
    journal: Arc<dyn Journal>,
    policy: ReflectorPolicy,
    state: Mutex<State>,
    started: Instant,
}

impl Reflector {
    #[doc = "New."] pub fn new(
        source: Arc<dyn EvidenceSource>,
        journal: Arc<dyn Journal>,
        policy: ReflectorPolicy,
    ) -> Result<Self, String> {
        if policy.minimum_samples == 0
            || policy.rejection_threshold_ppm > 1_000_000
            || policy.journal_timeout.is_zero()
        {
            return Err("invalid reflector policy".into());
        }
        let r = Self {
            source,
            journal,
            policy,
            state: Mutex::new(State {
                last_proposal: None,
                last_proposal_wall: None,
                active: HashMap::new(),
                metrics: ReflectorMetrics::default(),
                shutting_down: false,
                flush: None,
            }),
            started: Instant::now(),
        };
        let _ = r.journal.append(
            &JournalEvent::Initialized {
                minimum_samples: r.policy.minimum_samples,
                rejection_threshold_ppm: r.policy.rejection_threshold_ppm,
                proposal_cooldown_ms: ms(r.policy.proposal_cooldown),
                wall_ms: wall(),
                mono_ms: ms(r.started.elapsed()),
            },
            r.policy.journal_timeout,
        );
        Ok(r)
    }

    #[doc = "Analyze."] pub fn analyze(&self) -> Analysis {
        let now = wall();
        {
            let mut s = lock(&self.state);
            s.metrics.analyses = s.metrics.analyses.saturating_add(1);
            if s.shutting_down {
                return Analysis {
                    total_entries: 0,
                    note: Some("shutting_down".into()),
                    by_regime: BTreeMap::new(),
                    proposal: None,
                    wall_ms: now,
                    mono_ms: ms(self.started.elapsed()),
                };
            }
        }
        let all = self
            .source
            .recent_gate_evaluations(500, self.policy.journal_timeout)
            .unwrap_or_default();
        let cutoff = now.saturating_sub(ms(self.policy.analysis_window));
        let entries = all
            .into_iter()
            .filter(|e| e.wall_ms >= cutoff && e.wall_ms <= now)
            .collect::<Vec<_>>();
        if entries.len() < self.policy.minimum_samples {
            return Analysis {
                total_entries: entries.len(),
                note: Some("insufficient data".into()),
                by_regime: BTreeMap::new(),
                proposal: None,
                wall_ms: now,
                mono_ms: ms(self.started.elapsed()),
            };
        }
        let mut by = BTreeMap::<String, RegimeStats>::new();
        for e in &entries {
            let regime = if e.regime.trim().is_empty() { "UNKNOWN" } else { &e.regime };
            let item = by.entry(regime.into()).or_default();
            item.total += 1;
            if e.action == "REJECT" {
                item.rejected += 1;
                let code = normalize_untrusted_reason(&e.reason);
                *item.reasons.entry(code).or_insert(0) += 1;
            }
        }
        let mut proposal = None;
        for (regime, stats) in &by {
            if stats.total < self.policy.minimum_regime_samples as u64 {
                continue;
            }
            let rate = (u128::from(stats.rejected) * PPM / u128::from(stats.total)) as u32;
            if rate < self.policy.rejection_threshold_ppm {
                continue;
            }
            let dominant = stats
                .reasons
                .iter()
                .max_by_key(|(_, v)| *v)
                .map(|(k, v)| (k.clone(), *v));
            let Some((code, count)) = dominant else {
                continue;
            };
            if regime == "COLD" && code == "gas_fee_too_high" {
                proposal = Some(Proposal {
                    policy: "DEEP_SLEEP".into(),
                    reason: format!(
                        "In COLD regime, {rate} PPM of trades were rejected due to gas fees ({count}/{}).",
                        stats.rejected
                    ),
                    suggested_duration_ms: ms(self.policy.deep_sleep_duration),
                    regime: regime.clone(),
                    rejection_rate_ppm: rate,
                    dominant_reason: Some((code, count)),
                });
                break;
            }
        }
        if proposal.is_some() {
            let mut s = lock(&self.state);
            if s.last_proposal
                .map(|t| t.elapsed() < self.policy.proposal_cooldown)
                .unwrap_or(false)
            {
                proposal = None;
            } else {
                s.last_proposal = Some(Instant::now());
                s.last_proposal_wall = Some(now);
                s.metrics.proposals_made += 1;
            }
        }
        Analysis {
            total_entries: entries.len(),
            note: None,
            by_regime: by,
            proposal,
            wall_ms: now,
            mono_ms: ms(self.started.elapsed()),
        }
    }

    #[doc = "Enact policy."] pub fn enact_policy(&self, name: &str, duration: Duration) -> Result<EnactedPolicy, String> {
        if name.trim().is_empty() || duration.is_zero() {
            return Err("invalid policy".into());
        }
        let expiry = wall().saturating_add(ms(duration));
        {
            let mut s = lock(&self.state);
            if s.shutting_down {
                return Err("shutting_down".into());
            }
            s.active.insert(name.into(), expiry);
            s.metrics.policies_enacted += 1;
        }
        let _ = self.journal.append(
            &JournalEvent::PolicyEnacted {
                policy: name.into(),
                duration_ms: ms(duration),
                expires_wall_ms: expiry,
                wall_ms: wall(),
                mono_ms: ms(self.started.elapsed()),
            },
            self.policy.journal_timeout,
        );
        Ok(EnactedPolicy { name: name.into(), expires_wall_ms: expiry })
    }

    #[doc = "Active policies."] pub fn active_policies(&self) -> BTreeMap<String, u64> {
        let mut s = lock(&self.state);
        let now = wall();
        s.active.retain(|_, expiry| *expiry > now);
        s.active
            .iter()
            .map(|(k, v)| (k.clone(), v.saturating_sub(now)))
            .collect()
    }

    #[doc = "Prune policies."] pub fn prune_policies(&self) {
        let now = wall();
        lock(&self.state).active.retain(|_, expiry| *expiry > now);
    }

    #[doc = "Get skye status."] pub fn get_skye_status(&self) -> ReflectorStatus {
        let active = self.active_policies();
        let s = lock(&self.state);
        ReflectorStatus {
            component: "Reflector",
            version: VERSION,
            healthy: !s.shutting_down,
            active_policies: active,
            metrics: s.metrics.clone(),
            last_proposal_wall_ms: s.last_proposal_wall,
            uptime_ms: ms(self.started.elapsed()),
            wall_ms: wall(),
            mono_ms: ms(self.started.elapsed()),
        }
    }

    #[doc = "Flush."] pub fn flush(&self) -> Result<(), String> {
        let metrics = {
            let mut s = lock(&self.state);
            if let Some(r) = &s.flush {
                return r.clone();
            }
            s.shutting_down = true;
            s.active.clear();
            s.metrics.clone()
        };
        let r = self.journal.append(
            &JournalEvent::Flushed {
                metrics,
                wall_ms: wall(),
                mono_ms: ms(self.started.elapsed()),
            },
            self.policy.journal_timeout,
        );
        lock(&self.state).flush = Some(r.clone());
        r
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Normalize a journal reason, then keep it only if it is on the allowlist.
///
/// Whitespace and hyphens become `_`. Characters outside ASCII alphanumerics,
/// whitespace, `_`, and `-` reject the whole value: a payload is not stripped
/// down into an allowlisted code. The raw text is never returned.
fn normalize_untrusted_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "unknown".into();
    }
    if trimmed.chars().any(|ch| !reason_char_ok(ch)) {
        return "untrusted".into();
    }
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
        if out.len() > REASON_MAX_LEN {
            return "untrusted".into();
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if ALLOWED_REASONS.iter().any(|allowed| *allowed == out) {
        out
    } else {
        "untrusted".into()
    }
}

fn reason_char_ok(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch.is_whitespace() || ch == '_' || ch == '-'
}

fn ms(d: Duration) -> u64 {
    d.as_millis().try_into().unwrap_or(u64::MAX)
}
fn wall() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(ms).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemSource {
        evals: Vec<Evaluation>,
    }
    impl EvidenceSource for MemSource {
        fn recent_gate_evaluations(&self, limit: usize, _timeout: Duration) -> Result<Vec<Evaluation>, String> {
            let mut rows = self.evals.clone();
            if rows.len() > limit {
                rows.drain(0..rows.len() - limit);
            }
            Ok(rows)
        }
    }
    struct MemJournal;
    impl Journal for MemJournal {
        fn append(&self, _event: &JournalEvent, _timeout: Duration) -> Result<(), String> {
            Ok(())
        }
    }

    fn policy() -> ReflectorPolicy {
        ReflectorPolicy {
            minimum_samples: 4,
            rejection_threshold_ppm: 500_000,
            minimum_regime_samples: 4,
            analysis_window: Duration::from_secs(3600),
            proposal_cooldown: Duration::from_secs(600),
            ..ReflectorPolicy::default()
        }
    }

    fn cold_reject(reason: &str) -> Evaluation {
        Evaluation {
            regime: "COLD".into(),
            action: "REJECT".into(),
            reason: reason.into(),
            wall_ms: wall(),
        }
    }

    fn analyze(reasons: &[&str]) -> Analysis {
        let source = Arc::new(MemSource {
            evals: reasons.iter().copied().map(cold_reject).collect(),
        });
        let reflector = match Reflector::new(source, Arc::new(MemJournal), policy()) {
            Ok(reflector) => reflector,
            Err(_) => std::process::abort(),
        };
        reflector.analyze()
    }

    #[test]
    fn normalization_keeps_allowlisted_shapes_and_rejects_payloads() {
        assert_eq!(normalize_untrusted_reason(" GAS_FEE_TOO_HIGH "), "gas_fee_too_high");
        assert_eq!(normalize_untrusted_reason("gas fee too high"), "gas_fee_too_high");
        assert_eq!(normalize_untrusted_reason("gas-fee-too-high"), "gas_fee_too_high");
        assert_eq!(normalize_untrusted_reason(""), "unknown");
        assert_eq!(normalize_untrusted_reason("   "), "unknown");
        assert_eq!(normalize_untrusted_reason("not_a_real_code"), "untrusted");
        assert_eq!(
            normalize_untrusted_reason("gas_fee_too_high\n; rm -rf /"),
            "untrusted"
        );
        assert_eq!(normalize_untrusted_reason("gas_fee_too_high;"), "untrusted");
    }

    #[test]
    fn gas_fee_shapes_propose_deep_sleep_without_raw_text() {
        let analysis = analyze(&[
            " GAS_FEE_TOO_HIGH ",
            "gas fee too high",
            "gas_fee_too_high",
            "gas-fee-too-high",
        ]);
        let proposal = match &analysis.proposal {
            Some(proposal) => proposal,
            None => {
                eprintln!("expected DEEP_SLEEP");
                std::process::exit(101);
            }
        };
        assert_eq!(proposal.policy, "DEEP_SLEEP");
        assert_eq!(
            proposal.dominant_reason.as_ref().map(|(code, _)| code.as_str()),
            Some("gas_fee_too_high")
        );
        assert!(!proposal.reason.contains("rm -rf"));
        assert_eq!(
            analysis.by_regime["COLD"].reasons.get("gas_fee_too_high").copied(),
            Some(4)
        );
    }

    #[test]
    fn injected_reason_does_not_propose_deep_sleep() {
        let analysis = analyze(&[
            "gas_fee_too_high\n; rm -rf /",
            "gas_fee_too_high\n; rm -rf /",
            "gas_fee_too_high; rm -rf /",
            "gas_fee_too_high\n; rm -rf /",
        ]);
        assert!(analysis.proposal.is_none());
        let reasons = &analysis.by_regime["COLD"].reasons;
        assert_eq!(reasons.get("untrusted").copied(), Some(4));
        assert!(!reasons.contains_key("gas_fee_too_high"));
        let rendered = format!("{analysis:?}");
        assert!(!rendered.contains("rm -rf"));
    }
}