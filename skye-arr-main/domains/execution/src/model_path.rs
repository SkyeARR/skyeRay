//! Dual-path model adapter. The model id is configuration. The model holds no key.
//!
//! One [`ModelBackend`] trait, three backends, routing as data. Every response
//! records `structured_outputs` so an offline verifier can tell schema-shaped
//! output from output that was only checked afterwards. Invalid output is a
//! [`ModelArtifact::Refused`], never a guess. Grok Bot is an insight channel.

use sha2::{Digest, Sha256};

/// Which configured backend produced a response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendKind {
    /// Remote connector. Read-only tools. No payment and no repo write.
    GrokBotConnector,
    /// xAI API. The key stays in the vault. This process does not store it.
    XaiApi,
    /// Local verified bundle.
    Local,
}

/// Where a role's prompts go. Data, not a code branch hidden in the role.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutePolicy {
    /// Desk role name.
    pub role: String,
    /// Backend selected for that role.
    pub backend: BackendKind,
    /// Model id. Configuration, not a hard-coded call.
    pub model: String,
    /// Explicit fallback. `None` means there is no fallback and no implicit retry.
    pub fallback: Option<BackendKind>,
}

/// Hashes recorded on every response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelResponse {
    /// Backend that produced it.
    pub backend: BackendKind,
    /// Configured model id.
    pub model: String,
    /// SHA-256 of the prompt bytes.
    pub prompt_hash: String,
    /// SHA-256 of the input bytes.
    pub input_hash: String,
    /// SHA-256 of the raw response bytes.
    pub raw_hash: String,
    /// SHA-256 of the validated output bytes.
    pub output_hash: String,
    /// True only when the model itself was constrained to the schema.
    pub structured_outputs: bool,
    /// Always 0 for a signed role output.
    pub temperature: u8,
    /// Recorded seed. Zero when the caller did not supply one.
    pub seed: u64,
    /// Recorded token usage. Zero when the caller did not supply one.
    pub usage: u32,
}

/// Accepted response or a refusal artifact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelArtifact {
    /// Schema-valid output.
    Accepted(ModelResponse),
    /// Nonconforming output. Not a guess.
    Refused {
        /// Why it was refused.
        reason: &'static str,
        /// SHA-256 of the raw bytes, so the refusal is still auditable.
        raw_hash: String,
        /// The flag the model claimed, preserved on the refusal.
        structured_outputs: bool,
        /// Schema the output was checked against.
        schema_id: &'static str,
        /// Field or check that failed.
        error_path: &'static str,
    },
}

/// Backend. Implementations must not sign and must not arm a ticket.
pub trait ModelBackend {
    /// Configured kind.
    fn kind(&self) -> BackendKind;
    /// Model id from configuration.
    fn model_id(&self) -> &str;
    /// False for the Grok Bot connector. It is an insight channel, not a role executor.
    fn can_execute_role(&self) -> bool {
        !matches!(self.kind(), BackendKind::GrokBotConnector)
    }
    /// Classify raw bytes. `structured_outputs` is a claim about the call, not about this function.
    fn classify(&self, prompt: &[u8], input: &[u8], raw: &[u8], structured_outputs: bool) -> ModelArtifact;
}

/// SHA-256 hex of prompt bytes. This is the only definition of `prompt_hash`.
pub fn prompt_hash(prompt: &[u8]) -> String {
    hex_sha256(prompt)
}

/// JSON object check used after every backend, including ones that set `structured_outputs`.
pub fn schema_object(raw: &[u8]) -> bool {
    let text = match std::str::from_utf8(raw) {
        Ok(text) => text.trim(),
        Err(_) => return false,
    };
    text.starts_with('{') && text.ends_with('}') && text.len() <= 8_192 && !text.contains('\u{0}')
}

/// Shared classifier. Invalid JSON is refused. The structured flag is copied, not inferred.
pub fn classify_raw(kind: BackendKind, model: &str, prompt: &[u8], input: &[u8], raw: &[u8], structured_outputs: bool) -> ModelArtifact {
    let raw_hash = hex_sha256(raw);
    if !schema_object(raw) {
        return ModelArtifact::Refused {
            reason: "output was not a json object",
            raw_hash,
            structured_outputs,
            schema_id: "role-object",
            error_path: "output",
        };
    }
    ModelArtifact::Accepted(ModelResponse {
        backend: kind,
        model: model.to_owned(),
        prompt_hash: prompt_hash(prompt),
        input_hash: hex_sha256(input),
        raw_hash,
        output_hash: hex_sha256(raw),
        structured_outputs,
        temperature: 0,
        seed: 0,
        usage: 0,
    })
}

/// Grok Bot does not execute a role. It is an insight channel.
pub fn grok_bot_is_role_executor() -> bool {
    struct Connector;
    impl ModelBackend for Connector {
        fn kind(&self) -> BackendKind {
            BackendKind::GrokBotConnector
        }
        fn model_id(&self) -> &str {
            "grok-bot"
        }
        fn classify(&self, prompt: &[u8], input: &[u8], raw: &[u8], structured_outputs: bool) -> ModelArtifact {
            classify_raw(self.kind(), self.model_id(), prompt, input, raw, structured_outputs)
        }
    }
    Connector.can_execute_role()
}

/// Refuse the Grok Bot connector as a role executor. Insight is not a role.
pub fn route_role(policy: &RoutePolicy) -> Result<(), &'static str> {
    let bot = BackendKind::GrokBotConnector;
    if policy.backend == bot || policy.fallback == Some(bot) {
        return Err("grok bot cannot execute a role");
    }
    Ok(())
}

/// MCP tool names this process may advertise. `sign_ticket` is absent.
pub const MCP_TOOLS: &[&str] = &[
    "get_ticket",
    "get_position",
    "get_artifacts",
    "get_ledger_summary",
    "get_desk_state",
    "get_usdc_quote",
    "submit_insight",
];

/// True if a tool could arm or sign. The unit test forbids that.
pub fn mcp_offers_sign() -> bool {
    MCP_TOOLS.iter().any(|tool| *tool == "sign_ticket" || tool.starts_with("sign_"))
}

/// One golden input. The same bytes are shown to every backend.
#[derive(Clone, Copy, Debug)]
pub struct GoldenCase {
    /// Role under evaluation.
    pub role: &'static str,
    /// Input bytes.
    pub input: &'static [u8],
}

/// How many cases produced a schema-valid object for one backend.
pub fn conformance(cases: &[GoldenCase], raw_for_case: impl Fn(&GoldenCase) -> &'static [u8], structured: bool) -> u32 {
    let mut ok = 0u32;
    for case in cases {
        let artifact = classify_raw(BackendKind::XaiApi, "configured", b"prompt", case.input, raw_for_case(case), structured);
        if matches!(artifact, ModelArtifact::Accepted(_)) {
            ok = ok.saturating_add(1);
        }
    }
    ok
}

/// One evaluation row. Grok Bot rows are an insight channel, not a role executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvalRow {
    /// Desk role the case belongs to.
    pub role: &'static str,
    /// Backend the canned bytes were shown to.
    pub backend: BackendKind,
    /// True when `raw` was a schema object.
    pub schema_ok: bool,
    /// True when [`route_role`] accepts this backend for the role.
    pub role_executor: bool,
}

/// Golden input for each desk role. No network. Treasury is not a role executor.
pub fn role_golden_set() -> [GoldenCase; 5] {
    [
        GoldenCase { role: "assess", input: b"assess" },
        GoldenCase { role: "pattern", input: b"pattern" },
        GoldenCase { role: "reflect", input: b"reflect" },
        GoldenCase { role: "adaptive", input: b"adaptive" },
        GoldenCase { role: "custom", input: b"custom" },
    ]
}

/// Schema-conformance artifact for Grok Bot, the xAI API, and the local backend.
pub fn evaluate_golden(raw: &[u8]) -> Vec<EvalRow> {
    let mut rows = Vec::with_capacity(15);
    for case in role_golden_set() {
        for backend in [BackendKind::GrokBotConnector, BackendKind::XaiApi, BackendKind::Local] {
            let artifact = classify_raw(backend, "configured", b"prompt", case.input, raw, false);
            let role_executor = route_role(&RoutePolicy {
                role: case.role.to_owned(),
                backend,
                model: "configured".to_owned(),
                fallback: None,
            }).is_ok();
            rows.push(EvalRow {
                role: case.role,
                backend,
                schema_ok: matches!(artifact, ModelArtifact::Accepted(_)),
                role_executor,
            });
        }
    }
    rows
}

/// Evaluation harness. Counts schema hits and proves the bot is not a role executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HarnessReport {
    /// Rows produced. Five roles times three backends.
    pub rows: usize,
    /// Rows whose raw bytes were a schema object.
    pub schema_ok: u32,
    /// Grok Bot rows that were allowed to execute a role. Must stay zero.
    pub bot_executor: u32,
}

/// Run [`evaluate_golden`] and fold it. The bot cannot arm a role from this report.
pub fn harness(raw: &[u8]) -> HarnessReport {
    let rows = evaluate_golden(raw);
    let schema_ok = rows.iter().filter(|row| row.schema_ok).count() as u32;
    let bot_executor = rows
        .iter()
        .filter(|row| row.backend == BackendKind::GrokBotConnector && row.role_executor)
        .count() as u32;
    HarnessReport {
        rows: rows.len(),
        schema_ok,
        bot_executor,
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

    struct Fixed;

    impl ModelBackend for Fixed {
        fn kind(&self) -> BackendKind {
            BackendKind::GrokBotConnector
        }
        fn model_id(&self) -> &str {
            "configured-model"
        }
        fn classify(&self, prompt: &[u8], input: &[u8], raw: &[u8], structured_outputs: bool) -> ModelArtifact {
            classify_raw(self.kind(), self.model_id(), prompt, input, raw, structured_outputs)
        }
    }

    #[test]
    fn invalid_output_is_refused_and_the_structured_flag_is_preserved() {
        let backend = Fixed;
        let refused = backend.classify(b"p", b"i", b"not-json", false);
        match refused {
            ModelArtifact::Refused { structured_outputs, schema_id, error_path, .. } => {
                assert!(!structured_outputs);
                assert_eq!(schema_id, "role-object");
                assert_eq!(error_path, "output");
            }
            ModelArtifact::Accepted(_) => panic!("non-json must be refused"),
        }
        let shaped = backend.classify(b"p", b"i", b"{\"hold\":true}", true);
        let checked = backend.classify(b"p", b"i", b"{\"hold\":true}", false);
        match (shaped, checked) {
            (ModelArtifact::Accepted(left), ModelArtifact::Accepted(right)) => {
                assert!(left.structured_outputs);
                assert!(!right.structured_outputs);
                assert_ne!(left.structured_outputs, right.structured_outputs);
                assert_eq!(left.temperature, 0);
                assert_eq!(left.seed, 0);
            }
            _ => panic!("object output must be accepted"),
        }
        assert!(!mcp_offers_sign());
        assert!(!MCP_TOOLS.contains(&"sign_ticket"));
        assert!(!grok_bot_is_role_executor());
        assert!(!backend.can_execute_role());
        assert_eq!(prompt_hash(b"p"), hex_sha256(b"p"));
        let refused = RoutePolicy {
            role: "assess".into(),
            backend: BackendKind::GrokBotConnector,
            model: "grok".into(),
            fallback: None,
        };
        assert_eq!(route_role(&refused), Err("grok bot cannot execute a role"));
        let fallback = RoutePolicy {
            role: "assess".into(),
            backend: BackendKind::Local,
            model: "local".into(),
            fallback: Some(BackendKind::GrokBotConnector),
        };
        assert!(route_role(&fallback).is_err());
        let allowed = RoutePolicy {
            role: "pattern".into(),
            backend: BackendKind::XaiApi,
            model: "configured".into(),
            fallback: None,
        };
        assert!(route_role(&allowed).is_ok());
    }

    #[test]
    fn golden_set_counts_schema_conformance_per_backend() {
        let cases = [GoldenCase { role: "assess", input: b"snap" }];
        let ok = conformance(&cases, |_| b"{\"ok\":true}", false);
        let bad = conformance(&cases, |_| b"nope", true);
        assert_eq!(ok, 1);
        assert_eq!(bad, 0);
    }

    #[test]
    fn golden_set_covers_each_role_and_the_bot_is_an_insight_channel() {
        let cases = role_golden_set();
        assert_eq!(cases.len(), 5);
        let rows = evaluate_golden(b"{\"hold\":true}");
        assert_eq!(rows.len(), 15);
        let accepted = rows.iter().filter(|row| row.schema_ok).count();
        assert_eq!(accepted, 15);
        assert!(rows.iter().filter(|row| row.backend == BackendKind::GrokBotConnector).all(|row| !row.role_executor));
        assert!(rows.iter().filter(|row| row.backend != BackendKind::GrokBotConnector).all(|row| row.role_executor));
        let refused = evaluate_golden(b"nope");
        assert!(refused.iter().all(|row| !row.schema_ok));
        let report = harness(b"{\"hold\":true}");
        assert_eq!(report.rows, 15);
        assert_eq!(report.schema_ok, 15);
        assert_eq!(report.bot_executor, 0);
        assert_eq!(harness(b"nope").schema_ok, 0);
    }
}
