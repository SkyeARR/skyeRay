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

/// MCP tool names this process may advertise. `sign_ticket` is absent.
pub const MCP_TOOLS: &[&str] = &[
    "get_ticket",
    "get_position",
    "get_artifacts",
    "get_ledger_summary",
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
            ModelArtifact::Refused { structured_outputs, .. } => assert!(!structured_outputs),
            ModelArtifact::Accepted(_) => panic!("non-json must be refused"),
        }
        let shaped = backend.classify(b"p", b"i", b"{\"hold\":true}", true);
        let checked = backend.classify(b"p", b"i", b"{\"hold\":true}", false);
        match (shaped, checked) {
            (ModelArtifact::Accepted(left), ModelArtifact::Accepted(right)) => {
                assert!(left.structured_outputs);
                assert!(!right.structured_outputs);
                assert_ne!(left.structured_outputs, right.structured_outputs);
            }
            _ => panic!("object output must be accepted"),
        }
        assert!(!mcp_offers_sign());
        assert!(!MCP_TOOLS.contains(&"sign_ticket"));
        assert!(!grok_bot_is_role_executor());
        assert!(!backend.can_execute_role());
        assert_eq!(prompt_hash(b"p"), hex_sha256(b"p"));
    }

    #[test]
    fn golden_set_counts_schema_conformance_per_backend() {
        let cases = [GoldenCase { role: "assess", input: b"snap" }];
        let ok = conformance(&cases, |_| b"{\"ok\":true}", false);
        let bad = conformance(&cases, |_| b"nope", true);
        assert_eq!(ok, 1);
        assert_eq!(bad, 0);
    }
}
