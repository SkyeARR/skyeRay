//! Ticket desk for skyear_api. One hybrid operator seal arms. Insight does not.
//!
//! MCP advertises read tools and `submit_insight`. It does not advertise `sign_ticket`.
//! A signature is accepted only when [`domain_execution::plan_runner::operator_seal_verifies`]
//! accepts it. Hex length is not enough.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use domain_execution::plan_runner::{operator_seal_verifies, ML_DSA_65_SIG_LEN};
use domain_foundation::{ADR_0010_SIGNED, TESTNET_CYCLE_RECORDED};

/// Insights stored on one ticket. A fifth insight is rejected.
pub const INSIGHT_CAP: usize = 4;

const MODELS: &[&str] = &["configured", "configured-model", "grok-bot", "xai-api", "local"];

/// Model attachment. Not an authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentInsight {
    /// Configured model id. Must be on the allowlist.
    pub model: String,
    /// SHA-256 hex of the prompt. The definition is [`domain_execution::model_path::prompt_hash`].
    pub prompt_hash: String,
    /// SHA-256 hex of the input.
    pub input_hash: String,
    /// Model text. Untrusted. Not returned on the public ticket read.
    pub output: String,
    /// SHA-256 hex of `output`.
    pub output_hash: String,
    /// SHA-256 hex of the raw model bytes.
    pub raw_hash: String,
    /// True only when the model itself was schema-constrained.
    pub structured_outputs: bool,
    /// SHA-256 hex of each tool result. Empty when the call used no tools.
    pub tool_result_hashes: Vec<String>,
    /// Prompt template id.
    pub prompt_template_id: String,
    /// Prompt template version.
    pub prompt_template_version: String,
    /// Schema id the output was checked against.
    pub schema_id: String,
    /// Caller-supplied unix seconds.
    pub ts: u64,
}

/// Hybrid seal bytes. Presence is not authorization; [`Ticket::armed`] verifies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorSeal {
    /// Must be `owner` for a verifying seal.
    pub operator_id: String,
    /// Key id from the configured public bundle.
    pub key_id: String,
    /// Ed25519 signature. 64 bytes.
    pub ed25519_sig: [u8; 64],
    /// ML-DSA-65 signature. 3,309 bytes.
    pub ml_dsa_65_sig: [u8; ML_DSA_65_SIG_LEN],
}

/// One ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ticket {
    /// Id from the path.
    pub id: String,
    /// Plan hash the seal covers. Empty until a verifying sign.
    pub plan_hash: String,
    /// Unix seconds from the seal. Zero until a verifying sign.
    pub expires_at: u64,
    /// Operator seal. Absent means disarmed.
    pub operator: Option<OperatorSeal>,
    /// Insights in arrival order. Capped at [`INSIGHT_CAP`].
    pub insights: Vec<AgentInsight>,
}

impl Ticket {
    /// True only when the stored seal verifies against the configured operator key.
    pub fn armed(&self, ed_pub: &[u8], ml_pub: &[u8]) -> bool {
        let Some(seal) = &self.operator else {
            return false;
        };
        operator_seal_verifies(
            &self.id,
            &self.plan_hash,
            self.expires_at,
            &seal.operator_id,
            &seal.key_id,
            ed_pub,
            ml_pub,
            &seal.ed25519_sig,
            &seal.ml_dsa_65_sig,
        )
    }

    /// SHA-256 hex of the stored signature bytes. Empty when there is no seal.
    pub fn operator_signature_hash(&self) -> String {
        let Some(seal) = &self.operator else {
            return String::new();
        };
        let mut bytes = Vec::with_capacity(64 + ML_DSA_65_SIG_LEN);
        bytes.extend_from_slice(&seal.ed25519_sig);
        bytes.extend_from_slice(&seal.ml_dsa_65_sig);
        sha256_hex(&bytes)
    }
}

/// In-memory tickets. Not a database. The operator public key is configuration.
#[derive(Clone, Debug, Default)]
pub struct Desk {
    tickets: BTreeMap<String, Ticket>,
    ed_pub: Vec<u8>,
    ml_pub: Vec<u8>,
}

impl Desk {
    /// Empty desk. No operator key, so nothing can arm.
    pub fn new() -> Self {
        Self { tickets: BTreeMap::new(), ed_pub: Vec::new(), ml_pub: Vec::new() }
    }

    /// Desk whose seals are checked against these raw public keys.
    pub fn with_operator_keys(ed_pub: Vec<u8>, ml_pub: Vec<u8>) -> Self {
        Self { tickets: BTreeMap::new(), ed_pub, ml_pub }
    }

    /// Both halves or neither. A single half is refused.
    pub fn from_hex_keys(ed_hex: Option<&str>, ml_hex: Option<&str>) -> Result<Self, &'static str> {
        match (ed_hex.filter(|value| !value.is_empty()), ml_hex.filter(|value| !value.is_empty())) {
            (None, None) => Ok(Self::new()),
            (Some(ed), Some(ml)) => {
                let ed_pub = decode_hex(ed).ok_or("operator key is not hex")?;
                let ml_pub = decode_hex(ml).ok_or("operator key is not hex")?;
                if ed_pub.len() != 32 || ml_pub.is_empty() {
                    return Err("operator key length");
                }
                Ok(Self::with_operator_keys(ed_pub, ml_pub))
            }
            _ => Err("operator key must set both halves"),
        }
    }

    /// Read a ticket.
    pub fn get(&self, id: &str) -> Option<&Ticket> {
        self.tickets.get(id)
    }

    /// Copies of the configured public keys. Empty when no key is configured.
    pub fn public_keys(&self) -> (Vec<u8>, Vec<u8>) {
        (self.ed_pub.clone(), self.ml_pub.clone())
    }

    /// Whether the stored seal verifies. Format-only bytes are false.
    pub fn is_armed(&self, id: &str) -> bool {
        self.tickets.get(id).is_some_and(|ticket| ticket.armed(&self.ed_pub, &self.ml_pub))
    }

    /// Store an insight. Creates the ticket if needed. Does not arm it.
    pub fn add_insight(&mut self, id: &str, insight: AgentInsight) -> Result<&Ticket, &'static str> {
        if !id_ok(id) || !insight_ok(&insight) {
            return Err("insight rejected");
        }
        let ticket = self.tickets.entry(id.to_owned()).or_insert_with(|| Ticket {
            id: id.to_owned(),
            plan_hash: String::new(),
            expires_at: 0,
            operator: None,
            insights: Vec::new(),
        });
        if ticket.insights.len() >= INSIGHT_CAP {
            return Err("insight cap");
        }
        ticket.insights.push(insight);
        self.tickets.get(id).ok_or("insight rejected")
    }

    /// Verify and store one operator seal. Same bytes are idempotent. Different bytes are refused.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &mut self,
        id: &str,
        plan_hash: &str,
        operator_id: &str,
        key_id: &str,
        expires_at: u64,
        ed_sig: &[u8],
        ml_sig: &[u8],
    ) -> Result<&Ticket, &'static str> {
        if !id_ok(id) || !hash_ok(plan_hash) || ed_sig.len() != 64 || ml_sig.len() != ML_DSA_65_SIG_LEN {
            return Err("signature rejected");
        }
        if self.ed_pub.len() != 32 || self.ml_pub.is_empty() {
            return Err("operator key is not configured");
        }
        let mut ed25519_sig = [0u8; 64];
        let mut ml_dsa_65_sig = [0u8; ML_DSA_65_SIG_LEN];
        ed25519_sig.copy_from_slice(ed_sig);
        ml_dsa_65_sig.copy_from_slice(ml_sig);
        let incoming = OperatorSeal {
            operator_id: operator_id.to_owned(),
            key_id: key_id.to_owned(),
            ed25519_sig,
            ml_dsa_65_sig,
        };
        if let Some(existing) = self.tickets.get(id).and_then(|ticket| ticket.operator.clone()) {
            let same = existing == incoming
                && self.tickets.get(id).is_some_and(|ticket| ticket.plan_hash == plan_hash && ticket.expires_at == expires_at);
            return if same { self.tickets.get(id).ok_or("signature rejected") } else { Err("already signed") };
        }
        if !operator_seal_verifies(id, plan_hash, expires_at, operator_id, key_id, &self.ed_pub, &self.ml_pub, ed_sig, ml_sig) {
            return Err("signature rejected");
        }
        let ticket = self.tickets.entry(id.to_owned()).or_insert_with(|| Ticket {
            id: id.to_owned(),
            plan_hash: String::new(),
            expires_at: 0,
            operator: None,
            insights: Vec::new(),
        });
        ticket.plan_hash = plan_hash.to_owned();
        ticket.expires_at = expires_at;
        ticket.operator = Some(incoming);
        self.tickets.get(id).ok_or("signature rejected")
    }
}

/// Tools the MCP surface may advertise. `sign_ticket` is not here.
pub const MCP_TOOLS: &[&str] = &[
    "get_ticket",
    "get_position",
    "get_artifacts",
    "get_ledger_summary",
    "get_desk_state",
    "get_usdc_quote",
    "submit_insight",
];

/// True when the advertised list could sign.
pub fn mcp_offers_sign() -> bool {
    MCP_TOOLS.iter().any(|tool| *tool == "sign_ticket" || tool.starts_with("sign_"))
}

/// Desk state a bot may read. It does not include a key, a payload, or a ticket seal.
pub fn desk_state() -> &'static str {
    let signed = std::hint::black_box(ADR_0010_SIGNED);
    let recorded = std::hint::black_box(TESTNET_CYCLE_RECORDED);
    if signed && recorded {
        "cycle=recorded network=mainnet hsm=unopened"
    } else {
        "cycle=closed"
    }
}

/// Path id: one segment, no dots.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.contains('/')
        && !id.contains('.')
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Decode even-length hex. Odd length and non-hex return None.
pub fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let hi = nibble(bytes[index])?;
        let lo = nibble(bytes[index + 1])?;
        out.push((hi << 4) | lo);
        index += 2;
    }
    Some(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// SHA-256 hex. Used for signature and output hashes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hash_ok(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn insight_ok(insight: &AgentInsight) -> bool {
    MODELS.contains(&insight.model.as_str())
        && hash_ok(&insight.prompt_hash)
        && hash_ok(&insight.input_hash)
        && hash_ok(&insight.output_hash)
        && hash_ok(&insight.raw_hash)
        && insight.output_hash == sha256_hex(insight.output.as_bytes())
        && !insight.output.contains('\r')
        && !insight.output.contains('\0')
        && token_ok(&insight.prompt_template_id)
        && token_ok(&insight.prompt_template_version)
        && token_ok(&insight.schema_id)
        && insight.tool_result_hashes.len() <= 8
        && insight.tool_result_hashes.iter().all(|hash| hash_ok(hash))
}

fn token_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.contains('\r')
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;
    use adapter_integrity::crypto;
    use domain_execution::plan_runner::ticket_jcs;

    fn insight(output: &str) -> AgentInsight {
        AgentInsight {
            model: "configured".into(),
            prompt_hash: "ab".repeat(32),
            input_hash: "cd".repeat(32),
            output: output.into(),
            output_hash: sha256_hex(output.as_bytes()),
            raw_hash: "ef".repeat(32),
            structured_outputs: false,
            tool_result_hashes: Vec::new(),
            prompt_template_id: "assess".into(),
            prompt_template_version: "1".into(),
            schema_id: "assess-v1".into(),
            ts: 1,
        }
    }

    fn arm(id: &str, plan_hash: &str, expires_at: u64) -> (Desk, OperatorSeal) {
        let (public_key, private_key) = crypto::gen_keypair().expect("keygen");
        let preimage = ticket_jcs(id, plan_hash, "owner", expires_at).expect("jcs");
        let digest = sha256_hex(&preimage);
        let signature = crypto::sign_sha256_hybrid(&private_key, &digest).expect("seal");
        let ed = decode_hex(&signature.ed25519).expect("ed");
        let ml = decode_hex(&signature.ml_dsa_65).expect("ml");
        let mut ed25519_sig = [0u8; 64];
        let mut ml_dsa_65_sig = [0u8; ML_DSA_65_SIG_LEN];
        ed25519_sig.copy_from_slice(&ed);
        ml_dsa_65_sig.copy_from_slice(&ml);
        let seal = OperatorSeal {
            operator_id: "owner".into(),
            key_id: public_key.key_id.clone(),
            ed25519_sig,
            ml_dsa_65_sig,
        };
        let desk = Desk::with_operator_keys(decode_hex(&public_key.ed25519).expect("ed pub"), decode_hex(&public_key.ml_dsa_65).expect("ml pub"));
        (desk, seal)
    }

    #[test]
    fn insight_does_not_arm_and_format_bytes_do_not_sign() {
        let mut desk = Desk::new();
        let ticket = desk.add_insight("t1", insight("hold")).expect("insight");
        assert!(!ticket.armed(&[], &[]));
        assert!(!desk.is_armed("t1"));
        let rejected = desk.sign("t1", &"ab".repeat(32), "owner", "key", 10, &[0xef; 64], &[0; ML_DSA_65_SIG_LEN]);
        assert_eq!(rejected, Err("operator key is not configured"));
        assert!(!desk.is_armed("t1"));
        assert!(!mcp_offers_sign());
        assert!(!MCP_TOOLS.contains(&"sign_ticket"));
    }

    #[test]
    fn a_real_seal_arms_and_a_different_resign_is_refused() {
        let plan_hash = "ab".repeat(32);
        let (mut desk, seal) = arm("t1", &plan_hash, 1_900_000_100);
        let zeros = desk.sign("t1", &plan_hash, "owner", &seal.key_id, 1_900_000_100, &[0; 64], &[0; ML_DSA_65_SIG_LEN]);
        assert_eq!(zeros, Err("signature rejected"));
        assert!(!desk.is_armed("t1"));
        {
            let signed = desk
                .sign("t1", &plan_hash, "owner", &seal.key_id, 1_900_000_100, &seal.ed25519_sig, &seal.ml_dsa_65_sig)
                .expect("real seal");
            assert_eq!(signed.plan_hash, plan_hash);
        }
        assert!(desk.is_armed("t1"));
        {
            let again = desk
                .sign("t1", &plan_hash, "owner", &seal.key_id, 1_900_000_100, &seal.ed25519_sig, &seal.ml_dsa_65_sig)
                .expect("same bytes");
            assert_eq!(again.id, "t1");
        }
        assert!(desk.is_armed("t1"));
        let mut flipped = seal.ed25519_sig;
        flipped[0] ^= 0x01;
        assert_eq!(
            desk.sign("t1", &plan_hash, "owner", &seal.key_id, 1_900_000_100, &flipped, &seal.ml_dsa_65_sig),
            Err("already signed")
        );
    }

    #[test]
    fn insight_cap_and_model_allowlist_hold() {
        let mut desk = Desk::new();
        for _ in 0..INSIGHT_CAP {
            desk.add_insight("t1", insight("hold")).expect("under cap");
        }
        assert_eq!(desk.add_insight("t1", insight("hold")), Err("insight cap"));
        let mut bad = insight("hold");
        bad.model = "unlisted".into();
        assert_eq!(desk.add_insight("t2", bad), Err("insight rejected"));
    }
}
