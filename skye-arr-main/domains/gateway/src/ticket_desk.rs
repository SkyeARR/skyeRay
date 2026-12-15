//! Ticket desk for skyear_api. One operator signature arms. Insight does not.
//!
//! MCP advertises read tools and `submit_insight`. It does not advertise `sign_ticket`.

use std::collections::BTreeMap;

/// Model attachment. Not an authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentInsight {
    /// Configured model id.
    pub model: String,
    /// Prompt hash.
    pub prompt_hash: String,
    /// Input hash.
    pub input_hash: String,
    /// Model text.
    pub output: String,
    /// Caller-supplied unix seconds.
    pub ts: u64,
}

/// One ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ticket {
    /// Id from the path.
    pub id: String,
    /// Operator signature hex. Absent means disarmed.
    pub operator_signature: Option<String>,
    /// Insights in arrival order.
    pub insights: Vec<AgentInsight>,
}

impl Ticket {
    /// True only when an operator signature is stored.
    pub fn armed(&self) -> bool {
        match &self.operator_signature {
            Some(signature) => signature_ok(signature),
            None => false,
        }
    }
}

/// In-memory tickets. Not a database.
#[derive(Clone, Debug, Default)]
pub struct Desk {
    tickets: BTreeMap<String, Ticket>,
}

impl Desk {
    /// Empty desk.
    pub fn new() -> Self {
        Self { tickets: BTreeMap::new() }
    }

    /// Read a ticket.
    pub fn get(&self, id: &str) -> Option<&Ticket> {
        self.tickets.get(id)
    }

    /// Store an insight. Creates the ticket if needed. Does not arm it.
    pub fn add_insight(&mut self, id: &str, insight: AgentInsight) -> Result<&Ticket, &'static str> {
        if !id_ok(id) || !hash_ok(&insight.prompt_hash) || !hash_ok(&insight.input_hash) || insight.model.is_empty() {
            return Err("insight rejected");
        }
        let ticket = self.tickets.entry(id.to_owned()).or_insert_with(|| Ticket {
            id: id.to_owned(),
            operator_signature: None,
            insights: Vec::new(),
        });
        ticket.insights.push(insight);
        self.tickets.get(id).ok_or("insight rejected")
    }

    /// Operator signature. This is the only arming path.
    pub fn sign(&mut self, id: &str, signature: &str) -> Result<&Ticket, &'static str> {
        if !id_ok(id) || !signature_ok(signature) {
            return Err("signature rejected");
        }
        let ticket = self.tickets.entry(id.to_owned()).or_insert_with(|| Ticket {
            id: id.to_owned(),
            operator_signature: None,
            insights: Vec::new(),
        });
        ticket.operator_signature = Some(signature.to_owned());
        self.tickets.get(id).ok_or("signature rejected")
    }
}

/// Tools the MCP surface may advertise. `sign_ticket` is not here.
pub const MCP_TOOLS: &[&str] = &[
    "get_ticket",
    "get_position",
    "get_artifacts",
    "get_ledger_summary",
    "submit_insight",
];

/// True when the advertised list could sign.
pub fn mcp_offers_sign() -> bool {
    MCP_TOOLS.iter().any(|tool| *tool == "sign_ticket" || tool.starts_with("sign_"))
}

/// Path id: one segment, no dots.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.contains('/')
        && !id.contains('.')
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn signature_ok(signature: &str) -> bool {
    signature.len() >= 64 && signature.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn hash_ok(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insight_does_not_arm_and_sign_is_not_an_mcp_tool() {
        let mut desk = Desk::new();
        let insight = AgentInsight {
            model: "configured".into(),
            prompt_hash: "ab".repeat(32),
            input_hash: "cd".repeat(32),
            output: "hold".into(),
            ts: 1,
        };
        let ticket = desk.add_insight("t1", insight).expect("insight");
        assert!(!ticket.armed());
        let signed = desk.sign("t1", &"ef".repeat(32)).expect("sign");
        assert!(signed.armed());
        assert!(!mcp_offers_sign());
        assert!(!MCP_TOOLS.contains(&"sign_ticket"));
    }
}
