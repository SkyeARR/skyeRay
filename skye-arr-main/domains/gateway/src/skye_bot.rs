//! Grok Bot connector. It reads the policy artifact and calls [`crate::api_adapter`].
//!
//! The bot holds no key. `sign_ticket` is not a tool. `submit_insight` cannot arm.

use crate::api_adapter::ApiAdapter;
use crate::skyear_api::Value;

/// Policy text. A change that arms the bot or adds a sign tool fails [`policy_holds`].
pub const POLICY_TEXT: &str = include_str!("../../../policy/grok-bot.yaml");

/// True when the artifact still refuses execution, payment, a sign tool, and arming.
pub fn policy_holds() -> bool {
    let text = POLICY_TEXT;
    text.contains("bot_account_id:")
        && text.contains("enterprise_audit_enabled:")
        && text.contains("can_execute_role: false")
        && text.contains("insight_arms_ticket: false")
        && text.contains("sign_tool: false")
        && text.contains("payment: false")
        && text.contains("repo_write: false")
        && text.contains("kms: false")
        && text.contains("github: false")
        && text.contains("get_usdc_quote")
        && text.contains("submit_insight")
        && !text.contains("sign_ticket")
}

/// Call one tool. A name that is not in the policy, including `sign_ticket`, is refused
/// before the API is asked to sign. Insight is accepted only when the API reports `armed` false.
pub fn call_tool(adapter: &ApiAdapter, authorization: &str, tool: &str) -> Result<(), &'static str> {
    if !policy_holds() {
        return Err("bot policy rejected");
    }
    if !listed(tool) {
        return Err("bot cannot sign");
    }
    let response = adapter.mcp_tool(authorization, tool);
    if response.status != 200 {
        return Err("bot tool refused");
    }
    if tool == "submit_insight" {
        match response.body.get("armed") {
            Some(Value::Bool(false)) => Ok(()),
            _ => Err("insight armed"),
        }
    } else {
        Ok(())
    }
}

/// A live connector needs an owner-supplied account id and enterprise audit.
/// An empty account id is not filled in here.
pub fn live_connector_allowed() -> bool {
    let account = POLICY_TEXT.lines().find_map(|line| line.strip_prefix("bot_account_id:"));
    let audit = POLICY_TEXT.lines().any(|line| line.trim() == "enterprise_audit_enabled: true");
    matches!(account, Some(value) if !value.trim().trim_matches('"').is_empty() && audit)
}

fn listed(tool: &str) -> bool {
    POLICY_TEXT.lines().any(|line| line == format!("  - {tool}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skyear_api::{ApiPolicy, Journal, ApiError};
    use std::sync::Arc;

    struct Noop;
    impl Journal for Noop {
        fn append(&self, _event: &crate::skyear_api::JournalEvent) -> Result<(), ApiError> {
            Ok(())
        }
    }

    #[test]
    fn the_policy_refuses_a_sign_tool_and_insight_does_not_arm() {
        assert!(policy_holds());
        assert!(!live_connector_allowed());
        let policy = ApiPolicy {
            api_key: Some("test-key".into()),
            operator_grant: Some("test-grant-with-at-least-32-bytes-long".into()),
            operator_grant_expires_at: 4_000_000_000,
            ..ApiPolicy::default()
        };
        let adapter = ApiAdapter::open(Arc::new(Noop), policy).expect("adapter");
        assert_eq!(call_tool(&adapter, "test-key", "sign_ticket"), Err("bot cannot sign"));
        assert_eq!(call_tool(&adapter, "test-key", "submit_insight"), Ok(()));
        assert_eq!(call_tool(&adapter, "test-key", "get_usdc_quote"), Ok(()));
    }
}
