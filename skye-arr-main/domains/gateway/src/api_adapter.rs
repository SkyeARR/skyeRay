//! In-process client of [`crate::skyear_api`]. The desk binary does not bind a socket here.
//!
//! Every call goes through `handle`, so the operator grant, the body filter,
//! and the route table stay the ones the API already enforces.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::skyear_api::{ApiError, ApiPolicy, Journal, Method, Request, Response, Value, skyear_api};

/// Typed caller. It does not add a second auth path.
pub struct ApiAdapter {
    inner: skyear_api,
}

impl ApiAdapter {
    /// Start the dispatch core. Fails when the policy has no key or a short grant.
    pub fn open(journal: Arc<dyn Journal>, policy: ApiPolicy) -> Result<Self, ApiError> {
        let inner = skyear_api::new(journal, policy)?;
        inner.start_api()?;
        Ok(Self { inner })
    }

    /// One request. Status and body are the API's.
    pub fn handle(&self, request: &Request) -> Response {
        self.inner.handle(request)
    }

    /// Operator quote for 1000 USDC on Sepolia. The body carries no caller text.
    pub fn quote_1000(&self, authorization: &str, grant: &str) -> Response {
        let mut request = request_post("/api/usdc/quote", authorization);
        request.operator_grant = Some(grant.to_owned());
        self.handle(&request)
    }

    /// MCP `tools/call`. `sign_ticket` is refused by the API. Insight does not arm.
    pub fn mcp_tool(&self, authorization: &str, tool: &str) -> Response {
        let mut request = request_post("/mcp", authorization);
        request.body.insert("rpc_method".into(), Value::Text("tools/call".into()));
        request.body.insert("tool".into(), Value::Text(tool.to_owned()));
        self.handle(&request)
    }
}

fn request_post(path: &str, authorization: &str) -> Request {
    Request {
        method: Method::Post,
        path: path.to_owned(),
        authorization: Some(format!("Bearer {authorization}")),
        operator_grant: None,
        correlation_id: "adapter".into(),
        body_bytes: 0,
        receive_elapsed: std::time::Duration::from_millis(1),
        header_bytes: 32,
        body: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Noop;
    impl Journal for Noop {
        fn append(&self, _event: &crate::skyear_api::JournalEvent) -> Result<(), ApiError> {
            Ok(())
        }
    }

    fn adapter() -> ApiAdapter {
        let policy = ApiPolicy {
            api_key: Some("test-key".into()),
            operator_grant: Some("test-grant-with-at-least-32-bytes-long".into()),
            operator_grant_expires_at: 4_000_000_000,
            operator_grant_scope: "read".into(),
            ..ApiPolicy::default()
        };
        ApiAdapter::open(Arc::new(Noop), policy).expect("adapter")
    }

    #[test]
    fn the_adapter_quote_is_typed_and_the_bot_tool_does_not_sign() {
        let api = adapter();
        let missing = api.quote_1000("test-key", "wrong");
        assert_eq!(missing.status, 403);
        let quote = api.quote_1000("test-key", "test-grant-with-at-least-32-bytes-long");
        assert_eq!(quote.status, 200);
        assert!(matches!(quote.body.get("atomic"), Some(Value::Integer(1_000_000_000))));
        assert!(matches!(quote.body.get("broadcast"), Some(Value::Bool(false))));
        let sign = api.mcp_tool("test-key", "sign_ticket");
        assert_eq!(sign.status, 403);
        let insight = api.mcp_tool("test-key", "submit_insight");
        assert_eq!(insight.status, 200);
        assert!(matches!(insight.body.get("armed"), Some(Value::Bool(false))));
    }
}
