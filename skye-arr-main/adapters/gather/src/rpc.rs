//! JSON-RPC bodies for the fire lines and for an already-signed submit.
//!
//! `chainrpc` is not a crate. Reads are the methods the desk already polls.
//! Submits are the three signed payloads the live client already accepts:
//! `eth_sendRawTransaction`, Bitcoin `sendrawtransaction`, and Solana
//! `sendTransaction`. ASCII case does not matter on the way in. The body always
//! uses that canonical spelling.
//!
//! `eth_sendTransaction` is not one of them. That method asks the node to sign.
//! `eth_RawTransaction` is not a method. Neither is built.

use crate::GatherError;

const READS: &[&str] = &[
    "eth_blockNumber",
    "eth_getBalance",
    "eth_call",
    "eth_getCode",
    "eth_getTransactionCount",
    "eth_gasPrice",
    "eth_getBlockByNumber",
    "getBalance",
    "getSlot",
    "getHealth",
    "getblockchaininfo",
    "getblockcount",
];

const SUBMITS: &[&str] = &[
    "eth_sendRawTransaction",
    "sendrawtransaction",
    "sendTransaction",
];

/// A JSON-RPC 2.0 read. A signed submit is [`rpc_submit_body`], not this.
pub fn rpc_read_body(method: &str, params_json: &str) -> Result<String, GatherError> {
    let canonical = canonical(method, READS)?;
    body(canonical, params_json)
}

/// A JSON-RPC 2.0 submit of one already-signed payload.
///
/// Ethereum and Bitcoin take a one-element JSON string array. Solana
/// `sendTransaction` defaults to base58, so a base64 payload is rewritten to
/// `["<payload>",{"encoding":"base64"}]`. The payload cannot close the object
/// early.
pub fn rpc_submit_body(method: &str, params_json: &str) -> Result<String, GatherError> {
    let canonical = canonical(method, SUBMITS)?;
    if canonical == "sendTransaction" {
        let payload = solana_payload(params_json).ok_or(GatherError::RpcRefused)?;
        let params = format!(r#"["{payload}",{{"encoding":"base64"}}]"#);
        return body(canonical, &params);
    }
    if !one_payload(params_json) {
        return Err(GatherError::RpcRefused);
    }
    body(canonical, params_json)
}

fn canonical<'a>(method: &str, names: &'a [&str]) -> Result<&'a str, GatherError> {
    names
        .iter()
        .copied()
        .find(|name| name.eq_ignore_ascii_case(method))
        .ok_or(GatherError::RpcRefused)
}

fn body(method: &str, params_json: &str) -> Result<String, GatherError> {
    if !params_json.starts_with('[') || !params_json.ends_with(']') {
        return Err(GatherError::RpcRefused);
    }
    if params_json
        .bytes()
        .any(|byte| matches!(byte, b'\n' | b'\r' | 0))
    {
        return Err(GatherError::RpcRefused);
    }
    Ok(format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params_json}}}"#
    ))
}

fn one_payload(params_json: &str) -> bool {
    payload_inner(params_json).is_some()
}

fn solana_payload(params_json: &str) -> Option<&str> {
    if let Some(inner) = payload_inner(params_json) {
        return Some(inner);
    }
    let inner = params_json
        .strip_prefix("[\"")?
        .strip_suffix(r#"",{"encoding":"base64"}]"#)?;
    payload_ok(inner).then_some(inner)
}

fn payload_inner(params_json: &str) -> Option<&str> {
    let inner = params_json
        .strip_prefix("[\"")
        .and_then(|rest| rest.strip_suffix("\"]"))?;
    payload_ok(inner).then_some(inner)
}

fn payload_ok(inner: &str) -> bool {
    !inner.is_empty()
        && inner.len() <= 131_072
        && inner.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_balance_read_is_built_and_a_node_signed_send_is_not() {
        let body = rpc_read_body(
            "ETH_GETBALANCE",
            r#"["0x21f613f5a46c992724a1b98abe05429ec2a1e229","latest"]"#,
        )
        .unwrap();
        assert!(body.contains("\"method\":\"eth_getBalance\""));
        assert!(!body.contains("ETH_GETBALANCE"));
        assert!(rpc_read_body("eth_sendRawTransaction", r#"["0xabc"]"#).is_err());
        assert!(rpc_read_body("eth_getBalance", r#"{"to":"0x1"}"#).is_err());
        assert!(rpc_submit_body("eth_sendTransaction", r#"["0xabc"]"#).is_err());
        assert!(rpc_submit_body("eth_RawTransaction", r#"["0xabc"]"#).is_err());
        let submit = rpc_submit_body("ETH_SENDRAWTRANSACTION", r#"["0xabc"]"#).unwrap();
        assert!(submit.contains("\"method\":\"eth_sendRawTransaction\""));
        assert!(submit.contains("0xabc"));
        assert!(
            rpc_submit_body("SendRawTransaction", r#"["abcd"]"#)
                .unwrap()
                .contains("sendrawtransaction")
        );
        let solana = rpc_submit_body("sendtransaction", r#"["AQID+w=="]"#).unwrap();
        assert!(solana.contains("sendTransaction"));
        assert!(solana.contains(r#"["AQID+w==",{"encoding":"base64"}]"#));
        let already = rpc_submit_body(
            "sendTransaction",
            r#"["AQID+w==",{"encoding":"base64"}]"#,
        )
        .unwrap();
        assert!(already.contains(r#"["AQID+w==",{"encoding":"base64"}]"#));
        assert!(rpc_submit_body("eth_sendRawTransaction", r#"["0xab\"c"]"#).is_err());
    }
}
