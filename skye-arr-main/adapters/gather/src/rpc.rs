//! Read-only JSON-RPC bodies.
//!
//! `chainrpc` is not a crate. These are the reads the desk already makes
//! (`eth_getBalance`, `getBalance`, and the block tip). A method that sends
//! or signs is not built. The caller dials the body through the existing
//! client after [`crate::admit`].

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

/// A JSON-RPC 2.0 request whose method is on the read allowlist.
///
/// `params_json` must be a JSON array. The method name is one of [`READS`],
/// so it cannot close the object early.
pub fn rpc_read_body(method: &str, params_json: &str) -> Result<String, GatherError> {
    if !READS.contains(&method) {
        return Err(GatherError::RpcRefused);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_balance_read_is_built_and_a_send_is_not() {
        let body = rpc_read_body(
            "eth_getBalance",
            r#"["0x21f613f5a46c992724a1b98abe05429ec2a1e229","latest"]"#,
        )
        .unwrap();
        assert!(body.contains("eth_getBalance"));
        assert!(rpc_read_body("eth_sendRawTransaction", r#"["0xabc"]"#).is_err());
        assert!(rpc_read_body("eth_getBalance", r#"{"to":"0x1"}"#).is_err());
        assert!(rpc_read_body("sendRawTransaction", "[]").is_err());
    }
}
