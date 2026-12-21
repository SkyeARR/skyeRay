//! In-process HTTPS reads for the confined desk.
//!
//! The trading Landlock ruleset grants TCP connect on port 443 and does not
//! grant execute. A `curl` child cannot start there. These helpers use the
//! desk rustls client.

use std::time::Duration;

/// GET one `https://` URL and return the body text.
pub(crate) fn get(url: &str) -> Option<String> {
    let host = adapter_gather::host_key(url)?;
    let _permit = adapter_gather::admit(host).ok()?;
    let (origin, path) = split(url)?;
    let endpoint = adapter_jsonrpc::HttpsEndpoint::connect(&origin)
        .ok()?
        .with_deadline(Duration::from_secs(12))
        .ok()?;
    let body = endpoint.get(&path).ok()?;
    String::from_utf8(body).ok()
}

/// POST one allowlisted JSON-RPC read and return the result text.
pub(crate) fn rpc(origin: &str, method: &str, params: &str) -> Option<String> {
    let host = adapter_gather::host_key(origin)?;
    let _permit = adapter_gather::admit(host).ok()?;
    let endpoint = adapter_jsonrpc::HttpsEndpoint::connect(origin)
        .ok()?
        .with_deadline(Duration::from_secs(12))
        .ok()?;
    endpoint.call(method, params).ok()
}

fn split(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], rest[at..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() || authority.contains('@') || path.contains('#') {
        return None;
    }
    let origin = if authority.contains(':') {
        format!("https://{authority}")
    } else {
        format!("https://{authority}:443")
    };
    Some((origin, path))
}
