//! Loopback dashboard. It does not sign, decrypt, approve, or broadcast.
//!
//! Bound to 127.0.0.1 only. Every JSON body is built from local files, git
//! history, or a SHA-256 this process computed. The live desk is a different
//! command.

mod assets;
mod feed;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::approval::{Book, compile_query};
use crate::production::LivePolicy;

use feed::Hub;
use serde_json::Value;

const PAGE: &str = include_str!("../dashboard.html");
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const PERMISSIONS: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()";

/// Bind loopback, print the URL, and serve until the process is stopped.
pub(crate) fn serve() -> i32 {
    let token = match session_token() {
        Ok(token) => token,
        Err(err) => {
            eprintln!("[skye] dashboard token: {err}");
            return 2;
        }
    };
    let port: u16 = std::env::var("SKYE_DASHBOARD_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8741);
    let listener = match bind_loopback(port) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("[skye] dashboard bind 127.0.0.1:{port}: {err}");
            return 2;
        }
    };
    let port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(err) => {
            eprintln!("[skye] dashboard addr: {err}");
            return 2;
        }
    };
    let url = format!("http://127.0.0.1:{port}/#token={token}");
    println!("dashboard={url}");
    println!("bind=127.0.0.1:{port}");
    println!("send=closed");
    if std::env::var("SKYE_DASHBOARD_NO_OPEN").ok().as_deref() != Some("1") {
        let _ = Command::new("xdg-open").arg(&url).spawn();
    }
    let hub = Hub::new();
    feed::spawn(Arc::clone(&hub));
    let _ = hub.start_sweep();
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let token = token.clone();
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
            let _ = handle(&mut stream, &token, port, &hub);
        });
    }
    0
}

fn bind_loopback(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
}

fn handle(stream: &mut TcpStream, token: &str, port: u16, hub: &Arc<Hub>) -> Result<(), String> {
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).map_err(|err| err.to_string())?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let mut lines = text.lines();
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let mut host_ok = false;
    let mut bearer = String::new();
    let mut content_length = 0usize;
    for line in lines.clone() {
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("host:") {
            let value = value.trim();
            host_ok = host_is_loopback(value, port);
        }
        if lower.starts_with("authorization:") {
            let value = line
                .split_once(':')
                .map(|(_, rest)| rest.trim())
                .unwrap_or("");
            bearer = value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
                .unwrap_or(value)
                .to_owned();
        }
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    if !host_ok {
        return write_response(stream, 403, "text/plain", "host refused");
    }
    if !tokens_match(token, &bearer) {
        return write_response(stream, 401, "application/json", "{\"error\":\"token\"}");
    }
    let body = if content_length > 0 && content_length <= 4096 {
        text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned()
    } else {
        String::new()
    };
    if method == "GET" && path == "/" {
        return write_response(stream, 200, "text/html; charset=utf-8", PAGE);
    }
    if method == "GET" {
        if let Some(name) = path.strip_prefix("/assets/") {
            if name.chars().any(|c| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '_')
            {
                return write_response(stream, 404, "application/json", "{\"error\":\"not found\"}");
            }
            return match assets::get(name) {
                Some(asset) => write_bytes(stream, 200, asset.mime, asset.bytes),
                None => write_response(stream, 404, "application/json", "{\"error\":\"not found\"}"),
            };
        }
    }
    let book = book()?;
    match (method, path) {
        ("GET", "/api/v1/health") => {
            write_response(stream, 200, "application/json", &health_json(hub))
        }
        ("GET", "/api/v1/snapshot") => {
            let snap = hub.snapshot();
            write_response(stream, 200, "application/json", &snap.to_string())
        }
        ("GET", "/api/v1/ledger") => {
            let ledger = hub
                .snapshot()
                .get("record")
                .and_then(|r| r.get("ledger"))
                .cloned()
                .unwrap_or(Value::Null);
            write_response(stream, 200, "application/json", &ledger.to_string())
        }
        (m, p) if m == "GET" && p.starts_with("/api/v1/ticks/") => {
            let id = p.trim_start_matches("/api/v1/ticks/");
            tick_one(stream, hub, id)
        }
        (m, p) if m == "GET" && p.starts_with("/api/v1/hashstream") => {
            hashstream(stream, hub, p)
        }
        ("POST", "/api/v1/jobs/rehash") => match hub.start_sweep() {
            Ok(()) => write_response(stream, 202, "application/json", "{\"ok\":true}"),
            Err(_) => write_response(stream, 409, "application/json", "{\"error\":\"running\"}"),
        },
        ("GET", "/api/v1/desk") => {
            write_response(stream, 200, "application/json", &desk_json(&book)?)
        }
        ("GET", "/api/v1/events") => stream_desk(stream),
        ("POST", "/api/v1/query") => {
            let text = json_field(&body, "text").unwrap_or_default();
            let payload = match compile_query(&text) {
                Ok(ast) => format!("{{\"ast\":{}}}", json_string(&ast)),
                Err(err) => format!("{{\"error\":{}}}", json_string(&err)),
            };
            write_response(stream, 200, "application/json", &payload)
        }
        ("POST", "/api/v1/approvals") => {
            let label = json_field(&body, "label").unwrap_or_else(|| "desk-plan".into());
            let hash = crate::approval::plan_hash(&label);
            let now = unix_now();
            match book.create(crate::approval::Ask {
                plan_hash: &hash,
                summary: &json_field(&body, "summary").unwrap_or_else(|| "desk plan".into()),
                what: &json_field(&body, "what").unwrap_or_else(|| "one plan".into()),
                why: &json_field(&body, "why").unwrap_or_else(|| "owner asked".into()),
                risk: &json_field(&body, "risk").unwrap_or_else(|| "cap".into()),
                expires_at: now.saturating_add(900),
                prev_approval_hash: "",
            }) {
                Ok(row) => write_response(stream, 200, "application/json", &record_json(&row)),
                Err(err) => write_response(
                    stream,
                    422,
                    "application/json",
                    &format!("{{\"error\":\"{err:?}\"}}"),
                ),
            }
        }
        ("POST", "/api/v1/approvals/bind") => {
            let id = json_field(&body, "approval_id").unwrap_or_default();
            let typed = json_field(&body, "typed_confirmation").unwrap_or_default();
            match book.bind(&id, &typed, unix_now()) {
                Ok(row) => write_response(stream, 200, "application/json", &record_json(&row)),
                Err(err) => write_response(
                    stream,
                    422,
                    "application/json",
                    &format!("{{\"error\":\"{err:?}\"}}"),
                ),
            }
        }
        _ => write_response(stream, 404, "application/json", "{\"error\":\"not found\"}"),
    }
}

fn tick_one(stream: &mut TcpStream, hub: &Arc<Hub>, id: &str) -> Result<(), String> {
    let Ok(tid) = id.parse::<u64>() else {
        return write_response(stream, 404, "application/json", "{\"error\":\"not found\"}");
    };
    let snap = hub.snapshot();
    let ticks = snap
        .get("record")
        .and_then(|r| r.get("ticks"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(row) = ticks.iter().find(|t| t.get("tick_id").and_then(Value::as_u64) == Some(tid))
    {
        return write_response(stream, 200, "application/json", &row.to_string());
    }
    write_response(stream, 404, "application/json", "{\"error\":\"not found\"}")
}

fn hashstream(stream: &mut TcpStream, hub: &Arc<Hub>, path: &str) -> Result<(), String> {
    let Some(since) = feed::parse_since(path) else {
        return write_response(stream, 400, "application/json", "{\"error\":\"since\"}");
    };
    if !hub.try_sse() {
        return write_response(stream, 503, "application/json", "{\"error\":\"streams\"}");
    }
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n{headers}Connection: keep-alive\r\n\r\n",
        headers = security_headers()
    );
    let result = (|| -> Result<(), String> {
        stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
        match hub.events_since(since) {
            Err(_) => {
                let gap = format!(
                    "event: gap\ndata: {{\"seq\":{},\"now_ms\":{}}}\n\n",
                    hub.next_seq(),
                    feed::now_ms()
                );
                stream.write_all(gap.as_bytes()).map_err(|e| e.to_string())?;
            }
            Ok(events) => {
                for ev in events {
                    write_sse(stream, "hash", &ev)?;
                }
            }
        }
        stream.flush().map_err(|e| e.to_string())?;
        let mut cursor = hub.next_seq().saturating_sub(1);
        loop {
            std::thread::sleep(Duration::from_millis(400));
            match hub.events_since(cursor) {
                Err(_) => {
                    let gap = format!(
                        "event: gap\ndata: {{\"seq\":{},\"now_ms\":{}}}\n\n",
                        hub.next_seq(),
                        feed::now_ms()
                    );
                    stream.write_all(gap.as_bytes()).map_err(|e| e.to_string())?;
                    cursor = hub.next_seq().saturating_sub(1);
                }
                Ok(events) => {
                    for ev in events {
                        if let Some(s) = ev.get("seq").and_then(Value::as_u64) {
                            cursor = s;
                        }
                        write_sse(stream, "hash", &ev)?;
                    }
                }
            }
            let beat = format!(
                "event: heartbeat\ndata: {{\"seq\":{},\"now_ms\":{}}}\n\n",
                hub.next_seq(),
                feed::now_ms()
            );
            stream.write_all(beat.as_bytes()).map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())?;
        }
    })();
    hub.end_sse();
    result
}

fn write_sse(stream: &mut TcpStream, kind: &str, ev: &Value) -> Result<(), String> {
    let data = ev.to_string();
    let seq = ev.get("seq").and_then(Value::as_u64).unwrap_or(0);
    let frame = format!("event: {kind}\nid: {seq}\ndata: {data}\n\n");
    stream.write_all(frame.as_bytes()).map_err(|e| e.to_string())
}

fn health_json(hub: &Arc<Hub>) -> String {
    let snap = hub.snapshot();
    let record = snap.get("record").and_then(|r| r.get("state")).cloned().unwrap_or(Value::from("BLOCKED"));
    let git = snap.get("git").and_then(|r| r.get("state")).cloned().unwrap_or(Value::from("BLOCKED"));
    format!(
        "{{\"as_of_ms\":{},\"record\":{},\"git\":{},\"send\":\"closed\",\"versions\":{{\"skye\":\"0.1.0\"}},\"freshness_ms\":{}}}",
        feed::now_ms(),
        record,
        git,
        std::env::var("SKYE_DASHBOARD_STALE_MS").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(60_000)
    )
}

fn host_is_loopback(value: &str, port: u16) -> bool {
    let want = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
    ];
    want.iter().any(|w| w == value)
}

fn book() -> Result<Book, String> {
    let dir = std::env::var("SKYE_APPROVAL_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(".skye/approvals"));
    Book::open(dir).map_err(|err| format!("{err:?}"))
}

fn stream_desk(stream: &mut TcpStream) -> Result<(), String> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n{headers}Connection: close\r\n\r\n",
        headers = security_headers()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|err| err.to_string())?;
    loop {
        let book = book()?;
        let payload = desk_json(&book)?;
        stream
            .write_all(format!("data: {payload}\n\n").as_bytes())
            .map_err(|err| err.to_string())?;
        stream.flush().map_err(|err| err.to_string())?;
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn desk_json(book: &Book) -> Result<String, String> {
    let policy = LivePolicy::load()?;
    let rows = book.list().map_err(|err| format!("{err:?}"))?;
    let mut approvals = String::from("[");
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            approvals.push(',');
        }
        approvals.push_str(&record_json(row));
    }
    approvals.push(']');
    let mut blockers = Vec::new();
    blockers.push("dashboard does not open the HSM".to_owned());
    blockers.push("Landlock was not probed by this process".to_owned());
    if rows.iter().any(|row| row.status == "pending") {
        blockers.push("a typed confirmation is waiting".to_owned());
    }
    let pending = rows.iter().filter(|row| row.status == "pending").count();
    Ok(format!(
        "{{\"approvals\":{approvals},\"as_of_unix\":{now},\"blockers\":{blockers},\"bundles\":\"none\",\"chain\":\"not-checked\",\"evidence\":\"UNVERIFIED\",\"factors\":[\"typed confirmation\",\"ed25519+ml-dsa-65\"],\"hsm\":\"not-opened\",\"landlock\":\"not-probed\",\"mode\":{mode},\"owner\":{owner},\"pending_count\":{pending},\"pnl\":\"LOCKED\",\"prices\":\"BLOCKED\",\"replay\":\"off\",\"send\":\"closed\",\"session\":\"WORKING\",\"shred\":\"not-attached\",\"storage\":\"writable\",\"zfs\":\"BLOCKED\"}}",
        approvals = approvals,
        now = unix_now(),
        blockers = json_list(&blockers),
        mode = json_string(&policy_mode()),
        owner = json_string(&policy.owner),
        pending = pending,
    ))
}

fn policy_mode() -> String {
    if std::env::var("SKYE_OFFLINE").ok().as_deref() == Some("1") {
        "offline".into()
    } else {
        "policy".into()
    }
}

fn record_json(row: &crate::approval::Pending) -> String {
    format!(
        "{{\"approval_id\":{},\"expires_at\":{},\"payload\":{},\"plan_hash\":{},\"risk\":{},\"status\":{},\"summary\":{},\"what\":{},\"why\":{}}}",
        json_string(&row.approval_id),
        row.expires_at,
        json_string(&row.payload),
        json_string(&row.plan_hash),
        json_string(&row.risk),
        json_string(&row.status),
        json_string(&row.summary),
        json_string(&row.what),
        json_string(&row.why),
    )
}

fn json_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&json_string(item));
    }
    out.push(']');
    out
}

fn json_string(value: &str) -> String {
    feed::json_escape(value)
}

fn json_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = body.find(&needle)? + needle.len();
    let rest = body[start..]
        .trim_start()
        .trim_start_matches(':')
        .trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push(chars.next().unwrap_or(' ')),
            '"' => return Some(out),
            _ => out.push(ch),
        }
    }
    None
}

fn tokens_match(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.bytes().zip(right.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn session_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut file = File::open("/dev/urandom").map_err(|err| err.to_string())?;
    file.read_exact(&mut bytes).map_err(|err| err.to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn security_headers() -> String {
    format!(
        "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {CSP}\r\nX-Frame-Options: DENY\r\nCross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\nPermissions-Policy: {PERMISSIONS}\r\n"
    )
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    kind: &str,
    body: &str,
) -> Result<(), String> {
    write_bytes(stream, status, kind, body.as_bytes())
}

fn write_bytes(
    stream: &mut TcpStream,
    status: u16,
    kind: &str,
    body: &[u8],
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
        body.len(),
        security_headers()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|err| err.to_string())?;
    stream.write_all(body).map_err(|err| err.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_binds_loopback_only() {
        let listener = bind_loopback(0).unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
        assert_ne!(addr.port(), 0);
    }

    #[test]
    fn the_host_header_gate() {
        assert!(host_is_loopback("127.0.0.1:8741", 8741));
        assert!(host_is_loopback("localhost:8741", 8741));
        assert!(!host_is_loopback("evil.example", 8741));
        assert!(!host_is_loopback("127.0.0.1:80", 8741));
    }

    #[test]
    fn exact_token_compare() {
        assert!(tokens_match("abc", "abc"));
        assert!(!tokens_match("abc", "abd"));
        assert!(!tokens_match("abc", "ab"));
        assert!(!tokens_match("abc", "abcd"));
    }

    #[test]
    fn csp_is_strict_and_page_has_no_inline_script_or_style() {
        assert!(CSP.contains("default-src 'self'"));
        assert!(!CSP.contains("unsafe-inline"));
        assert!(!CSP.contains("http://"));
        assert!(!CSP.contains("https://"));
        assert!(!PAGE.contains("<script>"));
        assert!(!PAGE.contains("<style>"));
        assert!(!PAGE.contains("javascript:"));
        assert!(!PAGE.contains("onclick="));
    }

    #[test]
    fn local_only_assets_with_no_secrets() {
        for name in assets::names() {
            let asset = assets::get(name).expect(name);
            let text = String::from_utf8_lossy(asset.bytes);
            assert!(!text.contains("SECRET_MARKER"), "{name}");
            assert!(!text.contains("PRIVATE KEY"), "{name}");
            assert!(!text.contains("test-owner-token"), "{name}");
            if name.ends_with(".js") || name.ends_with(".css") || name.ends_with(".html") {
                assert!(
                    !text.contains("skye-pin") && !text.contains("SKYE_PIN"),
                    "{name}"
                );
            }
        }
        assert!(assets::get("nope.js").is_none());
    }

    #[test]
    fn json_escaping() {
        let out = json_string("a\"b\\c");
        assert!(out.contains("\\\""));
        assert!(out.starts_with('"') && out.ends_with('"'));
        assert_eq!(json_string("a\\b"), "\"a\\\\b\"");
    }

    #[test]
    fn unknown_asset_names_are_absent() {
        assert!(assets::get("secret.js").is_none());
        assert!(assets::get("../dashboard.html").is_none());
    }

    #[test]
    fn since_parsing() {
        assert_eq!(feed::parse_since("/api/v1/hashstream"), Some(0));
        assert_eq!(feed::parse_since("/api/v1/hashstream?since=0"), Some(0));
        assert_eq!(feed::parse_since("/api/v1/hashstream?since=11"), Some(11));
        assert_eq!(feed::parse_since("/api/v1/hashstream?since=nope"), None);
    }
}
