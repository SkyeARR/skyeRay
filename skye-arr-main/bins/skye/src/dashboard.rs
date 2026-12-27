//! Loopback dashboard. It does not sign, decrypt, or broadcast.
//!
//! The page is static. The API reads policy and the pending-approval directory.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::approval::{Book, compile_query};
use crate::production::LivePolicy;

const PAGE: &str = include_str!("../dashboard.html");

/// Bind loopback, print the URL, and serve until the process is stopped.
pub(crate) fn serve() -> i32 {
    let token = match session_token() {
        Ok(token) => token,
        Err(err) => {
            eprintln!("[skye] dashboard token: {err}");
            return 2;
        }
    };
    let listener = match TcpListener::bind("127.0.0.1:8741") {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("[skye] dashboard bind 127.0.0.1:8741: {err}");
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
    println!("send=closed");
    let _ = Command::new("xdg-open").arg(&url).spawn();
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let token = token.clone();
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
            let _ = handle(&mut stream, &token, port);
        });
    }
    0
}

fn handle(stream: &mut TcpStream, token: &str, port: u16) -> Result<(), String> {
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
            host_ok = value == format!("127.0.0.1:{port}") || value == format!("localhost:{port}");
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
    if method == "GET" && path == "/" {
        return write_response(stream, 200, "text/html; charset=utf-8", PAGE);
    }
    if !tokens_match(token, &bearer) {
        return write_response(stream, 401, "application/json", "{\"error\":\"token\"}");
    }
    let body = if content_length > 0 && content_length <= 4096 {
        text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned()
    } else {
        String::new()
    };
    let book = book()?;
    match (method, path) {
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

fn book() -> Result<Book, String> {
    let dir = std::env::var("SKYE_APPROVAL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(".skye/approvals"));
    Book::open(dir).map_err(|err| format!("{err:?}"))
}

fn stream_desk(stream: &mut TcpStream) -> Result<(), String> {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n";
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
        "{{\"approvals\":{approvals},\"as_of_unix\":{now},\"blockers\":{blockers},\"bundles\":\"none\",\"chain\":\"not-checked\",\"evidence\":\"UNVERIFIED\",\"factors\":[\"typed confirmation\",\"ed25519+ml-dsa-65\"],\"hsm\":\"not-opened\",\"landlock\":\"not-probed\",\"mode\":{mode},\"owner\":{owner},\"pending_count\":{pending},\"pnl\":\"locked\",\"prices\":\"not-dialed\",\"replay\":\"off\",\"send\":\"closed\",\"session\":\"WORKING\",\"shred\":\"not-attached\",\"storage\":\"writable\",\"zfs\":\"not-run\"}}",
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
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ if ch.is_control() => out.push(' '),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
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

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    kind: &str,
    body: &str,
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|err| err.to_string())?;
    stream
        .write_all(body.as_bytes())
        .map_err(|err| err.to_string())?;
    Ok(())
}
