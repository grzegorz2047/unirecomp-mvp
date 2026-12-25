//! Minimal pure-Rust HTTP/1.1 POST client for local OpenAI-compatible & Ollama endpoints.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use ur_core::json::{parse_json, JsonValue};

#[derive(Debug, Clone)]
pub struct HttpUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl HttpUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let rest = if let Some(r) = raw.strip_prefix("http://") {
            r
        } else if raw.starts_with("https://") {
            return Err("HTTPS endpoints are not supported without TLS crate; use local http:// (e.g. http://127.0.0.1:11434/v1/chat/completions)".into());
        } else {
            raw
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let end = stripped.find(']').ok_or_else(|| "invalid IPv6 host".to_string())?;
            let h = stripped[..end].to_string();
            let p = stripped[end + 1..]
                .strip_prefix(':')
                .map(|s| s.parse::<u16>())
                .transpose()
                .map_err(|e| format!("invalid port: {e}"))?
                .unwrap_or(80);
            (h, p)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p.parse::<u16>().map_err(|e| format!("invalid port '{p}': {e}"))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), 80)
        };
        if host.is_empty() {
            return Err("empty host in endpoint URL".into());
        }
        Ok(Self { host, port, path })
    }
}

pub fn post_json(
    url: &str,
    body: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let parsed = HttpUrl::parse(url)?;
    let addr = format!("{}:{}", parsed.host, parsed.port);
    let mut stream =
        TcpStream::connect(&addr).map_err(|e| format!("failed to connect to {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        parsed.path,
        parsed.host,
        parsed.port,
        body.len()
    );
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("failed to write HTTP request: {e}"))?;

    let mut resp_bytes = Vec::new();
    stream
        .read_to_end(&mut resp_bytes)
        .map_err(|e| format!("failed to read HTTP response: {e}"))?;

    let header_end = find_header_end(&resp_bytes)
        .ok_or_else(|| "malformed HTTP response (missing CRLFCRLF)".to_string())?;
    let head = String::from_utf8_lossy(&resp_bytes[..header_end]);
    let raw_body = &resp_bytes[header_end + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: '{status_line}'"))?;

    let is_chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let decoded = if is_chunked {
        decode_chunked(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok((status_code, String::from_utf8_lossy(&decoded).to_string()))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "invalid chunked encoding (missing size CRLF)".to_string())?;
        let size_line = String::from_utf8_lossy(&data[..crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|e| format!("invalid chunk size '{size_hex}': {e}"))?;
        data = &data[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len + 2 {
            return Err("truncated HTTP chunk payload".into());
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len + 2..];
    }
    Ok(out)
}

pub fn request_local_ai_review(
    endpoint: &str,
    model: &str,
    api_key: Option<&str>,
    prompt: &str,
) -> Result<String, String> {
    let payload = JsonValue::obj(vec![
        ("model", JsonValue::String(model.to_string())),
        (
            "messages",
            JsonValue::Array(vec![
                JsonValue::obj(vec![
                    ("role", JsonValue::String("system".into())),
                    (
                        "content",
                        JsonValue::String(
                            "You are a systems engineer reviewing UniRecomp binary lifting and HLE/MMIO shims. Give concise, concrete Rust suggestions.".into(),
                        ),
                    ),
                ]),
                JsonValue::obj(vec![
                    ("role", JsonValue::String("user".into())),
                    ("content", JsonValue::String(prompt.to_string())),
                ]),
            ]),
        ),
        ("temperature", JsonValue::Number(0.2)),
    ]);

    let (status, body) = post_json(endpoint, &payload.to_json_string(), api_key, Duration::from_secs(120))?;
    if !(200..300).contains(&status) {
        return Err(format!("local AI endpoint returned HTTP {status}: {body}"));
    }

    let parsed = parse_json(&body).map_err(|e| format!("failed to parse AI JSON response: {e}"))?;
    if let Some(content) = parsed
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|item| item.get("message"))
        .and_then(|msg| msg.get("content"))
        .and_then(|s| s.as_str())
    {
        return Ok(content.to_string());
    }
    // Native Ollama `/api/chat` or `/api/generate` fallback
    if let Some(content) = parsed
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(|s| s.as_str())
    {
        return Ok(content.to_string());
    }
    if let Some(content) = parsed.get("response").and_then(|s| s.as_str()) {
        return Ok(content.to_string());
    }

    Err(format!("unrecognized AI response schema: {body}"))
}
