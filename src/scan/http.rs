//! Minimal plain-HTTP header fetch (std only, v0.1 scope).
//!
//! HTTPS needs a TLS stack (rustls) — that is roadmap step S2, see
//! docs/ROADMAP.md. Until then an https target still gets TCP checks plus
//! an explicit `https_pending` info finding, never silent guessing.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone, Default)]
pub struct HttpInfo {
    pub status_line: String,
    /// (lowercased name, value) pairs, duplicates kept (Set-Cookie matters).
    pub headers: Vec<(String, String)>,
}

/// Fetch `GET /` over plain HTTP and parse the response headers.
/// Returns `None` for non-http schemes or any connection failure.
pub fn fetch_headers(target: &Url, timeout: Duration) -> Option<HttpInfo> {
    if target.scheme() != "http" {
        return None;
    }
    let host = target.host_str()?;
    let port = target.port_or_known_default().unwrap_or(80);

    let mut stream = TcpStream::connect(format!("{host}:{port}")).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;

    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Veloscan/0.1 (authorised lab scan)\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;

    let mut buf = vec![0u8; 16384];
    let n = stream.read(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf[..n]).to_string();

    let mut lines = text.lines();
    let status_line = lines.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_lowercase(), value.trim().to_string()));
        }
    }
    Some(HttpInfo {
        status_line,
        headers,
    })
}

impl HttpInfo {
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|(n, _)| n == name)
    }
}
