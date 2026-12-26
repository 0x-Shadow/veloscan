//! Header fetch: plain HTTP via std (zero deps, instant), HTTPS via reqwest
//! (rustls). Redirects are never followed — a redirect is itself a signal,
//! and following it could leave the authorised scope.

use crate::scope::ScopePolicy;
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

/// Fetch `GET /` headers. HTTP goes through std TCP (no client overhead);
/// HTTPS goes through a rustls-backed reqwest client built per call —
/// called rarely (once per step), so the tiny setup cost is irrelevant.
pub fn fetch_headers(target: &Url, timeout: Duration, scope: &ScopePolicy) -> Option<HttpInfo> {
    if !scope.allows_url(target) {
        return None;
    }
    if target.scheme() == "https" {
        return fetch_headers_https(target, timeout);
    }
    if target.scheme() != "http" {
        return None;
    }
    let host = target.host_str()?;
    let port = target.port_or_known_default().unwrap_or(80);

    let mut stream = TcpStream::connect(format!("{host}:{port}")).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;

    let path = if target.path().is_empty() {
        "/"
    } else {
        target.path()
    };
    let path_and_query = match target.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    let request = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Veloscan/0.3 (authorised lab scan)\r\nConnection: close\r\n\r\n"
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

fn fetch_headers_https(target: &Url, timeout: Duration) -> Option<HttpInfo> {
    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Veloscan/0.1 (authorised lab scan)")
        .build()
        .ok()?;
    let response = client.get(target.clone()).send().ok()?;
    let status_line = response.status().to_string();
    let mut headers = Vec::new();
    for (name, value) in response.headers().iter() {
        headers.push((
            name.as_str().to_lowercase(),
            value.to_str().unwrap_or_default().to_string(),
        ));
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
