//! Deterministic checks: HTTP headers → findings. Pure functions, trivial
//! to unit-test, and instant — this is the layer that replaces AI guessing.

use crate::model::Finding;
use crate::scan::http::HttpInfo;

/// Security headers every public site should send.
pub const SECURITY_HEADERS: [&str; 5] = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
];

/// Evaluate one fetched response into findings.
pub fn evaluate_headers(target: &str, info: &HttpInfo) -> Vec<Finding> {
    let mut findings = Vec::new();

    for header in SECURITY_HEADERS {
        if !info.has(header) {
            findings.push(Finding::new(
                "missing_security_header",
                target,
                "low",
                format!("header missing: {header} (status: {})", info.status_line),
                1.0,
            ));
        }
    }

    if let Some(server) = info.get_all("server").first() {
        findings.push(Finding::new(
            "server_version_disclosure",
            target,
            "info",
            format!("Server: {server}"),
            1.0,
        ));
    }

    if let Some(powered) = info.get_all("x-powered-by").first() {
        findings.push(Finding::new(
            "server_version_disclosure",
            target,
            "info",
            format!("X-Powered-By: {powered}"),
            1.0,
        ));
    }

    for cookie in info.get_all("set-cookie") {
        let lower = cookie.to_lowercase();
        let missing: Vec<&str> = ["secure", "httponly", "samesite"]
            .iter()
            .filter(|flag| !lower.contains(**flag))
            .copied()
            .collect();
        if !missing.is_empty() {
            findings.push(Finding::new(
                "cookie_missing_flags",
                target,
                "low",
                format!("Set-Cookie lacks {}: {}", missing.join(", "), cookie),
                1.0,
            ));
        }
    }

    findings
}

/// Open-port findings are informational in v0.1: an open port alone is
/// normal (80/443). The chain layer decides when a port becomes interesting.
pub fn port_findings(host: &str, open_ports: &[u16]) -> Vec<Finding> {
    open_ports
        .iter()
        .map(|port| {
            Finding::new(
                "open_port",
                &format!("{host}:{port}"),
                "info",
                format!("TCP connect succeeded on port {port}"),
                1.0,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HttpInfo {
        HttpInfo {
            status_line: "HTTP/1.1 200 OK".to_string(),
            headers: vec![
                ("server".to_string(), "TestServer/1.0".to_string()),
                ("set-cookie".to_string(), "session=abc; Path=/".to_string()),
            ],
        }
    }

    #[test]
    fn flags_missing_headers_and_cookie_flags() {
        let findings = evaluate_headers("http://127.0.0.1:8000", &sample());
        assert!(findings.iter().any(|f| f.kind == "missing_security_header"));
        assert!(findings.iter().any(|f| f.kind == "cookie_missing_flags"));
        assert!(findings
            .iter()
            .any(|f| f.kind == "server_version_disclosure"));
    }
}
