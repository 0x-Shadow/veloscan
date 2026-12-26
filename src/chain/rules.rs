//! Chain rules v1. Each rule looks for a *combination* of findings.
//! Single findings are rarely the story — combinations are.

use crate::model::{Chain, Finding};

fn kinds(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.kind.as_str()).collect()
}

pub fn build_chains(findings: &[Finding]) -> Vec<Chain> {
    let mut chains = Vec::new();
    let present = kinds(findings);

    // Rule C-01: many missing hardening headers + version disclosure
    // means attackers learn exact software versions with no browser
    // protections in the way. Still low — but it is a real chain head.
    let missing_headers = present
        .iter()
        .filter(|k| **k == "missing_security_header")
        .count();
    let discloses = present.contains(&"server_version_disclosure");
    if missing_headers >= 3 && discloses {
        chains.push(Chain {
            title: "Hardening gaps + version disclosure".to_string(),
            severity: "low".to_string(),
            steps: vec![
                "missing_security_header".to_string(),
                "server_version_disclosure".to_string(),
            ],
            conclusion:
                "The site reveals exact software versions and sends few browser protections. Fix headers first, then remove version banners."
                    .to_string(),
        });
    }

    // Rule C-02: cookies without protective flags on a site that also
    // lacks content protections — session exposure chain head.
    if present.contains(&"cookie_missing_flags") && missing_headers >= 2 {
        chains.push(Chain {
            title: "Session cookie exposure path".to_string(),
            severity: "low".to_string(),
            steps: vec![
                "cookie_missing_flags".to_string(),
                "missing_security_header".to_string(),
            ],
            conclusion:
                "Session cookies lack Secure/HttpOnly/SameSite while page protections are missing. Harden cookie flags and headers together."
                    .to_string(),
        });
    }

    chains
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_findings_make_no_chains() {
        assert!(build_chains(&[]).is_empty());
    }

    #[test]
    fn hardening_combo_makes_a_chain() {
        let mut findings = vec![Finding::new(
            "server_version_disclosure",
            "http://lab",
            "info",
            "Server: Test/1",
            1.0,
        )];
        for i in 0..3 {
            findings.push(Finding::new(
                "missing_security_header",
                "http://lab",
                "low",
                format!("missing {i}"),
                1.0,
            ));
        }
        let chains = build_chains(&findings);
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].severity, "low");
    }
}
