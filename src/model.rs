//! Core data types shared by every layer.
//!
//! Keep this file boring: plain data, no behaviour beyond constructors.
//! Everything else (scan, chain, ai, runner, report) reads or writes these.

use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// One observed fact with its proof. A finding without evidence is not
/// allowed to exist in Veloscan: `evidence` is mandatory and human-readable.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    /// Machine-readable kind, e.g. `missing_security_header`.
    pub kind: String,
    /// Asset this finding belongs to (URL or host:port).
    pub asset: String,
    /// `info` | `low` | `medium` | `high` | `critical`
    pub severity: String,
    /// The exact observed proof (header line, port, status line).
    pub evidence: String,
    /// 0.0–1.0 confidence from the deterministic check.
    pub confidence: f32,
    /// Provenance: which engine produced this (`builtin/http`, `builtin/tcp`,
    /// `external-cli/nuclei`, …). Evidence without provenance is not trusted.
    pub provenance: String,
    /// Relation status of this observation: findings are `observed` facts.
    /// `inferred`/`hypothesis`/`validated` belong to graph edges & chains.
    pub status: String,
}

impl Finding {
    pub fn new(
        kind: &str,
        asset: &str,
        severity: &str,
        evidence: impl Into<String>,
        confidence: f32,
    ) -> Self {
        Self {
            kind: kind.to_string(),
            asset: asset.to_string(),
            severity: severity.to_string(),
            evidence: evidence.into(),
            confidence,
            provenance: "builtin".to_string(),
            status: "observed".to_string(),
        }
    }

    pub fn with_provenance(mut self, provenance: &str) -> Self {
        self.provenance = provenance.to_string();
        self
    }
}

/// A connected path of weaknesses, built by deterministic chain rules.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Chain {
    pub title: String,
    pub severity: String,
    /// Finding kinds that form this chain, in order.
    pub steps: Vec<String>,
    /// One plain-English sentence: what this chain means.
    pub conclusion: String,
}

/// The full result of one scan. This is what `--json` prints and `--out` saves.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    /// Stable per-run ID linking memory rows, graph nodes and the brief.
    pub scan_id: String,
    pub target: String,
    pub elapsed_ms: u128,
    pub open_ports: Vec<u16>,
    pub findings: Vec<Finding>,
    pub chains: Vec<Chain>,
    /// Next planned step picked by the picker (rules or LLM).
    pub next_step: Option<String>,
    /// Token-light brief rendered for the LLM picker (see ai::brief).
    /// Human JSON stays complete; the model only ever sees this compact form.
    pub llm_brief: String,
    /// Rough token estimate for `llm_brief` (~4 chars/token), so cost is visible.
    pub llm_brief_tokens: usize,
}

/// Normalise evidence for fingerprinting: lowercase, collapse whitespace,
/// mask volatile values (cookie/session/token assignments and long random
/// runs) so the SAME observation fingerprints identically across scans
/// while genuinely changed evidence still differs.
pub fn normalize_evidence(evidence: &str) -> String {
    let lower = evidence.to_lowercase();
    let mut masked = String::with_capacity(lower.len());
    let mut run = String::new();
    let flush = |run: &str, out: &mut String| {
        if run.chars().count() >= 12
            && run
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            out.push('*');
        } else {
            out.push_str(run);
        }
    };
    for token in lower.split_whitespace() {
        if let Some((key, _value)) = token.split_once('=') {
            let sensitive = ["session", "token", "cookie", "auth", "id", "key"]
                .iter()
                .any(|s| key.contains(s));
            if sensitive {
                masked.push_str(key);
                masked.push_str("=* ");
                continue;
            }
        }
        let mut cleaned = String::with_capacity(token.len());
        for ch in token.chars() {
            if ch.is_ascii_alphanumeric() {
                run.push(ch);
            } else {
                flush(&run, &mut cleaned);
                run.clear();
                cleaned.push(ch);
            }
        }
        flush(&run, &mut cleaned);
        run.clear();
        masked.push_str(&cleaned);
        masked.push(' ');
    }
    masked.trim().to_string()
}

impl Finding {
    /// Stable fingerprint used for dedup in memory, graph and briefs.
    /// Based on kind + asset + NORMALISED evidence (never timestamps,
    /// scan IDs, or volatile values like session IDs).
    pub fn fingerprint(&self) -> String {
        let mut hasher = DefaultHasher::new();
        (
            self.kind.as_str(),
            self.asset.as_str(),
            normalize_evidence(&self.evidence).as_str(),
        )
            .hash(&mut hasher);
        format!("{:012x}", hasher.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_ignores_volatile_session_values() {
        let a = Finding::new(
            "cookie_missing_flags",
            "http://lab/",
            "low",
            "Set-Cookie lacks secure: session=abc123xyz999; Path=/",
            1.0,
        );
        let b = Finding::new(
            "cookie_missing_flags",
            "http://lab/",
            "low",
            "Set-Cookie lacks secure: session=zzz777qwe111; Path=/",
            1.0,
        );
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn fingerprint_differs_for_different_observations() {
        let a = Finding::new(
            "missing_security_header",
            "http://lab/",
            "low",
            "header missing: content-security-policy",
            1.0,
        );
        let b = Finding::new(
            "missing_security_header",
            "http://lab/",
            "low",
            "header missing: x-frame-options",
            1.0,
        );
        assert_ne!(a.fingerprint(), b.fingerprint());
    }
}
