//! Core data types shared by every layer.
//!
//! Keep this file boring: plain data, no behaviour beyond constructors.
//! Everything else (scan, chain, ai, runner, report) reads or writes these.

use serde::Serialize;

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
        }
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
    pub target: String,
    pub elapsed_ms: u128,
    pub open_ports: Vec<u16>,
    pub findings: Vec<Finding>,
    pub chains: Vec<Chain>,
    /// Next planned step picked by the picker (AI later, rules today).
    pub next_step: Option<String>,
}
