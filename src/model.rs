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

impl Finding {
    /// Stable short fingerprint used for dedup in memory, graph and briefs.
    pub fn fingerprint(&self) -> String {
        let mut hasher = DefaultHasher::new();
        (
            self.kind.as_str(),
            self.asset.as_str(),
            self.evidence.as_str(),
        )
            .hash(&mut hasher);
        format!("{:012x}", hasher.finish())
    }
}
