//! Token-light brief: the ONLY thing an LLM ever reads.
//!
//! Full JSON reports are for humans and archives. The model gets a dense,
//! coded, truncated summary: short kind codes, counts first, top findings
//! only, evidence cut to a snippet + fingerprint, hard character cap.
//! Goal: a whole scan decision in a few hundred tokens, in milliseconds.

use crate::memory::MemorySummary;
use crate::model::ScanReport;

const MAX_CHARS: usize = 2400;
const MAX_EVIDENCE_CHARS: usize = 56;
const MAX_DETAIL_LINES: usize = 12;

fn kind_code(kind: &str) -> &str {
    match kind {
        "open_port" => "PORT",
        "missing_security_header" => "HDR",
        "server_version_disclosure" => "VER",
        "cookie_missing_flags" => "COOK",
        "https_pending" => "TLSWAIT",
        "technology_disclosure" => "TECH",
        _ => "?", // unknown kinds still shown with their count prefix below
    }
}

fn sev_code(severity: &str) -> &str {
    match severity {
        "critical" => "C",
        "high" => "H",
        "medium" => "M",
        "low" => "L",
        _ => "I",
    }
}

fn sev_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn clip(text: &str, max: usize) -> String {
    let one_line: String = text
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    let mut out: String = one_line.chars().take(max).collect();
    if one_line.chars().count() > max {
        out.push('~'); // ~ means truncated on purpose
    }
    out
}

pub fn estimate_tokens(text: &str) -> usize {
    text.chars().count().div_ceil(4)
}

/// Render the compact brief. Deterministic ordering (severity, then kind)
/// so the same scan always produces the same brief — cache-friendly.
pub fn render_compact_brief(
    report: &ScanReport,
    memory: &MemorySummary,
    menu: &[String],
) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("TGT {}", report.target));
    lines.push(format!(
        "SCAN {} {}ms ports={}",
        report.scan_id,
        report.elapsed_ms,
        report.open_ports.len()
    ));

    // Counts first: the cheapest signal in the whole brief.
    let mut counts: Vec<(String, usize)> = Vec::new();
    for f in &report.findings {
        let code = if kind_code(&f.kind) == "?" {
            f.kind.clone()
        } else {
            kind_code(&f.kind).to_string()
        };
        match counts.iter_mut().find(|(k, _)| *k == code) {
            Some((_, n)) => *n += 1,
            None => counts.push((code, 1)),
        }
    }
    counts.sort();
    let count_str = counts
        .iter()
        .map(|(k, n)| format!("{k}x{n}"))
        .collect::<Vec<_>>()
        .join(" ");
    lines.push(format!("FIND {count_str}"));

    // Top findings only, with short evidence + fingerprint (full proof
    // stays in memory/JSON; the model needs pointers, not dumps).
    let mut sorted: Vec<_> = report.findings.iter().collect();
    sorted.sort_by_key(|f| (sev_rank(&f.severity), f.kind.clone()));
    for f in sorted.iter().take(MAX_DETAIL_LINES) {
        let code = if kind_code(&f.kind) == "?" {
            f.kind.as_str()
        } else {
            kind_code(&f.kind)
        };
        lines.push(format!(
            "!{} {} {} {}",
            sev_code(&f.severity),
            code,
            clip(&f.asset, 48),
            clip(&f.evidence, MAX_EVIDENCE_CHARS)
        ));
    }
    if sorted.len() > MAX_DETAIL_LINES {
        lines.push(format!("+{}more-in-json", sorted.len() - MAX_DETAIL_LINES));
    }

    for (i, chain) in report.chains.iter().enumerate() {
        let path = chain
            .steps
            .iter()
            .map(|s| {
                if kind_code(s) == "?" {
                    s.as_str()
                } else {
                    kind_code(s)
                }
            })
            .collect::<Vec<_>>()
            .join(">");
        lines.push(format!(
            "C{}[{}] {} :: {}",
            i + 1,
            sev_code(&chain.severity),
            path,
            clip(&chain.conclusion, 110)
        ));
    }

    lines.push(format!(
        "MEM scans={} findings={} chains={} dead={}",
        memory.scans,
        memory.findings,
        memory.chains,
        if memory.dead_ends.is_empty() {
            "-".to_string()
        } else {
            memory.dead_ends.join(",")
        }
    ));
    lines.push(format!("MENU {}", menu.join("|")));
    lines.push("OUT {\"steps\":[\"id\"]} only".to_string());

    let mut brief = lines.join("\n");
    if brief.chars().count() > MAX_CHARS {
        brief = brief.chars().take(MAX_CHARS).collect();
    }
    brief
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Chain, Finding};

    fn sample() -> ScanReport {
        let long_evidence = "x".repeat(500);
        ScanReport {
            scan_id: "s1".into(),
            target: "http://127.0.0.1:8000/".into(),
            elapsed_ms: 42,
            open_ports: vec![8000],
            findings: vec![
                Finding::new(
                    "missing_security_header",
                    "http://127.0.0.1:8000/",
                    "low",
                    long_evidence.clone(),
                    1.0,
                ),
                Finding::new(
                    "missing_security_header",
                    "http://127.0.0.1:8000/",
                    "low",
                    "header missing: x-content-type-options",
                    1.0,
                ),
                Finding::new(
                    "server_version_disclosure",
                    "http://127.0.0.1:8000/",
                    "info",
                    "Server: Test/1",
                    1.0,
                ),
            ],
            chains: vec![Chain {
                title: "t".into(),
                severity: "low".into(),
                steps: vec![
                    "missing_security_header".into(),
                    "server_version_disclosure".into(),
                ],
                conclusion: "Fix headers and remove version banners.".into(),
            }],
            next_step: None,
            llm_brief: String::new(),
            llm_brief_tokens: 0,
        }
    }

    #[test]
    fn brief_is_compact_coded_and_capped() {
        let report = sample();
        let brief = render_compact_brief(
            &report,
            &MemorySummary::default(),
            &["recheck_security_headers".into()],
        );
        assert!(brief.chars().count() <= MAX_CHARS);
        assert!(brief.contains("HDRx2"), "counts line: {brief}");
        assert!(brief.contains("MENU recheck_security_headers"));
        assert!(brief.contains("OUT {\"steps\":[\"id\"]}"));
        assert!(
            !brief.contains(&"x".repeat(200)),
            "long evidence must be truncated"
        );
        assert!(
            estimate_tokens(&brief) < 700,
            "brief should stay a few hundred tokens: {}",
            estimate_tokens(&brief)
        );
    }
}
