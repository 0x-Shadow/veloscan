//! Output rendering: a short human summary, and full JSON for machines.

use crate::model::ScanReport;

pub fn render_text(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Veloscan — {}\n", report.target));
    out.push_str(&format!(
        "  scan_id: {}  elapsed: {} ms\n",
        report.scan_id, report.elapsed_ms
    ));
    out.push_str(&format!(
        "  llm brief: {} tokens (compact; full JSON with --json)\n",
        report.llm_brief_tokens
    ));
    out.push_str(&format!(
        "  open ports: {}\n",
        if report.open_ports.is_empty() {
            "(none)".to_string()
        } else {
            report
                .open_ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    out.push_str(&format!("  findings: {}\n", report.findings.len()));
    for f in &report.findings {
        out.push_str(&format!(
            "    [{}] {} — {} ({})\n",
            f.severity, f.kind, f.evidence, f.asset
        ));
    }
    out.push_str(&format!("  chains: {}\n", report.chains.len()));
    for c in &report.chains {
        out.push_str(&format!(
            "    [{}] {} — {}\n",
            c.severity, c.title, c.conclusion
        ));
    }
    match &report.next_step {
        Some(step) => out.push_str(&format!("  next step: {step}\n")),
        None => out.push_str("  next step: none (no findings to follow up)\n"),
    }
    out
}

pub fn render_json(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}
