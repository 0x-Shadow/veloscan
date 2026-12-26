//! Step runner: executes ONE catalogue step with validated settings.
//!
//! The picker chooses IDs; this module maps each ID to a fixed Rust
//! function (builtin) or a fixed external-tool adapter. Unknown IDs are
//! refused. Settings come from the orchestrator's parsed target URL —
//! never from free text produced by a model.

use crate::config::ScanConfig;
use crate::model::{Finding, ScanReport};
use crate::scan::{adapters, checks, http, tcp};
use url::Url;

#[derive(Debug, Clone)]
pub struct StepOutcome {
    pub step_id: String,
    /// completed | skipped | failed | refused
    pub status: String,
    pub detail: String,
    pub findings: Vec<Finding>,
}

pub struct StepContext<'a> {
    pub target: &'a Url,
    pub cfg: &'a ScanConfig,
}

fn header_findings(ctx: &StepContext, only_cookies: bool) -> StepOutcome {
    match http::fetch_headers(ctx.target, ctx.cfg.timeout) {
        Some(info) => {
            let target = ctx.target.to_string();
            let mut all = checks::evaluate_headers(&target, &info);
            if only_cookies {
                all.retain(|f| f.kind == "cookie_missing_flags");
            }
            let detail = format!("re-evaluated headers: {} finding(s)", all.len());
            StepOutcome {
                step_id: String::new(),
                detail,
                status: "completed".into(),
                findings: all,
            }
        }
        None => StepOutcome {
            step_id: String::new(),
            status: "failed".into(),
            detail: "header fetch failed (target unreachable or TLS error)".into(),
            findings: Vec::new(),
        },
    }
}

pub fn execute_step(step_id: &str, ctx: &StepContext) -> StepOutcome {
    let catalogue = crate::steps::catalog();
    let Some(step) = crate::steps::find_step(&catalogue, step_id) else {
        return StepOutcome {
            step_id: step_id.to_string(),
            status: "refused".into(),
            detail: "unknown step id refused (not in catalogue)".into(),
            findings: Vec::new(),
        };
    };

    let mut outcome = match step.id {
        "recheck_security_headers" => header_findings(ctx, false),
        "test_cookie_flags" => header_findings(ctx, true),
        "review_open_ports" => {
            let host = ctx.target.host_str().unwrap_or_default();
            let mut ports = ctx.cfg.common_ports.clone();
            if let Some(p) = ctx.target.port_or_known_default() {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            ports.sort_unstable();
            let open = tcp::check_ports(host, &ports, ctx.cfg.timeout);
            let detail = format!("open ports: {:?}", open);
            StepOutcome {
                step_id: String::new(),
                status: "completed".into(),
                detail,
                findings: checks::port_findings(host, &open),
            }
        }
        "check_tls_config" => match http::fetch_headers(ctx.target, ctx.cfg.timeout) {
            Some(info) => {
                let findings = checks::evaluate_headers(ctx.target.as_ref(), &info);
                StepOutcome {
                    step_id: String::new(),
                    status: "completed".into(),
                    detail: format!("TLS connection ok, status: {}", info.status_line),
                    findings,
                }
            }
            None => StepOutcome {
                step_id: String::new(),
                status: "failed".into(),
                detail: "TLS connection failed".into(),
                findings: Vec::new(),
            },
        },
        "external_httpx" => {
            if !ctx.cfg.external {
                StepOutcome {
                    step_id: String::new(),
                    status: "skipped".into(),
                    detail: "external adapters disabled (pass --external)".into(),
                    findings: Vec::new(),
                }
            } else {
                let out = adapters::run_httpx(ctx.target.as_ref(), ctx.cfg.external_timeout);
                StepOutcome {
                    step_id: String::new(),
                    status: out.status,
                    detail: out.detail,
                    findings: out.findings,
                }
            }
        }
        "external_nuclei" => {
            if !ctx.cfg.external {
                StepOutcome {
                    step_id: String::new(),
                    status: "skipped".into(),
                    detail: "external adapters disabled (pass --external)".into(),
                    findings: Vec::new(),
                }
            } else {
                let out = adapters::run_nuclei(ctx.target.as_ref(), ctx.cfg.external_timeout);
                StepOutcome {
                    step_id: String::new(),
                    status: out.status,
                    detail: out.detail,
                    findings: out.findings,
                }
            }
        }
        _ => StepOutcome {
            step_id: String::new(),
            status: "refused".into(),
            detail: "catalogue step has no executor wired (refusing to guess)".into(),
            findings: Vec::new(),
        },
    };
    outcome.step_id = step_id.to_string();
    outcome
}

/// Backwards-compatible one-line description used in logs.
pub fn run_step(step_id: &str, report: &ScanReport) -> String {
    let catalogue = crate::steps::catalog();
    match crate::steps::find_step(&catalogue, step_id) {
        Some(step) => format!(
            "planned next step `{}` ({}s, risk={}): {} [findings so far: {}]",
            step.id,
            step.time_s,
            step.risk,
            step.description,
            report.findings.len()
        ),
        None => format!("unknown step `{step_id}` refused (not in catalogue)"),
    }
}
