//! Step runner: executes ONE catalogue step as a tracked JOB.
//!
//! A planned step (catalogue) and a step execution (job) are different
//! things: every execution gets a job_id, timestamps, an output digest
//! and an error code, all recorded in memory by the orchestrator.
//! Scope is re-validated here before anything touches the network.

use crate::config::ScanConfig;
use crate::memory::now_ms;
use crate::model::{Finding, ScanReport};
use crate::scan::{adapters, checks, http, tcp};
use crate::scope::ScopePolicy;
use crate::steps::{find_step, PlannedStep};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone)]
pub struct StepOutcome {
    pub job_id: String,
    pub step_id: String,
    /// completed | skipped | failed | refused
    pub status: String,
    pub detail: String,
    pub findings: Vec<Finding>,
    pub attempt: u32,
    pub started_ms: i64,
    pub finished_ms: i64,
    pub output_digest: String,
    pub error_code: String,
}

pub struct StepContext<'a> {
    pub target: &'a Url,
    pub cfg: &'a ScanConfig,
    pub catalogue: &'a [PlannedStep],
    pub scope: &'a ScopePolicy,
}

fn base(step_id: &str, status: &str, detail: String, findings: Vec<Finding>) -> StepOutcome {
    StepOutcome {
        job_id: String::new(),
        step_id: step_id.to_string(),
        status: status.to_string(),
        detail,
        findings,
        attempt: 1,
        started_ms: now_ms(),
        finished_ms: 0,
        output_digest: String::new(),
        error_code: String::new(),
    }
}

fn finalize(mut outcome: StepOutcome) -> StepOutcome {
    outcome.finished_ms = now_ms();
    let mut hasher = DefaultHasher::new();
    outcome.detail.hash(&mut hasher);
    for finding in &outcome.findings {
        finding.fingerprint().hash(&mut hasher);
    }
    outcome.output_digest = format!("{:012x}", hasher.finish());
    outcome.error_code = if outcome.status == "completed" {
        String::new()
    } else {
        outcome.status.to_uppercase()
    };
    outcome
}

fn header_findings(ctx: &StepContext, only_cookies: bool) -> Vec<Finding> {
    match http::fetch_headers(ctx.target, ctx.cfg.timeout, ctx.scope) {
        Some(info) => {
            let mut all = checks::evaluate_headers(ctx.target.as_ref(), &info);
            if only_cookies {
                all.retain(|f| f.kind == "cookie_missing_flags");
            }
            all
        }
        None => Vec::new(),
    }
}

pub fn execute_step(step_id: &str, ctx: &StepContext) -> StepOutcome {
    let started = now_ms();
    let Some(step) = find_step(ctx.catalogue, step_id) else {
        let mut out = base(
            step_id,
            "refused",
            "unknown step id refused (not in catalogue)".into(),
            vec![],
        );
        out.started_ms = started;
        return finalize(out);
    };
    if !ctx.scope.allows_url(ctx.target) {
        let mut out = base(
            step_id,
            "refused",
            "target outside scope policy".into(),
            vec![],
        );
        out.started_ms = started;
        return finalize(out);
    }

    let target_str = ctx.target.to_string();
    let mut outcome = match step.id.as_str() {
        "recheck_security_headers" => {
            let findings = header_findings(ctx, false);
            base(
                step_id,
                "completed",
                format!("re-evaluated headers: {} finding(s)", findings.len()),
                findings,
            )
        }
        "test_cookie_flags" => {
            let findings = header_findings(ctx, true);
            base(
                step_id,
                "completed",
                format!("cookie check: {} finding(s)", findings.len()),
                findings,
            )
        }
        "review_open_ports" => {
            let host = ctx.target.host_str().unwrap_or_default();
            let mut ports = ctx.cfg.common_ports.clone();
            if let Some(p) = ctx.target.port_or_known_default() {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            ports.sort_unstable();
            let open = tcp::check_ports_scoped(host, &ports, ctx.cfg.timeout, ctx.scope);
            let findings = checks::port_findings(host, &open);
            base(
                step_id,
                "completed",
                format!("open ports: {open:?}"),
                findings,
            )
        }
        "check_tls_config" => match http::fetch_headers(ctx.target, ctx.cfg.timeout, ctx.scope) {
            Some(info) => {
                let findings = checks::evaluate_headers(ctx.target.as_ref(), &info);
                base(
                    step_id,
                    "completed",
                    format!("TLS connection ok, status: {}", info.status_line),
                    findings,
                )
            }
            None => base(step_id, "failed", "TLS/header fetch failed".into(), vec![]),
        },
        "external_httpx" | "external_nuclei" => {
            if !ctx.cfg.external {
                base(
                    step_id,
                    "skipped",
                    "external adapters disabled (pass --external)".into(),
                    vec![],
                )
            } else {
                let program = if step.id == "external_httpx" {
                    "httpx"
                } else {
                    "nuclei"
                };
                match adapters::verify_binary(program, step.binary_sha256.as_deref()) {
                    Err(e) => base(step_id, "skipped", e, vec![]),
                    Ok(()) => {
                        let budget_ms = step
                            .timeout_ms
                            .min(ctx.cfg.external_timeout.as_millis() as u64)
                            .max(1);
                        let timeout = Duration::from_millis(budget_ms);
                        let out = if step.id == "external_httpx" {
                            adapters::run_httpx(&target_str, timeout, step.max_output_bytes)
                        } else {
                            adapters::run_nuclei(&target_str, timeout, step.max_output_bytes)
                        };
                        base(step_id, &out.status, out.detail, out.findings)
                    }
                }
            }
        }
        _ => base(
            step_id,
            "refused",
            "catalogue step has no executor wired (refusing to guess)".into(),
            vec![],
        ),
    };
    outcome.started_ms = started;
    finalize(outcome)
}

/// Backwards-compatible one-line description used in logs.
pub fn run_step(step_id: &str, report: &ScanReport) -> String {
    let catalogue = crate::steps::catalog();
    match find_step(&catalogue, step_id) {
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
