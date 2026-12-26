//! Orchestrator: the planner loop.
//!
//!   scan (parallel, no AI) → record to memory → build chains →
//!   render compact brief → picker chooses planned steps →
//!   workers execute steps in parallel → merge findings → repeat
//!   (bounded rounds) → conclusion = final chains + brief
//!
//! Parallelism is bounded by `cfg.workers` everywhere: port probes
//! (scoped threads), step execution (chunked threads), and multi-target
//! scans (chunked threads). Builtin steps are tiny and cheap — 10 workers
//! fit easily in 4 GB. External tool processes are the heavy ones, so
//! they run sequentially and only with `--external`.

use crate::ai::brief;
use crate::ai::Picker;
use crate::chain;
use crate::config::ScanConfig;
use crate::graph;
use crate::memory::{MemoryStore, StepRunRecord};
use crate::model::{Finding, ScanReport};
use crate::runner::{execute_step, StepContext, StepOutcome};
use crate::scan::{checks, http, tcp};
use crate::scope::ScopePolicy;
use crate::steps::{self, PlannedStep};
use std::collections::HashSet;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use url::Url;

fn scan_id_for(target: &Url) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let host = target
        .host_str()
        .unwrap_or("target")
        .replace([':', '/'], "-");
    format!("{host}-{millis}")
}

fn initial_scan(target: &Url, cfg: &ScanConfig, scope: &ScopePolicy) -> (Vec<u16>, Vec<Finding>) {
    let host = target.host_str().unwrap_or_default().to_string();
    let mut ports = cfg.common_ports.clone();
    if let Some(p) = target.port_or_known_default() {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports.sort_unstable();
    let open_ports = tcp::check_ports_scoped(&host, &ports, cfg.timeout, scope);
    let target_str = target.to_string();
    let mut findings = checks::port_findings(&host, &open_ports);
    match http::fetch_headers(target, cfg.timeout, scope) {
        Some(info) => findings.extend(checks::evaluate_headers(&target_str, &info)),
        None => {
            if target.scheme() == "https" {
                findings.push(Finding::new(
                    "https_pending",
                    &target_str,
                    "info",
                    "HTTPS fetch failed or timed out (TLS step will retry/record dead end).",
                    1.0,
                ));
            }
        }
    }
    (open_ports, findings)
}

fn dedup_append(dst: &mut Vec<Finding>, extra: Vec<Finding>, seen: &mut HashSet<String>) {
    for finding in extra {
        if seen.insert(finding.fingerprint()) {
            dst.push(finding);
        }
    }
}

/// Execute picked steps: builtins in parallel chunks, externals one by one.
fn execute_picked(
    picked: &[String],
    target: &Url,
    cfg: &ScanConfig,
    catalogue: &[PlannedStep],
    scope: &ScopePolicy,
) -> Vec<StepOutcome> {
    let (builtin, external): (Vec<&String>, Vec<&String>) = picked.iter().partition(|id| {
        steps::find_step(catalogue, id)
            .map(|s| s.kind == "builtin")
            .unwrap_or(false)
    });

    let mut outcomes = Vec::new();
    let workers = cfg.workers.max(1);
    for chunk in builtin.chunks(workers) {
        std::thread::scope(|thread_scope| {
            let mut handles = Vec::new();
            for step_id in chunk {
                let ctx = StepContext {
                    target,
                    cfg,
                    catalogue,
                    scope,
                };
                let id = (*step_id).clone();
                handles.push(thread_scope.spawn(move || execute_step(&id, &ctx)));
            }
            for handle in handles {
                if let Ok(outcome) = handle.join() {
                    outcomes.push(outcome);
                }
            }
        });
    }
    // External processes can each eat hundreds of MB — never parallel-heavy.
    for step_id in external {
        outcomes.push(execute_step(
            step_id,
            &StepContext {
                target,
                cfg,
                catalogue,
                scope,
            },
        ));
    }
    outcomes
}

fn run_one(
    target_str: &str,
    cfg: &ScanConfig,
    picker: &Picker,
    memory_path: &Path,
    catalogue: &[PlannedStep],
    scope: &ScopePolicy,
) -> ScanReport {
    let started = Instant::now();
    let target = match Url::parse(target_str) {
        Ok(u) => u,
        Err(_) => {
            return ScanReport {
                scan_id: "invalid".into(),
                target: target_str.into(),
                elapsed_ms: 0,
                open_ports: vec![],
                findings: vec![Finding::new(
                    "invalid_target",
                    target_str,
                    "info",
                    "target URL could not be parsed",
                    1.0,
                )],
                chains: vec![],
                next_step: None,
                llm_brief: String::new(),
                llm_brief_tokens: 0,
            }
        }
    };

    let scan_id = scan_id_for(&target);
    let memory = MemoryStore::open(memory_path).ok();
    let (open_ports, initial) = initial_scan(&target, cfg, scope);

    let mut seen: HashSet<String> = HashSet::new();
    let mut findings: Vec<Finding> = Vec::new();
    dedup_append(&mut findings, initial, &mut seen);
    let mut chains = chain::build_chains(&findings);

    // Record the initial pass before any picking: memory first, always.
    if let Some(store) = &memory {
        let _ = store.record_report(&ScanReport {
            scan_id: scan_id.clone(),
            target: target.to_string(),
            elapsed_ms: started.elapsed().as_millis(),
            open_ports: open_ports.clone(),
            findings: findings.clone(),
            chains: chains.clone(),
            next_step: None,
            llm_brief: String::new(),
            llm_brief_tokens: 0,
        });
    }

    let mut executed: HashSet<String> = HashSet::new();
    let menu = steps::menu_ids(catalogue);

    for round in 0..cfg.rounds {
        let summary = memory.as_ref().map(|s| s.summary()).unwrap_or_default();
        let provisional = ScanReport {
            scan_id: scan_id.clone(),
            target: target.to_string(),
            elapsed_ms: started.elapsed().as_millis(),
            open_ports: open_ports.clone(),
            findings: findings.clone(),
            chains: chains.clone(),
            next_step: None,
            llm_brief: String::new(),
            llm_brief_tokens: 0,
        };
        let brief_now = brief::render_compact_brief(&provisional, &summary, &menu);
        let picked: Vec<String> = picker
            .pick_many(&brief_now, &findings, &chains)
            .into_iter()
            .filter(|id| {
                !executed.contains(id)
                    && steps::find_step(catalogue, id)
                        .map(|s| s.risk == "safe" && (s.kind != "external-cli" || cfg.external))
                        .unwrap_or(false)
            })
            .take(cfg.workers.max(1))
            .collect();
        if picked.is_empty() {
            break;
        }

        let outcomes = execute_picked(&picked, &target, cfg, catalogue, scope);
        for mut outcome in outcomes {
            outcome.job_id = format!(
                "{}:{}:r{}:a{}",
                scan_id,
                outcome.step_id,
                round + 1,
                outcome.attempt
            );
            eprintln!(
                "[veloscan] job {} {} -> {} ({})",
                outcome.job_id, outcome.step_id, outcome.status, outcome.detail
            );
            if let Some(store) = &memory {
                let _ = store.record_step_run(&StepRunRecord {
                    job_id: outcome.job_id.clone(),
                    scan_id: scan_id.clone(),
                    step_id: outcome.step_id.clone(),
                    attempt: outcome.attempt,
                    status: outcome.status.clone(),
                    detail: outcome.detail.clone(),
                    started_ms: outcome.started_ms,
                    finished_ms: outcome.finished_ms,
                    output_digest: outcome.output_digest.clone(),
                    error_code: outcome.error_code.clone(),
                });
            }
            executed.insert(outcome.step_id.clone());
            dedup_append(&mut findings, outcome.findings, &mut seen);
        }
        chains = chain::build_chains(&findings);
    }

    // Final suggestion: first picker choice not already executed.
    let summary = memory.as_ref().map(|s| s.summary()).unwrap_or_default();
    let mut report = ScanReport {
        scan_id: scan_id.clone(),
        target: target.to_string(),
        elapsed_ms: started.elapsed().as_millis(),
        open_ports,
        findings,
        chains,
        next_step: None,
        llm_brief: String::new(),
        llm_brief_tokens: 0,
    };
    // Graph pathfinding (C2): record what we have, rank evidence-linked
    // paths asset → finding → chain, merge top-3 as labelled hypotheses.
    if let Some(store) = &memory {
        let _ = store.record_report(&report);
        if let Ok((nodes, edges)) = store.graph_for_scan(&scan_id) {
            let impacts = store.chain_severities(&scan_id);
            let paths = graph::rank_paths(&nodes, &edges, &impacts, 5, 3);
            for graph_chain in graph::paths_to_chains(&paths) {
                if !report.chains.iter().any(|c| c.title == graph_chain.title) {
                    let _ = store.record_chain(&scan_id, &graph_chain);
                    report.chains.push(graph_chain);
                }
            }
        }
    }
    let final_brief = brief::render_compact_brief(&report, &summary, &menu);
    report.llm_brief_tokens = brief::estimate_tokens(&final_brief);
    report.llm_brief = final_brief;
    report.next_step = picker
        .pick_many(&report.llm_brief, &report.findings, &report.chains)
        .into_iter()
        .find(|id| !executed.contains(id));

    if let Some(store) = &memory {
        let _ = store.record_event(
            &scan_id,
            "brief_rendered",
            &format!("{} tokens", report.llm_brief_tokens),
            started.elapsed().as_millis() as i64,
        );
        let _ = store.record_report(&report);
    }
    report.elapsed_ms = started.elapsed().as_millis();
    report
}

/// Run many targets in parallel, chunked by `cfg.workers`.
pub fn run_targets(
    targets: &[String],
    cfg: &ScanConfig,
    picker: &Picker,
    memory_path: &Path,
    catalogue: &[PlannedStep],
    scope: &ScopePolicy,
) -> Vec<ScanReport> {
    let mut reports = Vec::new();
    let workers = cfg.workers.max(1);
    for chunk in targets.chunks(workers) {
        std::thread::scope(|thread_scope| {
            let mut handles = Vec::new();
            for target in chunk {
                let picker_clone = picker.clone();
                let cfg_clone = cfg.clone();
                let memory_path = memory_path.to_path_buf();
                let catalogue_clone = catalogue.to_vec();
                let scope_clone = scope.clone();
                let target = target.clone();
                handles.push(thread_scope.spawn(move || {
                    run_one(
                        &target,
                        &cfg_clone,
                        &picker_clone,
                        &memory_path,
                        &catalogue_clone,
                        &scope_clone,
                    )
                }));
            }
            for handle in handles {
                if let Ok(report) = handle.join() {
                    reports.push(report);
                }
            }
        });
    }
    reports
}
