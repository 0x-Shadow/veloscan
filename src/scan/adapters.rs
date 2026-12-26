//! External scanner adapters: pinned CLI tools, fixed argv templates,
//! JSON output parsing. Veloscan never copies these tools' code — it runs
//! the operator's installed binaries and normalises their JSON into
//! `Finding`s. Missing binary ⇒ `skipped`, never a crash, never a hang
//! (hard timeout, child is killed).

use crate::model::Finding;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct AdapterOutcome {
    pub status: String, // completed | skipped | failed
    pub detail: String,
    pub findings: Vec<Finding>,
}

/// Locate an executable on PATH (with .exe on Windows) and optionally
/// verify its SHA-256 against a manifest pin. Returns Err on mismatch.
pub fn verify_binary(program: &str, expected_sha256: Option<&str>) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    let Some(expected) = expected_sha256 else {
        return Ok(());
    };
    let paths_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&paths_var) {
        for candidate in [dir.join(program), dir.join(format!("{program}.exe"))] {
            if candidate.is_file() {
                let bytes =
                    std::fs::read(&candidate).map_err(|e| format!("cannot read {program}: {e}"))?;
                let digest = Sha256::digest(&bytes);
                let actual = digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                if actual.eq_ignore_ascii_case(expected.trim()) {
                    return Ok(());
                }
                return Err(format!(
                    "{program} sha256 mismatch (manifest pin not satisfied)"
                ));
            }
        }
    }
    Err(format!("{program} not found on PATH"))
}

fn run_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{program} not available: {e}"))?;

    // Reader thread drains stdout so a chatty tool cannot deadlock on a
    // full pipe while we poll the child for exit / timeout.
    let stdout = child.stdout.take().expect("stdout piped");
    let cap = (max_bytes as u64).saturating_add(1);
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.take(cap).read_to_string(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{program} timed out after {}s (killed)",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("{program} wait failed: {e}")),
        }
    }
    Ok(reader.join().unwrap_or_default())
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// httpx (ProjectDiscovery): live HTTP probe + tech detection as JSON lines.
pub fn run_httpx(target: &str, timeout: Duration, max_bytes: usize) -> AdapterOutcome {
    let args = [
        "-u",
        target,
        "-silent",
        "-json",
        "-status-code",
        "-title",
        "-tech-detect",
        "-timeout",
        "5",
    ];
    match run_with_timeout("httpx", &args, timeout, max_bytes) {
        Ok(output) => {
            let mut findings = Vec::new();
            for line in output.lines() {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let url = value.get("url").and_then(|v| v.as_str()).unwrap_or(target);
                let status = value
                    .get("status_code")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let title = value.get("title").and_then(|v| v.as_str()).unwrap_or("");
                let tech: Vec<String> = value
                    .get("tech")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|t| t.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if status > 0 || !tech.is_empty() {
                    findings.push(
                        Finding::new(
                            "technology_disclosure",
                            url,
                            "info",
                            truncate(
                                &format!("status={status} title={} tech={}", title, tech.join(",")),
                                160,
                            ),
                            0.9,
                        )
                        .with_provenance("external-cli/httpx"),
                    );
                }
            }
            AdapterOutcome {
                status: "completed".into(),
                detail: format!("httpx: {} line(s) parsed", findings.len()),
                findings,
            }
        }
        Err(e) => AdapterOutcome {
            status: "skipped".into(),
            detail: e,
            findings: Vec::new(),
        },
    }
}

/// nuclei (ProjectDiscovery): template checks, JSONL output, hard timeout.
/// Only ever invoked with fixed safe flags; `--external` opts in at the CLI.
pub fn run_nuclei(target: &str, timeout: Duration, max_bytes: usize) -> AdapterOutcome {
    let args = [
        "-u",
        target,
        "-jsonl",
        "-silent",
        "-disable-update-check",
        "-timeout",
        "5",
        "-c",
        "10",
        "-severity",
        "info,low,medium,high,critical",
    ];
    match run_with_timeout("nuclei", &args, timeout, max_bytes) {
        Ok(output) => {
            let mut findings = Vec::new();
            for line in output.lines() {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let template = value
                    .get("template-id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let matched = value
                    .get("matched-at")
                    .and_then(|v| v.as_str())
                    .unwrap_or(target);
                let severity = value
                    .pointer("/info/severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("info")
                    .to_lowercase();
                let name = value
                    .pointer("/info/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(template);
                findings.push(
                    Finding::new(
                        &format!("nuclei_{template}"),
                        matched,
                        &severity,
                        truncate(&format!("{name} via {template}"), 160),
                        0.85,
                    )
                    .with_provenance("external-cli/nuclei"),
                );
            }
            AdapterOutcome {
                status: "completed".into(),
                detail: format!("nuclei: {} finding(s)", findings.len()),
                findings,
            }
        }
        Err(e) => AdapterOutcome {
            status: "skipped".into(),
            detail: e,
            findings: Vec::new(),
        },
    }
}
