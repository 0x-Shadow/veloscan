//! Veloscan entry point: parse, scan fast, chain, pick next step, report.
//!
//! Flow (see docs/ARCHITECTURE.md):
//!   1. deterministic parallel scan (no AI)
//!   2. chain rules connect findings into risk paths
//!   3. picker chooses the next planned step from the catalogue
//!   4. report: human summary and/or JSON, every claim with evidence

use clap::Parser;
use std::time::Instant;
use veloscan::ai::{NextStepPicker, RulePicker};
use veloscan::chain;
use veloscan::cli::{Cli, Commands};
use veloscan::config::ScanConfig;
use veloscan::model::ScanReport;
use veloscan::report;
use veloscan::scan::{checks, http, tcp};

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => {
            if !args.i_am_authorised {
                eprintln!(
                    "Refusing to scan: confirm you own the target or have written permission.\n\
                     Re-run with: --i-am-authorised\n\
                     Example (local lab): veloscan scan http://127.0.0.1:8000 --i-am-authorised"
                );
                std::process::exit(2);
            }

            let started = Instant::now();
            let target = url::Url::parse(&args.target).unwrap_or_else(|e| {
                eprintln!("invalid target URL `{}`: {e}", args.target);
                std::process::exit(2);
            });

            let cfg = ScanConfig {
                timeout: std::time::Duration::from_secs(args.timeout),
                ..ScanConfig::default()
            };
            let host = target.host_str().unwrap_or_default().to_string();

            // Ports: common set + the URL's own port, deduplicated.
            let mut ports = cfg.common_ports.clone();
            if let Some(p) = target.port_or_known_default() {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            ports.sort_unstable();

            let open_ports = tcp::check_ports(&host, &ports, cfg.timeout);

            let target_str = target.to_string();
            let mut findings = checks::port_findings(&host, &open_ports);

            match http::fetch_headers(&target, cfg.timeout) {
                Some(info) => findings.extend(checks::evaluate_headers(&target_str, &info)),
                None => {
                    if target.scheme() == "https" {
                        findings.push(veloscan::model::Finding::new(
                            "https_pending",
                            &target_str,
                            "info",
                            "HTTPS header checks land with the rustls step (roadmap S2); TCP results above are real.",
                            1.0,
                        ));
                    }
                }
            }

            let chains = chain::build_chains(&findings);
            let next_step = RulePicker.pick(&findings, &chains);

            if let Some(step_id) = &next_step {
                let draft = ScanReport {
                    target: target_str.clone(),
                    elapsed_ms: started.elapsed().as_millis(),
                    open_ports: open_ports.clone(),
                    findings: findings.clone(),
                    chains: chains.clone(),
                    next_step: None,
                };
                eprintln!("{}", veloscan::runner::run_step(step_id, &draft));
            }

            let report = ScanReport {
                target: target_str,
                elapsed_ms: started.elapsed().as_millis(),
                open_ports,
                findings,
                chains,
                next_step,
            };

            let json = report::render_json(&report);
            if args.json {
                println!("{json}");
            } else {
                print!("{}", report::render_text(&report));
            }
            if let Some(out_path) = args.out {
                if let Err(e) = std::fs::write(&out_path, &json) {
                    eprintln!("could not write {}: {e}", out_path.display());
                    std::process::exit(1);
                }
            }
        }
    }
}
