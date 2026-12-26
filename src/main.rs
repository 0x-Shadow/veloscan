//! Veloscan entry point: validate scope → orchestrator → report.
//!
//! The orchestrator owns the planner loop (parallel scan → memory →
//! chains → compact brief → picker → parallel step workers → conclusion).
//! This file only parses flags, enforces authorisation, and prints.

use clap::Parser;
use std::time::Duration;
use veloscan::ai::{LlmPicker, Picker, RulePicker};
use veloscan::cli::{Cli, Commands};
use veloscan::config::ScanConfig;
use veloscan::orchestrator;
use veloscan::report;

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => {
            if !args.i_am_authorised {
                eprintln!(
                    "Refusing to scan: confirm you own the targets or have written permission.\n\
                     Re-run with: --i-am-authorised\n\
                     Example (local lab): veloscan scan http://127.0.0.1:8000 --i-am-authorised --workers 10"
                );
                std::process::exit(2);
            }
            if !(1..=64).contains(&args.workers) {
                eprintln!("--workers must be between 1 and 64 (10 is comfortable in 4 GB RAM)");
                std::process::exit(2);
            }
            if args.rounds > 10 {
                eprintln!("--rounds capped at 10 (speed is the product)");
                std::process::exit(2);
            }
            for target in &args.targets {
                if url::Url::parse(target).is_err() {
                    eprintln!("invalid target URL `{target}`");
                    std::process::exit(2);
                }
            }

            let picker = match &args.llm_endpoint {
                Some(endpoint) => Picker::Llm(LlmPicker::new(endpoint, &args.llm_model)),
                None => Picker::Rule(RulePicker),
            };
            let cfg = ScanConfig {
                timeout: Duration::from_secs(args.timeout),
                workers: args.workers,
                rounds: args.rounds,
                external: args.external,
                ..ScanConfig::default()
            };

            let reports = orchestrator::run_targets(&args.targets, &cfg, &picker, &args.memory);

            let json_text = if reports.len() == 1 {
                report::render_json(&reports[0])
            } else {
                serde_json::to_string_pretty(&reports).unwrap_or_else(|_| "[]".to_string())
            };

            if args.json {
                println!("{json_text}");
            } else {
                for (i, report) in reports.iter().enumerate() {
                    if i > 0 {
                        println!("---");
                    }
                    print!("{}", report::render_text(report));
                }
            }
            if let Some(out_path) = args.out {
                if let Err(e) = std::fs::write(&out_path, &json_text) {
                    eprintln!("could not write {}: {e}", out_path.display());
                    std::process::exit(1);
                }
            }
        }
    }
}
