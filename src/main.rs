//! Veloscan entry point: validate scope → load catalogue → pick picker →
//! orchestrator (parallel planner loop) → report.
//!
//! The orchestrator owns execution. This file only parses flags, enforces
//! authorisation, builds the central ScopePolicy from the operator's
//! target list, and constructs the picker (rules, or an LLM provider that
//! may only choose catalogue step IDs from the compact brief).

use clap::Parser;
use std::time::Duration;
use veloscan::ai::{LlmPicker, LlmProvider, Picker, RulePicker};
use veloscan::cli::{Cli, Commands};
use veloscan::config::ScanConfig;
use veloscan::orchestrator;
use veloscan::report;
use veloscan::scope::ScopePolicy;
use veloscan::steps;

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
            let mut urls = Vec::new();
            for target in &args.targets {
                match url::Url::parse(target) {
                    Ok(u) => urls.push(u),
                    Err(_) => {
                        eprintln!("invalid target URL `{target}`");
                        std::process::exit(2);
                    }
                }
            }
            // Central scope: exactly the operator-listed origins.
            let scope = ScopePolicy::from_urls(&urls);
            let catalogue = steps::load_catalog(&args.catalog);

            let wants_llm = args.llm_endpoint.is_some()
                || args.llm_provider.is_some()
                || !args.llm_model.is_empty()
                || args.llm_api_key_env.is_some();
            let picker = if wants_llm {
                let provider = match &args.llm_provider {
                    Some(name) => {
                        match LlmProvider::parse(name) {
                            Some(p) => p,
                            None => {
                                eprintln!("unknown --llm-provider `{name}` (use openai | ollama | anthropic)");
                                std::process::exit(2);
                            }
                        }
                    }
                    None => match &args.llm_endpoint {
                        Some(endpoint) => LlmProvider::infer(endpoint),
                        None => LlmProvider::OllamaChat,
                    },
                };
                let key_env = args
                    .llm_api_key_env
                    .clone()
                    .or_else(|| provider.default_key_env().map(|s| s.to_string()));
                let api_key = key_env.and_then(|name| match std::env::var(&name) {
                    Ok(v) if !v.is_empty() => Some(v),
                    _ => {
                        eprintln!("[veloscan] warning: env var {name} is unset/empty; provider may reject calls (rule picker will fall back)");
                        None
                    }
                });
                Picker::Llm(LlmPicker::new(
                    provider,
                    args.llm_endpoint.as_deref(),
                    if args.llm_model.is_empty() {
                        None
                    } else {
                        Some(args.llm_model.as_str())
                    },
                    api_key,
                    catalogue.clone(),
                ))
            } else {
                Picker::Rule(RulePicker {
                    catalogue: catalogue.clone(),
                })
            };

            let cfg = ScanConfig {
                timeout: Duration::from_secs(args.timeout),
                workers: args.workers,
                rounds: args.rounds,
                external: args.external,
                ..ScanConfig::default()
            };

            let reports = orchestrator::run_targets(
                &args.targets,
                &cfg,
                &picker,
                &args.memory,
                &catalogue,
                &scope,
            );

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
