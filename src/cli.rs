//! Command-line interface definition (clap derive).
//!
//! The authorisation flag is not decoration: Veloscan refuses to scan
//! unless the operator confirms they own the target or have written
//! permission. Lab targets (`http://127.0.0.1:8000`) are the intended use.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "veloscan",
    version,
    about = "Fast, planned, evidence-first web security scanner"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run fast parallel scans + planned-step rounds against one or more URLs.
    Scan(ScanArgs),
}

#[derive(Debug, clap::Args)]
pub struct ScanArgs {
    /// Target URL(s), e.g. http://127.0.0.1:8000 (lab) or your own site.
    /// Multiple URLs are scanned in parallel (bounded by --workers).
    #[arg(required = true, num_args = 1..)]
    pub targets: Vec<String>,

    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 3)]
    pub timeout: u64,

    /// Parallel workers (targets, steps, port probes). 10 fits in 4 GB RAM
    /// for builtin steps; external tools still run one at a time.
    #[arg(long, default_value_t = 4)]
    pub workers: usize,

    /// Pick→run→re-chain rounds after the initial fast scan.
    #[arg(long, default_value_t = 3)]
    pub rounds: usize,

    /// Persistent memory database (SQLite). Findings, chains, graph and
    /// dead ends from every run are kept here and reused next time.
    #[arg(long, default_value = "data/veloscan.db")]
    pub memory: PathBuf,

    /// Enable optional external scanner adapters (httpx / nuclei binaries
    /// must be installed and on PATH; they run one at a time, hard timeout).
    #[arg(long)]
    pub external: bool,

    /// LLM picker endpoint (OpenAI-compatible chat completions URL, e.g.
    /// http://127.0.0.1:11434/v1/chat/completions for local Ollama/Qwen).
    /// Unset = deterministic rule picker. The LLM only ever sees the
    /// compact brief (a few hundred tokens) and may only pick step IDs.
    #[arg(long)]
    pub llm_endpoint: Option<String>,

    /// Model name sent to the LLM endpoint.
    #[arg(long, default_value = "qwen2.5:7b")]
    pub llm_model: String,

    /// Print machine-readable JSON instead of the human summary.
    #[arg(long)]
    pub json: bool,

    /// Also write the full JSON report(s) to this file.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Confirm: I own these targets or I have written permission to test them.
    #[arg(long = "i-am-authorised")]
    pub i_am_authorised: bool,
}
