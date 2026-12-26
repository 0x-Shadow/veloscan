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

    /// Planned-step catalogue TOML (falls back to the embedded mirror).
    #[arg(long, default_value = "steps/catalog.toml")]
    pub catalog: PathBuf,

    /// LLM picker provider: openai | ollama | anthropic.
    /// Unset = deterministic rule picker (or inferred from the endpoint).
    #[arg(long)]
    pub llm_provider: Option<String>,

    /// LLM endpoint URL override. Examples:
    ///   Ollama local:        http://127.0.0.1:11434/api/chat
    ///   OpenAI-compatible:   https://api.openai.com/v1/chat/completions
    ///   Anthropic:           https://api.anthropic.com/v1/messages
    /// The LLM only ever sees the compact brief and may only pick step IDs.
    #[arg(long)]
    pub llm_endpoint: Option<String>,

    /// Model name for the LLM endpoint (per-provider default if unset).
    #[arg(long, default_value = "")]
    pub llm_model: String,

    /// Name of the ENVIRONMENT VARIABLE holding the provider API key
    /// (never pass keys as argv). Defaults: OPENAI_API_KEY / ANTHROPIC_API_KEY.
    #[arg(long)]
    pub llm_api_key_env: Option<String>,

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
