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
    /// Run the fast deterministic scan against one URL.
    Scan(ScanArgs),
}

#[derive(Debug, clap::Args)]
pub struct ScanArgs {
    /// Target URL, e.g. http://127.0.0.1:8000 (lab) or your own site.
    pub target: String,

    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 3)]
    pub timeout: u64,

    /// Print machine-readable JSON instead of the human summary.
    #[arg(long)]
    pub json: bool,

    /// Also write the full JSON report to this file.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Confirm: I own this target or I have written permission to test it.
    #[arg(long = "i-am-authorised")]
    pub i_am_authorised: bool,
}
