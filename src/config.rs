//! Runtime configuration shared by scan, orchestrator and runner.

use std::time::Duration;

/// Defaults chosen for speed with a brake pedal: short timeouts keep a slow
/// target from eating minutes, and every source of parallelism is bounded
/// by `workers` so a 4 GB machine stays comfortable at 10 workers.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Per-request / per-connect timeout for builtin checks.
    pub timeout: Duration,
    /// Common TCP ports probed in parallel during the fast pass.
    pub common_ports: Vec<u16>,
    /// Max concurrent step workers (builtin steps). 10 fits easily in 4 GB;
    /// external tool processes are capped separately (see orchestrator).
    pub workers: usize,
    /// Difficulty rounds of pick → run → re-chain before concluding.
    pub rounds: usize,
    /// Run optional external scanner adapters (httpx/nuclei binaries).
    pub external: bool,
    /// Hard timeout for one external tool invocation.
    pub external_timeout: Duration,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            common_ports: vec![80, 443, 3000, 5000, 8000, 8080, 8443],
            workers: 4,
            rounds: 3,
            external: false,
            external_timeout: Duration::from_secs(20),
        }
    }
}
