//! Runtime configuration for one scan.

use std::time::Duration;

/// Defaults chosen for speed with a brake pedal:
/// short timeouts and a hard deadline keep a slow target from eating minutes.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Per-request / per-connect timeout.
    pub timeout: Duration,
    /// Common TCP ports probed in parallel during the fast pass.
    pub common_ports: Vec<u16>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            common_ports: vec![80, 443, 3000, 5000, 8000, 8080, 8443],
        }
    }
}
