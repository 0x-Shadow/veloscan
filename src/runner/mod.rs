//! Step runner: executes one picked catalogue step against a report.
//!
//! v0.1 deliberately only *describes* the planned follow-up. Executing
//! steps (roadmap R1) plugs each catalogue ID to a fixed Rust function
//! with validated settings — the picker never supplies code or argv.

use crate::model::ScanReport;
use crate::steps;

pub fn run_step(step_id: &str, report: &ScanReport) -> String {
    let catalogue = steps::catalog();
    match steps::find_step(&catalogue, step_id) {
        Some(step) => format!(
            "planned next step `{}` ({}s, risk={}): {} [execution lands in roadmap R1; findings so far: {}]",
            step.id,
            step.time_s,
            step.risk,
            step.description,
            report.findings.len()
        ),
        None => format!("unknown step `{step_id}` refused (not in catalogue)"),
    }
}
