//! Next-step picker. v0.1 is a deterministic rule picker; the LLM picker
//! (roadmap A1) will implement the same trait and may only *choose* a
//! catalogue step ID plus validated settings — never raw commands.
//!
//! This seam is the whole point of the design: swap the picker, keep the
//! runner, the guardrails, and the speed.

use crate::model::{Chain, Finding};
use crate::steps;

pub trait NextStepPicker {
    fn pick(&self, findings: &[Finding], chains: &[Chain]) -> Option<String>;
}

/// Deterministic picker: first catalogue step whose `needs` match a
/// finding kind (chain findings first, they are the higher-value signal).
pub struct RulePicker;

impl NextStepPicker for RulePicker {
    fn pick(&self, findings: &[Finding], _chains: &[Chain]) -> Option<String> {
        let catalogue = steps::catalog();
        let present: Vec<&str> = findings.iter().map(|f| f.kind.as_str()).collect();
        catalogue
            .iter()
            .find(|step| step.needs.iter().any(|n| present.contains(n)))
            .map(|step| step.id.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_header_step_when_headers_missing() {
        let findings = vec![Finding::new(
            "missing_security_header",
            "http://lab",
            "low",
            "missing x",
            1.0,
        )];
        assert_eq!(
            RulePicker.pick(&findings, &[]).as_deref(),
            Some("recheck_security_headers")
        );
    }

    #[test]
    fn picks_nothing_without_findings() {
        assert!(RulePicker.pick(&[], &[]).is_none());
    }
}
