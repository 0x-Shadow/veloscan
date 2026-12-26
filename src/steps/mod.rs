//! Planned-step catalogue: the menu the picker (rules or LLM) is allowed
//! to choose from. Steps are data, not free-form commands.
//!
//! Human-readable source of truth: `steps/catalog.toml` in the repo root.
//! The catalogue is mirrored in code; loading the TOML file at runtime is
//! roadmap step S3. Keep both in sync when adding a step — see
//! docs/STEP_LIBRARY.md for the recipe (licence, timeout, evidence rules).

/// One pre-planned job. The picker may select it and fill validated
/// settings; it may never invent a new step or a raw command.
#[derive(Debug, Clone)]
pub struct PlannedStep {
    pub id: &'static str,
    /// Finding kinds that make this step worth running.
    pub needs: &'static [&'static str],
    /// Rough expected wall-clock cost.
    pub time_s: u64,
    /// `safe` = passive/read-only. Anything stronger needs operator approval.
    pub risk: &'static str,
    /// `builtin` (Rust functions here) or `external-cli` (pinned tools).
    pub kind: &'static str,
    /// Upstream source identifier (crate/tool/project or URL).
    pub source: &'static str,
    /// Licence of the external component (`MIT` for builtin code).
    pub license: &'static str,
    pub description: &'static str,
}

pub fn catalog() -> Vec<PlannedStep> {
    vec![
        PlannedStep {
            id: "recheck_security_headers",
            needs: &["missing_security_header"],
            time_s: 3,
            risk: "safe",
            kind: "builtin",
            source: "veloscan",
            license: "MIT",
            description: "Re-fetch headers and re-evaluate the security-header set.",
        },
        PlannedStep {
            id: "review_open_ports",
            needs: &["open_port"],
            time_s: 5,
            risk: "safe",
            kind: "builtin",
            source: "veloscan",
            license: "MIT",
            description: "Re-probe common ports in parallel; list what is listening.",
        },
        PlannedStep {
            id: "test_cookie_flags",
            needs: &["cookie_missing_flags"],
            time_s: 3,
            risk: "safe",
            kind: "builtin",
            source: "veloscan",
            license: "MIT",
            description: "Verify Secure/HttpOnly/SameSite on every Set-Cookie seen.",
        },
        PlannedStep {
            id: "check_tls_config",
            needs: &["https_pending"],
            time_s: 5,
            risk: "safe",
            kind: "builtin",
            source: "veloscan",
            license: "MIT",
            description: "HTTPS reachability + header evaluation over a real TLS connection.",
        },
        PlannedStep {
            id: "external_httpx",
            needs: &["open_port"],
            time_s: 8,
            risk: "safe",
            kind: "external-cli",
            source: "https://github.com/projectdiscovery/httpx",
            license: "MIT",
            description:
                "Optional: HTTP probe + tech detection via the httpx binary (JSON output).",
        },
        PlannedStep {
            id: "external_nuclei",
            needs: &["open_port"],
            time_s: 20,
            risk: "safe",
            kind: "external-cli",
            source: "https://github.com/projectdiscovery/nuclei",
            license: "MIT",
            description:
                "Optional: template checks via the nuclei binary (JSONL output), capped timeout.",
        },
    ]
}

pub fn find_step<'a>(catalogue: &'a [PlannedStep], id: &str) -> Option<&'a PlannedStep> {
    catalogue.iter().find(|s| s.id == id)
}

pub fn menu_ids() -> Vec<String> {
    catalog().iter().map(|s| s.id.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_ids_are_unique() {
        let cat = catalog();
        let mut ids: Vec<&str> = cat.iter().map(|s| s.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), cat.len());
    }

    #[test]
    fn external_steps_record_source_and_license() {
        for step in catalog().iter().filter(|s| s.kind == "external-cli") {
            assert!(!step.source.is_empty(), "{} needs a source", step.id);
            assert!(!step.license.is_empty(), "{} needs a license", step.id);
        }
    }
}
