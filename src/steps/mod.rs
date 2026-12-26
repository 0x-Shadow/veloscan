//! Planned-step catalogue: the menu the picker (AI later, rules today)
//! is allowed to choose from. Steps are data, not free-form commands.
//!
//! Human-readable source of truth: `steps/catalog.toml` in the repo root.
//! The catalogue is mirrored in code for v0.1; loading the TOML file at
//! runtime is roadmap step S3. Keep both in sync when adding a step —
//! see docs/STEP_LIBRARY.md for the recipe.

/// One pre-planned job. The picker may select it and fill its settings;
/// it may never invent a new step or a raw command.
#[derive(Debug, Clone)]
pub struct PlannedStep {
    pub id: &'static str,
    /// Finding kinds that make this step worth running.
    pub needs: &'static [&'static str],
    /// Rough expected wall-clock cost.
    pub time_s: u64,
    /// `safe` = passive/read-only. Anything stronger needs operator approval.
    pub risk: &'static str,
    pub description: &'static str,
}

pub fn catalog() -> Vec<PlannedStep> {
    vec![
        PlannedStep {
            id: "recheck_security_headers",
            needs: &["missing_security_header"],
            time_s: 3,
            risk: "safe",
            description: "Re-fetch headers after fixes and diff against the expected set.",
        },
        PlannedStep {
            id: "review_open_ports",
            needs: &["open_port"],
            time_s: 5,
            risk: "safe",
            description: "Map open ports to likely services; flag non-web ports for review.",
        },
        PlannedStep {
            id: "test_cookie_flags",
            needs: &["cookie_missing_flags"],
            time_s: 3,
            risk: "safe",
            description: "Verify cookie flags on every Set-Cookie response in scope.",
        },
        PlannedStep {
            id: "check_tls_config",
            needs: &["https_pending"],
            time_s: 5,
            risk: "safe",
            description: "(roadmap S2) TLS version/cipher/expiry checks via rustls.",
        },
    ]
}

pub fn find_step<'a>(catalogue: &'a [PlannedStep], id: &str) -> Option<&'a PlannedStep> {
    catalogue.iter().find(|s| s.id == id)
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
}
