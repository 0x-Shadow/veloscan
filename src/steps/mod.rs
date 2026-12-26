//! Planned-step catalogue: the menu pickers may choose from, and the
//! manifest contract every step must satisfy.
//!
//! v0.3: the catalogue is loaded at runtime from `steps/catalog.toml`
//! (`load_catalog`), strictly validated (unique IDs, known kinds/risk
//! levels, source+licence for external steps). If the file is missing,
//! the embedded mirror (`catalog()`) is used with a warning — the scan
//! never hard-fails on a missing catalogue file. Keep both in sync;
//! recipe in docs/STEP_LIBRARY.md.

use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct PlannedStep {
    pub id: String,
    /// Finding kinds that make this step worth running.
    pub needs: Vec<String>,
    /// Rough expected wall-clock cost (seconds).
    pub time_s: u64,
    /// `safe` = passive/read-only. Anything else needs approval (R2).
    pub risk: String,
    /// `builtin` (Rust functions) or `external-cli` (pinned tools).
    pub kind: String,
    /// Upstream source identifier (crate/tool/project or URL).
    pub source: String,
    /// Licence of the external component (`MIT` for builtin code).
    pub license: String,
    pub description: String,
    /// Interface compatibility version (bump only on breaking changes).
    pub contract_version: u32,
    /// Version of this step's own implementation/integration.
    pub step_version: String,
    /// Hard execution timeout budget for this step.
    pub timeout_ms: u64,
    /// Maximum tool output retained/parsed (bytes).
    pub max_output_bytes: usize,
    /// Optional SHA-256 pin for an external binary (hex, lowercase).
    pub binary_sha256: Option<String>,
}

fn step(
    id: &str,
    needs: &[&str],
    time_s: u64,
    kind: &str,
    source: &str,
    license: &str,
    description: &str,
) -> PlannedStep {
    PlannedStep {
        id: id.to_string(),
        needs: needs.iter().map(|s| s.to_string()).collect(),
        time_s,
        risk: "safe".to_string(),
        kind: kind.to_string(),
        source: source.to_string(),
        license: license.to_string(),
        description: description.to_string(),
        contract_version: 1,
        step_version: "0.3.0".to_string(),
        timeout_ms: time_s.saturating_mul(1000),
        max_output_bytes: 1_048_576,
        binary_sha256: None,
    }
}

/// Embedded mirror of `steps/catalog.toml` (fallback + tests).
pub fn catalog() -> Vec<PlannedStep> {
    vec![
        step(
            "recheck_security_headers",
            &["missing_security_header"],
            3,
            "builtin",
            "veloscan",
            "MIT",
            "Re-fetch headers and re-evaluate the security-header set.",
        ),
        step(
            "review_open_ports",
            &["open_port"],
            5,
            "builtin",
            "veloscan",
            "MIT",
            "Re-probe common ports in parallel; list what is listening.",
        ),
        step(
            "test_cookie_flags",
            &["cookie_missing_flags"],
            3,
            "builtin",
            "veloscan",
            "MIT",
            "Verify Secure/HttpOnly/SameSite on every Set-Cookie seen.",
        ),
        step(
            "check_tls_config",
            &["https_pending"],
            5,
            "builtin",
            "veloscan",
            "MIT",
            "HTTPS reachability + header evaluation over a real TLS connection.",
        ),
        step(
            "external_httpx",
            &["open_port"],
            8,
            "external-cli",
            "https://github.com/projectdiscovery/httpx",
            "MIT",
            "Optional: HTTP probe + tech detection via the httpx binary (JSON output).",
        ),
        step(
            "external_nuclei",
            &["open_port"],
            20,
            "external-cli",
            "https://github.com/projectdiscovery/nuclei",
            "MIT",
            "Optional: template checks via the nuclei binary (JSONL output), capped timeout.",
        ),
    ]
}

pub fn find_step<'a>(catalogue: &'a [PlannedStep], id: &str) -> Option<&'a PlannedStep> {
    catalogue.iter().find(|s| s.id == id)
}

pub fn menu_ids(catalogue: &[PlannedStep]) -> Vec<String> {
    catalogue.iter().map(|s| s.id.clone()).collect()
}

// ---------- Runtime TOML loading + validation ----------

#[derive(Debug, Deserialize)]
struct RawCatalog {
    steps: Vec<RawStep>,
}

#[derive(Debug, Deserialize)]
struct RawStep {
    id: String,
    #[serde(default)]
    needs: Vec<String>,
    #[serde(default)]
    time_s: u64,
    #[serde(default = "default_risk")]
    risk: String,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    license: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_contract")]
    contract_version: u32,
    #[serde(default)]
    step_version: String,
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default)]
    max_output_bytes: usize,
    #[serde(default)]
    binary_sha256: Option<String>,
}

fn default_risk() -> String {
    "safe".to_string()
}
fn default_kind() -> String {
    "builtin".to_string()
}
fn default_contract() -> u32 {
    1
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub fn validate(catalogue: &[PlannedStep]) -> Result<(), String> {
    if catalogue.is_empty() {
        return Err("catalogue is empty".into());
    }
    let mut seen = std::collections::HashSet::new();
    for step in catalogue {
        if !valid_id(&step.id) {
            return Err(format!(
                "invalid step id `{}` (snake_case, starts with a letter)",
                step.id
            ));
        }
        if !seen.insert(step.id.clone()) {
            return Err(format!("duplicate step id `{}`", step.id));
        }
        if step.needs.is_empty() {
            return Err(format!("step `{}` has empty needs", step.id));
        }
        if !matches!(step.risk.as_str(), "safe" | "approval") {
            return Err(format!(
                "step `{}` has unknown risk `{}`",
                step.id, step.risk
            ));
        }
        if !matches!(step.kind.as_str(), "builtin" | "external-cli") {
            return Err(format!(
                "step `{}` has unknown kind `{}`",
                step.id, step.kind
            ));
        }
        if step.kind == "external-cli" && (step.source.is_empty() || step.license.is_empty()) {
            return Err(format!(
                "external step `{}` needs source + license",
                step.id
            ));
        }
        if step.timeout_ms == 0 || step.max_output_bytes == 0 {
            return Err(format!(
                "step `{}` needs timeout_ms and max_output_bytes > 0",
                step.id
            ));
        }
    }
    Ok(())
}

/// Load + validate a TOML catalogue. Missing file → embedded mirror.
pub fn load_catalog(path: &std::path::Path) -> Vec<PlannedStep> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => {
            eprintln!(
                "[veloscan] catalogue {} not found, using embedded mirror",
                path.display()
            );
            return catalog();
        }
    };
    let raw: RawCatalog = match toml::from_str(&text) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[veloscan] catalogue parse error ({e}), using embedded mirror");
            return catalog();
        }
    };
    let steps: Vec<PlannedStep> = raw
        .steps
        .into_iter()
        .map(|s| PlannedStep {
            timeout_ms: if s.timeout_ms == 0 {
                s.time_s.saturating_mul(1000).max(1000)
            } else {
                s.timeout_ms
            },
            max_output_bytes: if s.max_output_bytes == 0 {
                1_048_576
            } else {
                s.max_output_bytes
            },
            step_version: if s.step_version.is_empty() {
                "0.3.0".into()
            } else {
                s.step_version
            },
            id: s.id,
            needs: s.needs,
            time_s: s.time_s,
            risk: s.risk,
            kind: s.kind,
            source: s.source,
            license: s.license,
            description: s.description,
            contract_version: s.contract_version,
            binary_sha256: s.binary_sha256,
        })
        .collect();
    match validate(&steps) {
        Ok(()) => steps,
        Err(e) => {
            eprintln!("[veloscan] catalogue invalid ({e}), using embedded mirror");
            catalog()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_ids_are_unique() {
        let cat = catalog();
        let mut ids: Vec<&str> = cat.iter().map(|s| s.id.as_str()).collect();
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

    #[test]
    fn embedded_catalogue_validates() {
        assert!(validate(&catalog()).is_ok());
    }

    #[test]
    fn validation_rejects_duplicate_ids() {
        let mut cat = catalog();
        let dup = cat[0].clone();
        cat.push(dup);
        assert!(validate(&cat).is_err());
    }

    #[test]
    fn repo_toml_catalogue_loads_and_matches_embedded_ids() {
        let path = std::path::Path::new("steps/catalog.toml");
        let loaded = load_catalog(path);
        let mut a: Vec<String> = loaded.iter().map(|s| s.id.clone()).collect();
        let mut b: Vec<String> = catalog().iter().map(|s| s.id.clone()).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
    }
}
