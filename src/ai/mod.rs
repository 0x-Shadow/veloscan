//! Next-step pickers. Two implementations, same trait, same guardrails:
//!
//! - `RulePicker` — deterministic, instant, zero cost, always available.
//! - `LlmPicker` — sends ONLY the compact brief (`ai::brief`, a few hundred
//!   tokens) to an OpenAI-compatible endpoint (local Ollama/Qwen/Hermes or
//!   a cloud API), accepts back step IDs, and validates every ID against
//!   the catalogue. Any failure → empty → orchestrator falls back to rules.
//!
//! The picker never returns commands, URLs, or code — only catalogue IDs.

pub mod brief;

use crate::model::{Chain, Finding};
use crate::steps;

pub trait NextStepPicker {
    fn pick_many(&self, brief: &str, findings: &[Finding], chains: &[Chain]) -> Vec<String>;
}

#[derive(Debug, Clone)]
pub struct RulePicker;

impl NextStepPicker for RulePicker {
    fn pick_many(&self, _brief: &str, findings: &[Finding], _chains: &[Chain]) -> Vec<String> {
        let catalogue = steps::catalog();
        let present: Vec<&str> = findings.iter().map(|f| f.kind.as_str()).collect();
        catalogue
            .iter()
            .filter(|step| step.needs.iter().any(|n| present.contains(n)))
            .map(|step| step.id.to_string())
            .collect()
    }
}

/// LLM-backed picker over any OpenAI-compatible `/chat/completions` style
/// endpoint. The endpoint runs the model (Ollama, vLLM, llama.cpp server,
/// or a cloud gateway) — Veloscan itself stays a single Rust binary.
#[derive(Clone)]
pub struct LlmPicker {
    endpoint: String,
    model: String,
    client: reqwest::blocking::Client,
}

impl LlmPicker {
    pub fn new(endpoint: &str, model: &str) -> Self {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .user_agent("Veloscan/0.1 picker")
            .build()
            .unwrap_or_default();
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            model: model.to_string(),
            client,
        }
    }
}

fn extract_steps(text: &str) -> Vec<String> {
    // Accept either a bare {"steps":[...]} object or a chat completion whose
    // message content contains one. Anything else is ignored (→ fallback).
    let parse_obj = |s: &str| -> Vec<String> {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(s) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(arr) = value.get("steps").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(id) = item.as_str() {
                    out.push(id.to_string());
                }
            }
        } else if let Some(id) = value.get("step").and_then(|v| v.as_str()) {
            out.push(id.to_string());
        }
        out
    };

    let direct = parse_obj(text);
    if !direct.is_empty() {
        return direct;
    }
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(content) = value
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
        {
            return parse_obj(content);
        }
    }
    Vec::new()
}

impl NextStepPicker for LlmPicker {
    fn pick_many(&self, brief: &str, _findings: &[Finding], _chains: &[Chain]) -> Vec<String> {
        let body = serde_json::json!({
            "model": self.model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": "You choose next security-scan steps. Reply ONLY with compact JSON {\"steps\":[\"step_id\"]} using IDs from MENU. No prose, no commands."},
                {"role": "user", "content": brief}
            ]
        });
        let Ok(response) = self.client.post(&self.endpoint).json(&body).send() else {
            return Vec::new();
        };
        let Ok(text) = response.text() else {
            return Vec::new();
        };
        // Validate hard: catalogue IDs only, deduplicated, order preserved.
        let catalogue = steps::catalog();
        let mut out: Vec<String> = Vec::new();
        for id in extract_steps(&text) {
            if steps::find_step(&catalogue, &id).is_some() && !out.contains(&id) {
                out.push(id);
            }
        }
        out
    }
}

/// Top-level picker used by the orchestrator. `Llm` silently falls back to
/// rules when the model is unreachable or its answer fails validation.
#[derive(Clone)]
pub enum Picker {
    Rule(RulePicker),
    Llm(LlmPicker),
}

impl Picker {
    pub fn pick_many(&self, brief: &str, findings: &[Finding], chains: &[Chain]) -> Vec<String> {
        match self {
            Picker::Rule(p) => p.pick_many(brief, findings, chains),
            Picker::Llm(p) => {
                let chosen = p.pick_many(brief, findings, chains);
                if chosen.is_empty() {
                    RulePicker.pick_many(brief, findings, chains)
                } else {
                    chosen
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_picker_returns_matching_steps_in_catalogue_order() {
        let findings = vec![Finding::new(
            "missing_security_header",
            "http://lab",
            "low",
            "missing x",
            1.0,
        )];
        assert_eq!(
            RulePicker.pick_many("", &findings, &[]),
            vec!["recheck_security_headers".to_string()]
        );
    }

    #[test]
    fn extract_steps_accepts_bare_and_chat_shapes() {
        assert_eq!(
            extract_steps(r#"{"steps":["review_open_ports"]}"#),
            vec!["review_open_ports".to_string()]
        );
        let chat = r#"{"choices":[{"message":{"content":"{\"steps\":[\"a_b\"]}"}}]}"#;
        assert_eq!(extract_steps(chat), vec!["a_b".to_string()]);
        assert!(extract_steps(r#"{"nope":1}"#).is_empty());
    }
}
