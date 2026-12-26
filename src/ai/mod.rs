//! Next-step pickers + multi-provider LLM support.
//!
//! - `RulePicker` — deterministic, instant, zero cost, always available.
//! - `LlmPicker` — sends ONLY the compact brief (`ai::brief`) to one of
//!   three provider shapes, accepts back step IDs, validates EVERY ID
//!   against the catalogue. Any failure → empty → rule fallback.
//!
//! Providers (model runs server-side; Veloscan stays one Rust binary):
//! - `openai`: OpenAI-compatible `/v1/chat/completions`
//!   (OpenAI, relays/gateways, LM Studio, vLLM, llama.cpp server)
//! - `ollama`: local Ollama `/api/chat` (Qwen, Hermes, Llama, …)
//! - `anthropic`: Anthropic `/v1/messages`
//!
//! API keys come from environment variables (never argv, never logged):
//! `--llm-api-key-env NAME`, defaulting per provider
//! (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, none for local Ollama).

pub mod brief;

use crate::model::{Chain, Finding};
use crate::steps::{self, PlannedStep};

pub trait NextStepPicker {
    fn pick_many(&self, brief: &str, findings: &[Finding], chains: &[Chain]) -> Vec<String>;
}

#[derive(Debug, Clone)]
pub struct RulePicker {
    pub catalogue: Vec<PlannedStep>,
}

impl Default for RulePicker {
    fn default() -> Self {
        Self {
            catalogue: steps::catalog(),
        }
    }
}

impl NextStepPicker for RulePicker {
    fn pick_many(&self, _brief: &str, findings: &[Finding], _chains: &[Chain]) -> Vec<String> {
        let present: Vec<&str> = findings.iter().map(|f| f.kind.as_str()).collect();
        self.catalogue
            .iter()
            .filter(|step| step.needs.iter().any(|n| present.contains(&n.as_str())))
            .map(|step| step.id.clone())
            .collect()
    }
}

// ---------- LLM providers ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmProvider {
    OpenAiChat,
    OllamaChat,
    AnthropicMessages,
}

impl LlmProvider {
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "openai" | "openai-compatible" | "openai-chat" => Some(Self::OpenAiChat),
            "ollama" => Some(Self::OllamaChat),
            "anthropic" | "claude" => Some(Self::AnthropicMessages),
            _ => None,
        }
    }

    pub fn default_endpoint(self) -> &'static str {
        match self {
            Self::OpenAiChat => "https://api.openai.com/v1/chat/completions",
            Self::OllamaChat => "http://127.0.0.1:11434/api/chat",
            Self::AnthropicMessages => "https://api.anthropic.com/v1/messages",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Self::OpenAiChat => "gpt-4o-mini",
            Self::OllamaChat => "qwen2.5:7b",
            Self::AnthropicMessages => "claude-sonnet-4-5",
        }
    }

    pub fn default_key_env(self) -> Option<&'static str> {
        match self {
            Self::OpenAiChat => Some("OPENAI_API_KEY"),
            Self::AnthropicMessages => Some("ANTHROPIC_API_KEY"),
            Self::OllamaChat => None,
        }
    }

    /// Infer the provider shape from an endpoint URL when none is named.
    pub fn infer(endpoint: &str) -> Self {
        let e = endpoint.to_lowercase();
        if e.contains("anthropic") || e.ends_with("/v1/messages") {
            Self::AnthropicMessages
        } else if e.contains(":11434") || e.contains("/api/chat") {
            Self::OllamaChat
        } else {
            Self::OpenAiChat
        }
    }
}

#[derive(Clone)]
pub struct LlmPicker {
    provider: LlmProvider,
    endpoint: String,
    model: String,
    api_key: Option<String>,
    catalogue: Vec<PlannedStep>,
    client: reqwest::blocking::Client,
}

impl LlmPicker {
    pub fn new(
        provider: LlmProvider,
        endpoint: Option<&str>,
        model: Option<&str>,
        api_key: Option<String>,
        catalogue: Vec<PlannedStep>,
    ) -> Self {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .user_agent("Veloscan/0.3 picker")
            .build()
            .unwrap_or_default();
        Self {
            provider,
            endpoint: endpoint
                .map(|e| e.trim_end_matches('/').to_string())
                .unwrap_or_else(|| provider.default_endpoint().to_string()),
            model: model
                .filter(|m| !m.is_empty())
                .unwrap_or(provider.default_model())
                .to_string(),
            api_key,
            catalogue,
            client,
        }
    }
}

const SYSTEM_PROMPT: &str = "You choose next security-scan steps from MENU. Reply ONLY with compact JSON {\"steps\":[\"step_id\"]} using IDs from MENU. No prose, no commands, no new IDs.";

fn extract_steps(text: &str) -> Vec<String> {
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
        for pointer in [
            "/choices/0/message/content",
            "/message/content",
            "/content/0/text",
            "/response",
        ] {
            if let Some(content) = value.pointer(pointer).and_then(|v| v.as_str()) {
                let from_content = parse_obj(content);
                if !from_content.is_empty() {
                    return from_content;
                }
            }
        }
    }
    Vec::new()
}

impl NextStepPicker for LlmPicker {
    fn pick_many(&self, brief: &str, _findings: &[Finding], _chains: &[Chain]) -> Vec<String> {
        let mut request = self.client.post(&self.endpoint);
        let body = match self.provider {
            LlmProvider::OpenAiChat => {
                if let Some(key) = &self.api_key {
                    request = request.bearer_auth(key);
                }
                serde_json::json!({
                    "model": self.model,
                    "temperature": 0.0,
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": brief}
                    ]
                })
            }
            LlmProvider::OllamaChat => {
                serde_json::json!({
                    "model": self.model,
                    "stream": false,
                    "options": {"temperature": 0.0},
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": brief}
                    ]
                })
            }
            LlmProvider::AnthropicMessages => {
                if let Some(key) = &self.api_key {
                    request = request.header("x-api-key", key);
                }
                request = request.header("anthropic-version", "2023-06-01");
                serde_json::json!({
                    "model": self.model,
                    "max_tokens": 200,
                    "temperature": 0.0,
                    "system": SYSTEM_PROMPT,
                    "messages": [
                        {"role": "user", "content": brief}
                    ]
                })
            }
        };
        let Ok(response) = request.json(&body).send() else {
            return Vec::new();
        };
        let Ok(text) = response.text() else {
            return Vec::new();
        };
        let mut out: Vec<String> = Vec::new();
        for id in extract_steps(&text) {
            if steps::find_step(&self.catalogue, &id).is_some() && !out.contains(&id) {
                out.push(id);
            }
        }
        out
    }
}

/// Top-level picker: LLM first (when configured), rules as instant fallback.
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
                    RulePicker {
                        catalogue: p.catalogue.clone(),
                    }
                    .pick_many(brief, findings, chains)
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
            RulePicker::default().pick_many("", &findings, &[]),
            vec!["recheck_security_headers".to_string()]
        );
    }

    #[test]
    fn extract_steps_accepts_all_provider_shapes() {
        assert_eq!(
            extract_steps(r#"{"steps":["review_open_ports"]}"#),
            vec!["review_open_ports".to_string()]
        );
        let openai = r#"{"choices":[{"message":{"content":"{\"steps\":[\"a_b\"]}"}}]}"#;
        assert_eq!(extract_steps(openai), vec!["a_b".to_string()]);
        let ollama = r#"{"message":{"content":"{\"steps\":[\"c_d\"]}"},"done":true}"#;
        assert_eq!(extract_steps(ollama), vec!["c_d".to_string()]);
        let anthropic = r#"{"content":[{"type":"text","text":"{\"steps\":[\"e_f\"]}"}]}"#;
        assert_eq!(extract_steps(anthropic), vec!["e_f".to_string()]);
        assert!(extract_steps(r#"{"nope":1}"#).is_empty());
    }

    #[test]
    fn provider_inference_and_defaults() {
        assert_eq!(
            LlmProvider::infer("http://127.0.0.1:11434/api/chat"),
            LlmProvider::OllamaChat
        );
        assert_eq!(
            LlmProvider::infer("https://api.anthropic.com/v1/messages"),
            LlmProvider::AnthropicMessages
        );
        assert_eq!(
            LlmProvider::infer("https://api.openai.com/v1/chat/completions"),
            LlmProvider::OpenAiChat
        );
        assert_eq!(
            LlmProvider::parse("claude"),
            Some(LlmProvider::AnthropicMessages)
        );
        assert_eq!(LlmProvider::parse("ollama"), Some(LlmProvider::OllamaChat));
    }
}
