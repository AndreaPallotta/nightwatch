use std::time::Duration;

use serde_json::{json, Value};

use crate::model::Result;

use super::user_config::ResolvedHttpProvider;
use super::{
    build_adversarial_prompt, parse_verdict_json, HighRiskSlice, SliceVerdict, SliceVerifier,
};

/// Synchronous HTTP Layer 2 [`SliceVerifier`] powered by `ureq` + `rustls`.
pub struct HttpSliceVerifier {
    config: ResolvedHttpProvider,
    timeout_secs: u64,
}

impl HttpSliceVerifier {
    pub fn new(config: ResolvedHttpProvider, timeout_secs: u64) -> Self {
        Self {
            config,
            timeout_secs: timeout_secs.max(1),
        }
    }
}

impl SliceVerifier for HttpSliceVerifier {
    fn name(&self) -> &str {
        &self.config.kind
    }

    fn verify(&self, slice: &HighRiskSlice) -> Result<SliceVerdict> {
        let prompt = build_adversarial_prompt(slice)?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(self.timeout_secs)))
            .http_status_as_error(false)
            .build()
            .into();

        let base = self.config.base_url.trim_end_matches('/');
        let (url, body) = match self.config.kind.as_str() {
            "anthropic" => (
                format!("{base}/v1/messages"),
                json!({
                    "model": self.config.model,
                    "max_tokens": 1024,
                    "messages": [{ "role": "user", "content": prompt }],
                }),
            ),
            "gemini" => (
                format!("{base}/v1beta/models/{}:generateContent", self.config.model),
                json!({
                    "contents": [{ "parts": [{ "text": prompt }] }],
                }),
            ),
            _ => (
                format!("{base}/chat/completions"),
                json!({
                    "model": self.config.model,
                    "temperature": 0,
                    "messages": [{ "role": "user", "content": prompt }],
                }),
            ),
        };

        let mut req = agent.post(&url).header("Content-Type", "application/json");
        if let Some(key) = self.config.api_key.as_deref() {
            match self.config.kind.as_str() {
                "anthropic" => {
                    req = req
                        .header("x-api-key", key)
                        .header("anthropic-version", "2023-06-01");
                }
                "gemini" => {
                    req = req.header("x-goog-api-key", key);
                }
                _ => {
                    req = req.header("Authorization", &format!("Bearer {key}"));
                }
            }
        } else if self.config.kind == "anthropic" {
            req = req.header("anthropic-version", "2023-06-01");
        }

        let mut response = match req.send_json(&body) {
            Ok(resp) => resp,
            Err(err) => {
                return Ok(SliceVerdict::Inconclusive {
                    reason: format!("Layer 2 HTTP request failed ({}): {err}", self.config.kind),
                });
            }
        };

        let status = response.status().as_u16();
        let raw_body = match response.body_mut().read_to_string() {
            Ok(txt) => txt,
            Err(err) => {
                return Ok(SliceVerdict::Inconclusive {
                    reason: format!("Failed to read HTTP response body: {err}"),
                });
            }
        };

        if !(200..300).contains(&status) {
            let preview: String = raw_body.chars().take(200).collect();
            return Ok(SliceVerdict::Inconclusive {
                reason: format!("Layer 2 HTTP {status}: {preview}"),
            });
        }

        let parsed: Value = match serde_json::from_str(&raw_body) {
            Ok(val) => val,
            Err(err) => {
                return Ok(SliceVerdict::Inconclusive {
                    reason: format!("Layer 2 HTTP response was not valid JSON: {err}"),
                });
            }
        };

        let Some(text) = extract_provider_text(&self.config.kind, &parsed) else {
            return Ok(SliceVerdict::Inconclusive {
                reason: format!(
                    "Layer 2 HTTP response for '{}' missing expected text content",
                    self.config.kind
                ),
            });
        };

        Ok(parse_verdict_json(text))
    }
}

fn extract_provider_text<'a>(kind: &str, payload: &'a Value) -> Option<&'a str> {
    match kind {
        "anthropic" => payload
            .get("content")?
            .as_array()?
            .iter()
            .find_map(|block| block.get("text").and_then(Value::as_str)),
        "gemini" => payload
            .get("candidates")?
            .as_array()?
            .first()?
            .get("content")?
            .get("parts")?
            .as_array()?
            .first()?
            .get("text")
            .and_then(Value::as_str),
        _ => payload
            .get("choices")?
            .as_array()?
            .first()?
            .get("message")?
            .get("content")
            .and_then(Value::as_str),
    }
}
