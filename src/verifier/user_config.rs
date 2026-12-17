use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::model::{NightwatchError, Result};

/// User-local Nightwatch configuration loaded from `~/.config/nightwatch/config.toml`
/// (or `$NIGHTWATCH_CONFIG_PATH`). Credentials never live in repository Git history.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    pub layer2: UserLayer2Config,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserLayer2Config {
    pub provider: String,
    pub cli: CliProviderConfig,
    pub http: HttpProviderConfig,
}

impl Default for UserLayer2Config {
    fn default() -> Self {
        Self {
            provider: "none".to_string(),
            cli: CliProviderConfig::default(),
            http: HttpProviderConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CliProviderConfig {
    pub command: String,
    pub args: Vec<String>,
}

impl Default for CliProviderConfig {
    fn default() -> Self {
        Self {
            command: "claude".to_string(),
            args: vec![
                "-p".to_string(),
                "--output-format".to_string(),
                "text".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpProviderConfig {
    pub base_url: String,
    pub model: String,
    pub api_key_env: String,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHttpProvider {
    pub kind: String,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedLayer2Provider {
    Cli(CliProviderConfig),
    Http(ResolvedHttpProvider),
}

impl ResolvedLayer2Provider {
    pub fn provider_name(&self) -> &str {
        match self {
            Self::Cli(cli) => &cli.command,
            Self::Http(http) => &http.kind,
        }
    }
}

pub fn user_config_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("NIGHTWATCH_CONFIG_PATH").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("nightwatch").join("config.toml"));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("nightwatch")
            .join("config.toml"),
    )
}

pub fn load_user_config() -> Result<UserConfig> {
    let Some(path) = user_config_path() else {
        return Ok(UserConfig::default());
    };
    if !path.exists() {
        return Ok(UserConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    let parsed: UserConfig = toml::from_str(&raw)?;
    Ok(parsed)
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Resolves the Layer 2 verifier backend with precedence:
/// CLI flag override > `NIGHTWATCH_L2_*` env vars > `~/.config/nightwatch/config.toml`.
pub fn resolve_layer2_provider(
    cli_override: Option<&str>,
) -> Result<Option<ResolvedLayer2Provider>> {
    let cfg = load_user_config()?;

    let raw_provider = cli_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| non_empty_env("NIGHTWATCH_L2_PROVIDER"))
        .unwrap_or_else(|| cfg.layer2.provider.trim().to_string());

    let provider_lower = raw_provider.to_ascii_lowercase();
    if provider_lower.is_empty() || provider_lower == "none" {
        return Ok(None);
    }

    match provider_lower.as_str() {
        "cli" => {
            let mut cli = cfg.layer2.cli;
            if cli.command.trim().is_empty() {
                cli.command = "claude".to_string();
            }
            Ok(Some(ResolvedLayer2Provider::Cli(cli)))
        }
        "openai" | "anthropic" | "gemini" => {
            let base_url = non_empty_env("NIGHTWATCH_L2_BASE_URL")
                .or_else(|| {
                    let s = cfg.layer2.http.base_url.trim();
                    (!s.is_empty()).then(|| s.to_string())
                })
                .unwrap_or_else(|| default_base_url(&provider_lower).to_string());

            let model = non_empty_env("NIGHTWATCH_L2_MODEL")
                .or_else(|| {
                    let s = cfg.layer2.http.model.trim();
                    (!s.is_empty()).then(|| s.to_string())
                })
                .unwrap_or_else(|| default_model(&provider_lower).to_string());

            let api_key = non_empty_env("NIGHTWATCH_L2_API_KEY")
                .or_else(|| {
                    let env_name = cfg.layer2.http.api_key_env.trim();
                    if env_name.is_empty() {
                        None
                    } else {
                        non_empty_env(env_name)
                    }
                })
                .or_else(|| {
                    cfg.layer2
                        .http
                        .api_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                });

            Ok(Some(ResolvedLayer2Provider::Http(ResolvedHttpProvider {
                kind: provider_lower,
                base_url,
                model,
                api_key,
            })))
        }
        other => Err(NightwatchError::Config(format!(
            "Unsupported Layer 2 provider '{other}'; expected 'cli', 'openai', 'anthropic', 'gemini', or 'none'"
        ))),
    }
}

fn default_base_url(kind: &str) -> &'static str {
    match kind {
        "anthropic" => "https://api.anthropic.com",
        "gemini" => "https://generativelanguage.googleapis.com",
        _ => "https://api.openai.com/v1",
    }
}

fn default_model(kind: &str) -> &'static str {
    match kind {
        "anthropic" => "claude-sonnet-4-5",
        "gemini" => "gemini-2.5-pro",
        _ => "gpt-5",
    }
}
