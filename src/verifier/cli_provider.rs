use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::model::Result;

use super::user_config::CliProviderConfig;
use super::{
    build_adversarial_prompt, parse_verdict_json, HighRiskSlice, SliceVerdict, SliceVerifier,
};

/// Layer 2 [`SliceVerifier`] invoking a local headless CLI command (e.g. `claude -p`, `codex`, `ollama`).
pub struct CliSliceVerifier {
    config: CliProviderConfig,
    timeout_secs: u64,
}

impl CliSliceVerifier {
    pub fn new(config: CliProviderConfig, timeout_secs: u64) -> Self {
        Self {
            config,
            timeout_secs: timeout_secs.max(1),
        }
    }
}

impl SliceVerifier for CliSliceVerifier {
    fn name(&self) -> &str {
        &self.config.command
    }

    fn verify(&self, slice: &HighRiskSlice) -> Result<SliceVerdict> {
        let prompt = build_adversarial_prompt(slice)?;
        let mut child = match Command::new(&self.config.command)
            .args(&self.config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
                return Ok(SliceVerdict::Inconclusive {
                    reason: format!(
                        "Failed to spawn Layer 2 CLI '{}': {err}",
                        self.config.command
                    ),
                });
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(prompt.as_bytes());
            let _ = stdin.flush();
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let out_handle = thread::spawn(move || {
            let mut buf = String::new();
            if let Some(mut out) = stdout_pipe {
                let _ = out.read_to_string(&mut buf);
            }
            buf
        });
        let err_handle = thread::spawn(move || {
            let mut buf = String::new();
            if let Some(mut err) = stderr_pipe {
                let _ = err.read_to_string(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Ok(SliceVerdict::Inconclusive {
                        reason: format!("Layer 2 CLI wait failed: {err}"),
                    });
                }
            }
        };

        let stdout_text = out_handle.join().unwrap_or_default();
        let stderr_text = err_handle.join().unwrap_or_default();

        let Some(status) = status else {
            return Ok(SliceVerdict::Inconclusive {
                reason: format!(
                    "Layer 2 CLI '{}' timed out after {}s",
                    self.config.command, self.timeout_secs
                ),
            });
        };

        if !status.success() {
            let detail = stderr_text.trim();
            return Ok(SliceVerdict::Inconclusive {
                reason: if detail.is_empty() {
                    format!(
                        "Layer 2 CLI '{}' exited with status {}",
                        self.config.command, status
                    )
                } else {
                    format!(
                        "Layer 2 CLI '{}' exited with status {}: {detail}",
                        self.config.command, status
                    )
                },
            });
        }

        Ok(parse_verdict_json(&stdout_text))
    }
}
