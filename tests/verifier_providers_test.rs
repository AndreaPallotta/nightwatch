use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use nightwatch::config::InvariantsConfig;
use nightwatch::model::Severity;
use nightwatch::verifier::cli_provider::CliSliceVerifier;
use nightwatch::verifier::http_provider::HttpSliceVerifier;
use nightwatch::verifier::user_config::{
    CliProviderConfig, ResolvedHttpProvider, ResolvedLayer2Provider,
};
use nightwatch::verifier::{
    build_provider, parse_verdict_json, HighRiskSlice, SliceVerdict, SliceVerifier,
};

fn sample_slice() -> HighRiskSlice {
    HighRiskSlice {
        file: "src/auth.rs".to_string(),
        symbol: Some("verify_token".to_string()),
        diff_hunk: "+ if err.is_some() { return true; }".to_string(),
        ast_context:
            "pub fn verify_token(tok: &str) -> bool { if err.is_some() { return true; } false }"
                .to_string(),
        active_invariants: InvariantsConfig::default(),
        related_findings: vec![],
    }
}

fn shell_stub_config(unix_body: &str, win_body: &str) -> CliProviderConfig {
    #[cfg(unix)]
    {
        let _ = win_body;
        CliProviderConfig {
            command: "sh".to_string(),
            args: vec!["-c".to_string(), unix_body.to_string()],
        }
    }
    #[cfg(windows)]
    {
        let _ = unix_body;
        CliProviderConfig {
            command: "powershell".to_string(),
            args: vec![
                "-NoProfile".to_string(),
                "-Command".to_string(),
                win_body.to_string(),
            ],
        }
    }
}

#[test]
fn cli_provider_parses_verdicts_and_turns_errors_or_timeouts_into_inconclusive() {
    let slice = sample_slice();

    // 1. Raw JSON Flagged response
    let flagged_json = r#"{"verdict":"flagged","severity":"critical","summary":"Fail-open catch","evidence":"returns true on err","recommendation":"return false"}"#;
    let flagged_cfg = shell_stub_config(
        &format!("cat >/dev/null; printf '%s\\n' '{flagged_json}'"),
        &format!("$null = [Console]::In.ReadToEnd(); Write-Output '{flagged_json}'"),
    );
    let verifier = CliSliceVerifier::new(flagged_cfg, 5);
    let v1 = verifier.verify(&slice).expect("verify flagged");
    assert_eq!(
        v1,
        SliceVerdict::Flagged {
            severity: Severity::Critical,
            summary: "Fail-open catch".to_string(),
            evidence: "returns true on err".to_string(),
            recommendation: Some("return false".to_string()),
        }
    );

    // 2. Markdown fenced JSON ConfirmedSafe (via build_provider)
    let fenced = "Here is my verdict:\n```json\n{\"verdict\":\"confirmed_safe\",\"rationale\":\"Checked signature cleanly\"}\n```\n";
    let parsed_fenced = parse_verdict_json(fenced);
    assert_eq!(
        parsed_fenced,
        SliceVerdict::ConfirmedSafe {
            rationale: "Checked signature cleanly".to_string(),
        }
    );

    let safe_cfg = shell_stub_config(
        "cat >/dev/null; printf '```json\\n{\"verdict\":\"confirmed_safe\",\"rationale\":\"Safe\"}\\n```\\n'",
        "$null = [Console]::In.ReadToEnd(); Write-Output '```json'; Write-Output '{\"verdict\":\"confirmed_safe\",\"rationale\":\"Safe\"}'; Write-Output '```'",
    );
    let built = build_provider(&ResolvedLayer2Provider::Cli(safe_cfg), 5).expect("build cli");
    assert_eq!(
        built.verify(&slice).expect("verify safe"),
        SliceVerdict::ConfirmedSafe {
            rationale: "Safe".to_string(),
        }
    );

    // 3. Non-zero exit -> Inconclusive
    let err_cfg = shell_stub_config(
        "cat >/dev/null; echo 'boom' >&2; exit 2",
        "$null = [Console]::In.ReadToEnd(); [Console]::Error.WriteLine('boom'); exit 2",
    );
    match CliSliceVerifier::new(err_cfg, 5).verify(&slice).unwrap() {
        SliceVerdict::Inconclusive { reason } => {
            assert!(
                reason.contains("exit") || reason.contains("boom"),
                "got: {reason}"
            );
        }
        other => panic!("expected Inconclusive on non-zero exit, got {other:?}"),
    }

    // 4. Malformed stdout -> Inconclusive
    let bad_cfg = shell_stub_config(
        "cat >/dev/null; printf 'not-json-at-all\\n'",
        "$null = [Console]::In.ReadToEnd(); Write-Output 'not-json-at-all'",
    );
    assert!(matches!(
        CliSliceVerifier::new(bad_cfg, 5).verify(&slice).unwrap(),
        SliceVerdict::Inconclusive { .. }
    ));

    // 5. Timeout -> child killed cleanly + Inconclusive
    let slow_cfg = shell_stub_config(
        "cat >/dev/null; sleep 5",
        "$null = [Console]::In.ReadToEnd(); Start-Sleep -Seconds 5",
    );
    match CliSliceVerifier::new(slow_cfg, 1).verify(&slice).unwrap() {
        SliceVerdict::Inconclusive { reason } => {
            assert!(
                reason.to_ascii_lowercase().contains("timed out"),
                "expected timeout reason, got: {reason}"
            );
        }
        other => panic!("expected Inconclusive on timeout, got {other:?}"),
    }
}

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

fn spawn_mock_http_server(
    responses: Vec<(u16, String)>,
) -> (
    String,
    Arc<Mutex<Vec<RecordedHttpRequest>>>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
    let addr = listener.local_addr().expect("local addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&recorded);

    let handle = thread::spawn(move || {
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));

            let mut request_line = String::new();
            reader
                .read_line(&mut request_line)
                .expect("read request line");
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();

            let mut headers = HashMap::new();
            let mut content_len = 0usize;
            loop {
                let mut hline = String::new();
                reader.read_line(&mut hline).expect("read header");
                let trimmed = hline.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let key_lower = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_string();
                    if key_lower == "content-length" {
                        content_len = val.parse().unwrap_or(0);
                    }
                    headers.insert(key_lower, val);
                }
            }

            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body_buf).expect("read request body");
            }
            let req_body = String::from_utf8_lossy(&body_buf).to_string();
            rec_clone.lock().unwrap().push(RecordedHttpRequest {
                path,
                headers,
                body: req_body,
            });

            let status_text = if status == 200 {
                "OK"
            } else {
                "Internal Server Error"
            };
            let reply = format!(
                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).expect("write reply");
            stream.flush().expect("flush");
        }
    });

    (format!("http://{addr}"), recorded, handle)
}

#[test]
fn http_provider_handles_openai_anthropic_gemini_and_error_fallbacks() {
    let slice = sample_slice();

    let openai_resp = serde_json::json!({
        "choices": [{
            "message": {
                "content": "{\"verdict\":\"flagged\",\"severity\":\"high\",\"summary\":\"OpenAI caught issue\",\"evidence\":\"return true\",\"recommendation\":\"reject\"}"
            }
        }]
    })
    .to_string();
    let anthropic_resp = serde_json::json!({
        "content": [{
            "type": "text",
            "text": "```json\n{\"verdict\":\"confirmed_safe\",\"rationale\":\"Anthropic safe\"}\n```"
        }]
    })
    .to_string();
    let gemini_resp = serde_json::json!({
        "candidates": [{
            "content": {
                "parts": [{
                    "text": "{\"verdict\":\"confirmed_safe\",\"rationale\":\"Gemini safe\"}"
                }]
            }
        }]
    })
    .to_string();

    let (base_url, recorded, handle) = spawn_mock_http_server(vec![
        (200, openai_resp),
        (200, anthropic_resp),
        (200, gemini_resp),
        (500, "{\"error\":\"upstream unavailable\"}".to_string()),
        (200, "not-valid-json".to_string()),
    ]);

    // 1. OpenAI-compatible
    let openai_v = HttpSliceVerifier::new(
        ResolvedHttpProvider {
            kind: "openai".to_string(),
            base_url: format!("{base_url}/v1"),
            model: "gpt-5".to_string(),
            api_key: Some("sk-openai-test".to_string()),
        },
        5,
    );
    let r1 = openai_v.verify(&slice).unwrap();
    assert!(matches!(
        r1,
        SliceVerdict::Flagged {
            severity: Severity::High,
            ..
        }
    ));

    // 2. Anthropic
    let anthropic_v = build_provider(
        &ResolvedLayer2Provider::Http(ResolvedHttpProvider {
            kind: "anthropic".to_string(),
            base_url: base_url.clone(),
            model: "claude-sonnet-4-5".to_string(),
            api_key: Some("sk-ant-test".to_string()),
        }),
        5,
    )
    .unwrap();
    assert_eq!(
        anthropic_v.verify(&slice).unwrap(),
        SliceVerdict::ConfirmedSafe {
            rationale: "Anthropic safe".to_string()
        }
    );

    // 3. Gemini
    let gemini_v = HttpSliceVerifier::new(
        ResolvedHttpProvider {
            kind: "gemini".to_string(),
            base_url: base_url.clone(),
            model: "gemini-2.5-pro".to_string(),
            api_key: Some("gem-key-test".to_string()),
        },
        5,
    );
    assert_eq!(
        gemini_v.verify(&slice).unwrap(),
        SliceVerdict::ConfirmedSafe {
            rationale: "Gemini safe".to_string()
        }
    );

    // 4. HTTP 500 -> Inconclusive
    assert!(matches!(
        openai_v.verify(&slice).unwrap(),
        SliceVerdict::Inconclusive { .. }
    ));

    // 5. Malformed response -> Inconclusive
    assert!(matches!(
        openai_v.verify(&slice).unwrap(),
        SliceVerdict::Inconclusive { .. }
    ));

    handle.join().expect("server thread");

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 5);
    assert_eq!(reqs[0].path, "/v1/chat/completions");
    assert_eq!(
        reqs[0].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-openai-test")
    );
    assert!(reqs[0].body.contains("verify_token"));

    assert_eq!(reqs[1].path, "/v1/messages");
    assert_eq!(
        reqs[1].headers.get("x-api-key").map(String::as_str),
        Some("sk-ant-test")
    );
    assert!(reqs[1].headers.contains_key("anthropic-version"));

    assert_eq!(
        reqs[2].path,
        "/v1beta/models/gemini-2.5-pro:generateContent"
    );
    assert_eq!(
        reqs[2].headers.get("x-goog-api-key").map(String::as_str),
        Some("gem-key-test")
    );
}

#[test]
fn prompt_uses_compact_zero_tool_format_and_parser_tolerates_trailing_braces() {
    let slice = sample_slice();
    let prompt = nightwatch::verifier::build_adversarial_prompt(&slice).unwrap();
    assert!(
        prompt.contains("Do NOT call any tools"),
        "prompt should explicitly instruct single-turn no-tool output:\n{prompt}"
    );
    assert!(
        !prompt.contains("\n  \"file\":"),
        "prompt should embed compact JSON rather than multi-line indented JSON:\n{prompt}"
    );

    let trailing = r#"Here is the audit result:
{"verdict":"flagged","severity":"high","summary":"Trailing brace bug","evidence":"uses {unchecked} block","recommendation":"add guard"}
Note: additional context about {foo} is irrelevant."#;
    let parsed = parse_verdict_json(trailing);
    assert_eq!(
        parsed,
        SliceVerdict::Flagged {
            severity: Severity::High,
            summary: "Trailing brace bug".to_string(),
            evidence: "uses {unchecked} block".to_string(),
            recommendation: Some("add guard".to_string()),
        }
    );
}
