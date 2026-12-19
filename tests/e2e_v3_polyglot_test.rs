use std::fs;
use std::path::Path;
use std::process::Command;

use nightwatch::analyzer::run_scan;
use nightwatch::briefing::{build_briefing, render_markdown};
use nightwatch::codemap::{generate_repo_map, shrink_path};
use nightwatch::config::INVARIANTS_REL_PATH;
use nightwatch::git::GitRepo;
use nightwatch::mcp::serve_stdio_lazy;
use nightwatch::run_store::RunStore;
use serde_json::{json, Value};
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn v3_polyglot_repo_covers_python_go_react_vue_angular_codemap_mcp_and_briefing() {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init"]);
    git(dir.path(), &["config", "user.name", "Polyglot"]);
    git(dir.path(), &["config", "user.email", "poly@example.com"]);

    fs::create_dir_all(dir.path().join(".nightwatch")).unwrap();
    fs::write(dir.path().join(INVARIANTS_REL_PATH), "").unwrap();

    let baseline_files = [
        (
            "py/auth.py",
            "__all__ = [\"issue_session\"]\n\ndef issue_session(user):\n    return user\n",
        ),
        (
            "go/handler.go",
            "package handler\n\nfunc LegacyEndpoint() bool {\n\treturn true\n}\n",
        ),
        (
            "web/Widget.vue",
            "<template><div>ok</div></template>\n<script lang=\"ts\">\nexport function legacyWidget() { return 1; }\n</script>\n",
        ),
    ];
    for (rel, body) in baseline_files {
        let abs = dir.path().join(rel);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        fs::write(&abs, body).unwrap();
    }
    git(dir.path(), &["add", "."]);
    git(
        dir.path(),
        &["commit", "-m", "chore: baseline polyglot repo (#26)"],
    );

    let repo = GitRepo::open(dir.path()).unwrap();
    let store = RunStore::open(&repo).unwrap();
    store.start_or_resume(None, Some("#26")).unwrap();

    let updated_files = [
        (
            "py/auth.py",
            "import subprocess\n__all__ = []\n\ndef run_cmd(arg):\n    subprocess.run(f'echo {arg}', shell=True)\n",
        ),
        (
            "go/handler.go",
            "package handler\n\nimport \"crypto/tls\"\n\nfunc NewTlsConfig() *tls.Config {\n\treturn &tls.Config{InsecureSkipVerify: true}\n}\n",
        ),
        (
            "web/App.tsx",
            "import React from 'react';\nexport function App({ raw }: { raw: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: raw }} />;\n}\n",
        ),
        (
            "web/Widget.vue",
            "<template>\n  <div v-html=\"rawHtml\"></div>\n</template>\n<script setup lang=\"ts\">\nexport function loadPanel() { return 1; }\n</script>\n",
        ),
        (
            "web/auth.guard.ts",
            "import { Injectable } from '@angular/core';\nimport { catchError, of } from 'rxjs';\n@Injectable()\nexport class AuthGuard {\n  canActivate(s$: any) { return s$.pipe(catchError(() => of(true))); }\n}\n",
        ),
        (
            "web/panel.component.html",
            "<div [innerHTML]=\"untrustedHtml\"></div>\n",
        ),
    ];
    for (rel, body) in updated_files {
        let abs = dir.path().join(rel);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        fs::write(&abs, body).unwrap();
    }

    let scan = run_scan(&repo, &store, false).unwrap();
    let rule_ids: Vec<&str> = scan.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rule_ids.contains(&"py-command-injection"));
    assert!(rule_ids.contains(&"go-tls-verify-disabled"));
    assert!(rule_ids.contains(&"react-dangerously-set-inner-html"));
    assert!(rule_ids.contains(&"vue-v-html-xss"));
    assert!(rule_ids.contains(&"angular-fail-open-guard"));
    assert!(rule_ids.contains(&"angular-inner-html-xss"));

    let breaking_files: Vec<&str> = scan
        .findings
        .iter()
        .filter(|f| f.rule_id == "breaking-api-change")
        .map(|f| f.file.as_str())
        .collect();
    assert!(breaking_files.contains(&"py/auth.py"));
    assert!(breaking_files.contains(&"go/handler.go"));
    assert!(breaking_files.contains(&"web/Widget.vue"));

    // Repo map & shrink cover all new Tier-1 languages + .vue
    let map = generate_repo_map(&repo, None, 50).unwrap();
    assert!(map.contains("py/auth.py"));
    assert!(map.contains("go/handler.go"));
    assert!(map.contains("web/App.tsx"));
    assert!(map.contains("web/Widget.vue"));
    assert!(map.contains("web/auth.guard.ts"));

    let shrunk = shrink_path(dir.path()).unwrap();
    assert!(shrunk.shrunk_lines < shrunk.original_lines);

    // Briefing ranks Critical/High violations cleanly
    let briefing = build_briefing(&repo, &store).unwrap();
    let md = render_markdown(&briefing, false);
    assert!(md.contains("py-command-injection"));
    assert!(md.contains("go-tls-verify-disabled"));
    assert!(md.contains("vue-v-html-xss"));

    // MCP reports all 40 hard rules cleanly
    let reqs = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nightwatch_list_invariants","arguments":{"repo": dir.path().to_string_lossy()}}})
    );
    let mut out_buf = Vec::new();
    serve_stdio_lazy(dir.path().to_path_buf(), reqs.as_bytes(), &mut out_buf).unwrap();
    let resp_lines: Vec<Value> = String::from_utf8(out_buf)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(resp_lines.len(), 2);
    let text = resp_lines[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["hard_rules"].as_array().unwrap().len(), 40);
}
