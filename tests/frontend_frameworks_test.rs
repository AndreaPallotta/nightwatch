use std::fs;
use std::path::Path;
use std::process::Command;

use nightwatch::adapter::{AdapterRegistry, FileAnalysisContext, LanguageAdapter};
use nightwatch::adapters::frameworks::{AngularAdapter, ReactAdapter, VueAdapter};
use nightwatch::analyzer::run_scan;
use nightwatch::codemap::{generate_repo_map, shrink_path};
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
use nightwatch::model::{FindingCategory, Severity};
use nightwatch::run_store::RunStore;
use nightwatch::verifier::extractor::extract_high_risk_slices;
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
fn applies_to_does_not_fire_on_plain_typescript_files() {
    let reg = AdapterRegistry::default_v3();
    let plain_ts = "export function add(a: number, b: number): number { return a + b; }\n";
    let matched: Vec<_> = reg
        .all_for_path(Path::new("src/math.ts"), plain_ts)
        .into_iter()
        .map(|a| a.name())
        .collect();
    assert_eq!(matched, vec!["typescript"]);

    assert!(!ReactAdapter.applies_to(Path::new("src/math.ts"), plain_ts));
    assert!(!VueAdapter.applies_to(Path::new("src/math.ts"), plain_ts));
    assert!(!AngularAdapter.applies_to(Path::new("src/math.ts"), plain_ts));
    assert!(!AngularAdapter.applies_to(Path::new("static/about.html"), "<h1>Hello</h1>"));
}

#[test]
fn react_pack_detects_xss_public_env_unsafe_href_and_unbounded_effect() {
    let cfg = InvariantsConfig::default();
    let src = r#"import React, { useEffect, useState } from 'react';

const secretCfg = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;

export function UnsafePanel({ html, rawUrl }: { html: string; rawUrl: string }) {
  const [items, setItems] = useState([]);
  useEffect(() => {
    fetch('/api/items').then(r => r.json()).then(data => setItems(data));
  });

  return (
    <div>
      <div dangerouslySetInnerHTML={{ __html: html }} />
      <a href="javascript:alert(1)">click</a>
    </div>
  );
}

export function SafePanel({ html }: { html: string }) {
  const [items, setItems] = useState([]);
  useEffect(() => {
    fetch('/api/items').then(r => r.json()).then(data => setItems(data));
  }, []);

  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
"#;
    let sig = ReactAdapter.analyze_file(&FileAnalysisContext {
        file_path: "src/components/Panel.tsx",
        new_source: src,
        old_source: None,
        added_lines: &[],
        config: &cfg,
    });

    let rules: Vec<&str> = sig.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"frontend-public-secret-env"));
    assert!(rules.contains(&"react-dangerously-set-inner-html"));
    assert!(rules.contains(&"react-unsafe-href"));
    assert!(rules.contains(&"react-unbounded-effect-fetch"));

    // SafePanel spans lines 19..=26; verify zero findings emitted there.
    assert!(
        sig.findings.iter().all(|f| f.line.unwrap_or(0) < 19),
        "unexpected findings on SafePanel: {:?}",
        sig.findings
    );
}

#[test]
fn vue_sfc_delegates_script_with_accurate_line_offsets_and_detects_template_xss() {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init"]);
    git(dir.path(), &["config", "user.name", "Test"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    fs::create_dir_all(dir.path().join(".nightwatch")).unwrap();
    fs::write(dir.path().join(INVARIANTS_REL_PATH), "").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/ProfileCard.vue"),
        "<template>\n  <div>ok</div>\n</template>\n\n<script lang=\"ts\">\nexport function oldExportedHelper(x: number) {\n  return x + 1;\n}\n</script>\n",
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-m", "init (#24)"]);

    let repo = GitRepo::open(dir.path()).unwrap();
    let store = RunStore::open(&repo).unwrap();
    store.start_or_resume(None, Some("#24")).unwrap();

    // Line 1..5 template, line 7 script starts -> line 9 has fetch TLS / fail-open or unhashed sink!
    let updated_vue = "\
<template>
  <div v-html=\"userBio\"></div>
  <a :href=\"'javascript:void(0)'\">go</a>
  <div v-html=\"DOMPurify.sanitize(safeHtml)\"></div>
</template>

<script setup lang=\"ts\">
const pubSecret = import.meta.env.VITE_ADMIN_API_SECRET;
export function saveCredential(password: string, db: any) {
  db.insert({ password });
}
</script>
";
    fs::write(dir.path().join("src/ProfileCard.vue"), updated_vue).unwrap();

    let scan = run_scan(&repo, &store, false).unwrap();
    let vue_rules: Vec<(&str, Option<usize>)> = scan
        .findings
        .iter()
        .filter(|f| f.file == "src/ProfileCard.vue")
        .map(|f| (f.rule_id.as_str(), f.line))
        .collect();

    assert!(vue_rules.contains(&("vue-v-html-xss", Some(2))));
    assert!(vue_rules.contains(&("vue-unsafe-href", Some(3))));
    assert!(!vue_rules.contains(&("vue-v-html-xss", Some(4))));
    assert!(vue_rules.contains(&("frontend-public-secret-env", Some(8))));
    assert!(vue_rules
        .iter()
        .any(|(r, ln)| *r == "sensitive-unsanitized-sink" && ln.is_some_and(|l| l >= 9)));
    assert!(vue_rules.iter().any(|(r, _)| *r == "breaking-api-change"));

    // codemap & shrink handle .vue
    let map = generate_repo_map(&repo, None, 20).unwrap();
    assert!(map.contains("src/ProfileCard.vue"));
    assert!(map.contains("function saveCredential("));

    let shrunk = shrink_path(&dir.path().join("src/ProfileCard.vue")).unwrap();
    assert!(shrunk.output.contains("export function saveCredential"));
    assert!(shrunk.output.contains("<template>"));

    // Layer 2 AST extraction handles .vue <script>
    let cfg = InvariantsConfig::load_from_rev(&repo, &scan.base_sha).unwrap();
    let slices = extract_high_risk_slices(
        &repo,
        &scan.base_sha,
        &scan.diff_files,
        &scan.findings,
        &[],
        &cfg,
    )
    .unwrap();
    assert!(slices
        .iter()
        .any(|s| s.slice.ast_context.contains("saveCredential")));
}

#[test]
fn angular_pack_detects_trust_bypass_inner_html_fail_open_guard_and_nested_subscribe() {
    let cfg = InvariantsConfig::default();
    let ts_src = r#"import { Injectable } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';
import { catchError, of } from 'rxjs';

@Injectable()
export class AuthGuardService {
  constructor(private sanitizer: DomSanitizer) {}

  renderRaw(html: string) {
    return this.sanitizer.bypassSecurityTrustHtml(html);
  }

  canActivate(route$: any, nested$: any) {
    nested$.subscribe(() => {
      route$.subscribe((ok: boolean) => console.log(ok));
    });
    return route$.pipe(
      catchError(() => of(true))
    );
  }
}
"#;
    let ts_sig = AngularAdapter.analyze_file(&FileAnalysisContext {
        file_path: "src/app/auth.guard.ts",
        new_source: ts_src,
        old_source: None,
        added_lines: &[],
        config: &cfg,
    });
    let ts_rules: Vec<(&str, Severity, FindingCategory)> = ts_sig
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.severity, f.category))
        .collect();
    assert!(ts_rules.contains(&(
        "angular-bypass-security-trust",
        Severity::Critical,
        FindingCategory::Security
    )));
    assert!(ts_rules.contains(&(
        "angular-fail-open-guard",
        Severity::High,
        FindingCategory::Security
    )));
    assert!(ts_rules.contains(&(
        "angular-subscribe-in-subscribe",
        Severity::Medium,
        FindingCategory::StructuralSlop
    )));

    let html_src = "<section>\n  <div [innerHTML]=\"untrustedHtml\"></div>\n  <div [innerHTML]=\"DOMPurify.sanitize(safeHtml)\"></div>\n</section>\n";
    let html_sig = AngularAdapter.analyze_file(&FileAnalysisContext {
        file_path: "src/app/profile.component.html",
        new_source: html_src,
        old_source: None,
        added_lines: &[],
        config: &cfg,
    });
    assert_eq!(html_sig.findings.len(), 1);
    assert_eq!(html_sig.findings[0].rule_id, "angular-inner-html-xss");
    assert_eq!(html_sig.findings[0].line, Some(2));
}
