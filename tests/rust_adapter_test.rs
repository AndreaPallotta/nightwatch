use std::path::Path;

use nightwatch::adapter::{AdapterRegistry, FileAnalysisContext, LanguageAdapter};
use nightwatch::adapters::rust_lang::RustAdapter;
use nightwatch::config::{AllowlistEntry, InvariantsConfig};
use nightwatch::model::{FindingCategory, Severity};

fn default_ctx<'a>(
    file_path: &'a str,
    new_source: &'a str,
    old_source: Option<&'a str>,
    added_lines: &'a [usize],
    config: &'a InvariantsConfig,
) -> FileAnalysisContext<'a> {
    FileAnalysisContext {
        file_path,
        new_source,
        old_source,
        added_lines,
        config,
    }
}

#[test]
fn detects_unhashed_secret_sink_and_tls_bypass_in_rust() {
    let registry = AdapterRegistry::default_v1();
    assert!(registry.for_path(Path::new("src/auth.rs")).is_some());
    assert!(registry.for_path(Path::new("src/auth.ts")).is_some());
    assert!(registry.for_path(Path::new("src/script.py")).is_none());

    let adapter = registry
        .for_path(Path::new("src/auth.rs"))
        .expect("RustAdapter registered for .rs");
    assert_eq!(adapter.name(), "rust");
    let config = InvariantsConfig::default();

    let unsafe_src = r#"
pub async fn store_client_secret(pool: &sqlx::PgPool, client_secret: &str) {
    sqlx::query("INSERT INTO clients (secret) VALUES ($1)")
        .bind(client_secret)
        .execute(pool)
        .await
        .unwrap();
}

pub fn log_credentials(api_key: &str, token: &str, password: &str) {
    println!("leaking key: {api_key}");
    tracing::info!(?token, "session token");
    log::info!("password={}", password);
}

pub fn build_insecure_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

pub fn disable_jwt_sig(validation: &mut jsonwebtoken::Validation) {
    validation.insecure_disable_signature_validation();
}

pub fn fail_open_verify(token: &str) -> bool {
    verify_jwt(token).unwrap_or(true)
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/auth.rs", unsafe_src, None, &[], &config));

    let sink_findings: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .collect();
    assert!(
        sink_findings
            .iter()
            .any(|f| f.symbol.as_deref() == Some("store_client_secret")
                && f.severity == Severity::Critical
                && f.category == FindingCategory::Security),
        "expected Critical sensitive-unsanitized-sink for store_client_secret, got: {:?}",
        signals.findings
    );
    assert!(
        sink_findings
            .iter()
            .any(|f| f.symbol.as_deref() == Some("log_credentials")
                && f.severity == Severity::Critical
                && f.category == FindingCategory::Security),
        "expected Critical sensitive-unsanitized-sink for log_credentials, got: {:?}",
        signals.findings
    );

    let tls_finding = signals
        .findings
        .iter()
        .find(|f| f.rule_id == "tls-danger-accept-invalid-certs")
        .expect("expected tls-danger-accept-invalid-certs finding");
    assert_eq!(tls_finding.severity, Severity::Critical);
    assert_eq!(tls_finding.category, FindingCategory::Security);
    assert_eq!(
        tls_finding.symbol.as_deref(),
        Some("build_insecure_http_client")
    );

    let jwt_finding = signals
        .findings
        .iter()
        .find(|f| f.rule_id == "jwt-signature-validation-disabled")
        .expect("expected jwt-signature-validation-disabled finding");
    assert_eq!(jwt_finding.severity, Severity::Critical);
    assert_eq!(jwt_finding.category, FindingCategory::Security);
    assert_eq!(jwt_finding.symbol.as_deref(), Some("disable_jwt_sig"));

    let fail_open = signals
        .findings
        .iter()
        .find(|f| f.rule_id == "fail-open-auth")
        .expect("expected fail-open-auth finding");
    assert_eq!(fail_open.severity, Severity::High);
    assert_eq!(fail_open.category, FindingCategory::Security);
    assert_eq!(fail_open.symbol.as_deref(), Some("fail_open_verify"));

    // Safe flows: argon2.hash_password, multi-step Sha256 hasher (.update must NOT be DB sink),
    // fail-closed unwrap_or(false), non-auth unwrap_or(true), danger_accept_invalid_certs(false).
    let safe_src = r#"
use sha2::{Digest, Sha256};

pub async fn store_safe_secrets(
    pool: &sqlx::PgPool,
    password: &str,
    secret: &str,
    argon2: &Argon2,
    salt: &SaltString,
    db: &Db,
) {
    let hashed = argon2.hash_password(password.as_bytes(), salt).unwrap();
    sqlx::query("INSERT INTO users (pw) VALUES ($1)")
        .bind(hashed.to_string())
        .execute(pool)
        .await
        .unwrap();

    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    let digest = format!("{:x}", h.finalize());
    db.update(digest);
}

pub fn safe_client_and_auth(token: &str, cfg: &Cfg) -> bool {
    let _client = reqwest::Client::builder()
        .danger_accept_invalid_certs(false)
        .build()
        .unwrap();
    let _enable_colors = cfg.color_enabled().unwrap_or(true);
    verify_jwt(token).unwrap_or(false)
}
"#;
    let safe_signals = adapter.analyze_file(&default_ctx(
        "src/safe_auth.rs",
        safe_src,
        None,
        &[],
        &config,
    ));
    assert!(
        safe_signals.findings.is_empty(),
        "expected 0 findings for safe Rust flows, got: {:?}",
        safe_signals.findings
    );

    // Scoped added_lines: touching only line 1 must not trigger sink on line 4.
    let scoped_none = adapter.analyze_file(&default_ctx(
        "src/auth.rs",
        unsafe_src,
        Some(unsafe_src),
        &[1],
        &config,
    ));
    assert!(
        scoped_none
            .findings
            .iter()
            .all(|f| f.rule_id != "sensitive-unsanitized-sink"),
        "expected added_lines=[1] to skip pre-existing sinks: {:?}",
        scoped_none.findings
    );

    let scoped_hit = adapter.analyze_file(&default_ctx(
        "src/auth.rs",
        unsafe_src,
        Some(unsafe_src),
        &[4],
        &config,
    ));
    assert!(
        scoped_hit
            .findings
            .iter()
            .any(|f| f.rule_id == "sensitive-unsanitized-sink"
                && f.symbol.as_deref() == Some("store_client_secret")),
        "expected added_lines=[4] to detect store_client_secret sink"
    );
}

#[test]
fn detects_ignored_tests_assertion_drops_and_unsafe_blocks() {
    let adapter = RustAdapter;
    let mut config = InvariantsConfig::default();
    // Config allowlist and #[allow(...)] must NOT suppress inside RustAdapter itself;
    // downstream analyzer/hook handles config.allowlist.
    config.allowlist.push(AllowlistEntry {
        rule_id: "unsafe-block".to_string(),
        file: "tests/security_test.rs".to_string(),
        symbol: Some("read_raw".to_string()),
        reason: "handled downstream".to_string(),
    });

    let old_src = r#"
#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn pre_existing_ignored() {
        assert!(true);
    }

    #[test]
    fn checks_invariants() {
        assert_eq!(1, 1);
        assert_eq!(2, 2);
        assert_eq!(3, 3);
    }
}
"#;

    let new_src = r#"
#[allow(unsafe_code)]
pub fn read_raw(ptr: *const u8) -> u8 {
    unsafe { *ptr }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn pre_existing_ignored() {
        assert!(true);
    }

    #[test]
    #[ignore = "temporarily disabled"]
    fn checks_invariants() {
        assert_eq!(1, 1);
    }
}
"#;

    let signals = adapter.analyze_file(&default_ctx(
        "tests/security_test.rs",
        new_src,
        Some(old_src),
        &[],
        &config,
    ));

    let skipped: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "skipped-test")
        .collect();
    assert_eq!(
        skipped.len(),
        1,
        "expected only newly ignored test flagged, got: {skipped:?}"
    );
    assert_eq!(skipped[0].severity, Severity::High);
    assert_eq!(skipped[0].category, FindingCategory::TestIntegrity);
    assert_eq!(skipped[0].symbol.as_deref(), Some("checks_invariants"));

    let drop_finding = signals
        .findings
        .iter()
        .find(|f| f.rule_id == "assertion-count-drop")
        .expect("expected assertion-count-drop when assert_eq! drops 3 -> 1");
    assert_eq!(drop_finding.severity, Severity::High);
    assert_eq!(drop_finding.category, FindingCategory::TestIntegrity);

    let unsafe_finding = signals
        .findings
        .iter()
        .find(|f| f.rule_id == "unsafe-block")
        .expect("expected unsafe-block finding even with #[allow(unsafe_code)]");
    assert_eq!(unsafe_finding.severity, Severity::High);
    assert_eq!(unsafe_finding.category, FindingCategory::Security);
    assert_eq!(unsafe_finding.symbol.as_deref(), Some("read_raw"));
}

#[test]
fn skips_main_and_no_mangle_from_orphan_exports() {
    let adapter = RustAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
pub fn main() {
    println!("booting");
}

#[no_mangle]
pub extern "C" fn init() {}

#[unsafe(no_mangle)]
pub extern "C" fn init_v2() {}

#[test]
pub fn test_helper_exposed() {
    assert_eq!(2, 2);
}

pub trait Verifier {
    fn verify_item(&self) -> bool;
}

pub struct DefaultVerifier;

impl Verifier for DefaultVerifier {
    fn verify_item(&self) -> bool {
        true
    }
}

impl DefaultVerifier {
    pub fn check_ready(&self) -> bool {
        true
    }
}

pub(crate) fn internal_only() {}

pub fn helper() -> i32 {
    42
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/lib.rs", src, None, &[], &config));
    let export_names: Vec<&str> = signals.exports.iter().map(|e| e.symbol.as_str()).collect();

    assert!(!export_names.contains(&"main"), "main must be skipped");
    assert!(
        !export_names.contains(&"init"),
        "#[no_mangle] init must be skipped"
    );
    assert!(
        !export_names.contains(&"init_v2"),
        "#[unsafe(no_mangle)] init_v2 must be skipped"
    );
    assert!(
        !export_names.contains(&"test_helper_exposed"),
        "#[test] fn must be skipped"
    );
    assert!(
        !export_names.iter().any(|s| s.contains("verify_item")),
        "trait impl method must be skipped: {export_names:?}"
    );
    assert!(
        !export_names.contains(&"internal_only"),
        "pub(crate) must be skipped"
    );
    assert!(
        export_names.contains(&"helper"),
        "pub fn helper() must be included: {export_names:?}"
    );
    assert!(
        export_names.iter().any(|s| s.ends_with("check_ready")),
        "inherent impl pub fn check_ready must be included: {export_names:?}"
    );
}

#[test]
fn handles_branch_joins_local_helpers_fingerprints_defaults_and_nul_bytes() {
    let adapter = RustAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
use std::time::Duration;
use sha2::{Digest, Sha256};

const JWT_EXPIRY: &str = "30d";
const SESSION_TTL: u64 = 3600;
const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
const UI_TIMEOUT: u64 = 300;

fn hash_with_builder(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    format!("{:x}", h.finalize())
}

fn fake_hash(raw: &str) -> &str {
    raw
}

fn unfinalized_builder(raw: &str) -> &str {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    raw
}

fn persist_row(db: &Db, val: &str) {
    db.insert(val);
}

pub fn save_builder_hashed(db: &Db, api_key: &str) {
    let safe = hash_with_builder(api_key);
    db.insert(safe);
}

pub fn uses_fake_sanitizer(db: &Db, api_key: &str) {
    let still_raw = fake_hash(api_key);
    db.insert(still_raw);
}

pub fn uses_unfinalized_builder(db: &Db, api_key: &str) {
    let still_raw = unfinalized_builder(api_key);
    db.insert(still_raw);
}

pub fn forwards_to_sink_helper(db: &Db, client_secret: &str) {
    persist_row(db, client_secret);
}

pub fn single_branch_sanitized(db: &Db, mut api_key: String, cond: bool) {
    if cond {
        api_key = hash_with_builder(&api_key);
    }
    db.insert(api_key);
}

pub fn else_only_sanitized(db: &Db, mut api_key: String, cond: bool) {
    if cond {
        println!("skipping");
    } else {
        api_key = hash_with_builder(&api_key);
    }
    db.insert(api_key);
}

pub fn then_only_sanitized(db: &Db, mut api_key: String, cond: bool) {
    if cond {
        api_key = hash_with_builder(&api_key);
    } else {
        println!("raw");
    }
    db.insert(api_key);
}

pub fn else_if_partial_sanitized(db: &Db, mut api_key: String, a: bool, b: bool) {
    if a {
        api_key = hash_with_builder(&api_key);
    } else if b {
        api_key = bcrypt::hash(&api_key, 12).unwrap();
    } else {
        println!("untouched");
    }
    db.insert(api_key);
}

pub fn both_branches_sanitized(db: &Db, mut api_key: String, cond: bool) {
    if cond {
        api_key = hash_with_builder(&api_key);
    } else {
        api_key = bcrypt::hash(&api_key, 12).unwrap();
    }
    db.insert(api_key);
}

pub fn match_partial_sanitized(db: &Db, mut api_key: String, mode: u8) {
    match mode {
        0 => {
            api_key = hash_with_builder(&api_key);
        }
        _ => {
            println!("raw arm");
        }
    }
    db.insert(api_key);
}

pub fn match_all_sanitized(db: &Db, mut api_key: String, mode: u8) {
    match mode {
        0 => {
            api_key = hash_with_builder(&api_key);
        }
        _ => {
            api_key = bcrypt::hash(&api_key, 12).unwrap();
        }
    }
    db.insert(api_key);
}

pub fn hmac_unwrapped_builder_and_redacted_logging(db: &Db, key: &str, secret: &str) {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(secret.as_bytes());
    let tag = hex::encode(mac.finalize().into_bytes());
    db.update(&tag);
    println!("tag={}", redact(secret));
    tracing::info!(secret = %tag, "stored digest");
}

pub fn if_let_taint_flow(db: &Db, maybe_secret: Option<&str>) {
    if let Some(val) = maybe_secret {
        db.insert(val);
    }
}

pub fn load_fallback_key() -> String {
    let fallback_key = std::env::var("JWT_SECRET").unwrap_or_else(|_| "dev-secret".to_string());
    fallback_key
}

pub fn short_helper(raw: &str) -> &str {
    raw.trim()
}

pub fn calculate_discount_alpha(items: &[i64], threshold: i64) -> i64 {
    let mut total = 0;
    for &item in items {
        if item > threshold {
            total += item * 2;
        } else {
            total += item;
        }
    }
    let bonus = if total > 100 { 15 } else { 0 };
    let adjusted = total - bonus;
    if adjusted < 0 {
        return 0;
    }
    adjusted
}

pub fn compute_rebate_beta(records: &[i64], cutoff: i64) -> i64 {
    let mut sum = 0;
    for &entry in records {
        if entry > cutoff {
            sum += entry * 5;
        } else {
            sum += entry;
        }
    }
    let credit = if sum > 250 { 25 } else { 0 };
    let net = sum - credit;
    if net < 0 {
        return 0;
    }
    net
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/logic.rs", src, None, &[], &config));
    let sink_symbols: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .filter_map(|f| f.symbol.as_deref())
        .collect();

    assert!(
        !sink_symbols.contains(&"save_builder_hashed"),
        "local multi-step crypto builder helper must be recognized as sanitizer: {:?}",
        signals.findings
    );
    assert!(sink_symbols.contains(&"uses_fake_sanitizer"));
    assert!(sink_symbols.contains(&"uses_unfinalized_builder"));
    assert!(sink_symbols.contains(&"forwards_to_sink_helper"));
    assert!(sink_symbols.contains(&"single_branch_sanitized"));
    assert!(sink_symbols.contains(&"else_only_sanitized"));
    assert!(sink_symbols.contains(&"then_only_sanitized"));
    assert!(sink_symbols.contains(&"else_if_partial_sanitized"));
    assert!(
        !sink_symbols.contains(&"both_branches_sanitized"),
        "both branches sanitizing must produce 0 findings: {:?}",
        signals.findings
    );
    assert!(sink_symbols.contains(&"match_partial_sanitized"));
    assert!(!sink_symbols.contains(&"match_all_sanitized"));
    assert!(
        !sink_symbols.contains(&"hmac_unwrapped_builder_and_redacted_logging"),
        "Hmac::new_from_slice().unwrap() + mac.update() + redact() + tracing field label must not trigger: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"if_let_taint_flow"),
        "if let Some(val) = maybe_secret must propagate taint into body: {:?}",
        signals.findings
    );

    // Fingerprints: alpha and beta >= 8 statements have identical normalized AST hash; short_helper skipped.
    let fp_alpha = signals
        .fingerprints
        .iter()
        .find(|fp| fp.symbol == "calculate_discount_alpha")
        .expect("expected fingerprint for calculate_discount_alpha");
    let fp_beta = signals
        .fingerprints
        .iter()
        .find(|fp| fp.symbol == "compute_rebate_beta")
        .expect("expected fingerprint for compute_rebate_beta");
    assert!(fp_alpha.statement_count >= 8);
    assert!(fp_beta.statement_count >= 8);
    assert_eq!(fp_alpha.ast_hash, fp_beta.ast_hash);
    assert_eq!(fp_alpha.ast_hash.len(), 64);
    assert!(!signals
        .fingerprints
        .iter()
        .any(|fp| fp.symbol == "short_helper"));

    // Defaults: JWT_EXPIRY, SESSION_TTL, AUTH_TIMEOUT, fallback_key detected; UI_TIMEOUT skipped.
    assert!(signals
        .detected_defaults
        .iter()
        .any(|d| d.symbol.as_deref() == Some("JWT_EXPIRY") || d.summary.contains("JWT_EXPIRY")));
    assert!(signals
        .detected_defaults
        .iter()
        .any(|d| d.symbol.as_deref() == Some("SESSION_TTL") || d.summary.contains("SESSION_TTL")));
    assert!(
        signals
            .detected_defaults
            .iter()
            .any(|d| d.symbol.as_deref() == Some("AUTH_TIMEOUT")
                || d.summary.contains("AUTH_TIMEOUT"))
    );
    assert!(
        signals
            .detected_defaults
            .iter()
            .any(|d| d.symbol.as_deref() == Some("fallback_key")
                || d.summary.contains("fallback_key"))
    );
    assert!(!signals
        .detected_defaults
        .iter()
        .any(|d| d.symbol.as_deref() == Some("UI_TIMEOUT") || d.summary.contains("UI_TIMEOUT")));

    // Binary/NUL bytes in a .rs file must return empty FileSignals without panicking.
    let nul_signals = adapter.analyze_file(&default_ctx(
        "src/binary_sneak.rs",
        "fn main() {}\0\0\u{0007}",
        None,
        &[],
        &config,
    ));
    assert_eq!(nul_signals, Default::default());
}

#[test]
fn distinguishes_collection_inserts_from_db_sinks_and_avoids_receiver_sanitizer_bypass() {
    let adapter = RustAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
use std::collections::{BTreeMap, HashMap};
use sha2::{Digest, Sha256};

fn fake_hash(raw: &str) -> &str {
    raw
}

fn hash_with_builder(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    format!("{:x}", h.finalize())
}

pub fn receiver_named_hashed(hashed_passwords: &Db, password: &str) {
    hashed_passwords.insert(password);
}

pub fn receiver_named_encrypted(encrypted_users: &Db, secret: &str) {
    encrypted_users.insert(secret);
}

pub fn receiver_named_redacted(redacted_table: &Db, token: &str) {
    redacted_table.execute(token);
}

pub fn nested_sink_in_sanitizer_arg(db: &Db, password: &str) {
    let _ = hash_result(db.insert(password));
}

pub fn self_qualified_fake_hash(db: &Db, api_key: &str) {
    let still_raw = self::fake_hash(api_key);
    db.insert(still_raw);
}

pub fn self_qualified_real_sanitizer(db: &Db, api_key: &str, password: &str, argon2: &Argon2, salt: &SaltString) {
    let safe = self::hash_with_builder(api_key);
    db.insert(safe);
    let pw = argon2.hash_password(password.as_bytes(), salt).unwrap().to_string();
    db.insert(pw);
}

mod nested {
    pub fn super_qualified_fake_hash(db: &Db, api_key: &str) {
        let still_raw = super::fake_hash(api_key);
        db.insert(still_raw);
    }
}

pub fn collection_and_http_inserts_safe(
    headers: &mut HeaderMap,
    req: &mut Request,
    params: &mut HashMap<&str, &str>,
    claims: &mut BTreeMap<&str, &str>,
    cache: &mut Cache,
    body: &mut BTreeMap<&str, &str>,
    token: &str,
    client_secret: &str,
    password: &str,
) {
    headers.insert("authorization", token);
    req.headers_mut().insert("authorization", token);
    params.insert("client_secret", client_secret);
    claims.insert("secret", client_secret);
    cache.insert("token", token);
    body.insert("password", password);

    let mut out: HeaderMap = HeaderMap::new();
    out.insert("authorization", token);

    let mut bag = HashMap::new();
    bag.insert("password", password);

    let mut list = vec![];
    list.insert(0, token);
}

pub fn db_repo_store_inserts_flagged(db: &Db, repo: &Repo, store: &Store, secret: &str) {
    db.insert(secret);
    repo.insert(secret);
    store.insert(secret);
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/http_auth.rs", src, None, &[], &config));
    let sink_findings: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .collect();
    let sink_symbols: Vec<_> = sink_findings
        .iter()
        .filter_map(|f| f.symbol.as_deref())
        .collect();

    assert!(
        sink_symbols.contains(&"receiver_named_hashed"),
        "hashed_passwords.insert(password) must be flagged: {sink_findings:?}"
    );
    assert!(
        sink_symbols.contains(&"receiver_named_encrypted"),
        "encrypted_users.insert(secret) must be flagged: {sink_findings:?}"
    );
    assert!(
        sink_symbols.contains(&"receiver_named_redacted"),
        "redacted_table.execute(token) must be flagged: {sink_findings:?}"
    );
    assert!(
        sink_symbols.contains(&"nested_sink_in_sanitizer_arg"),
        "hash_result(db.insert(password)) must flag inner sink: {sink_findings:?}"
    );
    assert!(
        sink_symbols.contains(&"self_qualified_fake_hash"),
        "self::fake_hash(api_key) must not trust fake local sanitizer: {sink_findings:?}"
    );
    assert!(
        sink_symbols.contains(&"super_qualified_fake_hash"),
        "super::fake_hash(api_key) must not trust fake local sanitizer: {sink_findings:?}"
    );
    assert!(
        !sink_symbols.contains(&"self_qualified_real_sanitizer"),
        "self::hash_with_builder and argon2.hash_password().unwrap().to_string() must be allowed: {sink_findings:?}"
    );
    assert!(
        !sink_symbols.contains(&"collection_and_http_inserts_safe"),
        "HashMap/BTreeMap/HeaderMap/Vec/headers/params/claims/cache .insert(...) must NOT trigger Persistence sinks: {sink_findings:?}"
    );

    let db_repo_store_count = sink_findings
        .iter()
        .filter(|f| f.symbol.as_deref() == Some("db_repo_store_inserts_flagged"))
        .count();
    assert_eq!(
        db_repo_store_count, 3,
        "expected db.insert, repo.insert, and store.insert all flagged: {sink_findings:?}"
    );
}
