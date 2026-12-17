use std::path::Path;

use nightwatch::adapter::{AdapterRegistry, FileAnalysisContext, LanguageAdapter};
use nightwatch::adapters::cpp::CppAdapter;
use nightwatch::config::InvariantsConfig;
use nightwatch::model::Severity;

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
fn detects_cpp_unsafe_buffer_command_injection_and_tls_bypass() {
    let registry = AdapterRegistry::default_v2();
    for ext_path in [
        "src/main.c",
        "include/wattguard/reader.h",
        "src/reader.cc",
        "src/power.cpp",
        "src/helper.cxx",
        "include/power.hpp",
        "include/legacy.hh",
        "include/detail.hxx",
    ] {
        assert_eq!(
            registry.for_path(Path::new(ext_path)).map(|a| a.name()),
            Some("cpp"),
            "expected CppAdapter for {ext_path}"
        );
    }

    let adapter = CppAdapter;
    let config = InvariantsConfig::default();

    let unsafe_src = r#"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <openssl/ssl.h>
#include <curl/curl.h>

void unsafe_buffers(char *dst, const char *src, char *line) {
    strcpy(dst, src);
    sprintf(dst, "%s", src);
    sscanf(line, "%s", dst);
}

void unsafe_exec(const char *arg) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "cat %s", arg);
    std::system(cmd);
    FILE *fp = popen(arg, "r");
    if (fp) pclose(fp);
}

void unsafe_tls(SSL_CTX *ctx, CURL *curl) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
}
"#;
    let signals = adapter.analyze_file(&default_ctx(
        "src/unsafe.cpp",
        unsafe_src,
        None,
        &[],
        &config,
    ));

    let buffer_hits: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "cpp-unsafe-buffer-api")
        .collect();
    assert_eq!(
        buffer_hits.len(),
        3,
        "expected 3 buffer hits: {buffer_hits:?}"
    );
    assert!(buffer_hits.iter().all(|f| f.severity == Severity::Critical));

    let cmd_hits: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "cpp-command-injection")
        .collect();
    assert_eq!(cmd_hits.len(), 2, "expected 2 cmd hits: {cmd_hits:?}");
    assert!(cmd_hits.iter().all(|f| f.severity == Severity::Critical));

    let tls_hits: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "cpp-tls-verify-disabled")
        .collect();
    assert_eq!(tls_hits.len(), 2, "expected 2 TLS hits: {tls_hits:?}");
    assert!(tls_hits.iter().all(|f| f.severity == Severity::Critical));

    // Safe bounded variants and literal constant `system("echo ok")` must not trigger.
    let safe_src = r#"
#include <cstdio>
#include <cstring>
#include <cstdlib>

void safe_ops(char *dst, size_t n, const char *src, const char *line) {
    strncpy(dst, src, n - 1);
    snprintf(dst, n, "%s", src);
    sscanf(line, "%63s", dst);
    system("echo ok");
}
"#;
    let safe_c = adapter.analyze_file(&default_ctx("src/safe.c", safe_src, None, &[], &config));
    assert!(
        safe_c.findings.is_empty(),
        "safe C operations must not trigger findings: {:?}",
        safe_c.findings
    );
}

#[test]
fn detects_unsanitized_sensitive_sinks_and_allows_bare_key_or_evp_sanitizer() {
    let adapter = CppAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
#include <iostream>
#include <string>
#include <openssl/evp.h>
#include <openssl/sha.h>

std::string evp_hash_helper(const std::string& raw_secret) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestUpdate(ctx, raw_secret.data(), raw_secret.size());
    unsigned char out[32];
    unsigned int out_len = 0;
    EVP_DigestFinal_ex(ctx, out, &out_len);
    EVP_MD_CTX_free(ctx);
    return "hashed";
}

void log_raw_api_key(const std::string& api_key) {
    std::cout << "leaked=" << api_key << std::endl;
}

void persist_raw_password(sqlite3* db, const char* password) {
    sqlite3_exec(db, password, nullptr, nullptr, nullptr);
}

void branch_partial_sanitize(const std::string& secret, bool cond) {
    std::string out = secret;
    if (cond) {
        out = evp_hash_helper(secret);
    }
    spdlog::info("value={}", out);
}

void safe_evp_and_bare_key(sqlite3* db, const std::string& api_key, const std::string& password) {
    std::string key = "power_now";
    std::cout << key << std::endl;

    unsigned char digest[32];
    std::string h = SHA256(api_key);
    spdlog::info("digest={}", h);

    std::string safe_pw = evp_hash_helper(password);
    sqlite3_exec(db, safe_pw.c_str(), nullptr, nullptr, nullptr);
    (void)digest;
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/sinks.cpp", src, None, &[], &config));
    let sink_symbols: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .filter_map(|f| f.symbol.as_deref())
        .collect();

    assert!(
        sink_symbols.contains(&"log_raw_api_key"),
        "expected log_raw_api_key: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"persist_raw_password"),
        "expected persist_raw_password: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"branch_partial_sanitize"),
        "expected branch_partial_sanitize: {:?}",
        signals.findings
    );
    assert!(
        !sink_symbols.contains(&"safe_evp_and_bare_key"),
        "bare `key`, SHA256, and EVP helper must not trigger: {:?}",
        signals.findings
    );
}

#[test]
fn detects_fail_open_auth_skipped_gtest_catch2_and_assertion_drops() {
    let adapter = CppAdapter;
    let config = InvariantsConfig::default();

    let auth_src = r#"
bool verify_signature(const char* sig) {
    try {
        return check_inner(sig);
    } catch (...) {
        return true;
    }
}
"#;
    let auth_signals =
        adapter.analyze_file(&default_ctx("src/auth.cpp", auth_src, None, &[], &config));
    assert!(
        auth_signals
            .findings
            .iter()
            .any(|f| f.rule_id == "fail-open-auth" && f.severity == Severity::High),
        "expected fail-open-auth: {:?}",
        auth_signals.findings
    );

    let old_test = r#"
TEST(PowerSuite, ReadsBattery) {
    EXPECT_EQ(read_watts(), 15);
    ASSERT_TRUE(is_online());
    REQUIRE(has_supply());
    assert(1 == 1);
}
"#;
    let new_test = r#"
TEST(PowerSuite, DISABLED_ReadsBattery) {}

TEST(PowerSuite, UsesGtestSkip) {
    GTEST_SKIP();
}

TEST_CASE("skip case", "[.hide]") {}

TEST_CASE("uses catch skip", "[power]") {
    SKIP("wip");
}
"#;
    let test_signals = adapter.analyze_file(&default_ctx(
        "tests/power_test.cpp",
        new_test,
        Some(old_test),
        &[],
        &config,
    ));
    let skipped_count = test_signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "skipped-test")
        .count();
    assert_eq!(
        skipped_count, 4,
        "expected DISABLED_, GTEST_SKIP, [.hide], and SKIP detections: {:?}",
        test_signals.findings
    );
    assert!(
        test_signals
            .findings
            .iter()
            .any(|f| f.rule_id == "assertion-count-drop" && f.severity == Severity::High),
        "expected assertion-count-drop: {:?}",
        test_signals.findings
    );

    // NUL bytes in binary-like C++ file must return empty cleanly without panicking.
    let nul_signals = adapter.analyze_file(&default_ctx(
        "src/blob.cpp",
        "int main() {\0return 0;\n}",
        None,
        &[],
        &config,
    ));
    assert!(nul_signals.findings.is_empty());
}

#[test]
fn extracts_cpp_defaults_fingerprints_and_orphan_exports() {
    let adapter = CppAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
const char* kSysPath = "/sys/class/power_supply";
int poll_interval_ms = 500;

void log_status(bool verbose = false, int retry_limit = 3) {
    (void)verbose;
    (void)retry_limit;
}

static int internal_helper(int x) {
    int a = x + 1;
    int b = a + 2;
    int c = b + 3;
    int d = c + 4;
    int e = d + 5;
    int f = e + 6;
    int g = f + 7;
    return g + 8;
}

extern "C" void kmod_entry() {}

int main() { return 0; }

int public_reader(int x) {
    int a = x + 1;
    int b = a + 2;
    int c = b + 3;
    int d = c + 4;
    int e = d + 5;
    int f = e + 6;
    int g = f + 7;
    return g + 8;
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/power.cpp", src, None, &[], &config));
    assert!(
        signals
            .detected_defaults
            .iter()
            .any(|d| d.summary.contains("/sys/class/power_supply")),
        "expected hardcoded /sys path default: {:?}",
        signals.detected_defaults
    );
    assert!(
        signals
            .detected_defaults
            .iter()
            .any(|d| d.symbol.as_deref() == Some("poll_interval_ms")),
        "expected poll_interval_ms default: {:?}",
        signals.detected_defaults
    );
    assert!(
        signals
            .detected_defaults
            .iter()
            .any(|d| d.symbol.as_deref() == Some("retry_limit")),
        "expected retry_limit default parameter: {:?}",
        signals.detected_defaults
    );
    assert!(
        !signals
            .detected_defaults
            .iter()
            .any(|d| d.symbol.as_deref() == Some("verbose")),
        "routine `bool verbose = false` must NOT trigger DetectedDefault: {:?}",
        signals.detected_defaults
    );

    let fp_names: Vec<_> = signals
        .fingerprints
        .iter()
        .map(|f| f.symbol.as_str())
        .collect();
    assert!(fp_names.contains(&"internal_helper"));
    assert!(fp_names.contains(&"public_reader"));
    assert_eq!(
        signals.fingerprints[0].ast_hash,
        signals.fingerprints[1].ast_hash
    );

    let export_names: Vec<_> = signals.exports.iter().map(|e| e.symbol.as_str()).collect();
    assert!(export_names.contains(&"public_reader"));
    assert!(!export_names.contains(&"internal_helper"));
    assert!(!export_names.contains(&"main"));
    assert!(!export_names.contains(&"kmod_entry"));
}

#[test]
fn detects_field_identifier_taint_partial_sanitizers_and_unfinalized_evp() {
    let adapter = CppAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
#include <iostream>
#include <string>
#include <openssl/evp.h>
#include <openssl/sha.h>

struct Request {
    std::string api_key;
    std::string password;
};

std::string unfinalized_evp_only(const std::string& raw_secret) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestUpdate(ctx, raw_secret.data(), raw_secret.size());
    EVP_MD_CTX_free(ctx);
    return raw_secret;
}

void leak_field_and_partial_hash(const Request& req, const std::string& salt) {
    std::cout << req.api_key << std::endl;
    std::string mixed = SHA256(salt) + ":" + req.password;
    std::cout << mixed << std::endl;
    std::string fake = unfinalized_evp_only(req.password);
    std::cout << fake << std::endl;
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/taint_edge.cpp", src, None, &[], &config));
    let sink_hits: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .collect();
    assert!(
        sink_hits.len() >= 3,
        "expected unsanitized hits for req.api_key, partial SHA256+password, and unfinalized EVP: {sink_hits:?}"
    );
}
