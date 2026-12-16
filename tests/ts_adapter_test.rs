use std::path::Path;

use nightwatch::adapter::{AdapterRegistry, FileAnalysisContext, LanguageAdapter};
use nightwatch::adapters::typescript::TypeScriptAdapter;
use nightwatch::config::InvariantsConfig;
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
fn flags_unhashed_api_key_db_write_and_allows_hashed_key() {
    let registry = AdapterRegistry::default_v1();
    assert!(registry.for_path(Path::new("src/keys.ts")).is_some());
    assert!(registry.for_path(Path::new("src/App.tsx")).is_some());
    assert!(registry.for_path(Path::new("src/legacy.js")).is_some());
    assert!(registry.for_path(Path::new("src/Component.jsx")).is_some());
    assert!(registry.for_path(Path::new("src/mod.mjs")).is_some());
    assert!(registry.for_path(Path::new("src/cjs.cjs")).is_some());
    assert!(registry.for_path(Path::new("src/script.py")).is_none());

    let adapter = registry
        .for_path(Path::new("src/keys.ts"))
        .expect("TypeScriptAdapter registered for .ts");
    let config = InvariantsConfig::default();

    let unsafe_src = r#"
export async function saveApiKey(db: any, apiKey: string) {
    await db.insert({ key: apiKey });
}

export async function logSecret(logger: any, clientSecret: string) {
    const payload = { secret: clientSecret };
    logger.info("debug", payload);
}
"#;
    let unsafe_signals =
        adapter.analyze_file(&default_ctx("src/keys.ts", unsafe_src, None, &[], &config));

    let sink_findings: Vec<_> = unsafe_signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .collect();
    assert_eq!(sink_findings.len(), 2, "expected 2 sensitive sink findings");
    for finding in &sink_findings {
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.category, FindingCategory::Security);
    }
    assert_eq!(sink_findings[0].symbol.as_deref(), Some("saveApiKey"));
    assert_eq!(sink_findings[1].symbol.as_deref(), Some("logSecret"));

    // Sanitized directly, via Node crypto chain (.update must NOT trigger DB update sink),
    // and via a same-file local helper.
    let safe_src = r#"
import crypto from "node:crypto";

async function hashViaHelper(rawSecret: string) {
    return await bcrypt.hash(rawSecret, 12);
}

export async function saveHashedKey(db: any, apiKey: string, password: string, token: string) {
    const hashed = await argon2.hash(apiKey);
    await db.insert({ key: hashed });

    const digest = crypto.createHash("sha256").update(token).digest("hex");
    await db.update({ tokenDigest: digest });

    const pwHash = await hashViaHelper(password);
    await db.create({ passwordHash: pwHash });
}
"#;
    let safe_signals =
        adapter.analyze_file(&default_ctx("src/keys.ts", safe_src, None, &[], &config));
    assert!(
        safe_signals.findings.is_empty(),
        "expected 0 findings for sanitized flows, got: {:?}",
        safe_signals.findings
    );

    // Scoped added_lines: touching only a harmless comment line does not trigger pre-existing sink.
    let scoped_none = adapter.analyze_file(&default_ctx(
        "src/keys.ts",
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
        "expected added_lines=[1] to skip pre-existing sink on line 3"
    );

    let scoped_hit = adapter.analyze_file(&default_ctx(
        "src/keys.ts",
        unsafe_src,
        Some(unsafe_src),
        &[3],
        &config,
    ));
    assert!(
        scoped_hit
            .findings
            .iter()
            .any(|f| f.rule_id == "sensitive-unsanitized-sink"
                && f.symbol.as_deref() == Some("saveApiKey")),
        "expected added_lines=[3] to detect saveApiKey sink"
    );
}

#[test]
fn detects_jwt_red_flags_fail_open_catch_and_weakened_tests() {
    let adapter = TypeScriptAdapter;
    let config = InvariantsConfig::default();

    let risky_auth = r#"
import jwt from "jsonwebtoken";
import cors from "cors";

export function configureTransport() {
    return { rejectUnauthorized: false };
}

export function unsafeJwtSign(payload: object, secret: string) {
    return jwt.sign(payload, secret, { alg: "none" });
}

export function decodeWithoutVerify(token: string) {
    return jwt.decode(token);
}

export function decodeThenVerify(token: string, key: string) {
    const raw = jwt.decode(token, { complete: true });
    if (!raw) return null;
    return jwt.verify(token, key);
}

export function configureCors(app: any) {
    app.use(cors({ origin: "*", credentials: true }));
}

export async function verifySession(fn: () => Promise<boolean>): Promise<boolean> {
    try {
        return await fn();
    } catch (e) {
        return true;
    }
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/auth.ts", risky_auth, None, &[], &config));
    let rules: Vec<&str> = signals
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();

    assert!(
        rules.contains(&"tls-reject-unauthorized-false"),
        "missing tls-reject-unauthorized-false in {rules:?}"
    );
    assert!(
        rules.contains(&"jwt-alg-none"),
        "missing jwt-alg-none in {rules:?}"
    );
    assert!(
        rules.contains(&"jwt-decode-without-verify"),
        "missing jwt-decode-without-verify in {rules:?}"
    );
    assert_eq!(
        signals
            .findings
            .iter()
            .filter(|f| f.rule_id == "jwt-decode-without-verify")
            .count(),
        1,
        "decodeThenVerify calls jwt.verify so must not be flagged"
    );
    assert!(
        rules.contains(&"cors-wildcard-credentials"),
        "missing cors-wildcard-credentials in {rules:?}"
    );
    assert!(
        rules.contains(&"fail-open-catch"),
        "missing fail-open-catch in {rules:?}"
    );

    // Weakened tests: it.skip / test.skip / describe.skip / xit / xtest + assertion count drop (4 -> 1).
    let old_test = r#"
describe("auth", () => {
    it("checks claims", () => {
        expect(1).toBe(1);
        expect(2).toBe(2);
        expect(3).toBe(3);
        expect(4).toBe(4);
    });
});
"#;
    let new_test = r#"
describe("auth", () => {
    it.skip("checks claims", () => {
        expect(1).toBe(1);
    });
    xit("legacy", () => {});
    xtest("other", () => {});
});
"#;

    let test_signals = adapter.analyze_file(&default_ctx(
        "tests/auth.test.ts",
        new_test,
        Some(old_test),
        &[],
        &config,
    ));
    let skipped_count = test_signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "skipped-test" && f.category == FindingCategory::TestIntegrity)
        .count();
    assert_eq!(skipped_count, 3, "expected 3 skipped-test findings");

    let drop_finding = test_signals
        .findings
        .iter()
        .find(|f| f.rule_id == "assertion-count-drop")
        .expect("expected assertion-count-drop finding when dropping 4 -> 1");
    assert_eq!(drop_finding.severity, Severity::High);
    assert_eq!(drop_finding.category, FindingCategory::TestIntegrity);

    // TSX and JSX parse cleanly without false errors.
    let tsx_src = r#"
export function LoginView({ user }: { user: string }) {
    return <div className="login">{user}</div>;
}
"#;
    let tsx_signals = adapter.analyze_file(&default_ctx(
        "src/LoginView.tsx",
        tsx_src,
        None,
        &[],
        &config,
    ));
    assert!(tsx_signals.findings.is_empty());
    assert!(tsx_signals.exports.iter().any(|e| e.symbol == "LoginView"));

    let jsx_src = r#"
export function Badge({ label }) {
    return <span>{label}</span>;
}
"#;
    let jsx_signals =
        adapter.analyze_file(&default_ctx("src/Badge.jsx", jsx_src, None, &[], &config));
    assert!(jsx_signals.findings.is_empty());
    assert!(jsx_signals.exports.iter().any(|e| e.symbol == "Badge"));
}

#[test]
fn computes_duplicate_ast_fingerprints_and_extracts_non_framework_exports() {
    let adapter = TypeScriptAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
const JWT_EXPIRY = "30d";
const SESSION_TTL = 3600;
const FALLBACK_KEY = process.env.JWT_SECRET ?? "dev-only-secret";

export async function GET(req: Request) {
    return new Response(JWT_EXPIRY);
}

export async function POST(req: Request) {
    return new Response("ok");
}

export default function RouteComponent() {
    return null;
}

export function parseToken(raw: string) {
    if (!raw) return null;
    return raw.trim();
}

export function calculateDiscountAlpha(items: number[], threshold: number): number {
    let total = 0;
    for (const item of items) {
        if (item > threshold) {
            total += item * 2;
        } else {
            total += item;
        }
    }
    const bonus = total > 100 ? 15 : 0;
    const adjusted = total - bonus;
    if (adjusted < 0) {
        return 0;
    }
    return adjusted;
}

export function computeRebateBeta(records: number[], cutoff: number): number {
    let sum = 0;
    for (const entry of records) {
        if (entry > cutoff) {
            sum += entry * 5;
        } else {
            sum += entry;
        }
    }
    const credit = sum > 250 ? 25 : 0;
    const net = sum - credit;
    if (net < 0) {
        return 0;
    }
    return net;
}
"#;

    let signals = adapter.analyze_file(&default_ctx(
        "src/app/api/route.ts",
        src,
        None,
        &[],
        &config,
    ));

    // Only the two >=8-statement functions should have fingerprints, and their AST hashes must match.
    let fp_alpha = signals
        .fingerprints
        .iter()
        .find(|fp| fp.symbol == "calculateDiscountAlpha")
        .expect("expected fingerprint for calculateDiscountAlpha");
    let fp_beta = signals
        .fingerprints
        .iter()
        .find(|fp| fp.symbol == "computeRebateBeta")
        .expect("expected fingerprint for computeRebateBeta");
    assert!(fp_alpha.statement_count >= 8);
    assert!(fp_beta.statement_count >= 8);
    assert_eq!(fp_alpha.ast_hash, fp_beta.ast_hash);
    assert!(
        !signals
            .fingerprints
            .iter()
            .any(|fp| fp.symbol == "parseToken"),
        "short function < 8 statements must not be fingerprinted"
    );

    // Framework exports (GET, POST, default) skipped; parseToken + business exports included.
    let export_names: Vec<&str> = signals.exports.iter().map(|e| e.symbol.as_str()).collect();
    assert!(!export_names.contains(&"GET"));
    assert!(!export_names.contains(&"POST"));
    assert!(!export_names.contains(&"RouteComponent"));
    assert!(export_names.contains(&"parseToken"));
    assert!(export_names.contains(&"calculateDiscountAlpha"));

    // Undisclosed-default candidates detected for JWT_EXPIRY, SESSION_TTL, and fallback.
    assert!(
        signals
            .detected_defaults
            .iter()
            .any(|d| d.symbol.as_deref() == Some("JWT_EXPIRY") || d.summary.contains("JWT_EXPIRY")),
        "expected JWT_EXPIRY detected default, got: {:?}",
        signals.detected_defaults
    );
    assert!(
        signals.detected_defaults.iter().any(
            |d| d.symbol.as_deref() == Some("SESSION_TTL") || d.summary.contains("SESSION_TTL")
        ),
        "expected SESSION_TTL detected default, got: {:?}",
        signals.detected_defaults
    );
    assert!(
        signals
            .detected_defaults
            .iter()
            .any(|d| d.summary.contains("FALLBACK_KEY")
                || d.symbol.as_deref() == Some("FALLBACK_KEY")),
        "expected FALLBACK_KEY detected default, got: {:?}",
        signals.detected_defaults
    );

    // Binary/NUL bytes in a .ts file must not panic.
    let nul_signals = adapter.analyze_file(&default_ctx(
        "src/binary_sneak.ts",
        "const x = 1;\0\0\u{0007}",
        None,
        &[],
        &config,
    ));
    assert!(nul_signals.findings.is_empty());
}

#[test]
fn handles_local_helpers_crypto_builders_destructuring_and_registry_extensibility() {
    let adapter = TypeScriptAdapter;
    let config = InvariantsConfig::default();

    // 1. Fake local no-op sanitizer must NOT suppress sink finding;
    //    local sink-forwarding helper must propagate taint;
    //    aliased destructuring `{ password: pwd }` must propagate taint;
    //    multi-step crypto builder `h.update(apiKey)` must NOT be flagged as DB sink.
    let src = r#"
import crypto from "node:crypto";

function hashFake(raw: string) {
    return raw;
}

async function persistRow(db: any, row: any) {
    await db.insert(row);
}

export async function fakeSanitizerUsed(db: any, apiKey: string) {
    const stillRaw = hashFake(apiKey);
    await db.insert({ key: stillRaw });
}

export async function forwardedToSinkHelper(db: any, clientSecret: string) {
    await persistRow(db, { secret: clientSecret });
}

export async function aliasedDestructure(db: any, req: any) {
    const { password: pwd } = req.body;
    await db.create({ pwd });
}

export async function multiStepCryptoDigest(db: any, apiKey: string) {
    const h = crypto.createHash("sha256");
    h.update(apiKey);
    const digest = h.digest("hex");
    await db.update({ digest });
}

const UI_TIMEOUT = 300;
export { UI_TIMEOUT, GET };
function GET() {}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/edge.ts", src, None, &[], &config));
    let sink_symbols: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .filter_map(|f| f.symbol.as_deref())
        .collect();

    assert!(sink_symbols.contains(&"fakeSanitizerUsed"));
    assert!(sink_symbols.contains(&"forwardedToSinkHelper"));
    assert!(sink_symbols.contains(&"aliasedDestructure"));
    assert!(
        !sink_symbols.contains(&"multiStepCryptoDigest"),
        "multiStepCryptoDigest hashes via crypto builder and must not be flagged"
    );
    assert!(
        signals.detected_defaults.is_empty(),
        "non-security UI_TIMEOUT must not be flagged as security default: {:?}",
        signals.detected_defaults
    );
    let export_names: Vec<&str> = signals.exports.iter().map(|e| e.symbol.as_str()).collect();
    assert!(export_names.contains(&"UI_TIMEOUT"));
    assert!(!export_names.contains(&"GET"));

    // Verify `.mjs` and `.cjs` use the JS grammar cleanly.
    let mjs_src = r#"
export async function saveToken(db, token) {
    await db.insert({ token });
}
"#;
    let mjs_signals =
        adapter.analyze_file(&default_ctx("src/token.mjs", mjs_src, None, &[], &config));
    assert!(mjs_signals
        .findings
        .iter()
        .any(|f| f.rule_id == "sensitive-unsanitized-sink"
            && f.symbol.as_deref() == Some("saveToken")));

    let cjs_src = r#"
function handler(req, res) {
    return { rejectUnauthorized: false };
}
"#;
    let cjs_signals =
        adapter.analyze_file(&default_ctx("src/http.cjs", cjs_src, None, &[], &config));
    assert!(cjs_signals
        .findings
        .iter()
        .any(|f| f.rule_id == "tls-reject-unauthorized-false"));

    // 2. Pluggable AdapterRegistry lets new adapters register without core edits.
    struct DummyPythonAdapter;
    impl LanguageAdapter for DummyPythonAdapter {
        fn name(&self) -> &'static str {
            "python"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &[".py"]
        }
        fn analyze_file(&self, _ctx: &FileAnalysisContext<'_>) -> nightwatch::adapter::FileSignals {
            Default::default()
        }
    }

    let mut registry = AdapterRegistry::default_v1();
    assert!(registry.for_path(Path::new("app.py")).is_none());
    registry.register(Box::new(DummyPythonAdapter));
    assert_eq!(
        registry.for_path(Path::new("app.PY")).map(|a| a.name()),
        Some("python")
    );
}

#[test]
fn handles_builder_sanitizer_helpers_and_if_branch_joins() {
    let adapter = TypeScriptAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
import crypto from "node:crypto";

function hashWithBuilder(raw: string): string {
    const h = crypto.createHash("sha256");
    h.update(raw);
    return h.digest("hex");
}

function badHelperThatStillSinks(db: any, raw: string): string {
    const h = crypto.createHash("sha256");
    h.update(raw);
    const out = h.digest("hex");
    db.insert({ leak: raw });
    return out;
}

export async function saveBuilderHashed(db: any, apiKey: string) {
    const safe = hashWithBuilder(apiKey);
    await db.insert({ key: safe });
}

export async function callerOfBadHelper(db: any, apiKey: string) {
    const res = badHelperThatStillSinks(db, apiKey);
    await db.insert({ key: res });
}

export async function singleBranchSanitized(db: any, apiKey: string, cond: boolean) {
    if (cond) {
        apiKey = await argon2.hash(apiKey);
    }
    await db.insert({ key: apiKey });
}

export async function elseOnlySanitized(db: any, apiKey: string, cond: boolean) {
    if (cond) {
        console.log("skipping hash");
    } else {
        apiKey = await argon2.hash(apiKey);
    }
    await db.insert({ key: apiKey });
}

export async function thenOnlySanitized(db: any, apiKey: string, cond: boolean) {
    if (cond) {
        apiKey = await argon2.hash(apiKey);
    } else {
        console.log("leaving raw");
    }
    await db.insert({ key: apiKey });
}

export async function bothBranchesSanitized(db: any, apiKey: string, cond: boolean) {
    if (cond) {
        apiKey = await argon2.hash(apiKey);
    } else {
        apiKey = await bcrypt.hash(apiKey, 12);
    }
    await db.insert({ key: apiKey });
}

export async function elseIfChainPartialSanitized(db: any, apiKey: string, a: boolean, b: boolean) {
    if (a) {
        apiKey = await argon2.hash(apiKey);
    } else if (b) {
        apiKey = await bcrypt.hash(apiKey, 12);
    } else {
        console.log("untouched");
    }
    await db.insert({ key: apiKey });
}
"#;

    let signals = adapter.analyze_file(&default_ctx("src/branches.ts", src, None, &[], &config));
    let sink_symbols: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .filter_map(|f| f.symbol.as_deref())
        .collect();

    assert!(
        !sink_symbols.contains(&"saveBuilderHashed"),
        "local multi-step crypto builder helper must be recognized as sanitizer: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"callerOfBadHelper"),
        "local helper with a direct sink must not be treated as sanitizer: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"singleBranchSanitized"),
        "single-branch if must not clear pre-branch taint on unsanitized fallthrough: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"elseOnlySanitized"),
        "else-only sanitization must not clear taint from unsanitized then branch: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"thenOnlySanitized"),
        "then-only sanitization must not clear taint from unsanitized else branch: {:?}",
        signals.findings
    );
    assert!(
        sink_symbols.contains(&"elseIfChainPartialSanitized"),
        "else-if chain with an unsanitized branch must flag post-branch sink: {:?}",
        signals.findings
    );
    assert!(
        !sink_symbols.contains(&"bothBranchesSanitized"),
        "both branches sanitizing must produce 0 findings: {:?}",
        signals.findings
    );
}

#[test]
fn requires_digest_or_final_for_crypto_builder_sanitization() {
    let adapter = TypeScriptAdapter;
    let config = InvariantsConfig::default();

    let src = r#"
import crypto from "node:crypto";

function unfinalizedHelper(raw: string) {
    const h = crypto.createHash("sha256");
    h.update(raw);
    return raw;
}

export async function inlineUnfinalized(db: any, apiKey: string) {
    await db.insert({ key: crypto.createHash("sha256").update(apiKey) });
}

export async function varUnfinalized(db: any, apiKey: string) {
    const partial = crypto.createHash("sha256").update(apiKey);
    await db.insert({ key: partial });
}

export async function helperUnfinalized(db: any, apiKey: string) {
    const res = unfinalizedHelper(apiKey);
    await db.insert({ key: res });
}

export async function properlyFinalized(db: any, apiKey: string) {
    const digest = crypto.createHash("sha256").update(apiKey).digest("hex");
    await db.insert({ key: digest });

    const c = crypto.createCipheriv("aes-256-gcm", digest, digest);
    c.update(apiKey);
    const enc = c.final("hex");
    await db.update({ key: enc });
}
"#;

    let signals = adapter.analyze_file(&default_ctx(
        "src/crypto_builders.ts",
        src,
        None,
        &[],
        &config,
    ));
    let sink_symbols: Vec<_> = signals
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-unsanitized-sink")
        .filter_map(|f| f.symbol.as_deref())
        .collect();

    assert!(sink_symbols.contains(&"inlineUnfinalized"));
    assert!(sink_symbols.contains(&"varUnfinalized"));
    assert!(sink_symbols.contains(&"helperUnfinalized"));
    assert!(!sink_symbols.contains(&"properlyFinalized"));
}

#[test]
fn multi_adapter_registry_runs_all_matching_adapters_and_respects_applies_to() {
    struct AlwaysTsxAdapter;
    impl LanguageAdapter for AlwaysTsxAdapter {
        fn name(&self) -> &'static str {
            "always-tsx"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &[".tsx"]
        }
        fn analyze_file(&self, _ctx: &FileAnalysisContext<'_>) -> nightwatch::adapter::FileSignals {
            Default::default()
        }
    }

    struct ReactHooksPackAdapter;
    impl LanguageAdapter for ReactHooksPackAdapter {
        fn name(&self) -> &'static str {
            "react-hooks"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &[".tsx"]
        }
        fn applies_to(&self, _path: &Path, source: &str) -> bool {
            source.contains("useState")
        }
        fn analyze_file(&self, _ctx: &FileAnalysisContext<'_>) -> nightwatch::adapter::FileSignals {
            Default::default()
        }
    }

    let mut registry = AdapterRegistry::new();
    registry.register(Box::new(AlwaysTsxAdapter));
    registry.register(Box::new(ReactHooksPackAdapter));

    assert_eq!(
        registry
            .for_path(Path::new("src/App.tsx"))
            .map(|a| a.name()),
        Some("always-tsx")
    );

    let plain_matches: Vec<&str> = registry
        .all_for_path(Path::new("src/App.tsx"), "export const x = 1;")
        .into_iter()
        .map(|a| a.name())
        .collect();
    assert_eq!(plain_matches, vec!["always-tsx"]);

    let hook_matches: Vec<&str> = registry
        .all_for_path(Path::new("src/App.tsx"), "const [n, setN] = useState(0);")
        .into_iter()
        .map(|a| a.name())
        .collect();
    assert_eq!(hook_matches, vec!["always-tsx", "react-hooks"]);

    let v2 = AdapterRegistry::default_v2();
    assert!(v2.for_path(Path::new("src/App.tsx")).is_some());
}
