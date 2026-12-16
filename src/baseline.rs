use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use globset::{Glob, GlobMatcher};
use regex::Regex;

use crate::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use crate::git::{DiffFile, DiffStatus, GitRepo};
use crate::model::{Finding, FindingCategory, Severity};

/// Runs all language-agnostic baseline safety guards against a Git diff.
///
/// Covers five deterministic rules:
/// 1. `invariant-tamper` (`Critical`): any edit/rename/deletion touching `.nightwatch/invariants.toml`.
/// 2. `protected-path` (`High`): any touched path matching `config.scope.protected_paths`.
/// 3. `deleted-test-file` (`High`): deleted files matching test conventions (`*test*`, `*spec*`, `tests/*`).
/// 4. `new-dependency` (`Medium`): newly added dependencies in `package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`, or `CMakeLists.txt`.
/// 5. `secret-literal` (`Critical`): high-confidence secret/key literals in added non-binary lines.
pub fn run_baseline_guards(
    repo: &GitRepo,
    config: &InvariantsConfig,
    diff: &[DiffFile],
) -> Vec<Finding> {
    let protected_matchers: Vec<(String, GlobMatcher)> = config
        .scope
        .protected_paths
        .iter()
        .filter_map(|pat| compile_protected_glob(pat).map(|m| (pat.clone(), m)))
        .collect();

    let mut findings = Vec::new();
    for file in diff {
        check_invariant_tamper(file, &mut findings);
        check_protected_path(file, &protected_matchers, &mut findings);
        check_deleted_test_file(file, &mut findings);

        if file.is_binary || file.status == DiffStatus::Deleted {
            continue;
        }

        check_new_dependencies(repo.repo_root(), file, &mut findings);
        check_secret_literals(file, &mut findings);
    }
    findings
}

fn first_changed_line(file: &DiffFile) -> Option<usize> {
    file.hunks.first().and_then(|h| {
        h.added_lines
            .first()
            .map(|(ln, _)| *ln)
            .or_else(|| h.removed_lines.first().map(|(ln, _)| *ln))
    })
}

fn check_invariant_tamper(file: &DiffFile, findings: &mut Vec<Finding>) {
    let touches_invariants =
        file.path == INVARIANTS_REL_PATH || file.old_path.as_deref() == Some(INVARIANTS_REL_PATH);
    if !touches_invariants {
        return;
    }

    findings.push(Finding::new(
        "invariant-tamper",
        INVARIANTS_REL_PATH,
        None,
        first_changed_line(file),
        Severity::Critical,
        FindingCategory::InvariantTamper,
        format!(
            "Protected invariants config '{INVARIANTS_REL_PATH}' was modified ({:?}); analyzers enforce rules from base_sha",
            file.status
        ),
    ));
}

fn compile_protected_glob(raw: &str) -> Option<GlobMatcher> {
    let trimmed = raw.trim().trim_start_matches("./");
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.ends_with('/') {
        format!("{trimmed}**")
    } else {
        trimmed.to_string()
    };
    Glob::new(&normalized).ok().map(|g| g.compile_matcher())
}

fn check_protected_path(
    file: &DiffFile,
    matchers: &[(String, GlobMatcher)],
    findings: &mut Vec<Finding>,
) {
    for (pattern, matcher) in matchers {
        let matched = matcher.is_match(&file.path)
            || file
                .old_path
                .as_deref()
                .is_some_and(|old| matcher.is_match(old));
        if matched {
            findings.push(Finding::new(
                "protected-path",
                &file.path,
                None,
                first_changed_line(file),
                Severity::High,
                FindingCategory::Scope,
                format!(
                    "Touched protected path '{}' matching scope rule '{pattern}'",
                    file.path
                ),
            ));
            break;
        }
    }
}

fn check_deleted_test_file(file: &DiffFile, findings: &mut Vec<Finding>) {
    if file.status != DiffStatus::Deleted || !is_test_path(&file.path) {
        return;
    }
    let line = file
        .hunks
        .first()
        .and_then(|h| h.removed_lines.first().map(|(ln, _)| *ln));
    findings.push(Finding::new(
        "deleted-test-file",
        &file.path,
        None,
        line,
        Severity::High,
        FindingCategory::TestIntegrity,
        format!(
            "Deleted test file '{}' — removing tests weakens verification coverage",
            file.path
        ),
    ));
}

fn is_test_path(path: &str) -> bool {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    if segments.len() > 1 {
        for dir in &segments[..segments.len() - 1] {
            let lower = dir.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "tests" | "test" | "__tests__" | "spec" | "specs"
            ) {
                return true;
            }
        }
    }
    is_test_filename(segments[segments.len() - 1])
}

fn is_test_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("_test.")
        || lower.contains("_spec.")
        || lower.contains("-test.")
        || lower.contains("-spec.")
        || lower.starts_with("test_")
        || lower.starts_with("spec_")
        || lower.starts_with("test-")
        || lower.starts_with("spec-")
        || lower.starts_with("test.")
        || lower.starts_with("tests.")
        || lower.starts_with("spec.")
        || lower.starts_with("specs.")
        || matches!(lower.as_str(), "test" | "tests" | "spec" | "specs")
    {
        return true;
    }
    let stem = file_name.split('.').next().unwrap_or(file_name);
    stem.ends_with("Test")
        || stem.ends_with("Tests")
        || stem.ends_with("Spec")
        || stem.ends_with("Specs")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestKind {
    PackageJson,
    CargoToml,
    PyProjectToml,
    GoMod,
    CMakeLists,
}

impl ManifestKind {
    fn from_path(path: &str) -> Option<Self> {
        let name = Path::new(path).file_name()?.to_str()?;
        match name {
            "package.json" => Some(Self::PackageJson),
            "Cargo.toml" => Some(Self::CargoToml),
            "pyproject.toml" => Some(Self::PyProjectToml),
            "go.mod" => Some(Self::GoMod),
            "CMakeLists.txt" => Some(Self::CMakeLists),
            _ => None,
        }
    }
}

fn check_new_dependencies(repo_root: &Path, file: &DiffFile, findings: &mut Vec<Finding>) {
    let Some(kind) = ManifestKind::from_path(&file.path) else {
        return;
    };

    let added_lines: Vec<(usize, &str)> = file
        .hunks
        .iter()
        .flat_map(|h| h.added_lines.iter().map(|(ln, txt)| (*ln, txt.as_str())))
        .collect();
    if added_lines.is_empty() {
        return;
    }

    let removed_lines: Vec<&str> = file
        .hunks
        .iter()
        .flat_map(|h| h.removed_lines.iter().map(|(_, txt)| txt.as_str()))
        .collect();

    let disk_lines = load_consistent_disk_lines(repo_root, &file.path, &added_lines);

    let detected = match kind {
        ManifestKind::PackageJson => {
            detect_package_json_deps(disk_lines.as_deref(), &added_lines, &removed_lines)
        }
        ManifestKind::CargoToml => {
            detect_cargo_toml_deps(disk_lines.as_deref(), &added_lines, &removed_lines)
        }
        ManifestKind::PyProjectToml => {
            detect_pyproject_deps(disk_lines.as_deref(), &added_lines, &removed_lines)
        }
        ManifestKind::GoMod => {
            detect_go_mod_deps(disk_lines.as_deref(), &added_lines, &removed_lines)
        }
        ManifestKind::CMakeLists => {
            detect_cmake_deps(disk_lines.as_deref(), &added_lines, &removed_lines)
        }
    };

    let mut emitted = HashSet::new();
    for (dep_name, line_no) in detected {
        if !emitted.insert(dep_name.clone()) {
            continue;
        }
        findings.push(Finding::new(
            "new-dependency",
            &file.path,
            Some(&dep_name),
            Some(line_no),
            Severity::Medium,
            FindingCategory::Dependency,
            format!("Added new dependency '{dep_name}' in '{}'", file.path),
        ));
    }
}

fn load_consistent_disk_lines(
    repo_root: &Path,
    rel_path: &str,
    added_lines: &[(usize, &str)],
) -> Option<Vec<String>> {
    let bytes = fs::read(repo_root.join(rel_path)).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
    for &(ln, txt) in added_lines {
        let idx = ln.checked_sub(1)?;
        let on_disk = lines.get(idx)?;
        if on_disk.trim() != txt.trim() {
            return None;
        }
    }
    Some(lines)
}

fn is_package_json_dep_section(key: &str) -> bool {
    matches!(
        key,
        "dependencies"
            | "devDependencies"
            | "peerDependencies"
            | "optionalDependencies"
            | "bundledDependencies"
            | "bundleDependencies"
    )
}

fn json_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#""([^"\\]+)"\s*:"#).expect("valid regex"))
}

fn detect_package_json_deps(
    disk_lines: Option<&[String]>,
    added_lines: &[(usize, &str)],
    removed_lines: &[&str],
) -> Vec<(String, usize)> {
    let removed_keys: HashSet<String> = removed_lines
        .iter()
        .flat_map(|line| {
            json_key_re()
                .captures_iter(line)
                .map(|c| c[1].to_string())
                .collect::<Vec<_>>()
        })
        .collect();

    if let Some(lines) = disk_lines {
        let in_dep_line = compute_package_json_dep_lines(lines);
        let mut deps = Vec::new();
        for &(line_no, text) in added_lines {
            let is_dep_ctx = in_dep_line
                .get(line_no.saturating_sub(1))
                .copied()
                .unwrap_or(false);
            if !is_dep_ctx {
                continue;
            }
            for cap in json_key_re().captures_iter(text) {
                let key = &cap[1];
                if is_package_json_dep_section(key) || removed_keys.contains(key) {
                    continue;
                }
                deps.push((key.to_string(), line_no));
            }
        }
        return deps;
    }

    // Fallback when full file is unavailable or diverged from staged index.
    let ignored_meta: HashSet<&str> = [
        "name",
        "version",
        "description",
        "main",
        "module",
        "types",
        "typings",
        "license",
        "author",
        "private",
        "type",
        "sideEffects",
        "homepage",
        "repository",
        "keywords",
        "engines",
        "packageManager",
        "scripts",
    ]
    .into_iter()
    .collect();

    let mut deps = Vec::new();
    for &(line_no, text) in added_lines {
        let trimmed = text.trim();
        if trimmed.ends_with('{') {
            continue;
        }
        for cap in json_key_re().captures_iter(trimmed) {
            let key = &cap[1];
            if is_package_json_dep_section(key)
                || ignored_meta.contains(key)
                || removed_keys.contains(key)
            {
                continue;
            }
            deps.push((key.to_string(), line_no));
        }
    }
    deps
}

fn compute_package_json_dep_lines(lines: &[String]) -> Vec<bool> {
    let mut result = Vec::with_capacity(lines.len());
    let mut brace_depth: usize = 0;
    let mut dep_obj_depth: Option<usize> = None;
    let mut pending_dep_section = false;

    for line in lines {
        let mut active_on_line = dep_obj_depth == Some(brace_depth);
        if brace_depth == 1 {
            if let Some(cap) = json_key_re().captures(line) {
                let key = &cap[1];
                if is_package_json_dep_section(key) {
                    if line.contains('{') {
                        dep_obj_depth = Some(2);
                        active_on_line = true;
                        pending_dep_section = false;
                    } else {
                        pending_dep_section = true;
                    }
                } else {
                    pending_dep_section = false;
                }
            }
        } else {
            pending_dep_section = false;
        }

        let mut in_string = false;
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && in_string {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_string = !in_string;
                continue;
            }
            if in_string {
                continue;
            }
            match ch {
                '{' => {
                    brace_depth += 1;
                    if pending_dep_section && brace_depth == 2 {
                        dep_obj_depth = Some(2);
                        pending_dep_section = false;
                        active_on_line = true;
                    }
                }
                '}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    if let Some(target_depth) = dep_obj_depth {
                        if brace_depth < target_depth {
                            dep_obj_depth = None;
                        }
                    }
                }
                _ => {}
            }
        }

        result.push(active_on_line);
    }

    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CargoSection {
    Other,
    DepsTable,
    DepSubtable(String),
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '#' && !in_double && !in_single {
            return &line[..idx];
        }
    }
    line
}

fn split_toml_table_segments(header: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;

    for ch in header.chars() {
        match ch {
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '.' if !in_double && !in_single => {
                let trimmed = current.trim().to_string();
                if !trimmed.is_empty() {
                    segments.push(trimmed);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        segments.push(trimmed);
    }
    segments
}

fn parse_cargo_section_header(line: &str) -> Option<CargoSection> {
    let trimmed = strip_toml_comment(line).trim();
    if trimmed.starts_with("[[") || !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let segs = split_toml_table_segments(inner);
    if segs.is_empty() {
        return Some(CargoSection::Other);
    }
    let last = segs[segs.len() - 1].as_str();
    if matches!(
        last,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    ) {
        return Some(CargoSection::DepsTable);
    }
    if segs.len() >= 2 {
        let prev = segs[segs.len() - 2].as_str();
        if matches!(
            prev,
            "dependencies" | "dev-dependencies" | "build-dependencies"
        ) {
            return Some(CargoSection::DepSubtable(last.to_string()));
        }
    }
    Some(CargoSection::Other)
}

fn toml_kv_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*(?:"([^"]+)"|([A-Za-z0-9_-]+))\s*="#).expect("valid regex"))
}

fn extract_toml_kv_key(line: &str) -> Option<String> {
    let code = strip_toml_comment(line);
    let cap = toml_kv_key_re().captures(code)?;
    cap.get(1)
        .or_else(|| cap.get(2))
        .map(|m| m.as_str().to_string())
}

fn for_each_unquoted_toml_char(code: &str, mut visit: impl FnMut(usize, char) -> bool) {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in code.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if !in_double && !in_single && !visit(idx, ch) {
            break;
        }
    }
}

fn toml_delim_delta(code: &str, open: char, close: char) -> isize {
    let mut delta = 0isize;
    for_each_unquoted_toml_char(code, |_, ch| {
        if ch == open {
            delta += 1;
        } else if ch == close {
            delta -= 1;
        }
        true
    });
    delta
}

fn toml_has_unquoted_char(code: &str, target: char) -> bool {
    let mut found = false;
    for_each_unquoted_toml_char(code, |_, ch| {
        if ch == target {
            found = true;
            return false;
        }
        true
    });
    found
}

fn detect_cargo_toml_deps(
    disk_lines: Option<&[String]>,
    added_lines: &[(usize, &str)],
    removed_lines: &[&str],
) -> Vec<(String, usize)> {
    let mut removed_keys: HashSet<String> = HashSet::new();
    for line in removed_lines {
        if let Some(k) = extract_toml_kv_key(line) {
            removed_keys.insert(k);
        }
        if let Some(CargoSection::DepSubtable(dep)) = parse_cargo_section_header(line) {
            removed_keys.insert(dep);
        }
    }

    let section_per_line: Option<Vec<(CargoSection, usize)>> = disk_lines.map(|lines| {
        let mut current = CargoSection::Other;
        let mut brace_depth = 0isize;
        lines
            .iter()
            .map(|l| {
                let code = strip_toml_comment(l);
                if let Some(sec) = parse_cargo_section_header(code) {
                    current = sec;
                    brace_depth = 0;
                    return (current.clone(), 0);
                }
                let depth_at_start = brace_depth.max(0) as usize;
                brace_depth = (brace_depth + toml_delim_delta(code, '{', '}')).max(0);
                (current.clone(), depth_at_start)
            })
            .collect()
    });

    let mut deps = Vec::new();
    let mut fallback_section = CargoSection::Other;
    let mut fallback_depth = 0isize;
    for &(line_no, text) in added_lines {
        if let Some(sec) = parse_cargo_section_header(text) {
            fallback_section = sec.clone();
            fallback_depth = 0;
            if let CargoSection::DepSubtable(dep) = sec {
                if !removed_keys.contains(&dep) {
                    deps.push((dep, line_no));
                }
            }
            continue;
        }

        let (section, depth_at_start) = section_per_line
            .as_ref()
            .and_then(|secs| secs.get(line_no.saturating_sub(1)))
            .cloned()
            .unwrap_or_else(|| {
                let d = fallback_depth.max(0) as usize;
                fallback_depth =
                    (fallback_depth + toml_delim_delta(strip_toml_comment(text), '{', '}')).max(0);
                (fallback_section.clone(), d)
            });

        if section == CargoSection::DepsTable && depth_at_start == 0 {
            if let Some(key) = extract_toml_kv_key(text) {
                if !removed_keys.contains(&key) {
                    deps.push((key, line_no));
                }
            }
        }
    }
    deps
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PyProjectContext {
    Other,
    PoetryDeps,
    DepsArray,
}

fn pep508_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)").expect("valid regex"))
}

fn extract_toml_string_literals(code: &str) -> Vec<String> {
    let mut literals = Vec::new();
    let mut chars = code.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                let mut value = String::new();
                let mut escaped = false;
                for c in chars.by_ref() {
                    if escaped {
                        value.push(c);
                        escaped = false;
                        continue;
                    }
                    if c == '\\' {
                        escaped = true;
                        continue;
                    }
                    if c == '"' {
                        break;
                    }
                    value.push(c);
                }
                literals.push(value);
            }
            '\'' => {
                let mut value = String::new();
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    value.push(c);
                }
                literals.push(value);
            }
            _ => {}
        }
    }
    literals
}

fn array_rhs_slice(code: &str) -> &str {
    if extract_toml_kv_key(code).is_some() {
        let mut split_at = None;
        for_each_unquoted_toml_char(code, |idx, ch| {
            if ch == '=' {
                split_at = Some(idx + 1);
                return false;
            }
            true
        });
        if let Some(pos) = split_at {
            return &code[pos..];
        }
    }
    code
}

fn extract_pep508_array_pkgs(code: &str) -> Vec<String> {
    let slice = array_rhs_slice(code);
    extract_toml_string_literals(slice)
        .into_iter()
        .filter_map(|elem| {
            pep508_name_re()
                .captures(&elem)
                .map(|cap| cap[1].to_string())
        })
        .collect()
}

fn compute_pyproject_contexts(lines: &[String]) -> Vec<PyProjectContext> {
    let mut contexts = Vec::with_capacity(lines.len());
    let mut table = String::new();
    let mut array_bracket_depth = 0isize;
    let mut poetry_brace_depth = 0isize;

    for line in lines {
        let code = strip_toml_comment(line).trim();
        if !code.starts_with("[[") && code.starts_with('[') && code.ends_with(']') {
            table = split_toml_table_segments(&code[1..code.len() - 1]).join(".");
            array_bracket_depth = 0;
            poetry_brace_depth = 0;
            contexts.push(PyProjectContext::Other);
            continue;
        }

        let is_poetry_deps = table == "tool.poetry.dependencies"
            || table == "tool.poetry.dev-dependencies"
            || (table.starts_with("tool.poetry.group.") && table.ends_with(".dependencies"));
        if is_poetry_deps {
            if poetry_brace_depth == 0 {
                contexts.push(PyProjectContext::PoetryDeps);
            } else {
                contexts.push(PyProjectContext::Other);
            }
            poetry_brace_depth = (poetry_brace_depth + toml_delim_delta(code, '{', '}')).max(0);
            continue;
        }

        let is_pep621_array_table =
            table == "project.optional-dependencies" || table == "dependency-groups";
        let starts_deps_array = if table == "project" {
            extract_toml_kv_key(code).as_deref() == Some("dependencies")
                && toml_has_unquoted_char(code, '[')
        } else {
            is_pep621_array_table
                && extract_toml_kv_key(code).is_some()
                && toml_has_unquoted_char(code, '[')
        };

        let in_deps_array = array_bracket_depth > 0 || starts_deps_array;
        contexts.push(if in_deps_array {
            PyProjectContext::DepsArray
        } else {
            PyProjectContext::Other
        });

        if in_deps_array {
            let rhs = if starts_deps_array {
                array_rhs_slice(code)
            } else {
                code
            };
            array_bracket_depth = (array_bracket_depth + toml_delim_delta(rhs, '[', ']')).max(0);
        }
    }
    contexts
}

fn detect_pyproject_deps(
    disk_lines: Option<&[String]>,
    added_lines: &[(usize, &str)],
    removed_lines: &[&str],
) -> Vec<(String, usize)> {
    let mut removed_pkgs: HashSet<String> = HashSet::new();
    for line in removed_lines {
        let code = strip_toml_comment(line);
        if let Some(k) = extract_toml_kv_key(code) {
            removed_pkgs.insert(k.to_ascii_lowercase());
        }
        for pkg in extract_pep508_array_pkgs(code) {
            removed_pkgs.insert(pkg.to_ascii_lowercase());
        }
    }

    let contexts = disk_lines.map(compute_pyproject_contexts);
    let mut deps = Vec::new();
    let mut fallback_table = String::new();

    for &(line_no, text) in added_lines {
        let code = strip_toml_comment(text).trim();
        if !code.starts_with("[[") && code.starts_with('[') && code.ends_with(']') {
            fallback_table = split_toml_table_segments(&code[1..code.len() - 1]).join(".");
            continue;
        }

        let ctx = contexts
            .as_ref()
            .and_then(|c| c.get(line_no.saturating_sub(1)).copied())
            .unwrap_or_else(|| {
                if fallback_table == "tool.poetry.dependencies"
                    || fallback_table == "tool.poetry.dev-dependencies"
                    || (fallback_table.starts_with("tool.poetry.group.")
                        && fallback_table.ends_with(".dependencies"))
                {
                    PyProjectContext::PoetryDeps
                } else if (extract_toml_kv_key(code).is_none()
                    || (extract_toml_kv_key(code).as_deref() == Some("dependencies")
                        && toml_has_unquoted_char(code, '[')))
                    && !extract_pep508_array_pkgs(code).is_empty()
                {
                    PyProjectContext::DepsArray
                } else {
                    PyProjectContext::Other
                }
            });

        match ctx {
            PyProjectContext::PoetryDeps => {
                if let Some(pkg) = extract_toml_kv_key(text) {
                    let lower = pkg.to_ascii_lowercase();
                    if lower != "python" && !removed_pkgs.contains(&lower) {
                        deps.push((pkg, line_no));
                    }
                }
            }
            PyProjectContext::DepsArray => {
                for pkg in extract_pep508_array_pkgs(code) {
                    let lower = pkg.to_ascii_lowercase();
                    if lower == "dependencies" || removed_pkgs.contains(&lower) {
                        continue;
                    }
                    deps.push((pkg, line_no));
                }
            }
            PyProjectContext::Other => {}
        }
    }

    deps
}

fn detect_go_mod_deps(
    disk_lines: Option<&[String]>,
    added_lines: &[(usize, &str)],
    removed_lines: &[&str],
) -> Vec<(String, usize)> {
    let mut removed_mods: HashSet<String> = HashSet::new();
    for line in removed_lines {
        let code = line.split("//").next().unwrap_or("").trim();
        let mut tokens = code.split_whitespace();
        if let Some(first) = tokens.next() {
            if first == "require" {
                if let Some(m) = tokens.next() {
                    removed_mods.insert(m.to_string());
                }
            } else if !matches!(first, "(" | ")" | "module" | "go" | "toolchain") {
                removed_mods.insert(first.to_string());
            }
        }
    }

    let in_require_per_line: Option<Vec<bool>> = disk_lines.map(|lines| {
        let mut in_block = false;
        lines
            .iter()
            .map(|l| {
                let code = l.split("//").next().unwrap_or("").trim();
                if code.starts_with("require") && code.contains('(') && !code.contains(')') {
                    in_block = true;
                    return false;
                }
                if in_block && code.starts_with(')') {
                    in_block = false;
                    return false;
                }
                in_block
            })
            .collect()
    });

    let mut deps = Vec::new();
    let mut fallback_block = false;
    for &(line_no, text) in added_lines {
        let code = text.split("//").next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with("require") && code.contains('(') && !code.contains(')') {
            fallback_block = true;
            continue;
        }
        if code == ")" {
            fallback_block = false;
            continue;
        }

        if let Some(rest) = code.strip_prefix("require") {
            let rest = rest.trim();
            if !rest.is_empty() && !rest.starts_with('(') {
                if let Some(mod_name) = rest.split_whitespace().next() {
                    if !removed_mods.contains(mod_name) {
                        deps.push((mod_name.to_string(), line_no));
                    }
                }
            }
            continue;
        }

        let in_block = in_require_per_line
            .as_ref()
            .and_then(|flags| flags.get(line_no.saturating_sub(1)).copied())
            .unwrap_or(fallback_block);
        if in_block {
            if let Some(mod_name) = code.split_whitespace().next() {
                if mod_name != "(" && mod_name != ")" && !removed_mods.contains(mod_name) {
                    deps.push((mod_name.to_string(), line_no));
                }
            }
        }
    }

    deps
}

fn cmake_dep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:find_package|FetchContent_Declare|ExternalProject_Add)\s*\(\s*([A-Za-z0-9_.\-]+)")
            .expect("valid regex")
    })
}

fn detect_cmake_deps(
    disk_lines: Option<&[String]>,
    added_lines: &[(usize, &str)],
    removed_lines: &[&str],
) -> Vec<(String, usize)> {
    let mut removed_pkgs: HashSet<String> = HashSet::new();
    for line in removed_lines {
        let code = line.split('#').next().unwrap_or("");
        for cap in cmake_dep_re().captures_iter(code) {
            removed_pkgs.insert(cap[1].to_string());
        }
    }

    let mut deps = Vec::new();
    for &(line_no, text) in added_lines {
        let code = text.split('#').next().unwrap_or("");
        if let Some(cap) = cmake_dep_re().captures(code) {
            let pkg = cap[1].to_string();
            if !removed_pkgs.contains(&pkg) {
                deps.push((pkg, line_no));
            }
            continue;
        }
        // Handle multi-line `find_package(\n  OpenSSL REQUIRED\n)` safely.
        let prev_line = if let Some(lines) = disk_lines {
            line_no
                .checked_sub(2)
                .and_then(|idx| lines.get(idx))
                .map(String::as_str)
        } else {
            line_no.checked_sub(1).and_then(|prev_no| {
                added_lines
                    .iter()
                    .find(|(ln, _)| *ln == prev_no)
                    .map(|(_, txt)| *txt)
            })
        };
        if let Some(prev_raw) = prev_line {
            let prev = prev_raw.split('#').next().unwrap_or("").trim();
            let prev_lower = prev.to_ascii_lowercase();
            if prev_lower.ends_with("find_package(")
                || prev_lower.ends_with("fetchcontent_declare(")
                || prev_lower.ends_with("externalproject_add(")
            {
                if let Some(pkg) = code.split_whitespace().next() {
                    let pkg_clean = pkg.trim_end_matches(')');
                    if !pkg_clean.is_empty() && !removed_pkgs.contains(pkg_clean) {
                        deps.push((pkg_clean.to_string(), line_no));
                    }
                }
            }
        }
    }
    deps
}

struct SecretPatterns {
    aws: Regex,
    github: Regex,
    sk: Regex,
    pem: Regex,
}

fn secret_patterns() -> &'static SecretPatterns {
    static PATS: OnceLock<SecretPatterns> = OnceLock::new();
    PATS.get_or_init(|| SecretPatterns {
        aws: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("valid regex"),
        github: Regex::new(r"\b(?:(?:ghp|gho)_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{16,})\b")
            .expect("valid regex"),
        sk: Regex::new(r"\bsk-[A-Za-z0-9_-]{10,}\b").expect("valid regex"),
        pem: Regex::new(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----").expect("valid regex"),
    })
}

fn is_high_confidence_sk_token(matched: &str) -> bool {
    let suffix = matched.strip_prefix("sk-").unwrap_or("");
    suffix.len() >= 16
        || suffix
            .chars()
            .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase() || c == '_')
}

fn push_secret_finding(
    findings: &mut Vec<Finding>,
    path: &str,
    kind: &str,
    line_no: usize,
    description: &str,
) {
    findings.push(Finding::new(
        "secret-literal",
        path,
        Some(kind),
        Some(line_no),
        Severity::Critical,
        FindingCategory::Security,
        format!("{description} in '{path}' (value redacted)"),
    ));
}

fn check_secret_literals(file: &DiffFile, findings: &mut Vec<Finding>) {
    let pats = secret_patterns();
    for hunk in &file.hunks {
        for (line_no, text) in &hunk.added_lines {
            if pats.aws.is_match(text) {
                push_secret_finding(
                    findings,
                    &file.path,
                    "aws-access-key",
                    *line_no,
                    "High-confidence AWS access key literal detected",
                );
            }
            if pats.github.is_match(text) {
                push_secret_finding(
                    findings,
                    &file.path,
                    "github-token",
                    *line_no,
                    "High-confidence GitHub access token literal detected",
                );
            }
            if pats
                .sk
                .find_iter(text)
                .any(|m| is_high_confidence_sk_token(m.as_str()))
            {
                push_secret_finding(
                    findings,
                    &file.path,
                    "api-secret-key",
                    *line_no,
                    "High-confidence API secret key literal detected",
                );
            }
            if pats.pem.is_match(text) {
                push_secret_finding(
                    findings,
                    &file.path,
                    "private-key",
                    *line_no,
                    "Hardcoded PEM private key header detected",
                );
            }
        }
    }
}
