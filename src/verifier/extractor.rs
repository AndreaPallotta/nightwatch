use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use globset::{Glob, GlobSetBuilder};
use tree_sitter::{Language, Node, Parser};

use crate::config::InvariantsConfig;
use crate::git::{DiffFile, DiffStatus, GitRepo};
use crate::model::{short_sha256_hex, DisputeEntry, Finding, Result, Severity};

use super::HighRiskSlice;

/// High-risk code slice paired with its canonical SHA-256 content hash (`slice_hash`)
/// and priority score used for capping and ledger projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSlice {
    pub slice: HighRiskSlice,
    pub slice_hash: String,
    pub priority: u32,
}

/// Extracts and prioritizes up to `[layer2].max_slices` high-risk slices from the diff.
///
/// Never embeds agent ledger entries (`AssumptionEntry`, `QuestionEntry`, `DisputeEntry.reason`)
/// or commit messages—only code context, diff hunks, `base_sha` invariants, and finding titles.
pub fn extract_high_risk_slices(
    repo: &GitRepo,
    _base_sha: &str,
    diff_files: &[DiffFile],
    findings: &[Finding],
    disputes: &[DisputeEntry],
    config: &InvariantsConfig,
) -> Result<Vec<ExtractedSlice>> {
    extract_high_risk_slices_scoped(repo, diff_files, findings, disputes, config, false)
}

/// Same as [`extract_high_risk_slices`], supporting staged index vs working-tree source loading.
pub fn extract_high_risk_slices_scoped(
    repo: &GitRepo,
    diff_files: &[DiffFile],
    findings: &[Finding],
    disputes: &[DisputeEntry],
    config: &InvariantsConfig,
    staged_only: bool,
) -> Result<Vec<ExtractedSlice>> {
    let max_slices = config.layer2.max_slices;
    if max_slices == 0 {
        return Ok(Vec::new());
    }

    let mut diff_map: HashMap<&str, &DiffFile> = HashMap::new();
    for file in diff_files {
        diff_map.insert(file.path.as_str(), file);
    }

    let risk_matcher = build_risk_matcher(config);
    let mut source_cache: HashMap<String, Option<String>> = HashMap::new();

    #[derive(Clone)]
    struct Candidate {
        file: String,
        symbol: Option<String>,
        line_hint: Option<usize>,
        priority: u32,
        related_findings: Vec<Finding>,
    }

    let mut candidates: HashMap<(String, Option<String>), Candidate> = HashMap::new();

    // 1. Findings (disputed highest priority, then Critical/High)
    for finding in findings {
        if finding.file == "(commit)"
            || finding.file == "(probe)"
            || finding.file == "COMMIT_EDITMSG"
        {
            continue;
        }
        let is_disputed = disputes.iter().any(|d| d.matches_finding(finding));
        let tier_score = if is_disputed {
            1000
        } else if matches!(finding.severity, Severity::Critical | Severity::High) {
            500 + finding.severity.weight() * 10
        } else {
            continue;
        };
        let key = (finding.file.clone(), finding.symbol.clone());
        let entry = candidates.entry(key).or_insert_with(|| Candidate {
            file: finding.file.clone(),
            symbol: finding.symbol.clone(),
            line_hint: finding.line,
            priority: tier_score,
            related_findings: Vec::new(),
        });
        if tier_score > entry.priority {
            entry.priority = tier_score;
        }
        if entry.line_hint.is_none() {
            entry.line_hint = finding.line;
        }
        entry.related_findings.push(finding.clone());
    }

    // Also include disputed targets whose Layer 1 finding was suppressed from `findings`,
    // provided the file is still present as a non-deleted change in `diff_map`.
    for dispute in disputes {
        if dispute.file == "(commit)" || dispute.file == "(probe)" {
            continue;
        }
        let Some(diff) = diff_map.get(dispute.file.as_str()) else {
            continue;
        };
        if diff.is_binary || diff.status == DiffStatus::Deleted {
            continue;
        }
        let key = (dispute.file.clone(), dispute.symbol.clone());
        let entry = candidates.entry(key).or_insert_with(|| Candidate {
            file: dispute.file.clone(),
            symbol: dispute.symbol.clone(),
            line_hint: None,
            priority: 1000,
            related_findings: vec![Finding::new(
                &dispute.rule_id,
                &dispute.file,
                dispute.symbol.as_deref(),
                None,
                Severity::High,
                crate::model::FindingCategory::Security,
                format!(
                    "Disputed finding `{}` under independent verification",
                    dispute.rule_id
                ),
            )],
        });
        if entry.priority < 1000 {
            entry.priority = 1000;
        }
    }

    // 2. Changed non-test files matching risk_paths/protected_paths or security-adjacent additions
    for file in diff_files {
        if file.is_binary || file.status == DiffStatus::Deleted || is_probable_test_file(&file.path)
        {
            continue;
        }
        let matches_risk_glob = risk_matcher.is_match(&file.path);
        let has_security_keyword = file.hunks.iter().any(|h| {
            h.added_lines
                .iter()
                .any(|(_, txt)| contains_security_trigger(txt))
        });
        if !matches_risk_glob && !has_security_keyword {
            continue;
        }
        let already_covered = candidates.keys().any(|(f, _)| f == &file.path);
        if already_covered {
            continue;
        }
        if is_cpp_header(&file.path) {
            let src_opt = if let Some(cached) = source_cache.get(&file.path) {
                cached.clone()
            } else {
                let loaded = crate::analyzer::load_new_source(repo, &file.path, staged_only)?;
                source_cache.insert(file.path.clone(), loaded.clone());
                loaded
            };
            if let Some(src) = src_opt.as_deref() {
                if !has_cpp_function_definition(src) {
                    continue;
                }
            }
        }
        let line_hint = file
            .hunks
            .first()
            .and_then(|h| h.added_lines.first().map(|(ln, _)| *ln));
        candidates.insert(
            (file.path.clone(), None),
            Candidate {
                file: file.path.clone(),
                symbol: None,
                line_hint,
                priority: if matches_risk_glob { 200 } else { 100 },
                related_findings: Vec::new(),
            },
        );
    }

    let mut ranked: Vec<Candidate> = candidates.into_values().collect();
    ranked.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    ranked.truncate(max_slices);

    let active_invariants_json = serde_json::to_string(config)?;
    let max_bytes = config.layer2.max_context_bytes.max(128);
    let mut out = Vec::with_capacity(ranked.len());
    let mut seen_hashes = HashSet::new();

    for cand in ranked {
        let diff_hunk = diff_map
            .get(cand.file.as_str())
            .map(|df| format_diff_hunks(df))
            .unwrap_or_default();

        let source_opt = if let Some(cached) = source_cache.get(&cand.file) {
            cached.clone()
        } else {
            let loaded = crate::analyzer::load_new_source(repo, &cand.file, staged_only)?;
            source_cache.insert(cand.file.clone(), loaded.clone());
            loaded
        };

        let raw_context = match source_opt.as_deref() {
            Some(src) => extract_ast_or_window(
                &cand.file,
                src,
                cand.symbol.as_deref(),
                cand.line_hint.or_else(|| {
                    diff_map
                        .get(cand.file.as_str())
                        .and_then(|df| df.hunks.first()?.added_lines.first().map(|(l, _)| *l))
                }),
            ),
            None => String::new(),
        };
        let ast_context = truncate_utf8_bytes(&raw_context, max_bytes);

        let mut related = cand.related_findings;
        related.sort_by(|a, b| a.id.cmp(&b.id));

        let slice = HighRiskSlice {
            file: cand.file,
            symbol: cand.symbol,
            diff_hunk,
            ast_context,
            active_invariants: config.clone(),
            related_findings: related,
        };

        let sym_bytes = slice.symbol.as_deref().unwrap_or("").as_bytes();
        let slice_hash = short_sha256_hex(
            &[
                slice.file.as_bytes(),
                b"\0",
                sym_bytes,
                b"\0",
                slice.diff_hunk.as_bytes(),
                b"\0",
                slice.ast_context.as_bytes(),
                b"\0",
                active_invariants_json.as_bytes(),
            ],
            16,
        );
        if seen_hashes.insert(slice_hash.clone()) {
            out.push(ExtractedSlice {
                slice,
                slice_hash,
                priority: cand.priority,
            });
        }
    }

    Ok(out)
}

fn build_risk_matcher(config: &InvariantsConfig) -> globset::GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in config
        .layer2
        .risk_paths
        .iter()
        .chain(config.scope.protected_paths.iter())
    {
        if let Ok(glob) = Glob::new(pat) {
            builder.add(glob);
        }
    }
    builder
        .build()
        .unwrap_or_else(|_| globset::GlobSet::empty())
}

fn is_probable_test_file(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("__tests__")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("_test.")
        || (name.starts_with("test_") && (name.ends_with(".py") || name.ends_with(".pyi")))
}

fn contains_security_trigger(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "unsafe",
        "auth",
        "crypto",
        "password",
        "passwd",
        "secret",
        "token",
        "jwt",
        "tls",
        "ssl",
        "chmod",
        "ioctl",
        "/sys/",
        "sqlite3_exec",
        "system(",
        "popen(",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn format_diff_hunks(file: &DiffFile) -> String {
    let mut out = String::new();
    for hunk in &file.hunks {
        let _ = writeln!(out, "@@ +{},{} @@", hunk.new_start, hunk.new_count);
        for (ln, txt) in &hunk.removed_lines {
            let _ = writeln!(out, "-{ln}: {txt}");
        }
        for (ln, txt) in &hunk.added_lines {
            let _ = writeln!(out, "+{ln}: {txt}");
        }
    }
    out
}

fn extract_ast_or_window(
    file_path: &str,
    source: &str,
    symbol: Option<&str>,
    line_hint: Option<usize>,
) -> String {
    if let Some(snippet) = try_extract_ast_node(file_path, source, symbol, line_hint) {
        return snippet;
    }
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let center = line_hint
        .unwrap_or(1)
        .saturating_sub(1)
        .min(lines.len() - 1);
    let start = center.saturating_sub(40);
    let end = (center + 40).min(lines.len());
    lines[start..end].join("\n")
}

fn try_extract_ast_node(
    file_path: &str,
    source: &str,
    symbol: Option<&str>,
    line_hint: Option<usize>,
) -> Option<String> {
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    if ext == "vue" {
        let scripts = crate::adapters::frameworks::extract_vue_scripts(source);
        let blk = scripts
            .iter()
            .find(|b| {
                line_hint.is_some_and(|ln| {
                    ln >= b.start_line && ln <= b.start_line + b.content.lines().count().max(1)
                })
            })
            .or_else(|| scripts.first())?;
        let adjusted_hint =
            line_hint.map(|ln| ln.saturating_sub(blk.start_line.saturating_sub(1)).max(1));
        let virt = if blk.lang_is_ts {
            "vue_script.ts"
        } else {
            "vue_script.js"
        };
        return try_extract_ast_node(virt, &blk.content, symbol, adjusted_hint);
    }
    let lang = match ext.as_str() {
        "rs" => Language::from(tree_sitter_rust::LANGUAGE),
        "ts" | "mjs" | "cjs" => Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        "tsx" => Language::from(tree_sitter_typescript::LANGUAGE_TSX),
        "js" | "jsx" => Language::from(tree_sitter_javascript::LANGUAGE),
        "c" => Language::from(tree_sitter_c::LANGUAGE),
        "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => {
            Language::from(tree_sitter_cpp::LANGUAGE)
        }
        "py" | "pyi" => Language::from(tree_sitter_python::LANGUAGE),
        "go" => Language::from(tree_sitter_go::LANGUAGE),
        _ => return None,
    };

    let mut parser = Parser::new();
    parser.set_language(&lang).ok()?;
    let tree = parser.parse(source, None)?;
    let target_row = line_hint.unwrap_or(1).saturating_sub(1);

    let mut best: Option<(u8, Node<'_>)> = None;
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let is_enclosing = matches!(
            node.kind(),
            "function_item"
                | "impl_item"
                | "function_declaration"
                | "method_definition"
                | "method_declaration"
                | "type_declaration"
                | "arrow_function"
                | "function_definition"
                | "class_definition"
                | "class_specifier"
                | "struct_specifier"
        );
        if is_enclosing {
            let covers_line = line_hint.is_some()
                && node.start_position().row <= target_row
                && target_row <= node.end_position().row;
            let declared_name_matches = symbol.is_some_and(|s| {
                node.child_by_field_name("name")
                    .or_else(|| node.child_by_field_name("declarator"))
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .is_some_and(|raw| {
                        raw.trim()
                            .split('(')
                            .next()
                            .is_some_and(|head| head.split_whitespace().last() == Some(s))
                    })
            });
            let body_mentions_symbol = line_hint.is_none()
                && symbol
                    .is_some_and(|s| node.utf8_text(source.as_bytes()).unwrap_or("").contains(s));
            let tier = if covers_line {
                3
            } else if declared_name_matches {
                2
            } else if body_mentions_symbol {
                1
            } else {
                0
            };
            if tier > 0 {
                best = match best {
                    None => Some((tier, node)),
                    Some((prev_tier, prev)) => {
                        if tier > prev_tier
                            || (tier == prev_tier
                                && node.byte_range().len() <= prev.byte_range().len())
                        {
                            Some((tier, node))
                        } else {
                            Some((prev_tier, prev))
                        }
                    }
                };
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }

    best.and_then(|(_, n)| n.utf8_text(source.as_bytes()).ok())
        .map(str::to_string)
}

fn is_cpp_header(file_path: &str) -> bool {
    Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "h" | "hpp" | "hh" | "hxx"
            )
        })
}

fn has_cpp_function_definition(source: &str) -> bool {
    let mut parser = Parser::new();
    let lang = Language::from(tree_sitter_cpp::LANGUAGE);
    if parser.set_language(&lang).is_err() {
        return true;
    }
    let Some(tree) = parser.parse(source, None) else {
        return true;
    };
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_definition" {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_string()
}
