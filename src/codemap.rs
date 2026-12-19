use std::cmp::Reverse;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use tree_sitter::{Language, Node, Parser};

use crate::briefing::build_briefing;
use crate::git::GitRepo;
use crate::model::{NightwatchError, Result};
use crate::run_store::RunStore;

/// Output and compression statistics returned by [`shrink_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrinkReport {
    pub output: String,
    pub original_lines: usize,
    pub shrunk_lines: usize,
}

#[derive(Debug, Clone, Copy)]
enum MapLang {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    C,
    Cpp,
    Python,
    Go,
    Vue,
}

impl MapLang {
    fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(Self::Rust),
            "ts" | "mjs" | "cjs" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "jsx" => Some(Self::JavaScript),
            "c" => Some(Self::C),
            "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Self::Cpp),
            "py" | "pyi" => Some(Self::Python),
            "go" => Some(Self::Go),
            "vue" => Some(Self::Vue),
            _ => None,
        }
    }

    fn language(self) -> Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Vue => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        }
    }
}

/// Generates a compact Tree-sitter AST symbol index for tracked/non-ignored files in `repo`.
pub fn generate_repo_map(
    repo: &GitRepo,
    subpath: Option<&Path>,
    max_files: usize,
) -> Result<String> {
    let mut args = vec![
        "-c",
        "core.quotePath=false",
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
    ];
    let sub_owned = subpath.map(|p| p.to_string_lossy().replace('\\', "/"));
    if let Some(sub) = sub_owned.as_deref().filter(|s| !s.is_empty() && *s != ".") {
        args.push(sub);
    }
    let out = repo.run_git(&args)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(NightwatchError::Git(format!(
            "git ls-files failed: {}",
            stderr.trim()
        )));
    }

    let mut rel_paths: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .filter(|p| MapLang::from_path(Path::new(p)).is_some())
        .collect();
    rel_paths.sort();
    rel_paths.dedup();
    let total_source_files = rel_paths.len();
    rel_paths.truncate(max_files.max(1));

    let head = repo
        .head_or_empty_tree_sha()
        .map(|s| s.chars().take(7).collect::<String>())
        .unwrap_or_else(|_| "unborn".to_string());
    let mut md = String::new();
    let _ = writeln!(md, "# Nightwatch Codebase Map");
    let _ = writeln!(
        md,
        "- HEAD: `{head}` | Indexed: {}/{} source files\n",
        rel_paths.len(),
        total_source_files
    );

    for rel in rel_paths {
        let abs = repo.repo_root().join(&rel);
        let Ok(source) = fs::read_to_string(&abs) else {
            continue;
        };
        let line_count = source.lines().count();
        let Some(lang) = MapLang::from_path(Path::new(&rel)) else {
            continue;
        };
        let symbols = extract_map_symbols(&source, lang);
        let _ = writeln!(md, "## `{rel}` ({line_count}L)");
        if symbols.is_empty() {
            let _ = writeln!(md, "- _(no top-level declarations)_");
        } else {
            for sym in symbols {
                let _ = writeln!(md, "- {sym}");
            }
        }
    }

    Ok(md)
}

fn extract_map_symbols(source: &str, lang: MapLang) -> Vec<String> {
    if matches!(lang, MapLang::Vue) {
        let mut all = Vec::new();
        for blk in crate::adapters::frameworks::extract_vue_scripts(source) {
            let sub_lang = if blk.lang_is_ts {
                MapLang::TypeScript
            } else {
                MapLang::JavaScript
            };
            all.extend(extract_map_symbols_with_offset(
                &blk.content,
                sub_lang,
                blk.start_line.saturating_sub(1),
            ));
        }
        return all;
    }
    extract_map_symbols_with_offset(source, lang, 0)
}

fn extract_map_symbols_with_offset(source: &str, lang: MapLang, line_offset: usize) -> Vec<String> {
    let mut parser = Parser::new();
    if parser.set_language(&lang.language()).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };

    let mut symbols = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }

        let is_item = match node.kind() {
            "function_item"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "type_item"
            | "impl_item"
            | "function_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "method_definition"
            | "method_declaration"
            | "type_declaration"
            | "function_definition"
            | "class_definition"
            | "class_specifier" => true,
            "struct_specifier" | "enum_specifier" => node.child_by_field_name("body").is_some(),
            "declaration" => {
                matches!(lang, MapLang::C | MapLang::Cpp)
                    && node
                        .child_by_field_name("declarator")
                        .is_some_and(|d| d.kind().contains("function_declarator"))
            }
            _ => false,
        };
        if !is_item {
            continue;
        }

        let start_line = node.start_position().row + 1 + line_offset;
        let end_line = node.end_position().row + 1 + line_offset;
        let sig = header_signature(node, source);
        if !sig.is_empty() && seen.insert((start_line, sig.clone())) {
            symbols.push(format!("`{sig}` [{start_line}-{end_line}]"));
        }
    }

    symbols
}

fn header_signature(node: Node<'_>, source: &str) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let body_cut = node
        .child_by_field_name("body")
        .and_then(|b| b.start_byte().checked_sub(node.start_byte()))
        .filter(|&offset| offset > 0 && offset <= slice.len());
    let cut = body_cut.unwrap_or_else(|| {
        slice
            .find('{')
            .or_else(|| slice.find('\n'))
            .unwrap_or(slice.len())
    });
    let single_line = slice[..cut]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = single_line.trim_end_matches(';').trim();
    if trimmed.chars().count() <= 100 {
        trimmed.to_string()
    } else {
        let end = trimmed
            .char_indices()
            .nth(97)
            .map(|(i, _)| i)
            .unwrap_or(trimmed.len());
        format!("{}...", &trimmed[..end])
    }
}

/// Compresses supported source file(s) under `target` by collapsing function/method bodies to `{ ... }` via Tree-sitter.
pub fn shrink_path(target: &Path) -> Result<ShrinkReport> {
    if !target.exists() {
        return Err(NightwatchError::Other(format!(
            "target path does not exist: {}",
            target.display()
        )));
    }

    let mut files = Vec::new();
    if target.is_file() {
        files.push(target.to_path_buf());
    } else {
        collect_shrink_files(target, &mut files)?;
        files.sort();
    }

    let mut output = String::new();
    let mut original_lines = 0usize;
    let mut shrunk_lines = 0usize;

    for file in files {
        let Ok(source) = fs::read_to_string(&file) else {
            continue;
        };
        let Some(lang) = MapLang::from_path(&file) else {
            continue;
        };
        let orig = source.lines().count();
        let shrunk = shrink_source(&source, lang);
        let shrunk_cnt = shrunk.lines().count();
        original_lines += orig;
        shrunk_lines += shrunk_cnt;

        let _ = writeln!(
            output,
            "// === {} ({orig}L -> {shrunk_cnt}L) ===",
            file.display()
        );
        output.push_str(shrunk.trim_end());
        output.push_str("\n\n");
    }

    Ok(ShrinkReport {
        output,
        original_lines,
        shrunk_lines,
    })
}

fn collect_shrink_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name_str.as_ref(),
                ".git" | "target" | "node_modules" | "build" | "vendor" | "dist" | ".worktrees"
            ) {
                continue;
            }
            collect_shrink_files(&path, out)?;
        } else if MapLang::from_path(&path).is_some() {
            out.push(path);
        }
    }
    Ok(())
}

fn shrink_source(source: &str, lang: MapLang) -> String {
    if matches!(lang, MapLang::Vue) {
        let mut out = source.to_string();
        for blk in crate::adapters::frameworks::extract_vue_scripts(source)
            .into_iter()
            .rev()
        {
            let sub_lang = if blk.lang_is_ts {
                MapLang::TypeScript
            } else {
                MapLang::JavaScript
            };
            let shrunk_blk = shrink_source(&blk.content, sub_lang);
            if let Some(pos) = out.rfind(&blk.content) {
                out.replace_range(pos..pos + blk.content.len(), &shrunk_blk);
            }
        }
        return out;
    }
    let mut parser = Parser::new();
    if parser.set_language(&lang.language()).is_err() {
        return source.to_string();
    }
    let Some(tree) = parser.parse(source, None) else {
        return source.to_string();
    };

    let mut replacements: Vec<(usize, usize)> = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "function_item"
                | "function_definition"
                | "function_declaration"
                | "method_definition"
                | "method_declaration"
                | "arrow_function"
        ) {
            if let Some(body) = node.child_by_field_name("body") {
                if matches!(
                    body.kind(),
                    "block" | "compound_statement" | "statement_block"
                ) && body.end_position().row > body.start_position().row
                {
                    replacements.push((body.start_byte(), body.end_byte()));
                    continue;
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }

    replacements.sort_by_key(|r| (r.0, Reverse(r.1)));
    let mut filtered: Vec<(usize, usize)> = Vec::new();
    for (s, e) in replacements {
        if filtered
            .last()
            .is_none_or(|&(ps, pe)| !(s >= ps && e <= pe))
        {
            filtered.push((s, e));
        }
    }

    let mut out = source.to_string();
    let replacement_body = if matches!(lang, MapLang::Python) {
        "..."
    } else {
        "{ ... }"
    };
    for (s, e) in filtered.into_iter().rev() {
        if s < e && e <= out.len() {
            out.replace_range(s..e, replacement_body);
        }
    }
    out
}

/// Builds a concise (<500 token target) session continuation handoff from Git + `RunStore` state.
pub fn build_handoff(repo: &GitRepo, store: &RunStore, next_task: Option<&str>) -> Result<String> {
    let meta = store.active_meta()?.filter(|m| m.closed_at.is_none());
    let briefing = build_briefing(repo, store)?;
    let head = repo
        .head_or_empty_tree_sha()
        .map(|s| s.chars().take(7).collect::<String>())
        .unwrap_or_else(|_| "unborn".to_string());
    let status_out = repo.run_git(&["status", "--short"])?;
    let status_txt = String::from_utf8_lossy(&status_out.stdout)
        .trim()
        .to_string();

    let mut out = String::new();
    let _ = writeln!(out, "# Nightwatch Session Handoff\n");
    let _ = writeln!(
        out,
        "- **Repo:** `{}` | **Branch:** `{}` | **HEAD:** `{head}`",
        briefing.repo_name,
        repo.branch_name()
    );
    match &meta {
        Some(m) => {
            let short_base: String = m.base_sha.chars().take(7).collect();
            let _ = writeln!(
                out,
                "- **Run:** `{}` | **Issue:** {} | **Base SHA:** `{short_base}`",
                m.run_id,
                m.issue.as_deref().unwrap_or("none")
            );
        }
        None => {
            let _ = writeln!(out, "- **Run:** none active");
        }
    }
    let _ = writeln!(
        out,
        "- **Diff:** {} file(s), +{}/-{} line(s), {} commit(s)\n",
        briefing.stats.files_changed,
        briefing.stats.lines_added,
        briefing.stats.lines_removed,
        briefing.stats.commits_count
    );

    let _ = writeln!(out, "## Working Tree");
    if status_txt.is_empty() {
        let _ = writeln!(out, "- Clean\n");
    } else {
        let _ = writeln!(out, "```");
        for line in status_txt.lines().take(20) {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(out, "```\n");
    }

    if !briefing.hard_violations.is_empty() {
        let _ = writeln!(out, "## Active Violations");
        for rf in briefing.hard_violations.iter().take(8) {
            let f = &rf.finding;
            let sym = f
                .symbol
                .as_deref()
                .map(|s| format!(" `{s}`"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "- `{}` [{}] **{}**{} (`{}`)",
                f.id, f.severity, f.rule_id, sym, f.file
            );
        }
        out.push('\n');
    }

    if !briefing.open_questions.is_empty() {
        let _ = writeln!(out, "## Open Questions");
        for q in briefing.open_questions.iter().take(5) {
            let _ = writeln!(
                out,
                "- `{}` **{}** (default: `{}`)",
                q.id, q.question, q.default_chosen
            );
        }
        out.push('\n');
    }

    if !briefing.assumptions.is_empty() {
        let _ = writeln!(
            out,
            "## Assumptions ({} recorded)\n",
            briefing.assumptions.len()
        );
    }

    if let Some(next) = next_task.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "## Next Action\n- {next}\n");
    }

    Ok(out)
}
