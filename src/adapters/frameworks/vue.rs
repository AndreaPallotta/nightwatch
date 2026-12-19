use std::collections::HashSet;
use std::path::Path;

use crate::adapter::{FileAnalysisContext, FileSignals, LanguageAdapter};
use crate::adapters::typescript::TypeScriptAdapter;
use crate::model::{FindingCategory, Severity};

use super::{check_public_secret_env, has_html_sanitizer, push_scoped_finding};

/// Extracted `<script>` / `<script setup>` block from a `.vue` Single File Component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VueScriptBlock {
    pub lang_is_ts: bool,
    pub start_line: usize,
    pub content: String,
}

/// Extracted `<template>` block from a `.vue` Single File Component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VueTemplateBlock {
    pub start_line: usize,
    pub content: String,
}

/// Extracts all `<script>` / `<script setup>` blocks with exact 1-based starting line offsets.
pub fn extract_vue_scripts(source: &str) -> Vec<VueScriptBlock> {
    extract_sfc_blocks(source, "script")
        .into_iter()
        .map(|(open_tag, start_line, content)| {
            let lower_tag = open_tag.to_ascii_lowercase();
            let lang_is_ts = lower_tag.contains("lang=\"ts\"")
                || lower_tag.contains("lang='ts'")
                || lower_tag.contains("lang=\"tsx\"")
                || lower_tag.contains("lang='tsx'");
            VueScriptBlock {
                lang_is_ts,
                start_line,
                content,
            }
        })
        .collect()
}

/// Extracts all `<template>` blocks with exact 1-based starting line offsets.
pub fn extract_vue_templates(source: &str) -> Vec<VueTemplateBlock> {
    extract_sfc_blocks(source, "template")
        .into_iter()
        .map(|(_, start_line, content)| VueTemplateBlock {
            start_line,
            content,
        })
        .collect()
}

fn extract_sfc_blocks(source: &str, tag: &str) -> Vec<(String, usize, String)> {
    let mut blocks = Vec::new();
    let lower = source.to_ascii_lowercase();
    let open_needle = format!("<{tag}");
    let close_needle = format!("</{tag}>");
    let mut search_from = 0usize;

    while let Some(rel_open) = lower[search_from..].find(&open_needle) {
        let open_idx = search_from + rel_open;
        let next_ch = lower[open_idx + open_needle.len()..].chars().next();
        if next_ch.is_some_and(|c| !c.is_ascii_whitespace() && c != '>') {
            search_from = open_idx + open_needle.len();
            continue;
        }
        let Some(rel_gt) = source[open_idx..].find('>') else {
            break;
        };
        let tag_end = open_idx + rel_gt + 1;
        let open_tag = &source[open_idx..tag_end];
        if open_tag.ends_with("/>") {
            search_from = tag_end;
            continue;
        }
        let Some(rel_close) = lower[tag_end..].find(&close_needle) else {
            break;
        };
        let close_idx = tag_end + rel_close;
        let start_line = source[..tag_end].bytes().filter(|&b| b == b'\n').count() + 1;
        let content = source[tag_end..close_idx].to_string();
        blocks.push((open_tag.to_string(), start_line, content));
        search_from = close_idx + close_needle.len();
    }

    blocks
}

/// Stacked framework pack for Vue 2/3 & Nuxt Single File Components (`.vue`) and Vue TS/JS modules.
pub struct VueAdapter;

impl LanguageAdapter for VueAdapter {
    fn name(&self) -> &'static str {
        "vue"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".vue", ".ts", ".js"]
    }

    fn applies_to(&self, path: &Path, source: &str) -> bool {
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vue"))
        {
            return true;
        }
        source.contains("from 'vue'")
            || source.contains("from \"vue\"")
            || source.contains("from '@vue/")
            || source.contains("from \"@vue/")
            || source.contains("from 'nuxt")
            || source.contains("from \"nuxt")
            || source.contains("VITE_")
            || source.contains("NUXT_PUBLIC_")
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }
        let added_lines: HashSet<usize> = ctx.added_lines.iter().copied().collect();
        let all_lines_active = ctx.added_lines.is_empty();
        let mut signals = FileSignals::default();
        let mut seen = HashSet::new();

        check_public_secret_env(
            ctx.file_path,
            ctx.new_source,
            &added_lines,
            all_lines_active,
            &mut seen,
            &mut signals.findings,
        );

        let is_vue = Path::new(ctx.file_path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vue"));
        if !is_vue {
            return signals;
        }

        // Delegate each <script> block to TypeScriptAdapter with exact line-offset remapping.
        let new_scripts = extract_vue_scripts(ctx.new_source);
        let old_scripts = ctx
            .old_source
            .filter(|s| !s.contains('\0'))
            .map(extract_vue_scripts)
            .unwrap_or_default();

        for (idx, blk) in new_scripts.iter().enumerate() {
            let block_line_count = blk.content.lines().count().max(1);
            let block_end = blk.start_line + block_line_count;
            let mapped_added: Vec<usize> = if ctx.added_lines.is_empty() {
                Vec::new()
            } else {
                let inside: Vec<usize> = ctx
                    .added_lines
                    .iter()
                    .copied()
                    .filter(|&ln| ln >= blk.start_line && ln <= block_end)
                    .map(|ln| ln - blk.start_line + 1)
                    .collect();
                if inside.is_empty() {
                    // Use sentinel 0 so TypeScriptAdapter does not switch to unscoped full-file mode.
                    vec![0]
                } else {
                    inside
                }
            };
            let virt_path = format!(
                "{}.{}",
                ctx.file_path,
                if blk.lang_is_ts { "ts" } else { "js" }
            );
            let old_blk = old_scripts.get(idx).map(|b| b.content.as_str());
            let mut sub = TypeScriptAdapter.analyze_file(&FileAnalysisContext {
                file_path: &virt_path,
                new_source: &blk.content,
                old_source: old_blk,
                added_lines: &mapped_added,
                config: ctx.config,
            });
            let offset = blk.start_line.saturating_sub(1);
            for f in &mut sub.findings {
                f.file = ctx.file_path.to_string();
                f.line = f.line.map(|ln| ln + offset);
            }
            for e in &mut sub.exports {
                e.file = ctx.file_path.to_string();
                e.line += offset;
            }
            for fp in &mut sub.fingerprints {
                fp.file = ctx.file_path.to_string();
                fp.line += offset;
            }
            for dd in &mut sub.detected_defaults {
                dd.file = ctx.file_path.to_string();
                dd.line += offset;
            }
            signals.findings.extend(sub.findings);
            signals.exports.extend(sub.exports);
            signals.fingerprints.extend(sub.fingerprints);
            signals.detected_defaults.extend(sub.detected_defaults);
        }

        // Scan <template> blocks for v-html XSS and unsafe :href="javascript:...".
        for tpl in extract_vue_templates(ctx.new_source) {
            for (rel_idx, line_str) in tpl.content.lines().enumerate() {
                let line = tpl.start_line + rel_idx;
                let lower = line_str.to_ascii_lowercase();
                if lower.contains("v-html=") && !has_html_sanitizer(line_str) {
                    push_scoped_finding(
                        &mut signals.findings,
                        &mut seen,
                        &added_lines,
                        all_lines_active,
                        ctx.file_path,
                        "vue-v-html-xss",
                        Some("v-html"),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        "Unsanitized `v-html` directive in Vue template (wrap with `DOMPurify.sanitize(...)`)",
                    );
                }
                if (lower.contains(":href=")
                    || lower.contains("v-bind:href=")
                    || lower.contains("href="))
                    && lower.contains("javascript:")
                {
                    push_scoped_finding(
                        &mut signals.findings,
                        &mut seen,
                        &added_lines,
                        all_lines_active,
                        ctx.file_path,
                        "vue-unsafe-href",
                        Some("href"),
                        line,
                        Severity::High,
                        FindingCategory::Security,
                        "Dangerous `javascript:` URL binding in Vue template `href`",
                    );
                }
            }
        }

        signals
    }
}
