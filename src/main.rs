use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nightwatch::analyzer::{is_finding_suppressed, run_scan, run_scan_since, ScanReport};
use nightwatch::briefing::{build_briefing, build_briefing_with_deep, render_markdown, Briefing};
use nightwatch::codemap::{build_handoff, generate_repo_map, shrink_path};
use nightwatch::commit_guard::{check_commit_message, install_git_hooks};
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
use nightwatch::mcp::serve_stdio_lazy;
use nightwatch::model::{DisputeEntry, Finding, NightwatchError};
use nightwatch::probes::{run_probes, run_probes_with_options, ProbeReport};
use nightwatch::resolve::{apply_resolutions_with_fix_out, ResolutionAction};
use nightwatch::run_store::RunStore;
use nightwatch::verifier::{run_layer2_audit, AuditReport, SliceVerdict};
use nightwatch::Result;

#[derive(Debug, Parser)]
#[command(
    name = "nightwatch",
    version,
    about = "Autonomous agent verification & assumption governance"
)]
struct Cli {
    /// Path inside the target Git repository (defaults to current working directory).
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize .nightwatch/invariants.toml in the repository.
    Init {
        /// Also install Git pre-commit and commit-msg hooks.
        #[arg(long)]
        hooks: bool,
    },
    /// Manage the active per-worktree/branch run.
    Run {
        #[command(subcommand)]
        action: RunAction,
    },
    /// Run deterministic verification checks against staged or working-tree changes.
    Scan {
        /// Optional Git revision/SHA to diff against (defaults to active run base_sha).
        #[arg(long)]
        since: Option<String>,
        /// Scan only staged changes in the Git index instead of working tree.
        #[arg(long)]
        staged: bool,
        /// Emit machine-readable JSON ScanReport output.
        #[arg(long)]
        json: bool,
    },
    /// Start the stdio JSON-RPC 2.0 MCP server for coding agents.
    Mcp,
    /// Run isolated Layer 2 adversarial verification over high-risk slices.
    Audit {
        /// Audit only staged changes in the Git index.
        #[arg(long)]
        staged: bool,
        /// Override Layer 2 provider (`cli`, `openai`, `anthropic`, `gemini`, `none`).
        #[arg(long)]
        provider: Option<String>,
        /// Override maximum high-risk slices audited in this run.
        #[arg(long)]
        max_slices: Option<usize>,
        /// Exit 1 when any High/Critical Flagged verdict is active.
        #[arg(long)]
        fail_on_findings: bool,
        /// Emit machine-readable JSON AuditReport output.
        #[arg(long)]
        json: bool,
    },
    /// Run baseline tests and optional AST mutation probes inside a disposable Git worktree.
    Probe {
        /// Hydrate only staged changes in the Git index into the probe worktree.
        #[arg(long)]
        staged: bool,
        /// Skip AST mutation probes even when enabled in .nightwatch/invariants.toml.
        #[arg(long)]
        no_mutation: bool,
        /// Exit 1 when any High/Critical finding (such as probe-test-failure) occurs.
        #[arg(long)]
        fail_on_findings: bool,
        /// Exit 1 on any probe finding including Medium surviving mutants.
        #[arg(long)]
        strict: bool,
        /// Run baseline test command N times to detect flaky tests.
        #[arg(long, default_value_t = 1)]
        flaky: usize,
        /// Emit machine-readable JSON ProbeReport output.
        #[arg(long)]
        json: bool,
    },
    /// Run Git hook checks invoked by installed pre-commit/commit-msg hooks.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// Show the current run and ledger status.
    Status,
    /// Generate a ranked Post-Run Briefing in Markdown (with optional Obsidian export).
    Briefing {
        /// Optional path to write the rendered Markdown briefing (creates parent directories).
        #[arg(long)]
        export: Option<PathBuf>,
        /// Prepend Obsidian YAML frontmatter and [[Home]] / [[<repo>]] wikilinks.
        #[arg(long)]
        obsidian: bool,
        /// Run Layer 2 audit (and probes if configured) before rendering briefing.
        #[arg(long)]
        deep: bool,
    },
    /// Resolve Post-Run Briefing items (lock advisory ADRs, allowlist false positives, or queue fix-plan.md).
    Resolve {
        /// Item ID(s) to Approve & Lock as advisory decisions in .nightwatch/invariants.toml.
        #[arg(long = "approve", value_name = "ID")]
        approve: Vec<String>,
        /// Rationale note(s) paired with --approve (one per --approve, or one shared note).
        #[arg(long = "note", value_name = "TEXT")]
        note: Vec<String>,
        /// Item ID(s) to Reject & Queue into fix-plan.md.
        #[arg(long = "reject", value_name = "ID")]
        reject: Vec<String>,
        /// Fix instruction(s) paired with --reject (one per --reject, or one shared instruction).
        #[arg(long = "instruction", value_name = "TEXT")]
        instruction: Vec<String>,
        /// Item ID(s) to Dismiss & Allowlist as a scoped (rule_id, file, symbol) suppression.
        #[arg(long = "dismiss", value_name = "ID")]
        dismiss: Vec<String>,
        /// Reason(s) paired with --dismiss (one per --dismiss, or one shared reason).
        #[arg(long = "reason", value_name = "TEXT")]
        reason: Vec<String>,
        /// Optional output path for generated fix-plan.md (defaults to <run_dir>/fix-plan.md).
        #[arg(long = "fix-out", value_name = "PATH")]
        fix_out: Option<PathBuf>,
        /// Close the active run after applying resolutions.
        #[arg(long)]
        close: bool,
    },
    /// Generate a compact Tree-sitter AST repository map of signatures and exports.
    Map {
        /// Optional subdirectory inside the repo to map.
        path: Option<PathBuf>,
        /// Maximum source files to include in the generated map.
        #[arg(long, default_value_t = 200)]
        max_files: usize,
        /// Optional file path to write the map to (defaults to stdout).
        #[arg(long)]
        write: Option<PathBuf>,
    },
    /// Compress source files using Tree-sitter by eliding function/method bodies.
    Shrink {
        /// File or directory path to shrink.
        path: PathBuf,
    },
    /// Generate a compact Markdown session handoff document for agent continuation.
    Handoff {
        /// Explicit next task or goal description.
        #[arg(long)]
        next: Option<String>,
        /// Optional output path (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum RunAction {
    /// Start or resume the run for the current worktree and branch.
    Start {
        /// Override pinned base commit SHA or git ref (resolved to commit SHA) instead of using current HEAD.
        #[arg(long)]
        base: Option<String>,
        /// Optional issue/task reference bound to this run (e.g. "#42").
        #[arg(long)]
        issue: Option<String>,
    },
    /// Close the active run for the current worktree and branch.
    Close,
}

#[derive(Debug, Subcommand)]
enum HookAction {
    /// Run pre-commit verification checks against staged changes.
    PreCommit,
    /// Validate a commit message file against tracker and branch-scope rules.
    CommitMsg {
        /// Path to the commit message file passed by Git (e.g. .git/COMMIT_EDITMSG).
        msg_file: PathBuf,
    },
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("nightwatch error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli() -> Result<ExitCode> {
    let cli = Cli::parse();
    let target_path = match cli.repo {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    if matches!(cli.command, Commands::Mcp) {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        serve_stdio_lazy(target_path, stdin.lock(), stdout.lock())?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Commands::Shrink { path } = cli.command {
        let resolved = if path.is_absolute() {
            path
        } else {
            target_path.join(path)
        };
        let report = shrink_path(&resolved)?;
        print!("{}", report.output);
        return Ok(ExitCode::SUCCESS);
    }
    let repo = GitRepo::open(&target_path)?;

    match cli.command {
        Commands::Init { hooks } => {
            InvariantsConfig::write_default(repo.repo_root())?;
            println!(
                "Initialized {} (commit it before starting a run)",
                repo.repo_root().join(INVARIANTS_REL_PATH).display()
            );
            if hooks {
                install_git_hooks(&repo)?;
                println!("Installed Git hooks (pre-commit, commit-msg)");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run { action } => {
            let store = RunStore::open(&repo)?;
            match action {
                RunAction::Start { base, issue } => {
                    let meta = store.start_or_resume(base.as_deref(), issue.as_deref())?;
                    println!(
                        "Run {} (branch: {}, base_sha: {}, issue: {})",
                        meta.run_id,
                        meta.branch,
                        meta.base_sha,
                        meta.issue.as_deref().unwrap_or("none")
                    );
                    println!("Store dir: {}", store.run_dir().display());
                }
                RunAction::Close => {
                    store.close_active()?;
                    println!("Closed active run in {}", store.run_dir().display());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scan {
            since,
            staged,
            json,
        } => {
            let store = RunStore::open(&repo)?;
            let report = run_scan_since(&repo, &store, since.as_deref(), staged)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_scan_report(&report, staged);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Mcp => unreachable!("handled prior to GitRepo::open"),
        Commands::Audit {
            staged,
            provider,
            max_slices,
            fail_on_findings,
            json,
        } => {
            let store = RunStore::open(&repo)?;
            let report = run_layer2_audit(&repo, &store, staged, provider.as_deref(), max_slices)?;
            if !report.provider_configured {
                eprintln!(
                    "No Layer 2 provider configured (`provider = \"none\"`). Configure [layer2] in ~/.config/nightwatch/config.toml (e.g. `provider = \"cli\"` or `\"openai\"`/`\"anthropic\"`/`\"gemini\"`) or pass `--provider`."
                );
                return Ok(ExitCode::from(2));
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_audit_report(&report, staged);
            }
            if fail_on_findings && report.blocked {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Probe {
            staged,
            no_mutation,
            fail_on_findings,
            strict,
            flaky,
            json,
        } => {
            let store = RunStore::open(&repo)?;
            let Some(report) = run_probes_with_options(&repo, &store, staged, no_mutation, flaky)?
            else {
                eprintln!(
                    "No probe `test_command` configured in `.nightwatch/invariants.toml` under `[probes]` at base_sha."
                );
                return Ok(ExitCode::from(2));
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_probe_report(&report, staged);
            }
            let has_blocking = report.findings.iter().any(|f| f.severity.is_blocking());
            if (fail_on_findings && has_blocking) || (strict && !report.findings.is_empty()) {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Hook { action } => match action {
            HookAction::PreCommit => run_pre_commit_hook(&repo),
            HookAction::CommitMsg { msg_file } => run_commit_msg_hook(&repo, msg_file),
        },
        Commands::Status => {
            let store = RunStore::open(&repo)?;
            match store.active_meta()? {
                None => {
                    println!(
                        "No run recorded for worktree={} branch={}",
                        repo.worktree_id(),
                        repo.branch_name()
                    );
                }
                Some(meta) => {
                    let ledger = store.load_ledger()?;
                    let state = if meta.closed_at.is_some() {
                        "closed"
                    } else {
                        "active"
                    };
                    println!("Run: {} ({state})", meta.run_id);
                    println!("Branch: {}", meta.branch);
                    println!("Base SHA: {}", meta.base_sha);
                    println!("Issue: {}", meta.issue.as_deref().unwrap_or("none"));
                    println!(
                        "Ledger: {} assumptions, {} questions, {} disputes",
                        ledger.assumptions.len(),
                        ledger.questions.len(),
                        ledger.disputes.len()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Briefing {
            export,
            obsidian,
            deep,
        } => {
            let store = RunStore::open(&repo)?;
            let mut deep_audit = None;
            let mut deep_probe = None;
            if deep {
                let audit = run_layer2_audit(&repo, &store, false, None, None)?;
                if !audit.provider_configured {
                    eprintln!("[info] Layer 2 audit skipped: no provider configured.");
                } else {
                    deep_audit = Some(audit);
                }
                match run_probes(&repo, &store, false, false)? {
                    Some(probe) => {
                        deep_probe = Some(probe);
                    }
                    None => {
                        eprintln!(
                            "[info] Runtime probes skipped: [probes].test_command not configured."
                        );
                    }
                }
            }
            let briefing =
                build_briefing_with_deep(&repo, &store, deep_audit.as_ref(), deep_probe.as_ref())?;
            let markdown = render_markdown(&briefing, obsidian);
            let is_active_unclosed = store.active_meta()?.is_some_and(|m| m.closed_at.is_none());
            if !deep || is_active_unclosed {
                let _ = store.save_briefing(&markdown)?;
            }
            if let Some(export_path) = export {
                if let Some(parent) = export_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&export_path, &markdown)?;
            }
            print!("{markdown}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Resolve {
            approve,
            note,
            reject,
            instruction,
            dismiss,
            reason,
            fix_out,
            close,
        } => {
            let store = RunStore::open(&repo)?;
            let items =
                build_resolution_items(&approve, &note, &reject, &instruction, &dismiss, &reason)?;

            if items.is_empty() && !close {
                let briefing = build_briefing(&repo, &store)?;
                print_pending_resolution_items(&briefing);
                return Ok(ExitCode::SUCCESS);
            }

            if !items.is_empty() {
                let summary = apply_resolutions_with_fix_out(
                    repo.repo_root(),
                    store.run_dir(),
                    &items,
                    fix_out.as_deref(),
                )?;
                if !summary.approved_decisions.is_empty() {
                    println!(
                        "Locked {} advisory decision(s) into {}",
                        summary.approved_decisions.len(),
                        summary
                            .invariants_path
                            .as_deref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| INVARIANTS_REL_PATH.to_string())
                    );
                }
                if !summary.allowlisted_entries.is_empty() {
                    println!(
                        "Recorded {} allowlist suppression(s) in {}",
                        summary.allowlisted_entries.len(),
                        summary
                            .invariants_path
                            .as_deref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| INVARIANTS_REL_PATH.to_string())
                    );
                }
                if let Some(invariants_path) = &summary.invariants_path {
                    println!(
                        "Review `git diff {INVARIANTS_REL_PATH}` and commit {} so future runs load updated invariants from base_sha.",
                        invariants_path.display()
                    );
                }
                if let Some(fix_plan_path) = &summary.fix_plan_path {
                    println!(
                        "Queued {} fix item(s) in {}",
                        summary.rejected_items.len(),
                        fix_plan_path.display()
                    );
                }
            }

            if close {
                store.close_active()?;
                println!("Closed active run in {}", store.run_dir().display());
            }

            Ok(ExitCode::SUCCESS)
        }
        Commands::Map {
            path,
            max_files,
            write,
        } => {
            let map = generate_repo_map(&repo, path.as_deref(), max_files)?;
            if let Some(out_path) = write {
                if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, &map)?;
                println!("Wrote AST repository map to {}", out_path.display());
            } else {
                print!("{map}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Shrink { .. } => unreachable!("handled prior to opening repository"),
        Commands::Handoff { next, out } => {
            let store = RunStore::open(&repo)?;
            let markdown = build_handoff(&repo, &store, next.as_deref())?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, &markdown)?;
                println!("Wrote handoff summary to {}", out_path.display());
            } else {
                print!("{markdown}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

struct HookRunContext {
    base_sha: String,
    run_issue: Option<String>,
    disputes: Vec<DisputeEntry>,
}

fn load_active_hook_context(repo: &GitRepo) -> Result<HookRunContext> {
    let store = RunStore::open(repo)?;
    if let Some(meta) = store.active_meta()? {
        if meta.closed_at.is_none() {
            let ledger = store.load_ledger()?;
            return Ok(HookRunContext {
                base_sha: meta.base_sha,
                run_issue: meta.issue,
                disputes: ledger.disputes,
            });
        }
    }
    Ok(HookRunContext {
        base_sha: repo.head_or_empty_tree_sha()?,
        run_issue: None,
        disputes: Vec::new(),
    })
}

fn run_pre_commit_hook(repo: &GitRepo) -> Result<ExitCode> {
    let store = RunStore::open(repo)?;
    let report = run_scan(repo, &store, true)?;
    let code = report_hook_findings("pre-commit", &report.findings);
    if report.blocked {
        return Ok(ExitCode::FAILURE);
    }

    let config = InvariantsConfig::load_from_rev(repo, &report.base_sha)?;
    if config.layer2.enabled && config.layer2.run_on_pre_commit {
        let audit = run_layer2_audit(repo, &store, true, None, None)?;
        if !audit.provider_configured {
            eprintln!("nightwatch [pre-commit-layer2] warning: enabled in invariants.toml but no Layer 2 provider configured");
        } else {
            for v in &audit.verdicts {
                if let SliceVerdict::Inconclusive { reason } = &v.verdict {
                    eprintln!(
                        "nightwatch [pre-commit-layer2] warning [inconclusive] ({}): {}",
                        v.file, reason
                    );
                }
            }
            let l2_code = report_hook_findings("pre-commit-layer2", &audit.findings);
            if audit.blocked {
                return Ok(ExitCode::FAILURE);
            }
            if l2_code != ExitCode::SUCCESS {
                return Ok(l2_code);
            }
        }
    }

    Ok(code)
}

fn print_audit_report(report: &AuditReport, staged: bool) {
    let scope = if staged { "staged" } else { "working-tree" };
    println!(
        "Nightwatch Layer 2 audit (provider: {}, scope: {}, slices: {}, cached: {})",
        report.provider, scope, report.slices_evaluated, report.cache_hits
    );
    for v in &report.verdicts {
        let sym = v
            .symbol
            .as_deref()
            .map(|s| format!(" `{s}`"))
            .unwrap_or_default();
        match &v.verdict {
            SliceVerdict::ConfirmedSafe { rationale } => {
                println!("  - [safe] `{}` ({}{}): {rationale}", v.id, v.file, sym);
            }
            SliceVerdict::Flagged {
                severity,
                summary,
                evidence,
                ..
            } => {
                println!(
                    "  - [{}] `{}` ({}{}): {summary} — {evidence}",
                    severity, v.id, v.file, sym
                );
            }
            SliceVerdict::Inconclusive { reason } => {
                println!(
                    "  - [inconclusive] `{}` ({}{}): {reason}",
                    v.id, v.file, sym
                );
            }
        }
    }
    let status = if report.blocked { "BLOCKED" } else { "PASS" };
    println!(
        "Result: {status} ({} active blocking Layer 2 finding(s))",
        report
            .findings
            .iter()
            .filter(|f| f.severity.is_blocking())
            .count()
    );
}

fn print_probe_report(report: &ProbeReport, staged: bool) {
    let scope = if staged { "staged" } else { "working tree" };
    let status = if report.passed { "PASS" } else { "FAIL" };
    let cache = if report.cached { " (cached)" } else { "" };
    println!(
        "Nightwatch probe ({scope}){cache}: {status} in {} ms (mutants: {}/{} killed)",
        report.duration_ms, report.mutants_killed, report.mutants_tested
    );
    for f in &report.findings {
        let loc = f
            .line
            .map(|l| format!("{}:{}", f.file, l))
            .unwrap_or_else(|| f.file.clone());
        println!("[{}] {} ({}): {}", f.severity, f.rule_id, loc, f.message);
    }
}

fn run_commit_msg_hook(repo: &GitRepo, msg_file: PathBuf) -> Result<ExitCode> {
    let resolved_path = if msg_file.exists() {
        msg_file
    } else if msg_file.is_relative() {
        let joined = repo.repo_root().join(&msg_file);
        if joined.exists() {
            joined
        } else {
            msg_file
        }
    } else {
        msg_file
    };
    let bytes = fs::read(&resolved_path)?;
    let msg = String::from_utf8_lossy(&bytes);

    let ctx = load_active_hook_context(repo)?;
    let config = InvariantsConfig::load_from_rev(repo, &ctx.base_sha)?;

    let mut findings =
        check_commit_message(repo.repo_root(), &config, ctx.run_issue.as_deref(), &msg);
    findings.retain(|f| !is_finding_suppressed(f, &config, &ctx.disputes));

    Ok(report_hook_findings("commit-msg", &findings))
}

fn format_finding_location(finding: &Finding) -> String {
    match finding.line {
        Some(line) => format!("{}:{line}", finding.file),
        None => finding.file.clone(),
    }
}

fn format_finding_symbol(finding: &Finding) -> String {
    finding
        .symbol
        .as_deref()
        .map(|s| format!(" [{s}]"))
        .unwrap_or_default()
}

fn print_scan_report(report: &ScanReport, staged: bool) {
    let scope = if staged { "staged" } else { "working-tree" };
    println!(
        "Nightwatch scan (base_sha: {}, scope: {}, files: {})",
        report.base_sha,
        scope,
        report.diff_files.len()
    );
    if !report.disputed_suppressions.is_empty() {
        println!(
            "Suppressed by active disputes: {}",
            report.disputed_suppressions.len()
        );
    }
    if report.findings.is_empty() {
        println!("No active findings.");
    } else {
        for finding in &report.findings {
            println!(
                "  - [{}] {} {}{} ({}): {}",
                finding.severity,
                finding.id,
                finding.rule_id,
                format_finding_symbol(finding),
                format_finding_location(finding),
                finding.message
            );
        }
    }
    let blocking_count = report
        .findings
        .iter()
        .filter(|f| f.severity.is_blocking())
        .count();
    let status = if report.blocked { "BLOCKED" } else { "PASS" };
    println!(
        "Result: {status} ({} finding(s), {blocking_count} blocking)",
        report.findings.len()
    );
}

fn report_hook_findings(hook_name: &str, findings: &[Finding]) -> ExitCode {
    let mut blocking = Vec::new();
    for finding in findings {
        if finding.severity.is_blocking() {
            blocking.push(finding);
        } else {
            eprintln!(
                "nightwatch [{hook_name}] warning [{}] {}{} ({}): {}",
                finding.severity,
                finding.rule_id,
                format_finding_symbol(finding),
                format_finding_location(finding),
                finding.message
            );
        }
    }

    if blocking.is_empty() {
        return ExitCode::SUCCESS;
    }

    eprintln!(
        "nightwatch [{hook_name}] blocked commit ({} blocking finding(s)):",
        blocking.len()
    );
    for finding in &blocking {
        eprintln!(
            "  - [{}] {} {}{} ({}): {}",
            finding.severity,
            finding.id,
            finding.rule_id,
            format_finding_symbol(finding),
            format_finding_location(finding),
            finding.message
        );
    }
    eprintln!(
        "Fix the violation(s) or call `nightwatch_dispute_finding` if genuinely a false positive."
    );
    ExitCode::FAILURE
}

fn pair_action_values<'a>(
    ids: &'a [String],
    values: &'a [String],
    id_flag: &str,
    value_flag: &str,
    required: bool,
) -> Result<Vec<(&'a str, &'a str)>> {
    if ids.is_empty() {
        if !values.is_empty() {
            return Err(NightwatchError::Config(format!(
                "{value_flag} requires at least one {id_flag} <ID>"
            )));
        }
        return Ok(Vec::new());
    }

    if values.is_empty() {
        if required {
            return Err(NightwatchError::Config(format!(
                "{id_flag} requires {value_flag} <TEXT>"
            )));
        }
        return Ok(ids.iter().map(|id| (id.as_str(), "")).collect());
    }

    if values.len() == 1 {
        let shared = values[0].as_str();
        return Ok(ids.iter().map(|id| (id.as_str(), shared)).collect());
    }

    if values.len() != ids.len() {
        return Err(NightwatchError::Config(format!(
            "expected 1 or {} {value_flag} value(s) to match {id_flag}, got {}",
            ids.len(),
            values.len()
        )));
    }

    Ok(ids
        .iter()
        .zip(values.iter())
        .map(|(id, val)| (id.as_str(), val.as_str()))
        .collect())
}

fn build_resolution_items(
    approve: &[String],
    note: &[String],
    reject: &[String],
    instruction: &[String],
    dismiss: &[String],
    reason: &[String],
) -> Result<Vec<(String, ResolutionAction)>> {
    let mut items = Vec::with_capacity(approve.len() + reject.len() + dismiss.len());

    for (id, n) in pair_action_values(approve, note, "--approve", "--note", false)? {
        items.push((
            id.to_string(),
            ResolutionAction::ApproveLock {
                note: n.to_string(),
            },
        ));
    }

    for (id, instr) in pair_action_values(reject, instruction, "--reject", "--instruction", true)? {
        items.push((
            id.to_string(),
            ResolutionAction::RejectFix {
                instruction: instr.to_string(),
            },
        ));
    }

    for (id, r) in pair_action_values(dismiss, reason, "--dismiss", "--reason", true)? {
        items.push((
            id.to_string(),
            ResolutionAction::DismissAllowlist {
                reason: r.to_string(),
            },
        ));
    }

    Ok(items)
}

fn print_pending_resolution_items(briefing: &Briefing) {
    println!("Pending briefing items for run `{}`:", briefing.run_id);
    let mut any = false;

    if !briefing.disputed.is_empty() {
        any = true;
        println!("\nDisputed Findings:");
        for d in &briefing.disputed {
            let sym = d
                .symbol
                .as_deref()
                .map(|s| format!(" [{s}]"))
                .unwrap_or_default();
            println!(
                "  - {} {}{} ({}): {}",
                d.finding_id, d.rule_id, sym, d.file, d.reason
            );
        }
    }

    if !briefing.hard_violations.is_empty() {
        any = true;
        println!("\nHard Violations:");
        for rf in &briefing.hard_violations {
            let f = &rf.finding;
            println!(
                "  - {} [{}] {}{} ({}): {}",
                f.id,
                f.severity,
                f.rule_id,
                format_finding_symbol(f),
                format_finding_location(f),
                f.message
            );
        }
    }

    if !briefing.open_questions.is_empty() {
        any = true;
        println!("\nOpen Questions:");
        for q in &briefing.open_questions {
            println!(
                "  - {} {} (default: {})",
                q.id, q.question, q.default_chosen
            );
        }
    }

    if !briefing.assumptions.is_empty() {
        any = true;
        println!("\nAssumptions:");
        for a in &briefing.assumptions {
            println!("  - {} [{}] {}", a.id, a.source.tag(), a.summary);
        }
    }

    if !briefing.structural_slop.is_empty() {
        any = true;
        println!("\nStructural Slop:");
        for rf in &briefing.structural_slop {
            let f = &rf.finding;
            println!(
                "  - {} {}{} ({}): {}",
                f.id,
                f.rule_id,
                format_finding_symbol(f),
                format_finding_location(f),
                f.message
            );
        }
    }

    if !any {
        println!("  (none)");
    }

    println!("\nResolve items with:");
    println!("  nightwatch resolve --approve <ID> --note \"Rationale\"");
    println!("  nightwatch resolve --dismiss <ID> --reason \"Why false positive\"");
    println!("  nightwatch resolve --reject <ID> --instruction \"Exact fix to apply\" [--fix-out path] [--close]");
}
