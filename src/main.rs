use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nightwatch::baseline::run_baseline_guards;
use nightwatch::commit_guard::{check_commit_message, check_commit_size, install_git_hooks};
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
use nightwatch::model::{DisputeEntry, Finding};
use nightwatch::run_store::RunStore;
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
    /// Run Git hook checks invoked by installed pre-commit/commit-msg hooks.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// Show the current run and ledger status.
    Status,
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

fn is_finding_suppressed(
    finding: &Finding,
    config: &InvariantsConfig,
    disputes: &[DisputeEntry],
) -> bool {
    let allowlisted = config.allowlist.iter().any(|entry| {
        entry.rule_id == finding.rule_id
            && entry.file == finding.file
            && entry.symbol == finding.symbol
    });
    allowlisted || disputes.iter().any(|d| d.matches_finding(finding))
}

fn run_pre_commit_hook(repo: &GitRepo) -> Result<ExitCode> {
    let ctx = load_active_hook_context(repo)?;
    let config = InvariantsConfig::load_from_rev(repo, &ctx.base_sha)?;
    let diff = repo.diff_since(&ctx.base_sha, true)?;

    let mut findings = run_baseline_guards(repo, &config, &diff);
    findings.extend(check_commit_size(&config, &diff));
    findings.retain(|f| !is_finding_suppressed(f, &config, &ctx.disputes));

    Ok(report_hook_findings("pre-commit", &findings))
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

fn report_hook_findings(hook_name: &str, findings: &[Finding]) -> ExitCode {
    let mut blocking = Vec::new();
    for finding in findings {
        if finding.severity.is_blocking() {
            blocking.push(finding);
        } else {
            eprintln!(
                "nightwatch [{hook_name}] warning [{}] {} ({}): {}",
                finding.severity,
                finding.rule_id,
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
            "  - [{}] {} {} ({}): {}",
            finding.severity,
            finding.id,
            finding.rule_id,
            format_finding_location(finding),
            finding.message
        );
    }
    eprintln!(
        "Fix the violation(s) or call `nightwatch_dispute_finding` if genuinely a false positive."
    );
    ExitCode::FAILURE
}
