use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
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
    Init,
    /// Manage the active per-worktree/branch run.
    Run {
        #[command(subcommand)]
        action: RunAction,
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

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nightwatch error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    let target_path = match cli.repo {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    let repo = GitRepo::open(&target_path)?;

    match cli.command {
        Commands::Init => {
            InvariantsConfig::write_default(repo.repo_root())?;
            println!(
                "Initialized {} (commit it before starting a run)",
                repo.repo_root().join(INVARIANTS_REL_PATH).display()
            );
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
        }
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
        }
    }

    Ok(())
}
