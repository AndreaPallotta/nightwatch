use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::git::GitRepo;
use crate::model::{
    short_sha256_hex, AssumptionEntry, AuditVerdictEntry, DisputeEntry, NightwatchError,
    ProbeRunEntry, QuestionEntry, Result, RunMeta,
};

/// Materialized contents of a run's append-only JSONL ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunLedger {
    pub assumptions: Vec<AssumptionEntry>,
    pub questions: Vec<QuestionEntry>,
    pub disputes: Vec<DisputeEntry>,
    #[serde(default)]
    pub audit_verdicts: Vec<AuditVerdictEntry>,
    #[serde(default)]
    pub probe_results: Vec<ProbeRunEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LedgerRecord {
    Assumption(AssumptionEntry),
    Question(QuestionEntry),
    Dispute(DisputeEntry),
    AuditVerdict(AuditVerdictEntry),
    ProbeResult(ProbeRunEntry),
}

struct LockGuard(File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// `flock`-synchronized external run store keyed per repository, worktree, and branch.
#[derive(Debug, Clone)]
pub struct RunStore {
    repo_root: PathBuf,
    worktree_id: String,
    branch: String,
    run_id: String,
    run_dir: PathBuf,
    lock_path: PathBuf,
    meta_path: PathBuf,
    ledger_path: PathBuf,
}

impl RunStore {
    /// Opens (or initializes directory layout for) the run store corresponding to `repo`.
    ///
    /// Uses `$NIGHTWATCH_DATA_DIR` when set and non-empty, defaulting to `<common_git_dir>/nightwatch`.
    pub fn open(repo: &GitRepo) -> Result<Self> {
        let data_root = Self::resolve_data_root_for(repo)?;
        Self::open_at(repo, &data_root)
    }

    /// Opens the external run store rooted at an explicit `data_root` directory.
    pub fn open_at(repo: &GitRepo, data_root: &Path) -> Result<Self> {
        let repo_hash = short_sha256_hex(&[repo.common_git_dir().to_string_lossy().as_bytes()], 16);

        let branch = repo.branch_name();
        let run_hash = short_sha256_hex(
            &[
                repo.repo_root().to_string_lossy().as_bytes(),
                b"\0",
                repo.worktree_id().as_bytes(),
                b"\0",
                branch.as_bytes(),
            ],
            12,
        );
        let run_id = format!("{}-{run_hash}", sanitize_branch_label(branch));

        let run_dir = data_root
            .join("repos")
            .join(repo_hash)
            .join("runs")
            .join(&run_id);
        Self::open_dir_with_id(repo, &run_dir, run_id)
    }

    /// Opens a run store backed directly by an explicit `run_dir` directory.
    ///
    /// Useful when callers already hold a resolved run directory path (e.g. `resolve::apply_resolutions`).
    pub fn open_dir(repo: &GitRepo, run_dir: &Path) -> Result<Self> {
        let branch = repo.branch_name();
        let fallback_id = run_dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| sanitize_branch_label(branch));
        Self::open_dir_with_id(repo, run_dir, fallback_id)
    }

    fn open_dir_with_id(repo: &GitRepo, run_dir: &Path, run_id: String) -> Result<Self> {
        fs::create_dir_all(run_dir)?;

        let lock_path = run_dir.join(".lock");
        let meta_path = run_dir.join("meta.json");
        let ledger_path = run_dir.join("ledger.jsonl");

        Ok(Self {
            repo_root: repo.repo_root().to_path_buf(),
            worktree_id: repo.worktree_id().to_string(),
            branch: repo.branch_name().to_string(),
            run_id,
            run_dir: run_dir.to_path_buf(),
            lock_path,
            meta_path,
            ledger_path,
        })
    }

    /// Resolves the repository data directory root from `$NIGHTWATCH_DATA_DIR` or `<common_git_dir>/nightwatch`.
    pub fn resolve_data_root_for(repo: &GitRepo) -> Result<PathBuf> {
        if let Some(val) = std::env::var_os("NIGHTWATCH_DATA_DIR").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(val));
        }
        Ok(repo.common_git_dir().join("nightwatch"))
    }

    /// Resolves the external data directory root from `NIGHTWATCH_DATA_DIR` or `$HOME/.local/share/nightwatch`.
    pub fn resolve_data_root() -> Result<PathBuf> {
        if let Some(val) = std::env::var_os("NIGHTWATCH_DATA_DIR").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(val));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("nightwatch"));
        }
        Err(NightwatchError::Config(
            "Neither NIGHTWATCH_DATA_DIR nor HOME is set".into(),
        ))
    }

    /// Deterministic run identifier for this worktree and branch.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Directory under `$NIGHTWATCH_DATA_DIR` holding this worktree+branch run's state.
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Starts a new run or resumes the existing unclosed run, keeping `base_sha` pinned on resume.
    ///
    /// If the previous run on this worktree+branch was closed (`closed_at.is_some()`), archives the
    /// closed state before creating a fresh active run.
    pub fn start_or_resume(
        &self,
        base_override: Option<&str>,
        issue: Option<&str>,
    ) -> Result<RunMeta> {
        self.with_lock(|| self.start_or_resume_locked(base_override, issue))
    }

    /// Returns the stored [`RunMeta`] (active or closed), if any exists yet.
    pub fn active_meta(&self) -> Result<Option<RunMeta>> {
        self.with_lock(|| self.read_meta_locked())
    }

    /// Marks the active run as closed by setting `closed_at`.
    pub fn close_active(&self) -> Result<()> {
        self.with_lock(|| {
            let mut meta = self
                .read_meta_locked()?
                .ok_or_else(|| NightwatchError::RunStore("no active run found".into()))?;
            if meta.closed_at.is_some() {
                return Err(NightwatchError::RunStore("run is already closed".into()));
            }
            meta.closed_at = Some(Utc::now().to_rfc3339());
            self.write_meta_atomic_locked(&meta)
        })
    }

    /// Appends an [`AssumptionEntry`] to the run ledger under exclusive `flock`.
    pub fn append_assumption(&self, entry: &AssumptionEntry) -> Result<()> {
        self.append_record(&LedgerRecord::Assumption(entry.clone()))
    }

    /// Appends a [`QuestionEntry`] to the run ledger under exclusive `flock`.
    pub fn append_question(&self, entry: &QuestionEntry) -> Result<()> {
        self.append_record(&LedgerRecord::Question(entry.clone()))
    }

    /// Appends a [`DisputeEntry`] to the run ledger under exclusive `flock`.
    pub fn append_dispute(&self, entry: &DisputeEntry) -> Result<()> {
        self.append_record(&LedgerRecord::Dispute(entry.clone()))
    }

    /// Appends an [`AuditVerdictEntry`] ONLY if an active, unclosed run exists.
    ///
    /// Returns `Ok(false)` cleanly when the run is unstarted (`meta.json` absent) or already closed.
    pub fn append_audit_verdict_if_active(&self, entry: &AuditVerdictEntry) -> Result<bool> {
        self.append_record_if_active(&LedgerRecord::AuditVerdict(entry.clone()))
    }

    /// Appends a [`ProbeRunEntry`] ONLY if an active, unclosed run exists.
    ///
    /// Returns `Ok(false)` cleanly when the run is unstarted (`meta.json` absent) or already closed.
    pub fn append_probe_result_if_active(&self, entry: &ProbeRunEntry) -> Result<bool> {
        self.append_record_if_active(&LedgerRecord::ProbeResult(entry.clone()))
    }

    /// Persists `briefing.md` inside the run directory atomically under exclusive `flock`.
    ///
    /// Skips writing and returns `Ok(None)` if no run (`meta.json`) exists yet.
    pub fn save_briefing(&self, markdown: &str) -> Result<Option<PathBuf>> {
        self.with_lock(|| {
            if self.read_meta_locked()?.is_none() {
                return Ok(None);
            }
            let briefing_path = self.run_dir.join("briefing.md");
            let tmp_path = self.run_dir.join("briefing.md.tmp");
            write_atomic_bytes_locked(&tmp_path, &briefing_path, markdown.as_bytes())?;
            Ok(Some(briefing_path))
        })
    }

    /// Persists `fix-plan.md` inside the run directory atomically under exclusive `flock`.
    ///
    /// Skips writing and returns `Ok(None)` if no run (`meta.json`) exists yet.
    pub fn save_fix_plan(&self, markdown: &str) -> Result<Option<PathBuf>> {
        self.with_lock(|| {
            if self.read_meta_locked()?.is_none() {
                return Ok(None);
            }
            let fix_plan_path = self.run_dir.join("fix-plan.md");
            let tmp_path = self.run_dir.join("fix-plan.md.tmp");
            write_atomic_bytes_locked(&tmp_path, &fix_plan_path, markdown.as_bytes())?;
            Ok(Some(fix_plan_path))
        })
    }

    /// Persists `fix-plan.md` inside `run_dir` atomically under exclusive `flock`, even if
    /// `meta.json` has not been created yet (used when explicitly writing a resolution fix plan).
    pub(crate) fn save_fix_plan_unconditional(&self, markdown: &str) -> Result<PathBuf> {
        self.with_lock(|| {
            let fix_plan_path = self.run_dir.join("fix-plan.md");
            let tmp_path = self.run_dir.join("fix-plan.md.tmp");
            write_atomic_bytes_locked(&tmp_path, &fix_plan_path, markdown.as_bytes())?;
            Ok(fix_plan_path)
        })
    }

    /// Reads and materializes all entries from the run's JSONL ledger under `flock`.
    pub fn load_ledger(&self) -> Result<RunLedger> {
        self.with_lock(|| {
            if !self.ledger_path.exists() {
                return Ok(RunLedger::default());
            }
            let file = File::open(&self.ledger_path)?;
            let reader = BufReader::new(file);
            let mut ledger = RunLedger::default();

            for (idx, line_res) in reader.lines().enumerate() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let record: LedgerRecord = serde_json::from_str(trimmed).map_err(|err| {
                    NightwatchError::RunStore(format!(
                        "corrupt ledger record at line {}: {err}",
                        idx + 1
                    ))
                })?;
                match record {
                    LedgerRecord::Assumption(a) => ledger.assumptions.push(a),
                    LedgerRecord::Question(q) => ledger.questions.push(q),
                    LedgerRecord::Dispute(d) => ledger.disputes.push(d),
                    LedgerRecord::AuditVerdict(v) => ledger.audit_verdicts.push(v),
                    LedgerRecord::ProbeResult(p) => ledger.probe_results.push(p),
                }
            }
            Ok(ledger)
        })
    }

    fn append_record_if_active(&self, record: &LedgerRecord) -> Result<bool> {
        let mut line = serde_json::to_string(record)?;
        line.push('\n');

        self.with_lock(|| {
            match self.read_meta_locked()? {
                Some(meta) if meta.closed_at.is_none() => {}
                _ => return Ok(false),
            }

            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.ledger_path)?;
            file.write_all(line.as_bytes())?;
            file.flush()?;
            Ok(true)
        })
    }

    fn append_record(&self, record: &LedgerRecord) -> Result<()> {
        let mut line = serde_json::to_string(record)?;
        line.push('\n');

        self.with_lock(|| {
            match self.read_meta_locked()? {
                Some(meta) if meta.closed_at.is_some() => {
                    return Err(NightwatchError::RunStore(
                        "cannot append to a closed run; start a new run first".into(),
                    ));
                }
                Some(_) => {}
                None => {
                    let base_sha = self.resolve_base_sha(None)?;
                    self.create_fresh_run_with_sha_locked(base_sha, None)?;
                }
            }

            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.ledger_path)?;
            file.write_all(line.as_bytes())?;
            file.flush()?;
            file.sync_data()?;
            Ok(())
        })
    }

    fn start_or_resume_locked(
        &self,
        base_override: Option<&str>,
        issue: Option<&str>,
    ) -> Result<RunMeta> {
        if let Some(mut existing) = self.read_meta_locked()? {
            if existing.closed_at.is_none() {
                if let Some(rev) = base_override {
                    let requested_sha = self.resolve_base_sha(Some(rev))?;
                    if requested_sha != existing.base_sha {
                        return Err(NightwatchError::RunStore(format!(
                            "active run '{}' already pinned base_sha '{}' (conflicts with requested base '{}' -> '{}')",
                            existing.run_id, existing.base_sha, rev, requested_sha
                        )));
                    }
                }
                if let Some(requested_issue) = issue {
                    if let Some(bound_issue) = existing.issue.as_deref() {
                        if bound_issue != requested_issue {
                            return Err(NightwatchError::RunStore(format!(
                                "active run '{}' is already bound to issue '{}' (conflicts with requested issue '{}')",
                                existing.run_id, bound_issue, requested_issue
                            )));
                        }
                    }
                }
                if existing.issue.is_none() {
                    if let Some(requested_issue) = issue {
                        existing.issue = Some(requested_issue.to_string());
                        self.write_meta_atomic_locked(&existing)?;
                    }
                }
                return Ok(existing);
            }
            let resolved_base = self.resolve_base_sha(base_override)?;
            self.archive_closed_run_locked(&existing)?;
            return self.create_fresh_run_with_sha_locked(resolved_base, issue);
        }
        let resolved_base = self.resolve_base_sha(base_override)?;
        self.create_fresh_run_with_sha_locked(resolved_base, issue)
    }

    fn resolve_base_sha(&self, base_override: Option<&str>) -> Result<String> {
        let repo = GitRepo::open(&self.repo_root)?;
        match base_override {
            Some(rev) => repo.resolve_base_rev(rev),
            None => repo.head_or_empty_tree_sha(),
        }
    }

    fn create_fresh_run_with_sha_locked(
        &self,
        base_sha: String,
        issue: Option<&str>,
    ) -> Result<RunMeta> {
        let meta = RunMeta {
            run_id: self.run_id.clone(),
            repo_root: self.repo_root.to_string_lossy().into_owned(),
            worktree_id: self.worktree_id.clone(),
            branch: self.branch.clone(),
            base_sha,
            issue: issue.map(str::to_owned),
            started_at: Utc::now().to_rfc3339(),
            closed_at: None,
        };
        self.write_meta_atomic_locked(&meta)?;
        Ok(meta)
    }

    fn archive_closed_run_locked(&self, closed_meta: &RunMeta) -> Result<()> {
        let base_stamp = closed_meta
            .closed_at
            .as_deref()
            .unwrap_or(&closed_meta.started_at)
            .replace([':', '+'], "-");
        let archive_root = self.run_dir.join("archive");
        let mut archive_dir = archive_root.join(&base_stamp);
        let mut counter = 1usize;
        while archive_dir.exists() {
            archive_dir = archive_root.join(format!("{base_stamp}-{counter}"));
            counter += 1;
        }
        fs::create_dir_all(&archive_dir)?;

        if self.meta_path.exists() {
            fs::rename(&self.meta_path, archive_dir.join("meta.json"))?;
        }
        if self.ledger_path.exists() {
            fs::rename(&self.ledger_path, archive_dir.join("ledger.jsonl"))?;
        }
        let briefing_path = self.run_dir.join("briefing.md");
        if briefing_path.exists() {
            fs::rename(&briefing_path, archive_dir.join("briefing.md"))?;
        }
        let fix_plan_path = self.run_dir.join("fix-plan.md");
        if fix_plan_path.exists() {
            fs::rename(&fix_plan_path, archive_dir.join("fix-plan.md"))?;
        }
        Ok(())
    }

    fn read_meta_locked(&self) -> Result<Option<RunMeta>> {
        if !self.meta_path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.meta_path)?;
        let meta: RunMeta = serde_json::from_str(&raw)?;
        Ok(Some(meta))
    }

    fn write_meta_atomic_locked(&self, meta: &RunMeta) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(meta)?;
        bytes.push(b'\n');
        let tmp_path = self.run_dir.join("meta.json.tmp");
        write_atomic_bytes_locked(&tmp_path, &self.meta_path, &bytes)
    }

    fn with_lock<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>,
    {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)?;
        file.lock_exclusive()?;
        let _guard = LockGuard(file);
        f()
    }
}

fn write_atomic_bytes_locked(tmp_path: &Path, target_path: &Path, bytes: &[u8]) -> Result<()> {
    {
        let mut tmp = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(tmp_path)?;
        tmp.write_all(bytes)?;
        tmp.flush()?;
        tmp.sync_all()?;
    }
    fs::rename(tmp_path, target_path)?;
    Ok(())
}

fn sanitize_branch_label(branch: &str) -> String {
    let sanitized: String = branch
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "run".to_string()
    } else {
        trimmed.chars().take(40).collect()
    }
}
