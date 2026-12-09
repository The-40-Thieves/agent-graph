//! Git anchoring (`THE-1836`): session-to-commit linking, optional union-merged
//! `refs/notes/agent-graph` notes, per-commit & per-session changed files/diffs,
//! agent-vs-human line attribution (adapted from MIT Entire CLI / Beacon patterns),
//! and commit-backed trust tier upgrades.

use crate::paths::{normalize_path, path_key};
use crate::redact::redact;
use crate::model::take_chars;
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use duckdb::{AccessMode, Config, Connection, params_from_iter};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const GIT_TIMEOUT_SECS: u64 = 15;
const MAX_GIT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DIFF_PREVIEW_CHARS: usize = 4_096;
const COMMIT_BEFORE_SECS: i64 = 60;
const COMMIT_AFTER_SECS: i64 = 3_600;
const GIT_NOTES_REF: &str = "refs/notes/agent-graph";

static REVERT_TRAILER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)this reverts commit\s+([0-9a-f]{7,40})").expect("valid revert trailer regex")
});
static REVERT_SUBJECT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)^revert\s+"(.+)"$"#).expect("valid revert subject regex"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorConfig {
    pub repos: Vec<PathBuf>,
    pub limit_commits: usize,
    pub write_notes: bool,
}

impl Default for AnchorConfig {
    fn default() -> Self {
        Self {
            repos: Vec::new(),
            limit_commits: 200,
            write_notes: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitLinkRow {
    pub link_id: String,
    pub session_id: String,
    pub agent: String,
    pub repo_path: String,
    pub commit_sha: String,
    pub commit_ts: Option<String>,
    pub subject: String,
    pub status: String, // "landed" | "reverted"
    pub confidence: f64,
    pub overlap_files: i64,
    pub agent_lines: i64,
    pub human_lines: i64,
    pub total_added_lines: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_ratio: Option<f64>,
    pub note_written: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitFileLinkRow {
    pub link_id: String,
    pub session_id: String,
    pub commit_sha: String,
    pub path: String,
    pub path_key: String,
    pub status: String,
    pub added_lines: i64,
    pub deleted_lines: i64,
    pub agent_lines: i64,
    pub human_lines: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitTouchBadge {
    pub link_id: String,
    pub commit_sha: String,
    pub status: String,
    pub subject: String,
    pub agent_lines: i64,
    pub human_lines: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_ratio: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorReport {
    pub repos_scanned: usize,
    pub commits_inspected: usize,
    pub links_created: usize,
    pub file_links_created: usize,
    pub reverted_commits: usize,
    pub notes_written: usize,
    pub links: Vec<CommitLinkRow>,
}

#[derive(Debug, Clone, Default)]
pub struct CommitsViewQuery {
    pub session_id: Option<String>,
    pub repo: Option<PathBuf>,
    pub file: Option<String>,
    pub include_diffs: bool,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitGroupView {
    pub link: CommitLinkRow,
    pub files: Vec<CommitFileLinkRow>,
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let rem = max_bytes - out.len();
                        out.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
                Err(_) => break,
            }
        }
        out
    })
}

fn run_git(repo: &Path, args: &[&str]) -> anyhow::Result<Option<String>> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return Ok(None),
    };
    let stdout_h = child
        .stdout
        .take()
        .map(|s| spawn_pipe_reader(s, MAX_GIT_OUTPUT_BYTES));
    let stderr_h = child
        .stderr
        .take()
        .map(|s| spawn_pipe_reader(s, 32_768));

    let start = Instant::now();
    let mut done = None;
    while start.elapsed() < Duration::from_secs(GIT_TIMEOUT_SECS) {
        if let Ok(Some(st)) = child.try_wait() {
            done = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let Some(status) = done else {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(h) = stdout_h {
            let _ = h.join();
        }
        if let Some(h) = stderr_h {
            let _ = h.join();
        }
        return Ok(None);
    };
    let stdout = stdout_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let _stderr = stderr_h.and_then(|h| h.join().ok()).unwrap_or_default();
    if !status.success() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&stdout).into_owned()))
}

fn strip_win_verbatim(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

fn canon_norm(path: &Path) -> (String, String) {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let cleaned = strip_win_verbatim(&resolved.to_string_lossy());
    let norm = normalize_path(Some(&cleaned)).unwrap_or_else(|| cleaned.replace('\\', "/"));
    let pk = path_key(&norm);
    (norm, pk)
}

fn sha256_short(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    format!("{:x}", h.finalize()).chars().take(20).collect()
}

/// Ensure additive git anchoring tables exist in DuckDB (`commit_links`, `commit_file_links`).
pub fn ensure_git_anchor_tables(con: &Connection) -> anyhow::Result<()> {
    con.execute_batch(
        "CREATE TABLE IF NOT EXISTS commit_links (
            link_id VARCHAR,
            session_id VARCHAR,
            agent VARCHAR,
            repo_path VARCHAR,
            commit_sha VARCHAR,
            commit_ts TIMESTAMP,
            subject VARCHAR,
            status VARCHAR,
            confidence DOUBLE,
            overlap_files BIGINT,
            agent_lines BIGINT,
            human_lines BIGINT,
            total_added_lines BIGINT,
            attribution_ratio DOUBLE,
            note_written BOOLEAN
        );
        CREATE TABLE IF NOT EXISTS commit_file_links (
            link_id VARCHAR,
            session_id VARCHAR,
            commit_sha VARCHAR,
            path VARCHAR,
            path_key VARCHAR,
            status VARCHAR,
            added_lines BIGINT,
            deleted_lines BIGINT,
            agent_lines BIGINT,
            human_lines BIGINT,
            diff_preview VARCHAR
        );
        CREATE INDEX IF NOT EXISTS idx_commit_links_session ON commit_links(session_id);
        CREATE INDEX IF NOT EXISTS idx_commit_links_sha ON commit_links(commit_sha);
        CREATE INDEX IF NOT EXISTS idx_commit_file_path ON commit_file_links(path_key);
        CREATE INDEX IF NOT EXISTS idx_commit_file_sess_path ON commit_file_links(session_id, path_key);",
    )?;
    Ok(())
}

fn table_exists(con: &Connection, name: &str) -> bool {
    con.query_row(
        "SELECT count(*) FROM information_schema.tables WHERE table_name = ?",
        [name],
        |r| r.get::<_, i64>(0),
    )
    .is_ok_and(|c| c > 0)
}

#[derive(Debug, Clone)]
struct ParsedGitCommit {
    sha: String,
    ts_utc: NaiveDateTime,
    ts_iso: String,
    subject: String,
    body: String,
    files: Vec<ParsedCommitFile>,
}

#[derive(Debug, Clone)]
struct ParsedCommitFile {
    rel_path: String,
    added: i64,
    deleted: i64,
}

fn parse_git_commits(repo: &Path, limit: usize) -> anyhow::Result<Vec<ParsedGitCommit>> {
    let limit_str = limit.max(1).to_string();
    let Some(raw) = run_git(
        repo,
        &[
            "log",
            "--no-merges",
            "--numstat",
            "-n",
            &limit_str,
            "--format=__AG_COMMIT__%n%H%x1f%cI%x1f%s%x1f%b%x1e",
        ],
    )?
    else {
        return Ok(Vec::new());
    };

    let mut commits = Vec::new();
    for chunk in raw.split("__AG_COMMIT__") {
        let trimmed = chunk.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((hdr, files_part)) = trimmed.split_once('\x1e') else {
            continue;
        };
        let fields: Vec<&str> = hdr.split('\x1f').collect();
        if fields.len() < 3 {
            continue;
        }
        let sha = fields[0].trim().to_string();
        let ts_raw = fields[1].trim();
        let Ok(dt_fixed) = DateTime::parse_from_rfc3339(ts_raw) else {
            continue;
        };
        let dt_utc = dt_fixed.naive_utc();
        let subject = redact(fields[2].trim()).0;
        let body = fields.get(3).map_or_else(String::new, |b| b.trim().to_string());

        let mut files = Vec::new();
        for line in files_part.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let parts: Vec<&str> = l.splitn(3, '\t').collect();
            if parts.len() != 3 {
                continue;
            }
            let added = parts[0].trim().parse::<i64>().unwrap_or(0);
            let deleted = parts[1].trim().parse::<i64>().unwrap_or(0);
            let rel_raw = parts[2].trim().replace('\\', "/");
            // Handle rename syntax `{old => new}` or `old => new` cleanly
            let rel_path = if let Some((_, right)) = rel_raw.rsplit_once(" => ") {
                right.trim_matches(['{', '}']).to_string()
            } else {
                rel_raw
            };
            if !rel_path.is_empty() {
                files.push(ParsedCommitFile {
                    rel_path,
                    added,
                    deleted,
                });
            }
        }

        commits.push(ParsedGitCommit {
            sha,
            ts_utc: dt_utc,
            ts_iso: dt_utc.format("%Y-%m-%d %H:%M:%S").to_string(),
            subject,
            body,
            files,
        });
    }
    Ok(commits)
}

fn detect_reverted_shas(commits: &[ParsedGitCommit]) -> HashSet<String> {
    let mut reverted = HashSet::new();
    for c in commits {
        for cap in REVERT_TRAILER_RE.captures_iter(&c.body) {
            if let Some(m) = cap.get(1) {
                let prefix = m.as_str().to_ascii_lowercase();
                for target in commits {
                    if target.sha != c.sha && target.sha.starts_with(&prefix) {
                        reverted.insert(target.sha.clone());
                    }
                }
            }
        }
        if let Some(cap) = REVERT_SUBJECT_RE.captures(&c.subject)
            && let Some(orig_subj) = cap.get(1)
        {
            let target_subj = orig_subj.as_str().trim();
            for target in commits {
                if target.sha != c.sha && target.subject == target_subj && target.ts_utc <= c.ts_utc {
                    reverted.insert(target.sha.clone());
                }
            }
        }
    }
    reverted
}

#[derive(Debug)]
struct CandidateSession {
    session_id: String,
    agent: String,
    project_key: String,
    git_branch: Option<String>,
    started_at: NaiveDateTime,
    ended_at: NaiveDateTime,
    modified_keys: HashSet<String>,
    modified_rels: HashSet<String>,
}

fn parse_naive_ts_str(s: &str) -> Option<NaiveDateTime> {
    let t = s.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return Some(dt.naive_utc());
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(t, fmt) {
            return Some(dt);
        }
    }
    None
}

fn load_candidate_sessions(con: &Connection) -> anyhow::Result<Vec<CandidateSession>> {
    let mut out = Vec::new();
    let mut sess_stmt = con.prepare(
        "SELECT session_id, agent, coalesce(project_key, ''), git_branch, \
                started_at::VARCHAR, ended_at::VARCHAR \
         FROM sessions",
    )?;
    let mut touches_by_sess: HashMap<String, (HashSet<String>, HashSet<String>)> = HashMap::new();
    {
        let mut tstmt = con.prepare(
            "SELECT session_id, lower(coalesce(path_key, '')) \
             FROM file_touches \
             WHERE lower(coalesce(op, '')) IN ('write', 'edit', 'patch', 'create', 'delete', 'rename', 'modify', 'write_file', 'edit_file')",
        )?;
        let mut trows = tstmt.query([])?;
        while let Some(r) = trows.next()? {
            let sid: String = r.get(0)?;
            let pk: String = r.get(1)?;
            if !pk.is_empty() {
                let e = touches_by_sess.entry(sid).or_default();
                e.0.insert(pk.clone());
                if let Some(tail) = pk.rsplit('/').next() {
                    e.1.insert(tail.to_string());
                }
            }
        }
    }

    let mut srows = sess_stmt.query([])?;
    while let Some(r) = srows.next()? {
        let sid: String = r.get(0)?;
        let agent: String = r.get(1)?;
        let pkey: String = r.get(2)?;
        let branch: Option<String> = r.get(3)?;
        let s_str: Option<String> = r.get(4)?;
        let e_str: Option<String> = r.get(5)?;

        let started = s_str.as_deref().and_then(parse_naive_ts_str);
        let ended = e_str.as_deref().and_then(parse_naive_ts_str);
        let (Some(sa), Some(ea)) = (started.or(ended), ended.or(started)) else {
            continue;
        };
        let (keys, tails) = touches_by_sess.remove(&sid).unwrap_or_default();
        if keys.is_empty() {
            continue;
        }
        out.push(CandidateSession {
            session_id: sid,
            agent,
            project_key: pkey.to_ascii_lowercase(),
            git_branch: branch,
            started_at: sa,
            ended_at: ea,
            modified_keys: keys,
            modified_rels: tails,
        });
    }
    Ok(out)
}

fn push_lines_from_text(text: &str, out: &mut HashMap<String, usize>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // Strip leading `+` when extracting from unified diffs / apply_patch blocks
        let normalized = if let Some(rest) = line.strip_prefix('+')
            && !line.starts_with("+++")
        {
            rest.trim()
        } else {
            line
        };
        if !normalized.is_empty() {
            *out.entry(normalized.to_string()).or_insert(0) += 1;
        }
    }
}

fn extract_agent_lines_for_session(
    con: &Connection,
    session_id: &str,
) -> HashMap<String, usize> {
    let mut lines: HashMap<String, usize> = HashMap::new();

    if let Ok(mut stmt) = con.prepare(
        "SELECT coalesce(arg_preview, '') FROM tool_calls \
         WHERE session_id = ? AND lower(coalesce(tool_class, '')) IN ('write', 'edit', 'patch')",
    ) && let Ok(mut rows) = stmt.query([session_id])
    {
        while let Ok(Some(r)) = rows.next() {
            if let Ok(arg) = r.get::<_, String>(0) {
                if let Ok(val) = serde_json::from_str::<Value>(&arg) {
                    for key in ["new_string", "content", "file_text", "replacement", "patch", "diff", "code"] {
                        if let Some(s) = val.get(key).and_then(Value::as_str) {
                            push_lines_from_text(s, &mut lines);
                        }
                    }
                    if let Some(edits) = val.get("edits").and_then(Value::as_array) {
                        for ed in edits {
                            for key in ["Replacement", "replacement", "new_string"] {
                                if let Some(s) = ed.get(key).and_then(Value::as_str) {
                                    push_lines_from_text(s, &mut lines);
                                }
                            }
                        }
                    }
                } else {
                    push_lines_from_text(&arg, &mut lines);
                }
            }
        }
    }

    if let Ok(mut stmt) = con.prepare(
        "SELECT coalesce(text, '') FROM steps \
         WHERE session_id = ? AND role IN ('assistant', 'tool') AND text IS NOT NULL",
    ) && let Ok(mut rows) = stmt.query([session_id])
    {
        while let Ok(Some(r)) = rows.next() {
            if let Ok(txt) = r.get::<_, String>(0) {
                // Capture explicitly formatted patch additions from assistant/tool text if present
                for line in txt.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix('+')
                        && !trimmed.starts_with("+++")
                    {
                        let norm = rest.trim();
                        if !norm.is_empty() {
                            *lines.entry(norm.to_string()).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }

    lines
}

fn inspect_file_diff_and_attribution(
    repo: &Path,
    sha: &str,
    rel_path: &str,
    agent_lines_pool: &mut HashMap<String, usize>,
) -> (i64, i64, Option<String>) {
    let Ok(Some(raw_diff)) = run_git(repo, &["show", "--unified=0", "--format=", sha, "--", rel_path]) else {
        return (0, 0, None);
    };
    let mut agent_matched = 0_i64;
    let mut human_added = 0_i64;

    for line in raw_diff.lines() {
        if let Some(added) = line.strip_prefix('+')
            && !line.starts_with("+++")
        {
            let norm = added.trim();
            if norm.is_empty() {
                continue;
            }
            if let Some(cnt) = agent_lines_pool.get_mut(norm)
                && *cnt > 0
            {
                *cnt -= 1;
                agent_matched += 1;
            } else {
                human_added += 1;
            }
        }
    }

    // Redact full diff before truncating so multi-line secrets never bypass redaction
    let redacted = redact(raw_diff.trim()).0;
    let preview = if redacted.is_empty() {
        None
    } else {
        Some(take_chars(&redacted, MAX_DIFF_PREVIEW_CHARS).to_string())
    };
    (agent_matched, human_added, preview)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GitNotePayload {
    schema: String,
    commit_sha: String,
    sessions: Vec<GitNoteSessionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GitNoteSessionEntry {
    session_id: String,
    agent: String,
    confidence: f64,
    agent_lines: i64,
    human_lines: i64,
    status: String,
}

fn write_union_git_note(repo: &Path, link: &CommitLinkRow) -> anyhow::Result<bool> {
    let mut entries: BTreeMap<String, GitNoteSessionEntry> = BTreeMap::new();
    if let Some(existing_raw) = run_git(repo, &["notes", "--ref", GIT_NOTES_REF, "show", &link.commit_sha])?
        && let Ok(parsed) = serde_json::from_str::<GitNotePayload>(&existing_raw)
    {
        for e in parsed.sessions {
            entries.insert(e.session_id.clone(), e);
        }
    }
    entries.insert(
        link.session_id.clone(),
        GitNoteSessionEntry {
            session_id: link.session_id.clone(),
            agent: link.agent.clone(),
            confidence: link.confidence,
            agent_lines: link.agent_lines,
            human_lines: link.human_lines,
            status: link.status.clone(),
        },
    );

    let payload = GitNotePayload {
        schema: "agent-graph.commit-link.v1".to_string(),
        commit_sha: link.commit_sha.clone(),
        sessions: entries.into_values().collect(),
    };
    let tmp = tempfile::NamedTempFile::new()?;
    std::fs::write(tmp.path(), serde_json::to_string_pretty(&payload)?)?;
    let note_arg = tmp.path().display().to_string();
    let ok = run_git(
        repo,
        &["notes", "--ref", GIT_NOTES_REF, "add", "-f", "-F", &note_arg, &link.commit_sha],
    )?
    .is_some();
    Ok(ok)
}

/// Anchor sessions in `db_path` against commits in `cfg.repos`, computing line attribution,
/// revert detection, redacted per-file diffs, and optional union-merged `refs/notes/agent-graph`.
pub fn anchor_repo_commits(db_path: &Path, cfg: &AnchorConfig) -> anyhow::Result<AnchorReport> {
    if !db_path.is_file() {
        anyhow::bail!("DuckDB database does not exist at {}", db_path.display());
    }
    let con = Connection::open(db_path)?;
    ensure_git_anchor_tables(&con)?;

    let sessions = load_candidate_sessions(&con)?;
    let mut report = AnchorReport {
        repos_scanned: 0,
        commits_inspected: 0,
        links_created: 0,
        file_links_created: 0,
        reverted_commits: 0,
        notes_written: 0,
        links: Vec::new(),
    };

    let mut all_links: Vec<CommitLinkRow> = Vec::new();
    let mut all_file_links: Vec<CommitFileLinkRow> = Vec::new();
    let mut seen_repos = HashSet::new();

    for repo_arg in &cfg.repos {
        if !repo_arg.is_dir() {
            continue;
        }
        let top_root = run_git(repo_arg, &["rev-parse", "--show-toplevel"])?
            .map(|s| PathBuf::from(s.trim()))
            .unwrap_or_else(|| repo_arg.clone());
        let (repo_norm, repo_key) = canon_norm(&top_root);
        if !seen_repos.insert(repo_key.clone()) {
            continue;
        }
        report.repos_scanned += 1;

        let commits = parse_git_commits(&top_root, cfg.limit_commits)?;
        report.commits_inspected += commits.len();
        let reverted = detect_reverted_shas(&commits);
        report.reverted_commits += reverted.len();

        let repo_tail = repo_key.rsplit('/').next().unwrap_or("");
        let repo_sessions: Vec<&CandidateSession> = sessions
            .iter()
            .filter(|s| {
                s.project_key == repo_key
                    || (!s.project_key.is_empty() && s.project_key.starts_with(&format!("{repo_key}/")))
                    || (!s.project_key.is_empty() && s.project_key.ends_with(&format!("/{repo_tail}")))
                    || s.modified_keys.iter().any(|mk| mk.starts_with(&format!("{repo_key}/")))
            })
            .collect();

        if repo_sessions.is_empty() {
            continue;
        }

        let mut session_line_pools: HashMap<String, HashMap<String, usize>> = HashMap::new();

        for commit in &commits {
            if commit.files.is_empty() {
                continue;
            }
            let status = if reverted.contains(&commit.sha) {
                "reverted".to_string()
            } else {
                "landed".to_string()
            };

            let commit_file_keys: Vec<(String, &ParsedCommitFile)> = commit
                .files
                .iter()
                .map(|cf| {
                    let full_key = format!("{repo_key}/{}", cf.rel_path.to_ascii_lowercase());
                    (full_key, cf)
                })
                .collect();

            for sess in &repo_sessions {
                let win_start = sess.started_at - chrono::Duration::seconds(COMMIT_BEFORE_SECS);
                let win_end = sess.ended_at + chrono::Duration::seconds(COMMIT_AFTER_SECS);
                if commit.ts_utc < win_start || commit.ts_utc > win_end {
                    continue;
                }

                let mut matched_files: Vec<(String, &ParsedCommitFile)> = Vec::new();
                for (fk, cf) in &commit_file_keys {
                    let rel_low = cf.rel_path.to_ascii_lowercase();
                    let tail = rel_low.rsplit('/').next().unwrap_or(&rel_low);
                    let touched = sess.modified_keys.contains(fk)
                        || sess.modified_keys.iter().any(|mk| mk.ends_with(&format!("/{rel_low}")))
                        || (sess.project_key == repo_key && sess.modified_rels.contains(tail));
                    if touched {
                        matched_files.push((fk.clone(), cf));
                    }
                }

                if matched_files.is_empty() {
                    continue;
                }

                let union_denom = (commit.files.len() + sess.modified_keys.len())
                    .saturating_sub(matched_files.len())
                    .max(1) as f64;
                let jaccard = matched_files.len() as f64 / union_denom;
                let secs_after = (commit.ts_utc - sess.ended_at).num_seconds().abs();
                let time_score = if secs_after <= 300 {
                    0.35
                } else {
                    0.15
                };
                let branch_bonus = if sess.git_branch.is_some() { 0.1 } else { 0.0 };
                let confidence = (0.35 + 0.45 * jaccard + time_score + branch_bonus).clamp(0.1, 1.0);

                let link_id = sha256_short(&format!("{repo_key}|{}|{}", commit.sha, sess.session_id));
                let pool = session_line_pools
                    .entry(sess.session_id.clone())
                    .or_insert_with(|| extract_agent_lines_for_session(&con, &sess.session_id));
                let mut pool_clone = pool.clone();

                let mut total_agent_lines = 0_i64;
                let mut total_human_lines = 0_i64;
                let mut total_added_lines = 0_i64;

                for (fk, cf) in &matched_files {
                    let (a_lines, mut h_lines, diff_preview) = inspect_file_diff_and_attribution(
                        &top_root,
                        &commit.sha,
                        &cf.rel_path,
                        &mut pool_clone,
                    );
                    if a_lines == 0 && h_lines == 0 && cf.added > 0 {
                        h_lines = cf.added;
                    }
                    let file_total_added = a_lines + h_lines;
                    total_agent_lines += a_lines;
                    total_human_lines += h_lines;
                    total_added_lines += file_total_added;

                    let abs_path = format!("{repo_norm}/{}", cf.rel_path);
                    all_file_links.push(CommitFileLinkRow {
                        link_id: link_id.clone(),
                        session_id: sess.session_id.clone(),
                        commit_sha: commit.sha.clone(),
                        path: abs_path,
                        path_key: fk.clone(),
                        status: status.clone(),
                        added_lines: cf.added.max(file_total_added),
                        deleted_lines: cf.deleted,
                        agent_lines: a_lines,
                        human_lines: h_lines,
                        diff_preview,
                    });
                }

                let attribution_ratio = if total_added_lines > 0 {
                    Some((total_agent_lines as f64 / total_added_lines as f64).clamp(0.0, 1.0))
                } else {
                    None
                };

                let mut link_row = CommitLinkRow {
                    link_id,
                    session_id: sess.session_id.clone(),
                    agent: sess.agent.clone(),
                    repo_path: repo_norm.clone(),
                    commit_sha: commit.sha.clone(),
                    commit_ts: Some(commit.ts_iso.clone()),
                    subject: commit.subject.clone(),
                    status: status.clone(),
                    confidence,
                    overlap_files: matched_files.len() as i64,
                    agent_lines: total_agent_lines,
                    human_lines: total_human_lines,
                    total_added_lines,
                    attribution_ratio,
                    note_written: false,
                };

                if cfg.write_notes && write_union_git_note(&top_root, &link_row)? {
                    link_row.note_written = true;
                    report.notes_written += 1;
                }

                all_links.push(link_row);
            }
        }
    }

    if !all_links.is_empty() {
        con.execute_batch("BEGIN TRANSACTION")?;
        {
            let link_ids: BTreeSet<String> = all_links.iter().map(|l| l.link_id.clone()).collect();
            let mut del_f = con.prepare("DELETE FROM commit_file_links WHERE link_id = ?")?;
            let mut del_l = con.prepare("DELETE FROM commit_links WHERE link_id = ?")?;
            for lid in &link_ids {
                del_f.execute([lid.as_str()])?;
                del_l.execute([lid.as_str()])?;
            }
        }
        {
            let mut app = con.appender("commit_links")?;
            for l in &all_links {
                let ts_val = l
                    .commit_ts
                    .as_deref()
                    .and_then(parse_naive_ts_str)
                    .map_or(duckdb::types::Value::Null, |dt| {
                        duckdb::types::Value::Timestamp(
                            duckdb::types::TimeUnit::Microsecond,
                            dt.and_utc().timestamp_micros(),
                        )
                    });
                let ratio_val = match l.attribution_ratio {
                    Some(v) => duckdb::types::Value::Double(v),
                    None => duckdb::types::Value::Null,
                };
                app.append_row([
                    duckdb::types::Value::Text(l.link_id.clone()),
                    duckdb::types::Value::Text(l.session_id.clone()),
                    duckdb::types::Value::Text(l.agent.clone()),
                    duckdb::types::Value::Text(l.repo_path.clone()),
                    duckdb::types::Value::Text(l.commit_sha.clone()),
                    ts_val,
                    duckdb::types::Value::Text(l.subject.clone()),
                    duckdb::types::Value::Text(l.status.clone()),
                    duckdb::types::Value::Double(l.confidence),
                    duckdb::types::Value::BigInt(l.overlap_files),
                    duckdb::types::Value::BigInt(l.agent_lines),
                    duckdb::types::Value::BigInt(l.human_lines),
                    duckdb::types::Value::BigInt(l.total_added_lines),
                    ratio_val,
                    duckdb::types::Value::Boolean(l.note_written),
                ])?;
            }
            app.flush()?;
        }
        {
            let mut app = con.appender("commit_file_links")?;
            for f in &all_file_links {
                let diff_val = match f.diff_preview {
                    Some(ref d) => duckdb::types::Value::Text(d.clone()),
                    None => duckdb::types::Value::Null,
                };
                app.append_row([
                    duckdb::types::Value::Text(f.link_id.clone()),
                    duckdb::types::Value::Text(f.session_id.clone()),
                    duckdb::types::Value::Text(f.commit_sha.clone()),
                    duckdb::types::Value::Text(f.path.clone()),
                    duckdb::types::Value::Text(f.path_key.clone()),
                    duckdb::types::Value::Text(f.status.clone()),
                    duckdb::types::Value::BigInt(f.added_lines),
                    duckdb::types::Value::BigInt(f.deleted_lines),
                    duckdb::types::Value::BigInt(f.agent_lines),
                    duckdb::types::Value::BigInt(f.human_lines),
                    diff_val,
                ])?;
            }
            app.flush()?;
        }
        con.execute_batch("COMMIT")?;
    }

    report.links_created = all_links.len();
    report.file_links_created = all_file_links.len();
    report.links = all_links;
    Ok(report)
}

/// Lookup highest-priority commit badge per `session_id` (read-only; fails open if unanchored).
pub fn query_session_commit_badges(
    db_path: &Path,
    session_ids: Option<&[String]>,
) -> HashMap<String, CommitTouchBadge> {
    let mut out: HashMap<String, CommitTouchBadge> = HashMap::new();
    if !db_path.is_file() {
        return out;
    }
    let Ok(con) = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly).expect("ro"),
    ) else {
        return out;
    };
    if !table_exists(&con, "commit_links") {
        return out;
    }
    let filter: Option<HashSet<&str>> = session_ids.map(|s| s.iter().map(String::as_str).collect());
    let Ok(mut stmt) = con.prepare(
        "SELECT link_id, session_id, commit_sha, status, subject, agent_lines, human_lines, attribution_ratio \
         FROM commit_links \
         ORDER BY CASE WHEN status = 'reverted' THEN 0 ELSE 1 END ASC, confidence DESC, commit_ts DESC NULLS LAST",
    ) else {
        return out;
    };
    if let Ok(mut rows) = stmt.query([]) {
        while let Ok(Some(r)) = rows.next() {
            if let (Ok(lid), Ok(sid), Ok(sha), Ok(st), Ok(subj), Ok(al), Ok(hl), Ok(ar)) = (
                r.get::<_, String>(0),
                r.get::<_, String>(1),
                r.get::<_, String>(2),
                r.get::<_, String>(3),
                r.get::<_, String>(4),
                r.get::<_, i64>(5),
                r.get::<_, i64>(6),
                r.get::<_, Option<f64>>(7),
            ) {
                if let Some(ref f) = filter
                    && !f.contains(sid.as_str())
                {
                    continue;
                }
                out.entry(sid).or_insert(CommitTouchBadge {
                    link_id: lid,
                    commit_sha: sha,
                    status: st,
                    subject: subj,
                    agent_lines: al,
                    human_lines: hl,
                    attribution_ratio: ar,
                });
            }
        }
    }
    out
}

/// Lookup linked commit badge keyed by `(session_id, path_key)` for `file_history` touches.
pub fn query_file_touch_commit_badges(
    db_path: &Path,
) -> HashMap<(String, String), CommitTouchBadge> {
    let mut out = HashMap::new();
    if !db_path.is_file() {
        return out;
    }
    let Ok(con) = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly).expect("ro"),
    ) else {
        return out;
    };
    if !table_exists(&con, "commit_file_links") || !table_exists(&con, "commit_links") {
        return out;
    }
    let Ok(mut stmt) = con.prepare(
        "SELECT f.link_id, f.session_id, f.path_key, f.commit_sha, f.status, \
                coalesce(l.subject, ''), f.agent_lines, f.human_lines, l.attribution_ratio \
         FROM commit_file_links f \
         LEFT JOIN commit_links l ON l.link_id = f.link_id \
         ORDER BY CASE WHEN f.status = 'reverted' THEN 0 ELSE 1 END ASC, coalesce(l.confidence, 0.0) DESC",
    ) else {
        return out;
    };
    if let Ok(mut rows) = stmt.query([]) {
        while let Ok(Some(r)) = rows.next() {
            if let (Ok(lid), Ok(sid), Ok(pk), Ok(sha), Ok(st), Ok(subj), Ok(al), Ok(hl), Ok(ar)) = (
                r.get::<_, String>(0),
                r.get::<_, String>(1),
                r.get::<_, String>(2),
                r.get::<_, String>(3),
                r.get::<_, String>(4),
                r.get::<_, String>(5),
                r.get::<_, i64>(6),
                r.get::<_, i64>(7),
                r.get::<_, Option<f64>>(8),
            ) {
                out.entry((sid, pk)).or_insert(CommitTouchBadge {
                    link_id: lid,
                    commit_sha: sha,
                    status: st,
                    subject: subj,
                    agent_lines: al,
                    human_lines: hl,
                    attribution_ratio: ar,
                });
            }
        }
    }
    out
}

/// Query anchored commits grouped by commit+session with per-file changes and optional diff previews.
pub fn query_commits_view(
    db_path: &Path,
    q: &CommitsViewQuery,
) -> anyhow::Result<Vec<CommitGroupView>> {
    if !db_path.is_file() {
        return Ok(Vec::new());
    }
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    if !table_exists(&con, "commit_links") {
        return Ok(Vec::new());
    }

    let repo_key = q.repo.as_deref().map(|r| canon_norm(r).1);
    let file_key_filter = q.file.as_deref().map(path_key);
    let lim = if q.limit == 0 { 50 } else { q.limit };

    let mut params = vec![
        q.session_id.as_deref().map_or(duckdb::types::Value::Null, |s| duckdb::types::Value::Text(s.to_string())),
        q.session_id.as_deref().map_or(duckdb::types::Value::Null, |s| duckdb::types::Value::Text(s.to_string())),
        repo_key.as_deref().map_or(duckdb::types::Value::Null, |s| duckdb::types::Value::Text(s.to_string())),
        repo_key.as_deref().map_or(duckdb::types::Value::Null, |s| duckdb::types::Value::Text(s.to_string())),
    ];
    let _ = &mut params;

    let mut stmt = con.prepare(
        "SELECT link_id, session_id, agent, repo_path, commit_sha, commit_ts::VARCHAR, \
                subject, status, confidence, overlap_files, agent_lines, human_lines, \
                total_added_lines, attribution_ratio, note_written \
         FROM commit_links \
         WHERE (? IS NULL OR session_id = ?) \
           AND (? IS NULL OR lower(repo_path) = ?) \
         ORDER BY commit_ts DESC NULLS LAST, confidence DESC",
    )?;
    let mut rows = stmt.query(params_from_iter(params))?;
    let mut links = Vec::new();
    while let Some(r) = rows.next()? {
        links.push(CommitLinkRow {
            link_id: r.get(0)?,
            session_id: r.get(1)?,
            agent: r.get(2)?,
            repo_path: r.get(3)?,
            commit_sha: r.get(4)?,
            commit_ts: r.get(5)?,
            subject: r.get(6)?,
            status: r.get(7)?,
            confidence: r.get(8)?,
            overlap_files: r.get(9)?,
            agent_lines: r.get(10)?,
            human_lines: r.get(11)?,
            total_added_lines: r.get(12)?,
            attribution_ratio: r.get(13)?,
            note_written: r.get(14)?,
        });
    }

    let diff_col = if q.include_diffs { "diff_preview" } else { "NULL::VARCHAR" };
    let file_sql = format!(
        "SELECT link_id, session_id, commit_sha, path, path_key, status, \
                added_lines, deleted_lines, agent_lines, human_lines, {diff_col} \
         FROM commit_file_links WHERE link_id = ?"
    );
    let mut fstmt = con.prepare(&file_sql)?;
    let mut groups = Vec::new();
    for l in links {
        let mut frows = fstmt.query([l.link_id.as_str()])?;
        let mut files = Vec::new();
        while let Some(fr) = frows.next()? {
            let f = CommitFileLinkRow {
                link_id: fr.get(0)?,
                session_id: fr.get(1)?,
                commit_sha: fr.get(2)?,
                path: fr.get(3)?,
                path_key: fr.get(4)?,
                status: fr.get(5)?,
                added_lines: fr.get(6)?,
                deleted_lines: fr.get(7)?,
                agent_lines: fr.get(8)?,
                human_lines: fr.get(9)?,
                diff_preview: fr.get(10)?,
            };
            files.push(f);
        }
        if let Some(ref fk) = file_key_filter
            && !files.iter().any(|f| f.path_key == *fk || f.path_key.ends_with(&format!("/{fk}")))
        {
            continue;
        }
        groups.push(CommitGroupView { link: l, files });
        if groups.len() >= lim {
            break;
        }
    }
    Ok(groups)
}

#[must_use]
pub fn utc_now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Discover local git repository roots referenced by sessions in `db_path`.
pub fn discover_repos_from_db(db_path: &Path) -> Vec<PathBuf> {
    if !db_path.is_file() {
        return Vec::new();
    }
    let Ok(con) = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly).expect("ro"),
    ) else {
        return Vec::new();
    };
    let Ok(mut stmt) = con.prepare(
        "SELECT DISTINCT project FROM sessions WHERE project IS NOT NULL AND length(trim(project)) > 0",
    ) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Ok(mut rows) = stmt.query([]) {
        while let Ok(Some(r)) = rows.next() {
            if let Ok(p) = r.get::<_, String>(0) {
                let path = PathBuf::from(&p);
                if path.is_dir()
                    && let Ok(Some(top)) = run_git(&path, &["rev-parse", "--show-toplevel"])
                {
                    let top_path = PathBuf::from(top.trim());
                    let (_, pk) = canon_norm(&top_path);
                    if seen.insert(pk) {
                        out.push(top_path);
                    }
                }
            }
        }
    }
    out
}
