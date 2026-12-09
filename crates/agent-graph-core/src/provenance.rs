//! Multi-machine provenance, path and worktree mapping, additive sync (without deletes),
//! federated query fallback with partial warnings, and per-source stats (`THE-1830`).

use crate::host::{FileHistoryQuery, FileTouchRecord, SessionFilter, SessionSummaryRecord, Store};
use crate::model::{Emit, FileTouchRow, SessionRow, StepRow, TokenUsage, ToolCallRow};
use crate::paths::{normalize_path, path_key};
use crate::store::{
    con_has_provenance, has_provenance_columns, load_full, load_incremental, migrate_in_place,
};
use anyhow::{Context, bail};
use chrono::NaiveDateTime;
use duckdb::{AccessMode, Config, Connection, types::Value as DuckValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathMappingRule {
    /// Target `source_id` (or `"*"` for any source).
    pub source_id: String,
    /// Optional agent name scope (e.g. `"codex"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub from_prefix: String,
    pub to_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeMappingRule {
    pub worktree_prefix: String,
    pub repo_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMachineSpec {
    pub source_id: String,
    pub ssh_target: String,
    pub remote_out_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_bin: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_source_id: Option<String>,
    #[serde(default)]
    pub path_mappings: Vec<PathMappingRule>,
    #[serde(default)]
    pub worktree_mappings: Vec<WorktreeMappingRule>,
    #[serde(default)]
    pub remotes: Vec<RemoteMachineSpec>,
}

impl ProvenanceConfig {
    /// Load `machines.json` if present, or return an empty default configuration.
    pub fn load_or_default(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading provenance config {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("parsing provenance config {}", path.display()))
    }

    /// Deterministic fingerprint of `(local_source_id, path_mappings, worktree_mappings)`
    /// used to invalidate incremental plans when provenance settings change.
    #[must_use]
    pub fn fingerprint(&self, local_source_id: &str) -> String {
        let mut hasher = Sha256::new();
        let payload = serde_json::json!({
            "local_source_id": local_source_id,
            "path_mappings": &self.path_mappings,
            "worktree_mappings": &self.worktree_mappings,
        });
        let s = crate::model::py_json_dumps(&payload);
        hasher.update(s.as_bytes());
        format!("{:x}", hasher.finalize()).chars().take(16).collect()
    }

    /// Map a raw path using longest-prefix `path_mappings` for `(source_id, agent)`.
    #[must_use]
    pub fn map_path(&self, source_id: &str, agent: Option<&str>, raw_path: &str) -> String {
        let norm = normalize_path(Some(raw_path)).unwrap_or_else(|| raw_path.trim().to_string());
        let mut best: Option<(usize, u8, String)> = None;

        for rule in &self.path_mappings {
            if rule.source_id != "*" && rule.source_id != source_id {
                continue;
            }
            if let Some(ref rule_agent) = rule.agent
                && agent != Some(rule_agent.as_str())
            {
                continue;
            }
            let Some(from_norm) = normalize_path(Some(&rule.from_prefix)) else {
                continue;
            };
            let Some(to_norm) = normalize_path(Some(&rule.to_prefix)) else {
                continue;
            };
            let case_insensitive = looks_windows_drive_path(&from_norm);
            if let Some(rel) = match_prefix(&from_norm, &norm, case_insensitive) {
                let specificity = u8::from(rule.source_id != "*") + u8::from(rule.agent.is_some());
                let mapped = if rel.is_empty() {
                    to_norm
                } else {
                    format!("{to_norm}/{rel}")
                };
                let replace = match &best {
                    None => true,
                    Some((len, spec, _)) => {
                        from_norm.len() > *len || (from_norm.len() == *len && specificity > *spec)
                    }
                };
                if replace {
                    best = Some((from_norm.len(), specificity, mapped));
                }
            }
        }

        best.map_or(norm, |(_, _, mapped)| mapped)
    }

    /// Resolve a worktree path back to its main repository root and relative subpath.
    /// Returns `Some((mapped_full_path, repo_root))` when a worktree was folded.
    #[must_use]
    pub fn resolve_worktree_to_repo(&self, raw_path: &str) -> Option<(String, String)> {
        let norm = normalize_path(Some(raw_path))?;

        // 1. Explicit worktree mappings take precedence (longest prefix match).
        let mut best_explicit: Option<(usize, String, String)> = None;
        for rule in &self.worktree_mappings {
            let Some(wt_norm) = normalize_path(Some(&rule.worktree_prefix)) else {
                continue;
            };
            let Some(repo_norm) = normalize_path(Some(&rule.repo_root)) else {
                continue;
            };
            let case_insensitive = looks_windows_drive_path(&wt_norm);
            if let Some(rel) = match_prefix(&wt_norm, &norm, case_insensitive) {
                let mapped = if rel.is_empty() {
                    repo_norm.clone()
                } else {
                    format!("{repo_norm}/{rel}")
                };
                if best_explicit
                    .as_ref()
                    .is_none_or(|(len, _, _)| wt_norm.len() > *len)
                {
                    best_explicit = Some((wt_norm.len(), mapped, repo_norm));
                }
            }
        }
        if let Some((_, mapped, repo)) = best_explicit {
            return Some((mapped, repo));
        }

        // 2. Inspect existing worktree `.git` gitdir file on disk if any ancestor exists.
        if let Some((mapped, repo)) = detect_git_file_worktree(&norm) {
            return Some((mapped, repo));
        }

        // 3. Fallback shape detection for pruned/ephemeral worktrees no longer on disk.
        detect_ephemeral_worktree_shape(&norm)
    }

    /// Resolve a machine-recorded path into the unified logical path (applying path + worktree mappings).
    #[must_use]
    pub fn resolve_logical_path(
        &self,
        source_id: &str,
        agent: Option<&str>,
        raw_path: &str,
    ) -> String {
        let mut cur = self.map_path(source_id, agent, raw_path);
        if let Some((folded, _)) = self.resolve_worktree_to_repo(&cur) {
            let remapped = self.map_path(source_id, agent, &folded);
            cur = self
                .resolve_worktree_to_repo(&remapped)
                .map_or(remapped, |(m, _)| m);
        } else if let Some((folded_raw, _)) = self.resolve_worktree_to_repo(raw_path) {
            let remapped = self.map_path(source_id, agent, &folded_raw);
            cur = self
                .resolve_worktree_to_repo(&remapped)
                .map_or(remapped, |(m, _)| m);
        }
        cur
    }

    /// Reverse-map a local/logical path back into a remote machine's native prefix for federated queries.
    #[must_use]
    pub fn reverse_map_path(&self, source_id: &str, logical_path: &str) -> String {
        let norm =
            normalize_path(Some(logical_path)).unwrap_or_else(|| logical_path.trim().to_string());
        let mut best: Option<(usize, u8, String)> = None;

        for rule in &self.path_mappings {
            if rule.source_id != "*" && rule.source_id != source_id {
                continue;
            }
            let Some(from_norm) = normalize_path(Some(&rule.from_prefix)) else {
                continue;
            };
            let Some(to_norm) = normalize_path(Some(&rule.to_prefix)) else {
                continue;
            };
            let case_insensitive = looks_windows_drive_path(&to_norm);
            if let Some(rel) = match_prefix(&to_norm, &norm, case_insensitive) {
                let specificity = u8::from(rule.source_id != "*");
                let mapped = if rel.is_empty() {
                    from_norm
                } else {
                    format!("{from_norm}/{rel}")
                };
                let replace = match &best {
                    None => true,
                    Some((len, spec, _)) => {
                        to_norm.len() > *len || (to_norm.len() == *len && specificity > *spec)
                    }
                };
                if replace {
                    best = Some((to_norm.len(), specificity, mapped));
                }
            }
        }

        best.map_or(norm, |(_, _, mapped)| mapped)
    }
}

fn looks_windows_drive_path(norm: &str) -> bool {
    let b = norm.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn match_prefix(prefix: &str, candidate: &str, case_insensitive: bool) -> Option<String> {
    let p_segs: Vec<&str> = prefix
        .trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let c_segs: Vec<&str> = candidate
        .trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if p_segs.is_empty() || c_segs.len() < p_segs.len() {
        return None;
    }
    // Preserve leading slash distinction (`/` vs relative/Windows drive root).
    if prefix.starts_with('/') != candidate.starts_with('/') {
        return None;
    }
    for (p, c) in p_segs.iter().zip(c_segs.iter()) {
        let eq = if case_insensitive {
            p.to_lowercase() == c.to_lowercase()
        } else {
            p == c
        };
        if !eq {
            return None;
        }
    }
    Some(c_segs[p_segs.len()..].join("/"))
}

fn detect_git_file_worktree(norm_path: &str) -> Option<(String, String)> {
    let orig = Path::new(norm_path);
    for ancestor in orig.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let dot_git = ancestor.join(".git");
        let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&dot_git) else {
            continue;
        };
        let Some(gitdir_raw) = content
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))
            .map(str::trim)
        else {
            continue;
        };
        let gitdir_path = if Path::new(gitdir_raw).is_absolute() {
            PathBuf::from(gitdir_raw)
        } else {
            ancestor.join(gitdir_raw)
        };
        let resolved_gitdir = std::fs::canonicalize(&gitdir_path).unwrap_or(gitdir_path);
        let gitdir_slash = resolved_gitdir.to_string_lossy().replace('\\', "/");
        let gitdir_norm = gitdir_slash
            .strip_prefix("//?/")
            .unwrap_or(&gitdir_slash)
            .trim_end_matches('/')
            .to_string();
        let Some(repo_idx) = gitdir_norm.find("/.git/worktrees/") else {
            continue;
        };
        let repo_root_raw = &gitdir_norm[..repo_idx];
        let repo_root = normalize_path(Some(repo_root_raw))
            .unwrap_or_else(|| repo_root_raw.to_string());
        let wt_norm = normalize_path(Some(&ancestor.to_string_lossy()))?;
        let rel = orig
            .strip_prefix(ancestor)
            .ok()
            .and_then(|r| {
                let s = r.to_string_lossy().replace('\\', "/");
                if s.is_empty() { None } else { Some(s) }
            });
        let mapped = match rel {
            Some(r) => format!("{repo_root}/{r}"),
            None => repo_root.clone(),
        };
        if mapped != wt_norm || repo_root != wt_norm {
            return Some((mapped, repo_root));
        }
    }
    None
}

fn detect_ephemeral_worktree_shape(norm_path: &str) -> Option<(String, String)> {
    for marker in ["/.claude/worktrees/", "/.worktrees/", "/.git/worktrees/"] {
        if let Some(idx) = norm_path.find(marker) {
            let repo_root = norm_path[..idx].to_string();
            if repo_root.is_empty() {
                continue;
            }
            let after = &norm_path[idx + marker.len()..];
            let mapped = match after.split_once('/') {
                Some((_, rest)) if !rest.is_empty() => format!("{repo_root}/{rest}"),
                _ => repo_root.clone(),
            };
            return Some((mapped, repo_root));
        }
    }
    None
}

/// Apply provenance tags (`source_id`, `source_kind`, `workspace_original`) and map
/// workspace + file touch paths cleanly while preserving raw original coordinates.
pub fn apply_provenance(
    emit: &mut Emit,
    cfg: &ProvenanceConfig,
    source_id: &str,
    source_kind: &str,
) {
    apply_provenance_impl(emit, cfg, source_id, source_kind, false);
}

/// Apply provenance tags when pulling from an upstream/aggregated DB: preserve any
/// existing canonical non-local `source_id` already present on rows from third-party machines
/// while stamping legacy/local rows with `pull_source_id`.
pub fn apply_provenance_for_pull(
    emit: &mut Emit,
    cfg: &ProvenanceConfig,
    pull_source_id: &str,
) {
    apply_provenance_impl(emit, cfg, pull_source_id, "remote", true);
}

fn apply_provenance_impl(
    emit: &mut Emit,
    cfg: &ProvenanceConfig,
    default_source_id: &str,
    default_source_kind: &str,
    preserve_existing_source: bool,
) {
    let mut agent_by_session: BTreeMap<String, String> = BTreeMap::new();
    let mut source_by_session: BTreeMap<String, String> = BTreeMap::new();
    for s in &mut emit.sessions {
        let keep_existing = preserve_existing_source
            && s.source_id
                .as_deref()
                .is_some_and(|orig| !orig.is_empty() && orig != "local" && orig != default_source_id);

        let eff_source_id = if keep_existing {
            s.source_id.clone().unwrap_or_else(|| default_source_id.to_string())
        } else {
            default_source_id.to_string()
        };
        s.source_id = Some(eff_source_id.clone());
        if !keep_existing || s.source_kind.as_deref().is_none_or(str::is_empty) {
            s.source_kind = Some(default_source_kind.to_string());
        }
        if s.workspace_original.is_none() {
            s.workspace_original = s.project.clone();
        }
        if keep_existing {
            // Re-resolve from workspace_original if our local config has a rule for the
            // original machine; otherwise preserve already-mapped logical coordinates.
            if let Some(ref orig_ws) = s.workspace_original {
                let mapped_from_orig =
                    cfg.resolve_logical_path(&eff_source_id, Some(&s.agent), orig_ws);
                let orig_norm =
                    normalize_path(Some(orig_ws)).unwrap_or_else(|| orig_ws.trim().to_string());
                if mapped_from_orig != orig_norm {
                    s.project_key = Some(path_key(&mapped_from_orig));
                    s.project = Some(mapped_from_orig);
                } else if let Some(ref cur_proj) = s.project {
                    let mapped_cur =
                        cfg.resolve_logical_path(&eff_source_id, Some(&s.agent), cur_proj);
                    s.project_key = Some(path_key(&mapped_cur));
                    s.project = Some(mapped_cur);
                }
            } else if let Some(ref cur_proj) = s.project {
                let mapped_cur =
                    cfg.resolve_logical_path(&eff_source_id, Some(&s.agent), cur_proj);
                s.project_key = Some(path_key(&mapped_cur));
                s.project = Some(mapped_cur);
            }
        } else if let Some(ref proj) = s.project {
            let mapped = cfg.resolve_logical_path(&eff_source_id, Some(&s.agent), proj);
            s.project_key = Some(path_key(&mapped));
            s.project = Some(mapped);
        }
        agent_by_session.insert(s.session_id.clone(), s.agent.clone());
        source_by_session.insert(s.session_id.clone(), eff_source_id);
    }

    for ft in &mut emit.file_touches {
        let agent = if ft.agent.is_empty() {
            agent_by_session.get(&ft.session_id).map(String::as_str)
        } else {
            Some(ft.agent.as_str())
        };
        let eff_source = source_by_session
            .get(&ft.session_id)
            .map(String::as_str)
            .unwrap_or(default_source_id);
        let mapped = cfg.resolve_logical_path(eff_source, agent, &ft.path);
        ft.path_key = path_key(&mapped);
        ft.path = mapped;
    }
}

// ---------------------------------------------------------------------------
// Additive Sync (pull without deletes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPullReport {
    pub source_id: String,
    pub remote_db: String,
    pub sessions_added: usize,
    pub sessions_updated: usize,
    pub sessions_kept_local_only: usize,
    pub steps_added: usize,
    pub file_touches_added: usize,
    pub dry_run: bool,
}

fn parse_duck_naive_ts(val: &DuckValue) -> Option<NaiveDateTime> {
    match val {
        DuckValue::Timestamp(unit, n) => {
            let us = unit.to_micros(*n);
            chrono::DateTime::from_timestamp_micros(us).map(|dt| dt.naive_utc())
        }
        DuckValue::Text(s) => crate::mcp_service::parse_timestamp_utc(s).map(|dt| dt.naive_utc()),
        _ => None,
    }
}

fn column_set(con: &Connection, table: &str) -> anyhow::Result<BTreeSet<String>> {
    let mut stmt = con.prepare(&format!(
        "SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'"
    ))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(Result::ok)
        .collect();
    Ok(cols)
}

fn read_remote_emit(remote_db: &Path) -> anyhow::Result<Emit> {
    if !remote_db.exists() {
        bail!("remote database not found: {}", remote_db.display());
    }
    let con = Connection::open_with_flags(
        remote_db,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )
    .with_context(|| format!("opening remote {}", remote_db.display()))?;

    let sess_cols = column_set(&con, "sessions")?;
    let step_cols = column_set(&con, "steps")?;

    let pruned_expr = if sess_cols.contains("source_pruned") {
        "coalesce(source_pruned, FALSE)"
    } else {
        "FALSE"
    };
    let ws_orig_expr = if sess_cols.contains("workspace_original") {
        "coalesce(workspace_original, project)"
    } else {
        "project"
    };
    let src_id_expr = if sess_cols.contains("source_id") {
        "source_id"
    } else {
        "NULL::VARCHAR"
    };
    let src_kind_expr = if sess_cols.contains("source_kind") {
        "source_kind"
    } else {
        "NULL::VARCHAR"
    };

    let sess_sql = format!(
        "SELECT session_id, thread_id, agent, source_path, title, \
                started_at, ended_at, project, project_key, git_branch, model, \
                parent_session_id, coalesce(is_subagent, FALSE), \
                coalesce(n_steps, 0)::BIGINT, coalesce(n_tool_calls, 0)::BIGINT, \
                cli_version, {pruned_expr}, {src_id_expr}, {src_kind_expr}, {ws_orig_expr} \
         FROM sessions"
    );
    let mut emit = Emit::default();
    {
        let mut stmt = con.prepare(&sess_sql)?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let started_v: DuckValue = r.get(5)?;
            let ended_v: DuckValue = r.get(6)?;
            emit.sessions.push(SessionRow {
                session_id: r.get(0)?,
                thread_id: r.get(1)?,
                agent: r.get(2)?,
                source_path: r.get(3)?,
                title: r.get(4)?,
                started_at: parse_duck_naive_ts(&started_v),
                ended_at: parse_duck_naive_ts(&ended_v),
                project: r.get(7)?,
                project_key: r.get(8)?,
                git_branch: r.get(9)?,
                model: r.get(10)?,
                parent_session_id: r.get(11)?,
                is_subagent: r.get(12)?,
                n_steps: r.get(13)?,
                n_tool_calls: r.get(14)?,
                cli_version: r.get(15)?,
                source_pruned: r.get(16)?,
                source_id: r.get(17)?,
                source_kind: r.get(18)?,
                workspace_original: r.get(19)?,
            });
        }
    }

    let tok_expr = if step_cols.contains("input_tokens") {
        let cost_cols = if step_cols.contains("cost_usd") && step_cols.contains("cost_source") {
            "cost_usd, cost_source"
        } else {
            "NULL::DOUBLE, NULL::VARCHAR"
        };
        format!("input_tokens, output_tokens, cache_write_tokens, cache_read_tokens, {cost_cols}")
    } else {
        "NULL::BIGINT, NULL::BIGINT, NULL::BIGINT, NULL::BIGINT, NULL::DOUBLE, NULL::VARCHAR"
            .to_string()
    };
    let step_sql = format!(
        "SELECT step_id, session_id, agent, seq, prev_step_id, native_id, \
                coalesce(replay, FALSE), role, kind, ts, coalesce(text_len, 0)::BIGINT, text, {tok_expr} \
         FROM steps"
    );
    {
        let mut stmt = con.prepare(&step_sql)?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let ts_v: DuckValue = r.get(9)?;
            let in_t: Option<i64> = r.get(12)?;
            let out_t: Option<i64> = r.get(13)?;
            let cw_t: Option<i64> = r.get(14)?;
            let cr_t: Option<i64> = r.get(15)?;
            let cost_usd: Option<f64> = r.get(16)?;
            let cost_src_str: Option<String> = r.get(17)?;
            let cost_source = cost_src_str
                .as_deref()
                .and_then(crate::model::CostSource::parse);
            let usage = if in_t.is_some()
                || out_t.is_some()
                || cw_t.is_some()
                || cr_t.is_some()
                || cost_usd.is_some()
                || cost_source.is_some()
            {
                Some(TokenUsage {
                    input_tokens: in_t,
                    output_tokens: out_t,
                    cache_write_tokens: cw_t,
                    cache_read_tokens: cr_t,
                    cost_usd,
                    cost_source,
                })
            } else {
                None
            };
            emit.steps.push(StepRow {
                step_id: r.get(0)?,
                session_id: r.get(1)?,
                agent: r.get(2)?,
                seq: r.get(3)?,
                prev_step_id: r.get(4)?,
                native_id: r.get(5)?,
                replay: r.get(6)?,
                role: r.get(7)?,
                kind: r.get(8)?,
                ts: parse_duck_naive_ts(&ts_v),
                text_len: r.get(10)?,
                text: r.get(11)?,
                usage,
            });
        }
    }

    {
        let mut stmt = con.prepare(
            "SELECT call_id, native_call_id, step_id, session_id, agent, \
                    coalesce(tool_class, ''), coalesce(raw_tool, ''), ts, ok, \
                    coalesce(nested, FALSE), arg_digest, arg_preview \
             FROM tool_calls",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let ts_v: DuckValue = r.get(7)?;
            emit.tool_calls.push(ToolCallRow {
                call_id: r.get(0)?,
                native_call_id: r.get(1)?,
                step_id: r.get(2)?,
                session_id: r.get(3)?,
                agent: r.get(4)?,
                tool_class: r.get(5)?,
                raw_tool: r.get(6)?,
                ts: parse_duck_naive_ts(&ts_v),
                ok: r.get(8)?,
                nested: r.get(9)?,
                arg_digest: r.get(10)?,
                arg_preview: r.get(11)?,
            });
        }
    }

    {
        let mut stmt = con.prepare(
            "SELECT call_id, step_id, session_id, agent, path, path_key, op, \
                    collection_method, fidelity, ts \
             FROM file_touches",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let ts_v: DuckValue = r.get(9)?;
            emit.file_touches.push(FileTouchRow {
                call_id: r.get(0)?,
                step_id: r.get(1)?,
                session_id: r.get(2)?,
                agent: r.get(3)?,
                path: r.get(4)?,
                path_key: r.get(5)?,
                op: r.get(6)?,
                collection_method: r.get(7)?,
                fidelity: r.get(8)?,
                ts: parse_duck_naive_ts(&ts_v),
            });
        }
    }

    Ok(emit)
}

/// Additively merge sessions/steps/calls/touches from `remote_db` into `local_db`.
///
/// Local sessions absent on `remote_db` are NEVER deleted; only new sessions or sessions
/// whose remote step count grew (`remote.n_steps > local.n_steps`) are inserted/updated.
pub fn sync_pull_additive(
    local_db: &Path,
    remote_db: &Path,
    cfg: &ProvenanceConfig,
    source_id: &str,
    dry_run: bool,
) -> anyhow::Result<SyncPullReport> {
    let mut remote_emit = read_remote_emit(remote_db)?;

    let local_sessions: BTreeMap<String, (i64, i64)> = if local_db.exists() {
        let con = Connection::open_with_flags(
            local_db,
            Config::default().access_mode(AccessMode::ReadOnly)?,
        )?;
        let mut stmt = con.prepare(
            "SELECT session_id, coalesce(n_steps, 0)::BIGINT, coalesce(n_tool_calls, 0)::BIGINT FROM sessions",
        )?;
        stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?),
            ))
        })?
        .collect::<Result<BTreeMap<_, _>, _>>()?
    } else {
        BTreeMap::new()
    };

    let remote_session_ids: BTreeSet<String> = remote_emit
        .sessions
        .iter()
        .map(|s| s.session_id.clone())
        .collect();
    let sessions_kept_local_only = local_sessions
        .keys()
        .filter(|sid| !remote_session_ids.contains(*sid))
        .count();

    let mut accept_ids = BTreeSet::new();
    let mut stale_ids = BTreeSet::new();
    let mut sessions_added = 0usize;
    let mut sessions_updated = 0usize;

    for s in &remote_emit.sessions {
        match local_sessions.get(&s.session_id) {
            None => {
                sessions_added += 1;
                accept_ids.insert(s.session_id.clone());
            }
            Some(&(local_steps, local_calls))
                if s.n_steps > local_steps
                    || (s.n_steps == local_steps && s.n_tool_calls > local_calls) =>
            {
                sessions_updated += 1;
                accept_ids.insert(s.session_id.clone());
                stale_ids.insert(s.session_id.clone());
            }
            Some(_) => {}
        }
    }

    remote_emit
        .sessions
        .retain(|s| accept_ids.contains(&s.session_id));
    remote_emit
        .steps
        .retain(|st| accept_ids.contains(&st.session_id));
    remote_emit
        .tool_calls
        .retain(|tc| accept_ids.contains(&tc.session_id));
    remote_emit
        .file_touches
        .retain(|ft| accept_ids.contains(&ft.session_id));

    apply_provenance_for_pull(&mut remote_emit, cfg, source_id);

    let steps_added = remote_emit.steps.len();
    let file_touches_added = remote_emit.file_touches.len();

    if !dry_run && !remote_emit.sessions.is_empty() {
        if !local_db.exists() {
            load_full(local_db, &[remote_emit], false)?;
        } else {
            if !has_provenance_columns(local_db)? {
                migrate_in_place(local_db)?;
            }
            load_incremental(local_db, &[remote_emit], &stale_ids, &[], &[], false)?;
        }
    }

    Ok(SyncPullReport {
        source_id: source_id.to_string(),
        remote_db: remote_db.to_string_lossy().into_owned(),
        sessions_added,
        sessions_updated,
        sessions_kept_local_only,
        steps_added,
        file_touches_added,
        dry_run,
    })
}

fn validate_ssh_target(target: &str) -> anyhow::Result<()> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("invalid ssh_target '{target}'");
    }
    Ok(())
}

fn validate_remote_bin(bin: &str) -> anyhow::Result<()> {
    if bin.is_empty()
        || !bin
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        bail!("invalid remote_bin '{bin}'");
    }
    Ok(())
}

fn shell_quote_posix(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// Pull a remote host's `agentgraph.duckdb` snapshot additively via `rsync` (never passing `--delete`).
pub fn pull_remote_db_via_rsync(
    remote: &RemoteMachineSpec,
    staging_dir: &Path,
    timeout_secs: u64,
) -> anyhow::Result<PathBuf> {
    validate_ssh_target(&remote.ssh_target)?;
    std::fs::create_dir_all(staging_dir)?;
    let local_copy = staging_dir.join(format!("{}.duckdb", remote.source_id));
    let remote_src = format!(
        "{}:{}/agentgraph.duckdb",
        remote.ssh_target.trim(),
        remote.remote_out_dir.trim_end_matches('/')
    );
    let output = Command::new("rsync")
        .args([
            "-az",
            "--timeout",
            &timeout_secs.to_string(),
            "--",
            &remote_src,
            &local_copy.to_string_lossy(),
        ])
        .output()
        .context("invoking rsync (ensure rsync is installed and SSH/Tailscale key auth is configured)")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "rsync pull from '{}' failed (exit {:?}): {}",
            remote.source_id,
            output.status.code(),
            stderr.trim()
        );
    }
    Ok(local_copy)
}

// ---------------------------------------------------------------------------
// Federated Query Fallback
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedWarning {
    pub source_id: String,
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FederatedFileHistoryResult {
    pub touches: Vec<FileTouchRecord>,
    pub warnings: Vec<FederatedWarning>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FederatedSessionsResult {
    pub sessions: Vec<SessionSummaryRecord>,
    pub warnings: Vec<FederatedWarning>,
}

/// Narrow federated RPC abstraction for querying remote hosts over SSH/Tailscale without shell interpolation.
pub trait RemoteQueryClient: Send + Sync {
    fn query_file_history(
        &self,
        remote: &RemoteMachineSpec,
        path: &str,
        observed_only: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<FileTouchRecord>>;

    fn query_sessions(
        &self,
        remote: &RemoteMachineSpec,
        filter: &SessionFilter,
    ) -> anyhow::Result<Vec<SessionSummaryRecord>>;
}

/// Default SSH remote client calling `agent-graph` in BatchMode with bounded `ConnectTimeout`.
#[derive(Debug, Clone)]
pub struct SshRemoteClient {
    pub connect_timeout_secs: u64,
}

impl Default for SshRemoteClient {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 5,
        }
    }
}

impl RemoteQueryClient for SshRemoteClient {
    fn query_file_history(
        &self,
        remote: &RemoteMachineSpec,
        path: &str,
        observed_only: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<FileTouchRecord>> {
        validate_ssh_target(&remote.ssh_target)?;
        let bin = remote.remote_bin.as_deref().unwrap_or("agent-graph");
        validate_remote_bin(bin)?;
        let mut remote_args = vec![
            bin.to_string(),
            "file-history-json".to_string(),
            "--out".to_string(),
            remote.remote_out_dir.clone(),
            "--path".to_string(),
            path.to_string(),
            "--limit".to_string(),
            limit.to_string(),
        ];
        if !observed_only {
            remote_args.push("--include-inferred".to_string());
        }
        let remote_cmd: String = remote_args
            .iter()
            .map(|a| shell_quote_posix(a))
            .collect::<Vec<_>>()
            .join(" ");
        let out = Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                &format!("ConnectTimeout={}", self.connect_timeout_secs),
                "--",
                remote.ssh_target.trim(),
                &remote_cmd,
            ])
            .output()
            .with_context(|| format!("running ssh batch query against {}", remote.source_id))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!(
                "ssh federated query to '{}' failed: {}",
                remote.source_id,
                err.trim()
            );
        }
        serde_json::from_slice(&out.stdout)
            .with_context(|| format!("parsing federated JSON response from {}", remote.source_id))
    }

    fn query_sessions(
        &self,
        remote: &RemoteMachineSpec,
        filter: &SessionFilter,
    ) -> anyhow::Result<Vec<SessionSummaryRecord>> {
        validate_ssh_target(&remote.ssh_target)?;
        let bin = remote.remote_bin.as_deref().unwrap_or("agent-graph");
        validate_remote_bin(bin)?;
        let mut remote_args = vec![
            bin.to_string(),
            "sessions-json".to_string(),
            "--out".to_string(),
            remote.remote_out_dir.clone(),
            "--limit".to_string(),
            filter.limit.to_string(),
            "--offset".to_string(),
            filter.offset.to_string(),
        ];
        if let Some(ref prefix) = filter.project_prefix {
            remote_args.push("--project-prefix".to_string());
            remote_args.push(prefix.clone());
        }
        if let Some(ref agent) = filter.agent {
            remote_args.push("--agent".to_string());
            remote_args.push(agent.clone());
        }
        if filter.include_subagents {
            remote_args.push("--include-subagents".to_string());
        }
        if filter.include_pruned {
            remote_args.push("--include-pruned".to_string());
        }
        let remote_cmd: String = remote_args
            .iter()
            .map(|a| shell_quote_posix(a))
            .collect::<Vec<_>>()
            .join(" ");
        let out = Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                &format!("ConnectTimeout={}", self.connect_timeout_secs),
                "--",
                remote.ssh_target.trim(),
                &remote_cmd,
            ])
            .output()
            .with_context(|| format!("running ssh session query against {}", remote.source_id))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!(
                "ssh federated query to '{}' failed: {}",
                remote.source_id,
                err.trim()
            );
        }
        serde_json::from_slice(&out.stdout)
            .with_context(|| format!("parsing federated sessions JSON from {}", remote.source_id))
    }
}

/// Merge local `file_history` with remote fallbacks via `client`, returning partial results
/// plus a structured warning if any remote machine is unreachable or fails.
type TouchDedupKey = (String, Option<String>, Option<String>, String, String);

pub fn federated_file_history(
    local_store: &dyn Store,
    cfg: &ProvenanceConfig,
    remotes: &[RemoteMachineSpec],
    client: &dyn RemoteQueryClient,
    query: &FileHistoryQuery,
) -> anyhow::Result<FederatedFileHistoryResult> {
    let mut touches = local_store.file_history(query)?;
    let mut seen: BTreeSet<TouchDedupKey> = touches
        .iter()
        .map(|t| {
            (
                t.session_id.clone(),
                t.call_id.clone(),
                t.step_id.clone(),
                path_key(&t.path_key),
                t.op.clone(),
            )
        })
        .collect();

    let mut warnings = Vec::new();
    let expected_key = path_key(&query.path_key);

    for remote in remotes {
        if let Some(ref wanted_src) = query.source_id
            && wanted_src != &remote.source_id
        {
            continue;
        }
        let remote_path = cfg.reverse_map_path(&remote.source_id, &query.path_key);
        match client.query_file_history(remote, &remote_path, query.observed_only, query.limit) {
            Ok(remote_touches) => {
                for mut t in remote_touches {
                    let mapped =
                        cfg.resolve_logical_path(&remote.source_id, Some(&t.agent), &t.path);
                    let mapped_key = path_key(&mapped);
                    if mapped_key != expected_key {
                        continue;
                    }
                    t.path = mapped;
                    t.path_key = mapped_key.clone();
                    if t.source_id.is_none() {
                        t.source_id = Some(remote.source_id.clone());
                    }
                    let dedup_key = (
                        t.session_id.clone(),
                        t.call_id.clone(),
                        t.step_id.clone(),
                        mapped_key,
                        t.op.clone(),
                    );
                    if seen.insert(dedup_key) {
                        touches.push(t);
                    }
                }
            }
            Err(err) => {
                warnings.push(FederatedWarning {
                    source_id: remote.source_id.clone(),
                    status: "unreachable".to_string(),
                    message: err.to_string(),
                });
            }
        }
    }

    touches.sort_by(|a, b| {
        b.ts.cmp(&a.ts)
            .then_with(|| a.session_id.cmp(&b.session_id))
            .then_with(|| a.step_id.cmp(&b.step_id))
    });
    touches.truncate(query.limit);

    Ok(FederatedFileHistoryResult { touches, warnings })
}

fn project_matches_prefix(project: Option<&str>, prefix: &str) -> bool {
    let Some(proj) = project else {
        return false;
    };
    let Some(p_norm) = normalize_path(Some(prefix)) else {
        return false;
    };
    let Some(c_norm) = normalize_path(Some(proj)) else {
        return false;
    };
    let case_insensitive = looks_windows_drive_path(&p_norm) || looks_windows_drive_path(&c_norm);
    match_prefix(&p_norm, &c_norm, case_insensitive).is_some()
}

/// Merge local `list_sessions` with remote fallbacks via `client`, returning partial results
/// plus warnings when a remote machine is unavailable.
pub fn federated_list_sessions(
    local_store: &dyn Store,
    cfg: &ProvenanceConfig,
    remotes: &[RemoteMachineSpec],
    client: &dyn RemoteQueryClient,
    filter: &SessionFilter,
) -> anyhow::Result<FederatedSessionsResult> {
    let window_end = filter.offset.saturating_add(filter.limit);
    let local_filter = SessionFilter {
        limit: window_end,
        offset: 0,
        ..filter.clone()
    };
    let mut sessions = local_store.list_sessions(&local_filter)?;
    let mut seen_ids: BTreeSet<String> = sessions.iter().map(|s| s.session_id.clone()).collect();
    let mut warnings = Vec::new();

    // When `project_prefix` is requested, pull un-prefixed candidate sessions from remotes and
    // apply the prefix predicate *after* cross-machine logical-path and worktree mapping so both
    // matching remote worktrees are discovered and unrelated projects never pass through.
    let remote_limit = if filter.project_prefix.is_some() {
        window_end.saturating_mul(20).max(2000)
    } else {
        window_end
    };
    let remote_filter = SessionFilter {
        project_prefix: None,
        limit: remote_limit,
        offset: 0,
        ..filter.clone()
    };

    for remote in remotes {
        if let Some(ref wanted_src) = filter.source_id
            && wanted_src != &remote.source_id
        {
            continue;
        }
        match client.query_sessions(remote, &remote_filter) {
            Ok(remote_sessions) => {
                for mut s in remote_sessions {
                    let eff_source = s
                        .source_id
                        .as_deref()
                        .filter(|id| !id.is_empty() && *id != "local")
                        .unwrap_or(&remote.source_id)
                        .to_string();
                    s.source_id = Some(eff_source.clone());
                    if s.source_kind.as_deref().is_none_or(str::is_empty) {
                        s.source_kind = Some("remote".to_string());
                    }
                    if s.workspace_original.is_none() {
                        s.workspace_original = s.project.clone();
                    }
                    if let Some(ref proj) = s.project {
                        let mapped = cfg.resolve_logical_path(&eff_source, Some(&s.agent), proj);
                        s.project = Some(mapped);
                    }
                    if let Some(ref wanted_prefix) = filter.project_prefix
                        && !project_matches_prefix(s.project.as_deref(), wanted_prefix)
                    {
                        continue;
                    }
                    if seen_ids.insert(s.session_id.clone()) {
                        sessions.push(s);
                    }
                }
            }
            Err(err) => {
                warnings.push(FederatedWarning {
                    source_id: remote.source_id.clone(),
                    status: "unreachable".to_string(),
                    message: err.to_string(),
                });
            }
        }
    }

    sessions.sort_by(|a, b| {
        b.ended_at
            .as_deref()
            .or(b.started_at.as_deref())
            .cmp(&a.ended_at.as_deref().or(a.started_at.as_deref()))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    let sessions = sessions
        .into_iter()
        .skip(filter.offset)
        .take(filter.limit)
        .collect();

    Ok(FederatedSessionsResult { sessions, warnings })
}

// ---------------------------------------------------------------------------
// Per-source Stats & Timeline Query
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatsRow {
    pub source_id: String,
    pub source_kind: String,
    pub sessions: i64,
    pub steps: i64,
    pub tool_calls: i64,
    pub agents: Vec<String>,
    pub first_at: Option<String>,
    pub last_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTimelineRow {
    pub day: String,
    pub source_id: String,
    pub sessions: i64,
    pub steps: i64,
    pub tool_calls: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatsReport {
    pub by_source: Vec<SourceStatsRow>,
    pub timeline: Vec<SourceTimelineRow>,
}

/// Query per-source summary stats and optional daily timeline from `db_path`.
pub fn read_source_stats(
    db_path: &Path,
    source_filter: Option<&str>,
    include_timeline: bool,
) -> anyhow::Result<SourceStatsReport> {
    if !db_path.exists() {
        bail!("database not found: {}", db_path.display());
    }
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    let has_prov = con_has_provenance(&con)?;
    let src_id_expr = if has_prov {
        "coalesce(source_id, 'local')"
    } else {
        "'local'"
    };
    let src_kind_expr = if has_prov {
        "coalesce(source_kind, 'local')"
    } else {
        "'local'"
    };

    let sql = format!(
        "SELECT {src_id_expr} AS src_id, \
                any_value({src_kind_expr}) AS src_kind, \
                count(*)::BIGINT, \
                coalesce(sum(n_steps), 0)::BIGINT, \
                coalesce(sum(n_tool_calls), 0)::BIGINT, \
                string_agg(DISTINCT agent, ','), \
                min(started_at)::VARCHAR, \
                max(ended_at)::VARCHAR \
         FROM sessions \
         WHERE (? IS NULL OR {src_id_expr} = ?) \
         GROUP BY src_id \
         ORDER BY count(*) DESC, src_id ASC"
    );
    let mut by_source = Vec::new();
    {
        let mut stmt = con.prepare(&sql)?;
        let src_val = source_filter.map(|s| DuckValue::Text(s.to_string())).unwrap_or(DuckValue::Null);
        let mut rows = stmt.query([src_val.clone(), src_val])?;
        while let Some(r) = rows.next()? {
            let csv: Option<String> = r.get(5)?;
            let mut agents: Vec<String> = csv
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            agents.sort();
            by_source.push(SourceStatsRow {
                source_id: r.get(0)?,
                source_kind: r.get(1)?,
                sessions: r.get(2)?,
                steps: r.get(3)?,
                tool_calls: r.get(4)?,
                agents,
                first_at: r.get(6)?,
                last_at: r.get(7)?,
            });
        }
    }

    let mut timeline = Vec::new();
    if include_timeline {
        let tl_sql = format!(
            "SELECT coalesce(started_at, ended_at)::DATE::VARCHAR AS day, \
                    {src_id_expr} AS src_id, \
                    count(*)::BIGINT, \
                    coalesce(sum(n_steps), 0)::BIGINT, \
                    coalesce(sum(n_tool_calls), 0)::BIGINT \
             FROM sessions \
             WHERE coalesce(started_at, ended_at) IS NOT NULL \
               AND (? IS NULL OR {src_id_expr} = ?) \
             GROUP BY day, src_id \
             ORDER BY day DESC, src_id ASC \
             LIMIT 90"
        );
        let mut stmt = con.prepare(&tl_sql)?;
        let src_val = source_filter.map(|s| DuckValue::Text(s.to_string())).unwrap_or(DuckValue::Null);
        let mut rows = stmt.query([src_val.clone(), src_val])?;
        while let Some(r) = rows.next()? {
            timeline.push(SourceTimelineRow {
                day: r.get(0)?,
                source_id: r.get(1)?,
                sessions: r.get(2)?,
                steps: r.get(3)?,
                tool_calls: r.get(4)?,
            });
        }
    }

    Ok(SourceStatsReport {
        by_source,
        timeline,
    })
}
