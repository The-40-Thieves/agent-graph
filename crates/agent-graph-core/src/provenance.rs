//! Multi-machine provenance, path and worktree mapping, additive sync (without deletes),
//! federated query fallback with partial warnings, and per-source stats.

use crate::host::{FileHistoryQuery, FileTouchRecord, SessionFilter, SessionSummaryRecord, Store};
use crate::model::{
    Emit, FileTouchRow, SessionRow, StepRow, TOUCH_SCOPE_EPHEMERAL, TOUCH_SCOPE_OTHER,
    TOUCH_SCOPE_REPO, TokenUsage, ToolCallRow,
};
use crate::paths::{normalize_path, path_key};
use crate::store::{
    con_has_provenance, has_provenance_columns, load_full, load_incremental, migrate_in_place,
    open_duckdb_readonly_resilient,
};
use anyhow::{Context, bail};
use chrono::NaiveDateTime;
use duckdb::{AccessMode, Config, Connection, types::Value as DuckValue};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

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

/// Optional DuckLake shared-catalog configuration loaded from `machines.json`,
/// environment variables (`AGENT_GRAPH_DUCKLAKE_*`), or CLI flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuckLakeConfig {
    pub catalog_uri: String,
    pub data_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default)]
    pub read_only: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ducklake: Option<DuckLakeConfig>,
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
        crate::hex_lower(&hasher.finalize())
            .chars()
            .take(16)
            .collect()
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
        let repo_root =
            normalize_path(Some(repo_root_raw)).unwrap_or_else(|| repo_root_raw.to_string());
        let wt_norm = normalize_path(Some(&ancestor.to_string_lossy()))?;
        let rel = orig.strip_prefix(ancestor).ok().and_then(|r| {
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

/// Whether a path sits in a root that does not outlive the work done in it:
/// a Codex worktree or dated workspace, or a temp directory. Git worktrees
/// are found by [`ProvenanceConfig::resolve_worktree_to_repo`] instead.
fn is_ephemeral_path(norm_path: &str) -> bool {
    static DATED: OnceLock<Regex> = OnceLock::new();
    let lower = format!("{}/", norm_path.to_lowercase());
    let dated = DATED.get_or_init(|| {
        Regex::new(r"/documents/codex/\d{4}-\d{2}-\d{2}[^/]*/").expect("valid regex")
    });
    if lower.contains("/.codex/worktrees/") || dated.is_match(&lower) {
        return true;
    }
    if ["/tmp/", "/private/tmp/", "/var/tmp/", "/var/folders/"]
        .iter()
        .any(|p| lower.starts_with(p))
        || lower.contains("/appdata/local/temp/")
    {
        return true;
    }
    normalize_path(Some(&std::env::temp_dir().to_string_lossy()))
        .is_some_and(|t| lower.starts_with(&format!("{}/", t.to_lowercase())))
}

/// The nearest ancestor of `norm_path` holding a `.git`, on this machine.
/// `cache` remembers each directory looked at, so a session's touches walk
/// the tree once.
fn repo_root_on_disk(
    norm_path: &str,
    cache: &mut HashMap<String, Option<String>>,
) -> Option<String> {
    let mut visited = Vec::new();
    let mut found = None;
    for dir in Path::new(norm_path).ancestors().skip(1) {
        if dir.as_os_str().is_empty() {
            break;
        }
        let key = dir.to_string_lossy().into_owned();
        if let Some(hit) = cache.get(&key) {
            found.clone_from(hit);
            break;
        }
        visited.push(key.clone());
        if dir.join(".git").exists() {
            found = normalize_path(Some(&key));
            break;
        }
    }
    for k in visited {
        cache.insert(k, found.clone());
    }
    found
}

/// `path` relative to `root`, `/`-separated, when it lies strictly under
/// it. Folders are compared ignoring case and the rest is taken from `path`
/// as written, so a name whose lower case differs in length keeps its form.
fn path_under(root: &str, path: &str) -> Option<String> {
    let root: Vec<&str> = root.split('/').filter(|s| !s.is_empty()).collect();
    let path: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if path.len() <= root.len()
        || !root
            .iter()
            .zip(&path)
            .all(|(r, p)| r.to_lowercase() == p.to_lowercase())
    {
        return None;
    }
    Some(path[root.len()..].join("/"))
}

/// Mark where `ft` happened and fill its repository columns. `ft.path` is
/// still the path as recorded; `mapped` is the logical path it becomes.
///
/// A folded worktree is ephemeral and keeps its main checkout as the repo,
/// so its key matches a touch of the same file there. Otherwise a `.git` on
/// disk makes it a repo touch, even inside a temp directory. A row pulled
/// from another machine keeps the repo and scope it arrived with when this
/// machine cannot tell.
fn scope_touch(
    cfg: &ProvenanceConfig,
    source_id: &str,
    agent: Option<&str>,
    ft: &mut FileTouchRow,
    mapped: &str,
    repo_cache: &mut HashMap<String, Option<String>>,
) {
    let recorded = ft.path_original.clone().unwrap_or_else(|| ft.path.clone());
    let prior_scope = ft.touch_scope.take();
    let prior_root = ft.repo_root.take();
    let folded = cfg
        .resolve_worktree_to_repo(&recorded)
        .or_else(|| cfg.resolve_worktree_to_repo(mapped))
        .map(|(_, root)| root);

    let (scope, root) = if let Some(root) = folded {
        (
            TOUCH_SCOPE_EPHEMERAL,
            Some(cfg.resolve_logical_path(source_id, agent, &root)),
        )
    } else if let Some(root) = repo_root_on_disk(mapped, repo_cache) {
        (TOUCH_SCOPE_REPO, Some(root))
    } else if let Some(root) = prior_root {
        // Before the temp-path rule: a repository the source machine found
        // stays one here, even when its checkout is not on this machine.
        let scope = match prior_scope.as_deref() {
            Some(TOUCH_SCOPE_EPHEMERAL) => TOUCH_SCOPE_EPHEMERAL,
            _ => TOUCH_SCOPE_REPO,
        };
        (
            scope,
            Some(cfg.resolve_logical_path(source_id, agent, &root)),
        )
    } else if is_ephemeral_path(&recorded) || is_ephemeral_path(mapped) {
        (TOUCH_SCOPE_EPHEMERAL, None)
    } else {
        (TOUCH_SCOPE_OTHER, None)
    };

    ft.touch_scope = Some(scope.to_string());
    ft.repo_path = None;
    ft.repo_key = None;
    if let Some(root) = root {
        if let Some(rel) = path_under(&root, mapped) {
            ft.repo_key = Some(path_key(&format!("{root}::{rel}")));
            ft.repo_path = Some(rel.to_string());
        }
        ft.repo_root = Some(root);
    }
    if ft.path_original.is_none() {
        let recorded_norm = normalize_path(Some(&recorded)).unwrap_or_else(|| recorded.clone());
        if recorded_norm != mapped {
            ft.path_original = Some(recorded);
        }
    }
}

/// The scope and repository columns for a touch already in the store, from
/// its stored path alone: no path mappings, and no recorded path to keep.
pub(crate) fn classify_stored_touch(
    path: &str,
    repo_cache: &mut HashMap<String, Option<String>>,
) -> FileTouchRow {
    let mapped = normalize_path(Some(path)).unwrap_or_else(|| path.to_string());
    let mut ft = FileTouchRow {
        path: path.to_string(),
        ..Default::default()
    };
    scope_touch(
        &ProvenanceConfig::default(),
        "local",
        None,
        &mut ft,
        &mapped,
        repo_cache,
    );
    ft.path_original = None;
    ft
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
pub fn apply_provenance_for_pull(emit: &mut Emit, cfg: &ProvenanceConfig, pull_source_id: &str) {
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
            && s.source_id.as_deref().is_some_and(|orig| {
                !orig.is_empty() && orig != "local" && orig != default_source_id
            });

        let eff_source_id = if keep_existing {
            s.source_id
                .clone()
                .unwrap_or_else(|| default_source_id.to_string())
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
                let mapped_cur = cfg.resolve_logical_path(&eff_source_id, Some(&s.agent), cur_proj);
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

    let mut repo_cache: HashMap<String, Option<String>> = HashMap::new();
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
        let agent = agent.map(str::to_string);
        scope_touch(
            cfg,
            eff_source,
            agent.as_deref(),
            ft,
            &mapped,
            &mut repo_cache,
        );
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
    #[serde(default)]
    pub tool_calls_added: usize,
    pub file_touches_added: usize,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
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
    let model_expr = if step_cols.contains("model") {
        "model"
    } else {
        "NULL::VARCHAR"
    };
    let step_sql = format!(
        "SELECT step_id, session_id, agent, seq, prev_step_id, native_id, \
                coalesce(replay, FALSE), role, kind, ts, coalesce(text_len, 0)::BIGINT, text, {tok_expr}, \
                {model_expr} \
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
                model: r.get(18)?,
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
        // A remote store from before the scope columns has none of them.
        let scoped = column_set(&con, "file_touches")?.contains("touch_scope");
        let scope_cols = if scoped {
            "touch_scope, repo_root, path_original"
        } else {
            "NULL, NULL, NULL"
        };
        let mut stmt = con.prepare(&format!(
            "SELECT call_id, step_id, session_id, agent, path, path_key, op, \
                    collection_method, fidelity, ts, {scope_cols} \
             FROM file_touches"
        ))?;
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
                touch_scope: r.get(10)?,
                repo_root: r.get(11)?,
                path_original: r.get(12)?,
                ..Default::default()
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
    let tool_calls_added = remote_emit.tool_calls.len();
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
        tool_calls_added,
        file_touches_added,
        dry_run,
        transport: None,
    })
}

/// Transport strategy for pulling a remote host's `agentgraph.duckdb` snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyncPullTransport {
    /// Use `local-copy` for local/UNC remotes, else `rsync` with automatic OpenSSH `scp` fallback when `rsync` is missing.
    #[default]
    Auto,
    /// Require `rsync` over SSH.
    Rsync,
    /// Require OpenSSH `scp` (built into Windows 10/11, macOS, and Linux).
    Scp,
    /// Copy directly from a local filesystem path, SMB/UNC share, or mounted SSHFS/NFS drive.
    LocalCopy,
}

impl SyncPullTransport {
    /// Canonical lowercase CLI/JSON identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rsync => "rsync",
            Self::Scp => "scp",
            Self::LocalCopy => "local-copy",
        }
    }

    /// Parse a CLI or config transport selector.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "rsync" => Ok(Self::Rsync),
            "scp" => Ok(Self::Scp),
            "local-copy" | "local_copy" | "local" | "copy" => Ok(Self::LocalCopy),
            other => bail!(
                "unknown sync-pull transport '{other}' (expected auto, rsync, scp, or local-copy)"
            ),
        }
    }
}

/// Result of fetching a remote snapshot DB into staging storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledRemoteDb {
    pub local_copy: PathBuf,
    pub transport_used: SyncPullTransport,
}

/// Validate that `source_id` is safe as a file stem and provenance identifier.
pub fn validate_source_id(source_id: &str) -> anyhow::Result<()> {
    let trimmed = source_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("invalid source_id '{source_id}'");
    }
    Ok(())
}

fn validate_local_out_dir(dir: &str) -> anyhow::Result<()> {
    let trimmed = dir.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        bail!("invalid remote_out_dir '{dir}'");
    }
    Ok(())
}

fn validate_remote_out_dir_for_ssh(dir: &str) -> anyhow::Result<()> {
    let trimmed = dir.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || matches!(c, '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>')
        })
    {
        bail!("invalid remote_out_dir for SSH transport '{dir}'");
    }
    Ok(())
}

fn run_command_with_timeout(
    cmd: &mut Command,
    timeout_secs: u64,
    label: &str,
) -> std::io::Result<std::process::Output> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let limit = Duration::from_secs(timeout_secs.max(1));
    let start = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if start.elapsed() >= limit => {
                #[cfg(unix)]
                {
                    let _ = Command::new("kill")
                        .args(["-9", &format!("-{pid}")])
                        .status();
                }
                #[cfg(windows)]
                {
                    let _ = Command::new("taskkill")
                        .args(["/T", "/F", "/PID", &pid.to_string()])
                        .output();
                }
                let _ = child.kill();
                let _ = child.wait();
                // Bounded drain so any orphaned descendant holding a pipe cannot wedge timeout return.
                let _ = out_rx.recv_timeout(Duration::from_millis(250));
                let _ = err_rx.recv_timeout(Duration::from_millis(250));
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("{label} timed out after {}s", limit.as_secs()),
                ));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };

    let stdout = out_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or_default();
    let stderr = err_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn pull_via_local_copy(
    remote: &RemoteMachineSpec,
    local_copy: &Path,
) -> anyhow::Result<PulledRemoteDb> {
    validate_local_out_dir(&remote.remote_out_dir)?;
    let raw_out = Path::new(remote.remote_out_dir.trim());
    let src_db = if raw_out.is_file()
        && raw_out
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("duckdb"))
    {
        raw_out.to_path_buf()
    } else {
        raw_out.join("agentgraph.duckdb")
    };
    if !src_db.is_file() {
        bail!(
            "local-copy pull from '{}' failed: database file not found at {}",
            remote.source_id,
            src_db.display()
        );
    }
    std::fs::copy(&src_db, local_copy)
        .with_context(|| format!("copying {} to {}", src_db.display(), local_copy.display()))?;
    Ok(PulledRemoteDb {
        local_copy: local_copy.to_path_buf(),
        transport_used: SyncPullTransport::LocalCopy,
    })
}

fn remote_ssh_db_spec(remote: &RemoteMachineSpec) -> anyhow::Result<String> {
    validate_ssh_target(&remote.ssh_target)?;
    validate_remote_out_dir_for_ssh(&remote.remote_out_dir)?;
    let trimmed_dir = remote.remote_out_dir.trim().trim_end_matches(['/', '\\']);
    let src_path = if trimmed_dir.ends_with(".duckdb") {
        trimmed_dir.to_string()
    } else {
        format!("{trimmed_dir}/agentgraph.duckdb")
    };
    Ok(format!("{}:{}", remote.ssh_target.trim(), src_path))
}

enum RsyncOutcome {
    Ok(PulledRemoteDb),
    NotFound,
}

fn try_pull_via_rsync(
    remote: &RemoteMachineSpec,
    local_copy: &Path,
    timeout_secs: u64,
) -> anyhow::Result<RsyncOutcome> {
    let remote_src = remote_ssh_db_spec(remote)?;
    let mut cmd = Command::new("rsync");
    cmd.args([
        "-az",
        "--timeout",
        &timeout_secs.max(1).to_string(),
        "--",
        &remote_src,
        &local_copy.to_string_lossy(),
    ]);
    match run_command_with_timeout(&mut cmd, timeout_secs, "rsync") {
        Ok(output) => {
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                bail!(
                    "rsync pull from '{}' failed (exit {:?}): {}",
                    remote.source_id,
                    output.status.code(),
                    stderr.trim()
                );
            }
            Ok(RsyncOutcome::Ok(PulledRemoteDb {
                local_copy: local_copy.to_path_buf(),
                transport_used: SyncPullTransport::Rsync,
            }))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(RsyncOutcome::NotFound),
        Err(err) => Err(anyhow::Error::new(err)).context(
            "invoking rsync (ensure rsync is installed and SSH/Tailscale key auth is configured)",
        ),
    }
}

fn pull_via_scp(
    remote: &RemoteMachineSpec,
    local_copy: &Path,
    timeout_secs: u64,
) -> anyhow::Result<PulledRemoteDb> {
    let remote_src = remote_ssh_db_spec(remote)?;
    let connect_timeout = timeout_secs.clamp(1, 30);
    let mut cmd = Command::new("scp");
    cmd.args([
        "-q",
        "-o",
        "BatchMode=yes",
        "-o",
        &format!("ConnectTimeout={connect_timeout}"),
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "--",
        &remote_src,
        &local_copy.to_string_lossy(),
    ]);
    let output = run_command_with_timeout(&mut cmd, timeout_secs, "scp").context(
        "invoking scp (ensure OpenSSH scp is installed and SSH/Tailscale key auth is configured)",
    )?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "scp pull from '{}' failed (exit {:?}): {}",
            remote.source_id,
            output.status.code(),
            stderr.trim()
        );
    }
    Ok(PulledRemoteDb {
        local_copy: local_copy.to_path_buf(),
        transport_used: SyncPullTransport::Scp,
    })
}

/// Pull a remote host's `agentgraph.duckdb` snapshot into `staging_dir` using the chosen transport.
///
/// With `SyncPullTransport::Auto`:
/// - `ssh_target` empty or `"local"` selects direct `LocalCopy` (including UNC/mounted paths).
/// - Otherwise tries `rsync` first and falls back to OpenSSH `scp` when `rsync` is absent
///   (e.g. stock Windows systems). Real SSH/rsync transfer errors are propagated immediately.
pub fn pull_remote_db(
    remote: &RemoteMachineSpec,
    staging_dir: &Path,
    timeout_secs: u64,
    transport: SyncPullTransport,
) -> anyhow::Result<PulledRemoteDb> {
    validate_source_id(&remote.source_id)?;
    std::fs::create_dir_all(staging_dir)?;
    let local_copy = staging_dir.join(format!("{}.duckdb", remote.source_id.trim()));
    let is_local_target = remote.ssh_target.trim().is_empty()
        || remote.ssh_target.trim().eq_ignore_ascii_case("local");

    match transport {
        SyncPullTransport::LocalCopy => pull_via_local_copy(remote, &local_copy),
        SyncPullTransport::Rsync => match try_pull_via_rsync(remote, &local_copy, timeout_secs)? {
            RsyncOutcome::Ok(pulled) => Ok(pulled),
            RsyncOutcome::NotFound => bail!(
                "rsync executable not found (install rsync or pass --transport scp / --transport auto / --transport local-copy)"
            ),
        },
        SyncPullTransport::Scp => pull_via_scp(remote, &local_copy, timeout_secs),
        SyncPullTransport::Auto => {
            if is_local_target {
                pull_via_local_copy(remote, &local_copy)
            } else {
                match try_pull_via_rsync(remote, &local_copy, timeout_secs)? {
                    RsyncOutcome::Ok(pulled) => Ok(pulled),
                    RsyncOutcome::NotFound => pull_via_scp(remote, &local_copy, timeout_secs),
                }
            }
        }
    }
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
    Ok(pull_remote_db(remote, staging_dir, timeout_secs, SyncPullTransport::Rsync)?.local_copy)
}

// ---------------------------------------------------------------------------
// Config-Driven DuckLake Shared Catalog Sync
// ---------------------------------------------------------------------------

/// Sync direction for `ducklake-sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DuckLakeSyncDirection {
    Push,
    Pull,
}

impl DuckLakeSyncDirection {
    /// Canonical lowercase CLI/JSON identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Pull => "pull",
        }
    }

    /// Parse a CLI or config sync direction.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "push" => Ok(Self::Push),
            "pull" => Ok(Self::Pull),
            other => bail!("unknown ducklake-sync direction '{other}' (expected push or pull)"),
        }
    }
}

/// Summary report emitted by `sync_ducklake_push` and `sync_ducklake_pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuckLakeSyncReport {
    pub direction: String,
    pub catalog_uri_redacted: String,
    pub data_path_redacted: String,
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub sessions_synced: usize,
    pub steps_synced: usize,
    pub tool_calls_synced: usize,
    pub file_touches_synced: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_report: Option<SyncPullReport>,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run_scope: Option<String>,
}

/// Redact credentials (`://user:pass@`, quoted/unquoted `password=...`, bearer tokens) from a DuckLake URI or error message.
#[must_use]
pub fn redact_ducklake_uri(raw: &str) -> String {
    static RE_USER_PASS: OnceLock<Regex> = OnceLock::new();
    static RE_KV_PASS: OnceLock<Regex> = OnceLock::new();

    let (base, _) = crate::redact::redact(raw);
    let user_pass = RE_USER_PASS.get_or_init(|| {
        Regex::new(r"(://[^:/\s@]+:)([^@/\s]+)(@)").expect("valid user:pass uri redaction regex")
    });
    let after_up = user_pass.replace_all(&base, "${1}<REDACTED>${3}");
    let kv_pass = RE_KV_PASS.get_or_init(|| {
        Regex::new(
            r#"(?i)(password|passwd|pwd|secret|token)(\s*=\s*)(?:'(?:\\.|''|[^'])*'|"(?:\\.|[^"])*"|[^\s;'&)]+)"#,
        )
        .expect("valid key=secret redaction regex")
    });
    kv_pass
        .replace_all(&after_up, "${1}${2}<REDACTED>")
        .into_owned()
}

fn sql_quote_literal(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

fn validate_sql_identifier(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        bail!("ducklake schema name cannot be empty");
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!("invalid ducklake SQL schema identifier '{trimmed}'");
    }
    Ok(trimmed.to_string())
}

fn validate_ducklake_config(cfg: &DuckLakeConfig) -> anyhow::Result<(String, String, String)> {
    let raw_uri = cfg.catalog_uri.trim();
    if raw_uri.is_empty() || raw_uri.chars().any(|c| c == '\0' || c.is_control()) {
        bail!("ducklake catalog_uri is missing or contains control characters");
    }
    let attach_uri = if raw_uri.starts_with("ducklake:") {
        raw_uri.to_string()
    } else {
        format!("ducklake:{raw_uri}")
    };

    let data_path = cfg.data_path.trim();
    if data_path.is_empty() || data_path.chars().any(|c| c == '\0' || c.is_control()) {
        bail!("ducklake data_path is missing or contains control characters");
    }

    let schema = match cfg.schema.as_deref() {
        Some(s) if !s.trim().is_empty() => validate_sql_identifier(s)?,
        _ => "main".to_string(),
    };
    Ok((attach_uri, data_path.to_string(), schema))
}

/// Resolve DuckLake configuration with precedence: CLI flags -> environment -> `machines.json`.
pub fn resolve_ducklake_config(
    prov: &ProvenanceConfig,
    cli_catalog: Option<&str>,
    cli_data_path: Option<&str>,
    cli_schema: Option<&str>,
    read_only: bool,
) -> anyhow::Result<DuckLakeConfig> {
    let env_catalog = std::env::var("AGENT_GRAPH_DUCKLAKE_CATALOG_URI")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_data_path = std::env::var("AGENT_GRAPH_DUCKLAKE_DATA_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_schema = std::env::var("AGENT_GRAPH_DUCKLAKE_SCHEMA")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let catalog_uri = cli_catalog
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(env_catalog)
        .or_else(|| prov.ducklake.as_ref().map(|d| d.catalog_uri.clone()))
        .context("missing DuckLake catalog URI (--catalog, AGENT_GRAPH_DUCKLAKE_CATALOG_URI, or machines.json ducklake.catalog_uri)")?;

    let data_path = cli_data_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(env_data_path)
        .or_else(|| prov.ducklake.as_ref().map(|d| d.data_path.clone()))
        .context("missing DuckLake data path (--data-path, AGENT_GRAPH_DUCKLAKE_DATA_PATH, or machines.json ducklake.data_path)")?;

    let schema = cli_schema
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(env_schema)
        .or_else(|| prov.ducklake.as_ref().and_then(|d| d.schema.clone()));

    let ro = read_only || prov.ducklake.as_ref().is_some_and(|d| d.read_only);
    Ok(DuckLakeConfig {
        catalog_uri,
        data_path,
        schema,
        read_only: ro,
    })
}

fn attach_ducklake(
    con: &Connection,
    attach_uri: &str,
    data_path: &str,
    read_only: bool,
) -> anyhow::Result<()> {
    let ro_opt = if read_only { ", READ_ONLY" } else { "" };
    let sql = format!(
        "INSTALL ducklake; LOAD ducklake; ATTACH {} AS lake (DATA_PATH {}{});",
        sql_quote_literal(attach_uri),
        sql_quote_literal(data_path),
        ro_opt
    );
    con.execute_batch(&sql).map_err(|e| {
        anyhow::anyhow!(
            "attaching DuckLake catalog: {}",
            redact_ducklake_uri(&e.to_string())
        )
    })
}

fn ensure_ducklake_tables(con: &Connection, schema: &str) -> anyhow::Result<()> {
    let ddl = format!(
        "CREATE SCHEMA IF NOT EXISTS lake.{schema};
        CREATE TABLE IF NOT EXISTS lake.{schema}.sessions (
            session_id VARCHAR,
            thread_id VARCHAR,
            agent VARCHAR,
            source_path VARCHAR,
            title VARCHAR,
            started_at TIMESTAMP,
            ended_at TIMESTAMP,
            project VARCHAR,
            project_key VARCHAR,
            git_branch VARCHAR,
            model VARCHAR,
            parent_session_id VARCHAR,
            is_subagent BOOLEAN,
            n_steps BIGINT,
            n_tool_calls BIGINT,
            cli_version VARCHAR,
            source_pruned BOOLEAN,
            source_id VARCHAR,
            source_kind VARCHAR,
            workspace_original VARCHAR
        );
        CREATE TABLE IF NOT EXISTS lake.{schema}.steps (
            step_id VARCHAR,
            session_id VARCHAR,
            agent VARCHAR,
            seq BIGINT,
            prev_step_id VARCHAR,
            native_id VARCHAR,
            replay BOOLEAN,
            role VARCHAR,
            kind VARCHAR,
            ts TIMESTAMP,
            text_len BIGINT,
            text VARCHAR,
            input_tokens BIGINT,
            output_tokens BIGINT,
            cache_write_tokens BIGINT,
            cache_read_tokens BIGINT,
            cost_usd DOUBLE,
            cost_source VARCHAR,
            model VARCHAR
        );
        ALTER TABLE lake.{schema}.steps ADD COLUMN IF NOT EXISTS model VARCHAR;
        CREATE TABLE IF NOT EXISTS lake.{schema}.tool_calls (
            call_id VARCHAR,
            native_call_id VARCHAR,
            step_id VARCHAR,
            session_id VARCHAR,
            agent VARCHAR,
            tool_class VARCHAR,
            raw_tool VARCHAR,
            ts TIMESTAMP,
            ok BOOLEAN,
            nested BOOLEAN,
            arg_digest VARCHAR,
            arg_preview VARCHAR
        );
        CREATE TABLE IF NOT EXISTS lake.{schema}.file_touches (
            call_id VARCHAR,
            step_id VARCHAR,
            session_id VARCHAR,
            agent VARCHAR,
            path VARCHAR,
            path_key VARCHAR,
            op VARCHAR,
            collection_method VARCHAR,
            fidelity VARCHAR,
            ts TIMESTAMP
        );"
    );
    con.execute_batch(&ddl).map_err(|e| {
        anyhow::anyhow!(
            "ensuring DuckLake schema tables: {}",
            redact_ducklake_uri(&e.to_string())
        )
    })
}

fn count_local_push_scope(
    con: &Connection,
    source_id_filter: Option<&str>,
) -> anyhow::Result<(usize, usize, usize, usize)> {
    let has_prov = con_has_provenance(con)?;
    let where_sessions = if has_prov && source_id_filter.is_some() {
        "WHERE coalesce(source_id, 'local') = ?"
    } else {
        ""
    };
    let sessions_sql = format!("SELECT count(*)::BIGINT FROM sessions {where_sessions}");
    let sessions_count: i64 = if !where_sessions.is_empty() {
        con.query_row(&sessions_sql, [source_id_filter.unwrap_or("")], |r| {
            r.get(0)
        })?
    } else {
        if let Some(filter) = source_id_filter
            && filter != "local"
        {
            return Ok((0, 0, 0, 0));
        }
        con.query_row(&sessions_sql, [], |r| r.get(0))?
    };

    let count_child = |table: &str| -> anyhow::Result<usize> {
        let sql = if !where_sessions.is_empty() {
            format!(
                "SELECT count(*)::BIGINT FROM {table} WHERE session_id IN (SELECT session_id FROM sessions WHERE coalesce(source_id, 'local') = ?)"
            )
        } else {
            format!("SELECT count(*)::BIGINT FROM {table}")
        };
        let n: i64 = if !where_sessions.is_empty() {
            con.query_row(&sql, [source_id_filter.unwrap_or("")], |r| r.get(0))?
        } else {
            con.query_row(&sql, [], |r| r.get(0))?
        };
        Ok(usize::try_from(n.max(0)).unwrap_or(0))
    };

    Ok((
        usize::try_from(sessions_count.max(0)).unwrap_or(0),
        count_child("steps")?,
        count_child("tool_calls")?,
        count_child("file_touches")?,
    ))
}

/// Additively push local sessions/steps/calls/touches into a configured DuckLake catalog.
///
/// Existing sessions from other machines (`source_id`) in DuckLake are never deleted;
/// sessions are inserted when absent or replaced only when local `n_steps` / `n_tool_calls` grew.
pub fn sync_ducklake_push(
    local_db: &Path,
    dl_cfg: &DuckLakeConfig,
    source_id_filter: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<DuckLakeSyncReport> {
    if dl_cfg.read_only {
        bail!("ducklake configuration is marked read_only; push is disabled");
    }
    let (attach_uri, data_path, schema) = validate_ducklake_config(dl_cfg)?;
    if let Some(src) = source_id_filter {
        validate_source_id(src)?;
    }
    if !local_db.exists() {
        bail!("local database not found: {}", local_db.display());
    }

    let ro_con = open_duckdb_readonly_resilient(local_db)?;
    let has_prov = con_has_provenance(&ro_con)?;
    let (sessions_synced, steps_synced, tool_calls_synced, file_touches_synced) =
        count_local_push_scope(&ro_con, source_id_filter)?;
    let step_cols = column_set(&ro_con, "steps")?;
    drop(ro_con);

    let catalog_uri_redacted = redact_ducklake_uri(&attach_uri);
    let data_path_redacted = redact_ducklake_uri(&data_path);

    if dry_run || sessions_synced == 0 {
        return Ok(DuckLakeSyncReport {
            direction: DuckLakeSyncDirection::Push.as_str().to_string(),
            catalog_uri_redacted,
            data_path_redacted,
            schema,
            source_id: source_id_filter.map(ToString::to_string),
            sessions_synced,
            steps_synced,
            tool_calls_synced,
            file_touches_synced,
            pull_report: None,
            dry_run,
            dry_run_scope: if dry_run {
                Some("local_inventory".to_string())
            } else {
                None
            },
        });
    }

    let con = Connection::open_in_memory()?;
    let local_str = local_db.to_string_lossy().into_owned();
    con.execute_batch(&format!(
        "ATTACH {} AS local_src (READ_ONLY);",
        sql_quote_literal(&local_str)
    ))?;
    attach_ducklake(&con, &attach_uri, &data_path, false)?;
    ensure_ducklake_tables(&con, &schema)?;

    let src_id_expr = if has_prov {
        "coalesce(s.source_id, 'local')"
    } else {
        "'local'"
    };
    let src_kind_expr = if has_prov {
        "coalesce(s.source_kind, 'local')"
    } else {
        "'local'"
    };
    let ws_orig_expr = if has_prov {
        "coalesce(s.workspace_original, s.project)"
    } else {
        "s.project"
    };
    let pruned_expr = if has_prov {
        "coalesce(s.source_pruned, FALSE)"
    } else {
        "FALSE"
    };

    let step_extra = if step_cols.contains("input_tokens") {
        let cost = if step_cols.contains("cost_usd") && step_cols.contains("cost_source") {
            "st.cost_usd, st.cost_source"
        } else {
            "NULL::DOUBLE, NULL::VARCHAR"
        };
        format!(
            "st.input_tokens, st.output_tokens, st.cache_write_tokens, st.cache_read_tokens, {cost}"
        )
    } else {
        "NULL::BIGINT, NULL::BIGINT, NULL::BIGINT, NULL::BIGINT, NULL::DOUBLE, NULL::VARCHAR"
            .to_string()
    };
    // `model` comes last: lakes made before it existed get it appended by
    // ALTER TABLE, so the positional INSERT lines up either way.
    let step_model = if step_cols.contains("model") {
        "st.model"
    } else {
        "NULL::VARCHAR"
    };
    let step_extra = format!("{step_extra}, {step_model}");

    let candidate_where = match source_id_filter {
        Some(sid) if has_prov => format!(
            "WHERE coalesce(s.source_id, 'local') = {}
               AND (
                   r.session_id IS NULL
                   OR coalesce(s.n_steps, 0) > coalesce(r.n_steps, 0)
                   OR (coalesce(s.n_steps, 0) = coalesce(r.n_steps, 0) AND coalesce(s.n_tool_calls, 0) > coalesce(r.n_tool_calls, 0))
               )",
            sql_quote_literal(sid)
        ),
        _ => "WHERE (
                   r.session_id IS NULL
                   OR coalesce(s.n_steps, 0) > coalesce(r.n_steps, 0)
                   OR (coalesce(s.n_steps, 0) = coalesce(r.n_steps, 0) AND coalesce(s.n_tool_calls, 0) > coalesce(r.n_tool_calls, 0))
               )".to_string(),
    };

    let tx_sql = format!(
        "BEGIN TRANSACTION;
         CREATE TEMP TABLE _push_candidates AS
         SELECT s.session_id, {src_id_expr} AS src_id
         FROM local_src.sessions s
         LEFT JOIN lake.{schema}.sessions r
           ON r.session_id = s.session_id
          AND coalesce(r.source_id, 'local') = {src_id_expr}
         {candidate_where};
         DELETE FROM lake.{schema}.sessions r
         WHERE EXISTS (
             SELECT 1 FROM _push_candidates c
             WHERE c.session_id = r.session_id
               AND c.src_id = coalesce(r.source_id, 'local')
         );
         DELETE FROM lake.{schema}.file_touches ft
         WHERE ft.session_id IN (SELECT session_id FROM _push_candidates)
           AND NOT EXISTS (SELECT 1 FROM lake.{schema}.sessions r WHERE r.session_id = ft.session_id);
         DELETE FROM lake.{schema}.tool_calls tc
         WHERE tc.session_id IN (SELECT session_id FROM _push_candidates)
           AND NOT EXISTS (SELECT 1 FROM lake.{schema}.sessions r WHERE r.session_id = tc.session_id);
         DELETE FROM lake.{schema}.steps st
         WHERE st.session_id IN (SELECT session_id FROM _push_candidates)
           AND NOT EXISTS (SELECT 1 FROM lake.{schema}.sessions r WHERE r.session_id = st.session_id);
         INSERT INTO lake.{schema}.sessions
         SELECT s.session_id, s.thread_id, s.agent, s.source_path, s.title, s.started_at, s.ended_at,
                s.project, s.project_key, s.git_branch, s.model, s.parent_session_id,
                coalesce(s.is_subagent, FALSE), coalesce(s.n_steps, 0), coalesce(s.n_tool_calls, 0),
                s.cli_version, {pruned_expr}, {src_id_expr}, {src_kind_expr}, {ws_orig_expr}
         FROM local_src.sessions s
         WHERE EXISTS (
             SELECT 1 FROM _push_candidates c
             WHERE c.session_id = s.session_id AND c.src_id = {src_id_expr}
         );
         INSERT INTO lake.{schema}.steps
         SELECT st.step_id, st.session_id, st.agent, st.seq, st.prev_step_id, st.native_id,
                coalesce(st.replay, FALSE), st.role, st.kind, st.ts, coalesce(st.text_len, 0), st.text,
                {step_extra}
         FROM local_src.steps st
         WHERE st.session_id IN (SELECT session_id FROM _push_candidates)
           AND st.step_id NOT IN (SELECT step_id FROM lake.{schema}.steps);
         INSERT INTO lake.{schema}.tool_calls
         SELECT tc.call_id, tc.native_call_id, tc.step_id, tc.session_id, tc.agent,
                tc.tool_class, tc.raw_tool, tc.ts, tc.ok, coalesce(tc.nested, FALSE),
                tc.arg_digest, tc.arg_preview
         FROM local_src.tool_calls tc
         WHERE tc.session_id IN (SELECT session_id FROM _push_candidates)
           AND tc.call_id NOT IN (SELECT call_id FROM lake.{schema}.tool_calls);
         INSERT INTO lake.{schema}.file_touches
         SELECT ft.call_id, ft.step_id, ft.session_id, ft.agent, ft.path, ft.path_key,
                ft.op, ft.collection_method, ft.fidelity, ft.ts
         FROM local_src.file_touches ft
         WHERE ft.session_id IN (SELECT session_id FROM _push_candidates)
           AND NOT EXISTS (
               SELECT 1 FROM lake.{schema}.file_touches ex
               WHERE ex.session_id = ft.session_id
                 AND coalesce(ex.call_id, '') = coalesce(ft.call_id, '')
                 AND coalesce(ex.step_id, '') = coalesce(ft.step_id, '')
                 AND ex.path_key = ft.path_key
                 AND ex.op = ft.op
           );
         COMMIT;"
    );
    con.execute_batch(&tx_sql).map_err(|e| {
        anyhow::anyhow!(
            "pushing to DuckLake catalog: {}",
            redact_ducklake_uri(&e.to_string())
        )
    })?;

    let cand_count = |table: &str| -> anyhow::Result<usize> {
        let sql = format!(
            "SELECT count(*)::BIGINT FROM local_src.{table} WHERE session_id IN (SELECT session_id FROM _push_candidates)"
        );
        let n: i64 = con.query_row(&sql, [], |r| r.get(0)).map_err(|e| {
            anyhow::anyhow!(
                "counting DuckLake push scope: {}",
                redact_ducklake_uri(&e.to_string())
            )
        })?;
        Ok(usize::try_from(n.max(0)).unwrap_or(0))
    };

    let pushed_sessions = cand_count("sessions")?;
    let pushed_steps = cand_count("steps")?;
    let pushed_calls = cand_count("tool_calls")?;
    let pushed_touches = cand_count("file_touches")?;

    Ok(DuckLakeSyncReport {
        direction: DuckLakeSyncDirection::Push.as_str().to_string(),
        catalog_uri_redacted,
        data_path_redacted,
        schema,
        source_id: source_id_filter.map(ToString::to_string),
        sessions_synced: pushed_sessions,
        steps_synced: pushed_steps,
        tool_calls_synced: pushed_calls,
        file_touches_synced: pushed_touches,
        pull_report: None,
        dry_run: false,
        dry_run_scope: None,
    })
}

/// Additively pull remote sessions from a configured DuckLake catalog into `local_db`.
///
/// Reuses `sync_pull_additive` after staging from DuckLake so local sessions absent from
/// DuckLake are never deleted and path/worktree provenance mapping applies identically.
pub fn sync_ducklake_pull(
    local_db: &Path,
    dl_cfg: &DuckLakeConfig,
    prov_cfg: &ProvenanceConfig,
    source_id_filter: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<DuckLakeSyncReport> {
    let (attach_uri, data_path, schema) = validate_ducklake_config(dl_cfg)?;
    if let Some(src) = source_id_filter {
        validate_source_id(src)?;
    }

    let catalog_uri_redacted = redact_ducklake_uri(&attach_uri);
    let data_path_redacted = redact_ducklake_uri(&data_path);
    if dry_run {
        return Ok(DuckLakeSyncReport {
            direction: DuckLakeSyncDirection::Pull.as_str().to_string(),
            catalog_uri_redacted,
            data_path_redacted,
            schema,
            source_id: source_id_filter.map(ToString::to_string),
            sessions_synced: 0,
            steps_synced: 0,
            tool_calls_synced: 0,
            file_touches_synced: 0,
            pull_report: None,
            dry_run: true,
            dry_run_scope: Some("offline_skipped".to_string()),
        });
    }

    let staging = tempfile::tempdir()?;
    let staging_db = staging.path().join("ducklake_stage.duckdb");
    {
        let con = Connection::open(&staging_db)?;
        attach_ducklake(&con, &attach_uri, &data_path, true)?;
        let filter_sql = match source_id_filter {
            Some(sid) => format!(
                " WHERE coalesce(source_id, 'local') = {}",
                sql_quote_literal(sid)
            ),
            None => String::new(),
        };
        let copy_sql = format!(
            "CREATE TABLE sessions AS SELECT * FROM lake.{schema}.sessions{filter_sql};
             CREATE TABLE steps AS SELECT * FROM lake.{schema}.steps
               WHERE session_id IN (SELECT session_id FROM sessions);
             CREATE TABLE tool_calls AS SELECT * FROM lake.{schema}.tool_calls
               WHERE session_id IN (SELECT session_id FROM sessions);
             CREATE TABLE file_touches AS SELECT * FROM lake.{schema}.file_touches
               WHERE session_id IN (SELECT session_id FROM sessions);
             DETACH lake;"
        );
        con.execute_batch(&copy_sql).map_err(|e| {
            anyhow::anyhow!(
                "pulling from DuckLake catalog: {}",
                redact_ducklake_uri(&e.to_string())
            )
        })?;
    }

    let pull_source = source_id_filter.unwrap_or("ducklake");
    let mut report = sync_pull_additive(local_db, &staging_db, prov_cfg, pull_source, false)?;
    report.transport = Some("ducklake".to_string());
    let sessions_synced = report.sessions_added + report.sessions_updated;
    let steps_synced = report.steps_added;
    let tool_calls_synced = report.tool_calls_added;
    let file_touches_synced = report.file_touches_added;

    Ok(DuckLakeSyncReport {
        direction: DuckLakeSyncDirection::Pull.as_str().to_string(),
        catalog_uri_redacted,
        data_path_redacted,
        schema,
        source_id: source_id_filter.map(ToString::to_string),
        sessions_synced,
        steps_synced,
        tool_calls_synced,
        file_touches_synced,
        pull_report: Some(report),
        dry_run: false,
        dry_run_scope: None,
    })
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
        let connect = format!("ConnectTimeout={}", self.connect_timeout_secs);
        let out = run_ssh_query(
            &[
                "-o",
                "BatchMode=yes",
                "-o",
                &connect,
                "--",
                remote.ssh_target.trim(),
                &remote_cmd,
            ],
            Duration::from_secs(self.connect_timeout_secs).saturating_add(SSH_QUERY_TIMEOUT),
            SSH_QUERY_MAX_OUTPUT,
        )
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
        let connect = format!("ConnectTimeout={}", self.connect_timeout_secs);
        let out = run_ssh_query(
            &[
                "-o",
                "BatchMode=yes",
                "-o",
                &connect,
                "--",
                remote.ssh_target.trim(),
                &remote_cmd,
            ],
            Duration::from_secs(self.connect_timeout_secs).saturating_add(SSH_QUERY_TIMEOUT),
            SSH_QUERY_MAX_OUTPUT,
        )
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

/// Longest a federated SSH query may run once connected; the connect timeout is added to it.
const SSH_QUERY_TIMEOUT: Duration = Duration::from_secs(120);
/// Most a federated SSH query may print on stdout. A reply this large is a broken or hostile
/// remote, not a query result.
const SSH_QUERY_MAX_OUTPUT: u64 = 64 * 1024 * 1024;
/// stderr is only read for an error message.
const SSH_QUERY_MAX_STDERR: u64 = 64 * 1024;

/// Run `ssh args`, killing it once it runs longer than `timeout` or prints more than
/// `max_stdout` bytes. stdin is closed, so a remote that waits for input fails at once.
fn run_ssh_query(
    args: &[&str],
    timeout: Duration,
    max_stdout: u64,
) -> anyhow::Result<std::process::Output> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut child = Command::new("ssh")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning ssh")?;
    let overflow = Arc::new(AtomicBool::new(false));
    let stdout = child.stdout.take().map(|pipe| {
        let overflow = Arc::clone(&overflow);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe
                .take(max_stdout.saturating_add(1))
                .read_to_end(&mut buf);
            if buf.len() as u64 > max_stdout {
                overflow.store(true, Ordering::Relaxed);
            }
            buf
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut pipe).take(SSH_QUERY_MAX_STDERR).read_to_end(&mut buf);
            // Keep draining, so a chatty remote cannot block on a full pipe.
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
            buf
        })
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let over = overflow.load(Ordering::Relaxed);
        if over || started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout.map(std::thread::JoinHandle::join);
            let _ = stderr.map(std::thread::JoinHandle::join);
            if over {
                anyhow::bail!("ssh printed more than {max_stdout} bytes; stopped it");
            }
            anyhow::bail!(
                "ssh did not finish within {}s; stopped it",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let stdout = stdout.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
    if stdout.len() as u64 > max_stdout {
        anyhow::bail!("ssh printed more than {max_stdout} bytes");
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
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
        let src_val = source_filter
            .map(|s| DuckValue::Text(s.to_string()))
            .unwrap_or(DuckValue::Null);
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
        let src_val = source_filter
            .map(|s| DuckValue::Text(s.to_string()))
            .unwrap_or(DuckValue::Null);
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
