//! Narrow host interfaces (`Identity`, `RootRegistryAcl`, `Store`, `ProvenanceSigner`,
//! `RedactionPolicy`) with standalone defaults and signed `EvidencePack` support.

use crate::model::DERIVATION_VERSION;
use crate::paths::{normalize_path, path_key};
use crate::redact::redact;
use crate::store::{
    TableCounts, current_fingerprint, has_provenance_columns, is_schema_v1,
    open_duckdb_readonly_resilient, read_counts,
};
use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use duckdb::{Connection, params, params_from_iter, types::Value as DuckValue};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// 1. Identity
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerIdentity {
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub auth_kind: String,
}

/// Host identity resolver (standalone local/static keys, or Reliquary OAuth/JWKS).
pub trait Identity: Send + Sync {
    fn resolve_caller(&self, credential: Option<&str>) -> anyhow::Result<CallerIdentity>;
}

/// Default local caller identity when running standalone without authentication.
///
/// The local caller reads every registered root but writes nothing: an agent on the other end
/// of the stdio MCP acts on transcript text that others can influence, so a write it makes
/// must be opted into with [`LocalWriterIdentity`].
#[derive(Debug, Clone)]
pub struct LocalIdentity {
    pub subject: String,
}

impl Default for LocalIdentity {
    fn default() -> Self {
        Self {
            subject: "local".to_string(),
        }
    }
}

impl Identity for LocalIdentity {
    fn resolve_caller(&self, _credential: Option<&str>) -> anyhow::Result<CallerIdentity> {
        Ok(local_caller(&self.subject, &["read"]))
    }
}

/// The local caller with write scope, for a host that opted in to writes.
#[derive(Debug, Clone)]
pub struct LocalWriterIdentity {
    pub subject: String,
}

impl Default for LocalWriterIdentity {
    fn default() -> Self {
        Self {
            subject: "local".to_string(),
        }
    }
}

impl Identity for LocalWriterIdentity {
    fn resolve_caller(&self, _credential: Option<&str>) -> anyhow::Result<CallerIdentity> {
        Ok(local_caller(&self.subject, &["read", "write"]))
    }
}

fn local_caller(subject: &str, scopes: &[&str]) -> CallerIdentity {
    CallerIdentity {
        subject: subject.to_string(),
        persona: None,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        auth_kind: "local".to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticKeySpec {
    pub subject: String,
    pub secret: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub persona: Option<String>,
}

/// Constant-time hashed static bearer-key authenticator for standalone multi-caller deployments.
#[derive(Debug, Clone, Default)]
pub struct StaticKeyIdentity {
    entries: Vec<(CallerIdentity, [u8; 32])>,
}

impl StaticKeyIdentity {
    #[must_use]
    pub fn from_specs(specs: Vec<StaticKeySpec>) -> Self {
        let entries = specs
            .into_iter()
            .map(|s| {
                let hash = sha256_bytes(s.secret.as_bytes());
                let caller = CallerIdentity {
                    subject: s.subject,
                    persona: s.persona,
                    scopes: s.scopes,
                    auth_kind: "static_key".to_string(),
                };
                (caller, hash)
            })
            .collect();
        Self { entries }
    }

    pub fn load_json(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading static identity file {}", path.display()))?;
        let specs: Vec<StaticKeySpec> = serde_json::from_str(&text)
            .with_context(|| format!("parsing static identity file {}", path.display()))?;
        Ok(Self::from_specs(specs))
    }
}

impl Identity for StaticKeyIdentity {
    fn resolve_caller(&self, credential: Option<&str>) -> anyhow::Result<CallerIdentity> {
        let raw = credential
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("missing credential for static key authentication")?;
        let candidate_hash = sha256_bytes(raw.as_bytes());
        let mut matched: Option<CallerIdentity> = None;
        for (caller, stored_hash) in &self.entries {
            if constant_time_eq(&candidate_hash, stored_hash) {
                matched = Some(caller.clone());
            }
        }
        matched.context("invalid credential")
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input);
    h.finalize().into()
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// 2. Root Registry & ACL
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredRoot {
    pub id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub allow_subjects: Vec<String>,
    #[serde(default)]
    pub allow_inferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRootPath {
    pub root_id: String,
    pub root_path: String,
    pub canonical_path: String,
    pub relative_path: String,
}

/// Host project-root registry and folder/subject ACL checker.
pub trait RootRegistryAcl: Send + Sync {
    fn list_roots(&self, caller: &CallerIdentity) -> anyhow::Result<Vec<RegisteredRoot>>;

    fn resolve_path(
        &self,
        caller: &CallerIdentity,
        requested_path: &str,
        root_id: Option<&str>,
    ) -> anyhow::Result<ResolvedRootPath>;
}

/// Config-backed standalone root registry enforcing canonical path containment.
#[derive(Debug, Clone, Default)]
pub struct ConfigRootRegistry {
    roots: Vec<RegisteredRoot>,
}

impl ConfigRootRegistry {
    #[must_use]
    pub fn from_roots(roots: Vec<RegisteredRoot>) -> Self {
        Self { roots }
    }

    pub fn load_or_empty(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading root registry {}", path.display()))?;
        let roots: Vec<RegisteredRoot> = serde_json::from_str(&text)
            .with_context(|| format!("parsing root registry {}", path.display()))?;
        Ok(Self { roots })
    }
}

fn caller_allowed(caller: &CallerIdentity, root: &RegisteredRoot) -> bool {
    if root.allow_subjects.is_empty()
        || root.allow_subjects.iter().any(|s| s == "*")
        || caller.scopes.iter().any(|s| s == "*")
        // The local caller is the machine's own user, who can read every root anyway.
        || caller.auth_kind == "local"
    {
        return true;
    }
    root.allow_subjects.iter().any(|s| s == &caller.subject)
}

fn clean_canonical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut rem = Vec::new();
    let mut cursor = abs.as_path();
    while !cursor.exists() {
        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) => {
                rem.push(name.to_os_string());
                cursor = parent;
            }
            _ => break,
        }
    }
    let mut base = std::fs::canonicalize(cursor).unwrap_or_else(|_| cursor.to_path_buf());
    for part in rem.into_iter().rev() {
        base.push(part);
    }
    let s = base.to_string_lossy();
    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    };
    let mut out = PathBuf::new();
    for comp in Path::new(&stripped).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn contains_path_with_case(
    root: &Path,
    candidate: &Path,
    case_insensitive: bool,
) -> Option<String> {
    let r_str = normalize_path(Some(&root.to_string_lossy()))?;
    let c_str = normalize_path(Some(&candidate.to_string_lossy()))?;
    let (rk, ck) = if case_insensitive {
        (path_key(&r_str), path_key(&c_str))
    } else {
        (r_str.clone(), c_str.clone())
    };
    if ck == rk {
        return Some(".".to_string());
    }
    let prefix = format!("{rk}/");
    if ck.starts_with(&prefix) {
        let rel = c_str[r_str.len()..].trim_start_matches('/');
        Some(rel.to_string())
    } else {
        None
    }
}

fn contains_path(root: &Path, candidate: &Path) -> Option<String> {
    contains_path_with_case(root, candidate, cfg!(windows))
}

/// If `candidate` is contained inside `root`, return the normalized relative path (`"."` when equal).
///
/// Uses native OS case sensitivity (case-insensitive on Windows, case-sensitive on POSIX).
#[must_use]
pub fn path_within_root(root: &Path, candidate: &Path) -> Option<String> {
    contains_path(root, candidate)
}

/// Compute the validated root-alias path equivalent for `resolved` when the registered root path
/// differs from its canonical path (for example macOS `/var` -> `/private/var` symlinks or Windows
/// 8.3 short paths).
#[must_use]
pub(crate) fn alias_path_for_resolved(
    raw_root_path: &str,
    resolved: &ResolvedRootPath,
) -> Option<String> {
    let raw_root_norm = normalize_path(Some(raw_root_path))?;
    if path_key(&raw_root_norm) == path_key(&resolved.root_path) {
        return None;
    }
    let joined = if resolved.relative_path.is_empty() || resolved.relative_path == "." {
        raw_root_norm
    } else {
        format!(
            "{}/{}",
            raw_root_norm.trim_end_matches('/'),
            resolved.relative_path.trim_start_matches('/')
        )
    };
    let alias_norm = normalize_path(Some(&joined))?;
    if path_key(&alias_norm) == path_key(&resolved.canonical_path) {
        None
    } else {
        Some(alias_norm)
    }
}

/// Merge primary (canonical) and extra (root-alias) file-history touches, deduplicating and sorting
/// newest-first (`None` timestamps last) up to `limit`.
#[must_use]
pub(crate) fn merge_file_history_touches(
    mut primary: Vec<FileTouchRecord>,
    extra: Vec<FileTouchRecord>,
    limit: usize,
) -> Vec<FileTouchRecord> {
    if extra.is_empty() {
        primary.truncate(limit);
        return primary;
    }
    let mut seen = BTreeSet::new();
    let mut merged = Vec::with_capacity(primary.len() + extra.len());
    for t in primary.into_iter().chain(extra) {
        let key = (
            t.session_id.clone(),
            t.step_id.clone(),
            t.call_id.clone(),
            t.path_key.clone(),
            t.op.clone(),
            t.ts.clone(),
        );
        if seen.insert(key) {
            merged.push(t);
        }
    }
    merged.sort_by(|a, b| {
        b.ts.cmp(&a.ts)
            .then_with(|| a.session_id.cmp(&b.session_id))
            .then_with(|| a.step_id.cmp(&b.step_id))
            .then_with(|| a.call_id.cmp(&b.call_id))
    });
    merged.truncate(limit);
    merged
}

impl RootRegistryAcl for ConfigRootRegistry {
    fn list_roots(&self, caller: &CallerIdentity) -> anyhow::Result<Vec<RegisteredRoot>> {
        Ok(self
            .roots
            .iter()
            .filter(|r| caller_allowed(caller, r))
            .cloned()
            .collect())
    }

    fn resolve_path(
        &self,
        caller: &CallerIdentity,
        requested_path: &str,
        root_id: Option<&str>,
    ) -> anyhow::Result<ResolvedRootPath> {
        let trimmed = requested_path.trim();
        if trimmed.is_empty() {
            bail!("requested path is empty");
        }

        let candidates: Vec<&RegisteredRoot> = match root_id {
            Some(rid) => {
                let root = self
                    .roots
                    .iter()
                    .find(|r| r.id == rid)
                    .with_context(|| format!("unknown registered root '{rid}'"))?;
                if !caller_allowed(caller, root) {
                    bail!("caller '{}' denied access to root '{rid}'", caller.subject);
                }
                vec![root]
            }
            None => self
                .roots
                .iter()
                .filter(|r| caller_allowed(caller, r))
                .collect(),
        };

        if candidates.is_empty() {
            bail!(
                "no authorized registered roots for caller '{}'",
                caller.subject
            );
        }

        let req_path = Path::new(trimmed);
        let mut matches = Vec::new();
        for root in candidates {
            let root_canon = clean_canonical(Path::new(&root.path));
            let joined = if req_path.is_absolute() {
                clean_canonical(req_path)
            } else {
                clean_canonical(&root_canon.join(req_path))
            };
            if let Some(rel) = contains_path(&root_canon, &joined) {
                let root_norm = normalize_path(Some(&root_canon.to_string_lossy()))
                    .unwrap_or_else(|| root.path.clone());
                let canon_norm =
                    normalize_path(Some(&joined.to_string_lossy())).unwrap_or_default();
                matches.push(ResolvedRootPath {
                    root_id: root.id.clone(),
                    root_path: root_norm,
                    canonical_path: canon_norm,
                    relative_path: rel,
                });
            }
        }

        match matches.len() {
            0 => bail!("path '{requested_path}' is outside every registered project root"),
            1 => Ok(matches.into_iter().next().expect("checked single match")),
            _ => bail!("path '{requested_path}' matched multiple roots; pass explicit root_id"),
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub project: String,
    pub project_key: Option<String>,
    pub sessions: i64,
    pub steps: i64,
    pub agents: Vec<String>,
    pub last_active: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFilter {
    #[serde(default)]
    pub project_prefix: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub include_subagents: bool,
    #[serde(default)]
    pub include_pruned: bool,
    pub limit: usize,
    pub offset: usize,
}

impl Default for SessionFilter {
    fn default() -> Self {
        Self {
            project_prefix: None,
            agent: None,
            source_id: None,
            include_subagents: true,
            include_pruned: true,
            limit: 50,
            offset: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummaryRecord {
    pub session_id: String,
    pub thread_id: Option<String>,
    pub agent: String,
    pub source_path: String,
    pub title: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub project: Option<String>,
    pub git_branch: Option<String>,
    pub model: Option<String>,
    pub parent_session_id: Option<String>,
    pub is_subagent: bool,
    pub n_steps: i64,
    pub n_tool_calls: i64,
    pub source_pruned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_original: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    pub step_id: String,
    pub session_id: String,
    pub agent: String,
    pub seq: i64,
    pub prev_step_id: Option<String>,
    pub replay: bool,
    pub role: String,
    pub kind: String,
    pub ts: Option<String>,
    pub text_len: i64,
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHistoryQuery {
    pub path_key: String,
    pub observed_only: bool,
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTouchRecord {
    pub call_id: Option<String>,
    pub step_id: Option<String>,
    pub session_id: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub path: String,
    pub path_key: String,
    pub op: String,
    pub collection_method: String,
    pub fidelity: String,
    pub ts: Option<String>,
    pub raw_tool: Option<String>,
    pub tool_class: Option<String>,
    pub ok: Option<bool>,
}

/// One repository file a session touched, folded to its repo key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoTouchRecord {
    /// The repository root and the file's path in it, lower-cased: the same
    /// for a worktree and its main checkout.
    pub repo_key: String,
    /// The repository the file belongs to, a worktree folded to its main
    /// checkout.
    pub repo_root: Option<String>,
    /// The file's path inside its repository, `/`-separated.
    pub repo_path: Option<String>,
    /// `repo` or `ephemeral`, from the latest touch.
    pub touch_scope: Option<String>,
    /// The latest touch.
    pub last_touched: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchStepsQuery {
    pub query: String,
    pub mode: String,
    pub project_prefix: Option<String>,
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    pub role: Option<String>,
    pub session_id: Option<String>,
    pub include_pruned: bool,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHitRecord {
    pub step_id: String,
    pub session_id: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub seq: i64,
    pub role: String,
    pub kind: String,
    pub ts: Option<String>,
    pub project: Option<String>,
    pub source_path: Option<String>,
    pub text_len: i64,
    pub text: Option<String>,
    pub source_pruned: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsFilter {
    pub project_prefix: Option<String>,
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    pub include_pruned: bool,
    pub since: Option<String>,
    pub until: Option<String>,
    /// Optional explicit allowlist of `session_id`s verified by the caller against registered roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCountRow {
    pub raw_tool: String,
    pub tool_class: String,
    pub calls: i64,
    pub errors: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAnalyticsRow {
    pub agent: String,
    pub sessions: i64,
    pub steps: i64,
    pub tool_calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_write_tokens: i64,
    pub cache_read_tokens: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAnalyticsRow {
    pub source_id: String,
    pub source_kind: String,
    pub sessions: i64,
    pub steps: i64,
    pub tool_calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_write_tokens: i64,
    pub cache_read_tokens: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsSummary {
    pub total_sessions: i64,
    pub total_steps: i64,
    pub total_tool_calls: i64,
    pub total_input_tokens: i64,
    pub total_output_tokens: i64,
    pub total_cache_write_tokens: i64,
    pub total_cache_read_tokens: i64,
    pub by_agent: Vec<AgentAnalyticsRow>,
    #[serde(default)]
    pub by_source: Vec<SourceAnalyticsRow>,
    pub top_tools: Vec<ToolCountRow>,
}

/// Narrow storage port (local DuckDB by default, or remote DuckLake).
pub trait Store: Send + Sync {
    fn counts(&self) -> anyhow::Result<TableCounts>;
    fn is_schema_v1(&self) -> anyhow::Result<bool>;
    fn list_projects(
        &self,
        filter_prefix: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<ProjectInfo>>;
    fn list_sessions(&self, filter: &SessionFilter) -> anyhow::Result<Vec<SessionSummaryRecord>>;
    fn get_session(&self, session_id: &str) -> anyhow::Result<Option<SessionSummaryRecord>>;
    fn get_session_steps(
        &self,
        session_id: &str,
        start_seq: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<StepRecord>>;
    /// Return up to `limit` steps with `seq <= max_seq_inclusive` ordered ascending by `seq`.
    fn get_session_steps_before(
        &self,
        session_id: &str,
        max_seq_inclusive: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<StepRecord>> {
        let _ = (session_id, max_seq_inclusive, limit);
        bail!("Store::get_session_steps_before not implemented")
    }
    fn session_paths(&self, session_id: &str) -> anyhow::Result<Vec<String>>;
    fn file_history(&self, query: &FileHistoryQuery) -> anyhow::Result<Vec<FileTouchRecord>>;

    /// Return `(min_seq, max_seq)` for `session_id`, or `None` when the session has no steps.
    fn session_seq_bounds(&self, _session_id: &str) -> anyhow::Result<Option<(i64, i64)>> {
        bail!("Store::session_seq_bounds not implemented")
    }

    /// Search stored steps using exact/lexical matching.
    fn search_steps(&self, _query: &SearchStepsQuery) -> anyhow::Result<Vec<SearchHitRecord>> {
        bail!("Store::search_steps not implemented")
    }

    /// Aggregate session, step, token, and tool metrics over matching sessions.
    fn analytics(&self, _filter: &AnalyticsFilter) -> anyhow::Result<AnalyticsSummary> {
        bail!("Store::analytics not implemented")
    }

    /// Ranked search (`bm25`, `semantic`, `hybrid`, `exact`) with aggregations, chaining, and file scoping.
    fn search_advanced(
        &self,
        _query: &crate::search::SearchQuery,
        _embedder: &dyn Embedder,
    ) -> anyhow::Result<crate::search::SearchResponse> {
        bail!("Store::search_advanced not implemented")
    }

    /// Find sessions related to `query.session_id` via shared files, project, day, and agent.
    fn related_sessions(
        &self,
        _query: &crate::search::RelatedSessionsQuery,
    ) -> anyhow::Result<Vec<crate::search::RelatedSessionRecord>> {
        bail!("Store::related_sessions not implemented")
    }

    /// The board cards one session worked on, read from its wake prompt
    /// header, its board tool calls and, where a store reads them, the
    /// caravanserai daemon's event logs.
    fn session_cards(&self, _session_id: &str) -> anyhow::Result<Vec<crate::cards::CardLink>> {
        bail!("Store::session_cards not implemented")
    }

    /// Every session that worked on one card, most recently seen first. With
    /// `board`, only links naming that board count; without it, every board.
    /// There is no limit here: the caller filters by root first, then cuts.
    fn card_sessions(
        &self,
        _board: Option<&str>,
        _card: &str,
    ) -> anyhow::Result<Vec<crate::cards::CardLink>> {
        bail!("Store::card_sessions not implemented")
    }

    /// The repository files one session touched, observed only, one per
    /// repo key, most recently touched first. Touches outside any
    /// repository have no key and are left out.
    fn session_repo_touches(&self, _session_id: &str) -> anyhow::Result<Vec<RepoTouchRecord>> {
        bail!("Store::session_repo_touches not implemented")
    }
}

/// Read-only local DuckDB store implementing [`Store`] with parameterized SQL queries.
#[derive(Debug, Clone)]
pub struct LocalDuckDbStore {
    pub db_path: PathBuf,
    /// Where the caravanserai daemon's event logs are read for card links:
    /// files or directories ([`crate::board_events::files`]). None by
    /// default; set with [`Self::with_event_logs`]. Private, so adding
    /// fields later does not break callers.
    event_logs: Vec<PathBuf>,
}

impl LocalDuckDbStore {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            event_logs: Vec::new(),
        }
    }

    /// The same store, reading card links from the event logs under
    /// `roots` as well.
    #[must_use]
    pub fn with_event_logs(mut self, roots: Vec<PathBuf>) -> Self {
        self.event_logs = roots;
        self
    }

    /// The event log roots this store reads card links from.
    #[must_use]
    pub fn event_logs(&self) -> &[PathBuf] {
        &self.event_logs
    }

    /// Card mentions from the event logs, for sessions this store holds:
    /// the session's agent and project come from its stored row, and a line
    /// naming a session not stored is skipped.
    fn event_mentions(
        &self,
        con: &Connection,
        session_id: Option<&str>,
        card: Option<&str>,
    ) -> anyhow::Result<Vec<crate::cards::CardMention>> {
        if self.event_logs.is_empty() {
            return Ok(Vec::new());
        }
        let links = crate::board_events::read(&self.event_logs, session_id, card);
        if links.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids: Vec<&str> = links.iter().map(|l| l.session_id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        let marks = vec!["?"; ids.len()].join(", ");
        let sql = format!(
            "SELECT session_id, any_value(agent), any_value(project) FROM sessions \
             WHERE session_id IN ({marks}) GROUP BY session_id"
        );
        let mut stmt = con.prepare(&sql)?;
        let mut rows = stmt.query(duckdb::params_from_iter(ids))?;
        let mut known: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
        while let Some(r) = rows.next()? {
            known.insert(r.get(0)?, (r.get(1)?, r.get(2)?));
        }
        Ok(links
            .into_iter()
            .filter_map(|l| {
                let (agent, project) = known.get(&l.session_id)?.clone();
                Some(crate::cards::CardMention {
                    session_id: l.session_id,
                    agent,
                    board: l.board,
                    card: l.card,
                    method: crate::cards::METHOD_EVENT_LOG,
                    ts: l.ts,
                    project,
                })
            })
            .collect())
    }

    fn open_ro(&self) -> anyhow::Result<Connection> {
        if !self.db_path.exists() {
            bail!("database not found: {}", self.db_path.display());
        }
        open_duckdb_readonly_resilient(&self.db_path)
    }

    /// Every card mention in stored rows, narrowed by SQL to one session or
    /// to rows containing `needle`, then parsed exactly in Rust.
    fn card_mentions(
        &self,
        session_id: Option<&str>,
        needle: Option<&str>,
    ) -> anyhow::Result<Vec<crate::cards::CardMention>> {
        use crate::cards::{CARD_LINE, CardMention, tool_card, wake_header};
        let con = self.open_ro()?;
        let mut args: Vec<DuckValue> = Vec::new();
        let mut branch = |table: &str, body: &str, base: &str| {
            let mut sql = format!(
                "SELECT session_id, agent, '{table}', {body}, {raw}, ts::VARCHAR, \
                        (SELECT s.project FROM sessions s \
                         WHERE s.session_id = {table}.session_id LIMIT 1) \
                 FROM {table} WHERE {base} AND {body} IS NOT NULL",
                raw = if table == "steps" { "NULL" } else { "raw_tool" },
            );
            if let Some(s) = session_id {
                sql.push_str(" AND session_id = ?");
                args.push(DuckValue::Text(s.to_string()));
            }
            if let Some(n) = needle {
                sql.push_str(&format!(" AND contains({body}, ?)"));
                args.push(DuckValue::Text(n.to_string()));
            }
            sql
        };
        let steps = branch(
            "steps",
            "text",
            &format!("role = 'user' AND contains(text, '{CARD_LINE}')"),
        );
        let calls = branch(
            "tool_calls",
            "arg_preview",
            "contains(lower(raw_tool), 'caravanserai') AND contains(arg_preview, 'card_id')",
        );
        let sql = format!("{steps} UNION ALL {calls}");
        let mut stmt = con.prepare(&sql)?;
        let mut rows = stmt.query(duckdb::params_from_iter(args))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let session_id: String = r.get(0)?;
            let agent: String = r.get(1)?;
            let table: String = r.get(2)?;
            let body: String = r.get(3)?;
            let raw_tool: Option<String> = r.get(4)?;
            let ts: Option<String> = r.get(5)?;
            let project: Option<String> = r.get(6)?;
            let (found, method) = if table == "steps" {
                (wake_header(&body), crate::cards::METHOD_HEADER)
            } else {
                (
                    tool_card(raw_tool.as_deref().unwrap_or_default(), &body),
                    crate::cards::METHOD_TOOL_ARG,
                )
            };
            if let Some((board, card)) = found {
                out.push(CardMention {
                    session_id,
                    agent,
                    board,
                    card,
                    method,
                    ts,
                    project,
                });
            }
        }
        drop(rows);
        drop(stmt);
        out.extend(self.event_mentions(&con, session_id, needle)?);
        Ok(out)
    }
}

fn clamp_limit(limit: usize) -> i64 {
    i64::try_from(limit.clamp(1, 1000)).unwrap_or(1000)
}

fn opt_str_val(s: Option<&str>) -> DuckValue {
    match s {
        Some(v) => DuckValue::Text(v.to_string()),
        None => DuckValue::Null,
    }
}

fn normalized_key(raw: &str) -> String {
    normalize_path(Some(raw))
        .map(|n| path_key(&n))
        .unwrap_or_else(|| path_key(raw))
}

impl Store for LocalDuckDbStore {
    fn session_cards(&self, session_id: &str) -> anyhow::Result<Vec<crate::cards::CardLink>> {
        Ok(crate::cards::aggregate(
            self.card_mentions(Some(session_id), None)?,
        ))
    }

    fn card_sessions(
        &self,
        board: Option<&str>,
        card: &str,
    ) -> anyhow::Result<Vec<crate::cards::CardLink>> {
        if !crate::cards::valid_id(card) {
            bail!("invalid card id");
        }
        let mentions = self
            .card_mentions(None, Some(card))?
            .into_iter()
            .filter(|m| m.card == card)
            .collect();
        // Filter by board after folding, so a mention without a board that
        // joined its session's one board link counts for that board.
        let mut links: Vec<_> = crate::cards::aggregate(mentions)
            .into_iter()
            .filter(|l| board.is_none_or(|b| l.board.as_deref() == Some(b)))
            .collect();
        links.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        Ok(links)
    }

    fn session_repo_touches(&self, session_id: &str) -> anyhow::Result<Vec<RepoTouchRecord>> {
        let con = self.open_ro()?;
        // A store built before touches had repo keys has none to give.
        let has_key: i64 = con.query_row(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_name = 'file_touches' AND column_name = 'repo_key'",
            [],
            |r| r.get(0),
        )?;
        if has_key == 0 {
            return Ok(Vec::new());
        }
        // Root, path and scope all come from the latest touch of each key,
        // so they describe one touch: a file edited in a worktree and then
        // in the main checkout is a `repo` touch now, and paths that differ
        // only in case report the latest spelling. A touch with no time
        // counts as the oldest; ties go to the smallest path and root.
        let mut stmt = con.prepare(
            "SELECT repo_key, repo_root, repo_path, touch_scope, ts::VARCHAR \
             FROM file_touches \
             WHERE session_id = ? AND fidelity = 'observed' AND repo_key IS NOT NULL \
             QUALIFY row_number() OVER ( \
                 PARTITION BY repo_key \
                 ORDER BY ts DESC NULLS LAST, repo_path ASC, repo_root ASC) = 1 \
             ORDER BY ts DESC NULLS LAST, repo_key ASC",
        )?;
        let mut rows = stmt.query(params![session_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(RepoTouchRecord {
                repo_key: r.get(0)?,
                repo_root: r.get(1)?,
                repo_path: r.get(2)?,
                touch_scope: r.get(3)?,
                last_touched: r.get(4)?,
            });
        }
        Ok(out)
    }

    fn counts(&self) -> anyhow::Result<TableCounts> {
        read_counts(&self.db_path)
    }

    fn is_schema_v1(&self) -> anyhow::Result<bool> {
        is_schema_v1(&self.db_path)
    }

    fn list_projects(
        &self,
        filter_prefix: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<ProjectInfo>> {
        let con = self.open_ro()?;
        let norm_prefix = filter_prefix.map(normalized_key);
        let sql = "\
            SELECT coalesce(project, '(unknown)') AS project, \
                   any_value(project_key) AS project_key, \
                   count(*) AS sessions, \
                   coalesce(sum(n_steps), 0)::BIGINT AS steps, \
                   string_agg(DISTINCT agent, ',') AS agents, \
                   max(ended_at)::VARCHAR AS last_active \
            FROM sessions \
            WHERE (? IS NULL OR starts_with(lower(coalesce(project_key, project, '')), ?)) \
            GROUP BY project \
            ORDER BY sessions DESC, project ASC \
            LIMIT ?";
        let mut stmt = con.prepare(sql)?;
        let vals = [
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(norm_prefix.as_deref()),
            DuckValue::BigInt(clamp_limit(limit)),
        ];
        let mut rows = stmt.query(params_from_iter(vals))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let agents_csv: Option<String> = r.get(4)?;
            let mut agents: Vec<String> = agents_csv
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            agents.sort();
            out.push(ProjectInfo {
                project: r.get(0)?,
                project_key: r.get(1)?,
                sessions: r.get(2)?,
                steps: r.get(3)?,
                agents,
                last_active: r.get(5)?,
            });
        }
        Ok(out)
    }

    fn list_sessions(&self, filter: &SessionFilter) -> anyhow::Result<Vec<SessionSummaryRecord>> {
        let con = self.open_ro()?;
        let v1 = is_schema_v1(&self.db_path)?;
        let has_prov = has_provenance_columns(&self.db_path)?;
        let pruned_expr = if v1 {
            "FALSE"
        } else {
            "coalesce(source_pruned, FALSE)"
        };
        let pruned_guard = if v1 || filter.include_pruned {
            "TRUE"
        } else {
            "NOT coalesce(source_pruned, FALSE)"
        };
        let subagent_guard = if filter.include_subagents {
            "TRUE"
        } else {
            "NOT coalesce(is_subagent, FALSE)"
        };
        let prov_cols = if has_prov {
            "coalesce(source_id, 'local'), coalesce(source_kind, 'local'), coalesce(workspace_original, project)"
        } else {
            "'local', 'local', project"
        };
        let src_expr = if has_prov {
            "coalesce(source_id, 'local')"
        } else {
            "'local'"
        };
        let norm_prefix = filter.project_prefix.as_deref().map(normalized_key);

        let sql = format!(
            "SELECT session_id, thread_id, agent, source_path, title, \
                    started_at::VARCHAR, ended_at::VARCHAR, project, git_branch, model, \
                    parent_session_id, coalesce(is_subagent, FALSE), \
                    coalesce(n_steps, 0), coalesce(n_tool_calls, 0), {pruned_expr}, {prov_cols} \
             FROM sessions \
             WHERE ({pruned_guard}) \
               AND ({subagent_guard}) \
               AND (? IS NULL OR starts_with(lower(coalesce(project_key, project, '')), ?)) \
               AND (? IS NULL OR agent = ?) \
               AND (? IS NULL OR {src_expr} = ?) \
             ORDER BY coalesce(ended_at, started_at) DESC NULLS LAST, session_id ASC \
             LIMIT ? OFFSET ?"
        );
        let mut stmt = con.prepare(&sql)?;
        let vals = [
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(filter.agent.as_deref()),
            opt_str_val(filter.agent.as_deref()),
            opt_str_val(filter.source_id.as_deref()),
            opt_str_val(filter.source_id.as_deref()),
            DuckValue::BigInt(clamp_limit(filter.limit)),
            DuckValue::BigInt(i64::try_from(filter.offset).unwrap_or(0)),
        ];
        let mut rows = stmt.query(params_from_iter(vals))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(SessionSummaryRecord {
                session_id: r.get(0)?,
                thread_id: r.get(1)?,
                agent: r.get(2)?,
                source_path: r.get(3)?,
                title: r.get(4)?,
                started_at: r.get(5)?,
                ended_at: r.get(6)?,
                project: r.get(7)?,
                git_branch: r.get(8)?,
                model: r.get(9)?,
                parent_session_id: r.get(10)?,
                is_subagent: r.get(11)?,
                n_steps: r.get(12)?,
                n_tool_calls: r.get(13)?,
                source_pruned: r.get(14)?,
                source_id: r.get(15)?,
                source_kind: r.get(16)?,
                workspace_original: r.get(17)?,
            });
        }
        Ok(out)
    }

    fn get_session(&self, session_id: &str) -> anyhow::Result<Option<SessionSummaryRecord>> {
        let con = self.open_ro()?;
        let v1 = is_schema_v1(&self.db_path)?;
        let has_prov = has_provenance_columns(&self.db_path)?;
        let pruned_expr = if v1 {
            "FALSE"
        } else {
            "coalesce(source_pruned, FALSE)"
        };
        let prov_cols = if has_prov {
            "coalesce(source_id, 'local'), coalesce(source_kind, 'local'), coalesce(workspace_original, project)"
        } else {
            "'local', 'local', project"
        };
        let sql = format!(
            "SELECT session_id, thread_id, agent, source_path, title, \
                    started_at::VARCHAR, ended_at::VARCHAR, project, git_branch, model, \
                    parent_session_id, coalesce(is_subagent, FALSE), \
                    coalesce(n_steps, 0), coalesce(n_tool_calls, 0), {pruned_expr}, {prov_cols} \
             FROM sessions WHERE session_id = ? LIMIT 1"
        );
        let mut stmt = con.prepare(&sql)?;
        let mut rows = stmt.query(params![session_id])?;
        if let Some(r) = rows.next()? {
            Ok(Some(SessionSummaryRecord {
                session_id: r.get(0)?,
                thread_id: r.get(1)?,
                agent: r.get(2)?,
                source_path: r.get(3)?,
                title: r.get(4)?,
                started_at: r.get(5)?,
                ended_at: r.get(6)?,
                project: r.get(7)?,
                git_branch: r.get(8)?,
                model: r.get(9)?,
                parent_session_id: r.get(10)?,
                is_subagent: r.get(11)?,
                n_steps: r.get(12)?,
                n_tool_calls: r.get(13)?,
                source_pruned: r.get(14)?,
                source_id: r.get(15)?,
                source_kind: r.get(16)?,
                workspace_original: r.get(17)?,
            }))
        } else {
            Ok(None)
        }
    }

    fn get_session_steps(
        &self,
        session_id: &str,
        start_seq: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<StepRecord>> {
        let con = self.open_ro()?;
        let sql = "\
            SELECT step_id, session_id, agent, seq, prev_step_id, \
                   coalesce(replay, FALSE), role, kind, ts::VARCHAR, \
                   coalesce(text_len, 0), text \
            FROM steps \
            WHERE session_id = ? AND seq >= ? \
            ORDER BY seq ASC \
            LIMIT ?";
        let mut stmt = con.prepare(sql)?;
        let mut rows = stmt.query(params![session_id, start_seq, clamp_limit(limit)])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(StepRecord {
                step_id: r.get(0)?,
                session_id: r.get(1)?,
                agent: r.get(2)?,
                seq: r.get(3)?,
                prev_step_id: r.get(4)?,
                replay: r.get(5)?,
                role: r.get(6)?,
                kind: r.get(7)?,
                ts: r.get(8)?,
                text_len: r.get(9)?,
                text: r.get(10)?,
            });
        }
        Ok(out)
    }

    fn get_session_steps_before(
        &self,
        session_id: &str,
        max_seq_inclusive: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<StepRecord>> {
        let con = self.open_ro()?;
        let sql = "\
            SELECT step_id, session_id, agent, seq, prev_step_id, \
                   coalesce(replay, FALSE), role, kind, ts::VARCHAR, \
                   coalesce(text_len, 0), text \
            FROM steps \
            WHERE session_id = ? AND seq <= ? \
            ORDER BY seq DESC \
            LIMIT ?";
        let mut stmt = con.prepare(sql)?;
        let mut rows = stmt.query(params![session_id, max_seq_inclusive, clamp_limit(limit)])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(StepRecord {
                step_id: r.get(0)?,
                session_id: r.get(1)?,
                agent: r.get(2)?,
                seq: r.get(3)?,
                prev_step_id: r.get(4)?,
                replay: r.get(5)?,
                role: r.get(6)?,
                kind: r.get(7)?,
                ts: r.get(8)?,
                text_len: r.get(9)?,
                text: r.get(10)?,
            });
        }
        out.reverse();
        Ok(out)
    }

    fn session_paths(&self, session_id: &str) -> anyhow::Result<Vec<String>> {
        let con = self.open_ro()?;
        let mut stmt =
            con.prepare("SELECT DISTINCT path FROM file_touches WHERE session_id = ?")?;
        let mut rows = stmt.query(params![session_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(r.get(0)?);
        }
        Ok(out)
    }

    fn file_history(&self, query: &FileHistoryQuery) -> anyhow::Result<Vec<FileTouchRecord>> {
        let con = self.open_ro()?;
        let has_prov = has_provenance_columns(&self.db_path)?;
        let fid_clause = if query.observed_only {
            "f.fidelity = 'observed'"
        } else {
            "TRUE"
        };
        let src_expr = if has_prov {
            "coalesce(s.source_id, 'local')"
        } else {
            "'local'"
        };
        let key_lower = normalized_key(&query.path_key);
        let sql = format!(
            "SELECT f.call_id, f.step_id, f.session_id, f.agent, {src_expr}, \
                    f.path, f.path_key, f.op, f.collection_method, f.fidelity, f.ts::VARCHAR, \
                    tc.raw_tool, tc.tool_class, tc.ok \
             FROM file_touches f \
             LEFT JOIN sessions s ON f.session_id = s.session_id \
             LEFT JOIN tool_calls tc ON f.call_id = tc.call_id \
             WHERE lower(f.path_key) = ? \
               AND ({fid_clause}) \
               AND (? IS NULL OR f.agent = ?) \
               AND (? IS NULL OR {src_expr} = ?) \
             ORDER BY f.ts DESC NULLS LAST, f.session_id ASC, f.step_id ASC \
             LIMIT ?"
        );
        let mut stmt = con.prepare(&sql)?;
        let vals = [
            DuckValue::Text(key_lower),
            opt_str_val(query.agent.as_deref()),
            opt_str_val(query.agent.as_deref()),
            opt_str_val(query.source_id.as_deref()),
            opt_str_val(query.source_id.as_deref()),
            DuckValue::BigInt(clamp_limit(query.limit)),
        ];
        let mut rows = stmt.query(params_from_iter(vals))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(FileTouchRecord {
                call_id: r.get(0)?,
                step_id: r.get(1)?,
                session_id: r.get(2)?,
                agent: r.get(3)?,
                source_id: r.get(4)?,
                path: r.get(5)?,
                path_key: r.get(6)?,
                op: r.get(7)?,
                collection_method: r.get(8)?,
                fidelity: r.get(9)?,
                ts: r.get(10)?,
                raw_tool: r.get(11)?,
                tool_class: r.get(12)?,
                ok: r.get(13)?,
            });
        }
        Ok(out)
    }

    fn session_seq_bounds(&self, session_id: &str) -> anyhow::Result<Option<(i64, i64)>> {
        let con = self.open_ro()?;
        let mut stmt = con
            .prepare("SELECT min(seq)::BIGINT, max(seq)::BIGINT FROM steps WHERE session_id = ?")?;
        let mut rows = stmt.query(params![session_id])?;
        if let Some(r) = rows.next()? {
            let min_seq: Option<i64> = r.get(0)?;
            let max_seq: Option<i64> = r.get(1)?;
            Ok(min_seq.zip(max_seq))
        } else {
            Ok(None)
        }
    }

    fn search_steps(&self, query: &SearchStepsQuery) -> anyhow::Result<Vec<SearchHitRecord>> {
        let trimmed = query.query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let con = self.open_ro()?;
        let v1 = is_schema_v1(&self.db_path)?;
        let has_prov = has_provenance_columns(&self.db_path)?;
        let pruned_expr = if v1 {
            "FALSE"
        } else {
            "coalesce(s.source_pruned, FALSE)"
        };
        let pruned_guard = if v1 || query.include_pruned {
            "TRUE"
        } else {
            "NOT coalesce(s.source_pruned, FALSE)"
        };
        let src_expr = if has_prov {
            "coalesce(s.source_id, 'local')"
        } else {
            "'local'"
        };
        let case_sensitive = query.mode.eq_ignore_ascii_case("exact");
        let match_expr = if case_sensitive {
            "strpos(coalesce(st.text, ''), ?) > 0"
        } else {
            "strpos(lower(coalesce(st.text, '')), lower(?)) > 0"
        };
        let norm_prefix = query.project_prefix.as_deref().map(normalized_key);

        let sql = format!(
            "SELECT st.step_id, st.session_id, st.agent, {src_expr}, st.seq, st.role, st.kind, \
                    st.ts::VARCHAR, s.project, s.source_path, coalesce(st.text_len, 0), st.text, \
                    {pruned_expr} \
             FROM steps st \
             JOIN sessions s ON st.session_id = s.session_id \
             WHERE ({pruned_guard}) \
               AND {match_expr} \
               AND (? IS NULL OR starts_with(lower(coalesce(s.project_key, s.project, '')), ?)) \
               AND (? IS NULL OR st.agent = ?) \
               AND (? IS NULL OR {src_expr} = ?) \
               AND (? IS NULL OR st.role = ?) \
               AND (? IS NULL OR st.session_id = ?) \
             ORDER BY coalesce(st.ts, s.ended_at, s.started_at) DESC NULLS LAST, \
                      st.session_id ASC, st.seq DESC \
             LIMIT ? OFFSET ?"
        );
        let mut stmt = con.prepare(&sql)?;
        let vals = [
            DuckValue::Text(trimmed.to_string()),
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(query.agent.as_deref()),
            opt_str_val(query.agent.as_deref()),
            opt_str_val(query.source_id.as_deref()),
            opt_str_val(query.source_id.as_deref()),
            opt_str_val(query.role.as_deref()),
            opt_str_val(query.role.as_deref()),
            opt_str_val(query.session_id.as_deref()),
            opt_str_val(query.session_id.as_deref()),
            DuckValue::BigInt(clamp_limit(query.limit)),
            DuckValue::BigInt(i64::try_from(query.offset).unwrap_or(0)),
        ];
        let mut rows = stmt.query(params_from_iter(vals))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(SearchHitRecord {
                step_id: r.get(0)?,
                session_id: r.get(1)?,
                agent: r.get(2)?,
                source_id: r.get(3)?,
                seq: r.get(4)?,
                role: r.get(5)?,
                kind: r.get(6)?,
                ts: r.get(7)?,
                project: r.get(8)?,
                source_path: r.get(9)?,
                text_len: r.get(10)?,
                text: r.get(11)?,
                source_pruned: r.get(12)?,
            });
        }
        Ok(out)
    }

    fn search_advanced(
        &self,
        query: &crate::search::SearchQuery,
        embedder: &dyn Embedder,
    ) -> anyhow::Result<crate::search::SearchResponse> {
        crate::search::search_index(&self.db_path, query, Some(embedder))
    }

    fn related_sessions(
        &self,
        query: &crate::search::RelatedSessionsQuery,
    ) -> anyhow::Result<Vec<crate::search::RelatedSessionRecord>> {
        crate::search::find_related_sessions(&self.db_path, query)
    }

    fn analytics(&self, filter: &AnalyticsFilter) -> anyhow::Result<AnalyticsSummary> {
        let allowed_set: Option<BTreeSet<&str>> = filter
            .session_ids
            .as_ref()
            .map(|ids| ids.iter().map(String::as_str).collect());
        if let Some(ref set) = allowed_set
            && set.is_empty()
        {
            return Ok(AnalyticsSummary::default());
        }

        let con = self.open_ro()?;
        let v1 = is_schema_v1(&self.db_path)?;
        let has_prov = has_provenance_columns(&self.db_path)?;
        let pruned_guard = if v1 || filter.include_pruned {
            "TRUE"
        } else {
            "NOT coalesce(s.source_pruned, FALSE)"
        };
        let src_cols = if has_prov {
            "coalesce(s.source_id, 'local'), coalesce(s.source_kind, 'local')"
        } else {
            "'local', 'local'"
        };
        let src_expr = if has_prov {
            "coalesce(s.source_id, 'local')"
        } else {
            "'local'"
        };
        let norm_prefix = filter.project_prefix.as_deref().map(normalized_key);

        let token_select = if v1 {
            "0::BIGINT, 0::BIGINT, 0::BIGINT, 0::BIGINT"
        } else {
            "coalesce(tok.in_tok, 0)::BIGINT, coalesce(tok.out_tok, 0)::BIGINT, \
             coalesce(tok.cw_tok, 0)::BIGINT, coalesce(tok.cr_tok, 0)::BIGINT"
        };
        let token_join = if v1 {
            String::new()
        } else {
            "LEFT JOIN ( \
                SELECT session_id, \
                       sum(coalesce(input_tokens, 0)) AS in_tok, \
                       sum(coalesce(output_tokens, 0)) AS out_tok, \
                       sum(coalesce(cache_write_tokens, 0)) AS cw_tok, \
                       sum(coalesce(cache_read_tokens, 0)) AS cr_tok \
                FROM steps GROUP BY session_id \
             ) tok ON s.session_id = tok.session_id "
                .to_string()
        };

        let sess_sql = format!(
            "SELECT s.session_id, s.agent, coalesce(s.n_steps, 0)::BIGINT, \
                    coalesce(s.n_tool_calls, 0)::BIGINT, {token_select}, {src_cols} \
             FROM sessions s \
             {token_join}\
             WHERE ({pruned_guard}) \
               AND (? IS NULL OR starts_with(lower(coalesce(s.project_key, s.project, '')), ?)) \
               AND (? IS NULL OR s.agent = ?) \
               AND (? IS NULL OR {src_expr} = ?) \
               AND (? IS NULL OR coalesce(s.ended_at, s.started_at) >= TRY_CAST(? AS TIMESTAMP)) \
               AND (? IS NULL OR coalesce(s.ended_at, s.started_at) <= TRY_CAST(? AS TIMESTAMP))"
        );

        let sess_vals = [
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(filter.agent.as_deref()),
            opt_str_val(filter.agent.as_deref()),
            opt_str_val(filter.source_id.as_deref()),
            opt_str_val(filter.source_id.as_deref()),
            opt_str_val(filter.since.as_deref()),
            opt_str_val(filter.since.as_deref()),
            opt_str_val(filter.until.as_deref()),
            opt_str_val(filter.until.as_deref()),
        ];

        let mut summary = AnalyticsSummary::default();
        let mut by_agent_map: BTreeMap<String, AgentAnalyticsRow> = BTreeMap::new();
        let mut by_source_map: BTreeMap<String, SourceAnalyticsRow> = BTreeMap::new();

        {
            let mut stmt = con.prepare(&sess_sql)?;
            let mut rows = stmt.query(params_from_iter(sess_vals.clone()))?;
            while let Some(r) = rows.next()? {
                let sid: String = r.get(0)?;
                if let Some(ref set) = allowed_set
                    && !set.contains(sid.as_str())
                {
                    continue;
                }
                let agent: String = r.get(1)?;
                let steps: i64 = r.get(2)?;
                let tool_calls: i64 = r.get(3)?;
                let in_tok: i64 = r.get(4)?;
                let out_tok: i64 = r.get(5)?;
                let cw_tok: i64 = r.get(6)?;
                let cr_tok: i64 = r.get(7)?;
                let source_id: String = r.get(8)?;
                let source_kind: String = r.get(9)?;

                summary.total_sessions += 1;
                summary.total_steps += steps;
                summary.total_tool_calls += tool_calls;
                summary.total_input_tokens += in_tok;
                summary.total_output_tokens += out_tok;
                summary.total_cache_write_tokens += cw_tok;
                summary.total_cache_read_tokens += cr_tok;

                let entry = by_agent_map
                    .entry(agent.clone())
                    .or_insert(AgentAnalyticsRow {
                        agent,
                        sessions: 0,
                        steps: 0,
                        tool_calls: 0,
                        input_tokens: 0,
                        output_tokens: 0,
                        cache_write_tokens: 0,
                        cache_read_tokens: 0,
                    });
                entry.sessions += 1;
                entry.steps += steps;
                entry.tool_calls += tool_calls;
                entry.input_tokens += in_tok;
                entry.output_tokens += out_tok;
                entry.cache_write_tokens += cw_tok;
                entry.cache_read_tokens += cr_tok;

                let src_entry =
                    by_source_map
                        .entry(source_id.clone())
                        .or_insert(SourceAnalyticsRow {
                            source_id,
                            source_kind,
                            sessions: 0,
                            steps: 0,
                            tool_calls: 0,
                            input_tokens: 0,
                            output_tokens: 0,
                            cache_write_tokens: 0,
                            cache_read_tokens: 0,
                        });
                src_entry.sessions += 1;
                src_entry.steps += steps;
                src_entry.tool_calls += tool_calls;
                src_entry.input_tokens += in_tok;
                src_entry.output_tokens += out_tok;
                src_entry.cache_write_tokens += cw_tok;
                src_entry.cache_read_tokens += cr_tok;
            }
        }

        let tool_sql = format!(
            "SELECT tc.session_id, coalesce(tc.raw_tool, ''), coalesce(tc.tool_class, ''), \
                    count(*)::BIGINT, sum(CASE WHEN tc.ok = FALSE THEN 1 ELSE 0 END)::BIGINT \
             FROM tool_calls tc \
             JOIN sessions s ON tc.session_id = s.session_id \
             WHERE ({pruned_guard}) \
               AND (? IS NULL OR starts_with(lower(coalesce(s.project_key, s.project, '')), ?)) \
               AND (? IS NULL OR s.agent = ?) \
               AND (? IS NULL OR {src_expr} = ?) \
               AND (? IS NULL OR coalesce(s.ended_at, s.started_at) >= TRY_CAST(? AS TIMESTAMP)) \
               AND (? IS NULL OR coalesce(s.ended_at, s.started_at) <= TRY_CAST(? AS TIMESTAMP)) \
             GROUP BY tc.session_id, coalesce(tc.raw_tool, ''), coalesce(tc.tool_class, '')"
        );

        let mut tool_map: BTreeMap<(String, String), ToolCountRow> = BTreeMap::new();
        {
            let mut stmt = con.prepare(&tool_sql)?;
            let mut rows = stmt.query(params_from_iter(sess_vals))?;
            while let Some(r) = rows.next()? {
                let sid: String = r.get(0)?;
                if let Some(ref set) = allowed_set
                    && !set.contains(sid.as_str())
                {
                    continue;
                }
                let raw_tool: String = r.get(1)?;
                let tool_class: String = r.get(2)?;
                let calls: i64 = r.get(3)?;
                let errors: i64 = r.get(4)?;

                let entry = tool_map
                    .entry((raw_tool.clone(), tool_class.clone()))
                    .or_insert(ToolCountRow {
                        raw_tool,
                        tool_class,
                        calls: 0,
                        errors: 0,
                    });
                entry.calls += calls;
                entry.errors += errors;
            }
        }

        let mut by_agent: Vec<AgentAnalyticsRow> = by_agent_map.into_values().collect();
        by_agent.sort_by(|a, b| b.sessions.cmp(&a.sessions).then(a.agent.cmp(&b.agent)));
        summary.by_agent = by_agent;

        let mut by_source: Vec<SourceAnalyticsRow> = by_source_map.into_values().collect();
        by_source.sort_by(|a, b| {
            b.sessions
                .cmp(&a.sessions)
                .then(a.source_id.cmp(&b.source_id))
        });
        summary.by_source = by_source;

        let mut top_tools: Vec<ToolCountRow> = tool_map.into_values().collect();
        top_tools.sort_by(|a, b| {
            b.calls
                .cmp(&a.calls)
                .then(a.raw_tool.cmp(&b.raw_tool))
                .then(a.tool_class.cmp(&b.tool_class))
        });
        top_tools.truncate(25);
        summary.top_tools = top_tools;

        Ok(summary)
    }
}

// ---------------------------------------------------------------------------
// 4. Provenance Signer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    pub algorithm: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_b64: Option<String>,
    pub signature_b64: String,
    pub payload_sha256: String,
}

/// Cryptographic signer for evidence packs (`NoopSigner`, `Ed25519Signer`, or Reliquary ledger key).
pub trait ProvenanceSigner: Send + Sync {
    fn key_id(&self) -> Option<&str>;
    fn sign_bytes(&self, payload: &[u8]) -> anyhow::Result<Option<SignatureEnvelope>>;
    fn verify_bytes(&self, payload: &[u8], envelope: &SignatureEnvelope) -> anyhow::Result<bool>;
}

/// Default no-op signer emitting unsigned packs when no key is configured.
#[derive(Debug, Clone, Default)]
pub struct NoopSigner;

impl ProvenanceSigner for NoopSigner {
    fn key_id(&self) -> Option<&str> {
        None
    }

    fn sign_bytes(&self, _payload: &[u8]) -> anyhow::Result<Option<SignatureEnvelope>> {
        Ok(None)
    }

    fn verify_bytes(&self, payload: &[u8], envelope: &SignatureEnvelope) -> anyhow::Result<bool> {
        if envelope.algorithm != "none" {
            return Ok(false);
        }
        Ok(hex::encode_sha256(payload) == envelope.payload_sha256)
    }
}

/// Local Ed25519 provenance signer backed by `ed25519-dalek` (`SigningKey` zeroized on drop).
#[derive(Clone)]
pub struct Ed25519Signer {
    key_id: String,
    signing_key: SigningKey,
}

impl std::fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("key_id", &self.key_id)
            .field("public_key_b64", &self.public_key_b64())
            .finish()
    }
}

impl Ed25519Signer {
    /// Generate a fresh CSPRNG Ed25519 keypair under `key_id`.
    pub fn generate(key_id: impl Into<String>) -> anyhow::Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|e| anyhow::anyhow!("CSPRNG failed generating Ed25519 seed: {e}"))?;
        Ok(Self::from_seed_bytes(key_id, seed))
    }

    #[must_use]
    pub fn from_seed_bytes(key_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    #[must_use]
    pub fn public_key_b64(&self) -> String {
        BASE64.encode(self.signing_key.verifying_key().to_bytes())
    }
}

impl ProvenanceSigner for Ed25519Signer {
    fn key_id(&self) -> Option<&str> {
        Some(&self.key_id)
    }

    fn sign_bytes(&self, payload: &[u8]) -> anyhow::Result<Option<SignatureEnvelope>> {
        let sig = self.signing_key.sign(payload);
        Ok(Some(SignatureEnvelope {
            algorithm: "ed25519".to_string(),
            key_id: self.key_id.clone(),
            public_key_b64: Some(self.public_key_b64()),
            signature_b64: BASE64.encode(sig.to_bytes()),
            payload_sha256: hex::encode_sha256(payload),
        }))
    }

    fn verify_bytes(&self, payload: &[u8], envelope: &SignatureEnvelope) -> anyhow::Result<bool> {
        if envelope.algorithm != "ed25519" {
            return Ok(false);
        }
        if hex::encode_sha256(payload) != envelope.payload_sha256 {
            return Ok(false);
        }
        let sig_raw = BASE64
            .decode(&envelope.signature_b64)
            .context("decoding Ed25519 signature base64")?;
        let sig_arr: [u8; 64] = sig_raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Ed25519 signature byte length"))?;
        let signature = Signature::from_bytes(&sig_arr);
        let vk = match &envelope.public_key_b64 {
            Some(pk_b64) => {
                let pk_raw = BASE64
                    .decode(pk_b64)
                    .context("decoding Ed25519 public key base64")?;
                let pk_arr: [u8; 32] = pk_raw
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid Ed25519 public key byte length"))?;
                if pk_arr != self.signing_key.verifying_key().to_bytes() {
                    return Ok(false);
                }
                VerifyingKey::from_bytes(&pk_arr)?
            }
            None => self.signing_key.verifying_key(),
        };
        Ok(vk.verify_strict(payload, &signature).is_ok())
    }
}

mod hex {
    use sha2::{Digest, Sha256};

    pub(super) fn encode_sha256(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        crate::hex_lower(&h.finalize())
    }
}

// ---------------------------------------------------------------------------
// 5. Redaction Policy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionOutcome {
    pub text: String,
    pub redactions: BTreeMap<String, usize>,
    pub total_hits: usize,
}

/// Host redaction policy (standalone secret regexes or host/vault DLP policy).
pub trait RedactionPolicy: Send + Sync {
    fn policy_name(&self) -> &str;
    fn redact_text(&self, input: &str) -> RedactionOutcome;
}

/// Standalone redactor delegating to `agent_graph_core::redact::redact`.
#[derive(Debug, Clone, Default)]
pub struct BuiltinRedactionPolicy;

impl RedactionPolicy for BuiltinRedactionPolicy {
    fn policy_name(&self) -> &'static str {
        "builtin-secret-patterns"
    }

    fn redact_text(&self, input: &str) -> RedactionOutcome {
        let (text, hits) = redact(input);
        let total_hits = hits.values().sum();
        RedactionOutcome {
            text,
            redactions: hits,
            total_hits,
        }
    }
}

/// Opt-out redaction policy for exports/packs (`--redaction off`) independent of storage policy.
#[derive(Debug, Clone, Default)]
pub struct NoopRedactionPolicy;

impl RedactionPolicy for NoopRedactionPolicy {
    fn policy_name(&self) -> &'static str {
        "off"
    }

    fn redact_text(&self, input: &str) -> RedactionOutcome {
        RedactionOutcome {
            text: input.to_string(),
            redactions: BTreeMap::new(),
            total_hits: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// 6. Embedder Port (Noop default + Local Loopback HTTP OpenAI/Ollama client)
// ---------------------------------------------------------------------------

/// Local or host-provided text embedding provider.
pub trait Embedder: Send + Sync {
    fn model_id(&self) -> &str;
    fn dimension(&self) -> usize;
    fn is_available(&self) -> bool;
    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>>;
}

/// Standalone fail-open default when no local embedding runtime is configured.
#[derive(Debug, Clone, Default)]
pub struct NoopEmbedder;

impl Embedder for NoopEmbedder {
    fn model_id(&self) -> &'static str {
        "none"
    }

    fn dimension(&self) -> usize {
        0
    }

    fn is_available(&self) -> bool {
        false
    }

    fn embed_batch(&self, _texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        Ok(Vec::new())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    host: String,
    port: u16,
    path: String,
    host_header: String,
}

fn parse_http_url(raw: &str, allow_remote: bool) -> anyhow::Result<ParsedHttpUrl> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .context("LocalHttpEmbedder supports only http:// URLs")?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .context("invalid IPv6 host in embedder URL")?;
        let h = &after_bracket[..close];
        let port_str = after_bracket[close + 1..].trim_start_matches(':');
        let p = if port_str.is_empty() {
            80
        } else {
            port_str
                .parse::<u16>()
                .context("invalid port in embedder URL")?
        };
        (format!("[{h}]"), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .context("invalid port in embedder URL")?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        bail!("empty host in embedder URL");
    }
    if !allow_remote && !is_loopback_host(&host) {
        bail!("refusing non-loopback embedder host '{host}' without explicit allow_remote");
    }
    let path = if path_part.is_empty() {
        "/api/embed".to_string()
    } else {
        path_part.to_string()
    };
    Ok(ParsedHttpUrl {
        host,
        port,
        path,
        host_header: authority.to_string(),
    })
}

fn decode_chunked_http(raw: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|rel| pos + rel)
            .context("malformed chunked HTTP response")?;
        let size_hex = std::str::from_utf8(&raw[pos..line_end])
            .context("non-UTF8 chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz = usize::from_str_radix(size_hex, 16).context("invalid chunk size")?;
        pos = line_end + 2;
        if sz == 0 {
            break;
        }
        if pos + sz > raw.len() {
            bail!("truncated HTTP chunk body");
        }
        out.extend_from_slice(&raw[pos..pos + sz]);
        pos += sz;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Optional loopback HTTP/1.1 embedder supporting Ollama (`/api/embed`) and OpenAI (`/v1/embeddings`).
#[derive(Debug, Clone)]
pub struct LocalHttpEmbedder {
    pub endpoint: String,
    pub model: String,
    pub dim: usize,
    pub timeout: std::time::Duration,
    pub allow_remote: bool,
    pub max_batch_size: usize,
    pub max_retries: usize,
    detected_dim: Arc<AtomicUsize>,
}

impl LocalHttpEmbedder {
    pub fn new(endpoint: impl Into<String>, model: impl Into<String>) -> anyhow::Result<Self> {
        let ep = endpoint.into();
        parse_http_url(&ep, false)?;
        let m = model.into();
        Ok(Self {
            endpoint: ep,
            model: if m.trim().is_empty() {
                "embeddinggemma".to_string()
            } else {
                m
            },
            dim: 0,
            timeout: std::time::Duration::from_secs(5),
            allow_remote: false,
            max_batch_size: 32,
            max_retries: 2,
            detected_dim: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[must_use]
    pub fn with_allow_remote(mut self, allow: bool) -> Self {
        self.allow_remote = allow;
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_max_batch_size(mut self, size: usize) -> Self {
        self.max_batch_size = size.max(1);
        self
    }

    #[must_use]
    pub fn with_max_retries(mut self, retries: usize) -> Self {
        self.max_retries = retries;
        self
    }

    fn post_chunk(
        &self,
        parsed: &ParsedHttpUrl,
        texts: &[&str],
    ) -> anyhow::Result<(u16, Vec<Vec<f32>>)> {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpStream, ToSocketAddrs as _};

        let connect_host = parsed.host.trim_start_matches('[').trim_end_matches(']');
        let addr = (connect_host, parsed.port)
            .to_socket_addrs()?
            .next()
            .context("could not resolve embedder address")?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)
            .with_context(|| format!("connecting to embedder {}", self.endpoint))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let payload = serde_json::json!({
            "model": self.model,
            "input": texts,
        });
        let body = serde_json::to_vec(&payload)?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            parsed.path,
            parsed.host_header,
            body.len()
        );
        stream.write_all(req.as_bytes())?;
        stream.write_all(&body)?;
        stream.flush()?;

        let mut raw = Vec::new();
        stream.take(16 * 1024 * 1024).read_to_end(&mut raw)?;
        let hdr_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .context("malformed HTTP response from embedder")?;
        let hdr = String::from_utf8_lossy(&raw[..hdr_end]);
        let status_code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Ok((status_code, Vec::new()));
        }
        let body_bytes = if hdr
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked_http(&raw[hdr_end + 4..])?
        } else {
            raw[hdr_end + 4..].to_vec()
        };
        let val: serde_json::Value =
            serde_json::from_slice(&body_bytes).context("parsing JSON response from embedder")?;
        let parse_vec = |nums: &[serde_json::Value]| -> anyhow::Result<Vec<f32>> {
            let mut v = Vec::with_capacity(nums.len());
            for n in nums {
                let x = n.as_f64().context("embedding element is not numeric")? as f32;
                anyhow::ensure!(x.is_finite(), "embedding contains non-finite float");
                v.push(x);
            }
            anyhow::ensure!(!v.is_empty(), "empty embedding vector");
            Ok(v)
        };

        if let Some(arr) = val.get("embeddings").and_then(|v| v.as_array()) {
            let mut out = Vec::with_capacity(arr.len());
            for row in arr {
                let nums = row.as_array().context("embedding row is not an array")?;
                out.push(parse_vec(nums)?);
            }
            return Ok((status_code, out));
        }
        if let Some(data) = val.get("data").and_then(|v| v.as_array()) {
            let mut indexed: Vec<(usize, Vec<f32>)> = Vec::with_capacity(data.len());
            for (pos, item) in data.iter().enumerate() {
                let idx = item
                    .get("index")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(pos);
                let nums = item
                    .get("embedding")
                    .and_then(|v| v.as_array())
                    .context("missing embedding array in response data item")?;
                indexed.push((idx, parse_vec(nums)?));
            }
            indexed.sort_by_key(|(idx, _)| *idx);
            let out: Vec<Vec<f32>> = indexed.into_iter().map(|(_, v)| v).collect();
            return Ok((status_code, out));
        }
        bail!("unrecognized embedding JSON response shape")
    }
}

impl Embedder for LocalHttpEmbedder {
    fn model_id(&self) -> &str {
        &self.model
    }

    fn dimension(&self) -> usize {
        let obs = self.detected_dim.load(Ordering::Relaxed);
        if obs > 0 { obs } else { self.dim }
    }

    fn is_available(&self) -> bool {
        !self.endpoint.trim().is_empty()
            && parse_http_url(&self.endpoint, self.allow_remote).is_ok()
    }

    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let parsed = parse_http_url(&self.endpoint, self.allow_remote)?;
        let chunk_size = self.max_batch_size.max(1);
        let mut all_vecs = Vec::with_capacity(texts.len());

        for chunk in texts.chunks(chunk_size) {
            let mut last_err: Option<anyhow::Error> = None;
            let mut chunk_res: Option<Vec<Vec<f32>>> = None;
            let total_attempts = self.max_retries.saturating_add(1);
            for attempt in 0..total_attempts {
                match self.post_chunk(&parsed, chunk) {
                    Ok((status, vecs)) if (200..300).contains(&status) => {
                        if vecs.len() != chunk.len() {
                            bail!(
                                "embedder returned {} vectors for {} inputs",
                                vecs.len(),
                                chunk.len()
                            );
                        }
                        if let Some(first) = vecs.first()
                            && !first.is_empty()
                        {
                            self.detected_dim.store(first.len(), Ordering::Relaxed);
                        }
                        chunk_res = Some(vecs);
                        break;
                    }
                    Ok((status, _)) => {
                        let retryable = matches!(status, 429 | 502 | 503 | 504);
                        last_err = Some(anyhow::anyhow!("embedder HTTP status {status}"));
                        if !retryable || attempt + 1 >= total_attempts {
                            break;
                        }
                    }
                    Err(err) => {
                        last_err = Some(err);
                        if attempt + 1 >= total_attempts {
                            break;
                        }
                    }
                }
                let backoff_ms = if attempt == 0 { 100 } else { 250 };
                std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
            }
            match chunk_res {
                Some(v) => all_vecs.extend(v),
                None => {
                    return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("embed_batch failed")));
                }
            }
        }
        Ok(all_vecs)
    }
}

// ---------------------------------------------------------------------------
// Bundle Context & Signed EvidencePack
// ---------------------------------------------------------------------------

pub struct HostContext {
    pub identity: Arc<dyn Identity>,
    pub roots: Arc<dyn RootRegistryAcl>,
    pub store: Arc<dyn Store>,
    pub signer: Arc<dyn ProvenanceSigner>,
    pub redactor: Arc<dyn RedactionPolicy>,
    pub embedder: Arc<dyn Embedder>,
}

impl HostContext {
    /// Construct default standalone host services backed by `<out_dir>/`.
    pub fn standalone(out_dir: &Path) -> anyhow::Result<Self> {
        let roots = ConfigRootRegistry::load_or_empty(&out_dir.join("roots.json"))?;
        Ok(Self {
            identity: Arc::new(LocalIdentity::default()),
            roots: Arc::new(roots),
            store: Arc::new(
                LocalDuckDbStore::new(out_dir.join("agentgraph.duckdb")).with_event_logs(
                    crate::board_events::roots(&crate::discovery::HostEnv::from_system())
                        .into_iter()
                        .map(|r| r.path)
                        .collect(),
                ),
            ),
            signer: Arc::new(NoopSigner),
            redactor: Arc::new(BuiltinRedactionPolicy),
            embedder: Arc::new(NoopEmbedder),
        })
    }

    #[must_use]
    pub fn with_signer(mut self, signer: Arc<dyn ProvenanceSigner>) -> Self {
        self.signer = signer;
        self
    }

    #[must_use]
    pub fn with_identity(mut self, identity: Arc<dyn Identity>) -> Self {
        self.identity = identity;
        self
    }

    #[must_use]
    pub fn with_roots(mut self, roots: Arc<dyn RootRegistryAcl>) -> Self {
        self.roots = roots;
        self
    }

    #[must_use]
    pub fn with_store(mut self, store: Arc<dyn Store>) -> Self {
        self.store = store;
        self
    }

    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<dyn RedactionPolicy>) -> Self {
        self.redactor = redactor;
        self
    }

    #[must_use]
    pub fn with_embedder(mut self, embedder: Arc<dyn Embedder>) -> Self {
        self.embedder = embedder;
        self
    }
}

#[derive(Debug, Clone)]
pub struct PackRequest<'a> {
    pub credential: Option<&'a str>,
    pub root_id: Option<&'a str>,
    pub path: &'a str,
    pub observed_only: bool,
    pub max_touches: usize,
    pub max_steps_per_session: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UnsignedEvidencePack {
    pub version: u32,
    pub created_at: String,
    pub issuer_subject: String,
    pub root_id: String,
    pub subject_path: String,
    pub redaction_policy: String,
    pub redaction_hits: usize,
    pub schema_fingerprint: String,
    pub derivation_version: i64,
    pub summary: String,
    pub touches: Vec<FileTouchRecord>,
    pub steps: Vec<StepRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidencePack {
    pub version: u32,
    pub created_at: String,
    pub issuer_subject: String,
    pub root_id: String,
    pub subject_path: String,
    pub redaction_policy: String,
    pub redaction_hits: usize,
    pub schema_fingerprint: String,
    pub derivation_version: i64,
    pub summary: String,
    pub touches: Vec<FileTouchRecord>,
    pub steps: Vec<StepRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureEnvelope>,
}

impl EvidencePack {
    fn canonical_unsigned_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let unsigned = UnsignedEvidencePack {
            version: self.version,
            created_at: self.created_at.clone(),
            issuer_subject: self.issuer_subject.clone(),
            root_id: self.root_id.clone(),
            subject_path: self.subject_path.clone(),
            redaction_policy: self.redaction_policy.clone(),
            redaction_hits: self.redaction_hits,
            schema_fingerprint: self.schema_fingerprint.clone(),
            derivation_version: self.derivation_version,
            summary: self.summary.clone(),
            touches: self.touches.clone(),
            steps: self.steps.clone(),
        };
        Ok(serde_json::to_vec(&unsigned)?)
    }
}

fn session_fully_authorized(
    ctx: &HostContext,
    caller: &CallerIdentity,
    session_id: &str,
) -> anyhow::Result<bool> {
    if let Some(sess) = ctx.store.get_session(session_id)?
        && let Some(ref proj) = sess.project
        && ctx.roots.resolve_path(caller, proj, None).is_err()
    {
        return Ok(false);
    }
    for p in ctx.store.session_paths(session_id)? {
        if ctx.roots.resolve_path(caller, &p, None).is_err() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Build a redacted and optionally cryptographically signed `EvidencePack` through [`HostContext`].
pub fn build_signed_pack(ctx: &HostContext, req: &PackRequest<'_>) -> anyhow::Result<EvidencePack> {
    build_signed_pack_for_source(ctx, req, None)
}

/// Variant of [`build_signed_pack`] filtering touches/steps by an optional `source_id`.
pub fn build_signed_pack_for_source(
    ctx: &HostContext,
    req: &PackRequest<'_>,
    source_id: Option<&str>,
) -> anyhow::Result<EvidencePack> {
    let caller = ctx.identity.resolve_caller(req.credential)?;
    let resolved = ctx.roots.resolve_path(&caller, req.path, req.root_id)?;
    let v1 = ctx.store.is_schema_v1()?;
    let schema_fingerprint = current_fingerprint(v1);

    let mut touches = ctx.store.file_history(&FileHistoryQuery {
        path_key: path_key(&resolved.canonical_path),
        observed_only: req.observed_only,
        agent: None,
        source_id: source_id.map(ToString::to_string),
        limit: req.max_touches,
    })?;
    let roots = ctx.roots.list_roots(&caller)?;
    let matched_root = roots.iter().find(|r| r.id == resolved.root_id);
    if let Some(alias_path) = matched_root.and_then(|r| alias_path_for_resolved(&r.path, &resolved))
    {
        let alias_touches = ctx.store.file_history(&FileHistoryQuery {
            path_key: path_key(&alias_path),
            observed_only: req.observed_only,
            agent: None,
            source_id: source_id.map(ToString::to_string),
            limit: req.max_touches,
        })?;
        touches = merge_file_history_touches(touches, alias_touches, req.max_touches);
    }

    let mut seen_sessions = BTreeSet::new();
    let mut steps = Vec::new();
    let mut total_hits = 0usize;

    for t in &mut touches {
        let red_p = ctx.redactor.redact_text(&t.path);
        total_hits += red_p.total_hits;
        t.path = red_p.text;

        let red_pk = ctx.redactor.redact_text(&t.path_key);
        total_hits += red_pk.total_hits;
        t.path_key = red_pk.text;

        if let Some(ref raw_tool) = t.raw_tool {
            let red_rt = ctx.redactor.redact_text(raw_tool);
            total_hits += red_rt.total_hits;
            t.raw_tool = Some(red_rt.text);
        }

        if !seen_sessions.insert(t.session_id.clone()) {
            continue;
        }
        if !session_fully_authorized(ctx, &caller, &t.session_id)? {
            continue;
        }
        let session_steps =
            ctx.store
                .get_session_steps(&t.session_id, 0, req.max_steps_per_session)?;
        for mut st in session_steps {
            if let Some(ref raw_txt) = st.text {
                let red = ctx.redactor.redact_text(raw_txt);
                total_hits += red.total_hits;
                st.text = Some(red.text);
            }
            steps.push(st);
        }
    }

    let red_subject = ctx.redactor.redact_text(&resolved.relative_path);
    total_hits += red_subject.total_hits;

    let raw_summary = format!(
        "path={} ({} touch(es) across {} session(s))",
        red_subject.text,
        touches.len(),
        seen_sessions.len()
    );
    let red_summary = ctx.redactor.redact_text(&raw_summary);
    total_hits += red_summary.total_hits;

    let mut pack = EvidencePack {
        version: 1,
        created_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        issuer_subject: caller.subject,
        root_id: resolved.root_id,
        subject_path: red_subject.text,
        redaction_policy: ctx.redactor.policy_name().to_string(),
        redaction_hits: total_hits,
        schema_fingerprint,
        derivation_version: DERIVATION_VERSION,
        summary: red_summary.text,
        touches,
        steps,
        signature: None,
    };

    let payload = pack.canonical_unsigned_bytes()?;
    pack.signature = ctx.signer.sign_bytes(&payload)?;
    Ok(pack)
}

/// Verify an [`EvidencePack`]'s [`SignatureEnvelope`] using `signer`.
pub fn verify_evidence_pack(
    signer: &dyn ProvenanceSigner,
    pack: &EvidencePack,
) -> anyhow::Result<bool> {
    let Some(ref env) = pack.signature else {
        return Ok(false);
    };
    let payload = pack.canonical_unsigned_bytes()?;
    signer.verify_bytes(&payload, env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_sensitive_containment_rejects_case_mismatched_sibling_root() {
        let root = Path::new("/srv/Repo");
        let sibling = Path::new("/srv/repo/private.txt");
        let valid = Path::new("/srv/Repo/src/lib.rs");
        assert!(contains_path_with_case(root, sibling, false).is_none());
        assert_eq!(
            contains_path_with_case(root, valid, false).as_deref(),
            Some("src/lib.rs")
        );
        // Case-insensitive mode (Windows) allows differing casing within the same volume path.
        assert_eq!(
            contains_path_with_case(root, sibling, true).as_deref(),
            Some("private.txt")
        );
    }

    fn touch_fixture(
        session_id: &str,
        step_id: &str,
        path: &str,
        ts: Option<&str>,
    ) -> FileTouchRecord {
        FileTouchRecord {
            call_id: Some(format!("c-{step_id}")),
            step_id: Some(step_id.to_string()),
            session_id: session_id.to_string(),
            agent: "claude_code".to_string(),
            source_id: None,
            path: path.to_string(),
            path_key: path_key(path),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: ts.map(ToString::to_string),
            raw_tool: Some("Edit".to_string()),
            tool_class: Some("edit".to_string()),
            ok: Some(true),
        }
    }

    #[test]
    fn alias_path_for_resolved_handles_canonical_and_alias_roots() {
        let resolved_file = ResolvedRootPath {
            root_id: "r1".to_string(),
            root_path: "/private/var/folders/repo".to_string(),
            canonical_path: "/private/var/folders/repo/src/lib.rs".to_string(),
            relative_path: "src/lib.rs".to_string(),
        };
        assert_eq!(
            alias_path_for_resolved("/private/var/folders/repo", &resolved_file),
            None
        );
        assert_eq!(
            alias_path_for_resolved("/var/folders/repo", &resolved_file).as_deref(),
            Some("/var/folders/repo/src/lib.rs")
        );

        let resolved_dot = ResolvedRootPath {
            root_id: "r1".to_string(),
            root_path: "/private/var/folders/repo".to_string(),
            canonical_path: "/private/var/folders/repo".to_string(),
            relative_path: ".".to_string(),
        };
        assert_eq!(
            alias_path_for_resolved("/var/folders/repo", &resolved_dot).as_deref(),
            Some("/var/folders/repo")
        );
    }

    #[test]
    fn merge_file_history_touches_dedups_and_sorts_descending() {
        let t_old = touch_fixture("s1", "st1", "/var/repo/a.rs", Some("2026-12-01T10:00:00Z"));
        let t_new = touch_fixture(
            "s2",
            "st2",
            "/private/var/repo/a.rs",
            Some("2026-12-03T10:00:00Z"),
        );
        let t_dup = touch_fixture(
            "s2",
            "st2",
            "/private/var/repo/a.rs",
            Some("2026-12-03T10:00:00Z"),
        );
        let t_none = touch_fixture("s3", "st3", "/var/repo/a.rs", None);

        let merged = merge_file_history_touches(vec![t_old, t_none], vec![t_new, t_dup], 3);
        let ids: Vec<&str> = merged.iter().map(|t| t.session_id.as_str()).collect();
        assert_eq!(ids, vec!["s2", "s1", "s3"]);
    }
}
