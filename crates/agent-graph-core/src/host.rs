//! Narrow host interfaces (`Identity`, `RootRegistryAcl`, `Store`, `ProvenanceSigner`,
//! `RedactionPolicy`) with standalone defaults and signed `EvidencePack` support (`THE-1939`).

use crate::model::DERIVATION_VERSION;
use crate::paths::{normalize_path, path_key};
use crate::redact::redact;
use crate::store::{TableCounts, current_fingerprint, is_schema_v1, read_counts};
use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use duckdb::{AccessMode, Config, Connection, params, params_from_iter, types::Value as DuckValue};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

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
        Ok(CallerIdentity {
            subject: self.subject.clone(),
            persona: None,
            scopes: vec!["*".to_string()],
            auth_kind: "local".to_string(),
        })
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

fn contains_path_with_case(root: &Path, candidate: &Path, case_insensitive: bool) -> Option<String> {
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
            bail!("no authorized registered roots for caller '{}'", caller.subject);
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
                let root_norm =
                    normalize_path(Some(&root_canon.to_string_lossy())).unwrap_or_else(|| root.path.clone());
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
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTouchRecord {
    pub call_id: Option<String>,
    pub step_id: Option<String>,
    pub session_id: String,
    pub agent: String,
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

/// Narrow storage port (local DuckDB by default, or Cave DuckLake in `THE-1830`).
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
    fn session_paths(&self, session_id: &str) -> anyhow::Result<Vec<String>>;
    fn file_history(&self, query: &FileHistoryQuery) -> anyhow::Result<Vec<FileTouchRecord>>;
}

/// Read-only local DuckDB store implementing [`Store`] with parameterized SQL queries.
#[derive(Debug, Clone)]
pub struct LocalDuckDbStore {
    pub db_path: PathBuf,
}

impl LocalDuckDbStore {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self { db_path }
    }

    fn open_ro(&self) -> anyhow::Result<Connection> {
        if !self.db_path.exists() {
            bail!("database not found: {}", self.db_path.display());
        }
        Connection::open_with_flags(
            &self.db_path,
            Config::default().access_mode(AccessMode::ReadOnly)?,
        )
        .with_context(|| format!("opening {}", self.db_path.display()))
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

impl Store for LocalDuckDbStore {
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
        let norm_prefix = filter_prefix.map(path_key);
        let like_pat = norm_prefix.as_deref().map(|p| format!("{p}%"));
        let sql = "\
            SELECT coalesce(project, '(unknown)') AS project, \
                   any_value(project_key) AS project_key, \
                   count(*) AS sessions, \
                   coalesce(sum(n_steps), 0)::BIGINT AS steps, \
                   string_agg(DISTINCT agent, ',') AS agents, \
                   max(ended_at)::VARCHAR AS last_active \
            FROM sessions \
            WHERE (? IS NULL OR lower(coalesce(project_key, project, '')) LIKE ?) \
            GROUP BY project \
            ORDER BY sessions DESC, project ASC \
            LIMIT ?";
        let mut stmt = con.prepare(sql)?;
        let vals = [
            opt_str_val(norm_prefix.as_deref()),
            opt_str_val(like_pat.as_deref()),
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
        let like_pat = filter
            .project_prefix
            .as_deref()
            .map(|p| format!("{}%", path_key(p)));

        let sql = format!(
            "SELECT session_id, thread_id, agent, source_path, title, \
                    started_at::VARCHAR, ended_at::VARCHAR, project, git_branch, model, \
                    parent_session_id, coalesce(is_subagent, FALSE), \
                    coalesce(n_steps, 0), coalesce(n_tool_calls, 0), {pruned_expr} \
             FROM sessions \
             WHERE ({pruned_guard}) \
               AND ({subagent_guard}) \
               AND (? IS NULL OR lower(coalesce(project_key, project, '')) LIKE ?) \
               AND (? IS NULL OR agent = ?) \
             ORDER BY coalesce(ended_at, started_at) DESC NULLS LAST, session_id ASC \
             LIMIT ? OFFSET ?"
        );
        let mut stmt = con.prepare(&sql)?;
        let vals = [
            opt_str_val(like_pat.as_deref()),
            opt_str_val(like_pat.as_deref()),
            opt_str_val(filter.agent.as_deref()),
            opt_str_val(filter.agent.as_deref()),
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
            });
        }
        Ok(out)
    }

    fn get_session(&self, session_id: &str) -> anyhow::Result<Option<SessionSummaryRecord>> {
        let con = self.open_ro()?;
        let v1 = is_schema_v1(&self.db_path)?;
        let pruned_expr = if v1 {
            "FALSE"
        } else {
            "coalesce(source_pruned, FALSE)"
        };
        let sql = format!(
            "SELECT session_id, thread_id, agent, source_path, title, \
                    started_at::VARCHAR, ended_at::VARCHAR, project, git_branch, model, \
                    parent_session_id, coalesce(is_subagent, FALSE), \
                    coalesce(n_steps, 0), coalesce(n_tool_calls, 0), {pruned_expr} \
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
        let fid_clause = if query.observed_only {
            "f.fidelity = 'observed'"
        } else {
            "TRUE"
        };
        let key_lower = path_key(&query.path_key);
        let sql = format!(
            "SELECT f.call_id, f.step_id, f.session_id, f.agent, f.path, f.path_key, \
                    f.op, f.collection_method, f.fidelity, f.ts::VARCHAR, \
                    tc.raw_tool, tc.tool_class, tc.ok \
             FROM file_touches f \
             LEFT JOIN tool_calls tc ON f.call_id = tc.call_id \
             WHERE lower(f.path_key) = ? \
               AND ({fid_clause}) \
               AND (? IS NULL OR f.agent = ?) \
             ORDER BY f.ts DESC NULLS LAST, f.session_id ASC, f.step_id ASC \
             LIMIT ?"
        );
        let mut stmt = con.prepare(&sql)?;
        let vals = [
            DuckValue::Text(key_lower),
            opt_str_val(query.agent.as_deref()),
            opt_str_val(query.agent.as_deref()),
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
                path: r.get(4)?,
                path_key: r.get(5)?,
                op: r.get(6)?,
                collection_method: r.get(7)?,
                fidelity: r.get(8)?,
                ts: r.get(9)?,
                raw_tool: r.get(10)?,
                tool_class: r.get(11)?,
                ok: r.get(12)?,
            });
        }
        Ok(out)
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
        format!("{:x}", h.finalize())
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

// ---------------------------------------------------------------------------
// Bundle Context & Signed EvidencePack
// ---------------------------------------------------------------------------

pub struct HostContext {
    pub identity: Arc<dyn Identity>,
    pub roots: Arc<dyn RootRegistryAcl>,
    pub store: Arc<dyn Store>,
    pub signer: Arc<dyn ProvenanceSigner>,
    pub redactor: Arc<dyn RedactionPolicy>,
}

impl HostContext {
    /// Construct default standalone host services backed by `<out_dir>/`.
    pub fn standalone(out_dir: &Path) -> anyhow::Result<Self> {
        let roots = ConfigRootRegistry::load_or_empty(&out_dir.join("roots.json"))?;
        Ok(Self {
            identity: Arc::new(LocalIdentity::default()),
            roots: Arc::new(roots),
            store: Arc::new(LocalDuckDbStore::new(out_dir.join("agentgraph.duckdb"))),
            signer: Arc::new(NoopSigner),
            redactor: Arc::new(BuiltinRedactionPolicy),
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
    let caller = ctx.identity.resolve_caller(req.credential)?;
    let resolved = ctx.roots.resolve_path(&caller, req.path, req.root_id)?;
    let v1 = ctx.store.is_schema_v1()?;
    let schema_fingerprint = current_fingerprint(v1);

    let mut touches = ctx.store.file_history(&FileHistoryQuery {
        path_key: path_key(&resolved.canonical_path),
        observed_only: req.observed_only,
        agent: None,
        limit: req.max_touches,
    })?;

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
}
