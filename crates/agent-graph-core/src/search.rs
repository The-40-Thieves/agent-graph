//! Ranked search, SQLite FTS5 BM25 + embedding hybrid RRF, exact failed-tool search,
//! auto-fuzzy query fallback, aggregations, chaining, file-scoped search, related sessions,
//! and before/after fixed query-set evaluation.

use crate::host::{Embedder, NoopEmbedder};
use crate::manifest::stat_entry;
use crate::paths::{normalize_path, path_key};
use crate::store::{
    DbWriterLockGuard, has_provenance_columns, is_schema_v1, is_transient_db_lock_error, load_full,
    open_duckdb_readonly_resilient, read_counts,
};
use crate::{Emit, FileTouchRow, SessionRow, StepRow, ToolCallRow};
use anyhow::{Context, bail};
use chrono::{NaiveDate, NaiveDateTime, Utc};
use duckdb::Connection as DuckConnection;
use regex::Regex;
use rusqlite::{
    Connection as SqlConnection, OpenFlags, OptionalExtension, params, types::Value as SqlValue,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

pub const SEARCH_INDEX_VERSION: u32 = 4;
const RRF_K: f64 = 60.0;
const HALF_LIFE_DAYS: f64 = 30.0;
const MAX_ARG_PREVIEW_CHARS: usize = 1024;
const MAX_EMBED_TEXT_CHARS: usize = 2000;
const MAX_EXACT_CANDIDATES: usize = 5_000;
const MAX_LEXICAL_CANDIDATES: usize = 500;
const MAX_SEMANTIC_CANDIDATES: usize = 500;
const VOCAB_SCAN_LIMIT: usize = 25_000;
/// An index refresh updates changed sessions in place up to this many; past it, or past half
/// of all sessions, it rebuilds the whole index instead.
const INCREMENTAL_MAX_SESSIONS: usize = 5_000;

static SKILL_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[/\\])skills[/\\]([A-Za-z0-9._-]+)[/\\]SKILL\.md\b").expect("valid regex")
});

static SKILL_JSON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)"(?:skill|skill_name|name)"\s*:\s*"([A-Za-z0-9._:/-]+)""#)
        .expect("valid regex")
});

// ---------------------------------------------------------------------------
// Query & Response Contracts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchQuery {
    pub query: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub rank_by: Option<String>,
    #[serde(default)]
    pub project_prefix: Option<String>,
    #[serde(default)]
    pub project_prefixes: Option<Vec<String>>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub session_ids: Option<Vec<String>>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub file_paths: Option<Vec<String>>,
    #[serde(default)]
    pub include_inferred: bool,
    #[serde(default)]
    pub failed_tools_only: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub include_pruned: bool,
    #[serde(default = "default_true")]
    pub include_aggregations: bool,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
}

fn default_true() -> bool {
    true
}

fn default_limit() -> usize {
    20
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzyRewrite {
    pub original: String,
    pub expanded: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggBucket {
    pub key: String,
    pub hits: usize,
    pub sessions: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchAggregations {
    pub total_matches: usize,
    pub by_agent: Vec<AggBucket>,
    pub by_project: Vec<AggBucket>,
    pub by_day: Vec<AggBucket>,
    pub by_source: Vec<AggBucket>,
}

fn default_content_kind() -> String {
    "transcript".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub step_id: String,
    pub session_id: String,
    pub agent: String,
    #[serde(default = "default_content_kind")]
    pub content_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub seq: i64,
    pub role: String,
    pub kind: String,
    pub ts: Option<String>,
    pub day: Option<String>,
    pub project: Option<String>,
    pub source_path: Option<String>,
    pub source_pruned: bool,
    pub text_len: i64,
    pub text: Option<String>,
    pub snippet: Option<String>,
    pub score: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bm25_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_score: Option<f64>,
    #[serde(default)]
    pub matched_in: Vec<String>,
    #[serde(default)]
    pub tool_names: Vec<String>,
    #[serde(default)]
    pub skill_names: Vec<String>,
    pub has_failed_tool: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub query: String,
    pub mode_requested: String,
    pub mode_applied: String,
    pub rank_by: String,
    pub fuzzy_fallback: bool,
    #[serde(default)]
    pub fuzzy_rewrites: Vec<FuzzyRewrite>,
    pub semantic_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_reason: Option<String>,
    pub total_matches: usize,
    pub has_more: bool,
    pub hits: Vec<SearchHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub highlight_terms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregations: Option<SearchAggregations>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RelatedSessionsQuery {
    pub session_id: String,
    #[serde(default)]
    pub include_pruned: bool,
    #[serde(default = "default_related_limit")]
    pub limit: usize,
}

fn default_related_limit() -> usize {
    10
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelatedSessionRecord {
    pub session_id: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub title: Option<String>,
    pub project: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub source_pruned: bool,
    pub score: f64,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub shared_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStats {
    pub index_path: PathBuf,
    pub docs: usize,
    pub sessions: usize,
    pub file_links: usize,
    pub embedded_docs: usize,
    pub embedder_model: String,
    pub rebuilt: bool,
    pub duration_ms: u128,
    #[serde(default)]
    pub embedder_dim: usize,
    #[serde(default)]
    pub embeddings_reused: usize,
    #[serde(default)]
    pub embeddings_computed: usize,
    #[serde(default)]
    pub embedder_model_changed: bool,
    #[serde(default)]
    pub embed_batches_failed: usize,
    /// The index was updated in place for changed sessions rather than rebuilt whole.
    #[serde(default)]
    pub incremental: bool,
    /// Sessions added, changed or removed by an in-place update.
    #[serde(default)]
    pub sessions_updated: usize,
}

// ---------------------------------------------------------------------------
// Path & Counts Helpers
// ---------------------------------------------------------------------------

/// Default SQLite search sidecar path paired with `db_path`.
#[must_use]
pub fn default_search_index_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("indexes")
        .join("search_index.sqlite")
}

fn normalized_prefix_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let norm = normalize_path(Some(trimmed)).unwrap_or_else(|| trimmed.replace('\\', "/"));
    path_key(&norm)
}

fn canonical_file_key(raw: &str) -> String {
    let norm = normalize_path(Some(raw)).unwrap_or_else(|| raw.trim().replace('\\', "/"));
    path_key(&norm)
}

fn extract_day(ts: Option<&str>) -> Option<String> {
    let s = ts?.trim();
    if s.len() >= 10 && s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        Some(s[..10].to_string())
    } else {
        None
    }
}

fn parse_day_date(day: Option<&str>) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(day?, "%Y-%m-%d").ok()
}

fn parse_ts_secs(ts: Option<&str>) -> Option<i64> {
    let s = ts?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(dt.timestamp());
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(ndt.and_utc().timestamp());
        }
    }
    None
}

fn truncate_str_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => s[..idx].to_string(),
        None => s.to_string(),
    }
}

fn sha256_str(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    crate::hex_lower(&h.finalize())
}

fn encode_f32_le(vec: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vec.len() * 4);
    for &x in vec {
        let v = if x.is_finite() { x } else { 0.0 };
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn decode_f32_le(blob: &[u8]) -> Vec<f32> {
    blob.as_chunks::<4>()
        .0
        .iter()
        .map(|c| {
            let v = f32::from_le_bytes(*c);
            if v.is_finite() { v } else { 0.0 }
        })
        .collect()
}

fn l2_normalize(vec: &[f32]) -> Vec<f32> {
    let sum_sq: f64 = vec
        .iter()
        .map(|&x| {
            let d = f64::from(x);
            if d.is_finite() { d * d } else { 0.0 }
        })
        .sum();
    if sum_sq <= f64::EPSILON || !sum_sq.is_finite() {
        return vec.to_vec();
    }
    let norm = sum_sq.sqrt();
    vec.iter()
        .map(|&x| {
            let v = f64::from(x);
            if v.is_finite() {
                (v / norm) as f32
            } else {
                0.0
            }
        })
        .collect()
}

fn dot_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let acc: f64 = a
        .iter()
        .zip(b.iter())
        .map(|(&x, &y)| {
            let prod = f64::from(x) * f64::from(y);
            if prod.is_finite() { prod } else { 0.0 }
        })
        .sum();
    if acc.is_finite() { acc } else { 0.0 }
}

// ---------------------------------------------------------------------------
// Skill / Tool Metadata Extraction
// ---------------------------------------------------------------------------

fn extract_skill_names_from_text(text: &str, out: &mut BTreeSet<String>) {
    for cap in SKILL_PATH_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            out.insert(m.as_str().to_string());
        }
    }
}

pub(crate) fn extract_skills_from_call(
    raw_tool: &str,
    tool_class: &str,
    arg_preview: &str,
    out: &mut BTreeSet<String>,
) {
    extract_skill_names_from_text(arg_preview, out);
    if tool_class.eq_ignore_ascii_case("skill")
        || raw_tool.eq_ignore_ascii_case("skill")
        || raw_tool.eq_ignore_ascii_case("read_skill")
    {
        for cap in SKILL_JSON_RE.captures_iter(arg_preview) {
            if let Some(m) = cap.get(1) {
                out.insert(m.as_str().to_string());
            }
        }
        let trimmed = arg_preview.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('{')
            && !trimmed.contains(' ')
            && trimmed.len() <= 80
        {
            out.insert(trimmed.to_string());
        }
    }
}

#[derive(Default)]
struct StepToolMeta {
    tools: BTreeSet<String>,
    skills: BTreeSet<String>,
    previews: Vec<String>,
    has_failed: bool,
}

// ---------------------------------------------------------------------------
// Index Schema & Incremental Build/Refresh
// ---------------------------------------------------------------------------

fn create_index_schema(con: &SqlConnection) -> anyhow::Result<()> {
    con.execute_batch(
        "CREATE TABLE IF NOT EXISTS index_meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS docs (
             doc_id INTEGER PRIMARY KEY,
             step_id TEXT UNIQUE NOT NULL,
             session_id TEXT NOT NULL,
             agent TEXT NOT NULL,
             source_id TEXT NOT NULL,
             seq INTEGER NOT NULL,
             role TEXT NOT NULL,
             kind TEXT NOT NULL,
             content_kind TEXT NOT NULL DEFAULT 'transcript',
             ts TEXT,
             day TEXT,
             project TEXT,
             project_key TEXT,
             source_path TEXT,
             source_pruned INTEGER NOT NULL,
             text_len INTEGER NOT NULL,
             text TEXT NOT NULL,
             tool_names TEXT NOT NULL,
             skill_names TEXT NOT NULL,
             arg_previews TEXT NOT NULL,
             has_failed_tool INTEGER NOT NULL,
             content_hash TEXT NOT NULL
         );
         CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
             text,
             tool_names,
             skill_names,
             arg_previews,
             content='docs',
             content_rowid='doc_id',
             tokenize='unicode61'
         );
         CREATE VIRTUAL TABLE IF NOT EXISTS docs_vocab USING fts5vocab(docs_fts, row);
         CREATE TABLE IF NOT EXISTS doc_embeddings (
             doc_id INTEGER PRIMARY KEY,
             model TEXT NOT NULL,
             dim INTEGER NOT NULL,
             content_hash TEXT NOT NULL,
             vec BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS sessions_idx (
             session_id TEXT PRIMARY KEY,
             agent TEXT NOT NULL,
             source_id TEXT NOT NULL,
             title TEXT,
             project TEXT,
             project_key TEXT,
             started_at TEXT,
             ended_at TEXT,
             day TEXT,
             source_pruned INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS session_sigs (
             session_id TEXT PRIMARY KEY,
             sig TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS session_files_idx (
             session_id TEXT NOT NULL,
             path_key TEXT NOT NULL,
             path TEXT NOT NULL,
             observed INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_docs_session ON docs(session_id);
         CREATE INDEX IF NOT EXISTS idx_docs_agent ON docs(agent);
         CREATE INDEX IF NOT EXISTS idx_docs_source ON docs(source_id);
         CREATE INDEX IF NOT EXISTS idx_docs_project_key ON docs(project_key);
         CREATE INDEX IF NOT EXISTS idx_docs_failed ON docs(has_failed_tool);
         CREATE INDEX IF NOT EXISTS idx_docs_content_kind ON docs(content_kind);
         CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions_idx(project_key);
         CREATE INDEX IF NOT EXISTS idx_sfiles_key_obs ON session_files_idx(path_key, observed);
         CREATE INDEX IF NOT EXISTS idx_sfiles_sess ON session_files_idx(session_id);
         CREATE INDEX IF NOT EXISTS idx_emb_model ON doc_embeddings(model);",
    )
    .context("creating search_index.sqlite schema")?;
    Ok(())
}

fn read_meta_map(con: &SqlConnection) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(mut stmt) = con.prepare("SELECT key, value FROM index_meta") else {
        return out;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return out;
    };
    while let Ok(Some(r)) = rows.next() {
        if let (Ok(k), Ok(v)) = (r.get::<_, String>(0), r.get::<_, String>(1)) {
            out.insert(k, v);
        }
    }
    out
}

fn counts_signature(db_path: &Path) -> anyhow::Result<String> {
    let c = read_counts(db_path)?;
    Ok(format!(
        "{}:{}:{}:{}",
        c.sessions, c.steps, c.tool_calls, c.file_touches
    ))
}

fn open_duckdb_ro(db_path: &Path) -> anyhow::Result<DuckConnection> {
    open_duckdb_readonly_resilient(db_path)
}

type CachedEmbeddings = HashMap<(String, String), (usize, Vec<u8>)>;

/// Embeddings a full rebuild can reuse from the index at `index_path`: only those of the
/// active embedder's model or, with no embedder, of the model the index was built with.
/// Returns them with the index's prior model and dimension.
fn load_cached_embeddings(
    index_path: &Path,
    embedder: Option<&dyn Embedder>,
) -> (CachedEmbeddings, Option<(String, usize)>) {
    let mut cached = HashMap::new();
    if !index_path.is_file() {
        return (cached, None);
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(con) = SqlConnection::open_with_flags(index_path, flags) else {
        return (cached, None);
    };
    let _ = con.busy_timeout(Duration::from_millis(2_000));
    let meta = read_meta_map(&con);
    let prior_model = meta
        .get("embedder_model")
        .filter(|m| !m.is_empty() && *m != "none")
        .cloned();
    let prior_dim = meta
        .get("embedder_dim")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let prior = prior_model.clone().map(|m| (m, prior_dim));
    let wanted = embedder
        .filter(|e| e.is_available())
        .map(|e| e.model_id().to_string())
        .or(prior_model);
    let Some(wanted) = wanted else {
        return (cached, prior);
    };
    let Ok(mut stmt) =
        con.prepare("SELECT model, content_hash, dim, vec FROM doc_embeddings WHERE model = ?1")
    else {
        return (cached, prior);
    };
    let Ok(mut rows) = stmt.query([wanted.as_str()]) else {
        return (cached, prior);
    };
    while let Ok(Some(r)) = rows.next() {
        if let (Ok(model), Ok(chash), Ok(dim_i), Ok(vec)) = (
            r.get::<_, String>(0),
            r.get::<_, String>(1),
            r.get::<_, i64>(2),
            r.get::<_, Vec<u8>>(3),
        ) && let Ok(dim) = usize::try_from(dim_i)
        {
            cached.insert((model, chash), (dim, vec));
        }
    }
    (cached, prior)
}

/// `'a','b'` for an SQL `IN (...)` list, quotes doubled.
fn sql_in_list<'a>(ids: impl IntoIterator<Item = &'a String>) -> String {
    ids.into_iter()
        .map(|id| format!("'{}'", id.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",")
}

/// An SQL expression joining `fields` (each a VARCHAR expression, never NULL) so that no two
/// different lists of values give the same string: each value is preceded by its length.
fn sql_encode_fields(fields: &[&str]) -> String {
    let parts: Vec<String> = fields
        .iter()
        .map(|f| format!("length({f})::VARCHAR, ':', {f}"))
        .collect();
    format!("concat({})", parts.join(", "))
}

/// One signature per session over every row the index derives from it: its session row, steps,
/// tool calls and file touches. A session whose signature changed is re-indexed.
fn db_session_signatures(
    dcon: &DuckConnection,
    src_expr: &str,
    pruned_expr: &str,
) -> anyhow::Result<HashMap<String, String>> {
    let src = format!("({src_expr})::VARCHAR");
    let pruned = format!("({pruned_expr})::VARCHAR");
    let session_row = sql_encode_fields(&[
        "coalesce(s.agent, '')",
        &src,
        "coalesce(s.title, '')",
        "coalesce(s.project, '')",
        "coalesce(s.project_key, '')",
        "coalesce(s.started_at::VARCHAR, '')",
        "coalesce(s.ended_at::VARCHAR, '')",
        "coalesce(s.source_path, '')",
        &pruned,
        "coalesce(st.sig, '')",
        "coalesce(tc.sig, '')",
        "coalesce(ft.sig, '')",
    ]);
    let step_row = sql_encode_fields(&[
        "step_id",
        "coalesce(agent, '')",
        "coalesce(seq, 0)::VARCHAR",
        "coalesce(role, '')",
        "coalesce(kind, '')",
        "coalesce(ts::VARCHAR, '')",
        "coalesce(text_len, 0)::VARCHAR",
        "coalesce(text, '')",
        "coalesce(prev_step_id, '')",
        "coalesce(native_id, '')",
    ]);
    let call_row = sql_encode_fields(&[
        "step_id",
        "coalesce(native_call_id, '')",
        "coalesce(raw_tool, '')",
        "coalesce(tool_class, '')",
        "coalesce(ok, TRUE)::VARCHAR",
        "coalesce(arg_preview, '')",
    ]);
    let touch_row = sql_encode_fields(&[
        "coalesce(path_key, '')",
        "coalesce(path, '')",
        "coalesce(collection_method, '')",
        "coalesce(fidelity, '')",
    ]);
    let sql = format!(
        "SELECT s.session_id, {session_row} \
         FROM sessions s \
         LEFT JOIN (SELECT session_id, count(*)::VARCHAR || ':' || bit_xor(hash({step_row}))::VARCHAR AS sig \
                    FROM steps GROUP BY session_id) st ON st.session_id = s.session_id \
         LEFT JOIN (SELECT session_id, count(*)::VARCHAR || ':' || bit_xor(hash({call_row}))::VARCHAR AS sig \
                    FROM tool_calls GROUP BY session_id) tc ON tc.session_id = s.session_id \
         LEFT JOIN (SELECT session_id, count(*)::VARCHAR || ':' || bit_xor(hash({touch_row}))::VARCHAR AS sig \
                    FROM file_touches GROUP BY session_id) ft ON ft.session_id = s.session_id"
    );
    let mut stmt = dcon.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = HashMap::new();
    while let Some(r) = rows.next()? {
        let sid: String = r.get(0)?;
        let raw: String = r.get(1)?;
        out.insert(sid, sha256_str(&raw));
    }
    Ok(out)
}

/// `agent_graph_meta.db_generation`, which every full rebuild of the database rotates.
fn db_generation(dcon: &DuckConnection) -> String {
    dcon.query_row(
        "SELECT value FROM agent_graph_meta WHERE key = 'db_generation'",
        [],
        |r| r.get::<_, String>(0),
    )
    .unwrap_or_default()
}

/// The JSON a memory scan config is stamped with, or "" for the default scan.
fn memory_config_json(cfg: Option<&crate::inventory::MemoryScanConfig>) -> String {
    cfg.and_then(|c| serde_json::to_string(c).ok())
        .unwrap_or_default()
}

/// Sessions an in-place refresh adds or changes, and those it removes.
struct IncrementalScope {
    changed: BTreeSet<String>,
    removed: BTreeSet<String>,
}

/// What an in-place refresh of the index would cover, or `None` when the index needs a full
/// rebuild: its schema, database generation, embedder model or memory scan config differs,
/// or too many sessions changed.
fn plan_incremental(
    sql_con: &SqlConnection,
    db_sigs: &HashMap<String, String>,
    db_gen: &str,
    embedder: Option<&dyn Embedder>,
    custom_mem_cfg: Option<&crate::inventory::MemoryScanConfig>,
) -> Option<IncrementalScope> {
    let meta = read_meta_map(sql_con);
    if meta.get("schema_version").map(String::as_str)
        != Some(SEARCH_INDEX_VERSION.to_string().as_str())
        || db_gen.is_empty()
        || meta.get("db_generation").map(String::as_str) != Some(db_gen)
    {
        return None;
    }
    if let Some(emb) = embedder.filter(|e| e.is_available())
        && meta.get("embedder_model").map(String::as_str) != Some(emb.model_id())
    {
        return None;
    }
    let custom = if custom_mem_cfg.is_some() {
        "true"
    } else {
        "false"
    };
    if meta
        .get("memory_scan_config_custom")
        .map(String::as_str)
        .unwrap_or("false")
        != custom
        || meta
            .get("memory_scan_config")
            .map(String::as_str)
            .unwrap_or("")
            != memory_config_json(custom_mem_cfg)
    {
        return None;
    }
    let mut index_sigs: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = sql_con
            .prepare("SELECT session_id, sig FROM session_sigs")
            .ok()?;
        let mut rows = stmt.query([]).ok()?;
        while let Ok(Some(r)) = rows.next() {
            index_sigs.insert(r.get(0).ok()?, r.get(1).ok()?);
        }
    }
    let mut changed: BTreeSet<String> = db_sigs
        .iter()
        .filter(|(sid, sig)| index_sigs.get(*sid) != Some(*sig))
        .map(|(sid, _)| sid.clone())
        .collect();
    // With an embedder, a session whose documents still lack vectors (an earlier batch failed,
    // or the index was refreshed with no embedder) is refreshed too, so they get them now.
    if embedder.is_some_and(|e| e.is_available()) {
        let mut stmt = sql_con
            .prepare(
                "SELECT DISTINCT d.session_id FROM docs d \
                 LEFT JOIN doc_embeddings e ON e.doc_id = d.doc_id \
                 WHERE e.doc_id IS NULL AND d.content_kind = 'transcript' \
                   AND (trim(d.text) != '' OR d.tool_names != '' OR d.skill_names != '')",
            )
            .ok()?;
        let mut rows = stmt.query([]).ok()?;
        while let Ok(Some(r)) = rows.next() {
            let sid: String = r.get(0).ok()?;
            if db_sigs.contains_key(&sid) {
                changed.insert(sid);
            }
        }
    }
    let removed: BTreeSet<String> = index_sigs
        .keys()
        .filter(|sid| !db_sigs.contains_key(*sid))
        .cloned()
        .collect();
    let affected = changed.len() + removed.len();
    if affected > INCREMENTAL_MAX_SESSIONS || affected * 2 > db_sigs.len().max(200) {
        return None;
    }
    Some(IncrementalScope { changed, removed })
}

/// Load the embeddings of `scope`'s sessions and of every memory document, then remove those
/// documents, their FTS rows and embeddings, and the sessions' rows, inside `tx`.
fn delete_incremental_scope(
    tx: &rusqlite::Transaction<'_>,
    scope: &IncrementalScope,
    cached: &mut CachedEmbeddings,
) -> anyhow::Result<()> {
    tx.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS affected_sessions (session_id TEXT PRIMARY KEY);
         DELETE FROM affected_sessions;",
    )?;
    {
        let mut ins =
            tx.prepare("INSERT OR IGNORE INTO affected_sessions (session_id) VALUES (?1)")?;
        for sid in scope.changed.iter().chain(scope.removed.iter()) {
            ins.execute([sid])?;
        }
    }
    const DOC_SCOPE: &str = "(session_id IN (SELECT session_id FROM affected_sessions) \
                             OR content_kind != 'transcript')";
    {
        let mut stmt = tx.prepare(&format!(
            "SELECT e.model, e.content_hash, e.dim, e.vec FROM doc_embeddings e \
             JOIN docs d ON d.doc_id = e.doc_id WHERE {DOC_SCOPE}"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let model: String = r.get(0)?;
            let chash: String = r.get(1)?;
            let dim: i64 = r.get(2)?;
            let vec: Vec<u8> = r.get(3)?;
            if let Ok(dim) = usize::try_from(dim) {
                cached.insert((model, chash), (dim, vec));
            }
        }
    }
    tx.execute(
        &format!(
            "INSERT INTO docs_fts(docs_fts, rowid, text, tool_names, skill_names, arg_previews) \
             SELECT 'delete', doc_id, text, tool_names, skill_names, arg_previews FROM docs WHERE {DOC_SCOPE}"
        ),
        [],
    )
    .context("removing changed sessions from docs_fts")?;
    tx.execute(
        &format!(
            "DELETE FROM doc_embeddings WHERE doc_id IN (SELECT doc_id FROM docs WHERE {DOC_SCOPE})"
        ),
        [],
    )?;
    tx.execute(&format!("DELETE FROM docs WHERE {DOC_SCOPE}"), [])?;
    tx.execute_batch(
        "DELETE FROM sessions_idx WHERE session_id IN (SELECT session_id FROM affected_sessions);
         DELETE FROM session_files_idx WHERE session_id IN (SELECT session_id FROM affected_sessions);
         DELETE FROM session_sigs WHERE session_id IN (SELECT session_id FROM affected_sessions);
         DROP TABLE affected_sessions;",
    )?;
    Ok(())
}

struct PopulateCounts {
    docs: usize,
    sessions: usize,
    file_links: usize,
    embedded_docs: usize,
    embedder_model: String,
    embedder_dim: usize,
    embeddings_reused: usize,
    embeddings_computed: usize,
    embedder_model_changed: bool,
    embed_batches_failed: usize,
    incremental: bool,
    sessions_updated: usize,
}

/// Fill `sql_con` from `db_path`: the whole index, or with `incremental`, only the sessions
/// that changed since it was built (and every memory document), in place. Returns `None`,
/// having changed nothing, when an incremental refresh is not possible and the index needs a
/// full rebuild.
/// Tool call facts per step, gathered before the documents are written.
struct StepTools {
    step_tools: HashMap<String, StepToolMeta>,
    failed_step_ids: HashSet<String>,
    failed_native_calls: HashSet<(String, String)>,
}

/// Read every tool call (only the changed sessions' when `filter` scopes the
/// query) into per-step tools, skills and argument previews, and note which
/// steps and native calls failed.
fn collect_step_tools(dcon: &DuckConnection, filter: &str) -> anyhow::Result<StepTools> {
    let mut step_tools: HashMap<String, StepToolMeta> = HashMap::new();
    let mut failed_step_ids: HashSet<String> = HashSet::new();
    let mut failed_native_calls: HashSet<(String, String)> = HashSet::new();
    let mut tc_stmt = dcon.prepare(&format!(
        "SELECT step_id, session_id, coalesce(native_call_id, ''), coalesce(raw_tool, ''), coalesce(tool_class, ''), coalesce(ok, TRUE), coalesce(arg_preview, '') \
         FROM tool_calls{filter}"
    ))?;
    let mut tc_rows = tc_stmt.query([])?;
    while let Some(r) = tc_rows.next()? {
        let step_id: String = r.get(0)?;
        let sid: String = r.get(1)?;
        let native_call_id: String = r.get(2)?;
        let raw_tool: String = r.get(3)?;
        let tool_class: String = r.get(4)?;
        let ok: bool = r.get(5)?;
        let arg_preview: String = r.get(6)?;
        if !ok {
            failed_step_ids.insert(step_id.clone());
            if !native_call_id.trim().is_empty() {
                failed_native_calls.insert((sid, native_call_id));
            }
        }
        let meta = step_tools.entry(step_id).or_default();
        if !raw_tool.trim().is_empty() {
            meta.tools.insert(raw_tool.clone());
        }
        if !tool_class.trim().is_empty() && tool_class != "other" {
            meta.tools.insert(tool_class.clone());
        }
        if !ok {
            meta.has_failed = true;
        }
        extract_skills_from_call(&raw_tool, &tool_class, &arg_preview, &mut meta.skills);
        let trimmed_arg = arg_preview.trim();
        if !trimmed_arg.is_empty() && meta.previews.len() < 8 {
            meta.previews.push(trimmed_arg.to_string());
        }
    }
    Ok(StepTools {
        step_tools,
        failed_step_ids,
        failed_native_calls,
    })
}

/// Copy the sessions (scoped by `filter`) into `sessions_idx`. Returns how many.
fn index_sessions(
    dcon: &DuckConnection,
    con: &SqlConnection,
    src_expr: &str,
    pruned_expr: &str,
    filter: &str,
) -> anyhow::Result<usize> {
    let sess_sql = format!(
        "SELECT s.session_id, coalesce(s.agent, ''), {src_expr}, s.title, s.project, s.project_key, \
                s.started_at::VARCHAR, s.ended_at::VARCHAR, {pruned_expr} \
         FROM sessions s{filter}"
    );
    let mut s_stmt = dcon.prepare(&sess_sql)?;
    let mut s_rows = s_stmt.query([])?;
    let mut ins = con.prepare(
        "INSERT INTO sessions_idx (session_id, agent, source_id, title, project, project_key, started_at, ended_at, day, source_pruned) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    let mut n = 0usize;
    while let Some(r) = s_rows.next()? {
        let sid: String = r.get(0)?;
        let agent: String = r.get(1)?;
        let source_id: String = r.get(2)?;
        let title: Option<String> = r.get(3)?;
        let project: Option<String> = r.get(4)?;
        let project_key: Option<String> = r.get(5)?;
        let started_at: Option<String> = r.get(6)?;
        let ended_at: Option<String> = r.get(7)?;
        let pruned: bool = r.get(8)?;
        let day = extract_day(started_at.as_deref().or(ended_at.as_deref()));
        ins.execute(params![
            sid,
            agent,
            source_id,
            title,
            project,
            project_key,
            started_at,
            ended_at,
            day,
            i64::from(pruned),
        ])?;
        n += 1;
    }
    Ok(n)
}

/// Copy each session's file touches (scoped by `filter`) into `session_files_idx`,
/// one row per session and path key, observed when any touch was. Returns how many.
fn index_session_files(
    dcon: &DuckConnection,
    con: &SqlConnection,
    filter: &str,
) -> anyhow::Result<usize> {
    let mut ft_stmt = dcon.prepare(&format!(
        "SELECT session_id, path_key, max(path), \
                max(CASE WHEN coalesce(collection_method, '') != 'prose' AND coalesce(fidelity, '') != 'inferred' THEN 1 ELSE 0 END) \
         FROM file_touches \
         WHERE path_key IS NOT NULL AND path IS NOT NULL{filter} \
         GROUP BY session_id, path_key"
    ))?;
    let mut ft_rows = ft_stmt.query([])?;
    let mut ins = con.prepare(
        "INSERT INTO session_files_idx (session_id, path_key, path, observed) VALUES (?1, ?2, ?3, ?4)",
    )?;
    let mut n = 0usize;
    while let Some(r) = ft_rows.next()? {
        let sid: String = r.get(0)?;
        let pkey: String = r.get(1)?;
        let path: String = r.get(2)?;
        let obs: i64 = r.get(3)?;
        ins.execute(params![sid, pkey, path, obs])?;
        n += 1;
    }
    Ok(n)
}

/// The vectors of the documents being indexed: reused from the prior index when
/// it holds one for the same model and text, else queued for the embedder.
struct DocEmbeddings<'e> {
    active: Option<&'e dyn Embedder>,
    /// With no embedder, the prior index's model, whose vectors are kept.
    preserve_model: Option<String>,
    cached: CachedEmbeddings,
    final_dim: usize,
    pending: Vec<(i64, String, String)>,
    embedded: usize,
    reused: usize,
    computed: usize,
}

impl DocEmbeddings<'_> {
    /// Store a cached vector for this document, or queue its text to embed.
    fn reuse_or_queue(
        &mut self,
        ins_emb: &mut rusqlite::Statement<'_>,
        doc_id: i64,
        content_hash: String,
        embed_input: String,
    ) -> anyhow::Result<()> {
        let model = match (self.active, &self.preserve_model) {
            (Some(emb), _) => emb.model_id().to_string(),
            (None, Some(pmodel)) => pmodel.clone(),
            (None, None) => return Ok(()),
        };
        if let Some((cdim, cvec)) = self.cached.get(&(model.clone(), content_hash.clone()))
            && *cdim > 0
            && cvec.len() == cdim * 4
        {
            if self.final_dim == 0 {
                self.final_dim = *cdim;
            }
            ins_emb.execute(params![
                doc_id,
                model,
                i64::try_from(*cdim).unwrap_or(0),
                content_hash,
                cvec
            ])?;
            self.embedded += 1;
            self.reused += 1;
        } else if self.active.is_some() && !embed_input.trim().is_empty() {
            self.pending.push((doc_id, content_hash, embed_input));
        }
        Ok(())
    }

    /// Embed the queued documents in chunks of 32. After three failed chunks in a
    /// row it stops, leaving the rest without vectors (hybrid search falls back to
    /// BM25). Returns how many chunks failed.
    fn compute_pending(&mut self, con: &SqlConnection) -> anyhow::Result<usize> {
        let mut batches_failed = 0usize;
        let mut consecutive_failures = 0usize;
        let Some(emb) = self.active else {
            return Ok(0);
        };
        if self.pending.is_empty() {
            return Ok(0);
        }
        let mut ins_emb = con.prepare(
            "INSERT OR REPLACE INTO doc_embeddings (doc_id, model, dim, content_hash, vec) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for chunk in self.pending.chunks(32) {
            let texts: Vec<&str> = chunk.iter().map(|(_, _, t)| t.as_str()).collect();
            match emb.embed_batch(&texts) {
                Ok(vecs) if vecs.len() == chunk.len() => {
                    consecutive_failures = 0;
                    for ((doc_id, chash, _), raw_v) in chunk.iter().zip(vecs) {
                        if raw_v.is_empty() || raw_v.iter().any(|x| !x.is_finite()) {
                            continue;
                        }
                        let norm_v = l2_normalize(&raw_v);
                        if norm_v.is_empty() || norm_v.iter().any(|x| !x.is_finite()) {
                            continue;
                        }
                        if self.final_dim == 0 {
                            self.final_dim = norm_v.len();
                        } else if norm_v.len() != self.final_dim {
                            continue;
                        }
                        let blob = encode_f32_le(&norm_v);
                        ins_emb.execute(params![
                            doc_id,
                            emb.model_id(),
                            i64::try_from(norm_v.len()).unwrap_or(0),
                            chash,
                            blob,
                        ])?;
                        self.embedded += 1;
                        self.computed += 1;
                    }
                }
                other => {
                    match other {
                        Err(err) => {
                            tracing::warn!("embedding {} documents failed: {err}", chunk.len())
                        }
                        Ok(vecs) => tracing::warn!(
                            "the embedder returned {} vectors for {} documents",
                            vecs.len(),
                            chunk.len()
                        ),
                    }
                    batches_failed += 1;
                    consecutive_failures += 1;
                    if consecutive_failures >= 3 {
                        tracing::warn!(
                            "stopped embedding after 3 failed batches; search falls back to BM25 for the rest"
                        );
                        break;
                    }
                }
            }
        }
        Ok(batches_failed)
    }
}

/// Record each indexed session's signature: on an incremental refresh only the
/// changed sessions', else all of them.
fn write_session_sigs(
    con: &SqlConnection,
    scope: Option<&IncrementalScope>,
    db_sigs: &HashMap<String, String>,
) -> anyhow::Result<()> {
    let mut ins_sig =
        con.prepare("INSERT OR REPLACE INTO session_sigs (session_id, sig) VALUES (?1, ?2)")?;
    match scope {
        Some(sc) => {
            for sid in &sc.changed {
                if let Some(sig) = db_sigs.get(sid) {
                    ins_sig.execute(params![sid, sig])?;
                }
            }
        }
        None => {
            for (sid, sig) in db_sigs {
                ins_sig.execute(params![sid, sig])?;
            }
        }
    }
    Ok(())
}

/// Write the index metadata: `meta`, then the memory inventory's fingerprint and
/// scan config, then the build time.
fn stamp_index_meta(
    con: &SqlConnection,
    db_path: &Path,
    custom_mem_cfg: Option<&crate::inventory::MemoryScanConfig>,
    meta: &[(&str, String)],
) -> anyhow::Result<()> {
    let mut ins_meta =
        con.prepare("INSERT OR REPLACE INTO index_meta (key, value) VALUES (?1, ?2)")?;
    let now_str = Utc::now().to_rfc3339();
    let mem_fp =
        crate::inventory::memory_inventory_fingerprint(db_path, custom_mem_cfg).unwrap_or_default();
    let mem_cfg_custom = if custom_mem_cfg.is_some() {
        "true"
    } else {
        "false"
    };
    for (k, v) in meta {
        ins_meta.execute(params![k, v])?;
    }
    for (k, v) in [
        ("memory_fingerprint", mem_fp),
        ("memory_scan_config_custom", mem_cfg_custom.to_string()),
        ("memory_scan_config", memory_config_json(custom_mem_cfg)),
        ("built_at", now_str),
    ] {
        ins_meta.execute(params![k, v])?;
    }
    Ok(())
}

fn populate_index_connection(
    db_path: &Path,
    sql_con: &mut SqlConnection,
    cached_embs: CachedEmbeddings,
    prior_embed: Option<&(String, usize)>,
    embedder: Option<&dyn Embedder>,
    custom_mem_cfg: Option<&crate::inventory::MemoryScanConfig>,
    incremental: bool,
) -> anyhow::Result<Option<PopulateCounts>> {
    if !incremental {
        create_index_schema(sql_con)?;
    }

    let (db_size, db_mtime_ns) = stat_entry(db_path).unwrap_or((0, 0));
    let csig = counts_signature(db_path)?;
    let v1 = is_schema_v1(db_path)?;
    let has_prov = has_provenance_columns(db_path)?;
    let pruned_expr = if v1 {
        "FALSE"
    } else {
        "coalesce(s.source_pruned, FALSE)"
    };
    let src_expr = if has_prov {
        "coalesce(s.source_id, 'local')"
    } else {
        "'local'"
    };

    let dcon = open_duckdb_ro(db_path)?;
    let db_sigs = db_session_signatures(&dcon, src_expr, pruned_expr)?;
    let db_gen = db_generation(&dcon);
    let scope = if incremental {
        match plan_incremental(sql_con, &db_sigs, &db_gen, embedder, custom_mem_cfg) {
            Some(scope) => Some(scope),
            None => return Ok(None),
        }
    } else {
        None
    };
    // Every DuckDB read below covers only the changed sessions on an incremental refresh:
    // `scoped(keyword, column)` is ` WHERE column IN (...)` (or ` AND ...`), or nothing on a
    // full rebuild. The column is named here, never found by rewriting the predicate's text,
    // which holds the session ids themselves.
    let scope_list: Option<String> = scope.as_ref().map(|sc| sql_in_list(&sc.changed));
    let scoped = |keyword: &str, column: &str| -> String {
        match &scope_list {
            None => String::new(),
            Some(list) if list.is_empty() => format!(" {keyword} FALSE"),
            Some(list) => format!(" {keyword} {column} IN ({list})"),
        }
    };

    // 1. Collect per-step tool call metadata first so docs table is complete in one pass.
    let StepTools {
        mut step_tools,
        failed_step_ids,
        failed_native_calls,
    } = collect_step_tools(&dcon, &scoped("WHERE", "session_id"))?;

    let active_embedder = embedder.filter(|e| e.is_available());
    let preserve_model = if active_embedder.is_none() {
        prior_embed.map(|(m, _)| m.clone())
    } else {
        None
    };
    let embed_model = active_embedder
        .map(|e| e.model_id().to_string())
        .or_else(|| preserve_model.clone())
        .unwrap_or_else(|| "none".to_string());
    let embed_dim = active_embedder
        .map(Embedder::dimension)
        .or_else(|| prior_embed.map(|(_, d)| *d))
        .unwrap_or(0);
    let mut embeds = DocEmbeddings {
        active: active_embedder,
        preserve_model,
        cached: cached_embs,
        final_dim: embed_dim,
        pending: Vec::new(),
        embedded: 0,
        reused: 0,
        computed: 0,
    };

    let tx = sql_con.transaction()?;
    if let Some(sc) = &scope {
        delete_incremental_scope(&tx, sc, &mut embeds.cached)?;
    }
    let first_doc_id: i64 =
        tx.query_row("SELECT coalesce(max(doc_id), 0) + 1 FROM docs", [], |r| {
            r.get(0)
        })?;
    let mut next_doc_id = first_doc_id;
    let mut n_docs = 0usize;
    let embedder_model_changed = matches!(
        (prior_embed, active_embedder),
        (Some((prev_m, _)), Some(emb))
            if !prev_m.is_empty() && prev_m != "none" && prev_m != "noop" && prev_m != emb.model_id()
    );

    // 2. Sessions table
    let mut n_sessions = index_sessions(
        &dcon,
        &tx,
        src_expr,
        pruned_expr,
        &scoped("WHERE", "s.session_id"),
    )?;

    // 3. Session file touches (deduped per session + path_key, keeping observed=1 if any touch was observed)
    let mut n_files = index_session_files(&dcon, &tx, &scoped("AND", "session_id"))?;

    // 4. Steps documents + tool/skill metadata
    {
        let doc_sql = format!(
            "SELECT st.step_id, st.session_id, coalesce(st.agent, ''), {src_expr}, coalesce(st.seq, 0), \
                    coalesce(st.role, ''), coalesce(st.kind, ''), coalesce(st.ts, s.ended_at, s.started_at)::VARCHAR, \
                    s.project, s.project_key, s.source_path, {pruned_expr}, coalesce(st.text_len, 0), coalesce(st.text, ''), \
                    st.prev_step_id, st.native_id \
             FROM steps st \
             JOIN sessions s ON st.session_id = s.session_id{}",
            scoped("WHERE", "st.session_id")
        );
        let mut st_stmt = dcon.prepare(&doc_sql)?;
        let mut st_rows = st_stmt.query([])?;
        let mut ins_doc = tx.prepare(
            "INSERT INTO docs (doc_id, step_id, session_id, agent, source_id, seq, role, kind, content_kind, ts, day, \
                               project, project_key, source_path, source_pruned, text_len, text, \
                               tool_names, skill_names, arg_previews, has_failed_tool, content_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
        )?;
        let mut ins_emb = tx.prepare(
            "INSERT INTO doc_embeddings (doc_id, model, dim, content_hash, vec) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;

        while let Some(r) = st_rows.next()? {
            n_docs += 1;
            let doc_id = next_doc_id;
            next_doc_id += 1;
            let step_id: String = r.get(0)?;
            let session_id: String = r.get(1)?;
            let agent: String = r.get(2)?;
            let source_id: String = r.get(3)?;
            let seq: i64 = r.get(4)?;
            let role: String = r.get(5)?;
            let kind: String = r.get(6)?;
            let ts: Option<String> = r.get(7)?;
            let project: Option<String> = r.get(8)?;
            let project_key: Option<String> = r.get(9)?;
            let source_path: Option<String> = r.get(10)?;
            let source_pruned: bool = r.get(11)?;
            let text_len: i64 = r.get(12)?;
            let text: String = r.get(13)?;
            let prev_step_id: Option<String> = r.get(14)?;
            let native_id: Option<String> = r.get(15)?;
            let day = extract_day(ts.as_deref());

            let meta = step_tools.remove(&step_id).unwrap_or_default();
            let mut skills = meta.skills;
            extract_skill_names_from_text(&text, &mut skills);

            let tool_names = meta.tools.into_iter().collect::<Vec<_>>().join(" ");
            let skill_names = skills.into_iter().collect::<Vec<_>>().join(" ");
            let arg_previews = truncate_str_chars(&meta.previews.join(" "), MAX_ARG_PREVIEW_CHARS);
            let kind_lower = kind.to_ascii_lowercase();
            let is_tool_output_step = role == "tool"
                || kind_lower.contains("tool_result")
                || kind_lower.contains("tool_output")
                || kind_lower.contains("call_output");
            let prev_failed = prev_step_id
                .as_deref()
                .is_some_and(|p| failed_step_ids.contains(p));
            let native_failed = native_id.as_deref().is_some_and(|nid| {
                failed_native_calls.contains(&(session_id.clone(), nid.to_string()))
            });
            let text_looks_failed =
                !text.is_empty() && crate::adapters::looks_failed_text(Some(&text));
            let has_failed_tool = meta.has_failed
                || native_failed
                || (is_tool_output_step
                    && (kind_lower.contains("error")
                        || kind_lower.contains("fail")
                        || text_looks_failed
                        || prev_failed))
                || (prev_failed
                    && (is_tool_output_step
                        || (role == "user" && (text_looks_failed || kind_lower.contains("tool")))));

            let embed_input = truncate_str_chars(
                &format!("{tool_names} {skill_names} {text}"),
                MAX_EMBED_TEXT_CHARS,
            );
            let content_hash = sha256_str(&embed_input);

            ins_doc.execute(params![
                doc_id,
                step_id,
                session_id,
                agent,
                source_id,
                seq,
                role,
                kind,
                "transcript",
                ts,
                day,
                project,
                project_key,
                source_path,
                i64::from(source_pruned),
                text_len,
                text,
                tool_names,
                skill_names,
                arg_previews,
                i64::from(has_failed_tool),
                content_hash,
            ])?;

            embeds.reuse_or_queue(&mut ins_emb, doc_id, content_hash, embed_input)?;
        }

        // 4b. Index live instruction files & agent memories alongside transcripts
        let mem_docs = crate::inventory::collect_indexable_memory_docs(db_path, custom_mem_cfg)
            .unwrap_or_default();
        for mdoc in mem_docs {
            n_docs += 1;
            let doc_id = next_doc_id;
            next_doc_id += 1;
            let day = extract_day(mdoc.ts.as_deref());
            let text_len = mdoc.text.chars().count() as i64;
            let embed_input = truncate_str_chars(&mdoc.text, MAX_EMBED_TEXT_CHARS);
            let content_hash = sha256_str(&embed_input);
            ins_doc.execute(params![
                doc_id,
                mdoc.doc_key,
                mdoc.session_id,
                mdoc.agent,
                mdoc.source_id,
                0_i64,
                mdoc.content_kind,
                mdoc.content_kind,
                mdoc.content_kind,
                mdoc.ts,
                day,
                mdoc.project,
                mdoc.project_key,
                Some(mdoc.source_path),
                0_i64,
                text_len,
                mdoc.text,
                "",
                "",
                "",
                0_i64,
                content_hash,
            ])?;

            embeds.reuse_or_queue(&mut ins_emb, doc_id, content_hash, embed_input)?;
        }
    }

    // 5. Compute any missing embeddings (chunked with bounded consecutive failure tolerance)
    let embed_batches_failed = embeds.compute_pending(&tx)?;

    // 6. Populate the FTS5 index: whole on a rebuild, only the new documents in place.
    if scope.is_some() {
        tx.execute(
            "INSERT INTO docs_fts(rowid, text, tool_names, skill_names, arg_previews) \
             SELECT doc_id, text, tool_names, skill_names, arg_previews FROM docs WHERE doc_id >= ?1",
            [first_doc_id],
        )
        .context("adding changed sessions to docs_fts")?;
    } else {
        tx.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')", [])
            .context("rebuilding FTS5 docs_fts index")?;
    }

    // 6b. Session signatures, against which the next refresh finds what changed.
    write_session_sigs(&tx, scope.as_ref(), &db_sigs)?;

    // 7. Stamp index metadata
    stamp_index_meta(
        &tx,
        db_path,
        custom_mem_cfg,
        &[
            ("schema_version", SEARCH_INDEX_VERSION.to_string()),
            ("db_size", db_size.to_string()),
            ("db_mtime_ns", db_mtime_ns.to_string()),
            ("counts_sig", csig),
            ("db_generation", db_gen.clone()),
            ("embedder_model", embed_model.clone()),
            ("embedder_dim", embeds.final_dim.to_string()),
        ],
    )?;

    let sessions_updated = scope
        .as_ref()
        .map_or(0, |sc| sc.changed.len() + sc.removed.len());
    if scope.is_some() {
        // The totals, not only this refresh's rows.
        let count = |sql: &str| -> anyhow::Result<usize> {
            let n: i64 = tx.query_row(sql, [], |r| r.get(0))?;
            Ok(usize::try_from(n).unwrap_or(0))
        };
        n_docs = count("SELECT count(*) FROM docs")?;
        n_sessions = count("SELECT count(*) FROM sessions_idx")?;
        n_files = count("SELECT count(*) FROM session_files_idx")?;
        embeds.embedded = count("SELECT count(*) FROM doc_embeddings")?;
    }
    tx.commit()?;
    Ok(Some(PopulateCounts {
        docs: n_docs,
        sessions: n_sessions,
        file_links: n_files,
        embedded_docs: embeds.embedded,
        embedder_model: embed_model,
        embedder_dim: embeds.final_dim,
        embeddings_reused: embeds.reused,
        embeddings_computed: embeds.computed,
        embedder_model_changed,
        embed_batches_failed,
        incremental: scope.is_some(),
        sessions_updated,
    }))
}

fn read_saved_custom_memory_config(
    index_path: &Path,
) -> Option<crate::inventory::MemoryScanConfig> {
    if !index_path.is_file() {
        return None;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = SqlConnection::open_with_flags(index_path, flags).ok()?;
    let meta = read_meta_map(&con);
    if meta.get("memory_scan_config_custom").map(String::as_str) != Some("true") {
        return None;
    }
    let raw = meta.get("memory_scan_config")?;
    serde_json::from_str::<crate::inventory::MemoryScanConfig>(raw).ok()
}

/// Check whether the SQLite FTS5 search index at `index_path` matches `db_path` and `embedder`.
pub fn is_index_fresh(index_path: &Path, db_path: &Path, embedder: Option<&dyn Embedder>) -> bool {
    is_index_fresh_with_memory_config(index_path, db_path, embedder, None)
}

/// Variant of [`is_index_fresh`] checking discovered live memory & instruction files as well.
pub fn is_index_fresh_with_memory_config(
    index_path: &Path,
    db_path: &Path,
    embedder: Option<&dyn Embedder>,
    custom_mem_cfg: Option<&crate::inventory::MemoryScanConfig>,
) -> bool {
    if !index_path.is_file() {
        return false;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(con) = SqlConnection::open_with_flags(index_path, flags) else {
        return false;
    };
    let meta = read_meta_map(&con);
    let expected_ver = SEARCH_INDEX_VERSION.to_string();
    if meta.get("schema_version").map(String::as_str) != Some(expected_ver.as_str()) {
        return false;
    }
    let Some((sz, mt)) = stat_entry(db_path) else {
        return false;
    };
    if meta.get("db_size").map(String::as_str) != Some(sz.to_string().as_str())
        || meta.get("db_mtime_ns").map(String::as_str) != Some(mt.to_string().as_str())
    {
        return false;
    }
    if let Ok(csig) = counts_signature(db_path)
        && meta.get("counts_sig").map(String::as_str) != Some(csig.as_str())
    {
        return false;
    }
    if let Some(emb) = embedder.filter(|e| e.is_available())
        && meta.get("embedder_model").map(String::as_str) != Some(emb.model_id())
    {
        return false;
    }
    let saved_custom: Option<crate::inventory::MemoryScanConfig>;
    let effective_cfg = if let Some(cfg) = custom_mem_cfg {
        if meta.get("memory_scan_config_custom").map(String::as_str) != Some("true") {
            return false;
        }
        let Ok(expected_json) = serde_json::to_string(cfg) else {
            return false;
        };
        if meta.get("memory_scan_config").map(String::as_str) != Some(expected_json.as_str()) {
            return false;
        }
        Some(cfg)
    } else if meta.get("memory_scan_config_custom").map(String::as_str) == Some("true") {
        let Some(raw) = meta.get("memory_scan_config") else {
            return false;
        };
        let Ok(parsed) = serde_json::from_str::<crate::inventory::MemoryScanConfig>(raw) else {
            return false;
        };
        saved_custom = Some(parsed);
        saved_custom.as_ref()
    } else {
        None
    };
    let current_mem_fp =
        crate::inventory::memory_inventory_fingerprint(db_path, effective_cfg).unwrap_or_default();
    meta.get("memory_fingerprint").map(String::as_str) == Some(current_mem_fp.as_str())
}

/// Build or incrementally refresh the SQLite FTS5 + embedding search sidecar at `index_path`.
pub fn build_or_refresh_search_index(
    db_path: &Path,
    index_path: &Path,
    embedder: Option<&dyn Embedder>,
    force: bool,
) -> anyhow::Result<IndexStats> {
    build_or_refresh_search_index_with_memory_config(db_path, index_path, embedder, force, None)
}

/// Stats of an index that is already up to date, read from it without changing it.
fn fresh_index_stats(index_path: &Path, start: Instant) -> anyhow::Result<IndexStats> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = SqlConnection::open_with_flags(index_path, flags)?;
    let _ = con.busy_timeout(Duration::from_millis(10_000));
    let count = |sql: &str| -> usize {
        con.query_row(sql, [], |r| r.get::<_, i64>(0))
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
    };
    let docs = count("SELECT count(*) FROM docs");
    let sessions = count("SELECT count(*) FROM sessions_idx");
    let file_links = count("SELECT count(*) FROM session_files_idx");
    let embedded_docs = count("SELECT count(*) FROM doc_embeddings");
    let meta = read_meta_map(&con);
    let model = meta
        .get("embedder_model")
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let embedder_dim = meta
        .get("embedder_dim")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    Ok(IndexStats {
        index_path: index_path.to_path_buf(),
        docs,
        sessions,
        file_links,
        embedded_docs,
        embedder_model: model,
        rebuilt: false,
        duration_ms: start.elapsed().as_millis(),
        embedder_dim,
        embeddings_reused: embedded_docs,
        embeddings_computed: 0,
        embedder_model_changed: false,
        embed_batches_failed: 0,
        incremental: false,
        sessions_updated: 0,
    })
}

fn index_stats_from(index_path: &Path, pop: PopulateCounts, start: Instant) -> IndexStats {
    IndexStats {
        index_path: index_path.to_path_buf(),
        docs: pop.docs,
        sessions: pop.sessions,
        file_links: pop.file_links,
        embedded_docs: pop.embedded_docs,
        embedder_model: pop.embedder_model,
        rebuilt: true,
        duration_ms: start.elapsed().as_millis(),
        embedder_dim: pop.embedder_dim,
        embeddings_reused: pop.embeddings_reused,
        embeddings_computed: pop.embeddings_computed,
        embedder_model_changed: pop.embedder_model_changed,
        embed_batches_failed: pop.embed_batches_failed,
        incremental: pop.incremental,
        sessions_updated: pop.sessions_updated,
    }
}

/// `path` with `suffix` appended to its file name.
fn with_name_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Roll back a commit that a crashed writer left half-done, so the index is whole before it is
/// read or replaced. The caller holds the index's writer lock, so a rollback journal beside the
/// index belongs to no live writer. A read-only reader cannot roll it back; a read-write open
/// does, on its first read.
fn recover_hot_journal(index_path: &Path) {
    if !with_name_suffix(index_path, "-journal").is_file() || !index_path.is_file() {
        return;
    }
    if let Ok(con) = SqlConnection::open(index_path) {
        let _ = con.busy_timeout(Duration::from_millis(10_000));
        let _ = con.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        });
    }
}

/// Swap the freshly built index at `staged` in for `index_path` with one rename, which replaces
/// the old file whole on every platform. It is never copied over the old file: a reader with
/// the old index open must see either the old index or the new one, never a mix. While Windows
/// refuses the rename because a reader holds the file, it retries for a few seconds; after
/// that the old index stays in place and the error says so.
fn replace_index_file(staged: &Path, index_path: &Path) -> anyhow::Result<()> {
    const BACKOFFS_MS: [u64; 10] = [20, 40, 80, 120, 200, 300, 400, 500, 750, 1000];
    // The new index must not meet a journal of the old one.
    let journal = with_name_suffix(index_path, "-journal");
    if journal.is_file() {
        recover_hot_journal(index_path);
        if journal.is_file() {
            bail!(
                "{} has a rollback journal that could not be applied; the index was left as it was",
                index_path.display()
            );
        }
    }
    for (idx, delay) in BACKOFFS_MS.iter().enumerate() {
        match std::fs::rename(staged, index_path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if is_transient_db_lock_error(&err.to_string()) && idx + 1 < BACKOFFS_MS.len() {
                    std::thread::sleep(Duration::from_millis(*delay));
                    continue;
                }
                return Err(anyhow::Error::new(err).context(format!(
                    "replacing {} with the rebuilt index (the previous index was left in place)",
                    index_path.display()
                )));
            }
        }
    }
    unreachable!("the last attempt returns")
}

/// Variant of [`build_or_refresh_search_index`] accepting an explicit memory/instruction scan config.
///
/// A refresh holds the index's writer lock, so two refreshes never write it at once. When only
/// some sessions changed since the index was built, it updates those sessions in place, in one
/// SQLite transaction that readers never see half-done. A full rebuild (forced, or after a
/// change of schema, database generation, embedder model or memory scan config, or when most
/// sessions changed) builds a new file beside the index and renames it over the old one.
pub fn build_or_refresh_search_index_with_memory_config(
    db_path: &Path,
    index_path: &Path,
    embedder: Option<&dyn Embedder>,
    force: bool,
    custom_mem_cfg: Option<&crate::inventory::MemoryScanConfig>,
) -> anyhow::Result<IndexStats> {
    let start = Instant::now();
    if !db_path.is_file() {
        bail!("DuckDB store does not exist at {}", db_path.display());
    }

    if !force && is_index_fresh_with_memory_config(index_path, db_path, embedder, custom_mem_cfg) {
        return fresh_index_stats(index_path, start);
    }

    let parent = index_path
        .parent()
        .context("search index path must have a parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating index directory {}", parent.display()))?;
    let _writer = DbWriterLockGuard::acquire(index_path)
        .with_context(|| format!("locking search index {}", index_path.display()))?;
    recover_hot_journal(index_path);
    // Another process may have refreshed the index while this one waited for the lock.
    if !force && is_index_fresh_with_memory_config(index_path, db_path, embedder, custom_mem_cfg) {
        return fresh_index_stats(index_path, start);
    }

    let saved_custom_cfg = if custom_mem_cfg.is_none() {
        read_saved_custom_memory_config(index_path)
    } else {
        None
    };
    let effective_mem_cfg = custom_mem_cfg.or(saved_custom_cfg.as_ref());

    if !force && index_path.is_file() {
        let prior = load_cached_embeddings_prior(index_path);
        let attempt = (|| -> anyhow::Result<Option<PopulateCounts>> {
            let mut con = SqlConnection::open(index_path)?;
            con.busy_timeout(Duration::from_millis(10_000))?;
            // Keep the transaction's pages in memory, so SQLite need not lock readers out
            // before the commit to spill them.
            con.execute_batch("PRAGMA cache_size = -262144;")?;
            populate_index_connection(
                db_path,
                &mut con,
                HashMap::new(),
                prior.as_ref(),
                embedder,
                effective_mem_cfg,
                true,
            )
        })();
        // An index the in-place refresh cannot read is rebuilt whole below.
        if let Ok(Some(pop)) = attempt {
            return Ok(index_stats_from(index_path, pop, start));
        }
    }

    let (cached_embs, prior_embed) = load_cached_embeddings(index_path, embedder);
    let tmp_dir = tempfile::tempdir_in(parent)
        .with_context(|| format!("creating temp directory in {}", parent.display()))?;
    let staged = tmp_dir.path().join("search_index.tmp.sqlite");
    let mut con = SqlConnection::open(&staged)?;
    let pop = populate_index_connection(
        db_path,
        &mut con,
        cached_embs,
        prior_embed.as_ref(),
        embedder,
        effective_mem_cfg,
        false,
    )?
    .context("a full index rebuild always populates the index")?;
    drop(con);
    let _ = crate::fsutil::restrict_file(&staged);
    replace_index_file(&staged, index_path)?;
    Ok(index_stats_from(index_path, pop, start))
}

/// The embedder model and dimension the index at `index_path` was built with, if any.
fn load_cached_embeddings_prior(index_path: &Path) -> Option<(String, usize)> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = SqlConnection::open_with_flags(index_path, flags).ok()?;
    let meta = read_meta_map(&con);
    let model = meta
        .get("embedder_model")
        .filter(|m| !m.is_empty() && *m != "none")
        .cloned()?;
    let dim = meta
        .get("embedder_dim")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    Some((model, dim))
}

fn open_or_build_search_conn(
    db_path: &Path,
    embedder: Option<&dyn Embedder>,
) -> anyhow::Result<SqlConnection> {
    let index_path = default_search_index_path(db_path);
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let built = build_or_refresh_search_index(db_path, &index_path, embedder, false).is_ok();
    // An index this release can read is better than an in-memory rebuild of everything when the
    // refresh failed (another process kept the lock, or a reader kept the file from being
    // replaced): it is at most one refresh behind.
    if (built || index_schema_is_current(&index_path))
        && let Ok(con) = SqlConnection::open_with_flags(&index_path, flags)
    {
        let _ = con.busy_timeout(Duration::from_millis(10_000));
        return Ok(con);
    }
    // Read-only parent directory fallback: build ephemeral in-memory index.
    let mut mem = SqlConnection::open_in_memory()?;
    populate_index_connection(
        db_path,
        &mut mem,
        HashMap::new(),
        None,
        embedder,
        None,
        false,
    )?;
    Ok(mem)
}

/// Whether the index at `index_path` exists and has this release's schema.
fn index_schema_is_current(index_path: &Path) -> bool {
    if !index_path.is_file() {
        return false;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    SqlConnection::open_with_flags(index_path, flags).is_ok_and(|con| {
        read_meta_map(&con)
            .get("schema_version")
            .map(String::as_str)
            == Some(SEARCH_INDEX_VERSION.to_string().as_str())
    })
}

// ---------------------------------------------------------------------------
// Boolean + Phrase + Prefix Query Parser & Safe FTS5 Compilation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum QueryAtom {
    Phrase(String),
    Prefix(String),
    Term(String),
}

#[derive(Debug, Clone)]
enum BoolOp {
    And,
    Or,
}

#[derive(Debug, Clone)]
struct ParsedQuery {
    positive: Vec<(Option<BoolOp>, QueryAtom)>,
    negated: Vec<QueryAtom>,
    highlight_terms: Vec<String>,
    fuzzy_candidates: Vec<String>,
}

fn tokenize_raw_query(input: &str) -> Vec<(bool, String)> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '-' && i + 1 < chars.len() && chars[i + 1] == '"' {
            // Preserve unary -"phrase"
            i += 2;
            let mut buf = String::from("-\"");
            while i < chars.len() && chars[i] != '"' {
                buf.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            buf.push('"');
            tokens.push((true, buf));
        } else if chars[i] == '"' {
            i += 1;
            let mut buf = String::new();
            while i < chars.len() && chars[i] != '"' {
                buf.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            if !buf.trim().is_empty() {
                tokens.push((true, buf));
            }
        } else {
            let mut buf = String::new();
            while i < chars.len() && !chars[i].is_whitespace() {
                buf.push(chars[i]);
                i += 1;
            }
            if !buf.is_empty() {
                tokens.push((false, buf));
            }
        }
    }
    tokens
}

fn fts5_escape_literal(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn atom_has_searchable_chars(s: &str) -> bool {
    s.chars().any(char::is_alphanumeric)
}

fn parse_query_ast(raw: &str) -> ParsedQuery {
    let toks = tokenize_raw_query(raw);
    let mut positive: Vec<(Option<BoolOp>, QueryAtom)> = Vec::new();
    let mut negated: Vec<QueryAtom> = Vec::new();
    let mut highlight_terms: Vec<String> = Vec::new();
    let mut fuzzy_candidates: Vec<String> = Vec::new();

    let mut pending_op: Option<BoolOp> = None;
    let mut negate_next = false;

    for (quoted, tok) in toks {
        if quoted && tok.starts_with("-\"") && tok.ends_with('"') {
            let inner = tok[2..tok.len() - 1].trim().to_string();
            if atom_has_searchable_chars(&inner) {
                negated.push(QueryAtom::Phrase(inner));
            }
            negate_next = false;
            pending_op = None;
            continue;
        }
        if quoted {
            let inner = tok.trim().to_string();
            if atom_has_searchable_chars(&inner) {
                if negate_next {
                    negated.push(QueryAtom::Phrase(inner));
                    negate_next = false;
                } else {
                    highlight_terms.push(inner.clone());
                    let op = if positive.is_empty() {
                        None
                    } else {
                        Some(pending_op.take().unwrap_or(BoolOp::And))
                    };
                    positive.push((op, QueryAtom::Phrase(inner)));
                }
            }
            continue;
        }

        match tok.as_str() {
            "AND" => {
                if !positive.is_empty() {
                    pending_op = Some(BoolOp::And);
                }
                continue;
            }
            "OR" => {
                if !positive.is_empty() {
                    pending_op = Some(BoolOp::Or);
                }
                continue;
            }
            "NOT" => {
                negate_next = true;
                pending_op = None;
                continue;
            }
            _ => {}
        }

        let (is_neg, body) = if let Some(rest) = tok.strip_prefix('-')
            && !rest.is_empty()
        {
            (true, rest)
        } else {
            (negate_next, tok.as_str())
        };
        negate_next = false;

        if !atom_has_searchable_chars(body) {
            continue;
        }

        if let Some(prefix) = body.strip_suffix('*')
            && prefix.chars().count() >= 2
            && prefix.chars().all(|c| c.is_alphanumeric() || c == '_')
        {
            if is_neg {
                negated.push(QueryAtom::Prefix(prefix.to_string()));
            } else {
                highlight_terms.push(prefix.to_string());
                let op = if positive.is_empty() {
                    None
                } else {
                    Some(pending_op.take().unwrap_or(BoolOp::And))
                };
                positive.push((op, QueryAtom::Prefix(prefix.to_string())));
            }
            continue;
        }

        let atom = QueryAtom::Term(body.to_string());
        if is_neg {
            negated.push(atom);
        } else {
            highlight_terms.push(body.to_string());
            if body.chars().count() >= 4 && body.chars().all(char::is_alphanumeric) {
                fuzzy_candidates.push(body.to_ascii_lowercase());
            }
            let op = if positive.is_empty() {
                None
            } else {
                Some(pending_op.take().unwrap_or(BoolOp::And))
            };
            positive.push((op, atom));
        }
    }

    ParsedQuery {
        positive,
        negated,
        highlight_terms,
        fuzzy_candidates,
    }
}

fn compile_atom(atom: &QueryAtom, fuzzy_map: Option<&HashMap<String, Vec<String>>>) -> String {
    match atom {
        QueryAtom::Phrase(p) => fts5_escape_literal(p),
        QueryAtom::Prefix(p) => {
            if p.contains('_') {
                // In unicode61, split on '_' for prefix on the final segment inside phrase.
                let mut parts: Vec<&str> = p.split('_').filter(|s| !s.is_empty()).collect();
                if let Some(last) = parts.pop() {
                    if parts.is_empty() {
                        format!("{}*", fts5_escape_literal(last))
                    } else {
                        let prefix_phrase = fts5_escape_literal(&parts.join(" "));
                        format!("({prefix_phrase} AND {}*)", fts5_escape_literal(last))
                    }
                } else {
                    fts5_escape_literal(p)
                }
            } else {
                format!("{}*", fts5_escape_literal(p))
            }
        }
        QueryAtom::Term(t) => {
            if let Some(fmap) = fuzzy_map
                && let Some(alts) = fmap.get(&t.to_ascii_lowercase())
                && !alts.is_empty()
            {
                let mut parts = Vec::with_capacity(alts.len() + 1);
                parts.push(fts5_escape_literal(t));
                for alt in alts {
                    parts.push(fts5_escape_literal(alt));
                }
                return format!("({})", parts.join(" OR "));
            }
            fts5_escape_literal(t)
        }
    }
}

fn compile_fts5_match(
    parsed: &ParsedQuery,
    fuzzy_map: Option<&HashMap<String, Vec<String>>>,
) -> Option<String> {
    if parsed.positive.is_empty() {
        return None;
    }
    let mut pos_expr = String::new();
    for (idx, (op, atom)) in parsed.positive.iter().enumerate() {
        let atom_sql = compile_atom(atom, fuzzy_map);
        if idx == 0 {
            pos_expr.push_str(&atom_sql);
        } else {
            let op_str = match op {
                Some(BoolOp::Or) => " OR ",
                _ => " AND ",
            };
            pos_expr.push_str(op_str);
            pos_expr.push_str(&atom_sql);
        }
    }
    if parsed.negated.is_empty() {
        return Some(pos_expr);
    }
    let neg_parts: Vec<String> = parsed
        .negated
        .iter()
        .map(|a| compile_atom(a, None))
        .collect();
    let neg_expr = if neg_parts.len() == 1 {
        neg_parts[0].clone()
    } else {
        format!("({})", neg_parts.join(" OR "))
    };
    Some(format!("({pos_expr}) NOT {neg_expr}"))
}

// ---------------------------------------------------------------------------
// Bounded Damerau-Levenshtein & Fuzzy Vocabulary Lookup
// ---------------------------------------------------------------------------

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let m = ac.len();
    let n = bc.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(n + 1) {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let del = dp[i - 1][j] + 1;
            let ins = dp[i][j - 1] + 1;
            let sub = dp[i - 1][j - 1] + cost;
            let mut best = del.min(ins).min(sub);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[m][n]
}

fn find_fuzzy_rewrites(
    con: &SqlConnection,
    candidates: &[String],
) -> (HashMap<String, Vec<String>>, Vec<FuzzyRewrite>) {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut rewrites = Vec::new();
    if candidates.is_empty() {
        return (map, rewrites);
    }

    let mut vocab: Vec<(String, i64)> = Vec::new();
    if let Ok(mut stmt) = con.prepare(
        "SELECT term, doc FROM docs_vocab WHERE length(term) BETWEEN 3 AND 40 ORDER BY doc DESC LIMIT ?1",
    ) && let Ok(mut rows) = stmt.query([i64::try_from(VOCAB_SCAN_LIMIT).unwrap_or(25_000)])
    {
        while let Ok(Some(r)) = rows.next() {
            if let (Ok(t), Ok(df)) = (r.get::<_, String>(0), r.get::<_, i64>(1)) {
                vocab.push((t, df));
            }
        }
    }
    if vocab.is_empty() {
        return (map, rewrites);
    }

    let mut seen_orig = HashSet::new();
    for raw in candidates {
        if !seen_orig.insert(raw.clone()) {
            continue;
        }
        let len = raw.chars().count();
        let max_dist = if len <= 5 { 1 } else { 2 };
        let mut hits: Vec<(usize, i64, String)> = Vec::new();
        for (term, df) in &vocab {
            let tlen = term.chars().count();
            if tlen.abs_diff(len) > max_dist || term == raw {
                continue;
            }
            let d = damerau_levenshtein(raw, term);
            if d > 0 && d <= max_dist {
                hits.push((d, -*df, term.clone()));
            }
        }
        hits.sort();
        hits.truncate(3);
        let expanded: Vec<String> = hits.into_iter().map(|(_, _, t)| t).collect();
        if !expanded.is_empty() {
            rewrites.push(FuzzyRewrite {
                original: raw.clone(),
                expanded: expanded.clone(),
            });
            map.insert(raw.clone(), expanded);
        }
    }
    (map, rewrites)
}

// ---------------------------------------------------------------------------
// Snippet Highlighting & Ranking Helpers
// ---------------------------------------------------------------------------

/// Build a ~`max_chars` highlighted `<mark>...</mark>` snippet centered on `terms`.
#[must_use]
pub fn highlight_snippet(text: &str, terms: &[String], max_chars: usize) -> Option<String> {
    make_highlighted_snippet(text, terms, max_chars)
}

fn make_highlighted_snippet(text: &str, terms: &[String], max_chars: usize) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    let lower = text.to_lowercase();
    let mut best_match: Option<(usize, usize)> = None;
    for t in terms {
        let tl = t.trim().to_lowercase();
        if tl.is_empty() {
            continue;
        }
        if let Some(pos) = lower.find(&tl) {
            // Find matching byte span in `text` conservatively using lowercase alignment fallback cleanly.
            let candidate_end = (pos + tl.len()).min(text.len());
            if text.is_char_boundary(pos)
                && text.is_char_boundary(candidate_end)
                && text[pos..candidate_end].eq_ignore_ascii_case(&tl)
            {
                best_match = match best_match {
                    None => Some((pos, candidate_end)),
                    Some((bp, be)) => {
                        if pos < bp {
                            Some((pos, candidate_end))
                        } else {
                            Some((bp, be))
                        }
                    }
                };
            } else {
                // Unicode fallback: find byte offset safely
                best_match = best_match.or(Some((0, 0)));
            }
        }
    }

    let (m_start, m_end) = match best_match {
        Some((s, e)) if e > s => (s, e),
        _ => {
            let trunc = truncate_str_chars(text.trim(), max_chars);
            return Some(if trunc.len() < text.trim().len() {
                format!("{trunc}...")
            } else {
                trunc
            });
        }
    };

    // Window ~max_chars centered around m_start..m_end on valid UTF-8 boundaries.
    let half = (max_chars / 2).max(40);
    let mut start_b = m_start.saturating_sub(half);
    while start_b > 0 && !text.is_char_boundary(start_b) {
        start_b -= 1;
    }
    let mut end_b = (m_end + half).min(text.len());
    while end_b < text.len() && !text.is_char_boundary(end_b) {
        end_b += 1;
    }

    let mut out = String::new();
    if start_b > 0 {
        out.push_str("...");
    }
    out.push_str(&text[start_b..m_start]);
    out.push_str("<mark>");
    out.push_str(&text[m_start..m_end]);
    out.push_str("</mark>");
    out.push_str(&text[m_end..end_b]);
    if end_b < text.len() {
        out.push_str("...");
    }
    Some(out)
}

fn recency_factor(ts: Option<&str>, now_secs: i64) -> f64 {
    let Some(t) = parse_ts_secs(ts) else {
        return 0.65;
    };
    let age_secs = (now_secs - t).max(0) as f64;
    let age_days = age_secs / 86_400.0;
    let decay = (-std::f64::consts::LN_2 * age_days / HALF_LIFE_DAYS).exp();
    let f = 0.65 + 0.35 * decay;
    if f.is_finite() { f } else { 0.65 }
}

/// Compute agent/project/day/source aggregations over a finalized hit slice.
#[must_use]
pub fn compute_aggregations(hits: &[SearchHit]) -> SearchAggregations {
    let mut agent_map: HashMap<String, (usize, HashSet<String>)> = HashMap::new();
    let mut proj_map: HashMap<String, (usize, HashSet<String>)> = HashMap::new();
    let mut day_map: HashMap<String, (usize, HashSet<String>)> = HashMap::new();
    let mut src_map: HashMap<String, (usize, HashSet<String>)> = HashMap::new();

    for h in hits {
        {
            let e = agent_map.entry(h.agent.clone()).or_default();
            e.0 += 1;
            e.1.insert(h.session_id.clone());
        }
        {
            let pkey = h.project.clone().unwrap_or_else(|| "<none>".to_string());
            let e = proj_map.entry(pkey).or_default();
            e.0 += 1;
            e.1.insert(h.session_id.clone());
        }
        {
            let dkey = h.day.clone().unwrap_or_else(|| "<unknown>".to_string());
            let e = day_map.entry(dkey).or_default();
            e.0 += 1;
            e.1.insert(h.session_id.clone());
        }
        {
            let skey = h.source_id.clone().unwrap_or_else(|| "local".to_string());
            let e = src_map.entry(skey).or_default();
            e.0 += 1;
            e.1.insert(h.session_id.clone());
        }
    }

    let finish =
        |m: HashMap<String, (usize, HashSet<String>)>, sort_by_key_desc: bool| -> Vec<AggBucket> {
            let mut out: Vec<AggBucket> = m
                .into_iter()
                .map(|(k, (hits, sess))| AggBucket {
                    key: k,
                    hits,
                    sessions: sess.len(),
                })
                .collect();
            if sort_by_key_desc {
                out.sort_by(|a, b| b.key.cmp(&a.key));
            } else {
                out.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.key.cmp(&b.key)));
            }
            out
        };

    SearchAggregations {
        total_matches: hits.len(),
        by_agent: finish(agent_map, false),
        by_project: finish(proj_map, false),
        by_day: finish(day_map, true),
        by_source: finish(src_map, false),
    }
}

// ---------------------------------------------------------------------------
// Internal Doc Row & Shared Filter Builder
// ---------------------------------------------------------------------------

struct RawDocRow {
    doc_id: i64,
    step_id: String,
    session_id: String,
    agent: String,
    source_id: String,
    seq: i64,
    role: String,
    kind: String,
    content_kind: String,
    ts: Option<String>,
    day: Option<String>,
    project: Option<String>,
    source_path: Option<String>,
    source_pruned: bool,
    text_len: i64,
    text: String,
    tool_names: String,
    skill_names: String,
    arg_previews: String,
    has_failed_tool: bool,
    bm25_raw: f64,
}

fn build_filter_clauses(
    query: &SearchQuery,
    alias: &str,
    params_out: &mut Vec<SqlValue>,
) -> String {
    let mut clauses = Vec::new();
    if !query.include_pruned {
        clauses.push(format!("{alias}.source_pruned = 0"));
    }
    if query.failed_tools_only {
        clauses.push(format!("{alias}.has_failed_tool = 1"));
    }
    if let Some(ref pfx) = query.project_prefix {
        let norm = normalized_prefix_key(pfx);
        if !norm.is_empty() {
            params_out.push(SqlValue::Text(norm));
            let p = params_out.len();
            clauses.push(format!(
                "instr(lower(coalesce({alias}.project_key, {alias}.project, '')), ?{p}) = 1"
            ));
        }
    }
    if let Some(ref pfxs) = query.project_prefixes {
        let mut norm_pfxs: Vec<String> = pfxs
            .iter()
            .map(|p| normalized_prefix_key(p))
            .filter(|s| !s.is_empty())
            .collect();
        norm_pfxs.sort();
        norm_pfxs.dedup();
        if norm_pfxs.is_empty() {
            clauses.push("1 = 0".to_string());
        } else {
            let mut ors = Vec::with_capacity(norm_pfxs.len());
            for norm in norm_pfxs {
                params_out.push(SqlValue::Text(norm));
                let p = params_out.len();
                ors.push(format!(
                    "instr(lower(coalesce({alias}.project_key, {alias}.project, '')), ?{p}) = 1"
                ));
            }
            clauses.push(format!("({})", ors.join(" OR ")));
        }
    }
    if let Some(ref agent) = query.agent {
        params_out.push(SqlValue::Text(agent.clone()));
        let p = params_out.len();
        clauses.push(format!("{alias}.agent = ?{p}"));
    }
    if let Some(ref src) = query.source_id {
        params_out.push(SqlValue::Text(src.clone()));
        let p = params_out.len();
        clauses.push(format!("{alias}.source_id = ?{p}"));
    }
    if let Some(ref role) = query.role {
        params_out.push(SqlValue::Text(role.clone()));
        let p = params_out.len();
        clauses.push(format!("{alias}.role = ?{p}"));
    }
    if let Some(ref sid) = query.session_id {
        params_out.push(SqlValue::Text(sid.clone()));
        let p = params_out.len();
        clauses.push(format!("{alias}.session_id = ?{p}"));
    }
    if let Some(ref sids) = query.session_ids {
        if sids.is_empty() {
            clauses.push("1 = 0".to_string());
        } else {
            let mut phs = Vec::with_capacity(sids.len());
            for s in sids {
                params_out.push(SqlValue::Text(s.clone()));
                phs.push(format!("?{}", params_out.len()));
            }
            clauses.push(format!("{alias}.session_id IN ({})", phs.join(",")));
        }
    }
    if query.file_path.is_some() || query.file_paths.is_some() {
        let mut fkeys = Vec::new();
        for fpath in query
            .file_path
            .iter()
            .chain(query.file_paths.iter().flatten())
        {
            let fkey = canonical_file_key(fpath);
            if !fkey.is_empty() && !fkeys.contains(&fkey) {
                fkeys.push(fkey);
            }
        }
        if fkeys.is_empty() {
            clauses.push("1 = 0".to_string());
        } else {
            let obs_guard = if query.include_inferred {
                ""
            } else {
                " AND sf.observed = 1"
            };
            if fkeys.len() == 1 {
                params_out.push(SqlValue::Text(fkeys.remove(0)));
                let p = params_out.len();
                clauses.push(format!(
                    "EXISTS (SELECT 1 FROM session_files_idx sf WHERE sf.session_id = {alias}.session_id AND sf.path_key = ?{p}{obs_guard})"
                ));
            } else {
                let mut phs = Vec::with_capacity(fkeys.len());
                for fkey in fkeys {
                    params_out.push(SqlValue::Text(fkey));
                    phs.push(format!("?{}", params_out.len()));
                }
                clauses.push(format!(
                    "EXISTS (SELECT 1 FROM session_files_idx sf WHERE sf.session_id = {alias}.session_id AND sf.path_key IN ({}){obs_guard})",
                    phs.join(",")
                ));
            }
        }
    }
    if let Some(ref c) = query.content {
        let norm = c.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "all" => {}
            "transcript" | "transcripts" => {
                clauses.push(format!("{alias}.content_kind = 'transcript'"));
            }
            "memory" | "memories" => {
                clauses.push(format!("{alias}.content_kind = 'memory'"));
            }
            "instruction" | "instructions" => {
                clauses.push(format!("{alias}.content_kind = 'instruction'"));
            }
            "knowledge" | "context" => {
                clauses.push(format!("{alias}.content_kind IN ('memory', 'instruction')"));
            }
            _ => {
                clauses.push("1 = 0".to_string());
            }
        }
    }
    if clauses.is_empty() {
        "1 = 1".to_string()
    } else {
        clauses.join(" AND ")
    }
}

fn read_raw_doc(r: &rusqlite::Row<'_>, with_bm25: bool) -> rusqlite::Result<RawDocRow> {
    Ok(RawDocRow {
        doc_id: r.get(0)?,
        step_id: r.get(1)?,
        session_id: r.get(2)?,
        agent: r.get(3)?,
        source_id: r.get(4)?,
        seq: r.get(5)?,
        role: r.get(6)?,
        kind: r.get(7)?,
        content_kind: r.get(8)?,
        ts: r.get(9)?,
        day: r.get(10)?,
        project: r.get(11)?,
        source_path: r.get(12)?,
        source_pruned: r.get::<_, i64>(13)? != 0,
        text_len: r.get(14)?,
        text: r.get(15)?,
        tool_names: r.get(16)?,
        skill_names: r.get(17)?,
        arg_previews: r.get(18)?,
        has_failed_tool: r.get::<_, i64>(19)? != 0,
        bm25_raw: if with_bm25 { r.get(20)? } else { 0.0 },
    })
}

fn run_bm25_candidates(
    con: &SqlConnection,
    fts_match: &str,
    query: &SearchQuery,
    limit: usize,
) -> anyhow::Result<Vec<RawDocRow>> {
    let mut params: Vec<SqlValue> = Vec::new();
    params.push(SqlValue::Text(fts_match.to_string()));
    let match_idx = params.len();
    let where_extra = build_filter_clauses(query, "d", &mut params);
    params.push(SqlValue::Integer(i64::try_from(limit).unwrap_or(500)));
    let lim_idx = params.len();

    let sql = format!(
        "SELECT d.doc_id, d.step_id, d.session_id, d.agent, d.source_id, d.seq, d.role, d.kind, d.content_kind, \
                d.ts, d.day, d.project, d.source_path, d.source_pruned, d.text_len, d.text, \
                d.tool_names, d.skill_names, d.arg_previews, d.has_failed_tool, \
                -bm25(docs_fts, 1.0, 2.0, 2.0, 0.8) AS score \
         FROM docs_fts \
         JOIN docs d ON docs_fts.rowid = d.doc_id \
         WHERE docs_fts MATCH ?{match_idx} \
           AND ({where_extra}) \
         ORDER BY score DESC, coalesce(d.ts, '') DESC, d.session_id ASC, d.seq DESC \
         LIMIT ?{lim_idx}"
    );
    let mut stmt = con.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(read_raw_doc(r, true)?);
    }
    Ok(out)
}

struct ExactCandidates {
    rows: Vec<RawDocRow>,
    matched_in: HashMap<i64, Vec<String>>,
}

fn run_exact_candidates(
    con: &SqlConnection,
    needle: &str,
    query: &SearchQuery,
    limit: usize,
) -> anyhow::Result<ExactCandidates> {
    let mut params: Vec<SqlValue> = Vec::new();
    let match_clause = if query.case_sensitive {
        params.push(SqlValue::Text(needle.to_string()));
        let p = params.len();
        format!(
            "(instr(d.text, ?{p}) > 0 OR instr(d.tool_names, ?{p}) > 0 OR instr(d.skill_names, ?{p}) > 0 OR instr(d.arg_previews, ?{p}) > 0)"
        )
    } else {
        let lower_needle = needle.to_lowercase();
        params.push(SqlValue::Text(lower_needle));
        let p = params.len();
        format!(
            "(instr(lower(d.text), ?{p}) > 0 OR instr(lower(d.tool_names), ?{p}) > 0 OR instr(lower(d.skill_names), ?{p}) > 0 OR instr(lower(d.arg_previews), ?{p}) > 0)"
        )
    };
    let where_extra = build_filter_clauses(query, "d", &mut params);
    params.push(SqlValue::Integer(i64::try_from(limit).unwrap_or(5000)));
    let lim_idx = params.len();

    let sql = format!(
        "SELECT d.doc_id, d.step_id, d.session_id, d.agent, d.source_id, d.seq, d.role, d.kind, d.content_kind, \
                d.ts, d.day, d.project, d.source_path, d.source_pruned, d.text_len, d.text, \
                d.tool_names, d.skill_names, d.arg_previews, d.has_failed_tool \
         FROM docs d \
         WHERE {match_clause} \
           AND ({where_extra}) \
         ORDER BY coalesce(d.ts, '') DESC, d.session_id ASC, d.seq DESC \
         LIMIT ?{lim_idx}"
    );
    let mut stmt = con.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params))?;
    let mut out = Vec::new();
    let mut matched_map: HashMap<i64, Vec<String>> = HashMap::new();
    let needle_check = if query.case_sensitive {
        needle.to_string()
    } else {
        needle.to_lowercase()
    };
    let str_matches = |hay: &str| -> bool {
        if query.case_sensitive {
            hay.contains(&needle_check)
        } else {
            hay.to_lowercase().contains(&needle_check)
        }
    };

    while let Some(r) = rows.next()? {
        let row = read_raw_doc(r, false)?;
        let mut matched_in = Vec::new();
        if str_matches(&row.text) {
            if row.has_failed_tool {
                matched_in.push("failed_tool_output".to_string());
            } else {
                matched_in.push("text".to_string());
            }
        }
        if str_matches(&row.tool_names) {
            matched_in.push("tool_name".to_string());
        }
        if str_matches(&row.skill_names) {
            matched_in.push("skill_name".to_string());
        }
        if str_matches(&row.arg_previews) {
            matched_in.push("arg_preview".to_string());
        }
        if matched_in.is_empty() {
            continue;
        }
        matched_map.insert(row.doc_id, matched_in);
        out.push(row);
    }
    Ok(ExactCandidates {
        rows: out,
        matched_in: matched_map,
    })
}

fn run_semantic_candidates(
    con: &SqlConnection,
    qvec: &[f32],
    model: &str,
    query: &SearchQuery,
    limit: usize,
) -> anyhow::Result<Vec<(RawDocRow, f64)>> {
    let qnorm = l2_normalize(qvec);
    let mut params: Vec<SqlValue> = Vec::new();
    params.push(SqlValue::Text(model.to_string()));
    let m_idx = params.len();
    let where_extra = build_filter_clauses(query, "d", &mut params);

    let sql = format!(
        "SELECT d.doc_id, d.step_id, d.session_id, d.agent, d.source_id, d.seq, d.role, d.kind, d.content_kind, \
                d.ts, d.day, d.project, d.source_path, d.source_pruned, d.text_len, d.text, \
                d.tool_names, d.skill_names, d.arg_previews, d.has_failed_tool, e.vec \
         FROM doc_embeddings e \
         JOIN docs d ON e.doc_id = d.doc_id \
         WHERE e.model = ?{m_idx} \
           AND ({where_extra})"
    );
    let mut stmt = con.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params))?;
    let mut scored = Vec::new();
    while let Some(r) = rows.next()? {
        let doc = read_raw_doc(r, false)?;
        let blob: Vec<u8> = r.get(20)?;
        let dvec = decode_f32_le(&blob);
        let sim = dot_similarity(&qnorm, &dvec);
        if sim.is_finite() {
            scored.push((doc, sim));
        }
    }
    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.0.ts.cmp(&a.0.ts))
            .then_with(|| a.0.session_id.cmp(&b.0.session_id))
            .then_with(|| b.0.seq.cmp(&a.0.seq))
    });
    scored.truncate(limit);
    Ok(scored)
}

fn has_vectors_for_model(con: &SqlConnection, model: &str) -> bool {
    con.query_row(
        "SELECT 1 FROM doc_embeddings WHERE model = ?1 LIMIT 1",
        [model],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn build_hit(
    doc: RawDocRow,
    score: f64,
    bm25_score: Option<f64>,
    semantic_score: Option<f64>,
    matched_in: Vec<String>,
    highlight_terms: &[String],
) -> SearchHit {
    let snippet_src = if !doc.text.trim().is_empty() {
        doc.text.as_str()
    } else if !doc.arg_previews.trim().is_empty() {
        doc.arg_previews.as_str()
    } else if !doc.tool_names.trim().is_empty() {
        doc.tool_names.as_str()
    } else {
        doc.skill_names.as_str()
    };
    let snippet = make_highlighted_snippet(snippet_src, highlight_terms, 220);
    let tool_names = doc
        .tool_names
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let skill_names = doc
        .skill_names
        .split_whitespace()
        .map(str::to_string)
        .collect();

    SearchHit {
        step_id: doc.step_id,
        session_id: doc.session_id,
        agent: doc.agent,
        content_kind: doc.content_kind,
        source_id: Some(doc.source_id),
        seq: doc.seq,
        role: doc.role,
        kind: doc.kind,
        ts: doc.ts,
        day: doc.day,
        project: doc.project,
        source_path: doc.source_path,
        source_pruned: doc.source_pruned,
        text_len: doc.text_len,
        text: if doc.text.is_empty() {
            None
        } else {
            Some(doc.text)
        },
        snippet,
        score,
        bm25_score,
        semantic_score,
        matched_in,
        tool_names,
        skill_names,
        has_failed_tool: doc.has_failed_tool,
    }
}

fn infer_doc_matched_in(doc: &RawDocRow, highlight_terms: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let matches_any = |hay: &str| {
        if hay.is_empty() {
            return false;
        }
        let hl = hay.to_lowercase();
        highlight_terms
            .iter()
            .any(|t| !t.is_empty() && hl.contains(&t.to_lowercase()))
    };
    if matches_any(&doc.text) {
        if doc.has_failed_tool {
            out.push("failed_tool_output".to_string());
        } else {
            out.push("text".to_string());
        }
    }
    if matches_any(&doc.tool_names) {
        out.push("tool_name".to_string());
    }
    if matches_any(&doc.skill_names) {
        out.push("skill_name".to_string());
    }
    if matches_any(&doc.arg_previews) {
        out.push("arg_preview".to_string());
    }
    if out.is_empty() {
        out.push("text".to_string());
    }
    out
}

fn apply_ranking_and_finalize(
    mut hits: Vec<SearchHit>,
    rank_by: &str,
    now_secs: i64,
    query: &SearchQuery,
) -> (Vec<SearchHit>, usize, bool, Option<SearchAggregations>) {
    match rank_by {
        "recency" => {
            hits.sort_by(|a, b| {
                b.ts.cmp(&a.ts)
                    .then_with(|| {
                        b.score
                            .partial_cmp(&a.score)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| a.session_id.cmp(&b.session_id))
                    .then_with(|| b.seq.cmp(&a.seq))
            });
        }
        "balanced" => {
            for h in &mut hits {
                let factor = recency_factor(h.ts.as_deref(), now_secs);
                let next = h.score * factor;
                if next.is_finite() {
                    h.score = next;
                }
            }
            hits.sort_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.ts.cmp(&a.ts))
                    .then_with(|| a.session_id.cmp(&b.session_id))
            });
        }
        _ => {
            hits.sort_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.ts.cmp(&a.ts))
                    .then_with(|| a.session_id.cmp(&b.session_id))
                    .then_with(|| b.seq.cmp(&a.seq))
            });
        }
    }

    let aggs = if query.include_aggregations {
        Some(compute_aggregations(&hits))
    } else {
        None
    };
    let total_matches = hits.len();
    let offset = query.offset;
    let limit = query.limit.clamp(1, 50_000);
    let paged: Vec<SearchHit> = hits.into_iter().skip(offset).take(limit).collect();
    let has_more = offset.saturating_add(paged.len()) < total_matches;
    (paged, total_matches, has_more, aggs)
}

/// The search mode and ranking `query` asks for, with their defaults. Refuses
/// an unknown mode, content scope or ranking.
fn search_mode_and_rank(query: &SearchQuery) -> anyhow::Result<(String, String)> {
    let mode_req = if query.mode.trim().is_empty() {
        "hybrid".to_string()
    } else {
        query.mode.trim().to_ascii_lowercase()
    };
    if !matches!(
        mode_req.as_str(),
        "exact" | "lexical" | "bm25" | "semantic" | "hybrid"
    ) {
        bail!("unsupported search mode '{}'", mode_req);
    }

    let rank_by = query
        .rank_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| {
            if mode_req == "exact" {
                "recency".to_string()
            } else {
                "relevance".to_string()
            }
        });
    if let Some(ref c) = query.content {
        let norm = c.trim().to_ascii_lowercase();
        if !matches!(
            norm.as_str(),
            "" | "all"
                | "transcript"
                | "transcripts"
                | "memory"
                | "memories"
                | "instruction"
                | "instructions"
                | "knowledge"
                | "context"
        ) {
            bail!("unsupported content scope '{}'", c);
        }
    }
    if !matches!(rank_by.as_str(), "relevance" | "recency" | "balanced") {
        bail!("unsupported rank_by '{}'", rank_by);
    }
    Ok((mode_req, rank_by))
}

/// Exact-mode hits: documents holding `needle` verbatim, in match order, those
/// matched in a failed tool's output first. Returns them with the highlight terms.
fn exact_hits(
    con: &SqlConnection,
    needle: &str,
    query: &SearchQuery,
    needed: usize,
) -> anyhow::Result<(Vec<SearchHit>, Vec<String>)> {
    let exact_cap = needed.max(MAX_EXACT_CANDIDATES);
    let exact = run_exact_candidates(con, needle, query, exact_cap)?;
    let docs = exact.rows;
    let matched_map = exact.matched_in;
    let terms = vec![needle.to_string()];
    let raw_hits: Vec<SearchHit> = docs
        .into_iter()
        .enumerate()
        .map(|(i, doc)| {
            let matched_in = matched_map
                .get(&doc.doc_id)
                .cloned()
                .unwrap_or_else(|| vec!["text".to_string()]);
            let boost = if matched_in.iter().any(|m| m == "failed_tool_output") {
                2.0
            } else {
                1.0
            };
            let score = boost + 1.0 / ((i + 1) as f64);
            build_hit(doc, score, None, None, matched_in, &terms)
        })
        .collect();
    Ok((raw_hits, terms))
}

/// BM25 candidates for the parsed query. When nothing matches, retries with
/// fuzzy rewrites of the query's terms; the rewrites are returned when that
/// retry is what found the documents.
fn lexical_candidates(
    con: &SqlConnection,
    parsed: &ParsedQuery,
    query: &SearchQuery,
    candidate_cap: usize,
) -> anyhow::Result<(Vec<RawDocRow>, Option<Vec<FuzzyRewrite>>)> {
    let mut fuzzy_fallback = false;
    let mut fuzzy_rewrites = Vec::new();
    let mut lexical_docs: Vec<RawDocRow> = Vec::new();
    if let Some(fts_expr) = compile_fts5_match(parsed, None) {
        lexical_docs = run_bm25_candidates(con, &fts_expr, query, candidate_cap)?;
        if lexical_docs.is_empty() && !parsed.fuzzy_candidates.is_empty() {
            let (fmap, rewrites) = find_fuzzy_rewrites(con, &parsed.fuzzy_candidates);
            if !fmap.is_empty()
                && let Some(fuzzy_expr) = compile_fts5_match(parsed, Some(&fmap))
            {
                let f_docs = run_bm25_candidates(con, &fuzzy_expr, query, candidate_cap)?;
                if !f_docs.is_empty() {
                    fuzzy_fallback = true;
                    fuzzy_rewrites = rewrites;
                    lexical_docs = f_docs;
                }
            }
        }
    }
    Ok((lexical_docs, fuzzy_fallback.then_some(fuzzy_rewrites)))
}

/// A candidate document with its cosine similarity to the query.
type ScoredDoc = (RawDocRow, f64);

/// Semantic candidates for `trimmed`, nearest first. When the embedder is missing,
/// fails, or has no stored vectors, returns none and the reason, and the search
/// falls back to BM25.
fn semantic_candidates(
    con: &SqlConnection,
    embedder: Option<&dyn Embedder>,
    trimmed: &str,
    query: &SearchQuery,
    cap: usize,
) -> anyhow::Result<(Vec<ScoredDoc>, Option<String>)> {
    let mut semantic_fallback = false;
    let mut semantic_reason: Option<String> = None;
    let mut semantic_docs: Vec<(RawDocRow, f64)> = Vec::new();
    match embedder {
        Some(emb) if emb.is_available() => {
            if !has_vectors_for_model(con, emb.model_id()) {
                semantic_fallback = true;
                semantic_reason = Some(format!(
                    "no embeddings stored for model '{}'; failed open to BM25",
                    emb.model_id()
                ));
            } else {
                match emb.embed_batch(&[trimmed]) {
                    Ok(mut vecs) if !vecs.is_empty() => {
                        let qvec = vecs.remove(0);
                        semantic_docs =
                            run_semantic_candidates(con, &qvec, emb.model_id(), query, cap)?;
                    }
                    Ok(_) => {
                        semantic_fallback = true;
                        semantic_reason = Some(
                            "embedder returned empty vector batch; failed open to BM25".to_string(),
                        );
                    }
                    Err(e) => {
                        semantic_fallback = true;
                        semantic_reason =
                            Some(format!("embedder error ({e}); failed open to BM25"));
                    }
                }
            }
        }
        _ => {
            semantic_fallback = true;
            semantic_reason = Some("embedder unavailable; failed open to BM25".to_string());
        }
    }
    debug_assert_eq!(semantic_fallback, semantic_reason.is_some());
    Ok((semantic_docs, semantic_reason))
}

/// Hybrid hits: Reciprocal Rank Fusion of the BM25 and semantic rankings.
fn fuse_hybrid(
    lexical_docs: Vec<RawDocRow>,
    semantic_docs: Vec<(RawDocRow, f64)>,
    terms: &[String],
) -> Vec<SearchHit> {
    let mut by_id: HashMap<i64, RawDocRow> = HashMap::new();
    let mut bm25_rank: HashMap<i64, (usize, f64)> = HashMap::new();
    for (idx, doc) in lexical_docs.into_iter().enumerate() {
        let id = doc.doc_id;
        bm25_rank.insert(id, (idx + 1, doc.bm25_raw));
        by_id.entry(id).or_insert(doc);
    }
    let mut sem_rank: HashMap<i64, (usize, f64)> = HashMap::new();
    for (idx, (doc, sim)) in semantic_docs.into_iter().enumerate() {
        let id = doc.doc_id;
        sem_rank.insert(id, (idx + 1, sim));
        by_id.entry(id).or_insert(doc);
    }
    let mut fused = Vec::with_capacity(by_id.len());
    for (id, doc) in by_id {
        let (b_r, b_s) = bm25_rank
            .get(&id)
            .map_or((0.0, None), |(r, s)| (1.0 / (RRF_K + *r as f64), Some(*s)));
        let (s_r, s_s) = sem_rank
            .get(&id)
            .map_or((0.0, None), |(r, s)| (1.0 / (RRF_K + *r as f64), Some(*s)));
        let total_rrf = b_r + s_r;
        let mut matched_in = if b_s.is_some() {
            infer_doc_matched_in(&doc, terms)
        } else {
            Vec::new()
        };
        if s_s.is_some() {
            matched_in.push("semantic".to_string());
        }
        fused.push(build_hit(doc, total_rrf, b_s, s_s, matched_in, terms));
    }
    fused
}

/// Execute ranked search (`bm25`/`lexical`, `semantic`, `hybrid`, or `exact`) over `db_path`.
pub fn search_index(
    db_path: &Path,
    query: &SearchQuery,
    embedder: Option<&dyn Embedder>,
) -> anyhow::Result<SearchResponse> {
    let trimmed = query.query.trim();
    let (mode_req, rank_by) = search_mode_and_rank(query)?;

    if trimmed.is_empty() {
        return Ok(SearchResponse {
            query: query.query.clone(),
            mode_requested: mode_req.clone(),
            mode_applied: mode_req,
            rank_by,
            fuzzy_fallback: false,
            fuzzy_rewrites: Vec::new(),
            semantic_fallback: false,
            semantic_reason: None,
            total_matches: 0,
            has_more: false,
            hits: Vec::new(),
            highlight_terms: Vec::new(),
            aggregations: query.include_aggregations.then(SearchAggregations::default),
        });
    }

    let con = open_or_build_search_conn(db_path, embedder)?;
    let now_secs = Utc::now().timestamp();
    let needed = query
        .offset
        .saturating_add(query.limit.clamp(1, 50_000))
        .saturating_add(1);
    let candidate_cap = needed.max(MAX_LEXICAL_CANDIDATES);

    if mode_req == "exact" {
        let (raw_hits, terms) = exact_hits(&con, trimmed, query, needed)?;
        let (hits, total_matches, has_more, aggs) =
            apply_ranking_and_finalize(raw_hits, &rank_by, now_secs, query);
        return Ok(SearchResponse {
            query: query.query.clone(),
            mode_requested: mode_req,
            mode_applied: "exact".to_string(),
            rank_by,
            fuzzy_fallback: false,
            fuzzy_rewrites: Vec::new(),
            semantic_fallback: false,
            semantic_reason: None,
            total_matches,
            has_more,
            hits,
            highlight_terms: terms,
            aggregations: aggs,
        });
    }

    // Lexical BM25 step (used by bm25/lexical, hybrid, and fail-open for semantic)
    let parsed = parse_query_ast(trimmed);
    let (lexical_docs, fuzzy_rewrites) = lexical_candidates(&con, &parsed, query, candidate_cap)?;
    let fuzzy_fallback = fuzzy_rewrites.is_some();
    let fuzzy_rewrites = fuzzy_rewrites.unwrap_or_default();

    let (semantic_docs, semantic_reason) = if matches!(mode_req.as_str(), "semantic" | "hybrid") {
        semantic_candidates(
            &con,
            embedder,
            trimmed,
            query,
            needed.max(MAX_SEMANTIC_CANDIDATES),
        )?
    } else {
        (Vec::new(), None)
    };
    let semantic_fallback = semantic_reason.is_some();
    if let Some(reason) = &semantic_reason {
        tracing::debug!("semantic search unavailable: {reason}");
    }

    let (mode_applied, raw_hits, final_terms) =
        if matches!(mode_req.as_str(), "semantic" | "hybrid") && !semantic_fallback {
            if mode_req == "semantic" {
                let mut terms = parsed.highlight_terms.clone();
                if terms.is_empty() {
                    terms.push(trimmed.to_string());
                }
                let hits = semantic_docs
                    .into_iter()
                    .map(|(doc, sim)| {
                        let matched_in = vec!["semantic".to_string()];
                        build_hit(doc, sim, None, Some(sim), matched_in, &terms)
                    })
                    .collect();
                ("semantic".to_string(), hits, terms)
            } else {
                let mut terms = parsed.highlight_terms.clone();
                for fw in &fuzzy_rewrites {
                    terms.extend(fw.expanded.iter().cloned());
                }
                let fused = fuse_hybrid(lexical_docs, semantic_docs, &terms);
                ("hybrid".to_string(), fused, terms)
            }
        } else {
            let applied = if matches!(mode_req.as_str(), "semantic" | "hybrid") {
                "bm25_fallback".to_string()
            } else {
                "bm25".to_string()
            };
            let mut terms = parsed.highlight_terms.clone();
            for fw in &fuzzy_rewrites {
                terms.extend(fw.expanded.iter().cloned());
            }
            let hits = lexical_docs
                .into_iter()
                .map(|doc| {
                    let bm = doc.bm25_raw;
                    let matched_in = infer_doc_matched_in(&doc, &terms);
                    build_hit(doc, bm, Some(bm), None, matched_in, &terms)
                })
                .collect();
            (applied, hits, terms)
        };

    let (hits, total_matches, has_more, aggs) =
        apply_ranking_and_finalize(raw_hits, &rank_by, now_secs, query);

    Ok(SearchResponse {
        query: query.query.clone(),
        mode_requested: mode_req,
        mode_applied,
        rank_by,
        fuzzy_fallback,
        fuzzy_rewrites,
        semantic_fallback,
        semantic_reason,
        total_matches,
        has_more,
        hits,
        highlight_terms: final_terms,
        aggregations: aggs,
    })
}

// ---------------------------------------------------------------------------
// Related Sessions (Shared Files, Same Project, Temporal Proximity, Agent)
// ---------------------------------------------------------------------------

/// Find sessions related to `query.session_id` via shared observed files, project, day, and agent.
pub fn find_related_sessions(
    db_path: &Path,
    query: &RelatedSessionsQuery,
) -> anyhow::Result<Vec<RelatedSessionRecord>> {
    let con = open_or_build_search_conn(db_path, None)?;

    let anchor = con
        .query_row(
            "SELECT session_id, agent, project_key, day FROM sessions_idx WHERE session_id = ?1",
            [query.session_id.as_str()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((anchor_id, anchor_agent, anchor_proj, anchor_day_str)) = anchor else {
        return Ok(Vec::new());
    };
    let anchor_date = parse_day_date(anchor_day_str.as_deref());

    let mut anchor_files: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = con.prepare(
            "SELECT path_key, path FROM session_files_idx WHERE session_id = ?1 AND observed = 1",
        )?;
        let mut rows = stmt.query([anchor_id.as_str()])?;
        while let Some(r) = rows.next()? {
            anchor_files.insert(r.get(0)?, r.get(1)?);
        }
    }

    let mut cand_shared_files: HashMap<String, Vec<String>> = HashMap::new();
    if !anchor_files.is_empty() {
        let mut stmt = con.prepare(
            "SELECT sf2.session_id, sf1.path \
             FROM session_files_idx sf1 \
             JOIN session_files_idx sf2 ON sf1.path_key = sf2.path_key AND sf2.observed = 1 \
             WHERE sf1.session_id = ?1 AND sf1.observed = 1 AND sf2.session_id != ?1",
        )?;
        let mut rows = stmt.query([anchor_id.as_str()])?;
        while let Some(r) = rows.next()? {
            let sid: String = r.get(0)?;
            let path: String = r.get(1)?;
            cand_shared_files.entry(sid).or_default().push(path);
        }
    }

    let pruned_guard = if query.include_pruned {
        "1 = 1"
    } else {
        "source_pruned = 0"
    };
    let sql = format!(
        "SELECT session_id, agent, source_id, title, project, project_key, started_at, ended_at, day, source_pruned \
         FROM sessions_idx \
         WHERE session_id != ?1 AND ({pruned_guard})"
    );
    let mut stmt = con.prepare(&sql)?;
    let mut rows = stmt.query([anchor_id.as_str()])?;
    let mut scored = Vec::new();
    while let Some(r) = rows.next()? {
        let sid: String = r.get(0)?;
        let agent: String = r.get(1)?;
        let source_id: String = r.get(2)?;
        let title: Option<String> = r.get(3)?;
        let project: Option<String> = r.get(4)?;
        let project_key: Option<String> = r.get(5)?;
        let started_at: Option<String> = r.get(6)?;
        let ended_at: Option<String> = r.get(7)?;
        let day: Option<String> = r.get(8)?;
        let source_pruned = r.get::<_, i64>(9)? != 0;

        let mut score = 0.0f64;
        let mut reasons = Vec::new();
        let mut shared_files = cand_shared_files.remove(&sid).unwrap_or_default();
        shared_files.sort();
        shared_files.dedup();
        if !shared_files.is_empty() {
            score += 3.0 * (shared_files.len() as f64);
            reasons.push(format!("shared_files({})", shared_files.len()));
        }
        if let (Some(ap), Some(cp)) = (anchor_proj.as_deref(), project_key.as_deref())
            && !ap.is_empty()
            && ap == cp
        {
            score += 2.0;
            reasons.push("same_project".to_string());
        }
        if let (Some(ad), Some(cd)) = (anchor_date, parse_day_date(day.as_deref())) {
            let delta = (ad - cd).num_days().abs();
            if delta == 0 {
                score += 1.5;
                reasons.push("same_day".to_string());
            } else if delta == 1 {
                score += 0.75;
                reasons.push("adjacent_day".to_string());
            }
        }
        if agent == anchor_agent && (score > 0.0 || anchor_proj.is_none()) {
            score += 0.5;
            reasons.push("same_agent".to_string());
        }

        if score > 0.0 {
            scored.push(RelatedSessionRecord {
                session_id: sid,
                agent,
                source_id: Some(source_id),
                title,
                project,
                started_at,
                ended_at,
                source_pruned,
                score,
                reasons,
                shared_files,
            });
        }
    }

    scored.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.started_at.cmp(&a.started_at))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    scored.truncate(query.limit.clamp(1, 100));
    Ok(scored)
}

// ---------------------------------------------------------------------------
// Fixed Query-Set Before/After Evaluation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalCaseResult {
    pub id: String,
    pub category: String,
    pub query: String,
    pub expected_session: String,
    pub legacy_hit_rank: Option<usize>,
    pub new_hit_rank: Option<usize>,
    pub legacy_latency_ms: f64,
    pub new_latency_ms: f64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalSuiteSummary {
    pub cases: usize,
    pub hit_at_1: f64,
    pub recall_at_5: f64,
    pub mrr: f64,
    pub zero_result_rate: f64,
    pub median_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub suite: String,
    pub legacy_baseline: EvalSuiteSummary,
    pub new_engine: EvalSuiteSummary,
    pub delta_hit_at_1: f64,
    pub delta_recall_at_5: f64,
    pub delta_mrr: f64,
    pub cases: Vec<EvalCaseResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_index_stats: Option<IndexStats>,
}

struct EvalSemanticEmbedder;

impl Embedder for EvalSemanticEmbedder {
    fn model_id(&self) -> &str {
        "eval-semantic-v1"
    }

    fn dimension(&self) -> usize {
        4
    }

    fn is_available(&self) -> bool {
        true
    }

    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|t| {
                let l = t.to_lowercase();
                let auth = if l.contains("auth")
                    || l.contains("jwt")
                    || l.contains("token")
                    || l.contains("credential")
                    || l.contains("session verification")
                {
                    1.0
                } else {
                    0.05
                };
                let db = if l.contains("duckdb") || l.contains("sqlite") || l.contains("wal") {
                    1.0
                } else {
                    0.05
                };
                let net = if l.contains("tailscale") || l.contains("rsync") {
                    1.0
                } else {
                    0.05
                };
                let ui = if l.contains("css") || l.contains("layout") {
                    1.0
                } else {
                    0.05
                };
                vec![auth, db, net, ui]
            })
            .collect())
    }
}

fn summarize_eval_ranks(ranks: &[Option<usize>], latencies: &[f64]) -> EvalSuiteSummary {
    let n = ranks.len().max(1) as f64;
    let h1 = ranks.iter().filter(|r| **r == Some(1)).count() as f64 / n;
    let r5 = ranks.iter().filter(|r| r.is_some_and(|v| v <= 5)).count() as f64 / n;
    let mrr = ranks
        .iter()
        .map(|r| r.map_or(0.0, |v| 1.0 / (v as f64)))
        .sum::<f64>()
        / n;
    let zero = ranks.iter().filter(|r| r.is_none()).count() as f64 / n;
    let mut sorted_lat = latencies.to_vec();
    sorted_lat.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = if sorted_lat.is_empty() {
        0.0
    } else {
        sorted_lat[sorted_lat.len() / 2]
    };
    EvalSuiteSummary {
        cases: ranks.len(),
        hit_at_1: h1,
        recall_at_5: r5,
        mrr,
        zero_result_rate: zero,
        median_latency_ms: median,
    }
}

fn legacy_2kb_ilike_rank(
    dcon: &DuckConnection,
    needle: &str,
    expected_session: &str,
) -> (Option<usize>, f64) {
    let t0 = Instant::now();
    let trimmed = needle.trim();
    if trimmed.is_empty() {
        return (None, 0.0);
    }
    let sql = "SELECT st.session_id \
               FROM steps st \
               JOIN sessions s ON st.session_id = s.session_id \
               WHERE strpos(lower(left(coalesce(st.text, ''), 2048)), lower(?)) > 0 \
               ORDER BY coalesce(st.ts, s.ended_at, s.started_at) DESC NULLS LAST \
               LIMIT 20";
    let mut rank = None;
    if let Ok(mut stmt) = dcon.prepare(sql)
        && let Ok(mut rows) = stmt.query([trimmed])
    {
        let mut idx = 0usize;
        while let Ok(Some(r)) = rows.next() {
            idx += 1;
            if let Ok(sid) = r.get::<_, String>(0)
                && sid == expected_session
                && rank.is_none()
            {
                rank = Some(idx);
            }
        }
    }
    (rank, t0.elapsed().as_secs_f64() * 1000.0)
}

/// Run fixed before/after retrieval benchmark comparing legacy 2 KB `ILIKE` vs the FTS5/hybrid search engine.
pub fn run_search_eval(
    live_db: Option<&Path>,
    live_embedder: Option<&dyn Embedder>,
) -> anyhow::Result<EvalReport> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("eval.duckdb");

    let base_ts = NaiveDateTime::parse_from_str("2026-12-08T10:00:00", "%Y-%m-%dT%H:%M:%S")
        .expect("valid timestamp");
    let ts_off = |mins: i64| base_ts + chrono::Duration::minutes(mins);

    let deep_fail_body = format!(
        "{}\nTRACEBACK TAIL: FATAL_WAL_CHECKSUM_MISMATCH_9918 at block 42\n{}",
        "log preamble line\n".repeat(260),
        "cleanup ok"
    );
    let emits = vec![Emit {
        sessions: vec![
            SessionRow {
                session_id: "eval-fail-trace".to_string(),
                thread_id: None,
                agent: "claude_code".to_string(),
                source_path: "/eval/1.jsonl".to_string(),
                title: Some("SQLite WAL trace".to_string()),
                started_at: Some(ts_off(10)),
                ended_at: Some(ts_off(15)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: Some("main".to_string()),
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "eval-multiword".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/eval/2.jsonl".to_string(),
                title: Some("DuckLake snapshot sync".to_string()),
                started_at: Some(ts_off(20)),
                ended_at: Some(ts_off(25)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "eval-legacy-neg".to_string(),
                thread_id: None,
                agent: "hermes".to_string(),
                source_path: "/eval/3.db".to_string(),
                title: Some("Legacy cache check".to_string()),
                started_at: Some(ts_off(30)),
                ended_at: Some(ts_off(35)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("remote-linux".to_string()),
                source_kind: Some("remote".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "eval-pos-phrase".to_string(),
                thread_id: None,
                agent: "claude_code".to_string(),
                source_path: "/eval/4.jsonl".to_string(),
                title: Some("Compaction slicer".to_string()),
                started_at: Some(ts_off(40)),
                ended_at: Some(ts_off(45)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "eval-fuzzy-target".to_string(),
                thread_id: None,
                agent: "grok".to_string(),
                source_path: "/eval/5.jsonl".to_string(),
                title: Some("Quarantine recovery".to_string()),
                started_at: Some(ts_off(50)),
                ended_at: Some(ts_off(55)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "eval-skill-hit".to_string(),
                thread_id: None,
                agent: "claude_code".to_string(),
                source_path: "/eval/6.jsonl".to_string(),
                title: Some("Deploy checklist".to_string()),
                started_at: Some(ts_off(60)),
                ended_at: Some(ts_off(65)),
                project: Some("E:/Projects/other".to_string()),
                project_key: Some("e:/projects/other".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "eval-semantic-auth".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/eval/7.jsonl".to_string(),
                title: Some("JWT bearer verification".to_string()),
                started_at: Some(ts_off(70)),
                ended_at: Some(ts_off(75)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "eval-file-scoped".to_string(),
                thread_id: None,
                agent: "muse".to_string(),
                source_path: "/eval/8.jsonl".to_string(),
                title: Some("Search module edit".to_string()),
                started_at: Some(ts_off(90)),
                ended_at: Some(ts_off(95)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
        ],
        steps: vec![
            StepRow {
                model: None,
                step_id: "eval-fail-trace:0".to_string(),
                session_id: "eval-fail-trace".to_string(),
                agent: "claude_code".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "tool".to_string(),
                kind: "tool_result".to_string(),
                ts: Some(ts_off(12)),
                text_len: deep_fail_body.len() as i64,
                text: Some(deep_fail_body),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "eval-multiword:0".to_string(),
                session_id: "eval-multiword".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_off(22)),
                text_len: 120,
                text: Some("Implemented DuckLake catalog sync over Tailscale rsync transport with provenance stamps.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "eval-legacy-neg:0".to_string(),
                session_id: "eval-legacy-neg".to_string(),
                agent: "hermes".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_off(32)),
                text_len: 60,
                text: Some("compaction window legacy deprecated v1 path kept".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "eval-pos-phrase:0".to_string(),
                session_id: "eval-pos-phrase".to_string(),
                agent: "claude_code".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_off(42)),
                text_len: 64,
                text: Some("Built compaction window slicer with pre-compaction pointer budget.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "eval-fuzzy-target:0".to_string(),
                session_id: "eval-fuzzy-target".to_string(),
                agent: "grok".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_off(52)),
                text_len: 52,
                text: Some("Quarantined malformed JSONL sidecar before extraction.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "eval-skill-hit:0".to_string(),
                session_id: "eval-skill-hit".to_string(),
                agent: "claude_code".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "tool".to_string(),
                kind: "tool_use".to_string(),
                ts: Some(ts_off(62)),
                text_len: 12,
                text: Some("Running check".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "eval-semantic-auth:0".to_string(),
                session_id: "eval-semantic-auth".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_off(72)),
                text_len: 54,
                text: Some("Enforced JWT bearer verification before signing pack.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "eval-file-scoped:0".to_string(),
                session_id: "eval-file-scoped".to_string(),
                agent: "muse".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_off(92)),
                text_len: 32,
                text: Some("Updated index builder cleanly.".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "eval-fail-trace:0:0".to_string(),
                native_call_id: None,
                step_id: "eval-fail-trace:0".to_string(),
                session_id: "eval-fail-trace".to_string(),
                agent: "claude_code".to_string(),
                tool_class: "shell".to_string(),
                raw_tool: "Bash".to_string(),
                ts: Some(ts_off(12)),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: Some("sqlite3 state.db".to_string()),
            },
            ToolCallRow {
                call_id: "eval-skill-hit:0:0".to_string(),
                native_call_id: None,
                step_id: "eval-skill-hit:0".to_string(),
                session_id: "eval-skill-hit".to_string(),
                agent: "claude_code".to_string(),
                tool_class: "skill".to_string(),
                raw_tool: "Skill".to_string(),
                ts: Some(ts_off(62)),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(r#"{"skill":"security-architecture-audit"}"#.to_string()),
            },
        ],
        file_touches: vec![FileTouchRow {
            call_id: Some("eval-file-scoped:0:0".to_string()),
            step_id: Some("eval-file-scoped:0".to_string()),
            session_id: "eval-file-scoped".to_string(),
            agent: "muse".to_string(),
            path: "E:/Projects/agent-graph/crates/agent-graph-core/src/search.rs".to_string(),
            path_key: "e:/projects/agent-graph/crates/agent-graph-core/src/search.rs".to_string(),
            op: "write".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(ts_off(92)),
            ..Default::default()
        }],
        bad_lines: 0,
        ..Default::default()
    }];
    load_full(&db_path, &emits, false)?;
    let emb = EvalSemanticEmbedder;
    let index_path = default_search_index_path(&db_path);
    build_or_refresh_search_index(&db_path, &index_path, Some(&emb), true)?;
    let dcon = open_duckdb_ro(&db_path)?;

    struct EvalCase {
        id: &'static str,
        category: &'static str,
        expected: &'static str,
        legacy_query: &'static str,
        new_query: SearchQuery,
        notes: &'static str,
    }

    let cases_def = vec![
        EvalCase {
            id: "q1_deep_failed_tool_trace",
            category: "exact_failed_tool",
            expected: "eval-fail-trace",
            legacy_query: "FATAL_WAL_CHECKSUM_MISMATCH_9918",
            new_query: SearchQuery {
                query: "fatal_wal_checksum_mismatch_9918".to_string(),
                mode: "exact".to_string(),
                failed_tools_only: true,
                ..Default::default()
            },
            notes: "Error token sits past 2 KB preview inside failed tool result.",
        },
        EvalCase {
            id: "q2_non_contiguous_bm25",
            category: "bm25_terms",
            expected: "eval-multiword",
            legacy_query: "DuckLake Tailscale",
            new_query: SearchQuery {
                query: "DuckLake Tailscale".to_string(),
                mode: "bm25".to_string(),
                ..Default::default()
            },
            notes: "Multi-word non-adjacent query fails substring ILIKE, succeeds via BM25.",
        },
        EvalCase {
            id: "q3_phrase_not_prefix",
            category: "boolean_phrase",
            expected: "eval-pos-phrase",
            legacy_query: "\"compaction window\" NOT legacy",
            new_query: SearchQuery {
                query: "\"compaction window\" NOT legacy slic*".to_string(),
                mode: "bm25".to_string(),
                ..Default::default()
            },
            notes: "Quoted phrase + NOT exclusion + prefix wildcard.",
        },
        EvalCase {
            id: "q4_auto_fuzzy_typo",
            category: "fuzzy_fallback",
            expected: "eval-fuzzy-target",
            legacy_query: "Quarntined",
            new_query: SearchQuery {
                query: "Quarntined".to_string(),
                mode: "bm25".to_string(),
                ..Default::default()
            },
            notes: "Transposed/missing letter recovers exact session via fts5vocab fuzzy fallback.",
        },
        EvalCase {
            id: "q5_skill_name_exact",
            category: "skill_metadata",
            expected: "eval-skill-hit",
            legacy_query: "security-architecture-audit",
            new_query: SearchQuery {
                query: "security-architecture-audit".to_string(),
                mode: "exact".to_string(),
                ..Default::default()
            },
            notes: "Skill invocation recorded in tool_calls arg_preview, absent from step prose.",
        },
        EvalCase {
            id: "q6_semantic_synonym",
            category: "hybrid_semantic",
            expected: "eval-semantic-auth",
            legacy_query: "credential authentication",
            new_query: SearchQuery {
                query: "credential authentication".to_string(),
                mode: "hybrid".to_string(),
                ..Default::default()
            },
            notes: "Synonym query matched via embedding similarity + RRF fusion.",
        },
        EvalCase {
            id: "q7_file_scoped",
            category: "file_scoped",
            expected: "eval-file-scoped",
            legacy_query: "Updated index builder search.rs",
            new_query: SearchQuery {
                query: "index builder".to_string(),
                mode: "bm25".to_string(),
                file_path: Some(
                    "E:/Projects/agent-graph/crates/agent-graph-core/src/search.rs".to_string(),
                ),
                ..Default::default()
            },
            notes: "Graph-backed file scoping narrows directly to touching session.",
        },
    ];

    let mut legacy_ranks = Vec::new();
    let mut new_ranks = Vec::new();
    let mut legacy_lats = Vec::new();
    let mut new_lats = Vec::new();
    let mut results = Vec::new();

    for c in cases_def {
        let (l_rank, l_ms) = legacy_2kb_ilike_rank(&dcon, c.legacy_query, c.expected);
        let t0 = Instant::now();
        let resp = search_index(&db_path, &c.new_query, Some(&emb))?;
        let n_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let n_rank = resp
            .hits
            .iter()
            .position(|h| h.session_id == c.expected)
            .map(|p| p + 1);
        legacy_ranks.push(l_rank);
        new_ranks.push(n_rank);
        legacy_lats.push(l_ms);
        new_lats.push(n_ms);
        results.push(EvalCaseResult {
            id: c.id.to_string(),
            category: c.category.to_string(),
            query: c.new_query.query,
            expected_session: c.expected.to_string(),
            legacy_hit_rank: l_rank,
            new_hit_rank: n_rank,
            legacy_latency_ms: l_ms,
            new_latency_ms: n_ms,
            notes: c.notes.to_string(),
        });
    }

    let legacy_baseline = summarize_eval_ranks(&legacy_ranks, &legacy_lats);
    let new_engine = summarize_eval_ranks(&new_ranks, &new_lats);

    let live_index_stats = if let Some(ldb) = live_db
        && ldb.is_file()
    {
        let idx = default_search_index_path(ldb);
        let noop = NoopEmbedder;
        let emb_ref: &dyn Embedder = live_embedder.unwrap_or(&noop);
        Some(build_or_refresh_search_index(
            ldb,
            &idx,
            Some(emb_ref),
            false,
        )?)
    } else {
        None
    };

    Ok(EvalReport {
        suite: "fixed 7-category retrieval evaluation".to_string(),
        delta_hit_at_1: new_engine.hit_at_1 - legacy_baseline.hit_at_1,
        delta_recall_at_5: new_engine.recall_at_5 - legacy_baseline.recall_at_5,
        delta_mrr: new_engine.mrr - legacy_baseline.mrr,
        legacy_baseline,
        new_engine,
        cases: results,
        live_index_stats,
    })
}
