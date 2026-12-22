//! Transport-agnostic MCP service surface with repo-root isolation, advisory trust tiers,
//! token budgets, field projection, structured errors, redaction metadata, and compaction slices.

use crate::adapters::ALL_AGENTS;
use crate::discovery::{HostEnv, discover_all_vendors};
use crate::git_anchor::run_git;
use crate::git_hooks::{NoteSignatureStatus, VerifyPrOptions, blame_file, verify_pr_range};
use crate::host::{
    AnalyticsFilter, CallerIdentity, FileHistoryQuery, HostContext, PackRequest, RegisteredRoot,
    SessionFilter, SessionSummaryRecord, StepRecord, path_within_root,
};
use crate::inventory::{
    LessonLifecycleState, LessonSourceKind, LessonsMineConfig, PlurCandidate, TaskBriefOptions,
    apply_lesson_lifecycle, build_budgeted_task_brief, load_lesson_states, mine_lessons,
    render_budgeted_brief_markdown, set_lesson_state,
};
use crate::manifest::load_manifest;
use crate::paths::{normalize_path, path_key};
use crate::search::{RelatedSessionsQuery, SearchHit, SearchQuery, compute_aggregations};
use crate::session_ops::{TransferMode, TransferOptions, build_session_handoff};
use crate::store::current_fingerprint;
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use walkdir::WalkDir;

pub const SURFACE_VERSION: &str = "1.0.0";
pub const DEFAULT_MAX_TOKENS: usize = 4000;
pub const MIN_MAX_TOKENS: usize = 128;
pub const MAX_MAX_TOKENS: usize = 32_000;
pub const DEFAULT_TOOL_PAYLOAD_CHARS: usize = 400;
pub const MAX_MEMORY_FILE_BYTES: u64 = 64 * 1024;
pub const MAX_MEMORY_READ_BYTES: u64 = 1024 * 1024;
/// The most files `card_touches` returns.
pub const MAX_CARD_TOUCH_FILES: usize = 5000;

/// A card link the caller may see, its session, and the root it matched.
type VisibleCardSession = (crate::cards::CardLink, SessionSummaryRecord, Option<String>);

// ---------------------------------------------------------------------------
// Contract Types: Trust Tier, Structured Error, Token Budget, Response Envelope
// ---------------------------------------------------------------------------

/// Advisory trust tier attached to hits without ever altering result ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    Trusted,
    Likely,
    Unverified,
    Stale,
    Failed,
}

impl TrustTier {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Likely => "likely",
            Self::Unverified => "unverified",
            Self::Stale => "stale",
            Self::Failed => "failed",
        }
    }
}

/// Deterministic UTC timestamp parser for RFC3339 and DuckDB `TIMESTAMP::VARCHAR`.
#[must_use]
pub fn parse_timestamp_utc(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

/// Compute advisory trust tier from explicit health, provenance, pruning state, and recency.
/// Advisory trust tier with optional git commit provenance override.
#[must_use]
pub fn compute_trust_tier_with_commit(
    ts: Option<&str>,
    observed: bool,
    ok: Option<bool>,
    source_pruned: bool,
    commit_status: Option<&str>,
    now: DateTime<Utc>,
) -> TrustTier {
    if commit_status == Some("reverted") || ok == Some(false) {
        return TrustTier::Failed;
    }
    if source_pruned {
        return TrustTier::Stale;
    }
    if !observed {
        return TrustTier::Unverified;
    }
    if commit_status == Some("landed") {
        return TrustTier::Trusted;
    }
    let Some(parsed) = ts.and_then(parse_timestamp_utc) else {
        return TrustTier::Unverified;
    };
    let age = now.signed_duration_since(parsed);
    if age > Duration::days(90) {
        TrustTier::Stale
    } else if age <= Duration::days(14) {
        TrustTier::Trusted
    } else {
        TrustTier::Likely
    }
}

/// Advisory trust tier based on freshness, observed fidelity, and tool outcome.
///
/// This classification is purely advisory and callers MUST NOT sort or filter hits by it unless
/// explicitly requested by the user.
#[must_use]
pub fn compute_trust_tier(
    ts: Option<&str>,
    observed: bool,
    ok: Option<bool>,
    source_pruned: bool,
    now: DateTime<Utc>,
) -> TrustTier {
    compute_trust_tier_with_commit(ts, observed, ok, source_pruned, None, now)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredError {
    pub kind: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub retryable: bool,
}

impl StructuredError {
    #[must_use]
    pub fn new(
        kind: impl Into<String>,
        message: impl Into<String>,
        hint: Option<&str>,
        retryable: bool,
    ) -> Self {
        Self {
            kind: kind.into(),
            message: message.into(),
            hint: hint.map(ToString::to_string),
            retryable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseMeta {
    pub tool: String,
    pub caller_subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    pub redacted: bool,
    pub redaction_policy: String,
    pub redaction_hits: usize,
    pub max_tokens: usize,
    pub estimated_tokens: usize,
    pub truncated: bool,
    pub truncated_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StructuredError>,
    pub meta: ResponseMeta,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BudgetOptions {
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub fields: Option<Vec<String>>,
}

impl BudgetOptions {
    #[must_use]
    pub fn effective_max_tokens(&self) -> usize {
        self.max_tokens
            .unwrap_or(DEFAULT_MAX_TOKENS)
            .clamp(MIN_MAX_TOKENS, MAX_MAX_TOKENS)
    }
}

/// Deterministic ~4-chars-per-token estimator used across budgets.
#[must_use]
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

fn truncate_chars(s: &str, max_chars: usize) -> (String, bool) {
    if max_chars == 0 {
        return (String::new(), !s.is_empty());
    }
    let mut indices = s.char_indices();
    if let Some((byte_idx, _)) = indices.nth(max_chars) {
        let total_chars = max_chars + 1 + indices.count();
        let remaining = total_chars.saturating_sub(max_chars);
        (
            format!("{}\n...[truncated {remaining} chars]", &s[..byte_idx]),
            true,
        )
    } else {
        (s.to_string(), false)
    }
}

fn truncate_budget_string(s: &str, max_chars: usize) -> (String, bool) {
    let mut indices = s.char_indices();
    if let Some((byte_idx, _)) = indices.nth(max_chars) {
        (format!("{}…[truncated]", &s[..byte_idx]), true)
    } else {
        (s.to_string(), false)
    }
}

const COLLECTION_KEYS: [&str; 16] = [
    "projects",
    "sessions",
    "steps",
    "touches",
    "files",
    "hits",
    "memories",
    "by_agent",
    "by_source",
    "top_tools",
    "roots",
    "tools",
    "candidates",
    "lines",
    "commits",
    "vendors",
];

const SHRINKABLE_STRING_KEYS: [&str; 12] = [
    "markdown",
    "text",
    "content",
    "snippet",
    "summary",
    "path",
    "description",
    "prompt_markdown",
    "lesson",
    "prompt_preview",
    "objective",
    "current_state",
];

/// Keep only requested keys inside collection items (or top-level object when no collection exists).
pub fn apply_field_selection(data: &mut Value, fields: &[String]) {
    if fields.is_empty() {
        return;
    }
    let keep: BTreeSet<&str> = fields.iter().map(String::as_str).collect();
    let Some(obj) = data.as_object_mut() else {
        return;
    };

    let mut projected_collection = false;
    for key in COLLECTION_KEYS {
        if let Some(Value::Array(items)) = obj.get_mut(key) {
            projected_collection = true;
            for item in items.iter_mut() {
                if let Some(item_map) = item.as_object_mut() {
                    item_map.retain(|k, _| keep.contains(k.as_str()));
                }
            }
        }
    }

    if !projected_collection {
        obj.retain(|k, _| keep.contains(k.as_str()));
    }
}

fn shrink_strings_in_value(
    val: &mut Value,
    current_key: &str,
    max_chars: usize,
    truncated_fields: &mut BTreeSet<String>,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let next_key = if current_key.is_empty() {
                    k.clone()
                } else {
                    format!("{current_key}.{k}")
                };
                shrink_strings_in_value(v, &next_key, max_chars, truncated_fields);
            }
        }
        Value::Array(items) => {
            let arr_key = if current_key.is_empty() {
                "[]".to_string()
            } else {
                format!("{current_key}[]")
            };
            for item in items.iter_mut() {
                shrink_strings_in_value(item, &arr_key, max_chars, truncated_fields);
            }
        }
        Value::String(s) => {
            let leaf = current_key.rsplit('.').next().unwrap_or(current_key);
            if SHRINKABLE_STRING_KEYS.contains(&leaf) {
                let (shorter, changed) = truncate_budget_string(s, max_chars);
                if changed {
                    *s = shorter;
                    truncated_fields.insert(current_key.to_string());
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn trim_largest_collection_tail(val: &mut Value, truncated_fields: &mut BTreeSet<String>) -> bool {
    if let Some(map) = val.as_object_mut() {
        let mut best_key: Option<&'static str> = None;
        let mut best_len = 0usize;
        for key in COLLECTION_KEYS {
            if let Some(Value::Array(arr)) = map.get(key)
                && arr.len() > best_len
            {
                best_len = arr.len();
                best_key = Some(key);
            }
        }
        if let Some(key) = best_key
            && let Some(Value::Array(arr)) = map.get_mut(key)
            && !arr.is_empty()
        {
            let target_len = if arr.len() > 4 {
                arr.len() / 2
            } else {
                arr.len() - 1
            };
            arr.truncate(target_len);
            truncated_fields.insert(key.to_string());
            return true;
        }
        // Handle nested `pack` object (`{ pack: { touches, steps, summary }, ... }`)
        if let Some(pack_val) = map.get_mut("pack")
            && let Some(pack_map) = pack_val.as_object_mut()
        {
            let mut inner_best: Option<&str> = None;
            let mut inner_len = 0usize;
            for key in ["steps", "touches"] {
                if let Some(Value::Array(arr)) = pack_map.get(key)
                    && arr.len() > inner_len
                {
                    inner_len = arr.len();
                    inner_best = Some(key);
                }
            }
            if let Some(key) = inner_best
                && let Some(Value::Array(arr)) = pack_map.get_mut(key)
                && !arr.is_empty()
            {
                let target_len = if arr.len() > 4 {
                    arr.len() / 2
                } else {
                    arr.len() - 1
                };
                arr.truncate(target_len);
                truncated_fields.insert(format!("pack.{key}"));
                return true;
            }
        }
    }
    false
}

/// Apply token budget to `data`, shrinking verbose strings first and collection tails if needed.
/// Returns `(estimated_tokens, truncated_fields)`.
pub fn apply_budget(data: &mut Value, max_tokens: usize) -> (usize, Vec<String>) {
    let serialized = serde_json::to_string(data).unwrap_or_default();
    let mut est = estimate_tokens(&serialized);
    if est <= max_tokens {
        return (est, Vec::new());
    }

    let mut truncated_fields = BTreeSet::new();

    for cap in [1200usize, 400, 160, 64] {
        shrink_strings_in_value(data, "", cap, &mut truncated_fields);
        let s = serde_json::to_string(data).unwrap_or_default();
        est = estimate_tokens(&s);
        if est <= max_tokens {
            return (est, truncated_fields.into_iter().collect());
        }
    }

    while est > max_tokens && trim_largest_collection_tail(data, &mut truncated_fields) {
        let s = serde_json::to_string(data).unwrap_or_default();
        est = estimate_tokens(&s);
    }

    // Final hard shrink & universal fallback if non-collection objects/arrays exceed tight budgets.
    if est > max_tokens {
        if let Some(map) = data.as_object_mut()
            && map.remove("markdown").is_some()
        {
            truncated_fields.insert("markdown".to_string());
        }
        shrink_strings_in_value(data, "", 0, &mut truncated_fields);
        let s = serde_json::to_string(data).unwrap_or_default();
        est = estimate_tokens(&s);
    }

    while est > max_tokens {
        let Some(map) = data.as_object_mut() else {
            break;
        };
        // First trim any remaining top-level array (including non-collection arrays like error_kinds).
        let longest_arr = map
            .iter()
            .filter_map(|(k, v)| {
                v.as_array()
                    .filter(|a| !a.is_empty())
                    .map(|a| (k.clone(), a.len()))
            })
            .max_by_key(|(_, len)| *len);
        if let Some((k, len)) = longest_arr {
            if let Some(Value::Array(arr)) = map.get_mut(&k) {
                let target_len = if len > 4 { len / 2 } else { len - 1 };
                arr.truncate(target_len);
                truncated_fields.insert(k);
            }
        } else if let Some(drop_sess_key) =
            map.get("session")
                .and_then(Value::as_object)
                .and_then(|sess_map| {
                    sess_map
                        .iter()
                        .filter(|(k, _)| {
                            !matches!(k.as_str(), "session_id" | "agent" | "trust_tier")
                        })
                        .max_by_key(|(_, v)| {
                            if v.is_null() {
                                usize::MAX
                            } else {
                                serde_json::to_string(v).map(|s| s.len()).unwrap_or(0)
                            }
                        })
                        .map(|(k, _)| k.clone())
                })
        {
            if let Some(Value::Object(sess_map)) = map.get_mut("session") {
                sess_map.remove(&drop_sess_key);
                truncated_fields.insert("session".to_string());
            }
        } else {
            // Next drop the largest top-level field (preserving `window`, `steps`, & `session` until last).
            let candidate_key = map
                .iter()
                .filter(|(k, _)| !matches!(k.as_str(), "window" | "session" | "steps"))
                .max_by_key(|(_, v)| serde_json::to_string(v).map(|s| s.len()).unwrap_or(0))
                .or_else(|| {
                    map.iter()
                        .max_by_key(|(_, v)| serde_json::to_string(v).map(|s| s.len()).unwrap_or(0))
                })
                .map(|(k, _)| k.clone());
            let Some(drop_key) = candidate_key else {
                break;
            };
            map.remove(&drop_key);
            truncated_fields.insert(drop_key);
        }
        let empty_now = map.is_empty();
        let s = serde_json::to_string(data).unwrap_or_default();
        est = estimate_tokens(&s);
        if empty_now {
            break;
        }
    }

    (est, truncated_fields.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Request DTOs for the 16 MCP Tools
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DescribeSurfaceRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GraphStatusRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListProjectsRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListSessionsRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub include_subagents: Option<bool>,
    #[serde(default)]
    pub include_pruned: Option<bool>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetSessionRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    pub session_id: String,
    #[serde(default)]
    pub start_seq: Option<i64>,
    #[serde(default)]
    pub around_step: Option<i64>,
    #[serde(default)]
    pub tail: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub max_tool_chars: Option<usize>,
    #[serde(default)]
    pub include_markdown: Option<bool>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CardSessionsRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    pub card: String,
    #[serde(default)]
    pub board: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CardTouchesRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    pub card: String,
    #[serde(default)]
    pub board: Option<String>,
    /// The most sessions to read, 1 to 100; 100 when left out.
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileHistoryRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    pub path: String,
    #[serde(default)]
    pub include_inferred: bool,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpPackRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    pub path: String,
    #[serde(default)]
    pub include_inferred: bool,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub max_touches: Option<usize>,
    #[serde(default)]
    pub max_steps_per_session: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub rank_by: Option<String>,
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
    pub include_inferred: bool,
    #[serde(default)]
    pub related_to_session: Option<String>,
    #[serde(default)]
    pub failed_tools_only: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub include_aggregations: Option<bool>,
    #[serde(default)]
    pub include_pruned: bool,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalyticsRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub include_pruned: bool,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetMemoryRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub include_rules: Option<bool>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BriefRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub task: Option<String>,
    #[serde(default)]
    pub include_deprecated: bool,
    #[serde(default)]
    pub include_live_git_context: Option<bool>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LessonsRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub include_deprecated: bool,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlameRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    pub path: String,
    #[serde(default)]
    pub start_line: Option<u32>,
    #[serde(default)]
    pub end_line: Option<u32>,
    #[serde(default)]
    pub pubkeys: Option<Vec<String>>,
    #[serde(default)]
    pub require_signed: bool,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifyPrRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub head: Option<String>,
    #[serde(default)]
    pub pubkeys: Option<Vec<String>>,
    #[serde(default)]
    pub require_signed_paths: Option<Vec<String>>,
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HandoffRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    pub session_id: String,
    #[serde(default)]
    pub target_agent: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub max_steps: Option<usize>,
    #[serde(default)]
    pub redact_home_paths: Option<bool>,
    #[serde(default)]
    pub include_markdown: Option<bool>,
    #[serde(default)]
    pub budget: BudgetOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoverRequest {
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub agents: Option<Vec<String>>,
    #[serde(default)]
    pub include_missing: bool,
    #[serde(default)]
    pub budget: BudgetOptions,
}

// ---------------------------------------------------------------------------
// Service Implementation
// ---------------------------------------------------------------------------

/// Core MCP service wrapping [`HostContext`] with repo-root isolation, advisory trust tiers,
/// token budgeting, redaction flagging, and structured errors.
pub struct McpService {
    pub ctx: HostContext,
    pub out_dir: Option<PathBuf>,
}

impl McpService {
    #[must_use]
    pub fn new(ctx: HostContext, out_dir: Option<PathBuf>) -> Self {
        Self { ctx, out_dir }
    }

    fn policy_name(&self) -> String {
        self.ctx.redactor.policy_name().to_string()
    }

    fn manifest_meta(&self) -> (Option<String>, Option<String>) {
        let Some(ref out_dir) = self.out_dir else {
            return (None, None);
        };
        let freshness = load_manifest(&out_dir.join("manifest.json")).map(|m| m.built_at);
        let schema_fp = self.ctx.store.is_schema_v1().ok().map(current_fingerprint);
        (freshness, schema_fp)
    }

    fn finish_ok(
        &self,
        tool: &str,
        caller: &CallerIdentity,
        root_id: Option<String>,
        redaction_hits: usize,
        mut data: Value,
        budget: &BudgetOptions,
    ) -> ToolResponse {
        if let Some(ref fields) = budget.fields {
            apply_field_selection(&mut data, fields);
        }
        let max_tokens = budget.effective_max_tokens();
        let (estimated_tokens, truncated_fields) = apply_budget(&mut data, max_tokens);
        let truncated = !truncated_fields.is_empty();
        let (freshness, schema_fingerprint) = self.manifest_meta();

        ToolResponse {
            ok: true,
            data: Some(data),
            error: None,
            meta: ResponseMeta {
                tool: tool.to_string(),
                caller_subject: caller.subject.clone(),
                root_id,
                redacted: redaction_hits > 0,
                redaction_policy: self.policy_name(),
                redaction_hits,
                max_tokens,
                estimated_tokens,
                truncated,
                truncated_fields,
                freshness,
                schema_fingerprint,
            },
        }
    }

    fn merge_extra_truncation(mut resp: ToolResponse, extra: BTreeSet<String>) -> ToolResponse {
        if !extra.is_empty() {
            let mut merged: BTreeSet<String> = resp.meta.truncated_fields.into_iter().collect();
            merged.extend(extra);
            resp.meta.truncated_fields = merged.into_iter().collect();
            resp.meta.truncated = !resp.meta.truncated_fields.is_empty();
        }
        resp
    }

    fn finish_err(
        &self,
        tool: &str,
        caller_subject: impl Into<String>,
        root_id: Option<String>,
        error: StructuredError,
        budget: &BudgetOptions,
    ) -> ToolResponse {
        ToolResponse {
            ok: false,
            data: None,
            error: Some(error),
            meta: ResponseMeta {
                tool: tool.to_string(),
                caller_subject: caller_subject.into(),
                root_id,
                redacted: false,
                redaction_policy: self.policy_name(),
                redaction_hits: 0,
                max_tokens: budget.effective_max_tokens(),
                estimated_tokens: 0,
                truncated: false,
                truncated_fields: Vec::new(),
                freshness: None,
                schema_fingerprint: None,
            },
        }
    }

    fn authenticate(&self, cred: Option<&str>) -> Result<CallerIdentity, StructuredError> {
        self.ctx.identity.resolve_caller(cred).map_err(|e| {
            StructuredError::new(
                "unauthorized",
                format!("caller authentication failed: {e}"),
                Some("Provide a valid caller credential or configure static/local identity."),
                false,
            )
        })
    }

    fn resolve_allowed_roots(
        &self,
        caller: &CallerIdentity,
        requested_root_id: Option<&str>,
    ) -> Result<Vec<RegisteredRoot>, StructuredError> {
        let allowed = self.ctx.roots.list_roots(caller).map_err(|e| {
            StructuredError::new(
                "internal",
                format!("failed listing registered roots: {e}"),
                None,
                true,
            )
        })?;

        if let Some(rid) = requested_root_id {
            if let Some(root) = allowed.iter().find(|r| r.id == rid) {
                return Ok(vec![root.clone()]);
            }
            // Distinguish unknown root_id vs forbidden root_id through RootRegistryAcl::resolve_path.
            let probe = self.ctx.roots.resolve_path(caller, ".", Some(rid));
            let err_text = probe.err().map(|e| e.to_string()).unwrap_or_default();
            if err_text.contains("denied access") {
                return Err(StructuredError::new(
                    "forbidden",
                    format!(
                        "caller '{}' is not authorized for root '{rid}'",
                        caller.subject
                    ),
                    Some("Request one of the caller's authorized roots from graph_status."),
                    false,
                ));
            }
            return Err(StructuredError::new(
                "root_not_found",
                format!("unknown registered root '{rid}'"),
                Some("Inspect authorized root IDs via graph_status."),
                false,
            ));
        }

        if allowed.is_empty() {
            return Err(StructuredError::new(
                "forbidden",
                format!(
                    "caller '{}' has no authorized registered roots",
                    caller.subject
                ),
                Some(
                    "Register a project root in roots.json for this caller or pass an authorized root_id.",
                ),
                false,
            ));
        }
        Ok(allowed)
    }

    fn map_store_error(&self, err: anyhow::Error) -> StructuredError {
        let msg = err.to_string();
        if msg.contains("database not found") {
            StructuredError::new(
                "store_unavailable",
                msg,
                Some("Run `agent-graph extract` to populate agentgraph.duckdb first."),
                true,
            )
        } else {
            StructuredError::new("internal", msg, None, true)
        }
    }

    fn path_matching_root<'a>(
        roots: &'a [RegisteredRoot],
        candidate: &str,
    ) -> Option<&'a RegisteredRoot> {
        let cand_path = Path::new(candidate);
        roots
            .iter()
            .find(|r| path_within_root(Path::new(&r.path), cand_path).is_some())
    }

    fn session_allowed(
        &self,
        roots: &[RegisteredRoot],
        sess: &SessionSummaryRecord,
    ) -> anyhow::Result<bool> {
        let Some(ref proj) = sess.project else {
            return Ok(false);
        };
        if Self::path_matching_root_canon(roots, proj).is_none() {
            return Ok(false);
        }
        for p in self.ctx.store.session_paths(&sess.session_id)? {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                continue;
            }
            if Self::path_matching_root_canon(roots, trimmed).is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn redact_str(&self, raw: &str, total_hits: &mut usize) -> String {
        let out = self.ctx.redactor.redact_text(raw);
        *total_hits += out.total_hits;
        out.text
    }

    fn redact_str_or_pre(&self, raw: &str, total_hits: &mut usize) -> String {
        let pre = raw.matches("[REDACTED:").count();
        let cleaned = self.redact_str(raw, total_hits);
        *total_hits += pre;
        cleaned
    }

    fn caller_can_write(caller: &CallerIdentity) -> bool {
        caller
            .scopes
            .iter()
            .any(|s| matches!(s.as_str(), "*" | "write" | "admin" | "lessons:write"))
    }

    fn caller_can_discover(caller: &CallerIdentity) -> bool {
        caller.auth_kind == "local"
            || caller
                .scopes
                .iter()
                .any(|s| matches!(s.as_str(), "*" | "admin" | "host:discover"))
    }

    fn require_out_dir(&self) -> Result<&Path, StructuredError> {
        self.out_dir.as_deref().ok_or_else(|| {
            StructuredError::new(
                "store_unavailable",
                "agent-graph output directory is not configured for this MCP host",
                Some("Configure out_dir when launching agent-graph-mcp."),
                false,
            )
        })
    }

    fn resolve_single_root(
        &self,
        caller: &CallerIdentity,
        requested_root_id: Option<&str>,
    ) -> Result<RegisteredRoot, StructuredError> {
        let roots = self.resolve_allowed_roots(caller, requested_root_id)?;
        if roots.len() == 1 {
            return Ok(roots.into_iter().next().expect("checked len == 1"));
        }
        Err(StructuredError::new(
            "invalid_argument",
            format!(
                "multiple authorized roots available ({}); specify root_id explicitly",
                roots
                    .iter()
                    .map(|r| r.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Some("Pass root_id from graph_status."),
            false,
        ))
    }

    fn strip_verbatim(p: &Path) -> PathBuf {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{rest}"))
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            PathBuf::from(rest)
        } else {
            p.to_path_buf()
        }
    }

    fn path_matching_root_canon<'a>(
        roots: &'a [RegisteredRoot],
        candidate: &str,
    ) -> Option<&'a RegisteredRoot> {
        let cand_raw = Path::new(candidate);
        let cand_canon = std::fs::canonicalize(cand_raw)
            .ok()
            .map(|p| Self::strip_verbatim(&p));
        for r in roots {
            let root_raw = Path::new(&r.path);
            let root_canon = std::fs::canonicalize(root_raw)
                .ok()
                .map(|p| Self::strip_verbatim(&p));
            if path_within_root(root_raw, cand_raw).is_some() {
                return Some(r);
            }
            if let Some(ref rc) = root_canon {
                if path_within_root(rc, cand_raw).is_some() {
                    return Some(r);
                }
                if let Some(ref cc) = cand_canon
                    && path_within_root(rc, cc).is_some()
                {
                    return Some(r);
                }
            }
            if let Some(ref cc) = cand_canon
                && path_within_root(root_raw, cc).is_some()
            {
                return Some(r);
            }
        }
        None
    }

    fn is_safe_git_ref(raw: &str) -> bool {
        let s = raw.trim();
        if s.is_empty() || s.len() > 256 || s.starts_with('-') {
            return false;
        }
        if s.contains("..") || s.contains("@{") || s.contains('\0') {
            return false;
        }
        !s.chars().any(|c| c.is_whitespace() || c.is_control())
    }

    fn root_contains_git_toplevel(
        root: &RegisteredRoot,
    ) -> Result<Option<PathBuf>, StructuredError> {
        let top_raw = match run_git(Path::new(&root.path), &["rev-parse", "--show-toplevel"]) {
            Ok(Some(s)) if !s.trim().is_empty() => s,
            Ok(_) | Err(_) => return Ok(None),
        };
        let top = PathBuf::from(top_raw.trim());
        let top_canon = std::fs::canonicalize(&top).unwrap_or_else(|_| top.clone());
        let top_stripped = Self::strip_verbatim(&top_canon);
        let top_str = top_stripped.to_string_lossy();
        if Self::path_matching_root_canon(std::slice::from_ref(root), &top_str).is_some() {
            Ok(Some(top))
        } else {
            Err(StructuredError::new(
                "forbidden",
                format!(
                    "registered root '{}' is a subdirectory of an enclosing git repository; git-wide inspection is not authorized",
                    root.id
                ),
                Some(
                    "Register the git repository root directory to authorize repository-wide git operations.",
                ),
                false,
            ))
        }
    }

    fn redact_json_strings_in_place(&self, val: &mut Value, total_hits: &mut usize) {
        match val {
            Value::String(s) => {
                *s = self.redact_str(s, total_hits);
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    self.redact_json_strings_in_place(item, total_hits);
                }
            }
            Value::Object(map) => {
                for v in map.values_mut() {
                    self.redact_json_strings_in_place(v, total_hits);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    // -----------------------------------------------------------------------
    // 1. describe_surface
    // -----------------------------------------------------------------------

    pub fn describe_surface(&self, req: &DescribeSurfaceRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err("describe_surface", "anonymous", None, e, &req.budget);
            }
        };
        let data = json!({
            "surface": "agent-graph-mcp",
            "version": SURFACE_VERSION,
            "isolation": "repo-root",
            "provenance_default": "observed_only=true (inferred requires explicit include_inferred=true)",
            "token_budget": {
                "default_max_tokens": DEFAULT_MAX_TOKENS,
                "min_max_tokens": MIN_MAX_TOKENS,
                "max_max_tokens": MAX_MAX_TOKENS,
                "estimator": "ceil(bytes / 4)",
                "supports_field_projection": true
            },
            "trust_tiers": {
                "values": ["trusted", "likely", "unverified", "stale", "failed"],
                "advisory_only": true,
                "never_reorders": true
            },
            "error_kinds": [
                "invalid_argument",
                "unauthorized",
                "forbidden",
                "root_not_found",
                "not_found",
                "store_unavailable",
                "internal"
            ],
            "tools": [
                {"name": "describe_surface", "description": "Self-description of the agent-graph MCP surface, parameters, and contracts."},
                {"name": "graph_status", "description": "Health, table counts, schema fingerprint, freshness, and caller-authorized roots."},
                {"name": "list_projects", "description": "List indexed projects strictly inside the caller's authorized registered roots."},
                {"name": "list_sessions", "description": "List sessions inside authorized roots with advisory trust_tier and source_id provenance/filtering."},
                {"name": "get_session", "description": "Windowed, redacted Markdown/JSON slice of a session (--around, --tail, --start-seq, pagination), with the board cards it worked on."},
                {"name": "card_sessions", "description": "Sessions inside authorized roots that worked on a caravanserai board card, read from wake prompt headers, board tool arguments and the caravanserai daemon's event log."},
                {"name": "card_touches", "description": "Repository files the sessions linked to a caravanserai board card touched (observed only), as repo keys that match across a worktree and its main checkout."},
                {"name": "file_history", "description": "Everything any agent did to a path inside an authorized root (observed by default; supports source_id filter)."},
                {"name": "pack", "description": "Cited, redacted, optionally Ed25519-signed EvidencePack for multi-agent handoff (supports source_id filter)."},
                {"name": "search", "description": "Ranked search inside authorized roots (BM25, hybrid RRF with lexical fail-open, exact incl. failed tool output, auto-fuzzy, aggregations, chaining, file-scoped & related sessions)."},
                {"name": "get_analytics", "description": "Session, step, token, and tool analytics scoped to authorized roots with by_source & source_id filtering."},
                {"name": "get_memory", "description": "Read instruction and memory files (AGENTS.md, CLAUDE.md, GEMINI.md, MEMORY.md, .claude/{memory,rules}) strictly inside authorized roots."},
                {"name": "brief", "description": "Build a token-budgeted, redacted pre-task context brief (verified lessons, live git state, recent sessions, instructions) scoped to an authorized root."},
                {"name": "lessons", "description": "Mine and list redacted experiential lessons inside authorized roots, or deprecate a lesson or reset it to candidate with write scope. Lessons are verified from the CLI only."},
                {"name": "blame", "description": "Line-level AI + human git blame with model, session provenance, and Ed25519 note signature verification strictly inside an authorized root."},
                {"name": "verify_pr", "description": "Verify Ed25519 provenance notes and protected-path signing policies across a git commit range (base..head) inside an authorized root."},
                {"name": "handoff", "description": "Generate a read-only, redacted cross-agent handoff packet (v2 JSON + Markdown, or compact/strict transcript) for an authorized session."},
                {"name": "discover", "description": "Auto-detect installed vendor agent session directories and file counts on the host (requires local caller or host:discover/admin scope)."}
            ]
        });
        self.finish_ok("describe_surface", &caller, None, 0, data, &req.budget)
    }

    // -----------------------------------------------------------------------
    // 2. graph_status
    // -----------------------------------------------------------------------

    pub fn graph_status(&self, req: &GraphStatusRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => return self.finish_err("graph_status", "anonymous", None, e, &req.budget),
        };
        let roots = self.ctx.roots.list_roots(&caller).unwrap_or_default();
        let counts = self.ctx.store.counts().ok();
        let is_v1 = self.ctx.store.is_schema_v1().ok();
        let manifest = self
            .out_dir
            .as_deref()
            .and_then(|d| load_manifest(&d.join("manifest.json")));

        let health = self
            .out_dir
            .as_deref()
            .and_then(|d| crate::ops::compute_health(d).ok());

        let roots_json: Vec<Value> = roots
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "path": r.path,
                    "label": r.label,
                    "allow_inferred": r.allow_inferred,
                })
            })
            .collect();

        let data = json!({
            "surface_version": SURFACE_VERSION,
            "database_ready": counts.is_some(),
            "counts": counts,
            "schema_version": is_v1.map(|v| if v { 1 } else { 2 }),
            "signer_key_id": self.ctx.signer.key_id(),
            "redaction_mode": health.as_ref().map(|h| h.redaction_mode.clone()),
            "db_meta_redaction_mode": health.as_ref().and_then(|h| h.db_meta_redaction_mode.clone()),
            "excluded_agents": health.as_ref().map(|h| h.excluded_agents.clone()).unwrap_or_default(),
            "stale": health.as_ref().map(|h| h.stale),
            "age_secs": health.as_ref().and_then(|h| h.age_secs),
            "recommended_next_command": health.as_ref().map(|h| h.recommended_next_command.clone()),
            "manifest": manifest.map(|m| json!({
                "built_at": m.built_at,
                "text_mode": m.text_mode,
                "redaction_mode": m.redaction_mode,
                "schema_fingerprint": m.schema_fingerprint,
                "derivation_version": m.derivation_version,
                "tracked_files": m.files.len()
            })),
            "roots": roots_json,
        });
        self.finish_ok("graph_status", &caller, None, 0, data, &req.budget)
    }

    // -----------------------------------------------------------------------
    // 3. list_projects
    // -----------------------------------------------------------------------

    pub fn list_projects(&self, req: &ListProjectsRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "list_projects",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "list_projects",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let limit = req.limit.unwrap_or(100).clamp(1, 500);
        let mut by_root_proj = std::collections::BTreeMap::<(String, String), _>::new();
        for root in &roots {
            let batch = match self.ctx.store.list_projects(Some(&root.path), 1000) {
                Ok(p) => p,
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        "list_projects",
                        &caller.subject,
                        req.root_id.clone(),
                        se,
                        &req.budget,
                    );
                }
            };
            for p in batch {
                let Some(matched_root) = Self::path_matching_root(&roots, &p.project) else {
                    continue;
                };
                by_root_proj
                    .entry((matched_root.id.clone(), p.project.clone()))
                    .or_insert(p);
            }
        }
        let mut merged: Vec<(String, _)> = by_root_proj
            .into_iter()
            .map(|((rid, _), info)| (rid, info))
            .collect();
        merged.sort_by(|(_, a), (_, b)| {
            b.sessions
                .cmp(&a.sessions)
                .then_with(|| a.project.cmp(&b.project))
        });

        let now = Utc::now();
        let mut hits = 0usize;
        let mut projects = Vec::new();
        for (matched_root_id, p) in merged.into_iter().take(limit) {
            let tier = compute_trust_tier(p.last_active.as_deref(), true, None, false, now);
            let red_project = self.redact_str(&p.project, &mut hits);
            projects.push(json!({
                "root_id": matched_root_id,
                "project": red_project,
                "project_key": p.project_key,
                "sessions": p.sessions,
                "steps": p.steps,
                "agents": p.agents,
                "last_active": p.last_active,
                "trust_tier": tier,
            }));
        }

        let data = json!({
            "count": projects.len(),
            "projects": projects,
        });
        self.finish_ok(
            "list_projects",
            &caller,
            req.root_id.clone(),
            hits,
            data,
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 4. list_sessions
    // -----------------------------------------------------------------------

    pub fn list_sessions(&self, req: &ListSessionsRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "list_sessions",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "list_sessions",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let limit = req.limit.unwrap_or(50).clamp(1, 200);
        let offset = req.offset.unwrap_or(0);
        let include_subagents = req.include_subagents.unwrap_or(false);
        let include_pruned = req.include_pruned.unwrap_or(false);

        let now = Utc::now();
        let mut redaction_hits = 0usize;
        let mut accepted = Vec::new();
        let mut scan_offset = 0usize;
        let batch_size = 200usize;
        let mut has_more = false;

        'scan: loop {
            let batch = match self.ctx.store.list_sessions(&SessionFilter {
                project_prefix: None,
                agent: req.agent.clone(),
                source_id: req.source_id.clone(),
                include_subagents,
                include_pruned,
                limit: batch_size,
                offset: scan_offset,
            }) {
                Ok(b) => b,
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        "list_sessions",
                        &caller.subject,
                        req.root_id.clone(),
                        se,
                        &req.budget,
                    );
                }
            };
            if batch.is_empty() {
                break;
            }
            let batch_len = batch.len();
            for s in batch {
                let ok_sess = match self.session_allowed(&roots, &s) {
                    Ok(v) => v,
                    Err(e) => {
                        let se = self.map_store_error(e);
                        return self.finish_err(
                            "list_sessions",
                            &caller.subject,
                            req.root_id.clone(),
                            se,
                            &req.budget,
                        );
                    }
                };
                if !ok_sess {
                    continue;
                }
                if accepted.len() < offset + limit + 1 {
                    accepted.push(s);
                }
                if accepted.len() > offset + limit {
                    has_more = true;
                    break 'scan;
                }
            }
            if batch_len < batch_size {
                break;
            }
            scan_offset += batch_len;
        }

        let paged_sessions: Vec<_> = accepted.into_iter().skip(offset).take(limit).collect();
        let page_sids: Vec<String> = paged_sessions
            .iter()
            .map(|s| s.session_id.clone())
            .collect();
        let commit_badges = self
            .out_dir
            .as_deref()
            .map(|d| d.join("agentgraph.duckdb"))
            .map(|db| crate::git_anchor::query_session_commit_badges(&db, Some(&page_sids)))
            .unwrap_or_default();

        let sessions_out: Vec<Value> = paged_sessions
            .into_iter()
            .map(|s| {
                let root_id_matched = s
                    .project
                    .as_deref()
                    .and_then(|p| Self::path_matching_root(&roots, p))
                    .map(|r| r.id.clone());
                let badge = commit_badges.get(&s.session_id);
                let tier = compute_trust_tier_with_commit(
                    s.ended_at.as_deref().or(s.started_at.as_deref()),
                    true,
                    None,
                    s.source_pruned,
                    badge.map(|b| b.status.as_str()),
                    now,
                );
                let title = s
                    .title
                    .as_deref()
                    .map(|t| self.redact_str(t, &mut redaction_hits));
                let project = s
                    .project
                    .as_deref()
                    .map(|p| self.redact_str(p, &mut redaction_hits));
                let workspace_original = s
                    .workspace_original
                    .as_deref()
                    .map(|w| self.redact_str(w, &mut redaction_hits));
                let mut obj = json!({
                    "session_id": s.session_id,
                    "thread_id": s.thread_id,
                    "root_id": root_id_matched,
                    "agent": s.agent,
                    "source_id": s.source_id,
                    "source_kind": s.source_kind,
                    "workspace_original": workspace_original,
                    "title": title,
                    "started_at": s.started_at,
                    "ended_at": s.ended_at,
                    "project": project,
                    "git_branch": s.git_branch,
                    "model": s.model,
                    "is_subagent": s.is_subagent,
                    "n_steps": s.n_steps,
                    "n_tool_calls": s.n_tool_calls,
                    "source_pruned": s.source_pruned,
                    "trust_tier": tier,
                });
                if let Some(b) = badge
                    && let Some(m) = obj.as_object_mut()
                {
                    m.insert("commit".to_string(), json!(b));
                }
                obj
            })
            .collect();

        let data = json!({
            "count": sessions_out.len(),
            "offset": offset,
            "has_more": has_more,
            "sessions": sessions_out,
        });
        self.finish_ok(
            "list_sessions",
            &caller,
            req.root_id.clone(),
            redaction_hits,
            data,
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 5. get_session
    // -----------------------------------------------------------------------

    fn collect_steps_bounded(
        &self,
        session_id: &str,
        start_seq: i64,
        max_steps: usize,
    ) -> anyhow::Result<Vec<StepRecord>> {
        let mut out = Vec::new();
        let mut cursor = start_seq;
        while out.len() < max_steps {
            let remaining = max_steps - out.len();
            let fetch = remaining.min(500);
            let chunk = self
                .ctx
                .store
                .get_session_steps(session_id, cursor, fetch)?;
            if chunk.is_empty() {
                break;
            }
            let last_seq = chunk.last().map(|s| s.seq).unwrap_or(cursor);
            let len = chunk.len();
            out.extend(chunk);
            if len < fetch {
                break;
            }
            cursor = last_seq + 1;
        }
        Ok(out)
    }

    fn load_windowed_steps(
        &self,
        session_id: &str,
        bounds: Option<(i64, i64)>,
        req: &GetSessionRequest,
        limit: usize,
    ) -> anyhow::Result<Vec<StepRecord>> {
        const MAX_FALLBACK_SCAN: usize = 20_000;
        let Some((min_seq, max_seq)) = bounds else {
            return Ok(Vec::new());
        };
        if let Some(tail_n) = req.tail {
            let take_n = tail_n.clamp(1, 100);
            if let Ok(steps) = self
                .ctx
                .store
                .get_session_steps_before(session_id, max_seq, take_n)
            {
                return Ok(steps);
            }
            let fast_start = (max_seq - (take_n as i64 * 16)).max(min_seq);
            let mut steps =
                self.collect_steps_bounded(session_id, fast_start, MAX_FALLBACK_SCAN)?;
            if steps.len() < take_n && fast_start > min_seq {
                steps = self.collect_steps_bounded(session_id, min_seq, MAX_FALLBACK_SCAN)?;
            }
            let start_idx = steps.len().saturating_sub(take_n);
            return Ok(steps.into_iter().skip(start_idx).collect());
        }

        if let Some(target_seq) = req.around_step {
            let combined = match self
                .ctx
                .store
                .get_session_steps_before(session_id, target_seq, limit)
            {
                Ok(mut before) => {
                    let after = self.ctx.store.get_session_steps(
                        session_id,
                        target_seq.saturating_add(1),
                        limit,
                    )?;
                    before.extend(after);
                    before
                }
                Err(_) => self.collect_steps_bounded(session_id, min_seq, MAX_FALLBACK_SCAN)?,
            };
            if combined.is_empty() {
                return Ok(Vec::new());
            }
            let center_idx = combined
                .iter()
                .enumerate()
                .min_by_key(|(_, st)| st.seq.abs_diff(target_seq))
                .map(|(i, _)| i)
                .unwrap_or(0);
            let half = limit / 2;
            let start_idx = center_idx.saturating_sub(half);
            let end_idx = (start_idx + limit).min(combined.len());
            let adjusted_start = end_idx.saturating_sub(limit);
            return Ok(combined[adjusted_start..end_idx].to_vec());
        }

        let start = req.start_seq.unwrap_or(min_seq);
        self.ctx.store.get_session_steps(session_id, start, limit)
    }

    pub fn card_sessions(&self, req: &CardSessionsRequest) -> ToolResponse {
        const TOOL: &str = "card_sessions";
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(TOOL, "anonymous", req.root_id.clone(), e, &req.budget);
            }
        };
        if let Some(e) = Self::card_args_error(req.board.as_deref(), &req.card) {
            return self.finish_err(TOOL, &caller.subject, req.root_id.clone(), e, &req.budget);
        }
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(TOOL, &caller.subject, req.root_id.clone(), e, &req.budget);
            }
        };
        let limit = req.limit.unwrap_or(20).clamp(1, 100);
        let visible =
            match self.visible_card_sessions(&roots, req.board.as_deref(), &req.card, limit) {
                Ok(v) => v,
                Err(e) => {
                    return self.finish_err(
                        TOOL,
                        &caller.subject,
                        req.root_id.clone(),
                        e,
                        &req.budget,
                    );
                }
            };
        let mut redaction_hits = 0usize;
        let mut out = Vec::new();
        for (link, sess, root_id) in visible {
            let title = sess
                .title
                .as_deref()
                .map(|t| self.redact_str(t, &mut redaction_hits));
            out.push(json!({
                "session_id": link.session_id,
                "root_id": root_id,
                "agent": link.agent,
                "title": title,
                "board": link.board,
                "card": link.card,
                "methods": link.methods,
                "mentions": link.mentions,
                "first_seen": link.first_seen,
                "last_seen": link.last_seen,
            }));
        }
        let data = json!({
            "card": req.card,
            "board": req.board,
            "sessions": out,
        });
        self.finish_ok(
            TOOL,
            &caller,
            req.root_id.clone(),
            redaction_hits,
            data,
            &req.budget,
        )
    }

    /// The repository files the sessions linked to a card touched, as keys
    /// that are the same in a worktree and in its main checkout. Only
    /// observed touches with a repo key count. The sessions are the ones
    /// `card_sessions` would list for the caller.
    pub fn card_touches(&self, req: &CardTouchesRequest) -> ToolResponse {
        const TOOL: &str = "card_touches";
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(TOOL, "anonymous", req.root_id.clone(), e, &req.budget);
            }
        };
        if let Some(e) = Self::card_args_error(req.board.as_deref(), &req.card) {
            return self.finish_err(TOOL, &caller.subject, req.root_id.clone(), e, &req.budget);
        }
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(TOOL, &caller.subject, req.root_id.clone(), e, &req.budget);
            }
        };
        let limit = req.limit.unwrap_or(100).clamp(1, 100);
        // One more than the limit, to tell a cut list from a full one: files
        // only older sessions touched would otherwise go missing unflagged.
        let mut visible =
            match self.visible_card_sessions(&roots, req.board.as_deref(), &req.card, limit + 1) {
                Ok(v) => v,
                Err(e) => {
                    return self.finish_err(
                        TOOL,
                        &caller.subject,
                        req.root_id.clone(),
                        e,
                        &req.budget,
                    );
                }
            };
        // A cut list is flagged in meta.truncated, as the token budget flags
        // its own cuts, so a caller checking overlap knows it saw only part.
        let mut extra = BTreeSet::new();
        if visible.len() > limit {
            visible.truncate(limit);
            extra.insert("sessions".to_string());
        }
        let mut sessions = Vec::new();
        let mut files: BTreeMap<String, crate::host::RepoTouchRecord> = BTreeMap::new();
        // Whether each repository is inside the caller's roots. A worktree
        // folds to its main checkout, which may sit outside them; its key
        // would name that checkout, so it is left out like any other path
        // outside the roots.
        let mut in_roots: BTreeMap<String, bool> = BTreeMap::new();
        for (link, sess, _) in visible {
            let touches = match self.ctx.store.session_repo_touches(&sess.session_id) {
                Ok(t) => t,
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        TOOL,
                        &caller.subject,
                        req.root_id.clone(),
                        se,
                        &req.budget,
                    );
                }
            };
            for t in touches {
                let Some(repo_root) = t.repo_root.as_deref() else {
                    continue;
                };
                let inside = *in_roots
                    .entry(repo_root.to_string())
                    .or_insert_with(|| Self::path_matching_root_canon(&roots, repo_root).is_some());
                if !inside {
                    continue;
                }
                match files.get(&t.repo_key) {
                    Some(seen) if seen.last_touched >= t.last_touched => {}
                    _ => {
                        files.insert(t.repo_key.clone(), t);
                    }
                }
            }
            sessions.push(json!({
                "session_id": sess.session_id,
                "agent": link.agent,
                "steps": sess.n_steps,
                "last_seen": link.last_seen,
            }));
        }
        let mut files: Vec<_> = files.into_values().collect();
        files.sort_by(|a, b| {
            b.last_touched
                .cmp(&a.last_touched)
                .then_with(|| a.repo_key.cmp(&b.repo_key))
        });
        if files.len() > MAX_CARD_TOUCH_FILES {
            files.truncate(MAX_CARD_TOUCH_FILES);
            extra.insert("files".to_string());
        }
        // Paths are redacted as file_history redacts them. The key is
        // lower-cased, which hides secrets from patterns that need their
        // case, so it is rebuilt from the redacted root and path when either
        // held one. A key that held a secret no longer matches its file;
        // meta.redacted says so.
        let mut redaction_hits = 0usize;
        let files: Vec<Value> = files
            .into_iter()
            .map(|t| {
                let before = redaction_hits;
                let root = t
                    .repo_root
                    .as_deref()
                    .map(|r| self.redact_str(r, &mut redaction_hits));
                let path = t
                    .repo_path
                    .as_deref()
                    .map(|p| self.redact_str(p, &mut redaction_hits));
                let key = match (&root, &path) {
                    (Some(r), Some(p)) if redaction_hits > before => path_key(&format!("{r}::{p}")),
                    _ => self.redact_str(&t.repo_key, &mut redaction_hits),
                };
                json!({
                    "repo_key": key,
                    "repo_path": path,
                    "touch_scope": t.touch_scope,
                    "last_touched": t.last_touched,
                })
            })
            .collect();
        let data = json!({
            "card": req.card,
            "board": req.board,
            "sessions": sessions,
            "files": files,
        });
        let resp = self.finish_ok(
            TOOL,
            &caller,
            req.root_id.clone(),
            redaction_hits,
            data,
            &req.budget,
        );
        Self::merge_extra_truncation(resp, extra)
    }

    /// Refuses a card or board ID outside the board's ID grammar.
    fn card_args_error(board: Option<&str>, card: &str) -> Option<StructuredError> {
        let bad_board = board.is_some_and(|b| !crate::cards::valid_id(b));
        if crate::cards::valid_id(card) && !bad_board {
            return None;
        }
        Some(StructuredError::new(
            "invalid_argument",
            "card and board must be 1 to 128 characters from [A-Za-z0-9._:-]",
            Some("Pass the card ID as the board shows it."),
            false,
        ))
    }

    /// Up to `limit` sessions that worked on a card and that the caller may
    /// see, most recently seen first, each with its link and the root it
    /// matched.
    fn visible_card_sessions(
        &self,
        roots: &[RegisteredRoot],
        board: Option<&str>,
        card: &str,
        limit: usize,
    ) -> Result<Vec<VisibleCardSession>, StructuredError> {
        // Read every link, then keep the ones in the caller's roots, so a
        // limit counts only sessions the caller may see. Links whose
        // project is outside every root go before any per-session read.
        let links = self
            .ctx
            .store
            .card_sessions(board, card)
            .map_err(|e| self.map_store_error(e))?;
        let mut out = Vec::new();
        let candidates = links.into_iter().filter(|l| {
            l.project
                .as_deref()
                .is_some_and(|p| Self::path_matching_root_canon(roots, p).is_some())
        });
        for link in candidates {
            if out.len() >= limit {
                break;
            }
            let sess = self
                .ctx
                .store
                .get_session(&link.session_id)
                .map_err(|e| self.map_store_error(e))?;
            let Some(sess) = sess else {
                continue;
            };
            let allowed = self
                .session_allowed(roots, &sess)
                .map_err(|e| self.map_store_error(e))?;
            if !allowed {
                continue;
            }
            // The same match the access check made, so an included session
            // always names its root.
            let root_id = sess
                .project
                .as_deref()
                .and_then(|p| Self::path_matching_root_canon(roots, p))
                .map(|r| r.id.clone());
            out.push((link, sess, root_id));
        }
        Ok(out)
    }

    pub fn get_session(&self, req: &GetSessionRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "get_session",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        if req.session_id.trim().is_empty() {
            return self.finish_err(
                "get_session",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    "session_id must not be empty",
                    Some("Pass a valid session_id from list_sessions."),
                    false,
                ),
                &req.budget,
            );
        }

        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "get_session",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let sess = match self.ctx.store.get_session(&req.session_id) {
            Ok(Some(s)) => s,
            Ok(None) => {
                return self.finish_err(
                    "get_session",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        "not_found",
                        format!("session '{}' not found", req.session_id),
                        Some("Use list_sessions to discover available sessions in this root."),
                        false,
                    ),
                    &req.budget,
                );
            }
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "get_session",
                    &caller.subject,
                    req.root_id.clone(),
                    se,
                    &req.budget,
                );
            }
        };

        let allowed = match self.session_allowed(&roots, &sess) {
            Ok(v) => v,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "get_session",
                    &caller.subject,
                    req.root_id.clone(),
                    se,
                    &req.budget,
                );
            }
        };
        if !allowed {
            return self.finish_err(
                "get_session",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "forbidden",
                    format!(
                        "session '{}' is outside caller '{}' authorized root(s)",
                        req.session_id, caller.subject
                    ),
                    Some("Request the owning root_id if authorized."),
                    false,
                ),
                &req.budget,
            );
        }

        let matched_root_id = sess
            .project
            .as_deref()
            .and_then(|p| Self::path_matching_root(&roots, p))
            .map(|r| r.id.clone());

        let bounds = match self.ctx.store.session_seq_bounds(&req.session_id) {
            Ok(b) => b,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "get_session",
                    &caller.subject,
                    matched_root_id,
                    se,
                    &req.budget,
                );
            }
        };

        let limit = req.limit.unwrap_or(20).clamp(1, 100);
        let raw_steps = match self.load_windowed_steps(&req.session_id, bounds, req, limit) {
            Ok(s) => s,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "get_session",
                    &caller.subject,
                    matched_root_id,
                    se,
                    &req.budget,
                );
            }
        };

        let max_tool_chars = req.max_tool_chars.unwrap_or(DEFAULT_TOOL_PAYLOAD_CHARS);
        let include_markdown = req.include_markdown.unwrap_or(true);
        let mut redaction_hits = 0usize;
        let mut pre_truncated = BTreeSet::new();

        let red_title = sess
            .title
            .as_deref()
            .map(|t| self.redact_str(t, &mut redaction_hits));
        let red_project = sess
            .project
            .as_deref()
            .map(|p| self.redact_str(p, &mut redaction_hits));

        let now = Utc::now();
        let sess_commit_badge = self
            .out_dir
            .as_deref()
            .map(|d| d.join("agentgraph.duckdb"))
            .map(|db| {
                crate::git_anchor::query_session_commit_badges(
                    &db,
                    Some(std::slice::from_ref(&req.session_id)),
                )
            })
            .and_then(|mut m| m.remove(&req.session_id));
        let sess_tier = compute_trust_tier_with_commit(
            sess.ended_at.as_deref().or(sess.started_at.as_deref()),
            true,
            None,
            sess.source_pruned,
            sess_commit_badge.as_ref().map(|b| b.status.as_str()),
            now,
        );

        let mut steps_json = Vec::with_capacity(raw_steps.len());
        let mut md_lines = Vec::new();
        if include_markdown {
            md_lines.push(format!("# Session {} ({})", sess.session_id, sess.agent));
            if let Some(ref title) = red_title {
                md_lines.push(format!("Title: {title}"));
            }
            if let Some(ref proj) = red_project {
                md_lines.push(format!("Project: {proj}"));
            }
            md_lines.push(String::new());
        }

        for st in &raw_steps {
            let is_tool = st.role.eq_ignore_ascii_case("tool")
                || st.kind.to_ascii_lowercase().starts_with("tool");
            let mut tool_truncated = false;
            let processed_text = st.text.as_deref().map(|raw| {
                // Always redact before truncating so a secret token cannot split across the boundary.
                let redacted = self.redact_str(raw, &mut redaction_hits);
                if is_tool {
                    let (t, changed) = truncate_chars(&redacted, max_tool_chars);
                    if changed {
                        tool_truncated = true;
                        pre_truncated.insert("steps[].text".to_string());
                    }
                    t
                } else {
                    redacted
                }
            });

            if include_markdown {
                let ts_suffix = st
                    .ts
                    .as_deref()
                    .map(|ts| format!(" @ {ts}"))
                    .unwrap_or_default();
                md_lines.push(format!(
                    "## [seq {}] {} ({}){ts_suffix}",
                    st.seq, st.role, st.kind
                ));
                if let Some(ref txt) = processed_text {
                    md_lines.push(txt.clone());
                }
                md_lines.push(String::new());
            }

            let step_tier =
                compute_trust_tier(st.ts.as_deref(), true, None, sess.source_pruned, now);
            steps_json.push(json!({
                "step_id": st.step_id,
                "seq": st.seq,
                "prev_step_id": st.prev_step_id,
                "replay": st.replay,
                "role": st.role,
                "kind": st.kind,
                "ts": st.ts,
                "text_len": st.text_len,
                "text": processed_text,
                "tool_payload_truncated": tool_truncated,
                "trust_tier": step_tier,
            }));
        }

        let (total_min_seq, total_max_seq) = bounds
            .map(|(a, b)| (Some(a), Some(b)))
            .unwrap_or((None, None));
        let window_min_seq = raw_steps.first().map(|s| s.seq);
        let window_max_seq = raw_steps.last().map(|s| s.seq);
        let has_more_before = match (window_min_seq, total_min_seq) {
            (Some(w), Some(t)) => w > t,
            _ => false,
        };
        let has_more_after = match (window_max_seq, total_max_seq) {
            (Some(w), Some(t)) => w < t,
            _ => false,
        };
        let next_start_seq = if has_more_after {
            window_max_seq.map(|w| w + 1)
        } else {
            None
        };

        let mut payload = Map::new();
        payload.insert(
            "session".to_string(),
            json!({
                "session_id": sess.session_id,
                "root_id": matched_root_id,
                "agent": sess.agent,
                "source_id": sess.source_id,
                "source_kind": sess.source_kind,
                "workspace_original": sess
                    .workspace_original
                    .as_deref()
                    .map(|w| self.redact_str(w, &mut redaction_hits)),
                "title": red_title,
                "started_at": sess.started_at,
                "ended_at": sess.ended_at,
                "project": red_project,
                "git_branch": sess.git_branch,
                "model": sess.model,
                "n_steps": sess.n_steps,
                "n_tool_calls": sess.n_tool_calls,
                "source_pruned": sess.source_pruned,
                "trust_tier": sess_tier,
                "commit": sess_commit_badge,
            }),
        );
        payload.insert(
            "window".to_string(),
            json!({
                "start_seq": window_min_seq,
                "end_seq": window_max_seq,
                "total_min_seq": total_min_seq,
                "total_max_seq": total_max_seq,
                "shown": steps_json.len(),
                "has_more_before": has_more_before,
                "has_more_after": has_more_after,
                "next_start_seq": next_start_seq,
            }),
        );
        payload.insert("steps".to_string(), Value::Array(steps_json));
        // Card links are best effort: a store that cannot read them leaves
        // the field null rather than failing the whole session read.
        let cards = self
            .ctx
            .store
            .session_cards(&req.session_id)
            .ok()
            .and_then(|links| serde_json::to_value(links).ok())
            .unwrap_or(Value::Null);
        payload.insert("cards".to_string(), cards);
        if include_markdown {
            payload.insert("markdown".to_string(), Value::String(md_lines.join("\n")));
        }

        let mut resp = self.finish_ok(
            "get_session",
            &caller,
            matched_root_id,
            redaction_hits,
            Value::Object(payload),
            &req.budget,
        );
        resp = Self::merge_extra_truncation(resp, pre_truncated);

        // Recompute window cursor/counts whenever budget trimming dropped trailing steps.
        if resp.meta.truncated_fields.iter().any(|f| f == "steps")
            && let Some(Value::Object(ref mut data_map)) = resp.data
        {
            let retained_len = data_map
                .get("steps")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let r_min = data_map
                .get("steps")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|v| v.get("seq"))
                .and_then(Value::as_i64);
            let r_max = data_map
                .get("steps")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(|v| v.get("seq"))
                .and_then(Value::as_i64);
            let dropped_tail = retained_len < raw_steps.len();
            let trimmed_before = r_min.zip(total_min_seq).is_some_and(|(w, t)| w > t);
            let trimmed_after = if dropped_tail {
                true
            } else {
                r_max.zip(total_max_seq).is_some_and(|(w, t)| w < t)
            };
            let trimmed_next = if dropped_tail {
                raw_steps.get(retained_len).map(|s| s.seq)
            } else if trimmed_after {
                r_max.map(|w| w + 1)
            } else {
                None
            };
            if let Some(Value::Object(win_map)) = data_map.get_mut("window") {
                win_map.insert("start_seq".to_string(), json!(r_min));
                win_map.insert("end_seq".to_string(), json!(r_max));
                win_map.insert("shown".to_string(), json!(retained_len));
                win_map.insert("has_more_before".to_string(), json!(trimmed_before));
                win_map.insert("has_more_after".to_string(), json!(trimmed_after));
                win_map.insert("next_start_seq".to_string(), json!(trimmed_next));
            }
            let s = serde_json::to_string(data_map).unwrap_or_default();
            resp.meta.estimated_tokens = estimate_tokens(&s);
        }

        resp
    }

    // -----------------------------------------------------------------------
    // 6. file_history
    // -----------------------------------------------------------------------

    pub fn file_history(&self, req: &FileHistoryRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "file_history",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let resolved = match self
            .ctx
            .roots
            .resolve_path(&caller, &req.path, req.root_id.as_deref())
        {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                let kind = if msg.contains("unknown registered root") {
                    "root_not_found"
                } else if msg.contains("empty") {
                    "invalid_argument"
                } else {
                    "forbidden"
                };
                return self.finish_err(
                    "file_history",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        kind,
                        msg,
                        Some("Supply a path inside an authorized registered root."),
                        false,
                    ),
                    &req.budget,
                );
            }
        };

        let roots = self.ctx.roots.list_roots(&caller).unwrap_or_default();
        let matched_root = roots.iter().find(|r| r.id == resolved.root_id);
        if req.include_inferred
            && let Some(root) = matched_root
            && !root.allow_inferred
        {
            return self.finish_err(
                "file_history",
                &caller.subject,
                Some(resolved.root_id),
                StructuredError::new(
                    "forbidden",
                    format!("inferred touches are disabled for root '{}'", root.id),
                    Some("Omit include_inferred or request observed touches only."),
                    false,
                ),
                &req.budget,
            );
        }

        let observed_only = !req.include_inferred;
        let limit = req.limit.unwrap_or(50).clamp(1, 200);
        let query_limit = (limit * 4).clamp(50, 1000);
        let mut touches = match self.ctx.store.file_history(&FileHistoryQuery {
            path_key: path_key(&resolved.canonical_path),
            observed_only,
            agent: req.agent.clone(),
            source_id: req.source_id.clone(),
            limit: query_limit,
        }) {
            Ok(t) => t,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "file_history",
                    &caller.subject,
                    Some(resolved.root_id),
                    se,
                    &req.budget,
                );
            }
        };
        if let Some(alias_path) =
            matched_root.and_then(|r| crate::host::alias_path_for_resolved(&r.path, &resolved))
        {
            let alias_touches = match self.ctx.store.file_history(&FileHistoryQuery {
                path_key: path_key(&alias_path),
                observed_only,
                agent: req.agent.clone(),
                source_id: req.source_id.clone(),
                limit: query_limit,
            }) {
                Ok(t) => t,
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        "file_history",
                        &caller.subject,
                        Some(resolved.root_id),
                        se,
                        &req.budget,
                    );
                }
            };
            touches = crate::host::merge_file_history_touches(touches, alias_touches, query_limit);
        }

        let now = Utc::now();
        let mut hits = 0usize;
        let red_subject = self.redact_str(&resolved.relative_path, &mut hits);
        let mut session_cache = std::collections::HashMap::<String, bool>::new();
        let mut touches_out = Vec::new();
        let touch_commit_badges = self
            .out_dir
            .as_deref()
            .map(|d| d.join("agentgraph.duckdb"))
            .map(|db| crate::git_anchor::query_file_touch_commit_badges(&db))
            .unwrap_or_default();
        for t in touches {
            if matched_root.is_some_and(|r| {
                path_within_root(Path::new(&r.path), Path::new(&t.path)).is_none()
                    && path_within_root(Path::new(&resolved.root_path), Path::new(&t.path))
                        .is_none()
            }) {
                continue;
            }
            let sess_ok = if let Some(&cached) = session_cache.get(&t.session_id) {
                cached
            } else {
                let ok = match self.ctx.store.get_session(&t.session_id) {
                    Ok(Some(sess)) => match self.session_allowed(&roots, &sess) {
                        Ok(v) => v,
                        Err(e) => {
                            let se = self.map_store_error(e);
                            return self.finish_err(
                                "file_history",
                                &caller.subject,
                                Some(resolved.root_id),
                                se,
                                &req.budget,
                            );
                        }
                    },
                    Ok(None) => false,
                    Err(e) => {
                        let se = self.map_store_error(e);
                        return self.finish_err(
                            "file_history",
                            &caller.subject,
                            Some(resolved.root_id),
                            se,
                            &req.budget,
                        );
                    }
                };
                session_cache.insert(t.session_id.clone(), ok);
                ok
            };
            if !sess_ok {
                continue;
            }
            let is_observed = t.fidelity == "observed";
            let touch_pk_low = t.path_key.to_ascii_lowercase();
            let suffix_t = format!("/{touch_pk_low}");
            let badge = touch_commit_badges
                .get(&(t.session_id.clone(), touch_pk_low.clone()))
                .or_else(|| {
                    touch_commit_badges
                        .iter()
                        .find(|((sid, pk), _)| {
                            *sid == t.session_id
                                && (pk.ends_with(&suffix_t)
                                    || touch_pk_low.ends_with(&format!("/{pk}")))
                        })
                        .map(|(_, b)| b)
                });
            let tier = compute_trust_tier_with_commit(
                t.ts.as_deref(),
                is_observed,
                t.ok,
                false,
                badge.map(|b| b.status.as_str()),
                now,
            );
            let red_path = self.redact_str(&t.path, &mut hits);
            let red_raw_tool = t
                .raw_tool
                .as_deref()
                .map(|rt| self.redact_str(rt, &mut hits));
            let mut touch_json = json!({
                "call_id": t.call_id,
                "step_id": t.step_id,
                "session_id": t.session_id,
                "agent": t.agent,
                "source_id": t.source_id,
                "path": red_path,
                "op": t.op,
                "collection_method": t.collection_method,
                "fidelity": t.fidelity,
                "ts": t.ts,
                "raw_tool": red_raw_tool,
                "tool_class": t.tool_class,
                "ok": t.ok,
                "trust_tier": tier,
            });
            if let Some(b) = badge
                && let Some(m) = touch_json.as_object_mut()
            {
                m.insert("commit_sha".to_string(), json!(b.commit_sha));
                m.insert("commit_status".to_string(), json!(b.status));
                m.insert("commit_subject".to_string(), json!(b.subject));
                m.insert("agent_lines".to_string(), json!(b.agent_lines));
                m.insert("human_lines".to_string(), json!(b.human_lines));
                if let Some(ar) = b.attribution_ratio {
                    m.insert("attribution_ratio".to_string(), json!(ar));
                }
            }
            touches_out.push(touch_json);
            if touches_out.len() >= limit {
                break;
            }
        }

        let data = json!({
            "root_id": resolved.root_id,
            "path": red_subject,
            "observed_only": observed_only,
            "count": touches_out.len(),
            "touches": touches_out,
        });
        self.finish_ok(
            "file_history",
            &caller,
            Some(resolved.root_id),
            hits,
            data,
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 7. pack
    // -----------------------------------------------------------------------

    pub fn pack(&self, req: &McpPackRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err("pack", "anonymous", req.root_id.clone(), e, &req.budget);
            }
        };
        if req.include_inferred
            && let Ok(resolved) =
                self.ctx
                    .roots
                    .resolve_path(&caller, &req.path, req.root_id.as_deref())
            && let Ok(roots) = self.ctx.roots.list_roots(&caller)
            && let Some(root) = roots.iter().find(|r| r.id == resolved.root_id)
            && !root.allow_inferred
        {
            return self.finish_err(
                "pack",
                &caller.subject,
                Some(resolved.root_id),
                StructuredError::new(
                    "forbidden",
                    format!("inferred touches are disabled for root '{}'", root.id),
                    Some("Omit include_inferred or request observed touches only."),
                    false,
                ),
                &req.budget,
            );
        }
        let pack = match crate::host::build_signed_pack_for_source(
            &self.ctx,
            &PackRequest {
                credential: req.credential.as_deref(),
                root_id: req.root_id.as_deref(),
                path: &req.path,
                observed_only: !req.include_inferred,
                max_touches: req.max_touches.unwrap_or(50).clamp(1, 200),
                max_steps_per_session: req.max_steps_per_session.unwrap_or(20).clamp(1, 100),
            },
            req.source_id.as_deref(),
        ) {
            Ok(p) => p,
            Err(e) => {
                let msg = e.to_string();
                let kind = if msg.contains("unknown registered root") {
                    "root_not_found"
                } else if msg.contains("database not found") {
                    "store_unavailable"
                } else if msg.contains("empty") {
                    "invalid_argument"
                } else {
                    "forbidden"
                };
                return self.finish_err(
                    "pack",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        kind,
                        msg,
                        Some("Ensure path resolves inside an authorized registered root."),
                        kind == "store_unavailable",
                    ),
                    &req.budget,
                );
            }
        };

        let now = Utc::now();
        let pack_badges = self
            .out_dir
            .as_deref()
            .map(|d| d.join("agentgraph.duckdb"))
            .map(|db| crate::git_anchor::query_session_commit_badges(&db, None))
            .unwrap_or_default();
        let touch_trust_tiers: Vec<Value> = pack
            .touches
            .iter()
            .map(|t| {
                let badge = pack_badges.get(&t.session_id);
                let mut entry = json!({
                    "session_id": t.session_id,
                    "call_id": t.call_id,
                    "fidelity": t.fidelity,
                    "trust_tier": compute_trust_tier_with_commit(
                        t.ts.as_deref(),
                        t.fidelity == "observed",
                        t.ok,
                        false,
                        badge.map(|b| b.status.as_str()),
                        now,
                    ),
                });
                if let Some(b) = badge
                    && let Some(m) = entry.as_object_mut()
                {
                    m.insert("commit_sha".to_string(), json!(b.commit_sha));
                    m.insert("commit_status".to_string(), json!(b.status));
                }
                entry
            })
            .collect();

        let root_id = pack.root_id.clone();
        let redaction_hits = pack.redaction_hits;
        let has_signature = pack.signature.is_some();
        let (freshness, _) = self.manifest_meta();

        let data = json!({
            "pack": pack,
            "touch_trust_tiers": touch_trust_tiers,
            "freshness": freshness,
            "signed": has_signature,
            "signature_intact": true,
        });

        let mut resp = self.finish_ok(
            "pack",
            &caller,
            Some(root_id),
            redaction_hits,
            data,
            &req.budget,
        );
        if resp.meta.truncated
            && let Some(Value::Object(ref mut map)) = resp.data
        {
            map.insert("signature_intact".to_string(), Value::Bool(false));
        }
        resp
    }

    // -----------------------------------------------------------------------
    // 8. search
    // -----------------------------------------------------------------------

    pub fn search(&self, req: &SearchRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err("search", "anonymous", req.root_id.clone(), e, &req.budget);
            }
        };
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "search",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let limit = req.limit.unwrap_or(20).clamp(1, 100);
        let offset = req.offset.unwrap_or(0);
        let now = Utc::now();
        let mut redaction_hits = 0usize;

        if let Some(ref anchor_sid) = req.related_to_session {
            let anchor_trimmed = anchor_sid.trim();
            if anchor_trimmed.is_empty() {
                return self.finish_err(
                    "search",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        "invalid_argument",
                        "related_to_session must not be empty",
                        Some("Supply a valid session_id."),
                        false,
                    ),
                    &req.budget,
                );
            }
            match self.ctx.store.get_session(anchor_trimmed) {
                Ok(Some(sess)) => match self.session_allowed(&roots, &sess) {
                    Ok(true) => {}
                    Ok(false) => {
                        return self.finish_err(
                            "search",
                            &caller.subject,
                            req.root_id.clone(),
                            StructuredError::new(
                                "forbidden",
                                format!("session '{anchor_trimmed}' lies outside authorized roots"),
                                Some("Select an anchor session within an authorized root."),
                                false,
                            ),
                            &req.budget,
                        );
                    }
                    Err(e) => {
                        let se = self.map_store_error(e);
                        return self.finish_err(
                            "search",
                            &caller.subject,
                            req.root_id.clone(),
                            se,
                            &req.budget,
                        );
                    }
                },
                Ok(None) => {
                    return self.finish_err(
                        "search",
                        &caller.subject,
                        req.root_id.clone(),
                        StructuredError::new(
                            "not_found",
                            format!("session '{anchor_trimmed}' not found"),
                            None,
                            false,
                        ),
                        &req.budget,
                    );
                }
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        "search",
                        &caller.subject,
                        req.root_id.clone(),
                        se,
                        &req.budget,
                    );
                }
            }

            let raw_related = match self.ctx.store.related_sessions(&RelatedSessionsQuery {
                session_id: anchor_trimmed.to_string(),
                include_pruned: req.include_pruned,
                limit: 100,
            }) {
                Ok(r) => r,
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        "search",
                        &caller.subject,
                        req.root_id.clone(),
                        se,
                        &req.budget,
                    );
                }
            };

            let mut acl_related = Vec::new();
            for item in raw_related {
                let allowed = match self.ctx.store.get_session(&item.session_id) {
                    Ok(Some(sess)) => self.session_allowed(&roots, &sess).unwrap_or(false),
                    _ => false,
                };
                if allowed {
                    acl_related.push(item);
                }
            }
            let total_matches = acl_related.len();
            let has_more = offset.saturating_add(limit) < total_matches;
            let rel_out: Vec<Value> = acl_related
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|r| {
                    let matched_root = r
                        .project
                        .as_deref()
                        .and_then(|p| Self::path_matching_root(&roots, p))
                        .map(|root| root.id.clone());
                    let tier = compute_trust_tier(
                        r.started_at.as_deref().or(r.ended_at.as_deref()),
                        true,
                        None,
                        r.source_pruned,
                        now,
                    );
                    let red_title = r
                        .title
                        .as_deref()
                        .map(|t| self.redact_str(t, &mut redaction_hits));
                    let red_project = r
                        .project
                        .as_deref()
                        .map(|p| self.redact_str(p, &mut redaction_hits));
                    let red_files: Vec<String> = r
                        .shared_files
                        .iter()
                        .map(|f| self.redact_str(f, &mut redaction_hits))
                        .collect();
                    json!({
                        "session_id": r.session_id,
                        "root_id": matched_root,
                        "agent": r.agent,
                        "source_id": r.source_id,
                        "title": red_title,
                        "project": red_project,
                        "started_at": r.started_at,
                        "ended_at": r.ended_at,
                        "source_pruned": r.source_pruned,
                        "score": r.score,
                        "reasons": r.reasons,
                        "shared_files": red_files,
                        "trust_tier": tier,
                    })
                })
                .collect();

            let data = json!({
                "related_to_session": anchor_trimmed,
                "total_matches": total_matches,
                "count": rel_out.len(),
                "offset": offset,
                "has_more": has_more,
                "related_sessions": rel_out,
            });
            return self.finish_ok(
                "search",
                &caller,
                req.root_id.clone(),
                redaction_hits,
                data,
                &req.budget,
            );
        }

        if req.query.trim().is_empty() {
            return self.finish_err(
                "search",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    "query must not be empty",
                    Some("Supply a non-empty query string or related_to_session."),
                    false,
                ),
                &req.budget,
            );
        }

        let resolved_file_paths = if let Some(ref raw_path) = req.file_path {
            let resolved =
                match self
                    .ctx
                    .roots
                    .resolve_path(&caller, raw_path, req.root_id.as_deref())
                {
                    Ok(r) => r,
                    Err(e) => {
                        let msg = e.to_string();
                        let kind = if msg.contains("unknown registered root") {
                            "root_not_found"
                        } else if msg.contains("empty") {
                            "invalid_argument"
                        } else {
                            "forbidden"
                        };
                        return self.finish_err(
                            "search",
                            &caller.subject,
                            req.root_id.clone(),
                            StructuredError::new(
                                kind,
                                msg,
                                Some("Supply a file_path inside an authorized registered root."),
                                false,
                            ),
                            &req.budget,
                        );
                    }
                };
            let matched_root = roots.iter().find(|r| r.id == resolved.root_id);
            if req.include_inferred
                && let Some(root) = matched_root
                && !root.allow_inferred
            {
                return self.finish_err(
                    "search",
                    &caller.subject,
                    Some(resolved.root_id),
                    StructuredError::new(
                        "forbidden",
                        format!("inferred touches are disabled for root '{}'", root.id),
                        Some("Omit include_inferred or use observed file scoping only."),
                        false,
                    ),
                    &req.budget,
                );
            }
            let mut paths = vec![resolved.canonical_path.clone()];
            if let Some(alias_path) =
                matched_root.and_then(|r| crate::host::alias_path_for_resolved(&r.path, &resolved))
            {
                paths.push(alias_path);
            }
            Some(paths)
        } else {
            None
        };

        let mode_requested = req.mode.as_deref().unwrap_or("hybrid").to_ascii_lowercase();
        if !matches!(
            mode_requested.as_str(),
            "exact" | "lexical" | "bm25" | "semantic" | "hybrid"
        ) {
            return self.finish_err(
                "search",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    format!("unsupported search mode '{mode_requested}'"),
                    Some("Supported modes: 'hybrid', 'bm25', 'lexical', 'semantic', 'exact'."),
                    false,
                ),
                &req.budget,
            );
        }
        if let Some(ref rb) = req.rank_by
            && !matches!(
                rb.trim().to_ascii_lowercase().as_str(),
                "relevance" | "recency" | "balanced"
            )
        {
            return self.finish_err(
                "search",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    format!("unsupported rank_by '{rb}'"),
                    Some("Supported rank_by values: 'relevance', 'recency', 'balanced'."),
                    false,
                ),
                &req.budget,
            );
        }

        let include_aggs = req.include_aggregations.unwrap_or(true);
        let mut root_prefixes: Vec<String> = Vec::with_capacity(roots.len() * 2);
        for r in &roots {
            root_prefixes.push(r.path.clone());
            if let Ok(canon) = std::fs::canonicalize(&r.path) {
                let s = canon.to_string_lossy();
                let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
                root_prefixes.push(stripped);
            }
        }

        let mut session_cache = std::collections::HashMap::<String, bool>::new();
        let mut acl_hits: Vec<SearchHit> = Vec::new();
        let mut scan_offset = 0usize;
        let batch_size = 500usize;
        let max_scan_hits = 25_000usize;
        let mut raw_has_more = false;
        let mut first_meta: Option<crate::search::SearchResponse> = None;

        'scan: loop {
            let batch_resp = match self.ctx.store.search_advanced(
                &SearchQuery {
                    query: req.query.clone(),
                    mode: mode_requested.clone(),
                    content: req.content.clone(),
                    rank_by: req.rank_by.clone(),
                    project_prefix: None,
                    project_prefixes: Some(root_prefixes.clone()),
                    agent: req.agent.clone(),
                    source_id: req.source_id.clone(),
                    role: req.role.clone(),
                    session_id: req.session_id.clone(),
                    session_ids: req.session_ids.clone(),
                    file_path: None,
                    file_paths: resolved_file_paths.clone(),
                    include_inferred: req.include_inferred,
                    failed_tools_only: req.failed_tools_only,
                    case_sensitive: req.case_sensitive,
                    include_pruned: req.include_pruned,
                    include_aggregations: false,
                    limit: batch_size,
                    offset: scan_offset,
                },
                &*self.ctx.embedder,
            ) {
                Ok(r) => r,
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        "search",
                        &caller.subject,
                        req.root_id.clone(),
                        se,
                        &req.budget,
                    );
                }
            };
            let batch_len = batch_resp.hits.len();
            let batch_more = batch_resp.has_more;
            let hits_batch = batch_resp.hits;
            if first_meta.is_none() {
                first_meta = Some(crate::search::SearchResponse {
                    hits: Vec::new(),
                    ..batch_resp
                });
            }
            if batch_len == 0 {
                break;
            }
            for hit in hits_batch {
                let sess_ok = if hit.content_kind == "memory" || hit.content_kind == "instruction" {
                    let path_candidate = hit.source_path.as_deref().or(hit.project.as_deref());
                    let root_ok = path_candidate
                        .and_then(|p| Self::path_matching_root(&roots, p))
                        .is_some();
                    if !root_ok {
                        false
                    } else if hit.session_id.starts_with("instruction:")
                        || hit.session_id.starts_with("memory:")
                    {
                        true
                    } else {
                        self.ctx
                            .store
                            .get_session(&hit.session_id)
                            .ok()
                            .flatten()
                            .is_none_or(|sess| self.session_allowed(&roots, &sess).unwrap_or(false))
                    }
                } else if let Some(&cached) = session_cache.get(&hit.session_id) {
                    cached
                } else {
                    let ok = match self.ctx.store.get_session(&hit.session_id) {
                        Ok(Some(sess)) => match self.session_allowed(&roots, &sess) {
                            Ok(v) => v,
                            Err(e) => {
                                let se = self.map_store_error(e);
                                return self.finish_err(
                                    "search",
                                    &caller.subject,
                                    req.root_id.clone(),
                                    se,
                                    &req.budget,
                                );
                            }
                        },
                        Ok(None) => false,
                        Err(e) => {
                            let se = self.map_store_error(e);
                            return self.finish_err(
                                "search",
                                &caller.subject,
                                req.root_id.clone(),
                                se,
                                &req.budget,
                            );
                        }
                    };
                    session_cache.insert(hit.session_id.clone(), ok);
                    ok
                };
                if !sess_ok {
                    continue;
                }
                acl_hits.push(hit);
                if !include_aggs && acl_hits.len() > offset + limit {
                    raw_has_more = true;
                    break 'scan;
                }
                if acl_hits.len() >= max_scan_hits {
                    raw_has_more = batch_more;
                    break 'scan;
                }
            }
            if !batch_more {
                break;
            }
            scan_offset += batch_len;
        }

        let adv_meta = first_meta.unwrap_or_else(|| crate::search::SearchResponse {
            query: req.query.clone(),
            mode_requested: mode_requested.clone(),
            mode_applied: mode_requested.clone(),
            rank_by: req
                .rank_by
                .clone()
                .unwrap_or_else(|| "relevance".to_string()),
            fuzzy_fallback: false,
            fuzzy_rewrites: Vec::new(),
            semantic_fallback: false,
            semantic_reason: None,
            total_matches: 0,
            has_more: false,
            hits: Vec::new(),
            highlight_terms: Vec::new(),
            aggregations: None,
        });

        let aggs_out = include_aggs.then(|| {
            let mut aggs = compute_aggregations(&acl_hits);
            for b in &mut aggs.by_project {
                b.key = self.redact_str(&b.key, &mut redaction_hits);
            }
            aggs
        });

        let total_matches = acl_hits.len();
        let has_more = raw_has_more || offset.saturating_add(limit) < total_matches;
        let highlight_terms = adv_meta.highlight_terms;
        let paged_hits: Vec<_> = acl_hits.into_iter().skip(offset).take(limit).collect();
        let hit_sids: Vec<String> = paged_hits.iter().map(|h| h.session_id.clone()).collect();
        let search_badges = self
            .out_dir
            .as_deref()
            .map(|d| d.join("agentgraph.duckdb"))
            .map(|db| crate::git_anchor::query_session_commit_badges(&db, Some(&hit_sids)))
            .unwrap_or_default();
        let hits_out: Vec<Value> = paged_hits
            .into_iter()
            .map(|h| {
                let matched_root = h
                    .project
                    .as_deref()
                    .and_then(|p| Self::path_matching_root(&roots, p))
                    .map(|r| r.id.clone());
                let badge = search_badges.get(&h.session_id);
                let tier = compute_trust_tier_with_commit(
                    h.ts.as_deref(),
                    true,
                    if h.has_failed_tool { Some(false) } else { None },
                    h.source_pruned,
                    badge.map(|b| b.status.as_str()),
                    now,
                );
                // Redact COMPLETE raw text BEFORE generating <mark> highlights and snippet windows.
                let red_snippet = h
                    .text
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|raw_full| {
                        let clean = self.redact_str(raw_full, &mut redaction_hits);
                        crate::search::highlight_snippet(&clean, &highlight_terms, 220)
                            .unwrap_or(clean)
                    })
                    .or_else(|| {
                        h.snippet
                            .as_deref()
                            .map(|txt| self.redact_str(txt, &mut redaction_hits))
                    });
                let red_project = h
                    .project
                    .as_deref()
                    .map(|p| self.redact_str(p, &mut redaction_hits));
                json!({
                    "step_id": h.step_id,
                    "session_id": h.session_id,
                    "root_id": matched_root,
                    "agent": h.agent,
                    "source_id": h.source_id,
                    "seq": h.seq,
                    "role": h.role,
                    "kind": h.kind,
                    "content_kind": h.content_kind,
                    "ts": h.ts,
                    "day": h.day,
                    "project": red_project,
                    "text_len": h.text_len,
                    "snippet": red_snippet,
                    "score": h.score,
                    "bm25_score": h.bm25_score,
                    "semantic_score": h.semantic_score,
                    "matched_in": h.matched_in,
                    "tool_names": h.tool_names,
                    "skill_names": h.skill_names,
                    "has_failed_tool": h.has_failed_tool,
                    "source_pruned": h.source_pruned,
                    "trust_tier": tier,
                })
            })
            .collect();

        let stale_refresh = self.out_dir.as_deref().and_then(|d| {
            let max_age = std::env::var("AGENT_GRAPH_STALE_REFRESH_SECS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&n| n > 0)?;
            Some(crate::ops::maybe_spawn_stale_refresh(d, max_age, None))
        });

        let data = json!({
            "query": req.query,
            "mode_requested": adv_meta.mode_requested,
            "mode_applied": adv_meta.mode_applied,
            "rank_by": adv_meta.rank_by,
            "fuzzy_fallback": adv_meta.fuzzy_fallback,
            "fuzzy_rewrites": adv_meta.fuzzy_rewrites,
            "semantic_fallback": adv_meta.semantic_fallback,
            "semantic_reason": adv_meta.semantic_reason,
            "total_matches": total_matches,
            "count": hits_out.len(),
            "offset": offset,
            "has_more": has_more,
            "hits": hits_out,
            "aggregations": aggs_out,
            "stale_refresh": stale_refresh,
        });
        self.finish_ok(
            "search",
            &caller,
            req.root_id.clone(),
            redaction_hits,
            data,
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 9. get_analytics
    // -----------------------------------------------------------------------

    pub fn get_analytics(&self, req: &AnalyticsRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "get_analytics",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "get_analytics",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        // Enumerate all authorized session IDs strictly so cross-root prefixes never leak.
        let mut allowed_ids = Vec::new();
        let mut scan_offset = 0usize;
        let batch_size = 500usize;
        loop {
            let batch = match self.ctx.store.list_sessions(&SessionFilter {
                project_prefix: None,
                agent: req.agent.clone(),
                source_id: req.source_id.clone(),
                include_subagents: true,
                include_pruned: req.include_pruned,
                limit: batch_size,
                offset: scan_offset,
            }) {
                Ok(b) => b,
                Err(e) => {
                    let se = self.map_store_error(e);
                    return self.finish_err(
                        "get_analytics",
                        &caller.subject,
                        req.root_id.clone(),
                        se,
                        &req.budget,
                    );
                }
            };
            if batch.is_empty() {
                break;
            }
            let batch_len = batch.len();
            for s in batch {
                match self.session_allowed(&roots, &s) {
                    Ok(true) => allowed_ids.push(s.session_id),
                    Ok(false) => {}
                    Err(e) => {
                        let se = self.map_store_error(e);
                        return self.finish_err(
                            "get_analytics",
                            &caller.subject,
                            req.root_id.clone(),
                            se,
                            &req.budget,
                        );
                    }
                }
            }
            if batch_len < batch_size {
                break;
            }
            scan_offset += batch_len;
        }

        let db_opt = self
            .out_dir
            .as_deref()
            .map(|d| d.join("agentgraph.duckdb"))
            .filter(|db| db.is_file());

        let rich_report = db_opt.as_deref().and_then(|db| {
            crate::analytics::query_full_analytics(
                db,
                &crate::analytics::AnalyticsQuery {
                    project_prefix: None,
                    agent: req.agent.clone(),
                    source_id: req.source_id.clone(),
                    since: req.since.clone(),
                    until: req.until.clone(),
                    include_pruned: req.include_pruned,
                    session_ids: Some(allowed_ids.clone()),
                    incident_limit: 20,
                    skill_limit: 15,
                    mcp_limit: 25,
                },
            )
            .ok()
        });

        let summary = match self.ctx.store.analytics(&AnalyticsFilter {
            project_prefix: None,
            agent: req.agent.clone(),
            source_id: req.source_id.clone(),
            include_pruned: req.include_pruned,
            since: req.since.clone(),
            until: req.until.clone(),
            session_ids: Some(allowed_ids),
        }) {
            Ok(a) => a,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "get_analytics",
                    &caller.subject,
                    req.root_id.clone(),
                    se,
                    &req.budget,
                );
            }
        };

        let mut data = json!({
            "pricing_note": crate::analytics::PRICING_DISCLAIMER,
            "total_sessions": summary.total_sessions,
            "total_steps": summary.total_steps,
            "total_tool_calls": summary.total_tool_calls,
            "tokens": {
                "input_tokens": summary.total_input_tokens,
                "output_tokens": summary.total_output_tokens,
                "cache_write_tokens": summary.total_cache_write_tokens,
                "cache_read_tokens": summary.total_cache_read_tokens,
            },
            "by_agent": summary.by_agent,
            "by_source": summary.by_source,
            "top_tools": summary.top_tools,
            "skill_counts": rich_report.as_ref().map(|r| &r.top_skills).cloned().unwrap_or_default(),
        });
        if let Some(r) = rich_report
            && let Some(obj) = data.as_object_mut()
        {
            obj.insert("cost_summary".to_string(), json!(r.cost_summary));
            obj.insert("cache_hit".to_string(), json!(r.cache_hit));
            obj.insert("scorecard".to_string(), json!(r.scorecard));
            obj.insert(
                "skill_usage_by_agent".to_string(),
                json!(r.skill_usage_by_agent),
            );
            obj.insert("mcp_usage".to_string(), json!(r.mcp_usage));
            obj.insert("timeline".to_string(), json!(r.daily_timeline));
            obj.insert("hourly_heatmap".to_string(), json!(r.hourly_heatmap));
            obj.insert("incidents".to_string(), json!(r.incidents));
        }
        self.finish_ok(
            "get_analytics",
            &caller,
            req.root_id.clone(),
            0,
            data,
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 10. get_memory
    // -----------------------------------------------------------------------

    fn read_memory_entry(
        &self,
        root: &RegisteredRoot,
        canon_root: &Path,
        candidate: &Path,
        kind: &str,
        now: DateTime<Utc>,
        redaction_hits: &mut usize,
    ) -> Option<Value> {
        let Ok(canon_file) = std::fs::canonicalize(candidate) else {
            return None;
        };
        let rel = path_within_root(canon_root, &canon_file)?;
        let Ok(meta) = std::fs::metadata(&canon_file) else {
            return None;
        };
        if !meta.is_file() {
            return None;
        }

        let modified_ts = meta
            .modified()
            .ok()
            .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| DateTime::<Utc>::from_timestamp(d.as_secs() as i64, 0))
            .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S+00:00").to_string());
        let tier = compute_trust_tier(modified_ts.as_deref(), true, None, false, now);

        // Always read and redact complete files up to 1 MiB before truncating to 64 KiB so
        // multi-line secrets (e.g. private keys) are never split across the read boundary.
        if meta.len() > MAX_MEMORY_READ_BYTES {
            return Some(json!({
                "root_id": root.id,
                "path": rel,
                "kind": kind,
                "bytes": meta.len(),
                "modified_at": modified_ts,
                "file_truncated": true,
                "omitted_reason": "file exceeds 1 MiB safe full-file redaction limit",
                "trust_tier": tier,
                "content": Value::Null,
            }));
        }

        let Ok(file) = File::open(&canon_file) else {
            return None;
        };
        let mut buf = Vec::new();
        if file
            .take(MAX_MEMORY_READ_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            return None;
        }
        if buf.len() as u64 > MAX_MEMORY_READ_BYTES {
            return Some(json!({
                "root_id": root.id,
                "path": rel,
                "kind": kind,
                "bytes": buf.len(),
                "modified_at": modified_ts,
                "file_truncated": true,
                "omitted_reason": "file exceeds 1 MiB safe full-file redaction limit",
                "trust_tier": tier,
                "content": Value::Null,
            }));
        }
        let raw_content = String::from_utf8_lossy(&buf);
        let redacted_full = self.redact_str(&raw_content, redaction_hits);
        let (content, file_truncated) =
            truncate_budget_string(&redacted_full, MAX_MEMORY_FILE_BYTES as usize);

        Some(json!({
            "root_id": root.id,
            "path": rel,
            "kind": kind,
            "bytes": meta.len(),
            "modified_at": modified_ts,
            "file_truncated": file_truncated,
            "trust_tier": tier,
            "content": content,
        }))
    }

    pub fn get_memory(&self, req: &GetMemoryRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "get_memory",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "get_memory",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let include_rules = req.include_rules.unwrap_or(true);
        let limit = req.limit.unwrap_or(25).clamp(1, 100);
        let now = Utc::now();
        let mut redaction_hits = 0usize;
        let mut seen = BTreeSet::<(String, PathBuf)>::new();
        let mut memories = Vec::new();
        let mut extra_truncated = BTreeSet::new();

        const INSTRUCTION_CANDIDATES: [(&str, &str); 6] = [
            ("AGENTS.md", "instruction"),
            ("CLAUDE.md", "instruction"),
            ("GEMINI.md", "instruction"),
            (".cursorrules", "instruction"),
            (".github/copilot-instructions.md", "instruction"),
            ("MEMORY.md", "memory"),
        ];

        'roots_loop: for root in &roots {
            let Ok(canon_root) = std::fs::canonicalize(&root.path) else {
                continue;
            };
            for (rel, kind) in INSTRUCTION_CANDIDATES {
                let candidate = Path::new(&root.path).join(rel);
                if let Ok(canon_file) = std::fs::canonicalize(&candidate)
                    && seen.insert((root.id.clone(), canon_file))
                    && let Some(entry) = self.read_memory_entry(
                        root,
                        &canon_root,
                        &candidate,
                        kind,
                        now,
                        &mut redaction_hits,
                    )
                {
                    if entry.get("file_truncated").and_then(Value::as_bool) == Some(true) {
                        extra_truncated.insert("memories[].content".to_string());
                    }
                    memories.push(entry);
                    if memories.len() >= limit {
                        break 'roots_loop;
                    }
                }
            }

            if include_rules {
                for (subdir, kind) in [(".claude/memory", "memory"), (".claude/rules", "rule")] {
                    let dir_path = Path::new(&root.path).join(subdir);
                    let Ok(canon_dir) = std::fs::canonicalize(&dir_path) else {
                        continue;
                    };
                    if path_within_root(&canon_root, &canon_dir).is_none() {
                        continue;
                    }
                    for dent in WalkDir::new(&dir_path)
                        .max_depth(2)
                        .follow_links(false)
                        .sort_by_file_name()
                        .into_iter()
                        .flatten()
                    {
                        if !dent.file_type().is_file() {
                            continue;
                        }
                        if dent.path().extension().and_then(|e| e.to_str()) != Some("md") {
                            continue;
                        }
                        if let Ok(canon_file) = std::fs::canonicalize(dent.path())
                            && seen.insert((root.id.clone(), canon_file))
                            && let Some(entry) = self.read_memory_entry(
                                root,
                                &canon_root,
                                dent.path(),
                                kind,
                                now,
                                &mut redaction_hits,
                            )
                        {
                            if entry.get("file_truncated").and_then(Value::as_bool) == Some(true) {
                                extra_truncated.insert("memories[].content".to_string());
                            }
                            memories.push(entry);
                            if memories.len() >= limit {
                                break 'roots_loop;
                            }
                        }
                    }
                }
            }
        }

        let data = json!({
            "count": memories.len(),
            "memories": memories,
        });
        let resp = self.finish_ok(
            "get_memory",
            &caller,
            req.root_id.clone(),
            redaction_hits,
            data,
            &req.budget,
        );
        Self::merge_extra_truncation(resp, extra_truncated)
    }

    // -----------------------------------------------------------------------
    // 11. brief
    // -----------------------------------------------------------------------

    pub fn brief(&self, req: &BriefRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err("brief", "anonymous", req.root_id.clone(), e, &req.budget);
            }
        };
        let out_dir = match self.require_out_dir() {
            Ok(d) => d,
            Err(e) => {
                return self.finish_err(
                    "brief",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let (root, resolved_file) = if let Some(ref raw_file) = req.file {
            let resolved =
                match self
                    .ctx
                    .roots
                    .resolve_path(&caller, raw_file, req.root_id.as_deref())
                {
                    Ok(r) => r,
                    Err(e) => {
                        let msg = e.to_string();
                        let kind = if msg.contains("unknown registered root") {
                            "root_not_found"
                        } else if msg.contains("empty") {
                            "invalid_argument"
                        } else {
                            "forbidden"
                        };
                        return self.finish_err(
                            "brief",
                            &caller.subject,
                            req.root_id.clone(),
                            StructuredError::new(
                                kind,
                                msg,
                                Some("Supply a file path inside an authorized registered root."),
                                false,
                            ),
                            &req.budget,
                        );
                    }
                };
            let roots = match self.resolve_allowed_roots(&caller, Some(&resolved.root_id)) {
                Ok(r) => r,
                Err(e) => {
                    return self.finish_err(
                        "brief",
                        &caller.subject,
                        Some(resolved.root_id),
                        e,
                        &req.budget,
                    );
                }
            };
            let root = roots.into_iter().next().expect("resolved root exists");
            (root, Some(PathBuf::from(resolved.canonical_path)))
        } else {
            let root = match self.resolve_single_root(&caller, req.root_id.as_deref()) {
                Ok(r) => r,
                Err(e) => {
                    return self.finish_err(
                        "brief",
                        &caller.subject,
                        req.root_id.clone(),
                        e,
                        &req.budget,
                    );
                }
            };
            (root, None)
        };

        let brief_budget = req.budget.effective_max_tokens();
        let git_root_authorized = matches!(Self::root_contains_git_toplevel(&root), Ok(Some(_)));
        let mut built = match build_budgeted_task_brief(
            out_dir,
            &TaskBriefOptions {
                repo: Some(PathBuf::from(&root.path)),
                file: resolved_file,
                task: req.task.clone(),
                budget_tokens: brief_budget,
                include_deprecated: req.include_deprecated,
                include_live_git_context: req.include_live_git_context.unwrap_or(true)
                    && git_root_authorized,
            },
        ) {
            Ok(b) => b,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err("brief", &caller.subject, Some(root.id), se, &req.budget);
            }
        };

        let allowed_slice = [root.clone()];
        let db_available = self.ctx.store.list_projects(None, 1).is_ok();
        built
            .report
            .instruction_files
            .retain(|m| Self::path_matching_root_canon(&allowed_slice, &m.path).is_some());
        built
            .report
            .agent_memories
            .retain(|m| Self::path_matching_root_canon(&allowed_slice, &m.path).is_some());
        built.report.recent_sessions.retain(|s| {
            if !db_available {
                return false;
            }
            self.ctx
                .store
                .get_session(&s.session_id)
                .ok()
                .flatten()
                .is_some_and(|sess| self.session_allowed(&allowed_slice, &sess).unwrap_or(false))
        });
        built.report.relevant_lessons.retain(|c| {
            if !git_root_authorized && c.source_kind == LessonSourceKind::GitCommit {
                return false;
            }
            let project_ok = c
                .project
                .as_deref()
                .is_some_and(|p| Self::path_matching_root_canon(&allowed_slice, p).is_some());
            if !project_ok {
                return false;
            }
            if let Some(ref sid) = c.session_id {
                return db_available
                    && self
                        .ctx
                        .store
                        .get_session(sid)
                        .ok()
                        .flatten()
                        .is_some_and(|sess| {
                            self.session_allowed(&allowed_slice, &sess).unwrap_or(false)
                        });
            }
            true
        });

        let mut redaction_hits = 0usize;
        if let Some(ref mut task) = built.report.task {
            *task = self.redact_str(task, &mut redaction_hits);
        }
        if let Some(ref mut proj) = built.report.project {
            *proj = self.redact_str(proj, &mut redaction_hits);
        }
        if let Some(ref mut f) = built.report.file {
            *f = self.redact_str(f, &mut redaction_hits);
        }
        for m in built
            .report
            .instruction_files
            .iter_mut()
            .chain(built.report.agent_memories.iter_mut())
        {
            m.path = self.redact_str(&m.path, &mut redaction_hits);
            m.preview = self.redact_str_or_pre(&m.preview, &mut redaction_hits);
            if let Some(ref mut proj) = m.project {
                *proj = self.redact_str(proj, &mut redaction_hits);
            }
        }
        for s in &mut built.report.recent_sessions {
            if let Some(ref mut t) = s.title {
                *t = self.redact_str_or_pre(t, &mut redaction_hits);
            }
        }
        for l in &mut built.report.relevant_lessons {
            l.title = self.redact_str_or_pre(&l.title, &mut redaction_hits);
            l.lesson = self.redact_str_or_pre(&l.lesson, &mut redaction_hits);
            if let Some(ref mut note) = l.state_note {
                *note = self.redact_str_or_pre(note, &mut redaction_hits);
            }
            if let Some(ref mut proj) = l.project {
                *proj = self.redact_str(proj, &mut redaction_hits);
            }
        }
        for c in &mut built.recent_commits {
            *c = self.redact_str(c, &mut redaction_hits);
        }
        for hf in &mut built.hot_files {
            *hf = self.redact_str(hf, &mut redaction_hits);
        }
        if let Some(ref mut br) = built.git_branch {
            *br = self.redact_str(br, &mut redaction_hits);
        }

        let (rendered_md, _est_md_tokens, md_truncated) = render_budgeted_brief_markdown(
            &built.report,
            built.git_branch.as_deref(),
            &built.recent_commits,
            &built.hot_files,
            brief_budget,
        );
        let red_md = self.redact_str(&rendered_md, &mut redaction_hits);

        let data = json!({
            "root_id": root.id,
            "generated_at": built.report.generated_at,
            "project": built.report.project,
            "file": built.report.file,
            "task": built.report.task,
            "git_branch": built.git_branch,
            "recent_commits": built.recent_commits,
            "hot_files": built.hot_files,
            "instruction_files": built.report.instruction_files,
            "agent_memories": built.report.agent_memories,
            "recent_sessions": built.report.recent_sessions,
            "relevant_lessons": built.report.relevant_lessons,
            "brief_truncated": md_truncated,
            "prompt_markdown": red_md,
        });

        let mut extra_truncated = BTreeSet::new();
        if md_truncated {
            extra_truncated.insert("prompt_markdown".to_string());
        }
        let resp = self.finish_ok(
            "brief",
            &caller,
            Some(root.id),
            redaction_hits,
            data,
            &req.budget,
        );
        Self::merge_extra_truncation(resp, extra_truncated)
    }

    // -----------------------------------------------------------------------
    // 12. lessons
    // -----------------------------------------------------------------------

    fn collect_authorized_lessons(
        &self,
        out_dir: &Path,
        roots: &[RegisteredRoot],
        include_deprecated: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<PlurCandidate>> {
        let db_path = out_dir.join("agentgraph.duckdb");
        let db_available = self.ctx.store.list_projects(None, 1).is_ok();
        let mut dedup: std::collections::BTreeMap<String, PlurCandidate> =
            std::collections::BTreeMap::new();

        for root in roots {
            let root_norm = normalize_path(Some(&root.path)).unwrap_or_else(|| root.path.clone());
            let git_root_authorized = matches!(Self::root_contains_git_toplevel(root), Ok(Some(_)));
            let repos = if git_root_authorized {
                vec![PathBuf::from(&root.path)]
            } else {
                Vec::new()
            };
            let cfg = LessonsMineConfig {
                repos,
                tickets_json: None,
                limit,
                project_filter: Some(root_norm.clone()),
            };
            let mined = mine_lessons(&db_path, &cfg)?;
            let with_state = apply_lesson_lifecycle(
                out_dir,
                mined.candidates,
                Some(&root_norm),
                include_deprecated,
            )?;
            for cand in with_state {
                let project_ok = cand
                    .project
                    .as_deref()
                    .is_some_and(|p| Self::path_matching_root_canon(roots, p).is_some());
                if !project_ok {
                    continue;
                }
                if let Some(ref sid) = cand.session_id {
                    let sess_ok = db_available
                        && self.ctx.store.get_session(sid)?.is_some_and(|sess| {
                            self.session_allowed(roots, &sess).unwrap_or(false)
                        });
                    if !sess_ok {
                        continue;
                    }
                }
                dedup.entry(cand.candidate_id.clone()).or_insert(cand);
            }
        }

        let mut list: Vec<PlurCandidate> = dedup.into_values().collect();
        list.sort_by(|a, b| {
            let rank = |s: LessonLifecycleState| match s {
                LessonLifecycleState::Verified => 0u8,
                LessonLifecycleState::Candidate => 1u8,
                LessonLifecycleState::Deprecated => 2u8,
            };
            rank(a.lifecycle_state)
                .cmp(&rank(b.lifecycle_state))
                .then_with(|| b.ts.cmp(&a.ts))
                .then_with(|| a.candidate_id.cmp(&b.candidate_id))
        });
        Ok(list)
    }

    pub fn lessons(&self, req: &LessonsRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "lessons",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let out_dir = match self.require_out_dir() {
            Ok(d) => d,
            Err(e) => {
                return self.finish_err(
                    "lessons",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "lessons",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let action = req
            .action
            .as_deref()
            .unwrap_or("list")
            .trim()
            .to_ascii_lowercase();

        match action.as_str() {
            "verify" => {
                // Lessons are mined from transcripts that others can influence, and a verified
                // lesson is fed into every new session's brief: only a person promotes one.
                self.finish_err(
                    "lessons",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        "forbidden",
                        "lessons are verified from the agent-graph CLI only, not over MCP",
                        Some("Ask the user to run `agent-graph lessons --verify <candidate_id>`."),
                        false,
                    ),
                    &req.budget,
                )
            }
            "deprecate" | "candidate" => {
                if !Self::caller_can_write(&caller) {
                    return self.finish_err(
                        "lessons",
                        &caller.subject,
                        req.root_id.clone(),
                        StructuredError::new(
                            "forbidden",
                            format!(
                                "caller '{}' lacks write scope for lesson lifecycle updates",
                                caller.subject
                            ),
                            Some("Grant 'write', 'lessons:write', 'admin', or '*' scope."),
                            false,
                        ),
                        &req.budget,
                    );
                }

                let cid = req.candidate_id.as_deref().map(str::trim).unwrap_or("");
                if cid.is_empty() {
                    return self.finish_err(
                        "lessons",
                        &caller.subject,
                        req.root_id.clone(),
                        StructuredError::new(
                            "invalid_argument",
                            "candidate_id must not be empty for lifecycle update",
                            Some("Pass a non-empty candidate_id returned by lessons(action=\"list\")."),
                            false,
                        ),
                        &req.budget,
                    );
                }

                let target_state = if action == "deprecate" {
                    LessonLifecycleState::Deprecated
                } else {
                    LessonLifecycleState::Candidate
                };

                let store = match load_lesson_states(out_dir) {
                    Ok(s) => s,
                    Err(e) => {
                        return self.finish_err(
                            "lessons",
                            &caller.subject,
                            req.root_id.clone(),
                            StructuredError::new(
                                "internal",
                                format!("failed loading lesson lifecycle state: {e}"),
                                None,
                                true,
                            ),
                            &req.budget,
                        );
                    }
                };

                let mined = match self.collect_authorized_lessons(out_dir, &roots, true, 200) {
                    Ok(c) => c,
                    Err(e) => {
                        let se = self.map_store_error(e);
                        return self.finish_err(
                            "lessons",
                            &caller.subject,
                            req.root_id.clone(),
                            se,
                            &req.budget,
                        );
                    }
                };
                let matched_candidate = mined.into_iter().find(|c| c.candidate_id == cid);

                let mut redaction_hits = 0usize;
                let red_note = req
                    .note
                    .as_deref()
                    .map(|n| self.redact_str(n.trim(), &mut redaction_hits))
                    .filter(|n| !n.is_empty());

                let mut resolved_root_id = req.root_id.clone();
                let mut snapshot = matched_candidate;

                if let Some(existing) = store.states.get(cid) {
                    let matched_root = existing
                        .project
                        .as_deref()
                        .and_then(|p| Self::path_matching_root_canon(&roots, p));
                    let Some(mr) = matched_root else {
                        return self.finish_err(
                            "lessons",
                            &caller.subject,
                            req.root_id.clone(),
                            StructuredError::new(
                                "forbidden",
                                format!(
                                    "caller '{}' is not authorized to modify lesson '{}'",
                                    caller.subject, cid
                                ),
                                Some("Select a lesson belonging to an authorized registered root."),
                                false,
                            ),
                            &req.budget,
                        );
                    };
                    if resolved_root_id.is_none() {
                        resolved_root_id = Some(mr.id.clone());
                    }
                } else if let Some(ref snap) = snapshot {
                    if resolved_root_id.is_none()
                        && let Some(ref proj) = snap.project
                        && let Some(mr) = Self::path_matching_root_canon(&roots, proj)
                    {
                        resolved_root_id = Some(mr.id.clone());
                    }
                } else {
                    let anchor_root =
                        match self.resolve_single_root(&caller, req.root_id.as_deref()) {
                            Ok(r) => r,
                            Err(e) => {
                                return self.finish_err(
                                    "lessons",
                                    &caller.subject,
                                    req.root_id.clone(),
                                    e,
                                    &req.budget,
                                );
                            }
                        };
                    resolved_root_id = Some(anchor_root.id.clone());
                    let anchor_proj = normalize_path(Some(&anchor_root.path))
                        .unwrap_or_else(|| anchor_root.path.clone());
                    snapshot = Some(PlurCandidate {
                        candidate_id: cid.to_string(),
                        plane: "experiential".to_string(),
                        status: target_state.as_str().to_string(),
                        source_kind: LessonSourceKind::SessionRecovery,
                        title: format!("Lesson {cid}"),
                        lesson: red_note
                            .clone()
                            .unwrap_or_else(|| format!("Lifecycle state recorded for {cid}")),
                        project: Some(anchor_proj),
                        agent: None,
                        session_id: None,
                        commit_sha: None,
                        ticket_id: None,
                        files: Vec::new(),
                        ts: None,
                        lifecycle_state: target_state,
                        state_note: red_note.clone(),
                        state_updated_at: None,
                    });
                }

                let mut rec = match set_lesson_state(
                    out_dir,
                    cid,
                    target_state,
                    red_note.as_deref(),
                    Some(&caller.subject),
                    snapshot.as_ref(),
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        return self.finish_err(
                            "lessons",
                            &caller.subject,
                            resolved_root_id,
                            StructuredError::new(
                                "internal",
                                format!("failed updating lesson state: {e}"),
                                None,
                                true,
                            ),
                            &req.budget,
                        );
                    }
                };
                if let Some(ref mut title) = rec.title {
                    *title = self.redact_str_or_pre(title, &mut redaction_hits);
                }
                if let Some(ref mut lesson) = rec.lesson {
                    *lesson = self.redact_str_or_pre(lesson, &mut redaction_hits);
                }
                if let Some(ref mut note) = rec.note {
                    *note = self.redact_str(note, &mut redaction_hits);
                }

                self.finish_ok(
                    "lessons",
                    &caller,
                    resolved_root_id,
                    redaction_hits,
                    json!({
                        "action": action,
                        "updated": rec,
                    }),
                    &req.budget,
                )
            }
            "list" => {
                let state_filter = match req.state.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => match LessonLifecycleState::parse(raw) {
                        Ok(s) => Some(s),
                        Err(e) => {
                            return self.finish_err(
                                "lessons",
                                &caller.subject,
                                req.root_id.clone(),
                                StructuredError::new(
                                    "invalid_argument",
                                    e.to_string(),
                                    Some("Expected state: candidate, verified, or deprecated."),
                                    false,
                                ),
                                &req.budget,
                            );
                        }
                    },
                    _ => None,
                };
                let limit = req.limit.unwrap_or(50).clamp(1, 200);
                let include_deprecated = req.include_deprecated
                    || state_filter == Some(LessonLifecycleState::Deprecated);

                let mut list = match self.collect_authorized_lessons(
                    out_dir,
                    &roots,
                    include_deprecated,
                    limit,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        let se = self.map_store_error(e);
                        return self.finish_err(
                            "lessons",
                            &caller.subject,
                            req.root_id.clone(),
                            se,
                            &req.budget,
                        );
                    }
                };

                if let Some(st) = state_filter {
                    list.retain(|c| c.lifecycle_state == st);
                }
                list.truncate(limit);

                let mut redaction_hits = 0usize;
                for c in &mut list {
                    c.title = self.redact_str_or_pre(&c.title, &mut redaction_hits);
                    c.lesson = self.redact_str_or_pre(&c.lesson, &mut redaction_hits);
                    if let Some(ref mut note) = c.state_note {
                        *note = self.redact_str_or_pre(note, &mut redaction_hits);
                    }
                    if let Some(ref mut proj) = c.project {
                        *proj = self.redact_str(proj, &mut redaction_hits);
                    }
                }

                let data = json!({
                    "action": "list",
                    "include_deprecated": include_deprecated,
                    "count": list.len(),
                    "candidates": list,
                });
                self.finish_ok(
                    "lessons",
                    &caller,
                    req.root_id.clone(),
                    redaction_hits,
                    data,
                    &req.budget,
                )
            }
            other => self.finish_err(
                "lessons",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    format!("unsupported lessons action '{other}'"),
                    Some("Expected action: 'list', 'verify', 'deprecate', or 'candidate'."),
                    false,
                ),
                &req.budget,
            ),
        }
    }

    // -----------------------------------------------------------------------
    // 13. blame
    // -----------------------------------------------------------------------

    pub fn blame(&self, req: &BlameRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err("blame", "anonymous", req.root_id.clone(), e, &req.budget);
            }
        };

        if let Some(0) = req.start_line {
            return self.finish_err(
                "blame",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    "start_line must be >= 1",
                    Some("Line numbers are 1-based."),
                    false,
                ),
                &req.budget,
            );
        }
        if let Some(0) = req.end_line {
            return self.finish_err(
                "blame",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    "end_line must be >= 1",
                    Some("Line numbers are 1-based."),
                    false,
                ),
                &req.budget,
            );
        }
        if let (Some(s), Some(e)) = (req.start_line, req.end_line)
            && s > e
        {
            return self.finish_err(
                "blame",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    format!("invalid line range {s}..{e} (start_line > end_line)"),
                    Some("Provide start_line <= end_line."),
                    false,
                ),
                &req.budget,
            );
        }

        let resolved = match self
            .ctx
            .roots
            .resolve_path(&caller, &req.path, req.root_id.as_deref())
        {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                let kind = if msg.contains("unknown registered root") {
                    "root_not_found"
                } else if msg.contains("empty") {
                    "invalid_argument"
                } else {
                    "forbidden"
                };
                return self.finish_err(
                    "blame",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        kind,
                        msg,
                        Some("Supply a file path inside an authorized registered root."),
                        false,
                    ),
                    &req.budget,
                );
            }
        };

        let roots = match self.resolve_allowed_roots(&caller, Some(&resolved.root_id)) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "blame",
                    &caller.subject,
                    Some(resolved.root_id),
                    e,
                    &req.budget,
                );
            }
        };
        let root = roots.into_iter().next().expect("resolved root exists");

        let top_raw = match run_git(Path::new(&root.path), &["rev-parse", "--show-toplevel"]) {
            Ok(Some(s)) => s,
            Ok(None) | Err(_) => {
                return self.finish_err(
                    "blame",
                    &caller.subject,
                    Some(root.id.clone()),
                    StructuredError::new(
                        "invalid_argument",
                        format!(
                            "registered root '{}' is not inside a git repository",
                            root.id
                        ),
                        Some("Use blame on a root backed by a git working tree."),
                        false,
                    ),
                    &req.budget,
                );
            }
        };
        let top = PathBuf::from(top_raw.trim());
        let canon_top = std::fs::canonicalize(&top).unwrap_or_else(|_| top.clone());
        let stripped_top = Self::strip_verbatim(&canon_top);
        let git_rel_path = path_within_root(&stripped_top, Path::new(&resolved.canonical_path))
            .unwrap_or_else(|| resolved.relative_path.clone());
        if git_rel_path.is_empty() || git_rel_path == "." {
            return self.finish_err(
                "blame",
                &caller.subject,
                Some(root.id),
                StructuredError::new(
                    "invalid_argument",
                    "path must reference a tracked file, not the repository root",
                    Some("Pass a file path relative to the authorized root."),
                    false,
                ),
                &req.budget,
            );
        }

        let db_path = self.out_dir.as_deref().map(|d| d.join("agentgraph.duckdb"));
        let pubkeys = req.pubkeys.clone().unwrap_or_default();
        let mut report = match blame_file(
            &top,
            &git_rel_path,
            req.start_line,
            req.end_line,
            db_path.as_deref(),
            &pubkeys,
        ) {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                let kind = if msg.contains("not inside a git repository") {
                    "invalid_argument"
                } else if msg.contains("git blame failed") {
                    "not_found"
                } else {
                    "internal"
                };
                return self.finish_err(
                    "blame",
                    &caller.subject,
                    Some(root.id),
                    StructuredError::new(
                        kind,
                        msg,
                        Some("Ensure the file is tracked by git and the line range is valid."),
                        false,
                    ),
                    &req.budget,
                );
            }
        };

        let allowed_slice = [root.clone()];
        let mut session_cache = std::collections::HashMap::<String, bool>::new();
        let mut redaction_hits = 0usize;
        report.repo_root = self.redact_str(&report.repo_root, &mut redaction_hits);

        for line in &mut report.lines {
            if let Some(ref sid) = line.session_id {
                let sess_ok = if let Some(&cached) = session_cache.get(sid) {
                    cached
                } else {
                    let ok = self
                        .ctx
                        .store
                        .get_session(sid)
                        .ok()
                        .flatten()
                        .is_some_and(|sess| {
                            self.session_allowed(&allowed_slice, &sess).unwrap_or(false)
                        });
                    session_cache.insert(sid.clone(), ok);
                    ok
                };
                if !sess_ok {
                    line.session_id = None;
                    line.prompt_preview = None;
                }
            }
            line.text = self.redact_str(&line.text, &mut redaction_hits);
            if let Some(ref mut preview) = line.prompt_preview {
                *preview = self.redact_str(preview, &mut redaction_hits);
            }
        }

        let unsigned_agent_lines = report
            .lines
            .iter()
            .filter(|l| {
                l.author_kind == "agent" && l.signature_status != NoteSignatureStatus::Verified
            })
            .count();
        let passed_signed_check = !req.require_signed || unsigned_agent_lines == 0;

        let data = json!({
            "root_id": root.id,
            "repo_root": report.repo_root,
            "file": report.file,
            "total_lines": report.total_lines,
            "agent_lines": report.agent_lines,
            "human_lines": report.human_lines,
            "unknown_lines": report.unknown_lines,
            "unsigned_agent_lines": unsigned_agent_lines,
            "require_signed": req.require_signed,
            "passed_signed_check": passed_signed_check,
            "lines": report.lines,
        });
        self.finish_ok(
            "blame",
            &caller,
            Some(root.id),
            redaction_hits,
            data,
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 14. verify_pr
    // -----------------------------------------------------------------------

    pub fn verify_pr(&self, req: &VerifyPrRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "verify_pr",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let root = match self.resolve_single_root(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "verify_pr",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let base = req.base.as_deref().unwrap_or("origin/main").trim();
        let head = req.head.as_deref().unwrap_or("HEAD").trim();
        if !Self::is_safe_git_ref(base) || !Self::is_safe_git_ref(head) {
            return self.finish_err(
                "verify_pr",
                &caller.subject,
                Some(root.id),
                StructuredError::new(
                    "invalid_argument",
                    "invalid or unsafe git base/head ref",
                    Some("Pass valid git refs without leading '-', whitespace, '..' or '@{'."),
                    false,
                ),
                &req.budget,
            );
        }

        match Self::root_contains_git_toplevel(&root) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return self.finish_err(
                    "verify_pr",
                    &caller.subject,
                    Some(root.id.clone()),
                    StructuredError::new(
                        "invalid_argument",
                        format!(
                            "registered root '{}' is not inside a git repository",
                            root.id
                        ),
                        Some("Use verify_pr on a root backed by a git repository."),
                        false,
                    ),
                    &req.budget,
                );
            }
            Err(e) => {
                return self.finish_err(
                    "verify_pr",
                    &caller.subject,
                    Some(root.id),
                    e,
                    &req.budget,
                );
            }
        }

        let opts = VerifyPrOptions {
            trusted_pubkeys_b64: req.pubkeys.clone().unwrap_or_default(),
            require_signed_paths: req.require_signed_paths.clone().unwrap_or_default(),
            strict: req.strict,
        };
        let mut report = match verify_pr_range(Path::new(&root.path), base, head, &opts) {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                let kind = if msg.contains("invalid path glob")
                    || msg.contains("not inside a git repository")
                    || msg.contains("failed inspecting git range")
                {
                    "invalid_argument"
                } else {
                    "internal"
                };
                return self.finish_err(
                    "verify_pr",
                    &caller.subject,
                    Some(root.id),
                    StructuredError::new(
                        kind,
                        msg,
                        Some("Ensure base and head refs exist inside the authorized git root."),
                        false,
                    ),
                    &req.budget,
                );
            }
        };

        let mut redaction_hits = 0usize;
        report.repo_root = self.redact_str(&report.repo_root, &mut redaction_hits);
        for v in &mut report.policy_violations {
            *v = self.redact_str(v, &mut redaction_hits);
        }
        for c in &mut report.commits {
            c.subject = self.redact_str(&c.subject, &mut redaction_hits);
        }

        let data = json!({
            "root_id": root.id,
            "repo_root": report.repo_root,
            "base_ref": report.base_ref,
            "head_ref": report.head_ref,
            "passed": report.passed,
            "total_commits": report.total_commits,
            "verified_commits": report.verified_commits,
            "unsigned_commits": report.unsigned_commits,
            "invalid_signatures": report.invalid_signatures,
            "untrusted_keys": report.untrusted_keys,
            "agent_lines": report.agent_lines,
            "human_lines": report.human_lines,
            "ai_ratio": report.ai_ratio,
            "policy_violations": report.policy_violations,
            "commits": report.commits,
        });
        self.finish_ok(
            "verify_pr",
            &caller,
            Some(root.id),
            redaction_hits,
            data,
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 15. handoff
    // -----------------------------------------------------------------------

    pub fn handoff(&self, req: &HandoffRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err(
                    "handoff",
                    "anonymous",
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let out_dir = match self.require_out_dir() {
            Ok(d) => d,
            Err(e) => {
                return self.finish_err(
                    "handoff",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };
        let roots = match self.resolve_allowed_roots(&caller, req.root_id.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                return self.finish_err(
                    "handoff",
                    &caller.subject,
                    req.root_id.clone(),
                    e,
                    &req.budget,
                );
            }
        };

        let sid = req.session_id.trim();
        if sid.is_empty() {
            return self.finish_err(
                "handoff",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "invalid_argument",
                    "session_id must not be empty",
                    Some("Pass a session_id obtained from list_sessions or search."),
                    false,
                ),
                &req.budget,
            );
        }

        let mode = match TransferMode::parse(req.mode.as_deref().unwrap_or("packet")) {
            Ok(m) => m,
            Err(msg) => {
                return self.finish_err(
                    "handoff",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        "invalid_argument",
                        msg,
                        Some("Supported modes: 'packet', 'compact', 'strict'."),
                        false,
                    ),
                    &req.budget,
                );
            }
        };

        let sess = match self.ctx.store.get_session(sid) {
            Ok(Some(s)) => s,
            Ok(None) => {
                return self.finish_err(
                    "handoff",
                    &caller.subject,
                    req.root_id.clone(),
                    StructuredError::new(
                        "not_found",
                        format!("session '{sid}' not found"),
                        Some("List available sessions with list_sessions."),
                        false,
                    ),
                    &req.budget,
                );
            }
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "handoff",
                    &caller.subject,
                    req.root_id.clone(),
                    se,
                    &req.budget,
                );
            }
        };

        let allowed = match self.session_allowed(&roots, &sess) {
            Ok(v) => v,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "handoff",
                    &caller.subject,
                    req.root_id.clone(),
                    se,
                    &req.budget,
                );
            }
        };
        if !allowed {
            return self.finish_err(
                "handoff",
                &caller.subject,
                req.root_id.clone(),
                StructuredError::new(
                    "forbidden",
                    format!(
                        "session '{}' is outside caller '{}''s authorized roots",
                        sess.session_id, caller.subject
                    ),
                    Some("Only sessions whose project and file touches stay inside authorized roots may be exported."),
                    false,
                ),
                &req.budget,
            );
        }

        let matched_root_id = sess
            .project
            .as_deref()
            .and_then(|p| Self::path_matching_root_canon(&roots, p))
            .map(|r| r.id.clone());

        let target_agent = req
            .target_agent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("generic")
            .to_string();

        let opts = TransferOptions {
            target_agent,
            mode,
            dry_run: true,
            redact_secrets: true,
            redact_home_paths: req.redact_home_paths.unwrap_or(true),
            output_path: None,
            max_steps: req.max_steps.unwrap_or(200).clamp(1, 1000),
        };

        let authorized_root_paths: Vec<PathBuf> =
            roots.iter().map(|r| PathBuf::from(&r.path)).collect();
        let handoff = match build_session_handoff(
            &out_dir.join("agentgraph.duckdb"),
            out_dir,
            &sess.session_id,
            &opts,
            Some(&authorized_root_paths),
        ) {
            Ok(h) => h,
            Err(e) => {
                let se = self.map_store_error(e);
                return self.finish_err(
                    "handoff",
                    &caller.subject,
                    matched_root_id,
                    se,
                    &req.budget,
                );
            }
        };

        let mut redaction_hits = handoff.redaction_hits;
        let include_markdown = req.include_markdown.unwrap_or(true);
        let mut pkt_val = handoff
            .handoff_packet
            .map(|p| serde_json::to_value(p).unwrap_or(Value::Null));
        if let Some(ref mut v) = pkt_val {
            self.redact_json_strings_in_place(v, &mut redaction_hits);
        }

        let mut payload = Map::new();
        payload.insert("session_id".to_string(), json!(handoff.source_session_id));
        payload.insert("root_id".to_string(), json!(matched_root_id));
        payload.insert("source_agent".to_string(), json!(handoff.source_agent));
        payload.insert("target_agent".to_string(), json!(handoff.target_agent));
        payload.insert("mode".to_string(), json!(handoff.mode.as_str()));
        payload.insert("steps_included".to_string(), json!(handoff.steps_included));
        payload.insert(
            "tool_notes_included".to_string(),
            json!(handoff.tool_notes_included),
        );
        if let Some(v) = pkt_val {
            payload.insert("handoff_packet".to_string(), v);
        }
        if include_markdown {
            let red_md = self.redact_str(&handoff.markdown, &mut redaction_hits);
            payload.insert("markdown".to_string(), Value::String(red_md));
        }

        self.finish_ok(
            "handoff",
            &caller,
            matched_root_id,
            redaction_hits,
            Value::Object(payload),
            &req.budget,
        )
    }

    // -----------------------------------------------------------------------
    // 16. discover
    // -----------------------------------------------------------------------

    pub fn discover(&self, req: &DiscoverRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => return self.finish_err("discover", "anonymous", None, e, &req.budget),
        };
        if !Self::caller_can_discover(&caller) {
            return self.finish_err(
                "discover",
                &caller.subject,
                None,
                StructuredError::new(
                    "forbidden",
                    format!(
                        "caller '{}' is not authorized to probe host vendor session directories",
                        caller.subject
                    ),
                    Some("Host discovery is available to local callers or credentials with 'host:discover', 'admin', or '*' scope."),
                    false,
                ),
                &req.budget,
            );
        }

        let selected_agents: Vec<String> = match req.agents {
            Some(ref list) if !list.is_empty() => {
                let mut out = Vec::with_capacity(list.len());
                for raw in list {
                    let trimmed = raw.trim().to_ascii_lowercase();
                    if let Some(canon) = ALL_AGENTS.iter().find(|&&a| a == trimmed) {
                        if !out.iter().any(|existing| existing == canon) {
                            out.push((*canon).to_string());
                        }
                    } else {
                        return self.finish_err(
                            "discover",
                            &caller.subject,
                            None,
                            StructuredError::new(
                                "invalid_argument",
                                format!("unknown agent '{raw}' in discover request"),
                                Some(&format!("Supported agents: {}", ALL_AGENTS.join(", "))),
                                false,
                            ),
                            &req.budget,
                        );
                    }
                }
                out
            }
            _ => ALL_AGENTS.iter().map(|a| (*a).to_string()).collect(),
        };

        let env = HostEnv::from_system();
        let report =
            discover_all_vendors(&selected_agents, &std::collections::BTreeMap::new(), &env);
        let mut redaction_hits = 0usize;
        let home_str = self.redact_str(&report.home_dir.to_string_lossy(), &mut redaction_hits);

        let vendors: Vec<Value> = report
            .vendors
            .into_iter()
            .filter(|v| req.include_missing || v.detected)
            .map(|v| {
                let active_roots: Vec<String> = v
                    .active_roots
                    .into_iter()
                    .map(|p| self.redact_str(&p.to_string_lossy(), &mut redaction_hits))
                    .collect();
                let probed: Vec<Value> = v
                    .probed
                    .into_iter()
                    .filter(|p| req.include_missing || p.exists)
                    .map(|p| {
                        json!({
                            "path": self.redact_str(&p.path.to_string_lossy(), &mut redaction_hits),
                            "source": p.source.as_str(),
                            "detail": p.detail,
                            "exists": p.exists,
                            "file_count": p.file_count,
                        })
                    })
                    .collect();
                json!({
                    "agent": v.agent,
                    "detected": v.detected,
                    "total_files": v.total_files,
                    "active_roots": active_roots,
                    "probed": probed,
                })
            })
            .collect();

        // Where card links are read from the caravanserai daemon's event
        // logs: each root, whether it exists, and its log files.
        let event_logs: Vec<Value> = crate::board_events::roots(&env)
            .into_iter()
            .filter_map(|r| {
                let exists = r.path.exists();
                (req.include_missing || exists).then(|| {
                    json!({
                        "path": self.redact_str(&r.path.to_string_lossy(), &mut redaction_hits),
                        "source": r.source,
                        "exists": exists,
                        "file_count": crate::board_events::files(&r.path).len(),
                    })
                })
            })
            .collect();

        let data = json!({
            "platform": report.platform.as_str(),
            "home_dir": home_str,
            "include_missing": req.include_missing,
            "detected_vendors": report.detected_vendors,
            "total_vendors": report.total_vendors,
            "total_files": report.total_files,
            "vendors": vendors,
            "caravanserai_event_logs": event_logs,
        });

        self.finish_ok("discover", &caller, None, redaction_hits, data, &req.budget)
    }
}
