//! Transport-agnostic MCP service surface with repo-root isolation, advisory trust tiers,
//! token budgets, field projection, structured errors, redaction metadata, and compaction slices.

use crate::host::{
    AnalyticsFilter, CallerIdentity, FileHistoryQuery, HostContext, PackRequest, RegisteredRoot,
    SessionFilter, SessionSummaryRecord, StepRecord, path_within_root,
};
use crate::manifest::load_manifest;
use crate::paths::path_key;
use crate::search::{
    RelatedSessionsQuery, SearchHit, SearchQuery, compute_aggregations,
};
use crate::store::current_fingerprint;
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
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

const COLLECTION_KEYS: [&str; 11] = [
    "projects",
    "sessions",
    "steps",
    "touches",
    "hits",
    "memories",
    "by_agent",
    "by_source",
    "top_tools",
    "roots",
    "tools",
];

const SHRINKABLE_STRING_KEYS: [&str; 7] = [
    "markdown",
    "text",
    "content",
    "snippet",
    "summary",
    "path",
    "description",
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
            .filter_map(|(k, v)| v.as_array().filter(|a| !a.is_empty()).map(|a| (k.clone(), a.len())))
            .max_by_key(|(_, len)| *len);
        if let Some((k, len)) = longest_arr {
            if let Some(Value::Array(arr)) = map.get_mut(&k) {
                let target_len = if len > 4 { len / 2 } else { len - 1 };
                arr.truncate(target_len);
                truncated_fields.insert(k);
            }
        } else if let Some(drop_sess_key) = map
            .get("session")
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
                .filter(|(k, _)| {
                    !matches!(k.as_str(), "window" | "session" | "steps")
                })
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
// Request DTOs for the 10 MCP Tools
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
        let schema_fp = self
            .ctx
            .store
            .is_schema_v1()
            .ok()
            .map(current_fingerprint);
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
                    format!("caller '{}' is not authorized for root '{rid}'", caller.subject),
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
                format!("caller '{}' has no authorized registered roots", caller.subject),
                Some("Register a project root in roots.json for this caller or pass an authorized root_id."),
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
        if Self::path_matching_root(roots, proj).is_none() {
            return Ok(false);
        }
        for p in self.ctx.store.session_paths(&sess.session_id)? {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                continue;
            }
            if Self::path_matching_root(roots, trimmed).is_none() {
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

    // -----------------------------------------------------------------------
    // 1. describe_surface
    // -----------------------------------------------------------------------

    pub fn describe_surface(&self, req: &DescribeSurfaceRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => return self.finish_err("describe_surface", "anonymous", None, e, &req.budget),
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
                {"name": "get_session", "description": "Windowed, redacted Markdown/JSON slice of a session (--around, --tail, --start-seq, pagination)."},
                {"name": "file_history", "description": "Everything any agent did to a path inside an authorized root (observed by default; supports source_id filter)."},
                {"name": "pack", "description": "Cited, redacted, optionally Ed25519-signed EvidencePack for multi-agent handoff (supports source_id filter)."},
                {"name": "search", "description": "Ranked search inside authorized roots (BM25, hybrid RRF with lexical fail-open, exact incl. failed tool output, auto-fuzzy, aggregations, chaining, file-scoped & related sessions)."},
                {"name": "get_analytics", "description": "Session, step, token, and tool analytics scoped to authorized roots with by_source & source_id filtering."},
                {"name": "get_memory", "description": "Read instruction and memory files (AGENTS.md, CLAUDE.md, GEMINI.md, MEMORY.md, .claude/{memory,rules}) strictly inside authorized roots."}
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
        let page_sids: Vec<String> = paged_sessions.iter().map(|s| s.session_id.clone()).collect();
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
                let title = s.title.as_deref().map(|t| self.redact_str(t, &mut redaction_hits));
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
            let chunk = self.ctx.store.get_session_steps(session_id, cursor, fetch)?;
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
            if let Ok(steps) = self.ctx.store.get_session_steps_before(session_id, max_seq, take_n) {
                return Ok(steps);
            }
            let fast_start = (max_seq - (take_n as i64 * 16)).max(min_seq);
            let mut steps = self.collect_steps_bounded(session_id, fast_start, MAX_FALLBACK_SCAN)?;
            if steps.len() < take_n && fast_start > min_seq {
                steps = self.collect_steps_bounded(session_id, min_seq, MAX_FALLBACK_SCAN)?;
            }
            let start_idx = steps.len().saturating_sub(take_n);
            return Ok(steps.into_iter().skip(start_idx).collect());
        }

        if let Some(target_seq) = req.around_step {
            let combined = match self.ctx.store.get_session_steps_before(session_id, target_seq, limit) {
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

    pub fn get_session(&self, req: &GetSessionRequest) -> ToolResponse {
        let caller = match self.authenticate(req.credential.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return self.finish_err("get_session", "anonymous", req.root_id.clone(), e, &req.budget);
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
                crate::git_anchor::query_session_commit_badges(&db, Some(std::slice::from_ref(&req.session_id)))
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

            let step_tier = compute_trust_tier(
                st.ts.as_deref(),
                true,
                None,
                sess.source_pruned,
                now,
            );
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
                return self.finish_err("file_history", "anonymous", req.root_id.clone(), e, &req.budget);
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
            touches =
                crate::host::merge_file_history_touches(touches, alias_touches, query_limit);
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
                    && path_within_root(Path::new(&resolved.root_path), Path::new(&t.path)).is_none()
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
            Err(e) => return self.finish_err("pack", "anonymous", req.root_id.clone(), e, &req.budget),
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
                        return self.finish_err("search", &caller.subject, req.root_id.clone(), se, &req.budget);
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
                    return self.finish_err("search", &caller.subject, req.root_id.clone(), se, &req.budget);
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
                    return self.finish_err("search", &caller.subject, req.root_id.clone(), se, &req.budget);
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
            let resolved = match self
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
            && !matches!(rb.trim().to_ascii_lowercase().as_str(), "relevance" | "recency" | "balanced")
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
                    let path_candidate = hit
                        .source_path
                        .as_deref()
                        .or(hit.project.as_deref());
                    let root_ok = path_candidate
                        .and_then(|p| Self::path_matching_root(&roots, p))
                        .is_some();
                    if !root_ok {
                        false
                    } else if hit.session_id.starts_with("instruction:") || hit.session_id.starts_with("memory:") {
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
            rank_by: req.rank_by.clone().unwrap_or_else(|| "relevance".to_string()),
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
            obj.insert("skill_usage_by_agent".to_string(), json!(r.skill_usage_by_agent));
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
                return self.finish_err("get_memory", "anonymous", req.root_id.clone(), e, &req.budget);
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
}
