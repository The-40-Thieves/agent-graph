//! Core schema rows, extraction outputs, and Python-compatible formatting helpers.

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Derivation version covering what adapters and path miners extract from transcripts.
/// Raise it whenever an adapter extracts something different from the same file: a store
/// built at an older version is then rebuilt in full instead of updated incrementally.
/// 2: Codex message, reasoning and `function_call` text was dropped before.
/// 3: Qwen Code's Gemini-style `message.parts` (text, tool calls and results) are read.
/// 4: common tool names are classified, argument touches take their tool's op, a recorded
///    touch outranks a guessed one, and directories and HTML tags no longer become touches.
/// 5: per-format gaps in codex, claude_code, chat_export, grok, hermes, muse, cursor, opencode,
///    antigravity, zed, aider and cline (THE-2090).
/// 6: Gemini CLI output tokens include the `thoughts` tokens it records separately.
/// 7: steps record their own model where the transcript has one per message (OpenCode).
/// 8: Gemini-style input tokens include the tool-use prompt tokens the API bills as input.
pub const DERIVATION_VERSION: i64 = 8;

/// Parity schema version matching the Python DuckDB layout (16/12/12/10 columns).
pub const SCHEMA_VERSION_PARITY: u32 = 1;

/// Current Rust schema version adding `source_pruned`, per-step token usage, and provenance columns.
pub const SCHEMA_VERSION_CURRENT: u32 = 3;

/// Controls how much step/tool text is stored and whether credentials are redacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TextMode {
    /// Store no text at all (`NULL`), keeping only `text_len`.
    None,
    /// Role-tiered redacted retention:
    /// user/assistant up to 64 KB, failed tool outputs up to 16 KB (head+tail),
    /// successful tool/event outputs up to 2 KB.
    TieredRedacted,
    /// Exact 2,000-character redacted preview matching the Python reference build.
    CompatPreview,
    /// Unredacted 2,000-character preview.
    Raw,
}

impl TextMode {
    /// Return the manifest identifier string for this text mode.
    #[must_use]
    pub fn as_manifest_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TieredRedacted => "redacted",
            Self::CompatPreview => "compat-preview",
            Self::Raw => "raw",
        }
    }

    /// Parse a CLI or manifest text-mode string.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Self::None),
            "redacted" => Ok(Self::TieredRedacted),
            "compat-preview" => Ok(Self::CompatPreview),
            "raw" => Ok(Self::Raw),
            other => Err(format!(
                "unknown text mode '{other}' (expected redacted, compat-preview, none, or raw)"
            )),
        }
    }
}

/// Attribution layer explaining how a step's list-price cost estimate was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostSource {
    LocalZeroRated,
    LitellmExact,
    LocalOverride,
    FamilyFallback,
    DefaultRate,
    Unpriced,
}

impl CostSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalZeroRated => "local_zero_rated",
            Self::LitellmExact => "litellm_exact",
            Self::LocalOverride => "local_override",
            Self::FamilyFallback => "family_fallback",
            Self::DefaultRate => "default",
            Self::Unpriced => "unpriced",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local_zero_rated" => Some(Self::LocalZeroRated),
            "litellm_exact" => Some(Self::LitellmExact),
            "local_override" => Some(Self::LocalOverride),
            "family_fallback" => Some(Self::FamilyFallback),
            "default" | "default_rate" => Some(Self::DefaultRate),
            "unpriced" => Some(Self::Unpriced),
            _ => None,
        }
    }
}

/// Optional token counts and stamped list-price cost estimate per turn step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_source: Option<CostSource>,
}

/// One row in the `sessions` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRow {
    pub session_id: String,
    pub thread_id: Option<String>,
    pub agent: String,
    pub source_path: String,
    pub title: Option<String>,
    pub started_at: Option<NaiveDateTime>,
    pub ended_at: Option<NaiveDateTime>,
    pub project: Option<String>,
    pub project_key: Option<String>,
    pub git_branch: Option<String>,
    pub model: Option<String>,
    pub parent_session_id: Option<String>,
    pub is_subagent: bool,
    pub n_steps: i64,
    pub n_tool_calls: i64,
    pub cli_version: Option<String>,
    pub source_pruned: bool,
    pub source_id: Option<String>,
    pub source_kind: Option<String>,
    pub workspace_original: Option<String>,
}

/// One row in the `steps` table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepRow {
    pub step_id: String,
    pub session_id: String,
    pub agent: String,
    pub seq: i64,
    pub prev_step_id: Option<String>,
    pub native_id: Option<String>,
    pub replay: bool,
    pub role: String,
    pub kind: String,
    pub ts: Option<NaiveDateTime>,
    pub text_len: i64,
    pub text: Option<String>,
    pub usage: Option<TokenUsage>,
    /// The model that produced this step, when the transcript records it per message and it
    /// can differ from the session's model. Costs fall back to the session's model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// One row in the `tool_calls` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallRow {
    pub call_id: String,
    pub native_call_id: Option<String>,
    pub step_id: String,
    pub session_id: String,
    pub agent: String,
    pub tool_class: String,
    pub raw_tool: String,
    pub ts: Option<NaiveDateTime>,
    pub ok: Option<bool>,
    pub nested: bool,
    pub arg_digest: Option<String>,
    pub arg_preview: Option<String>,
}

/// One row in the `file_touches` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTouchRow {
    pub call_id: Option<String>,
    pub step_id: Option<String>,
    pub session_id: String,
    pub agent: String,
    pub path: String,
    pub path_key: String,
    pub op: String,
    pub collection_method: String,
    pub fidelity: String,
    pub ts: Option<NaiveDateTime>,
    /// Where the touch happened: [`TOUCH_SCOPE_REPO`] (a repository's own
    /// checkout), [`TOUCH_SCOPE_EPHEMERAL`] (a worktree, a Codex workspace or
    /// a temp directory) or [`TOUCH_SCOPE_OTHER`]. Set by provenance.
    #[serde(default)]
    pub touch_scope: Option<String>,
    /// The repository the file belongs to, a worktree folded to its main
    /// checkout. None outside a repository.
    #[serde(default)]
    pub repo_root: Option<String>,
    /// The file's path inside `repo_root`, `/`-separated.
    #[serde(default)]
    pub repo_path: Option<String>,
    /// `repo_root` and `repo_path` as one lower-cased key, the same for a
    /// file touched in a worktree and in the main checkout.
    #[serde(default)]
    pub repo_key: Option<String>,
    /// The path as recorded, when provenance rewrote `path`.
    #[serde(default)]
    pub path_original: Option<String>,
}

/// A touch in a repository's own checkout.
pub const TOUCH_SCOPE_REPO: &str = "repo";
/// A touch in a worktree, a Codex workspace or a temp directory.
pub const TOUCH_SCOPE_EPHEMERAL: &str = "ephemeral";
/// A touch outside any repository or ephemeral root.
pub const TOUCH_SCOPE_OTHER: &str = "other";

/// Everything extracted from a single transcript file.
#[derive(Debug, Clone, Default)]
pub struct Emit {
    pub sessions: Vec<SessionRow>,
    pub steps: Vec<StepRow>,
    pub tool_calls: Vec<ToolCallRow>,
    pub file_touches: Vec<FileTouchRow>,
    pub redactions: BTreeMap<String, usize>,
    pub secret_findings: Vec<crate::redact::SecretFinding>,
    pub skipped_lines: usize,
    pub bad_lines: usize,
}

impl Emit {
    /// Accumulate per-kind redaction hit counts.
    pub fn note_redactions(&mut self, hits: BTreeMap<String, usize>) {
        for (kind, count) in hits {
            *self.redactions.entry(kind).or_insert(0) += count;
        }
    }

    /// Record secret findings (kind + SHA-256 fingerprint prefix, zero raw bytes).
    pub fn note_findings(&mut self, findings: Vec<crate::redact::SecretFinding>) {
        self.secret_findings.extend(findings);
    }

    /// Append all extracted sessions, steps, tool calls, file touches, and counters from `other`.
    pub fn extend(&mut self, other: Emit) {
        self.sessions.extend(other.sessions);
        self.steps.extend(other.steps);
        self.tool_calls.extend(other.tool_calls);
        self.file_touches.extend(other.file_touches);
        self.note_redactions(other.redactions);
        self.note_findings(other.secret_findings);
        self.skipped_lines += other.skipped_lines;
        self.bad_lines += other.bad_lines;
    }
}

/// Return a prefix of `s` containing at most `max_chars` Unicode scalar values.
#[must_use]
pub fn take_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Return a suffix of `s` containing at most `max_chars` Unicode scalar values.
#[must_use]
pub fn take_last_chars(s: &str, max_chars: usize) -> &str {
    let total = s.chars().count();
    if total <= max_chars {
        return s;
    }
    match s.char_indices().nth(total - max_chars) {
        Some((idx, _)) => &s[idx..],
        None => s,
    }
}

/// Serialize a JSON value using Python `json.dumps(..., ensure_ascii=False)` spacing (`", "` and `": "`).
#[must_use]
pub fn py_json_dumps(value: &Value) -> String {
    let mut out = String::new();
    write_py_json(value, &mut out);
    out
}

fn write_py_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            if let Ok(escaped) = serde_json::to_string(s) {
                out.push_str(&escaped);
            } else {
                out.push_str("\"\"");
            }
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                if let Ok(escaped_key) = serde_json::to_string(k) {
                    out.push_str(&escaped_key);
                } else {
                    out.push_str("\"\"");
                }
                out.push_str(": ");
                write_py_json(v, out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn py_json_dumps_matches_python_separators() {
        let val = json!({"file_path": "E:/Projects/x.rs", "items": [1, true, null]});
        assert_eq!(
            py_json_dumps(&val),
            r#"{"file_path": "E:/Projects/x.rs", "items": [1, true, null]}"#
        );
    }

    #[test]
    fn char_slicing_respects_utf8() {
        let s = "aé🚀b";
        assert_eq!(take_chars(s, 3), "aé🚀");
        assert_eq!(take_last_chars(s, 2), "🚀b");
    }
}
