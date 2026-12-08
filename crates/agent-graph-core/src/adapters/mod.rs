//! Harness adapters turning Claude Code, Codex, and Antigravity transcripts into one schema.

pub mod antigravity;
pub mod claude_code;
pub mod codex;

use crate::model::{Emit, FileTouchRow, TextMode, take_chars};
use crate::paths::{normalize_path, path_key};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Lines larger than 8 MiB are skipped during deep parsing while still counting the step/skip.
pub const MAX_LINE: usize = 8 * 1024 * 1024;

pub const AGENT_CLAUDE: &str = "claude_code";
pub const AGENT_CODEX: &str = "codex";
pub const AGENT_ANTIGRAVITY: &str = "antigravity";

pub const ALL_AGENTS: &[&str] = &[AGENT_CLAUDE, AGENT_CODEX, AGENT_ANTIGRAVITY];

fn abs_drive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z]:/").expect("valid abs_drive regex"))
}

/// Return the user's home directory.
#[must_use]
pub fn home_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Default transcript store root for a given agent.
#[must_use]
pub fn default_root(agent: &str) -> PathBuf {
    let home = home_dir();
    match agent {
        AGENT_CLAUDE => home.join(".claude"),
        AGENT_CODEX => home.join(".codex"),
        AGENT_ANTIGRAVITY => home.join(".gemini"),
        other => home.join(format!(".{other}")),
    }
}

/// List transcript files for `agent` under `root`.
#[must_use]
pub fn iter_agent_files(agent: &str, root: &Path) -> Vec<PathBuf> {
    match agent {
        AGENT_CLAUDE => claude_code::iter_claude_code(root),
        AGENT_CODEX => codex::iter_codex(root),
        AGENT_ANTIGRAVITY => antigravity::iter_antigravity(root),
        _ => Vec::new(),
    }
}

/// Parse a single transcript file for `agent`.
pub fn parse_agent_file(agent: &str, path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    match agent {
        AGENT_CLAUDE => claude_code::parse_claude_code(path, text_mode),
        AGENT_CODEX => codex::parse_codex(path, text_mode),
        AGENT_ANTIGRAVITY => antigravity::parse_antigravity(path, text_mode),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unknown agent '{other}'"),
        )),
    }
}

/// Flatten an Anthropic/Codex-style content array down to plain text.
#[must_use]
pub fn blocks_text(content: Option<&Value>) -> String {
    let Some(content) = content else {
        return String::new();
    };
    if let Some(s) = content.as_str() {
        return s.to_string();
    }
    let Some(arr) = content.as_array() else {
        return String::new();
    };
    let mut parts = Vec::new();
    for block in arr {
        let Some(obj) = block.as_object() else {
            continue;
        };
        let btype = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if btype == "text" || btype == "thinking" {
            let text_val = obj
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    obj.get("thinking")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                });
            if let Some(s) = text_val {
                parts.push(s.to_string());
            }
        }
    }
    parts.join("\n")
}

/// Convert a JSON value to a display string matching Python `str(val)` for scalars.
#[must_use]
pub fn value_to_opt_str(val: Option<&Value>) -> Option<String> {
    let val = val?;
    match val {
        Value::Null => None,
        Value::String(s) => {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        other => Some(other.to_string()),
    }
}

/// Record a normalized, deduplicated file touch onto `emit`.
#[allow(clippy::too_many_arguments)]
pub fn add_touch(
    emit: &mut Emit,
    path: Option<&str>,
    op: &str,
    method: &str,
    call_id: Option<&str>,
    step_id: Option<&str>,
    session_id: &str,
    agent: &str,
    ts: Option<chrono::NaiveDateTime>,
    seen: &mut HashSet<(String, String)>,
) {
    let Some(norm) = normalize_path(path) else {
        return;
    };
    let key = path_key(&norm);
    let dedupe = (key.clone(), op.to_string());
    if !seen.insert(dedupe) {
        return;
    }
    let fidelity = if method == "tool_arg" || method == "header" {
        "observed"
    } else {
        "inferred"
    };
    emit.file_touches.push(FileTouchRow {
        call_id: call_id.map(ToString::to_string),
        step_id: step_id.map(ToString::to_string),
        session_id: session_id.to_string(),
        agent: agent.to_string(),
        path: norm,
        path_key: key,
        op: op.to_string(),
        collection_method: method.to_string(),
        fidelity: fidelity.to_string(),
        ts,
    });
}

/// Anchor relative file-touch paths to `project`, downgrading rewritten rows to `inferred`.
pub fn resolve_relative(emit: &mut Emit, project: Option<&str>) {
    let Some(project) = project else {
        return;
    };
    if project.is_empty() {
        return;
    }
    let root = project.trim_end_matches('/');
    let abs_drive = abs_drive_re();
    for record in &mut emit.file_touches {
        if record.path.starts_with('/') || abs_drive.is_match(&record.path) {
            continue;
        }
        let rel = record.path.strip_prefix("./").unwrap_or(&record.path);
        record.path = format!("{root}/{rel}");
        record.path_key = path_key(&record.path);
        record.fidelity = "inferred".to_string();
    }

    let mut deduped = Vec::with_capacity(emit.file_touches.len());
    let mut seen = HashSet::new();
    for record in emit.file_touches.drain(..) {
        let key = (record.path_key.clone(), record.op.clone());
        if seen.insert(key) {
            deduped.push(record);
        }
    }
    emit.file_touches = deduped;
}

/// Stream a JSONL file line-by-line, handling invalid UTF-8 and oversized lines like Python.
pub fn read_jsonl_records(
    path: &Path,
    emit: &mut Emit,
    mut on_record: impl FnMut(&mut Emit, &serde_json::Map<String, Value>),
) -> std::io::Result<()> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(16 * 1024);

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        if line.trim().is_empty() {
            continue;
        }
        if line.chars().count() > MAX_LINE {
            emit.skipped_lines += 1;
            continue;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(Value::Object(map)) => on_record(emit, &map),
            _ => emit.bad_lines += 1,
        }
    }
    Ok(())
}

/// Sort paths using platform-native ordering matching Python's `sorted(Path)` on Windows/POSIX.
pub fn sort_paths(paths: &mut [PathBuf]) {
    if cfg!(windows) {
        paths.sort_by(|a, b| {
            let al = a.to_string_lossy().to_lowercase();
            let bl = b.to_string_lossy().to_lowercase();
            al.cmp(&bl)
                .then_with(|| a.to_string_lossy().cmp(&b.to_string_lossy()))
        });
    } else {
        paths.sort();
    }
}

/// Truncate a string to at most `max_chars` characters, returning an owned String.
#[must_use]
pub fn clamp_chars(s: &str, max_chars: usize) -> String {
    take_chars(s, max_chars).to_string()
}
