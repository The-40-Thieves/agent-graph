//! Codex adapter (`~/.codex/sessions/**/*.jsonl` and `archived_sessions/**/*.jsonl`).

use super::{
    AGENT_CODEX, add_touch, blocks_text, read_jsonl_records, resolve_relative, sort_paths,
    value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{classify_tool, mine_js_tool_calls, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::parse_ts;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const FAIL_HINTS: &[&str] = &[
    "command not found",
    "no such file",
    "permission denied",
    "traceback (most recent call last)",
    "error:",
    "fatal:",
    "exit code 1",
];

fn looks_failed(text: Option<&str>) -> bool {
    let Some(text) = text else {
        return false;
    };
    if text.is_empty() {
        return false;
    }
    let low = take_chars(text, 4000).to_lowercase();
    FAIL_HINTS.iter().any(|hint| low.contains(hint))
}

/// Yield Codex rollout `.jsonl` paths under `sessions/` and `archived_sessions/`.
#[must_use]
pub fn iter_codex(root: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for sub in ["sessions", "archived_sessions"] {
        let base = root.join(sub);
        if !base.is_dir() {
            continue;
        }
        let mut found = Vec::new();
        for entry in WalkDir::new(&base).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().is_some_and(|e| e == "jsonl") {
                found.push(p.to_path_buf());
            }
        }
        sort_paths(&mut found);
        all.extend(found);
    }
    all
}

fn extract_codex_usage(payload: &Map<String, Value>) -> Option<TokenUsage> {
    let usage = payload
        .get("info")
        .and_then(Value::as_object)
        .and_then(|info| info.get("last_token_usage").or_else(|| info.get("total_token_usage")))
        .and_then(Value::as_object)?;
    let input = usage.get("input_tokens").and_then(Value::as_i64);
    let output = usage.get("output_tokens").and_then(Value::as_i64);
    let cache_read = usage.get("cached_input_tokens").and_then(Value::as_i64);
    if input.is_none() && output.is_none() && cache_read.is_none() {
        None
    } else {
        Some(TokenUsage {
            input_tokens: input,
            output_tokens: output,
            cache_write_tokens: None,
            cache_read_tokens: cache_read,
        })
    }
}

/// Parse a Codex rollout JSONL file into an `Emit`.
pub fn parse_codex(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let agent = AGENT_CODEX;

    let session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut thread_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut model: Option<String> = None;
    let mut version: Option<String> = None;
    let mut originator: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut touch_seen = HashSet::new();
    let mut call_index: HashMap<String, usize> = HashMap::new();
    let mut prev_step_id: Option<String> = None;
    let mut native_seen = HashSet::new();
    let empty_map = Map::new();

    read_jsonl_records(path, &mut emit, |emit, rec| {
        let kind = rec
            .get("type")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string();
        let ts = parse_ts(rec.get("timestamp"));
        if let Some(t) = ts {
            if first_ts.is_none() {
                first_ts = Some(t);
            }
            last_ts = Some(t);
        }

        let payload = rec
            .get("payload")
            .and_then(Value::as_object)
            .unwrap_or(&empty_map);

        if kind == "session_meta" {
            if let Some(reported) = value_to_opt_str(payload.get("session_id"))
                .or_else(|| value_to_opt_str(payload.get("id")))
            {
                thread_id = Some(reported);
            }
            if let Some(v) = value_to_opt_str(payload.get("cwd")) {
                cwd = Some(v);
            }
            if let Some(v) = value_to_opt_str(payload.get("cli_version")) {
                version = Some(v);
            }
            if let Some(v) = value_to_opt_str(payload.get("originator")) {
                originator = Some(v);
            }
        } else if kind == "turn_context" {
            if let Some(m) = value_to_opt_str(payload.get("model")) {
                model = Some(m);
            }
            if let Some(c) = value_to_opt_str(payload.get("cwd")) {
                cwd = Some(c);
            }
        }

        let native_key = value_to_opt_str(rec.get("ordinal"));
        let replay = native_key
            .as_ref()
            .is_some_and(|k| native_seen.contains(k));
        let step_id = format!("{session_id}:{seq}");

        let inner = payload
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let role = payload
            .get("role")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if inner == "reasoning" || inner == "message" {
                    "assistant".to_string()
                } else {
                    "event".to_string()
                }
            });

        let output_info = if inner == "custom_tool_call_output" || inner == "function_call_output" {
            let txt = match payload.get("output") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => py_json_dumps(other),
                None => "null".to_string(),
            };
            let failed = looks_failed(Some(&txt));
            Some((txt, failed))
        } else {
            None
        };

        let (body, is_failed) = if inner == "message" {
            (blocks_text(payload.get("content")), false)
        } else if inner == "reasoning" {
            (
                blocks_text(payload.get("summary").or_else(|| payload.get("content"))),
                false,
            )
        } else if let Some((ref txt, failed)) = output_info
            && text_mode != TextMode::CompatPreview
        {
            (txt.clone(), failed)
        } else {
            (String::new(), false)
        };
        let (stored, length) = apply_text_policy(
            if body.is_empty() { None } else { Some(&body) },
            text_mode,
            &role,
            is_failed,
            emit,
        );
        let usage = if inner == "token_count" {
            extract_codex_usage(payload)
        } else {
            None
        };

        let full_kind = if inner.is_empty() {
            kind
        } else {
            format!("{kind}/{inner}")
        };

        emit.steps.push(StepRow {
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: agent.to_string(),
            seq,
            prev_step_id: prev_step_id.clone(),
            native_id: native_key.clone(),
            replay,
            role,
            kind: full_kind,
            ts,
            text_len: length,
            text: stored,
            usage,
        });
        prev_step_id = Some(step_id.clone());
        seq += 1;
        if let Some(nk) = native_key {
            native_seen.insert(nk);
        }

        if let Some((_, failed)) = output_info {
            if let Some(cid) = value_to_opt_str(payload.get("call_id"))
                && let Some(&target) = call_index.get(&cid)
            {
                emit.tool_calls[target].ok = Some(!failed);
            }
            return;
        }

        if inner != "custom_tool_call" && inner != "function_call" {
            return;
        }

        let name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let tool_class = classify_tool(Some(&name));
        let native_call = value_to_opt_str(payload.get("call_id"))
            .or_else(|| value_to_opt_str(payload.get("id")));
        let call_id = format!("{step_id}:{n_tools}");

        let raw_input = match payload.get("input") {
            Some(Value::String(s)) => s.clone(),
            Some(other) => py_json_dumps(other),
            None => "null".to_string(),
        };
        let tool_input = take_chars(&raw_input, 200_000);
        let (preview, _) = apply_text_policy(
            if tool_input.is_empty() {
                None
            } else {
                Some(tool_input)
            },
            text_mode,
            "tool",
            false,
            emit,
        );

        let status = payload.get("status").and_then(Value::as_str);
        let ok = match status {
            None | Some("in_progress") => None,
            Some(s) => Some(s == "completed"),
        };

        if let Some(ref nc) = native_call {
            call_index.insert(nc.clone(), emit.tool_calls.len());
        }
        emit.tool_calls.push(ToolCallRow {
            call_id: call_id.clone(),
            native_call_id: native_call,
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: agent.to_string(),
            tool_class: tool_class.to_string(),
            raw_tool: name,
            ts,
            ok,
            nested: false,
            arg_digest: digest(Some(tool_input), 16),
            arg_preview: preview,
        });
        n_tools += 1;

        for (found, op, how) in mine_paths(Some(tool_input), "unknown", 40, "prose") {
            add_touch(
                emit,
                Some(&found),
                &op,
                &how,
                Some(&call_id),
                Some(&step_id),
                &session_id,
                agent,
                ts,
                &mut touch_seen,
            );
        }

        if tool_class == "exec" {
            for (nested_idx, nested_name) in
                mine_js_tool_calls(Some(tool_input)).into_iter().enumerate()
            {
                emit.tool_calls.push(ToolCallRow {
                    call_id: format!("{call_id}:n{nested_idx}"),
                    native_call_id: None,
                    step_id: step_id.clone(),
                    session_id: session_id.clone(),
                    agent: agent.to_string(),
                    tool_class: classify_tool(Some(&nested_name)).to_string(),
                    raw_tool: nested_name,
                    ts,
                    ok: None,
                    nested: true,
                    arg_digest: None,
                    arg_preview: None,
                });
                n_tools += 1;
            }
        }
    })?;

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    let cli_version = version.map(|v| {
        let orig = originator.as_deref().unwrap_or("codex");
        format!("{orig} {v}")
    });

    let workspace_original = project.clone();
    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: agent.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title: None,
        started_at: first_ts,
        ended_at: last_ts,
        project,
        project_key,
        git_branch: None,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original,
    });

    Ok(emit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn failed_codex_tool_output_retains_head_and_tail_in_tiered_mode() {
        let mut f = NamedTempFile::new().unwrap();
        let head = "Exit code 1\nFAIL_HEAD_".repeat(200);
        let mid = "X".repeat(18_000);
        let tail = "_FAIL_TAIL".repeat(20);
        let out = format!("{head}{mid}{tail}");

        let call = serde_json::json!({
            "ordinal": 0,
            "timestamp": "2026-12-08T10:00:00Z",
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "name": "exec_command",
                "call_id": "c1",
                "input": {"cmd": "cargo test"}
            }
        });
        let output = serde_json::json!({
            "ordinal": 1,
            "timestamp": "2026-12-08T10:00:02Z",
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "call_id": "c1",
                "output": out
            }
        });
        writeln!(f, "{call}").unwrap();
        writeln!(f, "{output}").unwrap();

        let red = parse_codex(f.path(), TextMode::TieredRedacted).unwrap();
        assert_eq!(red.tool_calls[0].ok, Some(false));
        let stored = red.steps[1].text.as_deref().unwrap();
        assert!(stored.starts_with("Exit code 1\nFAIL_HEAD_"));
        assert!(stored.contains("\n...[truncated]...\n"));
        assert!(stored.ends_with("_FAIL_TAIL"));

        let compat = parse_codex(f.path(), TextMode::CompatPreview).unwrap();
        assert_eq!(compat.tool_calls[0].ok, Some(false));
        assert!(compat.steps[1].text.is_none());
        assert_eq!(compat.steps[1].text_len, 0);
    }
}
