//! Factory Droid adapter (`~/.factory/sessions/<workspace-slug>/<uuid>.jsonl` + `.settings.json`).

use super::{
    AGENT_DROID, add_structured_arg_touches, add_touch, looks_failed_text, read_jsonl_records,
    resolve_relative, sort_paths, strip_transcript_ext, value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{classify_tool, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::parse_ts;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Yield Factory Droid session `.jsonl` files under `root`.
#[must_use]
pub fn iter_droid(root: &Path) -> Vec<PathBuf> {
    let base = if root.join("sessions").is_dir() {
        root.join("sessions")
    } else {
        root.to_path_buf()
    };
    if !base.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(&base).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().is_some_and(|e| e == "jsonl") {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

fn load_droid_settings(jsonl_path: &Path) -> (Option<String>, Option<TokenUsage>) {
    let settings_path = jsonl_path.with_extension("settings.json");
    let Ok(text) = super::read_capped_to_string(&settings_path, super::MAX_SIDECAR_FILE_BYTES)
    else {
        return (None, None);
    };
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text) else {
        return (None, None);
    };
    let model = value_to_opt_str(obj.get("model"));
    let usage = obj
        .get("tokenUsage")
        .or_else(|| obj.get("inclusiveTokenUsage"))
        .and_then(Value::as_object)
        .and_then(|u| {
            let input = u.get("inputTokens").and_then(Value::as_i64);
            let output = u.get("outputTokens").and_then(Value::as_i64);
            let cache_write = u.get("cacheCreationTokens").and_then(Value::as_i64);
            let cache_read = u.get("cacheReadTokens").and_then(Value::as_i64);
            if input.is_none() && output.is_none() && cache_write.is_none() && cache_read.is_none()
            {
                None
            } else {
                Some(TokenUsage {
                    input_tokens: input,
                    output_tokens: output,
                    cache_write_tokens: cache_write,
                    cache_read_tokens: cache_read,
                    cost_usd: None,
                    cost_source: None,
                })
            }
        });
    (model, usage)
}

/// Parse a Factory Droid JSONL file into an `Emit`.
pub fn parse_droid(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let stem = strip_transcript_ext(path);
    let session_id = format!("droid:{stem}");
    let (settings_model, settings_usage) = load_droid_settings(path);

    let mut thread_id: Option<String> = None;
    let mut title: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step_id: Option<String> = None;
    let mut touch_seen = HashSet::new();
    let mut call_index: HashMap<String, usize> = HashMap::new();

    read_jsonl_records(path, &mut emit, |emit, rec| {
        let kind = rec
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let ts = parse_ts(rec.get("timestamp"));
        if let Some(t) = ts {
            if first_ts.is_none() {
                first_ts = Some(t);
            }
            last_ts = Some(t);
        }

        if kind == "session_start" {
            if let Some(id) = value_to_opt_str(rec.get("id")) {
                thread_id = Some(id);
            }
            if let Some(t) = value_to_opt_str(rec.get("title")) {
                title = Some(t);
            }
            if let Some(c) = value_to_opt_str(rec.get("cwd")) {
                cwd = Some(c);
            }
            return;
        }

        let step_id = format!("{session_id}:{seq}");
        let native_id = value_to_opt_str(rec.get("id"));

        if kind == "compaction_state" {
            let txt = rec.get("summaryText").and_then(Value::as_str).unwrap_or("");
            let (stored, len) = apply_text_policy(
                if txt.is_empty() { None } else { Some(txt) },
                text_mode,
                "system",
                false,
                emit,
            );
            emit.steps.push(StepRow {
                model: None,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_DROID.to_string(),
                seq,
                prev_step_id: prev_step_id.clone(),
                native_id,
                replay: false,
                role: "system".to_string(),
                kind: "compaction_state".to_string(),
                ts,
                text_len: len,
                text: stored,
                usage: None,
            });
            prev_step_id = Some(step_id);
            seq += 1;
            return;
        }

        if kind != "message" {
            return;
        }

        let Some(msg) = rec.get("message").and_then(Value::as_object) else {
            return;
        };
        let role = msg
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("event")
            .to_string();

        let mut text_parts = Vec::new();
        let mut tool_uses: Vec<&Map<String, Value>> = Vec::new();
        let mut has_failed_tool_result = false;
        let mut step_role = role.clone();

        match msg.get("content") {
            Some(Value::String(s)) if !s.is_empty() => text_parts.push(s.clone()),
            Some(Value::Array(arr)) => {
                for blk in arr {
                    let Some(b) = blk.as_object() else {
                        continue;
                    };
                    match b.get("type").and_then(Value::as_str).unwrap_or("") {
                        "text" | "thinking" => {
                            let s = b
                                .get("text")
                                .and_then(Value::as_str)
                                .or_else(|| b.get("thinking").and_then(Value::as_str))
                                .unwrap_or("");
                            if !s.is_empty() {
                                text_parts.push(s.to_string());
                            }
                        }
                        "tool_use" => tool_uses.push(b),
                        "tool_result" => {
                            step_role = "tool".to_string();
                            let body = match b.get("content") {
                                Some(Value::String(s)) => s.clone(),
                                Some(other) => py_json_dumps(other),
                                None => String::new(),
                            };
                            let err = b.get("is_error").and_then(Value::as_bool) == Some(true)
                                || looks_failed_text(Some(&body));
                            if err {
                                has_failed_tool_result = true;
                            }
                            if let Some(tid) = value_to_opt_str(b.get("tool_use_id"))
                                && let Some(&idx) = call_index.get(&tid)
                            {
                                emit.tool_calls[idx].ok = Some(!err);
                            }
                            if !body.is_empty() {
                                text_parts.push(body);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        let body = text_parts.join("\n");
        let (stored, len) = apply_text_policy(
            if body.is_empty() { None } else { Some(&body) },
            text_mode,
            &step_role,
            has_failed_tool_result,
            emit,
        );
        emit.steps.push(StepRow {
            model: None,
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: AGENT_DROID.to_string(),
            seq,
            prev_step_id: prev_step_id.clone(),
            native_id,
            replay: false,
            role: step_role.clone(),
            kind: if tool_uses.is_empty() {
                format!("message/{step_role}")
            } else {
                "message/tool_use".to_string()
            },
            ts,
            text_len: len,
            text: stored,
            usage: None,
        });
        prev_step_id = Some(step_id.clone());
        seq += 1;

        for tu in tool_uses {
            let raw_name = tu
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_string();
            let tclass = classify_tool(Some(&raw_name));
            let native_call = value_to_opt_str(tu.get("id"));
            let input_val = tu.get("input").unwrap_or(&Value::Null);
            let input_str = py_json_dumps(input_val);
            let input_slice = take_chars(&input_str, 200_000);
            let (preview, _) = apply_text_policy(
                if input_slice.is_empty() {
                    None
                } else {
                    Some(input_slice)
                },
                text_mode,
                "tool",
                false,
                emit,
            );
            let call_id = format!("{step_id}:{n_tools}");
            if let Some(ref nc) = native_call {
                call_index.insert(nc.clone(), emit.tool_calls.len());
            }
            emit.tool_calls.push(ToolCallRow {
                call_id: call_id.clone(),
                native_call_id: native_call,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_DROID.to_string(),
                tool_class: tclass.to_string(),
                raw_tool: raw_name,
                ts,
                ok: None,
                nested: false,
                arg_digest: digest(Some(input_slice), 16),
                arg_preview: preview,
            });
            n_tools += 1;

            let op_hint = if tclass == "read" || tclass == "search" {
                "read"
            } else if tclass == "edit" || tclass == "write" {
                "edit"
            } else {
                "unknown"
            };
            add_structured_arg_touches(
                input_val,
                op_hint,
                Some(&call_id),
                Some(&step_id),
                &session_id,
                AGENT_DROID,
                ts,
                emit,
                &mut touch_seen,
            );
            let how = if tclass == "exec" { "shell" } else { "prose" };
            for (found, op, m) in mine_paths(Some(input_slice), "unknown", 40, how) {
                add_touch(
                    emit,
                    Some(&found),
                    &op,
                    &m,
                    Some(&call_id),
                    Some(&step_id),
                    &session_id,
                    AGENT_DROID,
                    ts,
                    &mut touch_seen,
                );
            }
        }
    })?;

    if let Some(usage) = settings_usage
        && let Some(last_step) = emit.steps.last_mut()
    {
        last_step.usage = Some(usage);
    }

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: AGENT_DROID.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at: first_ts,
        ended_at: last_ts,
        project: project.clone(),
        project_key,
        git_branch: None,
        model: settings_model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: None,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original: project,
    });
    Ok(emit)
}
