//! Grok Build adapter (`~/.grok/sessions/<encoded-cwd>/<uuid>/`).
//! Precedence per session directory: non-empty `updates.jsonl` -> `chat_history.jsonl` -> `summary.json`.

use super::{
    AGENT_GROK, add_structured_arg_touches, add_touch, looks_failed_text, read_jsonl_records,
    resolve_relative, sort_paths, value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{classify_tool, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::parse_ts;
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Yield one authoritative transcript/summary file per Grok Build session directory under `root`.
#[must_use]
pub fn iter_grok(root: &Path) -> Vec<PathBuf> {
    let base = if root.join("sessions").is_dir() {
        root.join("sessions")
    } else {
        root.to_path_buf()
    };
    if !base.is_dir() {
        return Vec::new();
    }

    let mut dirs: HashSet<PathBuf> = HashSet::new();
    for entry in WalkDir::new(&base).max_depth(4).into_iter().flatten() {
        let p = entry.path();
        if p.is_file()
            && let Some(name) = p.file_name().and_then(|n| n.to_str())
            && matches!(
                name,
                "updates.jsonl" | "chat_history.jsonl" | "summary.json"
            )
            && let Some(parent) = p.parent()
        {
            dirs.insert(parent.to_path_buf());
        }
    }

    let mut chosen = Vec::new();
    for dir in dirs {
        let upd = dir.join("updates.jsonl");
        let chat = dir.join("chat_history.jsonl");
        let sum = dir.join("summary.json");
        if upd.is_file()
            && std::fs::metadata(&upd)
                .map(|m| m.len() > 0)
                .unwrap_or(false)
        {
            chosen.push(upd);
        } else if chat.is_file() {
            chosen.push(chat);
        } else if sum.is_file() {
            chosen.push(sum);
        } else if upd.is_file() {
            chosen.push(upd);
        }
    }
    sort_paths(&mut chosen);
    chosen
}

#[derive(Default)]
struct GrokMeta {
    title: Option<String>,
    model: Option<String>,
    cwd: Option<String>,
    started_at: Option<chrono::NaiveDateTime>,
    ended_at: Option<chrono::NaiveDateTime>,
}

fn read_json_object(path: &Path) -> Option<Map<String, Value>> {
    let text = super::read_capped_to_string(path, super::MAX_SESSION_FILE_BYTES).ok()?;
    match serde_json::from_str::<Value>(&text).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

fn load_grok_sibling_meta(session_dir: &Path) -> GrokMeta {
    let mut meta = GrokMeta::default();
    if let Some(sum) = read_json_object(&session_dir.join("summary.json")) {
        meta.title = value_to_opt_str(sum.get("generated_title"))
            .or_else(|| value_to_opt_str(sum.get("session_summary")));
        meta.model = value_to_opt_str(sum.get("current_model_id"));
        meta.started_at = parse_ts(sum.get("created_at"));
        meta.ended_at = parse_ts(sum.get("last_active_at").or_else(|| sum.get("updated_at")));
    }
    if let Some(ctx) = read_json_object(&session_dir.join("prompt_context.json")) {
        meta.cwd = value_to_opt_str(ctx.get("working_directory"));
    }
    if meta.cwd.is_none()
        && let Some(encoded_parent) = session_dir.parent().and_then(|p| p.file_name())
    {
        let dec = percent_decode_str(&encoded_parent.to_string_lossy())
            .decode_utf8_lossy()
            .into_owned();
        if dec.contains('/') || dec.contains('\\') {
            meta.cwd = Some(dec);
        }
    }
    meta
}

/// Text of one content block: a top-level `text`, or the ACP wrapper
/// `{"type":"content","content":{"type":"text","text":...}}` that tool call updates carry.
fn content_block_text(m: &Map<String, Value>) -> Option<String> {
    if let Some(t) = m.get("text").and_then(Value::as_str) {
        return Some(t.to_string());
    }
    match m.get("content") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(inner)) => content_block_text(inner),
        Some(Value::Array(items)) => {
            let parts: Vec<String> = items
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(s.clone()),
                    Value::Object(im) => content_block_text(im),
                    _ => None,
                })
                .collect();
            (!parts.is_empty()).then(|| parts.join("\n"))
        }
        _ => None,
    }
}

fn extract_content_text(val: Option<&Value>) -> String {
    let Some(val) = val else {
        return String::new();
    };
    match val {
        Value::String(s) => s.clone(),
        Value::Object(m) => content_block_text(m).unwrap_or_else(|| py_json_dumps(val)),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s.clone()),
                Value::Object(m) => content_block_text(m),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        other => py_json_dumps(other),
    }
}

fn extract_grok_usage(val: Option<&Value>) -> Option<TokenUsage> {
    let u = val.and_then(Value::as_object)?;
    let input = u
        .get("input_tokens")
        .or_else(|| u.get("prompt_tokens"))
        .and_then(Value::as_i64);
    let output = u
        .get("output_tokens")
        .or_else(|| u.get("completion_tokens"))
        .and_then(Value::as_i64);
    let cache_read = u
        .get("cache_read_tokens")
        .or_else(|| u.get("cached_prompt_tokens"))
        .and_then(Value::as_i64);
    let cache_write = u.get("cache_write_tokens").and_then(Value::as_i64);
    if input.is_none() && output.is_none() && cache_read.is_none() && cache_write.is_none() {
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
}

/// Parse a Grok Build session file (`updates.jsonl`, `chat_history.jsonl`, or `summary.json`).
pub fn parse_grok(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let session_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let raw_id = session_dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "session".to_string());
    let session_id = format!("grok:{raw_id}");
    let meta = load_grok_sibling_meta(session_dir);

    let mut emit = Emit::default();
    let mut first_ts = meta.started_at;
    let mut last_ts = meta.ended_at;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step_id: Option<String> = None;
    let mut touch_seen = HashSet::new();
    let mut call_index: HashMap<String, usize> = HashMap::new();

    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if fname == "updates.jsonl" {
        let mut pending_role: Option<String> = None;
        let mut pending_kind: Option<String> = None;
        let mut pending_text = String::new();
        let mut pending_ts: Option<chrono::NaiveDateTime> = None;
        let mut pending_usage: Option<TokenUsage> = None;

        let flush_chunk = |emit: &mut Emit,
                           role: &mut Option<String>,
                           kind: &mut Option<String>,
                           text: &mut String,
                           ts: &mut Option<chrono::NaiveDateTime>,
                           usage: &mut Option<TokenUsage>,
                           seq: &mut i64,
                           prev: &mut Option<String>| {
            let Some(r) = role.take() else {
                return;
            };
            let k = kind.take().unwrap_or_else(|| r.clone());
            let body = std::mem::take(text);
            let step_id = format!("{session_id}:{seq}");
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                &r,
                false,
                emit,
            );
            emit.steps.push(StepRow {
                model: None,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_GROK.to_string(),
                seq: *seq,
                prev_step_id: prev.clone(),
                native_id: None,
                replay: false,
                role: r,
                kind: k,
                ts: *ts,
                text_len: len,
                text: stored,
                usage: usage.take(),
            });
            *prev = Some(step_id);
            *seq += 1;
        };

        read_jsonl_records(path, &mut emit, |emit, rec| {
            let ts = parse_ts(rec.get("timestamp").or_else(|| rec.get("timestamp_us")));
            if let Some(t) = ts {
                if first_ts.is_none() || first_ts.is_some_and(|ft| t < ft) {
                    first_ts = Some(t);
                }
                if last_ts.is_none() || last_ts.is_some_and(|lt| t > lt) {
                    last_ts = Some(t);
                }
            }

            let params = rec.get("params").and_then(Value::as_object);
            let upd = params
                .and_then(|p| p.get("update"))
                .and_then(Value::as_object);
            let Some(upd) = upd else {
                return;
            };
            let kind = upd
                .get("sessionUpdate")
                .or_else(|| upd.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("update");
            let turn_usage = extract_grok_usage(
                upd.get("_meta")
                    .and_then(|m| m.get("usage"))
                    .or_else(|| upd.get("usage")),
            );

            match kind {
                "user_message_chunk" | "agent_message_chunk" | "agent_thought_chunk" => {
                    let role = if kind == "user_message_chunk" {
                        "user"
                    } else {
                        "assistant"
                    };
                    let txt = extract_content_text(upd.get("content"));
                    if pending_role.as_deref() == Some(role)
                        && pending_kind.as_deref() == Some(kind)
                    {
                        pending_text.push_str(&txt);
                        if pending_ts.is_none() {
                            pending_ts = ts;
                        }
                        if turn_usage.is_some() {
                            pending_usage = turn_usage;
                        }
                    } else {
                        flush_chunk(
                            emit,
                            &mut pending_role,
                            &mut pending_kind,
                            &mut pending_text,
                            &mut pending_ts,
                            &mut pending_usage,
                            &mut seq,
                            &mut prev_step_id,
                        );
                        pending_role = Some(role.to_string());
                        pending_kind = Some(kind.to_string());
                        pending_text = txt;
                        pending_ts = ts;
                        pending_usage = turn_usage;
                    }
                }
                "tool_call" | "tool_call_update" => {
                    flush_chunk(
                        emit,
                        &mut pending_role,
                        &mut pending_kind,
                        &mut pending_text,
                        &mut pending_ts,
                        &mut pending_usage,
                        &mut seq,
                        &mut prev_step_id,
                    );
                    let raw_tool =
                        value_to_opt_str(upd.get("title").or_else(|| upd.get("toolName")))
                            .or_else(|| value_to_opt_str(upd.get("kind")))
                            .unwrap_or_else(|| "tool".to_string());
                    let status = upd.get("status").and_then(Value::as_str);
                    let failed = status.is_some_and(|s| s == "failed" || s == "error");
                    let body = extract_content_text(upd.get("content"));
                    let step_id = format!("{session_id}:{seq}");
                    let (stored, len) = apply_text_policy(
                        if body.is_empty() { None } else { Some(&body) },
                        text_mode,
                        "tool",
                        failed,
                        emit,
                    );
                    emit.steps.push(StepRow {
                        model: None,
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_GROK.to_string(),
                        seq,
                        prev_step_id: prev_step_id.clone(),
                        native_id: value_to_opt_str(upd.get("toolCallId")),
                        replay: false,
                        role: "tool".to_string(),
                        kind: kind.to_string(),
                        ts,
                        text_len: len,
                        text: stored,
                        usage: turn_usage,
                    });
                    prev_step_id = Some(step_id.clone());
                    seq += 1;

                    let native_call = value_to_opt_str(upd.get("toolCallId"));
                    let ok = match status {
                        Some("completed") => Some(true),
                        Some("failed" | "error") => Some(false),
                        _ => None,
                    };
                    if let Some(ref nc) = native_call
                        && let Some(&existing) = call_index.get(nc)
                    {
                        if ok.is_some() {
                            emit.tool_calls[existing].ok = ok;
                        }
                    } else {
                        let tclass = classify_tool(Some(&raw_tool));
                        let args_val = upd.get("rawInput").unwrap_or(&Value::Null);
                        let args_str = py_json_dumps(args_val);
                        let args_slice = take_chars(&args_str, 200_000);
                        let (preview, _) = apply_text_policy(
                            if args_slice.is_empty() {
                                None
                            } else {
                                Some(args_slice)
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
                            agent: AGENT_GROK.to_string(),
                            tool_class: tclass.to_string(),
                            raw_tool,
                            ts,
                            ok,
                            nested: false,
                            arg_digest: digest(Some(args_slice), 16),
                            arg_preview: preview,
                        });
                        n_tools += 1;
                        add_structured_arg_touches(
                            args_val,
                            crate::paths::class_op(tclass),
                            Some(&call_id),
                            Some(&step_id),
                            &session_id,
                            AGENT_GROK,
                            ts,
                            emit,
                            &mut touch_seen,
                        );
                        let how = if tclass == "exec" { "shell" } else { "prose" };
                        for (found, op, m) in mine_paths(Some(args_slice), "unknown", 40, how) {
                            add_touch(
                                emit,
                                Some(&found),
                                &op,
                                &m,
                                Some(&call_id),
                                Some(&step_id),
                                &session_id,
                                AGENT_GROK,
                                ts,
                                &mut touch_seen,
                            );
                        }
                    }
                }
                _ => {
                    flush_chunk(
                        emit,
                        &mut pending_role,
                        &mut pending_kind,
                        &mut pending_text,
                        &mut pending_ts,
                        &mut pending_usage,
                        &mut seq,
                        &mut prev_step_id,
                    );
                    let summary =
                        value_to_opt_str(upd.get("event_name")).unwrap_or_else(|| kind.to_string());
                    let step_id = format!("{session_id}:{seq}");
                    let (stored, len) =
                        apply_text_policy(Some(&summary), text_mode, "event", false, emit);
                    emit.steps.push(StepRow {
                        model: None,
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_GROK.to_string(),
                        seq,
                        prev_step_id: prev_step_id.clone(),
                        native_id: None,
                        replay: false,
                        role: "event".to_string(),
                        kind: kind.to_string(),
                        ts,
                        text_len: len,
                        text: stored,
                        usage: turn_usage,
                    });
                    prev_step_id = Some(step_id);
                    seq += 1;
                }
            }
        })?;
        flush_chunk(
            &mut emit,
            &mut pending_role,
            &mut pending_kind,
            &mut pending_text,
            &mut pending_ts,
            &mut pending_usage,
            &mut seq,
            &mut prev_step_id,
        );
    } else if fname == "chat_history.jsonl" {
        read_jsonl_records(path, &mut emit, |emit, rec| {
            let role = rec
                .get("type")
                .or_else(|| rec.get("role"))
                .and_then(Value::as_str)
                .unwrap_or("event")
                .to_string();
            let body = extract_content_text(rec.get("content"));
            let ts = parse_ts(rec.get("timestamp"));
            if let Some(t) = ts {
                if first_ts.is_none() {
                    first_ts = Some(t);
                }
                last_ts = Some(t);
            }
            let failed = role == "tool" && looks_failed_text(Some(&body));
            let step_id = format!("{session_id}:{seq}");
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                &role,
                failed,
                emit,
            );
            emit.steps.push(StepRow {
                model: None,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_GROK.to_string(),
                seq,
                prev_step_id: prev_step_id.clone(),
                native_id: None,
                replay: false,
                role: role.clone(),
                kind: format!("chat_history/{role}"),
                ts,
                text_len: len,
                text: stored,
                usage: None,
            });
            prev_step_id = Some(step_id.clone());
            seq += 1;

            if role == "user" || role == "assistant" {
                for (found, op, m) in mine_paths(Some(&body), "unknown", 20, "prose") {
                    add_touch(
                        emit,
                        Some(&found),
                        &op,
                        &m,
                        None,
                        Some(&step_id),
                        &session_id,
                        AGENT_GROK,
                        ts,
                        &mut touch_seen,
                    );
                }
            }
        })?;
    } else if let Some(ref title) = meta.title {
        let step_id = format!("{session_id}:0");
        let (stored, len) = apply_text_policy(Some(title), text_mode, "system", false, &mut emit);
        emit.steps.push(StepRow {
            model: None,
            step_id,
            session_id: session_id.clone(),
            agent: AGENT_GROK.to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "system".to_string(),
            kind: "summary".to_string(),
            ts: first_ts,
            text_len: len,
            text: stored,
            usage: None,
        });
        seq = 1;
    }

    let project = meta.cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    emit.sessions.push(SessionRow {
        // Grok Build records no parent/child link between sessions, so each session is its own thread.
        thread_id: Some(session_id.clone()),
        session_id,
        agent: AGENT_GROK.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title: meta.title,
        started_at: first_ts,
        ended_at: last_ts,
        project: project.clone(),
        project_key,
        git_branch: None,
        model: meta.model,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn content_text_reads_acp_nested_tool_output() {
        let nested = json!([
            {"type": "content", "content": {"type": "text", "text": "line one"}},
            {"type": "content", "content": {"type": "text", "text": "line two"}}
        ]);
        assert_eq!(extract_content_text(Some(&nested)), "line one\nline two");
        let single = json!({"type": "content", "content": {"type": "text", "text": "solo"}});
        assert_eq!(extract_content_text(Some(&single)), "solo");
        // Older flat shapes keep working.
        assert_eq!(
            extract_content_text(Some(&json!({"type": "text", "text": "flat"}))),
            "flat"
        );
        assert_eq!(
            extract_content_text(Some(&json!([{"text": "a"}, "b"]))),
            "a\nb"
        );
        assert_eq!(extract_content_text(Some(&json!("ok"))), "ok");
    }

    #[test]
    fn tool_call_update_step_carries_nested_output_and_prefixed_thread() {
        let dir = tempfile::tempdir().unwrap();
        let sess = dir
            .path()
            .join("sessions")
            .join("%2Fwork%2Frepo")
            .join("abc-123");
        std::fs::create_dir_all(&sess).unwrap();
        let upd = sess.join("updates.jsonl");
        std::fs::write(
            &upd,
            concat!(
                r#"{"timestamp":1797505204,"params":{"update":{"sessionUpdate":"tool_call","toolCallId":"c1","title":"Read","status":"pending","rawInput":{"file_path":"/work/repo/a.rs"}}}}"#,
                "\n",
                r#"{"timestamp":1797505205,"params":{"update":{"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","content":[{"type":"content","content":{"type":"text","text":"fn a() {}"}}]}}}"#,
                "\n"
            ),
        )
        .unwrap();
        let emit = parse_grok(&upd, TextMode::Raw).unwrap();
        let update_step = emit
            .steps
            .iter()
            .find(|s| s.kind == "tool_call_update")
            .unwrap();
        assert_eq!(update_step.text.as_deref(), Some("fn a() {}"));
        assert_eq!(update_step.text_len, 9);
        let s = &emit.sessions[0];
        assert_eq!(s.session_id, "grok:abc-123");
        assert_eq!(s.thread_id.as_deref(), Some("grok:abc-123"));
    }
}
