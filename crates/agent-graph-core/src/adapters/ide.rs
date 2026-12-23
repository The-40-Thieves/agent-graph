//! Connectors for IDE-integrated and terminal coding agents:
//! VS Code Copilot Chat, Cline / Roo Code / Kilo Code, Windsurf, Aider, and Zed.

use super::{
    AGENT_AIDER, AGENT_CLINE, AGENT_VSCODE_COPILOT, AGENT_WINDSURF, AGENT_ZED, ReadOnlySqlite,
    add_structured_arg_touches, add_touch, blocks_text, epoch_num_to_naive, looks_failed_text,
    read_jsonl_records, resolve_relative, sort_paths, sqlite_table_columns, strip_transcript_ext,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{class_op, classify_tool, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest, redact_with_findings};
use crate::timestamp::{parse_ts, parse_ts_str};
use chrono::NaiveDateTime;
use percent_encoding::percent_decode_str;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MAX_ZED_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    "Cache",
    "CachedData",
    "node_modules",
    ".git",
    "target",
    ".venv",
    "dist",
];

fn is_skip_entry(entry: &walkdir::DirEntry) -> bool {
    entry
        .file_name()
        .to_str()
        .is_some_and(|name| SKIP_DIRS.iter().any(|s| name.eq_ignore_ascii_case(s)))
}

fn short_path_hash(path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.to_string_lossy().as_bytes());
    crate::hex_lower(&hasher.finalize())
        .chars()
        .take(12)
        .collect()
}

fn opt_redacted_title(raw: Option<&str>, mode: TextMode, emit: &mut Emit) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let cleaned = if mode == TextMode::Raw {
        trimmed.to_string()
    } else {
        let (redacted, hits, findings) = redact_with_findings(trimmed);
        emit.note_redactions(hits);
        emit.note_findings(findings);
        redacted
    };
    let clipped = take_chars(cleaned.trim(), 200).to_string();
    if clipped.is_empty() {
        None
    } else {
        Some(clipped)
    }
}

fn decode_file_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("file:///") {
        let decoded = percent_decode_str(rest).decode_utf8_lossy();
        let candidate = if decoded.as_bytes().get(1) == Some(&b':')
            && decoded
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
        {
            decoded.into_owned()
        } else {
            format!("/{decoded}")
        };
        return normalize_path(Some(&candidate));
    }
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let decoded = percent_decode_str(rest).decode_utf8_lossy();
        let norm = if decoded.starts_with('/')
            && decoded
                .as_bytes()
                .get(1)
                .is_some_and(u8::is_ascii_alphabetic)
            && decoded.as_bytes().get(2) == Some(&b':')
        {
            &decoded[1..]
        } else {
            decoded.as_ref()
        };
        return normalize_path(Some(norm));
    }
    let candidate = if trimmed.starts_with('/')
        && trimmed
            .as_bytes()
            .get(1)
            .is_some_and(u8::is_ascii_alphabetic)
        && trimmed.as_bytes().get(2) == Some(&b':')
    {
        &trimmed[1..]
    } else {
        trimmed
    };
    normalize_path(Some(candidate))
}

/// The Zed and IDE files have always been read with invalid UTF-8 replaced; their cap is small
/// enough that the replacement's extra copy stays cheap.
fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    let bytes = super::read_capped_bytes(path, max_bytes)?;
    Ok(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

const MAX_VSCODE_PATCH_ARRAY_LEN: usize = 65_536;

fn apply_vscode_array_delta(arr: &mut Vec<Value>, val: &Value, insert_idx: Option<usize>) {
    let items: &[Value] = val
        .as_array()
        .map_or(std::slice::from_ref(val), Vec::as_slice);
    if arr.len().saturating_add(items.len()) > MAX_VSCODE_PATCH_ARRAY_LEN {
        return;
    }
    match insert_idx {
        Some(i) => {
            if i > MAX_VSCODE_PATCH_ARRAY_LEN {
                return;
            }
            let pos = i.min(arr.len());
            arr.splice(pos..pos, items.iter().cloned());
        }
        None => arr.extend(items.iter().cloned()),
    }
}

fn apply_vscode_patch(
    root: &mut Value,
    k_path: &[Value],
    val: &Value,
    kind: u64,
    insert_idx: Option<usize>,
) {
    if k_path.is_empty() {
        return;
    }
    let mut cur = root;
    for seg in &k_path[..k_path.len() - 1] {
        match (cur, seg) {
            (Value::Object(map), Value::String(key)) => {
                cur = map
                    .entry(key.clone())
                    .or_insert_with(|| Value::Object(Default::default()));
            }
            (Value::Array(arr), Value::Number(num)) => {
                let Some(idx) = num.as_u64().and_then(|u| usize::try_from(u).ok()) else {
                    return;
                };
                if idx >= arr.len() {
                    return;
                }
                cur = &mut arr[idx];
            }
            _ => return,
        }
    }
    let last = &k_path[k_path.len() - 1];
    match (cur, last) {
        (Value::Object(map), Value::String(key)) => {
            if kind == 2 {
                let entry = map
                    .entry(key.clone())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !entry.is_array() {
                    *entry = Value::Array(Vec::new());
                }
                if let Some(arr) = entry.as_array_mut() {
                    apply_vscode_array_delta(arr, val, insert_idx);
                }
            } else {
                map.insert(key.clone(), val.clone());
            }
        }
        (Value::Array(arr), Value::Number(num)) => {
            let Some(idx) = num.as_u64().and_then(|u| usize::try_from(u).ok()) else {
                return;
            };
            if kind == 2 {
                if idx < arr.len()
                    && let Some(sub) = arr[idx].as_array_mut()
                {
                    apply_vscode_array_delta(sub, val, insert_idx);
                }
            } else if idx < arr.len() {
                arr[idx] = val.clone();
            } else if idx == arr.len() && arr.len() < MAX_VSCODE_PATCH_ARRAY_LEN {
                arr.push(val.clone());
            }
        }
        _ => {}
    }
}

fn extract_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn extract_opt_i64(obj: Option<&Value>, keys: &[&str]) -> Option<i64> {
    let map = obj?.as_object()?;
    for key in keys {
        if let Some(n) = map.get(*key).and_then(Value::as_i64) {
            return Some(n);
        }
    }
    None
}

fn extract_opt_f64(obj: Option<&Value>, keys: &[&str]) -> Option<f64> {
    let map = obj?.as_object()?;
    for key in keys {
        if let Some(n) = map
            .get(*key)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
        {
            return Some(n);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn push_step_with_tool(
    emit: &mut Emit,
    session_id: &str,
    agent: &str,
    seq: &mut i64,
    prev_step_id: &mut Option<String>,
    ts: Option<NaiveDateTime>,
    role: &str,
    kind: &str,
    text: Option<&str>,
    usage: Option<TokenUsage>,
    text_mode: TextMode,
) -> String {
    let step_id = format!("{session_id}:{}", *seq);
    let (stored, len) = apply_text_policy(text, text_mode, role, false, emit);
    emit.steps.push(StepRow {
        model: None,
        step_id: step_id.clone(),
        session_id: session_id.to_string(),
        agent: agent.to_string(),
        seq: *seq,
        prev_step_id: prev_step_id.clone(),
        native_id: None,
        replay: false,
        role: role.to_string(),
        kind: kind.to_string(),
        ts,
        text_len: len,
        text: stored,
        usage,
    });
    *prev_step_id = Some(step_id.clone());
    *seq += 1;
    step_id
}

#[allow(clippy::too_many_arguments)]
fn record_tool_call(
    emit: &mut Emit,
    touch_seen: &mut HashSet<(String, String)>,
    session_id: &str,
    agent: &str,
    step_id: &str,
    call_idx: usize,
    raw_tool: &str,
    native_call_id: Option<String>,
    args: Option<&Value>,
    arg_preview_raw: Option<&str>,
    ok: Option<bool>,
    ts: Option<NaiveDateTime>,
    text_mode: TextMode,
) {
    let tool_class = classify_tool(Some(raw_tool));
    let call_id = format!("{step_id}:t{call_idx}");
    let fallback_args = args.map(py_json_dumps);
    let preview_src = arg_preview_raw.or(fallback_args.as_deref());
    let is_failed = ok == Some(false);
    let (arg_preview, _) = apply_text_policy(preview_src, text_mode, "tool", is_failed, emit);

    emit.tool_calls.push(ToolCallRow {
        call_id: call_id.clone(),
        native_call_id,
        step_id: step_id.to_string(),
        session_id: session_id.to_string(),
        agent: agent.to_string(),
        tool_class: tool_class.to_string(),
        raw_tool: raw_tool.to_string(),
        ts,
        ok,
        nested: false,
        arg_digest: digest(preview_src, 16),
        arg_preview,
    });

    if let Some(arg_val) = args {
        add_structured_arg_touches(
            arg_val,
            class_op(tool_class),
            Some(&call_id),
            Some(step_id),
            session_id,
            agent,
            ts,
            emit,
            touch_seen,
        );
    }
    // A shell call's paths come from its command line alone: its other arguments, such as
    // Windsurf's `Cwd`, name a working directory, not a file the command touched.
    let shell_command = (tool_class == "shell")
        .then(|| {
            args.and_then(|a| {
                ["CommandLine", "command", "cmd"]
                    .into_iter()
                    .find_map(|k| a.get(k).and_then(Value::as_str))
            })
        })
        .flatten();
    if let Some(raw_text) = shell_command.or(preview_src) {
        let how_src = if tool_class == "shell" {
            "shell"
        } else {
            "prose"
        };
        for (found, op, how) in mine_paths(Some(raw_text), class_op(tool_class), 15, how_src) {
            add_touch(
                emit,
                Some(&found),
                &op,
                &how,
                Some(&call_id),
                Some(step_id),
                session_id,
                agent,
                ts,
                touch_seen,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// VS Code Copilot Chat (`User/workspaceStorage/*/chatSessions/*.json|jsonl`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_vscode_copilot(root: &Path) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for entry in WalkDir::new(root)
        .max_depth(6)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_skip_entry(e))
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext_ok = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "json" || e == "jsonl");
        if !ext_ok {
            continue;
        }
        let parent_name = p
            .parent()
            .and_then(|d| d.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let is_chat_dir = matches!(
            parent_name,
            "chatSessions" | "chatEditingSessions" | "emptyWindowChatSessions"
        );
        let root_itself_chat = p.parent().is_some_and(|d| d == root)
            && p.file_name().and_then(|n| n.to_str()) != Some("workspace.json");
        if (is_chat_dir || root_itself_chat) && seen.insert(p.to_path_buf()) {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

fn read_vscode_workspace_folder(chat_file: &Path) -> Option<String> {
    let ws_json = chat_file.parent()?.parent()?.join("workspace.json");
    let raw = super::read_capped_to_string(&ws_json, super::MAX_SIDECAR_FILE_BYTES).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let uri = val
        .get("folder")
        .or_else(|| val.get("workspace"))
        .and_then(Value::as_str)?;
    decode_file_uri(uri)
}

pub fn parse_vscode_copilot(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let agent = AGENT_VSCODE_COPILOT;
    let stem = strip_transcript_ext(path);
    let mut raw_id = if stem.is_empty() {
        short_path_hash(path)
    } else {
        stem.clone()
    };

    let raw_str = read_bounded_utf8_file(path, MAX_ZED_DECOMPRESSED_BYTES)?;
    let mut snapshot: Value = if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
        // VS Code incremental JSONL writes kind=0 initial snapshot + kind=1/2 path updates & appends.
        let mut snap = Value::Object(serde_json::Map::new());
        let mut fallback_reqs: Vec<Value> = Vec::new();
        for line in raw_str.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
                emit.bad_lines += 1;
                continue;
            };
            let kind = obj.get("kind").and_then(Value::as_u64);
            match kind {
                Some(0) => {
                    if let Some(v) = obj.get("v")
                        && v.is_object()
                    {
                        snap = v.clone();
                    }
                }
                Some(k @ (1 | 2)) => {
                    if let (Some(Value::Array(k_path)), Some(v)) = (obj.get("k"), obj.get("v")) {
                        let insert_idx = if k == 2 {
                            match obj.get("i") {
                                None => None,
                                Some(iv) => {
                                    let Some(idx) =
                                        iv.as_u64().and_then(|u| usize::try_from(u).ok())
                                    else {
                                        continue;
                                    };
                                    Some(idx)
                                }
                            }
                        } else {
                            None
                        };
                        apply_vscode_patch(&mut snap, k_path, v, k, insert_idx);
                    }
                }
                _ => {
                    if let Some(r) = obj.get("requests").and_then(Value::as_array) {
                        fallback_reqs.extend(r.iter().cloned());
                    } else if obj.contains_key("message") && obj.contains_key("response") {
                        fallback_reqs.push(Value::Object(obj));
                    }
                }
            }
        }
        if !fallback_reqs.is_empty()
            && let Some(map) = snap.as_object_mut()
        {
            let entry = map
                .entry("requests".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = entry.as_array_mut() {
                arr.extend(fallback_reqs);
            }
        }
        snap
    } else {
        serde_json::from_str(&raw_str).unwrap_or_else(|_| {
            emit.bad_lines += 1;
            Value::Null
        })
    };

    if let Some(sid) = extract_str(snapshot.get("sessionId")) {
        raw_id = sid;
    }
    let session_id = format!("vscode-copilot:{raw_id}");
    let thread_id = Some(raw_id.clone());
    let title = opt_redacted_title(
        extract_str(snapshot.get("customTitle"))
            .or_else(|| extract_str(snapshot.get("title")))
            .as_deref(),
        text_mode,
        &mut emit,
    );
    let project = read_vscode_workspace_folder(path).or_else(|| {
        extract_str(snapshot.get("workspace"))
            .or_else(|| extract_str(snapshot.get("cwd")))
            .and_then(|s| decode_file_uri(&s))
    });
    let mut started_at = parse_ts(snapshot.get("creationDate"));
    let mut ended_at = parse_ts(snapshot.get("lastMessageDate")).or(started_at);
    let mut model = extract_str(snapshot.get("modelId"));

    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step_id: Option<String> = None;
    let mut touch_seen = HashSet::new();

    if let Some(requests) = snapshot.get_mut("requests").and_then(Value::as_array_mut) {
        for req in requests {
            let req_ts = parse_ts(req.get("timestamp")).or(started_at);
            if let Some(t) = req_ts {
                if started_at.is_none() || started_at.is_some_and(|cur| t < cur) {
                    started_at = Some(t);
                }
                if ended_at.is_none() || ended_at.is_some_and(|cur| t > cur) {
                    ended_at = Some(t);
                }
            }
            if model.is_none() {
                model = extract_str(req.get("modelId"));
            }

            let user_text = extract_str(req.get("message").and_then(|m| m.get("text")))
                .or_else(|| extract_str(req.get("message")));
            let user_step_id = if user_text.is_some() {
                Some(push_step_with_tool(
                    &mut emit,
                    &session_id,
                    agent,
                    &mut seq,
                    &mut prev_step_id,
                    req_ts,
                    "user",
                    "user",
                    user_text.as_deref(),
                    None,
                    text_mode,
                ))
            } else {
                None
            };

            // Attached file variables count as observed reads.
            if let Some(vars) = req
                .get("variableData")
                .and_then(|vd| vd.get("variables"))
                .and_then(Value::as_array)
            {
                for var in vars {
                    let uri = var
                        .get("value")
                        .and_then(|v| v.get("uri").or_else(|| v.get("path")).or(Some(v)))
                        .and_then(Value::as_str);
                    if let Some(u) = uri
                        && let Some(norm) = decode_file_uri(u)
                    {
                        add_touch(
                            &mut emit,
                            Some(&norm),
                            "read",
                            "tool_arg",
                            None,
                            user_step_id.as_deref(),
                            &session_id,
                            agent,
                            req_ts,
                            &mut touch_seen,
                        );
                    }
                }
            }

            struct PendingVsTool {
                raw_tool: String,
                native_cid: Option<String>,
                args: Option<Value>,
                ok: Option<bool>,
            }
            let mut asst_chunks: Vec<String> = Vec::new();
            let mut pending_tools: Vec<PendingVsTool> = Vec::new();
            let mut edit_paths: Vec<String> = Vec::new();

            if let Some(resp) = req.get("response").and_then(Value::as_array) {
                for part in resp {
                    let kind = part.get("kind").and_then(Value::as_str).unwrap_or("");
                    match kind {
                        "toolInvocationSerialized" | "prepareToolInvocation" => {
                            let raw_tool = extract_str(part.get("toolId"))
                                .or_else(|| extract_str(part.get("toolName")))
                                .unwrap_or_else(|| kind.to_string());
                            let native_cid = extract_str(part.get("toolCallId"));
                            // `isComplete` reflects completion state, not outcome; only record `ok`
                            // when explicit success/error metadata is present.
                            let ok = if part.get("isError").and_then(Value::as_bool) == Some(true)
                                || part.get("error").is_some_and(|e| !e.is_null())
                            {
                                Some(false)
                            } else {
                                part.get("isSuccess")
                                    .or_else(|| part.get("ok"))
                                    .and_then(Value::as_bool)
                            };
                            let args = part
                                .get("invocationMessage")
                                .or_else(|| part.get("toolSpecificData"))
                                .or_else(|| part.get("input"))
                                .cloned();
                            pending_tools.push(PendingVsTool {
                                raw_tool,
                                native_cid,
                                args,
                                ok,
                            });
                        }
                        "textEditGroup" | "workspaceEdit" => {
                            if let Some(uri) = part
                                .get("uri")
                                .and_then(|u| u.get("path").or_else(|| u.get("fsPath")).or(Some(u)))
                                .and_then(Value::as_str)
                                && let Some(norm) = decode_file_uri(uri)
                            {
                                edit_paths.push(norm);
                            }
                        }
                        _ => {
                            if let Some(val_str) = extract_str(part.get("value")) {
                                asst_chunks.push(val_str);
                            } else if let Some(msg_str) =
                                extract_str(part.get("content").and_then(|c| c.get("value")))
                            {
                                asst_chunks.push(msg_str);
                            }
                        }
                    }
                }
            }

            let meta = req.get("result").and_then(|r| r.get("metadata"));
            let usage = {
                let in_t = extract_opt_i64(meta, &["promptTokens", "inputTokens", "input_tokens"]);
                let out_t =
                    extract_opt_i64(meta, &["outputTokens", "completionTokens", "output_tokens"]);
                if in_t.is_some() || out_t.is_some() {
                    Some(TokenUsage {
                        input_tokens: in_t,
                        output_tokens: out_t,
                        cache_write_tokens: None,
                        cache_read_tokens: None,
                        cost_usd: None,
                        cost_source: None,
                    })
                } else {
                    None
                }
            };

            let asst_text = if asst_chunks.is_empty() {
                None
            } else {
                Some(asst_chunks.join("\n"))
            };
            let asst_step_id = if asst_text.is_some()
                || !pending_tools.is_empty()
                || !edit_paths.is_empty()
                || usage.is_some()
            {
                Some(push_step_with_tool(
                    &mut emit,
                    &session_id,
                    agent,
                    &mut seq,
                    &mut prev_step_id,
                    req_ts,
                    "assistant",
                    "assistant",
                    asst_text.as_deref(),
                    usage,
                    text_mode,
                ))
            } else {
                None
            };

            if let Some(ref st_id) = asst_step_id {
                for (idx, item) in pending_tools.into_iter().enumerate() {
                    let preview = item.args.as_ref().map(|a| {
                        a.as_str()
                            .map(ToString::to_string)
                            .unwrap_or_else(|| py_json_dumps(a))
                    });
                    record_tool_call(
                        &mut emit,
                        &mut touch_seen,
                        &session_id,
                        agent,
                        st_id,
                        idx,
                        &item.raw_tool,
                        item.native_cid,
                        item.args.as_ref(),
                        preview.as_deref(),
                        item.ok,
                        req_ts,
                        text_mode,
                    );
                    n_tools += 1;
                }
                for p in edit_paths {
                    add_touch(
                        &mut emit,
                        Some(&p),
                        "edit",
                        "tool_arg",
                        None,
                        Some(st_id),
                        &session_id,
                        agent,
                        req_ts,
                        &mut touch_seen,
                    );
                }
                if let Some(ref txt) = asst_text {
                    for (found, op, how) in mine_paths(Some(txt), "read", 15, "prose") {
                        add_touch(
                            &mut emit,
                            Some(&found),
                            &op,
                            &how,
                            None,
                            Some(st_id),
                            &session_id,
                            agent,
                            req_ts,
                            &mut touch_seen,
                        );
                    }
                }
            }
        }
    }

    resolve_relative(&mut emit, project.as_deref());
    let workspace_original = project.clone();
    let project_key = project.as_deref().map(path_key);
    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: agent.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at,
        ended_at,
        project,
        project_key,
        git_branch: None,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: Some("vscode-copilot".to_string()),
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original,
    });

    Ok(emit)
}

// ---------------------------------------------------------------------------
// Cline / Roo Code / Kilo Code (`.../tasks/<task-id>/api_conversation_history.json`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_cline(root: &Path) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut seen_task_dirs = HashSet::new();
    let mut fallback_ui: Vec<PathBuf> = Vec::new();

    for entry in WalkDir::new(root)
        .max_depth(6)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_skip_entry(e))
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(task_dir) = p.parent() else {
            continue;
        };
        if fname == "api_conversation_history.json" {
            seen_task_dirs.insert(task_dir.to_path_buf());
            found.push(p.to_path_buf());
        } else if fname == "ui_messages.json" {
            fallback_ui.push(p.to_path_buf());
        }
    }

    for ui_path in fallback_ui {
        if let Some(task_dir) = ui_path.parent()
            && !seen_task_dirs.contains(task_dir)
        {
            found.push(ui_path);
        }
    }
    sort_paths(&mut found);
    found
}

fn cline_variant(path: &Path) -> String {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("roo-cline")
        || lower.contains("rooveterinaryinc")
        || lower.contains("roo-code")
    {
        "roo-code".to_string()
    } else if lower.contains("kilocode") || lower.contains("kilo-code") {
        "kilo-code".to_string()
    } else {
        "cline".to_string()
    }
}

pub fn parse_cline(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let agent = AGENT_CLINE;
    let task_dir = path.parent();
    let task_id = task_dir
        .and_then(|d| d.file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| short_path_hash(path));
    let session_id = format!("cline:{task_id}");
    let thread_id = Some(task_id);
    let variant = cline_variant(path);

    let mut model: Option<String> = None;
    let mut project: Option<String> = None;
    let mut title_raw: Option<String> = None;
    let mut started_at: Option<NaiveDateTime> = None;
    let mut ended_at: Option<NaiveDateTime> = None;
    let mut context_files: Vec<String> = Vec::new();
    let mut ui_usage_entries: Vec<(Option<NaiveDateTime>, TokenUsage)> = Vec::new();

    if let Some(tdir) = task_dir {
        let meta_path = tdir.join("task_metadata.json");
        if let Ok(raw) = super::read_capped_to_string(&meta_path, super::MAX_SIDECAR_FILE_BYTES)
            && let Ok(meta_val) = serde_json::from_str::<Value>(&raw)
        {
            project = extract_str(meta_val.get("cwd"))
                .or_else(|| extract_str(meta_val.get("workspace")))
                .and_then(|s| decode_file_uri(&s));
            if let Some(files) = meta_val.get("files_in_context").and_then(Value::as_array) {
                for f in files {
                    if let Some(p) = f.get("path").and_then(Value::as_str).or_else(|| f.as_str()) {
                        context_files.push(p.to_string());
                    }
                }
            }
            if let Some(musage) = meta_val.get("model_usage").and_then(Value::as_array) {
                for entry in musage {
                    if model.is_none() {
                        model = extract_str(entry.get("model_id"))
                            .or_else(|| extract_str(entry.get("modelId")));
                    }
                    if let Some(ts) = parse_ts(entry.get("ts")) {
                        if started_at.is_none() || started_at.is_some_and(|cur| ts < cur) {
                            started_at = Some(ts);
                        }
                        if ended_at.is_none() || ended_at.is_some_and(|cur| ts > cur) {
                            ended_at = Some(ts);
                        }
                    }
                }
            }
        }

        let ui_path = tdir.join("ui_messages.json");
        if let Ok(raw) = super::read_capped_to_string(&ui_path, super::MAX_SESSION_FILE_BYTES)
            && let Ok(Value::Array(msgs)) = serde_json::from_str::<Value>(&raw)
        {
            for msg in &msgs {
                let ts = parse_ts(msg.get("ts"));
                if let Some(t) = ts {
                    if started_at.is_none() || started_at.is_some_and(|cur| t < cur) {
                        started_at = Some(t);
                    }
                    if ended_at.is_none() || ended_at.is_some_and(|cur| t > cur) {
                        ended_at = Some(t);
                    }
                }
                let say = msg.get("say").and_then(Value::as_str).unwrap_or("");
                if say == "task" && title_raw.is_none() {
                    title_raw = extract_str(msg.get("text"));
                } else if say == "api_req_started" {
                    let parsed_info = msg
                        .get("text")
                        .and_then(Value::as_str)
                        .and_then(|txt| serde_json::from_str::<Value>(txt).ok());
                    let in_t = extract_opt_i64(parsed_info.as_ref(), &["tokensIn", "inputTokens"]);
                    let out_t =
                        extract_opt_i64(parsed_info.as_ref(), &["tokensOut", "outputTokens"]);
                    let cw_t = extract_opt_i64(parsed_info.as_ref(), &["cacheWrites"]);
                    let cr_t = extract_opt_i64(parsed_info.as_ref(), &["cacheReads"]);
                    let cost_usd = extract_opt_f64(parsed_info.as_ref(), &["cost"]);
                    // Push one slot per `api_req_started` so positional alignment with assistant turns never shifts.
                    ui_usage_entries.push((
                        ts,
                        TokenUsage {
                            input_tokens: in_t,
                            output_tokens: out_t,
                            cache_write_tokens: cw_t,
                            cache_read_tokens: cr_t,
                            cost_usd,
                            cost_source: None,
                        },
                    ));
                }
            }
        }
    }

    let raw_main = read_bounded_utf8_file(path, MAX_ZED_DECOMPRESSED_BYTES)?;
    let parsed_main: Value = serde_json::from_str(&raw_main).unwrap_or_else(|_| {
        emit.bad_lines += 1;
        Value::Null
    });

    let is_ui_fallback = path.file_name().and_then(|n| n.to_str()) == Some("ui_messages.json");
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step_id: Option<String> = None;
    let mut touch_seen = HashSet::new();
    let mut usage_idx = 0usize;
    let mut last_ts: Option<NaiveDateTime> = None;

    if let Some(items) = parsed_main.as_array() {
        for item in items {
            if is_ui_fallback {
                let ts = parse_ts(item.get("ts"));
                let role = if item.get("say").and_then(Value::as_str) == Some("user_feedback")
                    || item.get("say").and_then(Value::as_str) == Some("task")
                {
                    "user"
                } else {
                    "assistant"
                };
                let text = extract_str(item.get("text"));
                if role == "user" && title_raw.is_none() {
                    title_raw = text.clone();
                }
                if text.is_some() {
                    let st_id = push_step_with_tool(
                        &mut emit,
                        &session_id,
                        agent,
                        &mut seq,
                        &mut prev_step_id,
                        ts,
                        role,
                        role,
                        text.as_deref(),
                        None,
                        text_mode,
                    );
                    for (found, op, how) in mine_paths(text.as_deref(), "read", 15, "prose") {
                        add_touch(
                            &mut emit,
                            Some(&found),
                            &op,
                            &how,
                            None,
                            Some(&st_id),
                            &session_id,
                            agent,
                            ts,
                            &mut touch_seen,
                        );
                    }
                }
                continue;
            }

            let role = item
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("assistant");
            let content = item.get("content");
            let flat_text = blocks_text(content);
            if role == "user" && title_raw.is_none() && !flat_text.trim().is_empty() {
                title_raw = Some(flat_text.clone());
            }

            let mut tools_in_turn: Vec<(String, Option<String>, Option<Value>)> = Vec::new();
            let mut results_in_turn: Vec<(Option<String>, String, Option<bool>)> = Vec::new();
            if let Some(arr) = content.and_then(Value::as_array) {
                for block in arr {
                    let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                    match btype {
                        "tool_use" => {
                            let raw_tool = extract_str(block.get("name"))
                                .unwrap_or_else(|| "tool".to_string());
                            let native_id = extract_str(block.get("id"));
                            let args = block.get("input").cloned();
                            tools_in_turn.push((raw_tool, native_id, args));
                        }
                        "tool_result" => {
                            let call_ref = extract_str(block.get("tool_use_id"));
                            let is_err = block.get("is_error").and_then(Value::as_bool);
                            let res_txt = blocks_text(block.get("content"));
                            results_in_turn.push((call_ref, res_txt, is_err));
                        }
                        _ => {}
                    }
                }
            }

            // User and tool turns rarely carry their own `ts`; carry the previous step's
            // timestamp so they never jump back to the task start next to assistant steps.
            let step_ts = if role == "assistant" && usage_idx < ui_usage_entries.len() {
                ui_usage_entries[usage_idx].0.or(last_ts).or(started_at)
            } else {
                parse_ts(item.get("ts")).or(last_ts).or(started_at)
            };
            last_ts = step_ts.or(last_ts);
            let usage = if role == "assistant" && usage_idx < ui_usage_entries.len() {
                let u = ui_usage_entries[usage_idx].1;
                usage_idx += 1;
                if u.input_tokens.is_some()
                    || u.output_tokens.is_some()
                    || u.cache_write_tokens.is_some()
                    || u.cache_read_tokens.is_some()
                    || u.cost_usd.is_some()
                {
                    Some(u)
                } else {
                    None
                }
            } else {
                None
            };

            // A user turn holding only `tool_result` blocks is the tool's output, not a user
            // message: emit just the tool steps below instead of an empty user step.
            let result_only_turn = role == "user"
                && flat_text.trim().is_empty()
                && tools_in_turn.is_empty()
                && !results_in_turn.is_empty();
            let st_id = if result_only_turn {
                String::new()
            } else {
                push_step_with_tool(
                    &mut emit,
                    &session_id,
                    agent,
                    &mut seq,
                    &mut prev_step_id,
                    step_ts,
                    role,
                    role,
                    if flat_text.is_empty() {
                        None
                    } else {
                        Some(&flat_text)
                    },
                    usage,
                    text_mode,
                )
            };

            for (idx, (raw_tool, native_cid, args)) in tools_in_turn.into_iter().enumerate() {
                let preview = args.as_ref().map(|a| {
                    a.get("path")
                        .or_else(|| a.get("command"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| py_json_dumps(a))
                });
                record_tool_call(
                    &mut emit,
                    &mut touch_seen,
                    &session_id,
                    agent,
                    &st_id,
                    idx,
                    &raw_tool,
                    native_cid,
                    args.as_ref(),
                    preview.as_deref(),
                    None,
                    step_ts,
                    text_mode,
                );
                n_tools += 1;
            }

            for (call_ref, res_txt, is_err) in results_in_turn {
                let computed_ok = !is_err.unwrap_or_else(|| looks_failed_text(Some(&res_txt)));
                if let Some(ref cid_ref) = call_ref
                    && let Some(tc) = emit
                        .tool_calls
                        .iter_mut()
                        .rev()
                        .find(|t| t.native_call_id.as_deref() == Some(cid_ref.as_str()))
                {
                    tc.ok = Some(computed_ok);
                }
                if !res_txt.trim().is_empty() {
                    let res_step_id = format!("{session_id}:{seq}");
                    let (stored, len) = apply_text_policy(
                        Some(&res_txt),
                        text_mode,
                        "tool",
                        !computed_ok,
                        &mut emit,
                    );
                    emit.steps.push(StepRow {
                        model: None,
                        step_id: res_step_id.clone(),
                        session_id: session_id.clone(),
                        agent: agent.to_string(),
                        seq,
                        prev_step_id: prev_step_id.clone(),
                        native_id: call_ref,
                        replay: false,
                        role: "tool".to_string(),
                        kind: "tool_result".to_string(),
                        ts: step_ts,
                        text_len: len,
                        text: stored,
                        usage: None,
                    });
                    prev_step_id = Some(res_step_id);
                    seq += 1;
                }
            }
        }
    }

    for ctx_file in context_files {
        add_touch(
            &mut emit,
            Some(&ctx_file),
            "read",
            "tool_arg",
            None,
            prev_step_id.as_deref(),
            &session_id,
            agent,
            started_at,
            &mut touch_seen,
        );
    }

    let title = opt_redacted_title(title_raw.as_deref(), text_mode, &mut emit);
    resolve_relative(&mut emit, project.as_deref());
    let workspace_original = project.clone();
    let project_key = project.as_deref().map(path_key);

    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: agent.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at,
        ended_at,
        project,
        project_key,
        git_branch: None,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: Some(variant),
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original,
    });

    Ok(emit)
}

// ---------------------------------------------------------------------------
// Windsurf (`~/.codeium/windsurf/cascade/*.json|jsonl`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_windsurf(root: &Path) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for entry in WalkDir::new(root)
        .max_depth(6)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_skip_entry(e))
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext_ok = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "json" || e == "jsonl");
        if !ext_ok {
            continue;
        }
        let in_cascade = p.components().any(|c| {
            c.as_os_str().to_str().is_some_and(|s| {
                s.eq_ignore_ascii_case("cascade") || s.eq_ignore_ascii_case("conversations")
            })
        });
        let direct = p.parent().is_some_and(|d| d == root);
        if (in_cascade || direct) && seen.insert(p.to_path_buf()) {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

pub fn parse_windsurf(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let agent = AGENT_WINDSURF;
    let stem = strip_transcript_ext(path);
    let mut raw_id = if stem.is_empty() {
        short_path_hash(path)
    } else {
        stem
    };

    let mut records: Vec<serde_json::Map<String, Value>> = Vec::new();
    let mut title_raw: Option<String> = None;
    let mut project: Option<String> = None;
    let mut model: Option<String> = None;
    let mut started_at: Option<NaiveDateTime> = None;
    let mut ended_at: Option<NaiveDateTime> = None;

    if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
        read_jsonl_records(path, &mut emit, |_, rec| {
            if let Some(cid) = extract_str(rec.get("cascadeId").or_else(|| rec.get("sessionId"))) {
                raw_id = cid;
            }
            if title_raw.is_none() {
                title_raw = extract_str(rec.get("title"));
            }
            if project.is_none() {
                project = extract_str(rec.get("workspace").or_else(|| rec.get("cwd")))
                    .and_then(|s| decode_file_uri(&s));
            }
            if model.is_none() {
                model = extract_str(rec.get("model"));
            }
            records.push(rec.clone());
        })?;
    } else {
        let raw_str = read_bounded_utf8_file(path, MAX_ZED_DECOMPRESSED_BYTES)?;
        match serde_json::from_str::<Value>(&raw_str) {
            Ok(Value::Object(obj)) => {
                if let Some(cid) = extract_str(obj.get("cascadeId").or_else(|| obj.get("id"))) {
                    raw_id = cid;
                }
                title_raw = extract_str(obj.get("title"));
                project = extract_str(obj.get("workspace").or_else(|| obj.get("cwd")))
                    .and_then(|s| decode_file_uri(&s));
                model = extract_str(obj.get("model"));
                started_at = parse_ts(obj.get("createdAt").or_else(|| obj.get("startedAt")));
                ended_at = parse_ts(obj.get("updatedAt").or_else(|| obj.get("endedAt")));
                let arr = obj
                    .get("steps")
                    .or_else(|| obj.get("messages"))
                    .or_else(|| obj.get("trajectory"))
                    .and_then(Value::as_array);
                if let Some(items) = arr {
                    for it in items {
                        if let Some(m) = it.as_object() {
                            records.push(m.clone());
                        }
                    }
                }
            }
            Ok(Value::Array(arr)) => {
                for it in arr {
                    if let Some(m) = it.as_object() {
                        if let Some(cid) =
                            extract_str(m.get("cascadeId").or_else(|| m.get("sessionId")))
                        {
                            raw_id = cid;
                        }
                        if title_raw.is_none() {
                            title_raw = extract_str(m.get("title"));
                        }
                        if project.is_none() {
                            project = extract_str(m.get("workspace").or_else(|| m.get("cwd")))
                                .and_then(|s| decode_file_uri(&s));
                        }
                        if model.is_none() {
                            model = extract_str(m.get("model"));
                        }
                        records.push(m.clone());
                    }
                }
            }
            _ => emit.bad_lines += 1,
        }
    }

    let session_id = format!("windsurf:{raw_id}");
    let thread_id = Some(raw_id);
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step_id: Option<String> = None;
    let mut touch_seen = HashSet::new();

    for rec in records {
        let ts = parse_ts(rec.get("timestamp").or_else(|| rec.get("createdAt"))).or(started_at);
        if let Some(t) = ts {
            if started_at.is_none() || started_at.is_some_and(|c| t < c) {
                started_at = Some(t);
            }
            if ended_at.is_none() || ended_at.is_some_and(|c| t > c) {
                ended_at = Some(t);
            }
        }
        if model.is_none() {
            model = extract_str(rec.get("model"));
        }
        let kind = extract_str(rec.get("type").or_else(|| rec.get("kind")))
            .unwrap_or_else(|| "message".to_string());
        let role = extract_str(rec.get("role")).unwrap_or_else(|| {
            if kind.to_ascii_lowercase().contains("user") {
                "user".to_string()
            } else if kind.to_ascii_lowercase().contains("tool") {
                "tool".to_string()
            } else {
                "assistant".to_string()
            }
        });
        let text = extract_str(
            rec.get("text")
                .or_else(|| rec.get("content"))
                .or_else(|| rec.get("markdown")),
        )
        .or_else(|| {
            let b = blocks_text(rec.get("content"));
            if b.trim().is_empty() { None } else { Some(b) }
        });

        let step_id = push_step_with_tool(
            &mut emit,
            &session_id,
            agent,
            &mut seq,
            &mut prev_step_id,
            ts,
            &role,
            &kind,
            text.as_deref(),
            None,
            text_mode,
        );

        let tool_name = extract_str(rec.get("toolName").or_else(|| rec.get("tool")));
        if let Some(tname) = tool_name {
            let args = rec
                .get("args")
                .or_else(|| rec.get("input"))
                .or_else(|| rec.get("arguments"));
            let preview = args.map(py_json_dumps).or_else(|| {
                extract_str(rec.get("filePath")).or_else(|| extract_str(rec.get("path")))
            });
            let ok = rec.get("ok").and_then(Value::as_bool).or_else(|| {
                rec.get("status")
                    .and_then(Value::as_str)
                    .map(|s| !s.eq_ignore_ascii_case("error") && !s.eq_ignore_ascii_case("failed"))
            });
            record_tool_call(
                &mut emit,
                &mut touch_seen,
                &session_id,
                agent,
                &step_id,
                0,
                &tname,
                extract_str(rec.get("toolCallId")),
                args,
                preview.as_deref(),
                ok,
                ts,
                text_mode,
            );
            n_tools += 1;
        }
        if let Some(fpath) = extract_str(
            rec.get("filePath")
                .or_else(|| rec.get("path"))
                .or_else(|| rec.get("AbsolutePath")),
        ) {
            let op = if kind.to_ascii_lowercase().contains("edit")
                || kind.to_ascii_lowercase().contains("write")
            {
                "edit"
            } else {
                "read"
            };
            add_touch(
                &mut emit,
                Some(&fpath),
                op,
                "tool_arg",
                None,
                Some(&step_id),
                &session_id,
                agent,
                ts,
                &mut touch_seen,
            );
        } else if let Some(ref txt) = text {
            for (found, op, how) in mine_paths(Some(txt), "read", 15, "prose") {
                add_touch(
                    &mut emit,
                    Some(&found),
                    &op,
                    &how,
                    None,
                    Some(&step_id),
                    &session_id,
                    agent,
                    ts,
                    &mut touch_seen,
                );
            }
        }
    }

    let title = opt_redacted_title(title_raw.as_deref(), text_mode, &mut emit);
    resolve_relative(&mut emit, project.as_deref());
    let workspace_original = project.clone();
    let project_key = project.as_deref().map(path_key);
    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: agent.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at,
        ended_at,
        project,
        project_key,
        git_branch: None,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: Some("windsurf-cascade".to_string()),
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original,
    });

    Ok(emit)
}

// ---------------------------------------------------------------------------
// Aider (`.aider.chat.history.md`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_aider(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    if !root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(root)
        .max_depth(4)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_skip_entry(e))
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && (name == ".aider.chat.history.md"
                || (name.starts_with(".aider") && name.ends_with(".md"))
                || (name.contains("aider") && name.ends_with("history.md")))
        {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

fn infer_aider_project(path: &Path) -> Option<String> {
    let parent = path.parent()?;
    if parent == super::home_dir() {
        return None;
    }
    normalize_path(Some(&parent.to_string_lossy()))
}

pub fn parse_aider(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let agent = AGENT_AIDER;
    let raw = super::read_capped_to_string(path, super::MAX_SESSION_FILE_BYTES)?;
    let path_hash = short_path_hash(path);
    let shared_thread = Some(path_hash.clone());
    let project = infer_aider_project(path);
    let workspace_original = project.clone();
    let project_key = project.as_deref().map(path_key);

    struct AiderBlock {
        started_at: Option<NaiveDateTime>,
        lines: Vec<String>,
    }

    let mut blocks: Vec<AiderBlock> = Vec::new();
    for line in raw.lines() {
        if let Some(ts_part) = line.strip_prefix("# aider chat started at ") {
            blocks.push(AiderBlock {
                started_at: parse_ts_str(ts_part.trim()),
                lines: Vec::new(),
            });
        } else {
            if blocks.is_empty() {
                blocks.push(AiderBlock {
                    started_at: None,
                    lines: Vec::new(),
                });
            }
            if let Some(last) = blocks.last_mut() {
                last.lines.push(line.to_string());
            }
        }
    }

    if blocks.is_empty()
        || blocks
            .iter()
            .all(|b| b.lines.iter().all(|l| l.trim().is_empty()))
    {
        return Ok(emit);
    }

    for (idx, block) in blocks.into_iter().enumerate() {
        let has_content = block.lines.iter().any(|l| !l.trim().is_empty());
        if !has_content {
            continue;
        }
        let session_id = format!("aider:{path_hash}:{idx}");
        let started_at = block.started_at;
        let mut seq: i64 = 0;
        let mut n_tools: i64 = 0;
        let mut prev_step_id: Option<String> = None;
        let mut touch_seen = HashSet::new();
        let mut model: Option<String> = None;
        let mut title_raw: Option<String> = None;

        let mut s_emit = Emit::default();
        // Partition block lines into system (`> `), user (`#### `), and assistant turns.
        let mut cur_role = "assistant";
        let mut cur_buf: Vec<String> = Vec::new();

        let flush_turn = |role: &str,
                          buf: &mut Vec<String>,
                          emit: &mut Emit,
                          seq: &mut i64,
                          prev_step_id: &mut Option<String>,
                          n_tools: &mut i64,
                          touch_seen: &mut HashSet<(String, String)>,
                          model: &mut Option<String>,
                          title_raw: &mut Option<String>| {
            let joined = buf.join("\n");
            buf.clear();
            let trimmed = joined.trim();
            if trimmed.is_empty() {
                return;
            }
            if role == "user" && title_raw.is_none() {
                // Slash commands (`/add src/lib.rs`, `/run ...`) are housekeeping, not the
                // request; title the session with the first real prompt line.
                *title_raw = trimmed
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with('/'))
                    .map(ToString::to_string);
            }
            if role == "system" {
                for l in trimmed.lines() {
                    // Older Aider prints `Model: ...`; current releases print `Main model: ...`.
                    if let Some(m) = l
                        .strip_prefix("Main model:")
                        .or_else(|| l.strip_prefix("Model:"))
                    {
                        let first_tok = m.split_whitespace().next().unwrap_or("").trim();
                        if !first_tok.is_empty() {
                            *model = Some(first_tok.to_string());
                        }
                    }
                }
            }

            let step_id = push_step_with_tool(
                emit,
                &session_id,
                agent,
                seq,
                prev_step_id,
                started_at,
                role,
                role,
                Some(trimmed),
                None,
                text_mode,
            );

            if role == "user" {
                let mut call_seq: usize = 0;
                for line in trimmed.lines() {
                    let line_t = line.trim();
                    if let Some(rest) = line_t.strip_prefix("/add ") {
                        for p in rest.split_whitespace() {
                            let cidx = call_seq;
                            call_seq += 1;
                            record_tool_call(
                                emit,
                                touch_seen,
                                &session_id,
                                agent,
                                &step_id,
                                cidx,
                                "/add",
                                None,
                                None,
                                Some(p),
                                Some(true),
                                started_at,
                                text_mode,
                            );
                            add_touch(
                                emit,
                                Some(p),
                                "read",
                                "tool_arg",
                                Some(&format!("{step_id}:t{cidx}")),
                                Some(&step_id),
                                &session_id,
                                agent,
                                started_at,
                                touch_seen,
                            );
                            *n_tools += 1;
                        }
                    } else if let Some(rest) = line_t.strip_prefix("/read-only ") {
                        for p in rest.split_whitespace() {
                            add_touch(
                                emit,
                                Some(p),
                                "read",
                                "tool_arg",
                                None,
                                Some(&step_id),
                                &session_id,
                                agent,
                                started_at,
                                touch_seen,
                            );
                        }
                    } else if let Some(cmd) = line_t.strip_prefix("/run ") {
                        let cidx = call_seq;
                        call_seq += 1;
                        record_tool_call(
                            emit,
                            touch_seen,
                            &session_id,
                            agent,
                            &step_id,
                            cidx,
                            "/run",
                            None,
                            None,
                            Some(cmd),
                            None,
                            started_at,
                            text_mode,
                        );
                        *n_tools += 1;
                    }
                }
            } else if role == "system" {
                for l in trimmed.lines() {
                    if let Some(p) = l
                        .strip_prefix("Applied edit to ")
                        .or_else(|| l.strip_prefix("Created "))
                    {
                        add_touch(
                            emit,
                            Some(p.trim()),
                            "edit",
                            "header",
                            None,
                            Some(&step_id),
                            &session_id,
                            agent,
                            started_at,
                            touch_seen,
                        );
                    }
                }
            } else {
                for (found, op, how) in mine_paths(Some(trimmed), "read", 20, "prose") {
                    add_touch(
                        emit,
                        Some(&found),
                        &op,
                        &how,
                        None,
                        Some(&step_id),
                        &session_id,
                        agent,
                        started_at,
                        touch_seen,
                    );
                }
            }
        };

        for line in block.lines {
            if let Some(user_line) = line.strip_prefix("#### ") {
                if cur_role != "user" {
                    flush_turn(
                        cur_role,
                        &mut cur_buf,
                        &mut s_emit,
                        &mut seq,
                        &mut prev_step_id,
                        &mut n_tools,
                        &mut touch_seen,
                        &mut model,
                        &mut title_raw,
                    );
                    cur_role = "user";
                }
                cur_buf.push(user_line.to_string());
            } else if let Some(sys_line) = line.strip_prefix("> ") {
                if cur_role != "system" {
                    flush_turn(
                        cur_role,
                        &mut cur_buf,
                        &mut s_emit,
                        &mut seq,
                        &mut prev_step_id,
                        &mut n_tools,
                        &mut touch_seen,
                        &mut model,
                        &mut title_raw,
                    );
                    cur_role = "system";
                }
                cur_buf.push(sys_line.to_string());
            } else {
                if cur_role != "assistant" {
                    flush_turn(
                        cur_role,
                        &mut cur_buf,
                        &mut s_emit,
                        &mut seq,
                        &mut prev_step_id,
                        &mut n_tools,
                        &mut touch_seen,
                        &mut model,
                        &mut title_raw,
                    );
                    cur_role = "assistant";
                }
                cur_buf.push(line);
            }
        }
        flush_turn(
            cur_role,
            &mut cur_buf,
            &mut s_emit,
            &mut seq,
            &mut prev_step_id,
            &mut n_tools,
            &mut touch_seen,
            &mut model,
            &mut title_raw,
        );

        let title = opt_redacted_title(title_raw.as_deref(), text_mode, &mut s_emit);
        s_emit.sessions.push(SessionRow {
            session_id,
            thread_id: shared_thread.clone(),
            agent: agent.to_string(),
            source_path: path.to_string_lossy().into_owned(),
            title,
            started_at,
            ended_at: started_at,
            project: project.clone(),
            project_key: project_key.clone(),
            git_branch: None,
            model,
            parent_session_id: None,
            is_subagent: false,
            n_steps: seq,
            n_tool_calls: n_tools,
            cli_version: Some("aider".to_string()),
            source_pruned: false,
            source_id: None,
            source_kind: None,
            workspace_original: workspace_original.clone(),
        });
        resolve_relative(&mut s_emit, project.as_deref());
        emit.extend(s_emit);
    }

    Ok(emit)
}

// ---------------------------------------------------------------------------
// Zed Threads (`threads.db` with zstd JSON blobs, or `.json` thread exports)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_zed(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    if !root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for entry in WalkDir::new(root)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_skip_entry(e))
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if (name == "threads.db" || name.ends_with(".zed.json") || ext == "json")
            && seen.insert(p.to_path_buf())
        {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

fn decode_zed_payload(data: &[u8], data_type: Option<&str>) -> std::io::Result<Value> {
    let is_zstd = data_type.is_some_and(|t| t.eq_ignore_ascii_case("zstd"))
        || data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]);
    let raw_bytes = if is_zstd {
        let dec = zstd::stream::read::Decoder::new(data)?;
        let mut buf = Vec::new();
        let read_n = dec
            .take((MAX_ZED_DECOMPRESSED_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if read_n > MAX_ZED_DECOMPRESSED_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Zed zstd thread payload exceeds 16 MiB cap",
            ));
        }
        buf
    } else {
        if data.len() > MAX_ZED_DECOMPRESSED_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Zed JSON thread payload exceeds 16 MiB cap",
            ));
        }
        data.to_vec()
    };
    let text = String::from_utf8_lossy(&raw_bytes);
    serde_json::from_str(&text).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Zed tool paths are relative to the workspace and start with the worktree's root name
/// (`demo-repo/src/lib.rs` inside `/work/demo-repo`). Drop that leading component so
/// `resolve_relative` joins `src/lib.rs` onto the worktree path instead of doubling it.
fn strip_zed_worktree_prefix(emit: &mut Emit, project: Option<&str>) {
    let Some(root_name) = project
        .map(|p| p.trim_end_matches(['/', '\\']))
        .and_then(|p| p.rsplit(['/', '\\']).next())
        .filter(|n| !n.is_empty())
    else {
        return;
    };
    for record in &mut emit.file_touches {
        if let Some(rest) = record
            .path
            .strip_prefix(root_name)
            .and_then(|r| r.strip_prefix('/').or_else(|| r.strip_prefix('\\')))
            .filter(|r| !r.is_empty())
        {
            record.path = rest.to_string();
            record.path_key = path_key(&record.path);
        }
    }
}

fn ingest_zed_thread_obj(
    emit: &mut Emit,
    raw_id: String,
    source_path: &Path,
    summary_hint: Option<String>,
    updated_hint: Option<NaiveDateTime>,
    obj: &Value,
    text_mode: TextMode,
) {
    let mut s_emit = Emit::default();
    let agent = AGENT_ZED;
    let session_id = format!("zed:{raw_id}");
    let thread_id = Some(raw_id);
    let title_raw = extract_str(obj.get("title").or_else(|| obj.get("summary"))).or(summary_hint);
    let title = opt_redacted_title(title_raw.as_deref(), text_mode, &mut s_emit);
    let project = extract_str(obj.get("cwd").or_else(|| obj.get("workspace")))
        .or_else(|| {
            // Real threads nest the snapshots under `initial_project_snapshot`; older
            // exports put them at the top level.
            obj.get("initial_project_snapshot")
                .and_then(|s| s.get("worktree_snapshots"))
                .or_else(|| obj.get("worktree_snapshots"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|w| w.get("worktree_path").or(Some(w)))
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .and_then(|s| decode_file_uri(&s));

    let model = extract_str(obj.get("model")).or_else(|| {
        obj.get("model")
            .and_then(Value::as_object)
            .and_then(|m| extract_str(m.get("model")))
    });

    let mut started_at = parse_ts(obj.get("created_at").or_else(|| obj.get("started_at")));
    let mut ended_at = parse_ts(obj.get("updated_at")).or(updated_hint);

    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step_id: Option<String> = None;
    let mut touch_seen = HashSet::new();

    if let Some(messages) = obj
        .get("messages")
        .or_else(|| obj.get("turns"))
        .and_then(Value::as_array)
    {
        for msg in messages {
            let mobj = msg.get("User").or_else(|| msg.get("Agent")).unwrap_or(msg);
            let ts = parse_ts(mobj.get("timestamp").or_else(|| mobj.get("created_at")))
                .or(started_at)
                .or(ended_at);
            if let Some(t) = ts {
                if started_at.is_none() || started_at.is_some_and(|c| t < c) {
                    started_at = Some(t);
                }
                if ended_at.is_none() || ended_at.is_some_and(|c| t > c) {
                    ended_at = Some(t);
                }
            }
            let role = if msg.get("User").is_some() {
                "user".to_string()
            } else if msg.get("Agent").is_some() {
                "assistant".to_string()
            } else {
                extract_str(mobj.get("role")).unwrap_or_else(|| "assistant".to_string())
            };

            let mut text_parts = Vec::new();
            let mut tools = Vec::new();
            if let Some(txt) = extract_str(mobj.get("text").or_else(|| mobj.get("content"))) {
                text_parts.push(txt);
            } else if let Some(arr) = mobj.get("content").and_then(Value::as_array) {
                for part in arr {
                    if let Some(s) = part.as_str() {
                        text_parts.push(s.to_string());
                    } else if let Some(s) =
                        extract_str(part.get("Text").or_else(|| part.get("text")))
                    {
                        text_parts.push(s);
                    } else if let Some(tu) = part.get("ToolUse").or_else(|| {
                        if part.get("type").and_then(Value::as_str) == Some("tool_use") {
                            Some(part)
                        } else {
                            None
                        }
                    }) {
                        let name =
                            extract_str(tu.get("name")).unwrap_or_else(|| "tool".to_string());
                        let cid = extract_str(tu.get("id"));
                        let input = tu.get("input").cloned();
                        tools.push((name, cid, input));
                    }
                }
            }
            if let Some(tu_arr) = mobj.get("tool_uses").and_then(Value::as_array) {
                for tu in tu_arr {
                    let name = extract_str(tu.get("name")).unwrap_or_else(|| "tool".to_string());
                    let cid = extract_str(tu.get("id"));
                    let input = tu.get("input").cloned();
                    tools.push((name, cid, input));
                }
            }

            let joined = text_parts.join("\n");
            let step_id = push_step_with_tool(
                &mut s_emit,
                &session_id,
                agent,
                &mut seq,
                &mut prev_step_id,
                ts,
                &role,
                &role,
                if joined.trim().is_empty() {
                    None
                } else {
                    Some(&joined)
                },
                None,
                text_mode,
            );
            for (idx, (tname, cid, input)) in tools.into_iter().enumerate() {
                let preview = input.as_ref().map(py_json_dumps);
                record_tool_call(
                    &mut s_emit,
                    &mut touch_seen,
                    &session_id,
                    agent,
                    &step_id,
                    idx,
                    &tname,
                    cid,
                    input.as_ref(),
                    preview.as_deref(),
                    None,
                    ts,
                    text_mode,
                );
                n_tools += 1;
            }
            if !joined.trim().is_empty() {
                for (found, op, how) in mine_paths(Some(&joined), "read", 15, "prose") {
                    add_touch(
                        &mut s_emit,
                        Some(&found),
                        &op,
                        &how,
                        None,
                        Some(&step_id),
                        &session_id,
                        agent,
                        ts,
                        &mut touch_seen,
                    );
                }
            }
        }
    }

    strip_zed_worktree_prefix(&mut s_emit, project.as_deref());
    resolve_relative(&mut s_emit, project.as_deref());
    let workspace_original = project.clone();
    let project_key = project.as_deref().map(path_key);
    s_emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: agent.to_string(),
        source_path: source_path.to_string_lossy().into_owned(),
        title,
        started_at,
        ended_at,
        project,
        project_key,
        git_branch: None,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: Some("zed".to_string()),
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original,
    });
    emit.extend(s_emit);
}

pub fn parse_zed(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    if path.extension().and_then(|e| e.to_str()) == Some("db") {
        let ro = ReadOnlySqlite::open(path)?;
        let cols = sqlite_table_columns(&ro.conn, "threads");
        if !cols.contains("id") || !cols.contains("data") {
            return Ok(emit);
        }
        let dt_expr = if cols.contains("data_type") {
            "data_type"
        } else {
            "'json'"
        };
        let sum_expr = if cols.contains("summary") {
            "summary"
        } else {
            "NULL"
        };
        let upd_expr = if cols.contains("updated_at") {
            "updated_at"
        } else {
            "NULL"
        };
        let sql =
            format!("SELECT id, {sum_expr}, {upd_expr}, {dt_expr}, data FROM threads ORDER BY id");
        let mut stmt = ro
            .conn
            .prepare(&sql)
            .map_err(|e| std::io::Error::other(format!("preparing zed threads query: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| std::io::Error::other(format!("querying zed threads: {e}")))?;
        let mut seen_ids = HashSet::new();
        loop {
            let r = match rows.next() {
                Ok(Some(row)) => row,
                Ok(None) => break,
                Err(e) => {
                    return Err(std::io::Error::other(format!(
                        "iterating zed threads rows: {e}"
                    )));
                }
            };
            let Ok(id) = r.get::<_, String>(0) else {
                emit.bad_lines += 1;
                continue;
            };
            let id_trim = id.trim().to_string();
            if id_trim.is_empty() || !seen_ids.insert(id_trim.clone()) {
                continue;
            }
            let summary: Option<String> = r.get(1).ok();
            let updated_str: Option<String> = r.get(2).ok();
            let updated_num: Option<f64> = if updated_str.is_none() {
                r.get(2).ok()
            } else {
                None
            };
            let updated_hint = updated_str
                .as_deref()
                .and_then(parse_ts_str)
                .or_else(|| updated_num.and_then(epoch_num_to_naive));
            let data_type: Option<String> = r.get(3).ok();
            let blob: Vec<u8> = match r.get::<_, Vec<u8>>(4) {
                Ok(b) => b,
                Err(_) => match r.get::<_, String>(4) {
                    Ok(s) => s.into_bytes(),
                    Err(_) => {
                        emit.bad_lines += 1;
                        continue;
                    }
                },
            };
            let Ok(obj) = decode_zed_payload(&blob, data_type.as_deref()) else {
                emit.bad_lines += 1;
                continue;
            };
            ingest_zed_thread_obj(
                &mut emit,
                id_trim,
                path,
                summary,
                updated_hint,
                &obj,
                text_mode,
            );
        }
        return Ok(emit);
    }

    let raw_str = read_bounded_utf8_file(path, MAX_ZED_DECOMPRESSED_BYTES)?;
    match serde_json::from_str::<Value>(&raw_str) {
        Ok(obj) if obj.is_object() => {
            let stem = strip_transcript_ext(path);
            let raw_id = extract_str(obj.get("id")).unwrap_or_else(|| {
                if stem.is_empty() {
                    short_path_hash(path)
                } else {
                    stem
                }
            });
            ingest_zed_thread_obj(&mut emit, raw_id, path, None, None, &obj, text_mode);
        }
        _ => emit.bad_lines += 1,
    }
    Ok(emit)
}

#[cfg(test)]
mod the2090_tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn zed_reads_project_from_initial_project_snapshot() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("thread-1.json");
        let thread = serde_json::json!({
            "id": "thread-1",
            "title": "Edit lib",
            "created_at": "2026-11-03T09:14:00Z",
            "initial_project_snapshot": {
                "worktree_snapshots": [
                    {"worktree_path": "/work/demo-repo", "git_state": {"current_branch": "main"}}
                ]
            },
            "messages": [
                {"Agent": {
                    "content": [
                        {"Text": "Reading the file."},
                        {"ToolUse": {"id": "t1", "name": "read_file", "input": {"path": "src/lib.rs"}}},
                        {"ToolUse": {"id": "t2", "name": "edit_file", "input": {"path": "demo-repo/src/main.rs"}}}
                    ]
                }}
            ]
        });
        fs::write(&path, thread.to_string()).unwrap();

        let emit = parse_zed(&path, TextMode::TieredRedacted).unwrap();
        let session = &emit.sessions[0];
        assert_eq!(session.project.as_deref(), Some("/work/demo-repo"));
        assert!(
            emit.file_touches
                .iter()
                .any(|t| t.path == "/work/demo-repo/src/lib.rs"),
            "relative tool path should resolve against the nested worktree: {:?}",
            emit.file_touches
                .iter()
                .map(|t| &t.path)
                .collect::<Vec<_>>()
        );
        // Zed prefixes tool paths with the worktree root name; it must not be doubled.
        let paths: Vec<&str> = emit.file_touches.iter().map(|t| t.path.as_str()).collect();
        assert!(paths.contains(&"/work/demo-repo/src/main.rs"), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p.contains("demo-repo/demo-repo")),
            "{paths:?}"
        );
    }

    #[test]
    fn aider_reads_main_model_and_skips_slash_command_titles() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(".aider.chat.history.md");
        let log = "# aider chat started at 2026-11-03 09:14:00\n\n\
> Aider v0.86.1\n\
> Main model: anthropic/claude-sonnet-4-5 with diff edit format, infinite output\n\
> Weak model: anthropic/claude-haiku-4-5\n\n\
#### /add src/lib.rs\n\n\
> Added src/lib.rs to the chat\n\n\
#### Add a checked_div helper\n\n\
I'll add it.\n";
        fs::write(&path, log).unwrap();

        let emit = parse_aider(&path, TextMode::TieredRedacted).unwrap();
        let session = &emit.sessions[0];
        assert_eq!(
            session.model.as_deref(),
            Some("anthropic/claude-sonnet-4-5")
        );
        assert_eq!(session.title.as_deref(), Some("Add a checked_div helper"));
    }

    #[test]
    fn cline_result_only_user_turns_become_tool_steps_with_monotonic_ts() {
        let dir = TempDir::new().unwrap();
        let task = dir.path().join("tasks").join("1793697245000");
        fs::create_dir_all(&task).unwrap();
        let ui = serde_json::json!([
            {"ts": 1_793_697_245_000_i64, "type": "say", "say": "task", "text": "Fix lib"},
            {"ts": 1_793_697_246_000_i64, "type": "say", "say": "api_req_started",
             "text": "{\"tokensIn\":10,\"tokensOut\":5}"},
            {"ts": 1_793_697_260_000_i64, "type": "say", "say": "api_req_started",
             "text": "{\"tokensIn\":12,\"tokensOut\":6}"}
        ]);
        fs::write(task.join("ui_messages.json"), ui.to_string()).unwrap();
        let api = serde_json::json!([
            {"role": "user", "content": [{"type": "text", "text": "<task>Fix lib</task>"}]},
            {"role": "assistant", "content": [
                {"type": "text", "text": "Reading."},
                {"type": "tool_use", "id": "tu1", "name": "read_file", "input": {"path": "src/lib.rs"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu1",
                 "content": [{"type": "text", "text": "pub fn div() {}"}]}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu-empty", "content": ""}
            ]},
            {"role": "assistant", "content": [{"type": "text", "text": "Done."}]}
        ]);
        let api_path = task.join("api_conversation_history.json");
        fs::write(&api_path, api.to_string()).unwrap();

        let emit = parse_cline(&api_path, TextMode::TieredRedacted).unwrap();
        let roles: Vec<&str> = emit.steps.iter().map(|s| s.role.as_str()).collect();
        assert_eq!(roles, ["user", "assistant", "tool", "assistant"]);
        assert!(
            emit.steps
                .iter()
                .all(|s| s.role != "user" || s.text_len > 0),
            "no empty user steps"
        );
        let tool = &emit.steps[2];
        assert_eq!(tool.kind, "tool_result");
        assert_eq!(tool.text.as_deref(), Some("pub fn div() {}"));
        let ts: Vec<_> = emit.steps.iter().map(|s| s.ts.unwrap()).collect();
        assert!(
            ts.windows(2).all(|w| w[0] <= w[1]),
            "step timestamps must not go backwards: {ts:?}"
        );
        // The tool step carries the preceding assistant step's time, not the task start.
        assert_eq!(ts[2], ts[1]);
        assert!(ts[2] > ts[0]);
        // seq / prev_step_id chain stays contiguous.
        for (i, s) in emit.steps.iter().enumerate() {
            assert_eq!(s.seq, i as i64);
        }
        assert_eq!(emit.sessions[0].n_steps, 4);
    }
}
