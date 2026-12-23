//! Muse Code adapter (`~/.local/share/muse/sessions/<Y>/<M>/<D>/<id>/session.jsonl` + nested subagents).

use super::{
    AGENT_MUSE, add_structured_arg_touches, add_touch, looks_failed_text, read_jsonl_records,
    resolve_relative, sort_paths, stable_digest, strip_transcript_ext, value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{classify_tool, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::parse_ts;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Yield Muse Code `.jsonl` session and nested subagent transcripts under `root`.
#[must_use]
pub fn iter_muse(root: &Path) -> Vec<PathBuf> {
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

fn extract_intent_text(payload: &serde_json::Map<String, Value>) -> String {
    if let Some(arr) = payload.get("model_messages").and_then(Value::as_array) {
        let mut out = Vec::new();
        for msg in arr {
            if let Some(content) = msg.get("content").and_then(Value::as_array) {
                for blk in content {
                    if let Some(t) = blk.get("text").and_then(Value::as_str)
                        && !t.is_empty()
                    {
                        out.push(t.to_string());
                    }
                }
            }
        }
        if !out.is_empty() {
            return out.join("\n");
        }
    }
    if let Some(arr) = payload.get("refill_blocks").and_then(Value::as_array) {
        let out: Vec<String> = arr
            .iter()
            .filter_map(|b| {
                b.get("text")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .collect();
        if !out.is_empty() {
            return out.join("\n");
        }
    }
    String::new()
}

fn extract_muse_usage(val: Option<&Value>) -> Option<TokenUsage> {
    let u = val.and_then(Value::as_object)?;
    let input = u.get("input_tokens").and_then(Value::as_i64);
    let output = u.get("output_tokens").and_then(Value::as_i64);
    let cache_read = u
        .get("cache_read_tokens")
        .or_else(|| u.get("cached_tokens"))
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

/// Session-level facts read from a Muse transcript without building steps:
/// enough to follow a subagent up to its parent session.
#[derive(Default)]
struct MuseLink {
    stream_id: Option<String>,
    workspace: Option<String>,
    parent_raw: Option<String>,
}

fn non_empty(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn read_muse_link(path: &Path) -> Option<MuseLink> {
    let mut link = MuseLink::default();
    let mut scratch = Emit::default();
    read_jsonl_records(path, &mut scratch, |_, rec| {
        if link.stream_id.is_none() {
            link.stream_id =
                non_empty(rec.get("stream").and_then(|s| s.get("id"))).map(ToString::to_string);
        }
        let Some(pay) = rec.get("payload").and_then(Value::as_object) else {
            return;
        };
        let pt = rec
            .get("payload_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let candidate = match pt {
            "runtime.session.metadata" => {
                if let Some(ws) =
                    value_to_opt_str(pay.get("record").and_then(|r| r.get("workspace_root")))
                {
                    link.workspace = Some(ws);
                }
                None
            }
            "runtime.user_intent.accepted" => non_empty(pay.get("source_session_id")),
            "runtime.session" => non_empty(
                pay.get("record")
                    .and_then(|r| r.get("root_session_id"))
                    .or_else(|| pay.get("event").and_then(|e| e.get("parent_session_id"))),
            ),
            _ => None,
        };
        if let Some(c) = candidate
            && link.stream_id.as_deref() != Some(c)
        {
            link.parent_raw = Some(c.to_string());
        }
    })
    .ok()?;
    Some(link)
}

/// Locate the transcript of parent session `parent_raw` for the transcript at `path`:
/// the nearest enclosing `<parent_raw>/session.jsonl`, else the session that owns an
/// enclosing `subagents/` directory.
fn find_muse_parent_file(path: &Path, parent_raw: &str) -> Option<PathBuf> {
    let own_dir = path.parent()?;
    let is_root_file = strip_transcript_ext(path) == "session";
    let mut subagents_owner = None;
    for anc in own_dir.ancestors() {
        if is_root_file && anc == own_dir {
            continue;
        }
        let name = anc.file_name().map(|n| n.to_string_lossy());
        if name.as_deref() == Some(parent_raw) {
            let cand = anc.join("session.jsonl");
            if cand.is_file() && cand != path {
                return Some(cand);
            }
        }
        if subagents_owner.is_none() && name.as_deref() == Some("subagents") {
            subagents_owner = anc
                .parent()
                .map(|p| p.join("session.jsonl"))
                .filter(|c| c.is_file() && c != path);
        }
    }
    subagents_owner
}

/// The size and mtime of every `session.jsonl` in a folder enclosing `path`, as a digest.
/// A child takes its thread root and project from those parents, so a parent that changes
/// or arrives late must re-read the child. Only the parent files are stat'ed; none is read.
#[must_use]
pub fn muse_freshness_token(path: &Path) -> Option<u64> {
    let own_dir = path.parent()?;
    let is_root_file = strip_transcript_ext(path) == "session";
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for anc in own_dir.ancestors().take(16) {
        if is_root_file && anc == own_dir {
            continue;
        }
        let cand = anc.join("session.jsonl");
        if cand == path {
            continue;
        }
        if let Some((size, mtime_ns)) = crate::manifest::stat_entry(&cand) {
            parts.push(format!("{}\0{size}\0{mtime_ns}", cand.display()).into_bytes());
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(stable_digest(parts.iter().map(Vec::as_slice)))
}

/// Follow parent links from a subagent transcript: returns the first workspace found up the
/// chain and the raw id of the topmost identifiable ancestor (the thread root).
fn resolve_muse_ancestry(path: &Path, parent_raw: &str) -> (Option<String>, String) {
    let mut workspace = None;
    let mut root = parent_raw.to_string();
    let mut cur_path = path.to_path_buf();
    let mut cur_parent = Some(parent_raw.to_string());
    let mut seen: HashSet<PathBuf> = HashSet::new();
    while let Some(p) = cur_parent.take() {
        // The named parent is the root even when its transcript is missing, so a session and
        // its children agree: the parent, parsed alone, also takes that missing id as its thread.
        root.clone_from(&p);
        let Some(file) = find_muse_parent_file(&cur_path, &p) else {
            break;
        };
        if !seen.insert(file.clone()) || seen.len() > 8 {
            break;
        }
        let Some(link) = read_muse_link(&file) else {
            break;
        };
        if let Some(sid) = link.stream_id {
            root = sid;
        }
        if workspace.is_none() {
            workspace = link.workspace;
        }
        cur_parent = link.parent_raw;
        cur_path = file;
    }
    (workspace, root)
}

/// Parse a Muse Code JSONL transcript into an `Emit`.
pub fn parse_muse(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let stem = strip_transcript_ext(path);
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let base_sid = if stem == "session" && !parent_name.is_empty() {
        parent_name
    } else if !parent_name.is_empty() {
        format!("{parent_name}:{stem}")
    } else {
        stem
    };
    let session_id = format!("muse:{base_sid}");

    let mut thread_id: Option<String> = None;
    let mut parent_session_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut model: Option<String> = None;
    let mut git_branch: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step_id: Option<String> = None;
    let mut touch_seen = HashSet::new();
    let mut call_index: HashMap<String, usize> = HashMap::new();

    read_jsonl_records(path, &mut emit, |emit, rec| {
        if rec.contains_key("retained_frame") || rec.contains_key("omitted_record") {
            return;
        }
        let ts = parse_ts(rec.get("recorded_at").or_else(|| rec.get("ts")));
        if let Some(t) = ts {
            if first_ts.is_none() {
                first_ts = Some(t);
            }
            last_ts = Some(t);
        }
        if thread_id.is_none()
            && let Some(sid) = rec
                .get("stream")
                .and_then(|s| s.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            thread_id = Some(sid.to_string());
        }

        let pt = rec
            .get("payload_type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let Some(pay) = rec.get("payload").and_then(Value::as_object) else {
            return;
        };
        let native_id = value_to_opt_str(rec.get("sequence"));
        let step_id = format!("{session_id}:{seq}");

        match pt {
            "runtime.session.metadata" => {
                if let Some(r) = pay.get("record").and_then(Value::as_object) {
                    if let Some(ws) = value_to_opt_str(r.get("workspace_root")) {
                        cwd = Some(ws);
                    }
                    if let Some(b) = value_to_opt_str(r.get("git_branch")) {
                        git_branch = Some(b);
                    }
                }
            }
            "session.workspace_branch.observed" => {
                if let Some(r) = pay.get("record").and_then(Value::as_object)
                    && let Some(b) =
                        value_to_opt_str(r.get("branch").or_else(|| r.get("git_branch")))
                {
                    git_branch = Some(b);
                }
            }
            "run.model.configured" => {
                if let Some(r) = pay.get("record").and_then(Value::as_object)
                    && let Some(m) = value_to_opt_str(r.get("model_id"))
                {
                    model = Some(m);
                }
            }
            "runtime.user_intent.accepted" => {
                if let Some(src_sid) = pay
                    .get("source_session_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    && thread_id.as_deref().is_some_and(|tid| tid != src_sid)
                {
                    parent_session_id = Some(format!("muse:{src_sid}"));
                }
                let txt = extract_intent_text(pay);
                let (stored, len) = apply_text_policy(
                    if txt.is_empty() { None } else { Some(&txt) },
                    text_mode,
                    "user",
                    false,
                    emit,
                );
                emit.steps.push(StepRow {
                    model: None,
                    step_id: step_id.clone(),
                    session_id: session_id.clone(),
                    agent: AGENT_MUSE.to_string(),
                    seq,
                    prev_step_id: prev_step_id.clone(),
                    native_id,
                    replay: false,
                    role: "user".to_string(),
                    kind: pt.to_string(),
                    ts,
                    text_len: len,
                    text: stored,
                    usage: None,
                });
                prev_step_id = Some(step_id.clone());
                seq += 1;
                for (found, op, m) in mine_paths(Some(&txt), "unknown", 20, "prose") {
                    add_touch(
                        emit,
                        Some(&found),
                        &op,
                        &m,
                        None,
                        Some(&step_id),
                        &session_id,
                        AGENT_MUSE,
                        ts,
                        &mut touch_seen,
                    );
                }
            }
            "runtime.session" => {
                let kind = pay.get("kind").and_then(Value::as_str).unwrap_or("");
                if kind == "agent_tree_initialized" {
                    if let Some(root_sid) = pay
                        .get("record")
                        .and_then(|r| r.get("root_session_id"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        && thread_id.as_deref().is_some_and(|tid| tid != root_sid)
                    {
                        parent_session_id = Some(format!("muse:{root_sid}"));
                    }
                    return;
                }
                if kind != "run" {
                    return;
                }
                let Some(ev) = pay.get("event").and_then(Value::as_object) else {
                    return;
                };
                let ev_kind = ev.get("kind").and_then(Value::as_str).unwrap_or("event");
                match ev_kind {
                    "started" => {
                        let prompt = ev.get("prompt").and_then(Value::as_str).unwrap_or("");
                        if !prompt.is_empty() {
                            let (stored, len) =
                                apply_text_policy(Some(prompt), text_mode, "user", false, emit);
                            emit.steps.push(StepRow {
                                model: None,
                                step_id: step_id.clone(),
                                session_id: session_id.clone(),
                                agent: AGENT_MUSE.to_string(),
                                seq,
                                prev_step_id: prev_step_id.clone(),
                                native_id,
                                replay: false,
                                role: "user".to_string(),
                                kind: "run/started".to_string(),
                                ts,
                                text_len: len,
                                text: stored,
                                usage: None,
                            });
                            prev_step_id = Some(step_id);
                            seq += 1;
                        }
                    }
                    "assistant_message_committed"
                    | "reasoning_committed"
                    | "reasoning_summary_committed" => {
                        let txt = ev.get("text").and_then(Value::as_str).unwrap_or("");
                        if txt.is_empty() && ev_kind == "reasoning_committed" {
                            return;
                        }
                        let (stored, len) = apply_text_policy(
                            if txt.is_empty() { None } else { Some(txt) },
                            text_mode,
                            "assistant",
                            false,
                            emit,
                        );
                        emit.steps.push(StepRow {
                            model: None,
                            step_id: step_id.clone(),
                            session_id: session_id.clone(),
                            agent: AGENT_MUSE.to_string(),
                            seq,
                            prev_step_id: prev_step_id.clone(),
                            native_id,
                            replay: false,
                            role: "assistant".to_string(),
                            kind: format!("run/{ev_kind}"),
                            ts,
                            text_len: len,
                            text: stored,
                            usage: None,
                        });
                        prev_step_id = Some(step_id.clone());
                        seq += 1;
                        for (found, op, m) in mine_paths(Some(txt), "unknown", 20, "prose") {
                            add_touch(
                                emit,
                                Some(&found),
                                &op,
                                &m,
                                None,
                                Some(&step_id),
                                &session_id,
                                AGENT_MUSE,
                                ts,
                                &mut touch_seen,
                            );
                        }
                    }
                    "assistant_tool_calls_committed" => {
                        let (stored, len) =
                            apply_text_policy(None, text_mode, "assistant", false, emit);
                        emit.steps.push(StepRow {
                            model: None,
                            step_id: step_id.clone(),
                            session_id: session_id.clone(),
                            agent: AGENT_MUSE.to_string(),
                            seq,
                            prev_step_id: prev_step_id.clone(),
                            native_id,
                            replay: false,
                            role: "assistant".to_string(),
                            kind: "run/tool_calls".to_string(),
                            ts,
                            text_len: len,
                            text: stored,
                            usage: None,
                        });
                        prev_step_id = Some(step_id.clone());
                        seq += 1;

                        if let Some(tcs) = ev.get("tool_calls").and_then(Value::as_array) {
                            for tc in tcs {
                                let name = tc
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("tool")
                                    .to_string();
                                let tclass = classify_tool(Some(&name));
                                let native_call = value_to_opt_str(tc.get("call_id"))
                                    .or_else(|| value_to_opt_str(tc.get("id")));
                                let args_val =
                                    tc.get("arguments")
                                        .or_else(|| tc.get("input"))
                                        .map(|v| match v {
                                            Value::String(s) => serde_json::from_str(s)
                                                .unwrap_or_else(|_| v.clone()),
                                            other => other.clone(),
                                        })
                                        .unwrap_or(Value::Null);
                                let args_str = py_json_dumps(&args_val);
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
                                    agent: AGENT_MUSE.to_string(),
                                    tool_class: tclass.to_string(),
                                    raw_tool: name,
                                    ts,
                                    ok: None,
                                    nested: false,
                                    arg_digest: digest(Some(args_slice), 16),
                                    arg_preview: preview,
                                });
                                n_tools += 1;

                                add_structured_arg_touches(
                                    &args_val,
                                    crate::paths::class_op(tclass),
                                    Some(&call_id),
                                    Some(&step_id),
                                    &session_id,
                                    AGENT_MUSE,
                                    ts,
                                    emit,
                                    &mut touch_seen,
                                );
                                let how = if tclass == "exec" { "shell" } else { "prose" };
                                for (found, op, m) in
                                    mine_paths(Some(args_slice), "unknown", 40, how)
                                {
                                    add_touch(
                                        emit,
                                        Some(&found),
                                        &op,
                                        &m,
                                        Some(&call_id),
                                        Some(&step_id),
                                        &session_id,
                                        AGENT_MUSE,
                                        ts,
                                        &mut touch_seen,
                                    );
                                }
                            }
                        }
                    }
                    "tool_result_batch_committed" => {
                        let mut parts = Vec::new();
                        let mut any_failed = false;
                        if let Some(results) = ev.get("results").and_then(Value::as_array) {
                            for res in results {
                                let txt = res.get("text").and_then(Value::as_str).unwrap_or("");
                                let err = res.get("is_error").and_then(Value::as_bool)
                                    == Some(true)
                                    || looks_failed_text(Some(txt))
                                    || txt == "tool cancelled";
                                if err {
                                    any_failed = true;
                                }
                                if let Some(cid) = value_to_opt_str(res.get("tool_call_id"))
                                    && let Some(&idx) = call_index.get(&cid)
                                {
                                    emit.tool_calls[idx].ok = Some(!err);
                                }
                                if !txt.is_empty() {
                                    parts.push(txt.to_string());
                                }
                            }
                        }
                        let body = parts.join("\n");
                        let (stored, len) = apply_text_policy(
                            if body.is_empty() { None } else { Some(&body) },
                            text_mode,
                            "tool",
                            any_failed,
                            emit,
                        );
                        emit.steps.push(StepRow {
                            model: None,
                            step_id: step_id.clone(),
                            session_id: session_id.clone(),
                            agent: AGENT_MUSE.to_string(),
                            seq,
                            prev_step_id: prev_step_id.clone(),
                            native_id,
                            replay: false,
                            role: "tool".to_string(),
                            kind: "run/tool_results".to_string(),
                            ts,
                            text_len: len,
                            text: stored,
                            usage: None,
                        });
                        prev_step_id = Some(step_id);
                        seq += 1;
                    }
                    "model_completed" => {
                        let usage = extract_muse_usage(ev.get("usage"));
                        if usage.is_some() {
                            emit.steps.push(StepRow {
                                model: None,
                                step_id: step_id.clone(),
                                session_id: session_id.clone(),
                                agent: AGENT_MUSE.to_string(),
                                seq,
                                prev_step_id: prev_step_id.clone(),
                                native_id,
                                replay: false,
                                role: "event".to_string(),
                                kind: "run/model_completed".to_string(),
                                ts,
                                text_len: 0,
                                text: None,
                                usage,
                            });
                            prev_step_id = Some(step_id);
                            seq += 1;
                        }
                    }
                    "memory_reminder_child_session_linked" => {
                        if let Some(p) = ev.get("parent_session_id").and_then(Value::as_str)
                            && !p.is_empty()
                        {
                            parent_session_id = Some(format!("muse:{p}"));
                        }
                    }
                    _ => {}
                }
            }
            "tool_batch.effect.terminal" => {
                if let Some(r) = pay.get("record").and_then(Value::as_object)
                    && let Some(cid) = value_to_opt_str(r.get("call_id"))
                    && let Some(&idx) = call_index.get(&cid)
                    && emit.tool_calls[idx].ok.is_none()
                {
                    let outcome_ok = r
                        .get("outcome")
                        .and_then(|o| o.get("status").or_else(|| o.get("kind")))
                        .and_then(Value::as_str)
                        .map(|s| !matches!(s, "failed" | "error" | "cancelled"));
                    if outcome_ok.is_some() {
                        emit.tool_calls[idx].ok = outcome_ok;
                    }
                }
            }
            _ => {}
        }
    })?;

    // A transcript under `<parent>/subagents/` names its parent by location even without a link record.
    if parent_session_id.is_none()
        && path
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == "subagents")
        && let Some(owner) = path
            .parent()
            .and_then(Path::parent)
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
    {
        parent_session_id = Some(format!("muse:{owner}"));
    }
    let mut thread_id = thread_id
        .map(|t| format!("muse:{t}"))
        .or_else(|| Some(session_id.clone()));
    if let Some(parent_raw) = parent_session_id
        .as_deref()
        .and_then(|p| p.strip_prefix("muse:"))
    {
        // A subagent shares its parent's thread and, lacking workspace metadata, its project.
        let (inherited_ws, root) = resolve_muse_ancestry(path, parent_raw);
        thread_id = Some(format!("muse:{root}"));
        if cwd.is_none() {
            cwd = inherited_ws;
        }
    }

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    let is_subagent = parent_session_id.is_some()
        || path
            .components()
            .any(|c| c.as_os_str().to_string_lossy().contains("subagent"));

    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: AGENT_MUSE.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title: None,
        started_at: first_ts,
        ended_at: last_ts,
        project: project.clone(),
        project_key,
        git_branch,
        model,
        parent_session_id,
        is_subagent,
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

    fn write(path: &Path, lines: &[&str]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, lines.join("\n") + "\n").unwrap();
    }

    fn fixture(dir: &Path) -> (PathBuf, PathBuf) {
        let root = dir.join("sessions/2026/12/17/ms-root");
        let parent = root.join("session.jsonl");
        write(
            &parent,
            &[
                r#"{"recorded_at":1797508800000000,"stream":{"id":"ms-root"},"sequence":1,"payload_type":"runtime.session.metadata","payload":{"record":{"workspace_root":"/work/demo"}}}"#,
            ],
        );
        let child = root.join("subagents/sub-1.jsonl");
        write(
            &child,
            &[
                r#"{"recorded_at":1797508801200000,"stream":{"id":"sub-1"},"sequence":1,"payload_type":"runtime.user_intent.accepted","payload":{"source_session_id":"ms-root","model_messages":[{"role":"user","content":[{"type":"text","text":"Summarise src/lexer.rs"}]}]}}"#,
            ],
        );
        (parent, child)
    }

    #[test]
    fn a_parent_that_changes_or_arrives_late_changes_the_childs_freshness_token() {
        let dir = tempfile::tempdir().unwrap();
        let (parent, child) = fixture(dir.path());
        assert_eq!(muse_freshness_token(&parent), None, "a root has no parent");
        let before = muse_freshness_token(&child);
        assert!(before.is_some());

        let mut text = std::fs::read_to_string(&parent).unwrap();
        text.push_str("{}\n");
        std::fs::write(&parent, text).unwrap();
        let changed = muse_freshness_token(&child);
        assert_ne!(changed, before, "a changed parent must re-read the child");

        std::fs::remove_file(&parent).unwrap();
        assert_eq!(muse_freshness_token(&child), None);
        std::fs::write(&parent, "{}\n").unwrap();
        assert!(
            muse_freshness_token(&child).is_some(),
            "a parent that arrives late must re-read the child"
        );
    }

    #[test]
    fn subagent_inherits_parent_project_and_resolves_relative_paths() {
        let dir = tempfile::tempdir().unwrap();
        let (_, child) = fixture(dir.path());
        let emit = parse_muse(&child, TextMode::Raw).unwrap();
        let s = &emit.sessions[0];
        assert_eq!(s.parent_session_id.as_deref(), Some("muse:ms-root"));
        assert_eq!(s.project.as_deref(), Some("/work/demo"));
        assert!(
            emit.file_touches
                .iter()
                .any(|t| t.path == "/work/demo/src/lexer.rs"),
            "touches: {:?}",
            emit.file_touches
                .iter()
                .map(|t| &t.path)
                .collect::<Vec<_>>()
        );
        assert!(emit.file_touches.iter().all(|t| t.path.starts_with('/')));
    }

    #[test]
    fn thread_ids_are_prefixed_and_subagent_joins_parent_thread() {
        let dir = tempfile::tempdir().unwrap();
        let (parent, child) = fixture(dir.path());
        let p = parse_muse(&parent, TextMode::Raw).unwrap();
        assert_eq!(p.sessions[0].session_id, "muse:ms-root");
        assert_eq!(p.sessions[0].thread_id.as_deref(), Some("muse:ms-root"));
        let c = parse_muse(&child, TextMode::Raw).unwrap();
        assert_eq!(c.sessions[0].thread_id.as_deref(), Some("muse:ms-root"));
    }

    #[test]
    fn a_child_shares_its_parents_thread_when_the_grandparent_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let (parent, child) = fixture(dir.path());
        write(
            &parent,
            &[
                r#"{"recorded_at":1797508800000000,"stream":{"id":"ms-root"},"sequence":1,"payload_type":"runtime.session.metadata","payload":{"record":{"workspace_root":"/work/demo"}}}"#,
                r#"{"recorded_at":1797508800100000,"stream":{"id":"ms-root"},"sequence":2,"payload_type":"runtime.user_intent.accepted","payload":{"source_session_id":"ms-gone","model_messages":[]}}"#,
            ],
        );
        let p = parse_muse(&parent, TextMode::Raw).unwrap();
        let c = parse_muse(&child, TextMode::Raw).unwrap();
        assert_eq!(c.sessions[0].thread_id, p.sessions[0].thread_id);
    }

    #[test]
    fn subagent_without_link_record_takes_parent_from_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (_, child) = fixture(dir.path());
        write(
            &child,
            &[
                r#"{"recorded_at":1797508801500000,"stream":{"id":"sub-1"},"sequence":2,"payload_type":"runtime.session","payload":{"kind":"run","event":{"kind":"assistant_message_committed","text":"done"}}}"#,
            ],
        );
        let c = parse_muse(&child, TextMode::Raw).unwrap();
        let s = &c.sessions[0];
        assert_eq!(s.parent_session_id.as_deref(), Some("muse:ms-root"));
        assert_eq!(s.thread_id.as_deref(), Some("muse:ms-root"));
        assert_eq!(s.project.as_deref(), Some("/work/demo"));
    }
}
