//! Antigravity adapter (`~/.gemini/*/brain/<uuid>/.system_generated/logs/transcript.jsonl`).

use super::{
    AGENT_ANTIGRAVITY, add_touch, looks_failed_text, read_jsonl_records, resolve_relative,
    sort_paths, value_to_opt_str,
};
use crate::model::{Emit, SessionRow, StepRow, TextMode, ToolCallRow, take_chars};
use crate::paths::{class_op, classify_tool, mine_paths, path_key};
use crate::redact::{apply_text_policy, digest, redact_with_findings};
use crate::timestamp::{parse_ts, parse_ts_str};
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Default)]
struct AgThreadHints {
    explicit_thread_id: Option<String>,
    resumed_or_forked_from: Option<String>,
    parent_session_id: Option<String>,
    checkpoint_ref: Option<String>,
    is_subagent: bool,
    model: Option<String>,
    title: Option<String>,
}

fn first_non_empty_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn apply_ag_hints(
    obj: &serde_json::Map<String, Value>,
    session_id: &str,
    hints: &mut AgThreadHints,
) {
    if hints.explicit_thread_id.is_none() {
        hints.explicit_thread_id = first_non_empty_str(
            obj,
            &[
                "thread_id",
                "threadId",
                "root_conversation_id",
                "rootConversationId",
                "root_session_id",
                "rootSessionId",
            ],
        );
    }
    if hints.resumed_or_forked_from.is_none() {
        hints.resumed_or_forked_from = first_non_empty_str(
            obj,
            &[
                "resumed_from",
                "resumedFrom",
                "forked_from",
                "forkedFrom",
                "previous_conversation_id",
                "previousConversationId",
            ],
        )
        .filter(|id| id != session_id);
    }
    if hints.parent_session_id.is_none() {
        hints.parent_session_id = first_non_empty_str(
            obj,
            &[
                "parent_conversation_id",
                "parentConversationId",
                "parent_session_id",
                "parentSessionId",
            ],
        )
        .filter(|id| id != session_id);
    }
    if !hints.is_subagent {
        hints.is_subagent = obj
            .get("is_subagent")
            .or_else(|| obj.get("isSubagent"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }
    if hints.model.is_none() {
        hints.model = first_non_empty_str(obj, &["model", "model_name", "modelName"]);
    }
    if hints.title.is_none() {
        hints.title =
            first_non_empty_str(obj, &["title", "conversation_title", "conversationTitle"]);
    }
}

fn extract_conversation_uri_ref(content: &str, session_id: &str) -> Option<String> {
    static RE_CONV_RESUME_URI: OnceLock<Regex> = OnceLock::new();
    let re = RE_CONV_RESUME_URI.get_or_init(|| {
        Regex::new(
            r"(?i)(?:resum(?:ed|ing)\s+from|forked\s+from|continu(?:ed|ing)\s+from|continuation\s+of|parent(?:\s+conversation)?\s*[:=]|previous\s+conversation\s*[:=])[^\n]*?conversation://([A-Za-z0-9][A-Za-z0-9._-]{2,126}[A-Za-z0-9])",
        )
        .expect("valid resume conversation URI regex")
    });
    for caps in re.captures_iter(content) {
        if let Some(m) = caps.get(1) {
            let candidate = m.as_str();
            if candidate != session_id {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn is_safe_sibling_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains("..")
}

fn read_sibling_ag_metadata(session_dir: &Path, session_id: &str, hints: &mut AgThreadHints) {
    let candidates = [
        session_dir.join("metadata.json"),
        session_dir.join(".system_generated").join("metadata.json"),
    ];
    for meta_path in candidates {
        let Ok(raw) = super::read_capped_to_string(&meta_path, super::MAX_SIDECAR_FILE_BYTES)
        else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        apply_ag_hints(obj, session_id, hints);
        if let Some(nested) = obj.get("metadata").and_then(Value::as_object) {
            apply_ag_hints(nested, session_id, hints);
        }
    }
}

/// Follow up to `MAX_HOPS` predecessor/parent links within the same Antigravity `brain` root
/// so multi-hop resume or subagent chains (e.g. `C -> B -> A`) share the canonical root `thread_id`.
fn resolve_root_thread_id(
    brain_dir: Option<&Path>,
    current_session_id: &str,
    initial_link: String,
) -> String {
    const MAX_HOPS: usize = 16;
    let Some(brain) = brain_dir else {
        return initial_link;
    };
    let mut visited = HashSet::new();
    visited.insert(current_session_id.to_string());
    let mut cursor = initial_link;

    for _ in 0..MAX_HOPS {
        if !is_safe_sibling_id(&cursor) || !visited.insert(cursor.clone()) {
            break;
        }
        let ancestor_dir = brain.join(&cursor);
        if !ancestor_dir.is_dir() {
            break;
        }
        let mut ancestor_hints = AgThreadHints::default();
        read_sibling_ag_metadata(&ancestor_dir, &cursor, &mut ancestor_hints);
        let transcript = ancestor_dir
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        if ancestor_hints.explicit_thread_id.is_none()
            && ancestor_hints.resumed_or_forked_from.is_none()
            && ancestor_hints.parent_session_id.is_none()
            && let Ok(file) = std::fs::File::open(&transcript)
        {
            use std::io::BufRead as _;
            let reader = std::io::BufReader::new(file);
            for line in reader.lines().take(128).flatten() {
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                apply_ag_hints(&rec, &cursor, &mut ancestor_hints);
                if let Some(nested) = rec.get("metadata").and_then(Value::as_object) {
                    apply_ag_hints(nested, &cursor, &mut ancestor_hints);
                }
                if ancestor_hints.checkpoint_ref.is_none()
                    && let Some(kind) = rec.get("type").and_then(Value::as_str)
                    && matches!(
                        kind,
                        "CHECKPOINT" | "CONVERSATION_HISTORY" | "CONTEXT_SUMMARY" | "TASK_BOUNDARY"
                    )
                    && let Some(content) = rec.get("content").and_then(Value::as_str)
                {
                    ancestor_hints.checkpoint_ref = extract_conversation_uri_ref(content, &cursor);
                }
                if ancestor_hints.explicit_thread_id.is_some()
                    || (ancestor_hints.checkpoint_ref.is_some()
                        && (ancestor_hints.resumed_or_forked_from.is_some()
                            || ancestor_hints.parent_session_id.is_some()))
                {
                    break;
                }
            }
        }
        if let Some(explicit) = ancestor_hints.explicit_thread_id {
            return explicit;
        }
        let Some(next) = ancestor_hints
            .resumed_or_forked_from
            .or(ancestor_hints.parent_session_id)
            .or(ancestor_hints.checkpoint_ref)
        else {
            break;
        };
        if next == cursor {
            break;
        }
        cursor = next;
    }

    cursor
}

fn is_ag_tool(kind: &str) -> bool {
    matches!(
        kind,
        "VIEW_FILE"
            | "CODE_ACTION"
            | "RUN_COMMAND"
            | "LIST_DIRECTORY"
            | "GREP_SEARCH"
            | "FIND"
            | "SEARCH_WEB"
            | "INVOKE_SUBAGENT"
            | "BROWSER_ACTION"
    )
}

/// Class of a tool call nested in a record's `tool_calls` list, as current transcripts write
/// them: lower-case names, some of which other agents do not use.
fn ag_call_class(name: &str) -> &'static str {
    match name.trim().to_ascii_lowercase().as_str() {
        "read_file" => "read",
        "write_file" => "write",
        "call_mcp_tool" => "mcp",
        _ => classify_tool(Some(name)),
    }
}

/// File paths a nested tool call names: its `Path`, and the `Path` of each of its `Edits`.
fn ag_call_paths(args: &Value) -> Vec<&str> {
    let edits: Vec<&Value> = match args.get("Edits") {
        Some(Value::Array(edits)) => edits.iter().collect(),
        Some(edit @ Value::Object(_)) => vec![edit],
        _ => Vec::new(),
    };
    std::iter::once(args)
        .chain(edits)
        .filter_map(|obj| obj.get("Path").and_then(Value::as_str))
        .filter(|p| !p.is_empty())
        .collect()
}

fn is_ag_result(kind: &str) -> bool {
    matches!(
        kind,
        "LIST_DIRECTORY" | "GREP_SEARCH" | "FIND" | "SEARCH_WEB"
    )
}

fn ag_role(kind: &str) -> &'static str {
    match kind {
        "USER_INPUT" => "user",
        "PLANNER_RESPONSE" => "assistant",
        "SYSTEM_MESSAGE" | "EPHEMERAL_MESSAGE" | "ERROR_MESSAGE" | "CONVERSATION_HISTORY" => {
            "system"
        }
        other if is_ag_tool(other) => "tool",
        _ => "event",
    }
}

/// Whether a record is a tool's output: a `GENERIC` record written by the runtime rather
/// than by the user or the model.
fn is_ag_tool_output(kind: &str, rec: &serde_json::Map<String, Value>) -> bool {
    kind == "GENERIC"
        && !matches!(
            rec.get("source").and_then(Value::as_str),
            Some("USER" | "MODEL")
        )
}

/// The nested tool call a tool-output record answers: the call its id names, else the oldest
/// call of the latest model step not yet answered.
fn ag_result_target(
    rec: &serde_json::Map<String, Value>,
    pending: &mut VecDeque<usize>,
    by_native: &HashMap<String, usize>,
) -> Option<usize> {
    let named = ["tool_call_id", "toolCallId", "call_id"]
        .iter()
        .find_map(|k| value_to_opt_str(rec.get(*k)))
        .and_then(|id| by_native.get(&id).copied());
    if let Some(target) = named {
        pending.retain(|&i| i != target);
        return Some(target);
    }
    pending.pop_front()
}

/// Whether a tool-output record reports success: an error status or failure text says not.
fn ag_result_ok(rec: &serde_json::Map<String, Value>, content: &str) -> bool {
    let status = rec
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        status.as_str(),
        "error" | "errored" | "failed" | "failure" | "canceled" | "cancelled"
    ) {
        return false;
    }
    !looks_failed_text(Some(content))
}

fn ag_headers(content: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for line in content.split('\n').take(12) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        if matches!(
            key,
            "File Path" | "Task Description" | "Created At" | "Completed At"
        ) {
            let val = v.trim().trim_matches('`').to_string();
            headers.insert(key.to_string(), val);
        }
    }
    headers
}

/// Yield `transcript.jsonl` per brain session across `<root>/brain` or `<root>/antigravity*/brain`.
#[must_use]
pub fn iter_antigravity(root: &Path) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut brain_dirs = Vec::new();
    let direct_brain = root.join("brain");
    if direct_brain.is_dir() {
        brain_dirs.push(direct_brain);
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        let mut variants: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n.get(..11)
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("antigravity"))
                    })
            })
            .collect();
        sort_paths(&mut variants);
        for variant in variants {
            let brain = variant.join("brain");
            if brain.is_dir() && !brain_dirs.contains(&brain) {
                brain_dirs.push(brain);
            }
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for brain in brain_dirs {
        let mut found = Vec::new();
        if let Ok(sessions) = std::fs::read_dir(&brain) {
            for s in sessions.flatten() {
                let candidate = s
                    .path()
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl");
                if candidate.is_file() && seen.insert(candidate.clone()) {
                    found.push(candidate);
                }
            }
        }
        sort_paths(&mut found);
        out.extend(found);
    }
    out
}

/// Parse an Antigravity `transcript.jsonl` into an `Emit`.
pub fn parse_antigravity(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let agent = AGENT_ANTIGRAVITY;

    // .../antigravity*/brain/<session-uuid>/.system_generated/logs/transcript.jsonl
    let parents: Vec<&Path> = path.ancestors().skip(1).collect();
    let session_dir = parents.get(2).copied();
    let session_id = session_dir
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut hints = AgThreadHints::default();
    if let Some(sdir) = session_dir {
        read_sibling_ag_metadata(sdir, &session_id, &mut hints);
    }
    let variant = parents
        .get(4)
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .map(|name| {
            if name
                .get(..11)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("antigravity"))
            {
                name
            } else {
                "antigravity".to_string()
            }
        });

    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut touch_seen = HashSet::new();
    let mut prev_step_id: Option<String> = None;
    let mut native_seen = HashSet::new();
    // Nested calls of the latest model step that no tool output has answered yet.
    let mut pending_calls: VecDeque<usize> = VecDeque::new();
    let mut call_by_native: HashMap<String, usize> = HashMap::new();

    read_jsonl_records(path, &mut emit, |emit, rec| {
        let kind = rec
            .get("type")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string();
        let content = rec
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        apply_ag_hints(rec, &session_id, &mut hints);
        if let Some(nested) = rec.get("metadata").and_then(Value::as_object) {
            apply_ag_hints(nested, &session_id, &mut hints);
        }
        if hints.checkpoint_ref.is_none()
            && matches!(
                kind.as_str(),
                "CHECKPOINT" | "CONVERSATION_HISTORY" | "CONTEXT_SUMMARY" | "TASK_BOUNDARY"
            )
            && !content.is_empty()
        {
            hints.checkpoint_ref = extract_conversation_uri_ref(&content, &session_id);
        }
        let headers = if content.is_empty() {
            HashMap::new()
        } else {
            ag_headers(&content)
        };
        let ts = parse_ts(rec.get("created_at"))
            .or_else(|| headers.get("Created At").and_then(|s| parse_ts_str(s)));
        if let Some(t) = ts {
            if first_ts.is_none() {
                first_ts = Some(t);
            }
            last_ts = Some(t);
        }

        let native_key = value_to_opt_str(rec.get("step_index"));
        let replay = native_key.as_ref().is_some_and(|k| native_seen.contains(k));
        let is_tool = is_ag_tool(&kind);
        let ok = if is_tool {
            rec.get("status")
                .and_then(Value::as_str)
                .map(|s| s == "success")
        } else {
            None
        };
        // A tool's output answers a nested call of an earlier model step: it is the tool's
        // step, and its outcome is the call's.
        let result_target = if is_ag_tool_output(&kind, rec) {
            ag_result_target(rec, &mut pending_calls, &call_by_native)
        } else {
            None
        };
        let result_ok = result_target.map(|_| ag_result_ok(rec, &content));
        if let (Some(target), Some(res)) = (result_target, result_ok) {
            emit.tool_calls[target].ok = Some(res);
        }
        let is_failed = ok == Some(false) || result_ok == Some(false);

        let step_id = format!("{session_id}:{seq}");
        let role = if result_target.is_some() {
            "tool".to_string()
        } else {
            ag_role(&kind).to_string()
        };
        let (stored, length) = apply_text_policy(
            if content.is_empty() {
                None
            } else {
                Some(&content)
            },
            text_mode,
            &role,
            is_failed,
            emit,
        );

        emit.steps.push(StepRow {
            model: None,
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: agent.to_string(),
            seq,
            prev_step_id: prev_step_id.clone(),
            native_id: native_key.clone(),
            replay,
            role,
            kind: kind.clone(),
            ts,
            text_len: length,
            text: stored,
            usage: None,
        });
        prev_step_id = Some(step_id.clone());
        seq += 1;
        if let Some(nk) = native_key {
            native_seen.insert(nk);
        }
        // A user or model step closes the calls before it; its own calls are next in line.
        // Other records (system or ephemeral messages) leave pending calls open.
        if result_target.is_none()
            && matches!(
                rec.get("source").and_then(Value::as_str),
                Some("USER" | "MODEL")
            )
        {
            pending_calls.clear();
        }

        // Current transcripts keep a step's tool calls in its `tool_calls` list rather than
        // writing one record per tool step.
        if let Some(calls) = rec.get("tool_calls").and_then(Value::as_array) {
            for (index, call) in calls.iter().enumerate() {
                let Some(name) = call
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|n| !n.is_empty())
                else {
                    continue;
                };
                let args = call.get("args").unwrap_or(&Value::Null);
                let tool_class = ag_call_class(name);
                let call_id = format!("{step_id}:t{index}");
                let command = args
                    .get("CommandLine")
                    .and_then(Value::as_str)
                    .filter(|c| !c.is_empty());
                let args_json = if args.is_null() {
                    String::new()
                } else {
                    args.to_string()
                };
                let digest_input = command.unwrap_or_else(|| take_chars(&args_json, 4000));
                // Whole: the policy cuts the preview after redacting, so a secret across the
                // cut leaves no fragment.
                let preview_input = command.unwrap_or(&args_json);
                let (arg_preview, _) = apply_text_policy(
                    if preview_input.is_empty() {
                        None
                    } else {
                        Some(preview_input)
                    },
                    text_mode,
                    "tool",
                    false,
                    emit,
                );
                let native_call_id = value_to_opt_str(call.get("id"));
                if let Some(ref nc) = native_call_id {
                    call_by_native.insert(nc.clone(), emit.tool_calls.len());
                }
                pending_calls.push_back(emit.tool_calls.len());
                emit.tool_calls.push(ToolCallRow {
                    call_id: call_id.clone(),
                    native_call_id,
                    step_id: step_id.clone(),
                    session_id: session_id.clone(),
                    agent: agent.to_string(),
                    tool_class: tool_class.to_string(),
                    raw_tool: name.to_string(),
                    ts,
                    ok: None,
                    nested: false,
                    arg_digest: digest(Some(digest_input), 16),
                    arg_preview,
                });
                n_tools += 1;

                let op = class_op(tool_class);
                for found in ag_call_paths(args) {
                    add_touch(
                        emit,
                        Some(found),
                        op,
                        "tool_arg",
                        Some(&call_id),
                        Some(&step_id),
                        &session_id,
                        agent,
                        ts,
                        &mut touch_seen,
                    );
                }
                if let Some(cmd) = command {
                    for (found, op, how) in mine_paths(Some(cmd), op, 40, "shell") {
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
                }
            }
        }

        if !is_tool {
            return;
        }

        let tool_class = classify_tool(Some(&kind));
        let call_id = format!("{step_id}:t");
        let command = headers.get("Task Description").cloned();
        let digest_input = match command.as_deref() {
            Some(c) if !c.is_empty() => c,
            _ => take_chars(&content, 4000),
        };
        let preview_input = match command.as_deref() {
            Some(c) if !c.is_empty() => c,
            _ => &content,
        };
        let (arg_preview, _) = apply_text_policy(
            if preview_input.is_empty() {
                None
            } else {
                Some(preview_input)
            },
            text_mode,
            "tool",
            is_failed,
            emit,
        );

        emit.tool_calls.push(ToolCallRow {
            call_id: call_id.clone(),
            native_call_id: None,
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: agent.to_string(),
            tool_class: tool_class.to_string(),
            raw_tool: kind.clone(),
            ts,
            ok,
            nested: false,
            arg_digest: digest(Some(digest_input), 16),
            arg_preview,
        });
        n_tools += 1;

        let default_op = if kind == "CODE_ACTION" {
            "write"
        } else {
            class_op(tool_class)
        };

        if let Some(labelled) = headers.get("File Path")
            && !labelled.is_empty()
        {
            add_touch(
                emit,
                Some(labelled),
                default_op,
                "header",
                Some(&call_id),
                Some(&step_id),
                &session_id,
                agent,
                ts,
                &mut touch_seen,
            );
        }

        if !is_ag_result(&kind) {
            let scan = if kind == "RUN_COMMAND" {
                command.as_deref().unwrap_or("")
            } else {
                take_chars(&content, 20_000)
            };
            let source = if kind == "RUN_COMMAND" {
                "shell"
            } else {
                "prose"
            };
            for (found, op, how) in mine_paths(
                if scan.is_empty() { None } else { Some(scan) },
                default_op,
                40,
                source,
            ) {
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
        }
    })?;

    // Preserve insertion order for majority-vote tie-breaking matching Python's dict + max().
    let mut prefix_votes: Vec<(String, usize)> = Vec::new();
    for record in &emit.file_touches {
        let candidate = &record.path;
        let is_abs = candidate.starts_with('/')
            || (candidate.len() >= 3
                && candidate.as_bytes()[0].is_ascii_alphabetic()
                && candidate.as_bytes()[1] == b':'
                && candidate.as_bytes()[2] == b'/');
        if !is_abs {
            continue;
        }
        let segs: Vec<&str> = candidate.split('/').collect();
        if segs.len() >= 3 {
            let prefix = segs[..3].join("/");
            if let Some((_, count)) = prefix_votes.iter_mut().find(|(k, _)| k == &prefix) {
                *count += 1;
            } else {
                prefix_votes.push((prefix, 1));
            }
        }
    }
    let mut best: Option<(String, usize)> = None;
    for (k, count) in prefix_votes {
        if best.as_ref().is_none_or(|(_, bc)| count > *bc) {
            best = Some((k, count));
        }
    }
    let project = best.map(|(k, _)| k);

    resolve_relative(&mut emit, project.as_deref());
    let workspace_original = project.clone();
    let project_key = project.as_deref().map(path_key);
    let brain_dir = session_dir.and_then(Path::parent);
    let parent_session_id = hints.parent_session_id.filter(|id| id != &session_id);
    let is_subagent = parent_session_id.is_some() || hints.is_subagent;
    let thread_id = if let Some(explicit) = hints.explicit_thread_id {
        Some(explicit)
    } else if let Some(link) = hints
        .resumed_or_forked_from
        .or_else(|| parent_session_id.clone())
        .or(hints.checkpoint_ref)
    {
        Some(resolve_root_thread_id(brain_dir, &session_id, link))
    } else {
        Some(session_id.clone())
    };
    let title = hints
        .title
        .map(|t| {
            let safe = if text_mode == TextMode::Raw {
                t
            } else {
                let (clean, hits, findings) = redact_with_findings(&t);
                emit.note_redactions(hits);
                emit.note_findings(findings);
                clean
            };
            take_chars(safe.trim(), 200).to_string()
        })
        .filter(|s| !s.is_empty());

    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: agent.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at: first_ts,
        ended_at: last_ts,
        project,
        project_key,
        git_branch: None,
        model: hints.model,
        parent_session_id,
        is_subagent,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: variant,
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

    #[test]
    fn failed_tool_step_retains_head_and_tail_in_redacted_mode() {
        let dir = tempfile::tempdir().unwrap();
        let brain = dir.path().join("sess-1/.system_generated/logs");
        std::fs::create_dir_all(&brain).unwrap();
        let transcript = brain.join("transcript.jsonl");
        let head = "HEAD_AG_".repeat(200);
        let mid = "M".repeat(18_000);
        let tail = "_TAIL_AG_ERR".repeat(20);
        let content = format!("{head}{mid}{tail}");
        let rec = serde_json::json!({
            "step_index": 0,
            "type": "RUN_COMMAND",
            "status": "error",
            "created_at": "2026-12-08T10:00:00Z",
            "content": content,
        });
        {
            let mut f = std::fs::File::create(&transcript).unwrap();
            writeln!(f, "{rec}").unwrap();
        }
        let red = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        let text = red.steps[0].text.as_deref().unwrap();
        assert!(text.starts_with("HEAD_AG_"));
        assert!(text.contains("\n...[truncated]...\n"));
        assert!(text.ends_with("_TAIL_AG_ERR"));

        let compat = parse_antigravity(&transcript, TextMode::CompatPreview).unwrap();
        let compat_text = compat.steps[0].text.as_deref().unwrap();
        assert!(compat_text.chars().count() <= 2000);
    }

    #[test]
    fn thread_id_groups_via_sibling_metadata_and_parent_subagent() {
        let dir = tempfile::tempdir().unwrap();
        let session_dir = dir.path().join("child-uuid-2222");
        let logs = session_dir.join(".system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(
            session_dir.join(".system_generated/metadata.json"),
            serde_json::json!({
                "root_conversation_id": "root-thread-0001",
                "parent_conversation_id": "parent-uuid-1111",
                "title": "Subagent verification pass"
            })
            .to_string(),
        )
        .unwrap();
        let transcript = logs.join("transcript.jsonl");
        let rec = serde_json::json!({
            "step_index": 0,
            "type": "PLANNER_RESPONSE",
            "model": "gemini-3-pro",
            "created_at": "2026-12-08T10:00:00Z",
            "content": "Verified tests."
        });
        std::fs::write(&transcript, format!("{rec}\n")).unwrap();

        let emit = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        assert_eq!(emit.sessions.len(), 1);
        let sess = &emit.sessions[0];
        assert_eq!(sess.session_id, "child-uuid-2222");
        assert_eq!(sess.thread_id.as_deref(), Some("root-thread-0001"));
        assert_eq!(sess.parent_session_id.as_deref(), Some("parent-uuid-1111"));
        assert!(sess.is_subagent);
        assert_eq!(sess.model.as_deref(), Some("gemini-3-pro"));
        assert_eq!(sess.title.as_deref(), Some("Subagent verification pass"));
    }

    #[test]
    fn thread_id_links_resumed_session_from_checkpoint_conversation_uri() {
        let dir = tempfile::tempdir().unwrap();
        let session_dir = dir.path().join("sess-resumed-2222");
        let logs = session_dir.join(".system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let checkpoint = serde_json::json!({
            "step_index": 0,
            "type": "CHECKPOINT",
            "created_at": "2026-12-08T10:00:00Z",
            "content": "Ignore self conversation://sess-resumed-2222; resumed from conversation://sess-origin-1111."
        });
        std::fs::write(&transcript, format!("{checkpoint}\n")).unwrap();

        let emit = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        let sess = &emit.sessions[0];
        assert_eq!(sess.thread_id.as_deref(), Some("sess-origin-1111"));
        assert!(!sess.is_subagent);
        assert!(sess.parent_session_id.is_none());
    }

    #[test]
    fn standalone_session_defaults_thread_id_to_session_id() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("sess-solo-3333/.system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let rec = serde_json::json!({
            "step_index": 0,
            "type": "USER_INPUT",
            "created_at": "2026-12-08T10:00:00Z",
            "content": "hello"
        });
        std::fs::write(&transcript, format!("{rec}\n")).unwrap();

        let emit = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        let sess = &emit.sessions[0];
        assert_eq!(sess.thread_id.as_deref(), Some("sess-solo-3333"));
        assert!(!sess.is_subagent);
    }

    #[test]
    fn thread_id_resolves_multi_hop_resume_chain_to_root() {
        let dir = tempfile::tempdir().unwrap();
        let brain = dir.path();

        for (sid, prev) in [
            ("sess-root-a", None),
            ("sess-mid-b", Some("sess-root-a")),
            ("sess-leaf-c", Some("sess-mid-b")),
        ] {
            let logs = brain.join(sid).join(".system_generated/logs");
            std::fs::create_dir_all(&logs).unwrap();
            if let Some(p) = prev {
                std::fs::write(
                    brain.join(sid).join("metadata.json"),
                    serde_json::json!({ "resumed_from": p }).to_string(),
                )
                .unwrap();
            }
            let rec = serde_json::json!({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-12-08T10:00:00Z",
                "content": sid
            });
            std::fs::write(logs.join("transcript.jsonl"), format!("{rec}\n")).unwrap();
        }

        let leaf_emit = parse_antigravity(
            &brain.join("sess-leaf-c/.system_generated/logs/transcript.jsonl"),
            TextMode::TieredRedacted,
        )
        .unwrap();
        assert_eq!(
            leaf_emit.sessions[0].thread_id.as_deref(),
            Some("sess-root-a")
        );
    }

    #[test]
    fn thread_id_ignores_casual_conversation_uri_mention_in_summary() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("sess-casual-4444/.system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let rec = serde_json::json!({
            "step_index": 0,
            "type": "CONTEXT_SUMMARY",
            "created_at": "2026-12-08T10:00:00Z",
            "content": "See unrelated notes in conversation://sess-other-9999 for background."
        });
        std::fs::write(&transcript, format!("{rec}\n")).unwrap();

        let emit = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        assert_eq!(
            emit.sessions[0].thread_id.as_deref(),
            Some("sess-casual-4444")
        );
    }

    #[test]
    fn tool_calls_nested_in_a_planner_response_are_read() {
        // The record shape current transcripts write (issue #42).
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp
            .path()
            .join("antigravity")
            .join("brain")
            .join("11111111-2222-3333-4444-555555555555")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        let path = logs.join("transcript.jsonl");
        let records = [
            serde_json::json!({"step_index":0,"source":"USER","type":"USER_INPUT","status":"DONE",
                "created_at":"2026-12-17T10:00:00Z","content":"write some notes"}),
            serde_json::json!({"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE",
            "created_at":"2026-12-17T10:00:01Z",
            "tool_calls":[
                {"name":"write_file","args":{"Path":"/tmp/demo/notes.md","Content":"x","Overwrite":false}},
                {"name":"run_command","args":{"CommandLine":"cat /tmp/demo/notes.md","WaitMsBeforeAsync":0}},
                {"name":"read_file","args":{"Path":"/tmp/demo/readme.md"}},
                {"name":"edit_file","args":{"Edits":[{"Path":"/tmp/demo/lib.rs","Old":"a","New":"b"}]}},
                {"name":"call_mcp_tool","args":{"ServerName":"x","ToolName":"y"}}
            ]}),
            serde_json::json!({"step_index":2,"source":"SYSTEM","type":"GENERIC","status":"DONE",
                "created_at":"2026-12-17T10:00:02Z","content":"ok"}),
        ];
        let mut f = std::fs::File::create(&path).unwrap();
        for rec in &records {
            writeln!(f, "{rec}").unwrap();
        }
        drop(f);

        let emit = parse_antigravity(&path, TextMode::None).unwrap();
        let calls: Vec<(&str, &str)> = emit
            .tool_calls
            .iter()
            .map(|c| (c.raw_tool.as_str(), c.tool_class.as_str()))
            .collect();
        assert_eq!(
            calls,
            [
                ("write_file", "write"),
                ("run_command", "shell"),
                ("read_file", "read"),
                ("edit_file", "edit"),
                ("call_mcp_tool", "mcp"),
            ]
        );
        assert!(emit.tool_calls.iter().all(|c| c.step_id.ends_with(":1")));
        assert!(
            emit.tool_calls.iter().all(|c| c.arg_preview.is_none()),
            "--text none"
        );
        assert_eq!(emit.sessions[0].n_tool_calls, 5);

        let touch = |p: &str| {
            emit.file_touches
                .iter()
                .find(|t| t.path == p)
                .map(|t| t.op.as_str())
                .unwrap_or_else(|| panic!("no touch for {p}: {:?}", emit.file_touches))
        };
        assert_eq!(touch("/tmp/demo/notes.md"), "write");
        assert_eq!(touch("/tmp/demo/readme.md"), "read");
        assert_eq!(touch("/tmp/demo/lib.rs"), "edit");
    }

    #[test]
    fn a_secret_across_the_nested_preview_cut_leaves_no_fragment() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp
            .path()
            .join("antigravity")
            .join("brain")
            .join("11111111-2222-3333-4444-666666666666")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        let path = logs.join("transcript.jsonl");
        let secret = format!("sk-ant-{}", "Q".repeat(40));
        // `{"Content":"` is 12 characters, so the secret starts 10 before the 2,000 cut.
        let content = format!("{}{secret} tail", "a".repeat(1978));
        let rec = serde_json::json!({"step_index":0,"type":"PLANNER_RESPONSE","status":"DONE",
            "created_at":"2026-12-17T10:00:01Z",
            "tool_calls":[{"name":"write_file","args":{"Content":content}}]});
        std::fs::write(&path, format!("{rec}\n")).unwrap();

        for mode in [TextMode::TieredRedacted, TextMode::CompatPreview] {
            let emit = parse_antigravity(&path, mode).unwrap();
            let preview = emit.tool_calls[0].arg_preview.as_deref().unwrap();
            assert!(
                !preview.contains("sk-ant"),
                "{mode:?} kept a fragment: {preview}"
            );
            assert!(!preview.contains("QQQ"), "{mode:?} kept a fragment");
        }
    }

    #[test]
    fn title_secret_is_redacted_and_recorded_in_emit_findings() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("sess-secret-5555/.system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let bearer_secret = ["Bearer", "ag_title_secret_0123456789abcdef"].join(" ");
        std::fs::write(
            dir.path().join("sess-secret-5555/metadata.json"),
            serde_json::json!({ "title": format!("Check {bearer_secret}") }).to_string(),
        )
        .unwrap();
        let rec = serde_json::json!({
            "step_index": 0,
            "type": "USER_INPUT",
            "created_at": "2026-12-08T10:00:00Z",
            "content": "clean body"
        });
        std::fs::write(&transcript, format!("{rec}\n")).unwrap();

        let emit = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        let title = emit.sessions[0].title.as_deref().unwrap();
        assert!(!title.contains(&bearer_secret));
        assert!(title.contains("[REDACTED:bearer]"));
        assert_eq!(emit.redactions.get("bearer"), Some(&1));
        assert!(!emit.secret_findings.is_empty());
    }

    #[test]
    fn a_system_record_between_a_call_and_its_output_keeps_the_call_open() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("sess-sys/.system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let recs = [
            serde_json::json!({"step_index": 0, "source": "MODEL", "type": "PLANNER_RESPONSE",
                "tool_calls": [{"id": "tc-1", "name": "read_file", "args": {"Path": "/w/r/a.rs"}}]}),
            serde_json::json!({"step_index": 1, "source": "SYSTEM", "type": "EPHEMERAL_MESSAGE",
                "content": "Context refreshed."}),
            serde_json::json!({"step_index": 2, "source": "SYSTEM", "type": "GENERIC",
                "status": "DONE", "content": "File contents returned."}),
        ];
        let body: String = recs.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(&transcript, body).unwrap();
        let emit = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        assert_eq!(emit.tool_calls[0].ok, Some(true));
        assert_eq!(emit.steps.last().unwrap().role, "tool");
    }

    #[test]
    fn tool_output_is_a_tool_step_and_settles_its_nested_call() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("sess-out/.system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let transcript = logs.join("transcript.jsonl");
        let recs = [
            serde_json::json!({"step_index": 0, "source": "USER", "type": "USER_INPUT",
                "content": "Run the tests."}),
            serde_json::json!({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE",
            "tool_calls": [
                {"id": "tc-1", "name": "read_file", "args": {"Path": "/w/r/src/a.rs"}},
                {"id": "tc-2", "name": "run_command", "args": {"CommandLine": "cargo test"}}
            ]}),
            // Names its call: settles tc-2 out of order.
            serde_json::json!({"step_index": 2, "source": "SYSTEM", "type": "GENERIC",
                "status": "DONE", "tool_call_id": "tc-2",
                "content": "error: could not compile `r`"}),
            // Names none: settles the oldest open call, tc-1.
            serde_json::json!({"step_index": 3, "source": "SYSTEM", "type": "GENERIC",
                "status": "DONE", "content": "File contents returned."}),
            // Nothing left open: stays an event.
            serde_json::json!({"step_index": 4, "source": "SYSTEM", "type": "GENERIC",
                "status": "DONE", "content": "Indexing finished."}),
            serde_json::json!({"step_index": 5, "source": "MODEL", "type": "PLANNER_RESPONSE",
                "tool_calls": [{"id": "tc-3", "name": "read_file", "args": {"Path": "/w/r/b.rs"}}]}),
            // A model step closes tc-3 unanswered.
            serde_json::json!({"step_index": 6, "source": "MODEL", "type": "PLANNER_RESPONSE",
                "content": "Done."}),
            serde_json::json!({"step_index": 7, "source": "SYSTEM", "type": "GENERIC",
                "status": "DONE", "content": "late output"}),
        ];
        let body: String = recs.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(&transcript, body).unwrap();

        let emit = parse_antigravity(&transcript, TextMode::TieredRedacted).unwrap();
        let roles: Vec<&str> = emit.steps.iter().map(|s| s.role.as_str()).collect();
        assert_eq!(
            roles,
            [
                "user",
                "assistant",
                "tool",
                "tool",
                "event",
                "assistant",
                "assistant",
                "event"
            ]
        );
        let ok: Vec<(Option<&str>, Option<bool>)> = emit
            .tool_calls
            .iter()
            .map(|c| (c.native_call_id.as_deref(), c.ok))
            .collect();
        assert_eq!(
            ok,
            [
                (Some("tc-1"), Some(true)),
                (Some("tc-2"), Some(false)),
                (Some("tc-3"), None)
            ]
        );
    }
}
