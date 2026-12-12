//! Antigravity adapter (`~/.gemini/*/brain/<uuid>/.system_generated/logs/transcript.jsonl`).

use super::{
    AGENT_ANTIGRAVITY, add_touch, read_jsonl_records, resolve_relative, sort_paths,
    value_to_opt_str,
};
use crate::model::{Emit, SessionRow, StepRow, TextMode, ToolCallRow, take_chars};
use crate::paths::{class_op, classify_tool, mine_paths, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::{parse_ts, parse_ts_str};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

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
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| {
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
    let session_id = parents
        .get(2)
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let thread_id = Some(session_id.clone());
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
        let replay = native_key
            .as_ref()
            .is_some_and(|k| native_seen.contains(k));
        let is_tool = is_ag_tool(&kind);
        let ok = if is_tool {
            rec.get("status")
                .and_then(Value::as_str)
                .map(|s| s == "success")
        } else {
            None
        };
        let is_failed = ok == Some(false);

        let step_id = format!("{session_id}:{seq}");
        let role = ag_role(&kind).to_string();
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
            _ => take_chars(&content, 2000),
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
        model: None,
        parent_session_id: None,
        is_subagent: false,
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
}
