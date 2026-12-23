//! Chat export adapter for claude.ai `conversations.json`, ChatGPT `conversations.json`,
//! and Google Takeout Gemini activity JSON archives (`~/.agent-graph/exports/**/*.json`).

use super::{AGENT_CHAT_EXPORT, add_touch, sort_paths, strip_transcript_ext, value_to_opt_str};
use crate::model::{Emit, SessionRow, StepRow, TextMode};
use crate::paths::mine_paths;
use crate::redact::apply_text_policy;
use crate::timestamp::parse_ts;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Yield exported conversation JSON files under `root`.
#[must_use]
pub fn iter_chat_exports(root: &Path) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(root).max_depth(4).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().is_some_and(|e| e == "json") {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

/// Parse ChatGPT, claude.ai, or Google Takeout Gemini export JSON into `Emit`.
pub fn parse_chat_export(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let text = super::read_capped_to_string(path, super::MAX_EXPORT_FILE_BYTES)?;
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(m) => {
            if let Some(Value::Array(convs)) = m.get("conversations") {
                convs.iter().collect()
            } else {
                vec![&val]
            }
        }
        _ => return Ok(Emit::default()),
    };
    if items.is_empty() {
        return Ok(Emit::default());
    }

    // Detect Google Takeout Gemini activity entries (flat array of activity items).
    if items
        .first()
        .and_then(|v| v.as_object())
        .is_some_and(|o| o.contains_key("header") || o.contains_key("safeHtmlItem"))
    {
        return parse_takeout_activities(path, &items, text_mode);
    }

    let mut out = Emit::default();
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.contains_key("mapping") {
            out.extend(parse_chatgpt_conv(path, idx, obj, text_mode));
        } else if obj.contains_key("chat_messages") {
            out.extend(parse_claude_ai_conv(path, idx, obj, text_mode));
        }
    }
    Ok(out)
}

fn parse_chatgpt_conv(
    path: &Path,
    idx: usize,
    obj: &serde_json::Map<String, Value>,
    text_mode: TextMode,
) -> Emit {
    let mut emit = Emit::default();
    let raw_id = value_to_opt_str(obj.get("conversation_id"))
        .or_else(|| value_to_opt_str(obj.get("id")))
        .unwrap_or_else(|| format!("{}-{idx}", strip_transcript_ext(path)));
    let session_id = format!("chat-export:chatgpt:{raw_id}");
    let title = value_to_opt_str(obj.get("title"));
    let started_at = parse_ts(obj.get("create_time"));
    let ended_at = parse_ts(obj.get("update_time"));

    let mut chain: Vec<&serde_json::Map<String, Value>> = Vec::new();
    if let Some(mapping) = obj.get("mapping").and_then(Value::as_object) {
        if let Some(cur) = obj.get("current_node").and_then(Value::as_str) {
            let mut cursor = Some(cur);
            let mut visited = HashSet::new();
            while let Some(nid) = cursor {
                if !visited.insert(nid) {
                    break;
                }
                let Some(node) = mapping.get(nid).and_then(Value::as_object) else {
                    break;
                };
                chain.push(node);
                cursor = node.get("parent").and_then(Value::as_str);
            }
            chain.reverse();
        } else {
            // Order deterministically by create_time if current_node is absent.
            let mut nodes: Vec<&serde_json::Map<String, Value>> =
                mapping.values().filter_map(Value::as_object).collect();
            nodes.sort_by_key(|n| {
                n.get("message")
                    .and_then(|m| m.get("create_time"))
                    .and_then(Value::as_f64)
                    .map(|f| (f * 1_000.0) as i64)
                    .unwrap_or(0)
            });
            chain = nodes;
        }
    }

    let mut seq: i64 = 0;
    let mut prev_step: Option<String> = None;
    let mut model: Option<String> = None;
    let mut touch_seen = HashSet::new();

    for node in chain {
        let Some(msg) = node.get("message").and_then(Value::as_object) else {
            continue;
        };
        let role = msg
            .get("author")
            .and_then(|a| a.get("role"))
            .and_then(Value::as_str)
            .unwrap_or("event")
            .to_string();
        let msg_model = value_to_opt_str(msg.get("metadata").and_then(|m| m.get("model_slug")));
        if model.is_none() {
            model.clone_from(&msg_model);
        }
        let body = msg
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(Value::as_array)
            .map(|parts| {
                parts
                    .iter()
                    .filter_map(|p| p.as_str().map(ToString::to_string))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        if body.is_empty() && role == "system" {
            continue;
        }
        let ts = parse_ts(msg.get("create_time"));
        let step_id = format!("{session_id}:{seq}");
        let (stored, len) = apply_text_policy(
            if body.is_empty() { None } else { Some(&body) },
            text_mode,
            &role,
            false,
            &mut emit,
        );
        emit.steps.push(StepRow {
            model: msg_model,
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: AGENT_CHAT_EXPORT.to_string(),
            seq,
            prev_step_id: prev_step.clone(),
            native_id: value_to_opt_str(msg.get("id")),
            replay: false,
            role: role.clone(),
            kind: format!("chatgpt/{role}"),
            ts,
            text_len: len,
            text: stored,
            usage: None,
        });
        prev_step = Some(step_id.clone());
        seq += 1;

        for (found, op, m) in mine_paths(Some(&body), "unknown", 20, "prose") {
            add_touch(
                &mut emit,
                Some(&found),
                &op,
                &m,
                None,
                Some(&step_id),
                &session_id,
                AGENT_CHAT_EXPORT,
                ts,
                &mut touch_seen,
            );
        }
    }

    emit.sessions.push(SessionRow {
        session_id,
        thread_id: Some(raw_id),
        agent: AGENT_CHAT_EXPORT.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at,
        ended_at,
        project: None,
        project_key: None,
        git_branch: None,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: 0,
        cli_version: None,
        source_pruned: true,
        source_id: None,
        source_kind: None,
        workspace_original: None,
    });
    emit
}

fn parse_claude_ai_conv(
    path: &Path,
    idx: usize,
    obj: &serde_json::Map<String, Value>,
    text_mode: TextMode,
) -> Emit {
    let mut emit = Emit::default();
    let raw_id = value_to_opt_str(obj.get("uuid"))
        .or_else(|| value_to_opt_str(obj.get("id")))
        .unwrap_or_else(|| format!("{}-{idx}", strip_transcript_ext(path)));
    let session_id = format!("chat-export:claude-ai:{raw_id}");
    let title = value_to_opt_str(obj.get("name")).or_else(|| value_to_opt_str(obj.get("title")));
    let started_at = parse_ts(obj.get("created_at"));
    let ended_at = parse_ts(obj.get("updated_at"));
    let mut seq: i64 = 0;
    let mut prev_step: Option<String> = None;
    let mut touch_seen = HashSet::new();

    if let Some(msgs) = obj.get("chat_messages").and_then(Value::as_array) {
        for m in msgs {
            let role = match m.get("sender").and_then(Value::as_str).unwrap_or("event") {
                "human" => "user",
                other => other,
            }
            .to_string();
            let body = value_to_opt_str(m.get("text")).unwrap_or_else(|| {
                m.get("content")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|b| b.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            });
            let ts = parse_ts(m.get("created_at"));
            let step_id = format!("{session_id}:{seq}");
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                &role,
                false,
                &mut emit,
            );
            emit.steps.push(StepRow {
                model: None,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_CHAT_EXPORT.to_string(),
                seq,
                prev_step_id: prev_step.clone(),
                native_id: value_to_opt_str(m.get("uuid")),
                replay: false,
                role: role.clone(),
                kind: format!("claude_ai/{role}"),
                ts,
                text_len: len,
                text: stored,
                usage: None,
            });
            prev_step = Some(step_id.clone());
            seq += 1;
            for (found, op, m_how) in mine_paths(Some(&body), "unknown", 20, "prose") {
                add_touch(
                    &mut emit,
                    Some(&found),
                    &op,
                    &m_how,
                    None,
                    Some(&step_id),
                    &session_id,
                    AGENT_CHAT_EXPORT,
                    ts,
                    &mut touch_seen,
                );
            }
        }
    }

    emit.sessions.push(SessionRow {
        session_id,
        thread_id: Some(raw_id),
        agent: AGENT_CHAT_EXPORT.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at,
        ended_at,
        project: None,
        project_key: None,
        git_branch: None,
        model: None,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: 0,
        cli_version: None,
        source_pruned: true,
        source_id: None,
        source_kind: None,
        workspace_original: None,
    });
    emit
}

fn parse_takeout_activities(
    path: &Path,
    items: &[&Value],
    text_mode: TextMode,
) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let stem = strip_transcript_ext(path);
    let session_id = format!("chat-export:takeout:{stem}");
    let mut seq: i64 = 0;
    let mut prev_step: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut touch_seen = HashSet::new();
    let _unused: HashMap<String, usize> = HashMap::new();

    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let ts = parse_ts(obj.get("time"));
        if let Some(t) = ts {
            if first_ts.is_none() || first_ts.is_some_and(|ft| t < ft) {
                first_ts = Some(t);
            }
            if last_ts.is_none() || last_ts.is_some_and(|lt| t > lt) {
                last_ts = Some(t);
            }
        }
        // The activity title (`Prompted ...`) and its subtitles are what the user sent;
        // `safeHtmlItem` is the model's reply.
        let mut prompt_parts = Vec::new();
        if let Some(t) = obj.get("title").and_then(Value::as_str)
            && !t.is_empty()
        {
            prompt_parts.push(t.to_string());
        }
        if let Some(subs) = obj.get("subtitles").and_then(Value::as_array) {
            for s in subs {
                if let Some(name) = s.get("name").and_then(Value::as_str)
                    && !name.is_empty()
                {
                    prompt_parts.push(name.to_string());
                }
            }
        }
        let mut reply_parts = Vec::new();
        if let Some(htmls) = obj.get("safeHtmlItem").and_then(Value::as_array) {
            for h in htmls {
                if let Some(html) = h.get("html").and_then(Value::as_str)
                    && !html.is_empty()
                {
                    reply_parts.push(html.to_string());
                }
            }
        }

        let mut turns = Vec::new();
        if !prompt_parts.is_empty() {
            turns.push((
                "user",
                "takeout/activity",
                idx.to_string(),
                prompt_parts.join("\n"),
            ));
        }
        if !reply_parts.is_empty() {
            turns.push((
                "assistant",
                "takeout/response",
                format!("{idx}:response"),
                reply_parts.join("\n"),
            ));
        }
        for (role, kind, native_id, body) in turns {
            let step_id = format!("{session_id}:{seq}");
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                role,
                false,
                &mut emit,
            );
            emit.steps.push(StepRow {
                model: None,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_CHAT_EXPORT.to_string(),
                seq,
                prev_step_id: prev_step.clone(),
                native_id: Some(native_id),
                replay: false,
                role: role.to_string(),
                kind: kind.to_string(),
                ts,
                text_len: len,
                text: stored,
                usage: None,
            });
            prev_step = Some(step_id.clone());
            seq += 1;
            for (found, op, m) in mine_paths(Some(&body), "unknown", 20, "prose") {
                add_touch(
                    &mut emit,
                    Some(&found),
                    &op,
                    &m,
                    None,
                    Some(&step_id),
                    &session_id,
                    AGENT_CHAT_EXPORT,
                    ts,
                    &mut touch_seen,
                );
            }
        }
    }

    emit.sessions.push(SessionRow {
        session_id,
        thread_id: Some(stem),
        agent: AGENT_CHAT_EXPORT.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title: Some("Google Takeout Gemini Export".to_string()),
        started_at: first_ts,
        ended_at: last_ts,
        project: None,
        project_key: None,
        git_branch: None,
        model: None,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: 0,
        cli_version: None,
        source_pruned: true,
        source_id: None,
        source_kind: None,
        workspace_original: None,
    });
    Ok(emit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_only_takeout_activity_has_no_empty_user_step() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("MyActivity.json");
        let items = serde_json::json!([{
            "header": "Gemini Apps",
            "time": "2026-11-22T10:05:00.000Z",
            "safeHtmlItem": [{"html": "<p>Done.</p>"}]
        }]);
        std::fs::write(&path, items.to_string()).unwrap();
        let emit = parse_chat_export(&path, TextMode::TieredRedacted).unwrap();
        let roles: Vec<&str> = emit.steps.iter().map(|s| s.role.as_str()).collect();
        assert_eq!(roles, ["assistant"]);
        assert_eq!(emit.sessions[0].n_steps, 1);
    }

    #[test]
    fn takeout_activity_splits_into_user_prompt_and_assistant_reply() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("MyActivity.json");
        let items = serde_json::json!([
            {
                "header": "Gemini Apps",
                "title": "Prompted Summarize the release plan",
                "time": "2026-11-22T10:05:00.000Z",
                "subtitles": [{"name": "Shared from a conversation"}],
                "safeHtmlItem": [{"html": "<p>Ship the parser fix first.</p>"}]
            },
            {
                "header": "Gemini Apps",
                "title": "Prompted Anything else?",
                "time": "2026-11-22T10:06:00.000Z"
            }
        ]);
        std::fs::write(&path, items.to_string()).unwrap();

        let emit = parse_chat_export(&path, TextMode::TieredRedacted).unwrap();
        let roles: Vec<&str> = emit.steps.iter().map(|s| s.role.as_str()).collect();
        assert_eq!(roles, ["user", "assistant", "user"]);
        assert_eq!(
            emit.steps[0].text.as_deref(),
            Some("Prompted Summarize the release plan\nShared from a conversation")
        );
        assert_eq!(
            emit.steps[1].text.as_deref(),
            Some("<p>Ship the parser fix first.</p>")
        );
        assert_eq!(emit.steps[1].kind, "takeout/response");
        assert_eq!(
            emit.steps[1].prev_step_id.as_deref(),
            Some(emit.steps[0].step_id.as_str())
        );
        assert_eq!(emit.steps[1].ts, emit.steps[0].ts);
        assert_eq!(emit.sessions[0].n_steps, 3);
    }
}
