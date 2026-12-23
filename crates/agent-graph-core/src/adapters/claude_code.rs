//! Claude Code adapter (`~/.claude/projects/<encoded-cwd>/*.jsonl` and `*/subagents/**/*.jsonl`).

use super::{
    AGENT_CLAUDE, add_touch, blocks_text, clamp_chars, read_jsonl_records, resolve_relative,
    sort_paths, value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{class_op, classify_tool, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::parse_ts;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const CC_PATH_FIELDS: &[&str] = &["file_path", "notebook_path", "filePath"];

/// Yield Claude Code session and subagent transcript paths under `root`.
#[must_use]
pub fn iter_claude_code(root: &Path) -> Vec<PathBuf> {
    let projects = root.join("projects");
    if !projects.is_dir() {
        return Vec::new();
    }

    let mut top_level = Vec::new();
    let mut subagents = Vec::new();

    if let Ok(proj_dirs) = std::fs::read_dir(&projects) {
        for proj_entry in proj_dirs.flatten() {
            let proj_path = proj_entry.path();
            if !proj_path.is_dir() {
                continue;
            }
            if let Ok(items) = std::fs::read_dir(&proj_path) {
                for item in items.flatten() {
                    let p = item.path();
                    if p.is_file() && p.extension().is_some_and(|e| e == "jsonl") {
                        top_level.push(p);
                    } else if p.is_dir() {
                        let sub_dir = p.join("subagents");
                        if sub_dir.is_dir() {
                            for entry in WalkDir::new(&sub_dir).into_iter().flatten() {
                                let sp = entry.path();
                                if sp.is_file()
                                    && sp.extension().is_some_and(|e| e == "jsonl")
                                    && sp
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .is_none_or(|n| !n.starts_with("journal.jsonl"))
                                {
                                    subagents.push(sp.to_path_buf());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    sort_paths(&mut top_level);
    sort_paths(&mut subagents);
    top_level.extend(subagents);
    top_level
}

fn extract_usage(message: Option<&Map<String, Value>>) -> Option<TokenUsage> {
    let usage = message?.get("usage")?.as_object()?;
    let input = usage.get("input_tokens").and_then(Value::as_i64);
    let output = usage.get("output_tokens").and_then(Value::as_i64);
    let cache_write = usage
        .get("cache_creation_input_tokens")
        .and_then(Value::as_i64);
    let cache_read = usage.get("cache_read_input_tokens").and_then(Value::as_i64);
    if input.is_none() && output.is_none() && cache_write.is_none() && cache_read.is_none() {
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

/// The first `sessionId` a transcript's records carry, if any.
///
/// Records without one (summaries, snapshots) can come first, so the scan reads on until
/// a record names its session rather than stopping after a fixed number of lines.
fn recorded_session_id(path: &Path) -> Option<String> {
    use std::io::BufRead;
    let file = std::fs::File::open(path).ok()?;
    std::io::BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str::<Value>(&line).ok())
        .find_map(|rec| value_to_opt_str(rec.get("sessionId")))
}

/// Row id of a subagent transcript `<parent>/subagents/**/<stem>.jsonl`.
///
/// A subagent's `agent-<id>` stem is unique only inside its parent session, and Claude Code
/// can leave the same file under a second session when one is forked or resumed. The file
/// under the session that ran it, which its records name as `sessionId`, keeps the bare stem,
/// so ids already stored stay as they are. Any other copy is scoped as `<parent>/<stem>`.
fn subagent_session_id(stem: &str, parent: &str, recorded: Option<&str>) -> String {
    if recorded == Some(parent) {
        stem.to_string()
    } else {
        format!("{parent}/{stem}")
    }
}

/// Parse a Claude Code JSONL transcript into an `Emit`.
pub fn parse_claude_code(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let agent = AGENT_CLAUDE;

    let parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let subagent_idx = parts.iter().position(|p| p == "subagents");
    let is_subagent = subagent_idx.is_some();
    let parent_session_id = subagent_idx.and_then(|idx| {
        if idx > 0 {
            Some(parts[idx - 1].clone())
        } else {
            None
        }
    });

    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let session_id = match parent_session_id.as_deref() {
        Some(parent) => subagent_session_id(&stem, parent, recorded_session_id(path).as_deref()),
        None => stem,
    };

    let mut thread_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut version: Option<String> = None;
    let mut model: Option<String> = None;
    let mut ai_title: Option<String> = None;
    let mut summary_title: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut touch_seen = HashSet::new();
    let mut call_index: HashMap<String, usize> = HashMap::new();
    let mut native_index: HashMap<String, String> = HashMap::new();
    let mut pending_parents: Vec<(usize, String)> = Vec::new();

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

        if let Some(v) = value_to_opt_str(rec.get("cwd")) {
            cwd = Some(v);
        }
        if let Some(v) = value_to_opt_str(rec.get("gitBranch")) {
            branch = Some(v);
        }
        if let Some(v) = value_to_opt_str(rec.get("version")) {
            version = Some(v);
        }
        if let Some(sid) = value_to_opt_str(rec.get("sessionId")) {
            thread_id = Some(sid);
        }

        // `ai-title` and `summary` records name the session; they are not turns, so they
        // become no step. The first ai-title wins, and a summary only stands in for a
        // session that has none.
        if kind == "ai-title" || kind == "summary" {
            let keys: &[&str] = if kind == "ai-title" {
                &["title", "aiTitle", "content"]
            } else {
                &["summary"]
            };
            let found = keys.iter().find_map(|key| {
                rec.get(*key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| clamp_chars(t, 300))
            });
            if kind == "ai-title" {
                if ai_title.is_none() {
                    ai_title = found;
                }
            } else if summary_title.is_none() {
                summary_title = found;
            }
            return;
        }

        let message = rec.get("message").and_then(Value::as_object);
        if let Some(m) = message.and_then(|m| value_to_opt_str(m.get("model"))) {
            model = Some(m);
        } else if let Some(m) = value_to_opt_str(rec.get("requestedModel")) {
            model = Some(m);
        }

        let step_id = format!("{session_id}:{seq}");
        let native_key = value_to_opt_str(rec.get("uuid"));
        let replay = native_key
            .as_ref()
            .is_some_and(|k| native_index.contains_key(k));
        let parent = value_to_opt_str(rec.get("parentUuid"));
        let prev_step_id = parent.as_ref().and_then(|p| native_index.get(p).cloned());
        if let Some(p) = parent
            && prev_step_id.is_none()
        {
            pending_parents.push((emit.steps.len(), p));
        }

        let role = message
            .and_then(|m| value_to_opt_str(m.get("role")))
            .unwrap_or_else(|| match kind.as_str() {
                "user" => "user".to_string(),
                "assistant" => "assistant".to_string(),
                _ => "event".to_string(),
            });
        let body = blocks_text(message.and_then(|m| m.get("content")));
        let (stored, length) = apply_text_policy(
            if body.is_empty() { None } else { Some(&body) },
            text_mode,
            &role,
            false,
            emit,
        );
        let usage = extract_usage(message);

        emit.steps.push(StepRow {
            model: None,
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: agent.to_string(),
            seq,
            prev_step_id,
            native_id: native_key.clone(),
            replay,
            role,
            kind,
            ts,
            text_len: length,
            text: stored,
            usage,
        });
        seq += 1;
        if let Some(nk) = native_key {
            native_index.insert(nk, step_id.clone());
        }

        let Some(content) = message
            .and_then(|m| m.get("content"))
            .and_then(Value::as_array)
        else {
            return;
        };

        for block in content {
            let Some(block_obj) = block.as_object() else {
                continue;
            };
            let btype = block_obj.get("type").and_then(Value::as_str).unwrap_or("");
            if btype == "tool_result" {
                if let Some(uid) = value_to_opt_str(block_obj.get("tool_use_id"))
                    && let Some(&target) = call_index.get(&uid)
                {
                    let is_err = block_obj
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    emit.tool_calls[target].ok = Some(!is_err);
                }
                continue;
            }
            if btype != "tool_use" {
                continue;
            }

            let name = block_obj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let tool_class = classify_tool(Some(&name));
            let native_call = value_to_opt_str(block_obj.get("id"));
            let call_id = format!("{step_id}:{n_tools}");
            let args_val = match block_obj.get("input") {
                Some(Value::Object(m)) => Value::Object(m.clone()),
                _ => Value::Object(Map::new()),
            };
            let arg_full = py_json_dumps(&args_val);
            let arg_json = take_chars(&arg_full, 20_000);
            let (preview, _) = apply_text_policy(
                if arg_json.is_empty() {
                    None
                } else {
                    Some(arg_json)
                },
                text_mode,
                "tool",
                false,
                emit,
            );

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
                raw_tool: name.clone(),
                ts,
                ok: None,
                nested: false,
                arg_digest: digest(Some(arg_json), 16),
                arg_preview: preview,
            });
            n_tools += 1;

            let args_map = args_val.as_object().expect("args_val is always Object");
            let default_op = class_op(tool_class);
            let mut found_tool_arg = false;
            for key in CC_PATH_FIELDS {
                if let Some(val) = args_map.get(*key).and_then(Value::as_str) {
                    add_touch(
                        emit,
                        Some(val),
                        default_op,
                        "tool_arg",
                        Some(&call_id),
                        Some(&step_id),
                        &session_id,
                        agent,
                        ts,
                        &mut touch_seen,
                    );
                    found_tool_arg = true;
                }
            }

            let lower_name = name.to_lowercase();
            if matches!(lower_name.as_str(), "grep" | "glob" | "ls")
                && let Some(search_root) = args_map.get("path").and_then(Value::as_str)
            {
                let op = if tool_class == "search" {
                    "search"
                } else {
                    "list"
                };
                add_touch(
                    emit,
                    Some(search_root),
                    op,
                    "tool_arg",
                    Some(&call_id),
                    Some(&step_id),
                    &session_id,
                    agent,
                    ts,
                    &mut touch_seen,
                );
                found_tool_arg = true;
            }

            if tool_class == "shell" {
                if let Some(command) = args_map.get("command").and_then(Value::as_str) {
                    for (found, op, how) in mine_paths(Some(command), "unknown", 40, "shell") {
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
            } else if !found_tool_arg && matches!(tool_class, "edit" | "write" | "read") {
                for val in args_map.values() {
                    if let Some(s) = val.as_str()
                        && s.chars().count() < 400
                    {
                        for (found, op, how) in mine_paths(Some(s), default_op, 40, "prose") {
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
        }
    })?;

    for (row_idx, parent_key) in pending_parents {
        if let Some(resolved) = native_index.get(&parent_key)
            && resolved != &emit.steps[row_idx].step_id
        {
            emit.steps[row_idx].prev_step_id = Some(resolved.clone());
        }
    }

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let workspace_original = project.clone();
    let project_key = project.as_deref().map(path_key);
    // A summary is conversation text, so it is kept under the text policy (none under
    // `--text none`, redacted otherwise).
    let title = ai_title.or_else(|| {
        let summary = summary_title?;
        let (stored, _) = apply_text_policy(Some(&summary), text_mode, "user", false, &mut emit);
        stored
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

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
        git_branch: branch,
        model,
        parent_session_id,
        is_subagent,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: version,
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
    fn uses_latest_cwd_for_project_and_relative_touches() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(
            f,
            r#"{{"type":"user","uuid":"u1","timestamp":"2026-12-08T10:00:00Z","cwd":"E:/Projects/first-repo","gitBranch":"main","version":"1.0","sessionId":"s1","message":{{"role":"user","content":"hi"}}}}"#
        )
        .unwrap();
        writeln!(
            f,
            r#"{{"type":"assistant","uuid":"a1","parentUuid":"u1","timestamp":"2026-12-08T10:00:01Z","cwd":"E:/Projects/second-repo","gitBranch":"feat/new","version":"1.1","sessionId":"s1","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"c1","name":"Edit","input":{{"file_path":"src/lib.rs"}}}}]}}}}"#
        )
        .unwrap();
        let emit = parse_claude_code(f.path(), TextMode::TieredRedacted).unwrap();
        assert_eq!(
            emit.sessions[0].project.as_deref(),
            Some("E:/Projects/second-repo")
        );
        assert_eq!(emit.sessions[0].git_branch.as_deref(), Some("feat/new"));
        assert_eq!(emit.sessions[0].cli_version.as_deref(), Some("1.1"));
        assert_eq!(emit.file_touches.len(), 1);
        assert_eq!(
            emit.file_touches[0].path,
            "E:/Projects/second-repo/src/lib.rs"
        );
    }

    fn write_lines(path: &Path, session: Option<&str>) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut rec = serde_json::json!({
            "type": "user",
            "uuid": "u1",
            "timestamp": "2026-12-08T10:00:00Z",
            "message": { "role": "user", "content": "run the check" }
        });
        if let Some(s) = session {
            rec["sessionId"] = Value::String(s.to_string());
        }
        std::fs::write(path, format!("{rec}\n")).unwrap();
    }

    #[test]
    fn a_subagent_copied_under_a_second_session_gets_its_own_id() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("projects").join("-tmp-demo");
        let original = proj
            .join("A")
            .join("subagents")
            .join("agent-a0000000000000001.jsonl");
        let copy = proj
            .join("B")
            .join("subagents")
            .join("agent-a0000000000000001.jsonl");
        write_lines(&original, Some("A"));
        write_lines(&copy, Some("A"));

        let a = parse_claude_code(&original, TextMode::None).unwrap();
        let b = parse_claude_code(&copy, TextMode::None).unwrap();
        // The file under the session that ran it keeps the id already stored for it.
        assert_eq!(a.sessions[0].session_id, "agent-a0000000000000001");
        assert_eq!(a.sessions[0].parent_session_id.as_deref(), Some("A"));
        assert_eq!(b.sessions[0].session_id, "B/agent-a0000000000000001");
        assert_eq!(b.sessions[0].parent_session_id.as_deref(), Some("B"));
        assert!(
            b.steps
                .iter()
                .all(|s| s.session_id == "B/agent-a0000000000000001")
        );
        assert!(b.steps[0].step_id.starts_with("B/agent-a0000000000000001:"));
    }

    #[test]
    fn subagent_ids_without_a_recorded_session_are_scoped_to_their_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp
            .path()
            .join("projects")
            .join("-tmp-demo")
            .join("A")
            .join("subagents")
            .join("workflows")
            .join("wf_1")
            .join("agent-a2.jsonl");
        write_lines(&nested, None);
        let e = parse_claude_code(&nested, TextMode::None).unwrap();
        assert_eq!(e.sessions[0].session_id, "A/agent-a2");
        assert_eq!(e.sessions[0].parent_session_id.as_deref(), Some("A"));

        // A top-level transcript is never scoped.
        let top = tmp
            .path()
            .join("projects")
            .join("-tmp-demo")
            .join("A.jsonl");
        write_lines(&top, Some("A"));
        assert_eq!(
            parse_claude_code(&top, TextMode::None).unwrap().sessions[0].session_id,
            "A"
        );
    }

    #[test]
    fn a_subagent_whose_session_id_comes_late_keeps_its_bare_id() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .join("projects")
            .join("-tmp-demo")
            .join("A")
            .join("subagents")
            .join("agent-a3.jsonl");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut body = String::new();
        for i in 0..80 {
            let rec = serde_json::json!({ "type": "summary", "summary": format!("note {i}") });
            body.push_str(&format!("{rec}\n"));
        }
        let rec = serde_json::json!({
            "type": "user",
            "uuid": "u1",
            "sessionId": "A",
            "timestamp": "2026-12-08T10:00:00Z",
            "message": { "role": "user", "content": "run the check" }
        });
        body.push_str(&format!("{rec}\n"));
        std::fs::write(&path, body).unwrap();
        let e = parse_claude_code(&path, TextMode::None).unwrap();
        assert_eq!(e.sessions[0].session_id, "agent-a3");
    }

    #[test]
    fn title_records_name_the_session_and_are_not_steps() {
        let user = r#"{"type":"user","uuid":"u1","timestamp":"2026-12-08T10:00:00Z","sessionId":"s1","message":{"role":"user","content":"hi"}}"#;
        let summary = r#"{"type":"summary","summary":"Fix off-by-one in parser","leafUuid":"u1"}"#;
        let ai_title =
            r#"{"type":"ai-title","sessionId":"s1","aiTitle":"Fix parser dropping last token"}"#;

        let parse = |lines: &[&str]| {
            let mut f = NamedTempFile::new().unwrap();
            for line in lines {
                writeln!(f, "{line}").unwrap();
            }
            parse_claude_code(f.path(), TextMode::TieredRedacted).unwrap()
        };

        // A summary alone titles the session.
        let emit = parse(&[summary, user]);
        assert_eq!(emit.steps.len(), 1);
        assert_eq!(emit.steps[0].kind, "user");
        assert_eq!(emit.sessions[0].n_steps, 1);
        assert_eq!(
            emit.sessions[0].title.as_deref(),
            Some("Fix off-by-one in parser")
        );
        assert_eq!(emit.steps[0].seq, 0);

        // A summary is conversation text: `--text none` keeps no title from it.
        let mut f = NamedTempFile::new().unwrap();
        writeln!(f, "{summary}").unwrap();
        writeln!(f, "{user}").unwrap();
        let emit = parse_claude_code(f.path(), TextMode::None).unwrap();
        assert_eq!(emit.sessions[0].title, None);

        // An ai-title wins over a summary whichever comes first.
        for lines in [[summary, user, ai_title], [ai_title, user, summary]] {
            let emit = parse(&lines);
            assert_eq!(emit.steps.len(), 1);
            assert_eq!(emit.sessions[0].n_steps, 1);
            assert_eq!(
                emit.sessions[0].title.as_deref(),
                Some("Fix parser dropping last token")
            );
        }
    }
}
