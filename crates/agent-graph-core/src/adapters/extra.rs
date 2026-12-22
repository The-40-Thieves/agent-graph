//! Connectors for OpenCode, GitHub Copilot CLI, Gemini CLI, Cursor, Qwen Code, and Junie.

use super::{
    AGENT_COPILOT, AGENT_CURSOR, AGENT_GEMINI_CLI, AGENT_JUNIE, AGENT_OPENCODE, AGENT_QWEN,
    ReadOnlySqlite, add_structured_arg_touches, add_touch, blocks_text, looks_failed_text,
    read_jsonl_records, resolve_relative, sort_paths, sql_value_str, sql_value_ts,
    sqlite_table_columns, strip_transcript_ext, value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{classify_tool, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::parse_ts;
use rusqlite::types::Value as SqlValue;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

// ---------------------------------------------------------------------------
// OpenCode (`~/.local/share/opencode/opencode.db`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_opencode(root: &Path) -> Vec<PathBuf> {
    if !root.exists() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(root).max_depth(3).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().is_some_and(|n| n == "opencode.db") {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

struct OpenCodeSess {
    id: String,
    parent_id: Option<String>,
    title: Option<String>,
    cwd: Option<String>,
    model: Option<String>,
    started_at: Option<chrono::NaiveDateTime>,
    ended_at: Option<chrono::NaiveDateTime>,
    archived: bool,
    usage: Option<TokenUsage>,
}

struct OpenCodeMsg {
    id: String,
    msg_type: String,
    data: Map<String, Value>,
    ts: Option<chrono::NaiveDateTime>,
}

struct OpenCodePart {
    part_type: String,
    call_id: Option<String>,
    data: Map<String, Value>,
}

fn read_opencode_sessions_from_table(
    conn: &rusqlite::Connection,
    table: &str,
    out: &mut BTreeMap<String, OpenCodeSess>,
) {
    let cols = sqlite_table_columns(conn, table);
    if !cols.contains("id") {
        return;
    }
    let dir_expr = if cols.contains("directory") && cols.contains("path") {
        "coalesce(nullif(directory, ''), path)"
    } else if cols.contains("directory") {
        "directory"
    } else {
        "NULL"
    };
    let sel = [
        "id",
        if cols.contains("parent_id") {
            "parent_id"
        } else {
            "NULL"
        },
        if cols.contains("title") {
            "title"
        } else {
            "NULL"
        },
        dir_expr,
        if cols.contains("model") {
            "model"
        } else {
            "NULL"
        },
        if cols.contains("time_created") {
            "time_created"
        } else {
            "NULL"
        },
        if cols.contains("time_updated") {
            "time_updated"
        } else {
            "NULL"
        },
        if cols.contains("time_archived") {
            "time_archived"
        } else {
            "NULL"
        },
        if cols.contains("tokens_input") {
            "tokens_input"
        } else {
            "NULL"
        },
        if cols.contains("tokens_output") {
            "tokens_output"
        } else {
            "NULL"
        },
        if cols.contains("tokens_cache_read") {
            "tokens_cache_read"
        } else {
            "NULL"
        },
        if cols.contains("tokens_cache_write") {
            "tokens_cache_write"
        } else {
            "NULL"
        },
    ];
    let sql = format!(
        "SELECT {} FROM \"{table}\" ORDER BY time_created, id",
        sel.join(", ")
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return;
    };
    while let Ok(Some(r)) = rows.next() {
        let Ok(id) = r.get::<_, String>(0) else {
            continue;
        };
        let parent_id = sql_value_str(&r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null));
        let title = sql_value_str(&r.get::<_, SqlValue>(2).unwrap_or(SqlValue::Null));
        let cwd = sql_value_str(&r.get::<_, SqlValue>(3).unwrap_or(SqlValue::Null));
        let model = sql_value_str(&r.get::<_, SqlValue>(4).unwrap_or(SqlValue::Null));
        let started_at = sql_value_ts(&r.get::<_, SqlValue>(5).unwrap_or(SqlValue::Null));
        let ended_at = sql_value_ts(&r.get::<_, SqlValue>(6).unwrap_or(SqlValue::Null));
        let archived = !matches!(
            r.get::<_, SqlValue>(7).unwrap_or(SqlValue::Null),
            SqlValue::Null
        );
        let inp = r
            .get::<_, Option<i64>>(8)
            .unwrap_or(None)
            .filter(|&v| v > 0);
        let outp = r
            .get::<_, Option<i64>>(9)
            .unwrap_or(None)
            .filter(|&v| v > 0);
        let cr = r
            .get::<_, Option<i64>>(10)
            .unwrap_or(None)
            .filter(|&v| v > 0);
        let cw = r
            .get::<_, Option<i64>>(11)
            .unwrap_or(None)
            .filter(|&v| v > 0);
        let usage = if inp.is_some() || outp.is_some() || cr.is_some() || cw.is_some() {
            Some(TokenUsage {
                input_tokens: inp,
                output_tokens: outp,
                cache_write_tokens: cw,
                cache_read_tokens: cr,
                cost_usd: None,
                cost_source: None,
            })
        } else {
            None
        };
        out.insert(
            id.clone(),
            OpenCodeSess {
                id,
                parent_id,
                title,
                cwd,
                model,
                started_at,
                ended_at,
                archived,
                usage,
            },
        );
    }
}

pub fn parse_opencode(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let db = ReadOnlySqlite::open(path)?;
    let mut sess_map: BTreeMap<String, OpenCodeSess> = BTreeMap::new();
    read_opencode_sessions_from_table(&db.conn, "session", &mut sess_map);
    read_opencode_sessions_from_table(&db.conn, "session_v2", &mut sess_map);

    let mut msgs_by_sess: BTreeMap<String, Vec<OpenCodeMsg>> = BTreeMap::new();
    for mtable in ["message", "session_message"] {
        let mcols = sqlite_table_columns(&db.conn, mtable);
        if !mcols.contains("session_id") || !mcols.contains("data") {
            continue;
        }
        let ord = if mcols.contains("seq") {
            "seq, rowid"
        } else {
            "time_created, rowid"
        };
        let type_col = if mcols.contains("type") {
            "type"
        } else {
            "'message'"
        };
        let id_col = if mcols.contains("id") {
            "id"
        } else {
            "cast(rowid as text)"
        };
        let ts_col = if mcols.contains("time_created") {
            "time_created"
        } else {
            "NULL"
        };
        let sql = format!(
            "SELECT session_id, {id_col}, {type_col}, {ts_col}, data FROM \"{mtable}\" ORDER BY session_id, {ord}"
        );
        if let Ok(mut stmt) = db.conn.prepare(&sql)
            && let Ok(mut rows) = stmt.query([])
        {
            while let Ok(Some(r)) = rows.next() {
                let Ok(sid) = r.get::<_, String>(0) else {
                    continue;
                };
                let mid = sql_value_str(&r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null))
                    .unwrap_or_default();
                let mtype = r
                    .get::<_, String>(2)
                    .unwrap_or_else(|_| "message".to_string());
                let ts = sql_value_ts(&r.get::<_, SqlValue>(3).unwrap_or(SqlValue::Null));
                let raw: String = r.get(4).unwrap_or_default();
                let data = match serde_json::from_str::<Value>(&raw) {
                    Ok(Value::Object(m)) => m,
                    _ => Map::new(),
                };
                msgs_by_sess.entry(sid).or_default().push(OpenCodeMsg {
                    id: mid,
                    msg_type: mtype,
                    data,
                    ts,
                });
            }
        }
    }

    let mut parts_by_msg: BTreeMap<String, Vec<OpenCodePart>> = BTreeMap::new();
    for ptable in ["part", "session_part"] {
        let pcols = sqlite_table_columns(&db.conn, ptable);
        if !pcols.contains("message_id") || !pcols.contains("data") {
            continue;
        }
        let ord = if pcols.contains("ordinal") {
            "ordinal, rowid"
        } else {
            "time_created, rowid"
        };
        let type_col = if pcols.contains("type") {
            "type"
        } else {
            "'text'"
        };
        let cid_col = if pcols.contains("call_id") {
            "call_id"
        } else {
            "NULL"
        };
        let sql = format!(
            "SELECT message_id, {type_col}, {cid_col}, data FROM \"{ptable}\" ORDER BY message_id, {ord}"
        );
        if let Ok(mut stmt) = db.conn.prepare(&sql)
            && let Ok(mut rows) = stmt.query([])
        {
            while let Ok(Some(r)) = rows.next() {
                let Ok(mid) = r.get::<_, String>(0) else {
                    continue;
                };
                let ptype = r.get::<_, String>(1).unwrap_or_else(|_| "text".to_string());
                let cid = sql_value_str(&r.get::<_, SqlValue>(2).unwrap_or(SqlValue::Null));
                let raw: String = r.get(3).unwrap_or_default();
                let data = match serde_json::from_str::<Value>(&raw) {
                    Ok(Value::Object(m)) => m,
                    _ => Map::new(),
                };
                parts_by_msg.entry(mid).or_default().push(OpenCodePart {
                    part_type: ptype,
                    call_id: cid,
                    data,
                });
            }
        }
    }

    let mut out = Emit::default();
    for (_, s) in sess_map {
        let session_id = format!("opencode:{}", s.id);
        let msgs = msgs_by_sess.remove(&s.id).unwrap_or_default();
        let mut sub = Emit::default();
        let mut seq: i64 = 0;
        let mut n_tools: i64 = 0;
        let mut prev_step: Option<String> = None;
        let mut touch_seen = HashSet::new();

        for (idx, m) in msgs.iter().enumerate() {
            let role = m
                .data
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or(if m.msg_type.is_empty() {
                    "event"
                } else {
                    m.msg_type.as_str()
                })
                .to_string();
            let parts = parts_by_msg.get(&m.id).map(Vec::as_slice).unwrap_or(&[]);
            let mut texts = Vec::new();
            if let Some(txt) = m.data.get("text").and_then(Value::as_str)
                && !txt.is_empty()
            {
                texts.push(txt.to_string());
            }
            for p in parts {
                if let Some(t) = p.data.get("text").and_then(Value::as_str)
                    && !t.is_empty()
                {
                    texts.push(t.to_string());
                }
            }
            let body = texts.join("\n");
            let step_id = format!("{session_id}:{seq}");
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                &role,
                false,
                &mut sub,
            );
            let usage = if idx + 1 == msgs.len() { s.usage } else { None };
            sub.steps.push(StepRow {
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_OPENCODE.to_string(),
                seq,
                prev_step_id: prev_step.clone(),
                native_id: (!m.id.is_empty()).then(|| m.id.clone()),
                replay: false,
                role: role.clone(),
                kind: format!("opencode/{}", m.msg_type),
                ts: m.ts,
                text_len: len,
                text: stored,
                usage,
            });
            prev_step = Some(step_id.clone());
            seq += 1;

            for p in parts {
                if p.part_type == "tool" || p.data.contains_key("tool") {
                    let raw_tool = p
                        .data
                        .get("tool")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_string();
                    let tclass = classify_tool(Some(&raw_tool));
                    let state = p.data.get("state").and_then(Value::as_object);
                    let input_val = state
                        .and_then(|st| st.get("input"))
                        .or_else(|| p.data.get("input"))
                        .unwrap_or(&Value::Null);
                    let ok = state
                        .and_then(|st| st.get("status"))
                        .and_then(Value::as_str)
                        .map(|st| st == "completed");
                    let args_str = py_json_dumps(input_val);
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
                        &mut sub,
                    );
                    let call_id = format!("{step_id}:{n_tools}");
                    sub.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: p.call_id.clone(),
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_OPENCODE.to_string(),
                        tool_class: tclass.to_string(),
                        raw_tool,
                        ts: m.ts,
                        ok,
                        nested: false,
                        arg_digest: digest(Some(args_slice), 16),
                        arg_preview: preview,
                    });
                    n_tools += 1;
                    add_structured_arg_touches(
                        input_val,
                        crate::paths::class_op(tclass),
                        Some(&call_id),
                        Some(&step_id),
                        &session_id,
                        AGENT_OPENCODE,
                        m.ts,
                        &mut sub,
                        &mut touch_seen,
                    );
                    let how = if tclass == "exec" { "shell" } else { "prose" };
                    for (found, op, how_m) in mine_paths(Some(args_slice), "unknown", 40, how) {
                        add_touch(
                            &mut sub,
                            Some(&found),
                            &op,
                            &how_m,
                            Some(&call_id),
                            Some(&step_id),
                            &session_id,
                            AGENT_OPENCODE,
                            m.ts,
                            &mut touch_seen,
                        );
                    }
                }
            }
        }

        if seq == 0
            && let Some(ref title) = s.title
        {
            let step_id = format!("{session_id}:0");
            let (stored, len) =
                apply_text_policy(Some(title), text_mode, "system", false, &mut sub);
            sub.steps.push(StepRow {
                step_id,
                session_id: session_id.clone(),
                agent: AGENT_OPENCODE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: Some(s.id.clone()),
                replay: false,
                role: "system".to_string(),
                kind: "opencode/summary".to_string(),
                ts: s.started_at,
                text_len: len,
                text: stored,
                usage: s.usage,
            });
            seq = 1;
        }

        let project = s.cwd.as_deref().and_then(|c| normalize_path(Some(c)));
        resolve_relative(&mut sub, project.as_deref());
        let project_key = project.as_deref().map(path_key);
        let parent_sid = s.parent_id.as_deref().map(|p| format!("opencode:{p}"));

        sub.sessions.push(SessionRow {
            session_id,
            thread_id: Some(s.id),
            agent: AGENT_OPENCODE.to_string(),
            source_path: path.to_string_lossy().into_owned(),
            title: s.title,
            started_at: s.started_at,
            ended_at: s.ended_at,
            project: project.clone(),
            project_key,
            git_branch: None,
            model: s.model,
            parent_session_id: parent_sid.clone(),
            is_subagent: parent_sid.is_some(),
            n_steps: seq,
            n_tool_calls: n_tools,
            cli_version: None,
            source_pruned: s.archived,
            source_id: None,
            source_kind: None,
            workspace_original: project,
        });
        out.extend(sub);
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// GitHub Copilot CLI (`~/.copilot/session-state/<uuid>/events.jsonl` or `workspace.yaml`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_copilot(root: &Path) -> Vec<PathBuf> {
    let base = if root.join("session-state").is_dir() {
        root.join("session-state")
    } else {
        root.to_path_buf()
    };
    if !base.is_dir() {
        return Vec::new();
    }
    let mut dirs: HashSet<PathBuf> = HashSet::new();
    for entry in WalkDir::new(&base).max_depth(3).into_iter().flatten() {
        let p = entry.path();
        if p.is_file()
            && let Some(name) = p.file_name().and_then(|n| n.to_str())
            && (name == "events.jsonl" || name == "workspace.yaml")
            && let Some(parent) = p.parent()
        {
            dirs.insert(parent.to_path_buf());
        }
    }
    let mut out = Vec::new();
    for dir in dirs {
        let ev = dir.join("events.jsonl");
        let ws = dir.join("workspace.yaml");
        if ev.is_file() {
            out.push(ev);
        } else if ws.is_file() {
            out.push(ws);
        }
    }
    sort_paths(&mut out);
    out
}

fn parse_simple_yaml_kv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            if !val.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

pub fn parse_copilot(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let raw_id = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "session".to_string());
    let session_id = format!("copilot:{raw_id}");

    let ws_kv =
        super::read_capped_to_string(&dir.join("workspace.yaml"), super::MAX_SIDECAR_FILE_BYTES)
            .map(|t| parse_simple_yaml_kv(&t))
            .unwrap_or_default();
    let mut cwd = ws_kv
        .get("cwd")
        .cloned()
        .or_else(|| ws_kv.get("workspace").cloned());
    let mut git_branch = ws_kv
        .get("git_branch")
        .cloned()
        .or_else(|| ws_kv.get("branch").cloned());
    let mut title = ws_kv.get("summary").cloned();
    let mut model: Option<String> = None;
    let mut version: Option<String> = None;
    let mut first_ts = ws_kv
        .get("created_at")
        .and_then(|s| parse_ts(Some(&Value::String(s.clone()))));
    let mut last_ts = ws_kv
        .get("updated_at")
        .and_then(|s| parse_ts(Some(&Value::String(s.clone()))));

    let mut emit = Emit::default();
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step: Option<String> = None;
    let mut touch_seen = HashSet::new();
    let mut call_index: HashMap<String, usize> = HashMap::new();

    if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
        read_jsonl_records(path, &mut emit, |emit, rec| {
            let kind = rec.get("type").and_then(Value::as_str).unwrap_or("event");
            let ts = parse_ts(rec.get("timestamp"));
            if let Some(t) = ts {
                if first_ts.is_none() || first_ts.is_some_and(|ft| t < ft) {
                    first_ts = Some(t);
                }
                if last_ts.is_none() || last_ts.is_some_and(|lt| t > lt) {
                    last_ts = Some(t);
                }
            }
            let data = rec.get("data").and_then(Value::as_object);
            if kind == "session.start"
                && let Some(d) = data
            {
                if let Some(v) = value_to_opt_str(d.get("copilotVersion")) {
                    version = Some(format!("copilot {v}"));
                }
                if let Some(ctx) = d.get("context").and_then(Value::as_object) {
                    if cwd.is_none() {
                        cwd = value_to_opt_str(ctx.get("cwd"));
                    }
                    if git_branch.is_none() {
                        git_branch = value_to_opt_str(ctx.get("branch"));
                    }
                }
            } else if kind == "session.shutdown"
                && let Some(d) = data
                && let Some(metrics) = d.get("modelMetrics").and_then(Value::as_object)
                && model.is_none()
            {
                model = metrics.keys().next().cloned();
            }

            let step_id = format!("{session_id}:{seq}");
            let (role, body, failed) = match kind {
                "user.message" | "user_message" => (
                    "user",
                    data.and_then(|d| d.get("content").or_else(|| d.get("prompt")))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    false,
                ),
                "assistant.message" | "assistant_message" => (
                    "assistant",
                    data.and_then(|d| d.get("content"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    false,
                ),
                "tool.execution_complete" => {
                    let out_txt = data
                        .and_then(|d| d.get("result").or_else(|| d.get("error")))
                        .map(|v| match v {
                            Value::String(s) => s.clone(),
                            other => py_json_dumps(other),
                        })
                        .unwrap_or_default();
                    let ok_flag = data.and_then(|d| d.get("success")).and_then(Value::as_bool);
                    if let Some(cid) = data.and_then(|d| value_to_opt_str(d.get("toolCallId")))
                        && let Some(&idx) = call_index.get(&cid)
                    {
                        emit.tool_calls[idx].ok =
                            ok_flag.or_else(|| Some(!looks_failed_text(Some(&out_txt))));
                    }
                    let is_fail = ok_flag == Some(false) || looks_failed_text(Some(&out_txt));
                    ("tool", out_txt, is_fail)
                }
                _ => ("event", String::new(), false),
            };
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                role,
                failed,
                emit,
            );
            emit.steps.push(StepRow {
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_COPILOT.to_string(),
                seq,
                prev_step_id: prev_step.clone(),
                native_id: value_to_opt_str(rec.get("id")),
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

            if kind == "tool.execution_start"
                && let Some(d) = data
            {
                let raw_name = d
                    .get("toolName")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_string();
                let tclass = classify_tool(Some(&raw_name));
                let native_call = value_to_opt_str(d.get("toolCallId"));
                let args_val = d.get("arguments").unwrap_or(&Value::Null);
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
                    agent: AGENT_COPILOT.to_string(),
                    tool_class: tclass.to_string(),
                    raw_tool: raw_name,
                    ts,
                    ok: None,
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
                    AGENT_COPILOT,
                    ts,
                    emit,
                    &mut touch_seen,
                );
            }
        })?;
    } else {
        if title.is_none() {
            title = ws_kv.get("repository").cloned().or_else(|| cwd.clone());
        }
        let body = title.clone().or_else(|| cwd.clone()).unwrap_or_default();
        let (stored, len) = apply_text_policy(
            if body.is_empty() { None } else { Some(&body) },
            text_mode,
            "system",
            false,
            &mut emit,
        );
        emit.steps.push(StepRow {
            step_id: format!("{session_id}:0"),
            session_id: session_id.clone(),
            agent: AGENT_COPILOT.to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: Some(raw_id.clone()),
            replay: false,
            role: "system".to_string(),
            kind: "workspace_metadata".to_string(),
            ts: first_ts,
            text_len: len,
            text: stored,
            usage: None,
        });
        seq = 1;
    }

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    emit.sessions.push(SessionRow {
        session_id,
        thread_id: Some(raw_id),
        agent: AGENT_COPILOT.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at: first_ts,
        ended_at: last_ts,
        project: project.clone(),
        project_key,
        git_branch,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version: version,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original: project,
    });
    Ok(emit)
}

// ---------------------------------------------------------------------------
// Gemini CLI (`~/.gemini/tmp/*/chats/*.json`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn iter_gemini_cli(root: &Path) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(root).max_depth(5).into_iter().flatten() {
        let p = entry.path();
        if p.is_file()
            && p.extension().is_some_and(|e| e == "json")
            && p.parent()
                .and_then(|d| d.file_name())
                .is_some_and(|n| n == "chats")
        {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

pub fn parse_gemini_cli(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let text = super::read_capped_to_string(path, super::MAX_SESSION_FILE_BYTES)?;
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let Some(obj) = val.as_object() else {
        return Ok(Emit::default());
    };
    let stem = strip_transcript_ext(path);
    let session_id = format!("gemini-cli:{stem}");
    let thread_id = value_to_opt_str(obj.get("sessionId"));
    let project_raw = value_to_opt_str(obj.get("projectRoot"))
        .or_else(|| value_to_opt_str(obj.get("cwd")))
        .or_else(|| {
            let chats_dir = path.parent()?;
            let proj_root_file = chats_dir.parent()?.join(".project_root");
            let content =
                super::read_capped_to_string(&proj_root_file, super::MAX_SIDECAR_FILE_BYTES)
                    .ok()?;
            content
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(ToString::to_string)
        });
    let project = project_raw.as_deref().and_then(|c| normalize_path(Some(c)));
    let first_ts = parse_ts(obj.get("startTime"));
    let last_ts = parse_ts(obj.get("lastUpdated"));
    let mut emit = Emit::default();
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step: Option<String> = None;
    let mut touch_seen = HashSet::new();
    let mut model: Option<String> = None;

    if let Some(msgs) = obj.get("messages").and_then(Value::as_array) {
        for m in msgs {
            let role = m
                .get("type")
                .or_else(|| m.get("role"))
                .and_then(Value::as_str)
                .map(|r| {
                    if r == "gemini" || r == "model" {
                        "assistant"
                    } else {
                        r
                    }
                })
                .unwrap_or("event")
                .to_string();
            if model.is_none() {
                model = value_to_opt_str(m.get("model"));
            }
            let ts = parse_ts(m.get("timestamp"));
            let body = match m.get("content") {
                Some(Value::String(s)) => s.clone(),
                other => blocks_text(other),
            };
            let step_id = format!("{session_id}:{seq}");
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                &role,
                false,
                &mut emit,
            );
            let usage = m
                .get("tokens")
                .and_then(Value::as_object)
                .map(|u| TokenUsage {
                    input_tokens: u.get("input").and_then(Value::as_i64),
                    output_tokens: u.get("output").and_then(Value::as_i64),
                    cache_write_tokens: None,
                    cache_read_tokens: u.get("cached").and_then(Value::as_i64),
                    cost_usd: None,
                    cost_source: None,
                });
            emit.steps.push(StepRow {
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_GEMINI_CLI.to_string(),
                seq,
                prev_step_id: prev_step.clone(),
                native_id: value_to_opt_str(m.get("id")),
                replay: false,
                role: role.clone(),
                kind: format!("gemini_cli/{role}"),
                ts,
                text_len: len,
                text: stored,
                usage,
            });
            prev_step = Some(step_id.clone());
            seq += 1;

            if let Some(tcs) = m.get("toolCalls").and_then(Value::as_array) {
                for tc in tcs {
                    let raw_tool = tc
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_string();
                    let tclass = classify_tool(Some(&raw_tool));
                    let args_val = tc.get("args").unwrap_or(&Value::Null);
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
                        &mut emit,
                    );
                    let call_id = format!("{step_id}:{n_tools}");
                    emit.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: value_to_opt_str(tc.get("id")),
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_GEMINI_CLI.to_string(),
                        tool_class: tclass.to_string(),
                        raw_tool,
                        ts,
                        ok: tc
                            .get("status")
                            .and_then(Value::as_str)
                            .map(|s| s == "success"),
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
                        AGENT_GEMINI_CLI,
                        ts,
                        &mut emit,
                        &mut touch_seen,
                    );
                }
            }
        }
    }

    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: AGENT_GEMINI_CLI.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title: None,
        started_at: first_ts,
        ended_at: last_ts,
        project: project.clone(),
        project_key,
        git_branch: None,
        model,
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

// ---------------------------------------------------------------------------
// Generic JSONL / Text connectors: Cursor, Qwen Code, Junie
// ---------------------------------------------------------------------------

const CURSOR_NOISY_DIRS: &[&str] = &[
    "node_modules",
    "Cache",
    "CachedData",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "Crashpad",
    "Service Worker",
    "IndexedDB",
    "Local Storage",
    "Session Storage",
    "blob_storage",
    "logs",
    "extensions",
];

#[must_use]
pub fn iter_cursor(root: &Path) -> Vec<PathBuf> {
    let base = if root.join("projects").is_dir() {
        root.join("projects")
    } else {
        root.to_path_buf()
    };
    if !base.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(&base)
        .into_iter()
        .filter_entry(|e| {
            !e.file_type().is_dir()
                || e.file_name()
                    .to_str()
                    .is_none_or(|n| !CURSOR_NOISY_DIRS.contains(&n))
        })
        .flatten()
    {
        let p = entry.path();
        if p.is_file()
            && p.ancestors()
                .any(|a| a.file_name().is_some_and(|n| n == "agent-transcripts"))
            && p.extension().is_some_and(|e| e == "jsonl" || e == "txt")
        {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

#[must_use]
pub fn iter_qwen(root: &Path) -> Vec<PathBuf> {
    iter_sub_jsonl(root, &["projects", "sessions"])
}

#[must_use]
pub fn iter_junie(root: &Path) -> Vec<PathBuf> {
    iter_sub_jsonl(root, &["sessions"])
}

fn iter_sub_jsonl(root: &Path, subdirs: &[&str]) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut bases = Vec::new();
    for sub in subdirs {
        let p = root.join(sub);
        if p.is_dir() {
            bases.push(p);
        }
    }
    if bases.is_empty() {
        bases.push(root.to_path_buf());
    }
    let mut found = Vec::new();
    for base in bases {
        for entry in WalkDir::new(&base).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().is_some_and(|e| e == "jsonl") {
                found.push(p.to_path_buf());
            }
        }
    }
    sort_paths(&mut found);
    found
}

fn parse_generic_jsonl(agent: &str, path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let stem = strip_transcript_ext(path);
    let resolved_sid = if agent == AGENT_JUNIE && stem.eq_ignore_ascii_case("events") {
        path.parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .map(str::trim)
            .filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case("sessions"))
            .map(ToString::to_string)
            .unwrap_or(stem)
    } else {
        stem
    };
    let session_id = format!("{agent}:{resolved_sid}");
    let mut thread_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut model: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step: Option<String> = None;
    let mut touch_seen = HashSet::new();

    if path.extension().and_then(|e| e.to_str()) == Some("txt") {
        let txt = super::read_capped_to_string(path, super::MAX_SESSION_FILE_BYTES)?;
        let (stored, len) = apply_text_policy(Some(&txt), text_mode, "assistant", false, &mut emit);
        emit.steps.push(StepRow {
            step_id: format!("{session_id}:0"),
            session_id: session_id.clone(),
            agent: agent.to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "assistant".to_string(),
            kind: "transcript_text".to_string(),
            ts: None,
            text_len: len,
            text: stored,
            usage: None,
        });
        seq = 1;
    } else {
        read_jsonl_records(path, &mut emit, |emit, rec| {
            let ts = parse_ts(rec.get("timestamp").or_else(|| rec.get("ts")));
            if let Some(t) = ts {
                if first_ts.is_none() {
                    first_ts = Some(t);
                }
                last_ts = Some(t);
            }
            if thread_id.is_none() {
                thread_id =
                    value_to_opt_str(rec.get("sessionId").or_else(|| rec.get("session_id")));
            }
            if cwd.is_none() {
                cwd = value_to_opt_str(rec.get("cwd"));
            }
            if model.is_none() {
                model = value_to_opt_str(rec.get("model"));
            }
            let msg = rec.get("message").and_then(Value::as_object).unwrap_or(rec);
            let role = msg
                .get("role")
                .or_else(|| rec.get("role"))
                .or_else(|| rec.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("event")
                .to_string();
            let body = match msg.get("content").or_else(|| rec.get("text")) {
                Some(Value::String(s)) => s.clone(),
                other => blocks_text(other),
            };
            let step_id = format!("{session_id}:{seq}");
            let (stored, len) = apply_text_policy(
                if body.is_empty() { None } else { Some(&body) },
                text_mode,
                &role,
                false,
                emit,
            );
            emit.steps.push(StepRow {
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: agent.to_string(),
                seq,
                prev_step_id: prev_step.clone(),
                native_id: value_to_opt_str(rec.get("id").or_else(|| rec.get("uuid"))),
                replay: false,
                role: role.clone(),
                kind: role.clone(),
                ts,
                text_len: len,
                text: stored,
                usage: None,
            });
            prev_step = Some(step_id.clone());
            seq += 1;

            if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    let func = tc.get("function").unwrap_or(tc);
                    let raw_tool = func
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_string();
                    let tclass = classify_tool(Some(&raw_tool));
                    let args_val = func
                        .get("arguments")
                        .or_else(|| tc.get("input"))
                        .unwrap_or(&Value::Null);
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
                    emit.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: value_to_opt_str(tc.get("id")),
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: agent.to_string(),
                        tool_class: tclass.to_string(),
                        raw_tool,
                        ts,
                        ok: None,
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
                        agent,
                        ts,
                        emit,
                        &mut touch_seen,
                    );
                }
            }
        })?;
    }

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    let final_thread_id = if agent == AGENT_JUNIE {
        thread_id.or_else(|| {
            (!resolved_sid.eq_ignore_ascii_case("events") && !resolved_sid.is_empty())
                .then_some(resolved_sid)
        })
    } else {
        thread_id
    };
    emit.sessions.push(SessionRow {
        session_id,
        thread_id: final_thread_id,
        agent: agent.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title: None,
        started_at: first_ts,
        ended_at: last_ts,
        project: project.clone(),
        project_key,
        git_branch: None,
        model,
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

pub fn parse_cursor(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    parse_generic_jsonl(AGENT_CURSOR, path, text_mode)
}

/// Token counts from a Gemini-style `usageMetadata`, as the provider reports them: input
/// includes cached tokens, as Codex's does, and output includes thinking tokens.
fn gemini_usage(val: Option<&Value>) -> Option<TokenUsage> {
    let u = val.and_then(Value::as_object)?;
    let input = u.get("promptTokenCount").and_then(Value::as_i64);
    let candidates = u.get("candidatesTokenCount").and_then(Value::as_i64);
    let thoughts = u.get("thoughtsTokenCount").and_then(Value::as_i64);
    let output = match (candidates, thoughts) {
        (None, None) => None,
        (c, t) => Some(c.unwrap_or(0).saturating_add(t.unwrap_or(0))),
    };
    let cache_read = u.get("cachedContentTokenCount").and_then(Value::as_i64);
    if input.is_none() && output.is_none() && cache_read.is_none() {
        return None;
    }
    Some(TokenUsage {
        input_tokens: input,
        output_tokens: output,
        cache_write_tokens: None,
        cache_read_tokens: cache_read,
        cost_usd: None,
        cost_source: None,
    })
}

/// The text of a `functionResponse`: its `output`, its `error`, or the whole response.
fn function_response_text(resp: &Value) -> String {
    let r = resp.get("response").unwrap_or(&Value::Null);
    for key in ["output", "error", "content"] {
        match r.get(key) {
            Some(Value::String(s)) if !s.is_empty() => return s.clone(),
            Some(Value::String(_)) | Some(Value::Null) | None => {}
            Some(v) => return py_json_dumps(v),
        }
    }
    if r.is_null() {
        String::new()
    } else {
        py_json_dumps(r)
    }
}

/// Whether a Qwen `functionResponse` failed: its own `error` says so, or the record's
/// `toolCallResult.status` is not "success" and that result is for this call. A result that
/// names a `callId` speaks only for that call, since a record can hold several responses.
fn qwen_response_failed(resp: &Value, result: Option<&Value>) -> bool {
    let has_error = resp
        .get("response")
        .and_then(|r| r.get("error"))
        .is_some_and(|e| !e.is_null() && e.as_str() != Some(""));
    if has_error {
        return true;
    }
    let Some(result) = result else {
        return false;
    };
    let result_call = result.get("callId").and_then(Value::as_str);
    let resp_id = resp.get("id").and_then(Value::as_str);
    let applies = match (result_call, resp_id) {
        (Some(c), Some(id)) => c == id,
        _ => true,
    };
    applies
        && result
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s != "success")
}

/// One tool call of a Qwen record: a row, its argument touches, and its native id indexed so
/// a later result can mark it.
#[allow(clippy::too_many_arguments)]
fn push_qwen_call(
    raw_tool: String,
    args_val: &Value,
    native_call_id: Option<String>,
    step_id: &str,
    session_id: &str,
    ts: Option<chrono::NaiveDateTime>,
    text_mode: TextMode,
    n_tools: &mut i64,
    call_index: &mut HashMap<String, usize>,
    touch_seen: &mut HashSet<(String, String)>,
    emit: &mut Emit,
) {
    let tclass = classify_tool(Some(&raw_tool));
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
    if let Some(id) = &native_call_id {
        call_index.insert(id.clone(), emit.tool_calls.len());
    }
    emit.tool_calls.push(ToolCallRow {
        call_id: call_id.clone(),
        native_call_id,
        step_id: step_id.to_string(),
        session_id: session_id.to_string(),
        agent: AGENT_QWEN.to_string(),
        tool_class: tclass.to_string(),
        raw_tool,
        ts,
        ok: None,
        nested: false,
        arg_digest: digest(Some(args_slice), 16),
        arg_preview: preview,
    });
    *n_tools += 1;
    add_structured_arg_touches(
        args_val,
        crate::paths::class_op(tclass),
        Some(&call_id),
        Some(step_id),
        session_id,
        AGENT_QWEN,
        ts,
        emit,
        touch_seen,
    );
}

/// Parse a Qwen Code chat (`projects/<cwd>/chats/<id>.jsonl`).
///
/// Current Qwen Code records each turn as `{uuid, sessionId, timestamp, type, cwd,
/// gitBranch, model, version, message: {role, parts}, usageMetadata, toolCallResult}`, with
/// Gemini-style `{text}`, `{functionCall}` and `{functionResponse}` parts. A record without
/// `parts` is read the older way: `content` or `text`, and OpenAI-style `tool_calls`.
pub fn parse_qwen(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let mut emit = Emit::default();
    let stem = strip_transcript_ext(path);
    let session_id = format!("{AGENT_QWEN}:{stem}");
    let mut thread_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut model: Option<String> = None;
    let mut git_branch: Option<String> = None;
    let mut cli_version: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut prev_step: Option<String> = None;
    let mut touch_seen = HashSet::new();
    // Native call id -> index in `emit.tool_calls`, so a result can mark its call.
    let mut call_index: HashMap<String, usize> = HashMap::new();

    read_jsonl_records(path, &mut emit, |emit, rec| {
        let ts = parse_ts(rec.get("timestamp").or_else(|| rec.get("ts")));
        if let Some(t) = ts {
            first_ts.get_or_insert(t);
            last_ts = Some(t);
        }
        if thread_id.is_none() {
            thread_id = value_to_opt_str(rec.get("sessionId").or_else(|| rec.get("session_id")));
        }
        if cwd.is_none() {
            cwd = value_to_opt_str(rec.get("cwd"));
        }
        if model.is_none() {
            model = value_to_opt_str(rec.get("model"));
        }
        if git_branch.is_none() {
            git_branch = value_to_opt_str(rec.get("gitBranch"));
        }
        if cli_version.is_none() {
            cli_version = value_to_opt_str(rec.get("version"));
        }
        let rec_type = rec.get("type").and_then(Value::as_str).unwrap_or("");
        let msg = rec.get("message").and_then(Value::as_object).unwrap_or(rec);
        let parts: &[Value] = msg
            .get("parts")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice);
        let responses: Vec<&Value> = parts
            .iter()
            .filter_map(|p| p.get("functionResponse"))
            .collect();
        let raw_role = msg
            .get("role")
            .or_else(|| rec.get("role"))
            .and_then(Value::as_str)
            .unwrap_or(rec_type);
        let role = if rec_type == "tool_result" || !responses.is_empty() {
            "tool"
        } else {
            match raw_role {
                "model" | "gemini" => "assistant",
                "" => "event",
                r => r,
            }
        };

        let mut body = if parts.is_empty() {
            match msg.get("content").or_else(|| rec.get("text")) {
                Some(Value::String(s)) => s.clone(),
                other => blocks_text(other),
            }
        } else {
            parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        };
        for resp in &responses {
            let out = function_response_text(resp);
            if !out.is_empty() {
                if !body.is_empty() {
                    body.push('\n');
                }
                body.push_str(&out);
            }
        }
        let result = rec.get("toolCallResult");
        let failed = responses.iter().any(|r| qwen_response_failed(r, result));
        let step_id = format!("{session_id}:{seq}");
        let (stored, len) = apply_text_policy(
            if body.is_empty() { None } else { Some(&body) },
            text_mode,
            role,
            failed,
            emit,
        );
        emit.steps.push(StepRow {
            step_id: step_id.clone(),
            session_id: session_id.clone(),
            agent: AGENT_QWEN.to_string(),
            seq,
            prev_step_id: prev_step.clone(),
            native_id: value_to_opt_str(rec.get("uuid").or_else(|| rec.get("id"))),
            replay: false,
            role: role.to_string(),
            kind: if rec_type.is_empty() {
                role.to_string()
            } else {
                rec_type.to_string()
            },
            ts,
            text_len: len,
            text: stored,
            usage: gemini_usage(rec.get("usageMetadata")),
        });
        prev_step = Some(step_id.clone());
        seq += 1;

        for fc in parts.iter().filter_map(|p| p.get("functionCall")) {
            let raw_tool = fc
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_string();
            push_qwen_call(
                raw_tool,
                fc.get("args").unwrap_or(&Value::Null),
                value_to_opt_str(fc.get("id")),
                &step_id,
                &session_id,
                ts,
                text_mode,
                &mut n_tools,
                &mut call_index,
                &mut touch_seen,
                emit,
            );
        }
        if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
            for tc in tcs {
                let func = tc.get("function").unwrap_or(tc);
                let raw_tool = func
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_string();
                // OpenAI-style arguments are usually a JSON string; parse it so its paths count.
                let raw_args = func
                    .get("arguments")
                    .or_else(|| tc.get("input"))
                    .unwrap_or(&Value::Null);
                let parsed_args = raw_args
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .filter(Value::is_object);
                push_qwen_call(
                    raw_tool,
                    parsed_args.as_ref().unwrap_or(raw_args),
                    value_to_opt_str(tc.get("id")),
                    &step_id,
                    &session_id,
                    ts,
                    text_mode,
                    &mut n_tools,
                    &mut call_index,
                    &mut touch_seen,
                    emit,
                );
            }
        }

        // A result marks its call: see `qwen_response_failed`.
        let result_call = result.and_then(|r| r.get("callId")).and_then(Value::as_str);
        for resp in &responses {
            let Some(id) = resp.get("id").and_then(Value::as_str).or(result_call) else {
                continue;
            };
            let Some(&idx) = call_index.get(id) else {
                continue;
            };
            emit.tool_calls[idx].ok = Some(!qwen_response_failed(resp, result));
        }
    })?;

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    emit.sessions.push(SessionRow {
        session_id,
        thread_id,
        agent: AGENT_QWEN.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title: None,
        started_at: first_ts,
        ended_at: last_ts,
        project: project.clone(),
        project_key,
        git_branch,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps: seq,
        n_tool_calls: n_tools,
        cli_version,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original: project,
    });
    Ok(emit)
}

pub fn parse_junie(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    parse_generic_jsonl(AGENT_JUNIE, path, text_mode)
}

#[cfg(test)]
mod qwen_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn huge_usage_counts_do_not_overflow() {
        let u = json!({"candidatesTokenCount": i64::MAX, "thoughtsTokenCount": 1});
        assert_eq!(
            gemini_usage(Some(&u)).unwrap().output_tokens,
            Some(i64::MAX)
        );
    }

    #[test]
    fn an_empty_output_falls_through_to_the_error() {
        let r = json!({"response": {"output": "", "error": "boom"}});
        assert_eq!(function_response_text(&r), "boom");
        let r = json!({"response": {"output": ""}});
        assert_eq!(function_response_text(&r), "{\"output\": \"\"}");
    }

    fn write_session(dir: &tempfile::TempDir, lines: &[Value]) -> std::path::PathBuf {
        let path = dir.path().join("s.jsonl");
        let body: Vec<String> = lines.iter().map(Value::to_string).collect();
        std::fs::write(&path, body.join("\n")).unwrap();
        path
    }

    #[test]
    fn each_response_in_a_record_marks_its_own_call() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_session(
            &dir,
            &[
                json!({"sessionId": "q1", "type": "assistant", "timestamp": "2026-11-20T09:00:00Z",
                    "message": {"role": "model", "parts": [
                        {"functionCall": {"id": "a", "name": "run_shell_command", "args": {"command": "false"}}},
                        {"functionCall": {"id": "b", "name": "run_shell_command", "args": {"command": "true"}}}]}}),
                json!({"sessionId": "q1", "type": "tool_result", "timestamp": "2026-11-20T09:00:01Z",
                    "toolCallResult": {"status": "success"},
                    "message": {"role": "user", "parts": [
                        {"functionResponse": {"id": "a", "response": {"error": "boom"}}},
                        {"functionResponse": {"id": "b", "response": {"output": "ok"}}}]}}),
            ],
        );
        let emit = parse_qwen(&path, TextMode::TieredRedacted).unwrap();
        let ok: Vec<Option<bool>> = emit.tool_calls.iter().map(|c| c.ok).collect();
        assert_eq!(ok, vec![Some(false), Some(true)]);
    }

    #[test]
    fn a_result_status_speaks_only_for_the_call_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_session(
            &dir,
            &[
                json!({"sessionId": "q3", "type": "assistant", "timestamp": "2026-11-20T09:00:00Z",
                    "message": {"role": "model", "parts": [
                        {"functionCall": {"id": "a", "name": "run_shell_command", "args": {"command": "false"}}},
                        {"functionCall": {"id": "b", "name": "run_shell_command", "args": {"command": "true"}}}]}}),
                json!({"sessionId": "q3", "type": "tool_result", "timestamp": "2026-11-20T09:00:01Z",
                    "toolCallResult": {"callId": "a", "status": "error"},
                    "message": {"role": "user", "parts": [
                        {"functionResponse": {"id": "a", "response": {"output": "exit 1"}}},
                        {"functionResponse": {"id": "b", "response": {"output": "ok"}}}]}}),
            ],
        );
        let emit = parse_qwen(&path, TextMode::TieredRedacted).unwrap();
        let ok: Vec<Option<bool>> = emit.tool_calls.iter().map(|c| c.ok).collect();
        assert_eq!(ok, vec![Some(false), Some(true)]);
    }

    #[test]
    fn a_long_failed_output_keeps_its_tail() {
        let dir = tempfile::tempdir().unwrap();
        let out = format!("{}FINAL ERROR LINE", "x".repeat(5000));
        let path = write_session(
            &dir,
            &[
                json!({"sessionId": "q2", "type": "assistant", "timestamp": "2026-11-20T09:00:00Z",
                    "message": {"role": "model", "parts": [
                        {"functionCall": {"id": "a", "name": "run_shell_command", "args": {"command": "make"}}}]}}),
                json!({"sessionId": "q2", "type": "tool_result", "timestamp": "2026-11-20T09:00:01Z",
                    "toolCallResult": {"status": "error"},
                    "message": {"role": "user", "parts": [
                        {"functionResponse": {"id": "a", "response": {"output": out}}}]}}),
            ],
        );
        let emit = parse_qwen(&path, TextMode::TieredRedacted).unwrap();
        let text = emit.steps[1].text.as_deref().unwrap_or("");
        assert!(text.contains("FINAL ERROR LINE"), "{text:?}");
    }
}
