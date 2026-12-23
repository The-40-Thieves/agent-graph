//! Hermes Agent adapter (`~/.hermes/state.db` and project-local `.hermes/state.db`).

use super::{
    AGENT_HERMES, ReadOnlySqlite, add_structured_arg_touches, add_touch, looks_failed_text,
    resolve_relative, sort_paths, sql_value_str, sql_value_ts, sqlite_table_columns,
    value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{classify_tool, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use rusqlite::types::Value as SqlValue;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Locate Hermes SQLite databases (`state.db`) under `root` (depth <= 4).
#[must_use]
pub fn iter_hermes(root: &Path) -> Vec<PathBuf> {
    if !root.exists() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(root).max_depth(4).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().is_some_and(|n| n == "state.db") {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

struct HermesSess {
    id: String,
    thread_id: Option<String>,
    title: Option<String>,
    model: Option<String>,
    cwd: Option<String>,
    git_branch: Option<String>,
    parent_session_id: Option<String>,
    started_at: Option<chrono::NaiveDateTime>,
    ended_at: Option<chrono::NaiveDateTime>,
    input_tokens: Option<i64>,
    output_tokens: Option<i64>,
    cache_read_tokens: Option<i64>,
    cache_write_tokens: Option<i64>,
    archived: bool,
}

struct HermesMsg {
    native_id: String,
    role: String,
    content: String,
    tool_call_id: Option<String>,
    tool_calls_json: Option<String>,
    tool_name: Option<String>,
    ts: Option<chrono::NaiveDateTime>,
    token_count: Option<i64>,
    reasoning: Option<String>,
}

/// Read a Hermes timestamp cell, rounded to whole microseconds.
/// REAL epoch seconds carry float noise (`...05.4` reads back as `...05.400000095`);
/// rounding to microseconds matches `parse_ts`, which every JSON-based adapter uses.
fn hermes_ts(val: &SqlValue) -> Option<chrono::NaiveDateTime> {
    use chrono::SubsecRound;
    sql_value_ts(val).map(|t| t.round_subsecs(6))
}

/// Resolve each session's thread: a child session joins its parent's thread, a root session
/// uses its own `thread_id` / `session_key`, else its id. Returned ids carry the `hermes:` prefix.
fn resolve_hermes_threads(sessions: &[HermesSess]) -> HashMap<String, String> {
    let by_id: HashMap<&str, &HermesSess> = sessions.iter().map(|s| (s.id.as_str(), s)).collect();
    let mut out = HashMap::new();
    for hs in sessions {
        let mut cur_id = hs.id.as_str();
        let mut cur = Some(hs);
        let mut seen: HashSet<&str> = HashSet::new();
        // Walk up parent links to the root; a parent missing from this db is still the thread root.
        while let Some(c) = cur {
            if !seen.insert(c.id.as_str()) {
                break;
            }
            match c.parent_session_id.as_deref() {
                Some(p) if !p.is_empty() && !seen.contains(p) => {
                    cur_id = p;
                    cur = by_id.get(p).copied();
                }
                _ => break,
            }
        }
        let root_thread = by_id
            .get(cur_id)
            .and_then(|r| r.thread_id.clone())
            .unwrap_or_else(|| cur_id.to_string());
        out.insert(hs.id.clone(), format!("hermes:{root_thread}"));
    }
    out
}

/// Parse a Hermes `state.db` SQLite store into an `Emit`.
pub fn parse_hermes(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let db = ReadOnlySqlite::open(path)?;
    let s_cols = sqlite_table_columns(&db.conn, "sessions");
    if !s_cols.contains("id") {
        return Ok(Emit::default());
    }

    let sel_s = [
        "id",
        if s_cols.contains("thread_id") {
            "thread_id"
        } else {
            "NULL"
        },
        if s_cols.contains("session_key") {
            "session_key"
        } else {
            "NULL"
        },
        if s_cols.contains("title") {
            "title"
        } else {
            "NULL"
        },
        if s_cols.contains("display_name") {
            "display_name"
        } else {
            "NULL"
        },
        if s_cols.contains("model") {
            "model"
        } else {
            "NULL"
        },
        if s_cols.contains("cwd") {
            "cwd"
        } else {
            "NULL"
        },
        if s_cols.contains("git_repo_root") {
            "git_repo_root"
        } else {
            "NULL"
        },
        if s_cols.contains("git_branch") {
            "git_branch"
        } else {
            "NULL"
        },
        if s_cols.contains("parent_session_id") {
            "parent_session_id"
        } else {
            "NULL"
        },
        if s_cols.contains("started_at") {
            "started_at"
        } else {
            "NULL"
        },
        if s_cols.contains("ended_at") {
            "ended_at"
        } else {
            "NULL"
        },
        if s_cols.contains("last_activity_at") {
            "last_activity_at"
        } else {
            "NULL"
        },
        if s_cols.contains("input_tokens") {
            "input_tokens"
        } else {
            "NULL"
        },
        if s_cols.contains("output_tokens") {
            "output_tokens"
        } else {
            "NULL"
        },
        if s_cols.contains("cache_read_tokens") {
            "cache_read_tokens"
        } else {
            "NULL"
        },
        if s_cols.contains("cache_write_tokens") {
            "cache_write_tokens"
        } else {
            "NULL"
        },
        if s_cols.contains("archived") {
            "archived"
        } else {
            "0"
        },
    ];
    let sess_sql = format!(
        "SELECT {} FROM sessions ORDER BY started_at, id",
        sel_s.join(", ")
    );

    let mut sessions = Vec::new();
    {
        let mut stmt = db
            .conn
            .prepare(&sess_sql)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        while let Ok(Some(r)) = rows.next() {
            let Ok(id) = r.get::<_, String>(0) else {
                continue;
            };
            let thread_id = sql_value_str(&r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null))
                .or_else(|| sql_value_str(&r.get::<_, SqlValue>(2).unwrap_or(SqlValue::Null)));
            let title = sql_value_str(&r.get::<_, SqlValue>(3).unwrap_or(SqlValue::Null))
                .or_else(|| sql_value_str(&r.get::<_, SqlValue>(4).unwrap_or(SqlValue::Null)));
            let model = sql_value_str(&r.get::<_, SqlValue>(5).unwrap_or(SqlValue::Null));
            let cwd = sql_value_str(&r.get::<_, SqlValue>(6).unwrap_or(SqlValue::Null))
                .or_else(|| sql_value_str(&r.get::<_, SqlValue>(7).unwrap_or(SqlValue::Null)));
            let git_branch = sql_value_str(&r.get::<_, SqlValue>(8).unwrap_or(SqlValue::Null));
            let parent_session_id =
                sql_value_str(&r.get::<_, SqlValue>(9).unwrap_or(SqlValue::Null));
            let started_at = hermes_ts(&r.get::<_, SqlValue>(10).unwrap_or(SqlValue::Null));
            let ended_at = hermes_ts(&r.get::<_, SqlValue>(11).unwrap_or(SqlValue::Null))
                .or_else(|| hermes_ts(&r.get::<_, SqlValue>(12).unwrap_or(SqlValue::Null)));
            let input_tokens = r.get::<_, Option<i64>>(13).unwrap_or(None);
            let output_tokens = r.get::<_, Option<i64>>(14).unwrap_or(None);
            let cache_read_tokens = r.get::<_, Option<i64>>(15).unwrap_or(None);
            let cache_write_tokens = r.get::<_, Option<i64>>(16).unwrap_or(None);
            let archived = r.get::<_, i64>(17).unwrap_or(0) != 0;

            sessions.push(HermesSess {
                id,
                thread_id,
                title,
                model,
                cwd,
                git_branch,
                parent_session_id,
                started_at,
                ended_at,
                input_tokens,
                output_tokens,
                cache_read_tokens,
                cache_write_tokens,
                archived,
            });
        }
    }

    let mut msgs_by_sess: BTreeMap<String, Vec<HermesMsg>> = BTreeMap::new();
    let m_cols = sqlite_table_columns(&db.conn, "messages");
    if m_cols.contains("session_id") && m_cols.contains("role") {
        let ord = if m_cols.contains("display_order") {
            "coalesce(display_order, id)"
        } else {
            "id"
        };
        let sel_m = [
            "session_id",
            if m_cols.contains("id") { "id" } else { "rowid" },
            "role",
            if m_cols.contains("content") {
                "coalesce(content, '')"
            } else {
                "''"
            },
            if m_cols.contains("tool_call_id") {
                "tool_call_id"
            } else {
                "NULL"
            },
            if m_cols.contains("tool_calls") {
                "tool_calls"
            } else {
                "NULL"
            },
            if m_cols.contains("tool_name") {
                "tool_name"
            } else {
                "NULL"
            },
            if m_cols.contains("timestamp") {
                "timestamp"
            } else {
                "NULL"
            },
            if m_cols.contains("token_count") {
                "token_count"
            } else {
                "NULL"
            },
            if m_cols.contains("reasoning") {
                "reasoning"
            } else {
                "NULL"
            },
        ];
        let msg_sql = format!(
            "SELECT {} FROM messages ORDER BY session_id, {ord}, rowid",
            sel_m.join(", ")
        );
        let mut stmt = db
            .conn
            .prepare(&msg_sql)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        while let Ok(Some(r)) = rows.next() {
            let Ok(sid) = r.get::<_, String>(0) else {
                continue;
            };
            let native_id = sql_value_str(&r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null))
                .unwrap_or_default();
            let role: String = r.get(2).unwrap_or_else(|_| "event".to_string());
            let content: String = r.get(3).unwrap_or_default();
            let tool_call_id = sql_value_str(&r.get::<_, SqlValue>(4).unwrap_or(SqlValue::Null));
            let tool_calls_json = sql_value_str(&r.get::<_, SqlValue>(5).unwrap_or(SqlValue::Null));
            let tool_name = sql_value_str(&r.get::<_, SqlValue>(6).unwrap_or(SqlValue::Null));
            let ts = hermes_ts(&r.get::<_, SqlValue>(7).unwrap_or(SqlValue::Null));
            let token_count = r.get::<_, Option<i64>>(8).unwrap_or(None);
            let reasoning = sql_value_str(&r.get::<_, SqlValue>(9).unwrap_or(SqlValue::Null));
            msgs_by_sess.entry(sid).or_default().push(HermesMsg {
                native_id,
                role,
                content,
                tool_call_id,
                tool_calls_json,
                tool_name,
                ts,
                token_count,
                reasoning,
            });
        }
    }

    let threads = resolve_hermes_threads(&sessions);
    let mut out = Emit::default();
    for hs in sessions {
        let session_id = format!("hermes:{}", hs.id);
        let msgs = msgs_by_sess.remove(&hs.id).unwrap_or_default();
        let mut sub = Emit::default();
        let mut seq: i64 = 0;
        let mut n_tools: i64 = 0;
        let mut prev_step_id: Option<String> = None;
        let mut call_index: HashMap<String, usize> = HashMap::new();
        let mut touch_seen = HashSet::new();
        let mut first_ts = hs.started_at;
        let mut last_ts = hs.ended_at;

        for (msg_idx, msg) in msgs.iter().enumerate() {
            if let Some(t) = msg.ts {
                if first_ts.is_none() || first_ts.is_some_and(|ft| t < ft) {
                    first_ts = Some(t);
                }
                if last_ts.is_none() || last_ts.is_some_and(|lt| t > lt) {
                    last_ts = Some(t);
                }
            }

            let step_id = format!("{session_id}:{seq}");
            let is_tool_role = msg.role.eq_ignore_ascii_case("tool");
            let failed = is_tool_role && looks_failed_text(Some(&msg.content));
            let full_body = match (&msg.reasoning, msg.content.is_empty()) {
                (Some(r), false) => format!("{r}\n{}", msg.content),
                (Some(r), true) => r.clone(),
                (None, _) => msg.content.clone(),
            };
            let (stored, length) = apply_text_policy(
                if full_body.is_empty() {
                    None
                } else {
                    Some(full_body.as_str())
                },
                text_mode,
                &msg.role,
                failed,
                &mut sub,
            );
            let usage = if msg_idx == msgs.len().saturating_sub(1)
                && (hs.input_tokens.is_some()
                    || hs.output_tokens.is_some()
                    || hs.cache_read_tokens.is_some()
                    || hs.cache_write_tokens.is_some())
            {
                Some(TokenUsage {
                    input_tokens: hs.input_tokens,
                    output_tokens: hs.output_tokens,
                    cache_write_tokens: hs.cache_write_tokens,
                    cache_read_tokens: hs.cache_read_tokens,
                    cost_usd: None,
                    cost_source: None,
                })
            } else if msg.role == "assistant" && msg.token_count.is_some() {
                Some(TokenUsage {
                    input_tokens: None,
                    output_tokens: msg.token_count,
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                    cost_usd: None,
                    cost_source: None,
                })
            } else {
                None
            };

            sub.steps.push(StepRow {
                model: None,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_HERMES.to_string(),
                seq,
                prev_step_id: prev_step_id.clone(),
                native_id: (!msg.native_id.is_empty()).then(|| msg.native_id.clone()),
                replay: false,
                role: msg.role.clone(),
                kind: msg.role.clone(),
                ts: msg.ts,
                text_len: length,
                text: stored,
                usage,
            });
            prev_step_id = Some(step_id.clone());
            seq += 1;

            if is_tool_role
                && let Some(ref cid) = msg.tool_call_id
                && let Some(&idx) = call_index.get(cid)
            {
                sub.tool_calls[idx].ok = Some(!failed);
            }

            if let Some(ref raw_tc) = msg.tool_calls_json
                && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(raw_tc)
            {
                for tc in arr {
                    let func = tc.get("function").unwrap_or(&tc);
                    let raw_name = func
                        .get("name")
                        .and_then(Value::as_str)
                        .or(msg.tool_name.as_deref())
                        .unwrap_or("tool")
                        .to_string();
                    let tclass = classify_tool(Some(&raw_name));
                    let native_call = value_to_opt_str(tc.get("id"))
                        .or_else(|| value_to_opt_str(tc.get("call_id")));
                    let args_val = func
                        .get("arguments")
                        .map(|v| match v {
                            Value::String(s) => {
                                serde_json::from_str(s).unwrap_or_else(|_| v.clone())
                            }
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
                        &mut sub,
                    );
                    let call_id = format!("{step_id}:{n_tools}");
                    if let Some(ref nc) = native_call {
                        call_index.insert(nc.clone(), sub.tool_calls.len());
                    }
                    sub.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: native_call,
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_HERMES.to_string(),
                        tool_class: tclass.to_string(),
                        raw_tool: raw_name,
                        ts: msg.ts,
                        ok: None,
                        nested: false,
                        arg_digest: digest(Some(args_slice), 16),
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
                        &args_val,
                        op_hint,
                        Some(&call_id),
                        Some(&step_id),
                        &session_id,
                        AGENT_HERMES,
                        msg.ts,
                        &mut sub,
                        &mut touch_seen,
                    );
                    let how = if tclass == "exec" { "shell" } else { "prose" };
                    for (found, op, m) in mine_paths(Some(args_slice), "unknown", 40, how) {
                        add_touch(
                            &mut sub,
                            Some(&found),
                            &op,
                            &m,
                            Some(&call_id),
                            Some(&step_id),
                            &session_id,
                            AGENT_HERMES,
                            msg.ts,
                            &mut touch_seen,
                        );
                    }
                }
            }
        }

        let project = hs.cwd.as_deref().and_then(|c| normalize_path(Some(c)));
        resolve_relative(&mut sub, project.as_deref());
        let project_key = project.as_deref().map(path_key);
        let parent_sid = hs
            .parent_session_id
            .as_deref()
            .map(|p| format!("hermes:{p}"));

        sub.sessions.push(SessionRow {
            session_id,
            thread_id: threads.get(&hs.id).cloned(),
            agent: AGENT_HERMES.to_string(),
            source_path: path.to_string_lossy().into_owned(),
            title: hs.title,
            started_at: first_ts,
            ended_at: last_ts,
            project: project.clone(),
            project_key,
            git_branch: hs.git_branch,
            model: hs.model,
            parent_session_id: parent_sid.clone(),
            is_subagent: parent_sid.is_some(),
            n_steps: seq,
            n_tool_calls: n_tools,
            cli_version: None,
            source_pruned: hs.archived,
            source_id: None,
            source_kind: None,
            workspace_original: project,
        });
        out.extend(sub);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;

    fn build_db(dir: &Path) -> PathBuf {
        let db = dir.join("state.db");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, cwd TEXT, parent_session_id TEXT,
                 started_at REAL, ended_at REAL);
             CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
                 role TEXT, content TEXT, timestamp REAL);
             INSERT INTO sessions VALUES ('root', '/w', NULL, 1797501600.0, 1797501660.5);
             INSERT INTO sessions VALUES ('child', '/w', 'root', 1797501630.0, 1797501640.0);
             INSERT INTO sessions VALUES ('grandchild', '/w', 'child', 1797501632.0, 1797501633.0);
             INSERT INTO sessions VALUES ('orphan', '/w', 'gone', 1797501650.0, 1797501651.0);
             INSERT INTO messages (session_id, role, content, timestamp)
                 VALUES ('root', 'tool', 'x', 1797501605.4);",
        )
        .unwrap();
        db
    }

    #[test]
    fn real_epoch_timestamps_are_rounded_to_microseconds() {
        let dir = tempfile::tempdir().unwrap();
        let emit = parse_hermes(&build_db(dir.path()), TextMode::Raw).unwrap();
        let step = emit
            .steps
            .iter()
            .find(|s| s.session_id == "hermes:root")
            .unwrap();
        let ts = step.ts.unwrap();
        assert_eq!(ts.and_utc().timestamp(), 1_797_501_605);
        assert_eq!(ts.nanosecond(), 400_000_000);
        let root = emit
            .sessions
            .iter()
            .find(|s| s.session_id == "hermes:root")
            .unwrap();
        assert_eq!(root.ended_at.unwrap().nanosecond(), 500_000_000);
    }

    #[test]
    fn thread_ids_are_prefixed_and_children_join_the_parent_thread() {
        let dir = tempfile::tempdir().unwrap();
        let emit = parse_hermes(&build_db(dir.path()), TextMode::Raw).unwrap();
        let thread = |sid: &str| {
            emit.sessions
                .iter()
                .find(|s| s.session_id == sid)
                .and_then(|s| s.thread_id.clone())
        };
        assert_eq!(thread("hermes:root").as_deref(), Some("hermes:root"));
        assert_eq!(thread("hermes:child").as_deref(), Some("hermes:root"));
        assert_eq!(thread("hermes:grandchild").as_deref(), Some("hermes:root"));
        // A parent absent from this db is still the identifiable thread root.
        assert_eq!(thread("hermes:orphan").as_deref(), Some("hermes:gone"));
    }
}
