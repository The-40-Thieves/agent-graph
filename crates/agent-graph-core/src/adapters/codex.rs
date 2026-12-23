//! Codex adapter (`sessions/*.jsonl`, `archived_sessions/*.jsonl[.zst]`,
//! `thread_history_*.sqlite`, `state_*.sqlite`, and `sqlite/codex.db`).

use super::{
    AGENT_CODEX, ReadOnlySqlite, add_structured_arg_touches, add_touch, blocks_text, clamp_chars,
    is_sqlite_path, looks_failed_text, read_jsonl_records, resolve_relative, sort_paths,
    sql_value_str, sql_value_ts, sqlite_table_columns, stable_digest, strip_transcript_ext,
    value_to_opt_str,
};
use crate::model::{
    Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow, py_json_dumps, take_chars,
};
use crate::paths::{classify_tool, mine_js_tool_calls, mine_paths, normalize_path, path_key};
use crate::redact::{apply_text_policy, digest};
use crate::timestamp::parse_ts;
use rusqlite::types::Value as SqlValue;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Longest stored thread title, in characters; the same cap as a Claude Code title.
const TITLE_MAX_CHARS: usize = 300;

/// A Codex thread title is the user's first message, so it is stored under the text policy:
/// none under `--text none`, otherwise redacted as the policy says and cut to
/// [`TITLE_MAX_CHARS`].
fn policy_title(title: Option<&str>, text_mode: TextMode, emit: &mut Emit) -> Option<String> {
    let title = title.map(str::trim).filter(|t| !t.is_empty())?;
    let (stored, _) = apply_text_policy(Some(title), text_mode, "user", false, emit);
    stored
        .map(|s| clamp_chars(s.trim(), TITLE_MAX_CHARS))
        .filter(|s| !s.is_empty())
}

fn looks_failed(text: Option<&str>) -> bool {
    looks_failed_text(text)
}

fn is_codex_jsonl_file(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.ends_with(".jsonl") || name.ends_with(".jsonl.zst")
}

/// Yield Codex rollout (`.jsonl`, `.jsonl.zst`) and SQLite store paths under `root`.
#[must_use]
pub fn iter_codex(root: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for sub in ["sessions", "archived_sessions"] {
        let base = root.join(sub);
        if !base.is_dir() {
            continue;
        }
        let mut found = Vec::new();
        for entry in WalkDir::new(&base).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() && is_codex_jsonl_file(p) {
                found.push(p.to_path_buf());
            }
        }
        sort_paths(&mut found);
        all.extend(found);
    }

    let mut sqlites = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.ends_with(".sqlite")
                && (name.starts_with("thread_history_") || name.starts_with("state_"))
            {
                sqlites.push(p);
            }
        }
    }
    let catalog_db = root.join("sqlite").join("codex.db");
    if catalog_db.is_file() {
        sqlites.push(catalog_db);
    }
    sort_paths(&mut sqlites);
    all.extend(sqlites);
    all
}

fn extract_codex_total_sig(
    payload: &Map<String, Value>,
) -> Option<(Option<i64>, Option<i64>, Option<i64>)> {
    let total = payload
        .get("info")
        .and_then(Value::as_object)
        .and_then(|info| info.get("total_token_usage"))
        .and_then(Value::as_object)?;
    let input = total.get("input_tokens").and_then(Value::as_i64);
    let output = total.get("output_tokens").and_then(Value::as_i64);
    let cache_read = total.get("cached_input_tokens").and_then(Value::as_i64);
    if input.is_none() && output.is_none() && cache_read.is_none() {
        None
    } else {
        Some((input, output, cache_read))
    }
}

fn extract_codex_usage(payload: &Map<String, Value>) -> Option<TokenUsage> {
    let usage = payload
        .get("info")
        .and_then(Value::as_object)
        .and_then(|info| {
            info.get("last_token_usage")
                .or_else(|| info.get("total_token_usage"))
        })
        .and_then(Value::as_object)?;
    let input = usage.get("input_tokens").and_then(Value::as_i64);
    let output = usage.get("output_tokens").and_then(Value::as_i64);
    let cache_read = usage.get("cached_input_tokens").and_then(Value::as_i64);
    if input.is_none() && output.is_none() && cache_read.is_none() {
        None
    } else {
        Some(TokenUsage {
            input_tokens: input,
            output_tokens: output,
            cache_write_tokens: None,
            cache_read_tokens: cache_read,
            cost_usd: None,
            cost_source: None,
        })
    }
}

/// Parse a Codex `.jsonl`, `.jsonl.zst`, or SQLite store into an `Emit`.
pub fn parse_codex(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if fname.starts_with("thread_history_") && fname.ends_with(".sqlite") {
        return parse_codex_thread_history(path, text_mode);
    }
    if fname.starts_with("state_") && fname.ends_with(".sqlite") {
        return parse_codex_state_db(path, text_mode);
    }
    if fname == "codex.db" {
        return parse_codex_catalog_db(path, text_mode);
    }

    let mut emit = Emit::default();
    let agent = AGENT_CODEX;

    let session_id = strip_transcript_ext(path);

    let mut thread_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut model: Option<String> = None;
    let mut version: Option<String> = None;
    let mut originator: Option<String> = None;
    let mut git_branch: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut seq: i64 = 0;
    let mut n_tools: i64 = 0;
    let mut touch_seen = HashSet::new();
    let mut call_index: HashMap<String, usize> = HashMap::new();
    let mut prev_step_id: Option<String> = None;
    let mut native_seen = HashSet::new();
    let mut last_total_sig: Option<(Option<i64>, Option<i64>, Option<i64>)> = None;
    let mut last_tok_sig: Option<TokenUsage> = None;
    let mut last_was_token_count = false;
    let mut last_token_step_idx: Option<usize> = None;
    let empty_map = Map::new();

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

        let payload = rec
            .get("payload")
            .and_then(Value::as_object)
            .unwrap_or(&empty_map);

        if kind == "session_meta" {
            if let Some(reported) = value_to_opt_str(payload.get("session_id"))
                .or_else(|| value_to_opt_str(payload.get("id")))
            {
                thread_id = Some(reported);
            }
            if let Some(v) = value_to_opt_str(payload.get("cwd")) {
                cwd = Some(v);
            }
            if let Some(v) = value_to_opt_str(payload.get("cli_version")) {
                version = Some(v);
            }
            if let Some(v) = value_to_opt_str(payload.get("originator")) {
                originator = Some(v);
            }
            if let Some(v) = payload
                .get("git")
                .and_then(Value::as_object)
                .and_then(|g| value_to_opt_str(g.get("branch")))
                .filter(|b| !b.trim().is_empty())
            {
                git_branch = Some(v);
            }
        } else if kind == "turn_context" {
            if let Some(m) = value_to_opt_str(payload.get("model")) {
                model = Some(m);
            }
            if let Some(c) = value_to_opt_str(payload.get("cwd")) {
                cwd = Some(c);
            }
        }

        let native_key = value_to_opt_str(rec.get("ordinal"));
        let replay = native_key.as_ref().is_some_and(|k| native_seen.contains(k));
        let step_id = format!("{session_id}:{seq}");

        let inner = payload
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let role = payload
            .get("role")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if inner == "reasoning" || inner == "message" {
                    "assistant".to_string()
                } else {
                    "event".to_string()
                }
            });

        let output_info = if inner == "custom_tool_call_output" || inner == "function_call_output" {
            let txt = match payload.get("output") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => py_json_dumps(other),
                None => "null".to_string(),
            };
            let failed = looks_failed(Some(&txt));
            Some((txt, failed))
        } else {
            None
        };

        let (body, is_failed) = if inner == "message" {
            (blocks_text(payload.get("content")), false)
        } else if inner == "reasoning" {
            (
                blocks_text(payload.get("summary").or_else(|| payload.get("content"))),
                false,
            )
        } else if let Some((ref txt, failed)) = output_info
            && text_mode != TextMode::CompatPreview
        {
            (txt.clone(), failed)
        } else {
            (String::new(), false)
        };
        let (stored, length) = apply_text_policy(
            if body.is_empty() { None } else { Some(&body) },
            text_mode,
            &role,
            is_failed,
            emit,
        );
        let mut usage = if inner == "token_count" {
            extract_codex_usage(payload)
        } else {
            None
        };
        let total_sig = if inner == "token_count" {
            extract_codex_total_sig(payload)
        } else {
            None
        };
        if let Some(tok) = usage.take() {
            let is_dup = (total_sig.is_some() && total_sig == last_total_sig)
                || (total_sig.is_none() && last_was_token_count && last_tok_sig == Some(tok));
            last_was_token_count = true;
            if !is_dup {
                last_total_sig = total_sig;
                last_tok_sig = Some(tok);
                // Attach to the preceding unattached assistant step in the current turn;
                // if none exists (e.g. a tool-only model turn), keep usage on the
                // `event_msg/token_count` step itself rather than dropping it.
                let search_start = last_token_step_idx.map_or(0, |i| i + 1);
                if let Some(prev_asst) = emit.steps[search_start..]
                    .iter_mut()
                    .rev()
                    .find(|s| s.role == "assistant" && s.usage.is_none())
                {
                    prev_asst.usage = Some(tok);
                } else {
                    usage = Some(tok);
                }
            }
            last_token_step_idx = Some(emit.steps.len());
        } else {
            last_was_token_count = false;
        }

        let full_kind = if inner.is_empty() {
            kind
        } else {
            format!("{kind}/{inner}")
        };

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
            kind: full_kind,
            ts,
            text_len: length,
            text: stored,
            usage,
        });
        prev_step_id = Some(step_id.clone());
        seq += 1;
        if let Some(nk) = native_key {
            native_seen.insert(nk);
        }

        if let Some((_, failed)) = output_info {
            if let Some(cid) = value_to_opt_str(payload.get("call_id"))
                && let Some(&target) = call_index.get(&cid)
            {
                emit.tool_calls[target].ok = Some(!failed);
            }
            return;
        }

        if inner != "custom_tool_call" && inner != "function_call" {
            return;
        }

        let name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let tool_class = classify_tool(Some(&name));
        let native_call = value_to_opt_str(payload.get("call_id"))
            .or_else(|| value_to_opt_str(payload.get("id")));
        let call_id = format!("{step_id}:{n_tools}");

        // `custom_tool_call` items carry `input`; `function_call` items carry `arguments`,
        // a JSON-encoded string.
        let raw_input = match payload.get("input").or_else(|| payload.get("arguments")) {
            Some(Value::String(s)) => s.clone(),
            Some(other) => py_json_dumps(other),
            None => "null".to_string(),
        };
        let tool_input = take_chars(&raw_input, 200_000);
        let (preview, _) = apply_text_policy(
            if tool_input.is_empty() {
                None
            } else {
                Some(tool_input)
            },
            text_mode,
            "tool",
            false,
            emit,
        );

        let status = payload.get("status").and_then(Value::as_str);
        let ok = match status {
            None | Some("in_progress") => None,
            Some(s) => Some(s == "completed"),
        };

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
            raw_tool: name,
            ts,
            ok,
            nested: false,
            arg_digest: digest(Some(tool_input), 16),
            arg_preview: preview,
        });
        n_tools += 1;

        for (found, op, how) in mine_paths(Some(tool_input), "unknown", 40, "prose") {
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

        if tool_class == "exec" {
            for (nested_idx, nested_name) in
                mine_js_tool_calls(Some(tool_input)).into_iter().enumerate()
            {
                emit.tool_calls.push(ToolCallRow {
                    call_id: format!("{call_id}:n{nested_idx}"),
                    native_call_id: None,
                    step_id: step_id.clone(),
                    session_id: session_id.clone(),
                    agent: agent.to_string(),
                    tool_class: classify_tool(Some(&nested_name)).to_string(),
                    raw_tool: nested_name,
                    ts,
                    ok: None,
                    nested: true,
                    arg_digest: None,
                    arg_preview: None,
                });
                n_tools += 1;
            }
        }
    })?;

    let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    resolve_relative(&mut emit, project.as_deref());
    let project_key = project.as_deref().map(path_key);
    let cli_version = version.map(|v| {
        let orig = originator.as_deref().unwrap_or("codex");
        format!("{orig} {v}")
    });

    // The state DB indexes this thread by the id the rollout header reports, which is also
    // the uuid that ends a standard rollout file name. Its title is joined on here, and its
    // branch fills in when the rollout header carries none.
    let state_thread = thread_id
        .clone()
        .or_else(|| rollout_stem_uuid(&session_id))
        .map(|tid| lookup_codex_state_thread(codex_root_of_rollout(path), &tid))
        .unwrap_or_default();
    let title = policy_title(state_thread.title.as_deref(), text_mode, &mut emit);
    let git_branch = git_branch.or(state_thread.git_branch);

    let workspace_original = project.clone();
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
        workspace_original,
    });

    Ok(emit)
}

#[derive(Default, Clone)]
struct CodexThreadMeta {
    title: Option<String>,
    cwd: Option<String>,
    git_branch: Option<String>,
    model: Option<String>,
    cli_version: Option<String>,
    rollout_path: Option<String>,
    first_user_message: Option<String>,
    created_at: Option<chrono::NaiveDateTime>,
    updated_at: Option<chrono::NaiveDateTime>,
    archived: bool,
    parent_thread_id: Option<String>,
}

/// The uuid that ends a standard `rollout-YYYY-MM-DDTHH-MM-SS-<uuid>` file stem.
fn rollout_stem_uuid(stem: &str) -> Option<String> {
    let tail = stem.get(stem.len().checked_sub(36)?..)?;
    (tail.chars().filter(|c| *c == '-').count() == 4).then(|| tail.to_string())
}

/// The Codex home a rollout file sits under: the parent of its `sessions` or
/// `archived_sessions` directory.
fn codex_root_of_rollout(path: &Path) -> Option<&Path> {
    path.ancestors()
        .skip(1)
        .find(|a| {
            matches!(
                a.file_name().and_then(|n| n.to_str()),
                Some("sessions" | "archived_sessions")
            )
        })
        .and_then(Path::parent)
}

/// The title and branch the state DBs record for a rollout's thread, as a digest. A rollout
/// takes them from the shared DB at parse time, so a rename there must re-read it; the DB's
/// own mtime would instead re-read every rollout each time Codex runs.
///
/// The parser looks the thread up by the id its `session_meta` header reports, falling back
/// to the uuid that ends the file name, so the digest covers every id it might use.
#[must_use]
pub fn codex_freshness_token(path: &Path) -> Option<u64> {
    if is_sqlite_path(path) {
        return None;
    }
    let root = codex_root_of_rollout(path)?;
    let mut ids = codex_header_thread_ids(path);
    if let Some(stem_id) = rollout_stem_uuid(&strip_transcript_ext(path)) {
        ids.push(stem_id);
    }
    ids.sort();
    ids.dedup();
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for id in &ids {
        let t = lookup_codex_state_thread(Some(root), id);
        if t.title.is_none() && t.git_branch.is_none() {
            continue;
        }
        for v in [
            Some(id.as_str()),
            t.title.as_deref(),
            t.git_branch.as_deref(),
        ] {
            parts.push(v.map_or_else(|| vec![0xff], |s| s.as_bytes().to_vec()));
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(stable_digest(parts.iter().map(Vec::as_slice)))
}

/// The thread ids that `session_meta` records report in a rollout's first lines, where the
/// header sits; the rest of the file is not read.
fn codex_header_thread_ids(path: &Path) -> Vec<String> {
    use std::io::BufRead as _;
    const HEADER_LINES: usize = 16;
    const HEADER_LINE_CAP: usize = 1024 * 1024;
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let reader: Box<dyn std::io::BufRead> =
        if path.extension().and_then(|e| e.to_str()) == Some("zst") {
            match zstd::stream::read::Decoder::new(std::io::BufReader::new(file)) {
                Ok(dec) => Box::new(std::io::BufReader::new(dec)),
                Err(_) => return Vec::new(),
            }
        } else {
            Box::new(std::io::BufReader::new(file))
        };
    let mut reader = reader;
    let mut ids = Vec::new();
    let mut line = Vec::new();
    for _ in 0..HEADER_LINES {
        line.clear();
        let limit = u64::try_from(HEADER_LINE_CAP).unwrap_or(u64::MAX) + 1;
        match std::io::Read::take(&mut reader, limit).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        // A line past the cap is large tool output, not a header: pass over it unkept,
        // as the parser does with lines past `MAX_LINE`.
        if line.len() > HEADER_LINE_CAP && line.last() != Some(&b'\n') {
            if !super::skip_rest_of_line(&mut reader).unwrap_or(false) {
                break;
            }
            continue;
        }
        let Ok(rec) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        if rec.get("type").and_then(Value::as_str) != Some("session_meta") {
            continue;
        }
        let payload = rec.get("payload");
        if let Some(id) = value_to_opt_str(payload.and_then(|p| p.get("session_id")))
            .or_else(|| value_to_opt_str(payload.and_then(|p| p.get("id"))))
        {
            ids.push(id);
        }
    }
    ids
}

/// What the state DBs record for one thread that a rollout also carries.
#[derive(Default, Clone)]
struct CodexStateThread {
    title: Option<String>,
    git_branch: Option<String>,
}

/// Look one thread up in the `state_*.sqlite` files under `codex_root`; a newer DB's non-empty
/// value overrides an older one's, as [`load_codex_state_meta`] does for whole DBs. Every
/// thread of a root is loaded once and cached until a state DB's size or mtime changes, so an
/// extract that parses many rollouts opens each DB once rather than once per rollout.
fn lookup_codex_state_thread(codex_root: Option<&Path>, thread_id: &str) -> CodexStateThread {
    type Signature = Vec<(PathBuf, Option<std::time::SystemTime>, u64)>;
    type Threads = HashMap<String, CodexStateThread>;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<PathBuf, (Signature, Threads)>>> =
        std::sync::OnceLock::new();

    let Some(root) = codex_root else {
        return CodexStateThread::default();
    };
    let dbs = list_codex_state_dbs(Some(root));
    if dbs.is_empty() {
        return CodexStateThread::default();
    }
    let signature: Signature = dbs
        .iter()
        .map(|p| {
            let meta = std::fs::metadata(p).ok();
            let wal = std::fs::metadata(p.with_extension("sqlite-wal")).ok();
            (
                p.clone(),
                meta.as_ref().and_then(|m| m.modified().ok()),
                meta.map_or(0, |m| m.len()) + wal.map_or(0, |m| m.len()),
            )
        })
        .collect();
    let cache = CACHE.get_or_init(Default::default);
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fresh = cache.get(root).is_some_and(|(sig, _)| *sig == signature);
    if !fresh {
        cache.insert(
            root.to_path_buf(),
            (signature, load_codex_state_threads(&dbs)),
        );
    }
    cache
        .get(root)
        .and_then(|(_, threads)| threads.get(thread_id).cloned())
        .unwrap_or_default()
}

fn load_codex_state_threads(dbs: &[PathBuf]) -> HashMap<String, CodexStateThread> {
    let mut threads: HashMap<String, CodexStateThread> = HashMap::new();
    for db_path in dbs {
        let Ok(db) = ReadOnlySqlite::open(db_path) else {
            continue;
        };
        let cols = sqlite_table_columns(&db.conn, "threads");
        if !cols.contains("id") {
            continue;
        }
        let title_col = if cols.contains("title") {
            "title"
        } else {
            "NULL"
        };
        let branch_col = if cols.contains("git_branch") {
            "git_branch"
        } else {
            "NULL"
        };
        let sql = format!("SELECT id, {title_col}, {branch_col} FROM threads");
        let Ok(mut stmt) = db.conn.prepare(&sql) else {
            continue;
        };
        let Ok(mut rows) = stmt.query([]) else {
            continue;
        };
        while let Ok(Some(r)) = rows.next() {
            let get = |i: usize| sql_value_str(&r.get::<_, SqlValue>(i).unwrap_or(SqlValue::Null));
            let Some(id) = get(0) else {
                continue;
            };
            let found = threads.entry(id).or_default();
            if let Some(t) = get(1) {
                found.title = Some(t);
            }
            if let Some(b) = get(2).filter(|b| !b.trim().is_empty()) {
                found.git_branch = Some(b);
            }
        }
    }
    threads
}

fn collect_rollout_thread_ids(codex_root: Option<&Path>) -> HashSet<String> {
    let mut ids = HashSet::new();
    let Some(root) = codex_root else {
        return ids;
    };
    for sub in ["sessions", "archived_sessions"] {
        let dir = root.join(sub);
        if !dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&dir).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() && is_codex_jsonl_file(p) {
                let stem = strip_transcript_ext(p);
                ids.insert(stem.clone());
                // Match standard rollout-YYYY-MM-DDTHH-MM-SS-<uuid> suffix.
                if stem.len() > 36 {
                    let tail = &stem[stem.len() - 36..];
                    if tail.chars().filter(|c| *c == '-').count() == 4 {
                        ids.insert(tail.to_string());
                    }
                }
            }
        }
    }
    ids
}

fn list_codex_state_dbs(codex_root: Option<&Path>) -> Vec<PathBuf> {
    let Some(root) = codex_root else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut state_dbs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file()
            && let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.starts_with("state_")
            && name.ends_with(".sqlite")
        {
            state_dbs.push(p);
        }
    }
    sort_paths(&mut state_dbs);
    state_dbs
}

fn load_single_codex_state_meta(db_path: &Path) -> HashMap<String, CodexThreadMeta> {
    let mut map = HashMap::new();
    let Ok(db) = ReadOnlySqlite::open(db_path) else {
        return map;
    };
    let cols = sqlite_table_columns(&db.conn, "threads");
    if cols.contains("id") {
        let sel = [
            "id",
            if cols.contains("title") {
                "title"
            } else {
                "NULL"
            },
            if cols.contains("cwd") { "cwd" } else { "NULL" },
            if cols.contains("git_branch") {
                "git_branch"
            } else {
                "NULL"
            },
            if cols.contains("model") {
                "model"
            } else {
                "NULL"
            },
            if cols.contains("cli_version") {
                "cli_version"
            } else {
                "NULL"
            },
            if cols.contains("rollout_path") {
                "rollout_path"
            } else {
                "NULL"
            },
            if cols.contains("first_user_message") {
                "first_user_message"
            } else {
                "NULL"
            },
            if cols.contains("created_at") {
                "created_at"
            } else {
                "NULL"
            },
            if cols.contains("updated_at") {
                "updated_at"
            } else {
                "NULL"
            },
            if cols.contains("archived") {
                "archived"
            } else {
                "0"
            },
        ];
        let sql = format!("SELECT {} FROM threads", sel.join(", "));
        if let Ok(mut stmt) = db.conn.prepare(&sql)
            && let Ok(mut rows) = stmt.query([])
        {
            while let Ok(Some(r)) = rows.next() {
                let Ok(id) = r.get::<_, String>(0) else {
                    continue;
                };
                let title = sql_value_str(&r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null));
                let cwd = sql_value_str(&r.get::<_, SqlValue>(2).unwrap_or(SqlValue::Null));
                let git_branch = sql_value_str(&r.get::<_, SqlValue>(3).unwrap_or(SqlValue::Null));
                let model = sql_value_str(&r.get::<_, SqlValue>(4).unwrap_or(SqlValue::Null));
                let cli_version = sql_value_str(&r.get::<_, SqlValue>(5).unwrap_or(SqlValue::Null));
                let rollout_path =
                    sql_value_str(&r.get::<_, SqlValue>(6).unwrap_or(SqlValue::Null));
                let first_user_message =
                    sql_value_str(&r.get::<_, SqlValue>(7).unwrap_or(SqlValue::Null));
                let created_at = sql_value_ts(&r.get::<_, SqlValue>(8).unwrap_or(SqlValue::Null));
                let updated_at = sql_value_ts(&r.get::<_, SqlValue>(9).unwrap_or(SqlValue::Null));
                let archived = r.get::<_, i64>(10).unwrap_or(0) != 0;
                map.insert(
                    id,
                    CodexThreadMeta {
                        title,
                        cwd,
                        git_branch,
                        model,
                        cli_version,
                        rollout_path,
                        first_user_message,
                        created_at,
                        updated_at,
                        archived,
                        parent_thread_id: None,
                    },
                );
            }
        }
    }
    let edge_cols = sqlite_table_columns(&db.conn, "thread_spawn_edges");
    if edge_cols.contains("parent_thread_id")
        && edge_cols.contains("child_thread_id")
        && let Ok(mut stmt) = db
            .conn
            .prepare("SELECT parent_thread_id, child_thread_id FROM thread_spawn_edges")
        && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            if let (Ok(parent), Ok(child)) = (r.get::<_, String>(0), r.get::<_, String>(1))
                && let Some(meta) = map.get_mut(&child)
            {
                meta.parent_thread_id = Some(parent);
            }
        }
    }
    map
}

fn load_codex_state_meta(codex_root: Option<&Path>) -> HashMap<String, CodexThreadMeta> {
    let mut map = HashMap::new();
    for db_path in list_codex_state_dbs(codex_root) {
        map.extend(load_single_codex_state_meta(&db_path));
    }
    map
}

fn collect_history_thread_ids(codex_root: Option<&Path>) -> HashSet<String> {
    let mut ids = HashSet::new();
    let Some(root) = codex_root else {
        return ids;
    };
    let Ok(entries) = std::fs::read_dir(root) else {
        return ids;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file()
            && let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.starts_with("thread_history_")
            && name.ends_with(".sqlite")
            && let Ok(db) = ReadOnlySqlite::open(&p)
            && let Ok(mut stmt) = db
                .conn
                .prepare("SELECT DISTINCT thread_id FROM thread_items")
            && let Ok(mut rows) = stmt.query([])
        {
            while let Ok(Some(r)) = rows.next() {
                if let Ok(tid) = r.get::<_, String>(0) {
                    ids.insert(tid);
                }
            }
        }
    }
    ids
}

struct CodexHistoryRow {
    item_type: String,
    item_json: String,
    created_at: Option<chrono::NaiveDateTime>,
    rollout_ordinal: Option<i64>,
}

fn parse_codex_thread_history(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let codex_root = path.parent();
    let rollout_ids = collect_rollout_thread_ids(codex_root);
    let state_meta = load_codex_state_meta(codex_root);

    let db = ReadOnlySqlite::open(path)?;
    let cols = sqlite_table_columns(&db.conn, "thread_items");
    if !cols.contains("thread_id") || !cols.contains("item_json") {
        return Ok(Emit::default());
    }
    let ord_col = if cols.contains("rollout_ordinal") {
        "rollout_ordinal"
    } else {
        "0"
    };
    let ts_col = if cols.contains("created_at_ms") {
        "created_at_ms"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT thread_id, coalesce(item_type, 'unknown'), item_json, {ts_col}, {ord_col} \
         FROM thread_items ORDER BY thread_id, {ord_col}, rowid"
    );
    let mut by_thread: BTreeMap<String, Vec<CodexHistoryRow>> = BTreeMap::new();
    {
        let mut stmt = db
            .conn
            .prepare(&sql)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        while let Ok(Some(r)) = rows.next() {
            let Ok(tid) = r.get::<_, String>(0) else {
                continue;
            };
            let item_type: String = r.get(1).unwrap_or_else(|_| "unknown".to_string());
            let item_json: String = r.get(2).unwrap_or_default();
            let ts = sql_value_ts(&r.get::<_, SqlValue>(3).unwrap_or(SqlValue::Null));
            let rollout_ordinal = r.get::<_, Option<i64>>(4).unwrap_or(None);
            by_thread.entry(tid).or_default().push(CodexHistoryRow {
                item_type,
                item_json,
                created_at: ts,
                rollout_ordinal,
            });
        }
    }

    let mut out = Emit::default();
    for (tid, items) in by_thread {
        if rollout_ids.contains(&tid) {
            continue;
        }
        let meta = state_meta.get(&tid).cloned().unwrap_or_default();
        if let Some(ref rp) = meta.rollout_path
            && let Some(stem) = Some(strip_transcript_ext(Path::new(rp))).filter(|s| !s.is_empty())
            && rollout_ids.contains(&stem)
        {
            continue;
        }
        let session_id = format!("codex-history:{tid}");
        let mut sub_emit = Emit::default();
        let mut cwd = meta.cwd.clone();
        let mut first_ts = meta.created_at;
        let mut last_ts = meta.updated_at;
        let mut seq: i64 = 0;
        let mut n_tools: i64 = 0;
        let mut touch_seen = HashSet::new();
        let mut prev_step_id: Option<String> = None;

        for row in &items {
            if let Some(t) = row.created_at {
                if first_ts.is_none() || first_ts.is_some_and(|ft| t < ft) {
                    first_ts = Some(t);
                }
                if last_ts.is_none() || last_ts.is_some_and(|lt| t > lt) {
                    last_ts = Some(t);
                }
            }
            let parsed: Value = serde_json::from_str(&row.item_json).unwrap_or(Value::Null);
            let obj = parsed.as_object();
            if cwd.is_none()
                && let Some(c) = obj
                    .and_then(|o| o.get("cwd"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                cwd = Some(c.to_string());
            }

            let step_id = format!("{session_id}:{seq}");
            let (role, raw_text, failed) = match row.item_type.as_str() {
                "userMessage" => (
                    "user",
                    obj.map(|o| blocks_text(o.get("content")))
                        .unwrap_or_default(),
                    false,
                ),
                "agentMessage" => (
                    "assistant",
                    obj.and_then(|o| o.get("text"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    false,
                ),
                "reasoning" => {
                    let s = obj
                        .map(|o| {
                            let sum = o
                                .get("summary")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join("\n")
                                })
                                .unwrap_or_default();
                            if !sum.is_empty() {
                                sum
                            } else {
                                blocks_text(o.get("content"))
                            }
                        })
                        .unwrap_or_default();
                    ("assistant", s, false)
                }
                "commandExecution" => {
                    let out_txt = obj
                        .and_then(|o| o.get("aggregatedOutput"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let exit_bad = obj
                        .and_then(|o| o.get("exitCode"))
                        .and_then(Value::as_i64)
                        .is_some_and(|c| c != 0);
                    ("tool", out_txt, exit_bad)
                }
                "mcpToolCall" => {
                    let err_txt = obj
                        .and_then(|o| o.get("error"))
                        .filter(|v| !v.is_null())
                        .map(py_json_dumps)
                        .unwrap_or_default();
                    let res_txt = obj
                        .and_then(|o| o.get("result"))
                        .filter(|v| !v.is_null())
                        .map(py_json_dumps)
                        .unwrap_or_default();
                    let txt = if !err_txt.is_empty() {
                        err_txt.clone()
                    } else {
                        res_txt
                    };
                    let is_err = !err_txt.is_empty()
                        || obj
                            .and_then(|o| o.get("status"))
                            .and_then(Value::as_str)
                            .is_some_and(|s| s == "failed" || s == "error");
                    ("tool", txt, is_err)
                }
                _ => ("event", String::new(), false),
            };

            let (stored, length) = apply_text_policy(
                if raw_text.is_empty() {
                    None
                } else {
                    Some(raw_text.as_str())
                },
                text_mode,
                role,
                failed,
                &mut sub_emit,
            );
            sub_emit.steps.push(StepRow {
                model: None,
                step_id: step_id.clone(),
                session_id: session_id.clone(),
                agent: AGENT_CODEX.to_string(),
                seq,
                prev_step_id: prev_step_id.clone(),
                native_id: row
                    .rollout_ordinal
                    .map(|o| o.to_string())
                    .or_else(|| obj.and_then(|o| value_to_opt_str(o.get("id")))),
                replay: false,
                role: role.to_string(),
                kind: format!("thread_item/{}", row.item_type),
                ts: row.created_at,
                text_len: length,
                text: stored,
                usage: None,
            });
            prev_step_id = Some(step_id.clone());
            seq += 1;

            match row.item_type.as_str() {
                "commandExecution" => {
                    let cmd = obj
                        .and_then(|o| o.get("command"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let call_id = format!("{step_id}:{n_tools}");
                    let preview_in = take_chars(cmd, 200_000);
                    let (preview, _) = apply_text_policy(
                        if preview_in.is_empty() {
                            None
                        } else {
                            Some(preview_in)
                        },
                        text_mode,
                        "tool",
                        false,
                        &mut sub_emit,
                    );
                    let exit_code = obj.and_then(|o| o.get("exitCode")).and_then(Value::as_i64);
                    let status = obj.and_then(|o| o.get("status")).and_then(Value::as_str);
                    let ok = exit_code
                        .map(|c| c == 0)
                        .or_else(|| status.map(|s| s == "completed"));
                    sub_emit.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: obj.and_then(|o| value_to_opt_str(o.get("id"))),
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_CODEX.to_string(),
                        tool_class: "exec".to_string(),
                        raw_tool: "exec_command".to_string(),
                        ts: row.created_at,
                        ok,
                        nested: false,
                        arg_digest: digest(Some(cmd), 16),
                        arg_preview: preview,
                    });
                    n_tools += 1;
                    for (found, op, how) in mine_paths(Some(cmd), "unknown", 40, "shell") {
                        add_touch(
                            &mut sub_emit,
                            Some(&found),
                            &op,
                            &how,
                            Some(&call_id),
                            Some(&step_id),
                            &session_id,
                            AGENT_CODEX,
                            row.created_at,
                            &mut touch_seen,
                        );
                    }
                }
                "mcpToolCall" => {
                    let server = obj
                        .and_then(|o| o.get("server"))
                        .and_then(Value::as_str)
                        .unwrap_or("mcp");
                    let tool_name = obj
                        .and_then(|o| o.get("tool"))
                        .and_then(Value::as_str)
                        .unwrap_or("call");
                    let raw_tool = format!("mcp__{server}__{tool_name}");
                    let args_val = obj.and_then(|o| o.get("arguments")).unwrap_or(&Value::Null);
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
                        &mut sub_emit,
                    );
                    let call_id = format!("{step_id}:{n_tools}");
                    let has_err = obj
                        .and_then(|o| o.get("error"))
                        .is_some_and(|e| !e.is_null());
                    let ok = if has_err {
                        Some(false)
                    } else {
                        obj.and_then(|o| o.get("status"))
                            .and_then(Value::as_str)
                            .map(|s| s == "completed")
                    };
                    sub_emit.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: obj.and_then(|o| value_to_opt_str(o.get("id"))),
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_CODEX.to_string(),
                        tool_class: "mcp".to_string(),
                        raw_tool,
                        ts: row.created_at,
                        ok,
                        nested: false,
                        arg_digest: digest(Some(args_slice), 16),
                        arg_preview: preview,
                    });
                    n_tools += 1;
                    add_structured_arg_touches(
                        args_val,
                        "unknown",
                        Some(&call_id),
                        Some(&step_id),
                        &session_id,
                        AGENT_CODEX,
                        row.created_at,
                        &mut sub_emit,
                        &mut touch_seen,
                    );
                    for (found, op, how) in mine_paths(Some(args_slice), "unknown", 40, "prose") {
                        add_touch(
                            &mut sub_emit,
                            Some(&found),
                            &op,
                            &how,
                            Some(&call_id),
                            Some(&step_id),
                            &session_id,
                            AGENT_CODEX,
                            row.created_at,
                            &mut touch_seen,
                        );
                    }
                }
                "fileChange" => {
                    let call_id = format!("{step_id}:{n_tools}");
                    let ok = obj
                        .and_then(|o| o.get("status"))
                        .and_then(Value::as_str)
                        .map(|s| s == "completed");
                    sub_emit.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: obj.and_then(|o| value_to_opt_str(o.get("id"))),
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_CODEX.to_string(),
                        tool_class: "write".to_string(),
                        raw_tool: "fileChange".to_string(),
                        ts: row.created_at,
                        ok,
                        nested: false,
                        arg_digest: None,
                        arg_preview: None,
                    });
                    n_tools += 1;
                    if let Some(changes) =
                        obj.and_then(|o| o.get("changes")).and_then(Value::as_array)
                    {
                        for ch in changes {
                            let p = ch.get("path").and_then(Value::as_str);
                            let kind_str = ch
                                .get("kind")
                                .and_then(|k| k.get("type"))
                                .and_then(Value::as_str)
                                .unwrap_or("edit");
                            let op = match kind_str {
                                "add" | "create" => "write",
                                "delete" | "remove" => "delete",
                                _ => "edit",
                            };
                            add_touch(
                                &mut sub_emit,
                                p,
                                op,
                                "tool_arg",
                                Some(&call_id),
                                Some(&step_id),
                                &session_id,
                                AGENT_CODEX,
                                row.created_at,
                                &mut touch_seen,
                            );
                        }
                    }
                }
                "imageView" => {
                    let call_id = format!("{step_id}:{n_tools}");
                    let p = obj.and_then(|o| o.get("path")).and_then(Value::as_str);
                    sub_emit.tool_calls.push(ToolCallRow {
                        call_id: call_id.clone(),
                        native_call_id: obj.and_then(|o| value_to_opt_str(o.get("id"))),
                        step_id: step_id.clone(),
                        session_id: session_id.clone(),
                        agent: AGENT_CODEX.to_string(),
                        tool_class: "read".to_string(),
                        raw_tool: "imageView".to_string(),
                        ts: row.created_at,
                        ok: Some(true),
                        nested: false,
                        arg_digest: None,
                        arg_preview: p.map(ToString::to_string),
                    });
                    n_tools += 1;
                    add_touch(
                        &mut sub_emit,
                        p,
                        "read",
                        "tool_arg",
                        Some(&call_id),
                        Some(&step_id),
                        &session_id,
                        AGENT_CODEX,
                        row.created_at,
                        &mut touch_seen,
                    );
                }
                _ => {}
            }
        }

        let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
        resolve_relative(&mut sub_emit, project.as_deref());
        let project_key = project.as_deref().map(path_key);
        let rollout_exists = meta
            .rollout_path
            .as_deref()
            .is_some_and(|rp| Path::new(rp).is_file());
        let parent_sid = meta
            .parent_thread_id
            .as_deref()
            .map(|p| format!("codex-history:{p}"));

        let title = policy_title(meta.title.as_deref(), text_mode, &mut sub_emit);
        sub_emit.sessions.push(SessionRow {
            session_id,
            thread_id: Some(tid),
            agent: AGENT_CODEX.to_string(),
            source_path: path.to_string_lossy().into_owned(),
            title,
            started_at: first_ts,
            ended_at: last_ts,
            project: project.clone(),
            project_key,
            git_branch: meta.git_branch,
            model: meta.model,
            parent_session_id: parent_sid.clone(),
            is_subagent: parent_sid.is_some(),
            n_steps: seq,
            n_tool_calls: n_tools,
            cli_version: meta.cli_version,
            source_pruned: meta.archived || !rollout_exists,
            source_id: None,
            source_kind: None,
            workspace_original: project,
        });
        out.extend(sub_emit);
    }
    Ok(out)
}

fn parse_codex_state_db(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let codex_root = path.parent();
    let rollout_ids = collect_rollout_thread_ids(codex_root);
    let history_ids = collect_history_thread_ids(codex_root);
    let state_meta = load_single_codex_state_meta(path);

    let state_dbs = list_codex_state_dbs(codex_root);
    let this_key = crate::manifest::manifest_key(path);
    let mut newer_state_ids: HashSet<String> = HashSet::new();
    if let Some(idx) = state_dbs
        .iter()
        .position(|p| crate::manifest::manifest_key(p) == this_key)
    {
        for newer_db in &state_dbs[idx + 1..] {
            newer_state_ids.extend(load_single_codex_state_meta(newer_db).into_keys());
        }
    }

    let mut out = Emit::default();
    let mut ordered_ids: Vec<String> = state_meta.keys().cloned().collect();
    ordered_ids.sort();
    for tid in ordered_ids {
        if rollout_ids.contains(&tid)
            || history_ids.contains(&tid)
            || newer_state_ids.contains(&tid)
        {
            continue;
        }
        let meta = &state_meta[&tid];
        if let Some(ref rp) = meta.rollout_path
            && let Some(stem) = Some(strip_transcript_ext(Path::new(rp))).filter(|s| !s.is_empty())
            && rollout_ids.contains(&stem)
        {
            continue;
        }
        let session_id = format!("codex-state:{tid}");
        let body = meta
            .first_user_message
            .as_deref()
            .or(meta.title.as_deref())
            .unwrap_or("");
        let (stored, length) = apply_text_policy(
            if body.is_empty() { None } else { Some(body) },
            text_mode,
            "user",
            false,
            &mut out,
        );
        let n_steps = i64::from(!body.is_empty());
        if n_steps > 0 {
            out.steps.push(StepRow {
                model: None,
                step_id: format!("{session_id}:0"),
                session_id: session_id.clone(),
                agent: AGENT_CODEX.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: Some(tid.clone()),
                replay: false,
                role: "user".to_string(),
                kind: "state_summary".to_string(),
                ts: meta.created_at,
                text_len: length,
                text: stored,
                usage: None,
            });
        }
        let project = meta.cwd.as_deref().and_then(|c| normalize_path(Some(c)));
        let project_key = project.as_deref().map(path_key);
        let parent_sid = meta
            .parent_thread_id
            .as_deref()
            .map(|p| format!("codex-state:{p}"));
        let rollout_exists = meta
            .rollout_path
            .as_deref()
            .is_some_and(|rp| Path::new(rp).is_file());

        let title = policy_title(meta.title.as_deref(), text_mode, &mut out);
        out.sessions.push(SessionRow {
            session_id,
            thread_id: Some(tid),
            agent: AGENT_CODEX.to_string(),
            source_path: path.to_string_lossy().into_owned(),
            title,
            started_at: meta.created_at,
            ended_at: meta.updated_at,
            project: project.clone(),
            project_key,
            git_branch: meta.git_branch.clone(),
            model: meta.model.clone(),
            parent_session_id: parent_sid.clone(),
            is_subagent: parent_sid.is_some(),
            n_steps,
            n_tool_calls: 0,
            cli_version: meta.cli_version.clone(),
            source_pruned: meta.archived || !rollout_exists,
            source_id: None,
            source_kind: None,
            workspace_original: project,
        });
    }
    Ok(out)
}

fn parse_codex_catalog_db(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let codex_root = path.parent().and_then(Path::parent);
    let rollout_ids = collect_rollout_thread_ids(codex_root);
    let history_ids = collect_history_thread_ids(codex_root);
    let state_meta = load_codex_state_meta(codex_root);

    let db = ReadOnlySqlite::open(path)?;
    let cols = sqlite_table_columns(&db.conn, "local_thread_catalog");
    if !cols.contains("thread_id") {
        return Ok(Emit::default());
    }
    let sel = [
        "thread_id",
        if cols.contains("display_title") {
            "display_title"
        } else {
            "NULL"
        },
        if cols.contains("cwd") { "cwd" } else { "NULL" },
        if cols.contains("git_branch") {
            "git_branch"
        } else {
            "NULL"
        },
        if cols.contains("model_provider") {
            "model_provider"
        } else {
            "NULL"
        },
        if cols.contains("source_created_at") {
            "source_created_at"
        } else {
            "NULL"
        },
        if cols.contains("source_updated_at") {
            "source_updated_at"
        } else {
            "NULL"
        },
        if cols.contains("missing_candidate") {
            "missing_candidate"
        } else {
            "1"
        },
    ];
    let order_by = if cols.contains("source_created_at") {
        "source_created_at, thread_id"
    } else {
        "thread_id"
    };
    let sql = format!(
        "SELECT {} FROM local_thread_catalog ORDER BY {order_by}",
        sel.join(", ")
    );
    let mut out = Emit::default();
    let mut stmt = db
        .conn
        .prepare(&sql)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    while let Ok(Some(r)) = rows.next() {
        let Ok(tid) = r.get::<_, String>(0) else {
            continue;
        };
        if rollout_ids.contains(&tid) || history_ids.contains(&tid) || state_meta.contains_key(&tid)
        {
            continue;
        }
        let title = sql_value_str(&r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null));
        let cwd = sql_value_str(&r.get::<_, SqlValue>(2).unwrap_or(SqlValue::Null));
        let git_branch = sql_value_str(&r.get::<_, SqlValue>(3).unwrap_or(SqlValue::Null));
        let model = sql_value_str(&r.get::<_, SqlValue>(4).unwrap_or(SqlValue::Null));
        let started_at = sql_value_ts(&r.get::<_, SqlValue>(5).unwrap_or(SqlValue::Null));
        let ended_at = sql_value_ts(&r.get::<_, SqlValue>(6).unwrap_or(SqlValue::Null));
        let missing = r.get::<_, i64>(7).unwrap_or(1) != 0;

        let session_id = format!("codex-catalog:{tid}");
        let body = title.as_deref().unwrap_or("");
        let (stored, length) = apply_text_policy(
            if body.is_empty() { None } else { Some(body) },
            text_mode,
            "user",
            false,
            &mut out,
        );
        let n_steps = i64::from(!body.is_empty());
        if n_steps > 0 {
            out.steps.push(StepRow {
                model: None,
                step_id: format!("{session_id}:0"),
                session_id: session_id.clone(),
                agent: AGENT_CODEX.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: Some(tid.clone()),
                replay: false,
                role: "user".to_string(),
                kind: "catalog_summary".to_string(),
                ts: started_at,
                text_len: length,
                text: stored,
                usage: None,
            });
        }
        let project = cwd.as_deref().and_then(|c| normalize_path(Some(c)));
        let project_key = project.as_deref().map(path_key);
        let title = policy_title(title.as_deref(), text_mode, &mut out);
        out.sessions.push(SessionRow {
            session_id,
            thread_id: Some(tid),
            agent: AGENT_CODEX.to_string(),
            source_path: path.to_string_lossy().into_owned(),
            title,
            started_at,
            ended_at,
            project: project.clone(),
            project_key,
            git_branch,
            model,
            parent_session_id: None,
            is_subagent: false,
            n_steps,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: missing,
            source_id: None,
            source_kind: None,
            workspace_original: project,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn failed_codex_tool_output_retains_head_and_tail_in_tiered_mode() {
        let mut f = NamedTempFile::new().unwrap();
        let head = "Exit code 1\nFAIL_HEAD_".repeat(200);
        let mid = "X".repeat(18_000);
        let tail = "_FAIL_TAIL".repeat(20);
        let out = format!("{head}{mid}{tail}");

        let call = serde_json::json!({
            "ordinal": 0,
            "timestamp": "2026-12-08T10:00:00Z",
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "name": "exec_command",
                "call_id": "c1",
                "input": {"cmd": "cargo test"}
            }
        });
        let output = serde_json::json!({
            "ordinal": 1,
            "timestamp": "2026-12-08T10:00:02Z",
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "call_id": "c1",
                "output": out
            }
        });
        writeln!(f, "{call}").unwrap();
        writeln!(f, "{output}").unwrap();

        let red = parse_codex(f.path(), TextMode::TieredRedacted).unwrap();
        assert_eq!(red.tool_calls[0].ok, Some(false));
        let stored = red.steps[1].text.as_deref().unwrap();
        assert!(stored.starts_with("Exit code 1\nFAIL_HEAD_"));
        assert!(stored.contains("\n...[truncated]...\n"));
        assert!(stored.ends_with("_FAIL_TAIL"));

        let compat = parse_codex(f.path(), TextMode::CompatPreview).unwrap();
        assert_eq!(compat.tool_calls[0].ok, Some(false));
        assert!(compat.steps[1].text.is_none());
        assert_eq!(compat.steps[1].text_len, 0);
    }

    fn write_rollout(root: &Path, uuid: &str, git: Option<&str>) -> PathBuf {
        let dir = root.join("sessions").join("2026").join("11").join("03");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("rollout-2026-11-03T09-15-02-{uuid}.jsonl"));
        let mut payload =
            serde_json::json!({"id": uuid, "cwd": "/work/demo", "cli_version": "0.58.0"});
        if let Some(branch) = git {
            payload["git"] = serde_json::json!({"commit_hash": "abc", "branch": branch});
        }
        let meta = serde_json::json!({
            "timestamp": "2026-11-03T09:15:02Z", "type": "session_meta", "payload": payload
        });
        let msg = serde_json::json!({
            "timestamp": "2026-11-03T09:15:03Z", "type": "response_item",
            "payload": {"type": "message", "role": "user",
                        "content": [{"type": "input_text", "text": "fix it"}]}
        });
        std::fs::write(&path, format!("{meta}\n{msg}\n")).unwrap();
        path
    }

    fn write_state_db(root: &Path, uuid: &str, title: &str, branch: &str) {
        let conn = rusqlite::Connection::open(root.join("state_5.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, title TEXT, git_branch TEXT);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO threads VALUES (?1, '', ?2, ?3)",
            [uuid, title, branch],
        )
        .unwrap();
    }

    #[test]
    fn only_a_change_to_its_own_state_row_changes_a_rollouts_freshness_token() {
        let tmp = tempfile::tempdir().unwrap();
        let uuid = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        let path = write_rollout(tmp.path(), uuid, None);
        assert_eq!(codex_freshness_token(&path), None, "no state DB yet");

        write_state_db(tmp.path(), uuid, "first title", "main");
        let first = codex_freshness_token(&path);
        assert!(first.is_some());

        let conn = rusqlite::Connection::open(tmp.path().join("state_5.sqlite")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        conn.execute(
            "INSERT INTO threads VALUES ('other-thread', '', 'unrelated', 'x')",
            [],
        )
        .unwrap();
        assert_eq!(
            codex_freshness_token(&path),
            first,
            "another thread's row must not re-read this rollout"
        );

        std::thread::sleep(std::time::Duration::from_millis(50));
        conn.execute("UPDATE threads SET title = 'renamed' WHERE id = ?1", [uuid])
            .unwrap();
        let renamed = codex_freshness_token(&path);
        assert!(renamed.is_some());
        assert_ne!(renamed, first, "a rename must re-read the rollout");
    }

    #[test]
    fn the_token_follows_the_header_thread_id_when_the_file_name_differs() {
        let tmp = tempfile::tempdir().unwrap();
        let header_id = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        let name_id = "0199ffff-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        let path = write_rollout(tmp.path(), header_id, None);
        let renamed = path.with_file_name(format!("rollout-2026-11-03T09-15-02-{name_id}.jsonl"));
        std::fs::rename(&path, &renamed).unwrap();
        write_state_db(tmp.path(), header_id, "first title", "main");
        let first = codex_freshness_token(&renamed);
        assert!(first.is_some(), "the header's id has a state row");

        std::thread::sleep(std::time::Duration::from_millis(50));
        let conn = rusqlite::Connection::open(tmp.path().join("state_5.sqlite")).unwrap();
        conn.execute(
            "UPDATE threads SET title = 'renamed' WHERE id = ?1",
            [header_id],
        )
        .unwrap();
        assert_ne!(codex_freshness_token(&renamed), first);
        assert_eq!(
            parse_codex(&renamed, TextMode::Raw).unwrap().sessions[0]
                .title
                .as_deref(),
            Some("renamed")
        );
    }

    #[test]
    fn an_oversized_early_line_is_skipped_and_the_header_after_it_still_read() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("rollout.jsonl");
        let big = format!(
            "{{\"type\":\"response_item\",\"pad\":\"{}\"}}",
            "x".repeat(2 * 1024 * 1024)
        );
        let meta = r#"{"type":"session_meta","payload":{"id":"after-big"}}"#;
        std::fs::write(&path, format!("{big}\n{meta}\n")).unwrap();
        assert_eq!(codex_header_thread_ids(&path), ["after-big"]);
    }

    #[test]
    fn rollout_header_git_branch_becomes_session_branch() {
        let tmp = tempfile::tempdir().unwrap();
        let uuid = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        let path = write_rollout(tmp.path(), uuid, Some("fix/port-parse"));
        let emit = parse_codex(&path, TextMode::TieredRedacted).unwrap();
        assert_eq!(
            emit.sessions[0].git_branch.as_deref(),
            Some("fix/port-parse")
        );
        assert_eq!(emit.sessions[0].title, None);
    }

    #[test]
    fn rollout_session_joins_state_db_title_and_branch() {
        let tmp = tempfile::tempdir().unwrap();
        let uuid = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        write_state_db(tmp.path(), uuid, "parse_port panics", "state/branch");

        // No branch in the header: both title and branch come from the state DB.
        let path = write_rollout(tmp.path(), uuid, None);
        let emit = parse_codex(&path, TextMode::TieredRedacted).unwrap();
        assert_eq!(emit.sessions[0].title.as_deref(), Some("parse_port panics"));
        assert_eq!(emit.sessions[0].git_branch.as_deref(), Some("state/branch"));

        // The header's branch wins over the state DB's; the title still joins on.
        let path = write_rollout(tmp.path(), uuid, Some("header/branch"));
        let emit = parse_codex(&path, TextMode::TieredRedacted).unwrap();
        assert_eq!(emit.sessions[0].title.as_deref(), Some("parse_port panics"));
        assert_eq!(
            emit.sessions[0].git_branch.as_deref(),
            Some("header/branch")
        );

        // Under --text none the title, which is user text, is not stored.
        let emit = parse_codex(&path, TextMode::None).unwrap();
        assert_eq!(emit.sessions[0].title, None);
    }
}
