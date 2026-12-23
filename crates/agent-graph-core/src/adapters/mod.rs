//! Harness adapters turning transcripts and SQLite stores across 20 harnesses into one unified schema.

pub mod antigravity;
pub mod chat_export;
pub mod claude_code;
pub mod claude_desktop;
pub mod codex;
pub mod droid;
pub mod extra;
pub mod grok;
pub mod hermes;
pub mod ide;
pub mod muse;

use crate::model::{Emit, FileTouchRow, TextMode, take_chars};
use crate::paths::{normalize_path, path_key};
use chrono::{DateTime, NaiveDateTime};
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tempfile::TempDir;

/// Lines larger than 8 MiB are skipped during deep parsing while still counting the step/skip.
pub const MAX_LINE: usize = 8 * 1024 * 1024;

/// Largest session file an adapter reads whole (a Gemini CLI session, an Aider history, a
/// Cline `ui_messages.json`): enough for any real transcript, small enough that a runaway
/// file cannot take the process's memory with it.
pub const MAX_SESSION_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Largest chat export (ChatGPT `conversations.json`, a claude.ai or Takeout export) read
/// whole. Exports hold an account's whole history, so they get more room than one session.
pub const MAX_EXPORT_FILE_BYTES: usize = 1024 * 1024 * 1024;

/// Largest metadata sidecar read whole (`workspace.json`, `task_metadata.json`, a settings
/// file): these hold a few fields, so anything larger is not the file an adapter expects.
pub const MAX_SIDECAR_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Read `path` whole as text, refusing a file larger than `max_bytes` without reading past
/// that bound, and refusing one that is not UTF-8, as `std::fs::read_to_string` does. The
/// text reuses the bytes read, so the file costs its own size in memory and no more.
pub fn read_capped_to_string(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    String::from_utf8(read_capped_bytes(path, max_bytes)?).map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file {} is not valid UTF-8: {}",
                path.display(),
                err.utf8_error()
            ),
        )
    })
}

/// Read `path` whole, refusing a file larger than `max_bytes` without reading past that bound.
pub fn read_capped_bytes(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    let read_n = file
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if read_n > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds the {} MiB limit",
                path.display(),
                max_bytes / (1024 * 1024)
            ),
        ));
    }
    Ok(buf)
}

pub const AGENT_CLAUDE: &str = "claude_code";
pub const AGENT_CODEX: &str = "codex";
pub const AGENT_ANTIGRAVITY: &str = "antigravity";
pub const AGENT_HERMES: &str = "hermes";
pub const AGENT_GROK: &str = "grok";
pub const AGENT_MUSE: &str = "muse";
pub const AGENT_DROID: &str = "droid";
pub const AGENT_CLAUDE_DESKTOP: &str = "claude_desktop";
pub const AGENT_OPENCODE: &str = "opencode";
pub const AGENT_COPILOT: &str = "copilot";
pub const AGENT_GEMINI_CLI: &str = "gemini_cli";
pub const AGENT_CURSOR: &str = "cursor";
pub const AGENT_QWEN: &str = "qwen";
pub const AGENT_JUNIE: &str = "junie";
pub const AGENT_CHAT_EXPORT: &str = "chat_export";
pub const AGENT_VSCODE_COPILOT: &str = "vscode_copilot";
pub const AGENT_CLINE: &str = "cline";
pub const AGENT_WINDSURF: &str = "windsurf";
pub const AGENT_AIDER: &str = "aider";
pub const AGENT_ZED: &str = "zed";

pub const ALL_AGENTS: &[&str] = &[
    AGENT_CLAUDE,
    AGENT_CODEX,
    AGENT_ANTIGRAVITY,
    AGENT_HERMES,
    AGENT_GROK,
    AGENT_MUSE,
    AGENT_DROID,
    AGENT_CLAUDE_DESKTOP,
    AGENT_OPENCODE,
    AGENT_COPILOT,
    AGENT_GEMINI_CLI,
    AGENT_CURSOR,
    AGENT_QWEN,
    AGENT_JUNIE,
    AGENT_CHAT_EXPORT,
    AGENT_VSCODE_COPILOT,
    AGENT_CLINE,
    AGENT_WINDSURF,
    AGENT_AIDER,
    AGENT_ZED,
];

const FAIL_TEXT_HINTS: &[&str] = &[
    "command not found",
    "no such file",
    "permission denied",
    "traceback (most recent call last)",
    "error:",
    "fatal:",
    "exit code 1",
];

fn abs_drive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z]:/").expect("valid abs_drive regex"))
}

/// Return the user's home directory.
#[must_use]
pub fn home_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Default transcript store root for a given agent, resolved cross-platform.
#[must_use]
pub fn default_root(agent: &str) -> PathBuf {
    let env = crate::discovery::HostEnv::from_system();
    crate::discovery::resolve_default_root(agent, &env)
}

/// One harness adapter: where its transcripts live and how to read them.
///
/// Every adapter is listed once in [`ADAPTERS`]; the free functions below
/// ([`iter_agent_files`], [`parse_agent_file`], [`dependency_paths`]) look it up by name.
pub trait Adapter: Sync {
    /// Agent name stored in every row it emits (one of the `AGENT_*` constants).
    fn name(&self) -> &'static str;
    /// The upstream on-disk format(s) it reads, as a short description.
    fn format(&self) -> &'static str;
    /// Transcript files under `root`.
    fn discover(&self, root: &Path) -> Vec<PathBuf>;
    /// Parse one transcript file.
    fn parse(&self, path: &Path, text_mode: TextMode) -> std::io::Result<Emit>;
    /// Files next to `path` that feed its parse (settings, metadata), whether or not they
    /// exist. A change to one means `path` must be read again. SQLite `-wal`/`-shm` files
    /// are handled for every adapter and need not be listed.
    fn sidecars(&self, path: &Path) -> Vec<PathBuf> {
        let _ = path;
        Vec::new()
    }
    /// A digest of state outside `path` and its sidecars that its parse reads, such as
    /// another session's transcript or one row of a shared database. When it changes,
    /// `path` must be read again even though its own size and mtime did not.
    fn freshness_token(&self, path: &Path) -> Option<u64> {
        let _ = path;
        None
    }
}

/// An [`Adapter`] made of the plain functions in each harness module.
pub struct FnAdapter {
    name: &'static str,
    format: &'static str,
    discover: fn(&Path) -> Vec<PathBuf>,
    parse: fn(&Path, TextMode) -> std::io::Result<Emit>,
    sidecars: fn(&Path) -> Vec<PathBuf>,
    freshness: fn(&Path) -> Option<u64>,
}

impl Adapter for FnAdapter {
    fn name(&self) -> &'static str {
        self.name
    }
    fn format(&self) -> &'static str {
        self.format
    }
    fn discover(&self, root: &Path) -> Vec<PathBuf> {
        (self.discover)(root)
    }
    fn parse(&self, path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
        (self.parse)(path, text_mode)
    }
    fn sidecars(&self, path: &Path) -> Vec<PathBuf> {
        (self.sidecars)(path)
    }
    fn freshness_token(&self, path: &Path) -> Option<u64> {
        (self.freshness)(path)
    }
}

fn no_sidecars(_: &Path) -> Vec<PathBuf> {
    Vec::new()
}

fn no_freshness(_: &Path) -> Option<u64> {
    None
}

/// A digest of `parts` that stays the same across builds and Rust versions, so it can be
/// stored in the manifest.
pub(crate) fn stable_digest<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> u64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let out = h.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&out[..8]);
    u64::from_le_bytes(first)
}

fn droid_sidecars(path: &Path) -> Vec<PathBuf> {
    vec![path.with_extension("settings.json")]
}

fn grok_sidecars(path: &Path) -> Vec<PathBuf> {
    path.parent()
        .map(|dir| vec![dir.join("summary.json"), dir.join("prompt_context.json")])
        .unwrap_or_default()
}

fn copilot_sidecars(path: &Path) -> Vec<PathBuf> {
    path.parent()
        .map(|dir| vec![dir.join("workspace.yaml")])
        .unwrap_or_default()
}

fn vscode_copilot_sidecars(path: &Path) -> Vec<PathBuf> {
    path.parent()
        .and_then(Path::parent)
        .map(|ws| vec![ws.join("workspace.json")])
        .unwrap_or_default()
}

fn cline_sidecars(path: &Path) -> Vec<PathBuf> {
    path.parent()
        .map(|dir| vec![dir.join("task_metadata.json"), dir.join("ui_messages.json")])
        .unwrap_or_default()
}

macro_rules! fn_adapter {
    ($name:expr, $format:expr, $discover:path, $parse:path) => {
        fn_adapter!($name, $format, $discover, $parse, no_sidecars)
    };
    ($name:expr, $format:expr, $discover:path, $parse:path, $sidecars:path) => {
        fn_adapter!($name, $format, $discover, $parse, $sidecars, no_freshness)
    };
    ($name:expr, $format:expr, $discover:path, $parse:path, $sidecars:path, $freshness:path) => {
        FnAdapter {
            name: $name,
            format: $format,
            discover: $discover,
            parse: $parse,
            sidecars: $sidecars,
            freshness: $freshness,
        }
    };
}

/// Every adapter, in [`ALL_AGENTS`] order.
pub static ADAPTERS: &[FnAdapter] = &[
    fn_adapter!(
        AGENT_CLAUDE,
        "projects/*/<session>.jsonl, with subagents/",
        claude_code::iter_claude_code,
        claude_code::parse_claude_code
    ),
    fn_adapter!(
        AGENT_CODEX,
        "sessions/**/rollout-*.jsonl[.zst], plus state_*.sqlite",
        codex::iter_codex,
        codex::parse_codex,
        no_sidecars,
        codex::codex_freshness_token
    ),
    fn_adapter!(
        AGENT_ANTIGRAVITY,
        "brain/<id>/ transcript.jsonl and metadata.json",
        antigravity::iter_antigravity,
        antigravity::parse_antigravity
    ),
    fn_adapter!(
        AGENT_HERMES,
        "state.db SQLite (sessions, messages)",
        hermes::iter_hermes,
        hermes::parse_hermes
    ),
    fn_adapter!(
        AGENT_GROK,
        "sessions/<cwd>/<id>/updates.jsonl",
        grok::iter_grok,
        grok::parse_grok,
        grok_sidecars
    ),
    fn_adapter!(
        AGENT_MUSE,
        "sessions/YYYY/MM/DD/<id>/session.jsonl",
        muse::iter_muse,
        muse::parse_muse,
        no_sidecars,
        muse::muse_freshness_token
    ),
    fn_adapter!(
        AGENT_DROID,
        "sessions/<cwd>/<id>.jsonl and .settings.json",
        droid::iter_droid,
        droid::parse_droid,
        droid_sidecars
    ),
    fn_adapter!(
        AGENT_CLAUDE_DESKTOP,
        "claude-code-sessions/**/local_*.json",
        claude_desktop::iter_claude_desktop,
        claude_desktop::parse_claude_desktop
    ),
    fn_adapter!(
        AGENT_OPENCODE,
        "opencode.db SQLite",
        extra::iter_opencode,
        extra::parse_opencode
    ),
    fn_adapter!(
        AGENT_COPILOT,
        "session-state/<id>/events.jsonl and workspace.yaml",
        extra::iter_copilot,
        extra::parse_copilot,
        copilot_sidecars
    ),
    fn_adapter!(
        AGENT_GEMINI_CLI,
        "tmp/<hash>/chats/session-*.json",
        extra::iter_gemini_cli,
        extra::parse_gemini_cli
    ),
    fn_adapter!(
        AGENT_CURSOR,
        "projects/*/agent-transcripts/*.jsonl|.txt",
        extra::iter_cursor,
        extra::parse_cursor
    ),
    fn_adapter!(
        AGENT_QWEN,
        "projects/<cwd>/chats/*.jsonl",
        extra::iter_qwen,
        extra::parse_qwen
    ),
    fn_adapter!(
        AGENT_JUNIE,
        "sessions/<id>/events.jsonl",
        extra::iter_junie,
        extra::parse_junie
    ),
    fn_adapter!(
        AGENT_CHAT_EXPORT,
        "claude.ai and ChatGPT conversations.json, Gemini Takeout",
        chat_export::iter_chat_exports,
        chat_export::parse_chat_export
    ),
    fn_adapter!(
        AGENT_VSCODE_COPILOT,
        "workspaceStorage/<hash>/chatSessions/*.json|.jsonl",
        ide::iter_vscode_copilot,
        ide::parse_vscode_copilot,
        vscode_copilot_sidecars
    ),
    fn_adapter!(
        AGENT_CLINE,
        "tasks/<id>/api_conversation_history.json",
        ide::iter_cline,
        ide::parse_cline,
        cline_sidecars
    ),
    fn_adapter!(
        AGENT_WINDSURF,
        "cascade/<id>.json",
        ide::iter_windsurf,
        ide::parse_windsurf
    ),
    fn_adapter!(
        AGENT_AIDER,
        ".aider.chat.history.md",
        ide::iter_aider,
        ide::parse_aider
    ),
    fn_adapter!(
        AGENT_ZED,
        "threads/threads.db SQLite (JSON or zstd rows)",
        ide::iter_zed,
        ide::parse_zed
    ),
];

/// The adapter for `agent`, if there is one.
#[must_use]
pub fn adapter(agent: &str) -> Option<&'static dyn Adapter> {
    ADAPTERS
        .iter()
        .find(|a| a.name == agent)
        .map(|a| a as &dyn Adapter)
}

/// List transcript files for `agent` under `root`.
#[must_use]
pub fn iter_agent_files(agent: &str, root: &Path) -> Vec<PathBuf> {
    adapter(agent).map_or_else(Vec::new, |a| a.discover(root))
}

/// Parse a single transcript file for `agent`.
pub fn parse_agent_file(agent: &str, path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    match adapter(agent) {
        Some(a) => a.parse(path, text_mode),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unknown agent '{agent}'"),
        )),
    }
}

/// Flatten an Anthropic/Codex-style content array down to plain text.
#[must_use]
pub fn blocks_text(content: Option<&Value>) -> String {
    let Some(content) = content else {
        return String::new();
    };
    if let Some(s) = content.as_str() {
        return s.to_string();
    }
    let Some(arr) = content.as_array() else {
        return String::new();
    };
    let mut parts = Vec::new();
    for block in arr {
        let Some(obj) = block.as_object() else {
            continue;
        };
        let btype = obj.get("type").and_then(Value::as_str).unwrap_or("");
        // `text`/`thinking` are Anthropic-style blocks; `input_text`, `output_text` and
        // `summary_text` are the OpenAI Responses blocks Codex writes to its rollouts.
        if matches!(
            btype,
            "text" | "thinking" | "input_text" | "output_text" | "summary_text"
        ) {
            let text_val = obj
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    obj.get("thinking")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                });
            if let Some(s) = text_val {
                parts.push(s.to_string());
            }
        }
    }
    parts.join("\n")
}

/// Convert a JSON value to a display string matching Python `str(val)` for scalars.
#[must_use]
pub fn value_to_opt_str(val: Option<&Value>) -> Option<String> {
    let val = val?;
    match val {
        Value::Null => None,
        Value::String(s) => {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        other => Some(other.to_string()),
    }
}

/// Record a normalized, deduplicated file touch onto `emit`.
#[allow(clippy::too_many_arguments)]
pub fn add_touch(
    emit: &mut Emit,
    path: Option<&str>,
    op: &str,
    method: &str,
    call_id: Option<&str>,
    step_id: Option<&str>,
    session_id: &str,
    agent: &str,
    ts: Option<chrono::NaiveDateTime>,
    seen: &mut HashSet<(String, String)>,
) {
    let Some(norm) = normalize_path(path) else {
        return;
    };
    let key = path_key(&norm);
    let fidelity = if method == "tool_arg" || method == "header" {
        "observed"
    } else {
        "inferred"
    };
    let dedupe = (key.clone(), op.to_string());
    if !seen.insert(dedupe) {
        // A touch a tool call recorded outranks the same touch guessed from prose earlier:
        // upgrade the guessed row in place rather than drop the recorded one.
        if fidelity == "observed"
            && let Some(row) = emit
                .file_touches
                .iter_mut()
                .find(|r| r.path_key == key && r.op == op && r.fidelity == "inferred")
        {
            row.call_id = call_id.map(ToString::to_string);
            row.step_id = step_id.map(ToString::to_string);
            row.path = norm;
            row.collection_method = method.to_string();
            row.fidelity = fidelity.to_string();
            row.ts = ts;
        }
        return;
    }
    emit.file_touches.push(FileTouchRow {
        call_id: call_id.map(ToString::to_string),
        step_id: step_id.map(ToString::to_string),
        session_id: session_id.to_string(),
        agent: agent.to_string(),
        path: norm,
        path_key: key,
        op: op.to_string(),
        collection_method: method.to_string(),
        fidelity: fidelity.to_string(),
        ts,
        ..Default::default()
    });
}

/// Anchor relative file-touch paths to `project`, downgrading rewritten rows to `inferred`,
/// then dedupe the touches (see [`dedupe_touches`]).
pub fn resolve_relative(emit: &mut Emit, project: Option<&str>) {
    if let Some(project) = project.filter(|p| !p.is_empty()) {
        let root = project.trim_end_matches('/');
        let abs_drive = abs_drive_re();
        for record in &mut emit.file_touches {
            if record.path.starts_with('/') || abs_drive.is_match(&record.path) {
                continue;
            }
            let rel = record.path.strip_prefix("./").unwrap_or(&record.path);
            record.path = format!("{root}/{rel}");
            record.path_key = path_key(&record.path);
            record.fidelity = "inferred".to_string();
        }
    }
    dedupe_touches(emit);
}

/// One row per (path, op), preferring a row a tool call recorded over one guessed from text.
/// A guessed row with op `unknown` is dropped when the same path has a row with a known op:
/// it adds nothing but noise next to the read or edit that names the file.
fn touch_rank(r: &FileTouchRow) -> u8 {
    u8::from(r.fidelity == "observed") * 2
        + u8::from(r.collection_method == "tool_arg" || r.call_id.is_some())
}

pub fn dedupe_touches(emit: &mut Emit) {
    let mut deduped: Vec<FileTouchRow> = Vec::with_capacity(emit.file_touches.len());
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    for record in emit.file_touches.drain(..) {
        let key = (record.path_key.clone(), record.op.clone());
        match index.get(&key) {
            // Keep the first row, unless a later one ranks higher: observed over inferred, then
            // tied to a tool call (a relative tool path joined to the project is inferred too)
            // over guessed from text.
            Some(&i) if touch_rank(&record) > touch_rank(&deduped[i]) => {
                deduped[i] = record;
            }
            Some(_) => {}
            None => {
                index.insert(key, deduped.len());
                deduped.push(record);
            }
        }
    }
    let known: HashSet<String> = deduped
        .iter()
        .filter(|r| r.op != "unknown")
        .map(|r| r.path_key.clone())
        .collect();
    deduped.retain(|r| {
        !(r.op == "unknown" && r.fidelity == "inferred" && known.contains(&r.path_key))
    });
    emit.file_touches = deduped;
}

/// Stream any `BufRead` JSONL source line-by-line with MAX_LINE & invalid-UTF-8 resilience.
pub fn read_jsonl_from_reader<R: BufRead>(
    reader: R,
    emit: &mut Emit,
    on_record: impl FnMut(&mut Emit, &serde_json::Map<String, Value>),
) -> std::io::Result<()> {
    read_jsonl_capped(reader, MAX_LINE, emit, on_record)
}

/// Pass over the rest of the current line, up to and including its newline, without keeping
/// it. Returns at end of input.
/// Consume up to and including the next newline. Returns whether one was found: `false`
/// means the line ran to the end of the input.
fn skip_rest_of_line<R: BufRead>(reader: &mut R) -> std::io::Result<bool> {
    loop {
        let (found, used) = {
            let avail = reader.fill_buf()?;
            if avail.is_empty() {
                return Ok(false);
            }
            match avail.iter().position(|&b| b == b'\n') {
                Some(i) => (true, i + 1),
                None => (false, avail.len()),
            }
        };
        reader.consume(used);
        if found {
            return Ok(true);
        }
    }
}

/// The line reader behind [`read_jsonl_from_reader`]. It never holds more than `max_line`
/// bytes of one line (plus its newline): a longer line, such as a huge tool output or a line
/// a zstd bomb expands to, is counted in `skipped_lines` and passed over unread.
fn read_jsonl_capped<R: BufRead>(
    mut reader: R,
    max_line: usize,
    emit: &mut Emit,
    mut on_record: impl FnMut(&mut Emit, &serde_json::Map<String, Value>),
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(16 * 1024);
    // One byte past the cap tells a line that fits (it ends in a newline within the bound)
    // from one that does not.
    let bound = (max_line as u64).saturating_add(1);

    loop {
        buf.clear();
        let n = (&mut reader).take(bound).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let terminated = buf.last() == Some(&b'\n');
        let content = if terminated { n - 1 } else { n };
        if content > max_line {
            // An oversized line that runs to the end of the file is still being written,
            // like the short unterminated tail below: it is not skipped, only not read yet.
            if skip_rest_of_line(&mut reader)? {
                emit.skipped_lines += 1;
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(Value::Object(map)) => on_record(emit, &map),
            // A line without its newline that does not parse is the end of the file: a live
            // transcript caught mid-write. It is not written yet, not bad, and is read again
            // once the file grows. (An unterminated line within the cap means end of file.)
            Err(_) if !terminated => {}
            _ => emit.bad_lines += 1,
        }
    }
    Ok(())
}

/// Stream a JSONL or `.jsonl.zst` file line-by-line, handling invalid UTF-8 and oversized lines.
pub fn read_jsonl_records(
    path: &Path,
    emit: &mut Emit,
    on_record: impl FnMut(&mut Emit, &serde_json::Map<String, Value>),
) -> std::io::Result<()> {
    let file = File::open(path)?;
    if path.extension().and_then(|e| e.to_str()) == Some("zst") {
        let dec = zstd::stream::read::Decoder::new(BufReader::new(file))?;
        read_jsonl_from_reader(BufReader::new(dec), emit, on_record)
    } else {
        read_jsonl_from_reader(BufReader::new(file), emit, on_record)
    }
}

/// Safe read-only SQLite opener that falls back to copying DB + WAL/SHM into a temporary
/// directory when a live harness process holds an exclusive or WAL lock.
pub struct ReadOnlySqlite {
    _tmp: Option<TempDir>,
    pub conn: Connection,
}

impl ReadOnlySqlite {
    /// Open `path` read-only with bounded busy timeout, copying WAL/SHM if locked.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if let Ok(conn) = Connection::open_with_flags(path, flags) {
            let _ = conn.busy_timeout(Duration::from_millis(2_000));
            if conn
                .query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                })
                .is_ok()
            {
                return Ok(Self { _tmp: None, conn });
            }
        }

        let tmp = TempDir::new()?;
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("db.sqlite");
        let dst = tmp.path().join(base_name);
        std::fs::copy(path, &dst)?;
        for suffix in ["-wal", "-shm"] {
            let src_side = PathBuf::from(format!("{}{suffix}", path.to_string_lossy()));
            if src_side.is_file() {
                let dst_side = tmp.path().join(format!("{base_name}{suffix}"));
                let _ = std::fs::copy(&src_side, &dst_side);
            }
        }
        let rw_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&dst, rw_flags)
            .or_else(|_| Connection::open_with_flags(&dst, flags))
            .map_err(|e| {
                std::io::Error::other(format!("opening sqlite {}: {e}", path.display()))
            })?;
        let _ = conn.busy_timeout(Duration::from_millis(2_000));
        Ok(Self {
            _tmp: Some(tmp),
            conn,
        })
    }
}

/// Return `true` when `path` uses a SQLite database extension.
#[must_use]
pub fn is_sqlite_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("sqlite") || e.eq_ignore_ascii_case("db"))
}

/// Companion files whose changes affect extraction freshness or mirror reconstruction of `path`.
#[must_use]
pub fn dependency_paths(agent: &str, path: &Path) -> Vec<PathBuf> {
    let mut deps = Vec::new();
    if is_sqlite_path(path) {
        let base = path.as_os_str();
        for suffix in ["-wal", "-shm"] {
            let mut os = base.to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.is_file() {
                deps.push(sidecar);
            }
        }
        return deps;
    }

    let push_if_other = |deps: &mut Vec<PathBuf>, candidate: PathBuf| {
        if candidate != path && candidate.is_file() {
            deps.push(candidate);
        }
    };

    if let Some(a) = adapter(agent) {
        for candidate in a.sidecars(path) {
            push_if_other(&mut deps, candidate);
        }
    }
    sort_paths(&mut deps);
    deps
}

/// Copy every page of `src_conn` into a new database at `dest` in one read transaction, then
/// switch the copy out of WAL mode so it opens on its own.
///
/// Page `n` of the source becomes page `n` of the copy, so two snapshots of a database that
/// changed in a few places differ only in the chunks holding those pages. `VACUUM INTO`
/// repacks the whole file instead, and every snapshot then shares no chunk with the last.
fn backup_sqlite_pages(src_conn: &Connection, dest: &Path) -> rusqlite::Result<()> {
    use rusqlite::backup::{Backup, StepResult};
    let mut dst = Connection::open(dest)?;
    {
        let backup = Backup::new(src_conn, &mut dst)?;
        // A step of -1 copies all pages at once under one read transaction on the source, so
        // a concurrent writer cannot tear the copy. (`run_to_completion` rejects -1.)
        let mut waits = 0;
        loop {
            match backup.step(-1)? {
                StepResult::Done => break,
                StepResult::Busy | StepResult::Locked if waits < 8 => {
                    waits += 1;
                    std::thread::sleep(Duration::from_millis(250));
                }
                StepResult::Busy | StepResult::Locked => {
                    return Err(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                        Some("source stayed locked during backup".to_string()),
                    ));
                }
                // `More` cannot follow a step of -1; step again rather than loop forever on it.
                _ => {}
            }
        }
    }
    dst.execute_batch("PRAGMA journal_mode=DELETE;")?;
    Ok(())
}

/// Materialize a self-contained single-file SQLite snapshot of `src` at `dest`, merging any active WAL frames.
///
/// The page-for-page backup keeps the source's layout so mirror chunks dedupe between
/// captures. `VACUUM INTO` remains as a fallback, and a plain file copy as the last resort.
pub fn materialize_sqlite_backup(src: &Path, dest: &Path) -> std::io::Result<()> {
    let tmp = TempDir::new()?;
    let stage_backup = tmp.path().join("snapshot_backup.sqlite");
    let backup_ok = ReadOnlySqlite::open(src).ok().is_some_and(|ro| {
        backup_sqlite_pages(&ro.conn, &stage_backup).is_ok() && stage_backup.is_file()
    });
    if backup_ok {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&stage_backup, dest)?;
        return Ok(());
    }

    let stage_out = tmp.path().join("snapshot_vacuum.sqlite");
    let out_str = stage_out.to_string_lossy().into_owned();

    // Try atomic live VACUUM INTO next so concurrent writers cannot produce a torn copy.
    let live_ok = ReadOnlySqlite::open(src).ok().is_some_and(|ro| {
        ro.conn.execute("VACUUM INTO ?1", [&out_str]).is_ok() && stage_out.is_file()
    });

    let vacuum_ok = if live_ok {
        true
    } else {
        let base_name = src
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("source.sqlite");
        let stage_in = tmp.path().join(base_name);
        std::fs::copy(src, &stage_in)?;
        for suffix in ["-wal", "-shm"] {
            let mut src_os = src.as_os_str().to_os_string();
            src_os.push(suffix);
            let src_side = PathBuf::from(src_os);
            if src_side.is_file() {
                let mut dst_os = stage_in.as_os_str().to_os_string();
                dst_os.push(suffix);
                let _ = std::fs::copy(&src_side, PathBuf::from(dst_os));
            }
        }
        match Connection::open(&stage_in) {
            Ok(conn) => {
                let _ = conn.busy_timeout(Duration::from_millis(2_000));
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                conn.execute("VACUUM INTO ?1", [&out_str]).is_ok() && stage_out.is_file()
            }
            Err(_) => false,
        }
    };

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if vacuum_ok {
        std::fs::copy(&stage_out, dest)?;
    } else {
        std::fs::copy(src, dest)?;
    }
    Ok(())
}

/// Inspect existing column names on a SQLite table safely.
#[must_use]
pub fn sqlite_table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    if !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return HashSet::new();
    }
    let mut cols = HashSet::new();
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info(\"{table}\")")) else {
        return cols;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return cols;
    };
    while let Ok(Some(row)) = rows.next() {
        if let Ok(name) = row.get::<_, String>(1) {
            cols.insert(name);
        }
    }
    cols
}

/// A SQLite value as text: TEXT unless empty, INTEGER and REAL in decimal; NULL and BLOB give
/// `None`. Shared by the SQLite-backed adapters.
pub(crate) fn sql_value_str(val: &rusqlite::types::Value) -> Option<String> {
    use rusqlite::types::Value as SqlValue;
    match val {
        SqlValue::Text(s) if !s.is_empty() => Some(s.clone()),
        SqlValue::Integer(i) => Some(i.to_string()),
        SqlValue::Real(f) => Some(f.to_string()),
        _ => None,
    }
}

/// A SQLite value as a timestamp: INTEGER or REAL epoch (seconds or milliseconds, as
/// [`epoch_num_to_naive`] decides) or TEXT in any form [`crate::timestamp::parse_ts`] reads.
pub(crate) fn sql_value_ts(val: &rusqlite::types::Value) -> Option<NaiveDateTime> {
    use rusqlite::types::Value as SqlValue;
    match val {
        SqlValue::Integer(i) => epoch_num_to_naive(*i as f64),
        SqlValue::Real(f) => epoch_num_to_naive(*f),
        SqlValue::Text(s) => crate::timestamp::parse_ts(Some(&Value::String(s.clone()))),
        _ => None,
    }
}

/// Convert float/integer epoch seconds (or milliseconds when `>= 1e12`) into UTC `NaiveDateTime`.
#[must_use]
pub fn epoch_num_to_naive(raw: f64) -> Option<NaiveDateTime> {
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    let secs = if raw >= 1_000_000_000_000_000.0 {
        raw / 1_000_000.0
    } else if raw >= 1_000_000_000_000.0 {
        raw / 1_000.0
    } else {
        raw
    };
    let whole = secs.trunc() as i64;
    let nanos = ((secs.fract() * 1_000_000_000.0).round() as u32).min(999_999_999);
    DateTime::from_timestamp(whole, nanos).map(|dt| dt.naive_utc())
}

/// Return true if a tool output payload looks like a runtime failure.
#[must_use]
pub fn looks_failed_text(text: Option<&str>) -> bool {
    let Some(text) = text else {
        return false;
    };
    if text.is_empty() {
        return false;
    }
    let low = take_chars(text, 4000).to_lowercase();
    FAIL_TEXT_HINTS.iter().any(|hint| low.contains(hint))
}

/// Strip `.zst` and `.jsonl` / `.json` from filenames to form stable session IDs.
#[must_use]
pub fn strip_transcript_ext(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let no_zst = name.strip_suffix(".zst").unwrap_or(&name);
    no_zst
        .strip_suffix(".jsonl")
        .or_else(|| no_zst.strip_suffix(".json"))
        .or_else(|| no_zst.strip_suffix(".txt"))
        .unwrap_or(no_zst)
        .to_string()
}

/// Extract structured `tool_arg`/`observed` file touches from JSON tool arguments object.
#[allow(clippy::too_many_arguments)]
pub fn add_structured_arg_touches(
    args: &Value,
    op_hint: &str,
    call_id: Option<&str>,
    step_id: Option<&str>,
    session_id: &str,
    agent: &str,
    ts: Option<NaiveDateTime>,
    emit: &mut Emit,
    seen: &mut HashSet<(String, String)>,
) {
    let Some(obj) = args.as_object() else {
        return;
    };
    // A search or listing names a directory more often than a file (`grep` with
    // `path: "tests"`); only a path with an extension is taken as a file there.
    let dir_scoped = matches!(op_hint, "search" | "list");
    for key in [
        "file_path",
        "filePath",
        "path",
        "notebook_path",
        "TargetFile",
        "AbsolutePath",
        "absolute_path",
        "absolutePath",
        "target_file",
    ] {
        if let Some(p) = obj.get(key).and_then(Value::as_str) {
            if dir_scoped && !looks_like_a_file(p) {
                continue;
            }
            add_touch(
                emit,
                Some(p),
                op_hint,
                "tool_arg",
                call_id,
                step_id,
                session_id,
                agent,
                ts,
                seen,
            );
        }
    }
}

/// Whether `p` names a file rather than a directory: its last segment has an extension with a
/// letter in it (`lib.rs`, not `v1.2`), is a known dotfile (`.env`, `.gitignore`) or a dotfile
/// with an extension (`.eslintrc.json`), or is a common extensionless file name (`Makefile`).
/// Other dot names (`.github`, `.devcontainer`) and trailing slashes mean a directory. A
/// directory named like a file (`apps/next.js`) cannot be told apart without the file system.
fn looks_like_a_file(p: &str) -> bool {
    if p.ends_with(['/', '\\']) {
        return false;
    }
    let last = p.rsplit(['/', '\\']).next().unwrap_or("");
    if let Some(rest) = last.strip_prefix('.') {
        const DOTFILES: &[&str] = &[
            "env",
            "gitignore",
            "gitattributes",
            "gitmodules",
            "editorconfig",
            "npmrc",
            "nvmrc",
            "prettierrc",
            "eslintrc",
            "babelrc",
            "dockerignore",
            "bashrc",
            "zshrc",
            "profile",
            "bash_profile",
            "envrc",
            "tool-versions",
            "python-version",
            "node-version",
            "ruby-version",
            "mailmap",
            "clang-format",
        ];
        return DOTFILES.contains(&rest)
            || rest.starts_with("env.")
            || rest
                .rfind('.')
                .is_some_and(|i| i > 0 && has_letter(&rest[i + 1..]));
    }
    if last
        .rfind('.')
        .is_some_and(|i| i > 0 && i + 1 < last.len() && has_letter(&last[i + 1..]))
    {
        return true;
    }
    const NAMED_FILES: &[&str] = &[
        "Makefile",
        "makefile",
        "GNUmakefile",
        "Dockerfile",
        "Containerfile",
        "Justfile",
        "justfile",
        "Rakefile",
        "Gemfile",
        "Procfile",
        "Vagrantfile",
        "Brewfile",
        "Jenkinsfile",
        "Pipfile",
        "LICENSE",
        "README",
        "CODEOWNERS",
        "CHANGELOG",
        "NOTICE",
        "AUTHORS",
    ];
    NAMED_FILES.contains(&last)
}

fn has_letter(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_alphabetic())
}

/// Sort paths using platform-native ordering matching Python's `sorted(Path)` on Windows/POSIX.
pub fn sort_paths(paths: &mut [PathBuf]) {
    if cfg!(windows) {
        paths.sort_by(|a, b| {
            let al = a.to_string_lossy().to_lowercase();
            let bl = b.to_string_lossy().to_lowercase();
            al.cmp(&bl)
                .then_with(|| a.to_string_lossy().cmp(&b.to_string_lossy()))
        });
    } else {
        paths.sort();
    }
}

/// Truncate a string to at most `max_chars` characters, returning an owned String.
#[must_use]
pub fn clamp_chars(s: &str, max_chars: usize) -> String {
    take_chars(s, max_chars).to_string()
}

#[cfg(test)]
mod read_cap_tests {
    use super::*;
    use std::io::Cursor;

    fn read(input: &[u8], max_line: usize) -> (Emit, Vec<String>) {
        let mut emit = Emit::default();
        let mut seen = Vec::new();
        read_jsonl_capped(
            Cursor::new(input.to_vec()),
            max_line,
            &mut emit,
            |_, map| {
                seen.push(map["k"].as_str().unwrap_or_default().to_string());
            },
        )
        .unwrap();
        (emit, seen)
    }

    #[test]
    fn an_oversized_line_is_skipped_without_losing_the_next_one() {
        let fits = br#"{"k":"exactly16"}"#; // 17 bytes
        let mut input = Vec::new();
        input.extend_from_slice(br#"{"k":"a"}"#);
        input.push(b'\n');
        input.extend_from_slice(&[b'x'; 64]);
        input.push(b'\n');
        input.extend_from_slice(fits);
        input.push(b'\n');
        input.extend_from_slice(br#"{"k":"b"}"#);
        input.push(b'\n');
        input.extend_from_slice(&[b'y'; 64]); // oversized last line, no newline: still being written
        let (emit, seen) = read(&input, fits.len());
        assert_eq!(seen, ["a", "exactly16", "b"]);
        assert_eq!(emit.skipped_lines, 1);
        assert_eq!(emit.bad_lines, 0);

        // One byte under the line's length and the same line is skipped.
        let (emit, seen) = read(&input, fits.len() - 1);
        assert_eq!(seen, ["a", "b"]);
        assert_eq!(emit.skipped_lines, 2);
    }

    #[test]
    fn an_oversized_unterminated_tail_is_not_skipped_but_a_terminated_one_is() {
        let mut input = br#"{"k":"a"}"#.to_vec();
        input.push(b'\n');
        input.extend_from_slice(&[b'q'; 64]);
        let (emit, seen) = read(&input, 16);
        assert_eq!(seen, ["a"]);
        assert_eq!(emit.skipped_lines, 0);
        assert_eq!(emit.bad_lines, 0);

        input.push(b'\n');
        let (emit, seen) = read(&input, 16);
        assert_eq!(seen, ["a"]);
        assert_eq!(emit.skipped_lines, 1);
    }

    #[test]
    fn a_zstd_stream_expanding_to_one_huge_line_is_read_within_the_cap() {
        let mut plain = vec![b'z'; 4 * 1024 * 1024];
        plain.push(b'\n');
        plain.extend_from_slice(br#"{"k":"after"}"#);
        plain.push(b'\n');
        let packed = zstd::stream::encode_all(Cursor::new(plain), 3).unwrap();
        let dec = zstd::stream::read::Decoder::new(Cursor::new(packed)).unwrap();
        let mut emit = Emit::default();
        let mut seen = Vec::new();
        read_jsonl_capped(BufReader::new(dec), 1024, &mut emit, |_, map| {
            seen.push(map["k"].as_str().unwrap_or_default().to_string());
        })
        .unwrap();
        assert_eq!(seen, ["after"]);
        assert_eq!(emit.skipped_lines, 1);
    }

    #[test]
    fn a_whole_file_read_stops_at_its_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("session.json");
        std::fs::write(&path, b"0123456789").unwrap();
        assert_eq!(read_capped_to_string(&path, 10).unwrap(), "0123456789");
        let err = read_capped_to_string(&path, 9).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // Bytes that are not UTF-8 are refused, not expanded into replacement characters.
        std::fs::write(&path, b"ok \xff").unwrap();
        let err = read_capped_to_string(&path, 10).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(read_capped_bytes(&path, 10).unwrap(), b"ok \xff");
    }
}

#[cfg(test)]
mod touch_tests {
    use super::*;

    fn touch(
        emit: &mut Emit,
        seen: &mut HashSet<(String, String)>,
        path: &str,
        op: &str,
        how: &str,
    ) {
        add_touch(emit, Some(path), op, how, None, None, "s", "a", None, seen);
    }

    #[test]
    fn a_recorded_touch_outranks_the_same_touch_guessed_earlier() {
        let mut emit = Emit::default();
        let mut seen = HashSet::new();
        touch(&mut emit, &mut seen, "/repo/src/lib.rs", "read", "prose");
        touch(&mut emit, &mut seen, "/repo/src/lib.rs", "read", "tool_arg");
        assert_eq!(emit.file_touches.len(), 1);
        assert_eq!(emit.file_touches[0].fidelity, "observed");
        assert_eq!(emit.file_touches[0].collection_method, "tool_arg");
    }

    #[test]
    fn a_tool_touch_outranks_a_prose_guess_when_both_are_inferred() {
        let mut emit = Emit::default();
        let mut seen = HashSet::new();
        touch(&mut emit, &mut seen, "src/lib.rs", "read", "prose");
        add_touch(
            &mut emit,
            Some("./src/lib.rs"),
            "read",
            "tool_arg",
            Some("c1"),
            None,
            "s",
            "a",
            None,
            &mut seen,
        );
        resolve_relative(&mut emit, Some("/repo"));
        assert_eq!(emit.file_touches.len(), 1);
        assert_eq!(emit.file_touches[0].collection_method, "tool_arg");
        assert_eq!(emit.file_touches[0].call_id.as_deref(), Some("c1"));
    }

    #[test]
    fn a_guessed_unknown_touch_is_dropped_beside_a_known_op() {
        let mut emit = Emit::default();
        let mut seen = HashSet::new();
        touch(&mut emit, &mut seen, "/repo/src/lib.rs", "unknown", "prose");
        touch(&mut emit, &mut seen, "/repo/src/lib.rs", "edit", "tool_arg");
        touch(
            &mut emit,
            &mut seen,
            "/repo/src/main.rs",
            "unknown",
            "prose",
        );
        resolve_relative(&mut emit, None);
        let mut rows: Vec<(&str, &str)> = emit
            .file_touches
            .iter()
            .map(|r| (r.path.as_str(), r.op.as_str()))
            .collect();
        rows.sort();
        assert_eq!(
            rows,
            vec![
                ("/repo/src/lib.rs", "edit"),
                ("/repo/src/main.rs", "unknown")
            ]
        );
    }

    #[test]
    fn a_search_directory_argument_is_not_a_file_touch() {
        let mut emit = Emit::default();
        let mut seen = HashSet::new();
        let args = serde_json::json!({"pattern": "x", "path": "tests"});
        add_structured_arg_touches(
            &args, "search", None, None, "s", "a", None, &mut emit, &mut seen,
        );
        assert!(emit.file_touches.is_empty());
        for dir in [".github", ".devcontainer", ".husky", "src/", ".", "v1.2"] {
            let args = serde_json::json!({"path": dir});
            add_structured_arg_touches(
                &args, "search", None, None, "s", "a", None, &mut emit, &mut seen,
            );
        }
        assert!(emit.file_touches.is_empty());
        for file in ["Makefile", ".env", ".eslintrc.json", "docker/Dockerfile"] {
            let args = serde_json::json!({"path": file});
            add_structured_arg_touches(
                &args, "search", None, None, "s", "a", None, &mut emit, &mut seen,
            );
        }
        assert_eq!(emit.file_touches.len(), 4);
        emit.file_touches.clear();
        let args = serde_json::json!({"path": "src/lib.rs", "absolute_path": "/repo/README.md"});
        add_structured_arg_touches(
            &args, "search", None, None, "s", "a", None, &mut emit, &mut seen,
        );
        assert_eq!(emit.file_touches.len(), 2);
    }
}
