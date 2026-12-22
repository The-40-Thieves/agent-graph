//! Path normalization, secret-free tool classification, shell/prose path mining,
//! and the mined-path credibility gate.

use crate::model::take_chars;
use fancy_regex::Regex as FancyRegex;
use percent_encoding::percent_decode_str;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Path searches cut short because a pattern hit its backtracking limit, since the last
/// [`take_path_extraction_gaps`]. Each one is a stretch of text whose paths were not mined.
static PATH_EXTRACTION_GAPS: AtomicUsize = AtomicUsize::new(0);

/// How many path searches were cut short since the last call, resetting the count.
#[must_use]
pub fn take_path_extraction_gaps() -> usize {
    PATH_EXTRACTION_GAPS.swap(0, Ordering::Relaxed)
}

/// Every match of `pattern` in `text`, as byte ranges in order. A search that hits the
/// backtracking limit switches to searching one line at a time from where it started: each
/// line is then tried once, a line that blows the budget is counted as a gap and skipped, and
/// the lines after it are still mined.
fn fancy_find_all(text: &str, pattern: &FancyRegex) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut pos = 0usize;
    let mut by_line = false;
    while pos <= text.len() {
        let end = if by_line {
            text[pos..].find('\n').map_or(text.len(), |i| pos + i + 1)
        } else {
            text.len()
        };
        match pattern.find_from_pos(&text[..end], pos) {
            Ok(Some(m)) => {
                ranges.push((m.start(), m.end()));
                pos = if m.end() > m.start() {
                    m.end()
                } else {
                    match text[pos..].chars().next() {
                        Some(ch) => pos + ch.len_utf8(),
                        None => break,
                    }
                };
            }
            Ok(None) if by_line && end < text.len() => pos = end,
            Ok(None) => break,
            Err(_) if !by_line => by_line = true,
            Err(_) => {
                PATH_EXTRACTION_GAPS.fetch_add(1, Ordering::Relaxed);
                if end >= text.len() {
                    break;
                }
                pos = end;
            }
        }
    }
    ranges
}

pub const CODE_EXT: &[&str] = &[
    "ts",
    "tsx",
    "js",
    "jsx",
    "mjs",
    "cjs",
    "py",
    "rs",
    "go",
    "java",
    "kt",
    "cs",
    "rb",
    "php",
    "swift",
    "c",
    "h",
    "cpp",
    "hpp",
    "sh",
    "bash",
    "ps1",
    "psm1",
    "sql",
    "html",
    "css",
    "scss",
    "md",
    "mdx",
    "json",
    "yaml",
    "yml",
    "toml",
    "ini",
    "cfg",
    "env",
    "txt",
    "ipynb",
    "vue",
    "svelte",
    "astro",
    "proto",
    "graphql",
    "tf",
    "tfvars",
    "dockerfile",
    "makefile",
    "lock",
    "xml",
    "csv",
];

const EXTRA_TRIM_EXT: &[&str] = &[
    "exe", "dll", "bat", "cmd", "msi", "zip", "gz", "tar", "log", "pdf", "png", "jpg", "jpeg",
    "svg", "gif", "ico", "ttf", "woff", "woff2", "db", "sqlite", "parquet", "duckdb", "wav", "mp3",
    "mp4", "bin", "so", "dylib",
];

struct PathRegexes {
    file_uri: Regex,
    win_drive: Regex,
    gitbash_drive: Regex,
    lower_drive: Regex,
    proto_colon: Regex,
    noise: Regex,
    has_ext: Regex,
    abs_any: Regex,
    quoted: Regex,
    file_uri_in_text: Regex,
    patch_hdr: Regex,
    elision: Regex,
    unexpanded: Regex,
    var_segment: Regex,
    js_concat: Regex,
    drive_only: Regex,
    js_tool_call: Regex,
    win_abs: FancyRegex,
    posix_abs: FancyRegex,
    posix_abs_code: FancyRegex,
    rel_file: FancyRegex,
    shell_ops: Vec<(&'static str, Regex)>,
    code_ext_set: HashSet<&'static str>,
    trim_ext_set: HashSet<&'static str>,
}

fn rx() -> &'static PathRegexes {
    static INSTANCE: OnceLock<PathRegexes> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let code_ext_set: HashSet<&'static str> = CODE_EXT.iter().copied().collect();
        let mut trim_ext_set = code_ext_set.clone();
        trim_ext_set.extend(EXTRA_TRIM_EXT.iter().copied());

        let seg = r"(?:[^\s\x22'<>|?*\n,;)]|[ ](?=[\w.]))";
        let code_alt = CODE_EXT.join("|");

        PathRegexes {
            file_uri: Regex::new(r"(?i)^file:/{2,3}").expect("file_uri"),
            win_drive: Regex::new(r"^([A-Za-z]):[\\/]").expect("win_drive"),
            gitbash_drive: Regex::new(r"^/([a-zA-Z])/").expect("gitbash_drive"),
            lower_drive: Regex::new(r"^[a-z]:/").expect("lower_drive"),
            proto_colon: Regex::new(r"^[A-Za-z]:").expect("proto_colon"),
            noise: Regex::new(
                r"(?i)(?:^|/)(\.git/|node_modules/|\.venv/|__pycache__/|\.next/|dist/|build/|\.pytest_cache/|\.mypy_cache/|\.ruff_cache/|site-packages/)",
            )
            .expect("noise"),
            has_ext: Regex::new(r"\.([A-Za-z0-9]{1,12})$").expect("has_ext"),
            abs_any: Regex::new(r"^(?:[A-Za-z]:[\\/]|/)").expect("abs_any"),
            quoted: Regex::new(r#"["']([^"'\n]{3,400})["']"#).expect("quoted"),
            file_uri_in_text: Regex::new(r"(?i)file:/{2,3}[^\s`'\x22<>\n)]+")
                .expect("file_uri_in_text"),
            patch_hdr: Regex::new(r"\*\*\*\s+(Add|Update|Delete)\s+File:\s*(.+)")
                .expect("patch_hdr"),
            elision: Regex::new(r"\.{3}").expect("elision"),
            unexpanded: Regex::new(r"\$\{|\$\(|\{\{|%[A-Za-z_][A-Za-z0-9_]*%")
                .expect("unexpanded"),
            var_segment: Regex::new(r"^\$[A-Za-z_][A-Za-z0-9_]*$").expect("var_segment"),
            js_concat: Regex::new(r#"["']\s*\+|\+\s*["']"#).expect("js_concat"),
            drive_only: Regex::new(r"^([A-Za-z]):/").expect("drive_only"),
            js_tool_call: Regex::new(r"\btools\.([A-Za-z_][A-Za-z0-9_]*)\s*\(")
                .expect("js_tool_call"),
            win_abs: FancyRegex::new(&format!(r"\b[A-Za-z]:[\\/]{seg}{{2,300}}"))
                .expect("win_abs"),
            posix_abs: FancyRegex::new(&format!(
                r"(?<![\w.])/(?:home|Users|usr|etc|var|opt|srv|mnt|tmp|e|c|d)/{seg}{{2,300}}"
            ))
            .expect("posix_abs"),
            // Any other absolute POSIX path (`/work/repo/src/lib.rs`) counts when it ends in a
            // code extension; not after `:` or `/`, so a URL's path does not.
            posix_abs_code: FancyRegex::new(&format!(
                r"(?<![\w.:/])/(?:[\w.\-]+/){{1,20}}[\w.\-]+\.(?:{code_alt})\b"
            ))
            .expect("posix_abs_code"),
            rel_file: FancyRegex::new(&format!(
                r"(?<![\w./-])(?:\./)?(?:[\w.\-]+/){{0,8}}[\w.\-]+\.(?:{code_alt})\b"
            ))
            .expect("rel_file"),
            shell_ops: vec![
                (
                    "write",
                    Regex::new(r"(?i)(?:^|[|;&]\s*)(?:tee|Out-File|Set-Content|Add-Content)\b")
                        .expect("shell write 1"),
                ),
                (
                    "write",
                    // HTML tags are blanked out before this runs (see `shell_op`), so the `>`
                    // closing `<b>` is not taken for a redirect, while `echo hi>out.txt` is.
                    Regex::new(r">>?\s*(?P<p>[^\s|;&><]+)").expect("shell write 2"),
                ),
                (
                    "edit",
                    Regex::new(r"(?i)(?:^|[|;&]\s*)(?:sed\s+-i|patch|apply_patch|git\s+apply)\b")
                        .expect("shell edit"),
                ),
                (
                    "delete",
                    Regex::new(r"(?i)(?:^|[|;&]\s*)(?:rm|rmdir|unlink|Remove-Item|del)\b")
                        .expect("shell delete"),
                ),
                (
                    "read",
                    Regex::new(
                        r"(?i)(?:^|[|;&]\s*)(?:cat|head|tail|less|more|bat|Get-Content|type)\b",
                    )
                    .expect("shell read"),
                ),
                (
                    "search",
                    Regex::new(r"(?i)(?:^|[|;&]\s*)(?:grep|rg|ag|ack|Select-String|findstr)\b")
                        .expect("shell search"),
                ),
                (
                    "list",
                    Regex::new(r"(?i)(?:^|[|;&]\s*)(?:ls|dir|tree|find|fd|Get-ChildItem)\b")
                        .expect("shell list"),
                ),
            ],
            code_ext_set,
            trim_ext_set,
        }
    })
}

fn strip_delims(s: &str) -> &str {
    s.trim().trim_matches(|c| {
        matches!(
            c,
            '`' | '\'' | '"' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'
        )
    })
}

/// Canonicalize a path for use as a graph node key.
#[must_use]
pub fn normalize_path(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let mut text = strip_delims(raw).to_string();
    if text.is_empty() || text.chars().count() > 400 {
        return None;
    }

    if text
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '*' | '\n' | '\r' | '\t'))
    {
        return None;
    }
    if text.contains(" -") || text.matches(' ').count() > 2 {
        return None;
    }

    let r = rx();
    if r.file_uri.is_match(&text) {
        let stripped = r.file_uri.replace(&text, "");
        text = percent_decode_str(&stripped)
            .decode_utf8_lossy()
            .into_owned();
        if !r.win_drive.is_match(&text) && !text.starts_with('/') && !r.proto_colon.is_match(&text)
        {
            text.insert(0, '/');
        }
    }

    text = text.replace('\\', "/");
    while text.contains("//") {
        text = text.replace("//", "/");
    }

    if let Some(rest) = text.strip_prefix("/?/")
        && r.win_drive.is_match(rest)
    {
        text = rest.to_string();
    }

    if let Some(caps) = r.gitbash_drive.captures(&text)
        && text.len() > 3
    {
        let letter = caps.get(1).map_or("", |m| m.as_str()).to_uppercase();
        text = format!("{letter}:/{}", &text[3..]);
    }

    if r.lower_drive.is_match(&text)
        && let Some(first) = text.chars().next()
    {
        text = format!("{}{}", first.to_uppercase(), &text[first.len_utf8()..]);
    }

    text = text.trim_end_matches('/').to_string();
    if text.is_empty() || text == "." || text == ".." {
        return None;
    }
    if r.noise.is_match(&text) {
        return None;
    }
    Some(text)
}

/// Case-folded join key.
#[must_use]
pub fn path_key(path: &str) -> String {
    path.to_lowercase()
}

/// True when a bare token is plausibly a file we care about.
#[must_use]
pub fn looks_like_path(text: &str) -> bool {
    if text.is_empty()
        || text.chars().count() > 400
        || (text.trim().contains(' ') && !text.contains('/'))
    {
        return false;
    }
    let tail = text.rsplit('/').next().unwrap_or(text);
    if !tail.contains('.') {
        return false;
    }
    let ext = tail.rsplit('.').next().unwrap_or("").to_lowercase();
    rx().code_ext_set.contains(ext.as_str())
        || matches!(tail.to_lowercase().as_str(), "dockerfile" | "makefile")
}

/// Drive letters actually mounted on this host, resolved once.
#[must_use]
pub fn live_drives() -> &'static HashSet<char> {
    static DRIVES: OnceLock<HashSet<char>> = OnceLock::new();
    DRIVES.get_or_init(|| {
        ('a'..='z')
            .filter(|letter| Path::new(&format!("{letter}:/")).exists())
            .collect()
    })
}

fn looks_absolute(text: &str) -> bool {
    rx().abs_any.is_match(text)
}

fn trim_trailing_words(text: &str) -> String {
    if !text.contains(' ') {
        return text.to_string();
    }
    let r = rx();
    let words: Vec<&str> = text.split(' ').collect();
    for end in (1..=words.len()).rev() {
        let candidate = words[..end].join(" ");
        if let Some(caps) = r.has_ext.captures(&candidate)
            && let Some(ext) = caps.get(1)
            && r.trim_ext_set
                .contains(ext.as_str().to_lowercase().as_str())
        {
            return candidate;
        }
        if let Some(resolved) = normalize_path(Some(&candidate))
            && looks_absolute(&resolved)
            && Path::new(&resolved).exists()
        {
            return candidate;
        }
    }
    words[0].to_string()
}

fn shell_op(command: &str) -> &'static str {
    static HTML_TAG: OnceLock<Regex> = OnceLock::new();
    // A tag closes right after its name (`<b>`, `</b>`, `<br/>`) or after `name=` attributes
    // (`<a href="x">`). Shell input redirects (`<in.txt >out`, `<data >out`, `<<EOF >out`) have
    // neither shape, so their `>` stays, and a `<` right after another `<` (a heredoc) never
    // opens a tag. `sort <data>out.txt` reads as a tag: without spaces it is indistinguishable
    // from HTML such as `<b>docs/A.md</b>`.
    let tag = HTML_TAG.get_or_init(|| {
        Regex::new(r#"</?[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z-]+=[^<>]*)?/?>"#).expect("html tag")
    });
    let command = if command.contains('<') {
        let bytes = command.as_bytes();
        let mut out = String::with_capacity(command.len());
        let mut last = 0;
        for m in tag.find_iter(command) {
            if m.start() > 0 && bytes[m.start() - 1] == b'<' {
                continue;
            }
            out.push_str(&command[last..m.start()]);
            out.push(' ');
            last = m.end();
        }
        out.push_str(&command[last..]);
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(command)
    };
    for (op, pattern) in &rx().shell_ops {
        if pattern.is_match(&command) {
            return op;
        }
    }
    "unknown"
}

/// Reject mined strings that cannot be naming a real file.
#[must_use]
pub fn mined_path_is_credible(path: &str) -> bool {
    let r = rx();
    if r.elision.is_match(path) || r.unexpanded.is_match(path) || r.js_concat.is_match(path) {
        return false;
    }
    if path.split('/').any(|seg| r.var_segment.is_match(seg)) {
        return false;
    }

    let drive = r
        .drive_only
        .captures(path)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().chars().next());

    if let Some(letter) = drive {
        if path
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return false;
        }
        if cfg!(windows) && !live_drives().contains(&letter.to_ascii_lowercase()) {
            return false;
        }
    }

    if !looks_absolute(path) {
        return true;
    }
    if Path::new(path).exists() {
        return true;
    }

    if path.contains(' ') {
        let valid_ext = r
            .has_ext
            .captures(path)
            .and_then(|c| c.get(1))
            .is_some_and(|m| r.trim_ext_set.contains(m.as_str().to_lowercase().as_str()));
        if !valid_ext {
            return false;
        }
    }

    if drive.is_some() {
        let mut segs = path.split('/').skip(1).peekable();
        while let Some(seg) = segs.next() {
            if segs.peek().is_some() && seg.chars().count() == 1 {
                return false;
            }
        }
    }

    !path.contains('#')
}

/// Split at the first unescaped `\n` or `\r` written as source-level `\` + `n`/`r`.
fn split_escaped_newline(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'\\' {
                i += 1;
            }
            let run = i - start;
            if i < bytes.len() && (bytes[i] == b'n' || bytes[i] == b'r') && run % 2 == 1 {
                return &raw[..i - 1];
            }
        } else {
            i += 1;
        }
    }
    raw
}

fn blank_fancy_matches(
    text: &str,
    pattern: &FancyRegex,
    trim_words: bool,
) -> (String, Vec<String>) {
    let ranges = fancy_find_all(text, pattern);
    let found: Vec<String> = ranges
        .iter()
        .map(|&(start, end)| {
            let s = &text[start..end];
            if trim_words {
                trim_trailing_words(s)
            } else {
                s.to_string()
            }
        })
        .collect();
    if ranges.is_empty() {
        return (text.to_string(), found);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for (start, end) in ranges {
        out.push_str(&text[last..start]);
        for _ in text[start..end].chars() {
            out.push(' ');
        }
        last = end;
    }
    out.push_str(&text[last..]);
    (out, found)
}

fn blank_std_matches(text: &str, pattern: &Regex) -> (String, Vec<String>) {
    let mut found = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for m in pattern.find_iter(text) {
        found.push(m.as_str().to_string());
        ranges.push((m.start(), m.end()));
    }
    if ranges.is_empty() {
        return (text.to_string(), found);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for (start, end) in ranges {
        out.push_str(&text[last..start]);
        for _ in text[start..end].chars() {
            out.push(' ');
        }
        last = end;
    }
    out.push_str(&text[last..]);
    (out, found)
}

/// Extract `(path, op, collection_method)` triples found in `text`.
#[must_use]
pub fn mine_paths(
    text: Option<&str>,
    default_op: &str,
    limit: usize,
    source: &str,
) -> Vec<(String, String, String)> {
    let Some(raw_text) = text else {
        return Vec::new();
    };
    if raw_text.is_empty() {
        return Vec::new();
    }
    let mut current = take_chars(raw_text, 200_000).to_string();
    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let op_default = if default_op != "unknown" {
        default_op
    } else {
        shell_op(&current)
    };
    let r = rx();

    for caps in r.patch_hdr.captures_iter(&current) {
        let verb = caps.get(1).map_or("", |m| m.as_str());
        let raw_hdr = caps.get(2).map_or("", |m| m.as_str());
        let split_hdr = split_escaped_newline(raw_hdr);
        if let Some(path) = normalize_path(Some(split_hdr)) {
            if !mined_path_is_credible(&path) {
                continue;
            }
            let key = path_key(&path);
            if seen.insert(key) {
                let op = match verb {
                    "Add" => "write",
                    "Update" => "edit",
                    "Delete" => "delete",
                    _ => "unknown",
                };
                results.push((path, op.to_string(), "header".to_string()));
                if results.len() >= limit {
                    return results;
                }
            }
        }
    }

    let mut candidates: Vec<String> = Vec::new();

    let (next, mut f_uri) = blank_std_matches(&current, &r.file_uri_in_text);
    current = next;
    candidates.append(&mut f_uri);

    let (next, mut f_win) = blank_fancy_matches(&current, &r.win_abs, true);
    current = next;
    candidates.append(&mut f_win);

    let (next, mut f_posix) = blank_fancy_matches(&current, &r.posix_abs, true);
    current = next;
    candidates.append(&mut f_posix);

    let (next, mut f_posix_code) = blank_fancy_matches(&current, &r.posix_abs_code, true);
    current = next;
    candidates.append(&mut f_posix_code);

    for caps in r.quoted.captures_iter(&current) {
        if let Some(m) = caps.get(1) {
            candidates.push(m.as_str().to_string());
        }
    }

    for (start, end) in fancy_find_all(&current, &r.rel_file) {
        candidates.push(current[start..end].to_string());
    }

    for raw in candidates {
        let Some(path) = normalize_path(Some(&raw)) else {
            continue;
        };
        let is_abs = r.win_drive.is_match(&path) || path.starts_with('/');
        if !is_abs && !looks_like_path(&path) {
            continue;
        }
        if is_abs && !path.trim_start_matches('/').contains('/') {
            continue;
        }
        if !mined_path_is_credible(&path) {
            continue;
        }
        let key = path_key(&path);
        if seen.insert(key) {
            results.push((path, op_default.to_string(), source.to_string()));
            if results.len() >= limit {
                return results;
            }
        }
    }

    results
}

/// Find nested `tools.NAME(...)` calls inside Codex JS sandbox scripts.
#[must_use]
pub fn mine_js_tool_calls(text: Option<&str>) -> Vec<String> {
    let Some(text) = text else {
        return Vec::new();
    };
    if text.is_empty() {
        return Vec::new();
    }
    let slice = take_chars(text, 200_000);
    let mut seen = Vec::new();
    for caps in rx().js_tool_call.captures_iter(slice) {
        if let Some(m) = caps.get(1) {
            let name = m.as_str().to_string();
            if !seen.contains(&name) {
                seen.push(name);
            }
        }
    }
    seen
}

/// Normalize an agent-specific tool name onto a shared verb class.
#[must_use]
pub fn classify_tool(name: Option<&str>) -> &'static str {
    let Some(name) = name else {
        return "other";
    };
    if name.is_empty() {
        return "other";
    }
    let key = name.trim().to_lowercase();
    match key.as_str() {
        // `view` is Copilot CLI's read; `copilot_readfile` is VS Code Copilot's.
        "read" | "view_file" | "read_file" | "view" | "copilot_readfile" | "read_many_files" => {
            "read"
        }
        "edit" | "multiedit" | "notebookedit" | "apply_patch" | "edit_file" | "patch"
        | "replace" | "replace_in_file" => "edit",
        "write" | "code_action" | "write_to_file" | "write_file" => "write",
        "bash" | "powershell" | "exec_command" | "shell" | "write_stdin" | "run_command"
        | "execute" | "execute_command" | "run_in_terminal" | "run_shell_command" => "shell",
        "grep" | "glob" | "grep_search" | "find" => "search",
        "task" | "agent" | "spawn_agent" | "wait_agent" | "invoke_subagent" => "subagent",
        "webfetch" | "websearch" | "web__run" | "search_web" | "browser_action" => "web",
        "todowrite" | "toolsearch" | "skill" | "sleep" => "meta",
        "askuserquestion" | "request_user_input_async" => "ask",
        "exec" | "js" => "exec",
        "send_message" => "message",
        "followup_task" => "task",
        "list_directory" => "list",
        _ if key.starts_with("mcp__") => "mcp",
        _ => "other",
    }
}

/// Default operation implied by a tool class.
#[must_use]
pub fn class_op(tool_class: &str) -> &'static str {
    match tool_class {
        "read" => "read",
        "edit" => "edit",
        "write" => "write",
        "list" => "list",
        "search" => "search",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_tool_names_get_a_class() {
        for (name, class) in [
            ("read_file", "read"),
            ("copilot_readFile", "read"),
            ("view", "read"),
            ("write_file", "write"),
            ("patch", "edit"),
            ("replace_in_file", "edit"),
            ("Execute", "shell"),
            ("execute_command", "shell"),
            ("run_in_terminal", "shell"),
            ("run_shell_command", "shell"),
        ] {
            assert_eq!(classify_tool(Some(name)), class, "{name}");
        }
    }

    #[test]
    fn prose_names_code_files_outside_the_usual_roots_but_not_url_paths() {
        let found = mine_paths(
            Some("Edited /work/demo-repo/src/lib.rs; see https://example.com/static/app.js"),
            "unknown",
            10,
            "prose",
        );
        let paths: Vec<&str> = found.iter().map(|(p, _, _)| p.as_str()).collect();
        assert!(paths.contains(&"/work/demo-repo/src/lib.rs"), "{paths:?}");
        assert!(!paths.iter().any(|p| p.ends_with("app.js")), "{paths:?}");
    }

    #[test]
    fn an_html_tag_is_not_a_shell_redirect() {
        assert_eq!(
            shell_op("<p>See <b>docs/ARCHITECTURE.md</b></p>"),
            "unknown"
        );
        assert_eq!(shell_op("echo hi > out.txt"), "write");
        assert_eq!(shell_op("make 2>build.log"), "write");
        assert_eq!(shell_op("echo hi>out.txt"), "write");
        assert_eq!(shell_op("cat src/lib.rs>copy.rs"), "write");
        assert_eq!(shell_op("printf x>>src/a.rs"), "write");
        assert_eq!(shell_op("cat <<EOF >src/main.rs\nhello\nEOF"), "write");
        assert_eq!(shell_op("wc -l <data >counts.txt"), "write");
        assert_eq!(shell_op("cat <src/in.rs >src/out.rs"), "write");
        assert_eq!(shell_op("<a href=\"x\">docs/A.md</a>"), "unknown");
        assert_eq!(shell_op("<p><b>docs/A.md</b></p>"), "unknown");
        assert_eq!(shell_op("cat <<EOF>src/main.rs\nhi\nEOF"), "write");
    }

    #[test]
    fn a_search_cut_short_is_counted_and_the_next_line_is_still_mined() {
        // A long run the relative-path pattern backtracks through past its limit, after many
        // lines that hold no path: each of those must be searched once, not once per retry.
        let _ = take_path_extraction_gaps();
        let text = format!(
            "{}{}\nsee src/main.rs here\n",
            "\n".repeat(3_000),
            "a.".repeat(20_000)
        );
        let found = mine_paths(Some(&text), "unknown", 40, "prose");
        let gaps = take_path_extraction_gaps();
        assert!(
            (1..=4).contains(&gaps),
            "the cut-short line is counted once per pattern, not once per earlier line: {gaps}"
        );
        assert!(
            found.iter().any(|(p, _, _)| p.ends_with("src/main.rs")),
            "the line after it is still mined: {found:?}"
        );
    }

    use tempfile::TempDir;

    fn pick_drives() -> (String, String) {
        if !cfg!(windows) {
            return ("C".to_string(), "Z".to_string());
        }
        let mut live: Vec<char> = live_drives().iter().copied().collect();
        live.sort();
        if live.is_empty() {
            return ("C".to_string(), "Z".to_string());
        }
        let unmounted = "zyxwvu"
            .chars()
            .find(|c| !live.contains(c))
            .expect("need an unmounted drive letter");
        (
            live[0].to_ascii_uppercase().to_string(),
            unmounted.to_ascii_uppercase().to_string(),
        )
    }

    #[test]
    fn rejects_all_16_junk_shapes() {
        let (mounted, _unmounted) = pick_drives();
        let mut rejects = vec![
            (format!("{mounted}:/Projects/$w"), false),
            (format!("{mounted}:/Users/$u"), false),
            (format!("{mounted}:/Projects/${{VAR}}/x.ts"), false),
            (format!("{mounted}:/Projects/%TEMP%/x.ts"), false),
            (format!("{mounted}:/.../audit-gate.mjs"), false),
            (format!("{mounted}:/Users/alice..."), false),
            (format!("{mounted}:/Projects/..."), false),
            (format!("{mounted}:/Projects/say\"what\".ts"), false),
            (format!("{mounted}:/Projects/a<b>.ts"), false),
            ("+base+\"changes/indexing.md".to_string(), false),
            ("work/repo/\"+x.path+".to_string(), false),
            (format!("{mounted}:/Projects/demo-repo show origin"), true),
            (format!("{mounted}:/Projects/notes-app#g"), true),
            (format!("{mounted}:/a/b.ts"), true),
            (format!("{mounted}:/a/_temp"), true),
        ];
        if cfg!(windows) {
            rejects.push((format!("{_unmounted}:/n---/n"), false));
        }
        for (path, needs_absent) in rejects {
            if needs_absent {
                assert!(
                    !Path::new(&path).exists(),
                    "fixture {path} exists unexpectedly"
                );
            }
            assert!(!mined_path_is_credible(&path), "KEPT junk {path}");
        }
    }

    #[test]
    fn keeps_all_10_real_cases() {
        let (mounted, _) = pick_drives();
        let tmp = TempDir::new().unwrap();

        let plain = tmp.path().join("real_file.py");
        std::fs::write(&plain, "x = 1\n").unwrap();

        let spaced_dir = tmp.path().join("a real directory");
        std::fs::create_dir_all(&spaced_dir).unwrap();
        let spaced = spaced_dir.join("LICENSE");
        std::fs::write(&spaced, "text\n").unwrap();

        let hashed_dir = tmp.path().join("C#");
        std::fs::create_dir_all(&hashed_dir).unwrap();
        let hashed = hashed_dir.join("Program.cs");
        std::fs::write(&hashed, "// c#\n").unwrap();

        let to_posix = |p: &Path| p.to_string_lossy().replace('\\', "/");
        let keeps = [
            to_posix(&plain),
            to_posix(&spaced),
            to_posix(&hashed),
            format!("{mounted}:/Projects/some-repo/src/deleted_file.py"),
            "/home/u/x.py".to_string(),
            format!("{mounted}:/Program Files/Thing/app.exe"),
            "C#/Program.cs".to_string(),
            "/tmp/why?.py".to_string(),
            "my dir/LICENSE".to_string(),
            "/home/u/say\"what\".py".to_string(),
        ];
        for path in keeps {
            assert!(mined_path_is_credible(&path), "DROPPED real {path}");
        }
    }

    #[test]
    fn checks_mine_paths_wiring_and_patch_headers() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("wired.py");
        std::fs::write(&real, "y = 2\n").unwrap();
        let real_posix = real.to_string_lossy().replace('\\', "/");

        let junk = "see E:/Projects/$w then C:/a/b.ts and E:/.../gone.mjs";
        assert!(mine_paths(Some(junk), "unknown", 40, "prose").is_empty());

        let prose = format!("I edited {real_posix} just now");
        let mined: Vec<_> = mine_paths(Some(&prose), "unknown", 40, "prose")
            .into_iter()
            .map(|(p, _, _)| p)
            .collect();
        assert!(mined.contains(&real_posix), "got {mined:?}");

        let rel_hdr: Vec<_> = mine_paths(
            Some("*** Update File: C#/Program.cs"),
            "unknown",
            40,
            "prose",
        )
        .into_iter()
        .map(|(p, _, _)| p)
        .collect();
        assert!(rel_hdr.contains(&"C#/Program.cs".to_string()));

        let env = format!("*** Update File: {real_posix}");
        let methods: HashSet<_> = mine_paths(Some(&env), "unknown", 40, "shell")
            .into_iter()
            .map(|(_, _, m)| m)
            .collect();
        assert_eq!(methods, HashSet::from(["header".to_string()]));

        let cmd = format!("sed -i s/a/b/ {real_posix}");
        let cmd_methods: HashSet<_> = mine_paths(Some(&cmd), "unknown", 40, "shell")
            .into_iter()
            .map(|(_, _, m)| m)
            .collect();
        assert_eq!(cmd_methods, HashSet::from(["shell".to_string()]));

        for raw in ["C:/a/b.ts", "C:/Users/$u/x.py"] {
            assert!(normalize_path(Some(raw)).is_some());
        }

        let want = "work/repo/run_analysis_tests.py";
        let cases = [
            (
                format!("*** Update File: {want}\\n@@\\n+pass"),
                want,
                "edit",
            ),
            (format!("*** Update File: {want}\n@@\n+pass"), want, "edit"),
            (
                "*** Add File: C:\\\\Users\\\\alice\\\\new\\\\x.ts\\n+pass".to_string(),
                "C:/Users/alice/new/x.ts",
                "write",
            ),
            (format!("*** Delete File: {want}\\n"), want, "delete"),
        ];
        for (text, exp_path, exp_op) in cases {
            let got: Vec<_> = mine_paths(Some(&text), "unknown", 40, "prose")
                .into_iter()
                .filter(|(_, _, m)| m == "header")
                .map(|(p, o, _)| (p, o))
                .collect();
            assert_eq!(got, vec![(exp_path.to_string(), exp_op.to_string())]);
        }

        for junk_hdr in [
            "*** Add File: ${base}/scripts/dependency-cruiser.mjs\\n+pass",
            "*** Add File: \"+base+\"changes/indexing.md\\n+pass",
            "*** Add File: work/repo/\"+x.path+\"\\n+pass",
        ] {
            let got: Vec<_> = mine_paths(Some(junk_hdr), "unknown", 40, "prose")
                .into_iter()
                .filter(|(_, _, m)| m == "header")
                .collect();
            assert!(got.is_empty(), "kept junk header {junk_hdr}: {got:?}");
        }
    }
}
