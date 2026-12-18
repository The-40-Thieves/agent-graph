//! The caravanserai daemon's event log, read for card links.
//!
//! The daemon can write one JSON line per board event it saw or made
//! (`events.jsonl`, rotated by size to `events.1.jsonl`, `events.2.jsonl`
//! and on). A line that names a `session` and a `card` links that session
//! to the card: a write the session committed through the daemon (`sent`),
//! or a pickup the daemon released because the session lost the card
//! (`released`). Lines with no session (`delivered`) name no stored session
//! and are skipped. The files are read at query time, like the other card
//! links, so no table is added and rotated files are seen as they appear.
//!
//! Where the files are: each path in `CARAVANSERAI_EVENT_LOG` (a file or a
//! directory; several are split like `PATH`), then the default directory,
//! `caravanserai` under the platform's state directory
//! (`$XDG_STATE_HOME`, `~/Library/Application Support`, `%LOCALAPPDATA%`).

use crate::discovery::{HostEnv, HostPlatform};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// The variable naming event log files or directories.
pub const EVENT_LOG_ENV: &str = "CARAVANSERAI_EVENT_LOG";

/// The live file's name in a directory root.
const DEFAULT_FILE: &str = "events.jsonl";

/// A place event logs are looked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogRoot {
    pub path: PathBuf,
    /// `env` (from [`EVENT_LOG_ENV`]) or `default`.
    pub source: String,
}

/// The default directory: `caravanserai` under the platform's state
/// directory.
#[must_use]
pub fn default_dir(env: &HostEnv) -> PathBuf {
    let base = match env.platform {
        HostPlatform::Linux => env.xdg_state_home(),
        HostPlatform::MacOs => env.macos_app_support(),
        HostPlatform::Windows => env.windows_local_appdata(),
    };
    base.join("caravanserai")
}

/// Where to look, in order: [`EVENT_LOG_ENV`], then [`default_dir`].
#[must_use]
pub fn roots(env: &HostEnv) -> Vec<EventLogRoot> {
    let mut out: Vec<EventLogRoot> = env
        .env_paths(EVENT_LOG_ENV)
        .into_iter()
        .map(|path| EventLogRoot {
            path,
            source: "env".to_string(),
        })
        .collect();
    let default = default_dir(env);
    if !out.iter().any(|r| r.path == default) {
        out.push(EventLogRoot {
            path: default,
            source: "default".to_string(),
        });
    }
    out
}

/// Whether `name` is the live file `<stem>.<ext>` or a rotated one,
/// `<stem>.<n>.<ext>`.
fn is_log_name(name: &str, stem: &str, ext: &str) -> bool {
    if ext.is_empty() {
        // `<stem>` and `<stem>.<n>`.
        return name == stem
            || name
                .strip_prefix(stem)
                .and_then(|r| r.strip_prefix('.'))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    }
    let Some(rest) = name.strip_prefix(stem).and_then(|r| r.strip_suffix(ext)) else {
        return false;
    };
    let Some(mid) = rest.strip_prefix('.') else {
        return false;
    };
    // `.` alone (the live file, as `<stem>.<ext>` leaves one dot), or
    // `.<digits>.`.
    mid.is_empty()
        || mid
            .strip_suffix('.')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The log files under `root`: a directory's `events.jsonl` and its rotated
/// files, or a file and its rotated siblings. The live file first, then the
/// rotated ones by number, so the oldest rotation is last.
/// A missing root has none.
#[must_use]
pub fn files(root: &Path) -> Vec<PathBuf> {
    let Some((dir, name)) = split_root(root) else {
        return Vec::new();
    };
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), e.to_string()),
        None => (name.clone(), String::new()),
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| is_log_name(&e.file_name().to_string_lossy(), &stem, &ext))
        .map(|e| e.path())
        .collect();
    out.sort_by_key(|p| rotation(&p.file_name().unwrap_or_default().to_string_lossy(), &stem));
    out
}

/// A log file's rotation number: 0 for the live file, `n` for
/// `<stem>.<n>[.<ext>]`. Sorting by it keeps `events.10.jsonl` after
/// `events.2.jsonl`, which sorting by name would not.
fn rotation(name: &str, stem: &str) -> u64 {
    name.strip_prefix(stem)
        .and_then(|r| r.strip_prefix('.'))
        .and_then(|r| r.split('.').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// The directory to list and the live file's name for `root`: a
/// directory's `events.jsonl`, or a file in its parent. A bare file name has
/// an empty parent, which is the current directory.
fn split_root(root: &Path) -> Option<(PathBuf, String)> {
    if root.is_dir() {
        return Some((root.to_path_buf(), DEFAULT_FILE.to_string()));
    }
    let name = root.file_name()?.to_string_lossy().into_owned();
    let dir = match root.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Some((dir, name))
}

/// The log files under every root, each once: roots can overlap (a
/// directory and its live file, or one file spelled two ways), and a file
/// read twice would count its lines twice.
fn unique_files(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    roots
        .iter()
        .flat_map(|r| files(r))
        .filter(|f| seen.insert(std::fs::canonicalize(f).unwrap_or_else(|_| f.clone())))
        .collect()
}

/// One line that links a session to a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLink {
    pub session_id: String,
    pub board: Option<String>,
    pub card: String,
    /// `sent` or `released`.
    pub event: String,
    pub kind: Option<String>,
    /// The board time of the write, as `YYYY-MM-DD HH:MM:SS[.fff]` (UTC),
    /// the form stored timestamps are read in.
    pub ts: Option<String>,
}

#[derive(Deserialize)]
struct Line {
    event: Option<String>,
    board: Option<String>,
    card: Option<String>,
    session: Option<String>,
    kind: Option<String>,
    committed_at: Option<i64>,
    at: Option<i64>,
}

fn ts_of(ms: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_millis(ms).map(|t| t.naive_utc().to_string())
}

/// The links in the files under `roots`, narrowed to one session or one
/// card. A line that does not parse, or whose IDs are outside the board's
/// grammar, is skipped. An unreadable file is skipped.
#[must_use]
pub fn read(roots: &[PathBuf], session_id: Option<&str>, card: Option<&str>) -> Vec<EventLink> {
    let mut out = Vec::new();
    for file in unique_files(roots) {
        let Ok(f) = std::fs::File::open(&file) else {
            continue;
        };
        for text in BufReader::new(f).lines().map_while(Result::ok) {
            // Cheap filters before parsing.
            if session_id.is_some_and(|s| !text.contains(s))
                || card.is_some_and(|c| !text.contains(c))
            {
                continue;
            }
            let Ok(l) = serde_json::from_str::<Line>(&text) else {
                continue;
            };
            let (Some(session), Some(c)) = (l.session, l.card) else {
                continue;
            };
            if !crate::cards::valid_id(&c)
                || !crate::cards::valid_id(&session)
                || l.board
                    .as_deref()
                    .is_some_and(|b| !crate::cards::valid_id(b))
                || session_id.is_some_and(|s| s != session)
                || card.is_some_and(|x| x != c)
            {
                continue;
            }
            out.push(EventLink {
                session_id: session,
                board: l.board,
                card: c,
                event: l.event.unwrap_or_default(),
                kind: l.kind,
                ts: l.committed_at.or(l.at).and_then(ts_of),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn env(platform: HostPlatform, vars: &[(&str, &str)]) -> HostEnv {
        let vars: BTreeMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        HostEnv::synthetic(platform, "/home/u", vars)
    }

    #[test]
    fn the_default_dir_follows_the_platform() {
        assert_eq!(
            default_dir(&env(HostPlatform::Linux, &[])),
            Path::new("/home/u/.local/state/caravanserai")
        );
        assert_eq!(
            default_dir(&env(HostPlatform::Linux, &[("XDG_STATE_HOME", "/s")])),
            Path::new("/s/caravanserai")
        );
        assert_eq!(
            default_dir(&env(HostPlatform::MacOs, &[])),
            Path::new("/home/u/Library/Application Support/caravanserai")
        );
        assert_eq!(
            default_dir(&env(HostPlatform::Windows, &[("LOCALAPPDATA", "/l")])),
            Path::new("/l/caravanserai")
        );
    }

    #[test]
    fn the_env_paths_come_first() {
        let e = env(HostPlatform::Linux, &[(EVENT_LOG_ENV, "/a/ev.jsonl:/b")]);
        let r = roots(&e);
        let got: Vec<(&Path, &str)> = r
            .iter()
            .map(|r| (r.path.as_path(), r.source.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (Path::new("/a/ev.jsonl"), "env"),
                (Path::new("/b"), "env"),
                (Path::new("/home/u/.local/state/caravanserai"), "default"),
            ]
        );
    }

    #[test]
    fn log_names_are_the_live_file_and_numbered_rotations() {
        for ok in ["events.jsonl", "events.1.jsonl", "events.12.jsonl"] {
            assert!(is_log_name(ok, "events", "jsonl"), "{ok}");
        }
        assert!(is_log_name("ev", "ev", "") && is_log_name("ev.3", "ev", ""));
        assert!(!is_log_name("ev.x", "ev", ""));
        for no in [
            "events.x.jsonl",
            "events..jsonl",
            "events.1.json",
            "eventsjsonl",
            "other.jsonl",
            "events.jsonl.bak",
        ] {
            assert!(!is_log_name(no, "events", "jsonl"), "{no}");
        }
    }

    #[test]
    fn a_bare_file_name_is_looked_for_in_the_current_directory() {
        assert_eq!(
            split_root(Path::new("events.jsonl")),
            Some((PathBuf::from("."), "events.jsonl".to_string()))
        );
        assert_eq!(
            split_root(Path::new("/s/ev.jsonl")),
            Some((PathBuf::from("/s"), "ev.jsonl".to_string()))
        );
    }

    #[test]
    fn rotated_files_sort_by_number_not_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        for n in [
            "events.jsonl",
            "events.10.jsonl",
            "events.2.jsonl",
            "events.1.jsonl",
        ] {
            std::fs::write(tmp.path().join(n), "").unwrap();
        }
        let names: Vec<String> = files(tmp.path())
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "events.jsonl",
                "events.1.jsonl",
                "events.2.jsonl",
                "events.10.jsonl"
            ]
        );
    }

    #[test]
    fn a_line_with_an_id_outside_the_grammar_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let lines = [
            r#"{"session":"s-1","board":"b1","card":"C-1"}"#,
            r#"{"session":"s-2","board":"bad board","card":"C-1"}"#,
            r#"{"session":"bad session","board":"b1","card":"C-1"}"#,
            r#"{"session":"s-3","card":"C-1"}"#,
        ];
        std::fs::write(tmp.path().join(DEFAULT_FILE), lines.join("\n")).unwrap();
        let links = read(&[tmp.path().to_path_buf()], None, Some("C-1"));
        let got: Vec<(&str, Option<&str>)> = links
            .iter()
            .map(|l| (l.session_id.as_str(), l.board.as_deref()))
            .collect();
        assert_eq!(got, [("s-1", Some("b1")), ("s-3", None)]);
    }

    #[test]
    fn a_line_time_is_read_as_utc() {
        assert_eq!(ts_of(1_500).as_deref(), Some("1970-01-01 00:00:01.500"));
    }
}
