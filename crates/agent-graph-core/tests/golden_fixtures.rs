//! Golden fixtures: every adapter parses a checked-in sample of its upstream format, and the
//! normalized result must match a reviewed snapshot. A change in what an adapter extracts, or
//! a fixture in a new upstream format, shows up as a diff in `tests/fixtures/*/*.golden.json`.
//!
//! Layout: `tests/fixtures/<agent>/<case>/` is the root handed to `iter_agent_files`, and
//! `tests/fixtures/<agent>/<case>.golden.json` is its expected output. Name a case after the
//! upstream format it captures (for example `v2-jsonl`). A file ending in `.sql` is a SQLite
//! script: the test turns it into a database of the same name without `.sql` before parsing,
//! so a store the adapter looks for as `state_5.sqlite` is checked in as `state_5.sqlite.sql`.
//!
//! The fixtures are synthetic, written to the shape of each harness's real files; they hold
//! no captured user data. To accept a deliberate change, run
//! `UPDATE_GOLDEN=1 cargo test -p agent-graph-core --test golden_fixtures` and review the diff.
//! `GOLDEN_AGENT=<agent>[,<agent>]` limits either run to some adapters.

use agent_graph_core::TextMode;
use agent_graph_core::adapters::{
    ADAPTERS, ALL_AGENTS, Adapter, adapter, iter_agent_files, parse_agent_file,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Copy `src` into `dst`, turning each `*.sql` file into a SQLite database.
fn materialize(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() {
            materialize(&from, &dst.join(&name));
        } else if let Some(db_name) = name.strip_suffix(".sql") {
            let script = fs::read_to_string(&from).unwrap();
            let conn = rusqlite::Connection::open(dst.join(db_name)).unwrap();
            conn.execute_batch(&script)
                .unwrap_or_else(|e| panic!("{}: {e}", from.display()));
        } else {
            fs::copy(&from, dst.join(&name)).unwrap();
        }
    }
}

/// Fields whose values are derived ids (often hashes of the source path), replaced with
/// stable labels in order of first appearance.
const ID_FIELDS: &[&str] = &[
    "session_id",
    "thread_id",
    "parent_session_id",
    "step_id",
    "prev_step_id",
    "call_id",
];

struct Normalizer {
    roots: Vec<String>,
    ids: BTreeMap<String, String>,
}

impl Normalizer {
    fn new(root: &Path) -> Self {
        let native = root.to_string_lossy().into_owned();
        let forward = native.replace('\\', "/");
        let mut roots = vec![native.clone(), forward.clone()];
        roots.push(native.to_lowercase());
        roots.push(forward.to_lowercase());
        // Longest first, so a prefix never wins over the full form.
        roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
        roots.dedup();
        Self {
            roots,
            ids: BTreeMap::new(),
        }
    }

    fn text(&self, s: &str) -> String {
        let mut out = s.to_string();
        for root in &self.roots {
            if !root.is_empty() {
                out = out.replace(root.as_str(), "<ROOT>");
            }
        }
        if out.contains("<ROOT>") {
            out = out.replace('\\', "/");
        }
        out
    }

    fn id(&mut self, field: &str, raw: &str) -> String {
        let prefix = match field {
            "step_id" | "prev_step_id" => "step",
            "call_id" => "call",
            _ => "session",
        };
        let next = self.ids.len() + 1;
        self.ids
            .entry(format!("{prefix}:{raw}"))
            .or_insert_with(|| format!("<{prefix}-{next}>"))
            .clone()
    }

    fn value(&mut self, field: Option<&str>, v: Value) -> Value {
        match v {
            Value::String(s) => match field {
                Some(f) if ID_FIELDS.contains(&f) => Value::String(self.id(f, &s)),
                _ => Value::String(self.text(&s)),
            },
            Value::Array(items) => {
                Value::Array(items.into_iter().map(|i| self.value(field, i)).collect())
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (k, v) in map {
                    let v = self.value(Some(&k), v);
                    out.insert(k, v);
                }
                Value::Object(out)
            }
            other => other,
        }
    }
}

fn run_case(agent: &str, case_dir: &Path) -> Value {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    materialize(case_dir, &root);
    let mut files = iter_agent_files(agent, &root);
    files.sort();
    assert!(
        !files.is_empty(),
        "{agent}/{}: iter_agent_files found no files",
        case_dir.display()
    );
    let mut norm = Normalizer::new(&root);
    let mut out = Vec::new();
    for file in files {
        let emit = parse_agent_file(agent, &file, TextMode::TieredRedacted)
            .unwrap_or_else(|e| panic!("{agent}: parsing {}: {e}", file.display()));
        let parsed = json!({
            "file": norm.text(&file.to_string_lossy()),
            "sessions": emit.sessions,
            "steps": emit.steps,
            "tool_calls": emit.tool_calls,
            "file_touches": emit.file_touches,
            "redactions": emit.redactions,
            "secret_findings": emit.secret_findings,
            "skipped_lines": emit.skipped_lines,
            "bad_lines": emit.bad_lines,
        });
        out.push(norm.value(None, parsed));
    }
    Value::Array(out)
}

fn cases() -> Vec<(String, PathBuf)> {
    let mut cases = Vec::new();
    for agent in ALL_AGENTS {
        let dir = fixtures_dir().join(agent);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                cases.push(((*agent).to_string(), entry.path()));
            }
        }
    }
    cases.sort();
    cases
}

/// Adapters with no fixture yet, each for a stated reason. A fixture has to follow the real
/// upstream format, and for these the adapter does not read that format yet, so a fixture
/// would pin a shape the harness never writes. Remove an entry once its adapter is fixed
/// (qwen: THE-2088).
const KNOWN_GAPS: &[(&str, &str)] = &[(
    "qwen",
    "Qwen Code writes Gemini-style `message.parts` records, which the adapter does not read",
)];

#[test]
fn every_adapter_has_a_golden_fixture() {
    let covered: Vec<String> = cases().into_iter().map(|(a, _)| a).collect();
    for (agent, _) in KNOWN_GAPS {
        assert!(
            !covered.iter().any(|c| c == agent),
            "{agent} now has a fixture; remove it from KNOWN_GAPS"
        );
    }
    let missing: Vec<&str> = ALL_AGENTS
        .iter()
        .copied()
        .filter(|a| !covered.iter().any(|c| c == a))
        .filter(|a| !KNOWN_GAPS.iter().any(|(g, _)| g == a))
        .collect();
    assert!(
        missing.is_empty(),
        "adapters without a fixture under tests/fixtures: {missing:?}"
    );
}

#[test]
fn adapters_match_their_golden_output() {
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    // GOLDEN_AGENT=codex,droid limits a run to those adapters while writing fixtures.
    let only = std::env::var("GOLDEN_AGENT").ok();
    let mut failures = Vec::new();
    for (agent, case_dir) in cases() {
        if only
            .as_deref()
            .is_some_and(|o| !o.split(',').any(|a| a.trim() == agent))
        {
            continue;
        }
        let actual = run_case(&agent, &case_dir);
        let case = case_dir.file_name().unwrap().to_string_lossy().into_owned();
        let golden = case_dir.with_file_name(format!("{case}.golden.json"));
        let rendered = serde_json::to_string_pretty(&actual).unwrap() + "\n";
        if update {
            fs::write(&golden, &rendered).unwrap();
            continue;
        }
        let expected = fs::read_to_string(&golden)
            .unwrap_or_else(|_| panic!("missing {}; run with UPDATE_GOLDEN=1", golden.display()));
        let expected: Value = serde_json::from_str(&expected).unwrap();
        if expected != actual {
            failures.push(format!("{agent}/{case}"));
            let path = golden.with_extension("actual.json");
            fs::write(&path, &rendered).unwrap();
        }
    }
    assert!(
        failures.is_empty(),
        "golden mismatch in {failures:?}; compare each *.golden.actual.json with its golden, \
         and rerun with UPDATE_GOLDEN=1 if the change is intended"
    );
}

#[test]
fn the_adapter_registry_matches_all_agents() {
    let names: Vec<&str> = ADAPTERS.iter().map(Adapter::name).collect();
    assert_eq!(
        names, ALL_AGENTS,
        "ADAPTERS lists every agent once, in ALL_AGENTS order"
    );
    for agent in ALL_AGENTS {
        let a = adapter(agent).expect("registered");
        assert_eq!(a.name(), *agent);
        assert!(!a.format().is_empty(), "{agent} describes its format");
    }
    assert!(adapter("no_such_agent").is_none());
    assert!(
        parse_agent_file(
            "no_such_agent",
            std::path::Path::new("x"),
            TextMode::TieredRedacted
        )
        .is_err()
    );
}
