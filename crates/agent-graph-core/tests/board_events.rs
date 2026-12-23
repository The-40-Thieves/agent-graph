//! Card links read from the caravanserai daemon's event log: a session that
//! committed a board write, or whose pickup the daemon released, is linked to
//! the card even when none of its stored rows names it.

use agent_graph_core::Emit;
use agent_graph_core::cards::{METHOD_EVENT_LOG, METHOD_HEADER};
use agent_graph_core::host::{LocalDuckDbStore, Store};
use agent_graph_core::model::{SessionRow, StepRow};
use agent_graph_core::store::load_full;
use chrono::{Duration, NaiveDateTime, Utc};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn ts(mins: i64) -> NaiveDateTime {
    (Utc::now() - Duration::days(1) + Duration::minutes(mins)).naive_utc()
}

fn ms(mins: i64) -> i64 {
    ts(mins).and_utc().timestamp_millis()
}

fn session(id: &str, agent: &str) -> SessionRow {
    SessionRow {
        session_id: id.to_string(),
        thread_id: None,
        agent: agent.to_string(),
        source_path: format!("/p/{id}.jsonl"),
        title: None,
        started_at: Some(ts(0)),
        ended_at: Some(ts(30)),
        project: Some("/p".to_string()),
        project_key: Some("/p".to_string()),
        git_branch: None,
        model: None,
        parent_session_id: None,
        is_subagent: false,
        n_steps: 1,
        n_tool_calls: 0,
        cli_version: None,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original: None,
    }
}

/// `s-h` names C-1 in its wake header; `s-e` (codex) names no card at all.
fn seed(dir: &Path) -> PathBuf {
    let text = "caravanserai-card: C-1\ncaravanserai-board: b1\n\nGo.";
    let emit = Emit {
        sessions: vec![session("s-h", "claude"), session("s-e", "codex")],
        steps: vec![StepRow {
            model: None,
            step_id: "s-h-st0".to_string(),
            session_id: "s-h".to_string(),
            agent: "claude".to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(ts(1)),
            text_len: text.len() as i64,
            text: Some(text.to_string()),
            usage: None,
        }],
        tool_calls: Vec::new(),
        file_touches: Vec::new(),
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };
    let db = dir.join("agentgraph.duckdb");
    load_full(&db, &[emit], false).unwrap();
    db
}

fn line(event: &str, session: Option<&str>, card: Option<&str>, kind: &str, at: i64) -> String {
    let mut v = json!({
        "v": 1, "at": at, "board": "b1", "agent": "codex@cave",
        "event": event, "kind": kind, "seq": 41, "committed_at": at
    });
    if let Some(s) = session {
        v["session"] = json!(s);
    }
    if let Some(c) = card {
        v["card"] = json!(c);
    }
    v.to_string()
}

/// An event log directory holding `events.jsonl` and one rotated file.
fn logs(dir: &Path) -> PathBuf {
    let d = dir.join("caravanserai");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join("events.1.jsonl"),
        format!(
            "{}\n{}\n",
            line("sent", Some("s-e"), Some("C-1"), "card.claim", ms(2)),
            // No session: a delivery, which names no stored session.
            line("delivered", None, Some("C-1"), "card.transition", ms(3)),
        ),
    )
    .unwrap();
    std::fs::write(
        d.join("events.jsonl"),
        format!(
            "{}\nnot json\n{}\n{}\n{}\n",
            line("released", Some("s-e"), Some("C-1"), "card.expire", ms(12)),
            // A session agent-graph has not stored.
            line("sent", Some("s-unknown"), Some("C-1"), "card.claim", ms(4)),
            // A card outside the grammar.
            line("sent", Some("s-e"), Some("C 1"), "card.claim", ms(5)),
            line("sent", Some("s-e"), Some("C-2"), "message", ms(6)),
        ),
    )
    .unwrap();
    // Not an event log.
    std::fs::write(d.join("daemon.sqlite"), "x").unwrap();
    d
}

#[test]
fn a_session_named_only_in_the_event_log_is_linked_to_its_card() {
    let tmp = TempDir::new().unwrap();
    let db = seed(tmp.path());
    let store = LocalDuckDbStore::new(db).with_event_logs(vec![logs(tmp.path())]);

    let links = store.card_sessions(None, "C-1").unwrap();
    let ids: Vec<&str> = links.iter().map(|l| l.session_id.as_str()).collect();
    // s-e's release at minute 12 is newer than s-h's header at minute 1.
    assert_eq!(ids, ["s-e", "s-h"]);
    let e = &links[0];
    assert_eq!(e.agent, "codex");
    assert_eq!(e.board.as_deref(), Some("b1"));
    assert_eq!(e.methods, [METHOD_EVENT_LOG]);
    assert_eq!(e.mentions, 2);
    assert!(e.first_seen < e.last_seen, "{e:?}");
    assert_eq!(links[1].methods, [METHOD_HEADER]);

    let cards = store.session_cards("s-e").unwrap();
    let named: Vec<&str> = cards.iter().map(|l| l.card.as_str()).collect();
    assert_eq!(named, ["C-1", "C-2"]);
}

#[test]
fn a_file_root_reads_its_rotated_siblings() {
    let tmp = TempDir::new().unwrap();
    let db = seed(tmp.path());
    let file = logs(tmp.path()).join("events.jsonl");
    let store = LocalDuckDbStore::new(db).with_event_logs(vec![file]);
    let links = store.card_sessions(Some("b1"), "C-1").unwrap();
    let e = links.iter().find(|l| l.session_id == "s-e").unwrap();
    assert_eq!(e.mentions, 2);
}

#[test]
fn without_event_logs_nothing_changes() {
    let tmp = TempDir::new().unwrap();
    let db = seed(tmp.path());
    logs(tmp.path());
    let store = LocalDuckDbStore::new(db);
    let links = store.card_sessions(None, "C-1").unwrap();
    let ids: Vec<&str> = links.iter().map(|l| l.session_id.as_str()).collect();
    assert_eq!(ids, ["s-h"]);
    // A missing root is not an error.
    let store = store.with_event_logs(vec![tmp.path().join("nowhere")]);
    assert_eq!(store.card_sessions(None, "C-1").unwrap().len(), 1);
}

#[test]
fn overlapping_roots_read_each_file_once() {
    let tmp = TempDir::new().unwrap();
    let db = seed(tmp.path());
    let dir = logs(tmp.path());
    // The directory, its live file, and the same file spelled another way.
    let store = LocalDuckDbStore::new(db).with_event_logs(vec![
        dir.clone(),
        dir.join("events.jsonl"),
        dir.join(".").join("events.jsonl"),
    ]);
    let links = store.card_sessions(None, "C-1").unwrap();
    let e = links.iter().find(|l| l.session_id == "s-e").unwrap();
    assert_eq!(e.mentions, 2, "{e:?}");
}
