//! The search index refreshes changed sessions in place and rebuilds whole only when it must.

use agent_graph_core::host::Embedder;
use agent_graph_core::search::{
    SearchQuery, build_or_refresh_search_index, default_search_index_path, search_index,
};
use agent_graph_core::store::{DbWriterLockGuard, load_full, load_incremental};
use agent_graph_core::{Emit, SessionRow, StepRow};
use chrono::NaiveDateTime;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tempfile::TempDir;

struct LenEmbedder;

impl Embedder for LenEmbedder {
    fn model_id(&self) -> &str {
        "mock-len-3d"
    }

    fn dimension(&self) -> usize {
        3
    }

    fn is_available(&self) -> bool {
        true
    }

    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|t| vec![1.0, (t.len() % 7) as f32 + 1.0, 0.5])
            .collect())
    }
}

/// `LenEmbedder` that fails every batch while `failing` is set.
struct FlakyEmbedder {
    failing: AtomicBool,
}

impl Embedder for FlakyEmbedder {
    fn model_id(&self) -> &str {
        "mock-len-3d"
    }

    fn dimension(&self) -> usize {
        3
    }

    fn is_available(&self) -> bool {
        true
    }

    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        if self.failing.load(Ordering::Relaxed) {
            anyhow::bail!("embedding service down");
        }
        LenEmbedder.embed_batch(texts)
    }
}

fn ts() -> NaiveDateTime {
    NaiveDateTime::parse_from_str("2026-12-08T10:00:00", "%Y-%m-%dT%H:%M:%S").unwrap()
}

/// One session with one user step holding `text`.
fn session(sid: &str, text: &str) -> Emit {
    Emit {
        sessions: vec![SessionRow {
            session_id: sid.to_string(),
            thread_id: None,
            agent: "codex".to_string(),
            source_path: format!("/src/{sid}.jsonl"),
            title: Some(format!("session {sid}")),
            started_at: Some(ts()),
            ended_at: Some(ts()),
            project: None,
            project_key: None,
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
        }],
        steps: vec![StepRow {
            model: None,
            step_id: format!("{sid}-step-1"),
            session_id: sid.to_string(),
            agent: "codex".to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(ts()),
            text_len: text.len() as i64,
            text: Some(text.to_string()),
            usage: None,
        }],
        ..Default::default()
    }
}

fn hits(db_path: &Path, query: &str) -> Vec<String> {
    let resp = search_index(
        db_path,
        &SearchQuery {
            query: query.to_string(),
            mode: "bm25".to_string(),
            limit: 20,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    resp.hits.into_iter().map(|h| h.session_id).collect()
}

fn stale(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn a_refresh_updates_only_the_changed_sessions_in_place() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    let index_path = default_search_index_path(&db_path);
    let emb = LenEmbedder;

    load_full(
        &db_path,
        &[
            session("s-a", "alphaword marker"),
            session("s-b", "betaword marker"),
        ],
        false,
    )
    .unwrap();
    let first = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();
    assert!(first.rebuilt);
    assert!(!first.incremental);

    // s-a changes, s-c is new, s-b is untouched.
    load_incremental(
        &db_path,
        &[
            session("s-a", "gammaword marker"),
            session("s-c", "deltaword marker"),
        ],
        &stale(&["s-a", "s-c"]),
        &[],
        &[],
        false,
    )
    .unwrap();
    let second = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();
    assert!(second.rebuilt);
    assert!(
        second.incremental,
        "a few changed sessions refresh in place"
    );
    assert_eq!(second.sessions_updated, 2);
    assert_eq!(
        second.embeddings_computed, 2,
        "only the two new texts are embedded"
    );
    assert_eq!(second.sessions, 3);
    assert_eq!(hits(&db_path, "gammaword"), vec!["s-a".to_string()]);
    assert!(
        !hits(&db_path, "alphaword").contains(&"s-a".to_string()),
        "the old text left the FTS index"
    );
    assert_eq!(hits(&db_path, "betaword"), vec!["s-b".to_string()]);
    assert_eq!(hits(&db_path, "deltaword"), vec!["s-c".to_string()]);

    // A session removed from the database leaves the index too.
    load_incremental(&db_path, &[], &stale(&["s-b"]), &[], &[], false).unwrap();
    let third = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();
    assert!(third.incremental);
    assert_eq!(third.sessions_updated, 1);
    assert_eq!(third.sessions, 2);
    // Fuzzy fallback may map "betaword" to another session's word; s-b itself must be gone.
    let after = hits(&db_path, "betaword");
    assert!(
        !after.contains(&"s-b".to_string()),
        "s-b still indexed: {after:?}"
    );
    assert_eq!(hits(&db_path, "marker").len(), 2);

    // Nothing changed: nothing is written.
    let fourth = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();
    assert!(!fourth.rebuilt);
}

#[test]
fn a_rebuilt_database_or_a_forced_refresh_rebuilds_the_whole_index() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    let index_path = default_search_index_path(&db_path);
    let emb = LenEmbedder;

    load_full(&db_path, &[session("s-a", "alphaword marker")], false).unwrap();
    build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();

    // A full database rebuild rotates its generation: the index is rebuilt whole, reusing
    // the embedding of the unchanged text.
    load_full(
        &db_path,
        &[
            session("s-a", "alphaword marker"),
            session("s-b", "betaword marker"),
        ],
        false,
    )
    .unwrap();
    let rebuilt = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();
    assert!(rebuilt.rebuilt);
    assert!(!rebuilt.incremental);
    assert_eq!(rebuilt.embeddings_computed, 1);
    assert_eq!(hits(&db_path, "betaword"), vec!["s-b".to_string()]);

    let forced = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), true).unwrap();
    assert!(forced.rebuilt);
    assert!(!forced.incremental);
    assert_eq!(forced.embeddings_computed, 0);
}

#[test]
fn a_refresh_waits_for_another_writer_of_the_index() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    let index_path = default_search_index_path(&db_path);
    load_full(&db_path, &[session("s-a", "alphaword marker")], false).unwrap();

    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let holder_index = index_path.clone();
    let holder = std::thread::spawn(move || {
        let guard = DbWriterLockGuard::acquire(&holder_index).unwrap();
        locked_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        drop(guard);
    });
    locked_rx.recv().unwrap();
    let started = std::time::Instant::now();
    let stats = build_or_refresh_search_index(&db_path, &index_path, None, false).unwrap();
    assert!(stats.rebuilt);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the refresh waited for the lock"
    );
    holder.join().unwrap();
    assert_eq!(hits(&db_path, "alphaword"), vec!["s-a".to_string()]);
}

/// `session(sid, text)` with its title and project set.
fn titled(sid: &str, text: &str, title: &str, project: &str) -> Emit {
    let mut emit = session(sid, text);
    emit.sessions[0].title = Some(title.to_string());
    emit.sessions[0].project = Some(project.to_string());
    emit
}

#[test]
fn a_session_whose_id_contains_session_id_is_refreshed_in_place() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    let index_path = default_search_index_path(&db_path);
    let sid = "generic:session_id";
    load_full(
        &db_path,
        &[
            session(sid, "alphaword marker"),
            session("s-b", "betaword marker"),
        ],
        false,
    )
    .unwrap();
    build_or_refresh_search_index(&db_path, &index_path, None, false).unwrap();

    load_incremental(
        &db_path,
        &[session(sid, "gammaword marker")],
        &stale(&[sid]),
        &[],
        &[],
        false,
    )
    .unwrap();
    let stats = build_or_refresh_search_index(&db_path, &index_path, None, false).unwrap();
    assert!(stats.incremental);
    assert_eq!(stats.sessions, 2);
    assert_eq!(hits(&db_path, "gammaword"), vec![sid.to_string()]);
}

#[test]
fn moving_a_separator_between_session_fields_counts_as_a_change() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    let index_path = default_search_index_path(&db_path);
    load_full(
        &db_path,
        &[
            titled("s-a", "alphaword marker", "a|b", "c"),
            session("s-b", "betaword marker"),
        ],
        false,
    )
    .unwrap();
    build_or_refresh_search_index(&db_path, &index_path, None, false).unwrap();

    load_incremental(
        &db_path,
        &[titled("s-a", "alphaword marker", "a", "b|c")],
        &stale(&["s-a"]),
        &[],
        &[],
        false,
    )
    .unwrap();
    let stats = build_or_refresh_search_index(&db_path, &index_path, None, false).unwrap();
    assert!(stats.incremental);
    assert_eq!(stats.sessions_updated, 1, "the moved separator is a change");
}

#[test]
fn documents_left_without_vectors_get_them_at_the_next_refresh() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    let index_path = default_search_index_path(&db_path);
    let emb = FlakyEmbedder {
        failing: AtomicBool::new(true),
    };
    load_full(
        &db_path,
        &[
            session("s-a", "alphaword marker"),
            session("s-b", "betaword marker"),
        ],
        false,
    )
    .unwrap();
    let first = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();
    assert_eq!(first.embeddings_computed, 0);

    // The service is back and only s-b changes: s-a's missing vector is filled in too.
    emb.failing.store(false, Ordering::Relaxed);
    load_incremental(
        &db_path,
        &[session("s-b", "gammaword marker")],
        &stale(&["s-b"]),
        &[],
        &[],
        false,
    )
    .unwrap();
    let second = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), false).unwrap();
    assert!(second.incremental);
    assert_eq!(
        second.sessions_updated, 2,
        "s-a is refreshed for its missing vector"
    );
    // Both transcripts get vectors (memory files of the machine running this may add more).
    assert!(
        second.embeddings_computed >= 2,
        "{}",
        second.embeddings_computed
    );
}
