//! Each file touch is marked as in a repository, in an ephemeral root or
//! neither, and carries a repo-relative key that matches across worktrees.

use agent_graph_core::Emit;
use agent_graph_core::model::{
    FileTouchRow, TOUCH_SCOPE_EPHEMERAL, TOUCH_SCOPE_OTHER, TOUCH_SCOPE_REPO,
};
use agent_graph_core::paths::path_key;
use agent_graph_core::provenance::{ProvenanceConfig, apply_provenance};
use agent_graph_core::store::{load_full, load_incremental, migrate_in_place};
use duckdb::Connection;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn touch(session: &str, path: &str) -> FileTouchRow {
    FileTouchRow {
        session_id: session.to_string(),
        agent: "claude".to_string(),
        path: path.to_string(),
        op: "edit".to_string(),
        collection_method: "tool_arg".to_string(),
        fidelity: "observed".to_string(),
        ..Default::default()
    }
}

fn slash(p: &std::path::Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// A temp directory with a main checkout and a git worktree of it, as
/// `(tmp, main_repo, worktree)`.
fn repo_and_worktree() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let canon = std::fs::canonicalize(tmp.path()).unwrap();
    let canon = canon.to_string_lossy();
    let root = PathBuf::from(canon.strip_prefix(r"\\?\").unwrap_or(&canon));
    let main_repo = root.join("main-repo");
    let worktree = root.join("wt-feat");
    std::fs::create_dir_all(main_repo.join(".git/worktrees/feat")).unwrap();
    std::fs::create_dir_all(main_repo.join("src")).unwrap();
    std::fs::create_dir_all(worktree.join("src")).unwrap();
    let gitdir = slash(&main_repo.join(".git/worktrees/feat"));
    std::fs::write(worktree.join(".git"), format!("gitdir: {gitdir}\n")).unwrap();
    (tmp, main_repo, worktree)
}

fn scoped(paths: &[String]) -> Emit {
    let mut emit = Emit {
        file_touches: paths
            .iter()
            .enumerate()
            .map(|(i, p)| touch(&format!("s-{i}"), p))
            .collect(),
        ..Default::default()
    };
    apply_provenance(&mut emit, &ProvenanceConfig::default(), "pc", "local");
    emit
}

#[test]
fn a_worktree_touch_and_a_main_checkout_touch_share_a_repo_key() {
    let (_tmp, main_repo, worktree) = repo_and_worktree();
    let in_main = format!("{}/src/lib.rs", slash(&main_repo));
    let in_wt = format!("{}/src/lib.rs", slash(&worktree));
    let emit = scoped(&[in_main.clone(), in_wt.clone()]);
    let (main_t, wt_t) = (&emit.file_touches[0], &emit.file_touches[1]);

    assert_eq!(main_t.touch_scope.as_deref(), Some(TOUCH_SCOPE_REPO));
    assert_eq!(wt_t.touch_scope.as_deref(), Some(TOUCH_SCOPE_EPHEMERAL));
    assert!(main_t.repo_key.is_some());
    assert_eq!(main_t.repo_key, wt_t.repo_key);
    for t in [main_t, wt_t] {
        assert_eq!(
            path_key(t.repo_root.as_deref().unwrap()),
            path_key(&slash(&main_repo))
        );
        assert_eq!(t.repo_path.as_deref(), Some("src/lib.rs"));
    }
    // The worktree path is folded into the main checkout, and kept.
    assert_eq!(main_t.path_original, None);
    assert_eq!(wt_t.path_original.as_deref(), Some(in_wt.as_str()));
    assert_eq!(wt_t.path_key, main_t.path_key);
}

#[test]
fn codex_workspaces_and_temp_dirs_are_ephemeral_and_the_rest_is_other() {
    let emit = scoped(&[
        "/home/u/Documents/Codex/2026-05-24/new-chat/a.py".to_string(),
        "C:/Users/u/Documents/Codex/2026-05-24-a1b2c3/src/b.rs".to_string(),
        "/home/u/.codex/worktrees/fix-1/agent-graph/src/a.rs".to_string(),
        "/tmp/scratch/x.rs".to_string(),
        "/opt/notes/readme.md".to_string(),
    ]);
    let scopes: Vec<&str> = emit
        .file_touches
        .iter()
        .map(|t| t.touch_scope.as_deref().unwrap())
        .collect();
    assert_eq!(
        scopes,
        [
            TOUCH_SCOPE_EPHEMERAL,
            TOUCH_SCOPE_EPHEMERAL,
            TOUCH_SCOPE_EPHEMERAL,
            TOUCH_SCOPE_EPHEMERAL,
            TOUCH_SCOPE_OTHER
        ]
    );
    // No repository is known for any of them, so no key either.
    assert!(
        emit.file_touches
            .iter()
            .all(|t| t.repo_key.is_none() && t.repo_root.is_none())
    );
}

#[test]
fn a_pulled_repo_touch_under_tmp_keeps_its_repository() {
    // The source machine found a repository at /tmp/clone; it is not on
    // this machine, and its path matches the temp rule.
    let mut row = touch("s-r", "/tmp/clone/src/a.rs");
    row.touch_scope = Some(TOUCH_SCOPE_REPO.to_string());
    row.repo_root = Some("/tmp/clone".to_string());
    let mut emit = Emit {
        file_touches: vec![row],
        ..Default::default()
    };
    apply_provenance(&mut emit, &ProvenanceConfig::default(), "pc", "local");
    let t = &emit.file_touches[0];
    assert_eq!(t.touch_scope.as_deref(), Some(TOUCH_SCOPE_REPO));
    assert_eq!(t.repo_root.as_deref(), Some("/tmp/clone"));
    assert_eq!(t.repo_path.as_deref(), Some("src/a.rs"));
    assert_eq!(t.repo_key.as_deref(), Some("/tmp/clone::src/a.rs"));
}

#[test]
fn a_name_whose_lower_case_changes_length_keeps_its_repo_path() {
    // `İ` lower-cases to two characters, three bytes in all.
    let (_tmp, main_repo, _wt) = repo_and_worktree();
    let emit = scoped(&[format!("{}/src/İ.rs", slash(&main_repo))]);
    let t = &emit.file_touches[0];
    assert_eq!(t.repo_path.as_deref(), Some("src/İ.rs"));
    assert!(
        t.repo_key
            .as_deref()
            .unwrap()
            .ends_with("::src/i\u{307}.rs")
    );
}

#[test]
fn the_scope_columns_are_stored() {
    let (tmp, main_repo, worktree) = repo_and_worktree();
    let emit = scoped(&[
        format!("{}/src/lib.rs", slash(&main_repo)),
        format!("{}/src/lib.rs", slash(&worktree)),
    ]);
    let db = tmp.path().join("ag.duckdb");
    load_full(&db, std::slice::from_ref(&emit), false).unwrap();
    let con = Connection::open(&db).unwrap();
    let mut stmt = con
        .prepare(
            "SELECT touch_scope, count(DISTINCT repo_key), count(path_original) \
             FROM file_touches GROUP BY touch_scope ORDER BY touch_scope",
        )
        .unwrap();
    let rows: Vec<(String, i64, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        rows,
        [
            (TOUCH_SCOPE_EPHEMERAL.to_string(), 1, 1),
            (TOUCH_SCOPE_REPO.to_string(), 1, 0)
        ]
    );
    let shared: i64 = con
        .query_row(
            "SELECT count(DISTINCT repo_key) FROM file_touches",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(shared, 1);

    // The v1 parity layout has no scope columns and still loads.
    let v1 = tmp.path().join("v1.duckdb");
    load_full(&v1, &[emit], true).unwrap();
}

/// A store as an older build wrote it: no scope columns, no repo_key index.
fn store_without_scope_columns(db: &Path, emit: &Emit) {
    load_full(db, std::slice::from_ref(emit), false).unwrap();
    let con = Connection::open(db).unwrap();
    // DuckDB refuses to drop a column while the table has indexes.
    con.execute_batch(
        "DROP INDEX idx_touch_repo_key; DROP INDEX idx_touch_path; DROP INDEX idx_touch_session",
    )
    .unwrap();
    for col in [
        "touch_scope",
        "repo_root",
        "repo_path",
        "repo_key",
        "path_original",
    ] {
        con.execute_batch(&format!("ALTER TABLE file_touches DROP COLUMN {col}"))
            .unwrap();
    }
    // Put back the indexes an older store had, so adding columns meets them.
    con.execute_batch(
        "CREATE INDEX idx_touch_path ON file_touches(path_key); \
         CREATE INDEX idx_touch_session ON file_touches(session_id);",
    )
    .unwrap();
}

/// A stored touch's `touch_scope`, `repo_path`, whether it has a `repo_key`,
/// and `path_original`.
type StoredScope = (Option<String>, Option<String>, bool, Option<String>);

fn has_repo_key_index(db: &Path) -> bool {
    let con = Connection::open(db).unwrap();
    let n: i64 = con
        .query_row(
            "SELECT count(*) FROM duckdb_indexes() WHERE index_name = 'idx_touch_repo_key'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    n == 1
}

#[test]
fn an_incremental_load_into_an_older_store_adds_the_repo_key_index() {
    let (tmp, main_repo, _wt) = repo_and_worktree();
    let emit = scoped(&[format!("{}/src/lib.rs", slash(&main_repo))]);
    let db = tmp.path().join("old.duckdb");
    store_without_scope_columns(&db, &emit);
    assert!(!has_repo_key_index(&db));

    load_incremental(&db, &[], &BTreeSet::new(), &[], &[], false).unwrap();
    assert!(has_repo_key_index(&db));
}

#[test]
fn migrate_fills_in_the_scope_of_touches_already_stored() {
    let (tmp, main_repo, worktree) = repo_and_worktree();
    // Stored paths, as an older build left them: the worktree is folded.
    let emit = scoped(&[
        format!("{}/src/lib.rs", slash(&main_repo)),
        format!("{}/src/lib.rs", slash(&worktree)),
        "/opt/notes/readme.md".to_string(),
    ]);
    let db = tmp.path().join("old.duckdb");
    store_without_scope_columns(&db, &emit);

    migrate_in_place(&db).unwrap();
    assert!(has_repo_key_index(&db));
    let con = Connection::open(&db).unwrap();
    let mut stmt = con
        .prepare(
            "SELECT touch_scope, repo_path, repo_key IS NOT NULL, path_original \
             FROM file_touches ORDER BY session_id",
        )
        .unwrap();
    let rows: Vec<StoredScope> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let repo = Some(TOUCH_SCOPE_REPO.to_string());
    let src = Some("src/lib.rs".to_string());
    assert_eq!(
        rows,
        [
            (repo.clone(), src.clone(), true, None),
            (repo, src, true, None),
            (Some(TOUCH_SCOPE_OTHER.to_string()), None, false, None),
        ]
    );
}
