use agent_graph_core::adapters::parse_agent_file;
use agent_graph_core::manifest::{
    FileEntry, Manifest, build_plan, freshness_token_for_agent, history_at_risk, load_manifest,
    manifest_key, merge_files, stat_entry, stat_entry_for_agent, write_manifest,
};
use agent_graph_core::mirror::{
    GapState, capture_file, compute_gaps, load_mirror_index, materialize_snapshot,
};
use agent_graph_core::store::{
    FullStreamLoader, TableCounts, current_fingerprint, is_schema_v1, load_full, load_incremental,
    migrate_in_place, read_counts,
};
use agent_graph_core::{DERIVATION_VERSION, Emit, TextMode};
use duckdb::{AccessMode, Config, Connection};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use tempfile::TempDir;

fn make_codex_fixture(id: &str, file_path: &str, lines: usize) -> String {
    let mut out = Vec::new();
    out.push(format!(
        r#"{{"type":"session_meta","timestamp":"2026-11-01T00:00:00Z","ordinal":0,"payload":{{"session_id":"thread-{id}","cwd":"E:/Projects/agent-graph","cli_version":"0.1.0","originator":"codex"}}}}"#
    ));
    for i in 1..=lines {
        out.push(format!(
            r#"{{"type":"response_item","timestamp":"2026-11-01T00:00:{i:02}Z","ordinal":{i},"payload":{{"type":"function_call","name":"apply_patch","call_id":"call_{id}_{i}","status":"completed","input":"*** Update File: {file_path}\n@@\n+line {i}"}}}}"#
        ));
    }
    out.join("\n") + "\n"
}

fn identical(a: &std::path::Path, b: &std::path::Path) -> Vec<String> {
    let con = Connection::open_in_memory().unwrap();
    con.execute_batch(&format!(
        "ATTACH '{}' AS inc (READ_ONLY); ATTACH '{}' AS fullb (READ_ONLY);",
        a.to_string_lossy().replace('\\', "/"),
        b.to_string_lossy().replace('\\', "/"),
    ))
    .unwrap();
    let mut problems = Vec::new();
    for table in ["sessions", "steps", "tool_calls", "file_touches"] {
        let only_inc: i64 = con
            .query_row(
                &format!("SELECT count(*) FROM (SELECT * FROM inc.{table} EXCEPT SELECT * FROM fullb.{table})"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        let only_full: i64 = con
            .query_row(
                &format!("SELECT count(*) FROM (SELECT * FROM fullb.{table} EXCEPT SELECT * FROM inc.{table})"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        if only_inc > 0 || only_full > 0 {
            problems.push(format!(
                "{table}: {only_inc} only in inc, {only_full} only in full"
            ));
        }
    }
    problems
}

#[test]
fn incremental_keeps_pruned_history_and_migrates_v1_to_v2() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("codex");
    let sessions_dir = root.join("sessions");
    std::fs::create_dir_all(&sessions_dir).unwrap();

    let grow = sessions_dir.join("rollout-grow.jsonl");
    let delete_me = sessions_dir.join("rollout-delete.jsonl");
    let held_back = sessions_dir.join("rollout-held.jsonl");

    let grow_short = make_codex_fixture("grow", "src/grow.rs", 2);
    let grow_full = make_codex_fixture("grow", "src/grow.rs", 4);
    let delete_body = make_codex_fixture("del", "src/del.rs", 2);
    let held_body = make_codex_fixture("held", "src/held.rs", 2);

    std::fs::write(&grow, &grow_short).unwrap();
    std::fs::write(&delete_me, &delete_body).unwrap();

    let out_inc = tmp.path().join("out-inc");
    let db_inc = out_inc.join("agentgraph.duckdb");
    let man_inc = out_inc.join("manifest.json");
    let fp_v1 = current_fingerprint(true);
    let agents = vec!["codex".to_string()];
    let roots = BTreeMap::from([("codex".to_string(), root.clone())]);

    // 1. Full build (schema_v1 = true so we also test v1 -> v2 migration below).
    let plan1 = build_plan(
        &agents,
        &roots,
        false,
        false,
        None,
        "compat-preview",
        &fp_v1,
        DERIVATION_VERSION,
        None,
    );
    assert!(plan1.full);
    let mut emits1 = Vec::new();
    let mut files1 = BTreeMap::new();
    for p in plan1.agent_files.get("codex").unwrap() {
        let (sz, mt) = stat_entry(p).unwrap();
        let em = parse_agent_file("codex", p, TextMode::CompatPreview).unwrap();
        files1.insert(
            manifest_key(p),
            FileEntry {
                dep_token: None,
                agent: "codex".to_string(),
                size: sz,
                mtime_ns: mt,
                sessions: em.sessions.iter().map(|s| s.session_id.clone()).collect(),
                pruned: None,
                pruned_at: None,
            },
        );
        emits1.push(em);
    }
    let c1 = load_full(&db_inc, &emits1, true).unwrap();
    assert_eq!(c1.sessions, 2);
    assert!(is_schema_v1(&db_inc).unwrap());
    write_manifest(
        &man_inc,
        &Manifest {
            version: 1,
            text_mode: "compat-preview".to_string(),
            schema_fingerprint: fp_v1.clone(),
            derivation_version: DERIVATION_VERSION,
            built_at: "2026-12-08T00:00:00Z".to_string(),
            files: files1,
            ..Default::default()
        },
    )
    .unwrap();

    // 2. Grow one, delete one, add one -> incremental must keep delete_me's rows.
    std::fs::write(&grow, &grow_full).unwrap();
    std::fs::remove_file(&delete_me).unwrap();
    std::fs::write(&held_back, &held_body).unwrap();

    let loaded_man = load_manifest(&man_inc).unwrap();
    let plan2 = build_plan(
        &agents,
        &roots,
        true,
        true,
        Some(&loaded_man),
        "compat-preview",
        &fp_v1,
        DERIVATION_VERSION,
        None,
    );
    assert!(!plan2.full);
    assert_eq!(plan2.added, 1);
    assert_eq!(plan2.changed, 1);
    assert_eq!(plan2.pruned, 1);

    let mut emits2: Vec<Emit> = Vec::new();
    let mut parsed2 = BTreeMap::new();
    let mut stale2: BTreeSet<String> = plan2.stale_sessions.iter().cloned().collect();
    for p in plan2.agent_files.get("codex").unwrap() {
        let (sz, mt) = stat_entry(p).unwrap();
        let em = parse_agent_file("codex", p, TextMode::CompatPreview).unwrap();
        for s in &em.sessions {
            stale2.insert(s.session_id.clone());
        }
        parsed2.insert(
            manifest_key(p),
            FileEntry {
                dep_token: None,
                agent: "codex".to_string(),
                size: sz,
                mtime_ns: mt,
                sessions: em.sessions.iter().map(|s| s.session_id.clone()).collect(),
                pruned: None,
                pruned_at: None,
            },
        );
        emits2.push(em);
    }
    let c2 = load_incremental(&db_inc, &emits2, &stale2, &[], &[], true).unwrap();
    assert_eq!(c2.sessions, 3);
    let merged2 = merge_files(&loaded_man.files, &parsed2, &plan2, "2026-12-08T00:01:00Z");
    assert_eq!(
        merged2
            .get(&manifest_key(&delete_me))
            .and_then(|e| e.pruned),
        Some(true)
    );

    // 3. Full reference build with all 3 files present must match row-for-row.
    std::fs::write(&delete_me, &delete_body).unwrap();
    let out_full = tmp.path().join("out-full");
    let db_full = out_full.join("agentgraph.duckdb");
    let plan_full = build_plan(
        &agents,
        &roots,
        false,
        false,
        None,
        "compat-preview",
        &fp_v1,
        DERIVATION_VERSION,
        None,
    );
    let emits_full: Vec<Emit> = plan_full
        .agent_files
        .get("codex")
        .unwrap()
        .iter()
        .map(|p| parse_agent_file("codex", p, TextMode::CompatPreview).unwrap())
        .collect();
    load_full(&db_full, &emits_full, true).unwrap();
    std::fs::remove_file(&delete_me).unwrap();

    let diffs = identical(&db_inc, &db_full);
    assert!(diffs.is_empty(), "row diffs: {diffs:?}");

    // 4. Rebuild guard must detect missing source for delete_me.
    let on_disk: Vec<PathBuf> = [grow, held_back].into_iter().collect();
    let at_risk = history_at_risk(&db_inc, &on_disk).unwrap();
    assert_eq!(at_risk.len(), 1);
    assert_eq!(at_risk[0].0, "codex");

    // 5. Migrate v1 -> v2 in place without losing any rows.
    let migrated_counts: TableCounts = migrate_in_place(&db_inc).unwrap();
    assert_eq!(migrated_counts, c2);
    assert!(!is_schema_v1(&db_inc).unwrap());
    assert_eq!(read_counts(&db_inc).unwrap(), c2);

    let ro = Connection::open_with_flags(
        &db_inc,
        Config::default().access_mode(AccessMode::ReadOnly).unwrap(),
    )
    .unwrap();
    let pruned_default: i64 = ro
        .query_row(
            "SELECT count(*) FROM sessions WHERE source_pruned = FALSE",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pruned_default, 3);
}

#[test]
fn full_stream_loader_aborts_cleanly_and_batches_match_full_load() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("out/agentgraph.duckdb");
    let first = make_codex_fixture("s-a", "a.rs", 2);
    let second = make_codex_fixture("s-b", "b.rs", 3);
    let p1 = tmp.path().join("s-a.jsonl");
    let p2 = tmp.path().join("s-b.jsonl");
    std::fs::write(&p1, first).unwrap();
    std::fs::write(&p2, second).unwrap();
    let em1 = parse_agent_file("codex", &p1, TextMode::TieredRedacted).unwrap();
    let em2 = parse_agent_file("codex", &p2, TextMode::TieredRedacted).unwrap();

    // Baseline single-session DB.
    let init_counts = load_full(&db_path, std::slice::from_ref(&em1), false).unwrap();
    assert_eq!(init_counts.sessions, 1);

    // Dropping FullStreamLoader without finish() must leave existing DB untouched and leave no staging file.
    {
        let mut aborted = FullStreamLoader::new(&db_path, false).unwrap();
        aborted.append_batch(std::slice::from_ref(&em2)).unwrap();
    }
    assert_eq!(read_counts(&db_path).unwrap(), init_counts);
    let leftovers: Vec<_> = std::fs::read_dir(db_path.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains("staging"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "leftover staging files: {leftovers:?}"
    );

    // Multi-batch streaming finish() must produce the same counts as single-batch load_full.
    let mut loader = FullStreamLoader::new(&db_path, false).unwrap();
    loader.append_batch(std::slice::from_ref(&em1)).unwrap();
    loader.append_batch(std::slice::from_ref(&em2)).unwrap();
    let streamed_counts = loader.finish().unwrap();

    let ref_db = tmp.path().join("ref/agentgraph.duckdb");
    let ref_counts = load_full(&ref_db, &[em1, em2], false).unwrap();
    assert_eq!(streamed_counts, ref_counts);
    assert!(identical(&db_path, &ref_db).is_empty());
}

#[test]
fn archive_rebuild_after_source_delete_matches_original_db_via_except() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("archive-out");
    let codex_root = tmp.path().join("codex");
    let sessions_dir = codex_root.join("sessions");
    std::fs::create_dir_all(&sessions_dir).unwrap();

    let p1 = sessions_dir.join("roll-1.jsonl");
    let p2 = sessions_dir.join("roll-2.jsonl");
    std::fs::write(&p1, make_codex_fixture("r1", "src/a.rs", 2)).unwrap();
    std::fs::write(&p2, make_codex_fixture("r2", "src/b.rs", 3)).unwrap();

    let e1 = parse_agent_file("codex", &p1, TextMode::TieredRedacted).unwrap();
    let e2 = parse_agent_file("codex", &p2, TextMode::TieredRedacted).unwrap();
    capture_file(
        &out,
        "codex",
        &p1,
        &e1.sessions
            .iter()
            .map(|s| s.session_id.clone())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    capture_file(
        &out,
        "codex",
        &p2,
        &e2.sessions
            .iter()
            .map(|s| s.session_id.clone())
            .collect::<Vec<_>>(),
    )
    .unwrap();

    let db_orig = out.join("orig.duckdb");
    load_full(&db_orig, &[e1, e2], false).unwrap();

    // Delete p1 from disk and verify GapState::SourcePruned is reported.
    std::fs::remove_file(&p1).unwrap();
    let roots = BTreeMap::from([("codex".to_string(), codex_root)]);
    let gaps = compute_gaps(&out, &roots, None).unwrap();
    let k1 = manifest_key(&p1);
    assert_eq!(
        gaps.items
            .iter()
            .find(|i| i.source_key == k1)
            .unwrap()
            .state,
        GapState::SourcePruned
    );

    // Rebuild a brand-new DuckDB purely from mirrored snapshots without touching live dirs.
    let index = load_mirror_index(&out).unwrap();
    let mat_dir = tmp.path().join("mat");
    let mut archived_emits = Vec::new();
    for (idx, snap) in index.snapshots.values().enumerate() {
        let fname = PathBuf::from(&snap.source_path)
            .file_name()
            .unwrap()
            .to_os_string();
        let dest = mat_dir.join(format!("s{idx}")).join(fname);
        materialize_snapshot(&out, snap, &dest).unwrap();
        let mut em = parse_agent_file(&snap.agent, &dest, TextMode::TieredRedacted).unwrap();
        for s in &mut em.sessions {
            s.source_path = snap.source_path.clone();
        }
        archived_emits.push(em);
    }

    let db_rebuilt = out.join("rebuilt.duckdb");
    load_full(&db_rebuilt, &archived_emits, false).unwrap();
    let diffs = identical(&db_orig, &db_rebuilt);
    assert!(
        diffs.is_empty(),
        "archive rebuild differed from orig: {diffs:?}"
    );
}

#[test]
fn a_state_db_rename_alone_re_reads_the_codex_rollout() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("codex");
    let uuid = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
    let dir = root.join("sessions/2026/11/01");
    std::fs::create_dir_all(&dir).unwrap();
    let rollout = dir.join(format!("rollout-2026-11-01T00-00-00-{uuid}.jsonl"));
    // The header, the file name and the state row all carry the same thread id, as Codex
    // writes them, so the parse picks the row up.
    let body = make_codex_fixture("a", "src/a.rs", 2).replace("thread-a", uuid);
    std::fs::write(&rollout, body).unwrap();
    let title = || {
        parse_agent_file("codex", &rollout, TextMode::CompatPreview)
            .unwrap()
            .sessions[0]
            .title
            .clone()
    };
    let db = rusqlite::Connection::open(root.join("state_5.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, title TEXT, git_branch TEXT);",
    )
    .unwrap();
    db.execute(
        "INSERT INTO threads VALUES (?1, '', 'first title', 'main')",
        [uuid],
    )
    .unwrap();

    let agents = vec!["codex".to_string()];
    let roots = BTreeMap::from([("codex".to_string(), root.clone())]);
    let fp = "fp".to_string();
    let record = || {
        let (size, mtime_ns) = stat_entry_for_agent("codex", &rollout).unwrap();
        Manifest {
            version: 1,
            text_mode: "compat-preview".to_string(),
            schema_fingerprint: fp.clone(),
            derivation_version: DERIVATION_VERSION,
            built_at: "2026-12-22T00:00:00Z".to_string(),
            files: BTreeMap::from([(
                manifest_key(&rollout),
                FileEntry {
                    agent: "codex".to_string(),
                    size,
                    mtime_ns,
                    sessions: vec!["s".to_string()],
                    dep_token: freshness_token_for_agent("codex", &rollout),
                    pruned: None,
                    pruned_at: None,
                },
            )]),
            ..Default::default()
        }
    };
    let plan = |man: &Manifest| {
        build_plan(
            &agents,
            &roots,
            true,
            true,
            Some(man),
            "compat-preview",
            &fp,
            DERIVATION_VERSION,
            None,
        )
    };

    assert_eq!(title().as_deref(), Some("first title"));
    let man = record();
    assert!(man.files.values().all(|e| e.dep_token.is_some()));
    let p = plan(&man);
    assert_eq!((p.changed, p.unchanged), (0, 1));

    std::thread::sleep(std::time::Duration::from_millis(50));
    db.execute("UPDATE threads SET title = 'renamed' WHERE id = ?1", [uuid])
        .unwrap();
    let p = plan(&man);
    assert_eq!(
        (p.changed, p.unchanged),
        (1, 0),
        "the rollout file did not change, but its title in the state DB did"
    );
    assert_eq!(title().as_deref(), Some("renamed"));
}
