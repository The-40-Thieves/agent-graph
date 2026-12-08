use agent_graph_core::host::{
    ConfigRootRegistry, FileHistoryQuery, FileTouchRecord, HostContext, LocalDuckDbStore,
    RegisteredRoot, SessionFilter, SessionSummaryRecord,
};
use agent_graph_core::mcp_service::{
    AnalyticsRequest, FileHistoryRequest, ListSessionsRequest, McpService, SearchRequest,
};
use agent_graph_core::model::{FileTouchRow, SessionRow, StepRow, TokenUsage, ToolCallRow};
use agent_graph_core::paths::path_key;
use agent_graph_core::provenance::{
    PathMappingRule, ProvenanceConfig, RemoteMachineSpec, RemoteQueryClient, WorktreeMappingRule,
    apply_provenance, federated_file_history, read_source_stats, sync_pull_additive,
};
use agent_graph_core::store::{
    delete_sessions, has_provenance_columns, load_full, migrate_in_place, read_counts,
};
use agent_graph_core::Emit;
use anyhow::bail;
use chrono::{NaiveDateTime, Utc};
use duckdb::{AccessMode, Config, Connection};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

fn ts(y: i32, m: u32, d: u32, h: u32) -> NaiveDateTime {
    chrono::NaiveDate::from_ymd_opt(y, m, d)
        .unwrap()
        .and_hms_opt(h, 0, 0)
        .unwrap()
}

#[test]
fn test_v2_to_v3_migration_backfills_provenance() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy_v2.duckdb");
    let con = Connection::open(&db_path).unwrap();
    con.execute_batch(
        "
        CREATE TABLE sessions (
            session_id VARCHAR, thread_id VARCHAR, agent VARCHAR, source_path VARCHAR,
            title VARCHAR, started_at TIMESTAMP, ended_at TIMESTAMP, project VARCHAR,
            project_key VARCHAR, git_branch VARCHAR, model VARCHAR, parent_session_id VARCHAR,
            is_subagent BOOLEAN, n_steps BIGINT, n_tool_calls BIGINT, cli_version VARCHAR,
            source_pruned BOOLEAN DEFAULT FALSE
        );
        CREATE TABLE steps (
            step_id VARCHAR, session_id VARCHAR, agent VARCHAR, seq BIGINT, prev_step_id VARCHAR,
            native_id VARCHAR, replay BOOLEAN, role VARCHAR, kind VARCHAR, ts TIMESTAMP,
            text_len BIGINT, text VARCHAR,
            input_tokens BIGINT, output_tokens BIGINT, cache_write_tokens BIGINT, cache_read_tokens BIGINT
        );
        CREATE TABLE tool_calls (
            call_id VARCHAR, native_call_id VARCHAR, step_id VARCHAR, session_id VARCHAR,
            agent VARCHAR, tool_class VARCHAR, raw_tool VARCHAR, ts TIMESTAMP, ok BOOLEAN,
            nested BOOLEAN, arg_digest VARCHAR, arg_preview VARCHAR
        );
        CREATE TABLE file_touches (
            call_id VARCHAR, step_id VARCHAR, session_id VARCHAR, agent VARCHAR,
            path VARCHAR, path_key VARCHAR, op VARCHAR, collection_method VARCHAR,
            fidelity VARCHAR, ts TIMESTAMP
        );
        INSERT INTO sessions VALUES (
            'v2-s1', NULL, 'claude', '/tmp/s1.jsonl', 'Legacy v2',
            TIMESTAMP '2026-11-20 10:00:00', TIMESTAMP '2026-11-20 10:05:00',
            'E:/Projects/demo', 'e:/projects/demo', 'main', 'sonnet', NULL,
            FALSE, 1, 0, '1.0', FALSE
        );
        INSERT INTO steps VALUES (
            'v2-st1', 'v2-s1', 'claude', 0, NULL, NULL, FALSE, 'user', 'message',
            TIMESTAMP '2026-11-20 10:00:00', 5, 'hello', 10, 5, 0, 0
        );
        ",
    )
    .unwrap();
    drop(con);

    assert!(!has_provenance_columns(&db_path).unwrap());
    let before = read_counts(&db_path).unwrap();
    let after = migrate_in_place(&db_path).unwrap();
    assert_eq!(before, after);
    assert!(has_provenance_columns(&db_path).unwrap());

    let ro = Connection::open_with_flags(
        &db_path,
        Config::default().access_mode(AccessMode::ReadOnly).unwrap(),
    )
    .unwrap();
    let (src_id, src_kind, ws_orig): (String, String, String) = ro
        .query_row(
            "SELECT source_id, source_kind, workspace_original FROM sessions WHERE session_id = 'v2-s1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(src_id, "local");
    assert_eq!(src_kind, "local");
    assert_eq!(ws_orig, "E:/Projects/demo");
}

#[test]
fn test_cross_machine_path_mapping_additive_sync_and_mcp_source_filters() {
    let tmp = TempDir::new().unwrap();
    let pc_db = tmp.path().join("pc.duckdb");
    let cave_db = tmp.path().join("cave.duckdb");
    let t_pc = Utc::now().naive_utc();
    let t_cave = ts(2026, 12, 1, 14);

    let cfg = ProvenanceConfig {
        local_source_id: Some("pc-desktop".to_string()),
        path_mappings: vec![PathMappingRule {
            source_id: "cave-oci".to_string(),
            agent: None,
            from_prefix: "/home/ubuntu/projects".to_string(),
            to_prefix: "E:/Projects".to_string(),
        }],
        worktree_mappings: Vec::new(),
        remotes: Vec::new(),
    };

    let mut pc_emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "pc-sess-1".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: "E:/logs/pc1.jsonl".to_string(),
                title: Some("PC session".to_string()),
                started_at: Some(t_pc),
                ended_at: Some(t_pc),
                project: Some("E:/Projects/demo".to_string()),
                project_key: Some("e:/projects/demo".to_string()),
                git_branch: Some("main".to_string()),
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
            SessionRow {
                session_id: "pc-local-only".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "E:/logs/pc2.jsonl".to_string(),
                title: Some("Local only".to_string()),
                started_at: Some(t_pc),
                ended_at: Some(t_pc),
                project: Some("E:/Projects/demo".to_string()),
                project_key: Some("e:/projects/demo".to_string()),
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
            },
        ],
        steps: vec![
            StepRow {
                step_id: "pc-st-1".to_string(),
                session_id: "pc-sess-1".to_string(),
                agent: "claude".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(t_pc),
                text_len: 20,
                text: Some("PC edited cross_sym".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(100),
                    output_tokens: Some(40),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                }),
            },
            StepRow {
                step_id: "pc-st-2".to_string(),
                session_id: "pc-local-only".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(t_pc),
                text_len: 10,
                text: Some("local keep".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: "pc-tc-1".to_string(),
            native_call_id: None,
            step_id: "pc-st-1".to_string(),
            session_id: "pc-sess-1".to_string(),
            agent: "claude".to_string(),
            tool_class: "write".to_string(),
            raw_tool: "Edit".to_string(),
            ts: Some(t_pc),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: None,
        }],
        file_touches: vec![FileTouchRow {
            call_id: Some("pc-tc-1".to_string()),
            step_id: Some("pc-st-1".to_string()),
            session_id: "pc-sess-1".to_string(),
            agent: "claude".to_string(),
            path: "E:/Projects/demo/src/lib.rs".to_string(),
            path_key: "e:/projects/demo/src/lib.rs".to_string(),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(t_pc),
        }],
        ..Default::default()
    };
    apply_provenance(&mut pc_emit, &cfg, "pc-desktop", "local");
    load_full(&pc_db, &[pc_emit], false).unwrap();

    let mut cave_emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "cave-sess-1".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/home/ubuntu/.codex/c1.jsonl".to_string(),
                title: Some("Cave session".to_string()),
                started_at: Some(t_cave),
                ended_at: Some(t_cave),
                project: Some("/home/ubuntu/projects/demo".to_string()),
                project_key: Some("/home/ubuntu/projects/demo".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: Some("/home/ubuntu/projects/demo".to_string()),
            },
            SessionRow {
                session_id: "cave-extra-sess".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/home/ubuntu/.codex/c2.jsonl".to_string(),
                title: Some("Cave deleted later".to_string()),
                started_at: Some(t_cave),
                ended_at: Some(t_cave),
                project: Some("/home/ubuntu/projects/demo".to_string()),
                project_key: Some("/home/ubuntu/projects/demo".to_string()),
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
                workspace_original: Some("/home/ubuntu/projects/demo".to_string()),
            },
        ],
        steps: vec![
            StepRow {
                step_id: "cave-st-1".to_string(),
                session_id: "cave-sess-1".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(t_cave),
                text_len: 22,
                text: Some("Cave edited cross_sym".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(300),
                    output_tokens: Some(80),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                }),
            },
            StepRow {
                step_id: "cave-st-2".to_string(),
                session_id: "cave-extra-sess".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(t_cave),
                text_len: 10,
                text: Some("extra cave".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: "cave-tc-1".to_string(),
            native_call_id: None,
            step_id: "cave-st-1".to_string(),
            session_id: "cave-sess-1".to_string(),
            agent: "codex".to_string(),
            tool_class: "write".to_string(),
            raw_tool: "apply_patch".to_string(),
            ts: Some(t_cave),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: None,
        }],
        file_touches: vec![FileTouchRow {
            call_id: Some("cave-tc-1".to_string()),
            step_id: Some("cave-st-1".to_string()),
            session_id: "cave-sess-1".to_string(),
            agent: "codex".to_string(),
            path: "/home/ubuntu/projects/demo/src/lib.rs".to_string(),
            path_key: "/home/ubuntu/projects/demo/src/lib.rs".to_string(),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(t_cave),
        }],
        ..Default::default()
    };
    apply_provenance(&mut cave_emit, &ProvenanceConfig::default(), "cave-oci", "local");
    load_full(&cave_db, &[cave_emit], false).unwrap();

    // First additive pull from cave-oci -> pc-desktop
    let pull1 = sync_pull_additive(&pc_db, &cave_db, &cfg, "cave-oci", false).unwrap();
    assert_eq!(pull1.sessions_added, 2);
    assert_eq!(pull1.sessions_kept_local_only, 2);

    // Delete cave-extra-sess on remote cave-oci & pull again: deletions MUST NOT propagate!
    delete_sessions(&cave_db, &["cave-extra-sess".to_string()]).unwrap();
    let pull2 = sync_pull_additive(&pc_db, &cave_db, &cfg, "cave-oci", false).unwrap();
    assert_eq!(pull2.sessions_added, 0);
    assert_eq!(pull2.sessions_updated, 0);
    assert!(read_counts(&pc_db).unwrap().sessions >= 4);

    // Query through McpService rooted at E:/Projects/demo
    let ctx = HostContext::standalone(tmp.path())
        .unwrap()
        .with_store(Arc::new(LocalDuckDbStore::new(pc_db.clone())))
        .with_roots(Arc::new(ConfigRootRegistry::from_roots(vec![RegisteredRoot {
            id: "demo".to_string(),
            path: "E:/Projects/demo".to_string(),
            label: Some("Demo".to_string()),
            allow_subjects: Vec::new(),
            allow_inferred: true,
        }])));
    let svc = McpService::new(ctx, None);

    // Joined file_history across pc-desktop & cave-oci!
    let fh_both = svc.file_history(&FileHistoryRequest {
        root_id: Some("demo".to_string()),
        path: "src/lib.rs".to_string(),
        ..Default::default()
    });
    assert!(fh_both.ok);
    let touches = fh_both.data.as_ref().unwrap()["touches"].as_array().unwrap();
    assert_eq!(touches.len(), 2);
    let srcs: Vec<&str> = touches.iter().map(|t| t["source_id"].as_str().unwrap()).collect();
    assert!(srcs.contains(&"pc-desktop"));
    assert!(srcs.contains(&"cave-oci"));

    // Filter file_history by source_id
    let fh_cave = svc.file_history(&FileHistoryRequest {
        root_id: Some("demo".to_string()),
        path: "src/lib.rs".to_string(),
        source_id: Some("cave-oci".to_string()),
        ..Default::default()
    });
    assert!(fh_cave.ok);
    let cave_touches = fh_cave.data.as_ref().unwrap()["touches"].as_array().unwrap();
    assert_eq!(cave_touches.len(), 1);
    assert_eq!(cave_touches[0]["source_id"], "cave-oci");

    // Verify list_sessions surfaces source_id & workspace_original + filters cleanly
    let sess_cave = svc.list_sessions(&ListSessionsRequest {
        source_id: Some("cave-oci".to_string()),
        ..Default::default()
    });
    assert!(sess_cave.ok);
    let sarr = sess_cave.data.as_ref().unwrap()["sessions"].as_array().unwrap();
    assert_eq!(sarr.len(), 2);
    assert_eq!(sarr[0]["workspace_original"], "/home/ubuntu/projects/demo");

    // Search filtered by source_id
    let search_pc = svc.search(&SearchRequest {
        query: "cross_sym".to_string(),
        source_id: Some("pc-desktop".to_string()),
        ..Default::default()
    });
    assert!(search_pc.ok);
    let hits = search_pc.data.as_ref().unwrap()["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["source_id"], "pc-desktop");

    // Analytics by_source & stats CLI helper
    let analytics = svc.get_analytics(&AnalyticsRequest::default());
    assert!(analytics.ok);
    let by_source = analytics.data.as_ref().unwrap()["by_source"].as_array().unwrap();
    assert_eq!(by_source.len(), 2);

    let stats = read_source_stats(&pc_db, None, true).unwrap();
    assert_eq!(stats.by_source.len(), 2);
    assert!(!stats.timeline.is_empty());
}

#[test]
fn test_worktree_mappings_explicit_gitdir_and_ephemeral_shape() {
    let tmp = TempDir::new().unwrap();

    // 1. Live `.git` file worktree on disk pointing to main_repo/.git/worktrees/feat-a
    let main_repo = tmp.path().join("main-repo");
    let wt_live = tmp.path().join("wt-live");
    std::fs::create_dir_all(main_repo.join(".git/worktrees/feat-a")).unwrap();
    std::fs::create_dir_all(wt_live.join("src")).unwrap();
    let gitdir_target = main_repo
        .join(".git/worktrees/feat-a")
        .to_string_lossy()
        .replace('\\', "/");
    std::fs::write(wt_live.join(".git"), format!("gitdir: {gitdir_target}\n")).unwrap();

    // 2. Explicit mapping worktree
    let explicit_repo = tmp.path().join("explicit-repo");
    let explicit_wt = tmp.path().join("custom-wt");

    let cfg = ProvenanceConfig {
        local_source_id: Some("pc-desktop".to_string()),
        path_mappings: Vec::new(),
        worktree_mappings: vec![WorktreeMappingRule {
            worktree_prefix: explicit_wt.to_string_lossy().into_owned(),
            repo_root: explicit_repo.to_string_lossy().into_owned(),
        }],
        remotes: Vec::new(),
    };

    let main_repo_norm = main_repo.to_string_lossy().replace('\\', "/");
    let wt_live_norm = wt_live.to_string_lossy().replace('\\', "/");
    let mut emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "wt-s-live".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: "live.jsonl".to_string(),
                title: None,
                started_at: None,
                ended_at: None,
                project: Some(wt_live_norm.clone()),
                project_key: Some(path_key(&wt_live_norm)),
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
            },
            SessionRow {
                session_id: "wt-s-ephem".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "ephem.jsonl".to_string(),
                title: None,
                started_at: None,
                ended_at: None,
                project: Some(format!("{main_repo_norm}/.claude/worktrees/hotfix-1")),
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
            },
        ],
        file_touches: vec![
            FileTouchRow {
                call_id: None,
                step_id: None,
                session_id: "wt-s-live".to_string(),
                agent: "claude".to_string(),
                path: format!("{wt_live_norm}/src/lib.rs"),
                path_key: String::new(),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: None,
            },
            FileTouchRow {
                call_id: None,
                step_id: None,
                session_id: "wt-s-ephem".to_string(),
                agent: "codex".to_string(),
                path: format!("{main_repo_norm}/.claude/worktrees/hotfix-1/src/lib.rs"),
                path_key: String::new(),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: None,
            },
            FileTouchRow {
                call_id: None,
                step_id: None,
                session_id: "wt-s-live".to_string(),
                agent: "claude".to_string(),
                path: format!("{}/src/mod.rs", explicit_wt.to_string_lossy().replace('\\', "/")),
                path_key: String::new(),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: None,
            },
        ],
        ..Default::default()
    };

    apply_provenance(&mut emit, &cfg, "pc-desktop", "local");

    // Ephemeral & live worktree sessions fold to main_repo_norm while preserving workspace_original!
    assert_eq!(emit.sessions.len(), 2);
    assert_eq!(
        path_key(emit.sessions[0].project.as_deref().unwrap()),
        path_key(&main_repo_norm)
    );
    assert_eq!(
        path_key(emit.sessions[0].workspace_original.as_deref().unwrap()),
        path_key(&wt_live_norm)
    );
    assert_eq!(
        path_key(emit.sessions[1].project.as_deref().unwrap()),
        path_key(&main_repo_norm)
    );
    assert!(
        emit.sessions[1]
            .workspace_original
            .as_deref()
            .unwrap()
            .contains(".claude/worktrees/hotfix-1")
    );

    // Both touches fold to identical main-repo path_key so file_history joins them!
    assert_eq!(emit.file_touches[0].path_key, emit.file_touches[1].path_key);
    assert!(emit.file_touches[2]
        .path_key
        .starts_with(&path_key(&explicit_repo.to_string_lossy().replace('\\', "/"))));
}

struct MockRemoteClient {
    seen_paths: Arc<Mutex<Vec<(String, String)>>>,
}

impl RemoteQueryClient for MockRemoteClient {
    fn query_file_history(
        &self,
        remote: &RemoteMachineSpec,
        path: &str,
        _observed_only: bool,
        _limit: usize,
    ) -> anyhow::Result<Vec<FileTouchRecord>> {
        self.seen_paths
            .lock()
            .unwrap()
            .push((remote.source_id.clone(), path.to_string()));
        if remote.source_id == "offline-box" {
            bail!("ssh connection timed out");
        }
        Ok(vec![FileTouchRecord {
            call_id: Some("rem-tc-1".to_string()),
            step_id: Some("rem-st-1".to_string()),
            session_id: "rem-sess-1".to_string(),
            agent: "codex".to_string(),
            source_id: None,
            path: "/home/ubuntu/projects/demo/src/lib.rs".to_string(),
            path_key: "/home/ubuntu/projects/demo/src/lib.rs".to_string(),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some("2026-12-08T10:00:00+00:00".to_string()),
            raw_tool: Some("apply_patch".to_string()),
            tool_class: Some("write".to_string()),
            ok: Some(true),
        }])
    }

    fn query_sessions(
        &self,
        _remote: &RemoteMachineSpec,
        _filter: &SessionFilter,
    ) -> anyhow::Result<Vec<SessionSummaryRecord>> {
        Ok(Vec::new())
    }
}

#[test]
fn test_federated_query_fallback_reverse_maps_and_surfaces_warnings() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("local.duckdb");
    let t_loc = ts(2026, 12, 8, 9);

    let cfg = ProvenanceConfig {
        local_source_id: Some("pc-desktop".to_string()),
        path_mappings: vec![PathMappingRule {
            source_id: "cave-oci".to_string(),
            agent: None,
            from_prefix: "/home/ubuntu/projects".to_string(),
            to_prefix: "E:/Projects".to_string(),
        }],
        worktree_mappings: Vec::new(),
        remotes: vec![
            RemoteMachineSpec {
                source_id: "cave-oci".to_string(),
                ssh_target: "ubuntu@cave".to_string(),
                remote_out_dir: "/home/ubuntu/.agent-graph".to_string(),
                remote_bin: None,
            },
            RemoteMachineSpec {
                source_id: "offline-box".to_string(),
                ssh_target: "ubuntu@offline".to_string(),
                remote_out_dir: "/home/ubuntu/.agent-graph".to_string(),
                remote_bin: None,
            },
        ],
    };

    let local_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "loc-1".to_string(),
            thread_id: None,
            agent: "claude".to_string(),
            source_path: "l.jsonl".to_string(),
            title: None,
            started_at: Some(t_loc),
            ended_at: Some(t_loc),
            project: Some("E:/Projects/demo".to_string()),
            project_key: Some("e:/projects/demo".to_string()),
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("pc-desktop".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: Some("E:/Projects/demo".to_string()),
        }],
        file_touches: vec![FileTouchRow {
            call_id: None,
            step_id: None,
            session_id: "loc-1".to_string(),
            agent: "claude".to_string(),
            path: "E:/Projects/demo/src/lib.rs".to_string(),
            path_key: "e:/projects/demo/src/lib.rs".to_string(),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(t_loc),
        }],
        ..Default::default()
    };
    load_full(&db_path, &[local_emit], false).unwrap();

    let store = LocalDuckDbStore::new(db_path);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let client = MockRemoteClient {
        seen_paths: Arc::clone(&seen),
    };

    let res = federated_file_history(
        &store,
        &cfg,
        &cfg.remotes,
        &client,
        &FileHistoryQuery {
            path_key: "E:/Projects/demo/src/lib.rs".to_string(),
            observed_only: true,
            agent: None,
            source_id: None,
            limit: 50,
        },
    )
    .unwrap();

    // Verify reverse mapping passed native POSIX path to cave-oci
    let recorded = seen.lock().unwrap();
    assert_eq!(recorded[0], ("cave-oci".to_string(), "/home/ubuntu/projects/demo/src/lib.rs".to_string()));

    // Merged partial results from both local + cave-oci, plus warning for offline-box!
    assert_eq!(res.touches.len(), 2);
    assert_eq!(res.warnings.len(), 1);
    assert_eq!(res.warnings[0].source_id, "offline-box");
    assert_eq!(res.warnings[0].status, "unreachable");
}
