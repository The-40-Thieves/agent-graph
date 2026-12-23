use agent_graph_core::Emit;
use agent_graph_core::host::{
    ConfigRootRegistry, FileHistoryQuery, FileTouchRecord, HostContext, LocalDuckDbStore,
    RegisteredRoot, SessionFilter, SessionSummaryRecord, Store,
};
use agent_graph_core::manifest::{
    MANIFEST_VERSION, Manifest, build_plan_with_provenance, manifest_key,
};
use agent_graph_core::mcp_service::{
    AnalyticsRequest, FileHistoryRequest, ListSessionsRequest, McpService, SearchRequest,
};
use agent_graph_core::model::{FileTouchRow, SessionRow, StepRow, TokenUsage, ToolCallRow};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::provenance::{
    DuckLakeConfig, PathMappingRule, ProvenanceConfig, RemoteMachineSpec, RemoteQueryClient,
    SyncPullTransport, WorktreeMappingRule, apply_provenance, federated_file_history,
    federated_list_sessions, pull_remote_db, read_source_stats, redact_ducklake_uri,
    resolve_ducklake_config, sync_ducklake_pull, sync_ducklake_push, sync_pull_additive,
};
use agent_graph_core::store::{
    delete_sessions, has_provenance_columns, load_full, migrate_in_place, read_counts,
};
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
    let local_projects = tmp.path().join("local-projects");
    let local_demo = local_projects.join("demo");
    std::fs::create_dir_all(local_demo.join("src")).unwrap();
    let canonical_projects = std::fs::canonicalize(&local_projects).unwrap();
    let raw_projects = canonical_projects.to_string_lossy().replace('\\', "/");
    let stripped_projects = raw_projects.strip_prefix("//?/").unwrap_or(&raw_projects);
    let local_projects_str =
        normalize_path(Some(stripped_projects)).unwrap_or_else(|| stripped_projects.to_string());
    let local_demo_str = format!("{local_projects_str}/demo");
    let local_demo_key = path_key(&local_demo_str);
    let local_lib_str = format!("{local_demo_str}/src/lib.rs");
    let local_lib_key = path_key(&local_lib_str);

    let pc_db = tmp.path().join("pc.duckdb");
    let remote_db = tmp.path().join("remote.duckdb");
    let t_pc = Utc::now().naive_utc();
    let t_remote = ts(2026, 12, 1, 14);

    let cfg = ProvenanceConfig {
        local_source_id: Some("pc-desktop".to_string()),
        path_mappings: vec![PathMappingRule {
            source_id: "remote-linux".to_string(),
            agent: None,
            from_prefix: "/home/ubuntu/projects".to_string(),
            to_prefix: local_projects_str.clone(),
        }],
        worktree_mappings: Vec::new(),
        remotes: Vec::new(),
        ducklake: None,
    };

    let mut pc_emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "pc-sess-1".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: format!("{local_projects_str}/logs/pc1.jsonl"),
                title: Some("PC session".to_string()),
                started_at: Some(t_pc),
                ended_at: Some(t_pc),
                project: Some(local_demo_str.clone()),
                project_key: Some(local_demo_key.clone()),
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
                source_path: format!("{local_projects_str}/logs/pc2.jsonl"),
                title: Some("Local only".to_string()),
                started_at: Some(t_pc),
                ended_at: Some(t_pc),
                project: Some(local_demo_str.clone()),
                project_key: Some(local_demo_key.clone()),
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
                model: None,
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
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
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
            path: local_lib_str,
            path_key: local_lib_key,
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(t_pc),
            ..Default::default()
        }],
        ..Default::default()
    };
    apply_provenance(&mut pc_emit, &cfg, "pc-desktop", "local");
    load_full(&pc_db, &[pc_emit], false).unwrap();

    let mut remote_emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "remote-sess-1".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/home/ubuntu/.codex/c1.jsonl".to_string(),
                title: Some("Remote session".to_string()),
                started_at: Some(t_remote),
                ended_at: Some(t_remote),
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
                session_id: "remote-extra-sess".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/home/ubuntu/.codex/c2.jsonl".to_string(),
                title: Some("Remote deleted later".to_string()),
                started_at: Some(t_remote),
                ended_at: Some(t_remote),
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
                model: None,
                step_id: "remote-st-1".to_string(),
                session_id: "remote-sess-1".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(t_remote),
                text_len: 23,
                text: Some("Remote edited cross_sym".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(300),
                    output_tokens: Some(80),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
                step_id: "remote-st-2".to_string(),
                session_id: "remote-extra-sess".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(t_remote),
                text_len: 12,
                text: Some("extra remote".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: "remote-tc-1".to_string(),
            native_call_id: None,
            step_id: "remote-st-1".to_string(),
            session_id: "remote-sess-1".to_string(),
            agent: "codex".to_string(),
            tool_class: "write".to_string(),
            raw_tool: "apply_patch".to_string(),
            ts: Some(t_remote),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: None,
        }],
        file_touches: vec![FileTouchRow {
            call_id: Some("remote-tc-1".to_string()),
            step_id: Some("remote-st-1".to_string()),
            session_id: "remote-sess-1".to_string(),
            agent: "codex".to_string(),
            path: "/home/ubuntu/projects/demo/src/lib.rs".to_string(),
            path_key: "/home/ubuntu/projects/demo/src/lib.rs".to_string(),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(t_remote),
            ..Default::default()
        }],
        ..Default::default()
    };
    apply_provenance(
        &mut remote_emit,
        &ProvenanceConfig::default(),
        "remote-linux",
        "local",
    );
    load_full(&remote_db, &[remote_emit], false).unwrap();

    // First additive pull from remote-linux -> pc-desktop
    let pull1 = sync_pull_additive(&pc_db, &remote_db, &cfg, "remote-linux", false).unwrap();
    assert_eq!(pull1.sessions_added, 2);
    assert_eq!(pull1.sessions_kept_local_only, 2);

    // Delete remote-extra-sess on remote-linux & pull again: deletions MUST NOT propagate!
    delete_sessions(&remote_db, &["remote-extra-sess".to_string()]).unwrap();
    let pull2 = sync_pull_additive(&pc_db, &remote_db, &cfg, "remote-linux", false).unwrap();
    assert_eq!(pull2.sessions_added, 0);
    assert_eq!(pull2.sessions_updated, 0);
    assert!(read_counts(&pc_db).unwrap().sessions >= 4);

    // Query through McpService rooted at local_demo_str
    let ctx = HostContext::standalone(tmp.path())
        .unwrap()
        .with_store(Arc::new(LocalDuckDbStore::new(pc_db.clone())))
        .with_roots(Arc::new(ConfigRootRegistry::from_roots(vec![
            RegisteredRoot {
                id: "demo".to_string(),
                path: local_demo_str,
                label: Some("Demo".to_string()),
                allow_subjects: Vec::new(),
                allow_inferred: true,
            },
        ])));
    let svc = McpService::new(ctx, None);

    // Joined file_history across pc-desktop & remote-linux!
    let fh_both = svc.file_history(&FileHistoryRequest {
        root_id: Some("demo".to_string()),
        path: "src/lib.rs".to_string(),
        ..Default::default()
    });
    assert!(fh_both.ok);
    let touches = fh_both.data.as_ref().unwrap()["touches"]
        .as_array()
        .unwrap();
    assert_eq!(touches.len(), 2);
    let srcs: Vec<&str> = touches
        .iter()
        .map(|t| t["source_id"].as_str().unwrap())
        .collect();
    assert!(srcs.contains(&"pc-desktop"));
    assert!(srcs.contains(&"remote-linux"));

    // Filter file_history by source_id
    let fh_remote = svc.file_history(&FileHistoryRequest {
        root_id: Some("demo".to_string()),
        path: "src/lib.rs".to_string(),
        source_id: Some("remote-linux".to_string()),
        ..Default::default()
    });
    assert!(fh_remote.ok);
    let remote_touches = fh_remote.data.as_ref().unwrap()["touches"]
        .as_array()
        .unwrap();
    assert_eq!(remote_touches.len(), 1);
    assert_eq!(remote_touches[0]["source_id"], "remote-linux");

    // Verify list_sessions surfaces source_id & workspace_original + filters cleanly
    let sess_remote = svc.list_sessions(&ListSessionsRequest {
        source_id: Some("remote-linux".to_string()),
        ..Default::default()
    });
    assert!(sess_remote.ok);
    let sarr = sess_remote.data.as_ref().unwrap()["sessions"]
        .as_array()
        .unwrap();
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
    let by_source = analytics.data.as_ref().unwrap()["by_source"]
        .as_array()
        .unwrap();
    assert_eq!(by_source.len(), 2);

    let stats = read_source_stats(&pc_db, None, true).unwrap();
    assert_eq!(stats.by_source.len(), 2);
    assert!(!stats.timeline.is_empty());
}

#[test]
fn test_worktree_mappings_explicit_gitdir_and_ephemeral_shape() {
    let tmp = TempDir::new().unwrap();
    let canon_tmp = std::fs::canonicalize(tmp.path()).unwrap();
    let tmp_root_str = canon_tmp.to_string_lossy();
    let tmp_root =
        std::path::PathBuf::from(tmp_root_str.strip_prefix(r"\\?\").unwrap_or(&tmp_root_str));

    // 1. Live `.git` file worktree on disk pointing to main_repo/.git/worktrees/feat-a
    let main_repo = tmp_root.join("main-repo");
    let wt_live = tmp_root.join("wt-live");
    std::fs::create_dir_all(main_repo.join(".git/worktrees/feat-a")).unwrap();
    std::fs::create_dir_all(wt_live.join("src")).unwrap();
    let gitdir_target = main_repo
        .join(".git/worktrees/feat-a")
        .to_string_lossy()
        .replace('\\', "/");
    std::fs::write(wt_live.join(".git"), format!("gitdir: {gitdir_target}\n")).unwrap();

    // 2. Explicit mapping worktree
    let explicit_repo = tmp_root.join("explicit-repo");
    let explicit_wt = tmp_root.join("custom-wt");

    let cfg = ProvenanceConfig {
        local_source_id: Some("pc-desktop".to_string()),
        path_mappings: Vec::new(),
        worktree_mappings: vec![WorktreeMappingRule {
            worktree_prefix: explicit_wt.to_string_lossy().into_owned(),
            repo_root: explicit_repo.to_string_lossy().into_owned(),
        }],
        remotes: Vec::new(),
        ducklake: None,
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
                ..Default::default()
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
                ..Default::default()
            },
            FileTouchRow {
                call_id: None,
                step_id: None,
                session_id: "wt-s-live".to_string(),
                agent: "claude".to_string(),
                path: format!(
                    "{}/src/mod.rs",
                    explicit_wt.to_string_lossy().replace('\\', "/")
                ),
                path_key: String::new(),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: None,
                ..Default::default()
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
    assert!(emit.file_touches[2].path_key.starts_with(&path_key(
        &explicit_repo.to_string_lossy().replace('\\', "/")
    )));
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
            source_id: "remote-linux".to_string(),
            agent: None,
            from_prefix: "/home/ubuntu/projects".to_string(),
            to_prefix: "E:/Projects".to_string(),
        }],
        worktree_mappings: Vec::new(),
        remotes: vec![
            RemoteMachineSpec {
                source_id: "remote-linux".to_string(),
                ssh_target: "ubuntu@remote-linux".to_string(),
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
        ducklake: None,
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
            ..Default::default()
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

    // Verify reverse mapping passed native POSIX path to remote-linux
    let recorded = seen.lock().unwrap();
    assert_eq!(
        recorded[0],
        (
            "remote-linux".to_string(),
            "/home/ubuntu/projects/demo/src/lib.rs".to_string()
        )
    );

    // Merged partial results from both local + remote-linux, plus warning for offline-box!
    assert_eq!(res.touches.len(), 2);
    assert_eq!(res.warnings.len(), 1);
    assert_eq!(res.warnings[0].source_id, "offline-box");
    assert_eq!(res.warnings[0].status, "unreachable");
}

#[test]
fn test_multi_hop_pull_preserves_original_canonical_source_id() {
    let tmp = TempDir::new().unwrap();
    let db_b = tmp.path().join("hub-b.duckdb");
    let db_a = tmp.path().join("dest-a.duckdb");
    let t1 = ts(2026, 12, 8, 8);

    // Hub B contains:
    // - sess-c already pulled from machine-c (`source_id = "mac-c"`)
    // - sess-b extracted locally on B (`source_id = "local"` or untagged)
    let emit_b = Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-c".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: "c.jsonl".to_string(),
                title: Some("From Mac C".to_string()),
                started_at: Some(t1),
                ended_at: Some(t1),
                project: Some("/Volumes/hub/app".to_string()),
                project_key: Some("/volumes/hub/app".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("mac-c".to_string()),
                source_kind: Some("remote".to_string()),
                workspace_original: Some("/Users/mac/src/app".to_string()),
            },
            SessionRow {
                session_id: "sess-b".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "b.jsonl".to_string(),
                title: Some("From Hub B".to_string()),
                started_at: Some(t1),
                ended_at: Some(t1),
                project: Some("/home/ubuntu/src/app".to_string()),
                project_key: Some("/home/ubuntu/src/app".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("local".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: Some("/home/ubuntu/src/app".to_string()),
            },
        ],
        steps: vec![
            StepRow {
                model: None,
                step_id: "c-st-1".to_string(),
                session_id: "sess-c".to_string(),
                agent: "claude".to_string(),
                seq: 1,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "user_message".to_string(),
                ts: Some(t1),
                text_len: 5,
                text: Some("hello".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "b-st-1".to_string(),
                session_id: "sess-b".to_string(),
                agent: "codex".to_string(),
                seq: 1,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "user_message".to_string(),
                ts: Some(t1),
                text_len: 5,
                text: Some("world".to_string()),
                usage: None,
            },
        ],
        file_touches: vec![FileTouchRow {
            call_id: None,
            step_id: Some("c-st-1".to_string()),
            session_id: "sess-c".to_string(),
            agent: "claude".to_string(),
            path: "/Users/mac/src/app/lib.rs".to_string(),
            path_key: "/users/mac/src/app/lib.rs".to_string(),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(t1),
            ..Default::default()
        }],
        ..Default::default()
    };
    load_full(&db_b, &[emit_b], false).unwrap();

    // Destination A pulls from hub-b with mac-c rule distinct from hub-b rule.
    let cfg = ProvenanceConfig {
        local_source_id: Some("pc-a".to_string()),
        path_mappings: vec![
            PathMappingRule {
                source_id: "mac-c".to_string(),
                agent: None,
                from_prefix: "/Users/mac/src".to_string(),
                to_prefix: "E:/Projects".to_string(),
            },
            PathMappingRule {
                source_id: "hub-b".to_string(),
                agent: None,
                from_prefix: "/home/ubuntu/src".to_string(),
                to_prefix: "E:/HubMapped".to_string(),
            },
        ],
        worktree_mappings: Vec::new(),
        remotes: Vec::new(),
        ducklake: None,
    };

    let rep = sync_pull_additive(&db_a, &db_b, &cfg, "hub-b", false).unwrap();
    assert_eq!(rep.sessions_added, 2);

    let store_a = LocalDuckDbStore::new(db_a);
    let sess_c = store_a.get_session("sess-c").unwrap().unwrap();
    assert_eq!(sess_c.source_id.as_deref(), Some("mac-c"));
    assert_eq!(sess_c.project.as_deref(), Some("E:/Projects/app"));
    assert_eq!(
        sess_c.workspace_original.as_deref(),
        Some("/Users/mac/src/app")
    );

    let sess_b = store_a.get_session("sess-b").unwrap().unwrap();
    assert_eq!(sess_b.source_id.as_deref(), Some("hub-b"));
    assert_eq!(sess_b.project.as_deref(), Some("E:/HubMapped/app"));
}

struct SessionFilteringMockClient;

impl RemoteQueryClient for SessionFilteringMockClient {
    fn query_file_history(
        &self,
        _remote: &RemoteMachineSpec,
        _path: &str,
        _observed_only: bool,
        _limit: usize,
    ) -> anyhow::Result<Vec<FileTouchRecord>> {
        Ok(Vec::new())
    }

    fn query_sessions(
        &self,
        remote: &RemoteMachineSpec,
        filter: &SessionFilter,
    ) -> anyhow::Result<Vec<SessionSummaryRecord>> {
        // Return an unrelated newer session plus a matching session even when `project_prefix`
        // would not match raw remote coordinates prior to mapping.
        assert!(filter.project_prefix.is_none());
        Ok(vec![
            SessionSummaryRecord {
                session_id: "rem-unrelated-newer".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: "/home/ubuntu/.claude/u1.jsonl".to_string(),
                title: Some("Other repo".to_string()),
                started_at: Some("2026-12-08T12:00:00+00:00".to_string()),
                ended_at: Some("2026-12-08T12:00:00+00:00".to_string()),
                project: Some("/home/ubuntu/projects/unrelated".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 2,
                n_tool_calls: 0,
                source_pruned: false,
                source_id: Some(remote.source_id.clone()),
                source_kind: Some("remote".to_string()),
                workspace_original: Some("/home/ubuntu/projects/unrelated".to_string()),
            },
            SessionSummaryRecord {
                session_id: "rem-matching-app".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/home/ubuntu/.codex/d1.jsonl".to_string(),
                title: Some("Target repo".to_string()),
                started_at: Some("2026-12-08T11:00:00+00:00".to_string()),
                ended_at: Some("2026-12-08T11:00:00+00:00".to_string()),
                project: Some("/home/ubuntu/projects/demo".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 3,
                n_tool_calls: 1,
                source_pruned: false,
                source_id: Some(remote.source_id.clone()),
                source_kind: Some("remote".to_string()),
                workspace_original: Some("/home/ubuntu/projects/demo".to_string()),
            },
        ])
    }
}

#[test]
fn test_federated_list_sessions_enforces_project_prefix_post_mapping() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("local.duckdb");
    let t_loc = ts(2026, 12, 8, 9);
    let local_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "loc-demo".to_string(),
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
        ..Default::default()
    };
    load_full(&db_path, &[local_emit], false).unwrap();

    let cfg = ProvenanceConfig {
        local_source_id: Some("pc-desktop".to_string()),
        path_mappings: vec![PathMappingRule {
            source_id: "remote-linux".to_string(),
            agent: None,
            from_prefix: "/home/ubuntu/projects".to_string(),
            to_prefix: "E:/Projects".to_string(),
        }],
        worktree_mappings: Vec::new(),
        remotes: vec![RemoteMachineSpec {
            source_id: "remote-linux".to_string(),
            ssh_target: "ubuntu@remote-linux".to_string(),
            remote_out_dir: "/home/ubuntu/.agent-graph".to_string(),
            remote_bin: None,
        }],
        ducklake: None,
    };
    let store = LocalDuckDbStore::new(db_path);
    let res = federated_list_sessions(
        &store,
        &cfg,
        &cfg.remotes,
        &SessionFilteringMockClient,
        &SessionFilter {
            project_prefix: Some("E:/Projects/demo".to_string()),
            agent: None,
            source_id: None,
            include_subagents: false,
            include_pruned: false,
            limit: 10,
            offset: 0,
        },
    )
    .unwrap();

    let ids: Vec<&str> = res.sessions.iter().map(|s| s.session_id.as_str()).collect();
    assert_eq!(ids, vec!["rem-matching-app", "loc-demo"]);
    assert_eq!(res.sessions[0].project.as_deref(), Some("E:/Projects/demo"));
}

#[test]
fn test_incremental_plan_invalidates_when_provenance_settings_change() {
    let tmp = TempDir::new().unwrap();
    let claude_root = tmp.path().join("claude_code");
    let proj_dir = claude_root.join("projects/proj-a");
    std::fs::create_dir_all(&proj_dir).unwrap();
    let file = proj_dir.join("s1.jsonl");
    std::fs::write(&file, "{}\n").unwrap();

    let mut roots = std::collections::BTreeMap::new();
    roots.insert("claude_code".to_string(), claude_root);
    let agents = vec!["claude_code".to_string()];

    let cfg1 = ProvenanceConfig {
        local_source_id: Some("laptop-1".to_string()),
        ..Default::default()
    };
    let fp1 = cfg1.fingerprint("laptop-1");

    let mut files = std::collections::BTreeMap::new();
    let meta = std::fs::metadata(&file).unwrap();
    files.insert(
        manifest_key(&file),
        agent_graph_core::manifest::FileEntry {
            agent: "claude".to_string(),
            size: meta.len(),
            mtime_ns: 0,
            sessions: vec!["s1".to_string()],
            dep_token: None,
            pruned: None,
            pruned_at: None,
        },
    );
    let mut man = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        schema_fingerprint: "fp1".to_string(),
        derivation_version: 2,
        provenance_fingerprint: Some(fp1.clone()),
        built_at: "2026-12-08T00:00:00Z".to_string(),
        files,
        ..Manifest::default()
    };

    // Matching provenance fingerprint keeps incremental plan (no full rebuild triggered for provenance).
    let same_plan = build_plan_with_provenance(
        &agents,
        &roots,
        true,
        true,
        Some(&man),
        "redacted",
        "fp1",
        2,
        Some(&fp1),
        None,
    );
    assert!(!same_plan.full);

    // Changing --source-id or path_mappings triggers full rebuild with explicit provenance reason.
    man.files.get_mut(&manifest_key(&file)).unwrap().mtime_ns =
        agent_graph_core::manifest::stat_entry(&file).unwrap().1;
    let same_after_mtime = build_plan_with_provenance(
        &agents,
        &roots,
        true,
        true,
        Some(&man),
        "redacted",
        "fp1",
        2,
        Some(&fp1),
        None,
    );
    assert!(!same_after_mtime.full);
    assert_eq!(same_after_mtime.unchanged, 1);

    let cfg2 = ProvenanceConfig {
        local_source_id: Some("desktop-renamed".to_string()),
        ..Default::default()
    };
    let fp2 = cfg2.fingerprint("desktop-renamed");
    let invalidated_plan = build_plan_with_provenance(
        &agents,
        &roots,
        true,
        true,
        Some(&man),
        "redacted",
        "fp1",
        2,
        Some(&fp2),
        None,
    );
    assert!(invalidated_plan.full);
    assert_eq!(invalidated_plan.reason, "provenance settings changed");
}

#[test]
fn test_pull_remote_db_local_copy_and_auto_local_fallback() {
    let tmp = TempDir::new().unwrap();
    let remote_out = tmp.path().join("remote-share");
    let local_db = tmp.path().join("local.duckdb");
    let staging = tmp.path().join("staging");
    std::fs::create_dir_all(&remote_out).unwrap();

    let remote_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "rem-share-1".to_string(),
            thread_id: None,
            agent: "codex".to_string(),
            source_path: "/remote/cx.jsonl".to_string(),
            title: Some("Remote share session".to_string()),
            started_at: Some(ts(2026, 12, 8, 10)),
            ended_at: Some(ts(2026, 12, 8, 11)),
            project: Some("/home/dev/app".to_string()),
            project_key: Some("/home/dev/app".to_string()),
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("workstation-b".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        ..Default::default()
    };
    load_full(&remote_out.join("agentgraph.duckdb"), &[remote_emit], false).unwrap();

    // Auto with "local" ssh_target resolves directly to LocalCopy (cross-OS Windows/UNC safe).
    let remote_auto = RemoteMachineSpec {
        source_id: "workstation-b".to_string(),
        ssh_target: "local".to_string(),
        remote_out_dir: remote_out.to_string_lossy().into_owned(),
        remote_bin: None,
    };
    let pulled = pull_remote_db(&remote_auto, &staging, 10, SyncPullTransport::Auto).unwrap();
    assert_eq!(pulled.transport_used, SyncPullTransport::LocalCopy);
    assert!(pulled.local_copy.is_file());

    // Explicit LocalCopy even with non-empty ssh_target works cleanly for mounted/UNC shares.
    let remote_explicit = RemoteMachineSpec {
        source_id: "workstation-b".to_string(),
        ssh_target: "user@remote-host".to_string(),
        remote_out_dir: remote_out.to_string_lossy().into_owned(),
        remote_bin: None,
    };
    let pulled_explicit =
        pull_remote_db(&remote_explicit, &staging, 10, SyncPullTransport::LocalCopy).unwrap();
    assert_eq!(pulled_explicit.transport_used, SyncPullTransport::LocalCopy);

    let cfg = ProvenanceConfig {
        local_source_id: Some("desktop-a".to_string()),
        ..Default::default()
    };
    let report = sync_pull_additive(
        &local_db,
        &pulled_explicit.local_copy,
        &cfg,
        "workstation-b",
        false,
    )
    .unwrap();
    assert_eq!(report.sessions_added, 1);
}

#[test]
fn test_pull_remote_db_rejects_unsafe_inputs() {
    let tmp = TempDir::new().unwrap();
    let bad_source = RemoteMachineSpec {
        source_id: "../escape".to_string(),
        ssh_target: "local".to_string(),
        remote_out_dir: tmp.path().to_string_lossy().into_owned(),
        remote_bin: None,
    };
    let err = pull_remote_db(&bad_source, tmp.path(), 5, SyncPullTransport::Auto).unwrap_err();
    assert!(err.to_string().contains("invalid source_id"));

    let bad_ssh = RemoteMachineSpec {
        source_id: "node-1".to_string(),
        ssh_target: "-oProxyCommand=id".to_string(),
        remote_out_dir: "/tmp/out".to_string(),
        remote_bin: None,
    };
    let err = pull_remote_db(&bad_ssh, tmp.path(), 5, SyncPullTransport::Scp).unwrap_err();
    assert!(err.to_string().contains("invalid ssh_target"));

    let bad_dir = RemoteMachineSpec {
        source_id: "node-1".to_string(),
        ssh_target: "user@example.invalid".to_string(),
        remote_out_dir: "/tmp/out;id".to_string(),
        remote_bin: None,
    };
    let err = pull_remote_db(&bad_dir, tmp.path(), 5, SyncPullTransport::Scp).unwrap_err();
    assert!(
        err.to_string()
            .contains("invalid remote_out_dir for SSH transport")
    );
}

#[test]
fn test_ducklake_config_validation_redaction_and_dry_run_push_pull() {
    let redacted = redact_ducklake_uri(
        "ducklake:postgres:postgresql://svc_user:sup3rS3cret!@db.example.invalid:5432/lake?password=inline_pw_val",
    );
    assert!(!redacted.contains("sup3rS3cret!"));
    assert!(!redacted.contains("inline_pw_val"));
    assert!(redacted.contains("REDACTED"));
    assert!(redacted.contains("password=<REDACTED>"));

    let libpq_single = redact_ducklake_uri(
        "ducklake:postgres:host=db.example.invalid dbname=lake user=svc password='short secret' sslmode=require",
    );
    assert!(!libpq_single.contains("short secret"));
    assert!(libpq_single.contains("password=<REDACTED>"));
    assert!(libpq_single.contains("sslmode=require"));

    let libpq_double = redact_ducklake_uri(
        r#"ducklake:postgres:host=db.example.invalid user=svc password="dbl \"secret\" tail" sslmode=require"#,
    );
    assert!(!libpq_double.contains("secret"));
    assert!(!libpq_double.contains("tail"));
    assert!(libpq_double.contains("password=<REDACTED>"));
    assert!(libpq_double.contains("sslmode=require"));

    let prov = ProvenanceConfig {
        local_source_id: Some("node-a".to_string()),
        ducklake: Some(DuckLakeConfig {
            catalog_uri: "postgres:postgresql://u:secret99@db.example.invalid/lake".to_string(),
            data_path: "s3://example-bucket/lake-data".to_string(),
            schema: Some("team_lake".to_string()),
            read_only: false,
        }),
        ..Default::default()
    };
    let resolved = resolve_ducklake_config(&prov, None, None, None, false).unwrap();
    assert_eq!(resolved.schema.as_deref(), Some("team_lake"));

    let tmp = TempDir::new().unwrap();
    let local_db = tmp.path().join("local.duckdb");
    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "dl-s1".to_string(),
                thread_id: None,
                agent: "claude_code".to_string(),
                source_path: "dl1.jsonl".to_string(),
                title: Some("Local session".to_string()),
                started_at: Some(ts(2026, 12, 8, 9)),
                ended_at: Some(ts(2026, 12, 8, 9)),
                project: Some("/workspace/repo".to_string()),
                project_key: Some("/workspace/repo".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("node-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: Some("/workspace/repo".to_string()),
            },
            SessionRow {
                session_id: "dl-s2".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "dl2.jsonl".to_string(),
                title: Some("Other node session".to_string()),
                started_at: Some(ts(2026, 12, 8, 10)),
                ended_at: Some(ts(2026, 12, 8, 10)),
                project: Some("/workspace/repo".to_string()),
                project_key: Some("/workspace/repo".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("node-b".to_string()),
                source_kind: Some("remote".to_string()),
                workspace_original: Some("/workspace/repo".to_string()),
            },
        ],
        steps: vec![StepRow {
            model: None,
            step_id: "dl-s1:0".to_string(),
            session_id: "dl-s1".to_string(),
            agent: "claude_code".to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "user".to_string(),
            ts: Some(ts(2026, 12, 8, 9)),
            text_len: 4,
            text: Some("ping".to_string()),
            usage: None,
        }],
        ..Default::default()
    };
    load_full(&local_db, &[emit], false).unwrap();

    // Dry-run push scopes cleanly by source_id and redacts secrets.
    let push_rep = sync_ducklake_push(&local_db, &resolved, Some("node-a"), true).unwrap();
    assert!(push_rep.dry_run);
    assert_eq!(push_rep.direction, "push");
    assert_eq!(push_rep.sessions_synced, 1);
    assert_eq!(push_rep.steps_synced, 1);
    assert_eq!(push_rep.dry_run_scope.as_deref(), Some("local_inventory"));
    assert!(!push_rep.catalog_uri_redacted.contains("secret99"));
    assert_eq!(push_rep.schema, "team_lake");

    // Dry-run pull works offline and redacts credentials.
    let pull_rep = sync_ducklake_pull(&local_db, &resolved, &prov, None, true).unwrap();
    assert!(pull_rep.dry_run);
    assert_eq!(pull_rep.direction, "pull");
    assert_eq!(pull_rep.dry_run_scope.as_deref(), Some("offline_skipped"));
    assert!(!pull_rep.catalog_uri_redacted.contains("secret99"));

    // Read-only DuckLake config rejects push; invalid schema identifier is rejected.
    let ro_cfg = DuckLakeConfig {
        read_only: true,
        ..resolved.clone()
    };
    let ro_err = sync_ducklake_push(&local_db, &ro_cfg, None, true).unwrap_err();
    assert!(ro_err.to_string().contains("read_only"));

    let bad_schema = DuckLakeConfig {
        schema: Some("main; DROP TABLE sessions".to_string()),
        ..resolved
    };
    let schema_err = sync_ducklake_pull(&local_db, &bad_schema, &prov, None, true).unwrap_err();
    assert!(
        schema_err
            .to_string()
            .contains("invalid ducklake SQL schema identifier")
    );
}

/// A session on `claude-opus-4-1` whose second step ran on `openai/gpt-5`.
fn mixed_model_lake_emit() -> Emit {
    let at = ts(2026, 12, 22, 12);
    let step = |seq: i64, model: Option<&str>| StepRow {
        model: model.map(ToString::to_string),
        step_id: format!("dl-mixed:{seq}"),
        session_id: "dl-mixed".to_string(),
        agent: "claude_code".to_string(),
        seq,
        prev_step_id: None,
        native_id: None,
        replay: false,
        role: "assistant".to_string(),
        kind: "assistant".to_string(),
        ts: Some(at),
        text_len: 2,
        text: Some("ok".to_string()),
        usage: Some(TokenUsage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(0),
            cache_write_tokens: None,
            cache_read_tokens: None,
            cost_usd: None,
            cost_source: None,
        }),
    };
    Emit {
        sessions: vec![SessionRow {
            session_id: "dl-mixed".to_string(),
            thread_id: None,
            agent: "claude_code".to_string(),
            source_path: "mixed.jsonl".to_string(),
            title: None,
            started_at: Some(at),
            ended_at: Some(at),
            project: Some("/workspace/repo".to_string()),
            project_key: Some("/workspace/repo".to_string()),
            git_branch: None,
            model: Some("claude-opus-4-1".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("node-a".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: Some("/workspace/repo".to_string()),
        }],
        steps: vec![step(0, None), step(1, Some("openai/gpt-5"))],
        ..Default::default()
    }
}

fn local_lake(tmp: &TempDir) -> DuckLakeConfig {
    let path = |name: &str| tmp.path().join(name).to_string_lossy().replace('\\', "/");
    std::fs::create_dir_all(tmp.path().join("lake-data")).unwrap();
    DuckLakeConfig {
        catalog_uri: path("catalog.ducklake"),
        data_path: format!("{}/", path("lake-data")),
        schema: Some("team_lake".to_string()),
        read_only: false,
    }
}

fn step_models(db: &std::path::Path) -> Vec<(String, Option<String>)> {
    let con = Connection::open_with_flags(
        db,
        Config::default().access_mode(AccessMode::ReadOnly).unwrap(),
    )
    .unwrap();
    let mut stmt = con
        .prepare("SELECT step_id, model FROM steps WHERE session_id = 'dl-mixed' ORDER BY seq")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Price `db`'s steps with the default catalog and return each step's cost.
fn step_costs(db: &std::path::Path, out_dir: &std::path::Path) -> Vec<f64> {
    agent_graph_core::analytics::backfill_step_costs(db, Some(out_dir)).unwrap();
    let con = Connection::open_with_flags(
        db,
        Config::default().access_mode(AccessMode::ReadOnly).unwrap(),
    )
    .unwrap();
    let mut stmt = con
        .prepare("SELECT cost_usd FROM steps WHERE session_id = 'dl-mixed' ORDER BY seq")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, Option<f64>>(0))
        .unwrap()
        .map(|c| c.unwrap().expect("step left unpriced"))
        .collect()
}

fn expected_models() -> Vec<(String, Option<String>)> {
    vec![
        ("dl-mixed:0".to_string(), None),
        ("dl-mixed:1".to_string(), Some("openai/gpt-5".to_string())),
    ]
}

// These two run a real DuckLake round trip against a local catalog. DuckDB
// downloads the ducklake extension on first use, so they are opt-in. Run them
// in a release build: on Windows the downloaded (release) extension aborts a
// debug build of the bundled DuckDB as it loads.
// `cargo test --release -p agent-graph-core --test provenance_and_sync -- --ignored ducklake`.
#[test]
#[ignore = "downloads the DuckDB ducklake extension"]
fn ducklake_round_trip_keeps_each_steps_own_model() {
    let tmp = TempDir::new().unwrap();
    let lake = local_lake(&tmp);
    let prov = ProvenanceConfig {
        local_source_id: Some("node-a".to_string()),
        ..Default::default()
    };

    let node_a = tmp.path().join("node-a.duckdb");
    load_full(&node_a, &[mixed_model_lake_emit()], false).unwrap();
    let pushed = sync_ducklake_push(&node_a, &lake, None, false).unwrap();
    assert_eq!(pushed.steps_synced, 2);

    let node_b = tmp.path().join("node-b.duckdb");
    let pulled = sync_ducklake_pull(&node_b, &lake, &prov, None, false).unwrap();
    assert_eq!(pulled.steps_synced, 2);
    assert_eq!(step_models(&node_b), expected_models());

    // The pulled steps price as they do on the machine that pushed them: the
    // NULL step at the session's model, the other at its own.
    let prices = tmp.path().join("prices");
    std::fs::create_dir_all(&prices).unwrap();
    let local = step_costs(&node_a, &prices);
    let pulled = step_costs(&node_b, &prices);
    assert_eq!(local, pulled);
    assert!(
        (pulled[0] - pulled[1]).abs() > 1e-9,
        "the gpt-5 step was priced at the session's model: {pulled:?}"
    );
}

#[test]
#[ignore = "downloads the DuckDB ducklake extension"]
fn ducklake_push_adds_the_model_column_to_an_older_lake() {
    let tmp = TempDir::new().unwrap();
    let lake = local_lake(&tmp);

    // A lake whose steps table predates the model column.
    {
        let con = Connection::open_in_memory().unwrap();
        con.execute_batch(&format!(
            "INSTALL ducklake; LOAD ducklake;
             ATTACH 'ducklake:{}' AS lake (DATA_PATH '{}');
             CREATE SCHEMA lake.team_lake;
             CREATE TABLE lake.team_lake.steps (
                 step_id VARCHAR, session_id VARCHAR, agent VARCHAR, seq BIGINT,
                 prev_step_id VARCHAR, native_id VARCHAR, replay BOOLEAN, role VARCHAR,
                 kind VARCHAR, ts TIMESTAMP, text_len BIGINT, text VARCHAR,
                 input_tokens BIGINT, output_tokens BIGINT, cache_write_tokens BIGINT,
                 cache_read_tokens BIGINT, cost_usd DOUBLE, cost_source VARCHAR
             );
             DETACH lake;",
            lake.catalog_uri, lake.data_path
        ))
        .unwrap();
    }

    let node_a = tmp.path().join("node-a.duckdb");
    load_full(&node_a, &[mixed_model_lake_emit()], false).unwrap();
    sync_ducklake_push(&node_a, &lake, None, false).unwrap();

    let node_b = tmp.path().join("node-b.duckdb");
    let prov = ProvenanceConfig::default();
    sync_ducklake_pull(&node_b, &lake, &prov, None, false).unwrap();
    assert_eq!(step_models(&node_b), expected_models());
}
