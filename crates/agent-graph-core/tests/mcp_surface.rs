use agent_graph_core::git_anchor::{
    AttributedLineRange, GIT_NOTES_REF, GitNotePayload, GitNoteSessionEntry,
};
use agent_graph_core::git_hooks::sign_git_note_payload;
use agent_graph_core::host::{
    ConfigRootRegistry, Ed25519Signer, EvidencePack, HostContext, Identity, LocalDuckDbStore,
    LocalIdentity, LocalWriterIdentity, NoopEmbedder, RegisteredRoot, StaticKeyIdentity,
    StaticKeySpec, verify_evidence_pack,
};
use agent_graph_core::inventory::{LessonLifecycleState, set_lesson_state};
use agent_graph_core::manifest::{MANIFEST_VERSION, Manifest, write_manifest};
use agent_graph_core::mcp_service::{
    AnalyticsRequest, BlameRequest, BriefRequest, BudgetOptions, DescribeSurfaceRequest,
    DiscoverRequest, FileHistoryRequest, GetMemoryRequest, GetSessionRequest, GraphStatusRequest,
    HandoffRequest, LessonsRequest, ListProjectsRequest, ListSessionsRequest, McpPackRequest,
    McpService, SearchRequest, TrustTier, VerifyPrRequest, compute_trust_tier,
};
use agent_graph_core::model::{
    DERIVATION_VERSION, FileTouchRow, SessionRow, StepRow, TokenUsage, ToolCallRow,
};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::store::{current_fingerprint, load_full};
use agent_graph_core::{Emit, TextMode};
use chrono::{Duration, NaiveDateTime, Utc};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

const SYNTHETIC_TOKEN_BODY: &str = "tok_test_fixture_9876543210abcdef";

fn synthetic_secret() -> String {
    format!("Bearer {SYNTHETIC_TOKEN_BODY}")
}

fn ts_ago(days: i64, secs: i64) -> NaiveDateTime {
    (Utc::now() - Duration::days(days) + Duration::seconds(secs)).naive_utc()
}

fn seed_workspace_and_db(
    tmp: &Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let out_dir = tmp.join("ag_out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let repo_a = tmp.join("repo");
    let repo_a2 = tmp.join("repo2"); // prefix trap!
    std::fs::create_dir_all(repo_a.join("src")).unwrap();
    std::fs::create_dir_all(repo_a.join(".claude/memory")).unwrap();
    std::fs::create_dir_all(repo_a2.join("src")).unwrap();

    let secret = synthetic_secret();
    std::fs::write(
        repo_a.join("AGENTS.md"),
        format!("# Repo A Rules\nNever leak header {secret}\n"),
    )
    .unwrap();
    std::fs::write(
        repo_a.join(".claude/memory/notes.md"),
        "Remember: keep MCP root isolation strict.",
    )
    .unwrap();
    std::fs::write(repo_a2.join("AGENTS.md"), "# Repo2 Secret Rules\n").unwrap();

    let proj_a = normalize_path(Some(&repo_a.to_string_lossy())).unwrap();
    let proj_a_key = path_key(&proj_a);
    let proj_a2 = normalize_path(Some(&repo_a2.to_string_lossy())).unwrap();
    let proj_a2_key = path_key(&proj_a2);

    let file_a = normalize_path(Some(&repo_a.join("src/lib.rs").to_string_lossy())).unwrap();
    let file_a_key = path_key(&file_a);
    let file_a2 = normalize_path(Some(&repo_a2.join("src/secret.rs").to_string_lossy())).unwrap();
    let file_a2_key = path_key(&file_a2);

    let s1_t0 = ts_ago(2, 0);
    let s1_t1 = ts_ago(2, 10);
    let s1_t2 = ts_ago(2, 20);
    let s1_t3 = ts_ago(2, 30);
    let s1_t4 = ts_ago(2, 40);
    let s2_t0 = ts_ago(20, 0);
    let s3_t0 = ts_ago(0, -3600);
    let s4_t0 = ts_ago(1, 0);
    let s5_t0 = ts_ago(1, 60);

    let long_tool_output = "X".repeat(250);
    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-a-main".to_string(),
                thread_id: Some("thread-1".to_string()),
                agent: "claude".to_string(),
                source_path: format!("{proj_a}/.jsonl"),
                title: Some("Refactor lib.rs".to_string()),
                started_at: Some(s1_t0),
                ended_at: Some(s1_t4),
                project: Some(proj_a.clone()),
                project_key: Some(proj_a_key.clone()),
                git_branch: Some("main".to_string()),
                model: Some("claude-sonnet".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 5,
                n_tool_calls: 2,
                cli_version: Some("1.0".to_string()),
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
            SessionRow {
                session_id: "sess-a-older".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: format!("{proj_a}/older.jsonl"),
                title: Some("Older codex task".to_string()),
                started_at: Some(s2_t0),
                ended_at: Some(s2_t0),
                project: Some(proj_a.clone()),
                project_key: Some(proj_a_key.clone()),
                git_branch: None,
                model: Some("gpt-5".to_string()),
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
                session_id: "sess-a-pruned-newest".to_string(),
                thread_id: None,
                agent: "gemini".to_string(),
                source_path: format!("{proj_a}/pruned.jsonl"),
                title: Some("Newest pruned session".to_string()),
                started_at: Some(s3_t0),
                ended_at: Some(s3_t0),
                project: Some(proj_a.clone()),
                project_key: Some(proj_a_key.clone()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: true,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
            SessionRow {
                session_id: "sess-b-repo2".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: format!("{proj_a2}/s4.jsonl"),
                title: Some("Repo2 classified session".to_string()),
                started_at: Some(s4_t0),
                ended_at: Some(s4_t0),
                project: Some(proj_a2.clone()),
                project_key: Some(proj_a2_key.clone()),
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
                workspace_original: None,
            },
            SessionRow {
                session_id: "sess-cross-leak".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: format!("{proj_a}/cross.jsonl"),
                title: Some("Cross-root session".to_string()),
                started_at: Some(s5_t0),
                ended_at: Some(s5_t0),
                project: Some(proj_a.clone()),
                project_key: Some(proj_a_key.clone()),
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
                workspace_original: None,
            },
        ],
        steps: vec![
            StepRow {
                model: None,
                step_id: "st-0".to_string(),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(s1_t0),
                text_len: 30,
                text: Some("Inspect src/lib.rs needle_alpha".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(100),
                    output_tokens: Some(25),
                    cache_write_tokens: Some(10),
                    cache_read_tokens: Some(5),
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
                step_id: "st-1".to_string(),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                seq: 1,
                prev_step_id: Some("st-0".to_string()),
                native_id: None,
                replay: false,
                role: "tool".to_string(),
                kind: "tool_result".to_string(),
                ts: Some(s1_t1),
                text_len: long_tool_output.len() as i64,
                text: Some(format!("payload={long_tool_output}")),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-2".to_string(),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                seq: 2,
                prev_step_id: Some("st-1".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s1_t2),
                text_len: 80,
                text: Some(format!("Edited lib.rs center_marker auth={secret}")),
                usage: Some(TokenUsage {
                    input_tokens: Some(200),
                    output_tokens: Some(50),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
                step_id: "st-5".to_string(),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                seq: 5, // sparse gap!
                prev_step_id: Some("st-2".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s1_t3),
                text_len: 20,
                text: Some("Step five after gap".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-10".to_string(),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                seq: 10,
                prev_step_id: Some("st-5".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s1_t4),
                text_len: 18,
                text: Some("Final tail message".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-s2-0".to_string(),
                session_id: "sess-a-older".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s2_t0),
                text_len: 24,
                text: Some("Codex needle_alpha step".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(50),
                    output_tokens: Some(15),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
                step_id: "st-s4-0".to_string(),
                session_id: "sess-b-repo2".to_string(),
                agent: "claude".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s4_t0),
                text_len: 30,
                text: Some("Repo2 forbidden needle_alpha".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(900),
                    output_tokens: Some(300),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
                step_id: "st-s5-0".to_string(),
                session_id: "sess-cross-leak".to_string(),
                agent: "claude".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s5_t0),
                text_len: 30,
                text: Some("Cross-root needle_alpha leak".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(400),
                    output_tokens: Some(100),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                    ..Default::default()
                }),
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-1".to_string(),
                native_call_id: None,
                step_id: "st-1".to_string(),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                tool_class: "write".to_string(),
                raw_tool: "Edit".to_string(),
                ts: Some(s1_t1),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: None,
            },
            ToolCallRow {
                call_id: "tc-2".to_string(),
                native_call_id: None,
                step_id: "st-2".to_string(),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                tool_class: "shell".to_string(),
                raw_tool: "Bash".to_string(),
                ts: Some(s1_t2),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: None,
            },
            ToolCallRow {
                call_id: "tc-b1".to_string(),
                native_call_id: None,
                step_id: "st-s4-0".to_string(),
                session_id: "sess-b-repo2".to_string(),
                agent: "claude".to_string(),
                tool_class: "write".to_string(),
                raw_tool: "SecretTool".to_string(),
                ts: Some(s4_t0),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: None,
            },
            ToolCallRow {
                call_id: "tc-cross".to_string(),
                native_call_id: None,
                step_id: "st-s5-0".to_string(),
                session_id: "sess-cross-leak".to_string(),
                agent: "claude".to_string(),
                tool_class: "read".to_string(),
                raw_tool: "CrossTool".to_string(),
                ts: Some(s5_t0),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: None,
            },
        ],
        file_touches: vec![
            FileTouchRow {
                call_id: Some("tc-1".to_string()),
                step_id: Some("st-1".to_string()),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                path: file_a.clone(),
                path_key: file_a_key.clone(),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s1_t1),
                ..Default::default()
            },
            FileTouchRow {
                call_id: None,
                step_id: Some("st-2".to_string()),
                session_id: "sess-a-main".to_string(),
                agent: "claude".to_string(),
                path: file_a.clone(),
                path_key: file_a_key.clone(),
                op: "mention".to_string(),
                collection_method: "text_regex".to_string(),
                fidelity: "inferred".to_string(),
                ts: Some(s1_t2),
                ..Default::default()
            },
            FileTouchRow {
                call_id: Some("tc-b1".to_string()),
                step_id: Some("st-s4-0".to_string()),
                session_id: "sess-b-repo2".to_string(),
                agent: "claude".to_string(),
                path: file_a2.clone(),
                path_key: file_a2_key.clone(),
                op: "write".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s4_t0),
                ..Default::default()
            },
            // Touch from out-of-root sess-b-repo2 pointing at file_a: file_history for alice must exclude it!
            FileTouchRow {
                call_id: Some("tc-b1".to_string()),
                step_id: Some("st-s4-0".to_string()),
                session_id: "sess-b-repo2".to_string(),
                agent: "claude".to_string(),
                path: file_a.clone(),
                path_key: file_a_key.clone(),
                op: "read".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s4_t0),
                ..Default::default()
            },
            FileTouchRow {
                call_id: Some("tc-cross".to_string()),
                step_id: Some("st-s5-0".to_string()),
                session_id: "sess-cross-leak".to_string(),
                agent: "claude".to_string(),
                path: file_a2.clone(),
                path_key: file_a2_key.clone(),
                op: "read".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s5_t0),
                ..Default::default()
            },
        ],
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let manifest = Manifest {
        version: MANIFEST_VERSION,
        text_mode: TextMode::TieredRedacted.as_manifest_str().to_string(),
        schema_fingerprint: current_fingerprint(false),
        derivation_version: DERIVATION_VERSION,
        built_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        files: BTreeMap::new(),
        ..Default::default()
    };
    write_manifest(&out_dir.join("manifest.json"), &manifest).unwrap();

    (out_dir, repo_a, repo_a2)
}

fn build_service(out_dir: &Path, repo_a: &Path, repo_a2: &Path) -> (McpService, Ed25519Signer) {
    let signer = Ed25519Signer::from_seed_bytes("test-key-1", [7u8; 32]);
    let identity = StaticKeyIdentity::from_specs(vec![
        StaticKeySpec {
            subject: "alice".to_string(),
            secret: "alice-secret-cred".to_string(),
            scopes: vec!["read".to_string()],
            persona: None,
        },
        StaticKeySpec {
            subject: "bob".to_string(),
            secret: "bob-secret-cred".to_string(),
            scopes: vec!["read".to_string()],
            persona: None,
        },
    ]);
    let roots = ConfigRootRegistry::from_roots(vec![
        RegisteredRoot {
            id: "root-a".to_string(),
            path: repo_a.to_string_lossy().into_owned(),
            label: Some("Repo A".to_string()),
            allow_subjects: vec!["alice".to_string()],
            allow_inferred: true,
        },
        RegisteredRoot {
            id: "root-b".to_string(),
            path: repo_a2.to_string_lossy().into_owned(),
            label: Some("Repo2".to_string()),
            allow_subjects: vec!["bob".to_string()],
            allow_inferred: true,
        },
    ]);
    let ctx = HostContext {
        identity: Arc::new(identity),
        roots: Arc::new(roots),
        store: Arc::new(LocalDuckDbStore::new(out_dir.join("agentgraph.duckdb"))),
        signer: Arc::new(signer.clone()),
        redactor: Arc::new(agent_graph_core::host::BuiltinRedactionPolicy),
        embedder: Arc::new(NoopEmbedder),
    };
    (McpService::new(ctx, Some(out_dir.to_path_buf())), signer)
}

#[test]
fn test_all_ten_tools_and_isolation_contracts() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let (svc, signer) = build_service(&out_dir, &repo_a, &repo_a2);
    let alice = Some("alice-secret-cred".to_string());

    // 1. describe_surface
    let surf = svc.describe_surface(&DescribeSurfaceRequest {
        credential: alice.clone(),
        ..Default::default()
    });
    assert!(surf.ok);
    let tools = surf.data.as_ref().unwrap()["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 18);
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in [
        "describe_surface",
        "graph_status",
        "list_projects",
        "list_sessions",
        "get_session",
        "card_sessions",
        "card_touches",
        "file_history",
        "pack",
        "search",
        "get_analytics",
        "get_memory",
        "brief",
        "lessons",
        "blame",
        "verify_pr",
        "handoff",
        "discover",
    ] {
        assert!(tool_names.contains(&expected), "missing tool {expected}");
    }

    // 2. graph_status
    let status = svc.graph_status(&GraphStatusRequest {
        credential: alice.clone(),
        ..Default::default()
    });
    assert!(status.ok);
    let sdata = status.data.as_ref().unwrap();
    assert_eq!(sdata["database_ready"], true);
    assert_eq!(sdata["roots"].as_array().unwrap().len(), 1);
    assert_eq!(sdata["roots"][0]["id"], "root-a");

    // 3. list_projects (repo2 MUST NOT leak into alice's view)
    let projs = svc.list_projects(&ListProjectsRequest {
        credential: alice.clone(),
        ..Default::default()
    });
    assert!(projs.ok);
    let parr = projs.data.as_ref().unwrap()["projects"].as_array().unwrap();
    assert_eq!(parr.len(), 1);
    assert_eq!(parr[0]["root_id"], "root-a");

    // 4. list_sessions: includes pruned to verify advisory trust_tier ordering preservation
    let sess = svc.list_sessions(&ListSessionsRequest {
        credential: alice.clone(),
        include_pruned: Some(true),
        ..Default::default()
    });
    assert!(sess.ok);
    let sarr = sess.data.as_ref().unwrap()["sessions"].as_array().unwrap();
    let ids: Vec<&str> = sarr
        .iter()
        .map(|v| v["session_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec!["sess-a-pruned-newest", "sess-a-main", "sess-a-older"]
    );
    assert_eq!(sarr[0]["trust_tier"], "stale");
    assert_eq!(sarr[1]["trust_tier"], "trusted");
    assert_eq!(sarr[2]["trust_tier"], "likely");

    // 5. get_session: tail=2 (sparse seq 5, 10), around_step=2, pagination, tool truncation + redaction
    let tail_resp = svc.get_session(&GetSessionRequest {
        credential: alice.clone(),
        session_id: "sess-a-main".to_string(),
        tail: Some(2),
        ..Default::default()
    });
    assert!(tail_resp.ok);
    let tail_seqs: Vec<i64> = tail_resp.data.as_ref().unwrap()["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(tail_seqs, vec![5, 10]);

    let around_resp = svc.get_session(&GetSessionRequest {
        credential: alice.clone(),
        session_id: "sess-a-main".to_string(),
        around_step: Some(2),
        limit: Some(3),
        max_tool_chars: Some(40),
        ..Default::default()
    });
    assert!(around_resp.ok);
    assert!(around_resp.meta.redacted);
    assert!(around_resp.meta.redaction_hits >= 1);
    assert!(around_resp.meta.truncated);
    assert!(
        around_resp
            .meta
            .truncated_fields
            .contains(&"steps[].text".to_string())
    );
    let adata = around_resp.data.as_ref().unwrap();
    let around_seqs: Vec<i64> = adata["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(around_seqs, vec![1, 2, 5]);
    assert_eq!(adata["steps"][0]["tool_payload_truncated"], true);
    assert_eq!(adata["window"]["has_more_before"], true);
    assert_eq!(adata["window"]["has_more_after"], true);
    assert_eq!(adata["window"]["next_start_seq"], 6);
    assert!(
        !adata["markdown"]
            .as_str()
            .unwrap()
            .contains(SYNTHETIC_TOKEN_BODY)
    );

    let cross_resp = svc.get_session(&GetSessionRequest {
        credential: alice.clone(),
        session_id: "sess-cross-leak".to_string(),
        ..Default::default()
    });
    assert!(!cross_resp.ok);
    assert_eq!(cross_resp.error.as_ref().unwrap().kind, "forbidden");

    // 6. file_history: observed default vs include_inferred + traversal rejection + cross-root session exclusion
    let fh_obs = svc.file_history(&FileHistoryRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        path: "src/lib.rs".to_string(),
        include_inferred: false,
        ..Default::default()
    });
    assert!(fh_obs.ok);
    let touches_obs = fh_obs.data.as_ref().unwrap()["touches"].as_array().unwrap();
    assert_eq!(touches_obs.len(), 1);
    assert_eq!(touches_obs[0]["session_id"], "sess-a-main");
    assert_eq!(touches_obs[0]["fidelity"], "observed");

    let fh_all = svc.file_history(&FileHistoryRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        path: "src/lib.rs".to_string(),
        include_inferred: true,
        ..Default::default()
    });
    assert!(fh_all.ok);
    let touches_all = fh_all.data.as_ref().unwrap()["touches"].as_array().unwrap();
    assert_eq!(touches_all.len(), 2);

    let traversal = svc.file_history(&FileHistoryRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        path: "../repo2/src/secret.rs".to_string(),
        ..Default::default()
    });
    assert!(!traversal.ok);
    assert_eq!(traversal.error.as_ref().unwrap().kind, "forbidden");

    // 7. pack: signed & verifiable via verify_evidence_pack
    let pack_resp = svc.pack(&McpPackRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        path: "src/lib.rs".to_string(),
        include_inferred: false,
        budget: BudgetOptions {
            max_tokens: Some(16_000),
            fields: None,
        },
        ..Default::default()
    });
    assert!(pack_resp.ok);
    let pdata = pack_resp.data.as_ref().unwrap();
    assert_eq!(pdata["signed"], true);
    assert_eq!(pdata["signature_intact"], true);
    let mut parsed_pack: EvidencePack = serde_json::from_value(pdata["pack"].clone()).unwrap();
    assert!(verify_evidence_pack(&signer, &parsed_pack).unwrap());
    parsed_pack.summary.push_str(" tampered");
    assert!(!verify_evidence_pack(&signer, &parsed_pack).unwrap());

    // 8. search: finds needle_alpha inside root-a ONLY
    let search_resp = svc.search(&SearchRequest {
        credential: alice.clone(),
        query: "needle_alpha".to_string(),
        mode: Some("exact".to_string()),
        ..Default::default()
    });
    assert!(search_resp.ok);
    let hits = search_resp.data.as_ref().unwrap()["hits"]
        .as_array()
        .unwrap();
    let hit_sessions: Vec<&str> = hits
        .iter()
        .map(|h| h["session_id"].as_str().unwrap())
        .collect();
    assert_eq!(hit_sessions, vec!["sess-a-main", "sess-a-older"]);

    // 9. get_analytics: sums ONLY sess-a-*
    let analytics = svc.get_analytics(&AnalyticsRequest {
        credential: alice.clone(),
        include_pruned: true,
        ..Default::default()
    });
    assert!(analytics.ok);
    let adata = analytics.data.as_ref().unwrap();
    assert_eq!(adata["total_sessions"], 3);
    assert_eq!(adata["tokens"]["input_tokens"], 350);
    assert_eq!(adata["tokens"]["output_tokens"], 90);

    // 10. get_memory: reads AGENTS.md and .claude/memory/notes.md inside root-a, redacts secret
    let mem = svc.get_memory(&GetMemoryRequest {
        credential: alice,
        ..Default::default()
    });
    assert!(mem.ok);
    assert!(mem.meta.redacted);
    let marr = mem.data.as_ref().unwrap()["memories"].as_array().unwrap();
    assert_eq!(marr.len(), 2);
    assert!(
        !marr[0]["content"]
            .as_str()
            .unwrap()
            .contains(SYNTHETIC_TOKEN_BODY)
    );
}

#[test]
fn test_budgets_field_selection_and_structured_errors() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let (svc, _signer) = build_service(&out_dir, &repo_a, &repo_a2);

    let unauth = svc.list_sessions(&ListSessionsRequest {
        credential: Some("wrong-cred".to_string()),
        ..Default::default()
    });
    assert!(!unauth.ok);
    let err = unauth.error.as_ref().unwrap();
    assert_eq!(err.kind, "unauthorized");
    assert!(err.hint.is_some());
    assert!(!err.retryable);

    let unknown_root = svc.list_sessions(&ListSessionsRequest {
        credential: Some("alice-secret-cred".to_string()),
        root_id: Some("does-not-exist".to_string()),
        ..Default::default()
    });
    assert!(!unknown_root.ok);
    assert_eq!(unknown_root.error.as_ref().unwrap().kind, "root_not_found");

    let forb = svc.list_sessions(&ListSessionsRequest {
        credential: Some("alice-secret-cred".to_string()),
        root_id: Some("root-b".to_string()),
        ..Default::default()
    });
    assert!(!forb.ok);
    assert_eq!(forb.error.as_ref().unwrap().kind, "forbidden");

    let projected = svc.list_sessions(&ListSessionsRequest {
        credential: Some("alice-secret-cred".to_string()),
        budget: BudgetOptions {
            max_tokens: None,
            fields: Some(vec!["session_id".to_string(), "trust_tier".to_string()]),
        },
        ..Default::default()
    });
    assert!(projected.ok);
    let first = projected.data.as_ref().unwrap()["sessions"][0]
        .as_object()
        .unwrap();
    assert_eq!(first.len(), 2);
    assert!(first.contains_key("session_id"));
    assert!(first.contains_key("trust_tier"));

    let budgeted = svc.get_session(&GetSessionRequest {
        credential: Some("alice-secret-cred".to_string()),
        session_id: "sess-a-main".to_string(),
        budget: BudgetOptions {
            max_tokens: Some(128),
            fields: None,
        },
        ..Default::default()
    });
    assert!(budgeted.ok);
    assert!(budgeted.meta.truncated);
    assert!(!budgeted.meta.truncated_fields.is_empty());
    assert!(budgeted.meta.estimated_tokens <= 128);
    let bdata = budgeted.data.as_ref().unwrap();
    let b_steps_len = bdata["steps"].as_array().unwrap().len();
    assert_eq!(
        bdata["window"]["shown"].as_u64().unwrap() as usize,
        b_steps_len
    );
    if b_steps_len < 5 {
        assert_eq!(bdata["window"]["has_more_after"], true);
        assert!(bdata["window"]["next_start_seq"].is_i64());
    }

    // Tight budget on non-collection describe_surface payload must also stay <= max_tokens
    let surf_tight = svc.describe_surface(&DescribeSurfaceRequest {
        credential: Some("alice-secret-cred".to_string()),
        budget: BudgetOptions {
            max_tokens: Some(128),
            fields: None,
        },
    });
    assert!(surf_tight.ok);
    assert!(surf_tight.meta.truncated);
    assert!(!surf_tight.meta.truncated_fields.is_empty());
    assert!(surf_tight.meta.estimated_tokens <= 128);

    // Unsupported search mode -> invalid_argument
    let bad_mode = svc.search(&SearchRequest {
        credential: Some("alice-secret-cred".to_string()),
        query: "needle_alpha".to_string(),
        mode: Some("unsupported_mode".to_string()),
        ..Default::default()
    });
    assert!(!bad_mode.ok);
    assert_eq!(bad_mode.error.as_ref().unwrap().kind, "invalid_argument");

    // Root with allow_inferred = false blocks include_inferred in file_history and pack
    let no_inferred_roots = ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "root-a-strict".to_string(),
        path: repo_a.to_string_lossy().into_owned(),
        label: Some("Strict".to_string()),
        allow_subjects: vec!["alice".to_string()],
        allow_inferred: false,
    }]);
    let strict_ctx = HostContext {
        identity: Arc::clone(&svc.ctx.identity),
        roots: Arc::new(no_inferred_roots),
        store: Arc::clone(&svc.ctx.store),
        signer: Arc::clone(&svc.ctx.signer),
        redactor: Arc::clone(&svc.ctx.redactor),
        embedder: Arc::clone(&svc.ctx.embedder),
    };
    let strict_svc = McpService::new(strict_ctx, None);
    let fh_denied = strict_svc.file_history(&FileHistoryRequest {
        credential: Some("alice-secret-cred".to_string()),
        root_id: Some("root-a-strict".to_string()),
        path: "src/lib.rs".to_string(),
        include_inferred: true,
        ..Default::default()
    });
    assert!(!fh_denied.ok);
    assert_eq!(fh_denied.error.as_ref().unwrap().kind, "forbidden");

    let pack_denied = strict_svc.pack(&McpPackRequest {
        credential: Some("alice-secret-cred".to_string()),
        root_id: Some("root-a-strict".to_string()),
        path: "src/lib.rs".to_string(),
        include_inferred: true,
        ..Default::default()
    });
    assert!(!pack_denied.ok);
    assert_eq!(pack_denied.error.as_ref().unwrap().kind, "forbidden");
}

#[test]
fn test_large_session_windowing_memory_redaction_and_project_limit() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("ag_big");
    std::fs::create_dir_all(&out_dir).unwrap();
    let repo_tail = tmp.path().join("z-authorized-repo");
    std::fs::create_dir_all(repo_tail.join(".claude/rules")).unwrap();

    // Write a >64 KiB memory rule containing a secret key block straddling the 64 KiB boundary.
    let pad = "a".repeat(65_500);
    let key_block = [
        "-----BE",
        "GIN TEST PRIVATE KEY-----\nMIIFAKEKEYDATA0123456789ABCDEF\n-----EN",
        "D TEST PRIVATE KEY-----",
    ]
    .concat();
    std::fs::write(
        repo_tail.join(".claude/rules/large.md"),
        format!("{pad}\n{key_block}\n"),
    )
    .unwrap();

    let proj_auth = normalize_path(Some(&repo_tail.to_string_lossy())).unwrap();
    let proj_auth_key = path_key(&proj_auth);
    let base_ts = ts_ago(1, 0);

    // Seed 1,005 unrelated projects with higher session counts ahead of authorized repo_tail
    let mut sessions = Vec::with_capacity(1006);
    for i in 0..1005 {
        let p = normalize_path(Some(
            &tmp.path()
                .join(format!("unrelated_{i:04}"))
                .to_string_lossy(),
        ))
        .unwrap();
        let pk = path_key(&p);
        for sub in 0..2 {
            sessions.push(SessionRow {
                session_id: format!("u-{i}-{sub}"),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: format!("{p}/s{sub}.jsonl"),
                title: None,
                started_at: Some(base_ts),
                ended_at: Some(base_ts),
                project: Some(p.clone()),
                project_key: Some(pk.clone()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 0,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            });
        }
    }
    sessions.push(SessionRow {
        session_id: "sess-huge".to_string(),
        thread_id: None,
        agent: "claude".to_string(),
        source_path: format!("{proj_auth}/huge.jsonl"),
        title: Some("20k+ steps".to_string()),
        started_at: Some(base_ts),
        ended_at: Some(base_ts),
        project: Some(proj_auth.clone()),
        project_key: Some(proj_auth_key),
        git_branch: None,
        model: None,
        parent_session_id: None,
        is_subagent: false,
        n_steps: 20_050,
        n_tool_calls: 0,
        cli_version: None,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original: None,
    });

    let mut steps = Vec::with_capacity(20_050);
    for seq in 0..20_050i64 {
        steps.push(StepRow {
            model: None,
            step_id: format!("huge-{seq}"),
            session_id: "sess-huge".to_string(),
            agent: "claude".to_string(),
            seq,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "assistant".to_string(),
            kind: "message".to_string(),
            ts: Some(base_ts),
            text_len: 8,
            text: Some(format!("step {seq}")),
            usage: None,
        });
    }

    let emit = Emit {
        sessions,
        steps,
        tool_calls: Vec::new(),
        file_touches: Vec::new(),
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let ctx = HostContext::standalone(&out_dir)
        .unwrap()
        .with_roots(Arc::new(ConfigRootRegistry::from_roots(vec![
            RegisteredRoot {
                id: "tail-root".to_string(),
                path: repo_tail.to_string_lossy().into_owned(),
                label: None,
                allow_subjects: Vec::new(),
                allow_inferred: true,
            },
        ])));
    let svc = McpService::new(ctx, Some(out_dir));

    // list_projects must NOT be starved by 1,005 unrelated higher-ranked projects
    let projs = svc.list_projects(&ListProjectsRequest::default());
    assert!(projs.ok);
    assert_eq!(projs.data.as_ref().unwrap()["count"], 1);
    assert_eq!(
        projs.data.as_ref().unwrap()["projects"][0]["root_id"],
        "tail-root"
    );

    // around_step near end of 20,050-step session must center around 20,040, NOT 0..19,999
    let around = svc.get_session(&GetSessionRequest {
        session_id: "sess-huge".to_string(),
        around_step: Some(20_040),
        limit: Some(5),
        ..Default::default()
    });
    assert!(around.ok);
    let seqs: Vec<i64> = around.data.as_ref().unwrap()["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, vec![20_038, 20_039, 20_040, 20_041, 20_042]);

    // tail must return last 3 steps directly
    let tail = svc.get_session(&GetSessionRequest {
        session_id: "sess-huge".to_string(),
        tail: Some(3),
        ..Default::default()
    });
    assert!(tail.ok);
    let tail_seqs: Vec<i64> = tail.data.as_ref().unwrap()["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(tail_seqs, vec![20_047, 20_048, 20_049]);

    // >64 KiB memory rule with straddling PEM private key must be completely redacted
    let mem = svc.get_memory(&GetMemoryRequest::default());
    assert!(mem.ok);
    assert!(mem.meta.redacted);
    let content = mem.data.as_ref().unwrap()["memories"][0]["content"]
        .as_str()
        .unwrap();
    assert!(!content.contains("MIIFAKEKEYDATA"));
}

#[test]
fn test_trust_tier_classification_matrix() {
    let now = Utc::now();
    let recent = (now - Duration::days(3))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let medium = (now - Duration::days(30))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let old = (now - Duration::days(120))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    assert_eq!(
        compute_trust_tier(Some(&recent), true, Some(true), false, now),
        TrustTier::Trusted
    );
    assert_eq!(
        compute_trust_tier(Some(&medium), true, Some(true), false, now),
        TrustTier::Likely
    );
    assert_eq!(
        compute_trust_tier(Some(&old), true, Some(true), false, now),
        TrustTier::Stale
    );
    assert_eq!(
        compute_trust_tier(Some(&recent), true, Some(true), true, now),
        TrustTier::Stale
    );
    assert_eq!(
        compute_trust_tier(Some(&recent), false, Some(true), false, now),
        TrustTier::Unverified
    );
    assert_eq!(
        compute_trust_tier(None, true, None, false, now),
        TrustTier::Unverified
    );
    assert_eq!(
        compute_trust_tier(Some(&recent), true, Some(false), false, now),
        TrustTier::Failed
    );
}

#[cfg(unix)]
#[test]
fn test_get_memory_blocks_symlink_escape() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let outside = tmp.path().join("outside_secret.md");
    std::fs::write(&outside, "TOP_SECRET_OUTSIDE_ROOT").unwrap();
    std::os::unix::fs::symlink(&outside, repo_a.join(".claude/memory/escape.md")).unwrap();

    let (svc, _) = build_service(&out_dir, &repo_a, &repo_a2);
    let mem = svc.get_memory(&GetMemoryRequest {
        credential: Some("alice-secret-cred".to_string()),
        ..Default::default()
    });
    assert!(mem.ok);
    let marr = mem.data.as_ref().unwrap()["memories"].as_array().unwrap();
    assert!(
        marr.iter()
            .all(|m| m["path"].as_str().unwrap() != ".claude/memory/escape.md")
    );
}

#[test]
fn test_mcp_advanced_search_and_isolation() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let (svc, _) = build_service(&out_dir, &repo_a, &repo_a2);
    let alice = Some("alice-secret-cred".to_string());

    // 1. Default hybrid mode fails open cleanly to BM25 and filters out repo_a2 hits & aggregations
    let hyb = svc.search(&SearchRequest {
        credential: alice.clone(),
        query: "needle_alpha".to_string(),
        ..Default::default()
    });
    assert!(hyb.ok, "hybrid fail-open failed: {:?}", hyb.error);
    let data = hyb.data.as_ref().unwrap();
    assert_eq!(data["mode_requested"], "hybrid");
    assert_eq!(data["mode_applied"], "bm25_fallback");
    assert_eq!(data["semantic_fallback"], true);
    assert_eq!(data["total_matches"], 2);
    // Aggregations must ONLY include repo_a hits (total_matches=2)
    assert_eq!(data["aggregations"]["total_matches"], 2);

    // 2. File-scoped search inside authorized root works, and external path is forbidden
    let fs_ok = svc.search(&SearchRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        query: "needle_alpha".to_string(),
        mode: Some("bm25".to_string()),
        file_path: Some("src/lib.rs".to_string()),
        ..Default::default()
    });
    assert!(fs_ok.ok);
    let fs_denied = svc.search(&SearchRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        query: "needle_alpha".to_string(),
        file_path: Some("../repo2/src/secret.rs".to_string()),
        ..Default::default()
    });
    assert!(!fs_denied.ok);
    assert_eq!(fs_denied.error.as_ref().unwrap().kind, "forbidden");

    // 3. Chained session_ids restricts search results
    let chained = svc.search(&SearchRequest {
        credential: alice.clone(),
        query: "needle_alpha".to_string(),
        mode: Some("bm25".to_string()),
        session_ids: Some(vec!["sess-a-older".to_string()]),
        ..Default::default()
    });
    assert!(chained.ok);
    let c_hits = chained.data.as_ref().unwrap()["hits"].as_array().unwrap();
    assert_eq!(c_hits.len(), 1);
    assert_eq!(c_hits[0]["session_id"], "sess-a-older");

    // 4. Related sessions rejects unauthorized root-b anchor and returns only authorized sessions
    let rel_denied = svc.search(&SearchRequest {
        credential: alice.clone(),
        related_to_session: Some("sess-b-repo2".to_string()),
        ..Default::default()
    });
    assert!(!rel_denied.ok);
    assert_eq!(rel_denied.error.as_ref().unwrap().kind, "forbidden");

    let rel_ok = svc.search(&SearchRequest {
        credential: alice,
        related_to_session: Some("sess-a-main".to_string()),
        include_pruned: true,
        ..Default::default()
    });
    assert!(rel_ok.ok);
    let rels = rel_ok.data.as_ref().unwrap()["related_sessions"]
        .as_array()
        .unwrap();
    assert!(
        rels.iter()
            .all(|r| r["session_id"].as_str().unwrap() != "sess-b-repo2")
    );
}

#[test]
fn test_mcp_search_redacts_raw_secret_before_highlighting() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let proj_a = normalize_path(Some(&repo_a.to_string_lossy())).unwrap();
    let proj_a_key = path_key(&proj_a);

    let secret = format!("sk-{}9876543210{}", "testsecret", "abcdefghij");
    let raw_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "sess-raw-secret".to_string(),
            thread_id: None,
            agent: "codex".to_string(),
            source_path: format!("{proj_a}/raw.jsonl"),
            title: Some("Raw extract".to_string()),
            started_at: Some(ts_ago(0, -10)),
            ended_at: Some(ts_ago(0, -5)),
            project: Some(proj_a.clone()),
            project_key: Some(proj_a_key),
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
            step_id: "sess-raw-secret:0".to_string(),
            session_id: "sess-raw-secret".to_string(),
            agent: "codex".to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(ts_ago(0, -8)),
            text_len: 80,
            text: Some(format!("Configured token {secret} for deploy checks.")),
            usage: None,
        }],
        ..Default::default()
    };
    load_full(&out_dir.join("agentgraph.duckdb"), &[raw_emit], false).unwrap();

    let (svc, _) = build_service(&out_dir, &repo_a, &repo_a2);
    let resp = svc.search(&SearchRequest {
        credential: Some("alice-secret-cred".to_string()),
        query: "9876543210".to_string(),
        mode: Some("exact".to_string()),
        ..Default::default()
    });
    assert!(resp.ok, "search failed: {:?}", resp.error);
    assert!(resp.meta.redacted, "expected redaction flag set");
    let hits = resp.data.as_ref().unwrap()["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    let snip = hits[0]["snippet"].as_str().unwrap();
    assert!(
        !snip.contains("sk-testsecret"),
        "leaked secret prefix: {snip}"
    );
    assert!(!snip.contains("abcdefghij"), "leaked secret suffix: {snip}");
    assert!(
        snip.contains("[REDACTED"),
        "expected redaction marker in {snip}"
    );
}

#[test]
fn test_mcp_search_scopes_roots_and_paginates_past_500_hits() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let proj_a = normalize_path(Some(&repo_a.to_string_lossy())).unwrap();
    let proj_a_key = path_key(&proj_a);
    let proj_b = normalize_path(Some(&repo_a2.to_string_lossy())).unwrap();
    let proj_b_key = path_key(&proj_b);

    let mut steps = Vec::new();
    // 550 newer matching steps in unauthorized repo2
    for i in 0..550i64 {
        steps.push(StepRow {
            model: None,
            step_id: format!("sess-b-repo2:{i}"),
            session_id: "sess-b-repo2".to_string(),
            agent: "claude".to_string(),
            seq: i + 10,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "assistant".to_string(),
            kind: "message".to_string(),
            ts: Some(ts_ago(0, i)),
            text_len: 30,
            text: Some(format!("scaletoken_marker unauthorized step {i}")),
            usage: None,
        });
    }
    // 520 older matching steps in authorized repo_a
    for i in 0..520i64 {
        steps.push(StepRow {
            model: None,
            step_id: format!("sess-a-many:{i}"),
            session_id: "sess-a-many".to_string(),
            agent: "codex".to_string(),
            seq: i,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "assistant".to_string(),
            kind: "message".to_string(),
            ts: Some(ts_ago(10, i)),
            text_len: 30,
            text: Some(format!("scaletoken_marker authorized step {i}")),
            usage: None,
        });
    }
    let bulk_emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-b-repo2".to_string(),
                thread_id: None,
                agent: "claude".to_string(),
                source_path: format!("{proj_b}/s4.jsonl"),
                title: Some("Repo2 classified session".to_string()),
                started_at: Some(ts_ago(0, 0)),
                ended_at: Some(ts_ago(0, 550)),
                project: Some(proj_b),
                project_key: Some(proj_b_key),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 550,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
            SessionRow {
                session_id: "sess-a-many".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: format!("{proj_a}/many.jsonl"),
                title: Some("Many steps".to_string()),
                started_at: Some(ts_ago(10, 0)),
                ended_at: Some(ts_ago(10, 520)),
                project: Some(proj_a),
                project_key: Some(proj_a_key),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 520,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
        ],
        steps,
        ..Default::default()
    };
    load_full(&out_dir.join("agentgraph.duckdb"), &[bulk_emit], false).unwrap();

    let (svc, _) = build_service(&out_dir, &repo_a, &repo_a2);
    let page1 = svc.search(&SearchRequest {
        credential: Some("alice-secret-cred".to_string()),
        query: "scaletoken_marker".to_string(),
        mode: Some("bm25".to_string()),
        limit: Some(50),
        offset: Some(0),
        ..Default::default()
    });
    assert!(page1.ok, "search page1 failed: {:?}", page1.error);
    let d1 = page1.data.as_ref().unwrap();
    assert_eq!(d1["total_matches"], 520);
    assert_eq!(d1["aggregations"]["total_matches"], 520);
    assert_eq!(d1["has_more"], true);

    let page_tail = svc.search(&SearchRequest {
        credential: Some("alice-secret-cred".to_string()),
        query: "scaletoken_marker".to_string(),
        mode: Some("bm25".to_string()),
        limit: Some(20),
        offset: Some(510),
        ..Default::default()
    });
    assert!(page_tail.ok);
    let d_tail = page_tail.data.as_ref().unwrap();
    assert_eq!(d_tail["count"], 10);
    assert_eq!(d_tail["has_more"], false);
}

#[test]
fn test_mcp_brief_and_lessons_lifecycle_isolation() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());

    // Add a failed+recovered sequence in sess-a-main & sess-b-repo2 so lessons mining produces candidates for both roots.
    let proj_a = normalize_path(Some(&repo_a.to_string_lossy())).unwrap();
    let proj_a2 = normalize_path(Some(&repo_a2.to_string_lossy())).unwrap();
    let extra_emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-a-lesson".to_string(),
                thread_id: None,
                agent: "claude_code".to_string(),
                source_path: format!("{proj_a}/lesson.jsonl"),
                title: Some("Fix DuckDB lock race in repo A".to_string()),
                started_at: Some(ts_ago(1, 0)),
                ended_at: Some(ts_ago(1, 30)),
                project: Some(proj_a.clone()),
                project_key: Some(path_key(&proj_a)),
                git_branch: None,
                model: Some("claude-sonnet".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 2,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
            SessionRow {
                session_id: "sess-b-lesson".to_string(),
                thread_id: None,
                agent: "claude_code".to_string(),
                source_path: format!("{proj_a2}/lesson_b.jsonl"),
                title: Some("Classified repo2 secret lesson".to_string()),
                started_at: Some(ts_ago(1, 0)),
                ended_at: Some(ts_ago(1, 30)),
                project: Some(proj_a2.clone()),
                project_key: Some(path_key(&proj_a2)),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 2,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
        ],
        steps: vec![
            {
                let txt = "cargo test failed: missing feature".to_string();
                StepRow {
                    model: None,
                    step_id: "st-al-0".to_string(),
                    session_id: "sess-a-lesson".to_string(),
                    agent: "claude_code".to_string(),
                    seq: 0,
                    prev_step_id: None,
                    native_id: None,
                    replay: false,
                    role: "tool".to_string(),
                    kind: "tool_result".to_string(),
                    ts: Some(ts_ago(1, 5)),
                    text_len: txt.chars().count() as i64,
                    text: Some(txt),
                    usage: None,
                }
            },
            {
                let txt = format!(
                    "Fixed the failure by running cargo test --workspace -j 4; do not expose {}",
                    synthetic_secret()
                );
                StepRow {
                    model: None,
                    step_id: "st-al-1".to_string(),
                    session_id: "sess-a-lesson".to_string(),
                    agent: "claude_code".to_string(),
                    seq: 1,
                    prev_step_id: Some("st-al-0".to_string()),
                    native_id: None,
                    replay: false,
                    role: "assistant".to_string(),
                    kind: "message".to_string(),
                    ts: Some(ts_ago(1, 20)),
                    text_len: txt.chars().count() as i64,
                    text: Some(txt),
                    usage: None,
                }
            },
            {
                let txt = "repo2 secret build error".to_string();
                StepRow {
                    model: None,
                    step_id: "st-bl-0".to_string(),
                    session_id: "sess-b-lesson".to_string(),
                    agent: "claude_code".to_string(),
                    seq: 0,
                    prev_step_id: None,
                    native_id: None,
                    replay: false,
                    role: "tool".to_string(),
                    kind: "tool_result".to_string(),
                    ts: Some(ts_ago(1, 5)),
                    text_len: txt.chars().count() as i64,
                    text: Some(txt),
                    usage: None,
                }
            },
            {
                let txt = "Fixed repo2 classified issue".to_string();
                StepRow {
                    model: None,
                    step_id: "st-bl-1".to_string(),
                    session_id: "sess-b-lesson".to_string(),
                    agent: "claude_code".to_string(),
                    seq: 1,
                    prev_step_id: Some("st-bl-0".to_string()),
                    native_id: None,
                    replay: false,
                    role: "assistant".to_string(),
                    kind: "message".to_string(),
                    ts: Some(ts_ago(1, 20)),
                    text_len: txt.chars().count() as i64,
                    text: Some(txt),
                    usage: None,
                }
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-al".to_string(),
                native_call_id: None,
                step_id: "st-al-0".to_string(),
                session_id: "sess-a-lesson".to_string(),
                agent: "claude_code".to_string(),
                tool_class: "shell".to_string(),
                raw_tool: "Bash".to_string(),
                ts: Some(ts_ago(1, 5)),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: None,
            },
            ToolCallRow {
                call_id: "tc-bl".to_string(),
                native_call_id: None,
                step_id: "st-bl-0".to_string(),
                session_id: "sess-b-lesson".to_string(),
                agent: "claude_code".to_string(),
                tool_class: "shell".to_string(),
                raw_tool: "Bash".to_string(),
                ts: Some(ts_ago(1, 5)),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: None,
            },
        ],
        ..Default::default()
    };
    load_full(&out_dir.join("agentgraph.duckdb"), &[extra_emit], false).unwrap();

    // Seed verified lesson anchored cleanly to repo_a and another to repo_a2.
    set_lesson_state(
        &out_dir,
        "lesson-repo-a-1",
        LessonLifecycleState::Verified,
        Some("Use -j 4 on Windows MSVC"),
        Some("seed"),
        Some(&agent_graph_core::inventory::PlurCandidate {
            candidate_id: "lesson-repo-a-1".to_string(),
            plane: "experiential".to_string(),
            status: "verified".to_string(),
            source_kind: agent_graph_core::inventory::LessonSourceKind::SessionRecovery,
            title: "Windows MSVC linker memory".to_string(),
            lesson: format!(
                "Pass -j 4 to cargo test; keep {} out of logs",
                synthetic_secret()
            ),
            project: Some(proj_a.clone()),
            agent: Some("claude_code".to_string()),
            session_id: Some("sess-a-lesson".to_string()),
            commit_sha: None,
            ticket_id: None,
            files: vec!["Cargo.toml".to_string()],
            ts: None,
            lifecycle_state: LessonLifecycleState::Verified,
            state_note: None,
            state_updated_at: None,
        }),
    )
    .unwrap();

    let identity = StaticKeyIdentity::from_specs(vec![
        StaticKeySpec {
            subject: "alice".to_string(),
            secret: "alice-read".to_string(),
            scopes: vec!["read".to_string()],
            persona: None,
        },
        StaticKeySpec {
            subject: "alice-writer".to_string(),
            secret: "alice-write".to_string(),
            scopes: vec!["read".to_string(), "write".to_string()],
            persona: None,
        },
        StaticKeySpec {
            subject: "bob".to_string(),
            secret: "bob-write".to_string(),
            scopes: vec!["read".to_string(), "write".to_string()],
            persona: None,
        },
    ]);
    let roots = ConfigRootRegistry::from_roots(vec![
        RegisteredRoot {
            id: "root-a".to_string(),
            path: repo_a.to_string_lossy().into_owned(),
            label: Some("Repo A".to_string()),
            allow_subjects: vec!["alice".to_string(), "alice-writer".to_string()],
            allow_inferred: true,
        },
        RegisteredRoot {
            id: "root-b".to_string(),
            path: repo_a2.to_string_lossy().into_owned(),
            label: Some("Repo2".to_string()),
            allow_subjects: vec!["bob".to_string()],
            allow_inferred: true,
        },
    ]);
    let ctx = HostContext {
        identity: Arc::new(identity),
        roots: Arc::new(roots),
        store: Arc::new(LocalDuckDbStore::new(out_dir.join("agentgraph.duckdb"))),
        signer: Arc::new(Ed25519Signer::from_seed_bytes("test-key-1", [7u8; 32])),
        redactor: Arc::new(agent_graph_core::host::BuiltinRedactionPolicy),
        embedder: Arc::new(NoopEmbedder),
    };
    let svc = McpService::new(ctx, Some(out_dir.clone()));

    // brief for alice on root-a
    let br = svc.brief(&BriefRequest {
        credential: Some("alice-read".to_string()),
        root_id: Some("root-a".to_string()),
        task: Some("Fix Windows linker issue".to_string()),
        include_live_git_context: Some(false),
        budget: BudgetOptions {
            max_tokens: Some(4096),
            fields: None,
        },
        ..Default::default()
    });
    assert!(br.ok, "brief failed: {:?}", br.error);
    assert!(br.meta.redacted);
    let bdata = br.data.as_ref().unwrap();
    let md = bdata["prompt_markdown"].as_str().unwrap();
    assert!(
        !md.contains(SYNTHETIC_TOKEN_BODY),
        "secret leaked into brief markdown: {md}"
    );
    assert!(
        !md.contains("Repo2"),
        "repo2 leaked into brief markdown: {md}"
    );
    assert!(
        md.contains("lesson-repo-a-1"),
        "verified lesson missing from brief: {md}"
    );

    // brief traversal rejection
    let br_trav = svc.brief(&BriefRequest {
        credential: Some("alice-read".to_string()),
        file: Some("../repo2/src/secret.rs".to_string()),
        ..Default::default()
    });
    assert!(!br_trav.ok);
    assert_eq!(br_trav.error.as_ref().unwrap().kind, "forbidden");

    // lessons list isolation: alice sees only repo_a lessons
    let list_a = svc.lessons(&LessonsRequest {
        credential: Some("alice-read".to_string()),
        ..Default::default()
    });
    assert!(list_a.ok, "lessons list failed: {:?}", list_a.error);
    let serialized_a = serde_json::to_string(&list_a.data).unwrap();
    assert!(!serialized_a.contains(SYNTHETIC_TOKEN_BODY));
    assert!(!serialized_a.contains("repo2"));
    assert!(serialized_a.contains("lesson-repo-a-1"));

    // lessons write denied for read-only alice
    let deny_write = svc.lessons(&LessonsRequest {
        credential: Some("alice-read".to_string()),
        action: Some("verify".to_string()),
        candidate_id: Some("lesson-repo-a-1".to_string()),
        ..Default::default()
    });
    assert!(!deny_write.ok);
    assert_eq!(deny_write.error.as_ref().unwrap().kind, "forbidden");

    // bob (write scope for root-b) cannot mutate root-a's lesson
    let cross_mutate = svc.lessons(&LessonsRequest {
        credential: Some("bob-write".to_string()),
        action: Some("deprecate".to_string()),
        candidate_id: Some("lesson-repo-a-1".to_string()),
        ..Default::default()
    });
    assert!(!cross_mutate.ok);
    assert_eq!(cross_mutate.error.as_ref().unwrap().kind, "forbidden");

    // Even a caller with write scope cannot verify over MCP: verification is CLI-only.
    let verify_new = svc.lessons(&LessonsRequest {
        credential: Some("alice-write".to_string()),
        root_id: Some("root-a".to_string()),
        action: Some("verify".to_string()),
        candidate_id: Some("lesson-manual-a".to_string()),
        ..Default::default()
    });
    assert!(!verify_new.ok);
    let err = verify_new.error.as_ref().unwrap();
    assert_eq!(err.kind, "forbidden");
    assert!(
        err.hint
            .as_deref()
            .unwrap_or("")
            .contains("agent-graph lessons --verify")
    );

    // alice-writer can deprecate a root-a lesson, with the note redacted
    let deprecate_new = svc.lessons(&LessonsRequest {
        credential: Some("alice-write".to_string()),
        root_id: Some("root-a".to_string()),
        action: Some("deprecate".to_string()),
        candidate_id: Some("lesson-manual-a".to_string()),
        note: Some(format!("Deprecated with token {}", synthetic_secret())),
        ..Default::default()
    });
    assert!(
        deprecate_new.ok,
        "deprecate failed: {:?}",
        deprecate_new.error
    );
    assert!(deprecate_new.meta.redacted);
    let note_out = deprecate_new.data.as_ref().unwrap()["updated"]["note"]
        .as_str()
        .unwrap();
    assert!(!note_out.contains(SYNTHETIC_TOKEN_BODY));

    // The local stdio caller reads every root, even one that names other subjects, but
    // changes nothing unless the host opted in to writes.
    let local = |identity: Arc<dyn Identity>| {
        McpService::new(
            HostContext {
                identity,
                roots: Arc::new(ConfigRootRegistry::from_roots(vec![RegisteredRoot {
                    id: "root-a".to_string(),
                    path: repo_a.to_string_lossy().into_owned(),
                    label: Some("Repo A".to_string()),
                    allow_subjects: vec!["alice".to_string()],
                    allow_inferred: true,
                }])),
                store: Arc::new(LocalDuckDbStore::new(out_dir.join("agentgraph.duckdb"))),
                signer: Arc::new(Ed25519Signer::from_seed_bytes("test-key-1", [7u8; 32])),
                redactor: Arc::new(agent_graph_core::host::BuiltinRedactionPolicy),
                embedder: Arc::new(NoopEmbedder),
            },
            Some(out_dir.clone()),
        )
    };
    let lifecycle = |action: &str| LessonsRequest {
        root_id: Some("root-a".to_string()),
        action: Some(action.to_string()),
        candidate_id: Some("lesson-repo-a-1".to_string()),
        ..Default::default()
    };
    let read_only = local(Arc::new(LocalIdentity::default()));
    let listed = read_only.lessons(&LessonsRequest {
        root_id: Some("root-a".to_string()),
        ..Default::default()
    });
    assert!(listed.ok, "local lessons list failed: {:?}", listed.error);
    assert!(
        serde_json::to_string(&listed.data)
            .unwrap()
            .contains("lesson-repo-a-1")
    );
    let denied = read_only.lessons(&lifecycle("deprecate"));
    assert_eq!(
        denied.error.as_ref().map(|e| e.kind.as_str()),
        Some("forbidden")
    );

    let writer = local(Arc::new(LocalWriterIdentity::default()));
    let refused = writer.lessons(&lifecycle("verify"));
    assert_eq!(
        refused.error.as_ref().map(|e| e.kind.as_str()),
        Some("forbidden")
    );
    let deprecated = writer.lessons(&lifecycle("deprecate"));
    assert!(
        deprecated.ok,
        "opted-in deprecate failed: {:?}",
        deprecated.error
    );
}

#[test]
fn test_mcp_blame_and_verify_pr_isolation() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let (svc, signer) = build_service(&out_dir, &repo_a, &repo_a2);

    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo_a)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "commit.gpgsign", "false"]);

    std::fs::write(repo_a.join("src/lib.rs"), "pub fn base() -> i32 { 1 }\n").unwrap();
    git(&["add", "src/lib.rs"]);
    git(&["commit", "-m", "initial commit"]);
    let base_sha = git(&["rev-parse", "HEAD"]);

    std::fs::write(
        repo_a.join("src/lib.rs"),
        format!(
            "pub fn base() -> i32 {{ 1 }}\npub fn agent_added() -> &'static str {{ \"{}\" }}\n",
            synthetic_secret()
        ),
    )
    .unwrap();
    git(&["add", "src/lib.rs"]);
    git(&[
        "commit",
        "-m",
        &format!("agent feature {}", synthetic_secret()),
    ]);
    let head_sha = git(&["rev-parse", "HEAD"]);

    // Write signed provenance note referencing sess-a-main for line 2.
    let mut note = GitNotePayload {
        schema: "agent-graph.commit-link.v2".to_string(),
        commit_sha: head_sha.clone(),
        sessions: vec![GitNoteSessionEntry {
            session_id: "sess-a-main".to_string(),
            agent: "claude".to_string(),
            confidence: 0.99,
            agent_lines: 1,
            human_lines: 0,
            status: "landed".to_string(),
            model: Some("claude-sonnet".to_string()),
            prompt_preview: Some(format!("Implement with {}", synthetic_secret())),
        }],
        line_ranges: vec![AttributedLineRange {
            path: "src/lib.rs".to_string(),
            start_line: 2,
            end_line: 2,
            author_kind: "agent".to_string(),
            session_id: Some("sess-a-main".to_string()),
            agent: Some("claude".to_string()),
            model: Some("claude-sonnet".to_string()),
        }],
        rewrite_from: Vec::new(),
        attestation: None,
    };
    sign_git_note_payload(&mut note, &signer).unwrap();
    let note_file = tmp.path().join("note.json");
    std::fs::write(&note_file, serde_json::to_string_pretty(&note).unwrap()).unwrap();
    git(&[
        "notes",
        "--ref",
        GIT_NOTES_REF,
        "add",
        "-f",
        "-F",
        &note_file.display().to_string(),
        &head_sha,
    ]);

    // Add a third commit whose git note references an out-of-root session (sess-b-repo2);
    // blame must scrub session_id and prompt_preview while preserving line text.
    std::fs::write(
        repo_a.join("src/lib.rs"),
        format!(
            "pub fn base() -> i32 {{ 1 }}\npub fn agent_added() -> &'static str {{ \"{}\" }}\npub fn foreign_note_line() -> i32 {{ 3 }}\n",
            synthetic_secret()
        ),
    )
    .unwrap();
    git(&["add", "src/lib.rs"]);
    git(&["commit", "-m", "line with foreign session note"]);
    let third_sha = git(&["rev-parse", "HEAD"]);
    let mut foreign_note = GitNotePayload {
        schema: "agent-graph.commit-link.v2".to_string(),
        commit_sha: third_sha.clone(),
        sessions: vec![GitNoteSessionEntry {
            session_id: "sess-b-repo2".to_string(),
            agent: "claude".to_string(),
            confidence: 0.9,
            agent_lines: 1,
            human_lines: 0,
            status: "landed".to_string(),
            model: Some("claude-sonnet".to_string()),
            prompt_preview: Some("Classified repo2 prompt".to_string()),
        }],
        line_ranges: vec![AttributedLineRange {
            path: "src/lib.rs".to_string(),
            start_line: 3,
            end_line: 3,
            author_kind: "agent".to_string(),
            session_id: Some("sess-b-repo2".to_string()),
            agent: Some("claude".to_string()),
            model: Some("claude-sonnet".to_string()),
        }],
        rewrite_from: Vec::new(),
        attestation: None,
    };
    sign_git_note_payload(&mut foreign_note, &signer).unwrap();
    let foreign_note_file = tmp.path().join("foreign_note.json");
    std::fs::write(
        &foreign_note_file,
        serde_json::to_string_pretty(&foreign_note).unwrap(),
    )
    .unwrap();
    git(&[
        "notes",
        "--ref",
        GIT_NOTES_REF,
        "add",
        "-f",
        "-F",
        &foreign_note_file.display().to_string(),
        &third_sha,
    ]);

    let pubkey = signer.public_key_b64();
    let alice = Some("alice-secret-cred".to_string());

    // blame: full file with trusted pubkey + secret redaction + out-of-root session scrub
    let blame_resp = svc.blame(&BlameRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        path: "src/lib.rs".to_string(),
        pubkeys: Some(vec![pubkey.clone()]),
        require_signed: true,
        ..Default::default()
    });
    assert!(blame_resp.ok, "blame failed: {:?}", blame_resp.error);
    assert!(blame_resp.meta.redacted);
    let bdata = blame_resp.data.as_ref().unwrap();
    assert_eq!(bdata["agent_lines"], 2);
    assert_eq!(bdata["human_lines"], 1);
    assert_eq!(bdata["passed_signed_check"], true);
    let lines = bdata["lines"].as_array().unwrap();
    assert_eq!(lines[1]["signature_status"], "verified");
    assert_eq!(lines[1]["session_id"], "sess-a-main");
    assert!(
        !lines[1]["text"]
            .as_str()
            .unwrap()
            .contains(SYNTHETIC_TOKEN_BODY)
    );
    assert!(
        !lines[1]["prompt_preview"]
            .as_str()
            .unwrap()
            .contains(SYNTHETIC_TOKEN_BODY)
    );
    assert_eq!(
        lines[2]["text"].as_str().unwrap(),
        "pub fn foreign_note_line() -> i32 { 3 }"
    );
    assert!(
        lines[2]
            .get("session_id")
            .is_none_or(serde_json::Value::is_null)
    );
    assert!(
        lines[2]
            .get("prompt_preview")
            .is_none_or(serde_json::Value::is_null)
    );

    // blame traversal & invalid line range rejections
    let blame_trav = svc.blame(&BlameRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        path: "../repo2/src/secret.rs".to_string(),
        ..Default::default()
    });
    assert!(!blame_trav.ok);
    assert_eq!(blame_trav.error.as_ref().unwrap().kind, "forbidden");

    let bad_range = svc.blame(&BlameRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        path: "src/lib.rs".to_string(),
        start_line: Some(5),
        end_line: Some(2),
        ..Default::default()
    });
    assert!(!bad_range.ok);
    assert_eq!(bad_range.error.as_ref().unwrap().kind, "invalid_argument");

    // verify_pr: passes with matching pubkey and redacts commit subject
    let vp_ok = svc.verify_pr(&VerifyPrRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        base: Some(base_sha.clone()),
        head: Some("HEAD".to_string()),
        pubkeys: Some(vec![pubkey]),
        require_signed_paths: Some(vec!["src/**".to_string()]),
        strict: true,
        ..Default::default()
    });
    assert!(vp_ok.ok, "verify_pr failed: {:?}", vp_ok.error);
    assert!(vp_ok.meta.redacted);
    let vp_data = vp_ok.data.as_ref().unwrap();
    assert_eq!(vp_data["passed"], true);
    assert_eq!(vp_data["verified_commits"], 2);
    assert!(!vp_data["commits"].as_array().unwrap().iter().any(|c| {
        c["subject"]
            .as_str()
            .unwrap()
            .contains(SYNTHETIC_TOKEN_BODY)
    }));

    // verify_pr: fails policy when untrusted key / wrong pubkey provided
    let vp_fail = svc.verify_pr(&VerifyPrRequest {
        credential: alice.clone(),
        root_id: Some("root-a".to_string()),
        base: Some(base_sha),
        head: Some("HEAD".to_string()),
        pubkeys: Some(vec!["different-untrusted-pubkey".to_string()]),
        require_signed_paths: Some(vec!["src/**".to_string()]),
        strict: true,
        ..Default::default()
    });
    assert!(vp_fail.ok);
    assert_eq!(vp_fail.data.as_ref().unwrap()["passed"], false);
    assert_eq!(vp_fail.data.as_ref().unwrap()["untrusted_keys"], 2);

    // verify_pr: blocks git flag injection
    let bad_ref = svc.verify_pr(&VerifyPrRequest {
        credential: alice,
        root_id: Some("root-a".to_string()),
        base: Some("--all".to_string()),
        head: Some("HEAD".to_string()),
        ..Default::default()
    });
    assert!(!bad_ref.ok);
    assert_eq!(bad_ref.error.as_ref().unwrap().kind, "invalid_argument");
}

#[test]
fn test_mcp_handoff_and_discover_isolation() {
    let tmp = TempDir::new().unwrap();
    let (out_dir, repo_a, repo_a2) = seed_workspace_and_db(tmp.path());
    let (svc, _) = build_service(&out_dir, &repo_a, &repo_a2);
    let alice = Some("alice-secret-cred".to_string());

    // handoff packet mode on authorized session: redacted & strictly read-only
    let hf = svc.handoff(&HandoffRequest {
        credential: alice.clone(),
        session_id: "sess-a-main".to_string(),
        target_agent: Some("codex".to_string()),
        mode: Some("packet".to_string()),
        ..Default::default()
    });
    assert!(hf.ok, "handoff failed: {:?}", hf.error);
    assert!(hf.meta.redacted);
    assert!(hf.meta.redaction_hits >= 1);
    let hdata = hf.data.as_ref().unwrap();
    assert_eq!(hdata["mode"], "packet");
    assert_eq!(hdata["target_agent"], "codex");
    assert_eq!(
        hdata["handoff_packet"]["schema"],
        "agent-graph.handoff-packet.v2"
    );
    let md = hdata["markdown"].as_str().unwrap();
    assert!(!md.contains(SYNTHETIC_TOKEN_BODY));
    assert!(
        !out_dir.join("transfers").exists(),
        "MCP handoff must be read-only without writing transfers/"
    );

    // handoff blocks cross-root & unauthorized sessions
    let cross_hf = svc.handoff(&HandoffRequest {
        credential: alice.clone(),
        session_id: "sess-cross-leak".to_string(),
        ..Default::default()
    });
    assert!(!cross_hf.ok);
    assert_eq!(cross_hf.error.as_ref().unwrap().kind, "forbidden");

    let missing_hf = svc.handoff(&HandoffRequest {
        credential: alice.clone(),
        session_id: "no-such-session".to_string(),
        ..Default::default()
    });
    assert!(!missing_hf.ok);
    assert_eq!(missing_hf.error.as_ref().unwrap().kind, "not_found");

    // discover: read-only static-key caller alice is denied
    let disc_denied = svc.discover(&DiscoverRequest {
        credential: alice,
        ..Default::default()
    });
    assert!(!disc_denied.ok);
    assert_eq!(disc_denied.error.as_ref().unwrap().kind, "forbidden");

    // discover: local caller is allowed and validates agent names
    let local_ctx = HostContext {
        identity: Arc::new(LocalIdentity::default()),
        roots: Arc::new(ConfigRootRegistry::from_roots(vec![])),
        store: Arc::new(LocalDuckDbStore::new(out_dir.join("agentgraph.duckdb"))),
        signer: Arc::new(Ed25519Signer::from_seed_bytes("test-key-1", [7u8; 32])),
        redactor: Arc::new(agent_graph_core::host::BuiltinRedactionPolicy),
        embedder: Arc::new(NoopEmbedder),
    };
    let local_svc = McpService::new(local_ctx, Some(out_dir));

    let disc_bad = local_svc.discover(&DiscoverRequest {
        agents: Some(vec!["not_a_real_agent".to_string()]),
        ..Default::default()
    });
    assert!(!disc_bad.ok);
    assert_eq!(disc_bad.error.as_ref().unwrap().kind, "invalid_argument");

    let disc_ok = local_svc.discover(&DiscoverRequest {
        agents: Some(vec!["claude_code".to_string()]),
        include_missing: true,
        ..Default::default()
    });
    assert!(disc_ok.ok, "discover failed: {:?}", disc_ok.error);
    let v = disc_ok.data.as_ref().unwrap()["vendors"]
        .as_array()
        .unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0]["agent"], "claude_code");
    // Where the caravanserai daemon's event logs are looked for: with
    // include_missing, the default directory is listed even when absent.
    let logs = disc_ok.data.as_ref().unwrap()["caravanserai_event_logs"]
        .as_array()
        .expect("caravanserai_event_logs");
    let default = logs
        .iter()
        .find(|l| l["source"] == "default")
        .expect("the default directory");
    assert!(default["path"].as_str().unwrap().ends_with("caravanserai"));
    // The path is redacted, so check `exists` against the directory itself.
    let dir = agent_graph_core::board_events::default_dir(
        &agent_graph_core::discovery::HostEnv::from_system(),
    );
    assert_eq!(default["exists"], dir.exists());
    assert_eq!(
        default["file_count"].as_u64().unwrap(),
        agent_graph_core::board_events::files(&dir).len() as u64
    );
}

#[test]
fn test_mcp_subdirectory_git_isolation_handoff_lessons_and_brief_fields() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("ag_out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let enclosing_repo = tmp.path().join("enclosing_repo");
    let public_dir = enclosing_repo.join("public");
    let private_dir = enclosing_repo.join("private");
    std::fs::create_dir_all(&public_dir).unwrap();
    std::fs::create_dir_all(&private_dir).unwrap();

    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&enclosing_repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "commit.gpgsign", "false"]);

    std::fs::write(public_dir.join("lib.rs"), "pub fn ok() {}\n").unwrap();
    git(&["add", "public/lib.rs"]);
    git(&["commit", "-m", "initial public commit"]);
    let base_sha = git(&["rev-parse", "HEAD"]);

    // Sibling commit and dirty file strictly outside authorized `public/` subtree.
    std::fs::write(
        private_dir.join("secret.rs"),
        "pub fn billing_secret() {}\n",
    )
    .unwrap();
    git(&["add", "private/secret.rs"]);
    git(&["commit", "-m", "revert: private sibling secret change"]);
    std::fs::write(
        private_dir.join("dirty.txt"),
        "top secret uncommitted note\n",
    )
    .unwrap();

    let enc_norm = normalize_path(Some(&enclosing_repo.to_string_lossy())).unwrap();
    let pub_norm = normalize_path(Some(&public_dir.to_string_lossy())).unwrap();

    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "sess-public".to_string(),
            thread_id: None,
            agent: "claude_code".to_string(),
            source_path: format!("{pub_norm}/s.jsonl"),
            title: Some("Work inside public subtree".to_string()),
            started_at: Some(ts_ago(1, 0)),
            ended_at: Some(ts_ago(1, 20)),
            project: Some(pub_norm.clone()),
            project_key: Some(path_key(&pub_norm)),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: None,
            source_kind: None,
            workspace_original: None,
        }],
        steps: vec![
            {
                let txt = "Inspect public/lib.rs".to_string();
                StepRow {
                    model: None,
                    step_id: "st-pub-0".to_string(),
                    session_id: "sess-public".to_string(),
                    agent: "claude_code".to_string(),
                    seq: 0,
                    prev_step_id: None,
                    native_id: None,
                    replay: false,
                    role: "user".to_string(),
                    kind: "message".to_string(),
                    ts: Some(ts_ago(1, 0)),
                    text_len: txt.chars().count() as i64,
                    text: Some(txt),
                    usage: None,
                }
            },
            {
                let txt = "Updated public module cleanly.".to_string();
                StepRow {
                    model: None,
                    step_id: "st-pub-1".to_string(),
                    session_id: "sess-public".to_string(),
                    agent: "claude_code".to_string(),
                    seq: 1,
                    prev_step_id: Some("st-pub-0".to_string()),
                    native_id: None,
                    replay: false,
                    role: "assistant".to_string(),
                    kind: "message".to_string(),
                    ts: Some(ts_ago(1, 20)),
                    text_len: txt.chars().count() as i64,
                    text: Some(txt),
                    usage: None,
                }
            },
        ],
        ..Default::default()
    };
    load_full(&out_dir.join("agentgraph.duckdb"), &[emit], false).unwrap();

    // Seed verified lesson anchored to ancestor enclosing_repo (outside root-public).
    set_lesson_state(
        &out_dir,
        "lesson-ancestor-repo",
        LessonLifecycleState::Verified,
        Some("Ancestor repo billing rule"),
        Some("seed"),
        Some(&agent_graph_core::inventory::PlurCandidate {
            candidate_id: "lesson-ancestor-repo".to_string(),
            plane: "experiential".to_string(),
            status: "verified".to_string(),
            source_kind: agent_graph_core::inventory::LessonSourceKind::SessionRecovery,
            title: "Ancestor repo secret lesson".to_string(),
            lesson: "Ancestor repo secret lesson details".to_string(),
            project: Some(enc_norm),
            agent: Some("claude_code".to_string()),
            session_id: None,
            commit_sha: None,
            ticket_id: None,
            files: vec!["private/secret.rs".to_string()],
            ts: None,
            lifecycle_state: LessonLifecycleState::Verified,
            state_note: None,
            state_updated_at: None,
        }),
    )
    .unwrap();

    let identity = StaticKeyIdentity::from_specs(vec![StaticKeySpec {
        subject: "alice".to_string(),
        secret: "alice-secret-cred".to_string(),
        scopes: vec!["read".to_string()],
        persona: None,
    }]);
    let roots = ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "root-public".to_string(),
        path: public_dir.to_string_lossy().into_owned(),
        label: Some("Public Subtree".to_string()),
        allow_subjects: vec!["alice".to_string()],
        allow_inferred: true,
    }]);
    let ctx = HostContext {
        identity: Arc::new(identity),
        roots: Arc::new(roots),
        store: Arc::new(LocalDuckDbStore::new(out_dir.join("agentgraph.duckdb"))),
        signer: Arc::new(Ed25519Signer::from_seed_bytes("test-key-1", [7u8; 32])),
        redactor: Arc::new(agent_graph_core::host::BuiltinRedactionPolicy),
        embedder: Arc::new(NoopEmbedder),
    };
    let svc = McpService::new(ctx, Some(out_dir));
    let alice = Some("alice-secret-cred".to_string());

    // 1. verify_pr must reject git operations on strict subdirectory root
    let vp_sub = svc.verify_pr(&VerifyPrRequest {
        credential: alice.clone(),
        root_id: Some("root-public".to_string()),
        base: Some(base_sha),
        head: Some("HEAD".to_string()),
        ..Default::default()
    });
    assert!(!vp_sub.ok);
    assert_eq!(vp_sub.error.as_ref().unwrap().kind, "forbidden");

    // 2. brief must NOT expose enclosing repo commits, dirty files, or ancestor lessons
    let br = svc.brief(&BriefRequest {
        credential: alice.clone(),
        root_id: Some("root-public".to_string()),
        include_live_git_context: Some(true),
        ..Default::default()
    });
    assert!(br.ok, "brief failed: {:?}", br.error);
    let br_json = serde_json::to_string(&br.data).unwrap();
    assert!(!br_json.contains("private sibling secret change"));
    assert!(!br_json.contains("private/secret.rs"));
    assert!(!br_json.contains("private/dirty.txt"));
    assert!(!br_json.contains("Ancestor repo secret lesson"));

    // 3. brief field projection must project top-level keys of brief response
    let br_proj = svc.brief(&BriefRequest {
        credential: alice.clone(),
        root_id: Some("root-public".to_string()),
        budget: BudgetOptions {
            max_tokens: None,
            fields: Some(vec!["root_id".to_string(), "prompt_markdown".to_string()]),
        },
        ..Default::default()
    });
    assert!(br_proj.ok, "projected brief failed: {:?}", br_proj.error);
    let proj_obj = br_proj.data.as_ref().unwrap().as_object().unwrap();
    assert_eq!(proj_obj.len(), 2);
    assert!(proj_obj.contains_key("root_id"));
    assert!(proj_obj.contains_key("prompt_markdown"));

    // 4. lessons must NOT mine enclosing repo git commits into root-public
    let lsn = svc.lessons(&LessonsRequest {
        credential: alice.clone(),
        root_id: Some("root-public".to_string()),
        ..Default::default()
    });
    assert!(lsn.ok, "lessons failed: {:?}", lsn.error);
    let lsn_json = serde_json::to_string(&lsn.data).unwrap();
    assert!(!lsn_json.contains("private sibling secret change"));
    assert!(!lsn_json.contains("Ancestor repo secret lesson"));

    // 5. handoff must NOT import ancestor repo verified lessons into root-public session
    let hf = svc.handoff(&HandoffRequest {
        credential: alice,
        root_id: Some("root-public".to_string()),
        session_id: "sess-public".to_string(),
        mode: Some("packet".to_string()),
        ..Default::default()
    });
    assert!(hf.ok, "handoff failed: {:?}", hf.error);
    let hf_json = serde_json::to_string(&hf.data).unwrap();
    assert!(!hf_json.contains("Ancestor repo secret lesson"));
}
