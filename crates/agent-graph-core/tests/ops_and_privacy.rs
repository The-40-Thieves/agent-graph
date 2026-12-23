use agent_graph_core::adapters::{AGENT_CLAUDE, AGENT_CODEX, parse_agent_file};
use agent_graph_core::host::{
    BuiltinRedactionPolicy, ConfigRootRegistry, Ed25519Signer, Embedder, HostContext,
    NoopRedactionPolicy, PackRequest, RegisteredRoot, build_signed_pack,
};
use agent_graph_core::manifest::{
    FileEntry, MANIFEST_VERSION, Manifest, build_plan_with_options, load_manifest, manifest_key,
    write_manifest,
};
use agent_graph_core::mcp_service::{BudgetOptions, GetSessionRequest, McpService};
use agent_graph_core::model::{
    DERIVATION_VERSION, Emit, SessionRow, StepRow, TextMode, ToolCallRow,
};
use agent_graph_core::ops::{
    apply_repair_plan, compute_health, exclude_agent, include_agent, load_ops_config,
    maybe_spawn_stale_refresh, run_doctor, run_selftest, write_repair_plan,
};
use agent_graph_core::paths::path_key;
use agent_graph_core::redact::{
    RedactionMode, SecretRotationBuilder, enforce_emit_redaction, write_rotation_report,
};
use agent_graph_core::search::{build_or_refresh_search_index, default_search_index_path};
use agent_graph_core::store::{
    current_fingerprint, load_full, read_counts, read_store_meta, write_store_meta,
};
use chrono::Utc;
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::tempdir;

fn synthetic_bearer_fixture(suffix: &str) -> String {
    ["Bearer", &format!("token_{suffix}_0123456789abcdef")].join(" ")
}

fn synthetic_akid_fixture() -> String {
    ["AKIA", "IOSFODNN7EXAMPLE"].concat()
}

#[test]
fn explicit_redaction_mode_persists_and_rotation_report_has_zero_raw_secrets() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let bearer_secret = synthetic_bearer_fixture("privacy");
    let aws_secret = synthetic_akid_fixture();
    let now = Utc::now().naive_utc();

    let mut emit = Emit {
        sessions: vec![SessionRow {
            session_id: "s-priv-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/s1.jsonl".to_string(),
            title: Some(format!("Session using {bearer_secret}")),
            started_at: Some(now),
            ended_at: Some(now),
            project: Some("/tmp/proj".to_string()),
            project_key: Some("/tmp/proj".to_string()),
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 1,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![StepRow {
            model: None,
            step_id: "st-priv-1".to_string(),
            session_id: "s-priv-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(now),
            text_len: 80,
            text: Some(format!("export TEST_KEY={aws_secret} and {bearer_secret}")),
            usage: None,
        }],
        tool_calls: vec![ToolCallRow {
            call_id: "tc-priv-1".to_string(),
            native_call_id: Some("call_1".to_string()),
            step_id: "st-priv-1".to_string(),
            session_id: "s-priv-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            tool_class: "shell".to_string(),
            raw_tool: "Bash".to_string(),
            ts: Some(now),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: Some(format!("curl -H \"Authorization: {bearer_secret}\"")),
        }],
        file_touches: Vec::new(),
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };

    let mut off_emit = emit.clone();
    enforce_emit_redaction(&mut off_emit, RedactionMode::Off);
    assert!(
        off_emit.sessions[0]
            .title
            .as_deref()
            .unwrap()
            .contains(&bearer_secret)
    );
    assert!(!off_emit.secret_findings.is_empty());

    enforce_emit_redaction(&mut emit, RedactionMode::Full);
    assert!(
        !emit.sessions[0]
            .title
            .as_deref()
            .unwrap()
            .contains(&bearer_secret)
    );
    assert!(!emit.steps[0].text.as_deref().unwrap().contains(&aws_secret));
    assert!(
        !emit.steps[0]
            .text
            .as_deref()
            .unwrap()
            .contains(&bearer_secret)
    );
    assert!(
        !emit.tool_calls[0]
            .arg_preview
            .as_deref()
            .unwrap()
            .contains(&bearer_secret)
    );

    let mut rot = SecretRotationBuilder::default();
    rot.record(
        &emit.secret_findings,
        AGENT_CLAUDE,
        &["s-priv-1".to_string()],
        Some("/tmp/s1.jsonl"),
    );
    let report = rot.finish("2026-12-08T12:00:00+00:00", RedactionMode::Full);
    let rot_path = out_dir.join("secret-rotation-report.json");
    write_rotation_report(&rot_path, &report).unwrap();
    let json_text = std::fs::read_to_string(&rot_path).unwrap();
    assert!(!json_text.contains(&bearer_secret));
    assert!(!json_text.contains(&aws_secret));
    assert!(report.unique_secrets >= 2);
    assert!(report.items.iter().all(|i| i.fingerprint_prefix.len() == 8));

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();
    let mut meta = BTreeMap::new();
    meta.insert("redaction_mode".to_string(), "full".to_string());
    meta.insert("text_mode".to_string(), "redacted".to_string());
    write_store_meta(&db_path, &meta).unwrap();

    let read_back = read_store_meta(&db_path).unwrap();
    assert_eq!(
        read_back.get("redaction_mode").map(String::as_str),
        Some("full")
    );

    let man = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        redaction_mode: "full".to_string(),
        schema_fingerprint: current_fingerprint(false),
        derivation_version: DERIVATION_VERSION,
        provenance_fingerprint: None,
        built_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        files: BTreeMap::new(),
    };
    let man_path = out_dir.join("manifest.json");
    write_manifest(&man_path, &man).unwrap();
    let loaded_man = load_manifest(&man_path).unwrap();
    assert_eq!(loaded_man.redaction_mode, "full");
}

#[test]
fn export_and_pack_redaction_is_independent_of_storage_policy() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();
    let touched = proj_dir.join("config.rs");
    std::fs::write(&touched, "// config\n").unwrap();

    let raw_secret = synthetic_bearer_fixture("export_raw_test");
    let now = Utc::now().naive_utc();
    let proj_norm =
        agent_graph_core::paths::normalize_path(Some(&proj_dir.display().to_string())).unwrap();
    let touched_norm =
        agent_graph_core::paths::normalize_path(Some(&touched.display().to_string())).unwrap();

    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "s-raw-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/raw.jsonl".to_string(),
            title: Some(format!("Raw title {raw_secret}")),
            started_at: Some(now),
            ended_at: Some(now),
            project: Some(proj_norm.clone()),
            project_key: Some(path_key(&proj_norm)),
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
            workspace_original: None,
        }],
        steps: vec![StepRow {
            model: None,
            step_id: "st-raw-1".to_string(),
            session_id: "s-raw-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(now),
            text_len: 80,
            text: Some(format!("Using {raw_secret} to test export redaction")),
            usage: None,
        }],
        tool_calls: Vec::new(),
        file_touches: vec![agent_graph_core::FileTouchRow {
            call_id: None,
            step_id: Some("st-raw-1".to_string()),
            session_id: "s-raw-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            path: touched_norm.clone(),
            path_key: path_key(&touched_norm),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(now),
            ..Default::default()
        }],
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();
    let mut meta = BTreeMap::new();
    meta.insert("redaction_mode".to_string(), "off".to_string());
    write_store_meta(&db_path, &meta).unwrap();

    let roots = ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "r1".to_string(),
        path: proj_dir.display().to_string(),
        label: None,
        allow_subjects: Vec::new(),
        allow_inferred: true,
    }]);

    let signer = Ed25519Signer::generate("export-test").unwrap();
    let ctx_full = HostContext::standalone(&out_dir)
        .unwrap()
        .with_roots(Arc::new(roots.clone()))
        .with_redactor(Arc::new(BuiltinRedactionPolicy))
        .with_signer(Arc::new(signer));
    let svc_full = McpService::new(ctx_full, Some(out_dir.clone()));
    let slice_resp = svc_full.get_session(&GetSessionRequest {
        credential: None,
        root_id: Some("r1".to_string()),
        session_id: "s-raw-1".to_string(),
        start_seq: None,
        around_step: None,
        tail: Some(5),
        limit: Some(10),
        max_tool_chars: None,
        include_markdown: Some(true),
        budget: BudgetOptions::default(),
    });
    assert!(slice_resp.ok);
    let slice_json = serde_json::to_string(&slice_resp).unwrap();
    assert!(!slice_json.contains(&raw_secret));
    assert!(slice_json.contains("[REDACTED:bearer]"));

    let pack_full = build_signed_pack(
        &HostContext::standalone(&out_dir)
            .unwrap()
            .with_roots(Arc::new(roots.clone()))
            .with_redactor(Arc::new(BuiltinRedactionPolicy)),
        &PackRequest {
            credential: None,
            root_id: Some("r1"),
            path: &touched.display().to_string(),
            observed_only: true,
            max_touches: 10,
            max_steps_per_session: 10,
        },
    )
    .unwrap();
    let pack_json = serde_json::to_string(&pack_full).unwrap();
    assert!(!pack_json.contains(&raw_secret));
    assert!(pack_full.redaction_hits >= 1);

    let ctx_off = HostContext::standalone(&out_dir)
        .unwrap()
        .with_roots(Arc::new(roots))
        .with_redactor(Arc::new(NoopRedactionPolicy));
    let svc_off = McpService::new(ctx_off, Some(out_dir));
    let slice_off = svc_off.get_session(&GetSessionRequest {
        credential: None,
        root_id: Some("r1".to_string()),
        session_id: "s-raw-1".to_string(),
        start_seq: None,
        around_step: None,
        tail: Some(5),
        limit: Some(10),
        max_tool_chars: None,
        include_markdown: Some(true),
        budget: BudgetOptions::default(),
    });
    assert!(
        serde_json::to_string(&slice_off)
            .unwrap()
            .contains(&raw_secret)
    );
}

#[test]
fn exclude_agent_skips_scans_without_deleting_files_and_supports_keep_or_purge() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let claude_root = tmp.path().join("claude_root").join("projects").join("proj");
    let codex_root = tmp.path().join("codex_root");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&claude_root).unwrap();
    std::fs::create_dir_all(&codex_root).unwrap();

    let claude_file = claude_root.join("c1.jsonl");
    std::fs::write(
        &claude_file,
        format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "cu1",
                "sessionId": "s-cl-1",
                "cwd": tmp.path().display().to_string(),
                "timestamp": "2026-12-08T10:00:00Z",
                "message": { "role": "user", "content": "Claude step" }
            })
        ),
    )
    .unwrap();

    let codex_file = codex_root.join("rollout-2026-12-08T10-00-00-cx1.jsonl");
    std::fs::write(
        &codex_file,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "timestamp": "2026-12-08T10:00:00Z",
                "type": "session_meta",
                "payload": { "id": "s-cx-1", "cwd": tmp.path().display().to_string() }
            }),
            serde_json::json!({
                "timestamp": "2026-12-08T10:00:02Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{ "type": "input_text", "text": "Codex step" }]
                }
            })
        ),
    )
    .unwrap();

    let claude_emit =
        parse_agent_file(AGENT_CLAUDE, &claude_file, TextMode::TieredRedacted).unwrap();
    let codex_emit = parse_agent_file(AGENT_CODEX, &codex_file, TextMode::TieredRedacted).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");
    let counts = load_full(&db_path, &[claude_emit, codex_emit], false).unwrap();
    assert_eq!(counts.sessions, 2);

    let mut man_files = BTreeMap::new();
    man_files.insert(
        manifest_key(&claude_file),
        FileEntry {
            dep_token: None,
            agent: AGENT_CLAUDE.to_string(),
            size: 100,
            mtime_ns: 1,
            sessions: vec!["s-cl-1".to_string()],
            pruned: None,
            pruned_at: None,
        },
    );
    man_files.insert(
        manifest_key(&codex_file),
        FileEntry {
            dep_token: None,
            agent: AGENT_CODEX.to_string(),
            size: 100,
            mtime_ns: 1,
            sessions: vec!["s-cx-1".to_string()],
            pruned: None,
            pruned_at: None,
        },
    );
    let man = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        redaction_mode: "full".to_string(),
        schema_fingerprint: current_fingerprint(false),
        derivation_version: DERIVATION_VERSION,
        provenance_fingerprint: None,
        built_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        files: man_files,
    };
    let man_path = out_dir.join("manifest.json");
    write_manifest(&man_path, &man).unwrap();

    let res_keep = exclude_agent(&out_dir, AGENT_CODEX, false).unwrap();
    assert!(res_keep.kept_archived_rows);
    assert_eq!(res_keep.purged_archived_sessions, 0);
    assert!(codex_file.is_file());
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);
    assert_eq!(
        load_ops_config(&out_dir).unwrap().excluded_agents,
        vec![AGENT_CODEX.to_string()]
    );

    let roots = BTreeMap::from([
        (AGENT_CLAUDE.to_string(), tmp.path().join("claude_root")),
        (AGENT_CODEX.to_string(), codex_root),
    ]);
    let agents = vec![AGENT_CLAUDE.to_string(), AGENT_CODEX.to_string()];
    let plan = build_plan_with_options(
        &agents,
        &roots,
        true,
        true,
        Some(&man),
        "redacted",
        "full",
        &man.schema_fingerprint,
        DERIVATION_VERSION,
        None,
        &[AGENT_CODEX.to_string()],
        None,
    );
    assert!(!plan.agent_files.contains_key(AGENT_CODEX));
    assert!(plan.pruned_paths.is_empty());

    let res_purge = exclude_agent(&out_dir, AGENT_CODEX, true).unwrap();
    assert_eq!(res_purge.purged_archived_sessions, 1);
    assert!(codex_file.is_file());
    assert_eq!(read_counts(&db_path).unwrap().sessions, 1);
    assert_eq!(load_manifest(&man_path).unwrap().files.len(), 1);

    let included = include_agent(&out_dir, AGENT_CODEX).unwrap();
    assert!(included.is_empty());
}

#[test]
fn doctor_is_read_only_and_apply_plan_requires_matching_fingerprint() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "s-doc-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/doc.jsonl".to_string(),
            title: Some("Doctor check session".to_string()),
            started_at: Some(now),
            ended_at: Some(now),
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
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![StepRow {
            model: None,
            step_id: "st-doc-1".to_string(),
            session_id: "s-doc-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(now),
            text_len: 12,
            text: Some("doctor test".to_string()),
            usage: None,
        }],
        tool_calls: Vec::new(),
        file_touches: Vec::new(),
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let man = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        redaction_mode: "full".to_string(),
        schema_fingerprint: current_fingerprint(false),
        derivation_version: DERIVATION_VERSION,
        provenance_fingerprint: None,
        built_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        files: BTreeMap::new(),
    };
    write_manifest(&out_dir.join("manifest.json"), &man).unwrap();

    let health = compute_health(&out_dir).unwrap();
    assert!(!health.search_index_exists);
    let doctor = run_doctor(&out_dir).unwrap();
    assert!(!doctor.healthy);
    let idx_path = agent_graph_core::search::default_search_index_path(&db_path);
    assert!(!idx_path.exists());

    let plan_path = write_repair_plan(&out_dir, &doctor).unwrap().unwrap();
    let expected_fp = doctor.repair_plan.unwrap().fingerprint;

    let wrong = apply_repair_plan(&out_dir, &plan_path, "0000badfingerprint");
    assert!(wrong.is_err());
    assert!(!idx_path.exists());

    let applied = apply_repair_plan(&out_dir, &plan_path, &expected_fp).unwrap();
    assert_eq!(applied.actions_executed, 1);
    assert!(idx_path.is_file());
    let doctor_after = run_doctor(&out_dir).unwrap();
    assert!(doctor_after.healthy);
}

#[test]
fn stale_on_read_writes_cooldown_lock_and_suppresses_stampedes() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "s-stale-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/stale.jsonl".to_string(),
            title: Some("Stale test".to_string()),
            started_at: Some(now),
            ended_at: Some(now),
            project: None,
            project_key: None,
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 0,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: Vec::new(),
        tool_calls: Vec::new(),
        file_touches: Vec::new(),
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };
    load_full(&out_dir.join("agentgraph.duckdb"), &[emit], false).unwrap();

    let fresh_man = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        redaction_mode: "full".to_string(),
        schema_fingerprint: current_fingerprint(false),
        derivation_version: DERIVATION_VERSION,
        provenance_fingerprint: None,
        built_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        files: BTreeMap::new(),
    };
    write_manifest(&out_dir.join("manifest.json"), &fresh_man).unwrap();
    let fresh_res = maybe_spawn_stale_refresh(&out_dir, 900, None);
    assert!(!fresh_res.stale);
    assert!(!fresh_res.spawned);

    let mut old_man = fresh_man;
    old_man.built_at = "2020-01-01T00:00:00+00:00".to_string();
    write_manifest(&out_dir.join("manifest.json"), &old_man).unwrap();

    let missing_bin = tmp.path().join("no-such-agent-graph-bin");
    let first = maybe_spawn_stale_refresh(&out_dir, 900, Some(&missing_bin));
    assert!(first.stale);
    assert!(first.lock_path.is_file());

    let second = maybe_spawn_stale_refresh(&out_dir, 900, Some(&missing_bin));
    assert!(second.stale);
    assert!(!second.spawned);
    assert_eq!(second.reason, "refresh cooldown active");
}

#[test]
fn selftest_runs_full_pipeline_cleanly() {
    let report = run_selftest().unwrap();
    assert!(report.passed, "selftest failed: {:?}", report.checks);
    assert!(report.checks.len() >= 5);
}

#[test]
fn legacy_manifest_missing_redaction_mode_triggers_full_privacy_rebuild() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");
    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "s-leg-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/leg.jsonl".to_string(),
            title: Some("legacy".to_string()),
            started_at: Some(now),
            ended_at: Some(now),
            project: None,
            project_key: None,
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 0,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        ..Default::default()
    };
    load_full(&db_path, &[emit], false).unwrap();

    // Write legacy manifest JSON lacking `redaction_mode`.
    let fp = current_fingerprint(false);
    let legacy_json = serde_json::json!({
        "version": MANIFEST_VERSION,
        "text_mode": "redacted",
        "schema_fingerprint": fp,
        "derivation_version": DERIVATION_VERSION,
        "built_at": "2026-12-01T00:00:00Z",
        "files": {}
    });
    let man_path = out_dir.join("manifest.json");
    std::fs::write(
        &man_path,
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    let loaded = load_manifest(&man_path).unwrap();
    assert_eq!(loaded.redaction_mode, "legacy-unverified");

    let claude_root = tmp.path().join("claude_root");
    std::fs::create_dir_all(&claude_root).unwrap();
    let roots = BTreeMap::from([(AGENT_CLAUDE.to_string(), claude_root)]);
    let plan = build_plan_with_options(
        &[AGENT_CLAUDE.to_string()],
        &roots,
        true,
        true,
        Some(&loaded),
        "redacted",
        "full",
        &fp,
        DERIVATION_VERSION,
        None,
        &[],
        None,
    );
    assert!(plan.full);
    assert!(plan.reason.contains("legacy-unverified -> full"));
}

#[test]
fn apply_repair_plan_rejects_mismatched_out_dir() {
    let tmp = tempdir().unwrap();
    let out_a = tmp.path().join("out_a");
    let out_b = tmp.path().join("out_b");
    std::fs::create_dir_all(&out_a).unwrap();
    std::fs::create_dir_all(&out_b).unwrap();

    let now = Utc::now().naive_utc();
    let make_emit = |sid: &str| Emit {
        sessions: vec![SessionRow {
            session_id: sid.to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: format!("/tmp/{sid}.jsonl"),
            title: Some("dir bind test".to_string()),
            started_at: Some(now),
            ended_at: Some(now),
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
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![StepRow {
            model: None,
            step_id: format!("st-{sid}"),
            session_id: sid.to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(now),
            text_len: 5,
            text: Some("hello".to_string()),
            usage: None,
        }],
        ..Default::default()
    };

    for (dir, sid) in [(&out_a, "s-a"), (&out_b, "s-b")] {
        load_full(&dir.join("agentgraph.duckdb"), &[make_emit(sid)], false).unwrap();
        let man = Manifest {
            version: MANIFEST_VERSION,
            text_mode: "redacted".to_string(),
            redaction_mode: "full".to_string(),
            schema_fingerprint: current_fingerprint(false),
            derivation_version: DERIVATION_VERSION,
            provenance_fingerprint: None,
            built_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
            files: BTreeMap::new(),
        };
        write_manifest(&dir.join("manifest.json"), &man).unwrap();
    }

    let doc_a = run_doctor(&out_a).unwrap();
    let plan_path = write_repair_plan(&out_a, &doc_a).unwrap().unwrap();
    let fp = doc_a.repair_plan.unwrap().fingerprint;

    // Applying out_a's plan against out_b must fail without touching out_b's index.
    let mismatch = apply_repair_plan(&out_b, &plan_path, &fp);
    assert!(mismatch.is_err());
    assert!(!default_search_index_path(&out_b.join("agentgraph.duckdb")).exists());
    assert!(!default_search_index_path(&out_a.join("agentgraph.duckdb")).exists());
}

struct MockFixedEmbedder;

impl Embedder for MockFixedEmbedder {
    fn model_id(&self) -> &'static str {
        "mock-embed-v1"
    }

    fn dimension(&self) -> usize {
        3
    }

    fn is_available(&self) -> bool {
        true
    }

    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        Ok(texts.iter().map(|_| vec![1.0_f32, 0.0, 0.0]).collect())
    }
}

#[test]
fn refresh_index_without_embedder_preserves_cached_embeddings() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");
    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "s-emb-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/emb.jsonl".to_string(),
            title: Some("Emb preserve".to_string()),
            started_at: Some(now),
            ended_at: Some(now),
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
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![StepRow {
            model: None,
            step_id: "st-emb-1".to_string(),
            session_id: "s-emb-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(now),
            text_len: 20,
            text: Some("preserve vector cache".to_string()),
            usage: None,
        }],
        ..Default::default()
    };
    load_full(&db_path, &[emit], false).unwrap();

    let idx_path = default_search_index_path(&db_path);
    let emb = MockFixedEmbedder;
    let first = build_or_refresh_search_index(&db_path, &idx_path, Some(&emb), false).unwrap();
    assert_eq!(first.embedded_docs, 1);
    assert_eq!(first.embedder_model, "mock-embed-v1");

    // Simulate automated refresh with embedder=None (NoopEmbedder): vectors MUST survive.
    let second = build_or_refresh_search_index(&db_path, &idx_path, None, true).unwrap();
    assert_eq!(second.embedded_docs, 1);
    assert_eq!(second.embedder_model, "mock-embed-v1");
}

#[test]
fn the_default_stale_threshold_outlasts_one_scheduled_refresh_interval() {
    // `status` should not report a graph as stale between two scheduled refreshes:
    // only once a refresh is missed or fails.
    let interval_secs =
        u64::from(agent_graph_core::hooks_install::HooksInstallOptions::default().interval_minutes)
            * 60;
    let threshold = agent_graph_core::ops::DEFAULT_STALE_THRESHOLD_SECS;
    assert!(
        threshold > interval_secs,
        "{threshold}s <= {interval_secs}s"
    );
    assert!(
        threshold < 2 * interval_secs,
        "one missed refresh must still be flagged"
    );
}

#[test]
fn a_saved_old_default_threshold_is_read_as_the_new_default() {
    use agent_graph_core::ops::{
        DEFAULT_STALE_THRESHOLD_SECS, OpsConfig, load_ops_config, ops_config_path, save_ops_config,
    };
    let tmp = tempdir().unwrap();
    let out = tmp.path();

    // `config set-redaction` on an older build wrote the old default with it.
    std::fs::write(
        ops_config_path(out),
        r#"{"excluded_agents":[],"stale_threshold_secs":900,"redaction_mode":"off","updated_at":""}"#,
    )
    .unwrap();
    let cfg = load_ops_config(out).unwrap();
    assert_eq!(cfg.stale_threshold_override, None);
    assert_eq!(cfg.stale_threshold_secs(), DEFAULT_STALE_THRESHOLD_SECS);

    // Saving a config with no override leaves the key out, so the default can move.
    save_ops_config(out, &cfg).unwrap();
    let saved = std::fs::read_to_string(ops_config_path(out)).unwrap();
    assert!(!saved.contains("stale_threshold_secs"), "{saved}");

    // A threshold someone chose survives a save and a load.
    let chosen = OpsConfig {
        stale_threshold_override: Some(1_200),
        ..cfg
    };
    save_ops_config(out, &chosen).unwrap();
    assert_eq!(load_ops_config(out).unwrap().stale_threshold_secs(), 1_200);
}

#[test]
fn a_900_threshold_set_on_this_build_is_kept() {
    use agent_graph_core::ops::{OpsConfig, load_ops_config, save_ops_config};
    let tmp = tempdir().unwrap();
    let out = tmp.path();
    let chosen = OpsConfig {
        stale_threshold_override: Some(900),
        ..OpsConfig::default()
    };
    save_ops_config(out, &chosen).unwrap();
    let loaded = load_ops_config(out).unwrap();
    assert_eq!(loaded.stale_threshold_secs(), 900);
    // And it survives another save, such as `config set-redaction`.
    save_ops_config(out, &loaded).unwrap();
    assert_eq!(load_ops_config(out).unwrap().stale_threshold_secs(), 900);
}
