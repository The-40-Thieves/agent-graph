use agent_graph_core::adapters::{
    AGENT_AIDER, AGENT_ANTIGRAVITY, AGENT_CHAT_EXPORT, AGENT_CLAUDE, AGENT_CLAUDE_DESKTOP,
    AGENT_CLINE, AGENT_CODEX, AGENT_COPILOT, AGENT_CURSOR, AGENT_DROID, AGENT_GEMINI_CLI,
    AGENT_GROK, AGENT_HERMES, AGENT_JUNIE, AGENT_MUSE, AGENT_OPENCODE, AGENT_QWEN,
    AGENT_VSCODE_COPILOT, AGENT_WINDSURF, AGENT_ZED, parse_agent_file,
};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, TextMode, ToolCallRow};
use agent_graph_core::paths::path_key;
use agent_graph_core::session_ops::{
    AddBookmarkRequest, ExpandContextOptions, ExportFormat, ExportOptions, ResumeOptions,
    TransferMode, TransferOptions, add_bookmark, build_resume_plan, decrypt_export_envelope,
    decrypt_export_file, execute_resume, expand_context, export_session, list_bookmarks,
    list_session_annotations, remove_bookmark, rename_annotation_sessions, transfer_session,
    update_session_annotation,
};
use agent_graph_core::store::load_full;
use chrono::{NaiveDate, Utc};
use tempfile::tempdir;

fn dynamic_bearer_secret(tag: &str) -> String {
    let prefix = ["tok", "_", "demo"].concat();
    ["Bearer ", &prefix, "_", tag, "_0123456789abcdefghijklm"].concat()
}

fn build_fixture_emit(
    proj_dir: &str,
    claude_file: &str,
    codex_file: &str,
    grok_file: &str,
    ag_file: &str,
    secret: &str,
) -> Emit {
    let ts = NaiveDate::from_ymd_opt(2026, 12, 8)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-claude-1".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: claude_file.to_string(),
                title: Some("Claude ops test".to_string()),
                started_at: Some(ts),
                ended_at: Some(ts),
                project: Some(proj_dir.to_string()),
                project_key: Some(path_key(proj_dir)),
                git_branch: Some("main".to_string()),
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 3,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("local".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "rollout-2026-12-08-cx".to_string(),
                thread_id: Some("019c1234-codex-uuid".to_string()),
                agent: AGENT_CODEX.to_string(),
                source_path: codex_file.to_string(),
                title: Some("Codex resume test".to_string()),
                started_at: Some(ts),
                ended_at: Some(ts),
                project: Some(proj_dir.to_string()),
                project_key: Some(path_key(proj_dir)),
                git_branch: None,
                model: Some("gpt-5-codex".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("local".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "grok-sess-42".to_string(),
                thread_id: None,
                agent: AGENT_GROK.to_string(),
                source_path: grok_file.to_string(),
                title: Some("Grok resume test".to_string()),
                started_at: Some(ts),
                ended_at: Some(ts),
                project: Some(proj_dir.to_string()),
                project_key: Some(path_key(proj_dir)),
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
            },
            SessionRow {
                session_id: "ag-brain-99".to_string(),
                thread_id: None,
                agent: AGENT_ANTIGRAVITY.to_string(),
                source_path: ag_file.to_string(),
                title: Some("Antigravity pruned test".to_string()),
                started_at: Some(ts),
                ended_at: Some(ts),
                project: Some(proj_dir.to_string()),
                project_key: Some(path_key(proj_dir)),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: true,
                source_id: Some("local".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
        ],
        steps: vec![
            StepRow {
                model: None,
                step_id: "st-0".to_string(),
                session_id: "sess-claude-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(ts),
                text_len: 40,
                text: Some(format!("Check C:\\Users\\alice\\secret.txt with {secret}")),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-1".to_string(),
                session_id: "sess-claude-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: Some("st-0".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "reasoning".to_string(),
                ts: Some(ts),
                text_len: 18,
                text: Some("Inspecting config.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-2".to_string(),
                session_id: "sess-claude-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 2,
                prev_step_id: Some("st-1".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts),
                text_len: 20,
                text: Some("Updated /home/bob/app.rs safely.".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: "tc-1".to_string(),
            native_call_id: None,
            step_id: "st-2".to_string(),
            session_id: "sess-claude-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            tool_class: "bash".to_string(),
            raw_tool: "Bash".to_string(),
            ts: Some(ts),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: Some(format!("curl -H '{secret}' https://example.com")),
        }],
        file_touches: vec![FileTouchRow {
            call_id: Some("tc-1".to_string()),
            step_id: Some("st-2".to_string()),
            session_id: "sess-claude-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            path: "/home/bob/app.rs".to_string(),
            path_key: "/home/bob/app.rs".to_string(),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(ts),
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn resume_plans_cover_all_four_harnesses_and_reject_pruned_sessions() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();

    let claude_f = tmp.path().join("cl.jsonl");
    let codex_f = tmp.path().join("cx.jsonl");
    let grok_f = tmp.path().join("gr.jsonl");
    let ag_f = tmp.path().join("ag.json");
    for f in [&claude_f, &codex_f, &grok_f] {
        std::fs::write(f, "{}\n").unwrap();
    }

    let db_path = out_dir.join("agentgraph.duckdb");
    let emit = build_fixture_emit(
        &proj_dir.display().to_string(),
        &claude_f.display().to_string(),
        &codex_f.display().to_string(),
        &grok_f.display().to_string(),
        &ag_f.display().to_string(),
        &dynamic_bearer_secret("res"),
    );
    load_full(&db_path, &[emit], false).unwrap();

    let opts = ResumeOptions::default();
    let p_cl = build_resume_plan(&db_path, Some(&out_dir), "sess-claude-1", &opts).unwrap();
    assert!(p_cl.resumable);
    assert_eq!(p_cl.program, "claude");
    assert_eq!(p_cl.args, vec!["--resume", "sess-claude-1"]);

    let p_cx = build_resume_plan(&db_path, Some(&out_dir), "rollout-2026", &opts).unwrap();
    assert!(p_cx.resumable);
    assert_eq!(p_cx.program, "codex");
    assert_eq!(p_cx.args, vec!["resume", "019c1234-codex-uuid"]);

    let p_gr = build_resume_plan(&db_path, Some(&out_dir), "grok-sess-42", &opts).unwrap();
    assert!(p_gr.resumable);
    assert_eq!(p_gr.program, "grok");
    assert_eq!(p_gr.args, vec!["--resume", "grok-sess-42"]);

    let p_ag = build_resume_plan(&db_path, Some(&out_dir), "ag-brain-99", &opts).unwrap();
    assert!(!p_ag.resumable);
    assert_eq!(p_ag.program, "agy");
    assert_eq!(p_ag.args, vec!["--conversation", "ag-brain-99"]);
    assert!(p_ag.pruned_reason.unwrap().contains("source_pruned=true"));
}

#[allow(clippy::too_many_arguments)]
fn mk_resume_session(
    session_id: &str,
    thread_id: Option<&str>,
    agent: &str,
    source_path: &str,
    project: &str,
    ts: chrono::NaiveDateTime,
    source_pruned: bool,
    source_kind: Option<&str>,
) -> SessionRow {
    SessionRow {
        session_id: session_id.to_string(),
        thread_id: thread_id.map(ToString::to_string),
        agent: agent.to_string(),
        source_path: source_path.to_string(),
        title: Some(format!("Session {session_id}")),
        started_at: Some(ts),
        ended_at: Some(ts),
        project: Some(project.to_string()),
        project_key: Some(path_key(project)),
        git_branch: None,
        model: None,
        parent_session_id: None,
        is_subagent: false,
        n_steps: 1,
        n_tool_calls: 0,
        cli_version: None,
        source_pruned,
        source_id: Some(source_kind.unwrap_or("local").to_string()),
        source_kind: Some(source_kind.unwrap_or("local").to_string()),
        workspace_original: Some(project.to_string()),
    }
}

#[test]
fn resume_plans_cover_all_15_adapters_and_guard_unsafe_ids() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();
    let live_file = tmp.path().join("live.json");
    std::fs::write(&live_file, "{}\n").unwrap();
    let src = live_file.display().to_string();
    let proj = proj_dir.display().to_string();
    let ts = NaiveDate::from_ymd_opt(2026, 12, 14)
        .unwrap()
        .and_hms_opt(9, 0, 0)
        .unwrap();

    let emit = Emit {
        sessions: vec![
            mk_resume_session("cl-1", None, AGENT_CLAUDE, &src, &proj, ts, false, None),
            mk_resume_session(
                "codex-state:cx-1",
                Some("cx-uuid-1"),
                AGENT_CODEX,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "grok:gr-1",
                Some("gr-1"),
                AGENT_GROK,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "ag-1",
                None,
                AGENT_ANTIGRAVITY,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "gemini-cli:stem-1",
                Some("gem-uuid-1"),
                AGENT_GEMINI_CLI,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "gemini-cli:rem-1",
                Some("gem-rem-1"),
                AGENT_GEMINI_CLI,
                &src,
                &proj,
                ts,
                false,
                Some("remote"),
            ),
            mk_resume_session(
                "opencode:oc-1",
                Some("oc-1"),
                AGENT_OPENCODE,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "copilot:cp-1",
                Some("cp-1"),
                AGENT_COPILOT,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "cursor:cur-1",
                None,
                AGENT_CURSOR,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session("qwen:qw-1", None, AGENT_QWEN, &src, &proj, ts, false, None),
            mk_resume_session(
                "droid:dr-1",
                Some("dr-uuid-1"),
                AGENT_DROID,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            // Hermes `session_id` (`hermes:<hs.id>`) must win over external chat `thread_id`.
            mk_resume_session(
                "hermes:hm-pk-1",
                Some("discord-chan-999"),
                AGENT_HERMES,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "muse:ms-1",
                Some("ms-stream-1"),
                AGENT_MUSE,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "junie:jn-1",
                None,
                AGENT_JUNIE,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "claude-desktop:cd-cli",
                Some("cd-cli-uuid"),
                AGENT_CLAUDE_DESKTOP,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "claude-desktop:cd-gui",
                None,
                AGENT_CLAUDE_DESKTOP,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "chat-export:chatgpt:exp-1",
                Some("exp-1"),
                AGENT_CHAT_EXPORT,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "gemini-cli:bad-flag",
                Some("--evil-flag"),
                AGENT_GEMINI_CLI,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "codex:bad-ctrl",
                Some("bad\nid"),
                AGENT_CODEX,
                &src,
                &proj,
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "mystery-1",
                None,
                "mystery_agent",
                &src,
                &proj,
                ts,
                false,
                None,
            ),
        ],
        ..Default::default()
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let opts = ResumeOptions::default();
    let expected: [(&str, &str, Vec<&str>); 14] = [
        ("cl-1", "claude", vec!["--resume", "cl-1"]),
        ("codex-state:cx-1", "codex", vec!["resume", "cx-uuid-1"]),
        ("grok:gr-1", "grok", vec!["--resume", "gr-1"]),
        ("ag-1", "agy", vec!["--conversation", "ag-1"]),
        (
            "gemini-cli:stem-1",
            "gemini",
            vec!["--resume", "gem-uuid-1"],
        ),
        ("opencode:oc-1", "opencode", vec!["--session", "oc-1"]),
        ("copilot:cp-1", "copilot", vec!["--resume", "cp-1"]),
        ("cursor:cur-1", "cursor-agent", vec!["--resume", "cur-1"]),
        ("qwen:qw-1", "qwen", vec!["--resume", "qw-1"]),
        ("droid:dr-1", "droid", vec!["--resume", "dr-uuid-1"]),
        ("hermes:hm-pk-1", "hermes", vec!["--resume", "hm-pk-1"]),
        ("muse:ms-1", "muse", vec!["resume", "ms-stream-1"]),
        ("junie:jn-1", "junie", vec!["--session-id", "jn-1"]),
        (
            "claude-desktop:cd-cli",
            "claude",
            vec!["--resume", "cd-cli-uuid"],
        ),
    ];
    for (sid, prog, args) in expected {
        let plan = build_resume_plan(&db_path, Some(&out_dir), sid, &opts).unwrap();
        assert!(
            plan.resumable,
            "expected {sid} to be resumable: {:?}",
            plan.pruned_reason
        );
        assert_eq!(plan.program, prog, "program mismatch for {sid}");
        let expected_args: Vec<String> = args.into_iter().map(ToString::to_string).collect();
        assert_eq!(plan.args, expected_args, "args mismatch for {sid}");
    }

    // Remote gemini_cli session reports non-resumable cleanly.
    let p_rem = build_resume_plan(&db_path, Some(&out_dir), "gemini-cli:rem-1", &opts).unwrap();
    assert!(!p_rem.resumable);
    assert!(
        p_rem
            .pruned_reason
            .as_deref()
            .unwrap_or("")
            .contains("remote")
    );

    // GUI-only claude_desktop and static chat_export return Ok(resumable=false) with claude_code handoff hint.
    for (sid, msg_needle) in [
        ("claude-desktop:cd-gui", "cliSessionId"),
        ("chat-export:chatgpt:exp-1", "chat_export"),
    ] {
        let plan = build_resume_plan(&db_path, Some(&out_dir), sid, &opts).unwrap();
        assert!(!plan.resumable);
        assert!(plan.native_resume_id.is_empty());
        assert!(plan.program.is_empty());
        assert!(plan.args.is_empty());
        assert!(
            plan.pruned_reason
                .as_deref()
                .unwrap_or("")
                .contains(msg_needle)
        );
        assert!(
            plan.fallback_hint
                .as_deref()
                .unwrap_or("")
                .contains("--to claude_code")
        );
        assert!(execute_resume(&plan).is_err());
    }

    // Flag injection, control chars, and unsupported agents return Err.
    assert!(build_resume_plan(&db_path, Some(&out_dir), "gemini-cli:bad-flag", &opts).is_err());
    assert!(build_resume_plan(&db_path, Some(&out_dir), "codex:bad-ctrl", &opts).is_err());
    assert!(build_resume_plan(&db_path, Some(&out_dir), "mystery-1", &opts).is_err());
}

#[test]
fn resume_review_regressions_junie_events_gemini_project_and_cursor_strict_binary() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("gemini_proj");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();

    // 1. Standard Junie layout: sessions/<session_id>/events.jsonl
    let junie_sess_dir = tmp
        .path()
        .join("junie")
        .join("sessions")
        .join("session-251209-172932-1ze8");
    std::fs::create_dir_all(&junie_sess_dir).unwrap();
    let junie_events = junie_sess_dir.join("events.jsonl");
    std::fs::write(
        &junie_events,
        "{\"timestamp\":\"2026-12-14T10:00:00Z\",\"role\":\"user\",\"content\":\"hello junie\"}\n",
    )
    .unwrap();
    let junie_emit = parse_agent_file(AGENT_JUNIE, &junie_events, TextMode::Raw).unwrap();
    assert_eq!(
        junie_emit.sessions[0].session_id,
        "junie:session-251209-172932-1ze8"
    );
    assert_eq!(
        junie_emit.sessions[0].thread_id.as_deref(),
        Some("session-251209-172932-1ze8")
    );

    // 2. Legacy Junie row with generic `junie:events` in a valid session dir vs flat sessions/events.jsonl
    let legacy_junie_dir = tmp
        .path()
        .join("legacy_junie")
        .join("sessions")
        .join("session-legacy-99");
    std::fs::create_dir_all(&legacy_junie_dir).unwrap();
    let legacy_events = legacy_junie_dir.join("events.jsonl");
    std::fs::write(&legacy_events, "{}\n").unwrap();

    let flat_junie_dir = tmp.path().join("flat_junie").join("sessions");
    std::fs::create_dir_all(&flat_junie_dir).unwrap();
    let flat_events = flat_junie_dir.join("events.jsonl");
    std::fs::write(&flat_events, "{}\n").unwrap();

    // 3. Gemini CLI with .project_root vs without any project root
    let gem_with_root_dir = tmp.path().join("gemini").join("hash_with_root");
    std::fs::create_dir_all(gem_with_root_dir.join("chats")).unwrap();
    std::fs::write(
        gem_with_root_dir.join(".project_root"),
        format!("{}\n", proj_dir.display()),
    )
    .unwrap();
    let gem_chat_with = gem_with_root_dir.join("chats").join("session-with.json");
    std::fs::write(
        &gem_chat_with,
        serde_json::json!({
            "sessionId": "gem-with-root-id",
            "startTime": "2026-12-14T10:00:00Z",
            "lastUpdated": "2026-12-14T10:01:00Z",
            "messages": [{"type": "user", "content": "hi"}]
        })
        .to_string(),
    )
    .unwrap();
    let gem_emit_with = parse_agent_file(AGENT_GEMINI_CLI, &gem_chat_with, TextMode::Raw).unwrap();
    assert!(gem_emit_with.sessions[0].project.is_some());

    let gem_no_root_chats = tmp.path().join("gemini").join("hash_no_root").join("chats");
    std::fs::create_dir_all(&gem_no_root_chats).unwrap();
    let gem_chat_without = gem_no_root_chats.join("session-no-root.json");
    std::fs::write(
        &gem_chat_without,
        serde_json::json!({
            "sessionId": "gem-no-root-id",
            "startTime": "2026-12-14T10:00:00Z",
            "lastUpdated": "2026-12-14T10:01:00Z",
            "messages": [{"type": "user", "content": "hi"}]
        })
        .to_string(),
    )
    .unwrap();
    let gem_emit_without =
        parse_agent_file(AGENT_GEMINI_CLI, &gem_chat_without, TextMode::Raw).unwrap();
    assert!(gem_emit_without.sessions[0].project.is_none());

    let ts = NaiveDate::from_ymd_opt(2026, 12, 14)
        .unwrap()
        .and_hms_opt(10, 0, 0)
        .unwrap();
    let legacy_s = mk_resume_session(
        "junie:events",
        None,
        AGENT_JUNIE,
        &legacy_events.display().to_string(),
        &proj_dir.display().to_string(),
        ts,
        false,
        None,
    );

    let extra_emit = Emit {
        sessions: vec![legacy_s],
        ..Default::default()
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(
        &db_path,
        &[junie_emit, gem_emit_with, gem_emit_without, extra_emit],
        false,
    )
    .unwrap();

    let opts = ResumeOptions::default();
    let p_junie = build_resume_plan(
        &db_path,
        Some(&out_dir),
        "junie:session-251209-172932-1ze8",
        &opts,
    )
    .unwrap();
    assert!(p_junie.resumable);
    assert_eq!(p_junie.program, "junie");
    assert_eq!(
        p_junie.args,
        vec!["--session-id", "session-251209-172932-1ze8"]
    );

    let p_legacy = build_resume_plan(&db_path, Some(&out_dir), "junie:events", &opts).unwrap();
    assert!(p_legacy.resumable);
    assert_eq!(p_legacy.args, vec!["--session-id", "session-legacy-99"]);

    // Verify Gemini with .project_root resumes cleanly; Gemini without project requires --cwd.
    let p_gem_with =
        build_resume_plan(&db_path, Some(&out_dir), "gemini-cli:session-with", &opts).unwrap();
    assert!(p_gem_with.resumable);
    assert!(p_gem_with.cwd.is_some());
    assert_eq!(p_gem_with.args, vec!["--resume", "gem-with-root-id"]);

    let p_gem_without = build_resume_plan(
        &db_path,
        Some(&out_dir),
        "gemini-cli:session-no-root",
        &opts,
    )
    .unwrap();
    assert!(!p_gem_without.resumable);
    assert!(
        p_gem_without
            .pruned_reason
            .as_deref()
            .unwrap_or("")
            .contains("--cwd")
    );

    let opts_with_cwd = ResumeOptions {
        verify_local_file: true,
        cwd_override: Some(proj_dir.clone()),
    };
    let p_gem_override = build_resume_plan(
        &db_path,
        Some(&out_dir),
        "gemini-cli:session-no-root",
        &opts_with_cwd,
    )
    .unwrap();
    assert!(p_gem_override.resumable);
    assert_eq!(p_gem_override.args, vec!["--resume", "gem-no-root-id"]);

    // Flat sessions/events.jsonl without a session subdirectory must not emit `junie --session-id events`.
    let flat_db = out_dir.join("flat_junie.duckdb");
    let flat_emit = Emit {
        sessions: vec![mk_resume_session(
            "junie:events",
            None,
            AGENT_JUNIE,
            &flat_events.display().to_string(),
            &proj_dir.display().to_string(),
            ts,
            false,
            None,
        )],
        ..Default::default()
    };
    load_full(&flat_db, &[flat_emit], false).unwrap();
    let p_flat = build_resume_plan(&flat_db, Some(&out_dir), "junie:events", &opts).unwrap();
    assert!(!p_flat.resumable);
    assert!(p_flat.native_resume_id.is_empty());
    assert!(p_flat.program.is_empty());
}

#[test]
fn transfer_compact_vs_strict_and_dry_run_redact_secrets_and_homes() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();
    let secret = dynamic_bearer_secret("xfer");
    let db_path = out_dir.join("agentgraph.duckdb");
    let emit = build_fixture_emit(
        &proj_dir.display().to_string(),
        "/tmp/cl.jsonl",
        "/tmp/cx.jsonl",
        "/tmp/gr.jsonl",
        "/tmp/ag.json",
        &secret,
    );
    load_full(&db_path, &[emit], false).unwrap();

    let compact = transfer_session(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &TransferOptions {
            target_agent: AGENT_CODEX.to_string(),
            mode: TransferMode::Compact,
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(compact.tool_notes_included, 0);
    let compact_md = std::fs::read_to_string(&compact.transcript_path).unwrap();
    assert!(!compact_md.contains(&secret));
    assert!(!compact_md.contains("alice"));
    assert!(!compact_md.contains("bob"));
    assert!(compact_md.contains("[REDACTED:bearer]"));
    assert!(compact_md.contains("~\\secret.txt"));
    assert!(!compact_md.contains("[tool:Bash"));

    let strict = transfer_session(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &TransferOptions {
            target_agent: AGENT_CODEX.to_string(),
            mode: TransferMode::Strict,
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(strict.tool_notes_included, 1);
    let strict_md = std::fs::read_to_string(&strict.transcript_path).unwrap();
    assert!(strict_md.contains("[tool:Bash class=bash status=ok]"));
    assert!(strict_md.contains("[file:edit ~/app.rs (observed)]"));
    assert!(!strict_md.contains(&secret));
}

#[test]
fn export_markdown_html_redaction_and_aes_gcm_roundtrip_plus_durable_annotations() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();
    let secret = dynamic_bearer_secret("exp");
    let db_path = out_dir.join("agentgraph.duckdb");
    let emit = build_fixture_emit(
        &proj_dir.display().to_string(),
        "/tmp/cl.jsonl",
        "/tmp/cx.jsonl",
        "/tmp/gr.jsonl",
        "/tmp/ag.json",
        &secret,
    );
    load_full(&db_path, std::slice::from_ref(&emit), false).unwrap();

    // Create durable bookmark, tag & manual project in annotations.json
    let bm = add_bookmark(
        &out_dir,
        AddBookmarkRequest {
            session_id: "sess-claude-1".to_string(),
            step_id: Some("st-2".to_string()),
            seq: Some(2),
            note: "verify secret redaction".to_string(),
            tags: vec!["security".to_string()],
        },
    )
    .unwrap();
    update_session_annotation(
        &out_dir,
        "sess-claude-1",
        &["release".to_string(), "v1".to_string()],
        &[],
        Some(Some("/custom/manual-project")),
        Some(Some("pinned session")),
    )
    .unwrap();

    // Simulate a destructive full DuckDB rebuild; annotations must survive!
    std::fs::remove_file(&db_path).unwrap();
    load_full(&db_path, &[emit], false).unwrap();

    let bms = list_bookmarks(&out_dir, Some("sess-claude-1"), Some("security")).unwrap();
    assert_eq!(bms.len(), 1);
    assert_eq!(bms[0].id, bm.id);
    let anns = list_session_annotations(&out_dir, Some("release"), Some("manual-project")).unwrap();
    assert_eq!(anns.len(), 1);
    assert_eq!(anns[0].tags, vec!["release", "v1"]);

    // Plain HTML export (redacted + self-contained + includes bookmark & manual project)
    let html_res = export_session(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &ExportOptions {
            format: ExportFormat::Html,
            ..Default::default()
        },
    )
    .unwrap();
    let html = std::fs::read_to_string(&html_res.output_path).unwrap();
    assert!(!html.contains(&secret));
    assert!(html.contains("[REDACTED:bearer]"));
    assert!(html.contains("~/app.rs"));
    assert!(html.contains("/custom/manual-project"));
    assert!(html.contains("verify secret redaction"));
    assert!(!html.contains("https://cdn"));

    // Encrypted Markdown + Encrypted HTML exports & decryption verification
    let pwd = ["correct-", "horse-", &Utc::now().timestamp().to_string()].concat();
    let enc_md_path = tmp.path().join("enc.md.json");
    export_session(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &ExportOptions {
            format: ExportFormat::Markdown,
            password: Some(pwd.clone()),
            output_path: Some(enc_md_path.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let raw_enc_md = std::fs::read_to_string(&enc_md_path).unwrap();
    assert!(!raw_enc_md.contains("Updated ~/app.rs"));
    assert!(decrypt_export_envelope(&raw_enc_md, "wrong-pwd").is_err());
    let plain_md = decrypt_export_file(&enc_md_path, &pwd).unwrap();
    assert!(plain_md.contains("Updated ~/app.rs safely."));
    assert!(!plain_md.contains(&secret));

    let enc_html_path = tmp.path().join("enc.html");
    export_session(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &ExportOptions {
            format: ExportFormat::Html,
            password: Some(pwd.clone()),
            output_path: Some(enc_html_path.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let plain_html = decrypt_export_file(&enc_html_path, &pwd).unwrap();
    assert!(plain_html.contains("<!doctype html>"));
    assert!(!plain_html.contains(&secret));

    // Expand context around seq=1 with before=0, after=1
    let exp = expand_context(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &ExpandContextOptions {
            step_id: None,
            seq: Some(1),
            before: 0,
            after: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(exp.steps.len(), 2);
    assert_eq!(exp.bookmarks.len(), 1);
    assert!(remove_bookmark(&out_dir, &bm.id).unwrap());
}

#[test]
fn review_regressions_v1_fidelity_abs_handoff_sanitized_annotations_missing_cwd_and_concurrency() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();

    let secret = dynamic_bearer_secret("rev");
    let db_path = out_dir.join("v1.duckdb");
    let emit = build_fixture_emit(
        &proj_dir.display().to_string(),
        "/tmp/cl.jsonl",
        "/tmp/cx.jsonl",
        "/tmp/gr.jsonl",
        "/tmp/ag.json",
        &secret,
    );
    // Schema-v1 store: ensure load_session_steps_and_details works against file_touches.fidelity!
    load_full(&db_path, &[emit], true).unwrap();

    // Annotations containing secret & home path in bookmark note, bookmark tags, session tags, manual_project
    add_bookmark(
        &out_dir,
        AddBookmarkRequest {
            session_id: "sess-claude-1".to_string(),
            step_id: Some("st-1".to_string()),
            seq: Some(1),
            note: format!("bm note {secret}"),
            tags: vec![format!("tag-{secret}")],
        },
    )
    .unwrap();
    update_session_annotation(
        &out_dir,
        "sess-claude-1",
        &[format!("stag-{secret}")],
        &[],
        Some(Some("C:\\Users\\alice\\custom-proj")),
        None,
    )
    .unwrap();

    let v1_exp = export_session(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &ExportOptions {
            format: ExportFormat::Markdown,
            ..Default::default()
        },
    )
    .unwrap();
    let v1_md = std::fs::read_to_string(&v1_exp.output_path).unwrap();
    assert!(!v1_md.contains(&secret));
    assert!(v1_md.contains("[REDACTED:bearer]"));

    // Relative output path in transfer_session must become absolute in launch_args & transcript_path
    let rel_name = format!("rel-handoff-{}.md", std::process::id());
    let xfer = transfer_session(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &TransferOptions {
            target_agent: AGENT_CODEX.to_string(),
            mode: TransferMode::Strict,
            dry_run: true,
            output_path: Some(std::path::PathBuf::from(&rel_name)),
            ..Default::default()
        },
    )
    .unwrap();
    let xfer_path = std::path::PathBuf::from(&xfer.transcript_path);
    assert!(xfer_path.is_absolute());
    assert!(xfer.launch_args[0].contains(&xfer.transcript_path));
    let xfer_md = std::fs::read_to_string(&xfer_path).unwrap();
    assert!(!xfer_md.contains(&secret));
    let _ = std::fs::remove_file(&xfer_path);

    // expand_context sanitizes bookmark notes, tags, and manual_project
    let expanded = expand_context(
        &db_path,
        &out_dir,
        "sess-claude-1",
        &ExpandContextOptions {
            step_id: None,
            seq: Some(1),
            before: 1,
            after: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let exp_json = serde_json::to_string(&expanded).unwrap();
    assert!(!exp_json.contains(&secret));
    assert!(!exp_json.contains("alice"));
    assert!(exp_json.contains("~/custom-proj"));

    // Schema-v1 store must preserve thread_id for Codex resume plans
    let v1_codex_plan = build_resume_plan(
        &db_path,
        Some(&out_dir),
        "rollout-2026-12-08-cx",
        &ResumeOptions {
            verify_local_file: false,
            cwd_override: None,
        },
    )
    .unwrap();
    assert_eq!(v1_codex_plan.native_resume_id, "019c1234-codex-uuid");
    assert!(
        v1_codex_plan
            .args
            .contains(&"019c1234-codex-uuid".to_string())
    );

    // Unavailable resume directory rejects execution instead of silently launching in caller cwd
    let mut missing_plan = build_resume_plan(
        &db_path,
        Some(&out_dir),
        "sess-claude-1",
        &ResumeOptions {
            verify_local_file: false,
            cwd_override: Some(tmp.path().join("does-not-exist-dir")),
        },
    )
    .unwrap();
    missing_plan.resumable = true;
    assert!(execute_resume(&missing_plan).is_err());

    // Concurrent annotation writes preserve every bookmark & tag cleanly
    let conc_dir = tmp.path().join("concurrent_out");
    std::fs::create_dir_all(&conc_dir).unwrap();
    let mut handles = Vec::new();
    for i in 0..8 {
        let dir_c = conc_dir.clone();
        handles.push(std::thread::spawn(move || {
            add_bookmark(
                &dir_c,
                AddBookmarkRequest {
                    session_id: "sess-c".to_string(),
                    step_id: None,
                    seq: Some(i),
                    note: format!("bm-{i}"),
                    tags: vec![format!("t{i}")],
                },
            )
            .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let all_bms = list_bookmarks(&conc_dir, Some("sess-c"), None).unwrap();
    assert_eq!(all_bms.len(), 8);
}

#[test]
fn graphify_regressions_pbkdf2_bounds_annotation_errors_and_metadata_redaction() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();

    // 1. Impractical PBKDF2 iteration counts must fail fast before key derivation
    for bad_rounds in [0u64, 50_000, 4_000_000_000] {
        let bad_env = serde_json::json!({
            "format": "agent-graph-encrypted-v1",
            "kdf": "PBKDF2-HMAC-SHA256",
            "iterations": bad_rounds,
            "cipher": "AES-256-GCM",
            "inner_format": "markdown",
            "salt_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
            "nonce_b64": "AAAAAAAAAAAAAAAA",
            "ciphertext_b64": "AAAAAAAAAAAAAAAAAAAAAA=="
        })
        .to_string();
        let err = decrypt_export_envelope(&bad_env, "pw").unwrap_err();
        assert!(
            err.to_string().contains("iteration"),
            "expected bounded iteration error for {bad_rounds}, got {err}"
        );
    }

    // 2. Redacted exports & handoffs sanitize model and git_branch metadata
    let secret = dynamic_bearer_secret("meta");
    let ts = NaiveDate::from_ymd_opt(2026, 12, 8)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "sess-meta-secret".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/meta.jsonl".to_string(),
            title: Some("Clean title".to_string()),
            started_at: Some(ts),
            ended_at: Some(ts),
            project: Some(proj_dir.display().to_string()),
            project_key: Some(path_key(&proj_dir.display().to_string())),
            git_branch: Some(format!("feat/{secret}/C:\\Users\\alice\\work")),
            model: Some(format!("model-{secret}")),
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
            step_id: "st-m1".to_string(),
            session_id: "sess-meta-secret".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(ts),
            text_len: 5,
            text: Some("hello".to_string()),
            usage: None,
        }],
        ..Default::default()
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let md_res = export_session(
        &db_path,
        &out_dir,
        "sess-meta-secret",
        &ExportOptions {
            format: ExportFormat::Markdown,
            ..Default::default()
        },
    )
    .unwrap();
    let md = std::fs::read_to_string(&md_res.output_path).unwrap();
    assert!(!md.contains(&secret));
    assert!(!md.contains("alice"));
    assert!(md.contains("[REDACTED:bearer]"));

    let html_res = export_session(
        &db_path,
        &out_dir,
        "sess-meta-secret",
        &ExportOptions {
            format: ExportFormat::Html,
            ..Default::default()
        },
    )
    .unwrap();
    let html = std::fs::read_to_string(&html_res.output_path).unwrap();
    assert!(!html.contains(&secret));
    assert!(html.contains("[REDACTED:bearer]"));

    let xfer = transfer_session(
        &db_path,
        &out_dir,
        "sess-meta-secret",
        &TransferOptions {
            target_agent: AGENT_CODEX.to_string(),
            mode: TransferMode::Compact,
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    let handoff = std::fs::read_to_string(&xfer.transcript_path).unwrap();
    assert!(!handoff.contains(&secret));

    // 3. Malformed annotations.json propagates error instead of silently omitting bookmarks/tags
    std::fs::write(out_dir.join("annotations.json"), "{not-valid-json").unwrap();
    assert!(
        export_session(
            &db_path,
            &out_dir,
            "sess-meta-secret",
            &ExportOptions::default()
        )
        .is_err()
    );
    assert!(
        transfer_session(
            &db_path,
            &out_dir,
            "sess-meta-secret",
            &TransferOptions {
                target_agent: AGENT_CODEX.to_string(),
                mode: TransferMode::Compact,
                dry_run: true,
                ..Default::default()
            }
        )
        .is_err()
    );
    assert!(
        expand_context(
            &db_path,
            &out_dir,
            "sess-meta-secret",
            &ExpandContextOptions::default()
        )
        .is_err()
    );
    assert!(
        build_resume_plan(
            &db_path,
            Some(&out_dir),
            "sess-meta-secret",
            &ResumeOptions {
                verify_local_file: false,
                cwd_override: None,
            }
        )
        .is_err()
    );
}

#[test]
fn resume_plans_cover_aider_cli_and_mark_ide_harnesses_non_cli() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("repo with spaces");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();
    let aider_hist = proj_dir.join(".aider.chat.history.md");
    std::fs::write(
        &aider_hist,
        "# aider chat started at 2026-12-08 10:00:00\n#### ping\n",
    )
    .unwrap();
    let aider_multi = tmp.path().join("multi/.aider.chat.history.md");
    std::fs::create_dir_all(aider_multi.parent().unwrap()).unwrap();
    std::fs::write(
        &aider_multi,
        "# aider chat started at 2026-12-08 09:00:00\n#### a\n# aider chat started at 2026-12-08 10:00:00\n#### b\n",
    )
    .unwrap();
    let ts = NaiveDate::from_ymd_opt(2026, 12, 8)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();

    let emit = Emit {
        sessions: vec![
            mk_resume_session(
                "aider:hash1:0",
                Some("hash1"),
                AGENT_AIDER,
                &aider_hist.display().to_string(),
                &proj_dir.display().to_string(),
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "aider:multi:1",
                Some("multi"),
                AGENT_AIDER,
                &aider_multi.display().to_string(),
                &proj_dir.display().to_string(),
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "vscode-copilot:vc-1",
                Some("vc-1"),
                AGENT_VSCODE_COPILOT,
                "/tmp/vc.json",
                &proj_dir.display().to_string(),
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "cline:t-1",
                Some("t-1"),
                AGENT_CLINE,
                "/tmp/api_conversation_history.json",
                &proj_dir.display().to_string(),
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "windsurf:ws-1",
                Some("ws-1"),
                AGENT_WINDSURF,
                "/tmp/c1.json",
                &proj_dir.display().to_string(),
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "zed:z-1",
                Some("z-1"),
                AGENT_ZED,
                "/tmp/threads.db",
                &proj_dir.display().to_string(),
                ts,
                false,
                None,
            ),
            mk_resume_session(
                "chat-export:web-1",
                Some("web-1"),
                AGENT_CHAT_EXPORT,
                "/tmp/chat.json",
                &proj_dir.display().to_string(),
                ts,
                false,
                None,
            ),
        ],
        ..Default::default()
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let opts = ResumeOptions::default();
    let p_aider = build_resume_plan(&db_path, Some(&out_dir), "aider:hash1:0", &opts).unwrap();
    assert!(p_aider.resumable);
    assert_eq!(p_aider.program, "aider");
    assert!(p_aider.display_command.contains("repo with spaces"));
    assert_eq!(
        p_aider.args,
        vec![
            "--restore-chat-history".to_string(),
            "--chat-history-file".to_string(),
            aider_hist.display().to_string(),
        ]
    );

    let p_aider_multi =
        build_resume_plan(&db_path, Some(&out_dir), "aider:multi:1", &opts).unwrap();
    assert!(!p_aider_multi.resumable);
    assert!(
        p_aider_multi
            .pruned_reason
            .as_deref()
            .unwrap_or("")
            .contains("multiple sessions")
    );

    let p_web = build_resume_plan(&db_path, Some(&out_dir), "chat-export:web-1", &opts).unwrap();
    assert!(!p_web.resumable);
    assert!(!p_web.pruned_reason.as_deref().unwrap_or("").contains("IDE"));

    for ide_sid in [
        "vscode-copilot:vc-1",
        "cline:t-1",
        "windsurf:ws-1",
        "zed:z-1",
    ] {
        let plan = build_resume_plan(&db_path, Some(&out_dir), ide_sid, &opts).unwrap();
        assert!(
            !plan.resumable,
            "{ide_sid} should be marked non-CLI resumable=false"
        );
        assert!(plan.native_resume_id.is_empty());
        assert!(plan.program.is_empty());
        assert!(plan.fallback_hint.is_some());
    }
}

#[test]
fn renamed_sessions_keep_their_annotations_and_bookmarks() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    update_session_annotation(
        &out_dir,
        "agent-a1",
        &["triage".to_string()],
        &[],
        Some(Some("/work/demo")),
        Some(Some("worth a look")),
    )
    .unwrap();
    update_session_annotation(
        &out_dir,
        "B/agent-a1",
        &["kept".to_string()],
        &[],
        None,
        None,
    )
    .unwrap();
    add_bookmark(
        &out_dir,
        AddBookmarkRequest {
            session_id: "agent-a1".to_string(),
            step_id: Some("agent-a1:3".to_string()),
            seq: Some(3),
            note: "here".to_string(),
            tags: Vec::new(),
        },
    )
    .unwrap();
    add_bookmark(
        &out_dir,
        AddBookmarkRequest {
            session_id: "other".to_string(),
            step_id: Some("other:1".to_string()),
            seq: Some(1),
            note: "untouched".to_string(),
            tags: Vec::new(),
        },
    )
    .unwrap();

    let renames =
        std::collections::BTreeMap::from([("agent-a1".to_string(), "B/agent-a1".to_string())]);
    assert_eq!(rename_annotation_sessions(&out_dir, &renames).unwrap(), 2);

    let anns = list_session_annotations(&out_dir, None, None).unwrap();
    assert_eq!(anns.len(), 1);
    let ann = &anns[0];
    assert_eq!(ann.session_id, "B/agent-a1");
    assert_eq!(ann.tags, vec!["kept".to_string(), "triage".to_string()]);
    assert_eq!(ann.manual_project.as_deref(), Some("/work/demo"));
    assert_eq!(ann.note.as_deref(), Some("worth a look"));

    let moved = list_bookmarks(&out_dir, Some("B/agent-a1"), None).unwrap();
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].step_id.as_deref(), Some("B/agent-a1:3"));
    let other = list_bookmarks(&out_dir, Some("other"), None).unwrap();
    assert_eq!(other[0].step_id.as_deref(), Some("other:1"));
    assert!(
        list_bookmarks(&out_dir, Some("agent-a1"), None)
            .unwrap()
            .is_empty()
    );

    // Nothing left to move: a second run changes nothing.
    assert_eq!(rename_annotation_sessions(&out_dir, &renames).unwrap(), 0);
}

/// An envelope made outside agent-graph (Python's `hashlib` PBKDF2 and `cryptography` AES-GCM)
/// with the same parameters an export uses. It pins the on-disk format, so a change to the crypto
/// crates cannot stop an older export from opening.
#[test]
fn decrypts_a_known_answer_envelope_from_an_independent_implementation() {
    let env = r#"{"format": "agent-graph-encrypted-v1", "kdf": "PBKDF2-HMAC-SHA256", "iterations": 100000, "cipher": "AES-256-GCM", "inner_format": "markdown", "salt_b64": "AAECAwQFBgcICQoLDA0ODw==", "nonce_b64": "ZGVmZ2hpamtsbW5v", "ciphertext_b64": "PzD8dlgth1mEkOVdAdMlrgxM5tt4vIzhww+FwpGTP6hxIx0="}"#;
    assert_eq!(
        decrypt_export_envelope(env, "correct horse").unwrap(),
        "known-answer export"
    );
    assert!(decrypt_export_envelope(env, "wrong horse").is_err());
}
