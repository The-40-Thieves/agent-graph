use agent_graph_core::adapters::{AGENT_CHAT_EXPORT, AGENT_GEMINI_CLI};
use agent_graph_core::host::{LocalDuckDbStore, SearchStepsQuery, SessionFilter, Store};
use agent_graph_core::model::{Emit, SessionRow};
use agent_graph_core::paths::path_key;
use agent_graph_core::store::{load_full, read_counts, read_store_meta};
use chrono::NaiveDate;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn redaction_mode_rebuild_preserves_excluded_agent_archived_rows_without_history_loss_flag() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let claude_root = tmp.path().join("claude_root");
    let claude_proj = claude_root.join("projects").join("demo");
    let codex_root = tmp.path().join("codex_root");
    let codex_sessions_dir = codex_root
        .join("sessions")
        .join("2026")
        .join("12")
        .join("08");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::fs::create_dir_all(&codex_sessions_dir).unwrap();

    let bearer_secret = ["Bearer", "cli_rebuild_secret_0123456789abcdef"].join(" ");
    let claude_file = claude_proj.join("c1.jsonl");
    std::fs::write(
        &claude_file,
        format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "u1",
                "sessionId": "cli-cl-1",
                "cwd": tmp.path().display().to_string(),
                "timestamp": "2026-12-08T10:00:00Z",
                "message": { "role": "user", "content": format!("Token: {bearer_secret}") }
            })
        ),
    )
    .unwrap();

    let codex_file = codex_sessions_dir.join("rollout-2026-12-08T10-00-00-cx1.jsonl");
    std::fs::write(
        &codex_file,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "timestamp": "2026-12-08T10:00:00Z",
                "type": "session_meta",
                "payload": { "id": "cli-cx-1", "cwd": tmp.path().display().to_string() }
            }),
            serde_json::json!({
                "timestamp": "2026-12-08T10:00:02Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{ "type": "input_text", "text": "Codex kept session" }]
                }
            })
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let root_cl_arg = format!("claude_code={}", claude_root.display());
    let root_cx_arg = format!("codex={}", codex_root.display());

    // 1. Extract both agents with redaction off.
    let st1 = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out_dir.display().to_string(),
            "--agents",
            "claude_code,codex",
            "--root",
            &root_cl_arg,
            "--root",
            &root_cx_arg,
            "--redaction",
            "off",
            "--no-mirror",
            "--quiet",
        ])
        .status()
        .unwrap();
    assert!(st1.success());

    let db_path = out_dir.join("agentgraph.duckdb");
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);

    // 2. Exclude codex while keeping its archived rows.
    let st2 = Command::new(bin)
        .args([
            "config",
            "exclude-agent",
            "codex",
            "--out",
            &out_dir.display().to_string(),
        ])
        .status()
        .unwrap();
    assert!(st2.success());

    // 3. Switch redaction mode to full incrementally WITHOUT --allow-history-loss.
    // Active agent must rebuild with redaction, AND codex archived rows + manifest entry must survive!
    let st3 = Command::new(bin)
        .args([
            "extract",
            "--incremental",
            "--out",
            &out_dir.display().to_string(),
            "--agents",
            "claude_code,codex",
            "--root",
            &root_cl_arg,
            "--root",
            &root_cx_arg,
            "--redaction",
            "full",
            "--no-mirror",
            "--quiet",
        ])
        .status()
        .unwrap();
    assert!(
        st3.success(),
        "redaction rebuild with excluded agent failed"
    );
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);

    // Confirm raw secret was redacted in DuckDB steps while codex session remains intact.
    let store = LocalDuckDbStore::new(db_path);
    let hits = store
        .search_steps(&SearchStepsQuery {
            query: "REDACTED:bearer".to_string(),
            mode: "exact".to_string(),
            project_prefix: None,
            agent: Some("claude_code".to_string()),
            source_id: None,
            role: None,
            session_id: None,
            include_pruned: true,
            limit: 10,
            offset: 0,
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    let text = hits[0].text.as_deref().unwrap();
    assert!(!text.contains(&bearer_secret));
    assert!(text.contains("[REDACTED:bearer]"));

    let cx_sessions = store
        .list_sessions(&SessionFilter {
            agent: Some("codex".to_string()),
            include_subagents: true,
            include_pruned: true,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cx_sessions.len(), 1);
}

#[test]
fn lessons_lifecycle_and_budgeted_brief_cli_roundtrip() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    for args in [
        vec!["init"],
        vec!["config", "user.email", "dev@example.com"],
        vec!["config", "user.name", "Dev"],
    ] {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success());
    }
    std::fs::write(repo_dir.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["add", "lib.rs"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["commit", "-m", "revert: avoid unbounded retry backoff"])
            .status()
            .unwrap()
            .success()
    );

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let mined = Command::new(bin)
        .args([
            "lessons",
            "--out",
            &out_dir.display().to_string(),
            "--repo",
            &repo_dir.display().to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        mined.status.success(),
        "lessons failed: {}",
        String::from_utf8_lossy(&mined.stderr)
    );
    let mined_json: serde_json::Value = serde_json::from_slice(&mined.stdout).unwrap();
    let cand_id = mined_json["report"]["candidates"][0]["candidate_id"]
        .as_str()
        .expect("mined candidate_id")
        .to_string();

    let verify = Command::new(bin)
        .args([
            "lessons",
            "--out",
            &out_dir.display().to_string(),
            "--verify",
            &cand_id,
            "--note",
            "validated in integration test",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(verify.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["state"], serde_json::json!("verified"));

    let brief_prompt = Command::new(bin)
        .args([
            "brief",
            "--out",
            &out_dir.display().to_string(),
            "--repo",
            &repo_dir.display().to_string(),
            "--budget",
            "400",
            "--format",
            "prompt",
        ])
        .output()
        .unwrap();
    assert!(brief_prompt.status.success());
    let prompt_text = String::from_utf8_lossy(&brief_prompt.stdout);
    assert!(prompt_text.contains("[verified]"));
    assert!(prompt_text.contains("agent-graph session brief"));

    // Verify a git-mined candidate BEFORE any DuckDB or plur-candidates.jsonl exists:
    let git_only_out = tmp.path().join("git_only_out");
    std::fs::create_dir_all(&git_only_out).unwrap();
    let verify_git_only = Command::new(bin)
        .args([
            "lessons",
            "--out",
            &git_only_out.display().to_string(),
            "--repo",
            &repo_dir.display().to_string(),
            "--verify",
            &cand_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        verify_git_only.status.success(),
        "git-only verify failed: {}",
        String::from_utf8_lossy(&verify_git_only.stderr)
    );
    let git_only_json: serde_json::Value = serde_json::from_slice(&verify_git_only.stdout).unwrap();
    assert!(
        git_only_json["title"]
            .as_str()
            .unwrap_or_default()
            .contains("unbounded retry backoff"),
        "expected mined git snapshot title in git-only verify: {git_only_json}"
    );

    // Unknown candidate_id without snapshot or durable record must fail cleanly
    let unknown_verify = Command::new(bin)
        .args([
            "lessons",
            "--out",
            &git_only_out.display().to_string(),
            "--verify",
            "plur-exp-doesnotexist",
        ])
        .output()
        .unwrap();
    assert!(!unknown_verify.status.success());
}

#[test]
fn verify_pr_writes_report_file_when_out_given() {
    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let report_path = tmp.path().join("reports").join("verify.json");
    std::fs::create_dir_all(&repo_dir).unwrap();

    for args in [
        vec!["init"],
        vec!["config", "user.email", "dev@example.com"],
        vec!["config", "user.name", "Dev"],
    ] {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success());
    }
    std::fs::write(repo_dir.join("a.txt"), "base\n").unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["add", "a.txt"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["commit", "-m", "base"])
            .status()
            .unwrap()
            .success()
    );
    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    std::fs::write(repo_dir.join("a.txt"), "base\nnext\n").unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["add", "a.txt"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["commit", "-m", "next"])
            .status()
            .unwrap()
            .success()
    );

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let out = Command::new(bin)
        .args([
            "verify-pr",
            "--repo",
            &repo_dir.display().to_string(),
            "--base",
            &base_sha,
            "--head",
            "HEAD",
            "--out",
            &report_path.display().to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify-pr failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(written["passed"], serde_json::json!(true));
    assert_eq!(written["total_commits"], serde_json::json!(1));
}

#[test]
fn discover_cli_reports_override_and_json_shape() {
    let tmp = tempdir().unwrap();
    let claude_dir = tmp.path().join("claude_store");
    let proj_dir = claude_dir.join("projects").join("demo");
    std::fs::create_dir_all(&proj_dir).unwrap();
    std::fs::write(proj_dir.join("sess-1.jsonl"), "{}\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let root_arg = format!("claude_code={}", claude_dir.display());
    let out = Command::new(bin)
        .args([
            "discover",
            "--agents",
            "claude_code",
            "--root",
            &root_arg,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "discover failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["detected_vendors"], serde_json::json!(1));
    assert_eq!(rep["total_vendors"], serde_json::json!(1));
    assert_eq!(rep["total_files"], serde_json::json!(1));
    assert_eq!(rep["vendors"][0]["agent"], serde_json::json!("claude_code"));
    assert_eq!(
        rep["vendors"][0]["probed"][0]["source"],
        serde_json::json!("explicit_override")
    );
}

#[test]
fn hooks_cli_install_status_uninstall_roundtrip() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("ag_out");
    let claude_settings = tmp.path().join("claude_cfg").join("settings.json");

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let inst = Command::new(bin)
        .args([
            "hooks",
            "install",
            "--out",
            &out_dir.display().to_string(),
            "--claude-settings",
            &claude_settings.display().to_string(),
            "--no-scheduler",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "hooks install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let inst_json: serde_json::Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(
        inst_json["claude_settings_updated"],
        serde_json::json!(true)
    );
    assert_eq!(inst_json["scripts_written"].as_array().unwrap().len(), 3);

    let st = Command::new(bin)
        .args([
            "hooks",
            "status",
            "--out",
            &out_dir.display().to_string(),
            "--claude-settings",
            &claude_settings.display().to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "hooks status failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["claude_settings_exists"], serde_json::json!(true));
    assert_eq!(st_json["claude_hooks"].as_array().unwrap().len(), 3);
    assert!(
        st_json["claude_hooks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["installed"] == serde_json::json!(true))
    );

    let un = Command::new(bin)
        .args([
            "hooks",
            "uninstall",
            "--out",
            &out_dir.display().to_string(),
            "--claude-settings",
            &claude_settings.display().to_string(),
            "--no-scheduler",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        un.status.success(),
        "hooks uninstall failed: {}",
        String::from_utf8_lossy(&un.stderr)
    );
    let un_json: serde_json::Value = serde_json::from_slice(&un.stdout).unwrap();
    assert_eq!(un_json["claude_settings_updated"], serde_json::json!(true));
    assert_eq!(un_json["files_removed"].as_array().unwrap().len(), 3);
}

#[test]
fn resume_cli_dry_run_json_and_non_resumable_exit_code() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("ag_out");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();

    let gem_file = tmp.path().join("session-1.json");
    let chat_file = tmp.path().join("conversations.json");
    std::fs::write(&gem_file, "{}\n").unwrap();
    std::fs::write(&chat_file, "[]\n").unwrap();

    let proj = proj_dir.display().to_string();
    let ts = NaiveDate::from_ymd_opt(2026, 12, 14)
        .unwrap()
        .and_hms_opt(10, 0, 0)
        .unwrap();
    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "gemini-cli:s1".to_string(),
                thread_id: Some("gem-uuid-1".to_string()),
                agent: AGENT_GEMINI_CLI.to_string(),
                source_path: gem_file.display().to_string(),
                title: Some("Gemini Run".to_string()),
                started_at: Some(ts),
                ended_at: Some(ts),
                project: Some(proj.clone()),
                project_key: Some(path_key(&proj)),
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
                workspace_original: Some(proj.clone()),
            },
            SessionRow {
                session_id: "chat-export:chatgpt:c1".to_string(),
                thread_id: Some("c1".to_string()),
                agent: AGENT_CHAT_EXPORT.to_string(),
                source_path: chat_file.display().to_string(),
                title: Some("Exported Chat".to_string()),
                started_at: Some(ts),
                ended_at: Some(ts),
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
            },
        ],
        ..Default::default()
    };
    load_full(&out_dir.join("agentgraph.duckdb"), &[emit], false).unwrap();

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let ok_out = Command::new(bin)
        .args([
            "resume",
            "--session-id",
            "gemini-cli:s1",
            "--out",
            &out_dir.display().to_string(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "resume dry-run failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["resumable"], serde_json::json!(true));
    assert_eq!(ok_json["program"], serde_json::json!("gemini"));
    assert_eq!(
        ok_json["args"],
        serde_json::json!(["--resume", "gem-uuid-1"])
    );

    let non_res = Command::new(bin)
        .args([
            "resume",
            "--session-id",
            "chat-export:chatgpt:c1",
            "--out",
            &out_dir.display().to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(non_res.status.code(), Some(2));
    let non_json: serde_json::Value = serde_json::from_slice(&non_res.stdout).unwrap();
    assert_eq!(non_json["resumable"], serde_json::json!(false));
    assert!(!non_json["fallback_hint"].as_str().unwrap_or("").is_empty());
}

#[test]
fn sync_pull_local_copy_and_ducklake_sync_dry_run_cli() {
    let tmp = tempdir().unwrap();
    let local_out = tmp.path().join("local_out");
    let remote_out = tmp.path().join("remote_out");
    std::fs::create_dir_all(&local_out).unwrap();
    std::fs::create_dir_all(&remote_out).unwrap();

    let ts = NaiveDate::from_ymd_opt(2026, 12, 8)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    let remote_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "remote-cli-1".to_string(),
            thread_id: None,
            agent: "codex".to_string(),
            source_path: "/remote/cli1.jsonl".to_string(),
            title: Some("Remote CLI Session".to_string()),
            started_at: Some(ts),
            ended_at: Some(ts),
            project: Some("/remote/repo".to_string()),
            project_key: Some("/remote/repo".to_string()),
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("remote-win".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: Some("/remote/repo".to_string()),
        }],
        ..Default::default()
    };
    load_full(&remote_out.join("agentgraph.duckdb"), &[remote_emit], false).unwrap();

    let machines_path = tmp.path().join("machines.json");
    std::fs::write(
        &machines_path,
        serde_json::json!({
            "local_source_id": "local-box",
            "remotes": [{
                "source_id": "remote-win",
                "ssh_target": "local",
                "remote_out_dir": remote_out.display().to_string()
            }]
        })
        .to_string(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let pull_out = Command::new(bin)
        .args([
            "sync-pull",
            "--remote",
            "remote-win",
            "--source-id",
            "remote-win",
            "--transport",
            "local-copy",
            "--machines-config",
            &machines_path.display().to_string(),
            "--out",
            &local_out.display().to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        pull_out.status.success(),
        "sync-pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull_json: serde_json::Value = serde_json::from_slice(&pull_out.stdout).unwrap();
    assert_eq!(pull_json["sessions_added"], serde_json::json!(1));
    assert_eq!(pull_json["transport"], serde_json::json!("local-copy"));

    let local_db = local_out.join("agentgraph.duckdb");
    assert_eq!(read_counts(&local_db).unwrap().sessions, 1);
    let pulled_sess = LocalDuckDbStore::new(local_db)
        .get_session("remote-cli-1")
        .unwrap()
        .expect("remote-cli-1 persisted into local DuckDB");
    assert_eq!(pulled_sess.source_id.as_deref(), Some("remote-win"));

    let bad_from_db = Command::new(bin)
        .args([
            "sync-pull",
            "--from-db",
            &remote_out.join("agentgraph.duckdb").display().to_string(),
            "--source-id",
            "remote-win",
            "--transport",
            "rsync",
            "--out",
            &local_out.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(!bad_from_db.status.success());
    assert!(
        String::from_utf8_lossy(&bad_from_db.stderr)
            .contains("--transport applies only to --remote")
    );

    let dl_out = Command::new(bin)
        .args([
            "ducklake-sync",
            "--direction",
            "push",
            "--catalog",
            "ducklake:postgres:postgresql://u:topsecret@example.invalid/lake",
            "--data-path",
            "/tmp/lake",
            "--out",
            &local_out.display().to_string(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dl_out.status.success(),
        "ducklake-sync failed: {}",
        String::from_utf8_lossy(&dl_out.stderr)
    );
    let stdout_s = String::from_utf8_lossy(&dl_out.stdout);
    let stderr_s = String::from_utf8_lossy(&dl_out.stderr);
    assert!(!stdout_s.contains("topsecret"));
    assert!(!stderr_s.contains("topsecret"));
    let dl_json: serde_json::Value = serde_json::from_slice(&dl_out.stdout).unwrap();
    assert_eq!(dl_json["direction"], serde_json::json!("push"));
    assert_eq!(dl_json["sessions_synced"], serde_json::json!(1));
    assert_eq!(dl_json["dry_run"], serde_json::json!(true));
}

#[test]
fn local_full_rebuild_preserves_remote_source_sessions_even_with_allow_history_loss() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("local_out");
    let remote_out = tmp.path().join("remote_out");
    let claude_root = tmp.path().join("claude_root");
    let claude_proj = claude_root.join("projects").join("demo");
    let proj_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&remote_out).unwrap();
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();

    let keep_file = claude_proj.join("s_keep.jsonl");
    let drop_file = claude_proj.join("s_drop.jsonl");
    for (path, sid, msg) in [
        (&keep_file, "local-keep-1", "keep local session prompt"),
        (&drop_file, "local-drop-1", "drop local session prompt"),
    ] {
        std::fs::write(
            path,
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "user",
                    "uuid": format!("u-{sid}"),
                    "sessionId": sid,
                    "cwd": proj_dir.display().to_string(),
                    "timestamp": "2026-12-10T10:00:00Z",
                    "message": { "role": "user", "content": msg }
                })
            ),
        )
        .unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    // Seed initial rows under legacy default `local` source_id to verify
    // scoped rebuilds reclassify legacy local rows under `host-a` instead of duplicating them.
    let initial = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out_dir.display().to_string(),
            "--source-id",
            "local",
            "--agents",
            "claude_code",
            "--root",
            &format!("claude_code={}", claude_root.display()),
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert!(
        initial.status.success(),
        "initial extract failed: {}",
        String::from_utf8_lossy(&initial.stderr)
    );

    let ts = NaiveDate::from_ymd_opt(2026, 12, 10)
        .unwrap()
        .and_hms_opt(11, 0, 0)
        .unwrap();
    let remote_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "remote-cave-1".to_string(),
            thread_id: None,
            agent: "codex".to_string(),
            source_path: "/remote/cave/s1.jsonl".to_string(),
            title: Some("Cave OCI Session".to_string()),
            started_at: Some(ts),
            ended_at: Some(ts),
            project: Some("/remote/repo".to_string()),
            project_key: Some("/remote/repo".to_string()),
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("cave-oci".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: Some("/remote/repo".to_string()),
        }],
        ..Default::default()
    };
    load_full(&remote_out.join("agentgraph.duckdb"), &[remote_emit], false).unwrap();

    let pull = Command::new(bin)
        .args([
            "sync-pull",
            "--from-db",
            &remote_out.join("agentgraph.duckdb").display().to_string(),
            "--source-id",
            "cave-oci",
            "--out",
            &out_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        pull.status.success(),
        "sync-pull failed: {}",
        String::from_utf8_lossy(&pull.stderr)
    );

    let db_path = out_dir.join("agentgraph.duckdb");
    let gen_before = read_store_meta(&db_path)
        .unwrap()
        .get("db_generation")
        .cloned()
        .expect("initial db_generation set");

    let full_no_loss = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out_dir.display().to_string(),
            "--source-id",
            "host-a",
            "--agents",
            "claude_code",
            "--root",
            &format!("claude_code={}", claude_root.display()),
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert!(
        full_no_loss.status.success(),
        "full rebuild should not falsely refuse due to remote cave-oci rows: {}",
        String::from_utf8_lossy(&full_no_loss.stderr)
    );

    assert_eq!(read_counts(&db_path).unwrap().sessions, 3);
    let gen_after = read_store_meta(&db_path)
        .unwrap()
        .get("db_generation")
        .cloned()
        .expect("scoped rebuild db_generation set");
    assert_ne!(
        gen_before, gen_after,
        "scoped full rebuild must rotate db_generation for live UI snapshots"
    );
    let store_mid = LocalDuckDbStore::new(db_path.clone());
    assert_eq!(
        store_mid
            .get_session("s_keep")
            .unwrap()
            .and_then(|s| s.source_id),
        Some("host-a".to_string())
    );
    assert!(store_mid.get_session("remote-cave-1").unwrap().is_some());

    std::fs::remove_file(&drop_file).unwrap();
    let blocked = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out_dir.display().to_string(),
            "--source-id",
            "host-a",
            "--agents",
            "claude_code",
            "--root",
            &format!("claude_code={}", claude_root.display()),
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert_eq!(
        blocked.status.code(),
        Some(3),
        "deleting local transcript must still trigger local history-loss refusal: {}",
        String::from_utf8_lossy(&blocked.stderr)
    );

    let forced = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out_dir.display().to_string(),
            "--source-id",
            "host-a",
            "--agents",
            "claude_code",
            "--root",
            &format!("claude_code={}", claude_root.display()),
            "--allow-history-loss",
            "--no-mirror",
        ])
        .output()
        .unwrap();
    assert!(
        forced.status.success(),
        "forced scoped full rebuild failed: {}",
        String::from_utf8_lossy(&forced.stderr)
    );

    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);
    let store = LocalDuckDbStore::new(db_path);
    assert!(store.get_session("s_drop").unwrap().is_none());
    let kept = store
        .get_session("s_keep")
        .unwrap()
        .expect("s_keep rebuilt");
    assert_eq!(kept.source_id.as_deref(), Some("host-a"));
    let remote = store
        .get_session("remote-cave-1")
        .unwrap()
        .expect("remote-cave-1 must survive forced --allow-history-loss local rebuild");
    assert_eq!(remote.source_id.as_deref(), Some("cave-oci"));
}

/// Issue #40: one Claude Code subagent file under two parent sessions aborted the extract
/// with a duplicate `sessions.session_id`.
#[test]
fn extract_indexes_a_subagent_file_left_under_two_sessions() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let claude_root = tmp.path().join("claude");
    let proj = claude_root.join("projects").join("-tmp-demo");
    let line = |session: &str, uuid: &str| {
        serde_json::json!({
            "type": "user",
            "uuid": uuid,
            "sessionId": session,
            "timestamp": "2026-12-08T10:00:00Z",
            "message": { "role": "user", "content": "hello" }
        })
        .to_string()
    };
    for parent in ["A", "B"] {
        std::fs::create_dir_all(proj.join(parent).join("subagents")).unwrap();
        std::fs::write(
            proj.join(format!("{parent}.jsonl")),
            format!("{}\n{}\n", line(parent, "u1"), line(parent, "u2")),
        )
        .unwrap();
        // The same subagent file, as Claude Code leaves it after a fork or resume.
        std::fs::write(
            proj.join(parent)
                .join("subagents")
                .join("agent-a0000000000000001.jsonl"),
            format!("{}\n", line("A", "s1")),
        )
        .unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let root_arg = format!("claude_code={}", claude_root.display());
    let run = |incremental: bool| {
        let mut cmd = Command::new(bin);
        cmd.args(["extract", "--out", &out_dir.display().to_string()]);
        if incremental {
            cmd.arg("--incremental");
        }
        cmd.args([
            "--text",
            "none",
            "--no-mirror",
            "--quiet",
            "--agents",
            "claude_code",
            "--root",
            &root_arg,
        ])
        .env("HOME", tmp.path())
        .env("USERPROFILE", tmp.path())
        .output()
        .unwrap()
    };
    let first = run(false);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let db_path = out_dir.join("agentgraph.duckdb");
    let first_counts = read_counts(&db_path).unwrap();
    // Two parent sessions with two steps each, and each subagent copy with one.
    assert_eq!((first_counts.sessions, first_counts.steps), (4, 6));

    // The copy grows; an incremental run replaces only its own rows.
    std::fs::write(
        proj.join("B")
            .join("subagents")
            .join("agent-a0000000000000001.jsonl"),
        format!("{}\n{}\n", line("A", "s1"), line("A", "s2")),
    )
    .unwrap();
    let second = run(true);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let counts = read_counts(&db_path).unwrap();
    assert_eq!((counts.sessions, counts.steps), (4, 7));
}

#[test]
fn extract_moves_annotations_when_a_subagent_id_is_rescoped() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let claude_root = tmp.path().join("claude");
    let proj = claude_root.join("projects").join("-tmp-demo");
    let line = |session: &str, uuid: &str| {
        serde_json::json!({
            "type": "user",
            "uuid": uuid,
            "sessionId": session,
            "timestamp": "2026-12-08T10:00:00Z",
            "message": { "role": "user", "content": "hello" }
        })
        .to_string()
    };
    let sub = proj
        .join("B")
        .join("subagents")
        .join("agent-a0000000000000001.jsonl");
    std::fs::create_dir_all(sub.parent().unwrap()).unwrap();
    std::fs::write(proj.join("B.jsonl"), format!("{}\n", line("B", "u1"))).unwrap();
    // Recorded under its own folder, the subagent keeps the bare id a store built
    // before scoping holds.
    std::fs::write(&sub, format!("{}\n", line("B", "s1"))).unwrap();

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let root_arg = format!("claude_code={}", claude_root.display());
    let run = |incremental: bool| {
        let mut cmd = Command::new(bin);
        cmd.args(["extract", "--out", &out_dir.display().to_string()]);
        if incremental {
            cmd.arg("--incremental");
        }
        cmd.args([
            "--text",
            "none",
            "--no-mirror",
            "--quiet",
            "--agents",
            "claude_code",
            "--root",
            &root_arg,
        ])
        .env("HOME", tmp.path())
        .env("USERPROFILE", tmp.path())
        .output()
        .unwrap()
    };
    let first = run(false);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let bare = "agent-a0000000000000001";
    let annotations = serde_json::json!({
        "version": 1,
        "bookmarks": [{
            "id": "bm-000000000001",
            "session_id": bare,
            "step_id": format!("{bare}:0"),
            "seq": 0,
            "note": "look here",
            "tags": [],
            "created_at": "2026-12-08T10:00:00Z",
            "updated_at": "2026-12-08T10:00:00Z"
        }],
        "sessions": {
            bare: {
                "session_id": bare,
                "tags": ["triage"],
                "manual_project": null,
                "note": "keep",
                "updated_at": "2026-12-08T10:00:00Z"
            }
        }
    });
    std::fs::write(out_dir.join("annotations.json"), annotations.to_string()).unwrap();

    // Re-parsed as a copy of session A's subagent, the file now gets the id
    // scoped to its folder; its annotations follow it.
    std::fs::write(&sub, format!("{}\n{}\n", line("A", "s1"), line("A", "s2"))).unwrap();
    let second = run(true);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );

    let scoped = format!("B/{bare}");
    let store: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out_dir.join("annotations.json")).unwrap())
            .unwrap();
    assert!(store["sessions"].get(bare).is_none(), "{store}");
    assert_eq!(store["sessions"][&scoped]["session_id"], scoped.as_str());
    assert_eq!(store["sessions"][&scoped]["note"], "keep");
    assert_eq!(store["bookmarks"][0]["session_id"], scoped.as_str());
    assert_eq!(
        store["bookmarks"][0]["step_id"],
        format!("{scoped}:0").as_str()
    );
}

fn write_claude_session(dir: &std::path::Path, name: &str, session_id: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": format!("u-{session_id}"),
                "sessionId": session_id,
                "cwd": dir.display().to_string(),
                "timestamp": "2026-12-08T10:00:00Z",
                "message": { "role": "user", "content": "hello" }
            })
        ),
    )
    .unwrap();
    path
}

fn extract_claude(
    out_dir: &std::path::Path,
    root: &std::path::Path,
    incremental: bool,
) -> std::process::Output {
    let out = out_dir.display().to_string();
    let root_arg = format!("claude_code={}", root.display());
    let mut args = vec![
        "extract",
        "--out",
        &out,
        "--agents",
        "claude_code",
        "--root",
        &root_arg,
        "--no-mirror",
        "--quiet",
    ];
    if incremental {
        args.push("--incremental");
    }
    Command::new(env!("CARGO_BIN_EXE_agent-graph"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn missing_db_with_gone_transcripts_refuses_a_rebuild_and_a_legacy_backup_is_restored() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let root = tmp.path().join("claude_root");
    let proj = root.join("projects").join("demo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    write_claude_session(&proj, "a.jsonl", "swap-a");
    let gone = write_claude_session(&proj, "b.jsonl", "swap-b");
    let db_path = out_dir.join("agentgraph.duckdb");

    assert!(extract_claude(&out_dir, &root, false).status.success());
    assert!(extract_claude(&out_dir, &root, false).status.success());
    assert!(
        out_dir.join("agentgraph.duckdb.prev").is_file(),
        "a swap over an existing database keeps it as the last good copy"
    );
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);

    // An interrupted legacy swap left the database under a backup name: it comes back.
    let backup = out_dir.join(".agentgraph.bak-4242-1.duckdb");
    std::fs::rename(&db_path, &backup).unwrap();
    let restored = extract_claude(&out_dir, &root, true);
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&restored.stderr).contains("Restored"),
        "--quiet silences the restore notice"
    );
    assert!(!backup.exists());
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);

    // With the database gone and a transcript deleted, the manifest still knows the session.
    std::fs::remove_file(&db_path).unwrap();
    std::fs::remove_file(&gone).unwrap();
    let refused = extract_claude(&out_dir, &root, true);
    assert_eq!(
        refused.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("REFUSING full rebuild"), "{stderr}");
    assert!(stderr.contains("b.jsonl"), "{stderr}");
    assert!(!db_path.exists());
}

#[test]
fn missing_db_refuses_a_rebuild_that_would_drop_an_excluded_agents_sessions() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let claude_root = tmp.path().join("claude_root");
    let claude_proj = claude_root.join("projects").join("demo");
    let codex_root = tmp.path().join("codex_root");
    let codex_dir = codex_root
        .join("sessions")
        .join("2026")
        .join("12")
        .join("08");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::fs::create_dir_all(&codex_dir).unwrap();
    write_claude_session(&claude_proj, "a.jsonl", "excl-a");
    std::fs::write(
        codex_dir.join("rollout-2026-12-08T10-00-00-excl.jsonl"),
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "timestamp": "2026-12-08T10:00:00Z",
                "type": "session_meta",
                "payload": { "id": "excl-cx", "cwd": tmp.path().display().to_string() }
            }),
            serde_json::json!({
                "timestamp": "2026-12-08T10:00:02Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{ "type": "input_text", "text": "codex session" }]
                }
            })
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let out = out_dir.display().to_string();
    let root_cl = format!("claude_code={}", claude_root.display());
    let root_cx = format!("codex={}", codex_root.display());
    let extract = |incremental: bool| {
        let mut args = vec![
            "extract",
            "--out",
            &out,
            "--agents",
            "claude_code,codex",
            "--root",
            &root_cl,
            "--root",
            &root_cx,
            "--no-mirror",
            "--quiet",
        ];
        if incremental {
            args.push("--incremental");
        }
        Command::new(bin).args(args).output().unwrap()
    };
    assert!(extract(false).status.success());
    let db_path = out_dir.join("agentgraph.duckdb");
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);
    assert!(
        Command::new(bin)
            .args(["config", "exclude-agent", "codex", "--out", &out])
            .status()
            .unwrap()
            .success()
    );

    // With the database gone there are no archived rows to keep the excluded agent's sessions.
    std::fs::remove_file(&db_path).unwrap();
    let refused = extract(true);
    assert_eq!(
        refused.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("codex"));
}

#[test]
fn missing_db_with_an_unreadable_mirror_index_refuses_a_rebuild() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let root = tmp.path().join("claude_root");
    let proj = root.join("projects").join("demo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    write_claude_session(&proj, "a.jsonl", "mirror-a");
    assert!(extract_claude(&out_dir, &root, false).status.success());

    let db_path = out_dir.join("agentgraph.duckdb");
    std::fs::remove_file(&db_path).unwrap();
    let index = out_dir.join("mirror").join("index.json");
    std::fs::create_dir_all(index.parent().unwrap()).unwrap();
    std::fs::write(&index, "{ not json").unwrap();

    let refused = extract_claude(&out_dir, &root, true);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{stderr}");
    assert!(stderr.contains("mirror index"), "{stderr}");
    assert!(!db_path.exists(), "nothing was rebuilt");
}

#[test]
fn missing_db_refuses_an_archive_rebuild_that_leaves_snapshots_out() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let root = tmp.path().join("claude_root");
    let proj = root.join("projects").join("demo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    write_claude_session(&proj, "a.jsonl", "arch-a");
    write_claude_session(&proj, "b.jsonl", "arch-b");
    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let out = out_dir.display().to_string();
    let root_arg = format!("claude_code={}", root.display());
    let mirrored = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out,
            "--agents",
            "claude_code",
            "--root",
            &root_arg,
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(
        mirrored.status.success(),
        "{}",
        String::from_utf8_lossy(&mirrored.stderr)
    );

    let db_path = out_dir.join("agentgraph.duckdb");
    std::fs::remove_file(&db_path).unwrap();
    let refused = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out,
            "--from-archive",
            "--limit",
            "1",
            "--quiet",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("REFUSING"), "{stderr}");
    assert!(!db_path.exists(), "nothing was rebuilt");
}

#[test]
fn missing_db_with_an_unreadable_manifest_refuses_a_rebuild() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let root = tmp.path().join("claude_root");
    let proj = root.join("projects").join("demo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    write_claude_session(&proj, "a.jsonl", "manifest-a");
    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let out = out_dir.display().to_string();
    let root_arg = format!("claude_code={}", root.display());
    let mirrored = Command::new(bin)
        .args([
            "extract",
            "--out",
            &out,
            "--agents",
            "claude_code",
            "--root",
            &root_arg,
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(
        mirrored.status.success(),
        "{}",
        String::from_utf8_lossy(&mirrored.stderr)
    );

    let db_path = out_dir.join("agentgraph.duckdb");
    std::fs::remove_file(&db_path).unwrap();
    std::fs::write(out_dir.join("manifest.json"), "{ not json").unwrap();

    for archive in [true, false] {
        let mut args = vec!["extract", "--out", &out, "--quiet"];
        if archive {
            args.push("--from-archive");
        } else {
            args.extend([
                "--agents",
                "claude_code",
                "--root",
                &root_arg,
                "--incremental",
            ]);
        }
        let refused = Command::new(bin).args(&args).output().unwrap();
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "archive={archive}: {stderr}");
        assert!(
            stderr.contains("manifest.json"),
            "archive={archive}: {stderr}"
        );
        assert!(!db_path.exists(), "archive={archive}: nothing was rebuilt");
    }
}

#[test]
fn extract_waits_for_another_writer_and_then_refuses() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let root = tmp.path().join("claude_root");
    let proj = root.join("projects").join("demo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    write_claude_session(&proj, "a.jsonl", "lock-a");
    let db_path = out_dir.join("agentgraph.duckdb");

    // This test process stands in for another writer holding the lock.
    let holder =
        std::fs::File::create(agent_graph_core::store::writer_lock_path(&db_path)).unwrap();
    holder.lock().unwrap();
    let blocked = extract_claude(&out_dir, &root, false);
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(!blocked.status.success(), "{stderr}");
    assert!(stderr.contains("another agent-graph process"), "{stderr}");
    assert!(
        !db_path.exists() && !out_dir.join("manifest.json").exists(),
        "nothing was written"
    );

    drop(holder);
    let ran = extract_claude(&out_dir, &root, false);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(read_counts(&db_path).unwrap().sessions, 1);
}

fn extract_claude_mirrored(
    out_dir: &std::path::Path,
    root: &std::path::Path,
) -> std::process::Output {
    let out = out_dir.display().to_string();
    let root_arg = format!("claude_code={}", root.display());
    Command::new(env!("CARGO_BIN_EXE_agent-graph"))
        .args([
            "extract",
            "--out",
            &out,
            "--agents",
            "claude_code",
            "--root",
            &root_arg,
            "--quiet",
        ])
        .output()
        .unwrap()
}

fn manifest_entry(out_dir: &std::path::Path, file: &std::path::Path) -> serde_json::Value {
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    manifest["files"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(k, _)| k.ends_with(&name))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| panic!("{name} not in the manifest"))
}

#[test]
fn a_full_rebuild_reads_deleted_transcripts_from_the_mirror_and_keeps_the_old_database() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let root = tmp.path().join("claude_root");
    let proj = root.join("projects").join("demo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    write_claude_session(&proj, "a.jsonl", "fill-a");
    let gone = write_claude_session(&proj, "b.jsonl", "fill-b");
    let db_path = out_dir.join("agentgraph.duckdb");
    let first = extract_claude_mirrored(&out_dir, &root);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);

    // A full rebuild over the database, with one transcript deleted: it used to exit 3.
    std::fs::remove_file(&gone).unwrap();
    let rebuilt = extract_claude_mirrored(&out_dir, &root);
    assert!(
        rebuilt.status.success(),
        "{}",
        String::from_utf8_lossy(&rebuilt.stderr)
    );
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);
    let entry = manifest_entry(&out_dir, &gone);
    assert_eq!(entry["pruned"], serde_json::Value::Bool(true), "{entry}");
    let kept = out_dir.join("agentgraph.duckdb.pre-rebuild");
    assert!(
        kept.is_file(),
        "the database a full rebuild replaced is kept"
    );
    assert_eq!(read_counts(&kept).unwrap().sessions, 2);

    // An incremental refresh swaps the database again but leaves the pre-rebuild copy.
    let inc = extract_claude(&out_dir, &root, true);
    assert!(
        inc.status.success(),
        "{}",
        String::from_utf8_lossy(&inc.stderr)
    );
    assert!(kept.is_file());

    // With the database gone too, the rebuild still comes back whole from the mirror.
    std::fs::remove_file(&db_path).unwrap();
    let from_nothing = extract_claude_mirrored(&out_dir, &root);
    assert!(
        from_nothing.status.success(),
        "{}",
        String::from_utf8_lossy(&from_nothing.stderr)
    );
    assert_eq!(read_counts(&db_path).unwrap().sessions, 2);
}

#[test]
fn a_full_rebuild_refuses_when_a_deleted_transcripts_snapshot_is_damaged() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let root = tmp.path().join("claude_root");
    let proj = root.join("projects").join("demo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    write_claude_session(&proj, "a.jsonl", "dmg-a");
    let gone = write_claude_session(&proj, "b.jsonl", "dmg-b");
    assert!(extract_claude_mirrored(&out_dir, &root).status.success());
    std::fs::remove_file(&gone).unwrap();
    for chunk in walk_files(&out_dir.join("mirror").join("chunks")) {
        std::fs::write(chunk, b"damaged").unwrap();
    }
    let refused = extract_claude_mirrored(&out_dir, &root);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("could not be read from the mirror"),
        "{stderr}"
    );
    assert_eq!(
        read_counts(&out_dir.join("agentgraph.duckdb"))
            .unwrap()
            .sessions,
        2
    );
}

fn walk_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk_files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn config_show_prints_the_stale_threshold_in_force() {
    let tmp = tempdir().unwrap();
    let out = tmp.path().to_str().unwrap();
    let bin = env!("CARGO_BIN_EXE_agent-graph");
    let show = || {
        let o = Command::new(bin)
            .args(["config", "show", "--out", out])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()
    };

    let default = show();
    assert_eq!(
        default["stale_threshold_secs"],
        agent_graph_core::ops::DEFAULT_STALE_THRESHOLD_SECS
    );
    assert_eq!(default["stale_threshold_is_default"], true);

    let set = Command::new(bin)
        .args(["config", "set-stale-threshold", "1200", "--out", out])
        .status()
        .unwrap();
    assert!(set.success());
    let chosen = show();
    assert_eq!(chosen["stale_threshold_secs"], 1200);
    assert_eq!(chosen["stale_threshold_is_default"], false);

    // 900 was the old default, but chosen on this build it is kept.
    let set = Command::new(bin)
        .args(["config", "set-stale-threshold", "900", "--out", out])
        .status()
        .unwrap();
    assert!(set.success());
    assert_eq!(show()["stale_threshold_secs"], 900);
}

#[test]
fn set_stale_threshold_900_on_an_older_config_file_is_kept() {
    let tmp = tempdir().unwrap();
    let out = tmp.path().to_str().unwrap();
    let bin = env!("CARGO_BIN_EXE_agent-graph");
    // An ops.json from a build before version 1, with the old default saved in it.
    std::fs::write(
        tmp.path().join("ops.json"),
        r#"{"excluded_agents":[],"stale_threshold_secs":900,"redaction_mode":"full","updated_at":""}"#,
    )
    .unwrap();
    let set = Command::new(bin)
        .args(["config", "set-stale-threshold", "900", "--out", out])
        .status()
        .unwrap();
    assert!(set.success());
    let o = Command::new(bin)
        .args(["config", "show", "--out", out])
        .output()
        .unwrap();
    let shown: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(shown["stale_threshold_secs"], 900);
    assert_eq!(shown["stale_threshold_is_default"], false);
}
