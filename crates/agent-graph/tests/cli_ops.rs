use agent_graph_core::host::{LocalDuckDbStore, SearchStepsQuery, SessionFilter, Store};
use agent_graph_core::store::read_counts;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn redaction_mode_rebuild_preserves_excluded_agent_archived_rows_without_history_loss_flag() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let claude_root = tmp.path().join("claude_root");
    let claude_proj = claude_root.join("projects").join("demo");
    let codex_root = tmp.path().join("codex_root");
    let codex_sessions_dir = codex_root.join("sessions").join("2026").join("12").join("08");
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
    assert!(st3.success(), "redaction rebuild with excluded agent failed");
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
        let st = Command::new("git").arg("-C").arg(&repo_dir).args(args).status().unwrap();
        assert!(st.success());
    }
    std::fs::write(repo_dir.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    assert!(Command::new("git").arg("-C").arg(&repo_dir).args(["add", "lib.rs"]).status().unwrap().success());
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
    assert!(mined.status.success(), "lessons failed: {}", String::from_utf8_lossy(&mined.stderr));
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
    let git_only_json: serde_json::Value =
        serde_json::from_slice(&verify_git_only.stdout).unwrap();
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
        let st = Command::new("git").arg("-C").arg(&repo_dir).args(args).status().unwrap();
        assert!(st.success());
    }
    std::fs::write(repo_dir.join("a.txt"), "base\n").unwrap();
    assert!(Command::new("git").arg("-C").arg(&repo_dir).args(["add", "a.txt"]).status().unwrap().success());
    assert!(Command::new("git").arg("-C").arg(&repo_dir).args(["commit", "-m", "base"]).status().unwrap().success());
    let base_sha = String::from_utf8_lossy(
        &Command::new("git").arg("-C").arg(&repo_dir).args(["rev-parse", "HEAD"]).output().unwrap().stdout,
    )
    .trim()
    .to_string();

    std::fs::write(repo_dir.join("a.txt"), "base\nnext\n").unwrap();
    assert!(Command::new("git").arg("-C").arg(&repo_dir).args(["add", "a.txt"]).status().unwrap().success());
    assert!(Command::new("git").arg("-C").arg(&repo_dir).args(["commit", "-m", "next"]).status().unwrap().success());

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
    assert!(out.status.success(), "verify-pr failed: {}", String::from_utf8_lossy(&out.stderr));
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
    assert_eq!(inst_json["claude_settings_updated"], serde_json::json!(true));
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
    assert!(st_json["claude_hooks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|h| h["installed"] == serde_json::json!(true)));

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
