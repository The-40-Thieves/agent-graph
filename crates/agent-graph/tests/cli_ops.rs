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
    Command::new("git").arg("-C").arg(&repo_dir).args(["add", "a.txt"]).status().unwrap();
    Command::new("git").arg("-C").arg(&repo_dir).args(["commit", "-m", "base"]).status().unwrap();
    let base_sha = String::from_utf8_lossy(
        &Command::new("git").arg("-C").arg(&repo_dir).args(["rev-parse", "HEAD"]).output().unwrap().stdout,
    )
    .trim()
    .to_string();

    std::fs::write(repo_dir.join("a.txt"), "base\nnext\n").unwrap();
    Command::new("git").arg("-C").arg(&repo_dir).args(["add", "a.txt"]).status().unwrap();
    Command::new("git").arg("-C").arg(&repo_dir).args(["commit", "-m", "next"]).status().unwrap();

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
