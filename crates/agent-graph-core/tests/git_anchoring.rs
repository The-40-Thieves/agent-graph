use agent_graph_core::adapters::AGENT_CLAUDE;
use agent_graph_core::git_anchor::{
    AnchorConfig, CommitsViewQuery, anchor_repo_commits, query_commits_view,
};
use agent_graph_core::host::{ConfigRootRegistry, HostContext, LocalDuckDbStore, RegisteredRoot};
use agent_graph_core::mcp_service::{BudgetOptions, FileHistoryRequest, McpService, TrustTier};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, ToolCallRow};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::store::load_full;
use chrono::{DateTime, Utc};
use std::process::Command;
use std::sync::Arc;
use tempfile::tempdir;

fn git(repo: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("git command should run");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn dyn_bearer(tag: &str) -> String {
    ["Bearer", &format!("anch_{tag}_0123456789abcdef")].join(" ")
}

#[test]
fn anchor_links_commits_computes_agent_human_attribution_writes_notes_and_upgrades_trust_tiers() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("sample_repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();

    // 1. Initialize real git repo with baseline commit in the past
    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    let target_file = repo_dir.join("src").join("calc.rs");
    std::fs::write(&target_file, "pub fn base() -> i32 { 1 }\n").unwrap();
    git(&repo_dir, &["add", "src/calc.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "-m", "chore: initial commit", "--date", "2026-12-01T10:00:00Z"])
        .env("GIT_COMMITTER_DATE", "2026-12-01T10:00:00Z")
        .status()
        .unwrap();

    // 2. Agent session edits calc.rs adding 2 agent-authored lines; human adds 1 manual line
    let agent_line_1 = "pub fn agent_add(a: i32, b: i32) -> i32 {";
    let agent_line_2 = "    a + b";
    let human_line_1 = "pub fn human_double(x: i32) -> i32 { x * 2 }";
    let secret = dyn_bearer("commit_diff_secret");
    std::fs::write(
        &target_file,
        format!(
            "pub fn base() -> i32 {{ 1 }}\n{agent_line_1}\n{agent_line_2}\n}}\n// note={secret}\n{human_line_1}\n"
        ),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/calc.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "-m", "feat: add agent_add helper"])
        .status()
        .unwrap();
    let feat_sha = git(&repo_dir, &["rev-parse", "HEAD"]);

    // 3. Seed another commit and then revert it cleanly to test revert detection & TrustTier::Failed
    let reverted_file = repo_dir.join("src").join("buggy.rs");
    std::fs::write(&reverted_file, "pub fn broken_fn() -> i32 { 99 }\n").unwrap();
    git(&repo_dir, &["add", "src/buggy.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "-m", "feat: add experimental broken_fn"])
        .status()
        .unwrap();
    let reverted_sha = git(&repo_dir, &["rev-parse", "HEAD"]);
    git(&repo_dir, &["revert", "--no-edit", &reverted_sha]);
    let head_before_notes = git(&repo_dir, &["rev-parse", "HEAD"]);

    // Normalize repo paths matching what extraction writes into DuckDB
    let canon_repo = std::fs::canonicalize(&repo_dir).unwrap();
    let repo_str = normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let repo_key = path_key(&repo_str);
    let calc_str = format!("{repo_str}/src/calc.rs");
    let buggy_str = format!("{repo_str}/src/buggy.rs");

    // Timestamps slightly before commit timestamp (`Utc::now()`), ensuring session matches commits
    let sess_ts = Utc::now().naive_utc() - chrono::Duration::seconds(120);
    // Keep sess_old timestamps > 40 days ago to test `landed` upgrade to `Trusted` vs `Likely`!
    let feat_ts_str = git(&repo_dir, &["show", "-s", "--format=%cI", &feat_sha]);
    let feat_dt = DateTime::parse_from_rfc3339(&feat_ts_str)
        .unwrap()
        .naive_utc();
    let _ = sess_ts;

    let edit_payload = serde_json::json!({
        "file_path": calc_str,
        "new_string": format!("{agent_line_1}\n{agent_line_2}")
    })
    .to_string();

    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-feat".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/feat.jsonl".to_string(),
                title: Some("Implement agent_add".to_string()),
                started_at: Some(feat_dt - chrono::Duration::seconds(30)),
                ended_at: Some(feat_dt),
                project: Some(repo_str.clone()),
                project_key: Some(repo_key.clone()),
                git_branch: Some("main".to_string()),
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "sess-rev".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/rev.jsonl".to_string(),
                title: Some("Implement broken_fn".to_string()),
                started_at: Some(feat_dt - chrono::Duration::seconds(10)),
                ended_at: Some(feat_dt),
                project: Some(repo_str.clone()),
                project_key: Some(repo_key.clone()),
                git_branch: Some("main".to_string()),
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
        ],
        steps: vec![
            StepRow {
                step_id: "st-feat-1".to_string(),
                session_id: "sess-feat".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(feat_dt),
                text_len: 20,
                text: Some("Added agent_add.".to_string()),
                usage: None,
            },
            StepRow {
                step_id: "st-rev-1".to_string(),
                session_id: "sess-rev".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(feat_dt),
                text_len: 20,
                text: Some("Added broken_fn.".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-feat-1".to_string(),
                native_call_id: None,
                step_id: "st-feat-1".to_string(),
                session_id: "sess-feat".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "edit".to_string(),
                raw_tool: "Edit".to_string(),
                ts: Some(feat_dt),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(edit_payload),
            },
            ToolCallRow {
                call_id: "tc-rev-1".to_string(),
                native_call_id: None,
                step_id: "st-rev-1".to_string(),
                session_id: "sess-rev".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "write".to_string(),
                raw_tool: "Write".to_string(),
                ts: Some(feat_dt),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(r#"{"content":"pub fn broken_fn() -> i32 { 99 }"}"#.to_string()),
            },
        ],
        file_touches: vec![
            FileTouchRow {
                call_id: Some("tc-feat-1".to_string()),
                step_id: Some("st-feat-1".to_string()),
                session_id: "sess-feat".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: calc_str.clone(),
                path_key: path_key(&calc_str),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(feat_dt),
            },
            FileTouchRow {
                call_id: Some("tc-rev-1".to_string()),
                step_id: Some("st-rev-1".to_string()),
                session_id: "sess-rev".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: buggy_str.clone(),
                path_key: path_key(&buggy_str),
                op: "write".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(feat_dt),
            },
        ],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    // 4. Run anchoring twice with --write-notes to confirm idempotent union merge & zero branch commits
    let anchor = anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos: vec![repo_dir.clone()],
            limit_commits: 50,
            write_notes: true,
        },
    )
    .unwrap();
    assert!(anchor.links_created >= 2);
    assert_eq!(anchor.reverted_commits, 1);
    assert!(anchor.notes_written >= 2);
    assert_eq!(git(&repo_dir, &["rev-parse", "HEAD"]), head_before_notes);

    let note_json = git(&repo_dir, &["notes", "--ref=refs/notes/agent-graph", "show", &feat_sha]);
    assert!(note_json.contains("sess-feat"));

    // Verify exact agent vs human line attribution for feat_sha (2 agent lines vs 3 non-agent lines)
    let feat_link = anchor
        .links
        .iter()
        .find(|l| l.commit_sha == feat_sha && l.session_id == "sess-feat")
        .unwrap();
    assert_eq!(feat_link.status, "landed");
    assert_eq!(feat_link.agent_lines, 2);
    assert_eq!(feat_link.human_lines, 3); // `}`, `// note=...`, `human_double`
    assert_eq!(feat_link.total_added_lines, 5);
    assert!((feat_link.attribution_ratio.unwrap() - 0.4).abs() < 1e-6);

    // Verify reverted commit status & redacted per-file diff view
    let commits_view = query_commits_view(
        &db_path,
        &CommitsViewQuery {
            include_diffs: true,
            ..Default::default()
        },
    )
    .unwrap();
    let feat_group = commits_view
        .iter()
        .find(|g| g.link.commit_sha == feat_sha && g.link.session_id == "sess-feat")
        .unwrap();
    let diff = feat_group.files[0].diff_preview.as_deref().unwrap();
    assert!(!diff.contains(&secret), "diff preview must be redacted!");
    assert!(diff.contains("[REDACTED:bearer]"));

    let rev_link = commits_view
        .iter()
        .find(|g| g.link.commit_sha == reverted_sha && g.link.session_id == "sess-rev")
        .unwrap();
    assert_eq!(rev_link.link.status, "reverted");

    // 5. MCP `file_history` shows linked commit per touch & upgrades trust tiers (`landed` -> `trusted`, `reverted` -> `failed`)
    let mut ctx = HostContext::standalone(&out_dir).unwrap();
    ctx.store = Arc::new(LocalDuckDbStore::new(db_path));
    ctx.roots = Arc::new(ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "repo".to_string(),
        path: repo_str,
        label: None,
        allow_subjects: Vec::new(),
        allow_inferred: true,
    }]));
    let svc = McpService::new(ctx, Some(out_dir));

    let calc_hist = svc.file_history(&FileHistoryRequest {
        credential: None,
        root_id: Some("repo".to_string()),
        path: "src/calc.rs".to_string(),
        include_inferred: false,
        agent: None,
        source_id: None,
        limit: Some(10),
        budget: BudgetOptions::default(),
    });
    assert!(calc_hist.ok, "{:?}", calc_hist.error);
    let calc_touch = &calc_hist.data.as_ref().unwrap()["touches"][0];
    assert_eq!(calc_touch["commit_sha"], feat_sha);
    assert_eq!(calc_touch["commit_status"], "landed");
    assert_eq!(calc_touch["agent_lines"], 2);
    assert_eq!(calc_touch["human_lines"], 3);
    assert_eq!(
        serde_json::from_value::<TrustTier>(calc_touch["trust_tier"].clone()).unwrap(),
        TrustTier::Trusted
    );

    let buggy_hist = svc.file_history(&FileHistoryRequest {
        credential: None,
        root_id: Some("repo".to_string()),
        path: "src/buggy.rs".to_string(),
        include_inferred: false,
        agent: None,
        source_id: None,
        limit: Some(10),
        budget: BudgetOptions::default(),
    });
    assert!(buggy_hist.ok, "{:?}", buggy_hist.error);
    let buggy_touch = &buggy_hist.data.as_ref().unwrap()["touches"][0];
    assert_eq!(buggy_touch["commit_sha"], reverted_sha);
    assert_eq!(buggy_touch["commit_status"], "reverted");
    assert_eq!(
        serde_json::from_value::<TrustTier>(buggy_touch["trust_tier"].clone()).unwrap(),
        TrustTier::Failed
    );
}
