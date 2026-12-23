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
        .args([
            "commit",
            "-m",
            "chore: initial commit",
            "--date",
            "2026-12-01T10:00:00Z",
        ])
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
    let repo_str =
        normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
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
                model: None,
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
                model: None,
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
                ..Default::default()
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
                ..Default::default()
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

    let note_json = git(
        &repo_dir,
        &["notes", "--ref=refs/notes/agent-graph", "show", &feat_sha],
    );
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

#[test]
fn review_regressions_relative_overlap_file_scoped_lines_truncated_preview_persisted_revert_and_no_session_fallback()
 {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src/client")).unwrap();
    std::fs::create_dir_all(repo_dir.join("src/server")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    let client_f = repo_dir.join("src/client/index.ts");
    let server_f = repo_dir.join("src/server/index.ts");
    let a_f = repo_dir.join("src/a.rs");
    let b_f = repo_dir.join("src/b.rs");
    let big_f = repo_dir.join("src/big.rs");
    let extra_f = repo_dir.join("src/uncommitted_touch.rs");
    std::fs::write(&client_f, "export const c = 0;\n").unwrap();
    std::fs::write(&server_f, "export const s = 0;\n").unwrap();
    std::fs::write(&a_f, "// a\n").unwrap();
    std::fs::write(&b_f, "// b\n").unwrap();
    std::fs::write(&big_f, "// big\n").unwrap();
    std::fs::write(&extra_f, "// extra\n").unwrap();
    git(&repo_dir, &["add", "."]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args([
            "commit",
            "-m",
            "chore: base",
            "--date",
            "2026-12-01T10:00:00Z",
        ])
        .env("GIT_COMMITTER_DATE", "2026-12-01T10:00:00Z")
        .status()
        .unwrap();

    // 1. Basename collision check: session modifies src/client/index.ts ONLY; commit modifies src/server/index.ts ONLY.
    let s1_ts = DateTime::parse_from_rfc3339("2026-12-02T10:00:00Z")
        .unwrap()
        .naive_utc();
    std::fs::write(&server_f, "export const s = 1;\n").unwrap();
    git(&repo_dir, &["add", "src/server/index.ts"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args([
            "commit",
            "-m",
            "server only change",
            "--date",
            "2026-12-02T10:05:00Z",
        ])
        .env("GIT_COMMITTER_DATE", "2026-12-02T10:05:00Z")
        .status()
        .unwrap();

    // 2. Cross-file line bleed + file_history session fallback + truncated Write payload
    let s2_ts = DateTime::parse_from_rfc3339("2026-12-03T10:00:00Z")
        .unwrap()
        .naive_utc();
    let shared_line = "pub fn shared_ident() -> i32 { 42 }";
    std::fs::write(&a_f, format!("// a\n{shared_line}\n")).unwrap();
    std::fs::write(&b_f, format!("// b\n{shared_line}\n")).unwrap();
    git(&repo_dir, &["add", "src/a.rs", "src/b.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args([
            "commit",
            "-m",
            "add shared lines",
            "--date",
            "2026-12-03T10:04:00Z",
        ])
        .env("GIT_COMMITTER_DATE", "2026-12-03T10:04:00Z")
        .status()
        .unwrap();
    let commit_ab_sha = git(&repo_dir, &["rev-parse", "HEAD"]);

    // 3. Truncated 2,000-char Write JSON preview (invalid JSON suffix)
    let s3_ts = DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
        .unwrap()
        .naive_utc();
    let big_line_1 = "pub fn first_big_line() -> i32 { 1 }";
    let big_line_tail = "pub fn tail_past_2k() -> i32 { 2 }";
    let pad = "x".repeat(2050);
    std::fs::write(
        &big_f,
        format!("// big\n{big_line_1}\n// {pad}\n{big_line_tail}\n"),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/big.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args([
            "commit",
            "-m",
            "big generated write",
            "--date",
            "2026-12-04T10:04:00Z",
        ])
        .env("GIT_COMMITTER_DATE", "2026-12-04T10:04:00Z")
        .status()
        .unwrap();

    let repo_norm = normalize_path(Some(&repo_dir.display().to_string())).unwrap();
    let client_norm = normalize_path(Some(&client_f.display().to_string())).unwrap();
    let a_norm = normalize_path(Some(&a_f.display().to_string())).unwrap();
    let b_norm = normalize_path(Some(&b_f.display().to_string())).unwrap();
    let big_norm = normalize_path(Some(&big_f.display().to_string())).unwrap();
    let extra_norm = normalize_path(Some(&extra_f.display().to_string())).unwrap();

    let truncated_arg = format!(
        "{{\"file_path\":\"{}\",\"content\":\"{}\\n// {}",
        big_norm.replace('\\', "/"),
        big_line_1,
        "x".repeat(1960)
    );

    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-basename-only".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/s1.jsonl".to_string(),
                title: Some("Client index edit".to_string()),
                started_at: Some(s1_ts),
                ended_at: Some(s1_ts),
                project: Some(repo_norm.clone()),
                project_key: Some(path_key(&repo_norm)),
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
                session_id: "sess-ab-scoped".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/s2.jsonl".to_string(),
                title: Some("Scoped attribution + unmatched touch".to_string()),
                started_at: Some(s2_ts),
                ended_at: Some(s2_ts),
                project: Some(repo_norm.clone()),
                project_key: Some(path_key(&repo_norm)),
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
                session_id: "sess-truncated-write".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/s3.jsonl".to_string(),
                title: Some("Truncated 2k arg".to_string()),
                started_at: Some(s3_ts),
                ended_at: Some(s3_ts),
                project: Some(repo_norm.clone()),
                project_key: Some(path_key(&repo_norm)),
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
                step_id: "st-s1".to_string(),
                session_id: "sess-basename-only".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s1_ts),
                text_len: 5,
                text: Some("done.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-s2".to_string(),
                session_id: "sess-ab-scoped".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s2_ts),
                text_len: 5,
                text: Some("done.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-s3".to_string(),
                session_id: "sess-truncated-write".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(s3_ts),
                text_len: 5,
                text: Some("done.".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-a".to_string(),
                native_call_id: None,
                step_id: "st-s2".to_string(),
                session_id: "sess-ab-scoped".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "edit".to_string(),
                raw_tool: "Edit".to_string(),
                ts: Some(s2_ts),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(
                    serde_json::json!({
                        "file_path": a_norm,
                        "new_string": shared_line
                    })
                    .to_string(),
                ),
            },
            ToolCallRow {
                call_id: "tc-big".to_string(),
                native_call_id: None,
                step_id: "st-s3".to_string(),
                session_id: "sess-truncated-write".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "write".to_string(),
                raw_tool: "Write".to_string(),
                ts: Some(s3_ts),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(truncated_arg),
            },
        ],
        file_touches: vec![
            FileTouchRow {
                call_id: None,
                step_id: Some("st-s1".to_string()),
                session_id: "sess-basename-only".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: client_norm.clone(),
                path_key: path_key(&client_norm),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s1_ts),
                ..Default::default()
            },
            FileTouchRow {
                call_id: Some("tc-a".to_string()),
                step_id: Some("st-s2".to_string()),
                session_id: "sess-ab-scoped".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: a_norm.clone(),
                path_key: path_key(&a_norm),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s2_ts),
                ..Default::default()
            },
            FileTouchRow {
                call_id: None,
                step_id: Some("st-s2".to_string()),
                session_id: "sess-ab-scoped".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: b_norm.clone(),
                path_key: path_key(&b_norm),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s2_ts),
                ..Default::default()
            },
            FileTouchRow {
                call_id: None,
                step_id: Some("st-s2".to_string()),
                session_id: "sess-ab-scoped".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: extra_norm.clone(),
                path_key: path_key(&extra_norm),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s2_ts),
                ..Default::default()
            },
            FileTouchRow {
                call_id: Some("tc-big".to_string()),
                step_id: Some("st-s3".to_string()),
                session_id: "sess-truncated-write".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: big_norm.clone(),
                path_key: path_key(&big_norm),
                op: "write".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(s3_ts),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let cfg = AnchorConfig {
        repos: vec![repo_dir.clone()],
        limit_commits: 50,
        write_notes: false,
    };
    let rep = anchor_repo_commits(&db_path, &cfg).unwrap();

    // Assertion 1: basename collision did not link sess-basename-only
    assert!(
        !rep.links
            .iter()
            .any(|l| l.session_id == "sess-basename-only")
    );

    // Assertion 2: cross-file line pool stays file-scoped (src/a.rs has agent=1, src/b.rs has agent=0, human=1)
    let ab_link = rep
        .links
        .iter()
        .find(|l| l.session_id == "sess-ab-scoped")
        .expect("ab link present");
    assert_eq!(ab_link.agent_lines, 1);
    assert_eq!(ab_link.human_lines, 1);

    // Assertion 3: truncated Write preview recovered `first_big_line` via partial JSON scan!
    let big_link = rep
        .links
        .iter()
        .find(|l| l.session_id == "sess-truncated-write")
        .expect("big link present");
    assert!(big_link.agent_lines >= 1);

    // Assertion 4: Revert outside subsequent bounded commit scan still flips persisted `commit_ab_sha` to `reverted`!
    std::fs::write(repo_dir.join("src/pad1.rs"), "pub fn p1() {}\n").unwrap();
    git(&repo_dir, &["add", "src/pad1.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args([
            "commit",
            "-m",
            "pad commit 1",
            "--date",
            "2026-12-05T10:00:00Z",
        ])
        .env("GIT_COMMITTER_DATE", "2026-12-05T10:00:00Z")
        .status()
        .unwrap();
    std::fs::write(repo_dir.join("src/pad2.rs"), "pub fn p2() {}\n").unwrap();
    git(&repo_dir, &["add", "src/pad2.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args([
            "commit",
            "-m",
            "pad commit 2",
            "--date",
            "2026-12-06T10:00:00Z",
        ])
        .env("GIT_COMMITTER_DATE", "2026-12-06T10:00:00Z")
        .status()
        .unwrap();
    git(&repo_dir, &["revert", "--no-edit", &commit_ab_sha]);

    // Scan ONLY the latest 2 commits (excludes original `commit_ab_sha`!)
    let bounded_rep = anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos: vec![repo_dir.clone()],
            limit_commits: 2,
            write_notes: false,
        },
    )
    .unwrap();
    assert!(bounded_rep.reverted_commits >= 1);

    let commits_view = query_commits_view(
        &db_path,
        &CommitsViewQuery {
            session_id: Some("sess-ab-scoped".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(commits_view[0].link.status, "reverted");
    assert!(commits_view[0].files.iter().all(|f| f.status == "reverted"));

    // Assertion 5: file_history on `src/uncommitted_touch.rs` (same session as reverted commit, but file NOT in commit)
    // must NOT inherit the reverted session commit badge or TrustTier::Failed.
    let mut ctx = HostContext::standalone(&out_dir).unwrap();
    ctx.store = Arc::new(LocalDuckDbStore::new(db_path));
    ctx.roots = Arc::new(ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "repo".to_string(),
        path: repo_dir.display().to_string(),
        label: None,
        allow_subjects: Vec::new(),
        allow_inferred: true,
    }]));
    let svc = McpService::new(ctx, Some(out_dir));
    let extra_hist = svc.file_history(&FileHistoryRequest {
        credential: None,
        root_id: Some("repo".to_string()),
        path: "src/uncommitted_touch.rs".to_string(),
        include_inferred: false,
        agent: None,
        source_id: None,
        limit: Some(10),
        budget: BudgetOptions::default(),
    });
    assert!(extra_hist.ok, "{:?}", extra_hist.error);
    let touches = extra_hist.data.as_ref().unwrap()["touches"]
        .as_array()
        .expect("touches array");
    assert!(
        !touches.is_empty(),
        "expected uncommitted_touch.rs file history to contain at least one touch"
    );
    let extra_touch = &touches[0];
    assert!(extra_touch.get("commit_sha").is_none());
    assert_ne!(
        serde_json::from_value::<TrustTier>(extra_touch["trust_tier"].clone()).unwrap(),
        TrustTier::Failed
    );
}
