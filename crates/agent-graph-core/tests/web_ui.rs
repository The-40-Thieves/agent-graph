use agent_graph_core::adapters::AGENT_CLAUDE;
use agent_graph_core::git_anchor::{AnchorConfig, anchor_repo_commits};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, TokenUsage, ToolCallRow};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::redact::RedactionMode;
use agent_graph_core::session_ops::{AddBookmarkRequest, add_bookmark, update_session_annotation};
use agent_graph_core::store::load_full;
use agent_graph_core::web_ui::{WebUiConfig, parse_and_validate_bind_ip, prepare_web_ui};
use chrono::DateTime;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn dyn_bearer(tag: &str) -> String {
    ["Bearer", &format!("webui_{tag}_0123456789abcdef")].join(" ")
}

fn git(repo: &std::path::Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {:?} failed", args);
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> (String, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap_or("").to_string();
    (status, head.to_string(), body.to_string())
}

#[test]
fn bind_ip_guard_allows_only_loopback_and_tailnet() {
    assert!(parse_and_validate_bind_ip("127.0.0.1").is_ok());
    assert!(parse_and_validate_bind_ip("localhost").is_ok());
    assert!(parse_and_validate_bind_ip("::1").is_ok());
    assert!(parse_and_validate_bind_ip("100.64.12.34").is_ok());
    assert!(parse_and_validate_bind_ip("fd7a:115c:a1e0::42").is_ok());

    assert!(parse_and_validate_bind_ip("0.0.0.0").is_err());
    assert!(parse_and_validate_bind_ip("::").is_err());
    assert!(parse_and_validate_bind_ip("192.168.1.50").is_err());
    assert!(parse_and_validate_bind_ip("8.8.8.8").is_err());
}

#[tokio::test]
async fn local_ui_serves_assets_reader_analytics_and_file_graph_with_csp_and_redaction() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    let target = repo_dir.join("src/widget.rs");
    std::fs::write(&target, "pub fn init() {}\n").unwrap();
    git(&repo_dir, &["add", "src/widget.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "-m", "base", "--date", "2026-12-01T10:00:00Z"])
        .env("GIT_COMMITTER_DATE", "2026-12-01T10:00:00Z")
        .status()
        .unwrap();

    let sess_ts = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .naive_utc();
    let added_line = "pub fn render_widget() -> i32 { 7 }";
    std::fs::write(&target, format!("pub fn init() {{}}\n{added_line}\n")).unwrap();
    git(&repo_dir, &["add", "src/widget.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "-m", "feat: add widget renderer", "--date", "2026-12-08T10:02:00Z"])
        .env("GIT_COMMITTER_DATE", "2026-12-08T10:02:00Z")
        .status()
        .unwrap();

    let secret = dyn_bearer("ui");
    let repo_norm = normalize_path(Some(&repo_dir.display().to_string())).unwrap();
    let file_norm = normalize_path(Some(&target.display().to_string())).unwrap();

    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "ui-parent".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/p.jsonl".to_string(),
                title: Some(format!("UI Browser Session {secret}")),
                started_at: Some(sess_ts),
                ended_at: Some(sess_ts),
                project: Some(repo_norm.clone()),
                project_key: Some(path_key(&repo_norm)),
                git_branch: Some("main".to_string()),
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 2,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "ui-child".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/c.jsonl".to_string(),
                title: Some("Subagent child run".to_string()),
                started_at: Some(sess_ts),
                ended_at: Some(sess_ts),
                project: Some(repo_norm.clone()),
                project_key: Some(path_key(&repo_norm)),
                git_branch: None,
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: Some("ui-parent".to_string()),
                is_subagent: true,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
        ],
        steps: vec![
            StepRow {
                step_id: "st-p0".to_string(),
                session_id: "ui-parent".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "reasoning".to_string(),
                ts: Some(sess_ts),
                text_len: 40,
                text: Some(format!("Thinking with {secret}")),
                usage: None,
            },
            StepRow {
                step_id: "st-p1".to_string(),
                session_id: "ui-parent".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: Some("st-p0".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(sess_ts),
                text_len: 30,
                text: Some("Added widget renderer cleanly.".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(400),
                    output_tokens: Some(120),
                    cache_read_tokens: Some(800),
                    ..Default::default()
                }),
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: "tc-w1".to_string(),
            native_call_id: None,
            step_id: "st-p1".to_string(),
            session_id: "ui-parent".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            tool_class: "edit".to_string(),
            raw_tool: "Edit".to_string(),
            ts: Some(sess_ts),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: Some(
                serde_json::json!({
                    "file_path": file_norm,
                    "old_string": "pub fn init() {}",
                    "new_string": added_line
                })
                .to_string(),
            ),
        }],
        file_touches: vec![FileTouchRow {
            call_id: Some("tc-w1".to_string()),
            step_id: Some("st-p1".to_string()),
            session_id: "ui-parent".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            path: file_norm.clone(),
            path_key: path_key(&file_norm),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(sess_ts),
        }],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();
    anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos: vec![repo_dir.clone()],
            limit_commits: 20,
            write_notes: false,
        },
    )
    .unwrap();
    add_bookmark(
        &out_dir,
        AddBookmarkRequest {
            session_id: "ui-parent".to_string(),
            step_id: Some("st-p1".to_string()),
            seq: Some(1),
            note: "renderer added".to_string(),
            tags: vec!["ui-test".to_string()],
        },
    )
    .unwrap();
    update_session_annotation(
        &out_dir,
        "ui-parent",
        &["release".to_string()],
        &[],
        None,
        None,
    )
    .unwrap();

    let (addr, listener, app) = prepare_web_ui(WebUiConfig {
        db_path,
        out_dir,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        redaction: RedactionMode::Full,
    })
    .await
    .unwrap();

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (st_idx, hdr_idx, body_idx) = http_get(addr, "/").await;
    assert!(st_idx.contains("200 OK"), "{st_idx}");
    assert!(hdr_idx.to_ascii_lowercase().contains("content-security-policy:"));
    assert!(hdr_idx.to_ascii_lowercase().contains("x-frame-options: deny"));
    assert!(body_idx.contains("File-History Provenance Graph"));

    let (st_ov, _, body_ov) = http_get(addr, "/api/overview").await;
    assert!(st_ov.contains("200 OK"));
    assert!(body_ov.contains("\"commit_links\":1"));

    let (st_ses, _, body_ses) = http_get(addr, "/api/sessions?tag=release").await;
    assert!(st_ses.contains("200 OK"));
    assert!(body_ses.contains("ui-parent"));
    assert!(!body_ses.contains(&secret));
    assert!(body_ses.contains("[REDACTED:bearer]"));

    let (st_det, _, body_det) = http_get(addr, "/api/sessions/ui-parent").await;
    assert!(st_det.contains("200 OK"));
    assert!(!body_det.contains(&secret));
    assert!(body_det.contains("ui-child"));
    assert!(body_det.contains("feat: add widget renderer"));
    assert!(body_det.contains("+pub fn render_widget()"));
    assert!(body_det.contains("renderer added"));

    let (st_an, _, body_an) = http_get(addr, "/api/analytics?days=30").await;
    assert!(st_an.contains("200 OK"));
    assert!(body_an.contains("List-price estimates only"));

    let (st_fg, _, body_fg) = http_get(addr, "/api/file-history?path=src/widget.rs").await;
    assert!(st_fg.contains("200 OK"));
    assert!(body_fg.contains("feat: add widget renderer"));
    assert!(body_fg.contains("\"agent_lines\":1"));

    // Read-only enforcement: POST must fail cleanly with 405 Method Not Allowed
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(format!("POST /api/overview HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut post_buf = Vec::new();
    stream.read_to_end(&mut post_buf).await.unwrap();
    let post_resp = String::from_utf8_lossy(&post_buf);
    assert!(post_resp.starts_with("HTTP/1.1 405"), "{post_resp}");

    handle.abort();
}
