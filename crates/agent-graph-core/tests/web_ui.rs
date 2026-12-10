use agent_graph_core::adapters::AGENT_CLAUDE;
use agent_graph_core::git_anchor::{AnchorConfig, anchor_repo_commits};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, TokenUsage, ToolCallRow};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::redact::RedactionMode;
use agent_graph_core::session_ops::{AddBookmarkRequest, add_bookmark, update_session_annotation};
use agent_graph_core::store::load_full;
use agent_graph_core::web_ui::{
    WebUiConfig, build_web_ui_router, parse_and_validate_bind_ip, prepare_web_ui,
};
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
    http_get_headers(addr, path, &[]).await
}

async fn http_get_headers(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
) -> (String, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut req = if has_host {
        format!("GET {path} HTTP/1.1\r\n")
    } else {
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n")
    };
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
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
        db_path: db_path.clone(),
        out_dir: out_dir.clone(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        redaction: RedactionMode::Full,
        auth_token: None,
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

    // Bookmark-only tags must also match sessions in /api/sessions?tag=<tag>
    let (st_bm_tag, _, body_bm_tag) = http_get(addr, "/api/sessions?tag=ui-test").await;
    assert!(st_bm_tag.contains("200 OK"));
    assert!(body_bm_tag.contains("ui-parent"));

    // DNS rebinding & cross-site protection on unauthenticated loopback API
    let (st_bad_host, _, _) =
        http_get_headers(addr, "/api/overview", &[("Host", "attacker.example:8787")]).await;
    assert!(st_bad_host.contains("403 Forbidden"), "{st_bad_host}");
    let (st_bad_origin, _, _) = http_get_headers(
        addr,
        "/api/overview",
        &[("Origin", "http://attacker.example")],
    )
    .await;
    assert!(st_bad_origin.contains("403 Forbidden"), "{st_bad_origin}");
    let (st_cross_site, _, _) = http_get_headers(
        addr,
        "/api/overview",
        &[("Sec-Fetch-Site", "cross-site")],
    )
    .await;
    assert!(st_cross_site.contains("403 Forbidden"), "{st_cross_site}");
    let (st_localhost, _, _) =
        http_get_headers(addr, "/api/overview", &[("Host", "localhost:8787")]).await;
    assert!(st_localhost.contains("200 OK"), "{st_localhost}");

    let (st_det, _, body_det) = http_get(addr, "/api/sessions/ui-parent?limit=1").await;
    assert!(st_det.contains("200 OK"));
    assert!(!body_det.contains(&secret));
    assert!(body_det.contains("ui-child"));
    assert!(body_det.contains("feat: add widget renderer"));
    assert!(body_det.contains("\"total_steps\":2"));
    assert!(body_det.contains("\"has_more\":true"));

    let (st_det2, _, body_det2) = http_get(addr, "/api/sessions/ui-parent?limit=1&offset=1").await;
    assert!(st_det2.contains("200 OK"));
    assert!(body_det2.contains("\"has_more\":false"));
    assert!(body_det2.contains("+pub fn render_widget()"));
    assert!(body_det2.contains("renderer added") || body_det.contains("renderer added"));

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

    // Non-loopback (tailnet) bind auto-generates CSPRNG auth token on /api/*
    let (app_tailnet_auto, auto_tok) = build_web_ui_router(WebUiConfig {
        db_path: db_path.clone(),
        out_dir: out_dir.clone(),
        bind_ip: "100.64.12.34".parse().unwrap(),
        port: 0,
        redaction: RedactionMode::Full,
        auth_token: None,
    })
    .unwrap();
    let auto_tok = auto_tok.expect("tailnet bind must auto-generate auth token");
    assert_eq!(auto_tok.len(), 48);
    let tail_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tail_addr = tail_listener.local_addr().unwrap();
    let tail_handle = tokio::spawn(async move {
        let _ = axum::serve(tail_listener, app_tailnet_auto).await;
    });
    let (st_noauth, _, _) = http_get(tail_addr, "/api/overview").await;
    assert!(st_noauth.contains("401 Unauthorized"), "{st_noauth}");
    let (st_static, _, _) = http_get(tail_addr, "/").await;
    assert!(st_static.contains("200 OK"), "{st_static}");
    let (st_xtok, _, _) =
        http_get_headers(tail_addr, "/api/overview", &[("X-Agent-Graph-Token", &auto_tok)]).await;
    assert!(st_xtok.contains("200 OK"), "{st_xtok}");
    tail_handle.abort();

    let supplied_tok = dyn_bearer("tailnet").split_off(7);
    let (addr_tok, listener_tok, app_tok) = prepare_web_ui(WebUiConfig {
        db_path,
        out_dir,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        redaction: RedactionMode::Full,
        auth_token: Some(supplied_tok.clone()),
    })
    .await
    .unwrap();
    let tok_handle = tokio::spawn(async move {
        let _ = axum::serve(listener_tok, app_tok).await;
    });
    let (st_noauth2, _, _) = http_get(addr_tok, "/api/overview").await;
    assert!(st_noauth2.contains("401 Unauthorized"), "{st_noauth2}");
    let bearer_val = format!("Bearer {supplied_tok}");
    let (st_auth, _, _) =
        http_get_headers(addr_tok, "/api/overview", &[("Authorization", &bearer_val)]).await;
    assert!(st_auth.contains("200 OK"), "{st_auth}");
    tok_handle.abort();
}

#[tokio::test]
async fn post_merge_graphify_regressions_exact_file_commit_match_and_redacted_tags() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src/a")).unwrap();
    std::fs::create_dir_all(repo_dir.join("src/b")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    let file_a = repo_dir.join("src/a/mod.rs");
    let file_b = repo_dir.join("src/b/mod.rs");
    std::fs::write(&file_a, "pub fn a0() {}\n").unwrap();
    std::fs::write(&file_b, "pub fn b0() {}\n").unwrap();
    git(&repo_dir, &["add", "src/a/mod.rs", "src/b/mod.rs"]);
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
    // Only src/a/mod.rs is committed during the session window; src/b/mod.rs is NOT committed.
    std::fs::write(&file_a, "pub fn a0() {}\npub fn a1() {}\n").unwrap();
    git(&repo_dir, &["add", "src/a/mod.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "-m", "feat: commit only a/mod.rs", "--date", "2026-12-08T10:02:00Z"])
        .env("GIT_COMMITTER_DATE", "2026-12-08T10:02:00Z")
        .status()
        .unwrap();

    let repo_norm = normalize_path(Some(&repo_dir.display().to_string())).unwrap();
    let a_norm = normalize_path(Some(&file_a.display().to_string())).unwrap();
    let b_norm = normalize_path(Some(&file_b.display().to_string())).unwrap();

    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "ui-exact-sess".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/exact.jsonl".to_string(),
            title: Some("Exact File Match & Tag Redact".to_string()),
            started_at: Some(sess_ts),
            ended_at: Some(sess_ts),
            project: Some(repo_norm.clone()),
            project_key: Some(path_key(&repo_norm)),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 2,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![StepRow {
            step_id: "st-e1".to_string(),
            session_id: "ui-exact-sess".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 1,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "assistant".to_string(),
            kind: "message".to_string(),
            ts: Some(sess_ts),
            text_len: 10,
            text: Some("touched both".to_string()),
            usage: None,
        }],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-a".to_string(),
                native_call_id: None,
                step_id: "st-e1".to_string(),
                session_id: "ui-exact-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "edit".to_string(),
                raw_tool: "Edit".to_string(),
                ts: Some(sess_ts),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(
                    serde_json::json!({
                        "file_path": a_norm,
                        "old_string": "pub fn a0() {}",
                        "new_string": "pub fn a1() {}"
                    })
                    .to_string(),
                ),
            },
            ToolCallRow {
                call_id: "tc-b".to_string(),
                native_call_id: None,
                step_id: "st-e1".to_string(),
                session_id: "ui-exact-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "edit".to_string(),
                raw_tool: "Edit".to_string(),
                ts: Some(sess_ts),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(
                    serde_json::json!({
                        "file_path": b_norm,
                        "old_string": "pub fn b0() {}",
                        "new_string": "pub fn b1() {}"
                    })
                    .to_string(),
                ),
            },
        ],
        file_touches: vec![
            FileTouchRow {
                call_id: Some("tc-a".to_string()),
                step_id: Some("st-e1".to_string()),
                session_id: "ui-exact-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: a_norm.clone(),
                path_key: path_key(&a_norm),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(sess_ts),
            },
            FileTouchRow {
                call_id: Some("tc-b".to_string()),
                step_id: Some("st-e1".to_string()),
                session_id: "ui-exact-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: b_norm.clone(),
                path_key: path_key(&b_norm),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(sess_ts),
            },
        ],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();
    anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos: vec![repo_dir],
            limit_commits: 20,
            write_notes: false,
        },
    )
    .unwrap();

    // Add both a session tag and a bookmark tag containing secrets
    let tag_secret = dyn_bearer("tag");
    add_bookmark(
        &out_dir,
        AddBookmarkRequest {
            session_id: "ui-exact-sess".to_string(),
            step_id: Some("st-e1".to_string()),
            seq: Some(1),
            note: "check tag redaction".to_string(),
            tags: vec![format!("bm-{tag_secret}")],
        },
    )
    .unwrap();
    update_session_annotation(
        &out_dir,
        "ui-exact-sess",
        &[format!("sess-{tag_secret}")],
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
        auth_token: None,
    })
    .await
    .unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Short filename query must attach commit only to exact (session_id, path_key) src/a/mod.rs
    let (st_fg, _, body_fg) = http_get(addr, "/api/file-history?path=mod.rs").await;
    assert!(st_fg.contains("200 OK"), "{st_fg}");
    let fg_val: serde_json::Value = serde_json::from_str(&body_fg).unwrap();
    let touches = fg_val["touches"].as_array().unwrap();
    assert_eq!(touches.len(), 2, "expected both mod.rs touches: {fg_val}");
    let touch_a = touches
        .iter()
        .find(|t| t["path"].as_str().is_some_and(|p| p.ends_with("/src/a/mod.rs")))
        .expect("touch for src/a/mod.rs");
    let touch_b = touches
        .iter()
        .find(|t| t["path"].as_str().is_some_and(|p| p.ends_with("/src/b/mod.rs")))
        .expect("touch for src/b/mod.rs");
    assert!(
        touch_a["commit_sha"].as_str().is_some(),
        "expected commit on src/a/mod.rs: {touch_a}"
    );
    assert!(
        touch_b["commit_sha"].is_null(),
        "must not attach src/a/mod.rs commit to uncommitted src/b/mod.rs: {touch_b}"
    );

    // 2. Session & bookmark tags must be redacted in overview, session list, and session detail
    for path in [
        "/api/overview",
        "/api/sessions",
        "/api/sessions/ui-exact-sess",
    ] {
        let (st, _, body) = http_get(addr, path).await;
        assert!(st.contains("200 OK"), "{path}: {st}");
        assert!(!body.contains(&tag_secret), "raw secret leaked in {path}: {body}");
        assert!(
            body.contains("[REDACTED:bearer]"),
            "expected [REDACTED:bearer] in {path}: {body}"
        );
    }

    handle.abort();
}
