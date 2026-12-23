use agent_graph_core::adapters::AGENT_CLAUDE;
use agent_graph_core::git_anchor::{
    AnchorConfig, AttributedLineRange, GIT_NOTES_REF, GitNotePayload, GitNoteSessionEntry,
    anchor_repo_commits,
};
use agent_graph_core::git_hooks::{
    NoteSignatureStatus, inspect_commit_note_signature, sign_git_note_payload,
};
use agent_graph_core::host::Ed25519Signer;
use agent_graph_core::inventory::{
    LessonLifecycleState, LessonSourceKind, PlurCandidate, SkillsScanConfig, set_lesson_state,
};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, TokenUsage, ToolCallRow};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::redact::RedactionMode;
use agent_graph_core::session_ops::{AddBookmarkRequest, add_bookmark, update_session_annotation};
use agent_graph_core::store::{IncrementalStreamLoader, load_full};
use agent_graph_core::web_ui::{
    SkillsApiParams, UiState, WebUiConfig, build_web_ui_router, parse_and_validate_bind_ip,
    prepare_web_ui, query_skills_ui_with_config,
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

fn canonical_temp_root(tmp: &tempfile::TempDir) -> std::path::PathBuf {
    let canon = std::fs::canonicalize(tmp.path()).unwrap();
    let s = canon.to_string_lossy();
    std::path::PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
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
    let root = canonical_temp_root(&tmp);
    let out_dir = root.join("out");
    let repo_dir = root.join("repo");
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
        .args([
            "commit",
            "-m",
            "feat: add widget renderer",
            "--date",
            "2026-12-08T10:02:00Z",
        ])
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
                model: None,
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
                model: None,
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
            ..Default::default()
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
    assert!(
        hdr_idx
            .to_ascii_lowercase()
            .contains("content-security-policy:")
    );
    assert!(
        hdr_idx
            .to_ascii_lowercase()
            .contains("x-frame-options: deny")
    );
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
    let (st_cross_site, _, _) =
        http_get_headers(addr, "/api/overview", &[("Sec-Fetch-Site", "cross-site")]).await;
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
        .write_all(
            format!("POST /api/overview HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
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
    let (st_xtok, _, _) = http_get_headers(
        tail_addr,
        "/api/overview",
        &[("X-Agent-Graph-Token", &auto_tok)],
    )
    .await;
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
    let root = canonical_temp_root(&tmp);
    let out_dir = root.join("out");
    let repo_dir = root.join("repo");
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
        .args([
            "commit",
            "-m",
            "feat: commit only a/mod.rs",
            "--date",
            "2026-12-08T10:02:00Z",
        ])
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
            model: None,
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
                ..Default::default()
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
                ..Default::default()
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
        .find(|t| {
            t["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("/src/a/mod.rs"))
        })
        .expect("touch for src/a/mod.rs");
    let touch_b = touches
        .iter()
        .find(|t| {
            t["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("/src/b/mod.rs"))
        })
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
        assert!(
            !body.contains(&tag_secret),
            "raw secret leaked in {path}: {body}"
        );
        assert!(
            body.contains("[REDACTED:bearer]"),
            "expected [REDACTED:bearer] in {path}: {body}"
        );
    }

    handle.abort();
}

#[tokio::test]
async fn web_ui_deeplink_around_seq_and_live_sse() {
    let tmp = tempdir().unwrap();
    let root = canonical_temp_root(&tmp);
    let out_dir = root.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let sess_ts = DateTime::parse_from_rfc3339("2026-12-02T12:00:00Z")
        .unwrap()
        .naive_utc();
    let secret = dyn_bearer("live");

    let mut steps = Vec::new();
    for seq in 1..=12_i64 {
        let text_str = if seq == 8 {
            format!("apply deep-link patch with secret {secret}")
        } else {
            format!("step body #{seq}")
        };
        let text_len = text_str.len() as i64;
        steps.push(StepRow {
            model: None,
            step_id: format!("st-dl-{seq}"),
            session_id: "ui-dl-sess".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq,
            prev_step_id: (seq > 1).then(|| format!("st-dl-{}", seq - 1)),
            native_id: None,
            replay: false,
            role: if seq % 2 == 1 { "user" } else { "assistant" }.to_string(),
            kind: "message".to_string(),
            ts: Some(sess_ts + chrono::Duration::seconds(seq)),
            text_len,
            text: Some(text_str),
            usage: Some(TokenUsage {
                input_tokens: Some(100),
                output_tokens: Some(25),
                cache_write_tokens: None,
                cache_read_tokens: None,
                cost_usd: None,
                cost_source: None,
            }),
        });
    }

    let dl_path = normalize_path(Some("/workspace/demo/src/deeplink.rs")).unwrap();
    let repo_norm = normalize_path(Some("/workspace/demo")).unwrap();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "ui-dl-sess".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/deeplink.jsonl".to_string(),
            title: Some(format!("Deep-link session {secret}")),
            started_at: Some(sess_ts),
            ended_at: Some(sess_ts + chrono::Duration::seconds(12)),
            project: Some(repo_norm.clone()),
            project_key: Some(path_key(&repo_norm)),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 12,
            n_tool_calls: 1,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps,
        tool_calls: vec![ToolCallRow {
            call_id: "tc-dl-8".to_string(),
            native_call_id: None,
            session_id: "ui-dl-sess".to_string(),
            step_id: "st-dl-8".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            raw_tool: "Edit".to_string(),
            tool_class: "write".to_string(),
            ts: Some(sess_ts + chrono::Duration::seconds(8)),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: Some(r#"{"patch":"@@ -1 +1 @@\n-old\n+new"}"#.to_string()),
        }],
        file_touches: vec![FileTouchRow {
            session_id: "ui-dl-sess".to_string(),
            step_id: Some("st-dl-8".to_string()),
            call_id: Some("tc-dl-8".to_string()),
            agent: AGENT_CLAUDE.to_string(),
            path: dl_path.clone(),
            path_key: path_key(&dl_path),
            op: "write".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "exact".to_string(),
            ts: Some(sess_ts + chrono::Duration::seconds(8)),
            ..Default::default()
        }],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let (addr, listener, app) = prepare_web_ui(WebUiConfig {
        db_path: db_path.clone(),
        out_dir: out_dir.clone(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        redaction: RedactionMode::Full,
        auth_token: Some("tok-live-42".to_string()),
    })
    .await
    .unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Static HTML/JS advertise Live Tail & around_seq deep-link support
    let (st_html, _, body_html) = http_get(addr, "/").await;
    assert!(st_html.contains("200 OK"), "{st_html}");
    assert!(body_html.contains("Live Tail") && body_html.contains("view-live"));
    let (st_js, _, body_js) = http_get(addr, "/app.js").await;
    assert!(st_js.contains("200 OK"), "{st_js}");
    assert!(body_js.contains("around_seq") && body_js.contains("/api/live"));

    // 2. Auth enforcement applies to /api/live & /api/file-history
    let (st_unauth, _, _) = http_get(addr, "/api/live?once=true").await;
    assert!(st_unauth.contains("401 Unauthorized"), "{st_unauth}");
    let auth_hdr = [("X-Agent-Graph-Token", "tok-live-42")];

    // 3. Unauthenticated loopback mode still rejects cross-site Origin on /api/live with 403
    let (u_addr, u_listener, u_app) = prepare_web_ui(WebUiConfig {
        db_path: db_path.clone(),
        out_dir: out_dir.clone(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        redaction: RedactionMode::Full,
        auth_token: None,
    })
    .await
    .unwrap();
    let u_handle = tokio::spawn(async move {
        let _ = axum::serve(u_listener, u_app).await;
    });
    let (st_csrf, _, _) = http_get_headers(
        u_addr,
        "/api/live?once=true",
        &[("Origin", "https://evil.example")],
    )
    .await;
    assert!(st_csrf.contains("403 Forbidden"), "{st_csrf}");
    u_handle.abort();

    // 4. File-History includes step_id and step_seq for deep-linking
    let (st_fg, _, body_fg) =
        http_get_headers(addr, "/api/file-history?path=deeplink.rs", &auth_hdr).await;
    assert!(st_fg.contains("200 OK"), "{st_fg}");
    let fg: serde_json::Value = serde_json::from_str(&body_fg).unwrap();
    let touch = &fg["touches"][0];
    assert_eq!(touch["step_id"].as_str(), Some("st-dl-8"));
    assert_eq!(touch["step_seq"].as_i64(), Some(8));

    // 5. Session Detail with around_seq=8&limit=4 centers window around seq 8,
    // and small before_count clamps safely to offset=0 rather than negative SQL offset.
    let (st_dl, _, body_dl) = http_get_headers(
        addr,
        "/api/sessions/ui-dl-sess?around_seq=8&limit=4",
        &auth_hdr,
    )
    .await;
    assert!(st_dl.contains("200 OK"), "{st_dl}");
    let dl: serde_json::Value = serde_json::from_str(&body_dl).unwrap();
    assert_eq!(dl["offset"].as_i64(), Some(5));
    assert_eq!(dl["total_steps"].as_i64(), Some(12));
    assert_eq!(dl["has_more"].as_bool(), Some(true));
    let seqs: Vec<i64> = dl["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, vec![6, 7, 8, 9]);
    assert!(
        !body_dl.contains(&secret),
        "raw secret leaked in deep-linked session: {body_dl}"
    );
    assert!(body_dl.contains("[REDACTED:bearer]"));

    let (st_clamp, _, body_clamp) = http_get_headers(
        addr,
        "/api/sessions/ui-dl-sess?around_seq=8&limit=400",
        &auth_hdr,
    )
    .await;
    assert!(st_clamp.contains("200 OK"), "{st_clamp}");
    let clamp_v: serde_json::Value = serde_json::from_str(&body_clamp).unwrap();
    assert_eq!(clamp_v["offset"].as_i64(), Some(0));
    assert_eq!(clamp_v["steps"].as_array().unwrap().len(), 12);

    // 6. Live SSE stream emits redacted snapshot JSON and closes cleanly with once=true
    let (st_live, head_live, body_live) = http_get_headers(
        addr,
        "/api/live?once=true&session_id=ui-dl-sess&limit=5",
        &auth_hdr,
    )
    .await;
    assert!(st_live.contains("200 OK"), "{st_live}");
    assert!(
        head_live.to_ascii_lowercase().contains("text/event-stream"),
        "expected SSE content-type, got: {head_live}"
    );
    assert!(body_live.contains("event: snapshot"), "{body_live}");
    assert!(
        !body_live.contains(&secret),
        "secret leaked in SSE: {body_live}"
    );
    let data_line = body_live
        .lines()
        .find_map(|l| l.strip_prefix("data:").map(str::trim))
        .expect("SSE data line present");
    let snap: serde_json::Value = serde_json::from_str(data_line).unwrap();
    let latest_rowid = snap["latest_rowid"].as_i64().unwrap();
    let db_gen = snap["db_generation"].as_str().unwrap().to_string();
    assert!(latest_rowid > 0);
    assert_eq!(snap["reset"].as_bool(), Some(false));
    let items = snap["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert_eq!(items.last().unwrap()["seq"].as_i64(), Some(12));
    assert!(
        items.iter().any(|i| i["seq"].as_i64() == Some(8)
            && i["preview"]
                .as_str()
                .is_some_and(|p| p.contains("[REDACTED:bearer]"))),
        "expected redacted step 8 preview in SSE snapshot: {items:?}"
    );

    // 7. Incremental cursor at latest_rowid yields no new items and reset=false
    let (st_cur, _, body_cur) = http_get_headers(
        addr,
        &format!("/api/live?once=true&session_id=ui-dl-sess&since_rowid={latest_rowid}"),
        &auth_hdr,
    )
    .await;
    assert!(st_cur.contains("200 OK"), "{st_cur}");
    let cur_line = body_cur
        .lines()
        .find_map(|l| l.strip_prefix("data:").map(str::trim))
        .unwrap();
    let cur_snap: serde_json::Value = serde_json::from_str(cur_line).unwrap();
    assert_eq!(cur_snap["reset"].as_bool(), Some(false));
    assert!(cur_snap["items"].as_array().unwrap().is_empty());

    // 8. Cursor at -1 returns from 0-indexed rowid=0 (step seq 1 included)
    let (st_zero, _, body_zero) = http_get_headers(
        addr,
        "/api/live?once=true&session_id=ui-dl-sess&since_rowid=-1&limit=20",
        &auth_hdr,
    )
    .await;
    assert!(st_zero.contains("200 OK"), "{st_zero}");
    let zero_line = body_zero
        .lines()
        .find_map(|l| l.strip_prefix("data:").map(str::trim))
        .unwrap();
    let zero_snap: serde_json::Value = serde_json::from_str(zero_line).unwrap();
    let zero_items = zero_snap["items"].as_array().unwrap();
    assert_eq!(zero_items.len(), 12);
    assert_eq!(zero_items[0]["rowid"].as_i64(), Some(0));
    assert_eq!(zero_items[0]["seq"].as_i64(), Some(1));

    // 9. Stale cursor above max_rowid triggers reset=true and fresh snapshot
    let (st_rst, _, body_rst) = http_get_headers(
        addr,
        "/api/live?once=true&session_id=ui-dl-sess&since_rowid=99999&limit=5",
        &auth_hdr,
    )
    .await;
    assert!(st_rst.contains("200 OK"), "{st_rst}");
    let rst_line = body_rst
        .lines()
        .find_map(|l| l.strip_prefix("data:").map(str::trim))
        .unwrap();
    let rst_snap: serde_json::Value = serde_json::from_str(rst_line).unwrap();
    assert_eq!(rst_snap["reset"].as_bool(), Some(true));
    assert_eq!(rst_snap["items"].as_array().unwrap().len(), 5);

    // 10. Live SSE stream deduplicates replace_batch reinserted steps, advances cursor past
    // filtered-out sessions, and detects full DB rebuilds of equal/greater row counts via db_generation.
    let mut sse_stream = TcpStream::connect(addr).await.unwrap();
    let sse_req = format!(
        "GET /api/live?session_id=ui-dl-sess&poll_ms=250&limit=5 HTTP/1.1\r\nHost: {addr}\r\nX-Agent-Graph-Token: tok-live-42\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).await.unwrap();

    let mut sse_buf = Vec::new();
    let mut tmp_chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            sse_stream.read(&mut tmp_chunk),
        )
        .await
        {
            if n == 0 {
                break;
            }
            sse_buf.extend_from_slice(&tmp_chunk[..n]);
            if String::from_utf8_lossy(&sse_buf).contains("event: snapshot") {
                break;
            }
        }
    }
    let init_text = String::from_utf8_lossy(&sse_buf).into_owned();
    assert!(init_text.contains("event: snapshot"), "{init_text}");

    // Apply incremental replace_batch: insert 3 unrelated-session steps AND re-insert ui-dl-sess
    // steps 1..=12 plus one genuinely new step 13.
    let other_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "ui-other-sess".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/other.jsonl".to_string(),
            title: Some("Other".to_string()),
            started_at: Some(sess_ts),
            ended_at: Some(sess_ts),
            project: Some(repo_norm.clone()),
            project_key: Some(path_key(&repo_norm)),
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: (1..=2_i64)
            .map(|seq| StepRow {
                model: None,
                step_id: format!("st-other-{seq}"),
                session_id: "ui-other-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(sess_ts),
                text_len: 5,
                text: Some("other".to_string()),
                usage: None,
            })
            .collect(),
        ..Default::default()
    };
    let mut repl_steps: Vec<StepRow> = (1..=13_i64)
        .map(|seq| {
            let text_str = format!("step body #{seq}");
            StepRow {
                model: None,
                step_id: format!("st-dl-{seq}"),
                session_id: "ui-dl-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq,
                prev_step_id: (seq > 1).then(|| format!("st-dl-{}", seq - 1)),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(sess_ts + chrono::Duration::seconds(seq)),
                text_len: text_str.len() as i64,
                text: Some(text_str),
                usage: None,
            }
        })
        .collect();
    let repl_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "ui-dl-sess".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/deeplink.jsonl".to_string(),
            title: Some("Deep-link session".to_string()),
            started_at: Some(sess_ts),
            ended_at: Some(sess_ts + chrono::Duration::seconds(13)),
            project: Some(repo_norm.clone()),
            project_key: Some(path_key(&repo_norm)),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: repl_steps.len() as i64,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: std::mem::take(&mut repl_steps),
        ..Default::default()
    };
    let mut inc = IncrementalStreamLoader::new(&db_path, false).unwrap();
    let mut stale = std::collections::BTreeSet::new();
    stale.insert("ui-dl-sess".to_string());
    inc.replace_batch(&[other_emit, repl_emit], &stale).unwrap();
    inc.finish(&[], &[]).unwrap();

    sse_buf.clear();
    let step_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    while tokio::time::Instant::now() < step_deadline {
        if let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            sse_stream.read(&mut tmp_chunk),
        )
        .await
        {
            if n == 0 {
                break;
            }
            sse_buf.extend_from_slice(&tmp_chunk[..n]);
            if String::from_utf8_lossy(&sse_buf).contains("event: steps") {
                break;
            }
        }
    }
    let delta_text = String::from_utf8_lossy(&sse_buf).into_owned();
    assert!(
        delta_text.contains("event: steps"),
        "expected delta event: {delta_text}"
    );
    let delta_line = delta_text
        .lines()
        .find_map(|l| l.strip_prefix("data:").map(str::trim))
        .unwrap();
    let delta_v: serde_json::Value = serde_json::from_str(delta_line).unwrap();
    let delta_items = delta_v["items"].as_array().unwrap();
    assert_eq!(
        delta_items.len(),
        1,
        "must not replay reinserted steps: {delta_items:?}"
    );
    assert_eq!(delta_items[0]["step_id"].as_str(), Some("st-dl-13"));
    assert_eq!(delta_items[0]["seq"].as_i64(), Some(13));
    drop(sse_stream);

    // Same/greater-row full rebuild alters db_generation -> triggers reset=true
    let rebuilt_steps: Vec<StepRow> = (1..=14_i64)
        .map(|seq| StepRow {
            model: None,
            step_id: format!("st-rebuilt-{seq}"),
            session_id: "ui-dl-sess".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq,
            prev_step_id: (seq > 1).then(|| format!("st-rebuilt-{}", seq - 1)),
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(sess_ts + chrono::Duration::seconds(seq)),
            text_len: 10,
            text: Some(format!("rebuilt #{seq}")),
            usage: None,
        })
        .collect();
    let rebuilt_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "ui-dl-sess".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/deeplink.jsonl".to_string(),
            title: Some("Rebuilt".to_string()),
            started_at: Some(sess_ts),
            ended_at: Some(sess_ts + chrono::Duration::seconds(14)),
            project: Some(repo_norm.clone()),
            project_key: Some(path_key(&repo_norm)),
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 14,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: rebuilt_steps,
        ..Default::default()
    };
    load_full(&db_path, &[rebuilt_emit], false).unwrap();

    let (st_gen, _, body_gen) = http_get_headers(
        addr,
        &format!("/api/live?once=true&session_id=ui-dl-sess&since_rowid={latest_rowid}&db_generation={db_gen}&limit=5"),
        &auth_hdr,
    )
    .await;
    assert!(st_gen.contains("200 OK"), "{st_gen}");
    let gen_line = body_gen
        .lines()
        .find_map(|l| l.strip_prefix("data:").map(str::trim))
        .unwrap();
    let gen_snap: serde_json::Value = serde_json::from_str(gen_line).unwrap();
    assert_eq!(gen_snap["reset"].as_bool(), Some(true));
    assert_ne!(gen_snap["db_generation"].as_str(), Some(db_gen.as_str()));
    assert_eq!(gen_snap["items"].as_array().unwrap().len(), 5);

    handle.abort();
}

fn pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn web_ui_lessons_skills_blame_and_ed25519_badges() {
    let tmp = tempdir().unwrap();
    let root = canonical_temp_root(&tmp);
    let out_dir = root.join("out");
    let repo_dir = root.join("repo");
    let outside_dir = root.join("outside_dir");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("secret.txt"), "top secret\n").unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);
    git(&repo_dir, &["config", "commit.gpgsign", "false"]);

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

    let secret = dyn_bearer("blm");
    let sess_ts = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .naive_utc();
    let added_line = format!("pub fn render_widget() -> &'static str {{ \"{secret}\" }}");
    std::fs::write(&target, format!("pub fn init() {{}}\n{added_line}\n")).unwrap();
    git(&repo_dir, &["add", "src/widget.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args([
            "commit",
            "-m",
            "feat: add signed widget",
            "--date",
            "2026-12-08T10:02:00Z",
        ])
        .env("GIT_COMMITTER_DATE", "2026-12-08T10:02:00Z")
        .status()
        .unwrap();

    let head_sha = String::from_utf8_lossy(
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

    let repo_norm = normalize_path(Some(&repo_dir.display().to_string())).unwrap();
    let file_norm = normalize_path(Some(&target.display().to_string())).unwrap();

    let st1_text = "cargo build failed cleanly check".to_string();
    let st2_text =
        "Fixed by invoking /missing-test-skill and adding signed widget cleanly.".to_string();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "ui-views-sess".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/views.jsonl".to_string(),
            title: Some("Views Integration Run".to_string()),
            started_at: Some(sess_ts),
            ended_at: Some(sess_ts),
            project: Some(repo_norm.clone()),
            project_key: Some(path_key(&repo_norm)),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 2,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![
            StepRow {
                model: None,
                step_id: "st-v1".to_string(),
                session_id: "ui-views-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "tool".to_string(),
                kind: "tool_result".to_string(),
                ts: Some(sess_ts),
                text_len: st1_text.chars().count() as i64,
                text: Some(st1_text),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-v2".to_string(),
                session_id: "ui-views-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: Some("st-v1".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(sess_ts),
                text_len: st2_text.chars().count() as i64,
                text: Some(st2_text),
                usage: None,
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-v-fail".to_string(),
                native_call_id: None,
                step_id: "st-v1".to_string(),
                session_id: "ui-views-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "shell".to_string(),
                raw_tool: "Bash".to_string(),
                ts: Some(sess_ts),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: Some("cargo test".to_string()),
            },
            ToolCallRow {
                call_id: "tc-v-skill".to_string(),
                native_call_id: None,
                step_id: "st-v2".to_string(),
                session_id: "ui-views-sess".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "read".to_string(),
                raw_tool: "Skill".to_string(),
                ts: Some(sess_ts),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(serde_json::json!({ "skill": "missing-test-skill" }).to_string()),
            },
        ],
        file_touches: vec![FileTouchRow {
            call_id: Some("tc-v-skill".to_string()),
            step_id: Some("st-v2".to_string()),
            session_id: "ui-views-sess".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            path: file_norm.clone(),
            path_key: path_key(&file_norm),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(sess_ts),
            ..Default::default()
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

    // Attach an Ed25519-signed git note on HEAD for line 2.
    let signer = Ed25519Signer::from_seed_bytes("ui-key-1", [9u8; 32]);
    let pubkey = signer.public_key_b64();
    let mut note = GitNotePayload {
        schema: "agent-graph.commit-link.v2".to_string(),
        commit_sha: head_sha.clone(),
        sessions: vec![GitNoteSessionEntry {
            session_id: "ui-views-sess".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            confidence: 0.98,
            agent_lines: 1,
            human_lines: 0,
            status: "landed".to_string(),
            model: Some("claude-sonnet-4-5".to_string()),
            prompt_preview: Some(format!("Signed edit prompt {secret}")),
        }],
        line_ranges: vec![AttributedLineRange {
            path: "src/widget.rs".to_string(),
            start_line: 2,
            end_line: 2,
            author_kind: "agent".to_string(),
            session_id: Some("ui-views-sess".to_string()),
            agent: Some(AGENT_CLAUDE.to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
        }],
        rewrite_from: Vec::new(),
        attestation: None,
    };
    sign_git_note_payload(&mut note, &signer).unwrap();
    let note_path = root.join("signed_note.json");
    std::fs::write(&note_path, serde_json::to_string_pretty(&note).unwrap()).unwrap();
    git(
        &repo_dir,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-F",
            &note_path.display().to_string(),
            &head_sha,
        ],
    );

    // Seed a verified lesson containing a dynamic secret to verify UI redaction.
    set_lesson_state(
        &out_dir,
        "lesson-ui-verified-1",
        LessonLifecycleState::Verified,
        Some("Always verify signatures"),
        Some("test"),
        Some(&PlurCandidate {
            candidate_id: "lesson-ui-verified-1".to_string(),
            plane: "experiential".to_string(),
            status: "verified".to_string(),
            source_kind: LessonSourceKind::SessionRecovery,
            title: "Verify Ed25519 UI Notes".to_string(),
            lesson: format!("Keep provenance verified and strip {secret}"),
            project: Some(repo_norm),
            agent: Some(AGENT_CLAUDE.to_string()),
            session_id: Some("ui-views-sess".to_string()),
            commit_sha: None,
            ticket_id: None,
            files: vec!["src/widget.rs".to_string()],
            ts: None,
            lifecycle_state: LessonLifecycleState::Verified,
            state_note: None,
            state_updated_at: None,
        }),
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

    // 1. HTML includes new view tabs & CSP header
    let (st_idx, hdr_idx, body_idx) = http_get(addr, "/").await;
    assert!(st_idx.contains("200 OK"), "{st_idx}");
    assert!(
        hdr_idx
            .to_ascii_lowercase()
            .contains("content-security-policy:")
    );
    assert!(body_idx.contains("Git Blame"));
    assert!(body_idx.contains("Lessons"));
    assert!(body_idx.contains("Skills"));

    // 2a. Without a configured trust key, validly signed notes report "untrusted_key".
    let (st_det_untr, _, body_det_untr) = http_get(addr, "/api/sessions/ui-views-sess").await;
    assert!(st_det_untr.contains("200 OK"), "{st_det_untr}");
    let det_untr_json: serde_json::Value = serde_json::from_str(&body_det_untr).unwrap();
    assert_eq!(
        det_untr_json["commits"][0]["signature_status"],
        "untrusted_key"
    );

    let (st_fh_untr, _, body_fh_untr) =
        http_get(addr, "/api/file-history?path=src/widget.rs").await;
    assert!(st_fh_untr.contains("200 OK"), "{st_fh_untr}");
    let fh_untr_json: serde_json::Value = serde_json::from_str(&body_fh_untr).unwrap();
    assert_eq!(
        fh_untr_json["touches"][0]["commit_signature_status"],
        "untrusted_key"
    );

    let (st_blm_nokey, _, body_blm_nokey) = http_get(addr, "/api/blame?path=src/widget.rs").await;
    assert!(st_blm_nokey.contains("200 OK"), "{st_blm_nokey}");
    let blm_nokey_json: serde_json::Value = serde_json::from_str(&body_blm_nokey).unwrap();
    assert_eq!(blm_nokey_json["untrusted_lines"], 1);
    assert_eq!(blm_nokey_json["verified_lines"], 0);

    // 2b. Once the local signing public key is present in out_dir, endpoints report "verified".
    std::fs::write(
        out_dir.join("signing-key.json"),
        serde_json::json!({
            "schema": "agent-graph.signing-key.v1",
            "key_id": "ui-key-1",
            "seed_b64": "",
            "public_key_b64": pubkey,
            "created_at": "2026-12-08T10:00:00Z"
        })
        .to_string(),
    )
    .unwrap();

    let (st_det, _, body_det) = http_get(addr, "/api/sessions/ui-views-sess").await;
    assert!(st_det.contains("200 OK"), "{st_det}");
    let det_json: serde_json::Value = serde_json::from_str(&body_det).unwrap();
    assert_eq!(det_json["commits"][0]["signature_status"], "verified");

    let (st_fh, _, body_fh) = http_get(addr, "/api/file-history?path=src/widget.rs").await;
    assert!(st_fh.contains("200 OK"), "{st_fh}");
    let fh_json: serde_json::Value = serde_json::from_str(&body_fh).unwrap();
    assert_eq!(fh_json["touches"][0]["commit_signature_status"], "verified");

    let (st_blm_local, _, body_blm_local) = http_get(addr, "/api/blame?path=src/widget.rs").await;
    assert!(st_blm_local.contains("200 OK"), "{st_blm_local}");
    let blm_local_json: serde_json::Value = serde_json::from_str(&body_blm_local).unwrap();
    assert_eq!(blm_local_json["verified_lines"], 1);

    // 3. GET /api/lessons + invalid state + read-only POST rejection
    let (st_lsn, _, body_lsn) = http_get(addr, "/api/lessons?state=verified").await;
    assert!(st_lsn.contains("200 OK"), "{st_lsn}: {body_lsn}");
    assert!(
        !body_lsn.contains(&secret),
        "secret leaked in lessons: {body_lsn}"
    );
    assert!(body_lsn.contains("lesson-ui-verified-1"));
    let (st_lsn_bad, _, _) = http_get(addr, "/api/lessons?state=bogus").await;
    assert!(st_lsn_bad.contains("400 Bad Request"), "{st_lsn_bad}");

    let mut post_stream = TcpStream::connect(addr).await.unwrap();
    post_stream
        .write_all(
            format!("POST /api/lessons HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut post_buf = Vec::new();
    post_stream.read_to_end(&mut post_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&post_buf).starts_with("HTTP/1.1 405"));

    // 4. GET /api/skills + invalid filter + direct pinned/redacted config test
    let (st_sk, _, body_sk) = http_get(addr, "/api/skills?filter=missing").await;
    assert!(st_sk.contains("200 OK"), "{st_sk}: {body_sk}");
    assert!(body_sk.contains("missing-test-skill"));
    let (st_sk_bad, _, _) = http_get(addr, "/api/skills?filter=bogus").await;
    assert!(st_sk_bad.contains("400 Bad Request"), "{st_sk_bad}");

    let skills_root = root.join("custom_skills");
    std::fs::create_dir_all(skills_root.join("pin-skill")).unwrap();
    std::fs::write(
        skills_root.join("pin-skill/SKILL.md"),
        format!(
            "---\nname: pin-skill\ndescription: Pin check {secret}\nmodel: claude-opus-4-5\n---\n"
        ),
    )
    .unwrap();
    let custom_ui = UiState {
        db_path: db_path.clone(),
        out_dir: out_dir.clone(),
        redaction: RedactionMode::Full,
        auth_token: None,
    };
    let custom_sk = query_skills_ui_with_config(
        &custom_ui,
        SkillsApiParams {
            filter: Some("pinned".to_string()),
            ..Default::default()
        },
        &SkillsScanConfig {
            roots: vec![(AGENT_CLAUDE.to_string(), skills_root)],
            installed_plugins_json: None,
            gemini_plugins_dir: None,
            project_roots: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(custom_sk.installed_skills.len(), 1);
    assert_eq!(custom_sk.model_pinned_skills.len(), 1);
    assert_eq!(
        custom_sk.installed_skills[0].pinned_model.as_deref(),
        Some("claude-opus-4-5")
    );
    assert!(
        !custom_sk.installed_skills[0]
            .description
            .as_deref()
            .unwrap_or("")
            .contains(&secret)
    );

    // 5. GET /api/blame with trusted pubkey vs wrong pubkey, secret redaction, and security guards
    let (st_blm, _, body_blm) = http_get(
        addr,
        &format!(
            "/api/blame?path=src/widget.rs&pubkey={}",
            pct_encode(&pubkey)
        ),
    )
    .await;
    assert!(st_blm.contains("200 OK"), "{st_blm}: {body_blm}");
    assert!(
        !body_blm.contains(&secret),
        "secret leaked in blame: {body_blm}"
    );
    let blm_json: serde_json::Value = serde_json::from_str(&body_blm).unwrap();
    assert_eq!(blm_json["agent_lines"], 1);
    assert_eq!(blm_json["human_lines"], 1);
    assert_eq!(blm_json["verified_lines"], 1);
    assert_eq!(blm_json["lines"][1]["session_id"], "ui-views-sess");

    let (st_blm_untr, _, body_blm_untr) =
        http_get(addr, "/api/blame?path=src/widget.rs&pubkey=wrongkeybase64").await;
    assert!(st_blm_untr.contains("200 OK"), "{st_blm_untr}");
    let untr_json: serde_json::Value = serde_json::from_str(&body_blm_untr).unwrap();
    assert_eq!(untr_json["untrusted_lines"], 1);

    let (st_trav, _, _) = http_get(addr, "/api/blame?path=../outside_dir/secret.txt").await;
    assert!(st_trav.contains("400 Bad Request"), "{st_trav}");
    let outside_abs = pct_encode(&outside_dir.join("secret.txt").display().to_string());
    let (st_out, _, _) = http_get(addr, &format!("/api/blame?path={outside_abs}")).await;
    assert!(st_out.contains("403 Forbidden"), "{st_out}");
    let (st_range, _, _) = http_get(
        addr,
        "/api/blame?path=src/widget.rs&start_line=5&end_line=2",
    )
    .await;
    assert!(st_range.contains("400 Bad Request"), "{st_range}");

    // 6. Multiline PEM redaction across partial line slices + end_line/start_line normalization + All projects git lessons
    let pem_file = repo_dir.join("src/pem_secret.rs");
    std::fs::write(
        &pem_file,
        "-----BEGIN RSA PRIVATE KEY-----\n\
         MIIEFAKEKEYLINE2SECRETVALUE\n\
         MIIEFAKEKEYLINE3SECRETVALUE\n\
         -----END RSA PRIVATE KEY-----\n\
         pub fn safe_after_key() -> u32 { 42 }\n",
    )
    .unwrap();
    git(&repo_dir, &["add", "src/pem_secret.rs"]);
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "-m", "fix: redact multiline private key in blame"])
        .status()
        .unwrap();

    let (st_pem, _, body_pem) = http_get(
        addr,
        "/api/blame?path=src/pem_secret.rs&start_line=2&end_line=4",
    )
    .await;
    assert!(st_pem.contains("200 OK"), "{st_pem}: {body_pem}");
    assert!(
        !body_pem.contains("MIIEFAKEKEYLINE2SECRETVALUE"),
        "PEM line 2 leaked"
    );
    assert!(
        !body_pem.contains("MIIEFAKEKEYLINE3SECRETVALUE"),
        "PEM line 3 leaked"
    );
    assert!(body_pem.contains("[REDACTED:private_key]"));
    let pem_json: serde_json::Value = serde_json::from_str(&body_pem).unwrap();
    assert_eq!(pem_json["lines"].as_array().unwrap().len(), 3);
    assert_eq!(pem_json["lines"][0]["line_number"], 2);
    assert_eq!(pem_json["lines"][2]["line_number"], 4);

    let (st_end_only, _, body_end_only) =
        http_get(addr, "/api/blame?path=src/pem_secret.rs&end_line=1").await;
    assert!(st_end_only.contains("200 OK"), "{st_end_only}");
    let end_only_json: serde_json::Value = serde_json::from_str(&body_end_only).unwrap();
    assert_eq!(end_only_json["lines"].as_array().unwrap().len(), 1);
    assert_eq!(end_only_json["lines"][0]["line_number"], 1);
    assert!(!body_end_only.contains("BEGIN RSA PRIVATE KEY"));

    let (st_start_only, _, body_start_only) =
        http_get(addr, "/api/blame?path=src/pem_secret.rs&start_line=4").await;
    assert!(st_start_only.contains("200 OK"), "{st_start_only}");
    let start_only_json: serde_json::Value = serde_json::from_str(&body_start_only).unwrap();
    assert_eq!(start_only_json["lines"].as_array().unwrap().len(), 2);
    assert!(body_start_only.contains("safe_after_key"));

    let (st_all_lsn, _, body_all_lsn) = http_get(addr, "/api/lessons").await;
    assert!(
        st_all_lsn.contains("200 OK"),
        "{st_all_lsn}: {body_all_lsn}"
    );
    assert!(
        body_all_lsn.contains("fix: redact multiline private key in blame"),
        "expected git commit lesson in All projects lessons: {body_all_lsn}"
    );

    // 7. A nested repository no session worked in stays closed, via `repo=` or a path
    let subpkg = repo_dir.join("subpkg");
    std::fs::create_dir_all(subpkg.join("src")).unwrap();
    git(&subpkg, &["init"]);
    git(&subpkg, &["config", "user.email", "dev@example.com"]);
    git(&subpkg, &["config", "user.name", "Dev"]);
    git(&subpkg, &["config", "commit.gpgsign", "false"]);
    std::fs::write(
        subpkg.join("src/nested.rs"),
        "pub fn nested() -> u8 { 1 }\n",
    )
    .unwrap();
    git(&subpkg, &["add", "src/nested.rs"]);
    git(&subpkg, &["commit", "-m", "init subpkg"]);
    let subpkg_enc = pct_encode(&subpkg.display().to_string());
    let (st_sub, _, body_sub) = http_get(
        addr,
        &format!("/api/blame?repo={subpkg_enc}&path=src/nested.rs"),
    )
    .await;
    assert!(st_sub.contains("403 Forbidden"), "{st_sub}: {body_sub}");
    let nested_abs = pct_encode(&subpkg.join("src/nested.rs").display().to_string());
    let (st_sub_abs, _, _) = http_get(addr, &format!("/api/blame?path={nested_abs}")).await;
    assert!(st_sub_abs.contains("403 Forbidden"), "{st_sub_abs}");

    // 8. Corrupt git notes report InvalidSignature instead of Unsigned
    git(
        &repo_dir,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-m",
            "{not-valid-json",
            &base_sha,
        ],
    );
    assert_eq!(
        inspect_commit_note_signature(&repo_dir, &base_sha, &[]),
        NoteSignatureStatus::InvalidSignature
    );
    assert_eq!(
        inspect_commit_note_signature(&repo_dir, &base_sha, std::slice::from_ref(&pubkey)),
        NoteSignatureStatus::InvalidSignature
    );

    // 9. Symlink escaping indexed root must be rejected
    #[cfg(unix)]
    {
        let escape_link = repo_dir.join("src/escape.txt");
        std::os::unix::fs::symlink(outside_dir.join("secret.txt"), &escape_link).unwrap();
        let escape_abs = pct_encode(&escape_link.display().to_string());
        let (st_sym_abs, _, _) = http_get(addr, &format!("/api/blame?path={escape_abs}")).await;
        assert!(st_sym_abs.contains("403 Forbidden"), "{st_sym_abs}");
        let repo_enc = pct_encode(&repo_dir.display().to_string());
        let (st_sym_repo, _, _) = http_get(
            addr,
            &format!("/api/blame?repo={repo_enc}&path=src/escape.txt"),
        )
        .await;
        assert!(st_sym_repo.contains("403 Forbidden"), "{st_sym_repo}");
        let (st_sym_rel, _, _) = http_get(addr, "/api/blame?path=src/escape.txt").await;
        assert!(!st_sym_rel.contains("200 OK"), "{st_sym_rel}");
    }

    handle.abort();
}
