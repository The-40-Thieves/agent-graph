use agent_graph_core::adapters::{AGENT_CLAUDE, AGENT_CODEX};
use agent_graph_core::host::{Embedder, LocalHttpEmbedder};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, ToolCallRow};
use agent_graph_core::paths::path_key;
use agent_graph_core::search::{build_or_refresh_search_index, default_search_index_path};
use agent_graph_core::session_ops::{
    AddBookmarkRequest, TransferMode, TransferOptions, add_bookmark, transfer_session,
};
use agent_graph_core::store::{
    load_full, load_incremental, open_duckdb_readonly_resilient, read_counts,
};
use chrono::Utc;
use duckdb::{AccessMode, Config, Connection};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use tempfile::tempdir;

fn dyn_bearer(tag: &str) -> String {
    ["Bearer", &format!("p3_{tag}_0123456789abcdef")].join(" ")
}

fn make_simple_emit(sid: &str, text: &str) -> Emit {
    let ts = Utc::now().naive_utc();
    Emit {
        sessions: vec![SessionRow {
            session_id: sid.to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: format!("/tmp/{sid}.jsonl"),
            title: Some(format!("Session {sid}")),
            started_at: Some(ts),
            ended_at: Some(ts),
            project: Some("/tmp/demo-repo".to_string()),
            project_key: Some("/tmp/demo-repo".to_string()),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local-dev".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![StepRow {
            step_id: format!("st-{sid}-1"),
            session_id: sid.to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "user".to_string(),
            kind: "message".to_string(),
            ts: Some(ts),
            text_len: text.len() as i64,
            text: Some(text.to_string()),
            usage: None,
        }],
        ..Default::default()
    }
}

#[test]
fn duckdb_incremental_and_full_swap_succeed_under_transient_readonly_contention() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");

    load_full(
        &db_path,
        &[make_simple_emit("sess-1", "alpha checkpoint")],
        false,
    )
    .unwrap();
    assert_eq!(read_counts(&db_path).unwrap().sessions, 1);

    // Hold a ReadOnly handle briefly on a background thread while load_incremental runs.
    let db_for_reader = db_path.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let reader_handle = std::thread::spawn(move || {
        let cfg = Config::default().access_mode(AccessMode::ReadOnly).unwrap();
        let ro = Connection::open_with_flags(&db_for_reader, cfg).unwrap();
        ready_tx.send(()).unwrap();
        let cnt: i64 = ro
            .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 1);
        // The contention under test: a reader that leaves on its own while the load retries.
        // This hold is the scenario, not synchronization; the channel above orders the threads.
        std::thread::sleep(Duration::from_millis(180));
        drop(ro);
    });

    ready_rx.recv().unwrap();

    let stale = BTreeSet::from(["sess-2".to_string()]);
    let inc_counts = load_incremental(
        &db_path,
        &[make_simple_emit("sess-2", "beta checkpoint")],
        &stale,
        &[],
        &[],
        false,
    )
    .unwrap();
    reader_handle.join().unwrap();
    assert_eq!(inc_counts.sessions, 2);

    // Resilient reader sees all rows after incremental staged swap.
    let ro2 = open_duckdb_readonly_resilient(&db_path).unwrap();
    let total_sessions: i64 = ro2
        .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    drop(ro2);
    assert_eq!(total_sessions, 2);

    // FullStreamLoader also swaps cleanly without leaking temporary staging/backup artifacts.
    let full_counts = load_full(
        &db_path,
        &[
            make_simple_emit("sess-1", "alpha v2"),
            make_simple_emit("sess-2", "beta v2"),
            make_simple_emit("sess-3", "gamma v2"),
        ],
        false,
    )
    .unwrap();
    assert_eq!(full_counts.sessions, 3);

    for entry in std::fs::read_dir(&out_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.contains(".staging-")
                && !name.contains(".inc-staging-")
                && !name.contains(".bak-"),
            "unexpected leftover staging/backup file: {name}"
        );
    }
}

/// Read one HTTP request: headers, then as many body bytes as Content-Length says. Closing
/// a socket with request bytes still unread makes Windows reset the connection.
fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&data);
        if let Some(end) = text.find("\r\n\r\n") {
            let len = text[..end]
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if data.len() >= end + 4 + len {
                break;
            }
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

#[test]
fn local_http_embedder_batches_retries_503_sorts_indices_and_tracks_model_switch() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    load_full(
        &db_path,
        &[
            make_simple_emit("emb-1", "duckdb checkpoint locking"),
            make_simple_emit("emb-2", "sqlite fts5 tokenizer"),
            make_simple_emit("emb-3", "ed25519 provenance signature"),
        ],
        false,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let fail_first = Arc::new(AtomicBool::new(true));
    let seen_calls = Arc::new(AtomicUsize::new(0));
    let max_seen_batch = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let fail_first_c = Arc::clone(&fail_first);
    let seen_calls_c = Arc::clone(&seen_calls);
    let max_seen_batch_c = Arc::clone(&max_seen_batch);
    let stop_c = Arc::clone(&stop);

    let server_thread = std::thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if stop_c.load(Ordering::Acquire) {
                        break;
                    }
                    let raw = read_http_request(&mut stream);
                    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
                    let req_json: serde_json::Value =
                        serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({}));
                    let inputs = req_json["input"].as_array().map(|a| a.len()).unwrap_or(0);
                    seen_calls_c.fetch_add(1, Ordering::Relaxed);

                    if fail_first_c.swap(false, Ordering::AcqRel) {
                        let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nretry";
                        let _ = stream.write_all(resp.as_bytes());
                        continue;
                    }

                    let prev_max = max_seen_batch_c.load(Ordering::Relaxed);
                    if inputs > prev_max {
                        max_seen_batch_c.store(inputs, Ordering::Relaxed);
                    }

                    // Return OpenAI shape with reversed `index` order so out-of-order alignment is tested!
                    let mut data = Vec::new();
                    for idx in (0..inputs).rev() {
                        let txt = req_json["input"][idx].as_str().unwrap_or("");
                        let tag = (txt.len() % 10 + 1) as f32;
                        data.push(serde_json::json!({
                            "index": idx,
                            "embedding": [tag, 1.0, 0.5, 0.25]
                        }));
                    }
                    let resp_body = serde_json::json!({ "data": data }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(_) => break,
            }
        }
    });

    let endpoint = format!("http://127.0.0.1:{port}/v1/embeddings");
    let emb_v1 = LocalHttpEmbedder::new(&endpoint, "mock-emb-v1")
        .unwrap()
        .with_max_batch_size(2)
        .with_max_retries(2);

    // Direct batch call tests: (a) retry after 503, (b) batch chunk size <= 2, (c) index re-alignment!
    let direct = emb_v1
        .embed_batch(&["a", "bb", "ccc"])
        .expect("retry after 503 should succeed");
    assert_eq!(direct.len(), 3);
    assert!((direct[0][0] - 2.0).abs() < 1e-4); // len("a") % 10 + 1 = 2
    assert!((direct[1][0] - 3.0).abs() < 1e-4); // len("bb") % 10 + 1 = 3
    assert!((direct[2][0] - 4.0).abs() < 1e-4); // len("ccc") % 10 + 1 = 4
    assert!(max_seen_batch.load(Ordering::Relaxed) <= 2);
    assert_eq!(emb_v1.dimension(), 4);

    let index_path = default_search_index_path(&db_path);
    let stats1 =
        build_or_refresh_search_index(&db_path, &index_path, Some(&emb_v1), false).unwrap();
    assert!(stats1.rebuilt);
    assert_eq!(stats1.embedder_model, "mock-emb-v1");
    assert_eq!(stats1.embedder_dim, 4);
    assert_eq!(stats1.embeddings_computed, 3);
    assert_eq!(stats1.embeddings_reused, 0);
    assert!(!stats1.embedder_model_changed);

    // Forced rebuild with same model reuses cached vectors without recomputing
    let stats2 = build_or_refresh_search_index(&db_path, &index_path, Some(&emb_v1), true).unwrap();
    assert_eq!(stats2.embeddings_reused, 3);
    assert_eq!(stats2.embeddings_computed, 0);
    assert!(!stats2.embedder_model_changed);

    // Switching model invalidates model match and sets embedder_model_changed == true
    let emb_v2 = LocalHttpEmbedder::new(&endpoint, "mock-emb-v2")
        .unwrap()
        .with_max_batch_size(2);
    let stats3 =
        build_or_refresh_search_index(&db_path, &index_path, Some(&emb_v2), false).unwrap();
    assert!(stats3.rebuilt);
    assert_eq!(stats3.embedder_model, "mock-emb-v2");
    assert!(stats3.embedder_model_changed);
    assert_eq!(stats3.embeddings_computed, 3);
    assert_eq!(stats3.embeddings_reused, 0);

    stop.store(true, Ordering::Release);
    // Wake the blocking accept so the server sees the stop flag.
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    server_thread.join().unwrap();
}

#[test]
fn transfer_packet_mode_generates_redacted_structured_json_and_markdown_handoff_v2() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");

    let secret = dyn_bearer("packet_secret");
    let ts = Utc::now().naive_utc();
    let proj_dir = "/home/devuser/projects/billing-service";
    let touched_path = format!("{proj_dir}/src/tax.rs");

    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "sess-pkt-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/home/devuser/.claude/projects/demo/sess-pkt-1.jsonl".to_string(),
            title: Some(format!("Fix tax overflow token={secret}")),
            started_at: Some(ts),
            ended_at: Some(ts),
            project: Some(proj_dir.to_string()),
            project_key: Some(path_key(proj_dir)),
            git_branch: Some("feat/tax-fix".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 1,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local-dev".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![
            StepRow {
                step_id: "st-p-1".to_string(),
                session_id: "sess-pkt-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(ts),
                text_len: format!("Fix tax rounding under {proj_dir}/src/tax.rs").len() as i64,
                text: Some(format!("Fix tax rounding under {proj_dir}/src/tax.rs")),
                usage: None,
            },
            StepRow {
                step_id: "st-p-2".to_string(),
                session_id: "sess-pkt-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts),
                text_len: "Identified integer truncation in apply_tax; rerun pending.".len() as i64,
                text: Some(
                    "Identified integer truncation in apply_tax; rerun pending.".to_string(),
                ),
                usage: None,
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: "tc-p-1".to_string(),
            native_call_id: None,
            step_id: "st-p-2".to_string(),
            session_id: "sess-pkt-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            tool_class: "exec".to_string(),
            raw_tool: "Bash".to_string(),
            ts: Some(ts),
            ok: Some(false),
            nested: false,
            arg_digest: None,
            arg_preview: Some(format!("curl -H '{secret}' && cargo test --tax")),
        }],
        file_touches: vec![FileTouchRow {
            call_id: Some("tc-p-1".to_string()),
            step_id: Some("st-p-2".to_string()),
            session_id: "sess-pkt-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            path: touched_path.clone(),
            path_key: path_key(&touched_path),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(ts),
            ..Default::default()
        }],
        ..Default::default()
    };
    load_full(&db_path, &[emit], false).unwrap();

    // Seed bookmark and optional lessons-state.json verified lesson for matching project
    add_bookmark(
        &out_dir,
        AddBookmarkRequest {
            session_id: "sess-pkt-1".to_string(),
            step_id: None,
            seq: Some(1),
            note: "Use checked_mul before basis points division".to_string(),
            tags: vec!["tax".to_string()],
        },
    )
    .unwrap();
    std::fs::write(
        out_dir.join("lessons-state.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "agent-graph.lessons-state.v1",
            "states": {
                "plur-exp-tax1": {
                    "candidate_id": "plur-exp-tax1",
                    "state": "verified",
                    "title": "Round half-even in billing",
                    "lesson": "Always promote to i128 before basis-point multiply.",
                    "project": proj_dir,
                    "files": [],
                    "updated_at": "2026-12-10T00:00:00Z"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let res = transfer_session(
        &db_path,
        &out_dir,
        "sess-pkt-1",
        &TransferOptions {
            target_agent: AGENT_CODEX.to_string(),
            mode: TransferMode::Packet,
            dry_run: true,
            redact_secrets: true,
            redact_home_paths: true,
            output_path: None,
            max_steps: 100,
        },
    )
    .unwrap();

    assert_eq!(res.mode, TransferMode::Packet);
    let pkt_path = res.packet_path.as_deref().expect("packet_path emitted");
    let pkt = res.handoff_packet.as_ref().expect("handoff_packet present");
    assert_eq!(pkt.schema, "agent-graph.handoff-packet.v2");
    assert_eq!(pkt.files_touched.len(), 1);
    assert_eq!(pkt.failed_tools_and_open_issues.len(), 1);
    assert_eq!(pkt.key_decisions_and_bookmarks.len(), 1);
    assert_eq!(pkt.verified_lessons.len(), 1);
    assert_eq!(pkt.recent_turns.len(), 2);

    let md_raw = std::fs::read_to_string(&res.transcript_path).unwrap();
    let json_raw = std::fs::read_to_string(pkt_path).unwrap();
    for blob in [&md_raw, &json_raw] {
        assert!(!blob.contains(&secret), "raw secret leaked in handoff!");
        assert!(
            !blob.contains("devuser"),
            "home username leaked in handoff!"
        );
        assert!(blob.contains("Round half-even in billing"));
        assert!(blob.contains("checked_mul"));
    }
    assert!(md_raw.contains("## Objective"));
    assert!(md_raw.contains("## Failed Attempts & Open Issues"));
}

#[test]
fn duckdb_writer_lock_serializes_concurrent_incremental_writers_and_handoff_uses_tail() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");

    load_full(
        &db_path,
        &[make_simple_emit("sess-base", "base row")],
        false,
    )
    .unwrap();

    // Two concurrent incremental writers race on the same DB: writer lock must serialize them so
    // NEITHER writer discards the other's committed session.
    let db1 = db_path.clone();
    let t1 = std::thread::spawn(move || {
        load_incremental(
            &db1,
            &[make_simple_emit("sess-w1", "writer 1 checkpoint")],
            &BTreeSet::from(["sess-w1".to_string()]),
            &[],
            &[],
            false,
        )
        .unwrap();
    });
    let db2 = db_path.clone();
    let t2 = std::thread::spawn(move || {
        load_incremental(
            &db2,
            &[make_simple_emit("sess-w2", "writer 2 checkpoint")],
            &BTreeSet::from(["sess-w2".to_string()]),
            &[],
            &[],
            false,
        )
        .unwrap();
    });
    t1.join().unwrap();
    t2.join().unwrap();
    assert_eq!(read_counts(&db_path).unwrap().sessions, 3);

    // Long session exceeding max_steps=2: objective stays seq=0, current_state & recent_turns come from tail (seq=4,5).
    let ts = Utc::now().naive_utc();
    let long_emit = Emit {
        sessions: vec![SessionRow {
            session_id: "sess-long-tail".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/sess-long.jsonl".to_string(),
            title: Some("Long session".to_string()),
            started_at: Some(ts),
            ended_at: Some(ts),
            project: Some("/tmp/demo-repo".to_string()),
            project_key: Some("/tmp/demo-repo".to_string()),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 6,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local-dev".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![
            ("st-0", 0, "user", "Initial objective: build tax engine"),
            ("st-1", 1, "assistant", "Early obsolete step 1"),
            ("st-2", 2, "user", "Middle question 2"),
            ("st-3", 3, "assistant", "Middle answer 3"),
            ("st-4", 4, "user", "Latest question 4"),
            (
                "st-5",
                5,
                "assistant",
                "Latest current state: all tax tests pass",
            ),
        ]
        .into_iter()
        .map(|(id, seq, role, txt)| StepRow {
            step_id: id.to_string(),
            session_id: "sess-long-tail".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: role.to_string(),
            kind: "message".to_string(),
            ts: Some(ts),
            text_len: txt.len() as i64,
            text: Some(txt.to_string()),
            usage: None,
        })
        .collect(),
        ..Default::default()
    };
    load_full(&db_path, &[long_emit], false).unwrap();

    let pkt_res = transfer_session(
        &db_path,
        &out_dir,
        "sess-long-tail",
        &TransferOptions {
            target_agent: AGENT_CODEX.to_string(),
            mode: TransferMode::Packet,
            dry_run: true,
            redact_secrets: true,
            redact_home_paths: true,
            output_path: None,
            max_steps: 2,
        },
    )
    .unwrap();
    let pkt = pkt_res.handoff_packet.unwrap();
    assert!(
        pkt.objective
            .contains("Initial objective: build tax engine")
    );
    assert!(
        pkt.current_state
            .contains("Latest current state: all tax tests pass")
    );
    let seqs: Vec<i64> = pkt.recent_turns.iter().map(|t| t.seq).collect();
    assert_eq!(seqs, vec![4, 5]);
}
