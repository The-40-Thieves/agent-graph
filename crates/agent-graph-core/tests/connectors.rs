//! Integration and fixture tests covering all harness connectors.

use agent_graph_core::adapters::{iter_agent_files, parse_agent_file};
use agent_graph_core::store::{load_full, read_counts};
use agent_graph_core::{Emit, TextMode};
use rusqlite::Connection;
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

/// Move `path`'s mtime a few seconds ahead, so a rewrite registers as a change without
/// waiting for the clock to tick past the filesystem's mtime resolution.
fn bump_mtime(path: &Path) {
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(later)
        .unwrap();
}

fn extract_all(agent: &str, root: &Path) -> Vec<Emit> {
    let files = iter_agent_files(agent, root);
    files
        .into_iter()
        .map(|p| parse_agent_file(agent, &p, TextMode::TieredRedacted).unwrap())
        .collect()
}

#[test]
fn test_codex_zst_archive_and_sqlite_history_recovery() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("archived_sessions")).unwrap();
    std::fs::create_dir_all(root.join("sqlite")).unwrap();

    // 1. Compressed `.jsonl.zst` archived rollout for thread t-live
    let zst_path = root
        .join("archived_sessions")
        .join("rollout-2026-08-05T05-05-19-t-live.jsonl.zst");
    let lines = [
        serde_json::json!({
            "ordinal": 0,
            "timestamp": "2026-08-05T05:05:19Z",
            "type": "session_meta",
            "payload": { "id": "t-live", "cwd": "/repo/app", "cli_version": "0.10.0" }
        }),
        serde_json::json!({
            "ordinal": 1,
            "timestamp": "2026-08-05T05:05:20Z",
            "type": "response_item",
            "payload": { "type": "message", "role": "user", "content": [{"type": "text", "text": "hello archive"}] }
        }),
    ];
    {
        let f = std::fs::File::create(&zst_path).unwrap();
        let mut enc = zstd::stream::write::Encoder::new(f, 3).unwrap();
        for line in &lines {
            writeln!(enc, "{line}").unwrap();
        }
        enc.finish().unwrap();
    }

    // 2. state_5.sqlite with t-live, t-pruned-hist, t-state-only
    {
        let con = Connection::open(root.join("state_5.sqlite")).unwrap();
        con.execute_batch(
            "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, created_at INTEGER, updated_at INTEGER, cwd TEXT, title TEXT, git_branch TEXT, model TEXT, cli_version TEXT, first_user_message TEXT, archived INTEGER);
             CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT, status TEXT);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO threads VALUES ('t-live', ?, 1785906319, 1785906320, '/repo/app', 'Live Zst', 'main', 'gpt-5', '0.10.0', 'hi', 1)",
            [zst_path.to_string_lossy().as_ref()],
        )
        .unwrap();
        con.execute(
            "INSERT INTO threads VALUES ('t-pruned-hist', '/nonexistent/rollout.jsonl', 1785900000, 1785900100, '/repo/hist', 'Pruned Hist', 'feat', 'gpt-5', '0.9.0', 'fix bug', 1)",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO threads VALUES ('t-state-only', '/nonexistent/state.jsonl', 1785800000, 1785800050, '/repo/state', 'State Only', 'dev', 'gpt-5', '0.8.0', 'check token', 0)",
            [],
        )
        .unwrap();
    }

    // 3. thread_history_1.sqlite containing items for t-live (deduped) + t-pruned-hist (recovered!)
    {
        let con = Connection::open(root.join("thread_history_1.sqlite")).unwrap();
        con.execute_batch(
            "CREATE TABLE thread_items (thread_id TEXT, turn_id TEXT, item_id TEXT, rollout_ordinal INTEGER, created_at_ms INTEGER, item_json TEXT, item_type TEXT);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO thread_items VALUES ('t-live', 'turn1', 'item1', 1, 1785906319000, '{\"type\":\"userMessage\",\"content\":[{\"type\":\"text\",\"text\":\"dup\"}]}', 'userMessage')",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO thread_items VALUES ('t-pruned-hist', 'turn1', 'i1', 1, 1785900001000, '{\"type\":\"userMessage\",\"content\":[{\"type\":\"text\",\"text\":\"fix src/main.rs\"}]}', 'userMessage')",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO thread_items VALUES ('t-pruned-hist', 'turn1', 'i2', 2, 1785900002000, '{\"type\":\"fileChange\",\"id\":\"fc1\",\"status\":\"completed\",\"changes\":[{\"path\":\"src/main.rs\",\"kind\":{\"type\":\"edit\"}}]}', 'fileChange')",
            [],
        )
        .unwrap();
    }

    // 4. sqlite/codex.db with local_thread_catalog having t-catalog-only + t-live
    {
        let con = Connection::open(root.join("sqlite").join("codex.db")).unwrap();
        con.execute_batch(
            "CREATE TABLE local_thread_catalog (host_id TEXT, thread_id TEXT, display_title TEXT, source_created_at REAL, source_updated_at REAL, cwd TEXT, model_provider TEXT, git_branch TEXT, missing_candidate INTEGER);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO local_thread_catalog VALUES ('h1', 't-live', 'Live dup', 1785906319.0, 1785906320.0, '/repo/app', 'openai', 'main', 0)",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO local_thread_catalog VALUES ('h1', 't-catalog-only', 'Lost cloud thread', 1785700000.0, 1785700010.0, '/repo/cat', 'openai', 'old', 1)",
            [],
        )
        .unwrap();
    }

    let emits = extract_all("codex", root);
    let sess_ids: Vec<&str> = emits
        .iter()
        .flat_map(|e| e.sessions.iter().map(|s| s.session_id.as_str()))
        .collect();
    assert_eq!(sess_ids.len(), 4);
    assert!(sess_ids.contains(&"rollout-2026-08-05T05-05-19-t-live"));
    assert!(sess_ids.contains(&"codex-history:t-pruned-hist"));
    assert!(sess_ids.contains(&"codex-state:t-state-only"));
    assert!(sess_ids.contains(&"codex-catalog:t-catalog-only"));

    let hist = emits
        .iter()
        .find(|e| {
            e.sessions
                .iter()
                .any(|s| s.session_id == "codex-history:t-pruned-hist")
        })
        .unwrap();
    assert_eq!(hist.file_touches[0].path, "/repo/hist/src/main.rs");
    assert_eq!(hist.file_touches[0].collection_method, "tool_arg");
    assert_eq!(
        agent_graph_core::paths::normalize_path(Some(
            r"\\?\C:\Users\alice\Documents\Codex\file.rs"
        ))
        .as_deref(),
        Some("C:/Users/alice/Documents/Codex/file.rs")
    );
}

#[test]
fn test_hermes_grok_muse_droid_and_claude_desktop_connectors() {
    let tmp = TempDir::new().unwrap();
    let mut all_emits = Vec::new();

    // 1. Hermes state.db
    let hermes_dir = tmp.path().join("hermes");
    std::fs::create_dir_all(&hermes_dir).unwrap();
    {
        let con = Connection::open(hermes_dir.join("state.db")).unwrap();
        con.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT, model TEXT, cwd TEXT, git_branch TEXT, started_at REAL, ended_at REAL, input_tokens INTEGER, output_tokens INTEGER, archived INTEGER);
             CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content TEXT, tool_call_id TEXT, tool_calls TEXT, tool_name TEXT, timestamp REAL, display_order INTEGER);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO sessions VALUES ('h1', 'Hermes check', 'hermes-3', '/work/h', 'main', 1795859231.5, 1795859240.5, 120, 45, 0)",
            [],
        )
        .unwrap();
        con.execute(
            r#"INSERT INTO messages VALUES (1, 'h1', 'assistant', 'Checking file', NULL, '[{"id":"hc1","function":{"name":"read_file","arguments":{"path":"src/app.rs"}}}]', NULL, 1795859232.0, 1)"#,
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO messages VALUES (2, 'h1', 'tool', 'exit code 1: error: boom', 'hc1', NULL, 'read_file', 1795859233.0, 2)",
            [],
        )
        .unwrap();
    }
    let he = extract_all("hermes", &hermes_dir);
    assert_eq!(he[0].sessions[0].session_id, "hermes:h1");
    assert_eq!(he[0].tool_calls[0].ok, Some(false));
    assert_eq!(he[0].file_touches[0].path, "/work/h/src/app.rs");
    all_emits.extend(he);

    // 2. Grok updates.jsonl + chat_history.jsonl fallback
    let grok_u_dir = tmp.path().join("grok/sessions/C%3A%5CRepo%5Cg/g-upd");
    let grok_c_dir = tmp.path().join("grok/sessions/C%3A%5CRepo%5Cg/g-chat");
    std::fs::create_dir_all(&grok_u_dir).unwrap();
    std::fs::create_dir_all(&grok_c_dir).unwrap();
    std::fs::write(
        grok_u_dir.join("summary.json"),
        r#"{"generated_title":"Grok updates","current_model_id":"grok-4","created_at":"2026-12-08T10:00:00Z"}"#,
    )
    .unwrap();
    std::fs::write(
        grok_u_dir.join("prompt_context.json"),
        r#"{"working_directory":"/work/grok"}"#,
    )
    .unwrap();
    std::fs::write(
        grok_u_dir.join("updates.jsonl"),
        concat!(
            "{\"timestamp\":1796717672,\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"Hel\"}}}}\n",
            "{\"timestamp\":1796717673,\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"lo\"}}}}\n",
            "{\"timestamp\":1796717674,\"params\":{\"update\":{\"sessionUpdate\":\"tool_call\",\"toolCallId\":\"gc1\",\"title\":\"Edit\",\"kind\":\"edit\",\"rawInput\":{\"file_path\":\"/work/grok/main.rs\"}}}}\n",
            "{\"timestamp\":1796717675,\"params\":{\"update\":{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":\"gc1\",\"status\":\"completed\",\"content\":\"ok\",\"_meta\":{\"usage\":{\"input_tokens\":50,\"output_tokens\":20}}}}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        grok_c_dir.join("chat_history.jsonl"),
        "{\"type\":\"user\",\"content\":\"chat fallback test\"}\n",
    )
    .unwrap();
    let ge = extract_all("grok", &tmp.path().join("grok"));
    assert_eq!(ge.len(), 2);
    let gu = ge
        .iter()
        .find(|e| e.sessions[0].session_id == "grok:g-upd")
        .unwrap();
    assert_eq!(gu.steps[0].text.as_deref(), Some("Hello"));
    assert_eq!(gu.tool_calls[0].ok, Some(true));
    assert_eq!(gu.file_touches[0].collection_method, "tool_arg");
    assert_eq!(gu.file_touches[0].fidelity, "observed");
    all_emits.extend(ge);

    // 3. Muse Code + subagent
    let muse_dir = tmp.path().join("muse/sessions/2026/12/08/m-main");
    let muse_sub_dir = muse_dir.join("subagents");
    std::fs::create_dir_all(&muse_sub_dir).unwrap();
    std::fs::write(
        muse_dir.join("session.jsonl"),
        concat!(
            "{\"recorded_at\":1795794169232686,\"stream\":{\"id\":\"m-main\"},\"sequence\":1,\"payload_type\":\"runtime.session.metadata\",\"payload\":{\"kind\":\"metadata\",\"record\":{\"workspace_root\":\"/work/muse\"}}}\n",
            "{\"recorded_at\":1795794169500000,\"stream\":{\"id\":\"m-main\"},\"sequence\":2,\"payload_type\":\"run.model.configured\",\"payload\":{\"kind\":\"run_model\",\"record\":{\"model_id\":\"gpt-5.3\"}}}\n",
            "{\"recorded_at\":1795794170000000,\"stream\":{\"id\":\"m-main\"},\"sequence\":3,\"payload_type\":\"runtime.session\",\"payload\":{\"kind\":\"run\",\"event\":{\"kind\":\"assistant_tool_calls_committed\",\"tool_calls\":[{\"call_id\":\"mc1\",\"name\":\"Edit\",\"arguments\":{\"file_path\":\"src/lib.rs\"}}]}}}\n",
            "{\"recorded_at\":1795794171000000,\"stream\":{\"id\":\"m-main\"},\"sequence\":4,\"payload_type\":\"runtime.session\",\"payload\":{\"kind\":\"run\",\"event\":{\"kind\":\"tool_result_batch_committed\",\"results\":[{\"tool_call_id\":\"mc1\",\"text\":\"done\"}]}}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        muse_sub_dir.join("sub-1.jsonl"),
        "{\"recorded_at\":1795794172000000,\"stream\":{\"id\":\"sub-1\"},\"sequence\":1,\"payload_type\":\"runtime.user_intent.accepted\",\"payload\":{\"source_session_id\":\"m-main\",\"model_messages\":[{\"content\":[{\"text\":\"subtask\"}]}]}}\n",
    )
    .unwrap();
    let me = extract_all("muse", &tmp.path().join("muse"));
    assert_eq!(me.len(), 2);
    use chrono::Datelike;
    assert_eq!(me[0].sessions[0].started_at.unwrap().year(), 2026);
    let sub_s = me.iter().find(|e| e.sessions[0].is_subagent).unwrap();
    assert_eq!(
        sub_s.sessions[0].parent_session_id.as_deref(),
        Some("muse:m-main")
    );
    all_emits.extend(me);

    // 4. Factory Droid
    let droid_dir = tmp.path().join("factory/sessions/-work-d");
    std::fs::create_dir_all(&droid_dir).unwrap();
    std::fs::write(
        droid_dir.join("d1.settings.json"),
        r#"{"model":"claude-opus-4-6","tokenUsage":{"inputTokens":10,"outputTokens":5}}"#,
    )
    .unwrap();
    std::fs::write(
        droid_dir.join("d1.jsonl"),
        concat!(
            "{\"type\":\"session_start\",\"id\":\"d1\",\"title\":\"Droid task\",\"cwd\":\"/work/droid\"}\n",
            "{\"type\":\"message\",\"id\":\"m1\",\"timestamp\":\"2026-12-08T10:00:00Z\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"dt1\",\"name\":\"Read\",\"input\":{\"file_path\":\"/work/droid/Cargo.toml\"}}]}}\n",
            "{\"type\":\"message\",\"id\":\"m2\",\"timestamp\":\"2026-12-08T10:00:01Z\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"dt1\",\"content\":\"[package]\"}]}}\n"
        ),
    )
    .unwrap();
    let de = extract_all("droid", &tmp.path().join("factory"));
    assert_eq!(de[0].sessions[0].model.as_deref(), Some("claude-opus-4-6"));
    assert_eq!(de[0].tool_calls[0].ok, Some(true));
    assert_eq!(de[0].file_touches[0].fidelity, "observed");
    all_emits.extend(de);

    // 5. Claude Desktop sidecars
    let cd_dir = tmp
        .path()
        .join("claude-desktop/claude-code-sessions/org1/ws1");
    std::fs::create_dir_all(&cd_dir).unwrap();
    std::fs::write(
        cd_dir.join("local_abc.json"),
        r#"{"sessionId":"local_abc","cliSessionId":"cli-999","cwd":"/work/obs","title":"Sidecar Title","model":"claude-opus-4-8","createdAt":1782423143156,"lastActivityAt":1782441548199,"isArchived":true,"writtenBranches":["feat/sidecar"],"prUrl":"https://github.com/org/repo/pull/1"}"#,
    )
    .unwrap();
    let cde = extract_all("claude_desktop", &tmp.path().join("claude-desktop"));
    assert_eq!(cde[0].sessions[0].thread_id.as_deref(), Some("cli-999"));
    assert!(cde[0].sessions[0].source_pruned);
    assert_eq!(
        cde[0].sessions[0].git_branch.as_deref(),
        Some("feat/sidecar")
    );
    all_emits.extend(cde);

    // Load all into DuckDB and verify schema uniqueness + zero dangling edges.
    let db = tmp.path().join("tier1.duckdb");
    let counts = load_full(&db, &all_emits, false).unwrap();
    assert_eq!(counts.sessions, 7);
    assert_eq!(read_counts(&db).unwrap().sessions, 7);
}

#[test]
fn test_extra_connectors_and_chat_exports_with_invariants() {
    let tmp = TempDir::new().unwrap();
    let mut emits = Vec::new();

    // 1. OpenCode SQLite
    let oc_dir = tmp.path().join("opencode");
    std::fs::create_dir_all(&oc_dir).unwrap();
    {
        let con = Connection::open(oc_dir.join("opencode.db")).unwrap();
        con.execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, parent_id TEXT, title TEXT, directory TEXT, model TEXT, tokens_input INTEGER, tokens_output INTEGER, time_created INTEGER, time_updated INTEGER, time_archived INTEGER);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, data TEXT);
             CREATE TABLE session_part (message_id TEXT, ordinal INTEGER, type TEXT, call_id TEXT, data TEXT);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO session_v2 VALUES ('oc1', NULL, 'OpenCode Sess', '/work/oc', 'claude-sonnet', 200, 80, 1795800000000, 1795800010000, NULL)",
            [],
        )
        .unwrap();
        con.execute(
            r#"INSERT INTO session_message VALUES ('m1', 'oc1', 'assistant', 1, 1795800001000, '{"role":"assistant","text":"editing"}')"#,
            [],
        )
        .unwrap();
        con.execute(
            r#"INSERT INTO session_part VALUES ('m1', 0, 'tool', 'oc-c1', '{"tool":"edit","state":{"status":"completed","input":{"file_path":"/work/oc/index.ts"}}}')"#,
            [],
        )
        .unwrap();
    }
    emits.extend(extract_all("opencode", &oc_dir));

    // 2. Copilot CLI events.jsonl + workspace.yaml fallback
    let cop1 = tmp.path().join("copilot/session-state/c-ev");
    let cop2 = tmp.path().join("copilot/session-state/c-ws");
    std::fs::create_dir_all(&cop1).unwrap();
    std::fs::create_dir_all(&cop2).unwrap();
    std::fs::write(
        cop1.join("workspace.yaml"),
        "cwd: /work/cop1\nbranch: main\n",
    )
    .unwrap();
    std::fs::write(
        cop1.join("events.jsonl"),
        "{\"type\":\"user.message\",\"id\":\"1\",\"timestamp\":\"2026-12-08T10:00:00Z\",\"data\":{\"content\":\"status check\"}}\n",
    )
    .unwrap();
    std::fs::write(
        cop2.join("workspace.yaml"),
        "cwd: /work/cop2\nsummary: Workspace fallback\n",
    )
    .unwrap();
    emits.extend(extract_all("copilot", &tmp.path().join("copilot")));

    // 3. Gemini CLI JSON
    let gem_dir = tmp.path().join("gemini_tmp/proj/chats");
    std::fs::create_dir_all(&gem_dir).unwrap();
    std::fs::write(
        gem_dir.join("session-1.json"),
        r#"{"sessionId":"gcli-1","startTime":"2026-12-08T09:00:00Z","lastUpdated":"2026-12-08T09:01:00Z","messages":[{"id":"m1","type":"gemini","content":"ran tool","model":"gemini-2.5-pro","tokens":{"input":15,"output":8},"toolCalls":[{"id":"gt1","name":"read_file","status":"success","args":{"file_path":"/work/gem/a.py"}}]}]}"#,
    )
    .unwrap();
    emits.extend(extract_all("gemini_cli", &tmp.path().join("gemini_tmp")));

    // 4. Cursor / Qwen / Junie
    let cur_dir = tmp.path().join("cursor/projects/p1/agent-transcripts");
    std::fs::create_dir_all(&cur_dir).unwrap();
    std::fs::write(
        cur_dir.join("t1.jsonl"),
        "{\"role\":\"user\",\"cwd\":\"/work/cur\",\"content\":\"inspect cursor\"}\n",
    )
    .unwrap();
    emits.extend(extract_all("cursor", &tmp.path().join("cursor")));

    let qwen_dir = tmp.path().join("qwen/sessions");
    std::fs::create_dir_all(&qwen_dir).unwrap();
    std::fs::write(
        qwen_dir.join("q1.jsonl"),
        "{\"role\":\"assistant\",\"model\":\"qwen-coder\",\"content\":\"hi\"}\n",
    )
    .unwrap();
    emits.extend(extract_all("qwen", &tmp.path().join("qwen")));

    let junie_dir = tmp.path().join("junie/sessions");
    std::fs::create_dir_all(&junie_dir).unwrap();
    std::fs::write(
        junie_dir.join("j1.jsonl"),
        "{\"role\":\"user\",\"content\":\"Bearer TEST_SECRET_REDACT_1234567890\"}\n",
    )
    .unwrap();
    let je = extract_all("junie", &tmp.path().join("junie"));
    assert!(
        je[0].steps[0]
            .text
            .as_deref()
            .unwrap()
            .contains("[REDACTED:bearer]")
    );
    emits.extend(je);

    // 5. Chat exports: ChatGPT + claude.ai + Takeout
    let exp_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&exp_dir).unwrap();
    std::fs::write(
        exp_dir.join("chatgpt.json"),
        r#"[{"id":"cgpt-1","title":"CGPT Chat","create_time":1795800000.0,"update_time":1795800010.0,"current_node":"n2","mapping":{"n1":{"id":"n1","parent":null,"message":{"id":"m1","author":{"role":"user"},"create_time":1795800001.0,"content":{"parts":["Check /src/foo.rs"]}}},"n2":{"id":"n2","parent":"n1","message":{"id":"m2","author":{"role":"assistant"},"create_time":1795800002.0,"metadata":{"model_slug":"gpt-5"},"content":{"parts":["Looks good"]}}}}}]"#,
    )
    .unwrap();
    std::fs::write(
        exp_dir.join("claude_ai.json"),
        r#"[{"uuid":"cai-1","name":"Claude Web","created_at":"2026-12-08T10:00:00Z","chat_messages":[{"uuid":"cm1","sender":"human","text":"Explain crates/agent-graph-core/src/lib.rs"}]}]"#,
    )
    .unwrap();
    std::fs::write(
        exp_dir.join("takeout.json"),
        r#"[{"header":"Gemini Apps","title":"Prompted Gemini about README.md","time":"2026-12-08T11:00:00Z","subtitles":[{"name":"Answer ok"}]}]"#,
    )
    .unwrap();
    let exports = extract_all("chat_export", &exp_dir);
    assert_eq!(exports.len(), 3);
    // Each ChatGPT step keeps the model its message recorded.
    let cgpt_models: Vec<Option<&str>> = exports
        .iter()
        .flat_map(|e| &e.steps)
        .filter(|s| s.kind.starts_with("chatgpt/"))
        .map(|s| s.model.as_deref())
        .collect();
    assert_eq!(cgpt_models, [None, Some("gpt-5")]);
    for ex in &exports {
        for ft in &ex.file_touches {
            assert_eq!(ft.collection_method, "prose");
            assert_eq!(ft.fidelity, "inferred");
        }
    }
    emits.extend(exports);

    // Verify zero duplicate session/step/call IDs and valid prev_step_id chains across entire corpus.
    let mut sids = HashSet::new();
    let mut stids = HashSet::new();
    let mut cids = HashSet::new();
    for em in &emits {
        for s in &em.sessions {
            assert!(
                sids.insert(s.session_id.clone()),
                "dup session {}",
                s.session_id
            );
        }
        let local_steps: HashSet<&str> = em.steps.iter().map(|s| s.step_id.as_str()).collect();
        for st in &em.steps {
            assert!(stids.insert(st.step_id.clone()), "dup step {}", st.step_id);
            if let Some(ref prev) = st.prev_step_id {
                assert!(local_steps.contains(prev.as_str()), "dangling edge {prev}");
            }
        }
        for tc in &em.tool_calls {
            assert!(cids.insert(tc.call_id.clone()), "dup call {}", tc.call_id);
        }
    }

    let db = tmp.path().join("all_extra.duckdb");
    let counts = load_full(&db, &emits, false).unwrap();
    assert_eq!(counts.sessions, 10);
}

#[test]
fn test_sqlite_wal_freshness_and_mirror_backup() {
    use agent_graph_core::adapters::AGENT_HERMES;
    use agent_graph_core::manifest::{
        FileEntry, MANIFEST_VERSION, Manifest, build_plan, manifest_key, stat_entry_for_agent,
    };
    use agent_graph_core::mirror::{
        GapState, capture_file, compute_gaps, materialize_snapshot, verify_all,
    };
    use std::collections::BTreeMap;

    let tmp = TempDir::new().unwrap();
    let live_root = tmp.path().join("hermes_live");
    let out_dir = tmp.path().join("archive_out");
    std::fs::create_dir_all(&live_root).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();

    let db_path = live_root.join("state.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE sessions (id TEXT PRIMARY KEY, source TEXT, model TEXT, title TEXT, started_at REAL, ended_at REAL, message_count INTEGER);
         CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT, content TEXT, timestamp REAL);
         INSERT INTO sessions VALUES ('h1', 'cli', 'gpt-5', 'Initial session', 1765000000.0, 1765000010.0, 1);
         INSERT INTO messages (session_id, role, content, timestamp) VALUES ('h1', 'user', 'First prompt', 1765000001.0);
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();

    let before_stat = stat_entry_for_agent(AGENT_HERMES, &db_path).unwrap();
    capture_file(&out_dir, AGENT_HERMES, &db_path, &["hermes:h1".to_string()]).unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        manifest_key(&db_path),
        FileEntry {
            dep_token: None,
            agent: AGENT_HERMES.to_string(),
            size: before_stat.0,
            mtime_ns: before_stat.1,
            sessions: vec!["hermes:h1".to_string()],
            pruned: None,
            pruned_at: None,
        },
    );
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        schema_fingerprint: "fp".to_string(),
        derivation_version: 1,
        files,
        ..Default::default()
    };
    let roots = BTreeMap::from([(AGENT_HERMES.to_string(), live_root.clone())]);

    // Write a WAL-only commit while keeping the writer open (main state.db unchanged, state.db-wal updated).
    conn.execute_batch(
        "INSERT INTO sessions VALUES ('h2', 'cli', 'gpt-5', 'WAL only session', 1765000020.0, 1765000030.0, 1);
         INSERT INTO messages (session_id, role, content, timestamp) VALUES ('h2', 'user', 'WAL frame text', 1765000021.0);",
    )
    .unwrap();

    let after_stat = stat_entry_for_agent(AGENT_HERMES, &db_path).unwrap();
    assert_ne!(
        after_stat, before_stat,
        "WAL commit must advance stat_entry_for_agent"
    );

    let plan = build_plan(
        &[AGENT_HERMES.to_string()],
        &roots,
        true,
        true,
        Some(&manifest),
        "redacted",
        "fp",
        1,
        None,
    );
    assert!(
        !plan.full,
        "expected incremental plan, got: {}",
        plan.reason
    );
    assert_eq!(plan.unchanged, 0);
    assert!(
        plan.todo_paths.contains(&manifest_key(&db_path)),
        "incremental build_plan must re-queue SQLite DB after WAL-only write"
    );

    let gaps = compute_gaps(&out_dir, &roots, Some(&manifest)).unwrap();
    let item = gaps
        .items
        .iter()
        .find(|i| i.source_key == manifest_key(&db_path))
        .unwrap();
    assert_eq!(item.state, GapState::SourceAhead);

    // Re-capture while WAL is active (not yet checkpointed), verify mirror, delete live DB, and materialize cleanly.
    let (snap2, _) = capture_file(
        &out_dir,
        AGENT_HERMES,
        &db_path,
        &["hermes:h1".to_string(), "hermes:h2".to_string()],
    )
    .unwrap();
    let vr = verify_all(&out_dir).unwrap();
    assert!(vr.failed.is_empty(), "verify failed: {:?}", vr.failed);
    drop(conn);
    std::fs::remove_dir_all(&live_root).unwrap();

    let restored_db = tmp.path().join("restored").join("state.db");
    materialize_snapshot(&out_dir, &snap2, &restored_db).unwrap();
    let parsed = parse_agent_file(AGENT_HERMES, &restored_db, TextMode::TieredRedacted).unwrap();
    let sids: HashSet<&str> = parsed
        .sessions
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert!(
        sids.contains("hermes:h1"),
        "missing h1 in restored DB: {sids:?}"
    );
    assert!(
        sids.contains("hermes:h2"),
        "missing WAL row h2 in restored DB: {sids:?}"
    );
}

#[test]
fn test_codex_multiple_state_dbs_and_catalog_without_source_created_at() {
    use agent_graph_core::adapters::AGENT_CODEX;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("sqlite")).unwrap();

    let db4 = Connection::open(root.join("state_4.sqlite")).unwrap();
    db4.execute_batch(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT, cwd TEXT, created_at INTEGER, updated_at INTEGER, archived INTEGER);
         INSERT INTO threads VALUES ('t-shared', 'Old Title', 'E:/Projects/agent-graph', 1765000000, 1765000010, 0);
         INSERT INTO threads VALUES ('t-old-only', 'Historic Thread', 'E:/Projects/agent-graph', 1764900000, 1764900010, 1);",
    )
    .unwrap();

    let db5 = Connection::open(root.join("state_5.sqlite")).unwrap();
    db5.execute_batch(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT, cwd TEXT, created_at INTEGER, updated_at INTEGER, archived INTEGER);
         INSERT INTO threads VALUES ('t-shared', 'New Title', 'E:/Projects/agent-graph', 1765000000, 1765000050, 0);",
    )
    .unwrap();

    let cat = Connection::open(root.join("sqlite").join("codex.db")).unwrap();
    cat.execute_batch(
        "CREATE TABLE local_thread_catalog (thread_id TEXT PRIMARY KEY, display_title TEXT, cwd TEXT);
         INSERT INTO local_thread_catalog VALUES ('t-cat', 'Catalog No Timestamp', 'E:/Projects/agent-graph');",
    )
    .unwrap();

    let emits = extract_all(AGENT_CODEX, root);
    let mut sessions = Vec::new();
    for em in &emits {
        sessions.extend(em.sessions.iter().cloned());
    }
    let sids: HashSet<&str> = sessions.iter().map(|s| s.session_id.as_str()).collect();
    assert_eq!(
        sessions.len(),
        3,
        "expected 3 unique sessions across state_4/state_5/catalog, got {sessions:?}"
    );
    assert_eq!(
        sids.len(),
        3,
        "duplicate session_id emitted across Codex state DBs"
    );
    let shared = sessions
        .iter()
        .find(|s| s.session_id == "codex-state:t-shared")
        .unwrap();
    assert_eq!(shared.title.as_deref(), Some("New Title"));
    assert!(sids.contains("codex-state:t-old-only"));
    assert!(sids.contains("codex-catalog:t-cat"));

    let duck = tmp.path().join("codex_multi.duckdb");
    let counts = load_full(&duck, &emits, false).unwrap();
    assert_eq!(counts.sessions, 3);
}

#[test]
fn test_droid_sidecar_freshness_and_mirror_roundtrip() {
    use agent_graph_core::adapters::AGENT_DROID;
    use agent_graph_core::manifest::{
        FileEntry, MANIFEST_VERSION, Manifest, build_plan, manifest_key, stat_entry_for_agent,
    };
    use agent_graph_core::mirror::{
        GapState, capture_file, compute_gaps, materialize_snapshot, verify_snapshot,
    };
    use std::collections::BTreeMap;

    let tmp = TempDir::new().unwrap();
    let live_root = tmp.path().join("droid_live").join("sessions").join("proj");
    let out_dir = tmp.path().join("archive_out");
    std::fs::create_dir_all(&live_root).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();

    let jsonl = live_root.join("d-side.jsonl");
    let settings = live_root.join("d-side.settings.json");
    std::fs::write(
        &jsonl,
        concat!(
            r#"{"type":"session_start","id":"d-side","cwd":"E:\\Projects\\agent-graph"}"#,
            "\n",
            r#"{"type":"message","id":"m1","timestamp":"2026-12-08T10:00:00Z","message":{"role":"user","content":[{"type":"text","text":"Check sidecar"}]}}"#,
            "\n",
            r#"{"type":"message","id":"m2","timestamp":"2026-12-08T10:00:05Z","message":{"role":"assistant","content":[{"type":"text","text":"Done"}]}}"#,
            "\n"
        ),
    )
    .unwrap();
    std::fs::write(
        &settings,
        r#"{"model":"claude-sonnet-4","tokenUsage":{"inputTokens":100,"outputTokens":20}}"#,
    )
    .unwrap();

    let before_stat = stat_entry_for_agent(AGENT_DROID, &jsonl).unwrap();
    let (snap1, _) =
        capture_file(&out_dir, AGENT_DROID, &jsonl, &["droid:d-side".to_string()]).unwrap();
    assert_eq!(snap1.sidecars.len(), 1);
    assert_eq!(snap1.sidecars[0].rel_name, "d-side.settings.json");

    let mut files = BTreeMap::new();
    files.insert(
        manifest_key(&jsonl),
        FileEntry {
            dep_token: None,
            agent: AGENT_DROID.to_string(),
            size: before_stat.0,
            mtime_ns: before_stat.1,
            sessions: vec!["droid:d-side".to_string()],
            pruned: None,
            pruned_at: None,
        },
    );
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        schema_fingerprint: "fp".to_string(),
        derivation_version: 1,
        files,
        ..Default::default()
    };
    let root_base = tmp.path().join("droid_live");
    let roots = BTreeMap::from([(AGENT_DROID.to_string(), root_base.clone())]);

    std::fs::write(
        &settings,
        r#"{"model":"claude-opus-4-6","tokenUsage":{"inputTokens":100,"outputTokens":999}}"#,
    )
    .unwrap();
    bump_mtime(&settings);

    let after_stat = stat_entry_for_agent(AGENT_DROID, &jsonl).unwrap();
    assert_ne!(after_stat, before_stat);

    let plan = build_plan(
        &[AGENT_DROID.to_string()],
        &roots,
        true,
        true,
        Some(&manifest),
        "redacted",
        "fp",
        1,
        None,
    );
    assert!(
        !plan.full,
        "expected incremental plan, got: {}",
        plan.reason
    );
    assert_eq!(plan.unchanged, 0);
    assert!(plan.todo_paths.contains(&manifest_key(&jsonl)));

    let gaps = compute_gaps(&out_dir, &roots, Some(&manifest)).unwrap();
    let item = gaps
        .items
        .iter()
        .find(|i| i.source_key == manifest_key(&jsonl))
        .unwrap();
    assert_eq!(item.state, GapState::SourceAhead);

    let (snap2, _) =
        capture_file(&out_dir, AGENT_DROID, &jsonl, &["droid:d-side".to_string()]).unwrap();
    verify_snapshot(&out_dir, &snap2).unwrap();
    std::fs::remove_dir_all(&root_base).unwrap();

    let restored_jsonl = tmp.path().join("restored").join("d-side.jsonl");
    materialize_snapshot(&out_dir, &snap2, &restored_jsonl).unwrap();
    let parsed = parse_agent_file(AGENT_DROID, &restored_jsonl, TextMode::TieredRedacted).unwrap();
    assert_eq!(parsed.sessions[0].model.as_deref(), Some("claude-opus-4-6"));
    let last_usage = parsed.steps.last().and_then(|s| s.usage.as_ref()).unwrap();
    assert_eq!(last_usage.output_tokens, Some(999));
}

#[test]
fn test_ide_and_cli_adapters_vscode_cline_windsurf_aider_and_zed() {
    use agent_graph_core::adapters::{
        AGENT_AIDER, AGENT_CLINE, AGENT_VSCODE_COPILOT, AGENT_WINDSURF, AGENT_ZED,
    };

    let tmp = TempDir::new().unwrap();
    let mut emits = Vec::new();
    let bearer_secret = ["Bearer", "ide_connector_secret_0123456789"].join(" ");

    // 1. VS Code Copilot Chat (workspaceStorage/*/chatSessions/*.json + workspace.json + JSONL)
    let ws_dir = tmp.path().join("vscode/User/workspaceStorage/ws1");
    let chat_dir = ws_dir.join("chatSessions");
    std::fs::create_dir_all(&chat_dir).unwrap();
    std::fs::write(
        ws_dir.join("workspace.json"),
        serde_json::json!({ "folder": "file:///work/vscode_app" }).to_string(),
    )
    .unwrap();
    std::fs::write(
        chat_dir.join("s1.json"),
        serde_json::json!({
            "sessionId": "vs-chat-1",
            "customTitle": format!("Fix billing {bearer_secret}"),
            "creationDate": 1795800000000_i64,
            "lastMessageDate": 1795800010000_i64,
            "requests": [{
                "timestamp": 1795800001000_i64,
                "modelId": "copilot/gpt-5",
                "message": { "text": "Inspect src/lib.rs" },
                "variableData": { "variables": [{ "value": { "uri": "file:///work/vscode_app/src/lib.rs" } }] },
                "response": [
                    { "kind": "markdownContent", "value": "Updating src/lib.rs now." },
                    { "kind": "toolInvocationSerialized", "toolId": "edit_file", "toolCallId": "vt1", "isComplete": true, "isSuccess": true, "invocationMessage": "Edited src/main.rs" },
                    { "kind": "textEditGroup", "uri": { "path": "/c:/work/vscode_app/src/edit.rs" } },
                    { "kind": "textEditGroup", "uri": { "path": "/work/vscode_app/src/100%25_rate.rs" } }
                ],
                "result": { "metadata": { "promptTokens": 42, "outputTokens": 12 } }
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        chat_dir.join("s2.jsonl"),
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            serde_json::json!({
                "kind": 0,
                "v": { "sessionId": "vs-chat-2", "creationDate": 1795800100000_i64, "requests": [] }
            }),
            serde_json::json!({
                "kind": 2,
                "k": ["requests"],
                "v": [{ "message": { "text": "JSONL ping" }, "response": [] }]
            }),
            serde_json::json!({
                "kind": 2,
                "k": ["requests", 0, "response"],
                "v": [{ "kind": "markdownContent", "value": "stale" }]
            }),
            serde_json::json!({
                "kind": 1,
                "k": ["requests", 0, "response"],
                "v": [{ "kind": "markdownContent", "value": "streamed pong" }]
            }),
            serde_json::json!({
                "kind": 2,
                "k": ["requests", 0, "response"],
                "i": 0,
                "v": [{ "kind": "markdownContent", "value": "leading prefix" }]
            }),
            serde_json::json!({
                "kind": 1,
                "k": ["requests", 999_999_999_u64, "response"],
                "v": []
            }),
            serde_json::json!({
                "kind": 1,
                "k": ["requests", 999_999_999_u64],
                "v": {}
            })
        ),
    )
    .unwrap();
    let vs_emits = extract_all(AGENT_VSCODE_COPILOT, &tmp.path().join("vscode"));
    assert_eq!(vs_emits.len(), 2);
    let vs1 = vs_emits
        .iter()
        .find(|e| e.sessions[0].session_id == "vscode-copilot:vs-chat-1")
        .unwrap();
    assert_eq!(vs1.sessions[0].project.as_deref(), Some("/work/vscode_app"));
    assert_eq!(vs1.sessions[0].model.as_deref(), Some("copilot/gpt-5"));
    assert!(
        !vs1.sessions[0]
            .title
            .as_deref()
            .unwrap()
            .contains(&bearer_secret)
    );
    assert!(
        vs1.sessions[0]
            .title
            .as_deref()
            .unwrap()
            .contains("[REDACTED:bearer]")
    );
    assert_eq!(vs1.redactions.get("bearer"), Some(&1));
    assert_eq!(vs1.steps[1].usage.as_ref().unwrap().input_tokens, Some(42));
    assert_eq!(vs1.tool_calls.len(), 1);
    assert!(
        vs1.file_touches
            .iter()
            .any(|t| t.path == "C:/work/vscode_app/src/edit.rs" && t.op == "edit")
    );
    assert!(
        vs1.file_touches
            .iter()
            .any(|t| t.path == "/work/vscode_app/src/100%25_rate.rs" && t.op == "edit")
    );
    assert!(vs_emits.iter().any(|e| {
        e.sessions[0].session_id == "vscode-copilot:vs-chat-2"
            && e.steps
                .iter()
                .any(|s| s.text.as_deref() == Some("JSONL ping"))
            && e.steps
                .iter()
                .any(|s| s.text.as_deref() == Some("leading prefix\nstreamed pong"))
            && !e
                .steps
                .iter()
                .any(|s| s.text.as_deref().is_some_and(|t| t.contains("stale")))
    }));
    emits.extend(vs_emits);

    // 2. Cline + Roo Code task stores
    let cline_task = tmp
        .path()
        .join("Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks/task-roo-1");
    std::fs::create_dir_all(&cline_task).unwrap();
    std::fs::write(
        cline_task.join("task_metadata.json"),
        serde_json::json!({
            "cwd": "/work/roo_repo",
            "files_in_context": [{ "path": "Cargo.toml" }],
            "model_usage": [{ "ts": 1795800000000_i64, "model_id": "claude-sonnet-4-6" }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        cline_task.join("ui_messages.json"),
        serde_json::json!([
            { "ts": 1795800001000_i64, "say": "task", "text": "Fix Roo workspace parser" },
            { "ts": 1795800001500_i64, "say": "api_req_started", "text": "{}" },
            { "ts": 1795800002000_i64, "say": "api_req_started", "text": "{\"tokensIn\":100,\"tokensOut\":25,\"cost\":0.002}" }
        ])
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        cline_task.join("api_conversation_history.json"),
        serde_json::json!([
            { "role": "user", "content": [{ "type": "text", "text": "Check src/app.rs" }] },
            {
                "role": "assistant",
                "content": [
                    { "type": "text", "text": "Reading src/app.rs" },
                    { "type": "tool_use", "id": "tu-1", "name": "read_file", "input": { "path": "src/app.rs" } }
                ]
            },
            {
                "role": "user",
                "content": [{ "type": "tool_result", "tool_use_id": "tu-1", "content": "ok", "is_error": false }]
            }
        ])
        .to_string(),
    )
    .unwrap();
    let cl_emits = extract_all(AGENT_CLINE, &tmp.path().join("Code"));
    assert_eq!(cl_emits.len(), 1);
    assert_eq!(cl_emits[0].sessions[0].session_id, "cline:task-roo-1");
    assert_eq!(
        cl_emits[0].sessions[0].cli_version.as_deref(),
        Some("roo-code")
    );
    assert_eq!(
        cl_emits[0].sessions[0].model.as_deref(),
        Some("claude-sonnet-4-6")
    );
    assert_eq!(cl_emits[0].tool_calls[0].ok, Some(true));
    assert_eq!(cl_emits[0].steps[1].usage.as_ref(), None);
    assert!(
        cl_emits[0]
            .steps
            .iter()
            .any(|s| s.kind == "tool_result" && s.text.as_deref() == Some("ok"))
    );
    assert!(
        cl_emits[0]
            .file_touches
            .iter()
            .any(|t| t.path == "/work/roo_repo/src/app.rs" && t.collection_method == "tool_arg")
    );
    emits.extend(cl_emits);

    // 3. Windsurf Cascade (skips binary .pb, reads json & jsonl)
    let ws_casc = tmp.path().join("windsurf/cascade");
    std::fs::create_dir_all(&ws_casc).unwrap();
    std::fs::write(ws_casc.join("ignored.pb"), b"\x00\x01binary_proto").unwrap();
    std::fs::write(
        ws_casc.join("c1.json"),
        serde_json::json!({
            "cascadeId": "ws-casc-1",
            "title": "Cascade refactor",
            "workspace": "/work/ws_repo",
            "model": "swe-1.5",
            "steps": [
                { "role": "user", "timestamp": "2026-12-08T10:00:00Z", "content": "Edit src/mod.rs" },
                { "role": "assistant", "type": "edit", "timestamp": "2026-12-08T10:00:05Z", "toolName": "edit_file", "filePath": "/work/ws_repo/src/mod.rs", "status": "success", "content": "Done" }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let wf_emits = extract_all(AGENT_WINDSURF, &tmp.path().join("windsurf"));
    assert_eq!(wf_emits.len(), 1);
    assert_eq!(wf_emits[0].sessions[0].session_id, "windsurf:ws-casc-1");
    assert_eq!(wf_emits[0].tool_calls.len(), 1);
    assert_eq!(wf_emits[0].tool_calls[0].ok, Some(true));
    emits.extend(wf_emits);

    // 4. Aider multi-session markdown history
    let aider_repo = tmp.path().join("aider_repo");
    std::fs::create_dir_all(&aider_repo).unwrap();
    std::fs::write(
        aider_repo.join(".aider.chat.history.md"),
        "# aider chat started at 2026-12-08 09:00:00\n\
         \n> Model: claude-3-7-sonnet with diff edit format\n\
         #### /add src/main.py src/helper.py\n\
         #### Fix bug\n\
         I updated src/main.py.\n\
         > Applied edit to src/main.py\n\
         \n# aider chat started at 2026-12-08 10:00:00\n\
         #### Followup\n\
         Looks clean.\n",
    )
    .unwrap();
    let aid_emits = extract_all(AGENT_AIDER, &aider_repo);
    assert_eq!(aid_emits.len(), 1);
    assert_eq!(aid_emits[0].sessions.len(), 2);
    assert_eq!(aid_emits[0].tool_calls.len(), 2);
    assert_ne!(
        aid_emits[0].tool_calls[0].call_id,
        aid_emits[0].tool_calls[1].call_id
    );
    assert_eq!(
        aid_emits[0].sessions[0].thread_id,
        aid_emits[0].sessions[1].thread_id
    );
    assert_eq!(
        aid_emits[0].sessions[0].model.as_deref(),
        Some("claude-3-7-sonnet")
    );
    assert!(
        aid_emits[0]
            .file_touches
            .iter()
            .any(|t| t.path.ends_with("/src/main.py"))
    );
    assert!(
        aid_emits[0]
            .file_touches
            .iter()
            .any(|t| t.path.ends_with("/src/helper.py"))
    );
    emits.extend(aid_emits);

    // 5. Zed SQLite (`threads.db` with zstd blob) + JSON thread
    let zed_dir = tmp.path().join("zed/threads");
    std::fs::create_dir_all(&zed_dir).unwrap();
    let zed_db = zed_dir.join("threads.db");
    let zed_conn = Connection::open(&zed_db).unwrap();
    zed_conn
        .execute_batch(
            "CREATE TABLE threads (id TEXT PRIMARY KEY, summary TEXT, updated_at TEXT, data_type TEXT, data BLOB);",
        )
        .unwrap();
    let payload_json = serde_json::json!({
        "title": "Zed zstd thread",
        "cwd": "/work/zed_proj",
        "model": { "provider": "anthropic", "model": "claude-sonnet-4-5" },
        "messages": [
            { "User": { "content": [{ "Text": "Refactor src/ui.rs" }] } },
            { "Agent": { "content": [{ "ToolUse": { "id": "zu1", "name": "edit_file", "input": { "path": "src/ui.rs" } } }, { "Text": "Updated." }] } }
        ]
    })
    .to_string();
    let compressed = zstd::stream::encode_all(payload_json.as_bytes(), 3).unwrap();
    zed_conn
        .execute(
            "INSERT INTO threads (id, summary, updated_at, data_type, data) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                "zed-t1",
                "Summary fallback",
                "2026-12-08T11:00:00Z",
                "zstd",
                compressed
            ],
        )
        .unwrap();
    drop(zed_conn);
    std::fs::write(
        zed_dir.join("thread_two.zed.json"),
        serde_json::json!({
            "id": "zed-json-2",
            "summary": "JSON Zed Thread",
            "messages": [{ "role": "user", "text": "hello zed" }]
        })
        .to_string(),
    )
    .unwrap();
    let zed_emits = extract_all(AGENT_ZED, &zed_dir);
    assert_eq!(zed_emits.len(), 2);
    let zed_db_emit = zed_emits
        .iter()
        .find(|e| e.sessions[0].session_id == "zed:zed-t1")
        .unwrap();
    assert_eq!(
        zed_db_emit.sessions[0].model.as_deref(),
        Some("claude-sonnet-4-5")
    );
    assert_eq!(zed_db_emit.tool_calls.len(), 1);
    assert!(
        zed_db_emit
            .file_touches
            .iter()
            .any(|t| t.path == "/work/zed_proj/src/ui.rs")
    );
    emits.extend(zed_emits);

    // Confirm entire 5-adapter batch loads cleanly into DuckDB with zero key collisions.
    let db = tmp.path().join("ide_all.duckdb");
    let counts = load_full(&db, &emits, false).unwrap();
    assert_eq!(counts.sessions, 8);
}

#[test]
fn test_codex_titles_follow_the_text_policy() {
    // Codex stores the user's first message as the thread title (issue #41).
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("sqlite")).unwrap();
    let prompt = "please refactor the parser ".repeat(200);
    {
        let con = Connection::open(root.join("state_5.sqlite")).unwrap();
        con.execute_batch(
            "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, created_at INTEGER, updated_at INTEGER, cwd TEXT, title TEXT, git_branch TEXT, model TEXT, cli_version TEXT, first_user_message TEXT, archived INTEGER);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO threads VALUES ('t-long', '/nonexistent/rollout.jsonl', 1785800000, 1785800050, '/repo/state', ?1, 'dev', 'gpt-5', '0.8.0', ?1, 0)",
            [prompt.as_str()],
        )
        .unwrap();
    }
    {
        let con = Connection::open(root.join("sqlite").join("codex.db")).unwrap();
        con.execute_batch(
            "CREATE TABLE local_thread_catalog (thread_id TEXT PRIMARY KEY, display_title TEXT, cwd TEXT);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO local_thread_catalog VALUES ('t-cat', ?1, '/repo/cat')",
            [prompt.as_str()],
        )
        .unwrap();
    }
    let titles = |mode: TextMode| -> Vec<(String, Option<String>)> {
        let mut out: Vec<_> = iter_agent_files("codex", root)
            .into_iter()
            .flat_map(|p| parse_agent_file("codex", &p, mode).unwrap().sessions)
            .map(|s| (s.session_id, s.title))
            .collect();
        out.sort();
        out
    };

    let none = titles(TextMode::None);
    assert_eq!(none.len(), 2, "{none:?}");
    for (sid, title) in &none {
        assert_eq!(
            title, &None,
            "{sid} keeps no message text under --text none"
        );
    }
    for (sid, title) in titles(TextMode::TieredRedacted) {
        let title = title.unwrap_or_else(|| panic!("{sid} has a title"));
        assert_eq!(title.chars().count(), 300, "{sid}");
        assert!(prompt.trim().starts_with(&title), "{sid}");
    }
}
