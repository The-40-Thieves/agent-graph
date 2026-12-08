//! Integration and fixture tests covering all connectors added for THE-1828.

use agent_graph_core::adapters::{iter_agent_files, parse_agent_file};
use agent_graph_core::store::{load_full, read_counts};
use agent_graph_core::{Emit, TextMode};
use rusqlite::Connection;
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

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
        .find(|e| e.sessions.iter().any(|s| s.session_id == "codex-history:t-pruned-hist"))
        .unwrap();
    assert_eq!(hist.file_touches[0].path, "/repo/hist/src/main.rs");
    assert_eq!(hist.file_touches[0].collection_method, "tool_arg");
    assert_eq!(
        agent_graph_core::paths::normalize_path(Some(r"\\?\C:\Users\misla\Documents\Codex\file.rs")).as_deref(),
        Some("C:/Users/misla/Documents/Codex/file.rs")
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
    let gu = ge.iter().find(|e| e.sessions[0].session_id == "grok:g-upd").unwrap();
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
    assert_eq!(sub_s.sessions[0].parent_session_id.as_deref(), Some("muse:m-main"));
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
    let cd_dir = tmp.path().join("claude-desktop/claude-code-sessions/org1/ws1");
    std::fs::create_dir_all(&cd_dir).unwrap();
    std::fs::write(
        cd_dir.join("local_abc.json"),
        r#"{"sessionId":"local_abc","cliSessionId":"cli-999","cwd":"/work/obs","title":"Sidecar Title","model":"claude-opus-4-8","createdAt":1782423143156,"lastActivityAt":1782441548199,"isArchived":true,"writtenBranches":["feat/sidecar"],"prUrl":"https://github.com/org/repo/pull/1"}"#,
    )
    .unwrap();
    let cde = extract_all("claude_desktop", &tmp.path().join("claude-desktop"));
    assert_eq!(cde[0].sessions[0].thread_id.as_deref(), Some("cli-999"));
    assert!(cde[0].sessions[0].source_pruned);
    assert_eq!(cde[0].sessions[0].git_branch.as_deref(), Some("feat/sidecar"));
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
    std::fs::write(cop1.join("workspace.yaml"), "cwd: /work/cop1\nbranch: main\n").unwrap();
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
            assert!(sids.insert(s.session_id.clone()), "dup session {}", s.session_id);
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
