//! Integration tests covering real search, SQLite FTS5 BM25, hybrid RRF,
//! lexical fail-open, exact failed-tool search, auto-fuzzy fallback, aggregations, chaining,
//! file-scoped search, related sessions, and before/after evaluation.

use agent_graph_core::host::{Embedder, LocalHttpEmbedder, NoopEmbedder};
use agent_graph_core::search::{
    RelatedSessionsQuery, SearchQuery, build_or_refresh_search_index, default_search_index_path,
    find_related_sessions, run_search_eval, search_index,
};
use agent_graph_core::store::load_full;
use agent_graph_core::{Emit, FileTouchRow, SessionRow, StepRow, ToolCallRow};
use chrono::NaiveDateTime;
use std::collections::HashSet;
use std::path::Path;
use tempfile::TempDir;

struct MockSynonymEmbedder;

impl Embedder for MockSynonymEmbedder {
    fn model_id(&self) -> &str {
        "mock-embeddinggemma-4d"
    }

    fn dimension(&self) -> usize {
        4
    }

    fn is_available(&self) -> bool {
        true
    }

    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|t| {
                let l = t.to_lowercase();
                let auth = if l.contains("auth")
                    || l.contains("jwt")
                    || l.contains("credential")
                    || l.contains("oauth")
                {
                    1.0
                } else {
                    0.02
                };
                let db = if l.contains("duckdb") || l.contains("sqlite") || l.contains("wal") {
                    1.0
                } else {
                    0.02
                };
                let net = if l.contains("rsync") || l.contains("tailscale") {
                    1.0
                } else {
                    0.02
                };
                let ui = if l.contains("tailwind") || l.contains("css") {
                    1.0
                } else {
                    0.02
                };
                vec![auth, db, net, ui]
            })
            .collect())
    }
}

fn ts_min(mins: i64) -> NaiveDateTime {
    NaiveDateTime::parse_from_str("2026-12-08T10:00:00", "%Y-%m-%dT%H:%M:%S").unwrap()
        + chrono::Duration::minutes(mins)
}

fn ts_day(days_offset: i64, mins: i64) -> NaiveDateTime {
    NaiveDateTime::parse_from_str("2026-12-08T10:00:00", "%Y-%m-%dT%H:%M:%S").unwrap()
        + chrono::Duration::days(days_offset)
        + chrono::Duration::minutes(mins)
}

fn seed_rich_corpus(tmp: &Path) -> std::path::PathBuf {
    let db_path = tmp.join("agentgraph.duckdb");
    let deep_error_text = format!(
        "{}\nERR_SQLITE_WAL_PANIC_7741: disk image malformed on checkpoint\n{}",
        "stdout line ok\n".repeat(260),
        "aftermath exit code 1"
    );

    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "s-wal-old".to_string(),
                thread_id: None,
                agent: "claude_code".to_string(),
                source_path: "/src/s1.jsonl".to_string(),
                title: Some("Old WAL failure".to_string()),
                started_at: Some(ts_day(-5, 0)),
                ended_at: Some(ts_day(-5, 10)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: Some("main".to_string()),
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 2,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "s-wal-new".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/src/s2.jsonl".to_string(),
                title: Some("New WAL snapshot fix".to_string()),
                started_at: Some(ts_day(0, 10)),
                ended_at: Some(ts_day(0, 20)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: Some("main".to_string()),
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 2,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("remote-linux".to_string()),
                source_kind: Some("remote".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "s-oauth".to_string(),
                thread_id: None,
                agent: "hermes".to_string(),
                source_path: "/src/s3.db".to_string(),
                title: Some("OAuth JWKS rotation".to_string()),
                started_at: Some(ts_day(0, 30)),
                ended_at: Some(ts_day(0, 40)),
                project: Some("E:/Projects/agent-graph".to_string()),
                project_key: Some("e:/projects/agent-graph".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "s-unrelated".to_string(),
                thread_id: None,
                agent: "grok".to_string(),
                source_path: "/src/s4.jsonl".to_string(),
                title: Some("Tailwind navbar".to_string()),
                started_at: Some(ts_day(-20, 0)),
                ended_at: Some(ts_day(-20, 5)),
                project: Some("E:/Projects/web".to_string()),
                project_key: Some("e:/projects/web".to_string()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("workstation-a".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
        ],
        steps: vec![
            StepRow {
                model: None,
                step_id: "s-wal-old:0".to_string(),
                session_id: "s-wal-old".to_string(),
                agent: "claude_code".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "tool".to_string(),
                kind: "tool_result".to_string(),
                ts: Some(ts_day(-5, 5)),
                text_len: deep_error_text.len() as i64,
                text: Some(deep_error_text),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "s-wal-old:1".to_string(),
                session_id: "s-wal-old".to_string(),
                agent: "claude_code".to_string(),
                seq: 1,
                prev_step_id: Some("s-wal-old:0".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day(-5, 8)),
                text_len: 50,
                text: Some("WAL checkpoint recovery deprecated workaround only".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "s-wal-new:0".to_string(),
                session_id: "s-wal-new".to_string(),
                agent: "codex".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day(0, 12)),
                text_len: 120,
                text: Some("WAL checkpoint snapshot via VACUUM INTO succeeds cleanly across crates/agent-graph-core/src/adapters/mod.rs".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "s-wal-new:1".to_string(),
                session_id: "s-wal-new".to_string(),
                agent: "codex".to_string(),
                seq: 1,
                prev_step_id: Some("s-wal-new:0".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day(0, 15)),
                text_len: 40,
                text: Some("Quarantine check complete.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "s-oauth:0".to_string(),
                session_id: "s-oauth".to_string(),
                agent: "hermes".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day(0, 32)),
                text_len: 75,
                text: Some("Rotated OAuth JWKS bearer signing keys cleanly.".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "s-unrelated:0".to_string(),
                session_id: "s-unrelated".to_string(),
                agent: "grok".to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_min(1)),
                text_len: 32,
                text: Some("Centered Tailwind navbar layout".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "s-wal-old:0:0".to_string(),
                native_call_id: None,
                step_id: "s-wal-old:0".to_string(),
                session_id: "s-wal-old".to_string(),
                agent: "claude_code".to_string(),
                tool_class: "shell".to_string(),
                raw_tool: "BashToolAlpha".to_string(),
                ts: Some(ts_day(-5, 5)),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: Some("sqlite3 state.db vacuum".to_string()),
            },
            ToolCallRow {
                call_id: "s-oauth:0:0".to_string(),
                native_call_id: None,
                step_id: "s-oauth:0".to_string(),
                session_id: "s-oauth".to_string(),
                agent: "hermes".to_string(),
                tool_class: "skill".to_string(),
                raw_tool: "Skill".to_string(),
                ts: Some(ts_day(0, 32)),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(r#"{"skill":"security-architecture-audit"}"#.to_string()),
            },
        ],
        file_touches: vec![
            FileTouchRow {
                call_id: None,
                step_id: Some("s-wal-old:0".to_string()),
                session_id: "s-wal-old".to_string(),
                agent: "claude_code".to_string(),
                path: "E:/Projects/agent-graph/crates/agent-graph-core/src/adapters/mod.rs".to_string(),
                path_key: "e:/projects/agent-graph/crates/agent-graph-core/src/adapters/mod.rs".to_string(),
                op: "read".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(ts_day(-5, 5)),
                ..Default::default()
            },
            FileTouchRow {
                call_id: None,
                step_id: Some("s-wal-new:0".to_string()),
                session_id: "s-wal-new".to_string(),
                agent: "codex".to_string(),
                path: "E:/Projects/agent-graph/crates/agent-graph-core/src/adapters/mod.rs".to_string(),
                path_key: "e:/projects/agent-graph/crates/agent-graph-core/src/adapters/mod.rs".to_string(),
                op: "write".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(ts_day(0, 12)),
                ..Default::default()
            },
            FileTouchRow {
                call_id: None,
                step_id: Some("s-oauth:0".to_string()),
                session_id: "s-oauth".to_string(),
                agent: "hermes".to_string(),
                path: "E:/Projects/agent-graph/crates/agent-graph-core/src/adapters/mod.rs".to_string(),
                path_key: "e:/projects/agent-graph/crates/agent-graph-core/src/adapters/mod.rs".to_string(),
                op: "mention".to_string(),
                collection_method: "prose".to_string(),
                fidelity: "inferred".to_string(),
                ts: Some(ts_day(0, 32)),
                ..Default::default()
            },
        ],
        bad_lines: 0,
        ..Default::default()
    };
    load_full(&db_path, &[emit], false).unwrap();
    db_path
}

#[test]
fn test_bm25_syntax_fuzzy_and_highlighting() {
    let tmp = TempDir::new().unwrap();
    let db_path = seed_rich_corpus(tmp.path());

    // Phrase + boolean NOT + prefix wildcard
    let resp = search_index(
        &db_path,
        &SearchQuery {
            query: "\"WAL checkpoint\" NOT deprecated vac*".to_string(),
            mode: "bm25".to_string(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(resp.mode_applied, "bm25");
    assert!(!resp.fuzzy_fallback);
    assert_eq!(resp.hits.len(), 1);
    assert_eq!(resp.hits[0].session_id, "s-wal-new");
    let snip = resp.hits[0].snippet.as_deref().unwrap();
    assert!(
        snip.contains("<mark>"),
        "expected highlighted mark in {snip}"
    );

    // Special code path punctuation never triggers FTS5 syntax errors
    let code_resp = search_index(
        &db_path,
        &SearchQuery {
            query: "crates/agent-graph-core/src/adapters/mod.rs".to_string(),
            mode: "bm25".to_string(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(code_resp.hits[0].session_id, "s-wal-new");

    // Typo auto-fuzzy fallback
    let fuzzy = search_index(
        &db_path,
        &SearchQuery {
            query: "Quarntine".to_string(),
            mode: "bm25".to_string(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(fuzzy.fuzzy_fallback, "expected fuzzy fallback to fire");
    assert!(!fuzzy.fuzzy_rewrites.is_empty());
    assert_eq!(fuzzy.hits[0].session_id, "s-wal-new");
}

#[test]
fn test_exact_mode_deep_failed_tools_tool_names_and_skills() {
    let tmp = TempDir::new().unwrap();
    let db_path = seed_rich_corpus(tmp.path());

    // Case-insensitive match deep inside >4 KB failed tool output
    let deep = search_index(
        &db_path,
        &SearchQuery {
            query: "err_sqlite_wal_panic_7741".to_string(),
            mode: "exact".to_string(),
            failed_tools_only: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(deep.mode_applied, "exact");
    assert_eq!(deep.hits.len(), 1);
    assert_eq!(deep.hits[0].session_id, "s-wal-old");
    assert!(deep.hits[0].has_failed_tool);
    assert!(
        deep.hits[0]
            .matched_in
            .contains(&"failed_tool_output".to_string())
    );

    // Case-sensitive flag excludes lowercase query when stored text is UPPERCASE
    let cs = search_index(
        &db_path,
        &SearchQuery {
            query: "err_sqlite_wal_panic_7741".to_string(),
            mode: "exact".to_string(),
            case_sensitive: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(cs.hits.is_empty());

    // Exact match on raw_tool name and skill name
    let tool_hit = search_index(
        &db_path,
        &SearchQuery {
            query: "bashtoolalpha".to_string(),
            mode: "exact".to_string(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(tool_hit.hits.len(), 1);
    assert!(
        tool_hit.hits[0]
            .matched_in
            .contains(&"tool_name".to_string())
    );

    let skill_hit = search_index(
        &db_path,
        &SearchQuery {
            query: "security-architecture-audit".to_string(),
            mode: "exact".to_string(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(skill_hit.hits.len(), 1);
    assert_eq!(skill_hit.hits[0].session_id, "s-oauth");
    assert!(
        skill_hit.hits[0]
            .matched_in
            .contains(&"skill_name".to_string())
    );
}

#[test]
fn test_hybrid_rrf_semantic_and_noop_fail_open() {
    let tmp = TempDir::new().unwrap();
    let db_path = seed_rich_corpus(tmp.path());

    // Without embedder: hybrid fails open cleanly to BM25
    let noop = NoopEmbedder;
    let fail_open = search_index(
        &db_path,
        &SearchQuery {
            query: "WAL snapshot".to_string(),
            mode: "hybrid".to_string(),
            ..Default::default()
        },
        Some(&noop),
    )
    .unwrap();
    assert!(fail_open.semantic_fallback);
    assert_eq!(fail_open.mode_applied, "bm25_fallback");
    assert_eq!(fail_open.hits[0].session_id, "s-wal-new");

    // With MockSynonymEmbedder: "credential jwt" matches OAuth step via semantic + RRF fusion
    let emb = MockSynonymEmbedder;
    let index_path = default_search_index_path(&db_path);
    let stats = build_or_refresh_search_index(&db_path, &index_path, Some(&emb), true).unwrap();
    assert!(stats.embedded_docs >= 4);

    let hyb = search_index(
        &db_path,
        &SearchQuery {
            query: "credential jwt".to_string(),
            mode: "hybrid".to_string(),
            ..Default::default()
        },
        Some(&emb),
    )
    .unwrap();
    assert!(!hyb.semantic_fallback);
    assert_eq!(hyb.mode_applied, "hybrid");
    assert_eq!(hyb.hits[0].session_id, "s-oauth");
    assert!(hyb.hits[0].semantic_score.is_some());

    // LocalHttpEmbedder rejects non-loopback SSRF URL by default
    assert!(
        LocalHttpEmbedder::new("http://example.com:11434/api/embed", "embeddinggemma").is_err()
    );
    assert!(LocalHttpEmbedder::new("http://127.0.0.1:11434/api/embed", "embeddinggemma").is_ok());
}

#[test]
fn test_aggregations_chaining_file_scoped_and_related_sessions() {
    let tmp = TempDir::new().unwrap();
    let db_path = seed_rich_corpus(tmp.path());

    // Aggregations across all matching docs
    let agg_resp = search_index(
        &db_path,
        &SearchQuery {
            query: "WAL".to_string(),
            mode: "bm25".to_string(),
            include_aggregations: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let aggs = agg_resp.aggregations.unwrap();
    assert!(aggs.total_matches >= 2);
    assert!(!aggs.by_agent.is_empty());
    assert!(!aggs.by_source.is_empty());
    assert!(!aggs.by_day.is_empty());
    assert!(!aggs.by_project.is_empty());

    // Chained search restricts hits to explicitly passed session_ids
    let chained = search_index(
        &db_path,
        &SearchQuery {
            query: "WAL".to_string(),
            mode: "bm25".to_string(),
            session_ids: Some(vec!["s-wal-old".to_string()]),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(chained.hits.iter().all(|h| h.session_id == "s-wal-old"));

    // File-scoped observed vs inferred
    let obs_file = search_index(
        &db_path,
        &SearchQuery {
            query: "check OR checkpoint OR verification".to_string(),
            mode: "bm25".to_string(),
            file_path: Some(
                "E:/Projects/agent-graph/crates/agent-graph-core/src/adapters/mod.rs".to_string(),
            ),
            include_inferred: false,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let obs_sids: HashSet<&str> = obs_file
        .hits
        .iter()
        .map(|h| h.session_id.as_str())
        .collect();
    assert!(
        !obs_sids.contains("s-oauth"),
        "inferred file touch must be excluded by default"
    );

    // Related sessions prefers shared observed files + same project + same day over unrelated
    let rel = find_related_sessions(
        &db_path,
        &RelatedSessionsQuery {
            session_id: "s-wal-new".to_string(),
            include_pruned: false,
            limit: 5,
        },
    )
    .unwrap();
    assert_eq!(rel[0].session_id, "s-wal-old");
    assert!(!rel[0].shared_files.is_empty());
    assert!(
        rel[0]
            .reasons
            .iter()
            .any(|r| r.starts_with("shared_files("))
    );
    assert!(!rel.iter().any(|r| r.session_id == "s-unrelated"));
}

#[test]
fn test_fixed_query_set_before_and_after_eval() {
    let report = run_search_eval(None, None).unwrap();
    assert_eq!(report.cases.len(), 7);
    assert!(
        report.new_engine.hit_at_1 > report.legacy_baseline.hit_at_1,
        "expected new Hit@1 ({}) > legacy ({})",
        report.new_engine.hit_at_1,
        report.legacy_baseline.hit_at_1
    );
    assert!(
        report.new_engine.recall_at_5 > report.legacy_baseline.recall_at_5,
        "expected new Recall@5 ({}) > legacy ({})",
        report.new_engine.recall_at_5,
        report.legacy_baseline.recall_at_5
    );
    assert!(
        report.new_engine.mrr > report.legacy_baseline.mrr,
        "expected new MRR ({}) > legacy ({})",
        report.new_engine.mrr,
        report.legacy_baseline.mrr
    );
    assert_eq!(report.new_engine.zero_result_rate, 0.0);
}

#[test]
fn test_codex_adapter_failed_function_call_output_found_by_failed_tools_only() {
    use agent_graph_core::TextMode;
    use agent_graph_core::adapters::parse_agent_file;

    let tmp = TempDir::new().unwrap();
    let rollout = tmp.path().join("rollout-codex-fail.jsonl");
    let padded_output = format!(
        "{}\nerror: CODEX_DEEP_FAIL_9911 verification failed\nexit code 1\n",
        "stderr line\n".repeat(260)
    );
    let lines = [
        serde_json::json!({
            "type": "session_meta",
            "timestamp": "2026-12-08T10:00:00Z",
            "ordinal": 0,
            "payload": {"session_id": "thread-codex-fail", "cwd": "E:/Projects/agent-graph", "originator": "codex"}
        }),
        serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-08T10:00:01Z",
            "ordinal": 1,
            "payload": {"type": "function_call", "name": "shell", "call_id": "call-fail-1", "arguments": "{\"command\":[\"cargo\",\"test\"]}"}
        }),
        serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-08T10:00:02Z",
            "ordinal": 2,
            "payload": {"type": "function_call_output", "call_id": "call-fail-1", "output": padded_output}
        }),
    ];
    std::fs::write(
        &rollout,
        lines
            .into_iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    let emit = parse_agent_file("codex", &rollout, TextMode::TieredRedacted).unwrap();
    let db_path = tmp.path().join("codex_fail.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let resp = search_index(
        &db_path,
        &SearchQuery {
            query: "codex_deep_fail_9911".to_string(),
            mode: "exact".to_string(),
            failed_tools_only: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(
        resp.hits.len(),
        1,
        "expected failed function_call_output step, got {resp:?}"
    );
    assert!(resp.hits[0].has_failed_tool);
    assert!(
        resp.hits[0]
            .matched_in
            .contains(&"failed_tool_output".to_string())
    );
}
