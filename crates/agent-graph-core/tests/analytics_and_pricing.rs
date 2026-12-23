use agent_graph_core::adapters::{
    AGENT_ANTIGRAVITY, AGENT_CLAUDE, AGENT_CODEX, AGENT_HERMES, parse_agent_file,
};
use agent_graph_core::analytics::{
    AnalyticsQuery, PRICING_DISCLAIMER, PricingCatalog, backfill_step_costs,
    default_pricing_cache_path, default_pricing_overrides_path, query_full_analytics,
    render_weekly_digest_markdown,
};
use agent_graph_core::host::{ConfigRootRegistry, HostContext, LocalDuckDbStore, RegisteredRoot};
use agent_graph_core::mcp_service::{AnalyticsRequest, BudgetOptions, McpService};
use agent_graph_core::model::{
    CostSource, Emit, SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow,
};
use agent_graph_core::paths::path_key;
use agent_graph_core::store::{IncrementalStreamLoader, load_full};
use chrono::{NaiveDate, Utc};
use duckdb::{AccessMode, Config, Connection};
use std::collections::BTreeSet;
use std::sync::Arc;
use tempfile::tempdir;

#[test]
fn codex_token_count_attaches_to_preceding_assistant_turn_without_double_counting() {
    let tmp = tempdir().unwrap();
    let jsonl = tmp.path().join("rollout-2026-12-08-test.jsonl");
    let lines = [
        r#"{"timestamp":"2026-12-08T10:00:00Z","type":"session_meta","payload":{"id":"cx-sess-1","cwd":"E:/Projects/demo","model":"gpt-5-codex"}}"#,
        r#"{"timestamp":"2026-12-08T10:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Check build"}]}}"#,
        r#"{"timestamp":"2026-12-08T10:00:02Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Running cargo check now."}]}}"#,
        r#"{"timestamp":"2026-12-08T10:00:03Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":1200,"output_tokens":45,"cached_input_tokens":800}}}}"#,
        r#"{"timestamp":"2026-12-08T10:00:04Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":1200,"output_tokens":45,"cached_input_tokens":800}}}}"#,
        r#"{"timestamp":"2026-12-08T10:00:05Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Second assistant response."}]}}"#,
        r#"{"timestamp":"2026-12-08T10:00:06Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":500,"output_tokens":30,"cached_input_tokens":200}}}}"#,
    ];
    std::fs::write(&jsonl, lines.join("\n")).unwrap();

    let emit = parse_agent_file(AGENT_CODEX, &jsonl, TextMode::TieredRedacted).unwrap();
    let assistant_steps: Vec<&StepRow> = emit
        .steps
        .iter()
        .filter(|s| s.role == "assistant")
        .collect();
    assert_eq!(assistant_steps.len(), 2);
    assert_eq!(assistant_steps[0].usage.unwrap().input_tokens, Some(1200));
    assert_eq!(assistant_steps[0].usage.unwrap().output_tokens, Some(45));
    assert_eq!(
        assistant_steps[0].usage.unwrap().cache_read_tokens,
        Some(800)
    );
    assert_eq!(assistant_steps[1].usage.unwrap().input_tokens, Some(500));

    // Token count rows must not keep duplicate usage once attached to the preceding assistant step.
    let token_count_steps: Vec<&StepRow> = emit
        .steps
        .iter()
        .filter(|s| s.kind.contains("token_count"))
        .collect();
    assert!(!token_count_steps.is_empty());
    assert!(token_count_steps.iter().all(|s| s.usage.is_none()));

    let total_in: i64 = emit
        .steps
        .iter()
        .filter_map(|s| s.usage.and_then(|u| u.input_tokens))
        .sum();
    assert_eq!(total_in, 1700);
}

#[test]
fn layered_pricing_resolves_all_five_layers_and_stamps_duckdb() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(out_dir.join("pricing-cache")).unwrap();

    // Layer 2: cached LiteLLM exact-id table
    let cache_path = default_pricing_cache_path(&out_dir);
    std::fs::write(
        &cache_path,
        serde_json::json!({
            "exact-cached-model": {
                "input_cost_per_token": 0.000002,
                "output_cost_per_token": 0.000010,
                "cache_creation_input_token_cost": 0.0000025,
                "cache_read_input_token_cost": 0.0000002
            },
            "gpt-5-codex": {
                "input_cost_per_token": 0.000002,
                "output_cost_per_token": 0.000010,
                "cache_read_input_token_cost": 0.0000005
            }
        })
        .to_string(),
    )
    .unwrap();

    // Layer 3: local overrides JSON
    let ov_path = default_pricing_overrides_path(&out_dir);
    std::fs::write(
        &ov_path,
        serde_json::json!({
            "custom-local-model": {
                "input_per_1m": 4.0,
                "output_per_1m": 16.0
            }
        })
        .to_string(),
    )
    .unwrap();

    let catalog = PricingCatalog::load_for_out_dir(Some(&out_dir));
    let sample_usage = TokenUsage {
        input_tokens: Some(1000),
        output_tokens: Some(500),
        cache_write_tokens: Some(200),
        cache_read_tokens: Some(400),
        ..Default::default()
    };

    // 1. Local zero-rated runtime
    let r1 = catalog.resolve_cost(Some("ollama/qwen3-coder"), AGENT_HERMES, &sample_usage);
    assert_eq!(r1.cost_source, Some(CostSource::LocalZeroRated));
    assert_eq!(r1.cost_usd, Some(0.0));

    // 2. LiteLLM exact-id match (with OpenAI inclusive cache_read subtraction check)
    let codex_usage = TokenUsage {
        input_tokens: Some(1000),
        output_tokens: Some(100),
        cache_write_tokens: None,
        cache_read_tokens: Some(400),
        ..Default::default()
    };
    let r2 = catalog.resolve_cost(Some("gpt-5-codex"), AGENT_CODEX, &codex_usage);
    assert_eq!(r2.cost_source, Some(CostSource::LitellmExact));
    // uncached = 600 * 2e-6 = 0.0012; cache_read = 400 * 0.5e-6 = 0.0002; out = 100 * 10e-6 = 0.0010 => 0.0024
    assert!((r2.cost_usd.unwrap() - 0.0024).abs() < 1e-9);

    // 3. Local overrides
    let r3 = catalog.resolve_cost(Some("custom-local-model"), AGENT_CLAUDE, &sample_usage);
    assert_eq!(r3.cost_source, Some(CostSource::LocalOverride));
    assert!(r3.cost_usd.unwrap() > 0.0);

    // 4. Static model-family fallback
    let r4 = catalog.resolve_cost(
        Some("claude-sonnet-4-5-20250929"),
        AGENT_CLAUDE,
        &sample_usage,
    );
    assert_eq!(r4.cost_source, Some(CostSource::FamilyFallback));
    assert!(r4.cost_usd.unwrap() > 0.0);

    // 5. Unknown model stays visibly unpriced (NULL, never 0.0)
    let r5 = catalog.resolve_cost(Some("brand-new-mystery-9b"), AGENT_HERMES, &sample_usage);
    assert_eq!(r5.cost_source, Some(CostSource::Unpriced));
    assert_eq!(r5.cost_usd, None);

    // Load into DuckDB without pre-stamping and verify load_full stamps all columns cleanly
    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "s-price-1".to_string(),
                thread_id: None,
                agent: AGENT_CODEX.to_string(),
                source_path: "/tmp/p1.jsonl".to_string(),
                title: Some("Codex priced".to_string()),
                started_at: Some(now),
                ended_at: Some(now),
                project: None,
                project_key: None,
                git_branch: None,
                model: Some("gpt-5-codex".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "s-unpriced".to_string(),
                thread_id: None,
                agent: AGENT_HERMES.to_string(),
                source_path: "/tmp/p2.db".to_string(),
                title: Some("Unknown model".to_string()),
                started_at: Some(now),
                ended_at: Some(now),
                project: None,
                project_key: None,
                git_branch: None,
                model: Some("future-unlisted-model".to_string()),
                parent_session_id: None,
                is_subagent: false,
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
                step_id: "st-p1".to_string(),
                session_id: "s-price-1".to_string(),
                agent: AGENT_CODEX.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(now),
                text_len: 4,
                text: Some("done".to_string()),
                usage: Some(codex_usage),
            },
            StepRow {
                model: None,
                step_id: "st-p2".to_string(),
                session_id: "s-unpriced".to_string(),
                agent: AGENT_HERMES.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(now),
                text_len: 4,
                text: Some("done".to_string()),
                usage: Some(sample_usage),
            },
        ],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    {
        let ro = Connection::open_with_flags(
            &db_path,
            Config::default().access_mode(AccessMode::ReadOnly).unwrap(),
        )
        .unwrap();
        let (c1, s1): (Option<f64>, Option<String>) = ro
            .query_row(
                "SELECT cost_usd, cost_source FROM steps WHERE step_id = 'st-p1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!((c1.unwrap() - 0.0024).abs() < 1e-9);
        assert_eq!(s1.as_deref(), Some("litellm_exact"));

        let (c2, s2): (Option<f64>, Option<String>) = ro
            .query_row(
                "SELECT cost_usd, cost_source FROM steps WHERE step_id = 'st-p2'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(c2, None);
        assert_eq!(s2.as_deref(), Some("unpriced"));
    }

    // Add override later and verify backfill updates ONLY the unpriced row cleanly
    std::fs::write(
        &ov_path,
        serde_json::json!({
            "future-unlisted-model": {
                "input_per_1m": 1.0,
                "output_per_1m": 2.0
            }
        })
        .to_string(),
    )
    .unwrap();
    let bf = backfill_step_costs(&db_path, Some(&out_dir)).unwrap();
    assert_eq!(bf.updated_steps, 1);
    assert_eq!(bf.still_unpriced_steps, 0);
}

#[test]
fn scorecard_reports_na_with_reasons_and_digest_and_mcp_analytics() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_allowed = tmp.path().join("allowed_repo");
    let repo_denied = tmp.path().join("denied_repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_allowed).unwrap();
    std::fs::create_dir_all(&repo_denied).unwrap();

    let allowed_str = repo_allowed.display().to_string().replace('\\', "/");
    let denied_str = repo_denied.display().to_string().replace('\\', "/");

    let ts_day = NaiveDate::from_ymd_opt(2026, 12, 7)
        .unwrap()
        .and_hms_opt(14, 0, 0)
        .unwrap();

    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "s-claude-main".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/c1.jsonl".to_string(),
                title: Some("Claude feature".to_string()),
                started_at: Some(ts_day),
                ended_at: Some(ts_day),
                project: Some(allowed_str.clone()),
                project_key: Some(path_key(&allowed_str)),
                git_branch: Some("main".to_string()),
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 2,
                n_tool_calls: 3,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "s-claude-sub".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/c1_sub.jsonl".to_string(),
                title: Some("Subagent".to_string()),
                started_at: Some(ts_day),
                ended_at: Some(ts_day),
                project: Some(allowed_str.clone()),
                project_key: Some(path_key(&allowed_str)),
                git_branch: Some("main".to_string()),
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: Some("s-claude-main".to_string()),
                is_subagent: true,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "s-antigrav".to_string(),
                thread_id: None,
                agent: AGENT_ANTIGRAVITY.to_string(),
                source_path: "/tmp/ag.json".to_string(),
                title: Some("Antigravity session".to_string()),
                started_at: Some(ts_day),
                ended_at: Some(ts_day),
                project: Some(allowed_str.clone()),
                project_key: Some(path_key(&allowed_str)),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("pc-desktop".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "s-denied".to_string(),
                thread_id: None,
                agent: AGENT_CODEX.to_string(),
                source_path: "/tmp/denied.jsonl".to_string(),
                title: Some("Denied secret repo".to_string()),
                started_at: Some(ts_day),
                ended_at: Some(ts_day),
                project: Some(denied_str.clone()),
                project_key: Some(path_key(&denied_str)),
                git_branch: None,
                model: Some("gpt-5-codex".to_string()),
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
                step_id: "st-c1".to_string(),
                session_id: "s-claude-main".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day),
                text_len: 30,
                text: Some("[Request interrupted by user]".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-c2".to_string(),
                session_id: "s-claude-main".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: Some("st-c1".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day),
                text_len: 42,
                text: Some("RAW_TEXT_DO_NOT_LEAK_IN_INCIDENTS completed".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(1000),
                    output_tokens: Some(250),
                    cache_write_tokens: Some(500),
                    cache_read_tokens: Some(4500),
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
                step_id: "st-ag1".to_string(),
                session_id: "s-antigrav".to_string(),
                agent: AGENT_ANTIGRAVITY.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day),
                text_len: 10,
                text: Some("ag reply".to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: "st-denied-1".to_string(),
                session_id: "s-denied".to_string(),
                agent: AGENT_CODEX.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day),
                text_len: 10,
                text: Some("denied".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(9000),
                    output_tokens: Some(1000),
                    cache_write_tokens: None,
                    cache_read_tokens: None,
                    ..Default::default()
                }),
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-1".to_string(),
                native_call_id: None,
                step_id: "st-c2".to_string(),
                session_id: "s-claude-main".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "mcp".to_string(),
                raw_tool: "mcp__github__search_issues".to_string(),
                ts: Some(ts_day),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some("{\"q\":\"bug\"}".to_string()),
            },
            ToolCallRow {
                call_id: "tc-2".to_string(),
                native_call_id: None,
                step_id: "st-c2".to_string(),
                session_id: "s-claude-main".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "shell".to_string(),
                raw_tool: "Bash".to_string(),
                ts: Some(ts_day),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: Some("cargo test SECRET_RAW_ARG_TEXT".to_string()),
            },
            ToolCallRow {
                call_id: "tc-3".to_string(),
                native_call_id: None,
                step_id: "st-c2".to_string(),
                session_id: "s-claude-main".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "skill".to_string(),
                raw_tool: "Skill".to_string(),
                ts: Some(ts_day),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some("{\"skill\":\"rust-pro\"}".to_string()),
            },
            ToolCallRow {
                call_id: "tc-denied".to_string(),
                native_call_id: None,
                step_id: "st-denied-1".to_string(),
                session_id: "s-denied".to_string(),
                agent: AGENT_CODEX.to_string(),
                tool_class: "mcp".to_string(),
                raw_tool: "mcp__secret__denied_tool".to_string(),
                ts: Some(ts_day),
                ok: Some(false),
                nested: false,
                arg_digest: None,
                arg_preview: None,
            },
        ],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    // Direct analytics query across full corpus
    let full = query_full_analytics(&db_path, &AnalyticsQuery::default()).unwrap();
    assert_eq!(full.pricing_note, PRICING_DISCLAIMER);

    let ag_card = full
        .scorecard
        .iter()
        .find(|r| r.agent == AGENT_ANTIGRAVITY)
        .unwrap();
    // Antigravity without tokens or tool calls must report `Na` with explicit reason, never `0`
    assert!(ag_card.total_tokens.is_na());
    assert!(ag_card.cache_hit_ratio.is_na());
    assert!(ag_card.tool_error_rate.is_na());
    assert!(ag_card.list_price_cost_usd.is_na());

    let cl_card = full
        .scorecard
        .iter()
        .find(|r| r.agent == AGENT_CLAUDE)
        .unwrap();
    assert_eq!(cl_card.interrupts.as_value(), Some(&1));
    assert!((cl_card.subagent_usage_rate.as_value().unwrap() - 0.5).abs() < 1e-6);
    assert!(*cl_card.cache_hit_ratio.as_value().unwrap() > 0.7);
    assert!(*cl_card.list_price_cost_usd.as_value().unwrap() > 0.0);

    // Incidents must contain metadata categories ONLY, zero raw step text or arg_preview
    let inc_json = serde_json::to_string(&full.incidents).unwrap();
    assert!(!inc_json.contains("RAW_TEXT_DO_NOT_LEAK_IN_INCIDENTS"));
    assert!(!inc_json.contains("SECRET_RAW_ARG_TEXT"));
    assert!(
        full.incidents
            .iter()
            .any(|i| i.category == "shell_command_failed")
    );

    // Weekly digest Markdown renders disclaimer, n/a labels, MCP usage & incidents
    let md = render_weekly_digest_markdown(&full, 7);
    assert!(md.contains("List-price estimates only"));
    assert!(md.contains("n/a ("));
    assert!(md.contains("mcp__github__search_issues") || md.contains("search_issues"));
    assert!(md.contains("shell_command_failed"));

    // MCP get_analytics must strictly respect authorized root scoping (no denied_repo leakage!)
    let mut ctx = HostContext::standalone(&out_dir).unwrap();
    ctx.store = Arc::new(LocalDuckDbStore::new(db_path));
    ctx.roots = Arc::new(ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "allowed".to_string(),
        path: allowed_str,
        label: None,
        allow_subjects: Vec::new(),
        allow_inferred: true,
    }]));
    let svc = McpService::new(ctx, Some(out_dir));
    let resp = svc.get_analytics(&AnalyticsRequest {
        credential: None,
        root_id: Some("allowed".to_string()),
        agent: None,
        source_id: None,
        include_pruned: false,
        since: None,
        until: None,
        budget: BudgetOptions::default(),
    });
    assert!(resp.ok, "error: {:?}", resp.error);
    let data = resp.data.as_ref().unwrap();
    assert_eq!(data["pricing_note"], PRICING_DISCLAIMER);
    assert_eq!(data["tokens"]["input_tokens"], 1000);
    assert_eq!(data["skill_counts"][0]["skill"], "rust-pro");
    let resp_str = serde_json::to_string(&data).unwrap();
    assert!(!resp_str.contains("denied_tool"));
    assert!(!resp_str.contains("9000"));
}

#[test]
fn codex_tool_only_turn_retains_tokens_without_double_counting_duplicates() {
    let tmp = tempdir().unwrap();
    let jsonl = tmp.path().join("rollout-tool-only.jsonl");
    let lines = [
        r#"{"timestamp":"2026-12-08T10:00:00Z","type":"session_meta","payload":{"id":"cx-tool-1","cwd":"E:/Projects/demo","model":"gpt-5.1-codex-mini"}}"#,
        r#"{"timestamp":"2026-12-08T10:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Run tests"}]}}"#,
        r#"{"timestamp":"2026-12-08T10:00:02Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Sure, running."}]}}"#,
        r#"{"timestamp":"2026-12-08T10:00:03Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":1000,"output_tokens":40,"cached_input_tokens":600},"total_token_usage":{"input_tokens":1000,"output_tokens":40,"cached_input_tokens":600}}}}"#,
        r#"{"timestamp":"2026-12-08T10:00:04Z","type":"response_item","payload":{"type":"custom_tool_call","call_id":"c1","name":"shell","input":"cargo test"}}"#,
        r#"{"timestamp":"2026-12-08T10:00:05Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":1500,"output_tokens":60,"cached_input_tokens":1200},"total_token_usage":{"input_tokens":2500,"output_tokens":100,"cached_input_tokens":1800}}}}"#,
        r#"{"timestamp":"2026-12-08T10:00:06Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":1500,"output_tokens":60,"cached_input_tokens":1200},"total_token_usage":{"input_tokens":2500,"output_tokens":100,"cached_input_tokens":1800}}}}"#,
    ];
    std::fs::write(&jsonl, lines.join("\n")).unwrap();

    let emit = parse_agent_file(AGENT_CODEX, &jsonl, TextMode::TieredRedacted).unwrap();
    let total_in: i64 = emit
        .steps
        .iter()
        .filter_map(|s| s.usage.as_ref().and_then(|u| u.input_tokens))
        .sum();
    let total_out: i64 = emit
        .steps
        .iter()
        .filter_map(|s| s.usage.as_ref().and_then(|u| u.output_tokens))
        .sum();
    assert_eq!(total_in, 2500);
    assert_eq!(total_out, 100);
}

#[test]
fn codex_mini_fallback_rate_precedes_gpt5_and_normalized_cache_avoids_double_count() {
    let tmp = tempdir().unwrap();
    let cat = PricingCatalog::load_for_out_dir(Some(tmp.path()));

    // gpt-5.1-codex-mini must resolve to codex-mini pricing ($1.50/M in, $0.375/M cached, $6/M out),
    // not gpt-5 pricing ($1.25/M in, $10/M out).
    let res = cat.resolve_cost(
        Some("gpt-5.1-codex-mini"),
        AGENT_CODEX,
        &TokenUsage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(1_000_000),
            cache_write_tokens: None,
            cache_read_tokens: Some(0),
            ..Default::default()
        },
    );
    assert_eq!(res.cost_source, Some(CostSource::FamilyFallback));
    assert!((res.cost_usd.unwrap() - 7.50).abs() < 1e-6);

    // Mixed dataset: Codex (inclusive input=1000, cached_read=800, out=100 => norm total=1100, denom=1000)
    // + Claude (non-inclusive input=200, cw=100, cr=700, out=50 => norm total=1050, denom=1000).
    let ts_day = NaiveDate::from_ymd_opt(2026, 12, 8)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    let db_path = tmp.path().join("norm.duckdb");
    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "cx-norm".to_string(),
                thread_id: None,
                agent: AGENT_CODEX.to_string(),
                source_path: "/tmp/cx.jsonl".to_string(),
                title: None,
                started_at: Some(ts_day),
                ended_at: Some(ts_day),
                project: Some("/tmp/demo".to_string()),
                project_key: Some(path_key("/tmp/demo")),
                git_branch: None,
                model: Some("gpt-5.1-codex-mini".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            },
            SessionRow {
                session_id: "cl-norm".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/cl.jsonl".to_string(),
                title: None,
                started_at: Some(ts_day),
                ended_at: Some(ts_day),
                project: Some("/tmp/demo".to_string()),
                project_key: Some(path_key("/tmp/demo")),
                git_branch: None,
                model: Some("claude-sonnet-4-5".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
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
                step_id: "cx-s1".to_string(),
                session_id: "cx-norm".to_string(),
                agent: AGENT_CODEX.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day),
                text_len: 4,
                text: Some("done".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(1000),
                    output_tokens: Some(100),
                    cache_write_tokens: None,
                    cache_read_tokens: Some(800),
                    ..Default::default()
                }),
            },
            StepRow {
                model: None,
                step_id: "cl-s1".to_string(),
                session_id: "cl-norm".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(ts_day),
                text_len: 4,
                text: Some("okay".to_string()),
                usage: Some(TokenUsage {
                    input_tokens: Some(200),
                    output_tokens: Some(50),
                    cache_write_tokens: Some(100),
                    cache_read_tokens: Some(700),
                    ..Default::default()
                }),
            },
        ],
        ..Default::default()
    };
    load_full(&db_path, &[emit], false).unwrap();

    let report = query_full_analytics(&db_path, &AnalyticsQuery::default()).unwrap();
    let cx = report
        .scorecard
        .iter()
        .find(|r| r.agent == AGENT_CODEX)
        .unwrap();
    // Codex total_tokens = 1000 (inp.max(800)) + 100 (out) = 1100, NOT 1900.
    assert_eq!(cx.total_tokens.as_value(), Some(&1100));
    assert!((*cx.cache_hit_ratio.as_value().unwrap() - 0.80).abs() < 1e-6);

    // Mixed overall cache ratio = (800 + 700) / (1000 + 1000) = 0.75 (NOT 1500/2800!).
    assert!((*report.cache_hit.overall.as_value().unwrap() - 0.75).abs() < 1e-6);
}

#[test]
fn incremental_replace_clears_stale_session_model_when_replaced_without_model() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("inc_model.duckdb");
    let ts_day = NaiveDate::from_ymd_opt(2026, 12, 8)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();

    let first = Emit {
        sessions: vec![SessionRow {
            session_id: "s-mod".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/mod.jsonl".to_string(),
            title: None,
            started_at: Some(ts_day),
            ended_at: Some(ts_day),
            project: None,
            project_key: None,
            git_branch: None,
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: None,
            source_kind: None,
            workspace_original: None,
        }],
        steps: vec![StepRow {
            model: None,
            step_id: "s-mod:0".to_string(),
            session_id: "s-mod".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "assistant".to_string(),
            kind: "message".to_string(),
            ts: Some(ts_day),
            text_len: 2,
            text: Some("hi".to_string()),
            usage: Some(TokenUsage {
                input_tokens: Some(100),
                output_tokens: Some(10),
                ..Default::default()
            }),
        }],
        ..Default::default()
    };
    load_full(&db_path, &[first], false).unwrap();

    let second = Emit {
        sessions: vec![SessionRow {
            session_id: "s-mod".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/mod.jsonl".to_string(),
            title: None,
            started_at: Some(ts_day),
            ended_at: Some(ts_day),
            project: None,
            project_key: None,
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 1,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: None,
            source_kind: None,
            workspace_original: None,
        }],
        steps: vec![StepRow {
            model: None,
            step_id: "s-mod:0".to_string(),
            session_id: "s-mod".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: None,
            replay: false,
            role: "assistant".to_string(),
            kind: "message".to_string(),
            ts: Some(ts_day),
            text_len: 2,
            text: Some("hi".to_string()),
            usage: Some(TokenUsage {
                input_tokens: Some(100),
                output_tokens: Some(10),
                ..Default::default()
            }),
        }],
        ..Default::default()
    };

    let mut stale = BTreeSet::new();
    stale.insert("s-mod".to_string());
    let mut loader = IncrementalStreamLoader::new(&db_path, false).unwrap();
    loader.replace_batch(&[second], &stale).unwrap();
    loader.finish(&[], &[]).unwrap();

    let ro = Connection::open_with_flags(
        &db_path,
        Config::default().access_mode(AccessMode::ReadOnly).unwrap(),
    )
    .unwrap();
    let src: Option<String> = ro
        .query_row(
            "SELECT cost_source FROM steps WHERE step_id = 's-mod:0'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(src.as_deref(), Some("unpriced"));
}

fn mixed_model_emit(
    agent: &str,
    session_model: &str,
    steps: &[(Option<&str>, TokenUsage)],
) -> Emit {
    let ts = NaiveDate::from_ymd_opt(2026, 12, 22)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    let sid = format!("{agent}-mixed");
    Emit {
        sessions: vec![SessionRow {
            session_id: sid.clone(),
            thread_id: None,
            agent: agent.to_string(),
            source_path: "/tmp/mixed.db".to_string(),
            title: None,
            started_at: Some(ts),
            ended_at: Some(ts),
            project: Some("/tmp/demo".to_string()),
            project_key: Some(path_key("/tmp/demo")),
            git_branch: None,
            model: Some(session_model.to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: steps.len() as i64,
            n_tool_calls: 0,
            cli_version: None,
            source_pruned: false,
            source_id: None,
            source_kind: None,
            workspace_original: None,
        }],
        steps: steps
            .iter()
            .enumerate()
            .map(|(i, (model, usage))| StepRow {
                model: model.map(ToString::to_string),
                step_id: format!("{sid}:{i}"),
                session_id: sid.clone(),
                agent: agent.to_string(),
                seq: i as i64,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: format!("{agent}/assistant"),
                ts: Some(ts),
                text_len: 0,
                text: None,
                usage: Some(*usage),
            })
            .collect(),
        ..Default::default()
    }
}

fn million_each() -> TokenUsage {
    TokenUsage {
        input_tokens: Some(1_000_000),
        output_tokens: Some(1_000_000),
        cache_write_tokens: None,
        cache_read_tokens: Some(0),
        ..Default::default()
    }
}

#[test]
fn a_steps_own_model_prices_it_before_the_sessions_model() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    // The session's model is priced; the third step's own model is not, so a path that
    // fell back to the session's model would price it.
    let emit = mixed_model_emit(
        "opencode",
        "gpt-5.1-codex-mini",
        &[
            (None, million_each()),
            (Some("ollama/qwen3-coder"), million_each()),
            (Some("future-unlisted-model"), million_each()),
        ],
    );

    // stamp_emit, the write-time pricer.
    let mut stamped = emit.clone();
    PricingCatalog::load_for_out_dir(Some(&out_dir)).stamp_emit(&mut stamped, &Default::default());
    let sources: Vec<Option<CostSource>> = stamped
        .steps
        .iter()
        .map(|s| s.usage.as_ref().unwrap().cost_source)
        .collect();
    assert_eq!(sources[0], Some(CostSource::FamilyFallback));
    assert_eq!(sources[1], Some(CostSource::LocalZeroRated));
    assert_eq!(sources[2], Some(CostSource::Unpriced));

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();
    let read_steps = || -> Vec<(Option<String>, Option<String>, Option<f64>)> {
        let con = Connection::open(&db_path).unwrap();
        let mut stmt = con
            .prepare("SELECT model, cost_source, cost_usd FROM steps ORDER BY seq")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let rows = read_steps();
    // The first step falls back to the session's model; the others are priced at their own.
    assert_eq!(rows[0].0, None);
    assert_eq!(rows[0].1.as_deref(), Some("family_fallback"));
    assert!((rows[0].2.unwrap() - 7.50).abs() < 1e-6);
    assert_eq!(rows[1].0.as_deref(), Some("ollama/qwen3-coder"));
    assert_eq!(rows[1].1.as_deref(), Some("local_zero_rated"));
    assert_eq!(rows[1].2, Some(0.0));
    assert_eq!(rows[2].0.as_deref(), Some("future-unlisted-model"));
    assert_eq!(rows[2].1.as_deref(), Some("unpriced"));
    assert_eq!(rows[2].2, None);

    // The analytics rollup names the step's own model as the unpriced one.
    let report = query_full_analytics(&db_path, &AnalyticsQuery::default()).unwrap();
    let unpriced: Vec<&str> = report
        .cost_summary
        .unpriced_models
        .iter()
        .map(|m| m.model.as_str())
        .collect();
    assert_eq!(unpriced, ["future-unlisted-model"]);

    // Backfill prices it from the step's model once an override exists, not from the
    // session's model (which would give 7.50).
    std::fs::write(
        default_pricing_overrides_path(&out_dir),
        serde_json::json!({
            "future-unlisted-model": { "input_per_1m": 1.0, "output_per_1m": 2.0 }
        })
        .to_string(),
    )
    .unwrap();
    let bf = backfill_step_costs(&db_path, Some(&out_dir)).unwrap();
    assert_eq!(bf.updated_steps, 1);
    let rows = read_steps();
    assert!((rows[2].2.unwrap() - 3.0).abs() < 1e-6);
    assert!((rows[0].2.unwrap() - 7.50).abs() < 1e-6);
}

#[test]
fn a_steps_own_model_sets_its_cache_rule_in_the_rollup() {
    let tmp = tempdir().unwrap();
    // A Claude session whose step ran on a GPT model: GPT input already includes the
    // cached tokens, so the step counts 1000 prompt tokens, not 1000 + 800.
    let usage = TokenUsage {
        input_tokens: Some(1_000),
        output_tokens: Some(0),
        cache_write_tokens: None,
        cache_read_tokens: Some(800),
        ..Default::default()
    };
    let emit = mixed_model_emit(
        "opencode",
        "anthropic/claude-sonnet-4-5",
        &[(Some("openai/gpt-5"), usage)],
    );
    let db_path = tmp.path().join("cache.duckdb");
    load_full(&db_path, &[emit], false).unwrap();
    let report = query_full_analytics(&db_path, &AnalyticsQuery::default()).unwrap();
    let card = report
        .scorecard
        .iter()
        .find(|c| c.agent == "opencode")
        .unwrap();
    assert_eq!(card.total_tokens.as_value(), Some(&1_000));
    // The session's own cache ratio uses the step's rule too: 800 / 1000, not 800 / 1800.
    let ratio = *report.cache_hit.top_sessions[0]
        .cache_hit_ratio
        .as_value()
        .unwrap();
    assert!((ratio - 0.8).abs() < 1e-9, "session cache ratio {ratio}");
}
