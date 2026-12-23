//! Reading the store: session slices, card touches, stats, JSON exports, the search index, search and related sessions.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct SessionSliceArgs {
    #[arg(long)]
    pub(crate) session_id: String,
    #[arg(long)]
    pub(crate) tail: Option<usize>,
    #[arg(long)]
    pub(crate) around: Option<i64>,
    #[arg(long)]
    pub(crate) start_seq: Option<i64>,
    #[arg(long)]
    pub(crate) limit: Option<usize>,
    #[arg(long)]
    pub(crate) max_tokens: Option<usize>,
    #[arg(long)]
    pub(crate) root_id: Option<String>,
    #[arg(long)]
    pub(crate) roots_config: Option<PathBuf>,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long, default_value = "full")]
    pub(crate) redaction: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CardTouchesArgs {
    /// The card ID as the board shows it.
    #[arg(long)]
    pub(crate) card: String,
    /// Only sessions linked through this board.
    #[arg(long)]
    pub(crate) board: Option<String>,
    /// The most sessions to read, 1 to 100.
    #[arg(long)]
    pub(crate) limit: Option<usize>,
    /// The response's token budget; cut lists are flagged in meta.truncated.
    #[arg(long, default_value_t = agent_graph_core::mcp_service::MAX_MAX_TOKENS)]
    pub(crate) max_tokens: usize,
    #[arg(long)]
    pub(crate) root_id: Option<String>,
    #[arg(long)]
    pub(crate) roots_config: Option<PathBuf>,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct StatsArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) by_source: bool,
    #[arg(long)]
    pub(crate) timeline: bool,
    #[arg(long)]
    pub(crate) source: Option<String>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct FileHistoryJsonArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) path: String,
    #[arg(long)]
    pub(crate) include_inferred: bool,
    #[arg(long, default_value = "50")]
    pub(crate) limit: usize,
}

#[derive(Debug, Args)]
pub(crate) struct SessionsJsonArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) project_prefix: Option<String>,
    #[arg(long)]
    pub(crate) agent: Option<String>,
    #[arg(long)]
    pub(crate) include_subagents: bool,
    #[arg(long)]
    pub(crate) include_pruned: bool,
    #[arg(long, default_value = "50")]
    pub(crate) limit: usize,
    #[arg(long, default_value = "0")]
    pub(crate) offset: usize,
}

#[derive(Debug, Args)]
pub(crate) struct IndexArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) force: bool,
    #[arg(long)]
    pub(crate) embed: bool,
    #[arg(long)]
    pub(crate) embed_url: Option<String>,
    #[arg(long, default_value = "embeddinggemma")]
    pub(crate) embed_model: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SearchCliArgs {
    pub(crate) query: String,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long, default_value = "hybrid")]
    pub(crate) mode: String,
    #[arg(long, default_value = "all")]
    pub(crate) content: String,
    #[arg(long)]
    pub(crate) rank_by: Option<String>,
    #[arg(long)]
    pub(crate) agent: Option<String>,
    #[arg(long)]
    pub(crate) source: Option<String>,
    #[arg(long)]
    pub(crate) role: Option<String>,
    #[arg(long)]
    pub(crate) session_id: Option<String>,
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    pub(crate) session_ids: Option<Vec<String>>,
    #[arg(long)]
    pub(crate) chain_query: Option<String>,
    #[arg(long)]
    pub(crate) file: Option<String>,
    #[arg(long)]
    pub(crate) include_inferred: bool,
    #[arg(long)]
    pub(crate) failed_tools_only: bool,
    #[arg(long)]
    pub(crate) case_sensitive: bool,
    #[arg(long)]
    pub(crate) include_pruned: bool,
    #[arg(long)]
    pub(crate) project_prefix: Option<String>,
    #[arg(long, default_value = "20")]
    pub(crate) limit: usize,
    #[arg(long, default_value = "0")]
    pub(crate) offset: usize,
    #[arg(long)]
    pub(crate) aggregations: bool,
    #[arg(long)]
    pub(crate) embed_url: Option<String>,
    #[arg(long, default_value = "embeddinggemma")]
    pub(crate) embed_model: String,
    #[arg(long)]
    pub(crate) stale_refresh: bool,
    #[arg(long)]
    pub(crate) stale_max_age_secs: Option<u64>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct RelatedArgs {
    #[arg(long)]
    pub(crate) session_id: String,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) include_pruned: bool,
    #[arg(long, default_value = "10")]
    pub(crate) limit: usize,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SearchEvalArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) live: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

/// The `card_touches` tool from the command line, with the same root
/// checks: a session outside every registered root is never read.
pub(crate) fn run_card_touches(args: CardTouchesArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let mut ctx = HostContext::standalone(&out_dir)?;
    if let Some(ref cfg) = args.roots_config {
        ctx = ctx.with_roots(std::sync::Arc::new(ConfigRootRegistry::load_or_empty(cfg)?));
    }
    let svc = McpService::new(ctx, Some(out_dir));
    let resp = svc.card_touches(&CardTouchesRequest {
        credential: None,
        root_id: args.root_id,
        card: args.card,
        board: args.board,
        limit: args.limit,
        budget: BudgetOptions {
            max_tokens: Some(args.max_tokens),
            fields: None,
        },
    });
    println!("{}", serde_json::to_string(&resp)?);
    Ok(if resp.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub(crate) fn run_session_slice(args: SessionSliceArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let slice_redaction = RedactionMode::parse(&args.redaction).map_err(anyhow::Error::msg)?;
    let mut ctx = HostContext::standalone(&out_dir)?;
    ctx = match slice_redaction {
        RedactionMode::Full => ctx.with_redactor(std::sync::Arc::new(BuiltinRedactionPolicy)),
        RedactionMode::Off => ctx.with_redactor(std::sync::Arc::new(NoopRedactionPolicy)),
    };

    let roots_file = args
        .roots_config
        .clone()
        .unwrap_or_else(|| out_dir.join("roots.json"));
    if let Some(ref cfg) = args.roots_config {
        ctx = ctx.with_roots(std::sync::Arc::new(ConfigRootRegistry::load_or_empty(cfg)?));
    } else if !roots_file.exists()
        && args.root_id.is_none()
        && let Ok(Some(sess)) = ctx.store.get_session(&args.session_id)
        && let Some(project) = sess.project
    {
        // Local CLI convenience fallback when no roots.json exists yet.
        let root = RegisteredRoot {
            id: "local-session".to_string(),
            path: project,
            label: Some("local CLI fallback".to_string()),
            allow_subjects: Vec::new(),
            allow_inferred: true,
        };
        ctx = ctx.with_roots(std::sync::Arc::new(ConfigRootRegistry::from_roots(vec![
            root,
        ])));
    }

    let svc = McpService::new(ctx, Some(out_dir));
    let resp = svc.get_session(&GetSessionRequest {
        credential: None,
        root_id: args.root_id,
        session_id: args.session_id,
        start_seq: args.start_seq,
        around_step: args.around,
        tail: args.tail,
        limit: args.limit,
        max_tool_chars: None,
        include_markdown: Some(true),
        budget: BudgetOptions {
            max_tokens: args.max_tokens,
            fields: None,
        },
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(if resp.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }

    if !resp.ok {
        if let Some(err) = resp.error {
            eprintln!("error [{}]: {}", err.kind, err.message);
            if let Some(hint) = err.hint {
                eprintln!("hint: {hint}");
            }
        }
        return Ok(ExitCode::from(1));
    }

    if let Some(md) = resp
        .data
        .as_ref()
        .and_then(|d| d.get("markdown"))
        .and_then(|v| v.as_str())
    {
        println!("{md}");
    }
    if resp.meta.truncated {
        tracing::info!(
            "(truncated to ~{} tokens; fields={:?})",
            resp.meta.estimated_tokens,
            resp.meta.truncated_fields
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_stats(args: StatsArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let show_timeline = args.timeline;
    let _ = args.by_source;
    let report = read_source_stats(&db_path, args.source.as_deref(), show_timeline)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("Sources ({}):", db_path.display());
    if report.by_source.is_empty() {
        println!("  (none)");
    } else {
        for r in &report.by_source {
            println!(
                "  {:<14} kind={:<7} sessions={:>5} steps={:>7} calls={:>6} agents=[{}] last={}",
                r.source_id,
                r.source_kind,
                r.sessions,
                r.steps,
                r.tool_calls,
                r.agents.join(","),
                r.last_at.as_deref().unwrap_or("-")
            );
        }
    }
    if show_timeline {
        println!("\nTimeline by source:");
        for t in &report.timeline {
            println!(
                "  {}  {:<14} sessions={:>4} steps={:>6} calls={:>5}",
                t.day, t.source_id, t.sessions, t.steps, t.tool_calls
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_file_history_json(args: FileHistoryJsonArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let store = LocalDuckDbStore::new(db_path);
    let norm = normalize_path(Some(&args.path)).unwrap_or(args.path);
    let touches = store.file_history(&FileHistoryQuery {
        path_key: path_key(&norm),
        observed_only: !args.include_inferred,
        agent: None,
        source_id: None,
        limit: args.limit,
    })?;
    println!("{}", serde_json::to_string(&touches)?);
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_sessions_json(args: SessionsJsonArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let store = LocalDuckDbStore::new(db_path);
    let sessions = store.list_sessions(&SessionFilter {
        project_prefix: args.project_prefix,
        agent: args.agent,
        source_id: None,
        include_subagents: args.include_subagents,
        include_pruned: args.include_pruned,
        limit: args.limit,
        offset: args.offset,
    })?;
    println!("{}", serde_json::to_string(&sessions)?);
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn resolve_cli_embedder(
    embed: bool,
    embed_url: Option<String>,
    embed_model: String,
) -> anyhow::Result<Box<dyn Embedder>> {
    let url = embed_url
        .or_else(|| {
            std::env::var("AGENT_GRAPH_EMBED_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| embed.then(|| "http://127.0.0.1:11434/api/embed".to_string()));
    if let Some(u) = url {
        Ok(Box::new(LocalHttpEmbedder::new(u, embed_model)?))
    } else {
        Ok(Box::new(NoopEmbedder))
    }
}

pub(crate) fn run_index(args: IndexArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let index_path = default_search_index_path(&db_path);
    let embedder = resolve_cli_embedder(args.embed, args.embed_url, args.embed_model)?;
    let stats = build_or_refresh_search_index(&db_path, &index_path, Some(&*embedder), args.force)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&stats)?);
    } else {
        println!(
            "Search index ({}): docs={}, sessions={}, file_links={}, embedded={}, model={}, dim={}, reused={}, computed={}, model_changed={}, ms={}",
            if stats.rebuilt {
                "rebuilt"
            } else {
                "up-to-date"
            },
            stats.docs,
            stats.sessions,
            stats.file_links,
            stats.embedded_docs,
            stats.embedder_model,
            stats.embedder_dim,
            stats.embeddings_reused,
            stats.embeddings_computed,
            stats.embedder_model_changed,
            stats.duration_ms
        );
        println!("  path: {}", stats.index_path.display());
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_cli_search(args: SearchCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let embedder = resolve_cli_embedder(false, args.embed_url, args.embed_model)?;

    if args.stale_refresh {
        let threshold = args.stale_max_age_secs.unwrap_or_else(|| {
            load_ops_config(&out_dir)
                .map_or(DEFAULT_STALE_THRESHOLD_SECS, |c| c.stale_threshold_secs())
        });
        let outcome = maybe_spawn_stale_refresh(&out_dir, threshold, None);
        if outcome.spawned && !args.json {
            tracing::info!("note: {}", outcome.reason);
        }
    }

    let chained_ids = if let Some(ref cq) = args.chain_query {
        let first = search_index(
            &db_path,
            &SearchQuery {
                query: cq.clone(),
                mode: "bm25".to_string(),
                include_pruned: args.include_pruned,
                include_aggregations: false,
                limit: 500,
                ..Default::default()
            },
            Some(&*embedder),
        )?;
        let mut sids: Vec<String> = first.hits.into_iter().map(|h| h.session_id).collect();
        sids.sort();
        sids.dedup();
        Some(sids)
    } else {
        args.session_ids
    };

    let resp = search_index(
        &db_path,
        &SearchQuery {
            query: args.query,
            mode: args.mode,
            content: Some(args.content),
            rank_by: args.rank_by,
            project_prefix: args.project_prefix,
            project_prefixes: None,
            agent: args.agent,
            source_id: args.source,
            role: args.role,
            session_id: args.session_id,
            session_ids: chained_ids,
            file_path: args.file,
            file_paths: None,
            include_inferred: args.include_inferred,
            failed_tools_only: args.failed_tools_only,
            case_sensitive: args.case_sensitive,
            include_pruned: args.include_pruned,
            include_aggregations: args.aggregations,
            limit: args.limit,
            offset: args.offset,
        },
        Some(&*embedder),
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!(
            "Search '{}' [mode={}->{}, rank={}, total={}, fuzzy={}, sem_fallback={}]",
            resp.query,
            resp.mode_requested,
            resp.mode_applied,
            resp.rank_by,
            resp.total_matches,
            resp.fuzzy_fallback,
            resp.semantic_fallback
        );
        for (i, h) in resp.hits.iter().enumerate() {
            println!(
                "  {}. [{}] {} (score={:.3}, matched={:?}) {}",
                args.offset + i + 1,
                h.agent,
                h.step_id,
                h.score,
                h.matched_in,
                h.snippet.as_deref().unwrap_or("")
            );
        }
        if let Some(ref aggs) = resp.aggregations {
            println!(
                "Aggregations (by_agent={:?}, by_source={:?})",
                aggs.by_agent, aggs.by_source
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_related(args: RelatedArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let rows = find_related_sessions(
        &db_path,
        &RelatedSessionsQuery {
            session_id: args.session_id,
            include_pruned: args.include_pruned,
            limit: args.limit,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        println!("Related sessions ({}):", rows.len());
        for r in &rows {
            println!(
                "  {} [{}] score={:.2} reasons={:?} title={}",
                r.session_id,
                r.agent,
                r.score,
                r.reasons,
                r.title.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_cli_search_eval(args: SearchEvalArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let live_db = args.live.then(|| out_dir.join("agentgraph.duckdb"));
    let report = run_search_eval(live_db.as_deref(), None)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== {} ===", report.suite);
        println!(
            "  Legacy (2 KB ILIKE): Hit@1={:.1}%, Recall@5={:.1}%, MRR={:.3}, Zero={:.1}%, Median={:.2}ms",
            report.legacy_baseline.hit_at_1 * 100.0,
            report.legacy_baseline.recall_at_5 * 100.0,
            report.legacy_baseline.mrr,
            report.legacy_baseline.zero_result_rate * 100.0,
            report.legacy_baseline.median_latency_ms
        );
        println!(
            "  New Engine (FTS5/Hybrid): Hit@1={:.1}%, Recall@5={:.1}%, MRR={:.3}, Zero={:.1}%, Median={:.2}ms",
            report.new_engine.hit_at_1 * 100.0,
            report.new_engine.recall_at_5 * 100.0,
            report.new_engine.mrr,
            report.new_engine.zero_result_rate * 100.0,
            report.new_engine.median_latency_ms
        );
        for c in &report.cases {
            println!(
                "  - {:26} [{}] legacy={:?} ({:.2}ms) -> new={:?} ({:.2}ms)",
                c.id,
                c.category,
                c.legacy_hit_rank,
                c.legacy_latency_ms,
                c.new_hit_rank,
                c.new_latency_ms
            );
        }
        if let Some(ref ls) = report.live_index_stats {
            println!(
                "  Live index: docs={}, sessions={}, file_links={}, rebuilt={}, ms={}",
                ls.docs, ls.sessions, ls.file_links, ls.rebuilt, ls.duration_ms
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
