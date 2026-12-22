//! Derived knowledge: skills, memories, lessons, task briefs, analytics, the weekly digest and pricing.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct SkillsArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long = "project")]
    pub(crate) projects: Vec<PathBuf>,
    #[arg(long)]
    pub(crate) unused_only: bool,
    #[arg(long)]
    pub(crate) missing_only: bool,
    #[arg(long)]
    pub(crate) pinned_only: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct MemoriesArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long = "project")]
    pub(crate) projects: Vec<PathBuf>,
    #[arg(long, default_value = "all")]
    pub(crate) kind: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct LessonsArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long = "repo")]
    pub(crate) repos: Vec<PathBuf>,
    #[arg(long)]
    pub(crate) tickets_json: Option<PathBuf>,
    #[arg(long)]
    pub(crate) project: Option<String>,
    #[arg(long, default_value = "50")]
    pub(crate) limit: usize,
    #[arg(long)]
    pub(crate) write_candidates: Option<PathBuf>,
    #[arg(long)]
    pub(crate) submit_plur: bool,
    /// Promote a candidate lesson to `verified`.
    #[arg(long)]
    pub(crate) verify: Option<String>,
    /// Deprecate a lesson so it is omitted from future pre-task briefs.
    #[arg(long)]
    pub(crate) deprecate: Option<String>,
    /// Reset a lesson's lifecycle state back to `candidate`.
    #[arg(long)]
    pub(crate) reset_state: Option<String>,
    /// Optional note explaining a `--verify` / `--deprecate` / `--reset-state` transition.
    #[arg(long)]
    pub(crate) note: Option<String>,
    /// Filter displayed lessons by lifecycle state (`all`, `candidate`, `verified`, `deprecated`).
    #[arg(long, default_value = "all")]
    pub(crate) state: String,
    /// Include `deprecated` lessons in mining output.
    #[arg(long)]
    pub(crate) include_deprecated: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BriefArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// Target repository directory (alias/preferred over `--project` for live git context).
    #[arg(long)]
    pub(crate) repo: Option<PathBuf>,
    #[arg(long)]
    pub(crate) project: Option<PathBuf>,
    #[arg(long)]
    pub(crate) file: Option<PathBuf>,
    #[arg(long)]
    pub(crate) task: Option<String>,
    /// Approximate token budget for the rendered prompt brief.
    #[arg(long, default_value = "1200")]
    pub(crate) budget: usize,
    /// Output format: `text`, `prompt`, or `json`.
    #[arg(long, default_value = "text")]
    pub(crate) format: String,
    #[arg(long)]
    pub(crate) include_deprecated: bool,
    /// Skip collecting live git branch, recent commits, and working-tree status.
    #[arg(long)]
    pub(crate) no_git: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AnalyticsCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) days: Option<u32>,
    #[arg(long)]
    pub(crate) since: Option<String>,
    #[arg(long)]
    pub(crate) until: Option<String>,
    #[arg(long)]
    pub(crate) agent: Option<String>,
    #[arg(long)]
    pub(crate) source_id: Option<String>,
    #[arg(long)]
    pub(crate) project_prefix: Option<String>,
    #[arg(long)]
    pub(crate) include_pruned: bool,
    #[arg(long, default_value = "20")]
    pub(crate) limit: usize,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DigestCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long, default_value = "7")]
    pub(crate) days: u32,
    #[arg(long)]
    pub(crate) since: Option<String>,
    #[arg(long)]
    pub(crate) until: Option<String>,
    #[arg(long)]
    pub(crate) agent: Option<String>,
    #[arg(long)]
    pub(crate) source_id: Option<String>,
    #[arg(long)]
    pub(crate) out_file: Option<PathBuf>,
    #[arg(long)]
    pub(crate) include_pruned: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct PricingCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) refresh: bool,
    #[arg(long)]
    pub(crate) force: bool,
    #[arg(long)]
    pub(crate) backfill: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn run_skills_cmd(args: SkillsArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let cfg = default_skills_scan_config(&args.projects);
    let report = build_skills_inventory(db_path.is_file().then_some(db_path.as_path()), &cfg)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Skills inventory: installed={} (symlinks_collapsed={}), unused={}, missing={}, model_pinned={}",
        report.summary.total_installed,
        report.summary.total_symlinks_collapsed,
        report.summary.total_unused,
        report.summary.total_missing,
        report.summary.total_model_pinned
    );
    if !args.unused_only && !args.missing_only && !args.pinned_only {
        println!("By agent: {:?}", report.summary.by_agent);
        println!("\nTop used skills:");
        for s in report
            .installed_skills
            .iter()
            .filter(|s| s.invocation_count > 0)
            .take(20)
        {
            println!(
                "  {:<28} calls={:<4} sess={:<3} agents={:?} plugin={}",
                s.name,
                s.invocation_count,
                s.session_count,
                s.shared_agents,
                s.plugin.as_deref().unwrap_or("-")
            );
        }
    }
    if args.pinned_only || (!args.unused_only && !args.missing_only) {
        println!(
            "\nModel-pinned skills ({}):",
            report.model_pinned_skills.len()
        );
        for p in report.model_pinned_skills.iter().take(25) {
            println!(
                "  {:<28} model={:<22} calls={} ({})",
                p.name, p.pinned_model, p.invocation_count, p.canonical_path
            );
        }
    }
    if args.missing_only || (!args.unused_only && !args.pinned_only) {
        println!(
            "\nInvoked but missing from disk ({}):",
            report.missing_skills.len()
        );
        for m in report.missing_skills.iter().take(25) {
            println!(
                "  {:<28} calls={} sess={} agents={:?}",
                m.name, m.invocation_count, m.session_count, m.agents_used
            );
        }
    }
    if args.unused_only || (!args.missing_only && !args.pinned_only) {
        println!(
            "\nUnused installed skills ({}):",
            report.unused_skills.len()
        );
        for u in report.unused_skills.iter().take(30) {
            println!(
                "  {:<28} agents={:?} plugin={}",
                u.name,
                u.shared_agents,
                u.plugin.as_deref().unwrap_or("-")
            );
        }
        if report.unused_skills.len() > 30 {
            println!(
                "  ... and {} more (use --json for full list)",
                report.unused_skills.len() - 30
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_memories_cmd(args: MemoriesArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let cfg = default_memory_scan_config(
        db_path.is_file().then_some(db_path.as_path()),
        &args.projects,
    )?;
    let report = build_memory_inventory(db_path.is_file().then_some(db_path.as_path()), &cfg)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }

    let k = args.kind.trim().to_ascii_lowercase();
    println!(
        "Memory inventory: instructions={}, memories={} (claude={}, codex={}), session_linked={}",
        report.summary.instruction_files,
        report.summary.agent_memories,
        report.summary.claude_memories,
        report.summary.codex_memories,
        report.summary.with_session_link
    );
    if matches!(k.as_str(), "all" | "instruction" | "instructions") {
        println!("\nInstruction files:");
        for e in &report.instruction_files {
            println!(
                "  [{}] {} ({}B, last_session={})",
                e.agent,
                e.path,
                e.bytes,
                e.last_changed_session_id.as_deref().unwrap_or("-")
            );
        }
    }
    if matches!(k.as_str(), "all" | "memory" | "memories") {
        println!("\nAgent memories:");
        for e in report.agent_memories.iter().take(40) {
            println!(
                "  [{}] {} ({}B, session={})",
                e.agent,
                e.path,
                e.bytes,
                e.producing_session_id.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn find_candidate_snapshot(
    cand_path: &Path,
    db_path: &Path,
    cfg: &LessonsMineConfig,
    candidate_id: &str,
) -> Option<PlurCandidate> {
    if cand_path.is_file()
        && let Ok(raw) = std::fs::read_to_string(cand_path)
    {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(c) = serde_json::from_str::<PlurCandidate>(trimmed)
                && c.candidate_id == candidate_id
            {
                return Some(c);
            }
        }
    }
    if let Ok(rep) = mine_lessons(db_path, cfg) {
        return rep
            .candidates
            .into_iter()
            .find(|c| c.candidate_id == candidate_id);
    }
    None
}

pub(crate) fn run_lessons_cmd(args: LessonsArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let cfg = LessonsMineConfig {
        repos: args.repos,
        tickets_json: args.tickets_json,
        limit: args.limit,
        project_filter: args.project,
    };
    let explicit_write = args.write_candidates.is_some();
    let cand_path = args
        .write_candidates
        .unwrap_or_else(|| out_dir.join("plur-candidates.jsonl"));

    let mut transitions: Vec<(&str, LessonLifecycleState)> = Vec::new();
    if let Some(ref id) = args.verify {
        transitions.push((id.as_str(), LessonLifecycleState::Verified));
    }
    if let Some(ref id) = args.deprecate {
        transitions.push((id.as_str(), LessonLifecycleState::Deprecated));
    }
    if let Some(ref id) = args.reset_state {
        transitions.push((id.as_str(), LessonLifecycleState::Candidate));
    }
    if transitions.len() > 1 {
        anyhow::bail!("pass at most one of --verify, --deprecate, or --reset-state per command");
    }
    if let Some((target_id, new_state)) = transitions.first().copied() {
        let trimmed_id = target_id.trim();
        let snap = find_candidate_snapshot(&cand_path, &db_path, &cfg, trimmed_id);
        let existing_store = load_lesson_states(&out_dir)?;
        if snap.is_none() && !existing_store.states.contains_key(trimmed_id) {
            anyhow::bail!(
                "lesson '{trimmed_id}' not found in {}, lessons-state.json, or active mining sources; pass --repo <DIR> or run `agent-graph lessons` first",
                cand_path.display()
            );
        }
        let rec = set_lesson_state(
            &out_dir,
            trimmed_id,
            new_state,
            args.note.as_deref(),
            None,
            snap.as_ref(),
        )?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&rec)?);
        } else {
            println!(
                "Lesson {} -> {} ({})",
                rec.candidate_id,
                rec.state.as_str(),
                rec.title.as_deref().unwrap_or("no snapshot title")
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    let state_filter = match args.state.trim().to_ascii_lowercase().as_str() {
        "all" => None,
        other => Some(LessonLifecycleState::parse(other)?),
    };
    let include_deprecated =
        args.include_deprecated || state_filter == Some(LessonLifecycleState::Deprecated);

    let mut report = mine_lessons(&db_path, &cfg)?;
    let mut lifecycle_candidates = apply_lesson_lifecycle(
        &out_dir,
        report.candidates,
        cfg.project_filter.as_deref(),
        include_deprecated,
    )?;
    // Preserve the full candidate store when listing with `--state <subset>` on the default
    // `<out_dir>/plur-candidates.jsonl`; only write the filtered subset when `--write-candidates`
    // is explicitly provided.
    let to_write = if explicit_write || state_filter.is_none() {
        None
    } else {
        Some(lifecycle_candidates.clone())
    };
    if let Some(sf) = state_filter {
        lifecycle_candidates.retain(|c| c.lifecycle_state == sf);
    }
    report.candidates = lifecycle_candidates;
    report.total_candidates = report.candidates.len();

    let written = write_plur_candidates(
        &cand_path,
        to_write.as_deref().unwrap_or(&report.candidates),
    )?;
    let submit_res = if args.submit_plur {
        Some(submit_candidates_to_plur(&cand_path, None)?)
    } else {
        None
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "report": report,
                "candidates_path": cand_path.display().to_string(),
                "written": written,
                "plur_submission": submit_res,
            }))?
        );
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Lessons mined: total={} (sessions={}, commits={}, tickets={}) -> {} ({} candidates written)",
        report.total_candidates,
        report.from_sessions,
        report.from_commits,
        report.from_tickets,
        cand_path.display(),
        written
    );
    for c in report.candidates.iter().take(15) {
        println!(
            "  [{}|{}] {:?}: {}",
            c.lifecycle_state.as_str(),
            c.candidate_id,
            c.source_kind,
            c.title
        );
    }
    if let Some(sub) = submit_res {
        println!("plur admission [{}]: {}", sub.method, sub.detail);
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_brief_cmd(args: BriefArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let repo_or_proj = args.repo.or(args.project);
    let fmt = args.format.trim().to_ascii_lowercase();
    anyhow::ensure!(
        matches!(fmt.as_str(), "text" | "prompt" | "json"),
        "invalid --format '{}'; expected text, prompt, or json",
        args.format
    );

    let brief = build_budgeted_task_brief(
        &out_dir,
        &TaskBriefOptions {
            repo: repo_or_proj,
            file: args.file,
            task: args.task,
            budget_tokens: args.budget,
            include_deprecated: args.include_deprecated,
            include_live_git_context: !args.no_git,
        },
    )?;

    if args.json || fmt == "json" {
        println!("{}", serde_json::to_string_pretty(&brief)?);
        return Ok(ExitCode::SUCCESS);
    }
    if fmt == "prompt" {
        if !brief.prompt_markdown.is_empty() {
            println!("{}", brief.prompt_markdown);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let report = &brief.report;
    println!(
        "Pre-task brief (tokens~{}/{}, truncated={}, instructions={}, memories={}, sessions={}, lessons={}):",
        brief.estimated_tokens,
        brief.budget_tokens,
        brief.truncated,
        report.instruction_files.len(),
        report.agent_memories.len(),
        report.recent_sessions.len(),
        report.relevant_lessons.len()
    );
    for m in &report.instruction_files {
        println!("  [instruction/{}] {}", m.agent, m.path);
    }
    for m in report.agent_memories.iter().take(8) {
        println!(
            "  [memory/{}] {} (session={})",
            m.agent,
            m.path,
            m.producing_session_id.as_deref().unwrap_or("-")
        );
    }
    for s in &report.recent_sessions {
        println!(
            "  [session/{}] {} {}",
            s.agent,
            s.session_id,
            s.title.as_deref().unwrap_or("-")
        );
    }
    for l in &report.relevant_lessons {
        println!(
            "  [lesson|{}] {}: {}",
            l.lifecycle_state.as_str(),
            l.title,
            agent_graph_core::model::take_chars(&l.lesson, 140)
        );
    }
    if !brief.prompt_markdown.is_empty() {
        println!("\n{}", brief.prompt_markdown);
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn since_from_days(days: u32) -> String {
    (Utc::now() - chrono::Duration::days(i64::from(days)))
        .naive_utc()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

pub(crate) fn run_analytics_cmd(args: AnalyticsCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let since = args.since.or_else(|| args.days.map(since_from_days));
    let report = query_full_analytics(
        &db_path,
        &AnalyticsQuery {
            project_prefix: args.project_prefix,
            agent: args.agent,
            source_id: args.source_id,
            since,
            until: args.until,
            include_pruned: args.include_pruned,
            session_ids: None,
            incident_limit: args.limit,
            skill_limit: args.limit,
            mcp_limit: args.limit,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!("Note: {}", report.pricing_note);
    println!(
        "Totals: sessions={}, steps={}, tool_calls={}, tokens=(in={}, out={}, cw={}, cr={})",
        report.total_sessions,
        report.total_steps,
        report.total_tool_calls,
        report.tokens.input_tokens,
        report.tokens.output_tokens,
        report.tokens.cache_write_tokens,
        report.tokens.cache_read_tokens
    );
    println!(
        "List-price est.: ${:.4} (priced_steps={}, local_zero_rated={}, unpriced_steps={}, unpriced_tokens={})",
        report.cost_summary.estimated_cost_usd,
        report.cost_summary.priced_steps,
        report.cost_summary.local_zero_rated_steps,
        report.cost_summary.unpriced_steps,
        report.cost_summary.unpriced_tokens
    );
    println!(
        "Cache-hit ratio (overall): {}",
        report.cache_hit.overall.format_pct()
    );
    println!("\nPer-agent scorecard:");
    for row in &report.scorecard {
        println!(
            "  {:14} sess={:<4} turns={:<5} cost={:<14} tok/resp={:<10} cache={:<10} err={:<10} interrupts={:<8} subagent={}",
            row.agent,
            row.sessions,
            row.assistant_turns,
            row.list_price_cost_usd.format_usd(),
            row.tokens_per_response.format_f1(),
            row.cache_hit_ratio.format_pct(),
            row.tool_error_rate.format_pct(),
            row.interrupts.format_int(),
            row.subagent_usage_rate.format_pct(),
        );
    }
    if !report.mcp_usage.is_empty() {
        println!("\nTop MCP usage:");
        for m in report.mcp_usage.iter().take(10) {
            println!(
                "  [{}] {}::{} calls={} err={}",
                m.agent, m.server, m.tool, m.calls, m.errors
            );
        }
    }
    if !report.incidents.is_empty() {
        println!("\nRecurring failure categories (bounded metadata):");
        for inc in report.incidents.iter().take(10) {
            println!(
                "  {} tool={} occ={} sess={} agents={:?}",
                inc.category, inc.raw_tool, inc.occurrences, inc.affected_sessions, inc.agents
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_digest_cmd(args: DigestCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let since = args.since.or_else(|| Some(since_from_days(args.days)));
    let report = query_full_analytics(
        &db_path,
        &AnalyticsQuery {
            project_prefix: None,
            agent: args.agent,
            source_id: args.source_id,
            since,
            until: args.until,
            include_pruned: args.include_pruned,
            session_ids: None,
            incident_limit: 20,
            skill_limit: 15,
            mcp_limit: 20,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }
    let md = render_weekly_digest_markdown(&report, args.days);
    if let Some(ref out_file) = args.out_file {
        if let Some(parent) = out_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = out_file.with_extension("md.tmp");
        std::fs::write(&tmp, &md)?;
        if out_file.exists() {
            let _ = std::fs::remove_file(out_file);
        }
        std::fs::rename(&tmp, out_file)?;
        println!(
            "Wrote {}-day analytics digest ({} bytes) -> {}",
            args.days,
            md.len(),
            out_file.display()
        );
    } else {
        print!("{md}");
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_pricing_cmd(args: PricingCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let refresh_res = if args.refresh || args.force {
        Some(refresh_pricing_catalog(&out_dir, args.force)?)
    } else {
        None
    };
    let backfill_res = if args.backfill {
        Some(backfill_step_costs(&db_path, Some(&out_dir))?)
    } else {
        None
    };

    let report = if args.json {
        serde_json::json!({
            "disclaimer": PRICING_DISCLAIMER,
            "refresh": refresh_res,
            "backfill": backfill_res,
        })
    } else {
        println!("Note: {PRICING_DISCLAIMER}");
        if let Some(ref rr) = refresh_res {
            println!(
                "Pricing catalog: refreshed={}, models={}, path={} ({})",
                rr.refreshed, rr.model_count, rr.cache_path, rr.detail
            );
        }
        if let Some(ref bf) = backfill_res {
            println!(
                "Backfill: updated_steps={}, still_unpriced={}",
                bf.updated_steps, bf.still_unpriced_steps
            );
        }
        return Ok(ExitCode::SUCCESS);
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ExitCode::SUCCESS)
}
