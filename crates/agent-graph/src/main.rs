//! CLI driver for agent-graph: extraction, incremental refresh, v1->v2 migration, and reporting.

use agent_graph_core::adapters::{ALL_AGENTS, default_root, home_dir, parse_agent_file};
use agent_graph_core::analytics::{
    AnalyticsQuery, PRICING_DISCLAIMER, backfill_step_costs, query_full_analytics,
    refresh_pricing_catalog, render_weekly_digest_markdown,
};
use agent_graph_core::discovery::{HostEnv, discover_all_vendors};
use agent_graph_core::git_anchor::{
    AnchorConfig, CommitsViewQuery, anchor_repo_commits, discover_repos_from_db, query_commits_view,
};
use agent_graph_core::git_hooks::{
    NoteSignatureStatus, VerifyPrOptions, blame_file, handle_post_commit, handle_post_rewrite,
    install_git_hooks, load_or_create_signing_key, uninstall_git_hooks, verify_pr_range,
};
use agent_graph_core::hooks_install::{
    HooksEnv, HooksInstallOptions, HooksUninstallOptions, hooks_status, install_hooks,
    uninstall_hooks,
};
use agent_graph_core::host::{
    BuiltinRedactionPolicy, ConfigRootRegistry, Embedder, FileHistoryQuery, HostContext,
    LocalDuckDbStore, LocalHttpEmbedder, NoopEmbedder, NoopRedactionPolicy, RegisteredRoot,
    SessionFilter, Store,
};
use agent_graph_core::inventory::{
    LessonLifecycleState, LessonsMineConfig, PlurCandidate, TaskBriefOptions,
    apply_lesson_lifecycle, build_budgeted_task_brief, build_memory_inventory,
    build_skills_inventory, default_memory_scan_config, default_skills_scan_config,
    load_lesson_states, mine_lessons, set_lesson_state, submit_candidates_to_plur,
    write_plur_candidates,
};
use agent_graph_core::manifest::{
    FileEntry, Manifest, Plan, build_plan_with_options, default_agents, freshness_token_for_agent,
    history_at_risk, history_at_risk_for_source, history_at_risk_without_db, load_manifest,
    manifest_key, merge_files, os_path_key, stat_entry_for_agent, write_manifest,
};
use agent_graph_core::mcp_service::{
    BudgetOptions, CardTouchesRequest, GetSessionRequest, McpService,
};
use agent_graph_core::mirror::{
    MirrorIndex, SnapshotEntry, capture_file_into_index, compute_storage_footprint,
    list_quarantine, load_mirror_index, materialize_snapshot, plan_forget, plan_mirror_prune,
    quarantine_file, save_mirror_index_and_release, verify_all,
};
use agent_graph_core::ops::{
    CheckSeverity, DEFAULT_STALE_THRESHOLD_SECS, OpsConfig, apply_repair_plan, compute_health,
    exclude_agent, include_agent, load_ops_config, maybe_spawn_stale_refresh, run_doctor,
    run_selftest, save_ops_config, validate_agent_name, write_repair_plan,
};
use agent_graph_core::paths::{normalize_path, path_key, take_path_extraction_gaps};
use agent_graph_core::provenance::{
    DuckLakeSyncDirection, ProvenanceConfig, SyncPullTransport, apply_provenance, pull_remote_db,
    read_source_stats, resolve_ducklake_config, sync_ducklake_pull, sync_ducklake_push,
    sync_pull_additive,
};
use agent_graph_core::redact::{
    RedactionMode, SecretRotationBuilder, enforce_emit_redaction, write_rotation_report,
};
use agent_graph_core::search::{
    RelatedSessionsQuery, SearchQuery, build_or_refresh_search_index, default_search_index_path,
    find_related_sessions, run_search_eval, search_index,
};
use agent_graph_core::session_ops::{
    AddBookmarkRequest, ExpandContextOptions, ExportFormat, ExportOptions, ResumeOptions,
    TransferMode, TransferOptions, add_bookmark, build_resume_plan, decrypt_export_file,
    execute_resume, expand_context, export_session, list_bookmarks, list_session_annotations,
    remove_bookmark, rename_annotation_sessions, transfer_session, update_session_annotation,
};
use agent_graph_core::store::{
    DbWriterLockGuard, FullStreamLoader, IncrementalStreamLoader, TableCounts, backup_db_with_wal,
    current_fingerprint, default_local_source_id, is_schema_v1, keep_pre_rebuild_copy,
    last_good_db_path, mark_pruned_flags, migrate_in_place, partition_sessions_for_local_rebuild,
    print_report, recover_interrupted_swap, recover_missing_db, write_store_meta,
};
use agent_graph_core::web_ui::{WebUiConfig, parse_and_validate_bind_ip, run_web_ui_blocking};
use agent_graph_core::{DERIVATION_VERSION, Emit, TextMode};
use anyhow::{Context, bail};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

mod commands;

use commands::*;

#[derive(Debug, Parser)]
#[command(
    name = "agent-graph",
    version,
    about = "Cross-agent transcript graph extractor and query CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    /// More detail on stderr: -v for debug, -vv for trace. RUST_LOG overrides it.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
    /// Print only errors on stderr.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Extract transcripts into DuckDB (full or incremental).
    Extract(ExtractArgs),
    /// Incremental extract + mirror + SQLite FTS5 search index refresh (used by hooks & schedules).
    Refresh(RefreshArgs),
    /// Migrate an existing v1 DuckDB database in place to v2 without losing pruned rows.
    Migrate(MigrateArgs),
    /// Print summary stats from an existing DuckDB database.
    Report(DbArgs),
    /// Show operational health, manifest freshness, redaction mode, gap states, and row counts.
    #[command(visible_alias = "health")]
    Status(StatusArgs),
    /// Read-only diagnostics and fingerprint-gated repair plans.
    Doctor(DoctorArgs),
    /// Run a self-contained temp-dir smoke test across extract, redaction, mirror, FTS5, pack, and doctor.
    Selftest(SelftestArgs),
    /// View and update operational privacy and noisy-agent exclusion configuration (`ops.json`).
    Config(ConfigArgs),
    /// Show byte footprint across database, mirror chunks, indexes, and quarantine.
    Storage(StorageArgs),
    /// Audited forget by path glob (dry-run by default; writes plan manifest).
    Forget(ForgetArgs),
    /// Manage the content-addressed raw transcript mirror.
    Mirror(MirrorArgs),
    /// Inspect quarantined corrupt inputs and derived assets.
    Quarantine(QuarantineArgs),
    /// Return a windowed, redacted Markdown/JSON slice of a session (used by post-compaction hooks).
    SessionSlice(SessionSliceArgs),
    /// Print, as JSON, the repository files that sessions linked to a board card touched.
    CardTouches(CardTouchesArgs),
    /// Show multi-machine source breakdown and timeline statistics.
    Stats(StatsArgs),
    /// Additively pull sessions from another machine's DuckDB store (never deletes local rows).
    SyncPull(SyncPullArgs),
    /// Additively push or pull sessions through a configured DuckLake catalog.
    DucklakeSync(DucklakeSyncArgs),
    /// Build or refresh the SQLite FTS5 + embedding search sidecar index.
    Index(IndexArgs),
    /// Ranked search across sessions, failed tool outputs, skills, and file graph.
    Search(SearchCliArgs),
    /// Find sessions related by shared files, project, day, and agent.
    Related(RelatedArgs),
    /// Run fixed before/after search quality evaluation against legacy 2 KB ILIKE.
    SearchEval(SearchEvalArgs),
    /// Inventory installed skills (symlinks resolved, plugin attribution, usage counts, model pins).
    Skills(SkillsArgs),
    /// Inspect live instruction files and Claude/Codex agent memories with session provenance.
    Memories(MemoriesArgs),
    /// Mine durable redacted lessons from sessions, commits, and tickets into plur candidates.
    Lessons(LessonsArgs),
    /// Build a read-only pre-task brief (instructions, memories, sessions, and lessons).
    Brief(BriefArgs),
    /// Token, list-price cost, cache ratio, efficiency scorecard, skill/MCP usage, heatmap & incident analytics.
    Analytics(AnalyticsCliArgs),
    /// Generate a weekly vault-ready Markdown analytics digest.
    Digest(DigestCliArgs),
    /// Manage layered list-price catalog cache & backfill historical step costs.
    Pricing(PricingCliArgs),
    /// Link sessions to git commits, compute agent-vs-human line attribution, and optionally write git notes.
    Anchor(AnchorCliArgs),
    /// Inspect linked commits, per-file diffs, revert status, and agent/human attribution.
    Commits(CommitsCliArgs),
    /// Install/remove live Git hooks (`post-commit`, `post-rewrite`), run hook handlers, or inspect Ed25519 signing keys.
    GitHooks(GitHooksCliArgs),
    /// One-command installer for Claude Code session hooks and OS refresh schedulers (`systemd --user`, `launchd`, Task Scheduler).
    Hooks(HooksCliArgs),
    /// Line-level AI + human blame backed by `git blame` and signed provenance git notes.
    Blame(BlameCliArgs),
    /// Verify Ed25519 commit provenance signatures and protected-path policies across a PR range.
    VerifyPr(VerifyPrCliArgs),
    /// Resume a session natively across supported CLI harnesses (claude_code, codex, grok,
    /// antigravity, gemini_cli, opencode, copilot, cursor, qwen, droid, hermes, muse, junie,
    /// aider, and CLI-backed claude_desktop), or explain when pruned / IDE-hosted / non-CLI.
    Resume(ResumeArgs),
    /// Experimental cross-agent conversation transfer (compact or strict mode).
    Transfer(TransferArgs),
    /// Export a session as redacted (optionally encrypted) Markdown or self-contained HTML.
    Export(ExportArgs),
    /// Manage rebuild-surviving step/session bookmarks (`annotations.json`).
    Bookmark(BookmarkArgs),
    /// Manage durable out-of-index session tags and manual project assignments.
    Tag(TagArgs),
    /// Expand redacted context steps, tool calls, and bookmarks around a step.
    Expand(ExpandArgs),
    /// Auto-detect vendor session roots and transcript files across Linux, Windows, and macOS.
    Discover(DiscoverArgs),
    /// Start the local read-only web UI (127.0.0.1 / tailnet only).
    Ui(UiCliArgs),
    #[command(hide = true)]
    FileHistoryJson(FileHistoryJsonArgs),
    #[command(hide = true)]
    SessionsJson(SessionsJsonArgs),
}

#[derive(Debug, Args)]
struct DbArgs {
    #[arg(long)]
    db: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct OutArgs {
    #[arg(long)]
    out: Option<PathBuf>,
}

fn default_out_dir() -> PathBuf {
    home_dir().join(".agent-graph")
}

fn parse_roots(raw: &[String]) -> anyhow::Result<BTreeMap<String, PathBuf>> {
    let mut map = BTreeMap::new();
    for item in raw {
        let Some((agent, path)) = item.split_once('=') else {
            bail!("--root expects AGENT=PATH, got {item}");
        };
        if !ALL_AGENTS.contains(&agent) {
            bail!("unknown agent '{agent}' in --root (expected one of {ALL_AGENTS:?})");
        }
        map.insert(agent.to_string(), PathBuf::from(path));
    }
    Ok(map)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    agent_graph_core::logging::init_logging(cli.verbose, cli.quiet, "");
    // `~/.agent-graph` holds the database and the mirror's raw transcripts: keep it to its
    // owner, including an install made before agent-graph created it that way.
    if let Err(err) = agent_graph_core::tighten_private_dir(&default_out_dir()) {
        tracing::warn!("{err:#}");
    }
    let res = match cli.command {
        Commands::Extract(mut args) => {
            args.quiet = cli.quiet;
            run_extract(args)
        }
        Commands::Refresh(mut args) => {
            args.quiet = cli.quiet;
            run_refresh(args)
        }
        Commands::Migrate(args) => run_migrate(args),
        Commands::Report(args) => {
            let db = args
                .db
                .unwrap_or_else(|| default_out_dir().join("agentgraph.duckdb"));
            print_report(&db).map(|()| ExitCode::SUCCESS)
        }
        Commands::Status(args) => run_status(args),
        Commands::Doctor(args) => run_doctor_cmd(args),
        Commands::Selftest(args) => run_selftest_cmd(args),
        Commands::Config(args) => run_config_cmd(args),
        Commands::Storage(args) => run_storage(args),
        Commands::Forget(args) => run_forget(args),
        Commands::Mirror(args) => run_mirror(args),
        Commands::Quarantine(args) => run_quarantine(args),
        Commands::SessionSlice(args) => run_session_slice(args),
        Commands::CardTouches(args) => run_card_touches(args),
        Commands::Stats(args) => run_stats(args),
        Commands::SyncPull(args) => run_sync_pull(args),
        Commands::DucklakeSync(args) => run_ducklake_sync(args),
        Commands::Index(args) => run_index(args),
        Commands::Search(args) => run_cli_search(args),
        Commands::Related(args) => run_related(args),
        Commands::SearchEval(args) => run_cli_search_eval(args),
        Commands::Skills(args) => run_skills_cmd(args),
        Commands::Memories(args) => run_memories_cmd(args),
        Commands::Lessons(args) => run_lessons_cmd(args),
        Commands::Brief(args) => run_brief_cmd(args),
        Commands::Analytics(args) => run_analytics_cmd(args),
        Commands::Digest(args) => run_digest_cmd(args),
        Commands::Pricing(args) => run_pricing_cmd(args),
        Commands::Anchor(args) => run_anchor_cmd(args),
        Commands::Commits(args) => run_commits_cmd(args),
        Commands::GitHooks(args) => run_git_hooks_cmd(args),
        Commands::Hooks(args) => run_hooks_cmd(args),
        Commands::Blame(args) => run_blame_cmd(args),
        Commands::VerifyPr(args) => run_verify_pr_cmd(args),
        Commands::Resume(args) => run_resume_cmd(args),
        Commands::Transfer(args) => run_transfer_cmd(args),
        Commands::Export(args) => run_export_cmd(args),
        Commands::Bookmark(args) => run_bookmark_cmd(args),
        Commands::Tag(args) => run_tag_cmd(args),
        Commands::Expand(args) => run_expand_cmd(args),
        Commands::Discover(args) => run_discover_cmd(args),
        Commands::Ui(args) => run_ui_cmd(args),
        Commands::FileHistoryJson(args) => run_file_history_json(args),
        Commands::SessionsJson(args) => run_sessions_json(args),
    };
    match res {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::{CommandFactory, Parser};

    #[test]
    fn the_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// `docs/cli-reference.mdx` is every command's `--help`, rendered. After a change
    /// to the commands, rewrite it with
    /// `UPDATE_CLI_REFERENCE=1 cargo test -p agent-graph the_cli_reference_is_current`.
    #[test]
    fn the_cli_reference_is_current() {
        let rendered = render_cli_reference();
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cli-reference.mdx");
        if std::env::var_os("UPDATE_CLI_REFERENCE").is_some() {
            std::fs::write(&path, &rendered).expect("write docs/cli-reference.mdx");
            return;
        }
        let on_disk = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert!(
            on_disk == rendered,
            "docs/cli-reference.mdx is out of date: run \
             UPDATE_CLI_REFERENCE=1 cargo test -p agent-graph the_cli_reference_is_current"
        );
    }

    fn render_cli_reference() -> String {
        let mut cmd = Cli::command();
        cmd.build();
        let mut out = String::from(
            "---\ntitle: CLI reference\ndescription: Every agent-graph command and option, from the CLI's own help.\n---\n\n\
             {/* Generated by the_cli_reference_is_current in crates/agent-graph/src/main.rs; do not edit by hand. */}\n\n",
        );
        write_command_reference(&mut out, &mut cmd, 2);
        out
    }

    fn write_command_reference(out: &mut String, cmd: &mut clap::Command, depth: usize) {
        let name = cmd.get_bin_name().unwrap_or(cmd.get_name()).to_string();
        let help = cmd.render_long_help().to_string();
        out.push_str(&format!(
            "{} `{name}`\n\n```text\n{}\n```\n\n",
            "#".repeat(depth),
            help.trim_end()
        ));
        for sub in cmd.get_subcommands_mut() {
            if sub.is_hide_set() || sub.get_name() == "help" {
                continue;
            }
            write_command_reference(out, sub, (depth + 1).min(4));
        }
    }

    #[test]
    fn verbose_and_quiet_are_global() {
        let cli = Cli::parse_from(["agent-graph", "extract", "-vv"]);
        assert_eq!(cli.verbose, 2);
        let cli = Cli::parse_from(["agent-graph", "refresh", "--quiet"]);
        assert!(cli.quiet);
        assert!(Cli::try_parse_from(["agent-graph", "-q", "-v", "status"]).is_err());
    }
}
