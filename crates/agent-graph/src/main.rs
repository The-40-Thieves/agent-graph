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
    FileEntry, Manifest, Plan, build_plan_with_options, default_agents, history_at_risk,
    history_at_risk_for_source, history_at_risk_without_db, load_manifest, manifest_key,
    merge_files, os_path_key, stat_entry_for_agent, write_manifest,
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
    CheckSeverity, OpsConfig, apply_repair_plan, compute_health, exclude_agent, include_agent,
    load_ops_config, maybe_spawn_stale_refresh, run_doctor, run_selftest, save_ops_config,
    validate_agent_name, write_repair_plan,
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

#[derive(Debug, Parser)]
#[command(
    name = "agent-graph",
    version,
    about = "Cross-agent transcript graph extractor and query CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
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
struct DiscoverArgs {
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    agents: Option<Vec<String>>,
    #[arg(long = "root")]
    roots: Vec<String>,
    /// Show all queried vendors and missing candidate paths, not just detected ones.
    #[arg(long)]
    all: bool,
    /// Emit structured JSON discovery report.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ExtractArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    incremental: bool,
    #[arg(long)]
    allow_history_loss: bool,
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    redaction: Option<String>,
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    agents: Option<Vec<String>>,
    #[arg(long = "exclude-agent")]
    exclude_agents: Vec<String>,
    #[arg(long)]
    limit: Option<usize>,
    #[arg(long = "root")]
    roots: Vec<String>,
    #[arg(long)]
    quiet: bool,
    #[arg(long)]
    report: bool,
    #[arg(long)]
    schema_v1: bool,
    #[arg(long)]
    no_mirror: bool,
    #[arg(long)]
    from_archive: bool,
    #[arg(long)]
    source_id: Option<String>,
    #[arg(long)]
    machines_config: Option<PathBuf>,
    #[arg(long)]
    rotation_report: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RefreshArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    quiet: bool,
    #[arg(long)]
    no_mirror: bool,
    #[arg(long)]
    no_index: bool,
    #[arg(long)]
    force_index: bool,
}

#[derive(Debug, Args)]
struct MigrateArgs {
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long)]
    backup: Option<PathBuf>,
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

#[derive(Debug, Args)]
struct StatusArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    write_plan: bool,
    #[arg(long)]
    apply_plan: Option<PathBuf>,
    #[arg(long)]
    fingerprint: Option<String>,
}

#[derive(Debug, Args)]
struct SelftestArgs {
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ConfigArgs {
    #[command(subcommand)]
    action: ConfigCommands,
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Print effective operational configuration (`ops.json`).
    Show(OutArgs),
    /// Exclude an agent from future scans without deleting transcript files on disk.
    ExcludeAgent {
        agent: String,
        #[arg(long)]
        purge_archived: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Re-enable a previously excluded agent.
    IncludeAgent {
        agent: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Set default storage redaction mode (`full` or `off`).
    SetRedaction {
        mode: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Set stale-threshold duration in seconds (default 900).
    SetStaleThreshold {
        secs: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct StorageArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ForgetArgs {
    glob: String,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    apply: bool,
    #[arg(long)]
    plan_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct MirrorArgs {
    #[command(subcommand)]
    action: MirrorCommands,
}

#[derive(Debug, Subcommand)]
enum MirrorCommands {
    /// Verify chunk hashes and full-file integrity for every snapshot in the mirror.
    Verify(OutArgs),
    /// Prune old or oversized mirror snapshots with a written dry-run audit plan.
    Prune(MirrorPruneArgs),
}

#[derive(Debug, Args)]
struct MirrorPruneArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    older_than: Option<u64>,
    #[arg(long)]
    max_size: Option<u64>,
    #[arg(long)]
    apply: bool,
    #[arg(long)]
    plan_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct QuarantineArgs {
    #[command(subcommand)]
    action: QuarantineCommands,
}

#[derive(Debug, Args)]
struct SessionSliceArgs {
    #[arg(long)]
    session_id: String,
    #[arg(long)]
    tail: Option<usize>,
    #[arg(long)]
    around: Option<i64>,
    #[arg(long)]
    start_seq: Option<i64>,
    #[arg(long)]
    limit: Option<usize>,
    #[arg(long)]
    max_tokens: Option<usize>,
    #[arg(long)]
    root_id: Option<String>,
    #[arg(long)]
    roots_config: Option<PathBuf>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value = "full")]
    redaction: String,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CardTouchesArgs {
    /// The card ID as the board shows it.
    #[arg(long)]
    card: String,
    /// Only sessions linked through this board.
    #[arg(long)]
    board: Option<String>,
    /// The most sessions to read, 1 to 100.
    #[arg(long)]
    limit: Option<usize>,
    /// The response's token budget; cut lists are flagged in meta.truncated.
    #[arg(long, default_value_t = agent_graph_core::mcp_service::MAX_MAX_TOKENS)]
    max_tokens: usize,
    #[arg(long)]
    root_id: Option<String>,
    #[arg(long)]
    roots_config: Option<PathBuf>,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct StatsArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    by_source: bool,
    #[arg(long)]
    timeline: bool,
    #[arg(long)]
    source: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SyncPullArgs {
    #[arg(long)]
    source_id: String,
    #[arg(long)]
    from_db: Option<PathBuf>,
    #[arg(long)]
    remote: Option<String>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    machines_config: Option<PathBuf>,
    /// Transfer transport: `auto` (local-copy / rsync / scp fallback), `rsync`, `scp`, or `local-copy`.
    #[arg(long, default_value = "auto")]
    transport: String,
    #[arg(long)]
    dry_run: bool,
    #[arg(long, default_value = "30")]
    timeout_secs: u64,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DucklakeSyncArgs {
    /// Sync direction: `push` (local -> DuckLake) or `pull` (DuckLake -> local).
    #[arg(long)]
    direction: String,
    /// DuckLake catalog URI (overrides `AGENT_GRAPH_DUCKLAKE_CATALOG_URI` and `machines.json`;
    /// prefer `AGENT_GRAPH_DUCKLAKE_CATALOG_URI` or `machines.json` when the URI contains credentials
    /// so secrets are not recorded in shell history or process listings).
    #[arg(long)]
    catalog: Option<String>,
    /// Shared DuckLake Parquet/blob data path (overrides `AGENT_GRAPH_DUCKLAKE_DATA_PATH` and `machines.json`).
    #[arg(long)]
    data_path: Option<String>,
    /// Target DuckLake schema name (default `main`).
    #[arg(long)]
    schema: Option<String>,
    /// Optional `source_id` filter for push/pull scoping.
    #[arg(long)]
    source_id: Option<String>,
    /// Treat DuckLake attach as read-only (blocks `push`).
    #[arg(long)]
    read_only: bool,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    machines_config: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct FileHistoryJsonArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    path: String,
    #[arg(long)]
    include_inferred: bool,
    #[arg(long, default_value = "50")]
    limit: usize,
}

#[derive(Debug, Args)]
struct SessionsJsonArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    project_prefix: Option<String>,
    #[arg(long)]
    agent: Option<String>,
    #[arg(long)]
    include_subagents: bool,
    #[arg(long)]
    include_pruned: bool,
    #[arg(long, default_value = "50")]
    limit: usize,
    #[arg(long, default_value = "0")]
    offset: usize,
}

#[derive(Debug, Args)]
struct IndexArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    force: bool,
    #[arg(long)]
    embed: bool,
    #[arg(long)]
    embed_url: Option<String>,
    #[arg(long, default_value = "embeddinggemma")]
    embed_model: String,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SearchCliArgs {
    query: String,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value = "hybrid")]
    mode: String,
    #[arg(long, default_value = "all")]
    content: String,
    #[arg(long)]
    rank_by: Option<String>,
    #[arg(long)]
    agent: Option<String>,
    #[arg(long)]
    source: Option<String>,
    #[arg(long)]
    role: Option<String>,
    #[arg(long)]
    session_id: Option<String>,
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    session_ids: Option<Vec<String>>,
    #[arg(long)]
    chain_query: Option<String>,
    #[arg(long)]
    file: Option<String>,
    #[arg(long)]
    include_inferred: bool,
    #[arg(long)]
    failed_tools_only: bool,
    #[arg(long)]
    case_sensitive: bool,
    #[arg(long)]
    include_pruned: bool,
    #[arg(long)]
    project_prefix: Option<String>,
    #[arg(long, default_value = "20")]
    limit: usize,
    #[arg(long, default_value = "0")]
    offset: usize,
    #[arg(long)]
    aggregations: bool,
    #[arg(long)]
    embed_url: Option<String>,
    #[arg(long, default_value = "embeddinggemma")]
    embed_model: String,
    #[arg(long)]
    stale_refresh: bool,
    #[arg(long)]
    stale_max_age_secs: Option<u64>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RelatedArgs {
    #[arg(long)]
    session_id: String,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    include_pruned: bool,
    #[arg(long, default_value = "10")]
    limit: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SearchEvalArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    live: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SkillsArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long = "project")]
    projects: Vec<PathBuf>,
    #[arg(long)]
    unused_only: bool,
    #[arg(long)]
    missing_only: bool,
    #[arg(long)]
    pinned_only: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MemoriesArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long = "project")]
    projects: Vec<PathBuf>,
    #[arg(long, default_value = "all")]
    kind: String,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LessonsArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long = "repo")]
    repos: Vec<PathBuf>,
    #[arg(long)]
    tickets_json: Option<PathBuf>,
    #[arg(long)]
    project: Option<String>,
    #[arg(long, default_value = "50")]
    limit: usize,
    #[arg(long)]
    write_candidates: Option<PathBuf>,
    #[arg(long)]
    submit_plur: bool,
    /// Promote a candidate lesson to `verified`.
    #[arg(long)]
    verify: Option<String>,
    /// Deprecate a lesson so it is omitted from future pre-task briefs.
    #[arg(long)]
    deprecate: Option<String>,
    /// Reset a lesson's lifecycle state back to `candidate`.
    #[arg(long)]
    reset_state: Option<String>,
    /// Optional note explaining a `--verify` / `--deprecate` / `--reset-state` transition.
    #[arg(long)]
    note: Option<String>,
    /// Filter displayed lessons by lifecycle state (`all`, `candidate`, `verified`, `deprecated`).
    #[arg(long, default_value = "all")]
    state: String,
    /// Include `deprecated` lessons in mining output.
    #[arg(long)]
    include_deprecated: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct BriefArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    /// Target repository directory (alias/preferred over `--project` for live git context).
    #[arg(long)]
    repo: Option<PathBuf>,
    #[arg(long)]
    project: Option<PathBuf>,
    #[arg(long)]
    file: Option<PathBuf>,
    #[arg(long)]
    task: Option<String>,
    /// Approximate token budget for the rendered prompt brief.
    #[arg(long, default_value = "1200")]
    budget: usize,
    /// Output format: `text`, `prompt`, or `json`.
    #[arg(long, default_value = "text")]
    format: String,
    #[arg(long)]
    include_deprecated: bool,
    /// Skip collecting live git branch, recent commits, and working-tree status.
    #[arg(long)]
    no_git: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AnalyticsCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    days: Option<u32>,
    #[arg(long)]
    since: Option<String>,
    #[arg(long)]
    until: Option<String>,
    #[arg(long)]
    agent: Option<String>,
    #[arg(long)]
    source_id: Option<String>,
    #[arg(long)]
    project_prefix: Option<String>,
    #[arg(long)]
    include_pruned: bool,
    #[arg(long, default_value = "20")]
    limit: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DigestCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value = "7")]
    days: u32,
    #[arg(long)]
    since: Option<String>,
    #[arg(long)]
    until: Option<String>,
    #[arg(long)]
    agent: Option<String>,
    #[arg(long)]
    source_id: Option<String>,
    #[arg(long)]
    out_file: Option<PathBuf>,
    #[arg(long)]
    include_pruned: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct PricingCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    refresh: bool,
    #[arg(long)]
    force: bool,
    #[arg(long)]
    backfill: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AnchorCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long = "repo")]
    repos: Vec<PathBuf>,
    #[arg(long, default_value = "200")]
    limit: usize,
    #[arg(long)]
    write_notes: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ResumeArgs {
    #[arg(long)]
    session_id: String,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    cwd: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    skip_file_check: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CommitsCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    session_id: Option<String>,
    #[arg(long)]
    repo: Option<PathBuf>,
    #[arg(long)]
    file: Option<String>,
    #[arg(long)]
    diffs: bool,
    #[arg(long, default_value = "30")]
    limit: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct GitHooksCliArgs {
    #[command(subcommand)]
    cmd: GitHookCommands,
}

#[derive(Debug, Subcommand)]
enum GitHookCommands {
    /// Install fail-open `post-commit` and `post-rewrite` hooks in a repository.
    Install {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove only agent-graph sentinel blocks from Git hooks.
    Uninstall {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Internal/live `post-commit` handler writing `refs/notes/agent-graph`.
    PostCommit {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        commit: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        json: bool,
    },
    /// Internal/live `post-rewrite` handler carrying & remapping notes across amend/rebase/squash.
    PostRewrite {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign: bool,
        #[arg(long = "mapping")]
        mappings: Vec<String>,
        #[arg(long)]
        json: bool,
        #[arg(hide = true)]
        rewrite_kind: Option<String>,
    },
    /// Print or initialize the local Ed25519 provenance signing key's public key.
    Pubkey {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct HooksCliArgs {
    #[command(subcommand)]
    cmd: HookCommands,
}

#[derive(Debug, Subcommand)]
enum HookCommands {
    /// Install Claude Code session hooks (`SessionStart`, `PreCompact`, `SessionEnd`) and/or the OS refresh scheduler.
    Install(HooksInstallCliArgs),
    /// Inspect installed Claude Code hooks and OS scheduler status.
    Status(HooksStatusCliArgs),
    /// Remove only agent-graph-managed Claude Code hooks, scripts, and scheduler entries.
    Uninstall(HooksUninstallCliArgs),
}

#[derive(Debug, Args)]
struct HooksInstallCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    claude_settings: Option<PathBuf>,
    #[arg(long)]
    no_claude: bool,
    #[arg(long)]
    no_scheduler: bool,
    #[arg(long, default_value = "60")]
    interval_minutes: u32,
    #[arg(long)]
    nightly_verify: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct HooksStatusCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    claude_settings: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct HooksUninstallCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    claude_settings: Option<PathBuf>,
    #[arg(long)]
    no_claude: bool,
    #[arg(long)]
    no_scheduler: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct BlameCliArgs {
    /// Path to file inside the repository.
    file: String,
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Optional line or range (`42`, `10:40`, `10-40`, `10,40`).
    #[arg(long)]
    lines: Option<String>,
    /// Trusted Ed25519 public key (base64); repeat for several. A note counts as verified only
    /// when signed by one of these keys; with none, every signed note reports as untrusted.
    #[arg(long = "pubkey")]
    pubkeys: Vec<String>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct VerifyPrCliArgs {
    #[arg(long)]
    repo: Option<PathBuf>,
    #[arg(long, default_value = "origin/main")]
    base: String,
    #[arg(long, default_value = "HEAD")]
    head: String,
    /// Trusted Ed25519 public key (base64); repeat for several. A note counts as verified only
    /// when signed by one of these keys; with none, every signed note reports as untrusted.
    #[arg(long = "pubkey")]
    pubkeys: Vec<String>,
    #[arg(long = "require-signed-path")]
    require_signed_paths: Vec<String>,
    #[arg(long)]
    strict: bool,
    /// Optional file path to write the JSON verification report.
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct TransferArgs {
    #[arg(long)]
    session_id: String,
    #[arg(long = "to")]
    target: String,
    /// Transfer format: `compact`, `strict`, or `packet` (structured JSON + Markdown handoff v2).
    #[arg(long, default_value = "compact")]
    mode: String,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long, default_value = "full")]
    redaction: String,
    #[arg(long)]
    keep_home_paths: bool,
    #[arg(long, default_value = "200")]
    max_steps: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ExportArgs {
    #[arg(long)]
    session_id: Option<String>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value = "markdown")]
    format: String,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long, default_value = "full")]
    redaction: String,
    #[arg(long)]
    keep_home_paths: bool,
    /// Encryption password. It shows in process listings and shell history: prefer
    /// AGENT_GRAPH_EXPORT_PASSWORD with --encrypt, --password-stdin, or the prompt.
    #[arg(long)]
    password: Option<String>,
    /// Read the password from the first line of stdin.
    #[arg(long, conflicts_with = "password")]
    password_stdin: bool,
    /// Encrypt the export, with the password from AGENT_GRAPH_EXPORT_PASSWORD or a prompt.
    #[arg(long)]
    encrypt: bool,
    #[arg(long)]
    decrypt: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct BookmarkArgs {
    #[command(subcommand)]
    command: BookmarkCommands,
}

#[derive(Debug, Subcommand)]
enum BookmarkCommands {
    /// Add a durable bookmark with note & tags.
    Add {
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        step_id: Option<String>,
        #[arg(long)]
        seq: Option<i64>,
        #[arg(long)]
        note: String,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List bookmarks filtered by session or tag.
    List {
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a bookmark by id.
    Remove {
        #[arg(long)]
        id: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct TagArgs {
    #[arg(long)]
    session_id: Option<String>,
    #[arg(long = "add")]
    add_tags: Vec<String>,
    #[arg(long = "remove")]
    remove_tags: Vec<String>,
    #[arg(long)]
    project: Option<String>,
    #[arg(long)]
    note: Option<String>,
    #[arg(long)]
    tag: Option<String>,
    #[arg(long)]
    list: bool,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ExpandArgs {
    #[arg(long)]
    session_id: String,
    #[arg(long)]
    step_id: Option<String>,
    #[arg(long)]
    seq: Option<i64>,
    #[arg(long, default_value = "5")]
    before: i64,
    #[arg(long, default_value = "5")]
    after: i64,
    #[arg(long, default_value = "full")]
    redaction: String,
    #[arg(long)]
    keep_home_paths: bool,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UiCliArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    #[arg(long, default_value = "8787")]
    port: u16,
    #[arg(long, default_value = "full")]
    redaction: String,
    /// Optional token required on /api/* (falls back to AGENT_GRAPH_UI_TOKEN; auto-generated on tailnet bind).
    #[arg(long)]
    token: Option<String>,
}

#[derive(Debug, Subcommand)]
enum QuarantineCommands {
    /// List quarantined corrupt files and reasons.
    List(OutArgs),
}

#[derive(Debug, Serialize)]
struct AgentStageStats {
    sessions: usize,
    steps: usize,
    tool_calls: usize,
    file_touches: usize,
    files: usize,
    seconds: f64,
    root: String,
}

#[derive(Debug, Serialize)]
struct ExtractReport {
    mode: String,
    plan: String,
    tables: TableCounts,
    db: String,
    elapsed_seconds: f64,
    bad_lines: usize,
    skipped_lines: usize,
    /// Path searches cut short by a regex backtracking limit: text whose paths were not mined.
    #[serde(skip_serializing_if = "is_zero")]
    path_extraction_gaps: usize,
    failed_files: Vec<String>,
    redactions: BTreeMap<String, usize>,
    per_agent: BTreeMap<String, AgentStageStats>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &usize) -> bool {
    *n == 0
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

fn refuse_rebuild(at_risk: &[(String, Option<String>)], reason: &str, where_str: &str) -> bool {
    if at_risk.is_empty() {
        return false;
    }
    let mut by_agent: BTreeMap<&str, usize> = BTreeMap::new();
    for (agent, _) in at_risk {
        *by_agent.entry(agent.as_str()).or_insert(0) += 1;
    }
    eprintln!(
        "REFUSING full rebuild ({reason}): it would erase {} sessions whose transcripts are no longer {where_str} {by_agent:?}. The database is untouched.\n\
         Build into a different --out to compare, or pass --allow-history-loss to accept losing them.",
        at_risk.len()
    );
    for (agent, source) in at_risk.iter().take(5) {
        eprintln!(
            "  {agent}: {}",
            source
                .as_deref()
                .unwrap_or("(database records no source path)")
        );
    }
    true
}

fn backfill_unchanged_mirror(
    out_dir: &Path,
    mirror_idx: &mut MirrorIndex,
    plan: &Plan,
    prior_files: &BTreeMap<String, FileEntry>,
    quiet: bool,
) -> bool {
    let mut dirty = false;
    for key in &plan.seen_paths {
        if plan.todo_paths.contains(key) || mirror_idx.snapshots.contains_key(key) {
            continue;
        }
        let Some(entry) = prior_files.get(key) else {
            continue;
        };
        let path = PathBuf::from(key);
        if !path.exists() {
            continue;
        }
        match capture_file_into_index(mirror_idx, out_dir, &entry.agent, &path, &entry.sessions) {
            Ok(_) => dirty = true,
            Err(err) if !quiet => {
                eprintln!("  warning: mirror backfill failed for {key}: {err}");
            }
            Err(_) => {}
        }
    }
    dirty
}

/// Load parsed batches held back during an incremental refresh, in parse order. The first
/// one opens the database.
fn load_deferred(
    loader: &mut IncrementalStreamLoader,
    deferred: &mut Vec<(Vec<Emit>, BTreeSet<String>)>,
) -> anyhow::Result<()> {
    for (emits, stale) in deferred.drain(..) {
        loader.replace_batch(&emits, &stale)?;
    }
    Ok(())
}

/// Each file that held one session before this run and now holds a different
/// one, as (old id, new id).
fn session_id_changes(
    prior: &BTreeMap<String, FileEntry>,
    parsed: &BTreeMap<String, FileEntry>,
) -> Vec<(String, String)> {
    parsed
        .iter()
        .filter_map(|(key, entry)| {
            let prev = prior.get(key)?;
            match (prev.sessions.as_slice(), entry.sessions.as_slice()) {
                ([old], [new]) if old != new => Some((old.clone(), new.clone())),
                _ => None,
            }
        })
        .collect()
}

/// The id changes whose old id no file holds any more: annotations on an id
/// another file still holds stay with it.
fn annotation_renames(
    changes: Vec<(String, String)>,
    next_files: &BTreeMap<String, FileEntry>,
) -> BTreeMap<String, String> {
    if changes.is_empty() {
        return BTreeMap::new();
    }
    let live: BTreeSet<&str> = next_files
        .values()
        .flat_map(|e| e.sessions.iter().map(String::as_str))
        .collect();
    changes
        .into_iter()
        .filter(|(old, _)| !live.contains(old.as_str()))
        .collect()
}

/// Save the mirror index, then delete chunks that this run's captures replaced and nothing
/// references, under the mirror index lock.
fn save_mirror_and_release(
    out_dir: &Path,
    m_idx: &mut MirrorIndex,
    quiet: bool,
) -> anyhow::Result<()> {
    let st = save_mirror_index_and_release(out_dir, m_idx)?;
    if st.chunks_deleted > 0 && !quiet {
        eprintln!(
            "mirror: released {} replaced chunks ({} bytes)",
            st.chunks_deleted, st.bytes_deleted
        );
    }
    if st.snapshots_recaptured > 0 && !quiet {
        eprintln!(
            "mirror: captured {} snapshots again after another process released a chunk they reused",
            st.snapshots_recaptured
        );
    }
    if st.chunks_kept_for_retry > 0 {
        eprintln!(
            "warning: mirror: could not delete {} replaced chunks; `agent-graph mirror prune` removes them",
            st.chunks_kept_for_retry
        );
    }
    if st.snapshots_dropped > 0 {
        eprintln!(
            "warning: mirror: {} snapshots lost a chunk to another process and could not be captured again; they stay as before",
            st.snapshots_dropped
        );
    }
    Ok(())
}

fn run_extract(args: ExtractArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.clone().unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let manifest_path = out_dir.join("manifest.json");

    if args.report {
        if !db_path.exists() {
            eprintln!("No database at {}", db_path.display());
            return Ok(ExitCode::from(1));
        }
        print_report(&db_path)?;
        return Ok(ExitCode::SUCCESS);
    }

    let ops_cfg = load_ops_config(&out_dir)?;
    let redaction_mode = match args.redaction.as_deref() {
        Some(raw) => RedactionMode::parse(raw).map_err(anyhow::Error::msg)?,
        None if args.text.as_deref() == Some("raw") => RedactionMode::Off,
        None => ops_cfg.redaction_mode,
    };
    let text_mode = match args.text.as_deref() {
        Some(raw) => TextMode::parse(raw).map_err(anyhow::Error::msg)?,
        None if redaction_mode == RedactionMode::Off => TextMode::Raw,
        None => TextMode::TieredRedacted,
    };
    if args.redaction.is_some()
        && redaction_mode == RedactionMode::Off
        && matches!(
            text_mode,
            TextMode::TieredRedacted | TextMode::CompatPreview
        )
        && args.text.is_some()
    {
        bail!(
            "conflicting flags: --redaction off cannot be combined with --text {}",
            text_mode.as_manifest_str()
        );
    }
    if args.redaction.as_deref().is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "full" | "redacted" | "on"
        )
    }) && text_mode == TextMode::Raw
        && args.text.is_some()
    {
        bail!("conflicting flags: --redaction full cannot be combined with --text raw");
    }
    if (text_mode == TextMode::Raw || redaction_mode == RedactionMode::Off) && !args.quiet {
        eprintln!("WARNING: redaction=off / text=raw keeps unredacted credentials in DuckDB.");
    }

    let mut excluded_set: BTreeSet<String> = ops_cfg.excluded_agents.into_iter().collect();
    for raw_excl in &args.exclude_agents {
        excluded_set.insert(validate_agent_name(raw_excl)?);
    }
    let excluded_agents: Vec<String> = excluded_set.iter().cloned().collect();

    let (prov_cfg, local_source_id) = load_provenance_and_source(
        &out_dir,
        args.machines_config.as_deref(),
        args.source_id.as_deref(),
    )?;

    // Held to the end of the run: the database, its swap, the annotations, the manifest and
    // the mirror are written as one unit that no other writer may interleave with.
    let _db_write_lock = DbWriterLockGuard::acquire(&db_path)?;
    if recover_interrupted_swap(&db_path)? && !args.quiet {
        eprintln!("Finished a database swap that an earlier run left interrupted.");
    }
    if let Some(backup) = recover_missing_db(&db_path)?
        && !args.quiet
    {
        eprintln!(
            "Restored {} from {}, left by an interrupted database swap.",
            db_path.display(),
            backup.display()
        );
    }

    if args.from_archive {
        return run_extract_from_archive(
            &args,
            &out_dir,
            &db_path,
            &manifest_path,
            text_mode,
            redaction_mode,
            &excluded_set,
            &prov_cfg,
            &local_source_id,
        );
    }

    let agents = match args.agents {
        Some(list) => {
            for a in &list {
                if !ALL_AGENTS.contains(&a.as_str()) {
                    bail!("unknown agent '{a}' (expected one of {ALL_AGENTS:?})");
                }
            }
            list
        }
        None => default_agents(),
    };
    let roots = parse_roots(&args.roots)?;
    let fingerprint = current_fingerprint(args.schema_v1);
    let prov_fp = prov_cfg.fingerprint(&local_source_id);
    let prior_manifest = load_manifest(&manifest_path);

    let plan: Plan = build_plan_with_options(
        &agents,
        &roots,
        args.incremental,
        db_path.exists(),
        prior_manifest.as_ref(),
        text_mode.as_manifest_str(),
        redaction_mode.as_str(),
        &fingerprint,
        DERIVATION_VERSION,
        Some(&prov_fp),
        &excluded_agents,
        args.limit,
    );

    let started = Instant::now();
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    eprintln!(
        "{} -> {} (text={}, redaction={})",
        plan.summary(),
        out_dir.display(),
        text_mode.as_manifest_str(),
        redaction_mode.as_str()
    );

    let prior_files = prior_manifest
        .as_ref()
        .map(|m| &m.files)
        .cloned()
        .unwrap_or_default();

    let excluded_archived_paths: Vec<PathBuf> = prior_files
        .iter()
        .filter(|(_, e)| excluded_set.contains(&e.agent))
        .map(|(k, _)| PathBuf::from(k))
        .collect();

    let scoped_rebuild_partition = if plan.full
        && db_path.is_file()
        && !args.schema_v1
        && !plan.reason.contains("schema")
        && !is_schema_v1(&db_path).unwrap_or(true)
    {
        let part = partition_sessions_for_local_rebuild(&db_path, &local_source_id, &excluded_set)?;
        if part.excluded_preserved_count > 0 || part.remote_preserved_count > 0 {
            Some(part)
        } else {
            None
        }
    } else {
        None
    };

    // A full rebuild (a schema or derivation upgrade, say) reads every transcript again.
    // Those deleted from disk since the mirror captured them are read from their snapshot
    // instead, so the rebuild keeps their sessions rather than refusing or dropping them.
    // `--limit` truncates the listing on purpose, so it reads nothing extra from the mirror.
    let mirror_fill: Vec<(String, SnapshotEntry)> =
        if plan.full && !args.no_mirror && args.limit.is_none() {
            let index = load_mirror_index(&out_dir).context(
                "a full rebuild reads transcripts missing on disk from the mirror, and its index \
             could not be read; repair it, or pass --no-mirror to rebuild from disk alone",
            )?;
            mirror_fill_candidates(&index, &plan, &excluded_set, Some(agents.as_slice()))
        } else {
            Vec::new()
        };
    let mirror_fill_paths: Vec<PathBuf> = mirror_fill
        .iter()
        .map(|(_, s)| PathBuf::from(&s.source_path))
        .collect();

    if plan.full && !db_path.exists() && !args.allow_history_loss {
        require_readable_manifest(&manifest_path, prior_manifest.is_some())?;
        // No database to ask: the manifest and the mirror still list what earlier runs kept.
        // Excluded agents' sources do not count as present: with no database there are no
        // archived rows to keep, so the rebuild would drop their sessions.
        let mut planned: Vec<PathBuf> = plan.agent_files.values().flatten().cloned().collect();
        planned.extend(mirror_fill_paths.iter().cloned());
        // An unreadable mirror must stop the run: it may be the only record of a session.
        let mirror = load_mirror_index(&out_dir).context(
            "the database is missing, and the mirror index is needed to tell which sessions \
             a rebuild would drop; repair it, or pass --allow-history-loss to rebuild anyway",
        )?;
        let at_risk = history_at_risk_without_db(&prior_files, Some(&mirror), &planned);
        if refuse_rebuild(&at_risk, &plan.reason, "on disk") {
            eprintln!(
                "  The database is missing; these sessions are known from manifest.json and the mirror. \
                 A previous database may still be at {}.",
                last_good_db_path(&db_path).display()
            );
            return Ok(ExitCode::from(3));
        }
    }

    let guard = plan.full && db_path.exists() && !args.allow_history_loss;
    if guard {
        let mut planned: Vec<PathBuf> = plan.agent_files.values().flatten().cloned().collect();
        planned.extend(excluded_archived_paths.iter().cloned());
        planned.extend(mirror_fill_paths.iter().cloned());
        let at_risk = history_at_risk_for_source(
            &db_path,
            &planned,
            scoped_rebuild_partition
                .as_ref()
                .filter(|p| p.remote_preserved_count > 0)
                .map(|_| local_source_id.as_str()),
        )?;
        if refuse_rebuild(&at_risk, &plan.reason, "on disk") {
            return Ok(ExitCode::from(3));
        }
    }

    let newly_pruned_sessions: Vec<String> = plan
        .pruned_paths
        .iter()
        .filter_map(|k| prior_files.get(k))
        .flat_map(|e| e.sessions.iter().cloned())
        .collect();

    let mut mirror_idx: Option<MirrorIndex> = if args.no_mirror {
        None
    } else {
        Some(load_mirror_index(&out_dir)?)
    };

    if !plan.full && plan.n_files() == 0 && plan.stale_sessions.is_empty() {
        let restored_sessions: Vec<String> = plan
            .seen_paths
            .iter()
            .filter_map(|k| prior_files.get(k))
            .filter(|e| e.pruned == Some(true))
            .flat_map(|e| e.sessions.iter().cloned())
            .collect();
        if !args.schema_v1 {
            mark_pruned_flags(&db_path, &newly_pruned_sessions, &restored_sessions)?;
        }
        if let Some(ref mut m_idx) = mirror_idx
            && backfill_unchanged_mirror(&out_dir, m_idx, &plan, &prior_files, args.quiet)
        {
            save_mirror_and_release(&out_dir, m_idx, args.quiet)?;
        }
        if db_path.is_file() {
            let mut store_meta = BTreeMap::new();
            store_meta.insert(
                "redaction_mode".to_string(),
                redaction_mode.as_str().to_string(),
            );
            store_meta.insert(
                "text_mode".to_string(),
                text_mode.as_manifest_str().to_string(),
            );
            store_meta.insert(
                "schema_version".to_string(),
                if args.schema_v1 { "1" } else { "3" }.to_string(),
            );
            write_store_meta(&db_path, &store_meta)?;
        }
        let next_manifest = Manifest {
            version: 1,
            text_mode: text_mode.as_manifest_str().to_string(),
            redaction_mode: redaction_mode.as_str().to_string(),
            schema_fingerprint: fingerprint,
            derivation_version: DERIVATION_VERSION,
            provenance_fingerprint: Some(prov_fp),
            built_at: now.clone(),
            files: merge_files(&prior_files, &BTreeMap::new(), &plan, &now),
        };
        write_manifest(&manifest_path, &next_manifest)?;
        println!(
            "Nothing changed across {} transcripts ({:.1}s). Database untouched: {}",
            plan.unchanged,
            started.elapsed().as_secs_f64(),
            db_path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    const BATCH_MAX_FILES: usize = 32;
    const BATCH_MAX_STEPS: usize = 50_000;
    // An incremental refresh parses everything before it opens the database, so DuckDB's
    // write lock (which keeps MCP and web UI readers out) is held only for the load. Parsed
    // batches wait in memory up to this many steps; past it they load as they come.
    const DEFER_MAX_STEPS: usize = 250_000;

    let (preserve_scoped_sessions, mut batch_stale): (bool, BTreeSet<String>) =
        if let Some(part) = scoped_rebuild_partition {
            (true, part.active_local_sessions.into_iter().collect())
        } else {
            (false, BTreeSet::new())
        };

    let mut full_loader = if plan.full && !preserve_scoped_sessions {
        Some(FullStreamLoader::new(&db_path, args.schema_v1)?)
    } else {
        None
    };
    let mut inc_loader = if full_loader.is_none() {
        Some(IncrementalStreamLoader::new(&db_path, args.schema_v1)?)
    } else {
        None
    };

    if let Some(ref mut m_idx) = mirror_idx {
        backfill_unchanged_mirror(&out_dir, m_idx, &plan, &prior_files, args.quiet);
    }

    let mut batch: Vec<Emit> = Vec::with_capacity(BATCH_MAX_FILES);
    let mut batch_steps = 0usize;
    let mut deferred: Vec<(Vec<Emit>, BTreeSet<String>)> = Vec::new();
    let mut deferred_steps = 0usize;
    let mut parsed_files: BTreeMap<String, FileEntry> = BTreeMap::new();
    let mut staged_paths: Vec<PathBuf> = Vec::new();
    let mut staged_keys: BTreeSet<String> = BTreeSet::new();
    let mut per_agent_stats: BTreeMap<String, AgentStageStats> = BTreeMap::new();
    let mut total_redactions: BTreeMap<String, usize> = BTreeMap::new();
    let mut rot_builder = SecretRotationBuilder::default();
    let mut bad_lines = 0usize;
    let mut skipped_lines = 0usize;
    let mut failed_files = Vec::new();

    for (agent, files) in &plan.agent_files {
        let agent_started = Instant::now();
        let root = plan
            .roots
            .get(agent)
            .cloned()
            .unwrap_or_else(|| default_root(agent));
        let mut sessions_c = 0usize;
        let mut steps_c = 0usize;
        let mut calls_c = 0usize;
        let mut touches_c = 0usize;
        let mut files_c = 0usize;

        for (idx, path) in files.iter().enumerate() {
            let fresh = stat_entry_for_agent(agent, path);
            let key = manifest_key(path);
            match parse_agent_file(agent, path, text_mode) {
                Ok(mut emit) => {
                    enforce_emit_redaction(&mut emit, redaction_mode);
                    apply_provenance(&mut emit, &prov_cfg, &local_source_id, "local");
                    if emit.bad_lines > 0
                        && let Err(qerr) = quarantine_file(
                            &out_dir,
                            path,
                            "input",
                            &format!("malformed JSONL lines: {}", emit.bad_lines),
                        )
                        && !args.quiet
                    {
                        eprintln!("warning: could not quarantine {}: {qerr}", path.display());
                    }
                    sessions_c += emit.sessions.len();
                    steps_c += emit.steps.len();
                    calls_c += emit.tool_calls.len();
                    touches_c += emit.file_touches.len();
                    files_c += 1;
                    bad_lines += emit.bad_lines;
                    skipped_lines += emit.skipped_lines;
                    for (k, v) in &emit.redactions {
                        *total_redactions.entry(k.clone()).or_insert(0) += v;
                    }
                    let sess_ids: Vec<String> =
                        emit.sessions.iter().map(|s| s.session_id.clone()).collect();
                    rot_builder.record(&emit.secret_findings, agent, &sess_ids, Some(&key));
                    if let Some(ref mut m_idx) = mirror_idx
                        && (emit.bad_lines == 0
                            || !emit.steps.is_empty()
                            || !m_idx.snapshots.contains_key(&key))
                        && let Err(err) =
                            capture_file_into_index(m_idx, &out_dir, agent, path, &sess_ids)
                        && !args.quiet
                    {
                        eprintln!(
                            "  warning: mirror capture failed for {}: {err}",
                            path.display()
                        );
                    }
                    if let Some((size, mtime_ns)) = fresh {
                        parsed_files.insert(
                            key.clone(),
                            FileEntry {
                                agent: agent.clone(),
                                size,
                                mtime_ns,
                                sessions: sess_ids,
                                pruned: None,
                                pruned_at: None,
                            },
                        );
                    }
                    if let Some(sids) = plan.stale_by_path.get(&key) {
                        batch_stale.extend(sids.iter().cloned());
                    }
                    for s in &emit.sessions {
                        batch_stale.insert(s.session_id.clone());
                    }
                    staged_keys.insert(key);
                    staged_paths.push(path.clone());
                    batch_steps += emit.steps.len();
                    batch.push(emit);

                    if batch.len() >= BATCH_MAX_FILES || batch_steps >= BATCH_MAX_STEPS {
                        if let Some(loader) = full_loader.as_mut() {
                            loader.append_batch(&batch)?;
                            batch.clear();
                            batch_stale.clear();
                        } else {
                            deferred_steps += batch_steps;
                            deferred.push((
                                std::mem::take(&mut batch),
                                std::mem::take(&mut batch_stale),
                            ));
                            if deferred_steps >= DEFER_MAX_STEPS
                                && let Some(loader) = inc_loader.as_mut()
                            {
                                load_deferred(loader, &mut deferred)?;
                                deferred_steps = 0;
                            }
                        }
                        batch_steps = 0;
                    }
                }
                Err(exc) => {
                    let msg = exc.to_string();
                    if let Err(qerr) = quarantine_file(&out_dir, path, "input", &msg)
                        && !args.quiet
                    {
                        eprintln!("warning: could not quarantine {}: {qerr}", path.display());
                    }
                    failed_files.push(format!("{}: {msg}", path.display()));
                }
            }
            if (idx + 1) % 100 == 0 || (idx + 1) == files.len() {
                eprintln!(
                    "  {agent}: {}/{} files ({steps_c} steps)",
                    idx + 1,
                    files.len()
                );
            }
        }

        per_agent_stats.insert(
            agent.clone(),
            AgentStageStats {
                sessions: sessions_c,
                steps: steps_c,
                tool_calls: calls_c,
                file_touches: touches_c,
                files: files_c,
                seconds: (agent_started.elapsed().as_secs_f64() * 10.0).round() / 10.0,
                root: root.to_string_lossy().into_owned(),
            },
        );
    }

    if !mirror_fill.is_empty() {
        let fill_tmp = tempfile::tempdir()?;
        let mut filled = 0usize;
        let mut fill_failed = 0usize;
        for (idx, (key, snap)) in mirror_fill.iter().enumerate() {
            let staged = stage_archive_path(fill_tmp.path(), idx, key);
            let parsed = materialize_snapshot(&out_dir, snap, &staged).and_then(|()| {
                parse_agent_file(&snap.agent, &staged, text_mode).map_err(anyhow::Error::from)
            });
            match parsed {
                Ok(mut emit) => {
                    enforce_emit_redaction(&mut emit, redaction_mode);
                    let on_disk = Path::new(&snap.source_path).exists();
                    for s in &mut emit.sessions {
                        s.source_path = snap.source_path.clone();
                        if !args.schema_v1 {
                            s.source_pruned = !on_disk;
                        }
                    }
                    apply_provenance(&mut emit, &prov_cfg, &local_source_id, "local");
                    for (k, v) in &emit.redactions {
                        *total_redactions.entry(k.clone()).or_insert(0) += v;
                    }
                    let sess_ids: Vec<String> =
                        emit.sessions.iter().map(|s| s.session_id.clone()).collect();
                    rot_builder.record(
                        &emit.secret_findings,
                        &snap.agent,
                        &sess_ids,
                        Some(key.as_str()),
                    );
                    let pruned_at = prior_files
                        .get(key)
                        .and_then(|e| e.pruned_at.clone())
                        .unwrap_or_else(|| now.clone());
                    parsed_files.insert(
                        key.clone(),
                        FileEntry {
                            agent: snap.agent.clone(),
                            size: snap.size,
                            mtime_ns: snap.mtime_ns,
                            sessions: sess_ids,
                            pruned: if on_disk { None } else { Some(true) },
                            pruned_at: if on_disk { None } else { Some(pruned_at) },
                        },
                    );
                    for s in &emit.sessions {
                        batch_stale.insert(s.session_id.clone());
                    }
                    staged_keys.insert(key.clone());
                    staged_paths.push(PathBuf::from(&snap.source_path));
                    batch_steps += emit.steps.len();
                    batch.push(emit);
                    filled += 1;
                    if batch.len() >= BATCH_MAX_FILES || batch_steps >= BATCH_MAX_STEPS {
                        if let Some(loader) = full_loader.as_mut() {
                            loader.append_batch(&batch)?;
                            batch.clear();
                            batch_stale.clear();
                        } else {
                            deferred_steps += batch_steps;
                            deferred.push((
                                std::mem::take(&mut batch),
                                std::mem::take(&mut batch_stale),
                            ));
                            if deferred_steps >= DEFER_MAX_STEPS
                                && let Some(loader) = inc_loader.as_mut()
                            {
                                load_deferred(loader, &mut deferred)?;
                                deferred_steps = 0;
                            }
                        }
                        batch_steps = 0;
                    }
                }
                Err(err) => {
                    fill_failed += 1;
                    failed_files.push(format!("{} (from the mirror): {err:#}", snap.source_path));
                }
            }
        }
        if !args.quiet {
            eprintln!("  read {filled} transcript(s) missing on disk from the mirror");
        }
        if fill_failed > 0 && !args.allow_history_loss {
            eprintln!(
                "REFUSING rebuild ({}): {fill_failed} transcript(s) missing on disk could not be read from the mirror. Database untouched; run `agent-graph mirror verify`, or pass --allow-history-loss to proceed.",
                plan.reason
            );
            drop(full_loader);
            drop(inc_loader);
            return Ok(ExitCode::from(3));
        }
    }

    if !batch.is_empty() || !batch_stale.is_empty() {
        if let Some(loader) = full_loader.as_mut() {
            loader.append_batch(&batch)?;
            batch.clear();
            batch_stale.clear();
        } else {
            deferred.push((std::mem::take(&mut batch), std::mem::take(&mut batch_stale)));
        }
    }

    if guard {
        if full_loader.is_some() {
            let mut present = staged_paths.clone();
            present.extend(excluded_archived_paths);
            let at_risk = history_at_risk(&db_path, &present)?;
            if refuse_rebuild(&at_risk, &plan.reason, "readable") {
                drop(full_loader);
                return Ok(ExitCode::from(3));
            }
        } else if !failed_files.is_empty() {
            eprintln!(
                "REFUSING rebuild ({}): {} active transcript(s) failed to parse. Database untouched; pass --allow-history-loss to proceed.",
                plan.reason,
                failed_files.len()
            );
            drop(inc_loader);
            return Ok(ExitCode::from(3));
        }
    }

    // A file whose re-parse gives its session a new id (a Claude Code subagent
    // scoped to its session folder, say) takes that session's annotations along.
    let id_changes = session_id_changes(&prior_files, &parsed_files);

    if plan.full {
        keep_pre_rebuild(&db_path, args.quiet);
    }
    eprintln!("Loading into DuckDB...");
    if let Some(loader) = inc_loader.as_mut() {
        load_deferred(loader, &mut deferred)?;
    }
    let (counts, next_files) = if let Some(loader) = full_loader {
        let counts = loader.finish()?;
        (counts, parsed_files)
    } else if preserve_scoped_sessions {
        let mut loader = inc_loader.expect("incremental loader initialized");
        loader.set_rotate_generation(true);
        let counts = loader.finish(&[], &[])?;
        let mut combined = BTreeMap::new();
        for (k, entry) in &prior_files {
            if excluded_set.contains(&entry.agent) {
                combined.insert(k.clone(), entry.clone());
            }
        }
        for (k, entry) in parsed_files {
            combined.insert(k, entry);
        }
        (counts, combined)
    } else {
        let loader = inc_loader.expect("incremental loader initialized");
        let mut restored_sessions: Vec<String> = Vec::new();
        for key in &plan.seen_paths {
            if (!plan.todo_paths.contains(key) || staged_keys.contains(key))
                && let Some(entry) = prior_files.get(key)
                && entry.pruned == Some(true)
            {
                restored_sessions.extend(entry.sessions.iter().cloned());
            }
        }
        let counts = loader.finish(&newly_pruned_sessions, &restored_sessions)?;
        let merged = merge_files(&prior_files, &parsed_files, &plan, &now);
        (counts, merged)
    };

    let renames = annotation_renames(id_changes, &next_files);
    if !renames.is_empty() {
        let moved = rename_annotation_sessions(&out_dir, &renames)?;
        if moved > 0 && !args.quiet {
            eprintln!("  moved {moved} annotation(s) to renamed sessions");
        }
    }

    let mut store_meta = BTreeMap::new();
    store_meta.insert(
        "redaction_mode".to_string(),
        redaction_mode.as_str().to_string(),
    );
    store_meta.insert(
        "text_mode".to_string(),
        text_mode.as_manifest_str().to_string(),
    );
    store_meta.insert(
        "schema_version".to_string(),
        if args.schema_v1 { "1" } else { "3" }.to_string(),
    );
    write_store_meta(&db_path, &store_meta)?;

    let rot_report = rot_builder.finish(now.clone(), redaction_mode);
    if args.rotation_report.is_some() || rot_report.total_findings > 0 {
        let rot_path = args
            .rotation_report
            .clone()
            .unwrap_or_else(|| out_dir.join("secret-rotation-report.json"));
        write_rotation_report(&rot_path, &rot_report)?;
    }

    let next_manifest = Manifest {
        version: 1,
        text_mode: text_mode.as_manifest_str().to_string(),
        redaction_mode: redaction_mode.as_str().to_string(),
        schema_fingerprint: fingerprint,
        derivation_version: DERIVATION_VERSION,
        provenance_fingerprint: Some(prov_fp),
        built_at: now,
        files: next_files,
    };
    write_manifest(&manifest_path, &next_manifest)?;
    if let Some(ref mut m_idx) = mirror_idx {
        save_mirror_and_release(&out_dir, m_idx, args.quiet)?;
    }

    let elapsed = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    let path_extraction_gaps = take_path_extraction_gaps();
    let report = ExtractReport {
        mode: if plan.full { "full" } else { "incremental" }.to_string(),
        plan: plan.summary(),
        tables: counts.clone(),
        db: db_path.to_string_lossy().into_owned(),
        elapsed_seconds: elapsed,
        bad_lines,
        skipped_lines,
        path_extraction_gaps,
        failed_files: failed_files.clone(),
        redactions: total_redactions.clone(),
        per_agent: per_agent_stats,
    };
    std::fs::write(
        out_dir.join("extract-report.json"),
        serde_json::to_string_pretty(&report)?,
    )?;

    println!("\nDatabase: {}", db_path.display());
    for (agent, st) in &report.per_agent {
        println!(
            "  {agent:<14} {:>5} files  {:>5} sessions  {:>7} steps  {:>6} touches  {}s",
            st.files, st.sessions, st.steps, st.file_touches, st.seconds
        );
    }
    println!(
        "  TOTAL        rows: sessions={}, steps={}, tool_calls={}, file_touches={}",
        counts.sessions, counts.steps, counts.tool_calls, counts.file_touches
    );
    if !total_redactions.is_empty() {
        println!("  redacted: {total_redactions:?}");
    }
    if bad_lines > 0 || skipped_lines > 0 {
        println!("  skipped_lines={skipped_lines}  bad_lines={bad_lines}");
    }
    if path_extraction_gaps > 0 {
        println!(
            "  path_extraction_gaps={path_extraction_gaps} (text whose file paths were not mined)"
        );
    }
    if !failed_files.is_empty() {
        println!("  failed_files={}", failed_files.len());
    }
    println!("  elapsed: {elapsed}s");

    if !args.quiet {
        print_report(&db_path)?;
    }

    // Touch os_path_key so clippy doesn't warn on unused helper if referenced only from lib tests.
    let _ = os_path_key(Path::new("."));

    Ok(ExitCode::SUCCESS)
}

fn run_migrate(args: MigrateArgs) -> anyhow::Result<ExitCode> {
    let db_path = args
        .db
        .unwrap_or_else(|| default_out_dir().join("agentgraph.duckdb"));
    if !db_path.exists() {
        bail!("database not found: {}", db_path.display());
    }
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let backup_path = args
        .backup
        .unwrap_or_else(|| db_path.with_file_name(format!("agentgraph.pre-v2-{stamp}.duckdb")));
    // No other writer may change the database or its WAL while they are copied and migrated.
    let _db_write_lock = DbWriterLockGuard::acquire(&db_path)?;
    backup_db_with_wal(&db_path, &backup_path)?;
    println!("Backup created: {}", backup_path.display());

    let counts = migrate_in_place(&db_path)?;
    println!(
        "Migrated {} in place to v2: sessions={}, steps={}, tool_calls={}, file_touches={}",
        db_path.display(),
        counts.sessions,
        counts.steps,
        counts.tool_calls,
        counts.file_touches
    );

    if let Some(parent) = db_path.parent() {
        let manifest_path = parent.join("manifest.json");
        if manifest_path.exists() {
            let manifest_backup = parent.join(format!("manifest.pre-v2-{stamp}.json"));
            std::fs::copy(&manifest_path, &manifest_backup).with_context(|| {
                format!("creating manifest backup {}", manifest_backup.display())
            })?;
            println!("Manifest backup created: {}", manifest_backup.display());

            if let Some(mut m) = load_manifest(&manifest_path) {
                let pruned_sessions: Vec<String> = m
                    .files
                    .values()
                    .filter(|f| f.pruned == Some(true))
                    .flat_map(|f| f.sessions.iter().cloned())
                    .collect();
                mark_pruned_flags(&db_path, &pruned_sessions, &[])?;
                let fp = current_fingerprint(false);
                m.schema_fingerprint = fp.clone();
                if m.provenance_fingerprint.is_none()
                    && let Ok((cfg, src_id)) = load_provenance_and_source(parent, None, None)
                {
                    m.provenance_fingerprint = Some(cfg.fingerprint(&src_id));
                }
                m.built_at = Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
                write_manifest(&manifest_path, &m)?;
                println!(
                    "Updated manifest: {} (fingerprint={fp})",
                    manifest_path.display()
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Mirror snapshots a full rebuild reads in place of transcripts missing from `plan`:
/// every snapshot with sessions, of an agent the rebuild covers, whose source the plan
/// does not read from disk.
fn mirror_fill_candidates(
    index: &MirrorIndex,
    plan: &Plan,
    excluded: &BTreeSet<String>,
    agents: Option<&[String]>,
) -> Vec<(String, SnapshotEntry)> {
    let planned: BTreeSet<String> = plan
        .agent_files
        .values()
        .flatten()
        .map(|p| manifest_key(p))
        .collect();
    index
        .snapshots
        .iter()
        .filter(|(_, s)| {
            !s.sessions.is_empty()
                && !excluded.contains(&s.agent)
                && agents.is_none_or(|a| a.iter().any(|x| x == &s.agent))
                && !planned.contains(&manifest_key(Path::new(&s.source_path)))
        })
        .map(|(k, s)| (k.clone(), s.clone()))
        .collect()
}

/// Keep the database a full rebuild is about to replace; a failure only warns, since the
/// swap still leaves the usual last good copy.
fn keep_pre_rebuild(db_path: &Path, quiet: bool) {
    match keep_pre_rebuild_copy(db_path) {
        Ok(Some(kept)) if !quiet => eprintln!(
            "  kept the database before this rebuild at {}",
            kept.display()
        ),
        Ok(_) => {}
        Err(err) if !quiet => {
            eprintln!("  warning: could not keep the database before this rebuild: {err:#}")
        }
        Err(_) => {}
    }
}

fn stage_archive_path(root: &Path, idx: usize, source_key: &str) -> PathBuf {
    let mut dest = root.to_path_buf();
    for comp in Path::new(source_key).components() {
        if let std::path::Component::Normal(seg) = comp {
            dest.push(seg);
        }
    }
    if dest == root || dest.exists() {
        let mut fallback = root.join(format!("s{idx}"));
        for comp in Path::new(source_key).components() {
            if let std::path::Component::Normal(seg) = comp {
                fallback.push(seg);
            }
        }
        if fallback == root.join(format!("s{idx}")) {
            fallback.push(format!("{idx}.jsonl"));
        }
        return fallback;
    }
    dest
}

fn load_provenance_and_source(
    out_dir: &Path,
    explicit_cfg: Option<&Path>,
    explicit_source: Option<&str>,
) -> anyhow::Result<(ProvenanceConfig, String)> {
    let cfg_path = explicit_cfg
        .map(PathBuf::from)
        .unwrap_or_else(|| out_dir.join("machines.json"));
    let cfg = ProvenanceConfig::load_or_default(&cfg_path)?;
    let source_id = explicit_source
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| cfg.local_source_id.clone())
        .unwrap_or_else(default_local_source_id);
    Ok((cfg, source_id))
}

/// With no database to ask, the manifest is one of the two records of what earlier runs kept:
/// one that exists but cannot be loaded may list sessions nothing else does, so it stops the
/// run instead of counting as empty.
fn require_readable_manifest(manifest_path: &Path, loaded: bool) -> anyhow::Result<()> {
    if !loaded && manifest_path.exists() {
        bail!(
            "the database is missing and {} cannot be read (or is from another version), so the \
             sessions it lists cannot be checked; repair it, or pass --allow-history-loss to \
             rebuild anyway",
            manifest_path.display()
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_extract_from_archive(
    args: &ExtractArgs,
    out_dir: &Path,
    db_path: &Path,
    manifest_path: &Path,
    text_mode: TextMode,
    redaction_mode: RedactionMode,
    excluded_set: &BTreeSet<String>,
    prov_cfg: &ProvenanceConfig,
    local_source_id: &str,
) -> anyhow::Result<ExitCode> {
    let started = Instant::now();
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let fingerprint = current_fingerprint(args.schema_v1);
    let index = load_mirror_index(out_dir)?;
    if index.snapshots.is_empty() {
        bail!("no mirrored snapshots found under {}", out_dir.display());
    }

    let agent_filter: Option<BTreeSet<&str>> = args
        .agents
        .as_ref()
        .map(|list| list.iter().map(String::as_str).collect());
    let mut selected: Vec<(&String, &agent_graph_core::mirror::SnapshotEntry)> = index
        .snapshots
        .iter()
        .filter(|(_, s)| {
            !excluded_set.contains(s.agent.as_str())
                && agent_filter
                    .as_ref()
                    .is_none_or(|f| f.contains(s.agent.as_str()))
        })
        .collect();
    if let Some(lim) = args.limit {
        selected.truncate(lim);
    }

    if !args.allow_history_loss {
        let present: Vec<PathBuf> = selected
            .iter()
            .map(|(_, s)| PathBuf::from(&s.source_path))
            .collect();
        if db_path.exists() {
            let at_risk = history_at_risk(db_path, &present)?;
            if refuse_rebuild(&at_risk, "archive rebuild requested", "in mirror") {
                return Ok(ExitCode::from(3));
            }
        } else {
            // No database to ask: the manifest and the whole mirror, including the snapshots
            // this selection leaves out, list what earlier runs kept.
            let prior = load_manifest(manifest_path);
            require_readable_manifest(manifest_path, prior.is_some())?;
            let prior_files = prior.map(|m| m.files).unwrap_or_default();
            let at_risk = history_at_risk_without_db(&prior_files, Some(&index), &present);
            if refuse_rebuild(&at_risk, "archive rebuild requested", "in mirror") {
                eprintln!(
                    "  The database is missing; these sessions are known from manifest.json and the mirror. \
                     A previous database may still be at {}.",
                    last_good_db_path(db_path).display()
                );
                return Ok(ExitCode::from(3));
            }
        }
    }

    eprintln!(
        "archive rebuild: {} snapshots -> {} (text={}, redaction={})",
        selected.len(),
        out_dir.display(),
        text_mode.as_manifest_str(),
        redaction_mode.as_str()
    );
    let tmp = tempfile::tempdir()?;
    let mut loader = FullStreamLoader::new(db_path, args.schema_v1)?;
    const BATCH_MAX_FILES: usize = 32;
    const BATCH_MAX_STEPS: usize = 50_000;
    let mut batch: Vec<Emit> = Vec::with_capacity(BATCH_MAX_FILES);
    let mut batch_steps = 0usize;
    let mut next_files: BTreeMap<String, FileEntry> = BTreeMap::new();
    let mut failed_files = Vec::new();
    let mut total_redactions: BTreeMap<String, usize> = BTreeMap::new();
    let mut rot_builder = SecretRotationBuilder::default();

    let mut by_agent: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for (idx, (key, snap)) in selected.into_iter().enumerate() {
        by_agent
            .entry(snap.agent.as_str())
            .or_default()
            .push((idx, key, snap));
    }

    for (agent_name, agent_snaps) in by_agent {
        let agent_stage = tmp.path().join(agent_name);
        let mut staged_items = Vec::with_capacity(agent_snaps.len());
        for (idx, key, snap) in agent_snaps {
            let staged = stage_archive_path(&agent_stage, idx, key);
            materialize_snapshot(out_dir, snap, &staged)?;
            staged_items.push((key, snap, staged));
        }

        for (key, snap, staged) in staged_items {
            match parse_agent_file(&snap.agent, &staged, text_mode) {
                Ok(mut emit) => {
                    enforce_emit_redaction(&mut emit, redaction_mode);
                    let on_disk = Path::new(&snap.source_path).exists();
                    for s in &mut emit.sessions {
                        s.source_path = snap.source_path.clone();
                        if !args.schema_v1 {
                            s.source_pruned = !on_disk;
                        }
                    }
                    apply_provenance(&mut emit, prov_cfg, local_source_id, "local");
                    for (rk, rv) in &emit.redactions {
                        *total_redactions.entry(rk.clone()).or_insert(0) += rv;
                    }
                    let sess_ids: Vec<String> =
                        emit.sessions.iter().map(|s| s.session_id.clone()).collect();
                    rot_builder.record(
                        &emit.secret_findings,
                        &snap.agent,
                        &sess_ids,
                        Some(&snap.source_path),
                    );
                    next_files.insert(
                        key.to_string(),
                        FileEntry {
                            agent: snap.agent.clone(),
                            size: snap.size,
                            mtime_ns: snap.mtime_ns,
                            sessions: sess_ids,
                            pruned: if on_disk { None } else { Some(true) },
                            pruned_at: if on_disk { None } else { Some(now.clone()) },
                        },
                    );
                    batch_steps += emit.steps.len();
                    batch.push(emit);
                    if batch.len() >= BATCH_MAX_FILES || batch_steps >= BATCH_MAX_STEPS {
                        loader.append_batch(&batch)?;
                        batch.clear();
                        batch_steps = 0;
                    }
                }
                Err(exc) => {
                    let msg = exc.to_string();
                    if let Err(qerr) = quarantine_file(out_dir, &staged, "input", &msg)
                        && !args.quiet
                    {
                        eprintln!("warning: could not quarantine {key}: {qerr}");
                    }
                    failed_files.push(format!("{key}: {msg}"));
                }
            }
        }
        let _ = std::fs::remove_dir_all(&agent_stage);
    }
    if !batch.is_empty() {
        loader.append_batch(&batch)?;
        batch.clear();
    }
    if !failed_files.is_empty() && db_path.exists() && !args.allow_history_loss {
        eprintln!(
            "REFUSING archive rebuild: {} snapshot(s) failed to parse. Database untouched; pass --allow-history-loss to overwrite anyway.",
            failed_files.len()
        );
        drop(loader);
        return Ok(ExitCode::from(3));
    }
    keep_pre_rebuild(db_path, args.quiet);
    let counts = loader.finish()?;
    let prov_fp = prov_cfg.fingerprint(local_source_id);
    let mut store_meta = BTreeMap::new();
    store_meta.insert(
        "redaction_mode".to_string(),
        redaction_mode.as_str().to_string(),
    );
    store_meta.insert(
        "text_mode".to_string(),
        text_mode.as_manifest_str().to_string(),
    );
    store_meta.insert(
        "schema_version".to_string(),
        if args.schema_v1 { "1" } else { "3" }.to_string(),
    );
    write_store_meta(db_path, &store_meta)?;

    let rot_report = rot_builder.finish(now.clone(), redaction_mode);
    if args.rotation_report.is_some() || rot_report.total_findings > 0 {
        let rot_path = args
            .rotation_report
            .clone()
            .unwrap_or_else(|| out_dir.join("secret-rotation-report.json"));
        write_rotation_report(&rot_path, &rot_report)?;
    }

    let next_manifest = Manifest {
        version: 1,
        text_mode: text_mode.as_manifest_str().to_string(),
        redaction_mode: redaction_mode.as_str().to_string(),
        schema_fingerprint: fingerprint,
        derivation_version: DERIVATION_VERSION,
        provenance_fingerprint: Some(prov_fp),
        built_at: now,
        files: next_files,
    };
    write_manifest(manifest_path, &next_manifest)?;
    println!(
        "  ARCHIVE TOTAL rows: sessions={}, steps={}, tool_calls={}, file_touches={} ({:.1}s)",
        counts.sessions,
        counts.steps,
        counts.tool_calls,
        counts.file_touches,
        started.elapsed().as_secs_f64()
    );
    if !total_redactions.is_empty() {
        println!("  redacted: {total_redactions:?}");
    }
    if !failed_files.is_empty() {
        println!("  failed_files={}", failed_files.len());
    }
    if !args.quiet {
        print_report(db_path)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_refresh(args: RefreshArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let extract_args = ExtractArgs {
        out: Some(out_dir.clone()),
        incremental: true,
        allow_history_loss: false,
        text: None,
        redaction: None,
        agents: None,
        exclude_agents: Vec::new(),
        limit: None,
        roots: Vec::new(),
        quiet: args.quiet,
        report: false,
        schema_v1: false,
        no_mirror: args.no_mirror,
        from_archive: false,
        source_id: None,
        machines_config: None,
        rotation_report: None,
    };
    let code = run_extract(extract_args)?;
    if code != ExitCode::SUCCESS {
        return Ok(code);
    }

    let db_path = out_dir.join("agentgraph.duckdb");
    if !args.no_index && db_path.is_file() {
        let idx_path = default_search_index_path(&db_path);
        let model = std::env::var("AGENT_GRAPH_EMBED_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "embeddinggemma".to_string());
        let embedder = resolve_cli_embedder(false, None, model)?;
        let stats =
            build_or_refresh_search_index(&db_path, &idx_path, Some(&*embedder), args.force_index)?;
        if !args.quiet {
            println!(
                "search_index: {} (docs={}, sessions={}, rebuilt={}, {}ms)",
                stats.index_path.display(),
                stats.docs,
                stats.sessions,
                stats.rebuilt,
                stats.duration_ms
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_status(args: StatusArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let report = compute_health(&out_dir)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!("out_dir: {}", report.out_dir);
    println!(
        "health:  {}  stale={}  age_secs={}  threshold={}s",
        if report.healthy {
            "HEALTHY"
        } else {
            "NEEDS_ATTENTION"
        },
        report.stale,
        report
            .age_secs
            .map_or_else(|| "(unknown)".to_string(), |s| s.to_string()),
        report.stale_threshold_secs
    );
    println!(
        "privacy: redaction_mode={}  db_meta={}  text_mode={}",
        report.redaction_mode,
        report
            .db_meta_redaction_mode
            .as_deref()
            .unwrap_or("(unset)"),
        report.text_mode.as_deref().unwrap_or("(unset)")
    );
    if !report.excluded_agents.is_empty() {
        println!("excluded_agents: {}", report.excluded_agents.join(", "));
    }
    println!(
        "manifest: exists={}  built_at={}",
        report.manifest_exists,
        report.built_at.as_deref().unwrap_or("(none)")
    );
    if let Some(ref c) = report.counts {
        println!(
            "db: {} (schema=v{}, sessions={}, steps={}, tool_calls={}, file_touches={})",
            report.database_path,
            report.schema_version.unwrap_or(1),
            c.sessions,
            c.steps,
            c.tool_calls,
            c.file_touches
        );
    } else {
        println!("db: (none)");
    }
    println!(
        "search_index: exists={}  fresh={}",
        report.search_index_exists, report.search_index_fresh
    );
    println!(
        "mirror: snapshots={}  unverified={}  quarantine={}  gaps={:?}",
        report.mirror_snapshots,
        report.mirror_unverified,
        report.quarantine_count,
        report.gap_counts
    );
    for w in &report.warnings {
        println!("  warning: {w}");
    }
    println!("next: {}", report.recommended_next_command);
    Ok(ExitCode::SUCCESS)
}

fn run_doctor_cmd(args: DoctorArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    if let Some(plan_path) = args.apply_plan {
        let fp = args
            .fingerprint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .context("--apply-plan requires --fingerprint <sha256> from a dry-run doctor plan")?;
        let res = apply_repair_plan(&out_dir, &plan_path, fp)?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            println!(
                "Applied repair plan (fingerprint={}, actions={}):",
                res.fingerprint, res.actions_executed
            );
            for line in &res.summary {
                println!("  - {line}");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let report = run_doctor(&out_dir)?;
    let written_plan = if args.write_plan {
        write_repair_plan(&out_dir, &report)?
    } else {
        None
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        if let Some(p) = written_plan {
            eprintln!("wrote repair plan: {}", p.display());
        }
    } else {
        println!(
            "Doctor [{}]: {}",
            report.out_dir,
            if report.healthy {
                "HEALTHY"
            } else {
                "ISSUES FOUND"
            }
        );
        for c in &report.checks {
            let tag = match c.severity {
                CheckSeverity::Pass => "PASS",
                CheckSeverity::Warn => "WARN",
                CheckSeverity::Fail => "FAIL",
            };
            println!("  [{tag}] {}: {} ({})", c.id, c.summary, c.detail);
        }
        if let Some(ref plan) = report.repair_plan {
            println!("\nDry-run repair plan (fingerprint: {}):", plan.fingerprint);
            for a in &plan.actions {
                println!("  - {:?}: {} ({})", a.kind, a.target, a.reason);
            }
            if let Some(p) = written_plan {
                println!(
                    "Saved plan to {}\nApply with: agent-graph doctor --out \"{}\" --apply-plan \"{}\" --fingerprint {}",
                    p.display(),
                    out_dir.display(),
                    p.display(),
                    plan.fingerprint
                );
            } else {
                println!("Write plan with: agent-graph doctor --write-plan");
            }
        }
        println!("next: {}", report.recommended_next_command);
    }
    Ok(
        if report
            .checks
            .iter()
            .any(|c| c.severity == CheckSeverity::Fail)
        {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        },
    )
}

fn run_selftest_cmd(args: SelftestArgs) -> anyhow::Result<ExitCode> {
    let report = run_selftest()?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Selftest: {} ({}ms)",
            if report.passed { "PASS" } else { "FAIL" },
            report.duration_ms
        );
        for c in &report.checks {
            println!(
                "  [{}] {}: {}",
                if c.passed { "PASS" } else { "FAIL" },
                c.name,
                c.detail
            );
        }
    }
    Ok(if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run_config_cmd(args: ConfigArgs) -> anyhow::Result<ExitCode> {
    match args.action {
        ConfigCommands::Show(out) => {
            let out_dir = out.out.unwrap_or_else(default_out_dir);
            let cfg: OpsConfig = load_ops_config(&out_dir)?;
            println!("{}", serde_json::to_string_pretty(&cfg)?);
        }
        ConfigCommands::ExcludeAgent {
            agent,
            purge_archived,
            out,
        } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let res = exclude_agent(&out_dir, &agent, purge_archived)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        ConfigCommands::IncludeAgent { agent, out } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let active_excl = include_agent(&out_dir, &agent)?;
            println!(
                "Re-enabled '{}'. Current excluded_agents: {:?}",
                agent, active_excl
            );
        }
        ConfigCommands::SetRedaction { mode, out } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let parsed = RedactionMode::parse(&mode).map_err(anyhow::Error::msg)?;
            let mut cfg = load_ops_config(&out_dir)?;
            cfg.redaction_mode = parsed;
            save_ops_config(&out_dir, &cfg)?;
            println!("Default redaction_mode set to '{}'", parsed.as_str());
        }
        ConfigCommands::SetStaleThreshold { secs, out } => {
            if secs == 0 {
                bail!("stale threshold must be > 0 seconds");
            }
            let out_dir = out.unwrap_or_else(default_out_dir);
            let mut cfg = load_ops_config(&out_dir)?;
            cfg.stale_threshold_secs = secs;
            save_ops_config(&out_dir, &cfg)?;
            println!("stale_threshold_secs set to {secs}s");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_storage(args: StorageArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.clone().unwrap_or_else(default_out_dir);
    let fp = compute_storage_footprint(&out_dir)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&fp)?);
    } else {
        println!("storage: {}", fp.out_dir);
        println!("  database:    {} bytes", fp.database_bytes);
        println!(
            "  mirror:      {} bytes compressed ({} bytes logical, {} snapshots, {} chunks)",
            fp.mirror.compressed_bytes,
            fp.mirror.logical_bytes,
            fp.mirror.snapshots,
            fp.mirror.chunk_files
        );
        println!("  indexes:     {} bytes", fp.indexes_bytes);
        println!(
            "  quarantine:  {} bytes ({} entries)",
            fp.quarantine.bytes, fp.quarantine.entries
        );
        println!("  prune_plans: {} bytes", fp.prune_plans_bytes);
        println!("  TOTAL:       {} bytes", fp.total_bytes);
    }
    Ok(ExitCode::SUCCESS)
}

fn run_forget(args: ForgetArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.clone().unwrap_or_else(default_out_dir);
    let (plan, plan_path) =
        plan_forget(&out_dir, &args.glob, args.apply, args.plan_out.as_deref())?;
    println!(
        "{}: {} sources, {} sessions, {} orphan chunks ({} bytes); plan={}",
        if plan.applied { "APPLIED" } else { "DRY-RUN" },
        plan.matched_sources.len(),
        plan.matched_sessions.len(),
        plan.orphan_chunks.len(),
        plan.reclaimable_bytes,
        plan_path.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn run_mirror(args: MirrorArgs) -> anyhow::Result<ExitCode> {
    match args.action {
        MirrorCommands::Verify(out) => {
            let out_dir = out.out.unwrap_or_else(default_out_dir);
            let report = verify_all(&out_dir)?;
            println!(
                "mirror verify: {} verified, {} failed",
                report.verified,
                report.failed.len()
            );
            for (k, err) in &report.failed {
                eprintln!("  FAILED {k}: {err}");
            }
            if report.failed.is_empty() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        MirrorCommands::Prune(args) => {
            let out_dir = args.out.clone().unwrap_or_else(default_out_dir);
            let (plan, plan_path) = plan_mirror_prune(
                &out_dir,
                args.older_than,
                args.max_size,
                args.apply,
                args.plan_out.as_deref(),
            )?;
            println!(
                "{}: {} snapshots, {} orphan chunks ({} bytes); plan={}",
                if plan.applied { "APPLIED" } else { "DRY-RUN" },
                plan.matched_sources.len(),
                plan.orphan_chunks.len(),
                plan.reclaimable_bytes,
                plan_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_quarantine(args: QuarantineArgs) -> anyhow::Result<ExitCode> {
    match args.action {
        QuarantineCommands::List(out) => {
            let out_dir = out.out.unwrap_or_else(default_out_dir);
            let items = list_quarantine(&out_dir)?;
            if items.is_empty() {
                println!("quarantine: (empty)");
            } else {
                for item in items {
                    println!(
                        "{}  [{}]  {} bytes  {}  {}",
                        item.id, item.kind, item.size_bytes, item.original_path, item.reason
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The `card_touches` tool from the command line, with the same root
/// checks: a session outside every registered root is never read.
fn run_card_touches(args: CardTouchesArgs) -> anyhow::Result<ExitCode> {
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

fn run_session_slice(args: SessionSliceArgs) -> anyhow::Result<ExitCode> {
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
        eprintln!(
            "(truncated to ~{} tokens; fields={:?})",
            resp.meta.estimated_tokens, resp.meta.truncated_fields
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_stats(args: StatsArgs) -> anyhow::Result<ExitCode> {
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

fn run_sync_pull(args: SyncPullArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let local_db = out_dir.join("agentgraph.duckdb");
    let (cfg, _) = load_provenance_and_source(&out_dir, args.machines_config.as_deref(), None)?;
    let transport = SyncPullTransport::parse(&args.transport)?;

    let staging = tempfile::tempdir()?;
    let (remote_db, transport_used) = match (&args.from_db, &args.remote) {
        (Some(p), None) => {
            if transport != SyncPullTransport::Auto {
                bail!("--transport applies only to --remote; omit it when using --from-db");
            }
            (p.clone(), Some("from-db".to_string()))
        }
        (None, Some(remote_id)) => {
            let spec = cfg
                .remotes
                .iter()
                .find(|r| r.source_id == *remote_id)
                .with_context(|| format!("unknown remote '{remote_id}' in machines.json"))?;
            let pulled = pull_remote_db(spec, staging.path(), args.timeout_secs, transport)?;
            (
                pulled.local_copy,
                Some(pulled.transport_used.as_str().to_string()),
            )
        }
        _ => bail!("specify exactly one of --from-db <PATH> or --remote <SOURCE_ID>"),
    };

    let mut report =
        sync_pull_additive(&local_db, &remote_db, &cfg, &args.source_id, args.dry_run)?;
    report.transport = transport_used;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} source='{}' (transport={}): added={}, updated={}, kept_local_only={}, steps_added={}, touches_added={}",
            if report.dry_run { "DRY-RUN" } else { "SYNCED" },
            report.source_id,
            report.transport.as_deref().unwrap_or("from-db"),
            report.sessions_added,
            report.sessions_updated,
            report.sessions_kept_local_only,
            report.steps_added,
            report.file_touches_added
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_ducklake_sync(args: DucklakeSyncArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let local_db = out_dir.join("agentgraph.duckdb");
    let (prov_cfg, _) =
        load_provenance_and_source(&out_dir, args.machines_config.as_deref(), None)?;
    let direction = DuckLakeSyncDirection::parse(&args.direction)?;
    let dl_cfg = resolve_ducklake_config(
        &prov_cfg,
        args.catalog.as_deref(),
        args.data_path.as_deref(),
        args.schema.as_deref(),
        args.read_only,
    )?;

    let report = match direction {
        DuckLakeSyncDirection::Push => {
            sync_ducklake_push(&local_db, &dl_cfg, args.source_id.as_deref(), args.dry_run)?
        }
        DuckLakeSyncDirection::Pull => sync_ducklake_pull(
            &local_db,
            &dl_cfg,
            &prov_cfg,
            args.source_id.as_deref(),
            args.dry_run,
        )?,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.dry_run && direction == DuckLakeSyncDirection::Pull {
        println!(
            "DRY-RUN ducklake pull schema='{}' (counts unavailable offline; omit --dry-run to query catalog)",
            report.schema
        );
    } else if report.dry_run {
        println!(
            "DRY-RUN ducklake push schema='{}' local_sessions={} local_steps={} local_touches={} (catalog diff skipped offline)",
            report.schema, report.sessions_synced, report.steps_synced, report.file_touches_synced
        );
    } else {
        println!(
            "SYNCED ducklake {} schema='{}' sessions={} steps={} touches={}",
            report.direction,
            report.schema,
            report.sessions_synced,
            report.steps_synced,
            report.file_touches_synced
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_file_history_json(args: FileHistoryJsonArgs) -> anyhow::Result<ExitCode> {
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

fn run_sessions_json(args: SessionsJsonArgs) -> anyhow::Result<ExitCode> {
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

fn resolve_cli_embedder(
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

fn run_index(args: IndexArgs) -> anyhow::Result<ExitCode> {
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

fn run_cli_search(args: SearchCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let embedder = resolve_cli_embedder(false, args.embed_url, args.embed_model)?;

    if args.stale_refresh {
        let threshold = args
            .stale_max_age_secs
            .unwrap_or_else(|| load_ops_config(&out_dir).map_or(900, |c| c.stale_threshold_secs));
        let outcome = maybe_spawn_stale_refresh(&out_dir, threshold, None);
        if outcome.spawned && !args.json {
            eprintln!("note: {}", outcome.reason);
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

fn run_related(args: RelatedArgs) -> anyhow::Result<ExitCode> {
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

fn run_cli_search_eval(args: SearchEvalArgs) -> anyhow::Result<ExitCode> {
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

fn run_skills_cmd(args: SkillsArgs) -> anyhow::Result<ExitCode> {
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

fn run_memories_cmd(args: MemoriesArgs) -> anyhow::Result<ExitCode> {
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

fn find_candidate_snapshot(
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

fn run_lessons_cmd(args: LessonsArgs) -> anyhow::Result<ExitCode> {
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

fn run_brief_cmd(args: BriefArgs) -> anyhow::Result<ExitCode> {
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

fn since_from_days(days: u32) -> String {
    (Utc::now() - chrono::Duration::days(i64::from(days)))
        .naive_utc()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

fn run_analytics_cmd(args: AnalyticsCliArgs) -> anyhow::Result<ExitCode> {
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

fn run_resume_cmd(args: ResumeArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let opts = ResumeOptions {
        verify_local_file: !args.skip_file_check,
        cwd_override: args.cwd,
    };
    let plan = build_resume_plan(&db_path, Some(&out_dir), &args.session_id, &opts)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    }
    if !plan.resumable {
        if !args.json {
            eprintln!(
                "Cannot resume '{}': {}",
                plan.session_id,
                plan.pruned_reason
                    .as_deref()
                    .unwrap_or("session is not resumable")
            );
            if let Some(ref hint) = plan.fallback_hint {
                eprintln!("Hint: {hint}");
            }
        }
        return Ok(ExitCode::from(2));
    }
    if args.dry_run {
        if !args.json {
            println!("Resume command: {}", plan.display_command);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let code = execute_resume(&plan)?;
    Ok(ExitCode::from((code & 0xff) as u8))
}

fn run_transfer_cmd(args: TransferArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let mode = TransferMode::parse(&args.mode).map_err(|e| anyhow::anyhow!(e))?;
    let red_mode = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let opts = TransferOptions {
        target_agent: args.target,
        mode,
        dry_run: args.dry_run,
        redact_secrets: red_mode == RedactionMode::Full,
        redact_home_paths: !args.keep_home_paths,
        output_path: args.output,
        max_steps: args.max_steps,
    };
    let res = transfer_session(&db_path, &out_dir, &args.session_id, &opts)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "Transfer [{}] {} -> {} (dry_run={}, steps={}, tool_notes={}) => {}",
            res.mode.as_str(),
            res.source_agent,
            res.target_agent,
            res.dry_run,
            res.steps_included,
            res.tool_notes_included,
            res.transcript_path
        );
        if let Some(ref pkt_path) = res.packet_path {
            println!("  packet_json: {pkt_path}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Environment variable `export` reads its password from, with `--encrypt` or `--decrypt`.
const EXPORT_PASSWORD_ENV: &str = "AGENT_GRAPH_EXPORT_PASSWORD";

/// The password for `export`, from the first of: `--password-stdin`, `--password` (which
/// warns: it shows in process listings and shell history), and, when one is `needed`
/// (decrypting, or `--encrypt`), AGENT_GRAPH_EXPORT_PASSWORD or a prompt on a terminal.
/// `confirm` asks for a prompted password twice. Without `needed`, only an explicit
/// password turns encryption on, so the variable alone never encrypts an export.
fn resolve_export_password(
    password: Option<String>,
    from_stdin: bool,
    needed: bool,
    confirm: bool,
) -> anyhow::Result<Option<String>> {
    use std::io::IsTerminal as _;
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("reading the password from stdin")?;
        let pwd = line.trim_end_matches(['\r', '\n']).to_string();
        if pwd.is_empty() {
            bail!("--password-stdin read an empty password");
        }
        return Ok(Some(pwd));
    }
    if let Some(pwd) = password {
        eprintln!(
            "warning: --password shows in process listings and stays in shell history; prefer \
             {EXPORT_PASSWORD_ENV} with --encrypt, --password-stdin, or the prompt"
        );
        return Ok(Some(pwd));
    }
    if !needed {
        return Ok(None);
    }
    if let Ok(pwd) = std::env::var(EXPORT_PASSWORD_ENV)
        && !pwd.is_empty()
    {
        return Ok(Some(pwd));
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "a password is needed: set {EXPORT_PASSWORD_ENV}, pass --password-stdin, or run in \
             a terminal to be prompted"
        );
    }
    let pwd = rpassword::prompt_password("Export password: ").context("reading the password")?;
    if pwd.is_empty() {
        bail!("the password must not be empty");
    }
    if confirm {
        let again = rpassword::prompt_password("Repeat it: ").context("reading the password")?;
        if again != pwd {
            bail!("the passwords do not match");
        }
    }
    Ok(Some(pwd))
}

fn run_export_cmd(args: ExportArgs) -> anyhow::Result<ExitCode> {
    if let Some(enc_path) = args.decrypt {
        let pwd = resolve_export_password(args.password, args.password_stdin, true, false)?
            .context("a password is required with --decrypt")?;
        let plaintext = decrypt_export_file(&enc_path, &pwd)?;
        if let Some(out_file) = args.output {
            if let Some(parent) = out_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out_file, plaintext)?;
            println!("Decrypted {} -> {}", enc_path.display(), out_file.display());
        } else {
            print!("{plaintext}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let session_id = args
        .session_id
        .context("--session-id is required unless --decrypt is passed")?;
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let format = ExportFormat::parse(&args.format).map_err(|e| anyhow::anyhow!(e))?;
    let red_mode = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let opts = ExportOptions {
        format,
        redact_secrets: red_mode == RedactionMode::Full,
        redact_home_paths: !args.keep_home_paths,
        password: resolve_export_password(args.password, args.password_stdin, args.encrypt, true)?,
        output_path: args.output,
    };
    let res = export_session(&db_path, &out_dir, &session_id, &opts)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "Exported {} ({}, encrypted={}, steps={}, bookmarks={}) => {}",
            res.session_id,
            res.format.as_str(),
            res.encrypted,
            res.steps_exported,
            res.bookmarks_included,
            res.output_path
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_bookmark_cmd(args: BookmarkArgs) -> anyhow::Result<ExitCode> {
    match args.command {
        BookmarkCommands::Add {
            session_id,
            step_id,
            seq,
            note,
            tags,
            out,
            json,
        } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let entry = add_bookmark(
                &out_dir,
                AddBookmarkRequest {
                    session_id,
                    step_id,
                    seq,
                    note,
                    tags,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!(
                    "Bookmark {} saved for {}: {}",
                    entry.id, entry.session_id, entry.note
                );
            }
        }
        BookmarkCommands::List {
            session_id,
            tag,
            out,
            json,
        } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let rows = list_bookmarks(&out_dir, session_id.as_deref(), tag.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else if rows.is_empty() {
                println!("No bookmarks found.");
            } else {
                for b in rows {
                    println!(
                        "{} sess={} seq={:?} tags={:?} — {}",
                        b.id, b.session_id, b.seq, b.tags, b.note
                    );
                }
            }
        }
        BookmarkCommands::Remove { id, out } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let removed = remove_bookmark(&out_dir, &id)?;
            println!("Bookmark {id} removed={removed}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_tag_cmd(args: TagArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    if args.list || args.session_id.is_none() {
        let rows =
            list_session_annotations(&out_dir, args.tag.as_deref(), args.project.as_deref())?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&rows)?);
        } else {
            for r in rows {
                println!(
                    "{} project={} tags={:?} note={}",
                    r.session_id,
                    r.manual_project.as_deref().unwrap_or("-"),
                    r.tags,
                    r.note.as_deref().unwrap_or("-")
                );
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    let sid = args.session_id.context("--session-id is required")?;
    let updated = update_session_annotation(
        &out_dir,
        &sid,
        &args.add_tags,
        &args.remove_tags,
        args.project.as_deref().map(Some),
        args.note.as_deref().map(Some),
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&updated)?);
    } else {
        println!(
            "Updated {}: project={} tags={:?}",
            updated.session_id,
            updated.manual_project.as_deref().unwrap_or("-"),
            updated.tags
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_expand_cmd(args: ExpandArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let red_mode = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let res = expand_context(
        &db_path,
        &out_dir,
        &args.session_id,
        &ExpandContextOptions {
            step_id: args.step_id,
            seq: args.seq,
            before: args.before,
            after: args.after,
            redact_secrets: red_mode == RedactionMode::Full,
            redact_home_paths: !args.keep_home_paths,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "Expanded {} [{}..={}] (anchor={}, steps={}, bookmarks={}):",
            res.session_id,
            res.start_seq,
            res.end_seq,
            res.anchor_seq,
            res.steps.len(),
            res.bookmarks.len()
        );
        for st in &res.steps {
            let preview = st
                .text
                .as_deref()
                .map(|t| agent_graph_core::model::take_chars(t, 140).replace('\n', " "))
                .unwrap_or_default();
            println!("  [{}] {}/{}: {}", st.seq, st.role, st.kind, preview);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_digest_cmd(args: DigestCliArgs) -> anyhow::Result<ExitCode> {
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

fn run_pricing_cmd(args: PricingCliArgs) -> anyhow::Result<ExitCode> {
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

fn run_anchor_cmd(args: AnchorCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let repos = if args.repos.is_empty() {
        discover_repos_from_db(&db_path)
    } else {
        args.repos
    };
    let report = anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos,
            limit_commits: args.limit,
            write_notes: args.write_notes,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "Git anchoring: repos={}, commits={}, links={}, file_links={}, reverted={}, notes_written={}",
        report.repos_scanned,
        report.commits_inspected,
        report.links_created,
        report.file_links_created,
        report.reverted_commits,
        report.notes_written
    );
    for l in report.links.iter().take(20) {
        let ratio = l
            .attribution_ratio
            .map_or_else(|| "n/a".to_string(), |r| format!("{:.1}%", r * 100.0));
        println!(
            "  {} [{}] {} sess={} conf={:.2} lines=+{}(agent:{}/human:{}, ratio={}) {}",
            &l.commit_sha[..l.commit_sha.len().min(8)],
            l.status,
            l.agent,
            l.session_id,
            l.confidence,
            l.total_added_lines,
            l.agent_lines,
            l.human_lines,
            ratio,
            l.subject
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_commits_cmd(args: CommitsCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let groups = query_commits_view(
        &db_path,
        &CommitsViewQuery {
            session_id: args.session_id,
            repo: args.repo,
            file: args.file,
            include_diffs: args.diffs,
            limit: args.limit,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&groups)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("Anchored commits ({}):", groups.len());
    for g in &groups {
        let l = &g.link;
        let ratio = l
            .attribution_ratio
            .map_or_else(|| "n/a".to_string(), |r| format!("{:.1}%", r * 100.0));
        println!(
            "  {} [{}] sess={} ({}) agent={} human={} ratio={} — {}",
            &l.commit_sha[..l.commit_sha.len().min(8)],
            l.status,
            l.session_id,
            l.agent,
            l.agent_lines,
            l.human_lines,
            ratio,
            l.subject
        );
        for f in &g.files {
            println!(
                "    {} (+{}, -{}, agent:{}, human:{})",
                f.path, f.added_lines, f.deleted_lines, f.agent_lines, f.human_lines
            );
            if args.diffs
                && let Some(ref d) = f.diff_preview
            {
                println!("{d}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn parse_line_range_arg(spec: Option<&str>) -> anyhow::Result<(Option<u32>, Option<u32>)> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    let parts: Vec<&str> = raw
        .split([':', ',', '-'])
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        [single] => {
            let line: u32 = single
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid line number '{single}' in --lines"))?;
            Ok((Some(line), Some(line)))
        }
        [start, end] => {
            let s: u32 = start
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid start line '{start}' in --lines"))?;
            let e: u32 = end
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid end line '{end}' in --lines"))?;
            anyhow::ensure!(s >= 1 && e >= s, "invalid --lines range '{raw}'");
            Ok((Some(s), Some(e)))
        }
        _ => anyhow::bail!("invalid --lines format '{raw}'; expected N or START:END"),
    }
}

fn sig_status_tag(status: NoteSignatureStatus) -> &'static str {
    match status {
        NoteSignatureStatus::Verified => "signed:ok",
        NoteSignatureStatus::InvalidSignature => "signed:INVALID",
        NoteSignatureStatus::UntrustedKey => "signed:untrusted",
        NoteSignatureStatus::Unsigned => "unsigned",
    }
}

fn run_hooks_cmd(args: HooksCliArgs) -> anyhow::Result<ExitCode> {
    match args.cmd {
        HookCommands::Install(a) => {
            let env = HooksEnv::for_cli(a.out, a.claude_settings, a.dry_run)?;
            let opts = HooksInstallOptions {
                install_claude: !a.no_claude,
                install_scheduler: !a.no_scheduler,
                interval_minutes: a.interval_minutes,
                nightly_verify: a.nightly_verify,
                dry_run: a.dry_run,
            };
            let report = install_hooks(&env, &opts)?;
            if a.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let prefix = if report.dry_run { "[dry-run] " } else { "" };
                println!(
                    "{prefix}Hooks install complete (os={}, out_dir={}, claude_settings={}, updated={})",
                    report.os,
                    report.out_dir,
                    report.claude_settings_path,
                    report.claude_settings_updated
                );
                if let Some(ref bak) = report.claude_backup_path {
                    println!("  backup:    {bak}");
                }
                for h in &report.claude_hooks {
                    println!(
                        "  hook {:<12} installed={} script={} (exists={})",
                        h.event, h.installed, h.script_path, h.script_exists
                    );
                }
                if let Some(ref sched) = report.scheduler {
                    println!(
                        "  scheduler  backend={} installed={} nightly_verify={} active={:?}",
                        sched.backend,
                        sched.installed,
                        sched.nightly_verify_installed,
                        sched.active
                    );
                    for f in &sched.files {
                        println!("    file:    {f}");
                    }
                    for w in &sched.warnings {
                        println!("    warning: {w}");
                    }
                }
                for w in &report.warnings {
                    println!("  warning:   {w}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        HookCommands::Status(a) => {
            let env = HooksEnv::for_cli(a.out, a.claude_settings, false)?;
            let report = hooks_status(&env)?;
            if a.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Hooks status (os={}, out_dir={}, claude_settings={} exists={})",
                    report.os,
                    report.out_dir,
                    report.claude_settings_path,
                    report.claude_settings_exists
                );
                for h in &report.claude_hooks {
                    println!(
                        "  hook {:<12} installed={} script={} (exists={})",
                        h.event, h.installed, h.script_path, h.script_exists
                    );
                }
                println!(
                    "  scheduler  backend={} installed={} nightly_verify={} active={:?}",
                    report.scheduler.backend,
                    report.scheduler.installed,
                    report.scheduler.nightly_verify_installed,
                    report.scheduler.active
                );
                for f in &report.scheduler.files {
                    println!("    file:    {f}");
                }
                for w in &report.scheduler.warnings {
                    println!("    warning: {w}");
                }
                for w in &report.warnings {
                    println!("  warning:   {w}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        HookCommands::Uninstall(a) => {
            let env = HooksEnv::for_cli(a.out, a.claude_settings, a.dry_run)?;
            let opts = HooksUninstallOptions {
                uninstall_claude: !a.no_claude,
                uninstall_scheduler: !a.no_scheduler,
                dry_run: a.dry_run,
            };
            let report = uninstall_hooks(&env, &opts)?;
            if a.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let prefix = if report.dry_run { "[dry-run] " } else { "" };
                println!(
                    "{prefix}Hooks uninstall complete (os={}, claude_updated={}, scheduler_removed={}, files_removed={})",
                    report.os,
                    report.claude_settings_updated,
                    report.scheduler_removed,
                    report.files_removed.len()
                );
                if let Some(ref bak) = report.claude_backup_path {
                    println!("  backup:    {bak}");
                }
                for f in &report.files_removed {
                    println!("  removed:   {f}");
                }
                for w in &report.warnings {
                    println!("  warning:   {w}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_git_hooks_cmd(args: GitHooksCliArgs) -> anyhow::Result<ExitCode> {
    match args.cmd {
        GitHookCommands::Install {
            repo,
            out,
            sign,
            json,
        } => {
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let out_dir = out.unwrap_or_else(default_out_dir);
            let report = install_git_hooks(&repo_path, Some(&out_dir), None, sign)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Installed git hooks [{}] in {} (hooks_dir={}, signed={})",
                    report.installed_hooks.join(", "),
                    report.repo_root,
                    report.hooks_dir,
                    report.signed
                );
                if sign && let Ok(signer) = load_or_create_signing_key(&out_dir) {
                    println!("Signing public key: {}", signer.public_key_b64());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::Uninstall { repo, json } => {
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let report = uninstall_git_hooks(&repo_path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Removed agent-graph hooks [{}] in {}",
                    report.removed_hooks.join(", "),
                    report.repo_root
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::PostCommit {
            repo,
            commit,
            out,
            sign,
            json,
        } => {
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let out_dir = out.unwrap_or_else(default_out_dir);
            let db_path = out_dir.join("agentgraph.duckdb");
            let report =
                handle_post_commit(&repo_path, &db_path, &out_dir, commit.as_deref(), sign)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "post-commit {}: sessions={}, agent_lines={}, human_lines={}, ranges={}, signed={}, note_written={}",
                    &report.commit_sha[..report.commit_sha.len().min(8)],
                    report.sessions_matched,
                    report.agent_lines,
                    report.human_lines,
                    report.line_ranges,
                    report.signed,
                    report.note_written
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::PostRewrite {
            repo,
            out,
            sign,
            mappings,
            json,
            rewrite_kind: _,
        } => {
            use std::io::Read as _;
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let out_dir = out.unwrap_or_else(default_out_dir);
            let mut pairs: Vec<(String, String)> = Vec::new();
            for m in &mappings {
                if let Some((old_sha, new_sha)) = m.split_once(':') {
                    pairs.push((old_sha.trim().to_string(), new_sha.trim().to_string()));
                }
            }
            if pairs.is_empty() {
                let mut stdin_buf = String::new();
                std::io::stdin().read_to_string(&mut stdin_buf)?;
                for line in stdin_buf.lines() {
                    let mut parts = line.split_whitespace();
                    if let (Some(old_sha), Some(new_sha)) = (parts.next(), parts.next()) {
                        pairs.push((old_sha.to_string(), new_sha.to_string()));
                    }
                }
            }
            let report = handle_post_rewrite(&repo_path, &pairs, Some(&out_dir), sign)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "post-rewrite {}: mappings={}, commits_updated={}, sessions_carried={}, signed={}",
                    report.repo_root,
                    report.mappings_processed,
                    report.target_commits_updated,
                    report.sessions_carried,
                    report.signed
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::Pubkey { out, json } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let signer = load_or_create_signing_key(&out_dir)?;
            let pubkey = signer.public_key_b64();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "public_key_b64": pubkey,
                        "out_dir": out_dir.display().to_string()
                    }))?
                );
            } else {
                println!("{pubkey}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_blame_cmd(args: BlameCliArgs) -> anyhow::Result<ExitCode> {
    let repo_path = args.repo.unwrap_or_else(|| PathBuf::from("."));
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let (start_line, end_line) = parse_line_range_arg(args.lines.as_deref())?;
    let db_opt = if db_path.is_file() {
        Some(db_path.as_path())
    } else {
        None
    };
    let report = blame_file(
        &repo_path,
        &args.file,
        start_line,
        end_line,
        db_opt,
        &args.pubkeys,
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "AI Blame {} ({} lines: agent={}, human={}, unknown={}):",
        report.file,
        report.total_lines,
        report.agent_lines,
        report.human_lines,
        report.unknown_lines
    );
    for entry in &report.lines {
        let short_sha = &entry.commit_sha[..entry.commit_sha.len().min(8)];
        let who = match (&entry.agent, &entry.session_id) {
            (Some(agent), Some(sess)) => format!(
                "{}:{agent}:{}",
                entry.author_kind,
                &sess[..sess.len().min(10)]
            ),
            (Some(agent), None) => format!("{}:{agent}", entry.author_kind),
            _ => format!("{}:{}", entry.author_kind, entry.git_author),
        };
        let model_tag = entry
            .model
            .as_deref()
            .map(|m| format!(" [{m}]"))
            .unwrap_or_default();
        println!(
            "{:>5} {} {:<24}{} [{}] | {}",
            entry.line_number,
            short_sha,
            who,
            model_tag,
            sig_status_tag(entry.signature_status),
            entry.text
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_verify_pr_cmd(args: VerifyPrCliArgs) -> anyhow::Result<ExitCode> {
    let repo_path = args.repo.unwrap_or_else(|| PathBuf::from("."));
    let report = verify_pr_range(
        &repo_path,
        &args.base,
        &args.head,
        &VerifyPrOptions {
            trusted_pubkeys_b64: args.pubkeys,
            require_signed_paths: args.require_signed_paths,
            strict: args.strict,
        },
    )?;
    if let Some(ref out_file) = args.out {
        if let Some(parent) = out_file.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_file, serde_json::to_string_pretty(&report)?)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let ratio = report
            .ai_ratio
            .map_or_else(|| "n/a".to_string(), |r| format!("{:.1}%", r * 100.0));
        println!(
            "verify-pr {}..{}: passed={}, commits={}, verified={}, unsigned={}, invalid={}, untrusted={}, agent={}, human={} ({})",
            report.base_ref,
            report.head_ref,
            report.passed,
            report.total_commits,
            report.verified_commits,
            report.unsigned_commits,
            report.invalid_signatures,
            report.untrusted_keys,
            report.agent_lines,
            report.human_lines,
            ratio
        );
        for c in &report.commits {
            println!(
                "  {} [{}] sessions={} agent={} human={} — {}",
                &c.commit_sha[..c.commit_sha.len().min(8)],
                sig_status_tag(c.signature_status),
                c.sessions,
                c.agent_lines,
                c.human_lines,
                c.subject
            );
        }
        for v in &report.policy_violations {
            eprintln!("  POLICY VIOLATION: {v}");
        }
    }
    if report.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

fn run_discover_cmd(args: DiscoverArgs) -> anyhow::Result<ExitCode> {
    let agents: Vec<String> = match args.agents {
        Some(list) => {
            for a in &list {
                if !ALL_AGENTS.contains(&a.as_str()) {
                    bail!("unknown agent '{a}' (expected one of {ALL_AGENTS:?})");
                }
            }
            list
        }
        None => ALL_AGENTS.iter().map(|s| (*s).to_string()).collect(),
    };
    let roots = parse_roots(&args.roots)?;
    let env = HostEnv::from_system();
    let report = discover_all_vendors(&agents, &roots, &env);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Platform: {} | Home: {}\nDetected: {}/{} vendors ({} session files)",
        report.platform.as_str(),
        report.home_dir.display(),
        report.detected_vendors,
        report.total_vendors,
        report.total_files
    );
    for v in &report.vendors {
        if !args.all && !v.detected {
            continue;
        }
        println!("\n  {} ({} files):", v.agent, v.total_files);
        for p in &v.probed {
            if !args.all && !p.exists && p.file_count == 0 {
                continue;
            }
            let status = if p.exists { "found" } else { "absent" };
            println!(
                "    [{:<8}] {} ({}) — {} ({} files)",
                p.source.as_str(),
                p.path.display(),
                p.detail,
                status,
                p.file_count
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_ui_cmd(args: UiCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = args.db.unwrap_or_else(|| out_dir.join("agentgraph.duckdb"));
    let bind_ip = parse_and_validate_bind_ip(&args.bind)?;
    let redaction = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let auth_token = args.token.or_else(|| {
        std::env::var("AGENT_GRAPH_UI_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    run_web_ui_blocking(WebUiConfig {
        db_path,
        out_dir,
        bind_ip,
        port: args.port,
        redaction,
        auth_token,
    })?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // `~/.agent-graph` holds the database and the mirror's raw transcripts: keep it to its
    // owner, including an install made before agent-graph created it that way.
    if let Err(err) = agent_graph_core::tighten_private_dir(&default_out_dir()) {
        eprintln!("warning: {err:#}");
    }
    let res = match cli.command {
        Commands::Extract(args) => run_extract(args),
        Commands::Refresh(args) => run_refresh(args),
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
