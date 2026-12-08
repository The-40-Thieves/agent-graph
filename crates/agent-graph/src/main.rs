//! CLI driver for agent-graph: extraction, incremental refresh, v1->v2 migration, and reporting.

use agent_graph_core::adapters::{ALL_AGENTS, default_root, home_dir, parse_agent_file};
use agent_graph_core::manifest::{
    FileEntry, Manifest, Plan, build_plan, default_agents, history_at_risk, load_manifest,
    manifest_key, merge_files, os_path_key, stat_entry, write_manifest,
};
use agent_graph_core::store::{
    FullStreamLoader, IncrementalStreamLoader, TableCounts, current_fingerprint,
    mark_pruned_flags, migrate_in_place, print_report, read_counts,
};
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
#[command(name = "agent-graph", version, about = "Cross-agent transcript graph extractor and query CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Extract transcripts into DuckDB (full or incremental).
    Extract(ExtractArgs),
    /// Migrate an existing v1 DuckDB database in place to v2 without losing pruned rows.
    Migrate(MigrateArgs),
    /// Print summary stats from an existing DuckDB database.
    Report(DbArgs),
    /// Show manifest freshness and database row counts.
    Status(OutArgs),
}

#[derive(Debug, Args)]
struct ExtractArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    incremental: bool,
    #[arg(long)]
    allow_history_loss: bool,
    #[arg(long, default_value = "redacted")]
    text: String,
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    agents: Option<Vec<String>>,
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
    failed_files: Vec<String>,
    redactions: BTreeMap<String, usize>,
    per_agent: BTreeMap<String, AgentStageStats>,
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

fn run_extract(args: ExtractArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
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

    let text_mode = TextMode::parse(&args.text).map_err(anyhow::Error::msg)?;
    if text_mode == TextMode::Raw && !args.quiet {
        eprintln!("WARNING: --text raw keeps unredacted credentials in the database.");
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
    let prior_manifest = load_manifest(&manifest_path);

    let plan: Plan = build_plan(
        &agents,
        &roots,
        args.incremental,
        db_path.exists(),
        prior_manifest.as_ref(),
        text_mode.as_manifest_str(),
        &fingerprint,
        DERIVATION_VERSION,
        args.limit,
    );

    let started = Instant::now();
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    eprintln!("{} -> {} (text={})", plan.summary(), out_dir.display(), args.text);

    let guard = plan.full && db_path.exists() && !args.allow_history_loss;
    if guard {
        let planned: Vec<PathBuf> = plan.agent_files.values().flatten().cloned().collect();
        let at_risk = history_at_risk(&db_path, &planned)?;
        if refuse_rebuild(&at_risk, &plan.reason, "on disk") {
            return Ok(ExitCode::from(3));
        }
    }

    let prior_files = prior_manifest
        .as_ref()
        .map(|m| &m.files)
        .cloned()
        .unwrap_or_default();

    let newly_pruned_sessions: Vec<String> = plan
        .pruned_paths
        .iter()
        .filter_map(|k| prior_files.get(k))
        .flat_map(|e| e.sessions.iter().cloned())
        .collect();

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
        let next_manifest = Manifest {
            version: 1,
            text_mode: text_mode.as_manifest_str().to_string(),
            schema_fingerprint: fingerprint,
            derivation_version: DERIVATION_VERSION,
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

    let mut full_loader = if plan.full {
        Some(FullStreamLoader::new(&db_path, args.schema_v1)?)
    } else {
        None
    };
    let mut inc_loader = if plan.full {
        None
    } else {
        Some(IncrementalStreamLoader::new(&db_path, args.schema_v1)?)
    };

    let mut batch: Vec<Emit> = Vec::with_capacity(BATCH_MAX_FILES);
    let mut batch_steps = 0usize;
    let mut batch_stale: BTreeSet<String> = BTreeSet::new();
    let mut parsed_files: BTreeMap<String, FileEntry> = BTreeMap::new();
    let mut staged_paths: Vec<PathBuf> = Vec::new();
    let mut staged_keys: BTreeSet<String> = BTreeSet::new();
    let mut per_agent_stats: BTreeMap<String, AgentStageStats> = BTreeMap::new();
    let mut total_redactions: BTreeMap<String, usize> = BTreeMap::new();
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
            let fresh = stat_entry(path);
            match parse_agent_file(agent, path, text_mode) {
                Ok(emit) => {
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
                    let key = manifest_key(path);
                    if let Some((size, mtime_ns)) = fresh {
                        let sess_ids: Vec<String> =
                            emit.sessions.iter().map(|s| s.session_id.clone()).collect();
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
                        } else if let Some(loader) = inc_loader.as_mut() {
                            loader.replace_batch(&batch, &batch_stale)?;
                        }
                        batch.clear();
                        batch_steps = 0;
                        batch_stale.clear();
                    }
                }
                Err(exc) => {
                    failed_files.push(format!("{}: {exc}", path.display()));
                }
            }
            if (idx + 1) % 100 == 0 || (idx + 1) == files.len() {
                eprintln!("  {agent}: {}/{} files ({steps_c} steps)", idx + 1, files.len());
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

    if !batch.is_empty() || !batch_stale.is_empty() {
        if let Some(loader) = full_loader.as_mut() {
            loader.append_batch(&batch)?;
        } else if let Some(loader) = inc_loader.as_mut() {
            loader.replace_batch(&batch, &batch_stale)?;
        }
        batch.clear();
        batch_stale.clear();
    }

    if guard {
        let at_risk = history_at_risk(&db_path, &staged_paths)?;
        if refuse_rebuild(&at_risk, &plan.reason, "readable") {
            drop(full_loader);
            return Ok(ExitCode::from(3));
        }
    }

    eprintln!("Loading into DuckDB...");
    let (counts, next_files) = if let Some(loader) = full_loader {
        let counts = loader.finish()?;
        (counts, parsed_files)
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

    let next_manifest = Manifest {
        version: 1,
        text_mode: text_mode.as_manifest_str().to_string(),
        schema_fingerprint: fingerprint,
        derivation_version: DERIVATION_VERSION,
        built_at: now,
        files: next_files,
    };
    write_manifest(&manifest_path, &next_manifest)?;

    let elapsed = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    let report = ExtractReport {
        mode: if plan.full { "full" } else { "incremental" }.to_string(),
        plan: plan.summary(),
        tables: counts.clone(),
        db: db_path.to_string_lossy().into_owned(),
        elapsed_seconds: elapsed,
        bad_lines,
        skipped_lines,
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
    std::fs::copy(&db_path, &backup_path)
        .with_context(|| format!("creating backup {}", backup_path.display()))?;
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
            std::fs::copy(&manifest_path, &manifest_backup)
                .with_context(|| format!("creating manifest backup {}", manifest_backup.display()))?;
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

fn run_status(args: OutArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let manifest_path = out_dir.join("manifest.json");

    println!("out_dir: {}", out_dir.display());
    if let Some(m) = load_manifest(&manifest_path) {
        let pruned = m.files.values().filter(|f| f.pruned == Some(true)).count();
        println!(
            "manifest: built_at={} text_mode={} derivation={} fingerprint={} files={} pruned={}",
            m.built_at,
            m.text_mode,
            m.derivation_version,
            m.schema_fingerprint,
            m.files.len(),
            pruned
        );
    } else {
        println!("manifest: (none)");
    }

    if db_path.exists() {
        let counts = read_counts(&db_path)?;
        println!(
            "db: {} (sessions={}, steps={}, tool_calls={}, file_touches={})",
            db_path.display(),
            counts.sessions,
            counts.steps,
            counts.tool_calls,
            counts.file_touches
        );
    } else {
        println!("db: (none)");
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Extract(args) => run_extract(args),
        Commands::Migrate(args) => run_migrate(args),
        Commands::Report(args) => {
            let db = args
                .db
                .unwrap_or_else(|| default_out_dir().join("agentgraph.duckdb"));
            print_report(&db).map(|()| ExitCode::SUCCESS)
        }
        Commands::Status(args) => run_status(args),
    };
    match res {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}
