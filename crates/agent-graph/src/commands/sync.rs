//! Pulling another machine's store: `sync-pull` and `ducklake-sync`.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct SyncPullArgs {
    #[arg(long)]
    pub(crate) source_id: String,
    #[arg(long)]
    pub(crate) from_db: Option<PathBuf>,
    #[arg(long)]
    pub(crate) remote: Option<String>,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) machines_config: Option<PathBuf>,
    /// Transfer transport: `auto` (local-copy / rsync / scp fallback), `rsync`, `scp`, or `local-copy`.
    #[arg(long, default_value = "auto")]
    pub(crate) transport: String,
    #[arg(long)]
    pub(crate) dry_run: bool,
    #[arg(long, default_value = "30")]
    pub(crate) timeout_secs: u64,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DucklakeSyncArgs {
    /// Sync direction: `push` (local -> DuckLake) or `pull` (DuckLake -> local).
    #[arg(long)]
    pub(crate) direction: String,
    /// DuckLake catalog URI (overrides `AGENT_GRAPH_DUCKLAKE_CATALOG_URI` and `machines.json`;
    /// prefer `AGENT_GRAPH_DUCKLAKE_CATALOG_URI` or `machines.json` when the URI contains credentials
    /// so secrets are not recorded in shell history or process listings).
    #[arg(long)]
    pub(crate) catalog: Option<String>,
    /// Shared DuckLake Parquet/blob data path (overrides `AGENT_GRAPH_DUCKLAKE_DATA_PATH` and `machines.json`).
    #[arg(long)]
    pub(crate) data_path: Option<String>,
    /// Target DuckLake schema name (default `main`).
    #[arg(long)]
    pub(crate) schema: Option<String>,
    /// Optional `source_id` filter for push/pull scoping.
    #[arg(long)]
    pub(crate) source_id: Option<String>,
    /// Treat DuckLake attach as read-only (blocks `push`).
    #[arg(long)]
    pub(crate) read_only: bool,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) machines_config: Option<PathBuf>,
    #[arg(long)]
    pub(crate) dry_run: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn run_sync_pull(args: SyncPullArgs) -> anyhow::Result<ExitCode> {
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

pub(crate) fn run_ducklake_sync(args: DucklakeSyncArgs) -> anyhow::Result<ExitCode> {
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
