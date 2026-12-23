//! Store upkeep: `status`, `doctor`, `selftest`, `config`, `storage`, `forget`, `mirror`, `quarantine` and the scheduler `hooks`.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DoctorArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
    #[arg(long)]
    pub(crate) write_plan: bool,
    #[arg(long)]
    pub(crate) apply_plan: Option<PathBuf>,
    #[arg(long)]
    pub(crate) fingerprint: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct SelftestArgs {
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ConfigArgs {
    #[command(subcommand)]
    pub(crate) action: ConfigCommands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommands {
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
    /// Set stale-threshold duration in seconds (default 5400, for the hourly refresh).
    SetStaleThreshold {
        secs: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub(crate) struct StorageArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ForgetArgs {
    pub(crate) glob: String,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) apply: bool,
    #[arg(long)]
    pub(crate) plan_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct MirrorArgs {
    #[command(subcommand)]
    pub(crate) action: MirrorCommands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum MirrorCommands {
    /// Verify chunk hashes and full-file integrity for every snapshot in the mirror.
    Verify(OutArgs),
    /// Prune old or oversized mirror snapshots with a written dry-run audit plan.
    Prune(MirrorPruneArgs),
}

#[derive(Debug, Args)]
pub(crate) struct MirrorPruneArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) older_than: Option<u64>,
    #[arg(long)]
    pub(crate) max_size: Option<u64>,
    #[arg(long)]
    pub(crate) apply: bool,
    #[arg(long)]
    pub(crate) plan_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct QuarantineArgs {
    #[command(subcommand)]
    pub(crate) action: QuarantineCommands,
}

#[derive(Debug, Args)]
pub(crate) struct HooksCliArgs {
    #[command(subcommand)]
    pub(crate) cmd: HookCommands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum HookCommands {
    /// Install Claude Code session hooks (`SessionStart`, `PreCompact`, `SessionEnd`) and/or the OS refresh scheduler.
    Install(HooksInstallCliArgs),
    /// Inspect installed Claude Code hooks and OS scheduler status.
    Status(HooksStatusCliArgs),
    /// Remove only agent-graph-managed Claude Code hooks, scripts, and scheduler entries.
    Uninstall(HooksUninstallCliArgs),
}

#[derive(Debug, Args)]
pub(crate) struct HooksInstallCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) claude_settings: Option<PathBuf>,
    #[arg(long)]
    pub(crate) no_claude: bool,
    #[arg(long)]
    pub(crate) no_scheduler: bool,
    #[arg(long, default_value = "60")]
    pub(crate) interval_minutes: u32,
    #[arg(long)]
    pub(crate) nightly_verify: bool,
    #[arg(long)]
    pub(crate) dry_run: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct HooksStatusCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) claude_settings: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct HooksUninstallCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) claude_settings: Option<PathBuf>,
    #[arg(long)]
    pub(crate) no_claude: bool,
    #[arg(long)]
    pub(crate) no_scheduler: bool,
    #[arg(long)]
    pub(crate) dry_run: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum QuarantineCommands {
    /// List quarantined corrupt files and reasons.
    List(OutArgs),
}

pub(crate) fn run_status(args: StatusArgs) -> anyhow::Result<ExitCode> {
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

pub(crate) fn run_doctor_cmd(args: DoctorArgs) -> anyhow::Result<ExitCode> {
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
            tracing::info!("wrote repair plan: {}", p.display());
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

pub(crate) fn run_selftest_cmd(args: SelftestArgs) -> anyhow::Result<ExitCode> {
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

pub(crate) fn run_config_cmd(args: ConfigArgs) -> anyhow::Result<ExitCode> {
    match args.action {
        ConfigCommands::Show(out) => {
            let out_dir = out.out.unwrap_or_else(default_out_dir);
            let cfg: OpsConfig = load_ops_config(&out_dir)?;
            // ops.json leaves the threshold out unless it was set; show the one in force.
            let mut shown = serde_json::to_value(&cfg)?;
            if let Some(obj) = shown.as_object_mut() {
                obj.insert(
                    "stale_threshold_secs".to_string(),
                    serde_json::json!(cfg.stale_threshold_secs()),
                );
                obj.insert(
                    "stale_threshold_is_default".to_string(),
                    serde_json::json!(cfg.stale_threshold_override.is_none()),
                );
            }
            println!("{}", serde_json::to_string_pretty(&shown)?);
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
            println!(
                "Default redaction_mode set to '{}'. It applies to new graphs; an existing graph \
                 keeps its mode until you run `agent-graph extract --redaction {}`.",
                parsed.as_str(),
                parsed.as_str()
            );
        }
        ConfigCommands::SetStaleThreshold { secs, out } => {
            if secs == 0 {
                bail!("stale threshold must be > 0 seconds");
            }
            let out_dir = out.unwrap_or_else(default_out_dir);
            let mut cfg = load_ops_config(&out_dir)?;
            cfg.stale_threshold_override = Some(secs);
            save_ops_config(&out_dir, &cfg)?;
            println!("stale_threshold_secs set to {secs}s");
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_storage(args: StorageArgs) -> anyhow::Result<ExitCode> {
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

pub(crate) fn run_forget(args: ForgetArgs) -> anyhow::Result<ExitCode> {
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

pub(crate) fn run_mirror(args: MirrorArgs) -> anyhow::Result<ExitCode> {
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

pub(crate) fn run_quarantine(args: QuarantineArgs) -> anyhow::Result<ExitCode> {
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

pub(crate) fn run_hooks_cmd(args: HooksCliArgs) -> anyhow::Result<ExitCode> {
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
