//! Extraction: `extract`, `refresh` and `migrate`, including rebuilding from the mirror.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct ExtractArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) incremental: bool,
    #[arg(long)]
    pub(crate) allow_history_loss: bool,
    #[arg(long)]
    pub(crate) text: Option<String>,
    #[arg(long)]
    pub(crate) redaction: Option<String>,
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    pub(crate) agents: Option<Vec<String>>,
    #[arg(long = "exclude-agent")]
    pub(crate) exclude_agents: Vec<String>,
    #[arg(long)]
    pub(crate) limit: Option<usize>,
    #[arg(long = "root")]
    pub(crate) roots: Vec<String>,
    /// Set from the global `-q/--quiet`.
    #[arg(skip)]
    pub(crate) quiet: bool,
    #[arg(long)]
    pub(crate) report: bool,
    #[arg(long)]
    pub(crate) schema_v1: bool,
    #[arg(long)]
    pub(crate) no_mirror: bool,
    #[arg(long)]
    pub(crate) from_archive: bool,
    #[arg(long)]
    pub(crate) source_id: Option<String>,
    #[arg(long)]
    pub(crate) machines_config: Option<PathBuf>,
    #[arg(long)]
    pub(crate) rotation_report: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct RefreshArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// Set from the global `-q/--quiet`.
    #[arg(skip)]
    pub(crate) quiet: bool,
    #[arg(long)]
    pub(crate) no_mirror: bool,
    #[arg(long)]
    pub(crate) no_index: bool,
    #[arg(long)]
    pub(crate) force_index: bool,
}

#[derive(Debug, Args)]
pub(crate) struct MigrateArgs {
    #[arg(long)]
    pub(crate) db: Option<PathBuf>,
    #[arg(long)]
    pub(crate) backup: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AgentStageStats {
    pub(crate) sessions: usize,
    pub(crate) steps: usize,
    pub(crate) tool_calls: usize,
    pub(crate) file_touches: usize,
    pub(crate) files: usize,
    pub(crate) seconds: f64,
    pub(crate) root: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub(crate) bad_lines: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub(crate) skipped_lines: usize,
}

/// Share of an adapter's lines that failed to parse at which a run warns. A
/// transcript format the adapter no longer understands shows up here first.
const BAD_LINE_WARN_RATIO: f64 = 0.05;
/// Fewest failed lines that warn, so one torn line in a small run stays quiet.
const BAD_LINE_WARN_MIN: usize = 10;

/// Whether `bad` failed lines beside `steps` parsed ones are enough to warn of
/// format drift.
pub(crate) fn bad_line_spike(bad: usize, steps: usize) -> bool {
    bad >= BAD_LINE_WARN_MIN && (bad as f64) >= BAD_LINE_WARN_RATIO * ((bad + steps) as f64)
}

#[derive(Debug, Serialize)]
pub(crate) struct ExtractReport {
    pub(crate) mode: String,
    pub(crate) plan: String,
    pub(crate) tables: TableCounts,
    pub(crate) db: String,
    pub(crate) elapsed_seconds: f64,
    pub(crate) bad_lines: usize,
    pub(crate) skipped_lines: usize,
    /// Path searches cut short by a regex backtracking limit: text whose paths were not mined.
    #[serde(skip_serializing_if = "is_zero")]
    pub(crate) path_extraction_gaps: usize,
    pub(crate) failed_files: Vec<String>,
    pub(crate) redactions: BTreeMap<String, usize>,
    pub(crate) per_agent: BTreeMap<String, AgentStageStats>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn is_zero(n: &usize) -> bool {
    *n == 0
}

pub(crate) fn refuse_rebuild(
    at_risk: &[(String, Option<String>)],
    reason: &str,
    where_str: &str,
) -> bool {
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

pub(crate) fn backfill_unchanged_mirror(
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
                tracing::warn!("mirror backfill failed for {key}: {err}");
            }
            Err(_) => {}
        }
    }
    dirty
}

/// Load parsed batches held back during an incremental refresh, in parse order. The first
/// one opens the database.
pub(crate) fn load_deferred(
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
pub(crate) fn session_id_changes(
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
pub(crate) fn annotation_renames(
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
pub(crate) fn save_mirror_and_release(
    out_dir: &Path,
    m_idx: &mut MirrorIndex,
    quiet: bool,
) -> anyhow::Result<()> {
    let st = save_mirror_index_and_release(out_dir, m_idx)?;
    if st.chunks_deleted > 0 && !quiet {
        tracing::info!(
            "mirror: released {} replaced chunks ({} bytes)",
            st.chunks_deleted,
            st.bytes_deleted
        );
    }
    if st.snapshots_recaptured > 0 && !quiet {
        tracing::info!(
            "mirror: captured {} snapshots again after another process released a chunk they reused",
            st.snapshots_recaptured
        );
    }
    if st.chunks_kept_for_retry > 0 {
        tracing::warn!(
            "mirror: could not delete {} replaced chunks; `agent-graph mirror prune` removes them",
            st.chunks_kept_for_retry
        );
    }
    if st.snapshots_dropped > 0 {
        tracing::warn!(
            "mirror: {} snapshots lost a chunk to another process and could not be captured again; they stay as before",
            st.snapshots_dropped
        );
    }
    Ok(())
}

/// The modes an existing graph was built with, read from its manifest. A mode the manifest
/// does not record in a form this build understands (such as the `legacy-unverified`
/// redaction mode of an old manifest) comes back as `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PriorModes {
    pub(crate) redaction: Option<RedactionMode>,
    pub(crate) text: Option<TextMode>,
}

impl PriorModes {
    /// The modes of the graph in `out_dir`, or `None` when there is no database or no
    /// readable manifest, so this run builds a new graph.
    pub(crate) fn of_existing_graph(db_path: &Path, manifest_path: &Path) -> Option<Self> {
        if !db_path.exists() {
            return None;
        }
        let m = load_manifest(manifest_path)?;
        Some(Self {
            redaction: RedactionMode::parse(&m.redaction_mode).ok(),
            text: TextMode::parse(&m.text_mode).ok(),
        })
    }
}

/// The redaction and text modes for this run.
///
/// An explicit `--text` or `--redaction` decides the mode. With neither flag, an existing
/// graph keeps the modes it was built with, so a scheduled `refresh` never stores text that a
/// `--text none` build left out, and never redacts what a `--redaction off` build kept.
/// A new graph, or a mode the old manifest does not record, falls back as before: redaction
/// to the ops config's mode (or off, when the recorded text mode is raw), and text to raw
/// when redaction is off and to redacted otherwise. Refuses flag combinations that
/// contradict each other.
pub(crate) fn resolve_text_and_redaction(
    args: &ExtractArgs,
    configured: RedactionMode,
    prior: Option<PriorModes>,
) -> anyhow::Result<(RedactionMode, TextMode)> {
    let inherit = if args.text.is_none() && args.redaction.is_none() {
        prior.unwrap_or_default()
    } else {
        PriorModes::default()
    };
    let redaction_mode = match args.redaction.as_deref() {
        Some(raw) => RedactionMode::parse(raw).map_err(anyhow::Error::msg)?,
        None if args.text.as_deref() == Some("raw") => RedactionMode::Off,
        None => match inherit.redaction {
            Some(mode) => mode,
            // Raw text is unredacted by definition, whatever an old manifest left unrecorded.
            None if inherit.text == Some(TextMode::Raw) => RedactionMode::Off,
            None => configured,
        },
    };
    let text_mode = match args.text.as_deref() {
        Some(raw) => TextMode::parse(raw).map_err(anyhow::Error::msg)?,
        None => match inherit.text {
            Some(mode) => mode,
            None if redaction_mode == RedactionMode::Off => TextMode::Raw,
            None => TextMode::TieredRedacted,
        },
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
    Ok((redaction_mode, text_mode))
}

/// Record in the database the modes and schema version it was built with.
pub(crate) fn write_extract_store_meta(
    db_path: &Path,
    redaction_mode: RedactionMode,
    text_mode: TextMode,
    schema_v1: bool,
) -> anyhow::Result<()> {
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
        if schema_v1 { "1" } else { "3" }.to_string(),
    );
    write_store_meta(db_path, &store_meta)
}

/// Parsed transcripts waiting to load. A full rebuild streams each full batch
/// into its loader. An incremental refresh parses everything before it opens the
/// database, so DuckDB's write lock (which keeps MCP and web UI readers out) is
/// held only for the load: full batches wait in memory up to `DEFER_MAX_STEPS`
/// steps, and past that they load as they come.
pub(crate) struct ExtractBatcher {
    batch: Vec<Emit>,
    steps: usize,
    /// Sessions the current batch replaces.
    pub(crate) stale: BTreeSet<String>,
    deferred: Vec<(Vec<Emit>, BTreeSet<String>)>,
    deferred_steps: usize,
}

impl ExtractBatcher {
    const MAX_FILES: usize = 32;
    const MAX_STEPS: usize = 50_000;
    const DEFER_MAX_STEPS: usize = 250_000;

    pub(crate) fn new(stale: BTreeSet<String>) -> Self {
        Self {
            batch: Vec::with_capacity(Self::MAX_FILES),
            steps: 0,
            stale,
            deferred: Vec::new(),
            deferred_steps: 0,
        }
    }

    /// Add one parsed file, and hand the batch on once it is full.
    pub(crate) fn push(
        &mut self,
        emit: Emit,
        full: Option<&mut FullStreamLoader>,
        inc: Option<&mut IncrementalStreamLoader>,
    ) -> anyhow::Result<()> {
        self.steps += emit.steps.len();
        self.batch.push(emit);
        if self.batch.len() < Self::MAX_FILES && self.steps < Self::MAX_STEPS {
            return Ok(());
        }
        if let Some(loader) = full {
            loader.append_batch(&self.batch)?;
            self.batch.clear();
            self.stale.clear();
        } else {
            self.deferred_steps += self.steps;
            self.deferred.push((
                std::mem::take(&mut self.batch),
                std::mem::take(&mut self.stale),
            ));
            if self.deferred_steps >= Self::DEFER_MAX_STEPS
                && let Some(loader) = inc
            {
                load_deferred(loader, &mut self.deferred)?;
                self.deferred_steps = 0;
            }
        }
        self.steps = 0;
        Ok(())
    }

    /// Hand on the last, partial batch once parsing is done.
    pub(crate) fn flush(&mut self, full: Option<&mut FullStreamLoader>) -> anyhow::Result<()> {
        if self.batch.is_empty() && self.stale.is_empty() {
            return Ok(());
        }
        if let Some(loader) = full {
            loader.append_batch(&self.batch)?;
            self.batch.clear();
            self.stale.clear();
        } else {
            self.deferred.push((
                std::mem::take(&mut self.batch),
                std::mem::take(&mut self.stale),
            ));
        }
        Ok(())
    }

    /// Load every batch still held back.
    pub(crate) fn load_deferred(
        &mut self,
        loader: &mut IncrementalStreamLoader,
    ) -> anyhow::Result<()> {
        load_deferred(loader, &mut self.deferred)
    }
}

/// Print the per-agent and total counts of a finished extract.
pub(crate) fn print_extract_summary(db_path: &Path, report: &ExtractReport) {
    println!("\nDatabase: {}", db_path.display());
    for (agent, st) in &report.per_agent {
        println!(
            "  {agent:<14} {:>5} files  {:>5} sessions  {:>7} steps  {:>6} touches  {}s",
            st.files, st.sessions, st.steps, st.file_touches, st.seconds
        );
    }
    println!(
        "  TOTAL        rows: sessions={}, steps={}, tool_calls={}, file_touches={}",
        report.tables.sessions,
        report.tables.steps,
        report.tables.tool_calls,
        report.tables.file_touches
    );
    if !report.redactions.is_empty() {
        println!("  redacted: {:?}", report.redactions);
    }
    if report.bad_lines > 0 || report.skipped_lines > 0 {
        println!(
            "  skipped_lines={}  bad_lines={}",
            report.skipped_lines, report.bad_lines
        );
    }
    if report.path_extraction_gaps > 0 {
        println!(
            "  path_extraction_gaps={} (text whose file paths were not mined)",
            report.path_extraction_gaps
        );
    }
    if !report.failed_files.is_empty() {
        println!("  failed_files={}", report.failed_files.len());
    }
    println!("  elapsed: {}s", report.elapsed_seconds);
}

/// What parsing the transcripts of one run has gathered so far.
#[derive(Default)]
pub(crate) struct ParseTally {
    pub(crate) parsed_files: BTreeMap<String, FileEntry>,
    pub(crate) staged_paths: Vec<PathBuf>,
    pub(crate) staged_keys: BTreeSet<String>,
    pub(crate) total_redactions: BTreeMap<String, usize>,
    pub(crate) rot_builder: SecretRotationBuilder,
    pub(crate) bad_lines: usize,
    pub(crate) skipped_lines: usize,
    pub(crate) failed_files: Vec<String>,
}

/// Parse the transcripts that are missing on disk from their mirror snapshots,
/// as a full rebuild must so it keeps them. Returns how many were read and how
/// many could not be.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fill_from_mirror(
    mirror_fill: &[(String, SnapshotEntry)],
    out_dir: &Path,
    schema_v1: bool,
    text_mode: TextMode,
    redaction_mode: RedactionMode,
    prov_cfg: &ProvenanceConfig,
    local_source_id: &str,
    prior_files: &BTreeMap<String, FileEntry>,
    now: &str,
    tally: &mut ParseTally,
    batcher: &mut ExtractBatcher,
    mut full: Option<&mut FullStreamLoader>,
    mut inc: Option<&mut IncrementalStreamLoader>,
) -> anyhow::Result<(usize, usize)> {
    let fill_tmp = tempfile::tempdir()?;
    let mut filled = 0usize;
    let mut fill_failed = 0usize;
    for (idx, (key, snap)) in mirror_fill.iter().enumerate() {
        let staged = stage_archive_path(fill_tmp.path(), idx, key);
        let parsed = materialize_snapshot(out_dir, snap, &staged).and_then(|()| {
            parse_agent_file(&snap.agent, &staged, text_mode).map_err(anyhow::Error::from)
        });
        match parsed {
            Ok(mut emit) => {
                enforce_emit_redaction(&mut emit, redaction_mode);
                let on_disk = Path::new(&snap.source_path).exists();
                for s in &mut emit.sessions {
                    s.source_path = snap.source_path.clone();
                    if !schema_v1 {
                        s.source_pruned = !on_disk;
                    }
                }
                apply_provenance(&mut emit, prov_cfg, local_source_id, "local");
                for (k, v) in &emit.redactions {
                    *tally.total_redactions.entry(k.clone()).or_insert(0) += v;
                }
                let sess_ids: Vec<String> =
                    emit.sessions.iter().map(|s| s.session_id.clone()).collect();
                tally.rot_builder.record(
                    &emit.secret_findings,
                    &snap.agent,
                    &sess_ids,
                    Some(key.as_str()),
                );
                let pruned_at = prior_files
                    .get(key)
                    .and_then(|e| e.pruned_at.clone())
                    .unwrap_or_else(|| now.to_string());
                tally.parsed_files.insert(
                    key.clone(),
                    FileEntry {
                        agent: snap.agent.clone(),
                        size: snap.size,
                        mtime_ns: snap.mtime_ns,
                        sessions: sess_ids,
                        dep_token: on_disk
                            .then(|| {
                                freshness_token_for_agent(&snap.agent, Path::new(&snap.source_path))
                            })
                            .flatten(),
                        pruned: if on_disk { None } else { Some(true) },
                        pruned_at: if on_disk { None } else { Some(pruned_at) },
                    },
                );
                for s in &emit.sessions {
                    batcher.stale.insert(s.session_id.clone());
                }
                tally.staged_keys.insert(key.clone());
                tally.staged_paths.push(PathBuf::from(&snap.source_path));
                batcher.push(emit, full.as_deref_mut(), inc.as_deref_mut())?;
                filled += 1;
            }
            Err(err) => {
                fill_failed += 1;
                tally
                    .failed_files
                    .push(format!("{} (from the mirror): {err:#}", snap.source_path));
            }
        }
    }
    Ok((filled, fill_failed))
}

pub(crate) fn run_extract(args: ExtractArgs) -> anyhow::Result<ExitCode> {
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
    // Refuse contradictory flags before waiting for the writer lock; the modes themselves are
    // resolved below, once this run holds the lock.
    resolve_text_and_redaction(&args, ops_cfg.redaction_mode, None)?;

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
        tracing::info!("Finished a database swap that an earlier run left interrupted.");
    }
    if let Some(backup) = recover_missing_db(&db_path)?
        && !args.quiet
    {
        tracing::info!(
            "Restored {} from {}, left by an interrupted database swap.",
            db_path.display(),
            backup.display()
        );
    }

    // Read the graph's modes only now: under the writer lock, so a mode change by an extract
    // this run waited for is seen, and after recovery, so a restored database keeps its modes.
    let prior_modes = PriorModes::of_existing_graph(&db_path, &manifest_path);
    let (redaction_mode, text_mode) =
        resolve_text_and_redaction(&args, ops_cfg.redaction_mode, prior_modes)?;
    if (text_mode == TextMode::Raw || redaction_mode == RedactionMode::Off) && !args.quiet {
        tracing::warn!("redaction=off / text=raw keeps unredacted credentials in DuckDB.");
    }
    if args.text.is_none() && args.redaction.is_none() && prior_modes.is_some() {
        tracing::debug!(
            "keeping the existing graph's modes: text={}, redaction={}",
            text_mode.as_manifest_str(),
            redaction_mode.as_str()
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
    tracing::info!(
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
            write_extract_store_meta(&db_path, redaction_mode, text_mode, args.schema_v1)?;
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

    let (preserve_scoped_sessions, initial_stale): (bool, BTreeSet<String>) =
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

    let mut batcher = ExtractBatcher::new(initial_stale);
    let mut tally = ParseTally::default();
    let mut per_agent_stats: BTreeMap<String, AgentStageStats> = BTreeMap::new();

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
        let mut bad_c = 0usize;
        let mut skipped_c = 0usize;

        for (idx, path) in files.iter().enumerate() {
            let fresh = stat_entry_for_agent(agent, path);
            let fresh_token = freshness_token_for_agent(agent, path);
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
                        tracing::warn!("could not quarantine {}: {qerr}", path.display());
                    }
                    sessions_c += emit.sessions.len();
                    steps_c += emit.steps.len();
                    calls_c += emit.tool_calls.len();
                    touches_c += emit.file_touches.len();
                    files_c += 1;
                    tally.bad_lines += emit.bad_lines;
                    tally.skipped_lines += emit.skipped_lines;
                    bad_c += emit.bad_lines;
                    skipped_c += emit.skipped_lines;
                    for (k, v) in &emit.redactions {
                        *tally.total_redactions.entry(k.clone()).or_insert(0) += v;
                    }
                    let sess_ids: Vec<String> =
                        emit.sessions.iter().map(|s| s.session_id.clone()).collect();
                    tally
                        .rot_builder
                        .record(&emit.secret_findings, agent, &sess_ids, Some(&key));
                    if let Some(ref mut m_idx) = mirror_idx
                        && (emit.bad_lines == 0
                            || !emit.steps.is_empty()
                            || !m_idx.snapshots.contains_key(&key))
                        && let Err(err) =
                            capture_file_into_index(m_idx, &out_dir, agent, path, &sess_ids)
                        && !args.quiet
                    {
                        tracing::warn!("mirror capture failed for {}: {err}", path.display());
                    }
                    if let Some((size, mtime_ns)) = fresh {
                        tally.parsed_files.insert(
                            key.clone(),
                            FileEntry {
                                agent: agent.clone(),
                                size,
                                mtime_ns,
                                sessions: sess_ids,
                                dep_token: fresh_token,
                                pruned: None,
                                pruned_at: None,
                            },
                        );
                    }
                    if let Some(sids) = plan.stale_by_path.get(&key) {
                        batcher.stale.extend(sids.iter().cloned());
                    }
                    for s in &emit.sessions {
                        batcher.stale.insert(s.session_id.clone());
                    }
                    tally.staged_keys.insert(key);
                    tally.staged_paths.push(path.clone());
                    batcher.push(emit, full_loader.as_mut(), inc_loader.as_mut())?;
                }
                Err(exc) => {
                    let msg = exc.to_string();
                    if let Err(qerr) = quarantine_file(&out_dir, path, "input", &msg)
                        && !args.quiet
                    {
                        tracing::warn!("could not quarantine {}: {qerr}", path.display());
                    }
                    tally
                        .failed_files
                        .push(format!("{}: {msg}", path.display()));
                }
            }
            if (idx + 1) % 100 == 0 || (idx + 1) == files.len() {
                tracing::info!(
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
                bad_lines: bad_c,
                skipped_lines: skipped_c,
            },
        );
        tracing::debug!(
            "{agent}: {bad_c} bad and {skipped_c} skipped line(s) beside {steps_c} steps"
        );
        if bad_line_spike(bad_c, steps_c) {
            tracing::warn!(
                "{agent}: {bad_c} line(s) failed to parse beside {steps_c} steps; its transcript format may have changed (the files are in quarantine)"
            );
        }
        if bad_line_spike(skipped_c, steps_c) {
            tracing::warn!(
                "{agent}: {skipped_c} line(s) were skipped beside {steps_c} steps because they were too long to read; those records are missing from the graph"
            );
        }
    }

    if !mirror_fill.is_empty() {
        let (filled, fill_failed) = fill_from_mirror(
            &mirror_fill,
            &out_dir,
            args.schema_v1,
            text_mode,
            redaction_mode,
            &prov_cfg,
            &local_source_id,
            &prior_files,
            &now,
            &mut tally,
            &mut batcher,
            full_loader.as_mut(),
            inc_loader.as_mut(),
        )?;
        if !args.quiet {
            tracing::info!("  read {filled} transcript(s) missing on disk from the mirror");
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

    batcher.flush(full_loader.as_mut())?;

    if guard {
        if full_loader.is_some() {
            let mut present = tally.staged_paths.clone();
            present.extend(excluded_archived_paths);
            let at_risk = history_at_risk(&db_path, &present)?;
            if refuse_rebuild(&at_risk, &plan.reason, "readable") {
                drop(full_loader);
                return Ok(ExitCode::from(3));
            }
        } else if !tally.failed_files.is_empty() {
            eprintln!(
                "REFUSING rebuild ({}): {} active transcript(s) failed to parse. Database untouched; pass --allow-history-loss to proceed.",
                plan.reason,
                tally.failed_files.len()
            );
            drop(inc_loader);
            return Ok(ExitCode::from(3));
        }
    }

    // A file whose re-parse gives its session a new id (a Claude Code subagent
    // scoped to its session folder, say) takes that session's annotations along.
    let id_changes = session_id_changes(&prior_files, &tally.parsed_files);

    if plan.full {
        keep_pre_rebuild(&db_path, args.quiet);
    }
    tracing::info!("Loading into DuckDB...");
    if let Some(loader) = inc_loader.as_mut() {
        batcher.load_deferred(loader)?;
    }
    let (counts, next_files) = if let Some(loader) = full_loader {
        let counts = loader.finish()?;
        (counts, tally.parsed_files)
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
        for (k, entry) in tally.parsed_files {
            combined.insert(k, entry);
        }
        (counts, combined)
    } else {
        let loader = inc_loader.expect("incremental loader initialized");
        let mut restored_sessions: Vec<String> = Vec::new();
        for key in &plan.seen_paths {
            if (!plan.todo_paths.contains(key) || tally.staged_keys.contains(key))
                && let Some(entry) = prior_files.get(key)
                && entry.pruned == Some(true)
            {
                restored_sessions.extend(entry.sessions.iter().cloned());
            }
        }
        let counts = loader.finish(&newly_pruned_sessions, &restored_sessions)?;
        let merged = merge_files(&prior_files, &tally.parsed_files, &plan, &now);
        (counts, merged)
    };

    let renames = annotation_renames(id_changes, &next_files);
    if !renames.is_empty() {
        let moved = rename_annotation_sessions(&out_dir, &renames)?;
        if moved > 0 && !args.quiet {
            tracing::info!("  moved {moved} annotation(s) to renamed sessions");
        }
    }

    write_extract_store_meta(&db_path, redaction_mode, text_mode, args.schema_v1)?;

    let rot_report = tally.rot_builder.finish(now.clone(), redaction_mode);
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
        bad_lines: tally.bad_lines,
        skipped_lines: tally.skipped_lines,
        path_extraction_gaps,
        failed_files: tally.failed_files.clone(),
        redactions: tally.total_redactions.clone(),
        per_agent: per_agent_stats,
    };
    std::fs::write(
        out_dir.join("extract-report.json"),
        serde_json::to_string_pretty(&report)?,
    )?;

    print_extract_summary(&db_path, &report);

    if !args.quiet {
        print_report(&db_path)?;
    }

    // Touch os_path_key so clippy doesn't warn on unused helper if referenced only from lib tests.
    let _ = os_path_key(Path::new("."));

    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_migrate(args: MigrateArgs) -> anyhow::Result<ExitCode> {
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
pub(crate) fn mirror_fill_candidates(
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
pub(crate) fn keep_pre_rebuild(db_path: &Path, quiet: bool) {
    match keep_pre_rebuild_copy(db_path) {
        Ok(Some(kept)) if !quiet => tracing::info!(
            "  kept the database before this rebuild at {}",
            kept.display()
        ),
        Ok(_) => {}
        Err(err) if !quiet => {
            tracing::warn!("could not keep the database before this rebuild: {err:#}")
        }
        Err(_) => {}
    }
}

pub(crate) fn stage_archive_path(root: &Path, idx: usize, source_key: &str) -> PathBuf {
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

pub(crate) fn load_provenance_and_source(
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
pub(crate) fn require_readable_manifest(manifest_path: &Path, loaded: bool) -> anyhow::Result<()> {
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
pub(crate) fn run_extract_from_archive(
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

    tracing::info!(
        "archive rebuild: {} snapshots -> {} (text={}, redaction={})",
        selected.len(),
        out_dir.display(),
        text_mode.as_manifest_str(),
        redaction_mode.as_str()
    );
    let tmp = tempfile::tempdir()?;
    let mut loader = FullStreamLoader::new(db_path, args.schema_v1)?;
    let mut batcher = ExtractBatcher::new(BTreeSet::new());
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
                            dep_token: on_disk
                                .then(|| {
                                    freshness_token_for_agent(
                                        &snap.agent,
                                        Path::new(&snap.source_path),
                                    )
                                })
                                .flatten(),
                            pruned: if on_disk { None } else { Some(true) },
                            pruned_at: if on_disk { None } else { Some(now.clone()) },
                        },
                    );
                    batcher.push(emit, Some(&mut loader), None)?;
                }
                Err(exc) => {
                    let msg = exc.to_string();
                    if let Err(qerr) = quarantine_file(out_dir, &staged, "input", &msg)
                        && !args.quiet
                    {
                        tracing::warn!("could not quarantine {key}: {qerr}");
                    }
                    failed_files.push(format!("{key}: {msg}"));
                }
            }
        }
        let _ = std::fs::remove_dir_all(&agent_stage);
    }
    batcher.flush(Some(&mut loader))?;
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

pub(crate) fn run_refresh(args: RefreshArgs) -> anyhow::Result<ExitCode> {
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

#[cfg(test)]
mod tests {
    use super::bad_line_spike;

    #[test]
    fn a_few_torn_lines_do_not_warn() {
        assert!(!bad_line_spike(3, 10));
        assert!(!bad_line_spike(10, 1_000));
    }

    #[test]
    fn many_failed_lines_warn() {
        assert!(bad_line_spike(10, 100));
        assert!(bad_line_spike(500, 0));
    }

    mod modes {
        use super::super::{ExtractArgs, PriorModes, resolve_text_and_redaction, write_manifest};
        use agent_graph_core::manifest::Manifest;
        use agent_graph_core::model::TextMode;
        use agent_graph_core::redact::RedactionMode;

        fn args(text: Option<&str>, redaction: Option<&str>) -> ExtractArgs {
            ExtractArgs {
                out: None,
                incremental: true,
                allow_history_loss: false,
                text: text.map(str::to_string),
                redaction: redaction.map(str::to_string),
                agents: None,
                exclude_agents: Vec::new(),
                limit: None,
                roots: Vec::new(),
                quiet: true,
                report: false,
                schema_v1: false,
                no_mirror: false,
                from_archive: false,
                source_id: None,
                machines_config: None,
                rotation_report: None,
            }
        }

        fn prior(redaction: Option<RedactionMode>, text: Option<TextMode>) -> Option<PriorModes> {
            Some(PriorModes { redaction, text })
        }

        #[test]
        fn a_new_graph_uses_the_defaults() {
            let got =
                resolve_text_and_redaction(&args(None, None), RedactionMode::Full, None).unwrap();
            assert_eq!(got, (RedactionMode::Full, TextMode::TieredRedacted));
        }

        #[test]
        fn refresh_keeps_a_metadata_only_graph_metadata_only() {
            let got = resolve_text_and_redaction(
                &args(None, None),
                RedactionMode::Full,
                prior(Some(RedactionMode::Full), Some(TextMode::None)),
            )
            .unwrap();
            assert_eq!(got, (RedactionMode::Full, TextMode::None));
        }

        #[test]
        fn refresh_keeps_an_unredacted_graph_unredacted() {
            let got = resolve_text_and_redaction(
                &args(None, None),
                RedactionMode::Full,
                prior(Some(RedactionMode::Off), Some(TextMode::Raw)),
            )
            .unwrap();
            assert_eq!(got, (RedactionMode::Off, TextMode::Raw));
        }

        #[test]
        fn an_explicit_flag_changes_the_mode() {
            let p = prior(Some(RedactionMode::Full), Some(TextMode::None));
            let got =
                resolve_text_and_redaction(&args(Some("redacted"), None), RedactionMode::Full, p)
                    .unwrap();
            assert_eq!(got, (RedactionMode::Full, TextMode::TieredRedacted));
            let got = resolve_text_and_redaction(&args(None, Some("off")), RedactionMode::Full, p)
                .unwrap();
            assert_eq!(got, (RedactionMode::Off, TextMode::Raw));
        }

        #[test]
        fn an_unrecorded_redaction_mode_falls_back_to_the_ops_config() {
            let got = resolve_text_and_redaction(
                &args(None, None),
                RedactionMode::Off,
                prior(None, Some(TextMode::TieredRedacted)),
            )
            .unwrap();
            assert_eq!(got, (RedactionMode::Off, TextMode::TieredRedacted));
            // Nothing recorded and redaction off in the ops config: raw text, as documented.
            let got = resolve_text_and_redaction(
                &args(None, None),
                RedactionMode::Off,
                prior(None, None),
            )
            .unwrap();
            assert_eq!(got, (RedactionMode::Off, TextMode::Raw));
            let got = resolve_text_and_redaction(
                &args(None, None),
                RedactionMode::Full,
                prior(None, Some(TextMode::Raw)),
            )
            .unwrap();
            assert_eq!(got, (RedactionMode::Off, TextMode::Raw));
        }

        #[test]
        fn prior_modes_come_from_the_manifest_of_an_existing_database() {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("agentgraph.duckdb");
            let manifest = dir.path().join("manifest.json");
            let m = Manifest {
                version: agent_graph_core::manifest::MANIFEST_VERSION,
                text_mode: "none".to_string(),
                redaction_mode: "legacy-unverified".to_string(),
                ..Manifest::default()
            };
            write_manifest(&manifest, &m).unwrap();
            assert_eq!(PriorModes::of_existing_graph(&db, &manifest), None);
            std::fs::write(&db, b"").unwrap();
            assert_eq!(
                PriorModes::of_existing_graph(&db, &manifest),
                Some(PriorModes {
                    redaction: None,
                    text: Some(TextMode::None),
                })
            );
        }
    }
}
