//! Freshness automation, health/doctor diagnostics, fingerprint-gated repairs,
//! noisy-agent exclusion config, stale-on-read catch-up, and self-test.

use crate::adapters::{ALL_AGENTS, claude_code::parse_claude_code};
use crate::host::{
    ConfigRootRegistry, Ed25519Signer, HostContext, PackRequest, RegisteredRoot, build_signed_pack,
    verify_evidence_pack,
};
use crate::manifest::{MANIFEST_VERSION, Manifest, load_manifest, os_path_key};
use crate::mirror::{
    GapState, VerifyReport, capture_file, compute_gaps, list_quarantine, load_mirror_index,
    verify_all,
};
use crate::model::{DERIVATION_VERSION, TextMode};
use crate::redact::{
    RedactionMode, SecretRotationBuilder, enforce_emit_redaction, write_rotation_report,
};
use crate::search::{
    SearchQuery, build_or_refresh_search_index, default_search_index_path, is_index_fresh,
    search_index,
};
use crate::store::{
    TableCounts, assert_unique_keys, current_fingerprint, delete_sessions, has_provenance_columns,
    is_schema_v1, load_full, migrate_in_place, read_counts, read_store_meta, write_store_meta,
};
use anyhow::{Context, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use duckdb::{AccessMode, Config, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// How old the graph may get before `status` calls it stale: one hourly refresh
/// interval (the scheduler default) plus 30 minutes for the run itself, so only a
/// missed or failed refresh is flagged.
pub const DEFAULT_STALE_THRESHOLD_SECS: u64 = 90 * 60;
/// The default before the hourly refresh (15 minutes). Builds before
/// [`OPS_CONFIG_VERSION`] 1 wrote the default into `ops.json` with every other
/// setting, so in a file they wrote a 900 is that default, not a choice.
const LEGACY_DEFAULT_STALE_THRESHOLD_SECS: u64 = 900;
/// Written to `ops.json` on save. 1: the stale threshold is stored only when set.
pub const OPS_CONFIG_VERSION: u32 = 1;
pub const STALE_REFRESH_COOLDOWN_SECS: u64 = 60;

fn utc_now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory for {}", path.display()))?;
    }
    let body = serde_json::to_string_pretty(value)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body).with_context(|| format!("writing {}", tmp.display()))?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Operational Config (<out_dir>/ops.json) & Noisy Agent Exclusion
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsConfig {
    /// [`OPS_CONFIG_VERSION`] of the build that wrote the file; 0 when older.
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub excluded_agents: Vec<String>,
    /// A threshold set with `config set-stale-threshold`. `None` means the
    /// default, and is not written, so a later change to the default applies.
    #[serde(
        default,
        rename = "stale_threshold_secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub stale_threshold_override: Option<u64>,
    #[serde(default)]
    pub redaction_mode: RedactionMode,
    #[serde(default)]
    pub updated_at: String,
}

impl Default for OpsConfig {
    fn default() -> Self {
        Self {
            version: OPS_CONFIG_VERSION,
            excluded_agents: Vec::new(),
            stale_threshold_override: None,
            redaction_mode: RedactionMode::Full,
            updated_at: String::new(),
        }
    }
}

impl OpsConfig {
    /// The age in seconds past which `status` calls the graph stale.
    #[must_use]
    pub fn stale_threshold_secs(&self) -> u64 {
        self.stale_threshold_override
            .unwrap_or(DEFAULT_STALE_THRESHOLD_SECS)
    }
}

/// Bring a config read from disk up to [`OPS_CONFIG_VERSION`]. In a file written
/// before thresholds were stored only when set, a 900 is the old default. Only
/// loading migrates, so a 900 set after the load is kept when it is saved.
fn migrate_ops_config(cfg: &mut OpsConfig) {
    if cfg.version < 1 && cfg.stale_threshold_override == Some(LEGACY_DEFAULT_STALE_THRESHOLD_SECS)
    {
        cfg.stale_threshold_override = None;
    }
    cfg.version = OPS_CONFIG_VERSION;
}

/// A stored threshold of 0 means the default.
fn normalize_stale_threshold(cfg: &mut OpsConfig) {
    if cfg.stale_threshold_override == Some(0) {
        cfg.stale_threshold_override = None;
    }
}

#[must_use]
pub fn ops_config_path(out_dir: &Path) -> PathBuf {
    out_dir.join("ops.json")
}

pub fn load_ops_config(out_dir: &Path) -> anyhow::Result<OpsConfig> {
    let path = ops_config_path(out_dir);
    if !path.is_file() {
        return Ok(OpsConfig::default());
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading ops config {}", path.display()))?;
    let mut cfg: OpsConfig = serde_json::from_str(&text)
        .with_context(|| format!("parsing ops config {}", path.display()))?;
    normalize_excluded(&mut cfg.excluded_agents);
    migrate_ops_config(&mut cfg);
    normalize_stale_threshold(&mut cfg);
    Ok(cfg)
}

pub fn save_ops_config(out_dir: &Path, cfg: &OpsConfig) -> anyhow::Result<()> {
    let mut normalized = cfg.clone();
    normalize_excluded(&mut normalized.excluded_agents);
    normalize_stale_threshold(&mut normalized);
    normalized.version = OPS_CONFIG_VERSION;
    normalized.updated_at = utc_now_rfc3339();
    atomic_write_json(&ops_config_path(out_dir), &normalized)
}

fn normalize_excluded(list: &mut Vec<String>) {
    let uniq: BTreeSet<String> = list
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    *list = uniq.into_iter().collect();
}

pub fn validate_agent_name(agent: &str) -> anyhow::Result<String> {
    let norm = agent.trim().to_ascii_lowercase();
    if ALL_AGENTS.contains(&norm.as_str()) {
        Ok(norm)
    } else {
        bail!(
            "unknown agent '{}' (valid: {})",
            agent,
            ALL_AGENTS.join(", ")
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentExclusionResult {
    pub agent: String,
    pub excluded_agents: Vec<String>,
    pub purged_archived_sessions: usize,
    pub kept_archived_rows: bool,
}

/// Exclude a noisy agent from future scans without deleting any transcript files on disk.
/// When `purge_archived == false` (default), previously archived sessions remain queryable.
/// When `purge_archived == true`, deletes only archived DuckDB rows and manifest entries for `agent`.
pub fn exclude_agent(
    out_dir: &Path,
    agent: &str,
    purge_archived: bool,
) -> anyhow::Result<AgentExclusionResult> {
    let norm = validate_agent_name(agent)?;
    let mut cfg = load_ops_config(out_dir)?;
    if !cfg.excluded_agents.contains(&norm) {
        cfg.excluded_agents.push(norm.clone());
    }
    save_ops_config(out_dir, &cfg)?;
    let cfg = load_ops_config(out_dir)?;

    let mut purged_sessions = 0usize;
    if purge_archived {
        let db_path = out_dir.join("agentgraph.duckdb");
        if db_path.is_file() {
            let sids = {
                let con = Connection::open_with_flags(
                    &db_path,
                    Config::default().access_mode(AccessMode::ReadOnly)?,
                )?;
                let mut stmt = con.prepare("SELECT session_id FROM sessions WHERE agent = ?")?;
                let rows = stmt.query_map([norm.as_str()], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };
            purged_sessions = sids.len();
            if !sids.is_empty() {
                delete_sessions(&db_path, &sids)?;
                let idx_path = default_search_index_path(&db_path);
                if idx_path.is_file() {
                    let _ = build_or_refresh_search_index(&db_path, &idx_path, None, true)?;
                }
            }
        }
        let manifest_path = out_dir.join("manifest.json");
        if let Some(mut manifest) = load_manifest(&manifest_path) {
            manifest.files.retain(|_, entry| entry.agent != norm);
            manifest.built_at = utc_now_rfc3339();
            atomic_write_json(&manifest_path, &manifest)?;
        }
    }

    Ok(AgentExclusionResult {
        agent: norm,
        excluded_agents: cfg.excluded_agents,
        purged_archived_sessions: purged_sessions,
        kept_archived_rows: !purge_archived,
    })
}

/// Re-enable a previously excluded agent in `<out_dir>/ops.json`.
pub fn include_agent(out_dir: &Path, agent: &str) -> anyhow::Result<Vec<String>> {
    let norm = validate_agent_name(agent)?;
    let mut cfg = load_ops_config(out_dir)?;
    cfg.excluded_agents.retain(|a| a != &norm);
    save_ops_config(out_dir, &cfg)?;
    Ok(load_ops_config(out_dir)?.excluded_agents)
}

// ---------------------------------------------------------------------------
// 2. Health & Freshness Report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthReport {
    pub out_dir: String,
    pub database_exists: bool,
    pub database_path: String,
    pub manifest_exists: bool,
    pub built_at: Option<String>,
    pub age_secs: Option<u64>,
    pub stale_threshold_secs: u64,
    pub stale: bool,
    pub schema_version: Option<u32>,
    pub has_provenance: bool,
    pub redaction_mode: String,
    pub db_meta_redaction_mode: Option<String>,
    pub text_mode: Option<String>,
    pub excluded_agents: Vec<String>,
    pub counts: Option<TableCounts>,
    pub search_index_exists: bool,
    pub search_index_fresh: bool,
    pub mirror_snapshots: usize,
    pub mirror_unverified: usize,
    pub quarantine_count: usize,
    pub gap_counts: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
    pub healthy: bool,
    pub recommended_next_command: String,
}

fn manifest_age_secs(built_at: &str) -> Option<u64> {
    let parsed = DateTime::parse_from_rfc3339(built_at).ok()?;
    let delta = Utc::now().signed_duration_since(parsed.with_timezone(&Utc));
    Some(u64::try_from(delta.num_seconds().max(0)).unwrap_or(0))
}

/// Compute non-mutating operational health and freshness state for `<out_dir>`.
pub fn compute_health(out_dir: &Path) -> anyhow::Result<HealthReport> {
    let cfg = load_ops_config(out_dir)?;
    let db_path = out_dir.join("agentgraph.duckdb");
    let manifest_path = out_dir.join("manifest.json");
    let db_exists = db_path.is_file();
    let manifest = load_manifest(&manifest_path);
    let manifest_exists = manifest.is_some();

    let built_at = manifest.as_ref().map(|m| m.built_at.clone());
    let age_secs = built_at.as_deref().and_then(manifest_age_secs);
    let stale = !db_exists
        || !manifest_exists
        || age_secs.is_none_or(|age| age > cfg.stale_threshold_secs());

    let mut warnings = Vec::new();
    let (counts, schema_version, has_prov, db_meta_redaction_mode) = if db_exists {
        let c = read_counts(&db_path).ok();
        let v1 = is_schema_v1(&db_path).unwrap_or(true);
        let prov = has_provenance_columns(&db_path).unwrap_or(false);
        let meta = read_store_meta(&db_path).unwrap_or_default();
        if c.is_none() {
            warnings.push("failed to read row counts from DuckDB store".to_string());
        }
        if v1 {
            warnings
                .push("DuckDB schema is v1 (run doctor apply or migrate to upgrade)".to_string());
        }
        (
            c,
            Some(if v1 {
                1
            } else if prov {
                3
            } else {
                2
            }),
            prov,
            meta.get("redaction_mode").cloned(),
        )
    } else {
        warnings.push("DuckDB store has not been built yet".to_string());
        (None, None, false, None)
    };

    let redaction_mode = manifest
        .as_ref()
        .map(|m| m.redaction_mode.clone())
        .or_else(|| db_meta_redaction_mode.clone())
        .unwrap_or_else(|| cfg.redaction_mode.as_str().to_string());
    let text_mode = manifest.as_ref().map(|m| m.text_mode.clone());

    if let (Some(m), Some(dbm)) = (&manifest, &db_meta_redaction_mode)
        && m.redaction_mode != *dbm
    {
        warnings.push(format!(
            "redaction_mode mismatch: manifest='{}' vs duckdb meta='{}'",
            m.redaction_mode, dbm
        ));
    }
    if redaction_mode == "off" {
        warnings.push(
            "storage redaction_mode is 'off' — DuckDB may contain unredacted secrets".to_string(),
        );
    }

    let search_path = default_search_index_path(&db_path);
    let search_index_exists = search_path.is_file();
    let search_index_fresh = db_exists && is_index_fresh(&search_path, &db_path, None);
    if db_exists && !search_index_exists {
        warnings.push("SQLite FTS5 search index does not exist yet".to_string());
    } else if db_exists && !search_index_fresh {
        warnings.push("SQLite FTS5 search index is out of date with DuckDB".to_string());
    }

    let mirror_index = load_mirror_index(out_dir).unwrap_or_default();
    let mirror_snapshots = mirror_index.snapshots.len();
    let mirror_unverified = mirror_index
        .snapshots
        .values()
        .filter(|s| s.verified_at.is_none())
        .count();
    if mirror_unverified > 0 {
        warnings.push(format!(
            "{mirror_unverified} mirrored snapshot(s) have not been verified yet"
        ));
    }

    let quarantine_count = list_quarantine(out_dir).map_or(0, |v| v.len());
    if quarantine_count > 0 {
        warnings.push(format!(
            "{quarantine_count} source file(s) are in quarantine"
        ));
    }

    let gap_report = compute_gaps(out_dir, &BTreeMap::new(), manifest.as_ref()).unwrap_or_default();
    let source_ahead_count = gap_report
        .counts
        .get(GapState::SourceAhead.as_str())
        .copied()
        .unwrap_or(0);
    if source_ahead_count > 0 {
        warnings.push(format!(
            "{source_ahead_count} source(s) have modified transcripts ahead of archive"
        ));
    }
    if stale && db_exists {
        warnings.push(format!(
            "archive is stale (age {}s > threshold {}s)",
            age_secs.map_or_else(|| "unknown".to_string(), |s| s.to_string()),
            cfg.stale_threshold_secs()
        ));
    }

    let recommended_next_command = if !db_exists {
        "agent-graph extract --incremental --mirror".to_string()
    } else if schema_version == Some(1) {
        "agent-graph doctor --write-plan".to_string()
    } else if !search_index_exists || !search_index_fresh {
        "agent-graph index".to_string()
    } else if stale || source_ahead_count > 0 {
        "agent-graph refresh".to_string()
    } else if mirror_unverified > 0 {
        "agent-graph mirror verify".to_string()
    } else {
        "none (healthy)".to_string()
    };

    let healthy = db_exists
        && counts.is_some()
        && schema_version != Some(1)
        && search_index_fresh
        && !stale
        && source_ahead_count == 0
        && warnings
            .iter()
            .all(|w| !w.starts_with("redaction_mode mismatch") && !w.contains("failed to read"));

    Ok(HealthReport {
        out_dir: out_dir.display().to_string(),
        database_exists: db_exists,
        database_path: db_path.display().to_string(),
        manifest_exists,
        built_at,
        age_secs,
        stale_threshold_secs: cfg.stale_threshold_secs(),
        stale,
        schema_version,
        has_provenance: has_prov,
        redaction_mode,
        db_meta_redaction_mode,
        text_mode,
        excluded_agents: cfg.excluded_agents,
        counts,
        search_index_exists,
        search_index_fresh,
        mirror_snapshots,
        mirror_unverified,
        quarantine_count,
        gap_counts: gap_report.counts,
        warnings,
        healthy,
        recommended_next_command,
    })
}

// ---------------------------------------------------------------------------
// 3. Read-only Doctor & Fingerprint-Gated Repair Plans
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckSeverity {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub severity: CheckSeverity,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairActionKind {
    MigrateDbV2,
    RebuildSearchIndex,
    VerifyMirror,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RepairAction {
    pub kind: RepairActionKind,
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairPlan {
    pub version: u32,
    pub created_at: String,
    pub out_dir: String,
    pub fingerprint: String,
    pub actions: Vec<RepairAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub checked_at: String,
    pub out_dir: String,
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
    pub repair_plan: Option<RepairPlan>,
    pub recommended_next_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairApplyResult {
    pub fingerprint: String,
    pub actions_executed: usize,
    pub summary: Vec<String>,
}

fn repair_plan_fingerprint(out_dir: &str, actions: &[RepairAction]) -> anyhow::Result<String> {
    let payload = serde_json::to_vec(&(out_dir, actions))?;
    let mut hasher = Sha256::new();
    hasher.update(payload);
    Ok(crate::hex_lower(&hasher.finalize()))
}

/// Strictly read-only diagnostic pass across DuckDB, manifest, search sidecar, and mirror.
/// Never modifies any file on disk; emits an optional deterministic [`RepairPlan`] gated by SHA-256.
pub fn run_doctor(out_dir: &Path) -> anyhow::Result<DoctorReport> {
    let health = compute_health(out_dir)?;
    let db_path = out_dir.join("agentgraph.duckdb");
    let manifest_path = out_dir.join("manifest.json");
    let mut checks = Vec::new();
    let mut actions: BTreeSet<RepairAction> = BTreeSet::new();

    if !db_path.is_file() {
        checks.push(DoctorCheck {
            id: "duckdb.exists".to_string(),
            severity: CheckSeverity::Fail,
            summary: "DuckDB archive missing".to_string(),
            detail: format!("{} does not exist", db_path.display()),
        });
    } else {
        match Connection::open_with_flags(
            &db_path,
            Config::default().access_mode(AccessMode::ReadOnly)?,
        ) {
            Ok(con) => {
                checks.push(DoctorCheck {
                    id: "duckdb.open_ro".to_string(),
                    severity: CheckSeverity::Pass,
                    summary: "DuckDB opens read-only".to_string(),
                    detail: db_path.display().to_string(),
                });
                match assert_unique_keys(&con) {
                    Ok(()) => checks.push(DoctorCheck {
                        id: "duckdb.unique_keys".to_string(),
                        severity: CheckSeverity::Pass,
                        summary: "Primary key uniqueness verified".to_string(),
                        detail: "sessions, steps, and tool_calls have unique IDs".to_string(),
                    }),
                    Err(e) => checks.push(DoctorCheck {
                        id: "duckdb.unique_keys".to_string(),
                        severity: CheckSeverity::Fail,
                        summary: "Duplicate primary keys detected".to_string(),
                        detail: e.to_string(),
                    }),
                }
            }
            Err(e) => checks.push(DoctorCheck {
                id: "duckdb.open_ro".to_string(),
                severity: CheckSeverity::Fail,
                summary: "Failed to open DuckDB read-only".to_string(),
                detail: e.to_string(),
            }),
        }

        if health.schema_version == Some(1) {
            checks.push(DoctorCheck {
                id: "duckdb.schema".to_string(),
                severity: CheckSeverity::Warn,
                summary: "Schema is v1; upgrade to v2/v3 available".to_string(),
                detail: "Run migrate repair to add source_pruned and token columns".to_string(),
            });
            actions.insert(RepairAction {
                kind: RepairActionKind::MigrateDbV2,
                target: db_path.display().to_string(),
                reason: "upgrade DuckDB schema from v1 to v2".to_string(),
            });
        } else {
            checks.push(DoctorCheck {
                id: "duckdb.schema".to_string(),
                severity: CheckSeverity::Pass,
                summary: format!("Schema version is {}", health.schema_version.unwrap_or(2)),
                detail: format!("has_provenance={}", health.has_provenance),
            });
        }
    }

    if let Some(m) = load_manifest(&manifest_path) {
        let meta_match = health
            .db_meta_redaction_mode
            .as_deref()
            .is_none_or(|dbm| dbm == m.redaction_mode);
        checks.push(DoctorCheck {
            id: "privacy.redaction_mode".to_string(),
            severity: if !meta_match || m.redaction_mode == "off" {
                CheckSeverity::Warn
            } else {
                CheckSeverity::Pass
            },
            summary: format!("Redaction mode is '{}'", m.redaction_mode),
            detail: format!(
                "manifest={}, duckdb_meta={}",
                m.redaction_mode,
                health
                    .db_meta_redaction_mode
                    .as_deref()
                    .unwrap_or("(unset)")
            ),
        });
    } else {
        checks.push(DoctorCheck {
            id: "manifest.exists".to_string(),
            severity: if db_path.is_file() {
                CheckSeverity::Warn
            } else {
                CheckSeverity::Fail
            },
            summary: "manifest.json missing or unreadable".to_string(),
            detail: manifest_path.display().to_string(),
        });
    }

    if db_path.is_file() {
        let idx_path = default_search_index_path(&db_path);
        if health.search_index_fresh {
            checks.push(DoctorCheck {
                id: "search.index".to_string(),
                severity: CheckSeverity::Pass,
                summary: "Search sidecar index is fresh".to_string(),
                detail: idx_path.display().to_string(),
            });
        } else {
            checks.push(DoctorCheck {
                id: "search.index".to_string(),
                severity: CheckSeverity::Warn,
                summary: if health.search_index_exists {
                    "Search index is stale".to_string()
                } else {
                    "Search index is missing".to_string()
                },
                detail: idx_path.display().to_string(),
            });
            actions.insert(RepairAction {
                kind: RepairActionKind::RebuildSearchIndex,
                target: idx_path.display().to_string(),
                reason: "rebuild or refresh SQLite FTS5 search sidecar".to_string(),
            });
        }
    }

    if health.mirror_snapshots > 0 && health.mirror_unverified > 0 {
        checks.push(DoctorCheck {
            id: "mirror.verified".to_string(),
            severity: CheckSeverity::Warn,
            summary: format!("{} mirror snapshots unverified", health.mirror_unverified),
            detail: format!("total_snapshots={}", health.mirror_snapshots),
        });
        actions.insert(RepairAction {
            kind: RepairActionKind::VerifyMirror,
            target: out_dir.join("mirror").display().to_string(),
            reason: "verify mirrored snapshot chunk hashes".to_string(),
        });
    } else {
        checks.push(DoctorCheck {
            id: "mirror.verified".to_string(),
            severity: CheckSeverity::Pass,
            summary: format!("Mirror status ok ({} snapshots)", health.mirror_snapshots),
            detail: format!("snapshots={}", health.mirror_snapshots),
        });
    }

    let action_vec: Vec<RepairAction> = actions.into_iter().collect();
    let repair_plan = if action_vec.is_empty() {
        None
    } else {
        let out_str = out_dir.display().to_string();
        let fp = repair_plan_fingerprint(&out_str, &action_vec)?;
        Some(RepairPlan {
            version: 1,
            created_at: utc_now_rfc3339(),
            out_dir: out_str,
            fingerprint: fp,
            actions: action_vec,
        })
    };

    let any_fail = checks.iter().any(|c| c.severity == CheckSeverity::Fail);
    Ok(DoctorReport {
        checked_at: utc_now_rfc3339(),
        out_dir: out_dir.display().to_string(),
        healthy: !any_fail && repair_plan.is_none(),
        checks,
        repair_plan,
        recommended_next_command: health.recommended_next_command,
    })
}

/// Write a dry-run repair plan from [`DoctorReport`] to `<out_dir>/doctor-plans/plan-<prefix>.json`.
pub fn write_repair_plan(out_dir: &Path, report: &DoctorReport) -> anyhow::Result<Option<PathBuf>> {
    let Some(ref plan) = report.repair_plan else {
        return Ok(None);
    };
    let prefix: String = plan.fingerprint.chars().take(12).collect();
    let path = out_dir
        .join("doctor-plans")
        .join(format!("plan-{prefix}.json"));
    atomic_write_json(&path, plan)?;
    Ok(Some(path))
}

/// Execute a previously written [`RepairPlan`] only if `expected_fingerprint` matches both the
/// file's recorded fingerprint and a freshly recomputed SHA-256 of its actions.
pub fn apply_repair_plan(
    out_dir: &Path,
    plan_path: &Path,
    expected_fingerprint: &str,
) -> anyhow::Result<RepairApplyResult> {
    let raw = std::fs::read_to_string(plan_path)
        .with_context(|| format!("reading repair plan {}", plan_path.display()))?;
    let plan: RepairPlan = serde_json::from_str(&raw)
        .with_context(|| format!("parsing repair plan {}", plan_path.display()))?;
    let recomputed = repair_plan_fingerprint(&plan.out_dir, &plan.actions)?;
    if plan.fingerprint != recomputed {
        bail!(
            "repair plan integrity check failed: stored fingerprint '{}' != recomputed '{}'",
            plan.fingerprint,
            recomputed
        );
    }
    if plan.fingerprint != expected_fingerprint.trim() {
        bail!(
            "repair plan fingerprint mismatch: expected '{}', plan has '{}'",
            expected_fingerprint.trim(),
            plan.fingerprint
        );
    }

    let expected_dir = os_path_key(Path::new(&plan.out_dir));
    let actual_dir = os_path_key(out_dir);
    if expected_dir != actual_dir {
        bail!(
            "repair plan out_dir mismatch: plan targets '{}', refusing to apply to '{}'",
            plan.out_dir,
            out_dir.display()
        );
    }

    let db_path = out_dir.join("agentgraph.duckdb");
    let mut summary = Vec::new();
    for action in &plan.actions {
        match action.kind {
            RepairActionKind::MigrateDbV2 => {
                let counts = migrate_in_place(&db_path)?;
                summary.push(format!(
                    "migrated {} (sessions={} steps={})",
                    db_path.display(),
                    counts.sessions,
                    counts.steps
                ));
            }
            RepairActionKind::RebuildSearchIndex => {
                let idx_path = default_search_index_path(&db_path);
                let stats = build_or_refresh_search_index(&db_path, &idx_path, None, false)?;
                summary.push(format!(
                    "refreshed search index {} (docs={} rebuilt={})",
                    stats.index_path.display(),
                    stats.docs,
                    stats.rebuilt
                ));
            }
            RepairActionKind::VerifyMirror => {
                let vr: VerifyReport = verify_all(out_dir)?;
                if !vr.failed.is_empty() {
                    bail!(
                        "mirror verify failed on {} snapshot(s): {:?}",
                        vr.failed.len(),
                        vr.failed
                    );
                }
                summary.push(format!("verified {} mirrored snapshot(s)", vr.verified));
            }
        }
    }

    Ok(RepairApplyResult {
        fingerprint: plan.fingerprint,
        actions_executed: summary.len(),
        summary,
    })
}

// ---------------------------------------------------------------------------
// 4. Stale-on-Read Catch-Up Spawn with Cooldown Lock
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaleRefreshOutcome {
    pub stale: bool,
    pub spawned: bool,
    pub reason: String,
    pub lock_path: PathBuf,
}

fn file_mtime_age_secs(path: &Path) -> Option<u64> {
    let mtime = std::fs::metadata(path).ok()?.modified().ok()?;
    let now = SystemTime::now();
    let elapsed = now.duration_since(mtime).unwrap_or(Duration::ZERO);
    Some(elapsed.as_secs())
}

fn try_acquire_refresh_lock(lock_path: &Path, cooldown_secs: u64) -> anyhow::Result<bool> {
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let payload = format!(
        "pid={} started_at={}\n",
        std::process::id(),
        utc_now_rfc3339()
    );
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    {
        Ok(mut f) => {
            f.write_all(payload.as_bytes())?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Some(age) = file_mtime_age_secs(lock_path)
                && age < cooldown_secs
            {
                return Ok(false);
            }
            std::fs::write(lock_path, payload.as_bytes())?;
            Ok(true)
        }
        Err(e) => Err(e.into()),
    }
}

fn resolve_agent_graph_bin(bin_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = bin_override {
        return Some(p.to_path_buf());
    }
    let exe = std::env::current_exe().ok()?;
    let stem = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if stem == "agent-graph" {
        return Some(exe);
    }
    let bin_name = if cfg!(windows) {
        "agent-graph.exe"
    } else {
        "agent-graph"
    };
    let sibling = exe.with_file_name(bin_name);
    if sibling.is_file() {
        Some(sibling)
    } else {
        Some(PathBuf::from(bin_name))
    }
}

fn spawn_detached_low_priority(bin: &Path, out_dir: &Path) -> anyhow::Result<()> {
    let mut cmd = Command::new(bin);
    cmd.arg("refresh")
        .arg("--out")
        .arg(out_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
        cmd.creation_flags(CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS);
    }

    cmd.spawn()
        .with_context(|| format!("spawning detached refresh via {}", bin.display()))?;
    Ok(())
}

/// If `<out_dir>` is stale relative to `max_age_secs`, acquire the 60s `refresh.lock` cooldown
/// and spawn a detached low-priority `agent-graph refresh` process while returning immediately.
#[must_use]
pub fn maybe_spawn_stale_refresh(
    out_dir: &Path,
    max_age_secs: u64,
    bin_override: Option<&Path>,
) -> StaleRefreshOutcome {
    let lock_path = out_dir.join("refresh.lock");
    let manifest_path = out_dir.join("manifest.json");
    let db_path = out_dir.join("agentgraph.duckdb");

    if !db_path.is_file() {
        return StaleRefreshOutcome {
            stale: true,
            spawned: false,
            reason: "no DuckDB archive present".to_string(),
            lock_path,
        };
    }

    let is_stale = match load_manifest(&manifest_path) {
        Some(m) => manifest_age_secs(&m.built_at).is_none_or(|age| age > max_age_secs),
        None => true,
    };
    if !is_stale {
        return StaleRefreshOutcome {
            stale: false,
            spawned: false,
            reason: "fresh".to_string(),
            lock_path,
        };
    }

    match try_acquire_refresh_lock(&lock_path, STALE_REFRESH_COOLDOWN_SECS) {
        Ok(false) => {
            return StaleRefreshOutcome {
                stale: true,
                spawned: false,
                reason: "refresh cooldown active".to_string(),
                lock_path,
            };
        }
        Err(e) => {
            return StaleRefreshOutcome {
                stale: true,
                spawned: false,
                reason: format!("lock error: {e}"),
                lock_path,
            };
        }
        Ok(true) => {}
    }

    let Some(bin) = resolve_agent_graph_bin(bin_override) else {
        return StaleRefreshOutcome {
            stale: true,
            spawned: false,
            reason: "could not locate agent-graph executable".to_string(),
            lock_path,
        };
    };

    match spawn_detached_low_priority(&bin, out_dir) {
        Ok(()) => StaleRefreshOutcome {
            stale: true,
            spawned: true,
            reason: format!("spawned background refresh via {}", bin.display()),
            lock_path,
        },
        Err(e) => StaleRefreshOutcome {
            stale: true,
            spawned: false,
            reason: e.to_string(),
            lock_path,
        },
    }
}

// ---------------------------------------------------------------------------
// 5. Install Self-Test
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelftestCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelftestReport {
    pub passed: bool,
    pub duration_ms: u128,
    pub checks: Vec<SelftestCheck>,
}

/// Execute a self-contained temp-directory smoke suite covering extraction, redaction,
/// secret rotation report, mirror capture/verify, FTS5 search, signed `EvidencePack`,
/// health, and read-only doctor checks.
pub fn run_selftest() -> anyhow::Result<SelftestReport> {
    let start = std::time::Instant::now();
    let tmp = tempfile::tempdir().context("creating temporary directory for selftest")?;
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("proj");
    std::fs::create_dir_all(&out_dir)?;
    std::fs::create_dir_all(proj_dir.join("src"))?;
    let target_file = proj_dir.join("src").join("selftest_target.rs");
    std::fs::write(&target_file, "pub fn selftest() -> bool { true }\n")?;

    let raw_secret = ["Bearer", "selftest_token_1234567890abcdef"].join(" ");
    let transcript = tmp.path().join("selftest-session.jsonl");
    let lines = [
        serde_json::json!({
            "type": "user",
            "uuid": "u1",
            "sessionId": "selftest-sess-1",
            "cwd": proj_dir.display().to_string(),
            "timestamp": "2026-12-08T10:00:00Z",
            "message": {
                "role": "user",
                "content": format!("Debug authentication failure using {raw_secret} in src/selftest_target.rs")
            }
        }),
        serde_json::json!({
            "type": "assistant",
            "uuid": "a1",
            "parentUuid": "u1",
            "sessionId": "selftest-sess-1",
            "cwd": proj_dir.display().to_string(),
            "timestamp": "2026-12-08T10:00:05Z",
            "message": {
                "role": "assistant",
                "model": "claude-sonnet-4-6",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "call_st_1",
                        "name": "Edit",
                        "input": { "file_path": target_file.display().to_string() }
                    },
                    {
                        "type": "text",
                        "text": "Investigating authentication error tokenselftestmarker"
                    }
                ]
            }
        }),
        serde_json::json!({
            "type": "user",
            "uuid": "u2",
            "parentUuid": "a1",
            "sessionId": "selftest-sess-1",
            "timestamp": "2026-12-08T10:00:08Z",
            "message": {
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "call_st_1",
                    "is_error": true,
                    "content": "Exit code 1: SelftestCompilerFailure near selftest_target.rs"
                }]
            }
        }),
    ];
    let mut jsonl = String::new();
    for line in &lines {
        jsonl.push_str(&serde_json::to_string(line)?);
        jsonl.push('\n');
    }
    std::fs::write(&transcript, jsonl)?;

    let mut checks = Vec::new();
    let mut emit = parse_claude_code(&transcript, TextMode::TieredRedacted)?;
    enforce_emit_redaction(&mut emit, RedactionMode::Full);

    let mut rot_builder = SecretRotationBuilder::default();
    let sess_ids: Vec<String> = emit.sessions.iter().map(|s| s.session_id.clone()).collect();
    let src_str = transcript.display().to_string();
    rot_builder.record(
        &emit.secret_findings,
        "claude_code",
        &sess_ids,
        Some(&src_str),
    );
    let rot_report = rot_builder.finish(utc_now_rfc3339(), RedactionMode::Full);
    let rot_path = out_dir.join("secret-rotation-report.json");
    write_rotation_report(&rot_path, &rot_report)?;
    let rot_json = std::fs::read_to_string(&rot_path)?;
    let redaction_ok = !rot_json.contains(&raw_secret)
        && rot_report.unique_secrets >= 1
        && emit
            .steps
            .iter()
            .all(|s| s.text.as_deref().is_none_or(|t| !t.contains(&raw_secret)));
    checks.push(SelftestCheck {
        name: "extract_and_redaction".to_string(),
        passed: redaction_ok,
        detail: format!(
            "sessions={} steps={} unique_secrets={}",
            emit.sessions.len(),
            emit.steps.len(),
            rot_report.unique_secrets
        ),
    });

    let db_path = out_dir.join("agentgraph.duckdb");
    let counts = load_full(&db_path, &[emit], false)?;
    let mut meta = BTreeMap::new();
    meta.insert("redaction_mode".to_string(), "full".to_string());
    meta.insert("text_mode".to_string(), "redacted".to_string());
    meta.insert("schema_version".to_string(), "3".to_string());
    write_store_meta(&db_path, &meta)?;

    let mut man = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "redacted".to_string(),
        redaction_mode: "full".to_string(),
        schema_fingerprint: current_fingerprint(false),
        derivation_version: DERIVATION_VERSION,
        provenance_fingerprint: None,
        built_at: utc_now_rfc3339(),
        files: BTreeMap::new(),
    };
    atomic_write_json(&out_dir.join("manifest.json"), &man)?;

    let (snap, _) = capture_file(&out_dir, "claude_code", &transcript, &sess_ids)?;
    let vr = verify_all(&out_dir)?;
    checks.push(SelftestCheck {
        name: "duckdb_and_mirror_verify".to_string(),
        passed: counts.sessions == 1 && vr.verified == 1 && vr.failed.is_empty(),
        detail: format!(
            "sessions={} snapshot_sha={} verified={}",
            counts.sessions,
            &snap.file_sha256[..12],
            vr.verified
        ),
    });

    let idx_path = default_search_index_path(&db_path);
    let idx_stats = build_or_refresh_search_index(&db_path, &idx_path, None, false)?;
    let search_res = search_index(
        &db_path,
        &SearchQuery {
            query: "tokenselftestmarker".to_string(),
            limit: 5,
            ..SearchQuery::default()
        },
        None,
    )?;
    let search_ok = search_res
        .hits
        .iter()
        .any(|h| sess_ids.contains(&h.session_id));
    checks.push(SelftestCheck {
        name: "fts5_search_sidecar".to_string(),
        passed: idx_stats.docs >= 2 && search_ok,
        detail: format!("docs={} hits={}", idx_stats.docs, search_res.hits.len()),
    });

    let signer = Ed25519Signer::generate("selftest")?;
    let signer_verify = signer.clone();
    let root = RegisteredRoot {
        id: "selftest-proj".to_string(),
        path: proj_dir.display().to_string(),
        label: Some("selftest".to_string()),
        allow_subjects: Vec::new(),
        allow_inferred: true,
    };
    let ctx = HostContext::standalone(&out_dir)?
        .with_roots(Arc::new(ConfigRootRegistry::from_roots(vec![root])))
        .with_signer(Arc::new(signer));
    let pack = build_signed_pack(
        &ctx,
        &PackRequest {
            credential: None,
            root_id: Some("selftest-proj"),
            path: &target_file.display().to_string(),
            observed_only: true,
            max_touches: 20,
            max_steps_per_session: 10,
        },
    )?;
    let pack_verified = verify_evidence_pack(&signer_verify, &pack).is_ok();
    checks.push(SelftestCheck {
        name: "signed_evidence_pack".to_string(),
        passed: pack_verified && !pack.touches.is_empty(),
        detail: format!("touches={} verified={}", pack.touches.len(), pack_verified),
    });

    // Clear manifest_age warning edge if any clock jitter and run doctor.
    man.built_at = utc_now_rfc3339();
    atomic_write_json(&out_dir.join("manifest.json"), &man)?;
    let doctor = run_doctor(&out_dir)?;
    let health = compute_health(&out_dir)?;
    checks.push(SelftestCheck {
        name: "health_and_doctor".to_string(),
        passed: doctor.healthy && health.database_exists && health.search_index_fresh,
        detail: format!(
            "doctor_healthy={} health_stale={}",
            doctor.healthy, health.stale
        ),
    });

    let passed = checks.iter().all(|c| c.passed);
    Ok(SelftestReport {
        passed,
        duration_ms: start.elapsed().as_millis(),
        checks,
    })
}
