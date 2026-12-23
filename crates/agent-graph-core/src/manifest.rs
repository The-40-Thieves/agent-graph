//! Incremental manifest tracking, schema fingerprinting, and history-loss guard.

use crate::adapters::{ALL_AGENTS, iter_agent_files};
use crate::discovery::{
    CandidateRoot, HostEnv, candidate_roots, containing_candidate_root, is_root_accessible,
    iter_agent_files_with_env,
};
use crate::model::py_json_dumps;
use crate::store::history_at_risk_sources_for_source;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const MANIFEST_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileEntry {
    pub agent: String,
    pub size: u64,
    pub mtime_ns: i128,
    pub sessions: Vec<String>,
    /// [`freshness_token_for_agent`] when the file was parsed: state outside the file that
    /// its parse read. Absent for adapters that read nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dep_token: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pruned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pruned_at: Option<String>,
}

fn default_redaction_mode() -> String {
    "full".to_string()
}

fn legacy_unspecified_redaction_mode() -> String {
    "legacy-unverified".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub text_mode: String,
    #[serde(default = "legacy_unspecified_redaction_mode")]
    pub redaction_mode: String,
    pub schema_fingerprint: String,
    pub derivation_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_fingerprint: Option<String>,
    pub built_at: String,
    #[serde(default)]
    pub files: BTreeMap<String, FileEntry>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            version: 0,
            text_mode: String::new(),
            redaction_mode: default_redaction_mode(),
            schema_fingerprint: String::new(),
            derivation_version: 0,
            provenance_fingerprint: None,
            built_at: String::new(),
            files: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub agent_files: BTreeMap<String, Vec<PathBuf>>,
    pub roots: BTreeMap<String, PathBuf>,
    pub stale_sessions: BTreeSet<String>,
    pub stale_by_path: HashMap<String, Vec<String>>,
    pub todo_paths: HashSet<String>,
    pub pruned_paths: HashSet<String>,
    pub seen_paths: HashSet<String>,
    pub full: bool,
    pub reason: String,
    pub unchanged: usize,
    pub changed: usize,
    pub added: usize,
    pub pruned: usize,
    pub already_pruned: usize,
}

impl Plan {
    #[must_use]
    pub fn n_files(&self) -> usize {
        self.agent_files.values().map(Vec::len).sum()
    }

    #[must_use]
    pub fn summary(&self) -> String {
        if self.full {
            format!("full rebuild ({}): {} files", self.reason, self.n_files())
        } else {
            format!(
                "incremental: {} new, {} changed, {} newly source-pruned (rows kept), {} unchanged, {} archived",
                self.added, self.changed, self.pruned, self.unchanged, self.already_pruned
            )
        }
    }
}

/// Compute a 16-char SHA-256 fingerprint over sorted table -> sorted column -> SQL type.
#[must_use]
pub fn schema_fingerprint(
    columns: &BTreeMap<&'static str, BTreeMap<&'static str, &'static str>>,
) -> String {
    let mut root_map = Map::new();
    for (table, cols) in columns {
        let mut col_map = Map::new();
        for (col, ty) in cols {
            col_map.insert((*col).to_string(), Value::String((*ty).to_string()));
        }
        root_map.insert((*table).to_string(), Value::Object(col_map));
    }
    let blob = py_json_dumps(&Value::Object(root_map));
    let mut hasher = Sha256::new();
    hasher.update(blob.as_bytes());
    crate::hex_lower(&hasher.finalize())
        .chars()
        .take(16)
        .collect()
}

fn clean_abs_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let resolved = std::fs::canonicalize(&abs).unwrap_or_else(|_| {
        let mut remainder: Vec<std::ffi::OsString> = Vec::new();
        let mut cursor = abs.as_path();
        while !cursor.exists() {
            match (cursor.file_name(), cursor.parent()) {
                (Some(name), Some(parent)) => {
                    remainder.push(name.to_os_string());
                    cursor = parent;
                }
                _ => break,
            }
        }
        let mut base = std::fs::canonicalize(cursor).unwrap_or_else(|_| cursor.to_path_buf());
        for part in remainder.into_iter().rev() {
            base.push(part);
        }
        base
    });
    let s = resolved.to_string_lossy();
    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    };

    let mut normalized = PathBuf::new();
    for comp in Path::new(&stripped).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    normalized
}

/// Normalized POSIX manifest key matching Python `path.resolve().as_posix()`.
#[must_use]
pub fn manifest_key(path: &Path) -> String {
    clean_abs_path(path).to_string_lossy().replace('\\', "/")
}

/// OS-normalized source path key matching Python `os.path.normcase(str(Path(path).resolve()))`.
#[must_use]
pub fn os_path_key(path: &Path) -> String {
    let s = clean_abs_path(path).to_string_lossy().into_owned();
    if cfg!(windows) {
        s.replace('/', "\\").to_lowercase()
    } else {
        s
    }
}

#[must_use]
pub fn load_manifest(path: &Path) -> Option<Manifest> {
    let text = std::fs::read_to_string(path).ok()?;
    let m: Manifest = serde_json::from_str(&text).ok()?;
    if m.version != MANIFEST_VERSION {
        return None;
    }
    Some(m)
}

/// Write `manifest` atomically: a crash leaves the previous manifest or the new one, never a
/// torn file that [`load_manifest`] would read as no manifest at all (and so plan a rebuild).
pub fn write_manifest(path: &Path, manifest: &Manifest) -> anyhow::Result<()> {
    let body = serde_json::to_string_pretty(manifest)?;
    crate::fsutil::write_atomic(path, body.as_bytes())
}

pub(crate) fn system_time_to_ns(ts: std::time::SystemTime) -> Option<i128> {
    match ts.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).ok(),
        Err(e) => i128::try_from(e.duration().as_nanos()).ok().map(|n| -n),
    }
}

/// Stat `(size, mtime_ns)` for a transcript path (supports pre-1970 mtimes).
#[must_use]
pub fn stat_entry(path: &Path) -> Option<(u64, i128)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime_ns = system_time_to_ns(meta.modified().ok()?)?;
    Some((meta.len(), mtime_ns))
}

/// Stat `(total_size, max_mtime_ns)` for `path` combined with its existing companion `deps`.
#[must_use]
pub fn stat_entry_with_deps(path: &Path, deps: &[PathBuf]) -> Option<(u64, i128)> {
    let (mut total_size, mut max_mtime) = stat_entry(path)?;
    for dep in deps {
        if let Some((dep_size, dep_mtime)) = stat_entry(dep) {
            total_size = total_size.saturating_add(dep_size);
            if dep_mtime > max_mtime {
                max_mtime = dep_mtime;
            }
        }
    }
    Some((total_size, max_mtime))
}

/// Stat `(total_size, max_mtime_ns)` for `path` including agent-specific WAL/sidecar dependencies.
#[must_use]
pub fn stat_entry_for_agent(agent: &str, path: &Path) -> Option<(u64, i128)> {
    let deps = crate::adapters::dependency_paths(agent, path);
    stat_entry_with_deps(path, &deps)
}

/// The adapter's [`crate::adapters::Adapter::freshness_token`] for `path`.
#[must_use]
pub fn freshness_token_for_agent(agent: &str, path: &Path) -> Option<u64> {
    crate::adapters::adapter(agent).and_then(|a| a.freshness_token(path))
}

fn list_files_for_agent_with_env(
    agent: &str,
    roots: &BTreeMap<String, PathBuf>,
    limit: Option<usize>,
    env: &HostEnv,
) -> Vec<PathBuf> {
    let mut files = match roots.get(agent) {
        Some(root) => iter_agent_files(agent, root),
        None => iter_agent_files_with_env(agent, env, None),
    };
    if let Some(lim) = limit {
        files.truncate(lim);
    }
    files
}

/// Build an incremental vs full extraction plan from the prior manifest and live disk state.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_plan(
    agents: &[String],
    roots: &BTreeMap<String, PathBuf>,
    incremental: bool,
    db_exists: bool,
    manifest: Option<&Manifest>,
    text_mode: &str,
    fingerprint: &str,
    derivation: i64,
    limit: Option<usize>,
) -> Plan {
    let env = HostEnv::from_system();
    build_plan_with_env(
        agents,
        roots,
        incremental,
        db_exists,
        manifest,
        text_mode,
        fingerprint,
        derivation,
        limit,
        &env,
    )
}

/// Build an extraction plan against an explicit [`HostEnv`] (useful for deterministic cross-OS tests).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_plan_with_env(
    agents: &[String],
    roots: &BTreeMap<String, PathBuf>,
    incremental: bool,
    db_exists: bool,
    manifest: Option<&Manifest>,
    text_mode: &str,
    fingerprint: &str,
    derivation: i64,
    limit: Option<usize>,
    env: &HostEnv,
) -> Plan {
    let mut listed: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for agent in agents {
        listed.insert(
            agent.clone(),
            list_files_for_agent_with_env(agent, roots, limit, env),
        );
    }

    let reason = if !incremental {
        "not requested".to_string()
    } else if !db_exists {
        "no existing database".to_string()
    } else if let Some(m) = manifest {
        if m.text_mode != text_mode {
            format!("text mode changed {} -> {text_mode}", m.text_mode)
        } else if m.schema_fingerprint != fingerprint {
            "table schema changed".to_string()
        } else if m.derivation_version != derivation {
            format!(
                "extraction logic changed {} -> {derivation}",
                m.derivation_version
            )
        } else {
            String::new()
        }
    } else {
        "no usable manifest".to_string()
    };

    if !reason.is_empty() {
        return Plan {
            agent_files: listed,
            roots: roots.clone(),
            full: true,
            reason,
            ..Plan::default()
        };
    }

    let known = &manifest.expect("checked Some").files;
    let mut plan = Plan {
        roots: roots.clone(),
        full: false,
        ..Plan::default()
    };
    let mut seen = HashSet::new();
    let agent_set: HashSet<&str> = agents.iter().map(String::as_str).collect();

    for (agent, files) in listed {
        let mut todo = Vec::new();
        for path in files {
            let key = manifest_key(&path);
            let Some((size, mtime_ns)) = stat_entry_for_agent(&agent, &path) else {
                continue;
            };
            seen.insert(key.clone());
            let prior = known.get(&key);
            if let Some(entry) = prior
                && entry.size == size
                && entry.mtime_ns == mtime_ns
                && entry.dep_token == freshness_token_for_agent(&agent, &path)
            {
                plan.unchanged += 1;
                continue;
            }
            if let Some(entry) = prior {
                plan.changed += 1;
                plan.stale_sessions.extend(entry.sessions.iter().cloned());
                plan.stale_by_path
                    .insert(key.clone(), entry.sessions.clone());
            } else {
                plan.added += 1;
            }
            plan.todo_paths.insert(key);
            todo.push(path);
        }
        plan.agent_files.insert(agent, todo);
    }

    plan.seen_paths = seen;

    if limit.is_none() {
        let mut candidates_by_agent: HashMap<String, Vec<CandidateRoot>> = HashMap::new();
        let mut root_accessible_cache: HashMap<PathBuf, bool> = HashMap::new();
        for (key, entry) in known {
            if agent_set.contains(entry.agent.as_str()) && !plan.seen_paths.contains(key) {
                if entry.pruned == Some(true) {
                    plan.already_pruned += 1;
                } else {
                    let root_unavailable = match roots.get(&entry.agent) {
                        Some(r) => !*root_accessible_cache
                            .entry(r.clone())
                            .or_insert_with(|| is_root_accessible(r)),
                        None => {
                            let cands = candidates_by_agent
                                .entry(entry.agent.clone())
                                .or_insert_with(|| candidate_roots(&entry.agent, env));
                            containing_candidate_root(cands, Path::new(key), env.platform)
                                .is_some_and(|owner| {
                                    !*root_accessible_cache
                                        .entry(owner.clone())
                                        .or_insert_with(|| is_root_accessible(&owner))
                                })
                        }
                    };
                    if root_unavailable {
                        continue;
                    }
                    plan.pruned += 1;
                    plan.pruned_paths.insert(key.clone());
                }
            }
        }
    }

    plan
}

/// Build an extraction plan while invalidating incremental reuse when provenance settings change.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_plan_with_provenance(
    agents: &[String],
    roots: &BTreeMap<String, PathBuf>,
    incremental: bool,
    db_exists: bool,
    manifest: Option<&Manifest>,
    text_mode: &str,
    fingerprint: &str,
    derivation: i64,
    provenance_fingerprint: Option<&str>,
    limit: Option<usize>,
) -> Plan {
    let mut plan = build_plan(
        agents,
        roots,
        incremental,
        db_exists,
        manifest,
        text_mode,
        fingerprint,
        derivation,
        limit,
    );
    if plan.full {
        return plan;
    }
    let prior_fp = manifest.and_then(|m| m.provenance_fingerprint.as_deref());
    if prior_fp != provenance_fingerprint {
        let env = HostEnv::from_system();
        let mut listed: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for agent in agents {
            listed.insert(
                agent.clone(),
                list_files_for_agent_with_env(agent, roots, limit, &env),
            );
        }
        plan = Plan {
            agent_files: listed,
            roots: roots.clone(),
            full: true,
            reason: "provenance settings changed".to_string(),
            ..Plan::default()
        };
    }
    plan
}

/// Filter out noisy/excluded agents from an extraction plan while keeping already-archived
/// manifest entries and database rows for those excluded agents untouched.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_plan_with_options(
    agents: &[String],
    roots: &BTreeMap<String, PathBuf>,
    incremental: bool,
    db_exists: bool,
    manifest: Option<&Manifest>,
    text_mode: &str,
    redaction_mode: &str,
    fingerprint: &str,
    derivation: i64,
    provenance_fingerprint: Option<&str>,
    exclude_agents: &[String],
    limit: Option<usize>,
) -> Plan {
    let excluded: HashSet<&str> = exclude_agents.iter().map(String::as_str).collect();
    let active_agents: Vec<String> = agents
        .iter()
        .filter(|a| !excluded.contains(a.as_str()))
        .cloned()
        .collect();
    let mut plan = build_plan_with_provenance(
        &active_agents,
        roots,
        incremental,
        db_exists,
        manifest,
        text_mode,
        fingerprint,
        derivation,
        provenance_fingerprint,
        limit,
    );
    if !plan.full
        && let Some(m) = manifest
        && m.redaction_mode != redaction_mode
    {
        let env = HostEnv::from_system();
        let mut listed: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for agent in &active_agents {
            listed.insert(
                agent.clone(),
                list_files_for_agent_with_env(agent, roots, limit, &env),
            );
        }
        plan = Plan {
            agent_files: listed,
            roots: roots.clone(),
            full: true,
            reason: format!(
                "redaction mode changed {} -> {redaction_mode}",
                m.redaction_mode
            ),
            ..Plan::default()
        };
    }
    plan
}

/// Merge manifest file entries after an incremental pass, preserving `pruned` on failed parses.
#[must_use]
pub fn merge_files(
    prior: &BTreeMap<String, FileEntry>,
    parsed: &BTreeMap<String, FileEntry>,
    plan: &Plan,
    now: &str,
) -> BTreeMap<String, FileEntry> {
    let mut files = prior.clone();
    for key in &plan.pruned_paths {
        if let Some(entry) = files.get_mut(key) {
            entry.pruned = Some(true);
            entry.pruned_at = Some(now.to_string());
        }
    }
    for key in &plan.seen_paths {
        if (!plan.todo_paths.contains(key) || parsed.contains_key(key))
            && let Some(entry) = files.get_mut(key)
        {
            entry.pruned = None;
            entry.pruned_at = None;
        }
    }
    for (k, v) in parsed {
        files.insert(k.clone(), v.clone());
    }
    files
}

/// Sessions a full rebuild would erase because their source is absent from `present`,
/// optionally scoped to a single `source_id`.
pub fn history_at_risk_for_source(
    db_path: &Path,
    present: &[PathBuf],
    source_id: Option<&str>,
) -> anyhow::Result<Vec<(String, Option<String>)>> {
    let keep: HashSet<String> = present.iter().map(|p| os_path_key(p)).collect();
    let rows = history_at_risk_sources_for_source(db_path, source_id)?;
    Ok(rows
        .into_iter()
        .filter(|(_, src)| match src {
            None => true,
            Some(s) => !keep.contains(&os_path_key(Path::new(s))),
        })
        .collect())
}

/// Sessions a full rebuild would erase because their source is absent from `present`.
pub fn history_at_risk(
    db_path: &Path,
    present: &[PathBuf],
) -> anyhow::Result<Vec<(String, Option<String>)>> {
    history_at_risk_for_source(db_path, present, None)
}

/// Sources a full rebuild would erase when there is no database to ask: every file the
/// manifest or the mirror records with sessions whose transcript is absent from `present`.
///
/// Returns `(agent, source_path)` pairs, one per source, like [`history_at_risk`].
#[must_use]
pub fn history_at_risk_without_db(
    files: &BTreeMap<String, FileEntry>,
    mirror: Option<&crate::mirror::MirrorIndex>,
    present: &[PathBuf],
) -> Vec<(String, Option<String>)> {
    // Keys are lossy strings: two paths that are not valid UTF-8 can share one. Such a present
    // path cannot vouch for a recorded source, so it keeps nothing; at worst a rebuild is
    // refused that `--allow-history-loss` can still force.
    let keep: HashSet<String> = present
        .iter()
        .filter(|p| p.to_str().is_some())
        .map(|p| manifest_key(p))
        .collect();
    let mut at_risk: BTreeMap<String, String> = BTreeMap::new();
    for (key, entry) in files {
        if !entry.sessions.is_empty() {
            at_risk.insert(manifest_key(Path::new(key)), entry.agent.clone());
        }
    }
    for snap in mirror.into_iter().flat_map(|m| m.snapshots.values()) {
        if !snap.sessions.is_empty() {
            at_risk
                .entry(manifest_key(Path::new(&snap.source_path)))
                .or_insert_with(|| snap.agent.clone());
        }
    }
    at_risk
        .into_iter()
        .filter(|(path, _)| !keep.contains(path))
        .map(|(path, agent)| (agent, Some(path)))
        .collect()
}

/// Helper returning all valid agent names.
#[must_use]
pub fn default_agents() -> Vec<String> {
    ALL_AGENTS.iter().map(|s| (*s).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn handles_pre_and_post_epoch_timestamps() {
        let pre = UNIX_EPOCH - Duration::from_millis(123);
        let post = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(system_time_to_ns(pre), Some(-123_000_000));
        assert_eq!(system_time_to_ns(post), Some(1_700_000_000_000_000_000));
    }

    #[test]
    fn file_entry_round_trips_negative_mtime_ns() {
        let entry = FileEntry {
            dep_token: None,
            agent: "codex".to_string(),
            size: 42,
            mtime_ns: -9_876_543_210,
            sessions: vec!["s1".to_string()],
            pruned: None,
            pruned_at: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        let parsed: FileEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.mtime_ns, -9_876_543_210);
    }

    #[test]
    fn history_without_db_lists_manifest_and_mirror_sources_that_are_gone() {
        use crate::mirror::{MirrorIndex, SnapshotEntry};
        let tmp = std::env::temp_dir();
        let kept = tmp.join("ag-kept.jsonl");
        let gone = tmp.join("ag-gone.jsonl");
        let empty = tmp.join("ag-empty.jsonl");
        let mirrored = tmp.join("ag-mirrored.jsonl");
        let entry = |agent: &str, sessions: &[&str]| FileEntry {
            dep_token: None,
            agent: agent.to_string(),
            size: 1,
            mtime_ns: 1,
            sessions: sessions.iter().map(|s| (*s).to_string()).collect(),
            pruned: None,
            pruned_at: None,
        };
        let files = BTreeMap::from([
            (manifest_key(&kept), entry("claude_code", &["s1"])),
            (manifest_key(&gone), entry("claude_code", &["s2"])),
            (manifest_key(&empty), entry("codex", &[])),
        ]);
        let mut mirror = MirrorIndex::default();
        for (path, agent) in [(&gone, "claude_code"), (&mirrored, "codex")] {
            mirror.snapshots.insert(
                manifest_key(path),
                SnapshotEntry {
                    source_key: manifest_key(path),
                    source_path: path.display().to_string(),
                    agent: agent.to_string(),
                    size: 1,
                    mtime_ns: 1,
                    file_sha256: String::new(),
                    chunks: Vec::new(),
                    captured_at: String::new(),
                    verified_at: None,
                    sessions: vec!["m".to_string()],
                    sidecars: Vec::new(),
                },
            );
        }

        let at_risk =
            history_at_risk_without_db(&files, Some(&mirror), std::slice::from_ref(&kept));
        let mut expected = vec![
            ("claude_code".to_string(), Some(manifest_key(&gone))),
            ("codex".to_string(), Some(manifest_key(&mirrored))),
        ];
        expected.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(at_risk, expected);

        assert!(history_at_risk_without_db(&files, None, &[kept, gone]).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_present_path_cannot_hide_a_different_missing_source() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir();
        let gone = dir.join(OsStr::from_bytes(b"ag-\xff.jsonl"));
        let present = dir.join(OsStr::from_bytes(b"ag-\xfe.jsonl"));
        assert_eq!(
            manifest_key(&gone),
            manifest_key(&present),
            "lossy keys collide"
        );
        let files = BTreeMap::from([(
            manifest_key(&gone),
            FileEntry {
                dep_token: None,
                agent: "claude_code".to_string(),
                size: 1,
                mtime_ns: 1,
                sessions: vec!["s".to_string()],
                pruned: None,
                pruned_at: None,
            },
        )]);
        let at_risk = history_at_risk_without_db(&files, None, &[present]);
        assert_eq!(at_risk.len(), 1, "the missing source must still be at risk");
    }
}
