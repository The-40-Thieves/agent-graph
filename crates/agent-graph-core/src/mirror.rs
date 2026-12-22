//! Archive-first raw mirror (`4 MiB` content-addressed chunks), named gap states,
//! quarantine, audited prune plans (`forget` / `mirror prune`), and storage footprint.

use crate::adapters::{dependency_paths, is_sqlite_path, materialize_sqlite_backup};
use crate::discovery::{
    CandidateRoot, HostEnv, candidate_roots, containing_candidate_root, is_root_accessible,
};
use crate::manifest::{
    Manifest, load_manifest, manifest_key, stat_entry_for_agent, write_manifest,
};
use crate::store::delete_sessions;
use anyhow::{Context, bail};
use chrono::{DateTime, Duration, Utc};
use globset::Glob;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration as StdDuration, Instant};
use walkdir::WalkDir;

pub const MIRROR_VERSION: u32 = 1;
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_seq() -> u64 {
    TMP_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn utc_now_rfc3339() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}

fn utc_stamp() -> String {
    Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

#[must_use]
pub fn mirror_dir(out_dir: &Path) -> PathBuf {
    out_dir.join("mirror")
}

#[must_use]
pub fn mirror_index_path(out_dir: &Path) -> PathBuf {
    mirror_dir(out_dir).join("index.json")
}

/// The previous `index.json`, kept by each save.
pub fn mirror_index_backup_path(out_dir: &Path) -> PathBuf {
    mirror_dir(out_dir).join("index.json.bak")
}

#[must_use]
pub fn chunks_dir(out_dir: &Path) -> PathBuf {
    mirror_dir(out_dir).join("chunks")
}

#[must_use]
pub fn quarantine_dir(out_dir: &Path) -> PathBuf {
    out_dir.join("quarantine")
}

#[must_use]
pub fn prune_plans_dir(out_dir: &Path) -> PathBuf {
    out_dir.join("prune-plans")
}

pub fn chunk_path(out_dir: &Path, hash: &str) -> anyhow::Result<PathBuf> {
    if hash.len() < 4 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid chunk hash '{hash}'");
    }
    Ok(chunks_dir(out_dir)
        .join(&hash[..2])
        .join(format!("{hash}.zst")))
}

/// How long a mirror index operation waits for another process to finish its own.
const INDEX_LOCK_WAIT: StdDuration = StdDuration::from_secs(120);
/// A lock file older than this belongs to a process that died holding it.
const INDEX_LOCK_STALE: StdDuration = StdDuration::from_secs(600);

/// Lock file that serializes read-modify-write of `mirror/index.json` and chunk deletion
/// across processes, such as a scheduled refresh and a `mirror verify`.
pub fn mirror_lock_path(out_dir: &Path) -> PathBuf {
    mirror_dir(out_dir).join("index.lock")
}

/// Held while a process reads, changes and saves the mirror index or deletes chunks.
/// Not reentrant: a holder must not call another function that takes it.
struct MirrorIndexLock(PathBuf);

impl Drop for MirrorIndexLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn lock_mirror_index(out_dir: &Path) -> anyhow::Result<MirrorIndexLock> {
    let lock_path = mirror_lock_path(out_dir);
    if let Some(parent) = lock_path.parent() {
        crate::fsutil::ensure_private_dir(parent)?;
    }
    let deadline = Instant::now() + INDEX_LOCK_WAIT;
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut lf) => {
                let _ = writeln!(lf, "pid={}", std::process::id());
                return Ok(MirrorIndexLock(lock_path));
            }
            // On Windows a lock file the holder is deleting refuses a new one with "access
            // denied" until the delete completes: wait for it as for one still held.
            Err(err)
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    || (cfg!(windows) && err.kind() == std::io::ErrorKind::PermissionDenied) =>
            {
                if let Ok(meta) = std::fs::metadata(&lock_path)
                    && let Ok(modified) = meta.modified()
                    && modified.elapsed().unwrap_or_default() > INDEX_LOCK_STALE
                {
                    let _ = std::fs::remove_file(&lock_path);
                    continue;
                }
                if Instant::now() >= deadline {
                    bail!(
                        "timed out waiting for the mirror index lock at {}",
                        lock_path.display()
                    );
                }
                std::thread::sleep(StdDuration::from_millis(20));
            }
            Err(err) => {
                return Err(err).with_context(|| format!("acquiring lock {}", lock_path.display()));
            }
        }
    }
}

fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    crate::fsutil::write_atomic(dest, bytes)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SidecarSnapshot {
    pub rel_name: String,
    pub size: u64,
    pub file_sha256: String,
    pub chunks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub source_key: String,
    pub source_path: String,
    pub agent: String,
    pub size: u64,
    pub mtime_ns: i128,
    pub file_sha256: String,
    pub chunks: Vec<String>,
    pub captured_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default)]
    pub sessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sidecars: Vec<SidecarSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorIndex {
    pub version: u32,
    #[serde(default)]
    pub snapshots: BTreeMap<String, SnapshotEntry>,
    /// What this process captured since it loaded the index. Never saved:
    /// [`save_mirror_index_and_release`] merges it into the index on disk.
    #[serde(skip)]
    pub pending: PendingCaptures,
    /// Which file [`load_mirror_index`] read this index from. Never saved.
    #[serde(skip)]
    pub origin: IndexOrigin,
}

/// Where a loaded [`MirrorIndex`] came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IndexOrigin {
    /// Neither `index.json` nor `index.json.bak` existed: a new mirror, or a lost index.
    #[default]
    Missing,
    /// `index.json`.
    Index,
    /// `index.json.bak`, because `index.json` was missing.
    Backup,
}

impl Default for MirrorIndex {
    fn default() -> Self {
        Self {
            version: MIRROR_VERSION,
            snapshots: BTreeMap::new(),
            pending: PendingCaptures::default(),
            origin: IndexOrigin::Missing,
        }
    }
}

/// Snapshots a process captured, and chunks their replaced versions held, kept in memory
/// until [`save_mirror_index_and_release`] merges them into the index on disk.
#[derive(Debug, Clone, Default)]
pub struct PendingCaptures {
    /// Captured source keys, with the chunk size each was captured at.
    captured: BTreeMap<String, usize>,
    /// Chunks to delete once nothing references them. A chunk whose deletion fails stays here.
    replaced_chunks: BTreeSet<String>,
}

impl PendingCaptures {
    /// Number of snapshots captured and not yet merged into the index on disk.
    #[must_use]
    pub fn captured_len(&self) -> usize {
        self.captured.len()
    }

    /// Number of chunks waiting to be deleted.
    #[must_use]
    pub fn replaced_len(&self) -> usize {
        self.replaced_chunks.len()
    }
}

/// What [`save_mirror_index_and_release`] or [`release_replaced_chunks`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReleaseStats {
    pub chunks_deleted: usize,
    pub bytes_deleted: u64,
    /// Chunks that could not be deleted. They stay pending, and `mirror prune` finds them too.
    pub chunks_kept_for_retry: usize,
    /// Snapshots captured again because another process deleted a chunk they reused.
    pub snapshots_recaptured: usize,
    /// Snapshots dropped from this save because a deleted chunk could not be captured again.
    pub snapshots_dropped: usize,
}

fn snapshot_chunks_present(out_dir: &Path, snap: &SnapshotEntry) -> bool {
    snapshot_chunk_hashes(snap).all(|h| chunk_path(out_dir, h).is_ok_and(|p| p.is_file()))
}

/// Save this process's captures into the index on disk, then delete the chunks their replaced
/// snapshots held that nothing references, all under the mirror index lock.
///
/// The save merges instead of overwriting: it starts from the index on disk, so snapshots
/// another process captured or removed since this one loaded the index stay as that process
/// left them, and only the keys this process captured take its entries. Each of those is
/// checked for its chunks first: another process may have deleted a chunk this capture
/// reused without writing, and such a snapshot is captured again from its source. Chunk
/// deletion is best effort: a failure keeps the chunk pending and never fails the save.
pub fn save_mirror_index_and_release(
    out_dir: &Path,
    index: &mut MirrorIndex,
) -> anyhow::Result<ReleaseStats> {
    let _lock = lock_mirror_index(out_dir)?;
    let mut stats = ReleaseStats::default();
    let mut merged = load_mirror_index(out_dir)?;
    match (index.origin, merged.origin) {
        (IndexOrigin::Index, IndexOrigin::Missing | IndexOrigin::Backup) => bail!(
            "mirror index {} vanished after it was loaded; refusing to save over it, which \
             would drop every snapshot this run did not capture",
            mirror_index_path(out_dir).display()
        ),
        (_, IndexOrigin::Backup) => bail!("{}", lost_index_message(out_dir, "save")),
        _ => {}
    }
    // The index on disk becomes the backup: keep its chunks until the next save rotates it.
    let new_backup_refs = chunk_refs(&merged);
    let old_backup_refs = backup_chunk_refs(out_dir);
    let mut replaced = std::mem::take(&mut index.pending.replaced_chunks);
    for (key, chunk_size) in std::mem::take(&mut index.pending.captured) {
        let Some(mut entry) = index.snapshots.get(&key).cloned() else {
            continue;
        };
        if !snapshot_chunks_present(out_dir, &entry) {
            let mut scratch = MirrorIndex::default();
            match capture_file_into_index_with_chunk_size(
                &mut scratch,
                out_dir,
                &entry.agent,
                Path::new(&entry.source_path),
                &entry.sessions,
                chunk_size,
            ) {
                Ok((fresh, _)) => {
                    // Chunks of the first capture that the new one does not reuse are garbage.
                    replaced.extend(snapshot_chunk_hashes(&entry).map(str::to_string));
                    entry = fresh;
                    stats.snapshots_recaptured += 1;
                }
                Err(_) => {
                    // The index on disk keeps whatever it had for this key.
                    replaced.extend(snapshot_chunk_hashes(&entry).map(str::to_string));
                    stats.snapshots_dropped += 1;
                    continue;
                }
            }
        }
        if let Some(old) = merged.snapshots.insert(key, entry) {
            replaced.extend(snapshot_chunk_hashes(&old).map(str::to_string));
        }
    }
    save_mirror_index(out_dir, &merged)?;
    index.version = merged.version;
    index.snapshots = merged.snapshots;
    index.origin = IndexOrigin::Index;
    // Chunks only the rotated-out backup still held are released now.
    replaced.extend(old_backup_refs);
    index.pending.replaced_chunks = replaced;
    delete_unreferenced(out_dir, index, &new_backup_refs, &mut stats);
    Ok(stats)
}

/// Delete the chunks that replaced snapshots held and that no snapshot references now.
///
/// It keeps any chunk referenced by `index` or by the index on disk. Prefer
/// [`save_mirror_index_and_release`], which also saves and merges under the same lock.
pub fn release_replaced_chunks(
    out_dir: &Path,
    index: &mut MirrorIndex,
) -> anyhow::Result<ReleaseStats> {
    let mut stats = ReleaseStats::default();
    if index.pending.replaced_chunks.is_empty() {
        return Ok(stats);
    }
    let _lock = lock_mirror_index(out_dir)?;
    let mut on_disk = chunk_refs(&load_mirror_index(out_dir)?);
    on_disk.extend(backup_chunk_refs(out_dir));
    delete_unreferenced(out_dir, index, &on_disk, &mut stats);
    Ok(stats)
}

fn chunk_refs(index: &MirrorIndex) -> HashSet<String> {
    index
        .snapshots
        .values()
        .flat_map(|s| snapshot_chunk_hashes(s).map(str::to_string))
        .collect()
}

/// Chunks `index.json.bak` references. An unreadable backup protects nothing.
fn backup_chunk_refs(out_dir: &Path) -> HashSet<String> {
    std::fs::read_to_string(mirror_index_backup_path(out_dir))
        .ok()
        .and_then(|text| serde_json::from_str::<MirrorIndex>(&text).ok())
        .map(|b| chunk_refs(&b))
        .unwrap_or_default()
}

fn lost_index_message(out_dir: &Path, action: &str) -> String {
    format!(
        "refusing to {action}: {} is missing and {} is one save behind it, so the snapshots of \
         that last save are not listed anywhere. Restore {0}, or copy {1} over it to accept \
         losing them.",
        mirror_index_path(out_dir).display(),
        mirror_index_backup_path(out_dir).display()
    )
}

/// Delete pending chunks that neither `index` nor `also_referenced` names. Call it holding the
/// mirror index lock. A chunk that cannot be deleted stays pending.
fn delete_unreferenced(
    out_dir: &Path,
    index: &mut MirrorIndex,
    also_referenced: &HashSet<String>,
    stats: &mut ReleaseStats,
) {
    let referenced: HashSet<&str> = index
        .snapshots
        .values()
        .flat_map(snapshot_chunk_hashes)
        .collect();
    let mut retry = BTreeSet::new();
    for hash in std::mem::take(&mut index.pending.replaced_chunks) {
        if referenced.contains(hash.as_str()) || also_referenced.contains(&hash) {
            continue;
        }
        let Ok(path) = chunk_path(out_dir, &hash) else {
            continue;
        };
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if std::fs::remove_file(&path).is_ok() {
            stats.chunks_deleted += 1;
            stats.bytes_deleted += meta.len();
        } else {
            stats.chunks_kept_for_retry += 1;
            retry.insert(hash);
        }
    }
    index.pending.replaced_chunks = retry;
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaptureStats {
    pub chunks_reused: usize,
    pub chunks_written: usize,
    pub bytes_logical: u64,
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifyReport {
    pub verified: usize,
    pub failed: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapState {
    InSync,
    SourceUnavailable,
    SourcePruned,
    ArchiveAhead,
    SourceAhead,
}

impl GapState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in_sync",
            Self::SourceUnavailable => "source_unavailable",
            Self::SourcePruned => "source_pruned",
            Self::ArchiveAhead => "archive_ahead",
            Self::SourceAhead => "source_ahead",
        }
    }
}

impl fmt::Display for GapState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GapItem {
    pub source_key: String,
    pub agent: String,
    pub state: GapState,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GapReport {
    pub counts: BTreeMap<String, usize>,
    pub items: Vec<GapItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub quarantined_at: String,
    pub reason: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrunePlan {
    pub kind: String,
    pub created_at: String,
    pub applied: bool,
    pub criteria: String,
    pub matched_sources: Vec<String>,
    pub matched_sessions: Vec<String>,
    pub orphan_chunks: Vec<String>,
    pub reclaimable_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorFootprint {
    pub snapshots: usize,
    pub chunk_files: usize,
    pub compressed_bytes: u64,
    pub logical_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuarantineFootprint {
    pub entries: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageFootprint {
    pub out_dir: String,
    pub database_bytes: u64,
    pub mirror: MirrorFootprint,
    pub indexes_bytes: u64,
    pub quarantine: QuarantineFootprint,
    pub prune_plans_bytes: u64,
    pub total_bytes: u64,
}

/// Load `<out_dir>/mirror/index.json`, erroring if it is unreadable or invalid.
///
/// When `index.json` is missing it falls back to `index.json.bak`, which every save keeps;
/// with neither it returns an empty index. [`MirrorIndex::origin`] records which it was.
pub fn load_mirror_index(out_dir: &Path) -> anyhow::Result<MirrorIndex> {
    let path = mirror_index_path(out_dir);
    let backup = mirror_index_backup_path(out_dir);
    let (path, origin) = if path.exists() {
        (path, IndexOrigin::Index)
    } else if backup.exists() {
        (backup, IndexOrigin::Backup)
    } else {
        return Ok(MirrorIndex::default());
    };
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading mirror index {}", path.display()))?;
    let mut parsed: MirrorIndex = serde_json::from_str(&text)
        .with_context(|| format!("parsing mirror index {}", path.display()))?;
    if parsed.version != MIRROR_VERSION {
        bail!(
            "unsupported mirror index version {} in {} (expected {MIRROR_VERSION})",
            parsed.version,
            path.display()
        );
    }
    parsed.origin = origin;
    Ok(parsed)
}

/// Save `index` as `index.json`, keeping the file it replaces as `index.json.bak`.
pub fn save_mirror_index(out_dir: &Path, index: &MirrorIndex) -> anyhow::Result<()> {
    let body = serde_json::to_vec_pretty(index)?;
    let path = mirror_index_path(out_dir);
    crate::fsutil::keep_backup(&path, &mirror_index_backup_path(out_dir))?;
    atomic_write_bytes(&path, &body)
}

/// Save `index` as both `index.json` and its backup, for a prune or forget: their deletions
/// are deliberate, so the backup must not keep listing the snapshots whose chunks go next.
fn save_mirror_index_without_history(out_dir: &Path, index: &MirrorIndex) -> anyhow::Result<()> {
    let body = serde_json::to_vec_pretty(index)?;
    atomic_write_bytes(&mirror_index_path(out_dir), &body)?;
    atomic_write_bytes(&mirror_index_backup_path(out_dir), &body)
}

/// Refuse to delete chunks as orphans when no index was found but chunks exist: with the
/// index lost, every chunk looks unreferenced, and they may hold the only copy of transcripts
/// deleted since.
fn require_index_for_chunk_deletion(
    out_dir: &Path,
    index: &MirrorIndex,
    chunks_on_disk: usize,
) -> anyhow::Result<()> {
    if index.origin == IndexOrigin::Backup {
        bail!("{}", lost_index_message(out_dir, "prune"));
    }
    if index.origin == IndexOrigin::Missing && chunks_on_disk > 0 {
        bail!(
            "refusing to prune: {} holds {chunks_on_disk} chunks but neither {} nor {} exists, \
             so every chunk would look orphaned. Restore the index first.",
            chunks_dir(out_dir).display(),
            mirror_index_path(out_dir).display(),
            mirror_index_backup_path(out_dir).display()
        );
    }
    Ok(())
}

fn read_chunk_slice<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    crate::hex_lower(&h.finalize())
}

/// Capture `path` into content-addressed `4 MiB` zstd chunks and record it in `index`.
pub fn capture_file_into_index(
    index: &mut MirrorIndex,
    out_dir: &Path,
    agent: &str,
    path: &Path,
    sessions: &[String],
) -> anyhow::Result<(SnapshotEntry, CaptureStats)> {
    capture_file_into_index_with_chunk_size(index, out_dir, agent, path, sessions, CHUNK_SIZE)
}

fn chunk_file_bytes(
    out_dir: &Path,
    file_path: &Path,
    chunk_size: usize,
    stats: &mut CaptureStats,
) -> anyhow::Result<(u64, String, Vec<String>)> {
    let file = File::open(file_path).with_context(|| format!("opening {}", file_path.display()))?;
    let mut reader = BufReader::new(file);
    let mut buf = vec![0u8; chunk_size.max(1)];
    let mut file_hasher = Sha256::new();
    let mut chunks = Vec::new();
    let mut byte_len = 0u64;

    loop {
        let n = read_chunk_slice(&mut reader, &mut buf)
            .with_context(|| format!("reading chunk from {}", file_path.display()))?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        file_hasher.update(slice);
        byte_len += n as u64;
        stats.bytes_logical += n as u64;
        let chash = sha256_hex(slice);
        let cpath = chunk_path(out_dir, &chash)?;
        if chunk_is_intact(&cpath, &chash) {
            stats.chunks_reused += 1;
        } else {
            // Missing, or damaged (a torn write before chunks were synced, a bad disk): write it
            // again, whole, over whatever is there.
            let compressed = zstd::stream::encode_all(slice, ZSTD_LEVEL)?;
            atomic_write_bytes(&cpath, &compressed)?;
            stats.chunks_written += 1;
            stats.bytes_written += compressed.len() as u64;
        }
        chunks.push(chash);
    }
    Ok((byte_len, crate::hex_lower(&file_hasher.finalize()), chunks))
}

/// Whether the chunk file at `cpath` exists and decompresses to bytes whose hash is `chash`.
/// A chunk is reused only then: one whose content does not match its name would otherwise be
/// reused forever.
fn chunk_is_intact(cpath: &Path, chash: &str) -> bool {
    let Ok(compressed) = std::fs::read(cpath) else {
        return false;
    };
    zstd::stream::decode_all(&compressed[..]).is_ok_and(|raw| sha256_hex(&raw) == chash)
}

fn valid_sidecar_rel_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && name != "." && name != ".."
}

fn snapshot_chunk_hashes(snap: &SnapshotEntry) -> impl Iterator<Item = &str> {
    snap.chunks.iter().map(String::as_str).chain(
        snap.sidecars
            .iter()
            .flat_map(|sc| sc.chunks.iter().map(String::as_str)),
    )
}

pub(crate) fn capture_file_into_index_with_chunk_size(
    index: &mut MirrorIndex,
    out_dir: &Path,
    agent: &str,
    path: &Path,
    sessions: &[String],
    chunk_size: usize,
) -> anyhow::Result<(SnapshotEntry, CaptureStats)> {
    let (size, mtime_ns) = stat_entry_for_agent(agent, path)
        .with_context(|| format!("stating transcript {}", path.display()))?;
    let mut stats = CaptureStats::default();
    let (_tmp_sqlite_dir, main_source_path) = if is_sqlite_path(path) {
        let tmp = tempfile::tempdir()?;
        let staged = tmp.path().join("snapshot.sqlite");
        materialize_sqlite_backup(path, &staged)
            .with_context(|| format!("snapshotting sqlite {}", path.display()))?;
        (Some(tmp), staged)
    } else {
        (None, path.to_path_buf())
    };
    let (_, file_sha256, chunks) =
        chunk_file_bytes(out_dir, &main_source_path, chunk_size, &mut stats)?;

    let mut sidecars = Vec::new();
    if !is_sqlite_path(path) {
        for dep in dependency_paths(agent, path) {
            if let Some(rel_os) = dep.file_name() {
                let rel_name = rel_os.to_string_lossy().into_owned();
                if valid_sidecar_rel_name(&rel_name) {
                    let (dep_size, dep_sha, dep_chunks) =
                        chunk_file_bytes(out_dir, &dep, chunk_size, &mut stats)?;
                    sidecars.push(SidecarSnapshot {
                        rel_name,
                        size: dep_size,
                        file_sha256: dep_sha,
                        chunks: dep_chunks,
                    });
                }
            }
        }
    }

    let key = manifest_key(path);
    let entry = SnapshotEntry {
        source_key: key.clone(),
        source_path: path.to_string_lossy().into_owned(),
        agent: agent.to_string(),
        size,
        mtime_ns,
        file_sha256,
        chunks,
        captured_at: utc_now_rfc3339(),
        verified_at: None,
        sessions: sessions.to_vec(),
        sidecars,
    };
    index.pending.captured.insert(key.clone(), chunk_size);
    if let Some(old) = index.snapshots.insert(key, entry.clone()) {
        let kept: HashSet<&str> = snapshot_chunk_hashes(&entry).collect();
        index.pending.replaced_chunks.extend(
            snapshot_chunk_hashes(&old)
                .filter(|h| !kept.contains(h))
                .map(str::to_string),
        );
    }
    Ok((entry, stats))
}

/// Capture one source file into `<out_dir>/mirror/` and persist `mirror/index.json`.
pub fn capture_file(
    out_dir: &Path,
    agent: &str,
    path: &Path,
    sessions: &[String],
) -> anyhow::Result<(SnapshotEntry, CaptureStats)> {
    let mut index = load_mirror_index(out_dir)?;
    let res = capture_file_into_index(&mut index, out_dir, agent, path, sessions)?;
    save_mirror_index_and_release(out_dir, &mut index)?;
    Ok(res)
}

fn read_chunks_verified(
    out_dir: &Path,
    label: &str,
    expected_size: u64,
    expected_sha256: &str,
    chunks: &[String],
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(usize::try_from(expected_size).unwrap_or(0));
    let mut whole_hasher = Sha256::new();
    for chash in chunks {
        let cpath = chunk_path(out_dir, chash)?;
        if !cpath.exists() {
            bail!("missing chunk {chash} for {label}");
        }
        let compressed =
            std::fs::read(&cpath).with_context(|| format!("reading chunk {}", cpath.display()))?;
        let raw = zstd::stream::decode_all(&compressed[..])
            .with_context(|| format!("decompressing chunk {chash}"))?;
        let actual_chunk = sha256_hex(&raw);
        if &actual_chunk != chash {
            bail!("chunk hash mismatch for {chash}: got {actual_chunk}");
        }
        whole_hasher.update(&raw);
        out.extend_from_slice(&raw);
    }
    let actual_whole = crate::hex_lower(&whole_hasher.finalize());
    if actual_whole != expected_sha256 {
        bail!("file hash mismatch for {label}: expected {expected_sha256}, got {actual_whole}");
    }
    Ok(out)
}

/// Reconstruct and verify byte-exact file contents from mirrored chunks.
pub fn read_snapshot_bytes(out_dir: &Path, entry: &SnapshotEntry) -> anyhow::Result<Vec<u8>> {
    read_chunks_verified(
        out_dir,
        &entry.source_key,
        entry.size,
        &entry.file_sha256,
        &entry.chunks,
    )
}

/// Verify chunk hashes, byte length, and whole-file hash of one snapshot and its sidecars.
pub fn verify_snapshot(out_dir: &Path, entry: &SnapshotEntry) -> anyhow::Result<()> {
    read_snapshot_bytes(out_dir, entry)?;
    for sc in &entry.sidecars {
        let label = format!("{} sidecar {}", entry.source_key, sc.rel_name);
        read_chunks_verified(out_dir, &label, sc.size, &sc.file_sha256, &sc.chunks)?;
    }
    Ok(())
}

/// Materialize a mirrored snapshot and any companion sidecars onto `dest` so derived builders can parse them cleanly.
pub fn materialize_snapshot(
    out_dir: &Path,
    entry: &SnapshotEntry,
    dest: &Path,
) -> anyhow::Result<()> {
    let bytes = read_snapshot_bytes(out_dir, entry)?;
    atomic_write_bytes(dest, &bytes)?;
    if !entry.sidecars.is_empty() {
        let parent = dest.parent().unwrap_or_else(|| Path::new("."));
        for sc in &entry.sidecars {
            if !valid_sidecar_rel_name(&sc.rel_name) {
                bail!("invalid sidecar filename {:?}", sc.rel_name);
            }
            let label = format!("{} sidecar {}", entry.source_key, sc.rel_name);
            let sc_bytes =
                read_chunks_verified(out_dir, &label, sc.size, &sc.file_sha256, &sc.chunks)?;
            atomic_write_bytes(&parent.join(&sc.rel_name), &sc_bytes)?;
        }
    }
    Ok(())
}

/// Verify all snapshots recorded in `<out_dir>/mirror/index.json` and stamp `verified_at`.
///
/// Reading every chunk can take minutes, so it runs without the mirror index lock. The result
/// is then applied under the lock to the index as it is on disk at that moment: a snapshot
/// that another process replaced meanwhile keeps its new entry, gets no `verified_at`, and
/// does not count as verified or failed, since the chunks checked may have been released.
pub fn verify_all(out_dir: &Path) -> anyhow::Result<VerifyReport> {
    let checked = load_mirror_index(out_dir)?;
    let now = utc_now_rfc3339();
    let outcomes: Vec<(String, SnapshotEntry, Result<(), String>)> = checked
        .snapshots
        .into_iter()
        .map(|(key, entry)| {
            let outcome = verify_snapshot(out_dir, &entry).map_err(|e| e.to_string());
            (key, entry, outcome)
        })
        .collect();
    commit_verify_outcomes(out_dir, outcomes, &now)
}

/// Apply `verify_all` outcomes to the index on disk under the mirror index lock.
fn commit_verify_outcomes(
    out_dir: &Path,
    outcomes: Vec<(String, SnapshotEntry, Result<(), String>)>,
    now: &str,
) -> anyhow::Result<VerifyReport> {
    let _lock = lock_mirror_index(out_dir)?;
    let mut index = load_mirror_index(out_dir)?;
    let mut report = VerifyReport::default();
    for (key, entry, outcome) in outcomes {
        let Some(current) = index.snapshots.get_mut(&key) else {
            continue;
        };
        if current.file_sha256 != entry.file_sha256
            || !snapshot_chunk_hashes(current).eq(snapshot_chunk_hashes(&entry))
        {
            continue;
        }
        match outcome {
            Ok(()) => {
                current.verified_at = Some(now.to_string());
                report.verified += 1;
            }
            Err(err) => report.failed.push((key, err)),
        }
    }
    // Stamping `verified_at` changes no chunks: rewrite the index in place and leave the
    // backup (and the chunks it protects) as the last real save left them. Only an index read
    // from `index.json` is written back: one read from the backup is one save behind, and a
    // missing index would come back empty, after which prune would see every chunk as orphaned.
    if index.origin == IndexOrigin::Index {
        atomic_write_bytes(
            &mirror_index_path(out_dir),
            &serde_json::to_vec_pretty(&index)?,
        )?;
    }
    Ok(report)
}

/// Inspect named gap states across mirrored snapshots and manifest entries.
pub fn compute_gaps(
    out_dir: &Path,
    roots: &BTreeMap<String, PathBuf>,
    manifest: Option<&Manifest>,
) -> anyhow::Result<GapReport> {
    let host_env = HostEnv::from_system();
    compute_gaps_with_env(out_dir, roots, manifest, &host_env)
}

/// Inspect named gap states against an explicit [`HostEnv`] for deterministic multi-root testing.
pub fn compute_gaps_with_env(
    out_dir: &Path,
    roots: &BTreeMap<String, PathBuf>,
    manifest: Option<&Manifest>,
    host_env: &HostEnv,
) -> anyhow::Result<GapReport> {
    let index = load_mirror_index(out_dir)?;
    let mut report = GapReport::default();

    struct Tracked {
        agent: String,
        source_path: PathBuf,
        size: u64,
        mtime_ns: i128,
    }

    let mut tracked: BTreeMap<String, Tracked> = BTreeMap::new();
    if let Some(m) = manifest {
        for (k, entry) in &m.files {
            tracked.insert(
                k.clone(),
                Tracked {
                    agent: entry.agent.clone(),
                    source_path: PathBuf::from(k),
                    size: entry.size,
                    mtime_ns: entry.mtime_ns,
                },
            );
        }
    }
    for (k, snap) in &index.snapshots {
        tracked.insert(
            k.clone(),
            Tracked {
                agent: snap.agent.clone(),
                source_path: PathBuf::from(&snap.source_path),
                size: snap.size,
                mtime_ns: snap.mtime_ns,
            },
        );
    }

    let mut candidates_by_agent: HashMap<String, Vec<CandidateRoot>> = HashMap::new();
    let mut root_accessible_cache: HashMap<PathBuf, bool> = HashMap::new();
    let mut any_accessible_by_agent: HashMap<String, bool> = HashMap::new();
    for (source_key, item) in tracked {
        let (root_ok, root_display) = match roots.get(&item.agent) {
            Some(r) => (
                *root_accessible_cache
                    .entry(r.clone())
                    .or_insert_with(|| is_root_accessible(r)),
                r.clone(),
            ),
            None => {
                let cands = candidates_by_agent
                    .entry(item.agent.clone())
                    .or_insert_with(|| candidate_roots(&item.agent, host_env));
                if let Some(owner_root) =
                    containing_candidate_root(cands, &item.source_path, host_env.platform)
                {
                    let ok = *root_accessible_cache
                        .entry(owner_root.clone())
                        .or_insert_with(|| is_root_accessible(&owner_root));
                    (ok, owner_root)
                } else {
                    let fallback = cands
                        .first()
                        .map(|c| c.path.clone())
                        .unwrap_or_else(|| host_env.home.join(format!(".{}", item.agent)));
                    let any_root_accessible = *any_accessible_by_agent
                        .entry(item.agent.clone())
                        .or_insert_with(|| {
                            cands.iter().any(|c| {
                                *root_accessible_cache
                                    .entry(c.path.clone())
                                    .or_insert_with(|| is_root_accessible(&c.path))
                            })
                        });
                    (any_root_accessible, fallback)
                }
            }
        };
        let (state, reason) = if !root_ok {
            (
                GapState::SourceUnavailable,
                format!("agent root absent: {}", root_display.display()),
            )
        } else if !item.source_path.exists() {
            (
                GapState::SourcePruned,
                "source transcript no longer on disk".to_string(),
            )
        } else if let Some((disk_size, disk_mtime_ns)) =
            stat_entry_for_agent(&item.agent, &item.source_path)
        {
            let archive_ahead = if is_sqlite_path(&item.source_path) {
                disk_mtime_ns < item.mtime_ns
                    || (disk_mtime_ns == item.mtime_ns && disk_size < item.size)
            } else {
                disk_size < item.size || (disk_size == item.size && disk_mtime_ns < item.mtime_ns)
            };
            if archive_ahead {
                (
                    GapState::ArchiveAhead,
                    format!(
                        "archive (size={}, mtime_ns={}) ahead of source ({}, {})",
                        item.size, item.mtime_ns, disk_size, disk_mtime_ns
                    ),
                )
            } else if disk_size != item.size || disk_mtime_ns != item.mtime_ns {
                (
                    GapState::SourceAhead,
                    format!(
                        "source (size={disk_size}, mtime_ns={disk_mtime_ns}) ahead of archive ({}, {})",
                        item.size, item.mtime_ns
                    ),
                )
            } else {
                (GapState::InSync, "in sync".to_string())
            }
        } else {
            (
                GapState::SourceUnavailable,
                format!("unable to stat source: {}", item.source_path.display()),
            )
        };

        *report.counts.entry(state.as_str().to_string()).or_insert(0) += 1;
        report.items.push(GapItem {
            source_key,
            agent: item.agent,
            state,
            reason,
        });
    }

    Ok(report)
}

/// Quarantine keeps at most this many items...
pub const QUARANTINE_MAX_ENTRIES: usize = 50;
/// ...holding at most this many bytes of payload in all...
pub const QUARANTINE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// ...none older than this.
pub const QUARANTINE_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(30 * 24 * 3600);

/// sha256 of the file at `src`, and its size.
fn file_sha256(src: &Path) -> anyhow::Result<(String, u64)> {
    let file = File::open(src).with_context(|| format!("opening {}", src.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((crate::hex_lower(&hasher.finalize()), total))
}

/// Move a copy of a corrupt input or derived asset into `<out_dir>/quarantine/` with metadata.
pub fn quarantine_file(
    out_dir: &Path,
    src: &Path,
    kind: &str,
    reason: &str,
) -> anyhow::Result<QuarantineEntry> {
    // Retention runs on every call, so a quarantine that is over its limits, or holds
    // expired items, is trimmed even when this call only meets bytes it already holds.
    prune_quarantine(
        out_dir,
        QUARANTINE_MAX_ENTRIES,
        QUARANTINE_MAX_BYTES,
        QUARANTINE_MAX_AGE,
    )?;
    // The same bytes are kept once: a transcript that fails the same way at every refresh
    // must not be copied again each time. Seeing them again renews the stamp, so an item
    // ages out only once its input stops failing.
    if src.exists() {
        let (sha256, _) = file_sha256(src)?;
        if let Some(mut existing) = list_quarantine(out_dir)?
            .into_iter()
            .find(|e| e.sha256 == sha256)
        {
            if valid_sidecar_rel_name(&existing.id) {
                existing.quarantined_at = utc_now_rfc3339();
                let meta = serde_json::to_vec_pretty(&existing)?;
                atomic_write_bytes(
                    &quarantine_dir(out_dir).join(&existing.id).join("meta.json"),
                    &meta,
                )?;
            }
            return Ok(existing);
        }
    }
    let entry = quarantine_copy(out_dir, src, kind, reason)?;
    prune_quarantine(
        out_dir,
        QUARANTINE_MAX_ENTRIES,
        QUARANTINE_MAX_BYTES,
        QUARANTINE_MAX_AGE,
    )?;
    Ok(entry)
}

fn quarantine_copy(
    out_dir: &Path,
    src: &Path,
    kind: &str,
    reason: &str,
) -> anyhow::Result<QuarantineEntry> {
    let id = format!("{}-{}-{}", utc_stamp(), std::process::id(), next_seq());
    let dir = quarantine_dir(out_dir).join(&id);
    crate::fsutil::ensure_private_dir(&dir)?;

    let mut hasher = Sha256::new();
    let mut total = 0u64;
    if src.exists() {
        let file = File::open(src).with_context(|| format!("opening {}", src.display()))?;
        let mut reader = BufReader::new(file);
        let payload_path = dir.join("payload");
        let mut dest = crate::fsutil::create_private_file(&payload_path)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            std::io::Write::write_all(&mut dest, &buf[..n])?;
            total += n as u64;
        }
    }

    let entry = QuarantineEntry {
        id,
        original_path: src.to_string_lossy().into_owned(),
        kind: kind.to_string(),
        size_bytes: total,
        quarantined_at: utc_now_rfc3339(),
        reason: reason.to_string(),
        sha256: crate::hex_lower(&hasher.finalize()),
    };
    let meta = serde_json::to_vec_pretty(&entry)?;
    atomic_write_bytes(&dir.join("meta.json"), &meta)?;
    Ok(entry)
}

/// Remove the oldest quarantined items until at most `max_entries` remain, their payloads hold
/// at most `max_bytes` in all, and none is older than `max_age`. Returns how many it removed.
/// The newest item always stays, whatever its size.
pub fn prune_quarantine(
    out_dir: &Path,
    max_entries: usize,
    max_bytes: u64,
    max_age: std::time::Duration,
) -> anyhow::Result<usize> {
    let mut entries = list_quarantine(out_dir)?;
    // Oldest first. Stamps have one-second resolution, so within a second the id decides:
    // `<stamp>-<pid>-<seq>`, whose sequence must compare as a number (9 before 10).
    entries.sort_by(|a, b| {
        a.quarantined_at
            .cmp(&b.quarantined_at)
            .then_with(|| quarantine_id_order(&a.id).cmp(&quarantine_id_order(&b.id)))
            .then_with(|| a.id.cmp(&b.id))
    });
    let now = Utc::now();
    let too_old = |e: &QuarantineEntry| {
        chrono::DateTime::parse_from_rfc3339(&e.quarantined_at).is_ok_and(|at| {
            now.signed_duration_since(at.with_timezone(&Utc))
                .to_std()
                .is_ok_and(|age| age > max_age)
        })
    };
    let mut total: u64 = entries.iter().map(|e| e.size_bytes).sum();
    let mut remaining = entries.len();
    let mut removed = 0usize;
    for entry in &entries {
        if remaining <= 1 {
            break;
        }
        if remaining <= max_entries && total <= max_bytes && !too_old(entry) {
            break;
        }
        if !valid_sidecar_rel_name(&entry.id) {
            continue;
        }
        let dir = quarantine_dir(out_dir).join(&entry.id);
        std::fs::remove_dir_all(&dir)
            .with_context(|| format!("removing quarantined {}", dir.display()))?;
        total = total.saturating_sub(entry.size_bytes);
        remaining -= 1;
        removed += 1;
    }
    Ok(removed)
}

/// The `(stamp, pid, seq)` of a quarantine id, with the numbers compared as numbers. An id
/// that does not have that shape sorts first, then by its text.
fn quarantine_id_order(id: &str) -> Option<(&str, u64, u64)> {
    let mut parts = id.rsplitn(3, '-');
    let seq = parts.next()?.parse().ok()?;
    let pid = parts.next()?.parse().ok()?;
    Some((parts.next()?, pid, seq))
}

/// List all quarantined items under `<out_dir>/quarantine/`.
pub fn list_quarantine(out_dir: &Path) -> anyhow::Result<Vec<QuarantineEntry>> {
    let qdir = quarantine_dir(out_dir);
    if !qdir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for item in std::fs::read_dir(&qdir)? {
        let item = item?;
        if !item.path().is_dir() {
            continue;
        }
        let meta_path = item.path().join("meta.json");
        if let Ok(text) = std::fs::read_to_string(&meta_path)
            && let Ok(parsed) = serde_json::from_str::<QuarantineEntry>(&text)
        {
            entries.push(parsed);
        }
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(entries)
}

fn collect_disk_chunks(out_dir: &Path) -> HashMap<String, (PathBuf, u64)> {
    let mut map = HashMap::new();
    let cdir = chunks_dir(out_dir);
    if !cdir.exists() {
        return map;
    }
    for entry in WalkDir::new(&cdir).into_iter().flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            && p.extension().is_some_and(|e| e == "zst")
        {
            let size = std::fs::metadata(p).map_or(0, |m| m.len());
            map.insert(stem.to_string(), (p.to_path_buf(), size));
        }
    }
    map
}

fn write_prune_plan(
    out_dir: &Path,
    plan: &PrunePlan,
    plan_out: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    let dest = match plan_out {
        Some(p) => p.to_path_buf(),
        None => prune_plans_dir(out_dir).join(format!(
            "{}-{}-{}.json",
            plan.kind,
            utc_stamp(),
            next_seq()
        )),
    };
    let body = serde_json::to_vec_pretty(plan)?;
    atomic_write_bytes(&dest, &body)?;
    Ok(dest)
}

/// Plan or apply forgetting sources matching `glob_pattern` from DuckDB, manifest, and mirror.
pub fn plan_forget(
    out_dir: &Path,
    glob_pattern: &str,
    apply: bool,
    plan_out: Option<&Path>,
) -> anyhow::Result<(PrunePlan, PathBuf)> {
    // Applying changes the index and deletes chunks: hold the lock from the read on.
    let _lock = if apply {
        Some(lock_mirror_index(out_dir)?)
    } else {
        None
    };
    let matcher = Glob::new(glob_pattern)
        .with_context(|| format!("invalid glob pattern '{glob_pattern}'"))?
        .compile_matcher();

    let mut index = load_mirror_index(out_dir)?;
    let manifest_path = out_dir.join("manifest.json");
    let mut manifest = load_manifest(&manifest_path);

    let mut matched_set: BTreeSet<String> = BTreeSet::new();
    let mut sessions_set: BTreeSet<String> = BTreeSet::new();

    for (key, snap) in &index.snapshots {
        let sp = snap.source_path.replace('\\', "/");
        if matcher.is_match(key) || matcher.is_match(&sp) {
            matched_set.insert(key.clone());
            sessions_set.extend(snap.sessions.iter().cloned());
        }
    }
    if let Some(ref m) = manifest {
        for (key, entry) in &m.files {
            if matcher.is_match(key) {
                matched_set.insert(key.clone());
                sessions_set.extend(entry.sessions.iter().cloned());
            }
        }
    }

    let mut keep_chunks: HashSet<String> = HashSet::new();
    for (key, snap) in &index.snapshots {
        if !matched_set.contains(key) {
            keep_chunks.extend(snapshot_chunk_hashes(snap).map(str::to_string));
        }
    }

    let disk_chunks = collect_disk_chunks(out_dir);
    require_index_for_chunk_deletion(out_dir, &index, disk_chunks.len())?;
    let mut orphan_chunks: Vec<String> = disk_chunks
        .keys()
        .filter(|h| !keep_chunks.contains(*h))
        .cloned()
        .collect();
    orphan_chunks.sort();
    let reclaimable_bytes: u64 = orphan_chunks
        .iter()
        .filter_map(|h| disk_chunks.get(h).map(|(_, sz)| *sz))
        .sum();

    let matched_sources: Vec<String> = matched_set.iter().cloned().collect();
    let matched_sessions: Vec<String> = sessions_set.iter().cloned().collect();

    let mut plan = PrunePlan {
        kind: "forget".to_string(),
        created_at: utc_now_rfc3339(),
        applied: false,
        criteria: format!("glob={glob_pattern}"),
        matched_sources: matched_sources.clone(),
        matched_sessions: matched_sessions.clone(),
        orphan_chunks: orphan_chunks.clone(),
        reclaimable_bytes,
    };
    let plan_path = write_prune_plan(out_dir, &plan, plan_out)?;

    if apply {
        let db_path = out_dir.join("agentgraph.duckdb");
        if db_path.exists() && !matched_sessions.is_empty() {
            delete_sessions(&db_path, &matched_sessions)?;
        }
        if let Some(ref mut m) = manifest {
            for k in &matched_sources {
                m.files.remove(k);
            }
            write_manifest(&manifest_path, m)?;
        }
        if mirror_index_path(out_dir).exists() || !index.snapshots.is_empty() {
            for k in &matched_sources {
                index.snapshots.remove(k);
            }
            save_mirror_index_without_history(out_dir, &index)?;
        }
        for hash in &orphan_chunks {
            if let Some((path, _)) = disk_chunks.get(hash) {
                let _ = std::fs::remove_file(path);
            }
        }
        plan.applied = true;
        write_prune_plan(out_dir, &plan, Some(&plan_path))?;
    }

    Ok((plan, plan_path))
}

fn parse_rfc3339_utc(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Plan or apply mirror snapshot/chunk pruning (`older_than_days` and/or `max_size_mb`), leaving DuckDB intact.
pub fn plan_mirror_prune(
    out_dir: &Path,
    older_than_days: Option<u64>,
    max_size_mb: Option<u64>,
    apply: bool,
    plan_out: Option<&Path>,
) -> anyhow::Result<(PrunePlan, PathBuf)> {
    plan_mirror_prune_bytes(
        out_dir,
        older_than_days,
        max_size_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
        apply,
        plan_out,
    )
}

/// Byte-precision entry point for audited mirror pruning (also used by tests).
pub fn plan_mirror_prune_bytes(
    out_dir: &Path,
    older_than_days: Option<u64>,
    max_size_bytes: Option<u64>,
    apply: bool,
    plan_out: Option<&Path>,
) -> anyhow::Result<(PrunePlan, PathBuf)> {
    // Applying changes the index and deletes chunks: hold the lock from the read on, so a
    // chunk a refresh writes before saving its index cannot look orphaned here.
    let _lock = if apply {
        Some(lock_mirror_index(out_dir)?)
    } else {
        None
    };
    let mut index = load_mirror_index(out_dir)?;
    let disk_chunks = collect_disk_chunks(out_dir);
    require_index_for_chunk_deletion(out_dir, &index, disk_chunks.len())?;
    let cutoff = older_than_days
        .and_then(|d| i64::try_from(d).ok())
        .map(|days| Utc::now() - Duration::days(days));

    let mut remove_keys: BTreeSet<String> = BTreeSet::new();
    if let Some(cutoff_ts) = cutoff {
        for (key, snap) in &index.snapshots {
            if let Some(ts) = parse_rfc3339_utc(&snap.captured_at)
                && ts < cutoff_ts
            {
                remove_keys.insert(key.clone());
            }
        }
    }

    if let Some(limit_bytes) = max_size_bytes {
        let mut survivors: Vec<(&String, &SnapshotEntry)> = index
            .snapshots
            .iter()
            .filter(|(k, _)| !remove_keys.contains(*k))
            .collect();
        survivors.sort_by(|a, b| a.1.captured_at.cmp(&b.1.captured_at));

        let total_for = |slice: &[(&String, &SnapshotEntry)]| -> u64 {
            let refs: HashSet<&str> = slice
                .iter()
                .flat_map(|(_, s)| snapshot_chunk_hashes(s))
                .collect();
            refs.iter()
                .filter_map(|h| disk_chunks.get(*h).map(|(_, sz)| *sz))
                .sum()
        };

        let mut start = 0usize;
        while start < survivors.len() && total_for(&survivors[start..]) > limit_bytes {
            remove_keys.insert(survivors[start].0.clone());
            start += 1;
        }
    }

    let mut keep_chunks: HashSet<String> = HashSet::new();
    let mut matched_sessions: BTreeSet<String> = BTreeSet::new();
    for (key, snap) in &index.snapshots {
        if remove_keys.contains(key) {
            matched_sessions.extend(snap.sessions.iter().cloned());
        } else {
            keep_chunks.extend(snapshot_chunk_hashes(snap).map(str::to_string));
        }
    }

    let mut orphan_chunks: Vec<String> = disk_chunks
        .keys()
        .filter(|h| !keep_chunks.contains(*h))
        .cloned()
        .collect();
    orphan_chunks.sort();
    let reclaimable_bytes: u64 = orphan_chunks
        .iter()
        .filter_map(|h| disk_chunks.get(h).map(|(_, sz)| *sz))
        .sum();

    let matched_sources: Vec<String> = remove_keys.iter().cloned().collect();
    let criteria = match (older_than_days, max_size_bytes) {
        (Some(d), Some(b)) => format!("older_than_days={d}, max_size_bytes={b}"),
        (Some(d), None) => format!("older_than_days={d}"),
        (None, Some(b)) => format!("max_size_bytes={b}"),
        (None, None) => "orphans_only".to_string(),
    };
    let mut plan = PrunePlan {
        kind: "mirror_prune".to_string(),
        created_at: utc_now_rfc3339(),
        applied: false,
        criteria,
        matched_sources: matched_sources.clone(),
        matched_sessions: matched_sessions.into_iter().collect(),
        orphan_chunks: orphan_chunks.clone(),
        reclaimable_bytes,
    };
    let plan_path = write_prune_plan(out_dir, &plan, plan_out)?;

    if apply {
        for key in &matched_sources {
            index.snapshots.remove(key);
        }
        if mirror_index_path(out_dir).exists() || !matched_sources.is_empty() {
            save_mirror_index_without_history(out_dir, &index)?;
        }
        for hash in &orphan_chunks {
            if let Some((path, _)) = disk_chunks.get(hash) {
                let _ = std::fs::remove_file(path);
            }
        }
        plan.applied = true;
        write_prune_plan(out_dir, &plan, Some(&plan_path))?;
    }

    Ok((plan, plan_path))
}

fn dir_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    WalkDir::new(path)
        .into_iter()
        .flatten()
        .filter(|e| e.path().is_file())
        .map(|e| e.metadata().map_or(0, |m| m.len()))
        .sum()
}

fn file_bytes(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// Measure byte footprint of database, raw mirror, indexes, quarantine, and prune plans.
pub fn compute_storage_footprint(out_dir: &Path) -> anyhow::Result<StorageFootprint> {
    let db_path = out_dir.join("agentgraph.duckdb");
    let wal_path = PathBuf::from(format!("{}.wal", db_path.display()));
    let database_bytes = file_bytes(&db_path) + file_bytes(&wal_path);

    let index = load_mirror_index(out_dir)?;
    let disk_chunks = collect_disk_chunks(out_dir);
    let mirror = MirrorFootprint {
        snapshots: index.snapshots.len(),
        chunk_files: disk_chunks.len(),
        compressed_bytes: disk_chunks.values().map(|(_, s)| *s).sum::<u64>()
            + file_bytes(&mirror_index_path(out_dir))
            + file_bytes(&mirror_index_backup_path(out_dir)),
        logical_bytes: index.snapshots.values().map(|s| s.size).sum(),
    };

    let indexes_bytes = file_bytes(&out_dir.join("manifest.json"))
        + file_bytes(&out_dir.join("extract-report.json"))
        + dir_bytes(&out_dir.join("indexes"));
    let qentries = list_quarantine(out_dir)?;
    let quarantine = QuarantineFootprint {
        entries: qentries.len(),
        bytes: dir_bytes(&quarantine_dir(out_dir)),
    };
    let prune_plans_bytes = dir_bytes(&prune_plans_dir(out_dir));
    let total_bytes = database_bytes
        + mirror.compressed_bytes
        + indexes_bytes
        + quarantine.bytes
        + prune_plans_bytes;

    Ok(StorageFootprint {
        out_dir: out_dir.to_string_lossy().into_owned(),
        database_bytes,
        mirror,
        indexes_bytes,
        quarantine,
        prune_plans_bytes,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn chunk_reuse_on_growing_file_and_verify() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let src = tmp.path().join("rollout.jsonl");

        // Use 64 KiB custom chunk size to validate multi-chunk boundary & chunk 0 reuse cleanly.
        let chunk_sz = 64 * 1024;
        let first_block = vec![b'A'; chunk_sz + 123];
        std::fs::write(&src, &first_block).unwrap();

        let mut index = MirrorIndex::default();
        let (snap1, st1) = capture_file_into_index_with_chunk_size(
            &mut index,
            &out,
            "codex",
            &src,
            &["rollout".to_string()],
            chunk_sz,
        )
        .unwrap();
        assert_eq!(snap1.chunks.len(), 2);
        assert_eq!(st1.chunks_written, 2);
        assert_eq!(st1.chunks_reused, 0);
        verify_snapshot(&out, &snap1).unwrap();

        // Append more data without altering the first 64 KiB chunk.
        let mut second_block = first_block;
        second_block.extend_from_slice(&vec![b'B'; 4096]);
        std::fs::write(&src, &second_block).unwrap();
        let (snap2, st2) = capture_file_into_index_with_chunk_size(
            &mut index,
            &out,
            "codex",
            &src,
            &["rollout".to_string()],
            chunk_sz,
        )
        .unwrap();
        assert_eq!(snap2.chunks.len(), 2);
        assert_eq!(snap2.chunks[0], snap1.chunks[0]);
        assert_eq!(st2.chunks_reused, 1);
        assert_eq!(st2.chunks_written, 1);
        assert_eq!(read_snapshot_bytes(&out, &snap2).unwrap(), second_block);

        // The replaced tail chunk goes only once the index is saved, and the shared head stays.
        assert_eq!(index.pending.replaced_len(), 1);
        let old_tail = chunk_path(&out, &snap1.chunks[1]).unwrap();
        assert!(old_tail.is_file());
        save_mirror_index(&out, &index).unwrap();
        let released = release_replaced_chunks(&out, &mut index).unwrap();
        assert_eq!(released.chunks_deleted, 1);
        assert!(released.bytes_deleted > 0);
        assert!(!old_tail.exists());
        assert_eq!(index.pending.replaced_len(), 0);
        assert_eq!(verify_all(&out).unwrap().failed.len(), 0);
        assert_eq!(read_snapshot_bytes(&out, &snap2).unwrap(), second_block);
    }

    #[test]
    fn release_keeps_chunks_another_snapshot_or_the_saved_index_uses() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let a = tmp.path().join("a.jsonl");
        let b = tmp.path().join("b.jsonl");
        let chunk_sz = 4096;
        std::fs::write(&a, vec![b'X'; chunk_sz]).unwrap();
        std::fs::write(&b, vec![b'X'; chunk_sz]).unwrap();

        let mut index = MirrorIndex::default();
        let (snap_a, _) =
            capture_file_into_index_with_chunk_size(&mut index, &out, "codex", &a, &[], chunk_sz)
                .unwrap();
        capture_file_into_index_with_chunk_size(&mut index, &out, "codex", &b, &[], chunk_sz)
            .unwrap();
        // `a` changes; its old chunk is still `b`'s only chunk.
        std::fs::write(&a, vec![b'Y'; chunk_sz]).unwrap();
        capture_file_into_index_with_chunk_size(&mut index, &out, "codex", &a, &[], chunk_sz)
            .unwrap();
        save_mirror_index(&out, &index).unwrap();
        let released = release_replaced_chunks(&out, &mut index).unwrap();
        assert_eq!(released.chunks_deleted, 0);
        assert!(chunk_path(&out, &snap_a.chunks[0]).unwrap().is_file());

        // A chunk the saved index still names survives, even if this process dropped it.
        let mut stale = load_mirror_index(&out).unwrap();
        stale
            .pending
            .replaced_chunks
            .insert(snap_a.chunks[0].clone());
        stale.snapshots.clear();
        let released = release_replaced_chunks(&out, &mut stale).unwrap();
        assert_eq!(released.chunks_deleted, 0);
        assert!(chunk_path(&out, &snap_a.chunks[0]).unwrap().is_file());
    }

    #[test]
    fn save_merges_instead_of_restoring_a_snapshot_another_process_replaced() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let x = tmp.path().join("x.jsonl");
        let y = tmp.path().join("y.jsonl");
        let chunk_sz = 4096;
        std::fs::write(&x, vec![b'A'; chunk_sz + 10]).unwrap();
        let mut seed = MirrorIndex::default();
        capture_file_into_index_with_chunk_size(&mut seed, &out, "codex", &x, &[], chunk_sz)
            .unwrap();
        save_mirror_index_and_release(&out, &mut seed).unwrap();

        // Two processes load the same index.
        let mut a = load_mirror_index(&out).unwrap();
        let mut b = load_mirror_index(&out).unwrap();
        // A captures a new `x`; the backup keeps the old chunks until the next save.
        std::fs::write(&x, vec![b'B'; chunk_sz + 10]).unwrap();
        let (new_x, _) =
            capture_file_into_index_with_chunk_size(&mut a, &out, "codex", &x, &[], chunk_sz)
                .unwrap();
        assert_eq!(
            save_mirror_index_and_release(&out, &mut a)
                .unwrap()
                .chunks_deleted,
            0
        );
        // B, still holding the old `x`, captures `y` and saves, rotating the old `x` out.
        std::fs::write(&y, b"y").unwrap();
        capture_file_into_index_with_chunk_size(&mut b, &out, "codex", &y, &[], chunk_sz).unwrap();
        assert_eq!(
            save_mirror_index_and_release(&out, &mut b)
                .unwrap()
                .chunks_deleted,
            2
        );

        let saved = load_mirror_index(&out).unwrap();
        assert_eq!(saved.snapshots.len(), 2);
        assert_eq!(saved.snapshots[&manifest_key(&x)].chunks, new_x.chunks);
        let report = verify_all(&out).unwrap();
        assert_eq!((report.verified, report.failed.len()), (2, 0));
    }

    #[test]
    fn save_recaptures_a_snapshot_whose_reused_chunk_another_process_released() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let x = tmp.path().join("x.jsonl");
        let y = tmp.path().join("y.jsonl");
        let chunk_sz = 4096;
        std::fs::write(&x, b"same bytes").unwrap();
        let mut seed = MirrorIndex::default();
        let (old_x, _) =
            capture_file_into_index_with_chunk_size(&mut seed, &out, "codex", &x, &[], chunk_sz)
                .unwrap();
        save_mirror_index_and_release(&out, &mut seed).unwrap();

        let mut a = load_mirror_index(&out).unwrap();
        let mut b = load_mirror_index(&out).unwrap();
        // B captures `y`, whose bytes equal the old `x`: it reuses that chunk without writing.
        std::fs::write(&y, b"same bytes").unwrap();
        let (y_snap, st) =
            capture_file_into_index_with_chunk_size(&mut b, &out, "codex", &y, &[], chunk_sz)
                .unwrap();
        assert_eq!(
            (st.chunks_reused, y_snap.chunks.clone()),
            (1, old_x.chunks.clone())
        );
        // A replaces `x`; its next save rotates the old chunk out of the backup and, as
        // nothing saved references it any more, deletes it.
        std::fs::write(&x, b"new bytes").unwrap();
        capture_file_into_index_with_chunk_size(&mut a, &out, "codex", &x, &[], chunk_sz).unwrap();
        assert_eq!(
            save_mirror_index_and_release(&out, &mut a)
                .unwrap()
                .chunks_deleted,
            0
        );
        assert_eq!(
            save_mirror_index_and_release(&out, &mut a)
                .unwrap()
                .chunks_deleted,
            1
        );
        assert!(!chunk_path(&out, &old_x.chunks[0]).unwrap().exists());

        let st = save_mirror_index_and_release(&out, &mut b).unwrap();
        assert_eq!(st.snapshots_recaptured, 1);
        let report = verify_all(&out).unwrap();
        assert_eq!((report.verified, report.failed.len()), (2, 0));
    }

    #[test]
    fn a_chunk_that_cannot_be_deleted_stays_pending_for_the_next_release() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let src = tmp.path().join("s.jsonl");
        let chunk_sz = 4096;
        std::fs::write(&src, b"first").unwrap();
        let mut index = MirrorIndex::default();
        let (old, _) =
            capture_file_into_index_with_chunk_size(&mut index, &out, "codex", &src, &[], chunk_sz)
                .unwrap();
        save_mirror_index_and_release(&out, &mut index).unwrap();
        std::fs::write(&src, b"second").unwrap();
        capture_file_into_index_with_chunk_size(&mut index, &out, "codex", &src, &[], chunk_sz)
            .unwrap();
        // This save keeps the old chunk for the backup; the next one rotates it out.
        save_mirror_index_and_release(&out, &mut index).unwrap();

        let old_path = chunk_path(&out, &old.chunks[0]).unwrap();
        // Windows: an open handle that does not share delete access blocks removal.
        // Unix: a read-only directory does (unless the tests run as root).
        #[cfg(windows)]
        let guard = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&old_path)
                .unwrap()
        };
        #[cfg(not(windows))]
        let guard = {
            use std::os::unix::fs::PermissionsExt;
            let dir = old_path.parent().unwrap().to_path_buf();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            dir
        };
        let st = save_mirror_index_and_release(&out, &mut index).unwrap();
        #[cfg(windows)]
        drop(guard);
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&guard, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        if st.chunks_deleted == 1 {
            // Running as root, which ignores the read-only directory: nothing left to retry.
            return;
        }
        assert_eq!((st.chunks_deleted, st.chunks_kept_for_retry), (0, 1));
        assert_eq!(index.pending.replaced_len(), 1);
        assert!(old_path.is_file());

        let st = save_mirror_index_and_release(&out, &mut index).unwrap();
        assert_eq!(st.chunks_deleted, 1);
        assert_eq!(index.pending.replaced_len(), 0);
        assert!(!old_path.exists());
    }

    #[test]
    fn verify_commit_skips_a_snapshot_replaced_while_it_ran() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let src = tmp.path().join("s.jsonl");
        let chunk_sz = 4096;
        std::fs::write(&src, vec![b'A'; chunk_sz + 10]).unwrap();
        let mut index = MirrorIndex::default();
        let (old, _) =
            capture_file_into_index_with_chunk_size(&mut index, &out, "codex", &src, &[], chunk_sz)
                .unwrap();
        save_mirror_index(&out, &index).unwrap();
        let checked = load_mirror_index(&out).unwrap();
        let outcomes: Vec<_> = checked
            .snapshots
            .into_iter()
            .map(|(k, e)| {
                let r = verify_snapshot(&out, &e).map_err(|e| e.to_string());
                (k, e, r)
            })
            .collect();

        // A refresh replaces the snapshot and releases its old tail before verify commits.
        std::fs::write(&src, vec![b'B'; chunk_sz + 20]).unwrap();
        let (new, _) =
            capture_file_into_index_with_chunk_size(&mut index, &out, "codex", &src, &[], chunk_sz)
                .unwrap();
        save_mirror_index_and_release(&out, &mut index).unwrap();
        assert!(
            chunk_path(&out, &old.chunks[1]).unwrap().exists(),
            "the backup keeps the old tail until the next save"
        );

        let report = commit_verify_outcomes(&out, outcomes, "2026-12-19T00:00:00+00:00").unwrap();
        assert_eq!(report.verified, 0);
        assert!(report.failed.is_empty());
        let saved = load_mirror_index(&out).unwrap();
        let entry = saved.snapshots.values().next().unwrap();
        assert_eq!(entry.chunks, new.chunks);
        assert!(entry.verified_at.is_none());
        assert_eq!(verify_all(&out).unwrap().verified, 1);
    }

    #[test]
    fn mirror_index_lock_excludes_a_second_holder() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let held = lock_mirror_index(&out).unwrap();
        assert!(mirror_lock_path(&out).is_file());
        let out2 = out.clone();
        let started = Instant::now();
        let waiter = std::thread::spawn(move || {
            let mut index = MirrorIndex::default();
            save_mirror_index_and_release(&out2, &mut index).unwrap();
            Instant::now()
        });
        std::thread::sleep(StdDuration::from_millis(300));
        let released_at = Instant::now();
        drop(held);
        let finished = waiter.join().unwrap();
        assert!(finished >= released_at, "saved while the lock was held");
        assert!(started.elapsed() >= StdDuration::from_millis(300));
        assert!(!mirror_lock_path(&out).exists());
    }

    #[test]
    fn sqlite_snapshots_share_chunks_after_a_small_change() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let db = tmp.path().join("state.sqlite");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT);
                 CREATE TABLE u(id INTEGER PRIMARY KEY, body TEXT);",
            )
            .unwrap();
            // Two tables growing side by side, as a harness's threads and items tables do, so
            // their pages interleave in the file.
            let tx = conn.unchecked_transaction().unwrap();
            for i in 0..4000 {
                let body = format!("row {i} {}", "p".repeat(200));
                tx.execute("INSERT INTO t(body) VALUES (?1)", [&body])
                    .unwrap();
                tx.execute("INSERT INTO u(body) VALUES (?1)", [&body])
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        let chunk_sz = 16 * 1024;
        let mut index = MirrorIndex::default();
        let (snap1, _) = capture_file_into_index_with_chunk_size(
            &mut index,
            &out,
            "opencode",
            &db,
            &[],
            chunk_sz,
        )
        .unwrap();

        // A few more rows in the first table. VACUUM INTO packs `t` before `u`, so its new page
        // shifted every page of `u` and rewrote nearly every chunk.
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            for i in 0..40 {
                tx.execute(
                    "INSERT INTO t(body) VALUES (?1)",
                    [format!("late {i} {}", "q".repeat(200))],
                )
                .unwrap();
            }
            tx.execute("INSERT INTO u(body) VALUES ('new')", [])
                .unwrap();
            tx.commit().unwrap();
        }
        let (snap2, st2) = capture_file_into_index_with_chunk_size(
            &mut index,
            &out,
            "opencode",
            &db,
            &[],
            chunk_sz,
        )
        .unwrap();
        assert!(
            snap1.chunks.len() > 20,
            "fixture too small: {} chunks",
            snap1.chunks.len()
        );
        assert!(
            st2.chunks_written * 4 < snap2.chunks.len(),
            "wrote {} of {} chunks",
            st2.chunks_written,
            snap2.chunks.len()
        );

        // The snapshot is a self-contained database with the new row.
        let restored = tmp.path().join("restored.sqlite");
        std::fs::write(&restored, read_snapshot_bytes(&out, &snap2).unwrap()).unwrap();
        let conn = rusqlite::Connection::open_with_flags(
            &restored,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let n: i64 = conn
            .query_row("SELECT count(*) FROM u", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 4001);
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
    }

    #[test]
    fn default_chunk_size_is_4_mib() {
        assert_eq!(CHUNK_SIZE, 4 * 1024 * 1024);
    }

    #[test]
    fn reports_all_five_gap_states() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let root_ok = tmp.path().join("codex");
        let root_missing = tmp.path().join("missing_agent_root");
        std::fs::create_dir_all(&root_ok).unwrap();

        let p_sync = root_ok.join("sync.jsonl");
        let p_ahead_src = root_ok.join("src_ahead.jsonl");
        let p_ahead_arc = root_ok.join("arc_ahead.jsonl");
        let p_pruned = root_ok.join("pruned.jsonl");
        let p_unavail = root_missing.join("unavail.jsonl");

        std::fs::write(&p_sync, b"12345").unwrap();
        std::fs::write(&p_ahead_src, b"123").unwrap();
        std::fs::write(&p_ahead_arc, b"1234567890").unwrap();
        std::fs::write(&p_pruned, b"gone").unwrap();

        let mut index = MirrorIndex::default();
        capture_file_into_index(&mut index, &out, "codex", &p_sync, &[]).unwrap();
        capture_file_into_index(&mut index, &out, "codex", &p_ahead_src, &[]).unwrap();
        capture_file_into_index(&mut index, &out, "codex", &p_ahead_arc, &[]).unwrap();
        capture_file_into_index(&mut index, &out, "codex", &p_pruned, &[]).unwrap();

        // Manually inject unavailable root snapshot.
        let unavail_key = manifest_key(&p_unavail);
        index.snapshots.insert(
            unavail_key.clone(),
            SnapshotEntry {
                source_key: unavail_key.clone(),
                source_path: p_unavail.to_string_lossy().into_owned(),
                agent: "claude_code".to_string(),
                size: 10,
                mtime_ns: 1,
                file_sha256: sha256_hex(b"0123456789"),
                chunks: Vec::new(),
                captured_at: utc_now_rfc3339(),
                verified_at: None,
                sessions: Vec::new(),
                sidecars: Vec::new(),
            },
        );
        save_mirror_index(&out, &index).unwrap();

        // Mutate sources to force SourceAhead, ArchiveAhead, and SourcePruned.
        std::fs::write(&p_ahead_src, b"12345678").unwrap();
        std::fs::write(&p_ahead_arc, b"12").unwrap();
        std::fs::remove_file(&p_pruned).unwrap();

        let roots = BTreeMap::from([
            ("codex".to_string(), root_ok),
            ("claude_code".to_string(), root_missing),
        ]);
        let gaps = compute_gaps(&out, &roots, None).unwrap();
        let state_for = |p: &Path| -> GapState {
            let k = manifest_key(p);
            gaps.items.iter().find(|i| i.source_key == k).unwrap().state
        };

        assert_eq!(state_for(&p_sync), GapState::InSync);
        assert_eq!(state_for(&p_ahead_src), GapState::SourceAhead);
        assert_eq!(state_for(&p_ahead_arc), GapState::ArchiveAhead);
        assert_eq!(state_for(&p_pruned), GapState::SourcePruned);
        assert_eq!(state_for(&p_unavail), GapState::SourceUnavailable);
    }

    #[test]
    fn quarantine_and_audited_prune_dry_run_vs_apply() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let f1 = tmp.path().join("proj-a/s1.jsonl");
        let f2 = tmp.path().join("proj-b/s2.jsonl");
        let corrupt = tmp.path().join("bad/corrupt.jsonl");
        std::fs::create_dir_all(f1.parent().unwrap()).unwrap();
        std::fs::create_dir_all(f2.parent().unwrap()).unwrap();
        std::fs::create_dir_all(corrupt.parent().unwrap()).unwrap();

        std::fs::write(&f1, b"session one content").unwrap();
        std::fs::write(&f2, b"session two content").unwrap();
        std::fs::write(&corrupt, b"{broken json").unwrap();

        let q = quarantine_file(&out, &corrupt, "input", "parse error").unwrap();
        assert_eq!(q.kind, "input");
        assert_eq!(q.size_bytes, 12);
        assert_eq!(list_quarantine(&out).unwrap().len(), 1);

        capture_file(&out, "codex", &f1, &["s1".to_string()]).unwrap();
        capture_file(&out, "codex", &f2, &["s2".to_string()]).unwrap();

        let fp = compute_storage_footprint(&out).unwrap();
        assert_eq!(fp.mirror.snapshots, 2);
        assert_eq!(fp.mirror.chunk_files, 2);
        assert_eq!(fp.quarantine.entries, 1);

        // Dry-run forget leaves index & chunks untouched and writes audit plan.
        let (dry_plan, dry_path) = plan_forget(&out, "**/proj-a/*", false, None).unwrap();
        assert!(!dry_plan.applied);
        assert_eq!(dry_plan.matched_sessions, vec!["s1".to_string()]);
        assert!(dry_path.exists());
        assert_eq!(load_mirror_index(&out).unwrap().snapshots.len(), 2);

        // Apply forget deletes matched snapshot & orphan chunk.
        let (apply_plan, _) = plan_forget(&out, "**/proj-a/*", true, None).unwrap();
        assert!(apply_plan.applied);
        assert_eq!(load_mirror_index(&out).unwrap().snapshots.len(), 1);
        assert_eq!(
            compute_storage_footprint(&out).unwrap().mirror.chunk_files,
            1
        );

        // Dry-run mirror prune with 0 byte limit leaves surviving snapshot, then apply cleans it.
        let (mp_dry, _) = plan_mirror_prune_bytes(&out, None, Some(0), false, None).unwrap();
        assert!(!mp_dry.applied);
        assert_eq!(load_mirror_index(&out).unwrap().snapshots.len(), 1);

        let (mp_apply, _) = plan_mirror_prune_bytes(&out, None, Some(0), true, None).unwrap();
        assert!(mp_apply.applied);
        assert_eq!(load_mirror_index(&out).unwrap().snapshots.len(), 0);
        assert_eq!(
            compute_storage_footprint(&out).unwrap().mirror.chunk_files,
            0
        );
    }

    #[test]
    fn corrupt_mirror_index_errors_without_clobbering_and_unwritable_plan_aborts_prune() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let f1 = tmp.path().join("s1.jsonl");
        std::fs::write(&f1, b"precious archived bytes").unwrap();
        capture_file(&out, "codex", &f1, &["s1".to_string()]).unwrap();
        assert_eq!(
            compute_storage_footprint(&out).unwrap().mirror.chunk_files,
            1
        );

        // Unwritable --plan-out (directory passed where file is expected) aborts before deleting snapshot/chunks.
        let bad_plan_dest = tmp.path().join("dir_as_plan");
        std::fs::create_dir_all(&bad_plan_dest).unwrap();
        assert!(plan_forget(&out, "*", true, Some(&bad_plan_dest)).is_err());
        assert!(plan_mirror_prune_bytes(&out, None, Some(0), true, Some(&bad_plan_dest)).is_err());
        assert_eq!(load_mirror_index(&out).unwrap().snapshots.len(), 1);
        assert_eq!(
            compute_storage_footprint(&out).unwrap().mirror.chunk_files,
            1
        );

        // Corrupt existing mirror/index.json must fail loudly and never orphan-delete chunks.
        let idx_path = mirror_index_path(&out);
        let corrupt_body = b"{corrupt json";
        std::fs::write(&idx_path, corrupt_body).unwrap();
        assert!(verify_all(&out).is_err());
        assert!(plan_forget(&out, "*", true, None).is_err());
        assert!(plan_mirror_prune_bytes(&out, None, Some(0), true, None).is_err());
        assert_eq!(std::fs::read(&idx_path).unwrap(), corrupt_body);
        assert_eq!(collect_disk_chunks(&out).len(), 1);
    }

    #[test]
    fn save_keeps_the_previous_index_as_a_backup_and_load_falls_back_to_it() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let f1 = tmp.path().join("s1.jsonl");
        let f2 = tmp.path().join("s2.jsonl");
        std::fs::write(&f1, b"first transcript").unwrap();
        std::fs::write(&f2, b"second transcript").unwrap();
        capture_file(&out, "codex", &f1, &["s1".to_string()]).unwrap();
        assert!(
            !mirror_index_backup_path(&out).exists(),
            "nothing to back up on the first save"
        );
        capture_file(&out, "codex", &f2, &["s2".to_string()]).unwrap();

        let current = load_mirror_index(&out).unwrap();
        assert_eq!(current.origin, IndexOrigin::Index);
        assert_eq!(current.snapshots.len(), 2);

        // A crash that loses index.json falls back to the index before the last save.
        std::fs::remove_file(mirror_index_path(&out)).unwrap();
        let restored = load_mirror_index(&out).unwrap();
        assert_eq!(restored.origin, IndexOrigin::Backup);
        assert_eq!(restored.snapshots.len(), 1);
        assert!(no_temp_files_left(&mirror_dir(&out)));
    }

    fn no_temp_files_left(dir: &Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().starts_with('.'))
    }

    #[test]
    fn prune_and_forget_refuse_to_treat_every_chunk_as_orphaned_without_an_index() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let f1 = tmp.path().join("s1.jsonl");
        std::fs::write(&f1, b"only copy of a deleted transcript").unwrap();
        capture_file(&out, "codex", &f1, &["s1".to_string()]).unwrap();
        std::fs::remove_file(mirror_index_path(&out)).unwrap();
        let _ = std::fs::remove_file(mirror_index_backup_path(&out));

        let prune = plan_mirror_prune_bytes(&out, None, None, true, None).unwrap_err();
        assert!(
            format!("{prune:#}").contains("refusing to prune"),
            "{prune:#}"
        );
        let forget = plan_forget(&out, "*", true, None).unwrap_err();
        assert!(
            format!("{forget:#}").contains("refusing to prune"),
            "{forget:#}"
        );
        assert_eq!(collect_disk_chunks(&out).len(), 1, "the chunk must survive");
    }

    #[test]
    fn save_refuses_when_the_index_vanished_after_load() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let f1 = tmp.path().join("s1.jsonl");
        let f2 = tmp.path().join("s2.jsonl");
        std::fs::write(&f1, b"first").unwrap();
        std::fs::write(&f2, b"second").unwrap();
        capture_file(&out, "codex", &f1, &["s1".to_string()]).unwrap();

        let mut index = load_mirror_index(&out).unwrap();
        assert_eq!(index.origin, IndexOrigin::Index);
        capture_file_into_index(&mut index, &out, "codex", &f2, &["s2".to_string()]).unwrap();
        std::fs::remove_file(mirror_index_path(&out)).unwrap();
        let _ = std::fs::remove_file(mirror_index_backup_path(&out));

        let err = save_mirror_index_and_release(&out, &mut index).unwrap_err();
        assert!(format!("{err:#}").contains("vanished"), "{err:#}");
        assert!(
            !mirror_index_path(&out).exists(),
            "nothing is saved over the lost index"
        );
    }

    fn read_backup(out: &Path) -> MirrorIndex {
        serde_json::from_str(&std::fs::read_to_string(mirror_index_backup_path(out)).unwrap())
            .unwrap()
    }

    #[test]
    fn every_save_replaces_the_existing_backup() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        for (i, body) in ["one", "two", "three"].iter().enumerate() {
            let f = tmp.path().join(format!("s{i}.jsonl"));
            std::fs::write(&f, body.as_bytes()).unwrap();
            capture_file(&out, "codex", &f, &[format!("s{i}")]).unwrap();
        }
        // The third save renamed a new backup over an existing one.
        assert_eq!(load_mirror_index(&out).unwrap().snapshots.len(), 3);
        assert_eq!(read_backup(&out).snapshots.len(), 2);
    }

    #[test]
    fn an_index_read_from_its_backup_is_never_pruned_or_saved_over() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let a = tmp.path().join("a.jsonl");
        let b = tmp.path().join("b.jsonl");
        let c = tmp.path().join("c.jsonl");
        std::fs::write(&a, b"transcript a").unwrap();
        std::fs::write(&b, b"transcript b, only in the lost index").unwrap();
        std::fs::write(&c, b"transcript c").unwrap();
        capture_file(&out, "codex", &a, &["a".to_string()]).unwrap();
        capture_file(&out, "codex", &b, &["b".to_string()]).unwrap();
        std::fs::remove_file(mirror_index_path(&out)).unwrap();
        assert_eq!(load_mirror_index(&out).unwrap().origin, IndexOrigin::Backup);

        let prune = plan_mirror_prune_bytes(&out, None, None, true, None).unwrap_err();
        assert!(
            format!("{prune:#}").contains("refusing to prune"),
            "{prune:#}"
        );
        let forget = plan_forget(&out, "*", true, None).unwrap_err();
        assert!(
            format!("{forget:#}").contains("refusing to prune"),
            "{forget:#}"
        );
        let save = capture_file(&out, "codex", &c, &["c".to_string()]).unwrap_err();
        assert!(format!("{save:#}").contains("refusing to save"), "{save:#}");

        assert_eq!(collect_disk_chunks(&out).len(), 3, "b's chunk survives");
        assert!(
            !mirror_index_path(&out).exists(),
            "the stale backup is not saved as the index"
        );
        verify_all(&out).unwrap();
        assert!(
            !mirror_index_path(&out).exists(),
            "verify does not reconcile it either"
        );
    }

    #[test]
    fn verify_does_not_recreate_a_lost_index() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let a = tmp.path().join("a.jsonl");
        std::fs::write(&a, b"transcript a").unwrap();
        capture_file(&out, "codex", &a, &["a".to_string()]).unwrap();
        std::fs::remove_file(mirror_index_path(&out)).unwrap();
        // The first save has no earlier index to keep, so there is no backup either.
        assert!(!mirror_index_backup_path(&out).exists());

        verify_all(&out).unwrap();
        assert!(
            !mirror_index_path(&out).exists(),
            "no empty index stands in for the lost one"
        );
        plan_mirror_prune_bytes(&out, None, None, true, None).unwrap_err();
        assert_eq!(collect_disk_chunks(&out).len(), 1, "the chunks survive");
    }

    #[test]
    fn the_backup_keeps_its_chunks_until_the_next_save_rotates_it_out() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let f = tmp.path().join("s.jsonl");
        std::fs::write(&f, b"version one").unwrap();
        capture_file(&out, "codex", &f, &["s".to_string()]).unwrap();
        std::fs::write(&f, b"version two, a changed transcript").unwrap();
        capture_file(&out, "codex", &f, &["s".to_string()]).unwrap();

        let backup = read_backup(&out);
        let old = backup.snapshots.values().next().unwrap();
        assert_eq!(read_snapshot_bytes(&out, old).unwrap(), b"version one");
        assert_eq!(collect_disk_chunks(&out).len(), 2);

        std::fs::write(&f, b"version three").unwrap();
        capture_file(&out, "codex", &f, &["s".to_string()]).unwrap();
        // Version one is in neither the index nor the new backup: released, not leaked.
        assert_eq!(collect_disk_chunks(&out).len(), 2);
        let backup = read_backup(&out);
        let prev = backup.snapshots.values().next().unwrap();
        assert_eq!(
            read_snapshot_bytes(&out, prev).unwrap(),
            b"version two, a changed transcript"
        );
    }

    #[test]
    fn prune_leaves_a_backup_that_matches_the_pruned_index() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let a = tmp.path().join("a.jsonl");
        let b = tmp.path().join("b.jsonl");
        std::fs::write(&a, b"aaaa").unwrap();
        std::fs::write(&b, b"bbbb").unwrap();
        capture_file(&out, "codex", &a, &["a".to_string()]).unwrap();
        capture_file(&out, "codex", &b, &["b".to_string()]).unwrap();
        plan_mirror_prune_bytes(&out, None, Some(0), true, None).unwrap();
        assert_eq!(load_mirror_index(&out).unwrap().snapshots.len(), 0);
        assert_eq!(read_backup(&out).snapshots.len(), 0);
        assert_eq!(collect_disk_chunks(&out).len(), 0);
    }
}
