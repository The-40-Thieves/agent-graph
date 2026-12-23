//! DuckDB 2.0 storage layer: schema definitions, bulk/incremental Appender loads,
//! key-uniqueness invariants, in-place v1 -> v2 migration, and summary reporting.

use crate::analytics::{PricingCatalog, ensure_step_cost_columns};
use crate::manifest::schema_fingerprint;
use crate::model::{CostSource, Emit, FileTouchRow, SessionRow, StepRow, ToolCallRow};
use anyhow::{Context, bail};
use chrono::NaiveDateTime;
use duckdb::types::{TimeUnit, Value as DuckValue};
use duckdb::{AccessMode, Config, Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// How long a writer waits for another process to finish before giving up.
const WRITER_LOCK_WAIT: Duration = Duration::from_secs(10);

std::thread_local! {
    /// Writer locks this thread holds, by lock-file path, with how many guards share each.
    /// The OS lock belongs to one open handle: a nested acquire on the same thread shares it,
    /// where a second handle would wait on the first until it timed out.
    static HELD_WRITER_LOCKS: std::cell::RefCell<HashMap<PathBuf, HeldWriterLock>> =
        std::cell::RefCell::new(HashMap::new());
}

/// One writer lock as this thread holds it. Fields drop in order: the legacy lock file goes
/// before the OS lock is released, so no writer ever sees the OS lock free but that file
/// still claimed.
struct HeldWriterLock {
    _legacy: LegacyLockFile,
    _os_lock: std::fs::File,
    count: usize,
}

/// Line a legacy lock file claimed alongside the OS lock carries, to tell it from one an older
/// release made.
const LEGACY_LOCK_OS_HOLDER: &str = "held-with-os-lock";

fn claimed_by_os_lock_holder(path: &Path) -> bool {
    std::fs::read_to_string(path).is_ok_and(|text| {
        text.lines()
            .any(|line| line.trim() == LEGACY_LOCK_OS_HOLDER)
    })
}

/// How often a held legacy lock file is touched, well inside [`LEGACY_LOCK_STALE`].
const LEGACY_LOCK_REFRESH: Duration = Duration::from_secs(30);

/// The legacy lock file, claimed for as long as the OS lock is held, so releases before the
/// OS lock keep waiting too. Those releases broke a lock file by age, so a thread touches it
/// while held; it is deleted on release, as they did.
struct LegacyLockFile {
    path: PathBuf,
    stop: Option<std::sync::mpsc::Sender<()>>,
    refresher: Option<std::thread::JoinHandle<()>>,
}

impl LegacyLockFile {
    /// Claim the legacy lock file the way releases before the OS lock did, with `create_new`,
    /// waiting while a live one exists and replacing one they would have broken by age.
    fn claim(db_path: &Path, deadline: Instant) -> anyhow::Result<Self> {
        let path = legacy_writer_lock_path(db_path);
        let mut file = loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => break file,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    // A file left by an OS-lock holder belongs to a dead writer: a live one
                    // would still hold the OS lock this writer has just taken. One left by an
                    // older release is abandoned only once that release would break it.
                    if claimed_by_os_lock_holder(&path) || !legacy_writer_active(db_path) {
                        remove_if_exists(&path)?;
                        continue;
                    }
                    if Instant::now() >= deadline {
                        bail!(
                            "an older agent-graph process is writing {} (it holds {}); try \
                             again when it has finished",
                            db_path.display(),
                            path.display()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    return Err(anyhow::Error::new(err)
                        .context(format!("creating legacy writer lock {}", path.display())));
                }
            }
        };
        let _ = writeln!(file, "pid={}\n{LEGACY_LOCK_OS_HOLDER}", std::process::id());
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let refresher = std::thread::spawn(move || {
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                stopped.recv_timeout(LEGACY_LOCK_REFRESH)
            {
                let _ = file.set_modified(std::time::SystemTime::now());
            }
        });
        Ok(Self {
            path,
            stop: Some(stop),
            refresher: Some(refresher),
        })
    }
}

impl Drop for LegacyLockFile {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(refresher) = self.refresher.take() {
            let _ = refresher.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Exclusive right to write one database: its file, its WAL, the swap that replaces it, and
/// the manifest and mirror that describe it.
///
/// It is an OS advisory lock (`LockFileEx` on Windows, `flock` elsewhere) on a lock file
/// beside the database, so it is released when the holder exits or crashes and is never
/// broken by age. The lock file itself is never deleted: deleting it while another process
/// holds it would let a third process lock a new file of the same name. Guards on one thread
/// nest; another thread or process waits up to [`WRITER_LOCK_WAIT`] and then fails.
pub struct DbWriterLockGuard {
    lock_path: PathBuf,
    /// Tied to the thread whose table holds the lock.
    _not_send: std::marker::PhantomData<*const ()>,
}

impl std::fmt::Debug for DbWriterLockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbWriterLockGuard")
            .field("lock_path", &self.lock_path)
            .finish()
    }
}

/// Path of the writer lock file for `db_path`.
#[must_use]
pub fn writer_lock_path(db_path: &Path) -> PathBuf {
    sibling_lock_path(db_path, ".writer-os.lock")
}

/// The lock file of releases before the OS lock: its existence was the lock, it was deleted
/// on release, and one older than [`LEGACY_LOCK_STALE`] counted as abandoned. It has its own
/// name so the two schemes never mistake each other's file.
fn legacy_writer_lock_path(db_path: &Path) -> PathBuf {
    sibling_lock_path(db_path, ".writer.lock")
}

/// How old a legacy lock file must be before releases before the OS lock broke it.
const LEGACY_LOCK_STALE: Duration = Duration::from_secs(120);

fn sibling_lock_path(db_path: &Path, suffix: &str) -> PathBuf {
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut name = std::ffi::OsString::from(".");
    name.push(
        db_path
            .file_name()
            .unwrap_or_else(|| "agentgraph.duckdb".as_ref()),
    );
    name.push(suffix);
    parent.join(name)
}

/// Whether a writer from a release before the OS lock may still be running: its lock file
/// exists and is younger than the age at which that release would have broken it.
fn legacy_writer_active(db_path: &Path) -> bool {
    std::fs::metadata(legacy_writer_lock_path(db_path))
        .and_then(|m| m.modified())
        .is_ok_and(|modified| modified.elapsed().unwrap_or_default() < LEGACY_LOCK_STALE)
}

impl DbWriterLockGuard {
    /// Take the writer lock for `db_path`, waiting for another holder to finish.
    pub fn acquire(db_path: &Path) -> anyhow::Result<Self> {
        Self::acquire_waiting(db_path, WRITER_LOCK_WAIT)
    }

    fn acquire_waiting(db_path: &Path, wait: Duration) -> anyhow::Result<Self> {
        let lock_path = writer_lock_path(db_path);
        let nested = HELD_WRITER_LOCKS.with(|held| {
            held.borrow_mut()
                .get_mut(&lock_path)
                .map(|held| held.count += 1)
                .is_some()
        });
        if !nested {
            if let Some(parent) = lock_path.parent() {
                crate::fsutil::ensure_private_dir(parent)?;
            }
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let file = opts
                .open(&lock_path)
                .with_context(|| format!("opening writer lock {}", lock_path.display()))?;
            let deadline = Instant::now() + wait;
            loop {
                match file.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(std::fs::TryLockError::WouldBlock) => bail!(
                        "another agent-graph process is writing {} (it holds {}); try again \
                         when it has finished",
                        db_path.display(),
                        lock_path.display()
                    ),
                    Err(std::fs::TryLockError::Error(err)) => {
                        return Err(anyhow::Error::new(err)
                            .context(format!("locking {}", lock_path.display())));
                    }
                }
            }
            // Narrow a database an earlier release wrote with the umask; one created from
            // now on is made private as it is opened (see `make_db_private`).
            make_db_private(db_path);
            // A process still running a release before the OS lock never takes it: claim that
            // release's own lock file too, by its own rules, so each waits for the other.
            let legacy = LegacyLockFile::claim(db_path, deadline)?;
            HELD_WRITER_LOCKS.with(|held| {
                held.borrow_mut().insert(
                    lock_path.clone(),
                    HeldWriterLock {
                        _legacy: legacy,
                        _os_lock: file,
                        count: 1,
                    },
                )
            });
        }
        Ok(Self {
            lock_path,
            _not_send: std::marker::PhantomData,
        })
    }
}

impl Drop for DbWriterLockGuard {
    fn drop(&mut self) {
        HELD_WRITER_LOCKS.with(|held| {
            let mut held = held.borrow_mut();
            if let Some(entry) = held.get_mut(&self.lock_path) {
                entry.count -= 1;
                if entry.count == 0 {
                    // Removes the legacy lock file, then closing the handle releases the OS
                    // lock; the OS lock file stays.
                    held.remove(&self.lock_path);
                }
            }
        });
    }
}

fn next_staging_seq() -> u64 {
    STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn is_transient_db_lock_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("being used by another process")
        || low.contains("access is denied")
        || low.contains("os error 32")
        || low.contains("os error 5")
        || low.contains("os error 33")
        || low.contains("could not set lock")
        || low.contains("cannot open file")
        || low.contains("database is locked")
        || low.contains("permissiondenied")
        || low.contains("sharing violation")
}

/// Open `db_path` in read-only mode with bounded retry/backoff across concurrent Windows swaps
/// and refresh load phases.
///
/// A refresh holds DuckDB's write lock only while it loads parsed batches, so a reader waits
/// out that phase: up to about 5 s in all before it gives up.
pub fn open_duckdb_readonly_resilient(db_path: &Path) -> anyhow::Result<Connection> {
    const BACKOFFS_MS: [u64; 13] = [
        15, 30, 60, 100, 150, 200, 250, 350, 500, 750, 800, 900, 1000,
    ];
    let mut last_err: Option<anyhow::Error> = None;
    for (idx, delay) in BACKOFFS_MS.iter().enumerate() {
        let cfg = Config::default().access_mode(AccessMode::ReadOnly)?;
        match Connection::open_with_flags(db_path, cfg) {
            Ok(con) => return Ok(con),
            Err(err) => {
                let msg = format!("{err:#}");
                let transient = is_transient_db_lock_error(&msg);
                last_err = Some(
                    anyhow::Error::new(err)
                        .context(format!("opening {} read-only", db_path.display())),
                );
                if !transient || idx + 1 >= BACKOFFS_MS.len() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(*delay));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed opening {}", db_path.display())))
}

/// Path of the last good database kept beside `db_path` by each swap.
#[must_use]
pub fn last_good_db_path(db_path: &Path) -> PathBuf {
    if db_path.file_name().is_none() {
        return db_path.with_file_name("agentgraph.duckdb.prev");
    }
    with_suffix(db_path, ".prev")
}

/// Path of the database kept from before the last full rebuild, beside `db_path`.
///
/// Every swap replaces [`last_good_db_path`], so after a schema upgrade the next refresh
/// would drop the database the upgrade replaced. This copy changes only at the next full
/// rebuild, so that database stays until one more rebuild has succeeded.
#[must_use]
pub fn pre_rebuild_db_path(db_path: &Path) -> PathBuf {
    if db_path.file_name().is_none() {
        return db_path.with_file_name("agentgraph.duckdb.pre-rebuild");
    }
    with_suffix(db_path, ".pre-rebuild")
}

/// Keep the live database as [`pre_rebuild_db_path`] before a full rebuild replaces it.
///
/// The database file is hard-linked (swaps replace it by rename and never write it in
/// place), falling back to a copy; its WAL, if any, is copied beside it. Returns the path
/// kept, or `None` when there is no database yet. Call it under the writer lock.
pub fn keep_pre_rebuild_copy(db_path: &Path) -> anyhow::Result<Option<PathBuf>> {
    if !db_path.is_file() {
        return Ok(None);
    }
    let dst = pre_rebuild_db_path(db_path);
    let dst_wal = wal_path(&dst);
    remove_if_exists(&dst)?;
    remove_if_exists(&dst_wal)?;
    if std::fs::hard_link(db_path, &dst).is_err() {
        std::fs::copy(db_path, &dst)
            .with_context(|| format!("copying {} to {}", db_path.display(), dst.display()))?;
        crate::fsutil::restrict_file(&dst)?;
    }
    let wal = wal_path(db_path);
    if wal.is_file() {
        std::fs::copy(&wal, &dst_wal)
            .with_context(|| format!("copying {} to {}", wal.display(), dst_wal.display()))?;
        crate::fsutil::restrict_file(&dst_wal)?;
    }
    Ok(Some(dst))
}

/// `path` with `suffix` appended to its last component, keeping every byte of `path`: a
/// lossy rendering would name a different file when the path is not valid UTF-8.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn remove_if_exists(path: &Path) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(anyhow::Error::new(err).context(format!("removing {}", path.display()))),
    }
}

/// Swap `staging_path` into `db_path` with one replacing rename, so `db_path` always names a
/// complete database: a crash leaves either the old one or the new one, never neither.
///
/// The old database stays reachable as [`last_good_db_path`] (a hard link, so this copies
/// nothing), and its WAL moves beside it: a WAL must never be replayed onto another database.
fn replace_db_file_resilient(staging_path: &Path, db_path: &Path) -> anyhow::Result<()> {
    const BACKOFFS_MS: [u64; 10] = [20, 40, 60, 100, 140, 180, 220, 250, 250, 250];

    // A swap interrupted earlier may still hold the live database's WAL beside `.prev`:
    // give it back before this swap clears `.prev`.
    finish_interrupted_swap(db_path)?;
    // Nothing is touched for a swap that cannot happen: the last good copy is only replaced
    // once there is a new database to replace the live one with.
    if !staging_path.is_file() {
        anyhow::bail!(
            "staging database {} is missing; {} and its last good copy were left as they were",
            staging_path.display(),
            db_path.display()
        );
    }
    remove_if_exists(&wal_path(staging_path))?;

    let prev_path = last_good_db_path(db_path);
    let prev_wal = wal_path(&prev_path);
    let dst_wal = wal_path(db_path);
    let mut kept_prev = false;
    let had_db = db_path.is_file();
    if had_db {
        remove_if_exists(&prev_path)?;
        remove_if_exists(&prev_wal)?;
        // Best effort: a filesystem without hard links still gets a safe swap, only no copy.
        kept_prev = std::fs::hard_link(db_path, &prev_path).is_ok();
    }
    let marker = swap_marker_path(db_path);
    if !had_db {
        // A WAL with no database beside it belongs to no database this swap keeps: it must
        // neither meet the new database nor replace the last good copy's WAL.
        remove_if_exists(&dst_wal)?;
    }
    let moved_wal = had_db && dst_wal.is_file();
    if moved_wal {
        // Between moving the WAL and the rename, the live database has no WAL. The marker
        // names the staging file, so [`recover_interrupted_swap`] can tell after a crash
        // whether the rename happened and give the WAL back if it did not.
        write_synced(&marker, &encode_swap_marker(staging_path))?;
        std::fs::rename(&dst_wal, &prev_wal).with_context(|| {
            format!(
                "moving {} aside before swapping in a new database",
                dst_wal.display()
            )
        })?;
    }

    for (idx, delay) in BACKOFFS_MS.iter().enumerate() {
        // `rename` replaces an existing destination on every platform (MoveFileExW with
        // MOVEFILE_REPLACE_EXISTING on Windows), so there is no moment without a database.
        match std::fs::rename(staging_path, db_path) {
            Ok(()) => {
                // The swap is done: cleanup failures must not report it as failed.
                if moved_wal && !kept_prev {
                    let _ = remove_if_exists(&prev_wal);
                }
                let _ = remove_if_exists(&marker);
                return Ok(());
            }
            Err(err) => {
                if is_transient_db_lock_error(&err.to_string()) && idx + 1 < BACKOFFS_MS.len() {
                    std::thread::sleep(Duration::from_millis(*delay));
                    continue;
                }
                let mut failure = anyhow::Error::new(err).context(format!(
                    "renaming staging {} to {}",
                    staging_path.display(),
                    db_path.display()
                ));
                if moved_wal {
                    match std::fs::rename(&prev_wal, &dst_wal) {
                        Ok(()) => {
                            let _ = remove_if_exists(&marker);
                        }
                        // The marker stays, so the next run gives the WAL back.
                        Err(restore) => {
                            failure = failure.context(format!(
                                "and could not move its WAL back from {} to {}: {restore}",
                                prev_wal.display(),
                                dst_wal.display()
                            ));
                        }
                    }
                }
                return Err(failure);
            }
        }
    }
    unreachable!("the last attempt always returns")
}

/// Marker that exists only while a swap has moved the live database's WAL aside.
fn swap_marker_path(db_path: &Path) -> PathBuf {
    with_suffix(db_path, ".swap")
}

/// The staging path as the marker stores it: the path's own bytes (UTF-16LE on Windows), so
/// recovery finds the same file even when a directory name is not valid UTF-8.
fn encode_swap_marker(staging_path: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        staging_path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        staging_path
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        staging_path.to_string_lossy().into_owned().into_bytes()
    }
}

/// Inverse of [`encode_swap_marker`].
fn decode_swap_marker(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let wide: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        PathBuf::from(std::ffi::OsString::from_wide(&wide))
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut f =
        std::fs::File::create(path).with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("writing {}", path.display()))
}

/// Finish a swap that stopped after moving the live database's WAL aside.
///
/// If the staging database the marker names still exists, the rename never happened: the
/// live database is still the old one, so its WAL moves back and the staging file goes.
/// Otherwise the rename happened and the WAL rightly stays with `.prev`. Returns whether a
/// marker was found. It takes the database writer lock, so it never undoes a swap another
/// process is in the middle of; call it before anything writes to the database.
pub fn recover_interrupted_swap(db_path: &Path) -> anyhow::Result<bool> {
    let _lock = DbWriterLockGuard::acquire(db_path)?;
    finish_interrupted_swap(db_path)
}

/// [`recover_interrupted_swap`] for a caller that already holds the writer lock.
fn finish_interrupted_swap(db_path: &Path) -> anyhow::Result<bool> {
    let marker = swap_marker_path(db_path);
    let staging = match std::fs::read(&marker) {
        Ok(bytes) => decode_swap_marker(&bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        // The marker is the only record that the live database's WAL was moved aside:
        // carrying on as if there were none could let the next swap delete that WAL.
        Err(err) => {
            return Err(anyhow::Error::new(err).context(format!(
                "reading swap marker {}, which records a swap that moved the live database's \
                 WAL aside",
                marker.display()
            )));
        }
    };
    let prev_wal = wal_path(&last_good_db_path(db_path));
    let live_wal = wal_path(db_path);
    let rename_never_happened = !staging.as_os_str().is_empty() && staging.is_file();
    if rename_never_happened && prev_wal.is_file() && !live_wal.exists() {
        std::fs::rename(&prev_wal, &live_wal).with_context(|| {
            format!(
                "giving {} its WAL back from {} after an interrupted swap",
                db_path.display(),
                prev_wal.display()
            )
        })?;
    }
    if rename_never_happened {
        let _ = remove_if_exists(&wal_path(&staging));
        let _ = remove_if_exists(&staging);
    }
    remove_if_exists(&marker)?;
    Ok(true)
}

/// Legacy swaps (before the single-rename swap) moved the live database to
/// `.agentgraph.bak-<pid>-<seq>.duckdb` first; a crash there left no database at all.
fn legacy_backups(db_path: &Path) -> Vec<PathBuf> {
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with(".agentgraph.bak-")
                && name.ends_with(".duckdb")
                && e.file_type().is_ok_and(|t| t.is_file())
        })
        .map(|e| {
            let mtime = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (mtime, e.path())
        })
        .collect();
    found.sort();
    found.into_iter().rev().map(|(_, p)| p).collect()
}

/// When `db_path` is missing because a legacy swap was interrupted, move its backup back.
///
/// Restores the newest `.agentgraph.bak-*.duckdb` and returns its path, or `None` when the
/// database exists or no backup is left. It never restores [`last_good_db_path`]: the
/// current swap cannot leave the database missing, so a missing database next to that copy
/// was deleted on purpose. It holds the database writer lock, so two processes never move
/// the same backup.
pub fn recover_missing_db(db_path: &Path) -> anyhow::Result<Option<PathBuf>> {
    if db_path.exists() {
        return Ok(None);
    }
    let _lock = DbWriterLockGuard::acquire(db_path)?;
    // Another process may have restored it while this one waited for the lock.
    if db_path.exists() {
        return Ok(None);
    }
    let Some(src) = legacy_backups(db_path).into_iter().next() else {
        return Ok(None);
    };
    let src_wal = wal_path(&src);
    if src_wal.is_file() {
        std::fs::rename(&src_wal, wal_path(db_path)).with_context(|| {
            format!(
                "restoring {} beside {}",
                src_wal.display(),
                db_path.display()
            )
        })?;
    }
    std::fs::rename(&src, db_path)
        .with_context(|| format!("restoring {} from {}", db_path.display(), src.display()))?;
    Ok(Some(src))
}

pub const TABLES: [&str; 4] = ["sessions", "steps", "tool_calls", "file_touches"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableCounts {
    pub sessions: i64,
    pub steps: i64,
    pub tool_calls: i64,
    pub file_touches: i64,
}

impl TableCounts {
    #[must_use]
    pub fn as_map(&self) -> BTreeMap<&'static str, i64> {
        BTreeMap::from([
            ("sessions", self.sessions),
            ("steps", self.steps),
            ("tool_calls", self.tool_calls),
            ("file_touches", self.file_touches),
        ])
    }
}

fn ts_value(ts: Option<NaiveDateTime>) -> DuckValue {
    match ts {
        Some(dt) => DuckValue::Timestamp(TimeUnit::Microsecond, dt.and_utc().timestamp_micros()),
        None => DuckValue::Null,
    }
}

fn opt_str_value(s: Option<&str>) -> DuckValue {
    match s {
        Some(v) => DuckValue::Text(v.to_string()),
        None => DuckValue::Null,
    }
}

fn opt_i64_value(v: Option<i64>) -> DuckValue {
    match v {
        Some(n) => DuckValue::BigInt(n),
        None => DuckValue::Null,
    }
}

fn opt_f64_value(v: Option<f64>) -> DuckValue {
    match v {
        Some(n) => DuckValue::Double(n),
        None => DuckValue::Null,
    }
}

fn opt_bool_value(v: Option<bool>) -> DuckValue {
    match v {
        Some(b) => DuckValue::Boolean(b),
        None => DuckValue::Null,
    }
}

/// Column map matching Python's `_COLUMNS` (for `schema_v1 = true`) or the extended v2 layout.
#[must_use]
pub fn schema_columns(
    schema_v1: bool,
) -> BTreeMap<&'static str, BTreeMap<&'static str, &'static str>> {
    let mut sessions = BTreeMap::from([
        ("session_id", "VARCHAR"),
        ("thread_id", "VARCHAR"),
        ("agent", "VARCHAR"),
        ("source_path", "VARCHAR"),
        ("title", "VARCHAR"),
        ("started_at", "VARCHAR"),
        ("ended_at", "VARCHAR"),
        ("project", "VARCHAR"),
        ("project_key", "VARCHAR"),
        ("git_branch", "VARCHAR"),
        ("model", "VARCHAR"),
        ("parent_session_id", "VARCHAR"),
        ("is_subagent", "BOOLEAN"),
        ("n_steps", "BIGINT"),
        ("n_tool_calls", "BIGINT"),
        ("cli_version", "VARCHAR"),
    ]);
    if !schema_v1 {
        sessions.insert("source_pruned", "BOOLEAN");
        sessions.insert("source_id", "VARCHAR");
        sessions.insert("source_kind", "VARCHAR");
        sessions.insert("workspace_original", "VARCHAR");
    }

    let mut steps = BTreeMap::from([
        ("step_id", "VARCHAR"),
        ("session_id", "VARCHAR"),
        ("agent", "VARCHAR"),
        ("seq", "BIGINT"),
        ("prev_step_id", "VARCHAR"),
        ("native_id", "VARCHAR"),
        ("replay", "BOOLEAN"),
        ("role", "VARCHAR"),
        ("kind", "VARCHAR"),
        ("ts", "VARCHAR"),
        ("text_len", "BIGINT"),
        ("text", "VARCHAR"),
    ]);
    if !schema_v1 {
        steps.insert("input_tokens", "BIGINT");
        steps.insert("output_tokens", "BIGINT");
        steps.insert("cache_write_tokens", "BIGINT");
        steps.insert("cache_read_tokens", "BIGINT");
        steps.insert("cost_usd", "DOUBLE");
        steps.insert("cost_source", "VARCHAR");
        steps.insert("model", "VARCHAR");
    }

    let tool_calls = BTreeMap::from([
        ("call_id", "VARCHAR"),
        ("native_call_id", "VARCHAR"),
        ("step_id", "VARCHAR"),
        ("session_id", "VARCHAR"),
        ("agent", "VARCHAR"),
        ("tool_class", "VARCHAR"),
        ("raw_tool", "VARCHAR"),
        ("ts", "VARCHAR"),
        ("ok", "BOOLEAN"),
        ("nested", "BOOLEAN"),
        ("arg_digest", "VARCHAR"),
        ("arg_preview", "VARCHAR"),
    ]);

    let mut file_touches = BTreeMap::from([
        ("call_id", "VARCHAR"),
        ("step_id", "VARCHAR"),
        ("session_id", "VARCHAR"),
        ("agent", "VARCHAR"),
        ("path", "VARCHAR"),
        ("path_key", "VARCHAR"),
        ("op", "VARCHAR"),
        ("collection_method", "VARCHAR"),
        ("fidelity", "VARCHAR"),
        ("ts", "VARCHAR"),
    ]);
    if !schema_v1 {
        for (col, ty) in TOUCH_SCOPE_COLUMNS {
            file_touches.insert(col, ty);
        }
    }

    BTreeMap::from([
        ("sessions", sessions),
        ("steps", steps),
        ("tool_calls", tool_calls),
        ("file_touches", file_touches),
    ])
}

/// The `file_touches` columns provenance fills: where a touch happened and
/// the repository it belongs to. Not in the v1 parity layout.
const TOUCH_SCOPE_COLUMNS: [(&str, &str); 5] = [
    ("touch_scope", "VARCHAR"),
    ("repo_root", "VARCHAR"),
    ("repo_path", "VARCHAR"),
    ("repo_key", "VARCHAR"),
    ("path_original", "VARCHAR"),
];

/// Add any [`TOUCH_SCOPE_COLUMNS`] an older `file_touches` table lacks, and
/// the index on `repo_key`.
fn ensure_touch_scope_columns(con: &Connection) -> anyhow::Result<()> {
    for (col, ty) in TOUCH_SCOPE_COLUMNS {
        let count: i64 = con.query_row(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'file_touches' AND column_name = ?",
            [col],
            |r| r.get(0),
        )?;
        if count == 0 {
            con.execute_batch(&format!("ALTER TABLE file_touches ADD COLUMN {col} {ty}"))?;
        }
    }
    con.execute_batch("CREATE INDEX IF NOT EXISTS idx_touch_repo_key ON file_touches(repo_key)")?;
    Ok(())
}

/// Classify stored touches that have no `touch_scope` yet, from their
/// stored `path`. Path mappings from the provenance config are not applied,
/// and `path_original` stays empty: the recorded path was already rewritten.
fn backfill_touch_scope(con: &Connection) -> anyhow::Result<()> {
    let paths: Vec<String> = {
        let mut stmt = con.prepare(
            "SELECT DISTINCT path FROM file_touches WHERE touch_scope IS NULL AND path IS NOT NULL",
        )?;
        stmt.query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<_, _>>()?
    };
    if paths.is_empty() {
        return Ok(());
    }
    con.execute_batch(
        "CREATE TEMP TABLE _touch_scope (path VARCHAR, touch_scope VARCHAR, \
         repo_root VARCHAR, repo_path VARCHAR, repo_key VARCHAR)",
    )?;
    {
        let mut cache = HashMap::new();
        let mut app = con.appender("_touch_scope")?;
        for path in paths {
            let t = crate::provenance::classify_stored_touch(&path, &mut cache);
            app.append_row(params![
                path,
                t.touch_scope,
                t.repo_root,
                t.repo_path,
                t.repo_key
            ])?;
        }
        app.flush()?;
    }
    con.execute_batch(
        "UPDATE file_touches SET touch_scope = t.touch_scope, repo_root = t.repo_root, \
             repo_path = t.repo_path, repo_key = t.repo_key \
         FROM _touch_scope t \
         WHERE file_touches.path = t.path AND file_touches.touch_scope IS NULL; \
         DROP TABLE _touch_scope;",
    )?;
    Ok(())
}

/// Fingerprint for the active schema mode.
#[must_use]
pub fn current_fingerprint(schema_v1: bool) -> String {
    schema_fingerprint(&schema_columns(schema_v1))
}

fn create_tables(con: &Connection, schema_v1: bool) -> anyhow::Result<()> {
    let sessions_extra = if schema_v1 {
        ""
    } else {
        ",\n            source_pruned BOOLEAN DEFAULT FALSE,\n            source_id VARCHAR DEFAULT 'local',\n            source_kind VARCHAR DEFAULT 'local',\n            workspace_original VARCHAR"
    };
    let steps_extra = if schema_v1 {
        ""
    } else {
        ",\n            input_tokens BIGINT,\n            output_tokens BIGINT,\n            cache_write_tokens BIGINT,\n            cache_read_tokens BIGINT,\n            cost_usd DOUBLE,\n            cost_source VARCHAR,\n            model VARCHAR"
    };
    let touches_extra = if schema_v1 {
        ""
    } else {
        ",\n            touch_scope VARCHAR,\n            repo_root VARCHAR,\n            repo_path VARCHAR,\n            repo_key VARCHAR,\n            path_original VARCHAR"
    };

    let sql = format!(
        r"
        CREATE TABLE sessions (
            session_id VARCHAR,
            thread_id VARCHAR,
            agent VARCHAR,
            source_path VARCHAR,
            title VARCHAR,
            started_at TIMESTAMP,
            ended_at TIMESTAMP,
            project VARCHAR,
            project_key VARCHAR,
            git_branch VARCHAR,
            model VARCHAR,
            parent_session_id VARCHAR,
            is_subagent BOOLEAN,
            n_steps BIGINT,
            n_tool_calls BIGINT,
            cli_version VARCHAR{sessions_extra}
        );
        CREATE TABLE steps (
            step_id VARCHAR,
            session_id VARCHAR,
            agent VARCHAR,
            seq BIGINT,
            prev_step_id VARCHAR,
            native_id VARCHAR,
            replay BOOLEAN,
            role VARCHAR,
            kind VARCHAR,
            ts TIMESTAMP,
            text_len BIGINT,
            text VARCHAR{steps_extra}
        );
        CREATE TABLE tool_calls (
            call_id VARCHAR,
            native_call_id VARCHAR,
            step_id VARCHAR,
            session_id VARCHAR,
            agent VARCHAR,
            tool_class VARCHAR,
            raw_tool VARCHAR,
            ts TIMESTAMP,
            ok BOOLEAN,
            nested BOOLEAN,
            arg_digest VARCHAR,
            arg_preview VARCHAR
        );
        CREATE TABLE file_touches (
            call_id VARCHAR,
            step_id VARCHAR,
            session_id VARCHAR,
            agent VARCHAR,
            path VARCHAR,
            path_key VARCHAR,
            op VARCHAR,
            collection_method VARCHAR,
            fidelity VARCHAR,
            ts TIMESTAMP{touches_extra}
        );
        "
    );
    con.execute_batch(&sql)?;
    Ok(())
}

fn create_indexes_and_views(con: &Connection, schema_v1: bool) -> anyhow::Result<()> {
    let pruned_col = if schema_v1 {
        ""
    } else {
        ", s.source_pruned, s.source_id, s.source_kind, s.workspace_original"
    };
    let history_prov_cols = if schema_v1 {
        ""
    } else {
        ", s.source_id, s.source_kind, s.workspace_original"
    };
    let source_idx = if schema_v1 {
        ""
    } else {
        "CREATE INDEX IF NOT EXISTS idx_sessions_source ON sessions(source_id);
        CREATE INDEX IF NOT EXISTS idx_touch_repo_key ON file_touches(repo_key);"
    };
    let sql = format!(
        r"
        CREATE INDEX IF NOT EXISTS idx_steps_session ON steps(session_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_thread ON sessions(thread_id);
        CREATE INDEX IF NOT EXISTS idx_steps_prev ON steps(prev_step_id);
        CREATE INDEX IF NOT EXISTS idx_calls_session ON tool_calls(session_id);
        CREATE INDEX IF NOT EXISTS idx_touch_path ON file_touches(path_key);
        CREATE INDEX IF NOT EXISTS idx_touch_session ON file_touches(session_id);
        {source_idx}

        CREATE OR REPLACE VIEW file_history AS
        SELECT f.path, f.path_key, f.op, f.collection_method, f.fidelity, f.agent,
               f.ts, s.session_id, s.project, s.git_branch, s.model,
               s.title, t.raw_tool, t.tool_class, t.ok{history_prov_cols}
        FROM file_touches f
        JOIN sessions s USING (session_id)
        LEFT JOIN tool_calls t USING (call_id);

        CREATE OR REPLACE VIEW session_summary AS
        SELECT s.agent, s.session_id, s.title, s.project, s.git_branch,
               s.model, s.started_at, s.ended_at, s.is_subagent,
               s.n_steps, s.n_tool_calls{pruned_col},
               (SELECT count(DISTINCT path_key) FROM file_touches f
                 WHERE f.session_id = s.session_id) AS n_files
        FROM sessions s;
        "
    );
    con.execute_batch(&sql)?;
    Ok(())
}

pub(crate) fn con_has_provenance(con: &Connection) -> anyhow::Result<bool> {
    let count: i64 = con.query_row(
        "SELECT count(*) FROM information_schema.columns WHERE table_name = 'sessions' AND column_name = 'source_id'",
        [],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// Check whether `db_path` has the v3 multi-machine provenance columns (`sessions.source_id`).
pub fn has_provenance_columns(db_path: &Path) -> anyhow::Result<bool> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    con_has_provenance(&con)
}

/// Resolve canonical local `source_id` (`AGENT_GRAPH_SOURCE_ID` env override or device canonical name).
#[must_use]
pub fn default_local_source_id() -> String {
    if let Ok(explicit) = std::env::var("AGENT_GRAPH_SOURCE_ID")
        && !explicit.trim().is_empty()
    {
        return explicit.trim().to_string();
    }
    if cfg!(windows) {
        return "pc-desktop".to_string();
    }
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if !host.is_empty() {
        host
    } else {
        "local".to_string()
    }
}

fn append_sessions(
    con: &Connection,
    emits: &[Emit],
    schema_v1: bool,
    has_provenance: bool,
) -> anyhow::Result<()> {
    let mut app = con.appender("sessions")?;
    for emit in emits {
        for r in &emit.sessions {
            append_session_row(&mut app, r, schema_v1, has_provenance)?;
        }
    }
    app.flush()?;
    Ok(())
}

fn append_session_row(
    app: &mut duckdb::Appender<'_>,
    r: &SessionRow,
    schema_v1: bool,
    has_provenance: bool,
) -> anyhow::Result<()> {
    let mut vals = vec![
        DuckValue::Text(r.session_id.clone()),
        opt_str_value(r.thread_id.as_deref()),
        DuckValue::Text(r.agent.clone()),
        DuckValue::Text(r.source_path.clone()),
        opt_str_value(r.title.as_deref()),
        ts_value(r.started_at),
        ts_value(r.ended_at),
        opt_str_value(r.project.as_deref()),
        opt_str_value(r.project_key.as_deref()),
        opt_str_value(r.git_branch.as_deref()),
        opt_str_value(r.model.as_deref()),
        opt_str_value(r.parent_session_id.as_deref()),
        DuckValue::Boolean(r.is_subagent),
        DuckValue::BigInt(r.n_steps),
        DuckValue::BigInt(r.n_tool_calls),
        opt_str_value(r.cli_version.as_deref()),
    ];
    if !schema_v1 {
        vals.push(DuckValue::Boolean(r.source_pruned));
        if has_provenance {
            vals.push(DuckValue::Text(
                r.source_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("local")
                    .to_string(),
            ));
            vals.push(DuckValue::Text(
                r.source_kind
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("local")
                    .to_string(),
            ));
            vals.push(opt_str_value(
                r.workspace_original.as_deref().or(r.project.as_deref()),
            ));
        }
    }
    app.append_row(duckdb::appender_params_from_iter(vals))?;
    Ok(())
}

fn append_steps(
    con: &Connection,
    emits: &[Emit],
    schema_v1: bool,
    catalog: &PricingCatalog,
    extra_models: &HashMap<String, String>,
) -> anyhow::Result<()> {
    let mut sess_models: HashMap<&str, Option<&str>> = HashMap::new();
    for emit in emits {
        for s in &emit.sessions {
            sess_models.insert(s.session_id.as_str(), s.model.as_deref());
        }
    }
    let mut app = con.appender("steps")?;
    for emit in emits {
        for r in &emit.steps {
            let model = sess_models
                .get(r.session_id.as_str())
                .copied()
                .flatten()
                .or_else(|| extra_models.get(&r.session_id).map(String::as_str));
            append_step_row(&mut app, r, schema_v1, catalog, model)?;
        }
    }
    app.flush()?;
    Ok(())
}

fn append_step_row(
    app: &mut duckdb::Appender<'_>,
    r: &StepRow,
    schema_v1: bool,
    catalog: &PricingCatalog,
    session_model: Option<&str>,
) -> anyhow::Result<()> {
    let mut vals = vec![
        DuckValue::Text(r.step_id.clone()),
        DuckValue::Text(r.session_id.clone()),
        DuckValue::Text(r.agent.clone()),
        DuckValue::BigInt(r.seq),
        opt_str_value(r.prev_step_id.as_deref()),
        opt_str_value(r.native_id.as_deref()),
        DuckValue::Boolean(r.replay),
        DuckValue::Text(r.role.clone()),
        DuckValue::Text(r.kind.clone()),
        ts_value(r.ts),
        DuckValue::BigInt(r.text_len),
        opt_str_value(r.text.as_deref()),
    ];
    if !schema_v1 {
        let u = r.usage.unwrap_or_default();
        let (cost_usd, cost_source) = if u.cost_source.is_some() {
            (u.cost_usd, u.cost_source)
        } else {
            let res = catalog.resolve_cost(r.model.as_deref().or(session_model), &r.agent, &u);
            (res.cost_usd, res.cost_source)
        };
        vals.push(opt_i64_value(u.input_tokens));
        vals.push(opt_i64_value(u.output_tokens));
        vals.push(opt_i64_value(u.cache_write_tokens));
        vals.push(opt_i64_value(u.cache_read_tokens));
        vals.push(opt_f64_value(cost_usd));
        vals.push(opt_str_value(cost_source.map(CostSource::as_str)));
        vals.push(opt_str_value(r.model.as_deref()));
    }
    app.append_row(duckdb::appender_params_from_iter(vals))?;
    Ok(())
}

fn append_tool_calls(con: &Connection, emits: &[Emit]) -> anyhow::Result<()> {
    let mut app = con.appender("tool_calls")?;
    for emit in emits {
        for r in &emit.tool_calls {
            append_tool_call_row(&mut app, r)?;
        }
    }
    app.flush()?;
    Ok(())
}

fn append_tool_call_row(app: &mut duckdb::Appender<'_>, r: &ToolCallRow) -> anyhow::Result<()> {
    let vals = [
        DuckValue::Text(r.call_id.clone()),
        opt_str_value(r.native_call_id.as_deref()),
        DuckValue::Text(r.step_id.clone()),
        DuckValue::Text(r.session_id.clone()),
        DuckValue::Text(r.agent.clone()),
        DuckValue::Text(r.tool_class.clone()),
        DuckValue::Text(r.raw_tool.clone()),
        ts_value(r.ts),
        opt_bool_value(r.ok),
        DuckValue::Boolean(r.nested),
        opt_str_value(r.arg_digest.as_deref()),
        opt_str_value(r.arg_preview.as_deref()),
    ];
    app.append_row(duckdb::appender_params_from_iter(vals))?;
    Ok(())
}

fn append_file_touches(con: &Connection, emits: &[Emit], schema_v1: bool) -> anyhow::Result<()> {
    let mut app = con.appender("file_touches")?;
    for emit in emits {
        for r in &emit.file_touches {
            append_file_touch_row(&mut app, r, schema_v1)?;
        }
    }
    app.flush()?;
    Ok(())
}

fn append_file_touch_row(
    app: &mut duckdb::Appender<'_>,
    r: &FileTouchRow,
    schema_v1: bool,
) -> anyhow::Result<()> {
    let mut vals = vec![
        opt_str_value(r.call_id.as_deref()),
        opt_str_value(r.step_id.as_deref()),
        DuckValue::Text(r.session_id.clone()),
        DuckValue::Text(r.agent.clone()),
        DuckValue::Text(r.path.clone()),
        DuckValue::Text(r.path_key.clone()),
        DuckValue::Text(r.op.clone()),
        DuckValue::Text(r.collection_method.clone()),
        DuckValue::Text(r.fidelity.clone()),
        ts_value(r.ts),
    ];
    if !schema_v1 {
        vals.push(opt_str_value(r.touch_scope.as_deref()));
        vals.push(opt_str_value(r.repo_root.as_deref()));
        vals.push(opt_str_value(r.repo_path.as_deref()));
        vals.push(opt_str_value(r.repo_key.as_deref()));
        vals.push(opt_str_value(r.path_original.as_deref()));
    }
    app.append_row(duckdb::appender_params_from_iter(vals))?;
    Ok(())
}

/// Assert `sessions.session_id`, `steps.step_id`, and `tool_calls.call_id` are unique.
pub fn assert_unique_keys(con: &Connection) -> anyhow::Result<()> {
    for (table, key) in [
        ("sessions", "session_id"),
        ("steps", "step_id"),
        ("tool_calls", "call_id"),
    ] {
        let dupes: i64 = con.query_row(
            &format!("SELECT count(*) FROM (SELECT {key} FROM {table} GROUP BY {key} HAVING count(*) > 1)"),
            [],
            |row| row.get(0),
        )?;
        if dupes > 0 {
            let mut stmt = con.prepare(&format!(
                "SELECT {key}, count(*) c FROM {table} GROUP BY 1 HAVING c > 1 ORDER BY c DESC LIMIT 3"
            ))?;
            let examples: Vec<(String, i64)> = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .filter_map(Result::ok)
                .collect();
            bail!(
                "{table}.{key} is not unique: {dupes} duplicated ids, e.g. {examples:?}. \
                 An adapter is using an agent-reported id as a row id, or a stale row was not deleted."
            );
        }
    }
    Ok(())
}

/// Query table row counts on an open connection.
pub fn query_counts(con: &Connection) -> anyhow::Result<TableCounts> {
    let count_of = |table: &str| -> anyhow::Result<i64> {
        Ok(con.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?)
    };
    Ok(TableCounts {
        sessions: count_of("sessions")?,
        steps: count_of("steps")?,
        tool_calls: count_of("tool_calls")?,
        file_touches: count_of("file_touches")?,
    })
}

/// Read table row counts from an existing DuckDB file in read-only mode.
pub fn read_counts(db_path: &Path) -> anyhow::Result<TableCounts> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    query_counts(&con)
}

/// Persist key/value metadata (`redaction_mode`, `text_mode`, `schema_version`, etc.) inside `db_path`.
pub fn write_store_meta(db_path: &Path, entries: &BTreeMap<String, String>) -> anyhow::Result<()> {
    let _lock = DbWriterLockGuard::acquire(db_path)?;
    let con = Connection::open(db_path)
        .with_context(|| format!("opening {} for metadata write", db_path.display()))?;
    make_db_private(db_path);
    con.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_graph_meta (key VARCHAR PRIMARY KEY, value VARCHAR);",
    )?;
    let mut stmt =
        con.prepare("INSERT OR REPLACE INTO agent_graph_meta (key, value) VALUES (?, ?)")?;
    for (k, v) in entries {
        stmt.execute([k.as_str(), v.as_str()])?;
    }
    Ok(())
}

/// Read persisted key/value metadata from `db_path` (empty map when the table does not exist yet).
pub fn read_store_meta(db_path: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )
    .with_context(|| format!("opening {} for metadata read", db_path.display()))?;
    let has_meta: i64 = con.query_row(
        "SELECT count(*) FROM information_schema.tables WHERE table_name = 'agent_graph_meta'",
        [],
        |r| r.get(0),
    )?;
    if has_meta == 0 {
        return Ok(BTreeMap::new());
    }
    let mut stmt = con.prepare("SELECT key, value FROM agent_graph_meta")?;
    let mut out = BTreeMap::new();
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (k, v) = row?;
        out.insert(k, v);
    }
    Ok(out)
}

/// Copy `db_path` and its WAL to `backup_path` as a pair: committed changes may still be only
/// in the WAL, and a WAL left beside the backup from an earlier copy must not stay with a
/// database it does not belong to. It holds the writer lock, so neither changes during the copy.
pub fn backup_db_with_wal(db_path: &Path, backup_path: &Path) -> anyhow::Result<()> {
    let _lock = DbWriterLockGuard::acquire(db_path)?;
    let wal = wal_path(db_path);
    let backup_wal = wal_path(backup_path);
    // A backup over the database or its WAL would replace a live file with a copy and leave
    // nothing to restore once the caller changes it.
    if same_path(backup_path, db_path)
        || same_path(backup_path, &wal)
        || same_path(&backup_wal, db_path)
    {
        bail!(
            "the backup path {} is the database itself or its WAL; choose another path",
            backup_path.display()
        );
    }
    // Both copies are made under staging names first: a copy that fails leaves an earlier
    // backup at `backup_path` whole.
    let staged = with_suffix(backup_path, ".partial");
    let staged_wal = wal_path(&staged);
    let copied = std::fs::copy(db_path, &staged)
        .with_context(|| format!("creating backup {}", backup_path.display()))
        .and_then(|_| {
            if wal.is_file() {
                std::fs::copy(&wal, &staged_wal)
                    .with_context(|| format!("creating backup {}", backup_wal.display()))?;
            } else {
                // A staged WAL left by an interrupted run belongs to another copy.
                remove_if_exists(&staged_wal)?;
            }
            Ok(())
        });
    if let Err(err) = copied {
        let _ = remove_if_exists(&staged);
        let _ = remove_if_exists(&staged_wal);
        return Err(err);
    }
    // The old WAL is moved aside, not deleted, until the new database is in place: a failed
    // replacement puts it back beside the old database, and a step that fails later leaves at
    // worst a backup without its WAL, never a database beside a WAL from another copy.
    let aside = with_suffix(&backup_wal, ".old");
    let mut replaced = false;
    let committed = (|| -> anyhow::Result<()> {
        remove_if_exists(&aside)?;
        let moved_aside = backup_wal.exists();
        if moved_aside {
            std::fs::rename(&backup_wal, &aside)
                .with_context(|| format!("replacing backup {}", backup_wal.display()))?;
        }
        if let Err(err) = std::fs::rename(&staged, backup_path) {
            if moved_aside {
                let _ = std::fs::rename(&aside, &backup_wal);
            }
            return Err(anyhow::Error::new(err)
                .context(format!("replacing backup {}", backup_path.display())));
        }
        replaced = true;
        if staged_wal.is_file() {
            std::fs::rename(&staged_wal, &backup_wal)
                .with_context(|| format!("replacing backup {}", backup_wal.display()))?;
        }
        Ok(())
    })();
    if committed.is_err() {
        let _ = remove_if_exists(&staged);
        let _ = remove_if_exists(&staged_wal);
    }
    // Once the new database is in place, the old WAL belongs to nothing.
    if replaced {
        let _ = remove_if_exists(&aside);
    }
    committed
}

/// Whether `a` and `b` name the same file, followed through links, whether or not it exists
/// yet. A path whose folder cannot be resolved names no file to compare.
fn same_path(a: &Path, b: &Path) -> bool {
    fn resolved(path: &Path) -> Option<PathBuf> {
        if let Ok(full) = std::fs::canonicalize(path) {
            return Some(full);
        }
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Some(std::fs::canonicalize(parent).ok()?.join(path.file_name()?))
    }
    match (resolved(a), resolved(b)) {
        // Windows file names compare without regard to case.
        (Some(a), Some(b)) if cfg!(windows) => {
            a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
        }
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Keep a database DuckDB just opened, and its WAL, to their owner (0600 on Unix), in case
/// its directory is a shared one. DuckDB creates both with the process umask, so this runs as
/// soon as the database exists, before any row is written to it. A WAL DuckDB makes later in
/// the run is narrowed the next time the database is opened; until then the directory's own
/// mode guards it (0700 for one agent-graph made). Best effort: a file someone else owns
/// cannot be changed, and that must not stop the write.
fn make_db_private(db_path: &Path) {
    crate::fsutil::restrict_file(db_path).ok();
    crate::fsutil::restrict_file(&wal_path(db_path)).ok();
}

fn wal_path(db_path: &Path) -> PathBuf {
    with_suffix(db_path, ".wal")
}

fn delete_stale_sessions(
    con: &Connection,
    stale_sessions: &BTreeSet<String>,
) -> anyhow::Result<()> {
    if stale_sessions.is_empty() {
        return Ok(());
    }
    con.execute_batch("CREATE OR REPLACE TEMP TABLE _stale (session_id VARCHAR)")?;
    {
        let mut app = con.appender("_stale")?;
        for sid in stale_sessions {
            app.append_row(params![sid])?;
        }
        app.flush()?;
    }
    for table in TABLES {
        con.execute_batch(&format!(
            "DELETE FROM {table} WHERE session_id IN (SELECT session_id FROM _stale)"
        ))?;
    }
    Ok(())
}

fn apply_pruned_updates(
    con: &Connection,
    newly_pruned_sessions: &[String],
    restored_sessions: &[String],
) -> anyhow::Result<()> {
    if !newly_pruned_sessions.is_empty() {
        con.execute_batch("CREATE OR REPLACE TEMP TABLE _pruned (session_id VARCHAR)")?;
        {
            let mut app = con.appender("_pruned")?;
            for sid in newly_pruned_sessions {
                app.append_row(params![sid])?;
            }
            app.flush()?;
        }
        con.execute_batch(
            "UPDATE sessions SET source_pruned = TRUE WHERE session_id IN (SELECT session_id FROM _pruned)",
        )?;
    }
    if !restored_sessions.is_empty() {
        con.execute_batch("CREATE OR REPLACE TEMP TABLE _restored (session_id VARCHAR)")?;
        {
            let mut app = con.appender("_restored")?;
            for sid in restored_sessions {
                app.append_row(params![sid])?;
            }
            app.flush()?;
        }
        con.execute_batch(
            "UPDATE sessions SET source_pruned = FALSE WHERE session_id IN (SELECT session_id FROM _restored)",
        )?;
    }
    Ok(())
}

fn generate_db_generation() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_ok() {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!("gen:{hex}")
    } else {
        format!("gen-fallback-{}-{}", std::process::id(), next_staging_seq())
    }
}

/// Streaming full-rebuild loader backed by a temporary staging DuckDB file.
///
/// Dropping without calling [`FullStreamLoader::finish`] removes the staging file
/// and leaves the destination database untouched.
pub struct FullStreamLoader {
    db_path: PathBuf,
    staging_path: PathBuf,
    con: Option<Connection>,
    schema_v1: bool,
    pricing_catalog: PricingCatalog,
    extra_models: HashMap<String, String>,
    finished: bool,
    _writer_lock: Option<DbWriterLockGuard>,
}

impl FullStreamLoader {
    /// Open a temporary staging database next to `db_path` and begin a transaction.
    pub fn new(db_path: &Path, schema_v1: bool) -> anyhow::Result<Self> {
        let writer_lock = DbWriterLockGuard::acquire(db_path)?;
        let parent = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        crate::fsutil::ensure_private_dir(parent)?;
        let staging_path = parent.join(format!(
            ".agentgraph.staging-{}-{}.duckdb",
            std::process::id(),
            next_staging_seq()
        ));
        if staging_path.exists() {
            let _ = std::fs::remove_file(&staging_path);
        }
        let st_wal = wal_path(&staging_path);
        if st_wal.exists() {
            let _ = std::fs::remove_file(&st_wal);
        }

        let con = Connection::open(&staging_path)?;
        make_db_private(&staging_path);
        create_tables(&con, schema_v1)?;
        con.execute_batch("BEGIN TRANSACTION")?;
        let pricing_catalog = PricingCatalog::load_for_out_dir(Some(parent));
        Ok(Self {
            db_path: db_path.to_path_buf(),
            staging_path,
            con: Some(con),
            schema_v1,
            pricing_catalog,
            extra_models: HashMap::new(),
            finished: false,
            _writer_lock: Some(writer_lock),
        })
    }

    /// Append a bounded batch of parsed transcripts into the staging database.
    pub fn append_batch(&mut self, emits: &[Emit]) -> anyhow::Result<()> {
        if emits.is_empty() {
            return Ok(());
        }
        for emit in emits {
            for s in &emit.sessions {
                if let Some(ref m) = s.model
                    && !m.trim().is_empty()
                {
                    self.extra_models.insert(s.session_id.clone(), m.clone());
                } else {
                    self.extra_models.remove(&s.session_id);
                }
            }
        }
        let con = self
            .con
            .as_ref()
            .context("staging connection already closed")?;
        append_sessions(con, emits, self.schema_v1, !self.schema_v1)?;
        append_steps(
            con,
            emits,
            self.schema_v1,
            &self.pricing_catalog,
            &self.extra_models,
        )?;
        append_tool_calls(con, emits)?;
        append_file_touches(con, emits, self.schema_v1)?;
        Ok(())
    }

    /// Commit, verify unique keys, create indexes/views, and atomically swap into `db_path`.
    pub fn finish(mut self) -> anyhow::Result<TableCounts> {
        let con = self
            .con
            .take()
            .context("staging connection already closed")?;
        con.execute_batch("COMMIT")?;
        assert_unique_keys(&con)?;
        create_indexes_and_views(&con, self.schema_v1)?;
        con.execute_batch(
            "CREATE TABLE IF NOT EXISTS agent_graph_meta (key VARCHAR PRIMARY KEY, value VARCHAR);",
        )?;
        let db_gen = generate_db_generation();
        con.execute(
            "INSERT OR REPLACE INTO agent_graph_meta (key, value) VALUES ('db_generation', ?)",
            [db_gen.as_str()],
        )?;
        let counts = query_counts(&con)?;
        drop(con);

        replace_db_file_resilient(&self.staging_path, &self.db_path)?;
        self.finished = true;
        Ok(counts)
    }
}

impl Drop for FullStreamLoader {
    fn drop(&mut self) {
        if !self.finished {
            drop(self.con.take());
            let _ = std::fs::remove_file(&self.staging_path);
            let _ = std::fs::remove_file(wal_path(&self.staging_path));
        }
    }
}

/// Streaming transactional incremental loader with contention-free Windows staging swap fallback.
///
/// `new` takes only the agent-graph writer lock; DuckDB's own write lock, which keeps every
/// reader out, is taken when the first batch is loaded (or at `finish`). Callers that parse
/// before they load keep readers working for the whole parse.
pub struct IncrementalStreamLoader {
    db_path: PathBuf,
    staging_path: Option<PathBuf>,
    con: Option<Connection>,
    schema_v1: bool,
    has_provenance: bool,
    pricing_catalog: PricingCatalog,
    extra_models: HashMap<String, String>,
    rotate_generation: bool,
    finished: bool,
    _writer_lock: Option<DbWriterLockGuard>,
}

/// Open `db_path` read-write, or a shadow copy of it ONLY when exclusively read-only readers
/// hold file locks (never bypassing an active RW writer). Returns the connection and, for a
/// shadow copy, its path.
fn open_incremental_target(db_path: &Path) -> anyhow::Result<(Connection, Option<PathBuf>)> {
    match Connection::open(db_path) {
        Ok(c) => {
            make_db_private(db_path);
            Ok((c, None))
        }
        Err(err) if db_path.is_file() && is_transient_db_lock_error(&format!("{err:#}")) => {
            // Verify whether another writer holds db_path RW vs only ReadOnly readers.
            // DuckDB permits concurrent ReadOnly opens alongside ReadOnly holders, whereas
            // opening ReadOnly fails if an uncoordinated external RW writer is open.
            let ro_cfg = Config::default().access_mode(AccessMode::ReadOnly)?;
            match Connection::open_with_flags(db_path, ro_cfg) {
                Ok(ro_probe) => {
                    drop(ro_probe);
                }
                Err(ro_err) => {
                    return Err(anyhow::Error::new(err).context(format!(
                        "refusing incremental shadow staging because {} has an active writer lock ({})",
                        db_path.display(),
                        ro_err
                    )));
                }
            }
            let parent = db_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let st_path = parent.join(format!(
                ".agentgraph.inc-staging-{}-{}.duckdb",
                std::process::id(),
                next_staging_seq()
            ));
            if st_path.exists() {
                let _ = std::fs::remove_file(&st_path);
            }
            let st_wal = wal_path(&st_path);
            if st_wal.exists() {
                let _ = std::fs::remove_file(&st_wal);
            }
            std::fs::copy(db_path, &st_path).with_context(|| {
                format!(
                    "copying read-locked {} to incremental staging {}",
                    db_path.display(),
                    st_path.display()
                )
            })?;
            let src_wal = wal_path(db_path);
            if src_wal.is_file() {
                let _ = std::fs::copy(&src_wal, &st_wal);
            }
            let st_con = Connection::open(&st_path).with_context(|| {
                format!("opening incremental staging copy {}", st_path.display())
            })?;
            make_db_private(&st_path);
            Ok((st_con, Some(st_path)))
        }
        Err(err) => Err(anyhow::Error::new(err).context(format!(
            "opening {} for incremental refresh",
            db_path.display()
        ))),
    }
}

/// Migrate columns, read stored session models, and begin the incremental transaction on
/// `con`. Returns whether the store has provenance columns, and the stored models.
fn begin_incremental(
    con: &Connection,
    schema_v1: bool,
) -> anyhow::Result<(bool, HashMap<String, String>)> {
    let has_provenance = if schema_v1 {
        false
    } else {
        ensure_step_cost_columns(con)?;
        ensure_touch_scope_columns(con)?;
        con_has_provenance(con)?
    };
    let mut stored_models = HashMap::new();
    if let Ok(mut stmt) =
        con.prepare("SELECT session_id, model FROM sessions WHERE model IS NOT NULL")
        && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            if let (Ok(sid), Ok(m)) = (r.get::<_, String>(0), r.get::<_, String>(1)) {
                stored_models.insert(sid, m);
            }
        }
    }
    con.execute_batch("BEGIN TRANSACTION")?;
    Ok((has_provenance, stored_models))
}

impl IncrementalStreamLoader {
    /// Take the writer lock for `db_path` and finish any interrupted swap. The database itself
    /// is opened, and the incremental transaction begun, on the first load.
    pub fn new(db_path: &Path, schema_v1: bool) -> anyhow::Result<Self> {
        let writer_lock = DbWriterLockGuard::acquire(db_path)?;
        finish_interrupted_swap(db_path)?;
        let pricing_catalog = PricingCatalog::load_for_out_dir(db_path.parent());
        Ok(Self {
            db_path: db_path.to_path_buf(),
            staging_path: None,
            con: None,
            schema_v1,
            has_provenance: false,
            pricing_catalog,
            extra_models: HashMap::new(),
            rotate_generation: false,
            finished: false,
            _writer_lock: Some(writer_lock),
        })
    }

    /// Whether the database is open (DuckDB's write lock held) yet.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.con.is_some()
    }

    /// Open the database and begin the incremental transaction, once. The loader keeps the
    /// connection only after the transaction has begun: a failed open leaves it closed (and
    /// removes any staging copy), so a later call opens afresh instead of writing outside a
    /// transaction.
    fn ensure_open(&mut self) -> anyhow::Result<()> {
        if self.con.is_some() {
            return Ok(());
        }
        if self.finished {
            anyhow::bail!("incremental connection closed");
        }
        let (con, staging_path) = open_incremental_target(&self.db_path)?;
        match begin_incremental(&con, self.schema_v1) {
            Ok((has_provenance, stored_models)) => {
                self.con = Some(con);
                self.staging_path = staging_path;
                self.has_provenance = has_provenance;
                self.extra_models = stored_models;
                Ok(())
            }
            Err(err) => {
                drop(con);
                if let Some(st_path) = staging_path {
                    let _ = std::fs::remove_file(&st_path);
                    let _ = std::fs::remove_file(wal_path(&st_path));
                }
                Err(err)
            }
        }
    }

    /// Rotate `agent_graph_meta.db_generation` on commit (used for scoped full rebuilds).
    pub fn set_rotate_generation(&mut self, rotate: bool) {
        self.rotate_generation = rotate;
    }

    /// Delete `stale_sessions` and append the replacement batch inside the open transaction.
    pub fn replace_batch(
        &mut self,
        emits: &[Emit],
        stale_sessions: &BTreeSet<String>,
    ) -> anyhow::Result<()> {
        if emits.is_empty() && stale_sessions.is_empty() {
            return Ok(());
        }
        self.ensure_open()?;
        for sid in stale_sessions {
            self.extra_models.remove(sid);
        }
        for emit in emits {
            for s in &emit.sessions {
                if let Some(ref m) = s.model
                    && !m.trim().is_empty()
                {
                    self.extra_models.insert(s.session_id.clone(), m.clone());
                } else {
                    self.extra_models.remove(&s.session_id);
                }
            }
        }
        let con = self.con.as_ref().context("incremental connection closed")?;
        delete_stale_sessions(con, stale_sessions)?;
        if !emits.is_empty() {
            append_sessions(con, emits, self.schema_v1, self.has_provenance)?;
            append_steps(
                con,
                emits,
                self.schema_v1,
                &self.pricing_catalog,
                &self.extra_models,
            )?;
            append_tool_calls(con, emits)?;
            append_file_touches(con, emits, self.schema_v1)?;
        }
        Ok(())
    }

    /// Apply pruned-session flags, verify unique keys, commit, and swap staged incremental updates.
    pub fn finish(
        mut self,
        newly_pruned_sessions: &[String],
        restored_sessions: &[String],
    ) -> anyhow::Result<TableCounts> {
        self.ensure_open()?;
        let con = self.con.take().context("incremental connection closed")?;
        if !self.schema_v1 {
            apply_pruned_updates(&con, newly_pruned_sessions, restored_sessions)?;
        }
        assert_unique_keys(&con)?;
        if self.rotate_generation {
            con.execute_batch(
                "CREATE TABLE IF NOT EXISTS agent_graph_meta (key VARCHAR PRIMARY KEY, value VARCHAR);",
            )?;
            let db_gen = generate_db_generation();
            con.execute(
                "INSERT OR REPLACE INTO agent_graph_meta (key, value) VALUES ('db_generation', ?)",
                [db_gen.as_str()],
            )?;
        }
        con.execute_batch("COMMIT")?;
        let counts = query_counts(&con)?;
        drop(con);

        if let Some(ref st_path) = self.staging_path {
            replace_db_file_resilient(st_path, &self.db_path)?;
        }
        self.finished = true;
        Ok(counts)
    }
}

impl Drop for IncrementalStreamLoader {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(con) = self.con.take() {
                let _ = con.execute_batch("ROLLBACK");
                drop(con);
            }
            if let Some(ref st_path) = self.staging_path {
                let _ = std::fs::remove_file(st_path);
                let _ = std::fs::remove_file(wal_path(st_path));
            }
        }
    }
}

/// Build a fresh DuckDB database at `db_path` from `emits`.
pub fn load_full(db_path: &Path, emits: &[Emit], schema_v1: bool) -> anyhow::Result<TableCounts> {
    let mut loader = FullStreamLoader::new(db_path, schema_v1)?;
    loader.append_batch(emits)?;
    loader.finish()
}

/// Replace affected sessions in an existing DuckDB database and mark newly pruned sessions.
pub fn load_incremental(
    db_path: &Path,
    emits: &[Emit],
    stale_sessions: &BTreeSet<String>,
    newly_pruned_sessions: &[String],
    restored_sessions: &[String],
    schema_v1: bool,
) -> anyhow::Result<TableCounts> {
    let mut loader = IncrementalStreamLoader::new(db_path, schema_v1)?;
    loader.replace_batch(emits, stale_sessions)?;
    loader.finish(newly_pruned_sessions, restored_sessions)
}

/// Partition stored `sessions` against `excluded_agents`, returning
/// `(session_ids_for_active_agents, count_for_excluded_agents)`.
pub fn partition_sessions_by_agents(
    db_path: &Path,
    excluded_agents: &BTreeSet<String>,
) -> anyhow::Result<(Vec<String>, usize)> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    let mut stmt = con.prepare("SELECT session_id, coalesce(agent, '') FROM sessions")?;
    let mut active = Vec::new();
    let mut excluded_count = 0usize;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (sid, agent) = row?;
        if excluded_agents.contains(&agent) {
            excluded_count += 1;
        } else {
            active.push(sid);
        }
    }
    Ok((active, excluded_count))
}

/// Partition of existing sessions before a local rebuild scoped to `local_source_id`.
#[derive(Debug, Clone, Default)]
pub struct LocalRebuildPartition {
    /// Session IDs belonging to `local_source_id` (and not excluded) that a local rebuild replaces.
    pub active_local_sessions: Vec<String>,
    /// Count of local sessions preserved because their agent is excluded.
    pub excluded_preserved_count: usize,
    /// Count of remote sessions preserved because their `source_id != local_source_id`.
    pub remote_preserved_count: usize,
}

/// Partition stored `sessions` for a local rebuild scoped to `local_source_id`.
pub fn partition_sessions_for_local_rebuild(
    db_path: &Path,
    local_source_id: &str,
    excluded_agents: &BTreeSet<String>,
) -> anyhow::Result<LocalRebuildPartition> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    let mut col_stmt = con.prepare(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'sessions'",
    )?;
    let columns: BTreeSet<String> = col_stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(Result::ok)
        .collect();
    let mut out = LocalRebuildPartition::default();
    if columns.is_empty() {
        return Ok(out);
    }
    if columns.contains("source_id") {
        let query_sql = if columns.contains("source_kind") {
            "SELECT session_id, coalesce(agent, ''), coalesce(source_id, 'local'), coalesce(source_kind, 'local') FROM sessions"
        } else {
            "SELECT session_id, coalesce(agent, ''), coalesce(source_id, 'local'), 'local' FROM sessions"
        };
        let mut stmt = con.prepare(query_sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (sid, agent, src, kind) = row?;
            let is_remote = src != local_source_id && (src != "local" || kind == "remote");
            if is_remote {
                out.remote_preserved_count += 1;
            } else if excluded_agents.contains(&agent) {
                out.excluded_preserved_count += 1;
            } else {
                out.active_local_sessions.push(sid);
            }
        }
    } else {
        let mut stmt = con.prepare("SELECT session_id, coalesce(agent, '') FROM sessions")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (sid, agent) = row?;
            if excluded_agents.contains(&agent) {
                out.excluded_preserved_count += 1;
            } else {
                out.active_local_sessions.push(sid);
            }
        }
    }
    Ok(out)
}

/// Delete specific sessions and their dependent rows from an existing DuckDB database.
pub fn delete_sessions(db_path: &Path, session_ids: &[String]) -> anyhow::Result<TableCounts> {
    if session_ids.is_empty() {
        return read_counts(db_path);
    }
    let set: BTreeSet<String> = session_ids.iter().cloned().collect();
    let _lock = DbWriterLockGuard::acquire(db_path)?;
    let con = Connection::open(db_path)?;
    con.execute_batch("BEGIN TRANSACTION")?;
    delete_stale_sessions(&con, &set)?;
    assert_unique_keys(&con)?;
    con.execute_batch("COMMIT")?;
    query_counts(&con)
}

/// Update `source_pruned` flags on an existing v2 DB when nothing needed re-parsing.
pub fn mark_pruned_flags(
    db_path: &Path,
    newly_pruned_sessions: &[String],
    restored_sessions: &[String],
) -> anyhow::Result<()> {
    if newly_pruned_sessions.is_empty() && restored_sessions.is_empty() {
        return Ok(());
    }
    let _lock = DbWriterLockGuard::acquire(db_path)?;
    let con = Connection::open(db_path)?;
    let has_col: i64 = con.query_row(
        "SELECT count(*) FROM information_schema.columns WHERE table_name = 'sessions' AND column_name = 'source_pruned'",
        [],
        |r| r.get(0),
    )?;
    if has_col == 0 {
        return Ok(());
    }
    con.execute_batch("BEGIN TRANSACTION")?;
    apply_pruned_updates(&con, newly_pruned_sessions, restored_sessions)?;
    con.execute_batch("COMMIT")?;
    Ok(())
}

/// Migrate an existing DuckDB database in place from v1 parity layout to v2 layout without losing rows.
pub fn migrate_in_place(db_path: &Path) -> anyhow::Result<TableCounts> {
    if !db_path.exists() {
        bail!("database does not exist: {}", db_path.display());
    }
    let _lock = DbWriterLockGuard::acquire(db_path)?;
    let con = Connection::open(db_path)?;
    let before = query_counts(&con)?;

    let cols_for = |table: &str| -> anyhow::Result<BTreeSet<String>> {
        let mut stmt = con.prepare(&format!(
            "SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'"
        ))?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .filter_map(Result::ok)
            .collect();
        Ok(names)
    };

    let sess_cols = cols_for("sessions")?;
    let step_cols = cols_for("steps")?;

    con.execute_batch("BEGIN TRANSACTION")?;
    if !sess_cols.contains("source_pruned") {
        con.execute_batch("ALTER TABLE sessions ADD COLUMN source_pruned BOOLEAN DEFAULT FALSE")?;
    }
    if !sess_cols.contains("source_id") {
        con.execute_batch("ALTER TABLE sessions ADD COLUMN source_id VARCHAR DEFAULT 'local'")?;
    }
    if !sess_cols.contains("source_kind") {
        con.execute_batch("ALTER TABLE sessions ADD COLUMN source_kind VARCHAR DEFAULT 'local'")?;
    }
    if !sess_cols.contains("workspace_original") {
        con.execute_batch("ALTER TABLE sessions ADD COLUMN workspace_original VARCHAR")?;
    }
    con.execute_batch(
        "UPDATE sessions SET \
            source_id = coalesce(source_id, 'local'), \
            source_kind = coalesce(source_kind, 'local'), \
            workspace_original = coalesce(workspace_original, project)",
    )?;
    for (col, ty) in [
        ("input_tokens", "BIGINT"),
        ("output_tokens", "BIGINT"),
        ("cache_write_tokens", "BIGINT"),
        ("cache_read_tokens", "BIGINT"),
        ("cost_usd", "DOUBLE"),
        ("cost_source", "VARCHAR"),
        ("model", "VARCHAR"),
    ] {
        if !step_cols.contains(col) {
            con.execute_batch(&format!("ALTER TABLE steps ADD COLUMN {col} {ty}"))?;
        }
    }
    ensure_touch_scope_columns(&con)?;
    backfill_touch_scope(&con)?;
    create_indexes_and_views(&con, false)?;
    assert_unique_keys(&con)?;
    con.execute_batch("COMMIT")?;

    let after = query_counts(&con)?;
    if before != after {
        bail!("migration changed row counts: before={before:?} after={after:?}");
    }
    Ok(after)
}

/// Return `(agent, source_path)` pairs currently stored in `db_path`, optionally filtered to one `source_id`.
pub fn history_at_risk_sources_for_source(
    db_path: &Path,
    source_id: Option<&str>,
) -> anyhow::Result<Vec<(String, Option<String>)>> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    let mut stmt = con.prepare(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'sessions'",
    )?;
    let columns: BTreeSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(Result::ok)
        .collect();
    if columns.is_empty() {
        return Ok(Vec::new());
    }
    let has_source_id = columns.contains("source_id");
    let has_source_kind = columns.contains("source_kind");
    if let Some(sid) = source_id
        && !has_source_id
        && sid != "local"
    {
        return Ok(Vec::new());
    }
    let scoped_sid = source_id.filter(|_| has_source_id);
    if !columns.contains("source_path") {
        return match scoped_sid {
            Some(sid) => {
                let sql = if has_source_kind {
                    "SELECT agent FROM sessions WHERE coalesce(source_id, 'local') = ? OR (coalesce(source_id, 'local') = 'local' AND coalesce(source_kind, 'local') != 'remote')"
                } else {
                    "SELECT agent FROM sessions WHERE coalesce(source_id, 'local') = ? OR coalesce(source_id, 'local') = 'local'"
                };
                let mut s = con.prepare(sql)?;
                let rows = s
                    .query_map([sid], |r| Ok((r.get::<_, String>(0)?, None)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            }
            None => {
                let mut s = con.prepare("SELECT agent FROM sessions")?;
                let rows = s
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, None)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            }
        };
    }
    match scoped_sid {
        Some(sid) => {
            let sql = if has_source_kind {
                "SELECT DISTINCT agent, source_path FROM sessions WHERE source_path IS NOT NULL AND (coalesce(source_id, 'local') = ? OR (coalesce(source_id, 'local') = 'local' AND coalesce(source_kind, 'local') != 'remote'))"
            } else {
                "SELECT DISTINCT agent, source_path FROM sessions WHERE source_path IS NOT NULL AND (coalesce(source_id, 'local') = ? OR coalesce(source_id, 'local') = 'local')"
            };
            let mut s = con.prepare(sql)?;
            let rows = s
                .query_map([sid], |r| {
                    Ok((r.get::<_, String>(0)?, Some(r.get::<_, String>(1)?)))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
        None => {
            let mut s = con.prepare(
                "SELECT DISTINCT agent, source_path FROM sessions WHERE source_path IS NOT NULL",
            )?;
            let rows = s
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, Some(r.get::<_, String>(1)?)))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    }
}

/// Return `(agent, source_path)` pairs currently stored in `db_path`.
pub fn history_at_risk_sources(db_path: &Path) -> anyhow::Result<Vec<(String, Option<String>)>> {
    history_at_risk_sources_for_source(db_path, None)
}

/// Check whether `db_path` has the `v2` columns (`sessions.source_pruned`).
pub fn is_schema_v1(db_path: &Path) -> anyhow::Result<bool> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    let count: i64 = con.query_row(
        "SELECT count(*) FROM information_schema.columns WHERE table_name = 'sessions' AND column_name = 'source_pruned'",
        [],
        |r| r.get(0),
    )?;
    Ok(count == 0)
}

/// Print the standard summary report from `db_path`.
pub fn print_report(db_path: &Path) -> anyhow::Result<()> {
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )
    .with_context(|| format!("opening {}", db_path.display()))?;

    let show = |title: &str, sql: &str| -> anyhow::Result<()> {
        let mut stmt = con.prepare(sql)?;
        let mut rows = stmt.query([])?;
        let mut cols: Option<Vec<String>> = None;
        let mut rows_out: Vec<Vec<String>> = Vec::new();
        while let Some(row) = rows.next()? {
            let s = row.as_ref();
            let col_count = s.column_count();
            if cols.is_none() {
                cols = Some(
                    (0..col_count)
                        .map(|i| {
                            s.column_name(i)
                                .map_or_else(|_| String::new(), Clone::clone)
                        })
                        .collect(),
                );
            }
            let mut line = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let v: DuckValue = row.get(i)?;
                line.push(format_duck_val(&v));
            }
            rows_out.push(line);
        }

        println!("\n{title}");
        let Some(cols) = cols else {
            println!("  (none)");
            return Ok(());
        };
        let mut widths: Vec<usize> = cols.iter().map(String::len).collect();
        for r in &rows_out {
            for (i, cell) in r.iter().enumerate() {
                if cell.len() > widths[i] {
                    widths[i] = cell.len();
                }
            }
        }
        let header: Vec<String> = cols
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = widths[i]))
            .collect();
        println!("  {}", header.join("  "));
        for r in rows_out {
            let line: Vec<String> = r
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{c:<width$}", width = widths[i]))
                .collect();
            println!("  {}", line.join("  "));
        }
        Ok(())
    };

    show(
        "Sessions per agent",
        "SELECT agent, count(*) AS sessions, sum(n_steps) AS steps, sum(n_tool_calls) AS tool_calls, \
         min(started_at)::DATE AS first, max(started_at)::DATE AS last \
         FROM sessions GROUP BY agent ORDER BY sessions DESC",
    )?;
    show(
        "File touches by agent, fidelity and collection method",
        "SELECT agent, fidelity, collection_method, count(*) AS touches, \
         count(DISTINCT path_key) AS distinct_files \
         FROM file_touches GROUP BY agent, fidelity, collection_method \
         ORDER BY agent, fidelity, collection_method",
    )?;
    show(
        "Files touched by more than one agent (the cross-agent payoff)",
        "SELECT path, count(DISTINCT agent) AS agents, string_agg(DISTINCT agent, ', ') AS which, \
         count(*) AS touches \
         FROM file_touches GROUP BY path HAVING count(DISTINCT agent) > 1 \
         ORDER BY agents DESC, touches DESC LIMIT 12",
    )?;
    show(
        "Busiest projects",
        "SELECT coalesce(project, '(unknown)') AS project, count(*) AS sessions, \
         string_agg(DISTINCT agent, ', ') AS agents \
         FROM sessions GROUP BY project ORDER BY sessions DESC LIMIT 10",
    )?;
    show(
        "Top tools across all agents",
        "SELECT tool_class, count(*) AS calls, count(DISTINCT agent) AS agents \
         FROM tool_calls GROUP BY tool_class ORDER BY calls DESC LIMIT 10",
    )?;
    Ok(())
}

fn format_duck_val(v: &DuckValue) -> String {
    match v {
        DuckValue::Null => "None".to_string(),
        DuckValue::Boolean(b) => b.to_string(),
        DuckValue::TinyInt(n) => n.to_string(),
        DuckValue::SmallInt(n) => n.to_string(),
        DuckValue::Int(n) => n.to_string(),
        DuckValue::BigInt(n) => n.to_string(),
        DuckValue::HugeInt(n) => n.to_string(),
        DuckValue::Float(f) => f.to_string(),
        DuckValue::Double(f) => f.to_string(),
        DuckValue::Text(s) => s.clone(),
        DuckValue::Date32(days) => chrono::NaiveDate::from_num_days_from_ce_opt(*days + 719_163)
            .map_or_else(|| days.to_string(), |d| d.to_string()),
        DuckValue::Timestamp(unit, val) => {
            let us = unit.to_micros(*val);
            chrono::DateTime::from_timestamp_micros(us)
                .map_or_else(|| val.to_string(), |dt| dt.naive_utc().to_string())
        }
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SessionRow;
    use chrono::NaiveDate;

    #[cfg(unix)]
    #[test]
    fn a_new_database_and_its_wal_are_owner_only_in_a_shared_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let db = shared.join("agentgraph.duckdb");
        let mut meta = BTreeMap::new();
        meta.insert("redaction_mode".to_string(), "full".to_string());
        write_store_meta(&db, &meta).unwrap();
        assert_eq!(mode(&db), 0o600);
        // A database an earlier release left 0644 is narrowed when it is next opened.
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_store_meta(&db, &meta).unwrap();
        assert_eq!(mode(&db), 0o600);
        let wal = wal_path(&db);
        if wal.exists() {
            assert_eq!(mode(&wal), 0o600);
        }
        let con = Connection::open(&db).unwrap();
        let value: String = con
            .query_row(
                "SELECT value FROM agent_graph_meta WHERE key = 'redaction_mode'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(value, "full");
    }

    #[test]
    fn history_at_risk_sources_for_source_respects_missing_source_id_column() {
        let tmp = tempfile::tempdir().unwrap();
        let v1_db = tmp.path().join("v1.duckdb");
        let ts = NaiveDate::from_ymd_opt(2026, 12, 10)
            .unwrap()
            .and_hms_opt(9, 0, 0)
            .unwrap();
        let emit = Emit {
            sessions: vec![SessionRow {
                session_id: "v1-s1".to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: "/tmp/s1.jsonl".to_string(),
                title: None,
                started_at: Some(ts),
                ended_at: Some(ts),
                project: None,
                project_key: None,
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            }],
            ..Default::default()
        };
        load_full(&v1_db, &[emit], true).unwrap();

        assert!(
            history_at_risk_sources_for_source(&v1_db, Some("cave-oci"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            history_at_risk_sources_for_source(&v1_db, Some("local"))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(history_at_risk_sources(&v1_db).unwrap().len(), 1);
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn swap_replaces_the_db_and_keeps_the_old_one_with_its_wal() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let staging = tmp.path().join("staging.duckdb");
        std::fs::write(&db, "old").unwrap();
        std::fs::write(wal_path(&db), "old-wal").unwrap();
        std::fs::write(&staging, "new").unwrap();
        std::fs::write(wal_path(&staging), "staging-wal").unwrap();

        replace_db_file_resilient(&staging, &db).unwrap();

        let prev = last_good_db_path(&db);
        assert_eq!(read(&db), "new");
        assert!(
            !wal_path(&db).exists(),
            "the old WAL must not meet the new database"
        );
        assert_eq!(read(&prev), "old");
        assert_eq!(read(&wal_path(&prev)), "old-wal");
        assert!(!staging.exists());
        assert!(!wal_path(&staging).exists());

        // The next swap replaces the last good copy with the database it displaces.
        std::fs::write(&staging, "newer").unwrap();
        replace_db_file_resilient(&staging, &db).unwrap();
        assert_eq!(read(&db), "newer");
        assert_eq!(read(&prev), "new");
        assert!(
            !wal_path(&prev).exists(),
            "a stale WAL must not follow the next copy"
        );
    }

    #[test]
    fn failed_swap_leaves_the_db_and_its_wal_in_place() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        std::fs::write(&db, "old").unwrap();
        std::fs::write(wal_path(&db), "old-wal").unwrap();

        let missing = tmp.path().join("missing-staging.duckdb");
        replace_db_file_resilient(&missing, &db).unwrap_err();

        assert_eq!(read(&db), "old");
        assert_eq!(read(&wal_path(&db)), "old-wal");
    }

    #[test]
    fn swap_into_an_empty_dir_creates_the_db() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let staging = tmp.path().join("staging.duckdb");
        std::fs::write(&staging, "new").unwrap();
        replace_db_file_resilient(&staging, &db).unwrap();
        assert_eq!(read(&db), "new");
        assert!(!last_good_db_path(&db).exists());
    }

    #[test]
    fn recover_restores_the_newest_legacy_backup_only_when_the_db_is_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let older = tmp.path().join(".agentgraph.bak-1-1.duckdb");
        let newer = tmp.path().join(".agentgraph.bak-2-1.duckdb");
        std::fs::write(&older, "older").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&newer, "newer").unwrap();
        std::fs::write(wal_path(&newer), "newer-wal").unwrap();

        assert_eq!(recover_missing_db(&db).unwrap(), Some(newer.clone()));
        assert_eq!(read(&db), "newer");
        assert_eq!(read(&wal_path(&db)), "newer-wal");
        assert!(!newer.exists());
        assert!(older.exists(), "older backups are left for the user");

        // With the database present, nothing moves.
        assert_eq!(recover_missing_db(&db).unwrap(), None);
        assert_eq!(read(&db), "newer");
    }

    #[test]
    fn recover_leaves_a_deliberately_deleted_db_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        std::fs::write(last_good_db_path(&db), "prev").unwrap();
        assert_eq!(recover_missing_db(&db).unwrap(), None);
        assert!(!db.exists());
    }

    #[test]
    fn interrupted_swap_before_the_rename_gives_the_live_db_its_wal_back() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let staging = tmp.path().join("staging.duckdb");
        let prev = last_good_db_path(&db);
        // The state a crash leaves between moving the WAL aside and the rename.
        std::fs::write(&db, "old").unwrap();
        std::fs::write(&prev, "old").unwrap();
        std::fs::write(wal_path(&prev), "old-wal").unwrap();
        std::fs::write(&staging, "new").unwrap();
        std::fs::write(swap_marker_path(&db), encode_swap_marker(&staging)).unwrap();

        assert!(recover_interrupted_swap(&db).unwrap());
        assert_eq!(read(&db), "old");
        assert_eq!(read(&wal_path(&db)), "old-wal");
        assert!(!wal_path(&prev).exists());
        assert!(
            !staging.exists(),
            "the unswapped staging database is dropped"
        );
        assert!(!swap_marker_path(&db).exists());
        assert!(
            !recover_interrupted_swap(&db).unwrap(),
            "nothing left to recover"
        );
    }

    #[test]
    fn interrupted_swap_after_the_rename_leaves_the_wal_with_the_last_good_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let staging = tmp.path().join("staging.duckdb");
        let prev = last_good_db_path(&db);
        // The state a crash leaves after the rename, before the marker is removed.
        std::fs::write(&db, "new").unwrap();
        std::fs::write(&prev, "old").unwrap();
        std::fs::write(wal_path(&prev), "old-wal").unwrap();
        std::fs::write(swap_marker_path(&db), encode_swap_marker(&staging)).unwrap();

        assert!(recover_interrupted_swap(&db).unwrap());
        assert_eq!(read(&db), "new");
        assert!(
            !wal_path(&db).exists(),
            "the old WAL must not meet the new database"
        );
        assert_eq!(read(&wal_path(&prev)), "old-wal");
        assert!(!swap_marker_path(&db).exists());
    }

    #[test]
    fn a_completed_swap_leaves_no_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let staging = tmp.path().join("staging.duckdb");
        std::fs::write(&db, "old").unwrap();
        std::fs::write(wal_path(&db), "old-wal").unwrap();
        std::fs::write(&staging, "new").unwrap();
        replace_db_file_resilient(&staging, &db).unwrap();
        assert!(!swap_marker_path(&db).exists());
        let missing = tmp.path().join("missing.duckdb");
        std::fs::write(wal_path(&db), "new-wal").unwrap();
        replace_db_file_resilient(&missing, &db).unwrap_err();
        assert!(
            !swap_marker_path(&db).exists(),
            "a failed swap that restored its WAL"
        );
        assert_eq!(read(&wal_path(&db)), "new-wal");
    }

    #[test]
    fn an_unreadable_swap_marker_stops_recovery_instead_of_dropping_the_wal() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let prev = last_good_db_path(&db);
        std::fs::write(&db, "old").unwrap();
        std::fs::write(&prev, "old").unwrap();
        std::fs::write(wal_path(&prev), "old-wal").unwrap();
        // A marker that exists but cannot be read as a file.
        std::fs::create_dir(swap_marker_path(&db)).unwrap();

        let err = recover_interrupted_swap(&db).unwrap_err();
        assert!(format!("{err:#}").contains("swap marker"), "{err:#}");
        let staging = tmp.path().join("staging.duckdb");
        std::fs::write(&staging, "new").unwrap();
        replace_db_file_resilient(&staging, &db).unwrap_err();
        assert_eq!(
            read(&wal_path(&prev)),
            "old-wal",
            "the moved WAL is never deleted"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_interrupted_swap_under_a_non_utf8_directory_gives_the_wal_back() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(std::ffi::OsStr::from_bytes(b"store-\xff"));
        std::fs::create_dir(&dir).unwrap();
        let db = dir.join("agentgraph.duckdb");
        let staging = dir.join("staging.duckdb");
        let prev = last_good_db_path(&db);
        assert!(prev.starts_with(&dir) && wal_path(&db).starts_with(&dir));
        std::fs::write(&db, "old").unwrap();
        std::fs::write(&prev, "old").unwrap();
        std::fs::write(wal_path(&prev), "old-wal").unwrap();
        std::fs::write(&staging, "new").unwrap();
        std::fs::write(swap_marker_path(&db), encode_swap_marker(&staging)).unwrap();

        assert!(recover_interrupted_swap(&db).unwrap());
        assert_eq!(read(&wal_path(&db)), "old-wal");
        assert!(!staging.exists());
        assert!(!swap_marker_path(&db).exists());
    }

    #[test]
    fn swap_markers_round_trip_the_staging_path() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp
            .path()
            .join("dir with spaces")
            .join("st\u{e9}ging.duckdb");
        assert_eq!(decode_swap_marker(&encode_swap_marker(&staging)), staging);
    }

    #[test]
    fn concurrent_recoveries_restore_a_legacy_backup_once() {
        for _ in 0..10 {
            let tmp = tempfile::tempdir().unwrap();
            let db = tmp.path().join("agentgraph.duckdb");
            let backup = tmp.path().join(".agentgraph.bak-1-1.duckdb");
            std::fs::write(&backup, "backup").unwrap();
            std::fs::write(wal_path(&backup), "backup-wal").unwrap();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let (db, barrier) = (db.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        recover_missing_db(&db)
                    })
                })
                .collect();
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let restored = results
                .iter()
                .map(|r| r.as_ref().expect("neither recovery fails"))
                .filter(|r| r.is_some())
                .count();
            assert_eq!(restored, 1);
            assert_eq!(read(&db), "backup");
            assert_eq!(read(&wal_path(&db)), "backup-wal");
        }
    }

    #[test]
    fn a_swap_over_a_missing_db_keeps_the_last_good_copys_wal() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let staging = tmp.path().join("staging.duckdb");
        let prev = last_good_db_path(&db);
        std::fs::write(&prev, "old").unwrap();
        std::fs::write(wal_path(&prev), "old-wal").unwrap();
        std::fs::write(wal_path(&db), "orphan-wal").unwrap();
        std::fs::write(&staging, "new").unwrap();

        replace_db_file_resilient(&staging, &db).unwrap();
        assert_eq!(read(&db), "new");
        assert!(
            !wal_path(&db).exists(),
            "the orphan WAL never meets the new database"
        );
        assert_eq!(read(&prev), "old");
        assert_eq!(read(&wal_path(&prev)), "old-wal");
    }

    #[test]
    fn a_swap_with_no_staging_database_keeps_the_older_last_good_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let prev = last_good_db_path(&db);
        std::fs::write(&db, "live").unwrap();
        std::fs::write(&prev, "older").unwrap();
        std::fs::write(wal_path(&prev), "older-wal").unwrap();

        let err = replace_db_file_resilient(&tmp.path().join("missing.duckdb"), &db).unwrap_err();
        assert!(format!("{err:#}").contains("staging database"), "{err:#}");
        assert_eq!(read(&db), "live");
        assert_eq!(read(&prev), "older");
        assert_eq!(read(&wal_path(&prev)), "older-wal");
    }

    fn lock_held_elsewhere(db: &Path) -> bool {
        // A second handle stands in for another process: the OS lock is per handle.
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(writer_lock_path(db))
            .unwrap();
        match other.try_lock() {
            Ok(()) => false,
            Err(std::fs::TryLockError::WouldBlock) => true,
            Err(std::fs::TryLockError::Error(err)) => panic!("{err}"),
        }
    }

    #[test]
    fn the_writer_lock_nests_on_one_thread_and_is_released_by_the_last_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let outer = DbWriterLockGuard::acquire(&db).unwrap();
        let inner = DbWriterLockGuard::acquire(&db).unwrap();
        drop(inner);
        assert!(lock_held_elsewhere(&db), "the outer guard still holds it");
        assert!(
            legacy_writer_lock_path(&db).is_file(),
            "releases before the OS lock see it claimed"
        );
        drop(outer);
        assert!(!lock_held_elsewhere(&db));
        assert!(
            writer_lock_path(&db).is_file(),
            "the OS lock file is never deleted"
        );
        assert!(
            !legacy_writer_lock_path(&db).exists(),
            "the legacy lock file is released"
        );
    }

    #[test]
    fn a_held_writer_lock_is_never_broken_by_age() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let lock = writer_lock_path(&db);
        let other = std::fs::File::create(&lock).unwrap();
        other.lock().unwrap();
        let long_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
        other.set_modified(long_ago).unwrap();

        let err = DbWriterLockGuard::acquire_waiting(&db, Duration::from_millis(100)).unwrap_err();
        assert!(
            format!("{err:#}").contains("another agent-graph process"),
            "{err:#}"
        );
        drop(other);
        DbWriterLockGuard::acquire_waiting(&db, Duration::from_millis(100)).unwrap();
    }

    #[test]
    fn a_lock_file_left_by_a_crashed_writer_does_not_block() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        // What the age-based lock left behind when its writer crashed: no process holds it,
        // and that release would have broken it at this age too.
        let legacy = legacy_writer_lock_path(&db);
        let file = std::fs::File::create(&legacy).unwrap();
        file.set_modified(std::time::SystemTime::now() - LEGACY_LOCK_STALE * 2)
            .unwrap();
        drop(file);
        DbWriterLockGuard::acquire_waiting(&db, Duration::from_millis(100)).unwrap();
    }

    #[test]
    fn a_writer_from_a_release_before_the_os_lock_is_waited_for() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        // An older release holds its lock by owning this file, and takes no OS lock.
        std::fs::write(legacy_writer_lock_path(&db), "pid=4242\n").unwrap();
        let err = DbWriterLockGuard::acquire_waiting(&db, Duration::from_millis(100)).unwrap_err();
        assert!(
            format!("{err:#}").contains("older agent-graph process"),
            "{err:#}"
        );
        assert!(
            !lock_held_elsewhere(&db),
            "a writer that gave up releases the OS lock"
        );

        // That release deletes its file when it finishes.
        std::fs::remove_file(legacy_writer_lock_path(&db)).unwrap();
        DbWriterLockGuard::acquire_waiting(&db, Duration::from_millis(100)).unwrap();
    }

    #[test]
    fn backing_up_a_db_copies_its_wal_and_drops_a_stale_one() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let backup = tmp.path().join("backup.duckdb");
        std::fs::write(&db, "db-1").unwrap();
        std::fs::write(wal_path(&db), "wal-1").unwrap();
        backup_db_with_wal(&db, &backup).unwrap();
        assert_eq!(read(&backup), "db-1");
        assert_eq!(read(&wal_path(&backup)), "wal-1");

        // Checkpointed since: no WAL now, so the old backup's WAL must not stay beside it.
        std::fs::write(&db, "db-2").unwrap();
        std::fs::remove_file(wal_path(&db)).unwrap();
        backup_db_with_wal(&db, &backup).unwrap();
        assert_eq!(read(&backup), "db-2");
        assert!(!wal_path(&backup).exists());
    }

    #[test]
    fn another_thread_waits_for_the_writer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let held = DbWriterLockGuard::acquire(&db).unwrap();
        let other_db = db.clone();
        let blocked = std::thread::spawn(move || {
            DbWriterLockGuard::acquire_waiting(&other_db, Duration::from_millis(100)).map(drop)
        })
        .join()
        .unwrap();
        assert!(
            blocked.is_err(),
            "a guard on one thread does not admit another"
        );
        drop(held);
        let other_db = db.clone();
        std::thread::spawn(move || DbWriterLockGuard::acquire(&other_db).map(drop))
            .join()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn writes_outside_extract_take_the_writer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let other = std::fs::File::create(writer_lock_path(&db)).unwrap();
        other.lock().unwrap();
        // Bounded by the default wait: a write that skipped the lock would succeed at once.
        let started = Instant::now();
        let err = write_store_meta(&db, &BTreeMap::from([("k".to_string(), "v".to_string())]))
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("another agent-graph process"),
            "{err:#}"
        );
        assert!(started.elapsed() >= WRITER_LOCK_WAIT);
        assert!(!db.exists(), "nothing was written");
    }

    #[test]
    fn a_release_before_the_os_lock_cannot_claim_a_held_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let held = DbWriterLockGuard::acquire(&db).unwrap();
        // What such a release does to take the lock.
        let err = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(legacy_writer_lock_path(&db))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(
            legacy_writer_active(&db),
            "fresh, so it is not broken by age"
        );
        drop(held);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(legacy_writer_lock_path(&db))
            .unwrap();
    }

    #[test]
    fn backing_up_a_db_waits_for_the_writer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        std::fs::write(&db, "db").unwrap();
        let other = std::fs::File::create(writer_lock_path(&db)).unwrap();
        other.lock().unwrap();
        let backup = tmp.path().join("backup.duckdb");
        let err = backup_db_with_wal(&db, &backup).unwrap_err();
        assert!(
            format!("{err:#}").contains("another agent-graph process"),
            "{err:#}"
        );
        assert!(!backup.exists(), "nothing was copied");
    }

    #[test]
    fn a_legacy_lock_file_left_by_a_crashed_os_lock_holder_does_not_block() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        // Fresh, so an older release's file would still count as live; but this one names an
        // OS-lock holder, and no process holds the OS lock.
        std::fs::write(
            legacy_writer_lock_path(&db),
            format!("pid=4242\n{LEGACY_LOCK_OS_HOLDER}\n"),
        )
        .unwrap();
        DbWriterLockGuard::acquire_waiting(&db, Duration::from_millis(100)).unwrap();
    }

    #[test]
    fn a_failed_backup_leaves_the_previous_one_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let backup = tmp.path().join("backup.duckdb");
        std::fs::write(&backup, "old").unwrap();
        std::fs::write(wal_path(&backup), "old-wal").unwrap();
        std::fs::write(&db, "new").unwrap();
        std::fs::write(wal_path(&db), "new-wal").unwrap();
        // The WAL copy cannot be written.
        std::fs::create_dir(wal_path(&with_suffix(&backup, ".partial"))).unwrap();

        backup_db_with_wal(&db, &backup).unwrap_err();
        assert_eq!(read(&backup), "old");
        assert_eq!(read(&wal_path(&backup)), "old-wal");
        assert!(
            !with_suffix(&backup, ".partial").exists(),
            "the staged copy is removed"
        );
    }

    #[test]
    fn a_backup_never_pairs_a_new_db_with_an_old_wal() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let backup = tmp.path().join("backup.duckdb");
        std::fs::write(&backup, "old").unwrap();
        std::fs::write(wal_path(&backup), "old-wal").unwrap();
        // The old backup's WAL cannot be moved aside.
        let aside = with_suffix(&wal_path(&backup), ".old");
        std::fs::create_dir(&aside).unwrap();
        std::fs::write(aside.join("pinned"), "x").unwrap();
        std::fs::write(&db, "new").unwrap();

        backup_db_with_wal(&db, &backup).unwrap_err();
        assert_eq!(
            read(&backup),
            "old",
            "the database was not replaced beside the old WAL"
        );
        assert_eq!(read(&wal_path(&backup)), "old-wal");
        assert!(
            !with_suffix(&backup, ".partial").exists(),
            "the staged copy is removed"
        );
    }

    #[test]
    fn a_failed_replacement_keeps_the_old_backup_wal() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let backup = tmp.path().join("backup.duckdb");
        // The old backup cannot be replaced, but its WAL could be removed.
        std::fs::create_dir(&backup).unwrap();
        std::fs::write(backup.join("pinned"), "x").unwrap();
        std::fs::write(wal_path(&backup), "old-wal").unwrap();
        std::fs::write(&db, "new").unwrap();
        std::fs::write(wal_path(&db), "new-wal").unwrap();

        backup_db_with_wal(&db, &backup).unwrap_err();
        assert_eq!(
            read(&wal_path(&backup)),
            "old-wal",
            "the old WAL is back in place"
        );
        assert!(!with_suffix(&wal_path(&backup), ".old").exists());
        assert!(
            !with_suffix(&backup, ".partial").exists(),
            "the staged copy is removed"
        );
    }

    #[test]
    fn a_staged_wal_left_by_an_interrupted_backup_is_not_used() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let backup = tmp.path().join("backup.duckdb");
        std::fs::write(wal_path(&with_suffix(&backup, ".partial")), "stale-wal").unwrap();
        std::fs::write(&db, "db").unwrap();

        backup_db_with_wal(&db, &backup).unwrap();
        assert_eq!(read(&backup), "db");
        assert!(!wal_path(&backup).exists(), "the database had no WAL");
    }

    #[test]
    fn a_backup_over_the_database_itself_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        std::fs::write(&db, "live").unwrap();
        std::fs::write(wal_path(&db), "live-wal").unwrap();
        let err = backup_db_with_wal(&db, &db).unwrap_err();
        assert!(format!("{err:#}").contains("database itself"), "{err:#}");
        let same = tmp.path().join(".").join("agentgraph.duckdb");
        backup_db_with_wal(&db, &same).unwrap_err();
        assert_eq!(read(&db), "live");
        assert_eq!(read(&wal_path(&db)), "live-wal");
    }

    #[test]
    fn a_backup_over_the_database_wal_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        std::fs::write(&db, "live").unwrap();
        // Refused before a WAL exists too: a backup there would be read as the WAL.
        let err = backup_db_with_wal(&db, &wal_path(&db)).unwrap_err();
        assert!(format!("{err:#}").contains("or its WAL"), "{err:#}");
        assert!(!wal_path(&db).exists());

        std::fs::write(wal_path(&db), "live-wal").unwrap();
        backup_db_with_wal(&db, &wal_path(&db)).unwrap_err();
        assert_eq!(read(&db), "live");
        assert_eq!(read(&wal_path(&db)), "live-wal");
        assert!(!wal_path(&wal_path(&db)).exists());
    }

    #[test]
    fn incremental_loader_leaves_the_db_to_readers_until_it_loads() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        let session = |sid: &str| Emit {
            sessions: vec![SessionRow {
                session_id: sid.to_string(),
                thread_id: None,
                agent: "codex".to_string(),
                source_path: format!("/tmp/{sid}.jsonl"),
                title: None,
                started_at: None,
                ended_at: None,
                project: None,
                project_key: None,
                git_branch: None,
                model: Some("gpt-5".to_string()),
                parent_session_id: None,
                is_subagent: false,
                n_steps: 0,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: None,
                source_kind: None,
                workspace_original: None,
            }],
            ..Default::default()
        };
        load_full(&db, &[session("s1")], false).unwrap();

        let mut loader = IncrementalStreamLoader::new(&db, false).unwrap();
        assert!(!loader.is_open());
        // While the refresh parses, a reader opens and queries the database.
        {
            let ro = open_duckdb_readonly_resilient(&db).unwrap();
            let n: i64 = ro
                .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 1);
        }
        let stale: BTreeSet<String> = ["s2".to_string()].into_iter().collect();
        loader.replace_batch(&[session("s2")], &stale).unwrap();
        assert!(loader.is_open());
        let counts = loader.finish(&[], &[]).unwrap();
        assert_eq!(counts.sessions, 2);

        // A loader dropped before it loads leaves the database as it was.
        let loader = IncrementalStreamLoader::new(&db, false).unwrap();
        drop(loader);
        let ro = open_duckdb_readonly_resilient(&db).unwrap();
        let n: i64 = ro
            .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn a_failed_incremental_open_leaves_the_loader_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("agentgraph.duckdb");
        // A database without the graph's tables: the column migration fails.
        drop(Connection::open(&db).unwrap());
        let mut loader = IncrementalStreamLoader::new(&db, false).unwrap();
        let stale: BTreeSet<String> = ["s1".to_string()].into_iter().collect();
        assert!(loader.replace_batch(&[], &stale).is_err());
        assert!(!loader.is_open());
        // A retry opens afresh and fails the same way instead of writing outside a transaction.
        assert!(loader.replace_batch(&[], &stale).is_err());
        assert!(!loader.is_open());
        assert!(loader.finish(&[], &[]).is_err());
    }
}
