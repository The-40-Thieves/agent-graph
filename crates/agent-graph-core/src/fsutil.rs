//! Durable file writes shared by the stores that keep state beside the database.

use anyhow::Context;
use std::io::Write as _;
use std::path::Path;

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Create `dir`, and any missing parent, for state that only its owner may read: on Unix
/// every directory this creates is 0700. A directory that already exists keeps its mode; use
/// [`tighten_private_dir`] for one agent-graph owns outright.
pub fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        if !dir.is_dir() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("creating directory {}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating directory {}", dir.display()))?;
    Ok(())
}

/// Take group and other access away from an existing directory agent-graph owns, such as
/// `~/.agent-graph`: with the directory at 0700 no one else can reach the database, the
/// mirror or anything else inside, whatever mode those files were written with. Does nothing
/// when `dir` is missing, and nothing on Windows, where the profile's ACL already keeps
/// other users out. A symlink is left alone: the directory behind it is one its owner set up
/// and may share on purpose.
pub fn tighten_private_dir(dir: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => meta,
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!("reading {}", dir.display())));
            }
        };
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("restricting {} to its owner", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Take group and other access away from an existing file (0600 on Unix). A missing file is
/// not an error. Used for files a library such as DuckDB creates with the process umask. A
/// symlink is followed: the file behind it holds the same data.
pub(crate) fn restrict_file(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!("reading {}", path.display())));
            }
        };
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o700))
                .with_context(|| format!("restricting {} to its owner", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Open `path` for writing, created or emptied, readable by its owner only (0600 on Unix).
/// An existing file is narrowed before it is emptied, since the mode given at open applies
/// only to a file the open creates.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.set_len(0)?;
    Ok(file)
}

/// Make a rename or new file in `dir` survive a power loss. Windows (NTFS) journals directory
/// metadata itself and cannot open a directory as a plain file, so there it does nothing.
pub(crate) fn sync_dir(dir: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("syncing directory {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Replace `path` with `bytes` so that a crash leaves either the old file or the new one,
/// complete: write a temp file beside it, flush it to disk, rename it over `path` (never
/// removing `path` first), then sync the directory.
///
/// The file is readable by its owner only (0600 on Unix): the temp file is created that way
/// and the rename keeps its mode.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = parent_dir(path);
    ensure_private_dir(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating a temp file in {}", parent.display()))?;
    tmp.write_all(bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .with_context(|| format!("writing a temp file for {}", path.display()))?;
    tmp.persist(path).map_err(|e| {
        anyhow::Error::new(e.error).context(format!("replacing {}", path.display()))
    })?;
    sync_dir(parent)
}

/// Keep the current `path` as `backup` before it is replaced. A hard link costs nothing and
/// still holds the old contents after `path` is renamed over; where links are unavailable it
/// copies. A symlink is always copied: a hard link to it would keep the link, not the old
/// contents. Does nothing when `path` does not exist.
pub(crate) fn keep_backup(path: &Path, backup: &Path) -> anyhow::Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let parent = parent_dir(backup);
    let tmp = tempfile::Builder::new()
        .prefix(".bak-")
        .tempfile_in(parent)
        .with_context(|| format!("creating a temp file in {}", parent.display()))?
        .into_temp_path();
    std::fs::remove_file(&tmp).ok();
    if path.is_symlink() || std::fs::hard_link(path, &tmp).is_err() {
        match std::fs::copy(path, &tmp) {
            Ok(_) => {}
            // `path` went away after the check: there is nothing to keep.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && !path.exists() => {
                return Ok(());
            }
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "copying {} to {}",
                    path.display(),
                    tmp.display()
                )));
            }
        }
    }
    // `rename` replaces an existing backup on every platform (MoveFileExW with
    // MOVEFILE_REPLACE_EXISTING on Windows).
    std::fs::rename(&tmp, backup).with_context(|| format!("replacing {}", backup.display()))?;
    tmp.keep().ok();
    sync_dir(parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn state_dirs_and_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let nested = out.join("mirror");
        ensure_private_dir(&nested).unwrap();
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&nested), 0o700);

        let written = out.join("manifest.json");
        write_atomic(&written, b"{}").unwrap();
        assert_eq!(mode(&written), 0o600);
        let created = out.join("payload");
        create_private_file(&created).unwrap();
        assert_eq!(mode(&created), 0o600);
        // A loose file already at the path is narrowed before it is reused.
        std::fs::write(&created, b"old").unwrap();
        std::fs::set_permissions(&created, std::fs::Permissions::from_mode(0o644)).unwrap();
        create_private_file(&created).unwrap();
        assert_eq!(mode(&created), 0o600);
        assert_eq!(std::fs::metadata(&created).unwrap().len(), 0);

        // A loose file and an existing loose directory are tightened; a missing one is fine.
        let loose = out.join("agentgraph.duckdb");
        std::fs::write(&loose, b"").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        restrict_file(&loose).unwrap();
        assert_eq!(mode(&loose), 0o600);
        restrict_file(&out.join("absent.wal")).unwrap();
        // A symlinked file is narrowed through the link.
        let target = out.join("target.duckdb");
        std::fs::write(&target, b"").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = out.join("link.duckdb");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        restrict_file(&link).unwrap();
        assert_eq!(mode(&target), 0o600);

        let shared = tmp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&shared).unwrap();
        assert_eq!(mode(&shared), 0o755, "an existing directory keeps its mode");
        // A symlink to a shared directory is left alone.
        let linked = tmp.path().join("linked");
        std::os::unix::fs::symlink(&shared, &linked).unwrap();
        tighten_private_dir(&linked).unwrap();
        assert_eq!(mode(&shared), 0o755);
        tighten_private_dir(&shared).unwrap();
        assert_eq!(mode(&shared), 0o700);
        tighten_private_dir(&tmp.path().join("absent")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_file_is_backed_up_by_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target.json");
        let path = tmp.path().join("index.json");
        let backup = tmp.path().join("index.json.bak");
        std::fs::write(&target, "old").unwrap();
        std::os::unix::fs::symlink("target.json", &path).unwrap();

        keep_backup(&path, &backup).unwrap();
        std::fs::write(&target, "new").unwrap();
        assert!(
            !backup.is_symlink(),
            "the backup holds the contents, not the link"
        );
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "old");
    }

    #[test]
    fn a_missing_file_leaves_no_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let backup = tmp.path().join("index.json.bak");
        keep_backup(&tmp.path().join("index.json"), &backup).unwrap();
        assert!(!backup.exists());
    }
}
