//! Durable file writes shared by the stores that keep state beside the database.

use anyhow::Context;
use std::io::Write as _;
use std::path::Path;

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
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
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = parent_dir(path);
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating directory {}", parent.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating a temp file in {}", parent.display()))?;
    tmp.write_all(bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .with_context(|| format!("writing a temp file for {}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| anyhow::Error::new(e.error).context(format!("replacing {}", path.display())))?;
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
                return Err(anyhow::Error::new(err)
                    .context(format!("copying {} to {}", path.display(), tmp.display())));
            }
        }
    }
    // `rename` replaces an existing backup on every platform (MoveFileExW with
    // MOVEFILE_REPLACE_EXISTING on Windows).
    std::fs::rename(&tmp, backup)
        .with_context(|| format!("replacing {}", backup.display()))?;
    tmp.keep().ok();
    sync_dir(parent)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!backup.is_symlink(), "the backup holds the contents, not the link");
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
