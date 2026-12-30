//! A temporary directory that can hold a case.
//!
//! A load leaves each source's folder (`<case>.data/src_<id>`) sealed against
//! writes, and a folder that cannot be written cannot be emptied: a plain
//! `tempfile::TempDir` fails to remove it, says nothing, and leaves the case.

use std::ops::Deref;
use std::path::Path;

/// `tempfile::TempDir`, which also removes the cases in it. A struct that
/// holds a case and one of these names the case first: fields are dropped in
/// order, and the case must be closed before its folder goes.
#[derive(Debug)]
pub struct TempDir(tempfile::TempDir);

/// A new directory in the system's temporary folder.
pub fn tempdir() -> std::io::Result<TempDir> {
    tempfile::tempdir().map(TempDir)
}

impl Deref for TempDir {
    type Target = tempfile::TempDir;

    fn deref(&self) -> &tempfile::TempDir {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // The inner one removes the directory next. What stays sealed here
        // stays on the disk, as without this.
        let _ = unseal_below(self.0.path());
    }
}

/// Make every `*.data/src_*` folder under `dir` writable. A symlink is never
/// followed: what it names is not the test's.
fn unseal_below(dir: &Path) -> std::io::Result<()> {
    let in_data = dir.extension().is_some_and(|e| e == "data");
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        // The entry's own type: a symlink is no directory here.
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let is_source = entry.file_name().to_string_lossy().starts_with("src_");
        if in_data && is_source {
            unseal(&entry.path())?;
        } else {
            unseal_below(&entry.path())?;
        }
    }
    Ok(())
}

/// On Unix a file goes with the right to write its folder.
#[cfg(unix)]
fn unseal(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = std::fs::metadata(folder)?.permissions();
    permissions.set_mode(permissions.mode() | 0o700);
    std::fs::set_permissions(folder, permissions)
}

/// On Windows a read-only file refuses its own removal.
#[cfg(not(unix))]
fn unseal(folder: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let mut permissions = entry.metadata()?.permissions();
        // It clears the read-only attribute and nothing else here; the lint
        // is about Unix, where it would let everyone write.
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(entry.path(), permissions)?;
    }
    Ok(())
}
