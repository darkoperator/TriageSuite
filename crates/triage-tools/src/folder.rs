//! The per-user folder the tools are installed in:
//! `<tool>/<version>/` as shipped, and `installed.json` naming the current one.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::{Os, Platform, Tool, ToolsError};

const INSTALLED: &str = "installed.json";
/// The next `installed.json`, complete, waiting to be renamed into place.
const UNPUBLISHED: &str = "installed.json.tmp";
/// The [`Replacement`] in progress.
const JOURNAL: &str = "replacing.json";
const LOCK: &str = ".lock";
const STAGING: &str = ".staging-";
/// A version set aside while a reinstall of the same version takes its place,
/// or a version's rules while others do.
const REPLACED: &str = ".replaced-";
/// A complete copy of a version's rules while a tool changes them. As long as
/// it is there, the change has not succeeded.
const BACKUP: &str = ".backup-";

const LOCK_WAIT: Duration = Duration::from_secs(10);
const LOCK_POLL: Duration = Duration::from_millis(50);
/// How long another process may take to remove the folder.
const REMOVAL_WAIT: Duration = Duration::from_secs(1);
const STALE_STAGING: Duration = Duration::from_secs(60 * 60);

/// Where the tools live: `TRIAGE_TOOLS_DIR`, or the user's data folder.
pub fn tools_dir() -> Result<PathBuf, ToolsError> {
    match std::env::var_os("TRIAGE_TOOLS_DIR") {
        Some(dir) if !dir.is_empty() => Ok(dir.into()),
        _ => tools_dir_from(Platform::current().os, |name| std::env::var_os(name)),
    }
}

fn tools_dir_from(os: Os, var: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, ToolsError> {
    let folder = |name| {
        var(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or(ToolsError::NoHome)
    };
    Ok(match os {
        Os::Windows => folder("LOCALAPPDATA")?.join("TriageSuite").join("tools"),
        Os::Macos => folder("HOME")?.join("Library/Application Support/TriageSuite/tools"),
        Os::Linux | Os::Other => match folder("XDG_DATA_HOME") {
            // The XDG specification says to ignore a relative path.
            Ok(data) if data.is_absolute() => data,
            _ => folder("HOME")?.join(".local/share"),
        }
        .join("triagesuite/tools"),
    })
}

/// The contents of `installed.json`: the current install of each tool, by
/// [`Tool::key`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed {
    pub tools: BTreeMap<String, InstalledTool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledTool {
    pub version: String,
    /// Relative to the tools folder.
    pub bin: PathBuf,
    /// The release zip's name.
    pub asset: String,
    pub source: Source,
    /// Of the zip, in hex.
    pub sha256: String,
    pub installed_utc: String,
    /// The version kept beside this one, if any.
    pub previous: Option<String>,
}

/// Where an install came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Github { url: String },
    Zip { file_name: String },
}

/// The tools folder. It need not exist until something is installed.
#[derive(Debug)]
pub struct Folder {
    dir: PathBuf,
}

impl Folder {
    /// Opens the folder, tidying up after an install that was killed. A folder
    /// that cannot be tidied (read-only, or in use) still opens.
    pub fn open(dir: impl AsRef<Path>) -> Result<Folder, ToolsError> {
        let dir = dir.as_ref();
        // Tools run with another working directory, so a relative path would
        // stop meaning the same place.
        let dir = std::path::absolute(dir).map_err(ToolsError::io(dir))?;
        let folder = Folder { dir };
        folder.clear_leftovers(STALE_STAGING);
        Ok(folder)
    }

    /// The folder's absolute path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn installed(&self) -> Result<Installed, ToolsError> {
        let path = self.dir.join(INSTALLED);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Installed::default()),
            Err(e) => return Err(ToolsError::io(path)(e)),
        };
        serde_json::from_slice(&bytes).map_err(|e| ToolsError::DamagedRecord {
            path,
            message: e.to_string(),
        })
    }

    /// [`Folder::installed`], where a damaged record counts as empty if it is
    /// to be repaired, which the next commit then does.
    pub(crate) fn installed_or_repair(&self, repair: bool) -> Result<Installed, ToolsError> {
        match self.installed() {
            Err(ToolsError::DamagedRecord { .. }) if repair => Ok(Installed::default()),
            installed => installed,
        }
    }

    /// Keeps other installs out until the lock is dropped. Hold it from before
    /// [`Folder::stage`] until after [`Staging::commit`].
    pub fn lock(&self) -> Result<FolderLock, ToolsError> {
        self.lock_with_timeout(LOCK_WAIT)
    }

    fn lock_with_timeout(&self, timeout: Duration) -> Result<FolderLock, ToolsError> {
        let path = self.dir.join(LOCK);
        let started = Instant::now();
        loop {
            match self.try_lock(&path) {
                Ok(Some(lock)) => return Ok(lock),
                Ok(None) if started.elapsed() < timeout => {}
                Ok(None) => return Err(ToolsError::Busy),
                Err(e) if may_be_removal(&e) && started.elapsed() < timeout.min(REMOVAL_WAIT) => {}
                Err(e) => return Err(e),
            }
            std::thread::sleep(LOCK_POLL);
        }
    }

    /// `None` when another process has the lock, or has just removed the
    /// folder again ([`Folder::remove_new`]).
    fn try_lock(&self, path: &Path) -> Result<Option<FolderLock>, ToolsError> {
        fs::create_dir_all(&self.dir).map_err(ToolsError::io(&self.dir))?;
        let file = match File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ToolsError::io(path)(e)),
        };
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) => return Err(ToolsError::io(path)(e)),
        }
        // A lock on a file that was removed meanwhile keeps nobody out: others
        // would lock the new one.
        let locked = file
            .try_clone()
            .and_then(same_file::Handle::from_file)
            .map_err(ToolsError::io(path))?;
        match same_file::Handle::from_path(path) {
            Ok(there) if there == locked => Ok(Some(FolderLock { file })),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ToolsError::io(path)(e)),
        }
    }

    /// What an install would add that is not there yet, besides versions: the
    /// tools' folders, the lock file, this folder and its parents. Innermost
    /// first.
    pub(crate) fn missing(&self) -> Vec<PathBuf> {
        [Tool::Hayabusa, Tool::Takajo]
            .iter()
            .map(|tool| self.dir.join(tool.key()))
            .chain([self.dir.join(LOCK)])
            .chain(self.dir.ancestors().map(Path::to_path_buf))
            .filter(|path| !path.exists())
            .collect()
    }

    /// Removes what is there now of `missing`, after an install that failed.
    /// Folders that hold something stay. Best effort, and never during an
    /// install; the caller must have let go of its own lock.
    pub(crate) fn remove_new(&self, missing: &[PathBuf]) {
        // Taking the lock would create the folder.
        if missing.is_empty() || !self.dir.exists() {
            return;
        }
        let Ok(_lock) = self.lock_with_timeout(Duration::ZERO) else {
            return;
        };
        for path in missing {
            let _ = if path.ends_with(LOCK) {
                fs::remove_file(path)
            } else {
                fs::remove_dir(path)
            };
        }
    }

    /// An empty folder to unpack a version of `tool` into.
    pub fn stage(&self, tool: Tool) -> Result<Staging, ToolsError> {
        let tool_dir = self.dir.join(tool.key());
        fs::create_dir_all(&tool_dir).map_err(ToolsError::io(&tool_dir))?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(STAGING);
        // tempfile makes private folders; this one becomes the installed
        // version, which a shared tools folder has to let others read.
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o755));
        let staged = builder
            .tempdir_in(&tool_dir)
            .map_err(ToolsError::io(&tool_dir))?;
        Ok(Staging {
            folder: Folder {
                dir: self.dir.clone(),
            },
            tool,
            tool_dir,
            staged,
            repair: false,
        })
    }

    /// Finishes what a killed install left: an incomplete reinstall or change
    /// of the rules is undone, and staging folders older than `stale_after` go. Best effort, and never
    /// during an install.
    fn clear_leftovers(&self, stale_after: Duration) {
        let leftovers: Vec<PathBuf> = [Tool::Hayabusa, Tool::Takajo]
            .iter()
            .flat_map(|tool| subfolders(&self.dir.join(tool.key())))
            .flat_map(|(name, path)| {
                let within = subfolders(&path);
                std::iter::once((name, path)).chain(within)
            })
            .filter(|(name, path)| {
                name.starts_with(REPLACED)
                    || name.starts_with(BACKUP)
                    || (name.starts_with(STAGING) && older_than(path, stale_after))
            })
            .map(|(_, path)| path)
            .collect();
        // Looking must not write, so the lock file waits for a reason.
        if leftovers.is_empty() && !self.dir.join(JOURNAL).exists() {
            return;
        }
        let Ok(_lock) = self.lock_with_timeout(Duration::ZERO) else {
            return;
        };
        // A set-aside version may be the only good copy until this succeeds.
        if self.settle_replacement().is_err() {
            return;
        }
        for path in leftovers {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let _ = if let Some(target) = name.strip_prefix(REPLACED) {
                settle_aside(&path, &path.with_file_name(target))
            } else if let Some(target) = name.strip_prefix(BACKUP) {
                restore_backup(&path.with_file_name(target))
            } else {
                fs::remove_dir_all(&path).map_err(ToolsError::io(&path))
            };
        }
    }

    /// Undoes a reinstall that was interrupted before `installed.json` named
    /// it, and forgets one that was interrupted after.
    ///
    /// The journal is written after the new `installed.json` is complete in
    /// [`UNPUBLISHED`], and publishing renames that away. So while there is a
    /// journal, that file says which side of the switch the install was on.
    fn settle_replacement(&self) -> Result<(), ToolsError> {
        let path = self.dir.join(JOURNAL);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(ToolsError::io(path)(e)),
        };
        let unpublished = self.dir.join(UNPUBLISHED);
        let interrupted = unpublished
            .try_exists()
            .map_err(ToolsError::io(unpublished))?;
        // A journal that does not parse was cut short while being written,
        // which is before anything was moved.
        match serde_json::from_slice::<Replacement>(&bytes) {
            Ok(replacement) if interrupted && replacement.is_valid() => {
                self.undo_replacement(&replacement)
            }
            _ => fs::remove_file(&path).map_err(ToolsError::io(path)),
        }
    }

    /// Puts the version that was set aside back. Safe to repeat: the journal
    /// goes last, and only once the old version is in place.
    fn undo_replacement(&self, replacement: &Replacement) -> Result<(), ToolsError> {
        let (target, aside) = replacement.paths(&self.dir);
        if aside.exists() {
            if target.exists() {
                fs::remove_dir_all(&target).map_err(ToolsError::io(&target))?;
            }
            rename(&aside, &target)?;
        }
        let journal = self.dir.join(JOURNAL);
        fs::remove_file(&journal).map_err(ToolsError::io(journal))
    }
}

/// Moves the folder `from` to `to`, in place of what is there. On an error
/// `to` is as it was, and [`Folder::open`] undoes this if it is killed
/// halfway. `to` is in a version's folder, and the caller holds the lock.
pub(crate) fn replace_folder(from: &Path, to: &Path) -> Result<(), ToolsError> {
    let name = to.file_name().unwrap_or_default().to_string_lossy();
    let aside = to.with_file_name(format!("{REPLACED}{name}"));
    settle_aside(&aside, to)?;
    let replacing = to.exists();
    if replacing {
        rename(to, &aside)?;
    }
    if let Err(e) = rename(from, to) {
        if replacing {
            // If this fails too, the next open does it.
            let _ = rename(&aside, to);
        }
        return Err(e);
    }
    // What cannot be removed now goes with the next open.
    let _ = fs::remove_dir_all(&aside);
    Ok(())
}

/// Lets `change` work on the folder `dir`, and puts it back as it was when
/// that fails. [`Folder::open`] and [`restore_backup`] do so when it is
/// killed. `staging` is an empty one for the copy; `dir` is in a version's
/// folder, and the caller holds the lock and has called [`restore_backup`].
pub(crate) fn change_or_restore(
    staging: &Staging,
    dir: &Path,
    change: impl FnOnce() -> Result<(), ToolsError>,
) -> Result<(), ToolsError> {
    let copy = staging.dir().join("backup");
    copy_folder(dir, &copy)?;
    let backup = backup_of(dir);
    // Renamed once complete, so that a partial copy is never restored; and
    // renamed away before it is deleted, for the same reason.
    rename(&copy, &backup)?;
    change()
        .and_then(|()| rename(&backup, &copy))
        .map_err(|failed| match restore_backup(dir) {
            Ok(()) => failed,
            Err(e) => ToolsError::NotRecognised(format!(
                "{failed}; what was there before could not be put back yet ({e}), which is tried again next time"
            )),
        })
}

/// Puts back the copy of `dir` that a change which did not succeed left, if
/// there is one. Safe to repeat after an interruption.
pub(crate) fn restore_backup(dir: &Path) -> Result<(), ToolsError> {
    let backup = backup_of(dir);
    if backup.exists() {
        replace_folder(&backup, dir)?;
    }
    Ok(())
}

fn backup_of(dir: &Path) -> PathBuf {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    dir.with_file_name(format!("{BACKUP}{name}"))
}

/// Copies the folder `from` to the new folder `to`, with times and
/// permissions. A link in it is an error: a copy of what it leads to would
/// not be the same.
fn copy_folder(from: &Path, to: &Path) -> Result<(), ToolsError> {
    fs::create_dir(to).map_err(ToolsError::io(to))?;
    for entry in fs::read_dir(from).map_err(ToolsError::io(from))? {
        let entry = entry.map_err(ToolsError::io(from))?;
        let path = entry.path();
        let target = to.join(entry.file_name());
        let meta = entry.metadata().map_err(ToolsError::io(&path))?;
        if meta.is_dir() {
            copy_folder(&path, &target)?;
        } else if meta.is_file() {
            fs::copy(&path, &target).map_err(ToolsError::io(&path))?;
            // On Windows the copy has it already.
            #[cfg(unix)]
            File::open(&target)
                .and_then(|file| file.set_modified(meta.modified()?))
                .map_err(ToolsError::io(&target))?;
        } else {
            return Err(ToolsError::NotRecognised(format!(
                "{} is a link, so the folder cannot be backed up and was not changed",
                path.display()
            )));
        }
    }
    // Last, so that it cannot get in the way; and always open to its owner,
    // as in `extract`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(from)
            .map_err(ToolsError::io(from))?
            .permissions()
            .mode();
        fs::set_permissions(to, fs::Permissions::from_mode(mode & 0o777 | 0o700))
            .map_err(ToolsError::io(to))?;
    }
    Ok(())
}

/// Ends a replacement of `target` that was interrupted: `aside` is the old
/// folder, which goes back unless the new one made it.
fn settle_aside(aside: &Path, target: &Path) -> Result<(), ToolsError> {
    if !aside.exists() {
        Ok(())
    } else if target.exists() {
        fs::remove_dir_all(aside).map_err(ToolsError::io(aside))
    } else {
        rename(aside, target)
    }
}

/// A reinstall of a version over itself, as the journal records it.
#[derive(Debug, Serialize, Deserialize)]
struct Replacement {
    tool: String,
    version: String,
}

impl Replacement {
    /// Whether its fields name folders of ours, before they are used as paths.
    fn is_valid(&self) -> bool {
        [Tool::Hayabusa, Tool::Takajo]
            .iter()
            .any(|tool| tool.key() == self.tool)
            && check_version(&self.version).is_ok()
    }

    /// Where the version belongs, and where the old copy is set aside.
    fn paths(&self, tools_dir: &Path) -> (PathBuf, PathBuf) {
        let tool_dir = tools_dir.join(&self.tool);
        (
            tool_dir.join(&self.version),
            tool_dir.join(format!("{REPLACED}{}", self.version)),
        )
    }
}

/// Writes `value` to `path` and to the disk.
fn write_json(path: &Path, value: &impl Serialize) -> Result<(), ToolsError> {
    let mut json = serde_json::to_vec_pretty(value).map_err(|e| ToolsError::BadJson {
        origin: path.display().to_string(),
        message: e.to_string(),
    })?;
    json.push(b'\n');
    File::create(path)
        .and_then(|mut file| {
            file.write_all(&json)?;
            file.sync_all()
        })
        .map_err(ToolsError::io(path))
}

/// Holds the tools folder; dropping it, or the process ending, releases it.
#[derive(Debug)]
pub struct FolderLock {
    file: File,
}

impl Drop for FolderLock {
    fn drop(&mut self) {
        // Closing the file is not enough: on Unix a process that another
        // thread is just starting still has it open.
        let _ = self.file.unlock();
    }
}

/// The points in a commit where an interruption leaves a different state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The version being replaced was moved out of the way.
    SetAside,
    /// The new version is in place, but `installed.json` is still the old one.
    Promoted,
    /// `installed.json` names the new version; the journal is still there.
    Published,
}

/// A version being unpacked. Dropping it uncommitted removes it.
#[derive(Debug)]
pub struct Staging {
    folder: Folder,
    tool: Tool,
    tool_dir: PathBuf,
    staged: TempDir,
    repair: bool,
}

impl Staging {
    /// The folder to unpack into. It becomes `<tool>/<version>/`.
    pub fn dir(&self) -> &Path {
        self.staged.path()
    }

    /// Lets the commit write a new `installed.json` in place of a damaged one.
    pub(crate) fn repairing(mut self, repair: bool) -> Self {
        self.repair = repair;
        self
    }

    /// Makes this the current version and removes all but it and the one
    /// before. If no version was recorded, those that are there stay. On an
    /// error the version that was current still is.
    ///
    /// `version` and `previous` in `record` are filled in here.
    pub fn commit(self, version: &str, record: InstalledTool) -> Result<(), ToolsError> {
        self.commit_with(version, record, |_| {})
    }

    /// [`Staging::commit`], calling `reached` after each step so that a test
    /// can look at what an interruption there would leave.
    fn commit_with(
        self,
        version: &str,
        mut record: InstalledTool,
        mut reached: impl FnMut(Step),
    ) -> Result<(), ToolsError> {
        check_version(version)?;
        self.folder.settle_replacement()?;
        let mut installed = self.folder.installed_or_repair(self.repair)?;
        let recorded = installed.tools.get(self.tool.key());
        // Without a record, a folder here may be a version that one now lost
        // named, so none is removed.
        let prune = recorded.is_some();
        let previous = recorded
            .and_then(|current| {
                if current.version == version {
                    current.previous.clone()
                } else {
                    Some(current.version.clone())
                }
            })
            .filter(|previous| self.tool_dir.join(previous).is_dir());
        record.version = version.to_string();
        record.previous.clone_from(&previous);
        installed.tools.insert(self.tool.key().to_string(), record);

        let replacement = Replacement {
            tool: self.tool.key().to_string(),
            version: version.to_string(),
        };
        let (target, aside) = replacement.paths(&self.folder.dir);
        let replacing = target.exists();
        if replacing && aside.exists() {
            fs::remove_dir_all(&aside).map_err(ToolsError::io(&aside))?;
        }

        // The order matters to `settle_replacement`.
        let unpublished = self.folder.dir.join(UNPUBLISHED);
        let journal = self.folder.dir.join(JOURNAL);
        write_json(&unpublished, &installed)?;
        let mut switch = || {
            if replacing {
                write_json(&journal, &replacement)?;
                rename(&target, &aside)?;
                reached(Step::SetAside);
            }
            rename(self.dir(), &target)?;
            reached(Step::Promoted);
            rename(&unpublished, &self.folder.dir.join(INSTALLED))
        };
        if let Err(e) = switch() {
            // If this fails too, the journal lets the next open finish it.
            let undone = if replacing {
                self.folder.undo_replacement(&replacement).is_ok()
            } else {
                let _ = fs::remove_dir_all(&target);
                true
            };
            if undone {
                let _ = fs::remove_file(&unpublished);
            }
            return Err(e);
        }
        reached(Step::Published);

        // The switch is done. A journal left here is seen to be finished.
        if replacing {
            let _ = fs::remove_file(&journal);
        }
        // A folder that cannot be removed now (a tool
        // still running from it) goes with the next install.
        for (name, path) in subfolders(&self.tool_dir) {
            let keep = name == version
                || Some(&name) == previous.as_ref()
                || (name.starts_with('.') && path != aside);
            if !keep && (prune || path == aside) {
                let _ = fs::remove_dir_all(path);
            }
        }
        Ok(())
    }
}

/// A version names a folder, and comes from a release tag or a zip.
fn check_version(version: &str) -> Result<(), ToolsError> {
    let plain = version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b));
    // Windows drops a trailing dot, so "1.0." would be the folder "1.0".
    if plain && !version.is_empty() && !version.starts_with('.') && !version.ends_with('.') {
        Ok(())
    } else {
        Err(ToolsError::NotRecognised(format!(
            "{version:?} is not a version number"
        )))
    }
}

/// The folders directly in `dir` (links excluded); none when it is unreadable.
fn subfolders(dir: &Path) -> Vec<(String, PathBuf)> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())))
        .collect()
}

fn older_than(path: &Path, age: Duration) -> bool {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .is_ok_and(|modified| modified.elapsed().is_ok_and(|elapsed| elapsed >= age))
}

/// Whether `error` can come from the folder being removed at this moment
/// ([`Folder::remove_new`]): on Windows what is being deleted cannot be
/// opened, nor made again, until it is gone.
fn may_be_removal(error: &ToolsError) -> bool {
    use io::ErrorKind::{AlreadyExists, NotFound, PermissionDenied};
    matches!(error, ToolsError::Io { error, .. }
        if matches!(error.kind(), AlreadyExists | NotFound | PermissionDenied))
}

/// `fs::rename`, waiting out a virus scanner: on Windows one holds freshly
/// written files open for a moment, and that refuses the rename.
fn rename(from: &Path, to: &Path) -> Result<(), ToolsError> {
    let mut tries_left = if cfg!(windows) { 20 } else { 0 };
    loop {
        match fs::rename(from, to) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && tries_left > 0 => {
                tries_left -= 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            done => return done.map_err(ToolsError::io(to)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(tool: Tool, version: &str) -> InstalledTool {
        InstalledTool {
            version: version.to_string(),
            bin: [tool.key(), version, "tool.exe"].iter().collect(),
            asset: format!("{}-{version}-win-x64.zip", tool.key()),
            source: Source::Github {
                url: format!("https://example.com/{version}.zip"),
            },
            sha256: "ab".repeat(32),
            installed_utc: "2026-12-23T10:00:00.0000000Z".to_string(),
            previous: None,
        }
    }

    fn install(folder: &Folder, version: &str, content: &str) -> Result<(), ToolsError> {
        let stage = folder.stage(Tool::Hayabusa)?;
        std::fs::write(stage.dir().join("tool.exe"), content).unwrap();
        stage.commit(version, record(Tool::Hayabusa, version))
    }

    /// Names in the tool's folder, sorted.
    fn entries(folder: &Folder) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder.dir().join("hayabusa"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn binary(folder: &Folder, version: &str) -> String {
        std::fs::read_to_string(folder.dir().join("hayabusa").join(version).join("tool.exe"))
            .unwrap()
    }

    #[test]
    fn installed_json_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        install(&folder, "1.0", "one").unwrap();
        let stage = folder.stage(Tool::Takajo).unwrap();
        let takajo = InstalledTool {
            source: Source::Zip {
                file_name: "takajo (1).zip".to_string(),
            },
            ..record(Tool::Takajo, "2.0")
        };
        stage.commit("2.0", takajo.clone()).unwrap();

        let reopened = Folder::open(tmp.path()).unwrap().installed().unwrap();
        let expected = Installed {
            tools: BTreeMap::from([
                ("hayabusa".to_string(), record(Tool::Hayabusa, "1.0")),
                ("takajo".to_string(), takajo),
            ]),
        };
        assert_eq!(reopened, expected);

        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join("installed.json")).unwrap())
                .unwrap();
        let tools = &json["tools"];
        assert_eq!(
            tools["hayabusa"]["source"]["github"]["url"],
            "https://example.com/1.0.zip"
        );
        assert_eq!(
            tools["takajo"]["source"]["zip"]["file_name"],
            "takajo (1).zip"
        );
    }

    #[test]
    fn a_folder_that_cannot_be_replaced_stays() {
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("rules");
        fs::create_dir(&to).unwrap();
        fs::write(to.join("old.yml"), "").unwrap();
        let result = replace_folder(&tmp.path().join("absent"), &to);
        assert!(matches!(result, Err(ToolsError::Io { .. })), "{result:?}");
        assert!(to.join("old.yml").is_file());
        assert_eq!(subfolders(tmp.path()).len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_with_a_link_is_not_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        let dir = tmp.path().join("rules");
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.join("link")).unwrap();
        let staging = folder.stage(Tool::Hayabusa).unwrap();
        let result = change_or_restore(&staging, &dir, || panic!("must not run"));
        assert!(matches!(result, Err(ToolsError::NotRecognised(_))));
        assert!(!backup_of(&dir).exists());
    }

    #[test]
    fn a_missing_installed_json_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("not there yet");
        let folder = Folder::open(&dir).unwrap();
        assert_eq!(folder.installed().unwrap(), Installed::default());
        assert!(!dir.exists(), "looking must not create the folder");
    }

    #[test]
    fn a_damaged_installed_json_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("installed.json"), "{\"tools\":").unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        let error = folder.installed().unwrap_err();
        assert!(
            matches!(error, ToolsError::DamagedRecord { .. }),
            "{error:?}"
        );
        let message = error.to_string();
        let path = tmp.path().join("installed.json");
        assert!(message.contains(path.to_str().unwrap()), "{message}");
        assert!(message.contains("tools install --force"), "{message}");
        assert!(matches!(
            install(&folder, "1.0", "one"),
            Err(ToolsError::DamagedRecord { .. })
        ));
    }

    #[test]
    fn an_uncommitted_stage_leaves_the_current_version() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        install(&folder, "1.0", "one").unwrap();
        let before = std::fs::read(tmp.path().join("installed.json")).unwrap();

        let stage = folder.stage(Tool::Hayabusa).unwrap();
        std::fs::create_dir(stage.dir().join("rules")).unwrap();
        std::fs::write(stage.dir().join("rules").join("a.yml"), "x").unwrap();
        assert_eq!(entries(&folder).len(), 2);
        drop(stage);

        assert_eq!(entries(&folder), ["1.0"]);
        assert_eq!(binary(&folder, "1.0"), "one");
        assert_eq!(
            std::fs::read(tmp.path().join("installed.json")).unwrap(),
            before
        );
    }

    #[test]
    fn commit_keeps_current_and_previous_only() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        for version in ["1.0", "1.1", "1.2"] {
            install(&folder, version, version).unwrap();
        }
        assert_eq!(entries(&folder), ["1.1", "1.2"]);
        let hayabusa = &folder.installed().unwrap().tools["hayabusa"];
        assert_eq!(hayabusa.version, "1.2");
        assert_eq!(hayabusa.previous.as_deref(), Some("1.1"));
    }

    #[test]
    fn reinstalling_a_version_replaces_it_and_keeps_the_previous() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        install(&folder, "1.0", "old").unwrap();
        install(&folder, "1.1", "broken").unwrap();
        install(&folder, "1.1", "repaired").unwrap();
        assert_eq!(entries(&folder), ["1.0", "1.1"]);
        assert_eq!(binary(&folder, "1.1"), "repaired");
        let hayabusa = &folder.installed().unwrap().tools["hayabusa"];
        assert_eq!(hayabusa.previous.as_deref(), Some("1.0"));
    }

    #[test]
    fn a_commit_that_cannot_be_recorded_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        install(&folder, "1.0", "old").unwrap();
        // A directory where the new installed.json is written first.
        std::fs::create_dir(tmp.path().join("installed.json.tmp")).unwrap();

        for version in ["1.0", "1.1"] {
            assert!(matches!(
                install(&folder, version, "new"),
                Err(ToolsError::Io { .. })
            ));
            assert_eq!(entries(&folder), ["1.0"]);
            assert_eq!(binary(&folder, "1.0"), "old");
            assert_eq!(folder.installed().unwrap().tools["hayabusa"].version, "1.0");
        }
    }

    #[test]
    fn a_version_that_is_not_a_plain_folder_name_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path().join("tools")).unwrap();
        for version in ["", "..", "../../x", "a\\b", "C:x", ".staging-1", "1.0."] {
            assert!(
                matches!(
                    install(&folder, version, "x"),
                    Err(ToolsError::NotRecognised(_))
                ),
                "{version:?}"
            );
        }
        assert_eq!(entries(&folder), Vec::<String>::new());
    }

    #[test]
    fn opening_clears_only_stale_stages() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = tmp.path().join("hayabusa");
        std::fs::create_dir_all(tool.join(".staging-left").join("rules")).unwrap();
        std::fs::create_dir_all(tool.join("1.0")).unwrap();

        let folder = Folder::open(tmp.path()).unwrap();
        assert_eq!(entries(&folder), [".staging-left", "1.0"], "still fresh");

        let lock = folder.lock().unwrap();
        folder.clear_leftovers(Duration::ZERO);
        assert_eq!(
            entries(&folder),
            [".staging-left", "1.0"],
            "an install is running"
        );
        drop(lock);

        folder.clear_leftovers(Duration::ZERO);
        assert_eq!(entries(&folder), ["1.0"]);
    }

    #[test]
    fn opening_puts_back_a_version_whose_replacement_was_interrupted() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        install(&folder, "1.0", "old").unwrap();
        let tool = tmp.path().join("hayabusa");
        std::fs::rename(tool.join("1.0"), tool.join(".replaced-1.0")).unwrap();

        let folder = Folder::open(tmp.path()).unwrap();
        assert_eq!(entries(&folder), ["1.0"]);
        assert_eq!(binary(&folder, "1.0"), "old");

        // Interrupted after the new one was in place: the old copy goes.
        std::fs::create_dir(tool.join(".replaced-1.0")).unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        assert_eq!(entries(&folder), ["1.0"]);
        assert_eq!(binary(&folder, "1.0"), "old");
    }

    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    #[test]
    fn a_reinstall_killed_at_any_step_recovers_to_one_whole_version() {
        let tmp = tempfile::tempdir().unwrap();
        let live = tmp.path().join("live");
        let folder = Folder::open(&live).unwrap();
        install(&folder, "0.9", "older").unwrap();
        install(&folder, "1.0", "old").unwrap();
        let old_json = std::fs::read(live.join("installed.json")).unwrap();

        // The disk as a kill at each step would leave it.
        let mut steps = Vec::new();
        let stage = folder.stage(Tool::Hayabusa).unwrap();
        std::fs::write(stage.dir().join("tool.exe"), "new").unwrap();
        let mut new = record(Tool::Hayabusa, "1.0");
        new.sha256 = "cd".repeat(32);
        stage
            .commit_with("1.0", new, |step| {
                copy_tree(&live, &tmp.path().join(format!("{step:?}")));
                steps.push(step);
            })
            .unwrap();
        assert!(steps.contains(&Step::Promoted));
        let new_json = std::fs::read(live.join("installed.json")).unwrap();
        assert_ne!(old_json, new_json);

        for step in steps {
            // The second time finds nothing left to do.
            for _ in 0..2 {
                let folder = Folder::open(tmp.path().join(format!("{step:?}"))).unwrap();
                let (content, json) = if step == Step::Published {
                    ("new", &new_json)
                } else {
                    ("old", &old_json)
                };
                assert_eq!(binary(&folder, "1.0"), content, "{step:?}");
                assert_eq!(
                    &std::fs::read(folder.dir().join("installed.json")).unwrap(),
                    json,
                    "{step:?}"
                );
                let mut left = entries(&folder);
                // Too fresh to be cleared: a kill leaves its staging folder.
                left.retain(|name| !name.starts_with(STAGING));
                assert_eq!(left, ["0.9", "1.0"], "{step:?}");
            }
            // And the folder still takes installs.
            let folder = Folder::open(tmp.path().join(format!("{step:?}"))).unwrap();
            install(&folder, "1.1", "next").unwrap();
            assert_eq!(binary(&folder, "1.1"), "next");
        }
    }

    #[test]
    fn a_commit_that_fails_after_the_switch_is_undone() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        install(&folder, "1.0", "old").unwrap();
        let before = std::fs::read(tmp.path().join("installed.json")).unwrap();
        for version in ["1.0", "1.1"] {
            let stage = folder.stage(Tool::Hayabusa).unwrap();
            std::fs::write(stage.dir().join("tool.exe"), "new").unwrap();
            let temp = tmp.path().join("installed.json.tmp");
            let result = stage.commit_with(version, record(Tool::Hayabusa, version), |step| {
                if step == Step::Promoted {
                    // Leaves nothing to publish.
                    std::fs::remove_file(&temp).unwrap();
                }
            });
            assert!(matches!(result, Err(ToolsError::Io { .. })), "{version}");
            assert_eq!(entries(&folder), ["1.0"], "{version}");
            assert_eq!(binary(&folder, "1.0"), "old");
            assert_eq!(
                std::fs::read(tmp.path().join("installed.json")).unwrap(),
                before
            );
        }
    }

    /// Only means something as an ordinary user: root can delete anything.
    #[cfg(unix)]
    #[test]
    fn a_release_with_read_only_folders_can_be_undone_and_pruned() {
        use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
        use zip::write::SimpleFileOptions;

        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("release.zip");
        let mut w = zip::ZipWriter::new(File::create(&zip).unwrap());
        let mode = |mode| SimpleFileOptions::default().unix_permissions(mode);
        w.start_file("tool.exe", mode(0o755)).unwrap();
        w.write_all(b"new").unwrap();
        w.add_directory("rules/", mode(0o555)).unwrap();
        w.start_file("rules/a.yml", mode(0o444)).unwrap();
        w.finish().unwrap();

        let dir = tmp.path().join("tools");
        let folder = Folder::open(&dir).unwrap();
        install(&folder, "1.0", "old").unwrap();
        let before = std::fs::read(dir.join("installed.json")).unwrap();
        let reinstall = |at_promotion: &dyn Fn()| {
            let stage = folder.stage(Tool::Hayabusa).unwrap();
            crate::extract(&zip, stage.dir(), None).unwrap();
            stage.commit_with("1.0", record(Tool::Hayabusa, "1.0"), |step| {
                if step == Step::Promoted {
                    at_promotion();
                }
            })
        };
        let assert_old = |what: &str| {
            assert_eq!(entries(&folder), ["1.0"], "{what}");
            assert_eq!(binary(&folder, "1.0"), "old", "{what}");
            let now = std::fs::read(dir.join("installed.json")).unwrap();
            assert_eq!(now, before, "{what}");
        };

        let failed = reinstall(&|| std::fs::remove_file(dir.join(UNPUBLISHED)).unwrap());
        assert!(matches!(failed, Err(ToolsError::Io { .. })));
        assert_old("failed");

        // Unwinding out of the commit skips its undo, as a kill would.
        // resume_unwind, because it prints nothing.
        let killed = catch_unwind(AssertUnwindSafe(|| {
            reinstall(&|| resume_unwind(Box::new(())))
        }));
        assert!(killed.is_err());
        assert_eq!(entries(&folder), [".replaced-1.0", "1.0"]);
        assert_eq!(binary(&folder, "1.0"), "new");
        Folder::open(&dir).unwrap();
        assert_old("interrupted");

        // Dropped unfinished, replaced, and pruned: all deletions.
        let stage = folder.stage(Tool::Hayabusa).unwrap();
        crate::extract(&zip, stage.dir(), None).unwrap();
        drop(stage);
        assert_old("dropped");
        reinstall(&|| {}).unwrap();
        reinstall(&|| {}).unwrap();
        assert_eq!(entries(&folder), ["1.0"]);
        for version in ["1.1", "1.2"] {
            install(&folder, version, version).unwrap();
        }
        assert_eq!(entries(&folder), ["1.1", "1.2"]);
    }

    #[test]
    fn a_second_lock_waits_then_reports_busy() {
        let tmp = tempfile::tempdir().unwrap();
        let first = Folder::open(tmp.path().join("tools")).unwrap();
        let second = Folder::open(tmp.path().join("tools")).unwrap();
        let held = first.lock().unwrap();

        let wait = Duration::from_millis(200);
        let started = Instant::now();
        assert!(matches!(
            second.lock_with_timeout(wait),
            Err(ToolsError::Busy)
        ));
        assert!(started.elapsed() >= wait);

        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        second.lock_with_timeout(Duration::from_secs(30)).unwrap();
        release.join().unwrap();
    }

    /// On Unix a process that another thread is starting has a copy of every
    /// open file for a moment, the lock's too.
    #[test]
    fn a_dropped_lock_is_free_even_while_its_file_is_open_elsewhere() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path()).unwrap();
        let lock = folder.lock().unwrap();
        let _inherited = lock.file.try_clone().unwrap();
        drop(lock);
        folder.lock_with_timeout(Duration::ZERO).unwrap();
    }

    #[test]
    fn a_lock_whose_file_was_removed_is_taken_again() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new").join("tools");
        let first = Folder::open(&dir).unwrap();
        let missing = first.missing();
        let held = first.lock().unwrap();
        let waiting = {
            let second = Folder::open(&dir).unwrap();
            std::thread::spawn(move || second.lock_with_timeout(Duration::from_secs(30)).unwrap())
        };
        std::thread::sleep(Duration::from_millis(200));
        // As `remove_new` does while it holds the lock. The folders may stay:
        // the waiting one can already have made a new file in them.
        fs::remove_file(dir.join(LOCK)).unwrap();
        for path in &missing {
            let _ = fs::remove_dir(path);
        }
        drop(held);

        // The waiting one must hold the file that others will find.
        let _second = waiting.join().unwrap();
        assert!(matches!(
            first.lock_with_timeout(Duration::ZERO),
            Err(ToolsError::Busy)
        ));
    }

    #[test]
    fn a_folder_that_cannot_be_made_is_an_error_not_a_wait() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a file");
        fs::write(&file, "").unwrap();
        let started = Instant::now();
        let result = Folder::open(&file).unwrap().lock();
        assert!(matches!(result, Err(ToolsError::Io { .. })), "{result:?}");
        assert!(started.elapsed() < LOCK_WAIT);
    }

    #[test]
    fn nothing_new_is_removed_during_another_install() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = Folder::open(tmp.path().join("tools")).unwrap();
        let missing = folder.missing();
        let held = folder.lock().unwrap();
        folder.remove_new(&missing);
        assert!(folder.dir().join(LOCK).exists());
        drop(held);
        folder.remove_new(&missing);
        assert!(!folder.dir().exists());

        folder.remove_new(&missing);
        assert!(!folder.dir().exists(), "tidying must not create it");
    }

    #[test]
    fn tools_dir_honours_the_override_and_handles_spaces_and_non_ascii() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Ana María tools");
        // The only test that touches this variable.
        std::env::set_var("TRIAGE_TOOLS_DIR", &dir);
        let found = tools_dir();
        std::env::remove_var("TRIAGE_TOOLS_DIR");
        assert_eq!(found.unwrap(), dir);

        let folder = Folder::open(&dir).unwrap();
        let _lock = folder.lock().unwrap();
        install(&folder, "1.0", "one").unwrap();
        let bin = &folder.installed().unwrap().tools["hayabusa"].bin;
        assert_eq!(std::fs::read_to_string(dir.join(bin)).unwrap(), "one");
    }

    #[test]
    fn the_default_folder_is_per_user_on_every_os() {
        let absolute = std::env::temp_dir();
        let dir = |os, vars: &[(&str, &Path)]| {
            tools_dir_from(os, |name| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| OsString::from(v))
            })
        };
        let home = Path::new("home");
        let empty = Path::new("");
        assert_eq!(
            dir(Os::Windows, &[("LOCALAPPDATA", home)]).unwrap(),
            home.join("TriageSuite").join("tools")
        );
        assert_eq!(
            dir(Os::Macos, &[("HOME", home)]).unwrap(),
            home.join("Library/Application Support/TriageSuite/tools")
        );
        assert_eq!(
            dir(Os::Linux, &[("HOME", home), ("XDG_DATA_HOME", &absolute)]).unwrap(),
            absolute.join("triagesuite/tools")
        );
        // The XDG specification says to ignore a relative or empty value.
        for ignored in [home, empty] {
            assert_eq!(
                dir(Os::Linux, &[("HOME", home), ("XDG_DATA_HOME", ignored)]).unwrap(),
                home.join(".local/share/triagesuite/tools")
            );
        }
        for os in [Os::Windows, Os::Macos, Os::Linux] {
            assert!(matches!(dir(os, &[]), Err(ToolsError::NoHome)), "{os:?}");
            let blank = [("LOCALAPPDATA", empty), ("HOME", empty)];
            assert!(matches!(dir(os, &blank), Err(ToolsError::NoHome)), "{os:?}");
        }
    }
}
