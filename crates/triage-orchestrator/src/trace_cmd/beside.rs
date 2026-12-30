//! What was given and can hold event logs, and is not read: `prepare` takes
//! the collections and capture ZIPs directly in a folder, or else the whole
//! folder as one raw tree, and passes over the rest.

use super::{counted, is_extraction, is_log, is_raw, real_path};
use crate::archive;
use crate::capture;
use crate::input::EXTRACTED_DIR;
use crate::{file_name_lossy, printable};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::DirEntry;
use std::path::{Path, PathBuf};
use triage_core::discovery::{is_appledouble, walk_files};
use triage_trace::host::is_shadow_copy;

/// How many folders down is looked at all. Windows makes no paths as deep.
const DEPTH: usize = 64;

#[derive(Default)]
pub(super) struct Beside {
    /// The raw folders among them, which are evidence.
    pub folders: Vec<PathBuf>,
    /// What to say of each, by where it is.
    problems: BTreeMap<PathBuf, String>,
}

impl Beside {
    pub fn find(captures: &[PathBuf], out: &Path) -> Beside {
        let mut beside = Beside::default();
        let given: Vec<PathBuf> = captures.iter().map(|capture| real_path(capture)).collect();
        for (capture, own) in captures.iter().zip(&given) {
            if archive::is_zip_path(capture) && capture.is_file() {
                let name = printable(&file_name_lossy(capture));
                beside.archive(capture, &name, true);
            }
            if !capture.is_dir() {
                continue;
            }
            let mut search = Search {
                capture,
                own,
                given: &given,
                extracted: real_path(&out.join(EXTRACTED_DIR)),
                linked: linked(capture),
                is_raw: is_raw(capture, out),
                beside: &mut beside,
            };
            let found = search.folder(&Folder::top(capture, own));
            if !search.is_raw {
                search.split(capture, found);
            }
        }
        beside
    }

    /// What to say of them, and where they are.
    pub fn problems(&self) -> impl Iterator<Item = (&Path, &str)> {
        let problems = self.problems.iter();
        problems.map(|(at, text)| (at.as_path(), text.as_str()))
    }

    /// A ZIP by its list alone. `prepare` has opened one that is direct, but
    /// a capture can hold more than its collection.
    fn archive(&mut self, path: &Path, name: &str, is_direct: bool) {
        let text = match archive::contents(path) {
            // `prepare` says so of those it opens.
            Err(_) if is_direct => return,
            Err(e) => format!("{name} could not be looked into: {e}"),
            Ok(held) if held.is_double_zipped && is_direct => return,
            Ok(held) if held.has_collection && !is_direct => too_deep(name),
            Ok(held) => {
                let of = if held.logs > 0 {
                    counted(held.logs, "event log")
                } else if held.archives > 0 {
                    let was = if held.archives == 1 { "was" } else { "were" };
                    format!(
                        "{} that {was} not opened",
                        counted(held.archives, "archive")
                    )
                } else {
                    return;
                };
                let place = if held.has_collection {
                    "beside its collection, which were not read"
                } else {
                    "and no collection, so it was not read"
                };
                format!(
                    "{name} holds {of} {place}: extract it, and give the folder of each host in \
                     it as an argument"
                )
            }
        };
        self.problems.insert(path.to_path_buf(), text);
    }
}

fn too_deep(name: &str) -> String {
    format!(
        "{name} is a capture that lies too deep in the folder given, so it was not read: give \
         it as an argument of its own"
    )
}

/// Event logs in a folder that nothing reads.
#[derive(Default)]
struct Logs {
    /// Directly in it.
    loose: usize,
    /// In the folders in it, each of which holds no capture.
    folders: Vec<(PathBuf, usize)>,
    /// Whether a capture is somewhere below, so that the folder cannot be
    /// given as one raw tree.
    has_capture: bool,
}

/// A folder that is looked through.
struct Folder {
    path: PathBuf,
    /// The same with its links resolved.
    real: PathBuf,
    depth: usize,
}

impl Folder {
    fn top(capture: &Path, real: &Path) -> Folder {
        Folder {
            path: capture.to_path_buf(),
            real: real.to_path_buf(),
            depth: 0,
        }
    }
}

/// What it is, by what is in it.
struct Place {
    depth: usize,
    in_collection: bool,
    /// Whether a Windows folder is in it: it is the drive of a host.
    is_host: bool,
    /// Whether the drive of a host is in it, as KAPE keeps them.
    has_drive: bool,
}

struct Search<'a> {
    capture: &'a Path,
    /// The same with its links resolved, as are `given` and `extracted`.
    own: &'a Path,
    given: &'a [PathBuf],
    extracted: PathBuf,
    /// What links directly in the capture lead to: `prepare` reads a
    /// collection or an archive through one.
    linked: Vec<PathBuf>,
    is_raw: bool,
    beside: &'a mut Beside,
}

impl Search<'_> {
    /// The place of a path in the capture, for a message.
    fn name(&self, path: &Path) -> String {
        let inside = path.strip_prefix(self.capture).unwrap_or(path);
        printable(&inside.display().to_string())
    }

    /// Whether another argument holds it: that is read, or reported, there.
    fn is_given(&self, real: &Path) -> bool {
        let mut others = self.given.iter().filter(|other| *other != self.own);
        others.any(|other| other.starts_with(self.own) && real.starts_with(other))
    }

    /// The logs in a host's own drive, however deep.
    fn logs_of(&self, drive: &Folder) -> usize {
        let mut logs = 0;
        walk_files(&drive.path, &[], &mut |_| {}, &mut |file| {
            let inside = file.strip_prefix(&drive.path).unwrap_or(file);
            logs += usize::from(is_log(file) && !self.is_given(&drive.real.join(inside)));
        });
        logs
    }

    fn folder(&mut self, folder: &Folder) -> Logs {
        let (dir, depth) = (&*folder.path, folder.depth);
        let mut found = Logs::default();
        let listed = std::fs::read_dir(dir);
        // A raw tree's own are counted when it is read.
        if let (Err(e), false) = (&listed, self.is_raw) {
            let text = format!("{} could not be listed: {e}", self.name(dir));
            self.beside.problems.insert(dir.to_path_buf(), text);
        }
        let mut entries: Vec<DirEntry> = listed.into_iter().flatten().flatten().collect();
        entries.sort_by_key(DirEntry::file_name);
        // What is on a host's own disk is evidence of that host.
        let is_host = holds_windows(&entries);
        if is_host && self.is_raw {
            return found;
        }
        if is_host && depth > 0 {
            found.loose = self.logs_of(folder);
            return found;
        }
        let place = Place {
            depth,
            in_collection: capture::is_collection(dir),
            is_host,
            has_drive: entries
                .iter()
                .any(|entry| is_drive(&entry.file_name()) && has_windows(&entry.path())),
        };
        found.has_capture = place.in_collection;
        for entry in entries {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            let mut real = folder.real.join(entry.file_name());
            // Links are followed where `prepare` does, at the first level, and
            // not to where this is already.
            if kind.is_symlink() {
                real = real_path(&path);
                if depth > 0 || real.starts_with(self.own) || self.own.starts_with(&real) {
                    continue;
                }
            }
            if self.is_given(&real) {
                continue;
            }
            if kind.is_dir() || (kind.is_symlink() && path.is_dir()) {
                let depth = depth + 1;
                self.inner(&Folder { path, real, depth }, &place, &mut found);
            } else if kind.is_file() || (kind.is_symlink() && path.is_file()) {
                let is_direct = depth == 0 || self.linked.contains(&real);
                self.file(&path, is_direct, &mut found);
            }
        }
        found
    }

    fn inner(&mut self, folder: &Folder, place: &Place, found: &mut Logs) {
        let path = &*folder.path;
        let name = path.file_name().unwrap_or_default();
        if folder.real.starts_with(&self.extracted) || is_extraction(path) {
            return;
        }
        if place.in_collection && name == "uploads" {
            return;
        }
        // In a raw tree, the logs of one are read with the rest.
        if capture::is_collection(path) && !self.is_raw {
            found.has_capture = true;
            if place.depth > 0 && !self.linked.contains(&folder.real) {
                let text = too_deep(&self.name(path));
                self.beside.problems.insert(path.to_path_buf(), text);
                return;
            }
        } else if place.is_host || (place.has_drive && is_drive(name)) {
            // Another drive of the host, or one of its folders.
            let logs = if self.is_raw { 0 } else { self.logs_of(folder) };
            if logs > 0 {
                found.folders.push((path.to_path_buf(), logs));
            }
            return;
        }
        if place.depth >= DEPTH {
            let text = format!(
                "{} is more than {DEPTH} folders down, and was not searched for captures: give \
                 it as an argument of its own if it holds one",
                self.name(path)
            );
            self.beside.problems.insert(path.to_path_buf(), text);
            return;
        }
        let within = self.folder(folder);
        found.has_capture |= within.has_capture;
        if within.has_capture {
            self.split(path, within);
        } else {
            let logs = within.folders.iter().map(|(_, logs)| logs);
            let logs = logs.sum::<usize>() + within.loose;
            if logs > 0 {
                found.folders.push((path.to_path_buf(), logs));
            }
        }
    }

    fn file(&mut self, path: &Path, is_direct: bool, found: &mut Logs) {
        let name = path.file_name().unwrap_or_default();
        if is_appledouble(name) {
            return;
        }
        if is_log(path) {
            found.loose += 1;
        } else if archive::is_zip_path(path) {
            found.has_capture |= matches!(archive::contents(path), Ok(held) if held.has_collection);
            let name = self.name(path);
            self.beside.archive(path, &name, is_direct);
        } else if archive::is_packed(path) {
            let text = format!(
                "{} was not opened, and can hold event logs: extract it, and give the folder of \
                 each host in it as an argument",
                self.name(path)
            );
            self.beside.problems.insert(path.to_path_buf(), text);
        }
    }

    /// Names the logs in a folder that cannot be given as a whole.
    fn split(&mut self, dir: &Path, found: Logs) {
        if self.is_raw {
            return;
        }
        for (folder, logs) in found.folders {
            let text = format!(
                "{} holds {} and is no collection, so it was not read: give it as an argument \
                 of its own",
                self.name(&folder),
                counted(logs, "event log")
            );
            self.beside.problems.insert(folder.clone(), text);
            self.beside.folders.push(folder);
        }
        if found.loose > 0 {
            let logs = counted(found.loose, "event log");
            let name = printable(&file_name_lossy(&real_path(dir)));
            let text = format!(
                "{logs} directly in {name} not read: copy them to a folder of their own, and \
                 give that as an argument"
            );
            self.beside.problems.insert(dir.to_path_buf(), text);
        }
    }
}

/// Where the links directly in `dir` lead.
fn linked(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let links = entries.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_symlink()));
    links.map(|link| real_path(&link.path())).collect()
}

/// Whether a Windows folder is in `dir`: it is the drive of a host.
fn has_windows(dir: &Path) -> bool {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    holds_windows(&entries.collect::<Vec<_>>())
}

fn holds_windows(entries: &[DirEntry]) -> bool {
    let of = |entry: &DirEntry, names: &[&str]| {
        let own = entry.file_name();
        names.iter().any(|name| own.eq_ignore_ascii_case(name))
    };
    let mut windows = entries.iter().filter(|entry| of(entry, &["Windows"]));
    windows.any(|windows| {
        let within = std::fs::read_dir(windows.path()).into_iter().flatten();
        let mut within = within.flatten();
        within.any(|entry| of(&entry, &["System32", "Prefetch"]))
    })
}

/// Whether a folder is named as a drive, `D`, `D:` or `D%3A`, or as a shadow
/// copy, `VSS1`. `A` and `B` were drives long ago.
fn is_drive(name: &OsStr) -> bool {
    if is_shadow_copy(name) {
        return true;
    }
    let name = name.to_string_lossy().to_ascii_lowercase();
    let letter = name.trim_end_matches("%3a").trim_end_matches(':');
    letter.len() == 1 && letter.chars().all(|c| ('c'..='z').contains(&c))
}
