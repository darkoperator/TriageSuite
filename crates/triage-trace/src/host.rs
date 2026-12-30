//! Reading captures into hosts.

use crate::action::text::one_line;
use crate::directory::host_address;
use crate::event::{is_wanted, is_wanted_channel, RawEvent};
use crate::BootMap;
use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use triage_core::discovery::{is_appledouble, walk_files};
use triage_core::timestamp::{filetime_to_datetime, parse_rfc3339_utc, WinTimestamp};
use triage_evtx::{
    visit_evtx_file_sharing, Allowance, MapIndex, ParseOptions, ReadReport, VisitError,
};
use triage_registry::value::{render_value_data, value_content};
use triage_registry::{log_siblings, Hive};

/// Coverage channels of the sources that are not event logs.
pub(crate) const PREFETCH: &str = "Prefetch";
pub(crate) const SYSTEM_HIVE: &str = "SYSTEM hive";
/// What is good to know of a source that was read all the same.
pub(crate) const NOTES: &str = "notes";
/// The channel of coverage of a log that was left after its first chunk, though
/// its name does not say what that holds.
pub(crate) const LEFT: &str = "left";
/// Parsing recurses with a record's nesting. The reader limits that, and
/// this leaves room to spare.
const WORKER_STACK: usize = 32 << 20;
/// The stem of a collector's log of other computers' records, and the channel
/// its coverage is listed under.
pub(crate) const FORWARDED: &str = "ForwardedEvents";

#[derive(Debug, Clone)]
pub struct CaptureRoot {
    /// Names the host when nothing in the capture does.
    pub label: String,
    /// The folder the capture's files are under.
    pub root: PathBuf,
}

impl CaptureRoot {
    /// Whether the report uses the file at `inside`, a path in a capture. Of
    /// a hive outside of `config`, see [`CaptureRoot::reads_spare`].
    pub fn reads(inside: &Path) -> bool {
        let is_live = |file: &Path| matches!(kind_of(file), Some(Kind::SystemHive));
        (kind_of(inside).is_some() && !is_forwarded(inside)) || is_with_log(inside, is_live)
    }

    /// Whether `inside` can be a `SYSTEM` hive outside of `config`. It is used
    /// only when [`CaptureRoot::has_live_hive`] says no.
    pub fn reads_spare(inside: &Path) -> bool {
        is_with_log(inside, is_spare_hive)
    }

    /// Whether a `SYSTEM` hive is where Windows keeps it, in the capture at
    /// `root`.
    pub fn has_live_hive(root: &Path) -> bool {
        let mut has = false;
        walk_files(root, &[], &mut |_| {}, &mut |path| {
            let inside = path.strip_prefix(root).unwrap_or(path);
            has |= matches!(kind_of(inside), Some(Kind::SystemHive));
        });
        has
    }

    /// Which computers the files in this capture are of, by every file that a
    /// report uses: read as one capture, all would be taken for one host.
    pub fn computers(&self, threads: usize) -> Computers {
        let mut files = self.files().files;
        files.retain(|(file, ..)| !is_forwarded(file));
        let units = self.units(&files, threads);
        if units.len() < 2 {
            return Computers::default();
        }
        if is_of_one(&units, Path::new("")) {
            let nameless = units.iter().filter(|unit| unit.name.is_none());
            return Computers {
                several: Vec::new(),
                assumed: nameless.map(|unit| unit.folder.clone()).collect(),
            };
        }
        let is_short_enough = {
            let names = units.iter().filter_map(|unit| unit.name.as_ref());
            let mut names: Vec<&str> = names.map(|name| &*name.text).collect();
            names.sort_unstable_by_key(|name| name.to_ascii_lowercase());
            names.dedup_by(|a, b| same_name(a, b));
            let all = names.len();
            names.dedup_by(|a, b| short(a).eq_ignore_ascii_case(short(b)));
            names.len() == all
        };
        let mut several: Vec<(PathBuf, Option<String>)> = Vec::new();
        for unit in &units {
            let above = unit.folder.ancestors();
            let above = above.take_while(|dir| is_of_one(&units, dir)).last();
            let folder = above.unwrap_or(&unit.folder);
            let named = unit.name.as_ref().map(|name| &*name.text);
            let named = named.map(|name| if is_short_enough { short(name) } else { name });
            let named = named.map(str::to_owned);
            match several.iter_mut().find(|(known, _)| known == folder) {
                Some((_, known)) => *known = known.take().or(named),
                None => several.push((folder.to_path_buf(), named)),
            }
        }
        Computers {
            several,
            assumed: Vec::new(),
        }
    }

    /// Every file that a report uses.
    fn files(&self) -> Files {
        let mut files: Vec<(PathBuf, Kind, u64)> = Vec::new();
        let mut spare: Vec<(PathBuf, u64)> = Vec::new();
        let inaccessible = walk_files(&self.root, &[], &mut |_| {}, &mut |path| {
            let inside = path.strip_prefix(&self.root).unwrap_or(path);
            let size = || path.metadata().map_or(0, |m| m.len());
            if let Some(kind) = kind_of(inside) {
                files.push((inside.to_path_buf(), kind, size()));
            } else if is_spare_hive(inside) && has_hive_header(path) {
                spare.push((inside.to_path_buf(), size()));
            }
        });
        let unused = self.add_spare_hives(&mut files, spare);
        Files {
            files,
            unused,
            inaccessible,
        }
    }

    /// Adds the hives outside of `config` of each tree that has none in it:
    /// of the Windows folder they lie in, or the nearest folder that holds
    /// other files. Of several with different names, it is not known which is
    /// the host's: they are returned, with why.
    fn add_spare_hives(
        &self,
        files: &mut Vec<(PathBuf, Kind, u64)>,
        spare: Vec<(PathBuf, u64)>,
    ) -> Vec<Coverage> {
        if spare.is_empty() {
            return Vec::new();
        }
        let trees = files.iter().filter_map(|(file, ..)| tree_of(file));
        let trees: BTreeSet<PathBuf> = trees.collect();
        let mut by_tree: BTreeMap<PathBuf, Vec<(PathBuf, u64)>> = BTreeMap::new();
        for (file, size) in spare {
            let tree = trees.iter().find(|tree| file.starts_with(tree)).cloned();
            let nearest = || {
                let mut above = file.ancestors().skip(1);
                let nearest = above.find(|dir| files.iter().any(|(f, ..)| f.starts_with(dir)));
                nearest.unwrap_or(Path::new("")).to_path_buf()
            };
            let tree = tree.unwrap_or_else(nearest);
            by_tree.entry(tree).or_default().push((file, size));
        }
        let mut unused = Vec::new();
        for (tree, spare) in by_tree {
            let is_live = |(file, kind, _): &(PathBuf, Kind, u64)| {
                matches!(kind, Kind::SystemHive) && file.starts_with(&tree)
            };
            if files.iter().any(is_live) {
                continue;
            }
            let mut names: Vec<String> = Vec::new();
            if spare.len() > 1 {
                let jobs = spare.iter().map(|(file, size)| Job {
                    root: 0,
                    kind: Kind::SystemHive,
                    path: self.root.join(file),
                    size: *size,
                });
                for (_, found) in read_all(jobs.collect(), 1) {
                    names.extend(found.hive_names);
                }
                names.sort();
                names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            }
            if names.len() < 2 {
                let used = spare.into_iter();
                files.extend(used.map(|(file, size)| (file, Kind::SystemHive, size)));
                continue;
            }
            let why = format!("not used, as the hives differ: {}", names.join(", "));
            let why = |(file, _): (PathBuf, u64)| {
                Coverage::failed(NOTES, &self.root.join(file), why.clone())
            };
            unused.extend(spare.into_iter().map(why));
        }
        unused
    }

    /// The trees that `files` are in, by their paths. With one alone, nothing
    /// is read.
    fn units(&self, files: &[(PathBuf, Kind, u64)], threads: usize) -> Vec<Unit> {
        let trees = files.iter().filter_map(|(file, ..)| tree_of(file));
        let trees: BTreeSet<PathBuf> = trees.collect();
        let unit_of = |file: &Path| {
            // The highest one: what is kept within a tree belongs to it.
            let tree = trees.iter().find(|tree| file.starts_with(tree)).cloned();
            tree.unwrap_or_else(|| file.parent().unwrap_or(Path::new("")).to_path_buf())
        };
        let of: Vec<PathBuf> = files.iter().map(|(file, ..)| unit_of(file)).collect();
        let folders: BTreeSet<&PathBuf> = of.iter().collect();
        let mut units: Vec<Unit> = folders
            .into_iter()
            .map(|folder| Unit {
                folder: folder.clone(),
                is_tree: trees.contains(folder),
                ..Unit::default()
            })
            .collect();
        if units.len() < 2 {
            return units;
        }
        let at: Vec<usize> = of
            .iter()
            .map(|folder| units.partition_point(|unit| unit.folder < *folder))
            .collect();
        let read = |is_wanted: &dyn Fn(usize, Kind) -> bool| {
            let wanted = files.iter().zip(&at);
            let wanted = wanted.filter(|((_, kind, _), &unit)| is_wanted(unit, *kind));
            let jobs = wanted.map(|((file, kind, size), &unit)| Job {
                root: unit,
                kind: *kind,
                path: self.root.join(file),
                size: *size,
            });
            read_all(jobs.collect(), threads)
        };
        let mut newest: Vec<Option<(DateTime<Utc>, String)>> = vec![None; units.len()];
        for (unit, found) in read(&|_, kind| matches!(kind, Kind::Log)) {
            newest[unit] = newest[unit].take().max(found.newest);
            let unit = &mut units[unit];
            let is_empty = |c: &Coverage| c.first.is_none() && !c.is_damaged();
            unit.has_logs |= !found.coverage.iter().all(is_empty);
            let names = found.computers.into_iter().flat_map(BTreeMap::into_keys);
            unit.known.extend(names.map(|text| Name {
                text,
                is_of_hive: false,
            }));
        }
        for (unit, newest) in units.iter_mut().zip(newest) {
            unit.name = newest.map(|(_, text)| Name {
                text,
                is_of_hive: false,
            });
        }
        let has_copies = units.iter().any(|unit| beside_copy(&unit.folder).is_some());
        let is_hive = |unit: usize, kind| {
            matches!(kind, Kind::SystemHive) && (has_copies || units[unit].name.is_none())
        };
        for (unit, found) in read(&is_hive) {
            let named = found.hive_names.into_iter().next().map(|text| Name {
                text,
                is_of_hive: true,
            });
            let unit = &mut units[unit];
            unit.name = unit.name.take().or_else(|| named.clone());
            unit.known.extend(named);
        }
        for ((_, kind, _), &unit) in files.iter().zip(&at) {
            let is_log = matches!(kind, Kind::Log);
            units[unit].has_log_files |= is_log;
            units[unit].has_others |= !is_log;
        }
        for index in 0..units.len() {
            match beside(&units, index) {
                // The drive had that name when the copy was made.
                Some(drive) if units[index].name.is_some() => {
                    units[index].name = drive.name.clone();
                }
                Some(_) => {}
                None => units[index].stands_alone = stands_alone(&units, index),
            }
        }
        units
    }
}

/// The files of a capture that a report uses, by their paths in it.
struct Files {
    files: Vec<(PathBuf, Kind, u64)>,
    /// Hives that are not used, and why.
    unused: Vec<Coverage>,
    /// How many files or folders could not be listed.
    inaccessible: u64,
}

/// Which computers the files of a capture are of. Of one alone, as far as they
/// tell, when both are empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Computers {
    /// When they are of several: each folder with the name that its files
    /// give, if any does. It is the highest that holds files of that computer
    /// alone.
    pub several: Vec<(PathBuf, Option<String>)>,
    /// The folders whose files give no name, and that are taken for the same
    /// computer's as the others.
    pub assumed: Vec<PathBuf>,
}

/// A folder of files that are of one computer: the one that a Windows folder
/// is in, or one with files that lie in none.
#[derive(Default)]
struct Unit {
    folder: PathBuf,
    /// Whether it is the folder that a Windows folder is in.
    is_tree: bool,
    has_log_files: bool,
    /// Logs with a record, or that can have lost some.
    has_logs: bool,
    /// Prefetch files or a SYSTEM hive.
    has_others: bool,
    name: Option<Name>,
    /// Every name that its files give.
    known: Vec<Name>,
    /// Without a name, and no part of one computer's data beside another.
    stands_alone: bool,
}

/// The computer of the newest record, or that of the SYSTEM hive.
#[derive(Clone)]
struct Name {
    text: String,
    is_of_hive: bool,
}

impl Name {
    fn is_same(&self, other: &Name) -> bool {
        // The hive has the NetBIOS name, which is cut.
        let cut = |name: &Name| -> String {
            let name = short(&name.text).chars().take(NETBIOS);
            name.collect::<String>().to_ascii_lowercase()
        };
        same_name(&self.text, &other.text)
            || (self.is_of_hive || other.is_of_hive) && cut(self) == cut(other)
    }
}

/// Whether one of the names in logs is the one in a SYSTEM hive.
pub(crate) fn knows_hive(computers: &[String], hive: &str) -> bool {
    let name = |text: &str, is_of_hive| Name {
        text: text.to_owned(),
        is_of_hive,
    };
    let hive = name(hive, true);
    let mut known = computers.iter().map(|computer| name(computer, false));
    known.any(|known| known.is_same(&hive))
}

/// The most characters of a NetBIOS computer name.
pub(crate) const NETBIOS: usize = 15;

/// Whether the files under `folder` are of one computer, as far as they tell.
fn is_of_one(units: &[Unit], folder: &Path) -> bool {
    let within = units.iter().filter(|unit| unit.folder.starts_with(folder));
    let (mut names, mut alone): (Vec<&Name>, usize) = (Vec::new(), 0);
    for unit in within {
        alone += usize::from(unit.stands_alone);
        if let Some(name) = &unit.name {
            if !names.iter().all(|known| known.is_same(name)) {
                return false;
            }
            if !names.iter().any(|known| known.text == name.text) {
                names.push(name);
            }
        }
    }
    alone == 0 || (alone == 1 && names.is_empty())
}

/// Whether a unit without a name can be another computer's than the rest.
fn stands_alone(units: &[Unit], of: usize) -> bool {
    let unit = &units[of];
    if unit.name.is_some() || mixes_nothing_in(units, of) {
        return false;
    }
    unit.is_tree || (unit.has_log_files && has_others_logs(units, of))
}

/// Whether a unit has nothing but logs without a record, and no other folder
/// that seems to belong to it has more.
fn mixes_nothing_in(units: &[Unit], of: usize) -> bool {
    let is_empty = |unit: &Unit| unit.name.is_none() && !unit.has_logs;
    let all_within = |dir: &Path, is: &dyn Fn(&Unit) -> bool| {
        let mut within = units.iter().filter(|unit| unit.folder.starts_with(dir));
        within.all(is)
    };
    let above = units[of].folder.ancestors();
    let own = above.take_while(|dir| all_within(dir, &is_empty)).last();
    own.is_some_and(|own| all_within(own, &|unit| !unit.has_others))
}

/// Whether the nearest that tells of a computer beside a unit has logs, too:
/// data of one computer that was sorted into folders has them in one.
fn has_others_logs(units: &[Unit], of: usize) -> bool {
    let others = |dir: &Path| {
        let mut others = units.iter().enumerate().filter(|&(index, unit)| {
            index != of && unit.folder.starts_with(dir) && (unit.has_logs || unit.name.is_some())
        });
        let first = others.next()?.1;
        Some(first.has_logs || others.any(|(_, unit)| unit.has_logs))
    };
    let mut above = units[of].folder.ancestors();
    above.find_map(others).unwrap_or(false)
}

/// The folder that a file's Windows folder is in, if it lies in one. That of an
/// old Windows, kept beside the new one, is in the same.
fn tree_of(file: &Path) -> Option<PathBuf> {
    let parts: Vec<_> = file.components().map(|part| part.as_os_str()).collect();
    let is = |part: &std::ffi::OsStr, name: &str| part.eq_ignore_ascii_case(name);
    let windows = parts.windows(2).position(|two| {
        is(two[0], "Windows") && (is(two[1], "System32") || is(two[1], "Prefetch"))
    })?;
    let above = &parts[..windows];
    let above = match above.split_last() {
        Some((last, above)) if is_old_windows(last) => above,
        _ => above,
    };
    Some(above.iter().collect())
}

/// Whether a folder is named as a shadow copy: `VSS1`, `vss_1`, or
/// `HarddiskVolumeShadowCopy1` as Windows does.
pub fn is_shadow_copy(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    let number = name.strip_prefix("vss");
    number.is_some_and(|number| !number.starts_with(|c: char| c.is_alphabetic()))
        || name.contains("volumeshadowcopy")
}

/// Where the drive is that a file or folder is a shadow copy of: the folder
/// that `VSS1`, say, is in.
fn beside_copy(path: &Path) -> Option<PathBuf> {
    let parts: Vec<_> = path.components().map(|part| part.as_os_str()).collect();
    let copy = parts.iter().position(|part| is_shadow_copy(part))?;
    Some(parts[..copy].iter().collect())
}

/// The unit of the drive that unit `of` is a shadow copy of: one beside it
/// that has a name, and that knows the name of the copy if that has one.
fn beside(units: &[Unit], of: usize) -> Option<&Unit> {
    let copy = &units[of];
    let dir = beside_copy(&copy.folder)?;
    let drives = units.iter().filter(|unit| {
        unit.folder.starts_with(&dir) && unit.name.is_some() && beside_copy(&unit.folder).is_none()
    });
    let is_known = |drive: &&Unit| {
        let name = copy.name.as_ref();
        name.is_none_or(|name| drive.known.iter().any(|known| known.is_same(name)))
    };
    drives.into_iter().find(is_known)
}

fn is_old_windows(part: &std::ffi::OsStr) -> bool {
    let part = part.to_string_lossy().to_ascii_lowercase();
    part.starts_with("windows.old")
}

/// One source file that was read, or could not be.
#[derive(Debug, Clone)]
pub struct Coverage {
    pub channel: String,
    pub file: PathBuf,
    /// The times of the first and last live record, wanted or not.
    pub first: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
    pub skipped: ReadReport,
    pub error: Option<String>,
    /// What a log holds of other channels than its name says.
    pub foreign: Option<String>,
}

impl Coverage {
    fn failed(channel: &str, file: &Path, error: String) -> Coverage {
        Coverage {
            channel: channel.to_owned(),
            file: file.to_path_buf(),
            first: None,
            last: None,
            skipped: ReadReport::default(),
            error: Some(error),
            foreign: None,
        }
    }

    /// Whether it did not give all that it should.
    pub(crate) fn is_damaged(&self) -> bool {
        self.error.is_some() || self.foreign.is_some() || self.skipped != ReadReport::default()
    }
}

/// An address a host had. A `None` bound is unknown; both, undated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub first: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefetchRun {
    pub exe: String,
    pub time: DateTime<Utc>,
    pub file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Host {
    /// The first label of `fqdn`.
    pub name: String,
    /// `Computer` of the newest record.
    pub fqdn: String,
    /// Every `Computer` the logs name. Before its present name are those that
    /// only older records have, and after it all others.
    pub computers: Vec<String>,
    /// Of those that are not its present name, each that it had before, where
    /// the records tell when it changed: with the time of the last record that
    /// has it, and of the first with the present name. Another computer can
    /// have it after that.
    pub former: BTreeMap<String, Change>,
    /// The computer name the SYSTEM hive holds.
    pub hive_name: Option<String>,
    /// From the SYSTEM hive. [`crate::Directory`] adds those the logs show.
    pub addresses: Vec<Address>,
    /// Sorted by time.
    pub events: Vec<RawEvent>,
    pub boots: BootMap,
    pub coverage: Vec<Coverage>,
    pub prefetch: Vec<PrefetchRun>,
}

#[derive(Clone, Copy)]
enum Kind {
    Log,
    Prefetch,
    SystemHive,
}

struct Job {
    root: usize,
    kind: Kind,
    path: PathBuf,
    size: u64,
}

/// The first and last record of a log that name one computer.
struct Named {
    records: (u64, u64),
    times: (DateTime<Utc>, DateTime<Utc>),
}

/// The last time of one thing, and the first of the next.
pub(crate) type Change = (DateTime<Utc>, DateTime<Utc>);

/// What one file, one capture or one host has given so far.
#[derive(Default)]
struct Found {
    events: Vec<RawEvent>,
    coverage: Vec<Coverage>,
    prefetch: Vec<PrefetchRun>,
    addresses: Vec<Address>,
    /// Each `Computer` of each log.
    computers: Vec<BTreeMap<String, Named>>,
    /// The time and `Computer` of the newest record.
    newest: Option<(DateTime<Utc>, String)>,
    /// The computer names that SYSTEM hives hold.
    hive_names: Vec<String>,
}

impl Found {
    fn merge(&mut self, other: Found) {
        if self.events.is_empty() {
            self.events = other.events;
        } else {
            self.events.extend(other.events);
        }
        self.coverage.extend(other.coverage);
        self.prefetch.extend(other.prefetch);
        self.addresses.extend(other.addresses);
        self.computers.extend(other.computers);
        self.newest = self.newest.take().max(other.newest);
        self.hive_names.extend(other.hive_names);
    }

    /// As [`Host::computers`], for a host that is now called `fqdn`.
    fn computers_of(&self, fqdn: &str) -> Vec<String> {
        let is_present = |name: &str| same_name(name, fqdn);
        let mut names: Vec<(u8, String)> = Vec::new();
        for name in self.computers.iter().flat_map(BTreeMap::keys) {
            if names.iter().any(|(_, known)| known == name) {
                continue;
            }
            let place = if is_present(name) {
                1
            } else if self.is_former(name, &is_present) {
                0
            } else {
                2
            };
            names.push((place, name.clone()));
        }
        names.sort();
        names.into_iter().map(|(_, name)| name).collect()
    }

    /// Whether a name is only in records from before the first with the present
    /// one. The clock can be set by hours while Windows is set up, so that the
    /// order of the records in a log tells, and the time only where no log has
    /// both names.
    fn is_former(&self, name: &str, is_present: &dyn Fn(&str) -> bool) -> bool {
        let (mut in_order, mut last, mut since) = (false, None, None);
        for log in &self.computers {
            let present = log.iter().filter(|(name, _)| is_present(name));
            let present = present.map(|(_, named)| (named.records.0, named.times.0));
            let first_record = present.clone().map(|(record, _)| record).min();
            let first_time = present.map(|(_, time)| time).min();
            since = since.into_iter().chain(first_time).min();
            let Some(named) = log.get(name) else {
                continue;
            };
            last = last.max(Some(named.times.1));
            match first_record {
                Some(first) if named.records.1 < first => in_order = true,
                Some(_) => return false,
                None => {}
            }
        }
        in_order || last.zip(since).is_some_and(|(last, since)| last < since)
    }

    /// As [`Host::former`], of the names that only earlier records have. A
    /// clock that was set can put them later in time: then nothing tells.
    fn former(&self, computers: &[String], fqdn: &str) -> BTreeMap<String, Change> {
        let is_present = |name: &str| same_name(name, fqdn);
        let of = |is_it: &dyn Fn(&str) -> bool| {
            let names = self.computers.iter().flatten();
            let times = names.filter(|(name, _)| is_it(name));
            times.map(|(_, named)| named.times).collect::<Vec<_>>()
        };
        let since = of(&is_present).into_iter().map(|(first, _)| first).min();
        let former = computers.iter().take_while(|name| !is_present(name));
        let former = former.filter_map(|name| {
            let last = of(&|known| known.eq_ignore_ascii_case(name));
            let last = last.into_iter().map(|(_, last)| last).max()?;
            let since = since.filter(|&since| last < since)?;
            Some((name.clone(), (last, since)))
        });
        former.collect()
    }

    /// The host's full name: from its logs, else its hive.
    fn fqdn(&self) -> Option<&str> {
        self.newest
            .as_ref()
            .map(|(_, computer)| computer.as_str())
            .or(self.hive_names.first().map(String::as_str))
    }

    fn into_host(mut self, label: &str) -> Host {
        let (name, fqdn) = match self.fqdn() {
            Some(fqdn) => (short(fqdn).to_owned(), fqdn.to_owned()),
            None => (label.to_owned(), label.to_owned()),
        };

        let computers = self.computers_of(&fqdn);
        let former = self.former(&computers, &fqdn);

        // Of several, one that the logs do not know tells the most.
        let mut hives = self.hive_names.iter();
        let unknown = hives.find(|name| !knows_hive(&computers, name));
        let hive_name = unknown.or(self.hive_names.first()).cloned();

        // Two captures of a host hold the same records. A live one sorts
        // before its recovered copy, and so is the one kept.
        self.events.sort_by(|a, b| {
            (a.time, &a.channel, a.record_id, a.recovered).cmp(&(
                b.time,
                &b.channel,
                b.record_id,
                b.recovered,
            ))
        });
        self.events.dedup_by(|a, b| {
            a.record_id == b.record_id && a.time == b.time && a.channel == b.channel
        });

        self.prefetch
            .sort_by(|a, b| (a.time, &a.exe, &a.file).cmp(&(b.time, &b.exe, &b.file)));
        self.prefetch.dedup_by(|a, b| {
            a.time == b.time && a.exe == b.exe && a.file.file_name() == b.file.file_name()
        });
        self.addresses.sort_by_key(|a| (a.ip, a.first, a.last));
        self.addresses.dedup();
        self.coverage
            .sort_by(|a, b| (&a.channel, &a.file).cmp(&(&b.channel, &b.file)));

        let system: Vec<_> = self
            .coverage
            .iter()
            .filter(|c| c.channel.eq_ignore_ascii_case("System"))
            .filter_map(|c| Some((c.first?, c.last?)))
            .collect();
        let damaged: Vec<_> = self
            .coverage
            .iter()
            .filter(|c| c.channel.eq_ignore_ascii_case("System"))
            .filter(|c| c.is_damaged())
            .map(|c| c.first.zip(c.last))
            .collect();
        Host {
            name,
            fqdn,
            hive_name,
            computers,
            former,
            boots: BootMap::with_system_spans(&self.events, &system).with_damaged(&damaged),
            addresses: self.addresses,
            events: self.events,
            coverage: self.coverage,
            prefetch: self.prefetch,
        }
    }
}

/// A name without its domain.
pub(crate) fn short(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

/// Read every log, Prefetch file and SYSTEM hive under `roots`, on up to
/// `threads` threads. Roots holding the same computer make one host.
pub fn read_hosts(roots: &[CaptureRoot], threads: usize) -> Vec<Host> {
    let mut jobs = Vec::new();
    let mut captures: Vec<Found> = Vec::new();
    for (root, capture) in roots.iter().enumerate() {
        let Files {
            files,
            unused,
            inaccessible,
        } = capture.files();
        let mut found = Found {
            coverage: unused,
            ..Found::default()
        };
        jobs.extend(files.into_iter().map(|(file, kind, size)| Job {
            root,
            kind,
            path: capture.root.join(file),
            size,
        }));
        if inaccessible > 0 {
            let error = format!("{inaccessible} files or folders could not be listed");
            found
                .coverage
                .push(Coverage::failed("files", &capture.root, error));
        }
        captures.push(found);
    }

    for (root, found) in read_all(jobs, threads) {
        captures[root].merge(found);
    }

    let mut hosts: Vec<(&str, Found)> = Vec::new();
    for (capture, found) in roots.iter().zip(captures) {
        match hosts.iter_mut().find(|(_, host)| same_host(host, &found)) {
            Some((_, host)) => host.merge(found),
            None => hosts.push((&capture.label, found)),
        }
    }
    let mut hosts: Vec<Host> = hosts
        .into_iter()
        .map(|(label, found)| found.into_host(label))
        .collect();
    hosts.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));
    hosts
}

/// The same short name, and the same domain where both give one.
fn same_host(a: &Found, b: &Found) -> bool {
    let (Some(a), Some(b)) = (a.fqdn(), b.fqdn()) else {
        return false;
    };
    same_name(a, b)
}

pub(crate) fn same_name(a: &str, b: &str) -> bool {
    short(a).eq_ignore_ascii_case(short(b))
        && (!a.contains('.') || !b.contains('.') || a.eq_ignore_ascii_case(b))
}

fn kind_of(path: &Path) -> Option<Kind> {
    let name = path.file_name()?;
    if is_appledouble(name) {
        return None;
    }
    let extension = path.extension().unwrap_or_default();
    if extension.eq_ignore_ascii_case("evtx") {
        Some(Kind::Log)
    } else if extension.eq_ignore_ascii_case("pf") {
        Some(Kind::Prefetch)
    } else {
        // The live hive: `config\RegBack` and `Windows.old` hold old ones.
        let old = path
            .components()
            .any(|part| is_old_windows(part.as_os_str()));
        let live = !old
            && name.eq_ignore_ascii_case("SYSTEM")
            && path.parent()?.file_name()?.eq_ignore_ascii_case("config");
        live.then_some(Kind::SystemHive)
    }
}

/// Whether a file is such a hive, or a transaction log of one.
fn is_with_log(file: &Path, is_hive: impl Fn(&Path) -> bool) -> bool {
    let extension = file.extension().unwrap_or_default();
    let mut logs = ["LOG1", "LOG2"].iter();
    let is_log = logs.any(|log| extension.eq_ignore_ascii_case(log));
    is_hive(file) || (is_log && is_hive(&file.with_extension("")))
}

/// A `SYSTEM` hive that is not where Windows keeps it, and no old copy: what
/// was collected can be sorted into folders.
fn is_spare_hive(path: &Path) -> bool {
    let mut parts = path.components().map(|part| part.as_os_str());
    let is_system = path
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("SYSTEM"));
    let is_old = |part: &std::ffi::OsStr| {
        let old = ["RegBack", "repair"];
        is_old_windows(part) || old.iter().any(|old| part.eq_ignore_ascii_case(old))
    };
    is_system && kind_of(path).is_none() && !parts.any(is_old)
}

/// Whether a file begins as a hive does. One that cannot be read may do so,
/// and is reported when it is read.
fn has_hive_header(path: &Path) -> bool {
    use std::io::Read;
    let mut header = [0; 4];
    let read = std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut header));
    match read {
        Ok(()) => header == *b"regf",
        Err(e) => e.kind() != std::io::ErrorKind::UnexpectedEof,
    }
}

/// Run the jobs, largest file first, and return the results in path order.
fn read_all(mut jobs: Vec<Job>, threads: usize) -> Vec<(usize, Found)> {
    jobs.sort_by_key(|job| std::cmp::Reverse(job.size));
    let next = AtomicUsize::new(0);
    let shared = Shared::default();
    let work = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(job) = jobs.get(index) else {
                return done;
            };
            done.push((index, read_file(job, &shared)));
        }
    };
    let done = std::thread::scope(|scope| {
        let mut done = Vec::new();
        let mut workers = Vec::new();
        for _ in 0..threads.clamp(1, jobs.len().max(1)) {
            let builder = std::thread::Builder::new().stack_size(WORKER_STACK);
            match builder.spawn_scoped(scope, work) {
                Ok(worker) => workers.push(worker),
                // No thread to be had: this one does the work.
                Err(_) => {
                    done.extend(work());
                    break;
                }
            }
        }
        // A worker that died loses its results; `in_path_order` lists them.
        done.extend(workers.into_iter().filter_map(|w| w.join().ok()).flatten());
        done
    });
    in_path_order(&jobs, done)
}

/// Each job's result with its root, in path order. A job with none was lost
/// with its worker, and says so.
fn in_path_order(jobs: &[Job], done: Vec<(usize, Found)>) -> Vec<(usize, Found)> {
    let mut results: Vec<Option<Found>> = jobs.iter().map(|_| None).collect();
    for (index, found) in done {
        if let Some(slot) = results.get_mut(index) {
            *slot = Some(found);
        }
    }
    let mut results: Vec<(&Job, Found)> = jobs
        .iter()
        .zip(results)
        .map(|(job, found)| {
            let lost = || unread(job, "the thread reading this file died");
            (job, found.unwrap_or_else(lost))
        })
        .collect();
    results.sort_by(|(a, _), (b, _)| (a.root, &a.path).cmp(&(b.root, &b.path)));
    results
        .into_iter()
        .map(|(job, found)| (job.root, found))
        .collect()
}

/// A file that gave nothing, and why.
fn unread(job: &Job, why: &str) -> Found {
    let channel = match job.kind {
        Kind::Log => channel_from_name(&job.path),
        Kind::Prefetch => PREFETCH.to_owned(),
        Kind::SystemHive => SYSTEM_HIVE.to_owned(),
    };
    failed(&channel, &job.path, why.to_owned())
}

/// One file. The parsers read hostile bytes: should one panic, that file is
/// reported and the rest are still read.
fn read_file(job: &Job, shared: &Shared) -> Found {
    catch_unwind(AssertUnwindSafe(|| match job.kind {
        Kind::Log if is_forwarded(&job.path) => read_forwarded(&job.path, shared),
        Kind::Log => read_log(&job.path, shared),
        Kind::Prefetch => read_prefetch(&job.path),
        Kind::SystemHive => read_system_hive(&job.path),
    }))
    .unwrap_or_else(|_| unread(job, "the parser panicked"))
}

fn failed(channel: &str, path: &Path, error: String) -> Found {
    Found {
        coverage: vec![Coverage::failed(channel, path, error)],
        ..Found::default()
    }
}

/// The channel a log's filename stands for, with `%4` (or, percent-encoded
/// again, `%254`) for `/`. A full log that Windows put away is named
/// `Archive-<channel>-<time>`.
fn channel_from_name(path: &Path) -> String {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let is_time = |c: char| c == '-' || c.is_ascii_digit();
    let archived = stem.strip_prefix("Archive-");
    let archived = archived.map(|name| name.trim_end_matches(is_time));
    let stem = archived.filter(|name| !name.is_empty()).unwrap_or(&stem);
    stem.replace("%254", "/").replace("%4", "/")
}

fn is_forwarded(path: &Path) -> bool {
    path.file_stem()
        .is_some_and(|stem| stem.eq_ignore_ascii_case(FORWARDED))
}

/// The records in this log are other computers', under their own channel
/// names, so they are reported and not used. An intact empty log is nothing.
fn read_forwarded(path: &Path, shared: &Shared) -> Found {
    let mut records = false;
    let read = visit_evtx_file_sharing(
        path,
        (&ParseOptions::new(), &MapIndex::default()),
        &shared.reading,
        // Read to the end, so that damage is counted.
        &mut |_| {
            records = true;
            Ok::<(), std::convert::Infallible>(())
        },
    );
    let mut coverage = Coverage::failed(
        FORWARDED,
        path,
        "forwarded events from other computers are not read".to_owned(),
    );
    match read {
        Ok(skipped) if !records && skipped == ReadReport::default() => return Found::default(),
        Ok(mut skipped) => {
            coverage.error = joined([coverage.error, skipped.stopped.take()]);
            coverage.skipped = skipped;
        }
        Err(VisitError::Parse(error)) => {
            coverage.error = joined([coverage.error, Some(error.to_string())]);
        }
        Err(VisitError::Visitor(never)) => match never {},
    }
    Found {
        coverage: vec![coverage],
        ..Found::default()
    }
}

/// What went wrong with one file, as one text.
fn joined<const N: usize>(errors: [Option<String>; N]) -> Option<String> {
    let errors: Vec<String> = errors.into_iter().flatten().collect();
    (!errors.is_empty()).then(|| errors.join("; "))
}

/// What may be kept of a log for each of its bytes: a few bytes of a crafted
/// one can stand for any amount of text. The densest kind of event, System 6005,
/// takes 1.41 bytes for each of its record's, and the densest log of 941 real
/// ones 0.99.
const KEPT_PER_BYTE: u64 = 3;
/// What all logs may keep beside that.
const KEPT_ALLOWANCE: u64 = 32 << 20;

/// What the files of a run share. Each may first use what its own size allows,
/// which is enough for any real one, so neither the order they are read in nor
/// a folder of crafted ones takes anything from it.
struct Shared {
    reading: Allowance,
    /// Bytes left of `KEPT_ALLOWANCE`.
    kept: AtomicU64,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            reading: Allowance::default(),
            kept: AtomicU64::new(KEPT_ALLOWANCE),
        }
    }
}

impl Shared {
    /// Takes `size` bytes from `own`, and what that lacks from the shared
    /// ones. False, and nothing taken, when both are not enough.
    fn keep(&self, own: &mut u64, size: u64) -> bool {
        let lacking = size.saturating_sub(*own);
        let take = |left: u64| left.checked_sub(lacking);
        let taken = lacking == 0
            || self
                .kept
                .try_update(Ordering::Relaxed, Ordering::Relaxed, take)
                .is_ok();
        if taken {
            *own = own.saturating_sub(size);
        }
        taken
    }
}

/// The times of the first and last record of something, `None` for no live one.
type Span = Option<(DateTime<Utc>, DateTime<Utc>)>;

/// Of which channels the records of one log are.
struct Channels {
    /// The one that the name of the file says, if it is wanted.
    named: Option<String>,
    /// The wanted ones, in the order found, with their live records.
    wanted: Vec<(String, Span)>,
    /// The number of records of each channel that the name does not say.
    foreign: BTreeMap<String, u64>,
    /// Whether any record says its channel.
    is_told: bool,
    /// The channel of the file's name, and whether a record is of it.
    own: (String, bool),
    /// The chunk the first record is in.
    first_chunk: Option<i64>,
}

impl Channels {
    fn of(path: &Path) -> Channels {
        let own = channel_from_name(path);
        Channels {
            named: Some(own.clone()).filter(|name| is_wanted_channel(name)),
            wanted: Vec::new(),
            foreign: BTreeMap::new(),
            is_told: false,
            own: (own, false),
            first_chunk: None,
        }
    }

    /// Notes a record, and gives the place of its channel in `wanted`.
    fn add(&mut self, channel: &str) -> Option<usize> {
        if channel.is_empty() {
            return None;
        }
        self.is_told = true;
        self.own.1 |= self.own.0.eq_ignore_ascii_case(channel);
        let named = self.named.as_deref();
        if named.is_some_and(|named| !named.eq_ignore_ascii_case(channel)) {
            // A crafted log can have a name in each record.
            let is_new = !self.foreign.contains_key(channel);
            let name = if is_new && self.foreign.len() >= FOREIGN {
                "others"
            } else {
                channel
            };
            *self.foreign.entry(name.to_owned()).or_default() += 1;
        }
        let known = |(name, _): &(String, Span)| name.eq_ignore_ascii_case(channel);
        if let Some(at) = self.wanted.iter().position(known) {
            return Some(at);
        }
        is_wanted_channel(channel).then(|| {
            self.wanted.push((channel.to_owned(), None));
            self.wanted.len() - 1
        })
    }

    /// Whether the file is left at a record in `chunk`: its name says no wanted
    /// channel, and no record of the first chunk is of one. What stands first
    /// decides nothing alone: an export can hold several channels, and one
    /// planted record must not hide a log.
    fn is_other(&mut self, chunk: i64) -> bool {
        let first = *self.first_chunk.get_or_insert(chunk);
        self.named.is_none() && self.wanted.is_empty() && chunk != first
    }

    /// What the file holds that its name does not say.
    fn odd(&self) -> Option<String> {
        let all: u64 = self.foreign.values().sum();
        let names = self.foreign.keys();
        let names: Vec<String> = names.map(|name| one_line(name, 60)).collect();
        let are = if all == 1 { "is" } else { "are" };
        (all > 0).then(|| {
            format!(
                "{all} of its records {are} of other channels than its name says: {}. They are used \
                 as those of a log of that channel are, if it is one that a report uses",
                names.join(", ")
            )
        })
    }
}

/// How many channels are told apart that the name of a log does not say.
const FOREIGN: usize = 5;

/// A log that has the name of a wanted channel, or a record of one in its first
/// chunk; anything else is left after that chunk.
fn read_log(path: &Path, shared: &Shared) -> Found {
    let mut found = Found::default();
    let mut computers: BTreeMap<String, Named> = BTreeMap::new();
    let mut channels = Channels::of(path);
    let mut unreadable = 0;
    let size = path.metadata().map_or(0, |m| m.len());
    let mut room = size.saturating_mul(KEPT_PER_BYTE);
    let file = path.into();
    let mut full: Option<String> = None;
    let read = visit_evtx_file_sharing(
        path,
        (&ParseOptions::new(), &MapIndex::default()),
        &shared.reading,
        &mut |record| {
            if channels.is_other(record.chunk_number) {
                return Err(());
            }
            let channel = channels.add(&record.channel);
            let Some(time) = parse_rfc3339_utc(&record.time_created) else {
                unreadable += 1;
                return Ok(());
            };
            // The rest is still read, so that damage is counted.
            let Some(channel) = channel.filter(|_| full.is_none()) else {
                return Ok(());
            };
            let event = is_wanted(&record.channel, record.event_id)
                .then(|| RawEvent::from_record_of(&file, &record))
                .flatten();
            let new_name = !computers.contains_key(&record.computer);
            let size = event.as_ref().map_or(0, RawEvent::size)
                + if new_name { record.computer.len() } else { 0 };
            if !shared.keep(&mut room, size as u64) {
                full = Some(format!(
                    "the events from record {} on are not used: they hold far more than \
                     those of a log of its size should",
                    record.event_record_id
                ));
                return Ok(());
            }
            found.events.extend(event);
            // A recovered record is left over from earlier: it says nothing
            // about what the log covers now, or what the host is called.
            if record.hidden_record == "True" {
                return Ok(());
            }
            let span = &mut channels.wanted[channel].1;
            *span = Some(span.map_or((time, time), |(a, b)| (a.min(time), b.max(time))));
            if !record.computer.is_empty() {
                let id = record.event_record_id;
                if let Some(Named { records, times }) = computers.get_mut(&record.computer) {
                    *records = (records.0.min(id), records.1.max(id));
                    *times = (times.0.min(time), times.1.max(time));
                } else {
                    let named = Named {
                        records: (id, id),
                        times: (time, time),
                    };
                    computers.insert(record.computer.clone(), named);
                }
                if found.newest.as_ref().is_none_or(|(t, _)| *t <= time) {
                    found.newest = Some((time, record.computer));
                }
            }
            Ok(())
        },
    );
    if !computers.is_empty() {
        found.computers.push(computers);
    }
    let (mut skipped, error) = match read {
        Ok(mut report) => {
            let stopped = report.stopped.take();
            (report, joined([full, stopped]))
        }
        Err(VisitError::Parse(error)) => (ReadReport::default(), Some(error.to_string())),
        // Not a channel we read. An export or a renamed copy can hold one later.
        Err(VisitError::Visitor(())) => {
            if !channels.own.1 {
                found.coverage.push(Coverage {
                    error: None,
                    ..Coverage::failed(LEFT, path, String::new())
                });
            }
            return found;
        }
    };
    skipped.records_skipped += unreadable;
    let lost = error.is_some() || skipped != ReadReport::default();
    let foreign = channels.odd();
    let mut of = channels.wanted;
    // With no record of its own only the filename says what the log was. An
    // intact, empty log of another channel is not a source.
    let is_own = |name: &str| of.iter().any(|(known, _)| known.eq_ignore_ascii_case(name));
    match &channels.named {
        Some(name) if !is_own(name) => of.push((name.clone(), None)),
        None if of.is_empty() && lost && !channels.is_told => {
            of.push((channel_from_name(path), None))
        }
        _ => {}
    }
    for (channel, span) in of {
        let named = channels.named.as_deref();
        let is_named = named.is_some_and(|named| named.eq_ignore_ascii_case(&channel));
        found.coverage.push(Coverage {
            channel,
            file: path.to_path_buf(),
            first: span.map(|s| s.0),
            last: span.map(|s| s.1),
            skipped: skipped.clone(),
            error: error.clone(),
            foreign: foreign.clone().filter(|_| is_named),
        });
    }
    found
}

fn read_prefetch(path: &Path) -> Found {
    let parsed = std::fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(|data| {
            triage_prefetch::format::parse_file_bytes(&data).map_err(|e| e.to_string())
        });
    let file = match parsed {
        Ok(file) => file,
        Err(error) => return failed(PREFETCH, path, error),
    };
    let mut found = Found::default();
    for &ticks in &file.run_times {
        match filetime_to_datetime(i128::from(ticks)) {
            Some(time) => found.prefetch.push(PrefetchRun {
                exe: file.executable_name.clone(),
                time,
                file: path.to_path_buf(),
            }),
            None => found.coverage.push(Coverage::failed(
                NOTES,
                path,
                format!("run time {ticks:#x} is out of range"),
            )),
        }
    }
    found
}

fn read_system_hive(path: &Path) -> Found {
    let logs = log_siblings(path);
    let mut hive = match Hive::open(path, &logs, false) {
        Ok(hive) => hive,
        Err(error) => return failed(SYSTEM_HIVE, path, error.to_string()),
    };
    let mut found = Found::default();
    let mut problems = Vec::new();
    for log in &logs {
        if let Err(error) = std::fs::read(log) {
            let name = log.file_name().unwrap_or_default().to_string_lossy();
            problems.push(format!("{name} could not be read: {error}"));
        }
    }
    // As most hives of a running computer are.
    if hive.may_be_out_of_date() && problems.is_empty() {
        let note = "the hive is dirty, so its addresses may be out of date";
        let note = Coverage::failed(NOTES, path, note.to_owned());
        found.coverage.push(note);
    }
    if let Err(problem) = read_interfaces(&mut hive, &mut found) {
        problems.push(problem);
    }
    found.coverage.push(Coverage {
        channel: SYSTEM_HIVE.to_owned(),
        file: path.to_path_buf(),
        first: None,
        last: None,
        skipped: ReadReport::default(),
        error: (!problems.is_empty()).then(|| problems.join("; ")),
        foreign: None,
    });
    found
}

/// The computer name and interface addresses of the current control set.
fn read_interfaces(hive: &mut Hive, found: &mut Found) -> Result<(), String> {
    let current = hive
        .get_key("Select")
        .and_then(|key| value(&key, "Current").parse::<u32>().ok())
        .ok_or_else(|| r"no Select\Current value".to_owned())?;
    let set = format!("ControlSet{current:03}");
    let name = hive
        .get_key(&format!(r"{set}\Control\ComputerName\ComputerName"))
        .map(|key| value(&key, "ComputerName"))
        .filter(|name| !name.is_empty());
    found.hive_names.extend(name);
    let interfaces = format!(r"{set}\Services\Tcpip\Parameters\Interfaces");
    let mut key = hive
        .get_key(&interfaces)
        .ok_or_else(|| format!("no {interfaces} key"))?;
    for interface in hive.sub_keys(&mut key) {
        found.addresses.extend(interface_addresses(
            &value(&interface, "IPAddress"),
            &value(&interface, "DhcpIPAddress"),
            &value(&interface, "LeaseObtainedTime"),
            &value(&interface, "LeaseTerminatesTime"),
        ));
    }
    Ok(())
}

/// A value as text, "" when the key has none of that name.
fn value(key: &CellKeyNode, name: &str) -> String {
    key.get_value(name)
        .map(|v| render_value_data(&value_content(&v)))
        .unwrap_or_default()
}

/// One TCP/IP interface's addresses. `static_ips` may list several; the lease
/// times are Unix seconds and date only the DHCP one.
fn interface_addresses(
    static_ips: &str,
    dhcp_ip: &str,
    obtained: &str,
    terminates: &str,
) -> Vec<Address> {
    let time = |seconds: &str| {
        let seconds = seconds.parse().ok().filter(|&s| s > 0)?;
        WinTimestamp::from_unix(seconds).datetime()
    };
    let fixed = static_ips
        .split(|c: char| c.is_whitespace() || c == '\0')
        .filter_map(host_address)
        .map(|ip| Address {
            ip,
            first: None,
            last: None,
        });
    let leased = host_address(dhcp_ip).map(|ip| Address {
        ip,
        first: time(obtained),
        last: time(terminates),
    });
    fixed.chain(leased).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(ip: &str, first: Option<&str>, last: Option<&str>) -> Address {
        let time = |t: Option<&str>| t.and_then(parse_rfc3339_utc);
        Address {
            ip: ip.parse().unwrap(),
            first: time(first),
            last: time(last),
        }
    }

    #[test]
    fn static_addresses_are_undated_and_a_lease_dates_the_dhcp_one() {
        assert_eq!(
            interface_addresses("10.0.0.5 10.0.0.6", "", "", ""),
            [
                address("10.0.0.5", None, None),
                address("10.0.0.6", None, None)
            ]
        );
        assert_eq!(
            interface_addresses("0.0.0.0", "10.0.0.7", "1767225600", "1767229200"),
            [address(
                "10.0.0.7",
                Some("2026-01-01T00:00:00Z"),
                Some("2026-01-01T01:00:00Z")
            )]
        );
    }

    #[test]
    fn any_interface_values_are_accepted() {
        for text in ["", "0.0.0.0", "junk", "-1", "9223372036854775807", "%"] {
            assert!(
                interface_addresses(text, text, text, text).is_empty(),
                "{text}"
            );
        }
        for lease in ["", "0", "-1", "junk", "9223372036854775807"] {
            assert_eq!(
                interface_addresses("", "10.0.0.7", lease, lease),
                [address("10.0.0.7", None, None)],
                "{lease}"
            );
        }
    }

    #[test]
    fn a_log_name_gives_its_channel() {
        for (file, channel) in [
            ("Security.evtx", "Security"),
            (
                "Microsoft-Windows-WinRM%4Operational.evtx",
                "Microsoft-Windows-WinRM/Operational",
            ),
            ("OpenSSH%254Operational.evtx", "OpenSSH/Operational"),
        ] {
            assert_eq!(channel_from_name(Path::new(file)), channel);
        }
    }

    #[test]
    fn a_job_with_no_result_is_listed_as_unread() {
        let job = |path: &str| Job {
            root: 0,
            kind: Kind::Log,
            path: PathBuf::from(path),
            size: 0,
        };
        let jobs = [job("a.evtx"), job("Security.evtx")];
        let results = in_path_order(&jobs, vec![(0, Found::default())]);
        assert_eq!(results.len(), 2);
        let lost = &results[0].1.coverage[0];
        assert_eq!(lost.file, PathBuf::from("Security.evtx"));
        assert!(lost.error.is_some());
    }
}
