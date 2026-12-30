//! How programs are named.

use super::logons::Done;
use super::order::{is_outside, Rank, COMMAND, UNKNOWNS};
use super::text::{brief, list, number};
use super::updaters::updater;
use super::who::{all_of, By};
use super::windows::{bare, has_in, is_guid};
use crate::action::text::file_name;
use crate::ActionKind;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

/// Follows the name of a program that the collector ran.
pub(super) const COLLECTOR: &str = " [collector, by its name]";

/// ` (a Windows name in the wrong folder)`, and other marks of a place.
pub(super) fn mark(place: Option<&str>) -> String {
    place.map_or_else(String::new, |place| format!(" {place}"))
}

struct Ran {
    path: String,
    count: usize,
    /// The names or paths that this one stands for.
    paths: HashSet<String>,
    by_collector: bool,
    /// Whether it is last for that. See [`super::order`].
    late: bool,
    misplaced: Option<&'static str>,
    /// Who ran it, where that is asked for.
    by: By,
}

/// Programs with how often each ran, in the order of [`super::order`].
#[derive(Default)]
pub(super) struct Programs(BTreeMap<Rc<str>, Ran>);

impl Programs {
    /// Of those that ran a program from elsewhere, a shell, a tool, or what a
    /// shell started.
    pub fn notable<'a>(done: impl Iterator<Item = &'a Done<'a>>) -> Programs {
        let mut programs = Programs::default();
        let is_notable = |rank: Rank| rank.outside || rank.tool || rank.typed;
        for done in done.filter(|done| is_notable(done.rank)) {
            programs.add(done);
        }
        programs
    }

    pub fn add(&mut self, done: &Done) {
        let a = done.action;
        if a.kind != ActionKind::Process || a.image.is_empty() {
            return;
        }
        let image = short(&a.image);
        let known = self.0.entry(done.key.clone()).or_insert_with(|| Ran {
            path: image.to_owned(),
            count: 0,
            paths: HashSet::new(),
            by_collector: true,
            late: true,
            misplaced: done.misplaced,
            by: By::default(),
        });
        known.count += 1;
        known.paths.insert(image.to_lowercase());
        known.by_collector &= a.collector;
        known.late &= a.collector && done.rank.late;
        if let Some(by) = &done.by {
            known.by.add(by, a.time);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `a.exe 1x, b.exe 12x`, or "" for none.
    pub fn text(&self, most: usize) -> String {
        list(self.texts().into_iter().map(|(text, _)| text), most)
    }

    /// The same, after who ran them: `by CORP\bob from 10.0.0.7 by SMB: a.exe
    /// 1x`, once for all that the same people ran.
    pub fn by_who(&self, most: usize) -> Vec<String> {
        let mut texts = self.texts();
        let more = texts.len().saturating_sub(most);
        texts.truncate(most);
        let mut groups: Vec<(By, Vec<String>)> = Vec::new();
        let mut places: HashMap<Vec<&str>, usize> = HashMap::new();
        for (text, ran) in texts {
            let place = *places.entry(ran.by.names()).or_insert(groups.len());
            if place == groups.len() {
                groups.push((By::default(), Vec::new()));
            }
            let (by, programs) = &mut groups[place];
            by.extend(&ran.by);
            programs.push(text);
        }
        let groups = groups.iter();
        let lines = groups.map(|(by, texts)| format!("{}: {}", all_of(by), texts.join(", ")));
        let more = (more > 0).then(|| format!("+{more} more (actions.csv)"));
        lines.chain(more).collect()
    }

    fn texts(&self) -> Vec<(String, &Ran)> {
        let mut all: Vec<_> = self.0.iter().collect();
        all.sort_by_key(|(key, ran)| (ran.late, ran.by_collector, is_updater(key), ran.count));
        let texts = all.iter().map(|(key, ran)| {
            let place = mark(ran.misplaced);
            let mark = if ran.by_collector { COLLECTOR } else { "" };
            let forms = forms(key, ran.paths.len());
            let path = brief(&ran.path, COMMAND);
            let text = format!("{path}{place}{mark} {}x{forms}", ran.count);
            (text, *ran)
        });
        texts.collect()
    }
}

/// The programs in `\Program Files` that are no shell or tool, each by its last
/// folder and its name, with the versions of one as one. `None` for none.
pub(super) fn installed<'a>(done: impl Iterator<Item = &'a Done<'a>>) -> Option<String> {
    let mut images: HashMap<&str, usize> = HashMap::new();
    let done = done.filter(|done| !done.rank.outside && !done.rank.tool);
    for a in done.map(|done| done.action) {
        if a.kind == ActionKind::Process {
            *images.entry(&a.image).or_default() += 1;
        }
    }
    let mut programs: BTreeMap<String, (String, usize, HashSet<String>)> = BTreeMap::new();
    let mut updaters = 0;
    for (image, runs) in images {
        if !is_installed(image) {
            continue;
        }
        if is_updater(&key(image)) {
            updaters += runs;
            continue;
        }
        let path = bare(image).replace('/', "\\");
        let (folders, name) = path.rsplit_once('\\').unwrap_or(("", &path));
        let folders: Vec<&str> = folders.split('\\').map(without_version).collect();
        let last = folders.iter().rev().find(|folder| !folder.is_empty());
        let label = format!(r"{}\{name}", last.unwrap_or(&""));
        let key = format!(r"{}\{name}", folders.join(r"\")).to_lowercase();
        let known = programs.entry(key);
        let (_, all, paths) = known.or_insert_with(|| (label, 0, HashSet::new()));
        *all += runs;
        paths.insert(path.to_lowercase());
    }
    if programs.is_empty() {
        return None;
    }
    let mut programs: Vec<_> = programs.into_iter().collect();
    programs.sort_by(|(a, (_, few, _)), (b, (_, many, _))| (few, a).cmp(&(many, b)));
    let texts = programs.iter().map(|(_, (label, runs, paths))| {
        let versions = match paths.len() {
            1 => String::new(),
            more => format!(" ({more} versions)"),
        };
        format!("{} {runs}x{versions}", brief(label, COMMAND))
    });
    let mut text = list(texts, UNKNOWNS);
    if updaters > 0 {
        text += &format!("; {} of known updaters", number(updaters, "run"));
    }
    Some(text)
}

/// Whether a path begins with one of the two folders that programs are
/// installed in, whatever its drive.
fn is_installed(image: &str) -> bool {
    let folder = bare(image).split(['\\', '/']).nth(1).unwrap_or("");
    ["program files", "program files (x86)"].contains(&&*folder.to_lowercase())
}

/// A folder without the version in its name, "" for one that is no more than
/// that or a GUID: `1.2.3`, `Some.App_1.2.0_x64__8abc`.
fn without_version(folder: &str) -> &str {
    let is_version = |text: &str| {
        text.starts_with(|c: char| c.is_ascii_digit())
            && text.contains('.')
            && text.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    if is_version(folder) || is_guid(folder.trim_start_matches('{').trim_end_matches('}')) {
        return "";
    }
    match folder.split_once('_') {
        Some((app, rest)) if is_version(rest.split('_').next().unwrap_or("")) => app,
        _ => folder,
    }
}

/// What a program is counted by: its path without its GUIDs, or for an updater
/// which one it is.
pub(super) fn key(image: &str) -> String {
    updater(image).map_or_else(|| shape(image), |known| format!("*{known}"))
}

/// Whether a [`key`] is that of an updater.
pub(super) fn is_updater(key: &str) -> bool {
    key.starts_with('*')
}

/// What is said of a path that stands for several of one [`key`].
pub(super) fn forms(key: &str, paths: usize) -> String {
    match paths {
        0 | 1 => String::new(),
        _ if is_updater(key) => format!(" ({paths} versions or folders)"),
        _ => format!(" (in {paths} folders that differ in a GUID)"),
    }
}

/// A path in lower case with `<>`, which no path can have, for each GUID, as installers name their
/// folders anew each time.
pub(super) fn shape(path: &str) -> String {
    let path = path.to_lowercase();
    let is_of = |c: char| c.is_ascii_hexdigit() || c == '-';
    let parts = path.split_inclusive(|c: char| !is_of(c)).map(|part| {
        let text = part.trim_end_matches(|c: char| !is_of(c));
        if is_guid(text) {
            format!("<>{}", &part[text.len()..])
        } else {
            part.to_owned()
        }
    });
    let shape: String = parts.collect();
    shape.replace("{<>}", "<>")
}

/// A program by its name alone where it is the one Windows has of that name,
/// or was installed as programs are; else by its whole path.
pub(super) fn program_name(image: &str) -> &str {
    let path = image.to_lowercase();
    let installed = path
        .get(1..)
        .is_some_and(|rest| path.starts_with('c') && rest.starts_with(r":\program files"));
    if installed && !is_outside(image) {
        file_name(image)
    } else {
        short(image)
    }
}

/// A program by its name alone where it is Windows' own, in the folders that
/// most of it is in: `svchost.exe` in another one is no part of Windows, and
/// neither is a name there that Windows does not have. On another drive than
/// the usual one, all of the path is said.
pub(super) fn short(image: &str) -> &str {
    let path = image.to_lowercase();
    let Some((folder, name)) = path.rsplit_once('\\') else {
        return image;
    };
    let folder = folder.strip_prefix(r"c:\windows");
    let is_plain = |folder: &str| ["", r"\system32", POWERSHELL].contains(&folder);
    if folder.is_some_and(|folder| is_plain(folder) && has_in(folder, name)) {
        file_name(image)
    } else {
        image
    }
}

const POWERSHELL: &str = r"\system32\windowspowershell\v1.0";
