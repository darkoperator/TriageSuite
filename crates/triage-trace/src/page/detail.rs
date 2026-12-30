//! What was done in the logons of one line. What is alike in several of them
//! is told once.

use super::entry::{all_ids, said_of_ids};
use super::first::TO_READ;
use super::logons::{named, unknown, Done, Entry, UNKNOWN};
use super::order::{is_outside, Connected, Judge, Rank, COMMAND, KINDS, LATEST, NAMES, RAREST};
use super::programs::{key, short, COLLECTOR};
use super::tally::Tally;
use super::text::{brief, list, number, safe, when, Page};
use super::user_services;
use crate::action::text::{arguments, file_name};
use crate::{fold, Action, ActionKind, Fold, Link, Trace};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Where a line of it begins, and what follows below one.
const INDENT: usize = 6;
const BELOW: usize = 10;
/// What is said of a line is not said again below it when it is longer.
const REPEATED: usize = 40;

pub(super) fn print(page: &mut Page, trace: &Trace, entry: &Entry, judge: &Judge) {
    let line = entry.line;
    let logons = Tally::of_logons(line);
    let logons = if line.unplaced {
        "no logon known".to_owned()
    } else {
        logons.to_string()
    };
    let mut told = Told::of(entry);
    told.of_ids = said_of_ids(trace, line).unwrap_or_default().to_owned();
    let who = match &*told.account {
        "" => "not recorded".to_owned(),
        account => brief(account, COMMAND),
    };
    let number_of = entry.number;
    let text =
        format!("[{number_of}] in detail, {logons}, account {who} unless a line says otherwise:");
    page.text(2, &text);

    let mut logons: HashMap<&str, usize> = HashMap::new();
    if line.count > 1 {
        for &group in &line.groups {
            let actions = trace.groups.get(group).into_iter().flat_map(|g| &g.actions);
            for a in actions.filter_map(|&at| trace.actions.get(at)) {
                logons.insert(&a.id, group);
            }
        }
    }
    let listed: Vec<&Done> = entry.done.iter().filter(|done| done.listed).collect();
    let by_id: HashMap<&str, &Done> = listed
        .iter()
        .map(|done| (&*done.action.id, *done))
        .collect();
    let shared: Vec<Action>;
    let actions: Vec<&Action> = if line.count > 1 {
        shared = listed.iter().map(|done| of_any(done.action)).collect();
        shared.iter().collect()
    } else {
        listed.iter().map(|done| done.action).collect()
    };
    // What was done from one source is never one with what was from another.
    let mut sides: BTreeMap<Option<&str>, Vec<&Action>> = BTreeMap::new();
    for (done, action) in listed.iter().zip(actions) {
        sides.entry(done.taken.as_deref()).or_default().push(action);
    }
    let mut folds: Vec<(Rank, Fold)> = sides
        .values()
        .flat_map(|actions| fold(actions))
        .map(|fold| {
            let done = fold.ids.iter().filter_map(|id| by_id.get(&**id));
            (Rank::of(done.map(|done| done.rank)), fold)
        })
        .collect();
    folds.sort_by_key(|(rank, fold)| (fold.routine.is_some(), rank.key(), fold.first));

    let is_shown = chosen(&folds);
    let mut at = is_shown.iter();
    let (shown, cut): (Vec<_>, Vec<_>) = folds
        .into_iter()
        .partition(|_| at.next().is_some_and(|&is_shown| is_shown));
    for (_, fold) in &shown {
        let of = |id: &String| logons.get(&**id).copied();
        let within: HashSet<usize> = fold.ids.iter().filter_map(of).collect();
        let within = (line.count > 1 && fold.count > 1).then_some((within.len(), line.count));
        let target = fold.ids.iter().find_map(|id| judge.target(id));
        let share = share(fold, &by_id);
        let shells = fold.ids.iter().filter_map(|id| judge.behind_shell(id));
        let shells: BTreeSet<&str> = shells.map(short).collect();
        let done = || fold.ids.iter().filter_map(|id| by_id.get(&**id));
        let beside = Beside {
            to_read: done().any(|done| done.to_read),
            misplaced: done().find_map(|done| done.misplaced),
            taken: done().find_map(|done| done.taken.as_deref()),
            within,
            target,
            share,
            shells,
        };
        kind(page, (fold, entry), beside, &mut told);
    }
    if !cut.is_empty() {
        let done = || {
            let ids = cut.iter().flat_map(|(_, fold)| &fold.ids);
            ids.filter_map(|id| by_id.get(&**id).copied())
        };
        let rest = Tally::of_actions(done().map(|done| done.action));
        let kinds = number(cut.len(), "more kind");
        let text = format!("+{kinds} of action: {rest}{} (actions.csv)", named(done()));
        page.text(INDENT, &text);
    }
    let shells = entry.done.iter().filter(|done| done.wrapper);
    let shells = Tally::of_actions(shells.map(|done| done.action));
    if !shells.is_empty() {
        let text = format!(
            "not listed: {shells} of cmd.exe that only ran one of the commands of this logon \
             (actions.csv)"
        );
        page.text(INDENT, &text);
    }
    let others = entry.done.iter();
    let others = others.filter(|done| !done.listed && !done.wrapper && !done.of_user);
    let (new, others): (Vec<&Done>, Vec<&Done>) = others.partition(|done| done.unknown);
    let others = Tally::of_actions(others.iter().map(|done| done.action));
    let mut parts = Vec::new();
    if !others.is_empty() {
        parts.push(format!(
            "{others} of programs in \\Windows and \\Program Files that are no shell or tool"
        ));
    }
    if let Some((_, names)) = unknown(new.iter().copied()) {
        let new = Tally::of_actions(new.iter().map(|done| done.action));
        parts.push(format!("{new} of programs {UNKNOWN}: {names}"));
    }
    let of_users = user_services::text(entry.done.iter().filter(|done| done.of_user));
    parts.extend((!of_users.is_empty()).then_some(of_users));
    if !parts.is_empty() {
        let text = format!("not listed: {} (actions.csv)", parts.join("; "));
        page.text(INDENT, &text);
    }
}

/// Which kinds have a place, by [`super::order`].
fn chosen(folds: &[(Rank, Fold)]) -> Vec<bool> {
    let first = if folds.len() > KINDS {
        KINDS - RAREST - LATEST
    } else {
        KINDS
    };
    let mut is_shown: Vec<bool> = (0..folds.len()).map(|at| at < first).collect();
    let mut keys: HashMap<&str, String> = HashMap::new();
    for (_, fold) in folds {
        keys.entry(&fold.name).or_insert_with(|| key(&fold.name));
    }
    let of = |fold: &Fold| keys.get(&*fold.name);
    let mut counts: HashMap<_, usize> = HashMap::new();
    for (_, fold) in folds.iter().filter(|(_, fold)| !fold.name.is_empty()) {
        *counts.entry(of(fold)).or_default() += fold.count;
    }
    let is_process = |fold: &Fold| fold.kind == ActionKind::Process && !fold.name.is_empty();
    // What is late or routine has none of these places.
    let early = || {
        let kinds = folds.iter().enumerate().skip(first);
        kinds.filter(|(_, (rank, fold))| !rank.late && fold.routine.is_none())
    };
    let mut rarest: Vec<_> = early()
        .filter(|(_, (_, fold))| is_process(fold))
        .map(|(at, (_, fold))| (counts.get(&of(fold)).copied(), at))
        .collect();
    rarest.sort_unstable();
    for (_, at) in rarest.into_iter().take(RAREST) {
        is_shown[at] = true;
    }
    let mut latest: Vec<_> = early()
        .filter(|(at, _)| !is_shown[*at])
        .map(|(at, (_, fold))| (Reverse(fold.last), at))
        .collect();
    latest.sort_unstable();
    for (_, at) in latest.into_iter().take(LATEST) {
        is_shown[at] = true;
    }
    // Places that nobody took are for the next in order.
    let free = KINDS.saturating_sub(is_shown.iter().filter(|&&shown| shown).count());
    let next = is_shown.iter_mut().filter(|shown| !**shown);
    next.take(free).for_each(|shown| *shown = true);
    is_shown
}

/// Accesses to a share, all of a line added up. On `IPC$` they open the pipes
/// of services, and no files.
fn share(fold: &Fold, by_id: &HashMap<&str, &Done>) -> Option<String> {
    if fold.kind != ActionKind::Share {
        return None;
    }
    let of = |id: &String| by_id.get(&**id).map(|done| done.action);
    let first = fold.ids.iter().filter_map(of).min_by_key(|a| a.time)?;
    let sum = |of: fn(&Action) -> usize| {
        let all = fold.ids.iter().filter_map(|id| by_id.get(&**id));
        all.map(|done| of(done.action)).sum::<usize>()
    };
    let count = sum(accesses);
    let is_pipe = file_name(&first.name).eq_ignore_ascii_case("IPC$");
    let (label, file) = match (&*first.first_written, &*first.first_file) {
        ("", file) => ("the first", file),
        (file, _) if is_pipe => ("the first", file),
        (file, _) => ("the first written", file),
    };
    let mut text = format!("share {}: ", first.name);
    text += &if is_pipe {
        number(count, "pipe open")
    } else {
        number(count, "access")
    };
    let written = sum(|a| a.written as usize);
    if written > 0 && !is_pipe {
        text += &format!(", {written} of them to write");
    }
    if !file.is_empty() {
        text += &format!(", {label} {file}");
    }
    Some(text)
}

/// How many accesses an action stands for, which only its summary has.
fn accesses(a: &Action) -> usize {
    let after = a.summary.strip_prefix("share ");
    let after = after.and_then(|text| text.strip_prefix(&*a.name));
    let count = after.and_then(|text| text.trim_start_matches([':', ' ']).split(' ').next());
    count.and_then(|count| count.parse().ok()).unwrap_or(1)
}

/// An action without its logon, so that it folds with those of others that are
/// on the same line of the page.
fn of_any(a: &Action) -> Action {
    Action {
        session: None,
        logon: None,
        sources: a.sources.iter().take(1).cloned().collect(),
        ..a.clone()
    }
}

/// What the lines above in the same detail have told.
#[derive(Default)]
struct Told {
    /// Who did most of it. Only others are named.
    account: String,
    /// What the line of the logon said of how its ID is known.
    of_ids: String,
    /// The last path of each program, by its name.
    paths: HashMap<String, String>,
    /// Those of this line, which can be cut before them.
    new: Vec<String>,
    /// What the line before said beside the command.
    last: String,
}

impl Told {
    fn of(entry: &Entry) -> Told {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for done in entry.listed() {
            *counts.entry(&done.action.account).or_default() += 1;
        }
        let most = counts.into_iter().max_by_key(|(_, count)| *count);
        Told {
            account: most.map_or("", |(account, _)| account).to_owned(),
            ..Told::default()
        }
    }

    /// What started a program, as it is before that one. `Err` has a whole
    /// path, which would leave no room there: one that users can write to.
    fn parent(&mut self, image: &str) -> Result<String, String> {
        let image = short(image);
        let Some((_, name)) = image.rsplit_once('\\') else {
            return Ok(image.to_owned());
        };
        let (key, path) = (name.to_lowercase(), image.to_lowercase());
        if !is_outside(image) || self.paths.get(&key) == Some(&path) {
            return Ok(format!("…\\{name}"));
        }
        let shown = brief(image, 2 * COMMAND);
        if shown == safe(image) {
            self.paths.insert(key, path);
        }
        Err(shown)
    }

    /// A program, with its path when that is not what the name was last told
    /// with: `C:\Users\Public\a.exe`, and then `…\a.exe`.
    fn program(&mut self, image: &str) -> String {
        let image = short(image);
        let Some((_, name)) = image.rsplit_once('\\') else {
            return image.to_owned();
        };
        let path = image.to_lowercase();
        if self.paths.get(&name.to_lowercase()) == Some(&path) {
            format!("…\\{name}")
        } else {
            self.new.push(image.to_owned());
            image.to_owned()
        }
    }

    /// Takes note of the paths that a line had room for.
    fn shown(&mut self, line: &str) {
        for path in std::mem::take(&mut self.new) {
            let name = file_name(&path).to_lowercase();
            if line.contains(&*safe(&path)) {
                self.paths.insert(name, path.to_lowercase());
            } else {
                self.paths.remove(&name);
            }
        }
    }
}

/// What the page knows of a line that its [`Fold`] does not hold.
struct Beside<'a> {
    /// In how many of how many logons.
    within: Option<(usize, usize)>,
    target: Option<&'a Connected>,
    /// Its text, for a share.
    share: Option<String>,
    /// What started the `cmd.exe` that ran only this.
    shells: BTreeSet<&'a str>,
    /// Whether it is a command to read that the first look has not.
    to_read: bool,
    misplaced: Option<&'static str>,
    /// That it came after the desktop was taken up again from elsewhere.
    taken: Option<&'a str>,
}

/// One line for actions that are alike.
fn kind(page: &mut Page, (fold, entry): (&Fold, &Entry), known_of: Beside, told: &mut Told) {
    let mut head = when(fold.first, fold.last);
    if fold.count > 1 {
        head = format!("{}x {head}", fold.count);
    }
    let lines = &fold.command_lines;
    let is_one = lines.forms <= 1;
    let is_process = fold.kind == ActionKind::Process;
    let parents = fold.parents.shown.iter();
    let parents: Vec<&str> = parents.map(|(parent, _)| parent.as_str()).collect();
    let (parent, starter) = match (&parents[..], fold.parents.forms) {
        ([parent], 1) => match told.parent(parent) {
            Ok(parent) => (parent + " -> ", None),
            Err(path) => (String::new(), Some(path)),
        },
        ([], _) => (String::new(), None),
        _ => {
            let names = parents.iter().map(|parent| brief(short(parent), COMMAND));
            let mut names = list(names, NAMES);
            let more = fold.parents.forms_more();
            if more > 0 {
                names += &format!(", and {more} not named here");
            }
            (String::new(), Some(names))
        }
    };
    let what = if is_process && !fold.name.is_empty() {
        let line = lines.shown.first().filter(|_| is_one);
        let name = told.program(&fold.name);
        command(&fold.name, name, line.map_or("", |(line, _)| line))
    } else {
        known_of.share.unwrap_or_else(|| fold.summary.clone())
    };
    let what = parent + &what;

    let mut beside = aside(fold, starter, &told.account);
    beside.extend(known_of.taken.map(|taken| {
        let that = if taken.starts_with("was ") {
            "that "
        } else {
            ""
        };
        format!("in a session {that}{taken}")
    }));
    if !known_of.shells.is_empty() {
        let shells = known_of.shells.iter().map(|image| match *image {
            "" => "a program that is not recorded".to_owned(),
            image => brief(image, COMMAND),
        });
        beside.push(format!(
            "that cmd.exe was started by {}",
            list(shells, NAMES)
        ));
    }
    let (mut reasons, link) = known(fold, entry.line.unplaced, &told.of_ids);
    let said = format!("{}; {reasons}", beside.join("; "));
    if said == told.last && said.len() > REPEATED {
        beside.clear();
        reasons = "as the line above".to_owned();
    } else {
        told.last = said;
    }

    let mut tail = Vec::new();
    if known_of.to_read {
        tail.push(TO_READ.to_owned());
    }
    tail.extend(known_of.misplaced.map(str::to_owned));
    if let Some((some, _)) = known_of.within {
        tail.push(format!("in {some} of {}", all_ids(entry.line)));
    }
    if let Some(target) = known_of.target {
        let one = if fold.count > 1 { "one of these " } else { "" };
        let by_time = if target.by_time { ", by time only" } else { "" };
        let target = brief(&target.to, COMMAND);
        tail.push(format!("{one}connected to {target} (OUT){by_time}"));
    }
    if fold.collector {
        tail.push(COLLECTOR.trim_start().to_owned());
    }
    if fold.recovered {
        tail.push("[recovered record]".to_owned());
    }
    if let Some(reason) = fold.routine {
        tail.push(format!("[routine: {reason}]"));
    }
    tail.extend(beside);
    if link == Some(Link::TimeOnly) {
        tail.push(format!("time only: {reasons}"));
    } else if !reasons.is_empty() {
        tail.push(reasons);
    }
    if link == Some(Link::Exact) {
        tail.push("exact".to_owned());
    }
    let shown = page.fact(INDENT, &head, &what, &tail.join("; "));
    told.shown(&shown);
    below(page, fold, is_one);
}

/// What is said beside the command that other lines can say as well.
fn aside(fold: &Fold, starter: Option<String>, account: &str) -> Vec<String> {
    let mut tail = Vec::new();

    if fold.names.different > 1 && fold.name.is_empty() {
        let names = fold
            .names
            .shown
            .iter()
            .map(|(name, _)| brief(name, COMMAND));
        let more = fold.names.different.saturating_sub(NAMES.min(names.len()));
        let mut names = names.take(NAMES).collect::<Vec<_>>().join(", ");
        if more > 0 {
            names += &format!(" +{more} more");
        }
        tail.push(format!("names: {names}"));
    }
    if !fold.account.eq_ignore_ascii_case(account) {
        let account = match &*fold.account {
            "" => "an account that is not recorded".to_owned(),
            account => brief(account, COMMAND),
        };
        tail.push(format!("by {account}"));
    }
    if !fold.run_as.is_empty() {
        tail.push(format!("to run as {}", brief(&fold.run_as, COMMAND)));
    }
    if !fold.client_image.is_empty() {
        let client = brief(short(&fold.client_image), COMMAND);
        tail.push(format!("asked for by {client}"));
    }
    if let Some(starter) = starter {
        tail.push(format!("started by {starter}"));
    }
    if fold.kind == ActionKind::Process && fold.unrecorded == fold.count {
        tail.push("no command lines were recorded".to_owned());
    }
    tail
}

/// What a line of several commands does not say.
fn below(page: &mut Page, fold: &Fold, is_one: bool) {
    let lines = &fold.command_lines;
    if !is_one {
        for (line, count) in &lines.shown {
            page.evidence(BELOW, &format!("{count} of {}:", fold.count), line);
        }
    }
    let mut more = Vec::new();
    if lines.forms_more() > 0 {
        let kinds = number(lines.forms_more(), "other kind");
        more.push(format!("+{kinds} of command not shown"));
    }
    if lines.numbers_only > 0 {
        let commands = number(lines.numbers_only, "command");
        let differ = if lines.numbers_only == 1 {
            "differs"
        } else {
            "differ"
        };
        more.push(format!("{commands} {differ} in numbers only"));
    }
    let is_process = fold.kind == ActionKind::Process;
    if is_process && fold.unrecorded > 0 && fold.unrecorded < fold.count {
        let (some, all) = (fold.unrecorded, fold.count);
        more.push(format!(
            "{some} of {all} without a command line in the records"
        ));
    }
    if !more.is_empty() {
        page.text(BELOW, &format!("{} (actions.csv)", more.join("; ")));
    }
}

/// A command as it was given, with the path of its program told once.
fn command(image: &str, name: String, line: &str) -> String {
    if line.is_empty() {
        return name;
    }
    match arguments(line, image) {
        Some(rest) => format!("{name} {rest}"),
        // It names another program, or none.
        None => format!("{name}: {line}"),
    }
}

/// How the logon is known: the reasons to give, and `None` where there is no
/// logon, so that they are all there is to say.
fn known(fold: &Fold, unplaced: bool, of_ids: &str) -> (String, Option<Link>) {
    let basis = fold.bases.shown.first().map_or("", |(basis, _)| basis);
    let is_all_told = unplaced || fold.link == Link::TimeOnly;
    let reasons = basis
        .split("; ")
        .filter(|note| is_all_told || !is_plain(note) && *note != of_ids);
    let mut reasons = reasons.collect::<Vec<_>>().join("; ");
    let more = fold.bases.forms.saturating_sub(1);
    if more > 0 && !reasons.is_empty() {
        let more = number(more, "other reason");
        reasons += &format!(" (+{more} in actions.csv)");
    }
    let link = (!unplaced).then_some(fold.link);
    (reasons, link)
}

/// Whether a note says no more than that the logon ID is the same, or what the
/// line of the logon says already.
fn is_plain(note: &str) -> bool {
    note == "same logon ID"
        || note == "the start of that logon is not in the logs"
        || note.starts_with("logon 0x") && note.ends_with(" by its ID")
        || note.starts_with("runs as ") && note.ends_with(" by its logon ID")
}
