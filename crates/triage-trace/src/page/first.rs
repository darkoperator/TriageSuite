//! The head of the page: what it is about, and the first look.

use super::created::{created, names, Made};
use super::known::{purpose, words, Purpose};
use super::logons::{Done, Entries, NOT_NAMED};
use super::order::{
    is_page_tool, is_within, Judge, COMMAND, CREATED, HOSTS, OVERALL, READ, READ_COLUMNS,
};
use super::prefetch;
use super::programs::Programs;
use super::rest::is_collected;
use super::tally::Tally;
use super::text::{brief, list, number, when, Page};
use super::user_services;
use super::who::{all_of, By};
use super::windows::drive_of;
use crate::action::text::is_named;
use crate::report::clock;
use crate::{Action, ActionKind, EdgeState, Method, Trace};
use chrono::{DateTime, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

/// Which drive the page takes for that of Windows, when it is not the usual one.
fn drive(page: &mut Page, trace: &Trace, judge: &Judge) {
    let text = match judge.drive {
        Some('c') => return,
        Some(drive) => format!(
            "Windows is taken to run from drive {}:, as most of the programs in a folder \
             \\Windows did",
            drive.to_ascii_uppercase()
        ),
        None if trace.actions.iter().any(|a| drive_of(&a.image).is_some()) => {
            "the drive that Windows runs from is not known: \\Windows on any drive is taken for its \
             folder"
                .to_owned()
        }
        None => return,
    };
    page.text(0, &text);
}

/// What the page is about, and the first things to know from it.
pub(super) fn head(page: &mut Page, trace: &Trace, entries: &Entries, judge: &Judge) {
    let lead = brief(&trace.lead, COMMAND);
    let title = format!("TRACE of {lead}");
    let about = if is_collected(trace) {
        ""
    } else if trace.lead.parse::<IpAddr>().is_ok() {
        ": an address, not collected, that can be many machines (a gateway, VPN or NAT)"
    } else {
        ": not collected, so only what other hosts recorded of it is known"
    };
    let size = title.len();
    page.title(size, &format!("{title}{about}"));
    let window = match (trace.window.start, trace.window.end) {
        (None, None) => "all that the logs hold".to_owned(),
        (Some(from), None) => format!("from {}", clock(from)),
        (None, Some(to)) => format!("until {}", clock(to)),
        (Some(from), Some(to)) => format!("{} to {}", clock(from), clock(to)),
    };
    let user = trace.user.as_ref().map_or(String::new(), |user| {
        format!("; only the account {}", brief(user, COMMAND))
    });
    let collected = list(
        trace.collected.iter().map(|host| brief(host, COMMAND)),
        HOSTS,
    );
    page.text(0, &format!("{window}{user}; collected: {collected}"));
    drive(page, trace, judge);
    if trace.unread_logs > 0 {
        let logs = number(trace.unread_logs as usize, "log");
        page.text(0, &format!("{logs} could not be read in full: see GAPS"));
    }

    holders(page, trace);

    let facts = [
        ("came in", vec![came(entries)]),
        ("created", vec![of_created(entries)]),
        (
            "programs from elsewhere (not in \\Program Files, and no part of Windows in its folder)",
            ran(entries, |done| done.rank.outside).by_who(OVERALL),
        ),
        (
            "shells and tools",
            vec![ran(entries, |done| {
                !done.rank.outside && is_page_tool(&done.action.image)
            })
            .text(OVERALL)],
        ),
        (
            "other programs that a shell or a WinRM session started, which can have been typed",
            ran(entries, |done| {
                let is_told = done.rank.outside || is_page_tool(&done.action.image);
                done.rank.typed && !is_told
            })
            .by_who(OVERALL),
        ),
        (
            "runs known only from Prefetch, by the program's name alone (tools, and what is not \
             known to be of Windows)",
            vec![prefetch::first_look(&entries.prefetch)],
        ),
        ("went to", vec![went(trace)]),
        (
            "collect next",
            vec![list(
                entries.next(trace).iter().map(|host| brief(&host.name, COMMAND)),
                HOSTS,
            )],
        ),
    ];
    let commands = &entries.commands;
    let is_empty = |lines: &[String]| lines.iter().all(String::is_empty);
    if facts.iter().all(|(_, lines)| is_empty(lines)) && commands.shown.is_empty() {
        return;
    }
    page.text(0, "first look (what is notable by its kind; no verdict):");
    for (label, lines) in facts.iter().filter(|(_, lines)| !is_empty(lines)) {
        if let [text] = &lines[..] {
            page.text(2, &format!("{label}: {text}"));
            continue;
        }
        page.text(2, &format!("{label}:"));
        lines.iter().for_each(|text| page.text(4, text));
    }
    commands.print(page);
}

/// The hosts that had the address that is the lead, each for a time.
fn holders(page: &mut Page, trace: &Trace) {
    let gap = trace.gaps.iter().find(|gap| gap.kind == "address_held_by");
    let Some(gap) = gap else { return };
    page.text(
        0,
        "one host had this address at each of these times, and what came from it then is not in \
         this report: trace it by name",
    );
    let (shown, cut) = gap.items.split_at(gap.items.len().min(HOSTS));
    for item in shown {
        page.text(2, &brief(item, 2 * COMMAND));
    }
    if !cut.is_empty() {
        page.text(2, &format!("+{} more (gaps.csv)", cut.len()));
    }
    page.text(2, "at all other times: no single known host");
}

fn came(entries: &Entries) -> String {
    let mut came = Tally::default();
    let mut sources: BTreeMap<&str, usize> = BTreeMap::new();
    // Not what is routine.
    for entry in &entries.came.shown[0] {
        came += &Tally::of_logons(entry.line);
        let source = match &*entry.line.source {
            "" if entry.line.methods.iter().eq([&Method::PsDirect]) => {
                "its Hyper-V host (PowerShell Direct)"
            }
            "" => NOT_NAMED,
            source => source,
        };
        *sources.entry(source).or_default() += entry.line.count;
    }
    if came.is_empty() {
        return String::new();
    }
    let mut sources: Vec<_> = sources.into_iter().collect();
    sources.sort_by_key(|&(name, count)| (!entries.is_notable(name), Reverse(count), name));
    let sources = sources.iter().map(|(name, _)| brief(name, COMMAND));
    format!("{came}, from {}", list(sources, HOSTS))
}

/// Those of the first look with their commands, those named in it, and those
/// that it leaves to LOCAL.
fn parts<'a, 'b>(made: &'b [Made<'a>]) -> (&'b [Made<'a>], &'b [Made<'a>], Vec<&'b Made<'a>>) {
    let early = made.partition_point(|made| !made.rank.late);
    let (early, late) = made.split_at(early);
    let (notable, others) = early.split_at(early.partition_point(Made::is_notable));
    let (shown, cut) = notable.split_at(notable.len().min(CREATED));
    let (named, rest) = others.split_at(others.len().min(OVERALL));
    (shown, named, cut.iter().chain(rest).chain(late).collect())
}

/// What the first look has no room for, and LOCAL names.
pub(super) fn not_named<'a, 'b>(made: &'b [Made<'a>]) -> Vec<&'b Made<'a>> {
    parts(made).2
}

fn of_created(entries: &Entries) -> String {
    let done = || {
        entries
            .done()
            .map(|(_, done)| done)
            .filter(|done| done.rank.created)
    };
    let (late, early): (Vec<&Done>, Vec<&Done>) = done().partition(|done| done.rank.late);
    let made = created(done());
    let (shown, named, rest) = parts(&made);
    let mut parts = Vec::new();
    if !early.is_empty() {
        parts.push(Tally::of_actions(early.iter().map(|done| done.action)).to_string());
    }
    if !shown.is_empty() {
        let commands: Vec<String> = shown.iter().map(Made::text).collect();
        parts.push(format!(
            "to look at first, for what they run: {}",
            commands.join(" | ")
        ));
    }
    if !named.is_empty() {
        let label = if shown.is_empty() { "" } else { "the others: " };
        parts.push(format!("{label}{}", names(named, OVERALL)));
    }
    let more = rest.iter().filter(|made| !made.rank.late).count();
    if more > 0 {
        parts.push(format!("+{more} more, named in LOCAL"));
    }
    if !late.is_empty() {
        let late = Tally::of_actions(late.iter().map(|done| done.action));
        parts.push(format!(
            "{late} for the user that the collector ran as, named in LOCAL"
        ));
    }
    let of_users = entries.done().map(|(_, done)| done);
    let of_users = user_services::text(of_users.filter(|done| done.of_user));
    if !of_users.is_empty() {
        let also = if parts.is_empty() { "" } else { "besides, " };
        parts.push(format!("{also}{of_users}"));
    }
    parts.join("; ")
}

/// The programs that `is` holds for.
fn ran(entries: &Entries, is: fn(&Done) -> bool) -> Programs {
    let mut programs = Programs::default();
    for (_, done) in entries.done().filter(|(_, done)| is(done)) {
        programs.add(done);
    }
    programs
}

/// A command to read first, and the number of the line it is on.
struct Command<'a> {
    action: &'a Action,
    number: usize,
    count: usize,
    last: DateTime<Utc>,
    pattern: usize,
    /// Whether it was the collector each time.
    late: bool,
    /// Who gave it, each time.
    by: By,
}

#[derive(Default)]
pub(super) struct Commands<'a> {
    shown: Vec<Command<'a>>,
    all: usize,
    /// What the patterns of all of them look for.
    words: BTreeSet<usize>,
    /// The `id` of each action whose command is one, and not shown.
    pub not_shown: HashSet<&'a str>,
}

/// Marks in the details what the first look had no room for.
pub(super) const TO_READ: &str = "[to read]";

impl<'a> Commands<'a> {
    pub fn of(entries: &Entries<'a>) -> Commands<'a> {
        // A shell adds nothing to the program that it ran.
        let matching = || entries.done().filter(|(_, done)| done.pattern.is_some());
        let parents = matching().filter_map(|(_, done)| done.action.parent.as_deref());
        let parents: HashSet<&str> = parents.collect();
        let is_shell = |a: &Action| is_named(&a.image, "cmd.exe") && parents.contains(&*a.id);
        let mut found: HashMap<_, Command> = HashMap::new();
        let mut ids: HashMap<_, Vec<&str>> = HashMap::new();
        let mut words = BTreeSet::new();
        for (number, done) in matching().filter(|(_, done)| !is_shell(done.action)) {
            let Some(pattern) = done.pattern else {
                continue;
            };
            let a = done.action;
            let new = Command {
                action: a,
                number,
                count: 0,
                last: a.time,
                pattern,
                late: true,
                by: By::default(),
            };
            words.insert(pattern);
            ids.entry(command_of(a)).or_default().push(&a.id);
            let known = found.entry(command_of(a)).or_insert(new);
            known.count += 1;
            known.late &= a.collector && done.rank.late;
            if let Some(by) = &done.by {
                known.by.add(by, a.time);
            }
            known.last = known.last.max(a.time);
            if a.time < known.action.time {
                (known.action, known.number) = (a, number);
            }
        }
        let all = found.len();
        let mut found: Vec<Command> = found.into_values().collect();
        found.sort_by(|a, b| {
            let key = |c: &Command<'a>| (c.action.time, &c.action.id);
            key(a).cmp(&key(b))
        });
        let (late, early): (Vec<_>, Vec<_>) = found.into_iter().partition(|c| c.late);
        let mut shown = in_turn(early);
        shown.extend(in_turn(late));
        shown.truncate(READ);
        shown.sort_by_key(|c| c.action.time);
        for command in &shown {
            ids.remove(&command_of(command.action));
        }
        Commands {
            shown,
            all,
            words,
            not_shown: ids.into_values().flatten().collect(),
        }
    }

    fn print(&self, page: &mut Page) {
        if self.shown.is_empty() {
            return;
        }
        let text = format!(
            "commands to read first, chosen by a list of patterns, which is no verdict: {} of {} \
             different ones that match",
            self.shown.len(),
            self.all
        );
        page.text(2, &text);
        // Under who gave them, in the order of the first of each.
        let mut last = None;
        let mut shown: Vec<&Command> = self.shown.iter().collect();
        let mut first: HashMap<Vec<&str>, (usize, By)> = HashMap::new();
        for (at, command) in self.shown.iter().enumerate() {
            let known = first.entry(command.by.names());
            let (_, by) = known.or_insert_with(|| (at, By::default()));
            by.extend(&command.by);
        }
        shown.sort_by_key(|command| first.get(&command.by.names()).map(|(at, _)| *at));
        for command in shown {
            let names = command.by.names();
            if last.as_ref() != Some(&names) {
                let by = first.get(&names).map_or(&command.by, |(_, by)| by);
                page.text(4, &format!("{}:", all_of(by)));
                last = Some(names);
            }
            let a = command.action;
            let line = match a.kind {
                ActionKind::Process if a.command_line.is_empty() => a.image.clone(),
                ActionKind::Process => a.command_line.clone(),
                _ => a.summary.clone(),
            };
            let times = match command.count {
                1 => String::new(),
                count => format!("{count}x "),
            };
            let at = when(a.time, command.last);
            let line = brief(&line, READ_COLUMNS);
            let text = match command.number {
                0 => format!("{line} (not listed below: actions.csv)"),
                number => format!("[{number}] {line}"),
            };
            page.text(6, &format!("{times}{at} {text}"));
        }
        if self.shown.len() < self.all {
            let words: Vec<String> = self.words.iter().map(|&pattern| words(pattern)).collect();
            let text = format!(
                "the others are marked {TO_READ} where the details list them. To find all in \
                 actions.csv, look in command_line, image and summary, in any case, for: {}; a \
                 command written with ^, ` or quotes inside a word can be missed",
                words.join(", ")
            );
            page.text(4, &text);
        }
    }
}

/// What makes two commands one: `(kind, program, line)`. What a subscription
/// runs is in its summary alone.
fn command_of(a: &Action) -> (ActionKind, &str, &str) {
    let line = match a.kind {
        ActionKind::Wmi => &a.summary,
        _ => &a.command_line,
    };
    (a.kind, &a.image, line)
}

/// One of each pattern, then a second of each, and so on; of those, one of each
/// purpose in turn.
fn in_turn(commands: Vec<Command>) -> Vec<Command> {
    let mut seen: HashMap<usize, usize> = HashMap::new();
    let mut patterns: HashMap<(usize, Option<Purpose>), BTreeSet<usize>> = HashMap::new();
    let mut placed: Vec<_> = Vec::new();
    for command in commands {
        let nth = seen.entry(command.pattern).or_default();
        let purpose = purpose(command.pattern);
        patterns
            .entry((*nth, purpose))
            .or_default()
            .insert(command.pattern);
        placed.push((*nth, purpose, command));
        *nth += 1;
    }
    placed.sort_by_key(|(nth, purpose, command)| {
        let others = patterns.get(&(*nth, *purpose));
        let turn = others.map_or(0, |others| others.range(..command.pattern).count());
        (*nth, turn, *purpose)
    });
    placed.into_iter().map(|(_, _, command)| command).collect()
}

fn went(trace: &Trace) -> String {
    let mut targets: BTreeMap<String, BTreeSet<EdgeState>> = BTreeMap::new();
    let edges = trace.edges.iter().filter(|e| e.routine.is_none());
    for e in edges.filter(|e| !is_within(trace, e)) {
        targets.entry(e.to.to_string()).or_default().insert(e.state);
    }
    let mut targets: Vec<_> = targets.into_iter().collect();
    targets.sort_by_key(|(_, states)| states.first().copied());
    let targets = targets.iter().map(|(to, states)| {
        let states = states.iter().map(|state| state.as_str().replace('_', " "));
        let to = match &**to {
            "?" => "a target that is not recorded".to_owned(),
            to => brief(to, COMMAND),
        };
        format!("{to} ({})", states.collect::<Vec<_>>().join(", "))
    });
    list(targets, HOSTS)
}
