//! IN and LOCAL: the logons that were used alike, each lot of them on a line of
//! [`super::entry`], then what was done in the first of them.

use super::created::{created, names};
use super::first::Commands;
use super::makers::Makers;
use super::order::{
    is_within, Judge, Rank, COMMAND, DETAILS, HOSTS, LINES, NAMED, NAMES, UNKNOWNS,
};
use super::programs::{installed, Programs};
use super::taken::{last_of, Taken};
use super::tally::Tally;
use super::text::{brief, list, number, Page};
use super::who::{who, Lost, Made};
use super::{detail, first, prefetch, user_services};
use crate::action::programs::is_server;
use crate::action::share::is_drive;
use crate::session::BUILT_IN;
use crate::{Action, ActionKind, Alike, Group, Link, Method, NextHost, Session, SessionKey, Trace};
use chrono::{DateTime, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

/// Of a source that is not known.
pub(super) const NOT_NAMED: &str = "a computer the records do not name";

/// Where logons came from that no record names a client of. PowerShell Direct
/// is always from the Hyper-V host that a guest runs on.
pub(super) fn from_unnamed(methods: &BTreeSet<Method>) -> &'static str {
    if methods.iter().eq([&Method::PsDirect]) {
        "its Hyper-V host, which the records do not name"
    } else {
        NOT_NAMED
    }
}

/// Of the logons of LOCAL. Some are those of `runas`, and of some the start is
/// lost, so that nobody can say that their users were there.
const HERE: &str = "not known to be from another computer";

/// An action of a line, and what decides its place.
pub(super) struct Done<'a> {
    pub action: &'a Action,
    /// Who did it, of what the first look names.
    pub by: Option<Rc<str>>,
    /// That its desktop had been taken up again from elsewhere.
    pub taken: Option<Rc<str>>,
    /// What its program is counted by, by [`super::programs::key`].
    pub key: Rc<str>,
    pub rank: Rank,
    /// Whether it is shown, and not only counted.
    pub listed: bool,
    /// Whether it is a service that Windows installed for a user who signed in.
    pub of_user: bool,
    /// Whether it is a shell that ran nothing but a program that is shown.
    pub wrapper: bool,
    /// Which of the commands to read first it is one of.
    pub pattern: Option<usize>,
    /// Whether it is one of those and the first look had no room for it.
    pub to_read: bool,
    /// What is said of a program that is not where it looks to be.
    pub misplaced: Option<&'static str>,
    /// Whether it is in `\Windows`, and not known to be a part of it.
    pub unknown: bool,
}

/// A line of IN or LOCAL.
pub(super) struct Entry<'a> {
    /// By which other lines name it. 0 when it is cut.
    pub number: usize,
    pub line: &'a Alike,
    pub rank: Rank,
    pub done: Vec<Done<'a>>,
    /// Its logons, and all of `done`.
    pub tally: Tally,
}

impl Entry<'_> {
    /// Its place among the lines, the least first. What a server program ran as
    /// a built-in account can be of anybody, and so can a command to read.
    fn place(&self, trace: &Trace) -> impl Ord {
        let rank = self.rank;
        let is_built_in = |group: &Group| group.logon.is_some_and(|id| BUILT_IN.contains(&id));
        let is_users = !self.line.unplaced && !groups(trace, self.line).any(is_built_in);
        let is_desktop = |s: &Session| s.is_desktop_alone();
        let is_first = |done: &Done| {
            let of_server = done.rank.tool && is_server(&done.action.parent_image);
            of_server || !done.rank.late && done.pattern.is_some()
        };
        let is_first = !self.line.unplaced && self.done.iter().any(is_first);
        // Among the first, whoever ran it.
        let is_tool = (is_users || is_first) && (rank.tool || rank.typed);
        let before = [
            !rank.late,
            rank.created,
            rank.brought,
            is_first,
            is_tool,
            // Of equals, one with a program of a collector's name is the last.
            is_tool && !self.done.iter().any(|done| done.action.collector),
            is_users && rank.outside,
            is_users && rank.connected,
            is_users && !self.done.is_empty(),
            sessions(trace, self.line).any(is_desktop),
        ];
        (Reverse(before), rank.key(), self.line.first)
    }

    /// Whether something notable was done in it that is not the collector's.
    fn is_notable(&self) -> bool {
        let is_notable = |done: &Done| !done.rank.late && done.rank.is_notable();
        self.done.iter().any(is_notable) || self.rank.connected && !self.rank.late
    }

    /// Whether `ADMIN$` or the share of a drive was used in it.
    fn has_drive(&self) -> bool {
        let is_so = |done: &Done| done.action.kind == ActionKind::Share;
        let mut shares = self.done.iter().filter(|done| is_so(done));
        shares.any(|done| is_drive(&done.action.name))
    }

    pub fn is_detailed(&self) -> bool {
        self.done.iter().any(|done| done.listed)
    }

    pub fn listed(&self) -> impl Iterator<Item = &Done<'_>> {
        self.done.iter().filter(|done| done.listed)
    }
}

/// The lines of one section, the most notable first.
#[derive(Default)]
pub(super) struct Lines<'a> {
    /// Those that are not routine, then, when asked for, those that are.
    pub shown: [Vec<Entry<'a>>; 2],
    /// Logons in which nothing is listed.
    pub plain: Vec<Entry<'a>>,
}

pub(super) struct Entries<'a> {
    pub came: Lines<'a>,
    pub local: Lines<'a>,
    /// Runs that are only in Prefetch.
    pub prefetch: Vec<&'a Action>,
    pub commands: Commands<'a>,
    /// What is hidden, by its reason.
    pub hidden: BTreeMap<&'static str, Tally>,
    /// The number of the line that each group is on, 0 for none.
    numbers: Vec<usize>,
    /// The lines of the logons whose desktop each return is to, by the `id` of
    /// the return and where the records tie the two.
    back_to: HashMap<&'a str, BTreeSet<usize>>,
    /// The logons that a process ran in, whatever line it is on.
    pub ran_in: HashSet<SessionKey>,
    /// The sources, in lower case, from which something notable was done: as
    /// the lines have them, and each address and name in those.
    notable: HashSet<String>,
    /// Each text of [`who`], by its lower case.
    who: HashMap<String, Rc<str>>,
    pub makers: Makers<'a>,
    /// The first time known of each boot.
    pub boots: HashMap<u32, DateTime<Utc>>,
    /// Whether the trace is of all that the logs hold.
    pub is_all: bool,
    /// The first time that a process is known of.
    pub first_process: Option<DateTime<Utc>>,
}

impl<'a> Entries<'a> {
    pub fn new(
        trace: &'a Trace,
        lines: &'a [Alike],
        judge: &mut Judge<'a>,
        all: bool,
    ) -> Entries<'a> {
        let processes = trace.actions.iter();
        let processes = processes.filter(|a| a.kind == ActionKind::Process);
        let mut entries = Entries {
            came: Lines::default(),
            local: Lines::default(),
            prefetch: Vec::new(),
            commands: Commands::default(),
            hidden: BTreeMap::new(),
            numbers: vec![0; trace.groups.len()],
            back_to: HashMap::new(),
            ran_in: ran_in(trace),
            notable: HashSet::new(),
            who: HashMap::new(),
            makers: Makers::of(trace, lines),
            boots: HashMap::new(),
            is_all: trace.window == Default::default() && trace.user.is_none(),
            first_process: processes.map(|a| a.time).min(),
        };
        let started = trace.sessions.iter().map(|s| (s.boot, s.start));
        for (boot, time) in started {
            let first = entries.boots.entry(boot).or_insert(time);
            *first = time.min(*first);
        }
        let mut plain = Vec::new();
        for line in lines {
            if let (Some(reason), false) = (line.routine, all) {
                *entries.hidden.entry(reason).or_default() += &Tally::of_logons(line);
            }
            let entry = entries.entry(trace, line, judge, all);
            if line.routine.is_some() && !all {
                continue;
            }
            let to = if line.remote {
                &mut entries.came
            } else {
                &mut entries.local
            };
            if line.remote || is_shown(trace, &entry) {
                to.shown[usize::from(line.routine.is_some())].push(entry);
            } else if !entry.tally.is_empty() {
                plain.push(entry);
            }
        }
        for e in trace.edges.iter().filter(|_| !all) {
            if let Some(reason) = e.routine {
                entries.hidden.entry(reason).or_default().connect(e);
            }
        }
        let local = &mut entries.local;
        if local.shown.iter().all(Vec::is_empty) {
            // There is nothing else to tell.
            for mut entry in plain {
                let done = entry.done.iter_mut();
                done.for_each(|done| done.listed = !done.of_user);
                local.shown[usize::from(entry.line.routine.is_some())].push(entry);
            }
        } else {
            local.plain = plain;
        }
        entries.find_notable(trace);
        entries.sort(trace);
        entries.find_returns(trace);
        entries.commands = Commands::of(&entries);
        let to_read = &entries.commands.not_shown;
        for lines in [&mut entries.came, &mut entries.local] {
            for done in lines.shown.iter_mut().flatten().flat_map(|e| &mut e.done) {
                done.to_read = to_read.contains(&*done.action.id);
            }
        }
        entries
    }

    /// Finds from where somebody came, or took up a desktop again, in whose
    /// logon something notable was done from then on.
    fn find_notable(&mut self, trace: &'a Trace) {
        let mut sources: HashSet<String> = HashSet::new();
        let lines = [&self.came, &self.local].into_iter();
        for entry in lines.flat_map(|lines| &lines.shown[0]) {
            if !entry.is_notable() {
                continue;
            }
            sources.insert(entry.line.source.to_lowercase());
            let last = entry.done.iter().filter(|done| {
                let rank = done.rank;
                !rank.late && rank.is_notable()
            });
            let Some(last) = last.map(|done| done.action.time).max() else {
                continue;
            };
            for group in groups(trace, entry.line) {
                for taken in self.taken(trace, entry.line, group) {
                    if let Some(source) = taken.client().filter(|_| taken.since <= last) {
                        sources.insert(source.to_lowercase());
                    }
                }
            }
        }
        for source in &sources {
            // `10.0.4.9 (JUMP1)`, or `a client that calls itself KALI`.
            let (first, last) = (source.split(' ').next(), source.rsplit(' ').next());
            let last = last.map(|name| name.trim_matches(['(', ')']));
            let names = first.into_iter().chain(last).map(str::to_owned);
            self.notable.extend(names);
        }
        self.notable.extend(sources);
        self.notable.remove("");
    }

    /// Whether something notable was done from a source, or by a host of NEXT.
    pub fn is_notable(&self, source: &str) -> bool {
        self.notable.contains(&source.to_lowercase())
    }

    /// The hosts of NEXT: those from which something notable was done, then the
    /// others, and each in the order of the trace.
    pub fn next(&self, trace: &'a Trace) -> Vec<&'a NextHost> {
        let mut next: Vec<&NextHost> = trace.next.iter().collect();
        next.sort_by_key(|host| !self.is_notable(&host.name));
        next
    }

    fn sort(&mut self, trace: &Trace) {
        let mut number = 0;
        for lines in [&mut self.came, &mut self.local] {
            for part in &mut lines.shown {
                part.sort_by_cached_key(|entry| entry.place(trace));
                for entry in part.iter_mut().take(LINES) {
                    number += 1;
                    entry.number = number;
                    for &group in &entry.line.groups {
                        self.numbers[group] = number;
                    }
                }
            }
        }
    }

    fn find_returns(&mut self, trace: &'a Trace) {
        for (at, group) in trace.groups.iter().enumerate() {
            let s = group.session.and_then(|at| trace.sessions.get(at));
            let Some((s, number)) = s.zip(self.number_of(at)) else {
                continue;
            };
            for back in s.taken_up.iter().filter(|back| back.is_sure()) {
                self.back_to.entry(&back.id).or_default().insert(number);
            }
        }
        // The return of an elevated logon is two sessions, and one is named.
        let returns = trace.sessions.iter().filter(|s| s.reconnect);
        let by_key: HashMap<SessionKey, &Session> =
            returns.clone().filter_map(|s| Some((s.key?, s))).collect();
        for s in returns.filter(|s| s.is_second_half) {
            let half = s.linked.and_then(|logon| {
                let boot = s.boot;
                by_key.get(&SessionKey { boot, logon })
            });
            let lines = half.and_then(|half| self.back_to.get(&*half.id)).cloned();
            if let Some(lines) = lines {
                self.back_to.entry(&s.id).or_insert(lines);
            }
        }
    }

    /// The lines of the logon whose desktop `s` is a return to.
    pub fn back_to(&self, s: &Session) -> Option<&BTreeSet<usize>> {
        self.back_to.get(&*s.id)
    }

    fn entry(
        &mut self,
        trace: &'a Trace,
        line: &'a Alike,
        judge: &mut Judge<'a>,
        all: bool,
    ) -> Entry<'a> {
        let mut entry = Entry {
            number: 0,
            line,
            rank: Rank::default(),
            done: Vec::new(),
            tally: Tally::of_logons(line),
        };
        let groups = || line.groups.iter().filter_map(|&at| trace.groups.get(at));
        // One text for all of a group that it is the same for.
        let mut known: HashMap<_, Rc<str>> = HashMap::new();
        let mut texts: HashMap<_, Rc<str>> = HashMap::new();
        let taken = groups().map(|group| match group.actions[..] {
            [] => Vec::new(),
            _ => self.taken(trace, line, group),
        });
        let taken: Vec<Vec<Taken>> = taken.collect();
        let actions = groups().enumerate().flat_map(|(at, group)| {
            let actions = group.actions.iter();
            let actions = actions.filter_map(|&at| trace.actions.get(at));
            actions.map(move |action| (at, group, action))
        });
        for (at, group, action) in actions {
            if let (Some(reason), false) = (action.routine, all) {
                self.hidden.entry(reason).or_default().count(action);
                continue;
            }
            let rank = judge.rank(action);
            if action.kind == ActionKind::PrefetchRun {
                self.prefetch.push(action);
                continue;
            }
            let is_listed = judge.is_listed(action, rank);
            let wrapper = judge.is_wrapper(action);
            entry.tally.count(action);
            let pattern = judge.pattern(action);
            let taken = &taken[at];
            let taken = &taken[..taken.partition_point(|taken| taken.since <= action.time)];
            let of_user = judge.is_of_user(action);
            let by = (rank.outside || rank.typed || pattern.is_some()).then(|| {
                let session = group.session.and_then(|at| trace.sessions.get(at));
                let lost = session.is_none().then(|| Lost::of(action));
                let is_by_time = action.link == Link::TimeOnly;
                let of = known.entry((at, is_by_time, &*action.account, taken.len(), lost));
                let of = of.or_insert_with(|| {
                    // Records write one account in several ways.
                    let made = session.map(|s| self.makers.made(s, !taken.is_empty()));
                    let text = who(line, (group, session, made), action, taken);
                    let first = self.who.entry(text.to_lowercase());
                    first.or_insert_with(|| text.into()).clone()
                });
                of.clone()
            });
            entry.done.push(Done {
                action,
                by,
                taken: (!taken.is_empty()).then(|| {
                    let text = texts.entry((at, taken.len()));
                    text.or_insert_with(|| last_of(taken).into()).clone()
                }),
                key: judge.key(action),
                rank,
                listed: !wrapper
                    && !of_user
                    && (line.remote || action.routine.is_some() || is_listed),
                of_user,
                wrapper,
                pattern,
                to_read: false,
                misplaced: judge.misplaced(action),
                unknown: judge.is_unknown(action),
            });
        }
        entry.rank = Rank::of(entry.done.iter().map(|done| done.rank));
        let is_of_others = |done: &Done| {
            let rank = done.rank;
            !rank.late && (rank.created || done.pattern.is_some())
        };
        entry.rank.late |= entry
            .done
            .iter()
            .any(|done| done.action.collector && done.rank.late)
            && !entry.done.iter().any(is_of_others);
        let edges = groups().flat_map(|group| &group.edges);
        for e in edges.filter_map(|&at| trace.edges.get(at)) {
            if (all || e.routine.is_none()) && !is_within(trace, e) {
                entry.rank.connected |= !line.unplaced;
            }
        }
        entry
    }

    /// Each time that the desktop of a group of `line` went over to another
    /// source.
    pub fn taken(&self, trace: &'a Trace, line: &'a Alike, group: &Group) -> Vec<Taken> {
        let session = group.session;
        let s = session.and_then(|at| Some((at, trace.sessions.get(at)?)));
        match s {
            Some((at, s)) => self.makers.taken(at, s, line),
            None => self.makers.taken_of_lost(group),
        }
    }

    /// How the logons of a line were made, when they are of the host itself.
    pub fn made(&self, trace: &Trace, line: &Alike, is_taken: bool) -> BTreeSet<Made> {
        let made = sessions(trace, line).map(|s| self.makers.made(s, is_taken));
        made.collect()
    }

    /// The line that a session or a logon of the lead is on.
    pub fn number_of(&self, group: usize) -> Option<usize> {
        let number = self.numbers.get(group).copied();
        number.filter(|&number| number > 0)
    }

    /// What was done that is not routine, and the number of its line.
    pub fn done(&self) -> impl Iterator<Item = (usize, &Done<'a>)> {
        let lines = [&self.came, &self.local].into_iter();
        let entries = lines.flat_map(|lines| lines.shown[0].iter().chain(&lines.plain));
        let done = entries.flat_map(|e| e.done.iter().map(|done| (e.number, done)));
        done.filter(|(_, done)| done.action.routine.is_none())
    }
}

fn ran_in(trace: &Trace) -> HashSet<SessionKey> {
    let actions = trace.actions.iter();
    let actions = actions.filter(|a| a.kind == ActionKind::Process);
    let keys = actions.filter_map(|a| {
        let (boot, logon) = (a.boot, a.logon?);
        Some(SessionKey { boot, logon })
    });
    keys.collect()
}

/// Whether LOCAL gives this a line. The sessions of users have one, whatever
/// was done in them.
fn is_shown(trace: &Trace, entry: &Entry) -> bool {
    let is_users = |s: &Session| s.routine.is_none();
    entry.is_detailed()
        || entry.rank.connected
        || entry.line.routine.is_some()
        || sessions(trace, entry.line).any(is_users)
}

pub(super) fn sessions<'a>(trace: &'a Trace, line: &'a Alike) -> impl Iterator<Item = &'a Session> {
    groups(trace, line).filter_map(|group| trace.sessions.get(group.session?))
}

pub(super) fn groups<'a>(trace: &'a Trace, line: &'a Alike) -> impl Iterator<Item = &'a Group> {
    line.groups.iter().filter_map(|&at| trace.groups.get(at))
}

pub(super) fn print(page: &mut Page, trace: &Trace, entries: &Entries, judge: &Judge) {
    let mut all = Tally::default();
    for entry in entries.came.shown.iter().flatten() {
        all += &Tally::of_logons(entry.line);
    }
    let mut came = vec![
        number(all.logons, "logon"),
        number(all.reconnections, "reconnection"),
        format!("{} failed", all.failed),
    ];
    for (count, one) in [(all.ends, "disconnection"), (all.asked, "RDP connection")] {
        if count > 0 {
            came.push(number(count, one));
        }
    }
    let none = if super::rest::is_collected(trace) {
        "none found; see GAPS for what the logs cannot show".to_owned()
    } else {
        format!(
            "none found: {} was not collected, so who came in is not known",
            trace.lead
        )
    };
    let is_empty = entries.came.shown.iter().all(Vec::is_empty);
    page.section(
        "IN",
        &if is_empty {
            none.clone()
        } else {
            format!("{} from other computers", came.join(", "))
        },
    );
    entries.came.print(page, trace, entries, judge);

    let local = &entries.local;
    let is_empty = local.shown.iter().all(Vec::is_empty) && entries.prefetch.is_empty();
    page.section(
        "LOCAL",
        &if is_empty {
            none.replace("who came in", "what ran there")
        } else {
            local.heading()
        },
    );
    local.print(page, trace, entries, judge);
    if !local.plain.is_empty() {
        let mut plain = Tally::default();
        local.plain.iter().for_each(|entry| plain += &entry.tally);
        let done = || local.plain.iter().flat_map(|entry| &entry.done);
        let unknown = unknown(done()).map_or(String::new(), |(runs, names)| {
            format!(
                "; of these programs, {UNKNOWN} ({}): {names}",
                number(runs, "run")
            )
        });
        let text = format!(
            "only counted, as nothing but programs in \\Windows and \\Program Files that are no \
             shell or tool ran in them: {plain}{unknown} (actions.csv)"
        );
        page.text(2, &text);
        let of_users = user_services::text(done().filter(|done| done.of_user));
        if !of_users.is_empty() {
            page.text(6, &format!("among them {of_users}"));
        }
    }
    let created = created(entries.done().map(|(_, done)| done));
    let rest = first::not_named(&created);
    if !rest.is_empty() {
        let names = names(rest.iter().copied(), NAMED);
        page.text(
            2,
            &format!("created, and not named at the top: {names} (actions.csv)"),
        );
    }
    prefetch::print(page, &entries.prefetch);
    if let Some(names) = installed(entries.done().map(|(_, done)| done)) {
        let text = format!(
            "programs in \\Program Files that are no shell or tool, of IN and LOCAL, those that ran \
             least first, which is no verdict: {names} (actions.csv)"
        );
        page.text(2, &text);
    }
}

impl Lines<'_> {
    /// The logons of LOCAL, all that there are.
    fn heading(&self) -> String {
        let (mut all, mut without, mut plain) = (Tally::default(), 0, 0);
        let shown = self.shown.iter().flatten().map(|entry| (entry, false));
        for (entry, is_plain) in shown.chain(self.plain.iter().map(|entry| (entry, true))) {
            all += &Tally::of_logons(entry.line);
            if !entry.line.unplaced {
                let count = entry.line.count;
                without += if entry.line.logged { 0 } else { count };
                plain += if is_plain { count } else { 0 };
            }
        }
        let mut text = if all.is_empty() {
            format!("0 logons {HERE}")
        } else {
            format!("{all} {HERE}")
        };
        if without > 0 {
            text += &format!(", {without} of them without a start in the logs");
        }
        if plain > 0 {
            text += &format!(", {plain} of them only counted below");
        }
        text
    }

    fn print(&self, page: &mut Page, trace: &Trace, entries: &Entries, judge: &Judge) {
        for part in self.shown.iter().filter(|part| !part.is_empty()) {
            let (shown, cut) = part.split_at(part.len().min(LINES));
            for entry in shown {
                entry.print(page, trace, entries);
            }
            if !cut.is_empty() {
                let mut rest = Tally::default();
                cut.iter().for_each(|entry| rest += &entry.tally);
                let lines = number(cut.len(), "more line");
                let named = named(cut.iter().flat_map(|entry| &entry.done));
                let mut accounts: Vec<&str> = Vec::new();
                for entry in cut {
                    let account = &*entry.line.account;
                    if !account.is_empty() && !accounts.contains(&account) {
                        accounts.push(account);
                    }
                }
                let accounts = list(accounts.iter().map(|of| brief(of, COMMAND)), NAMES);
                let of = if accounts.is_empty() { "" } else { " of " };
                let mut sources: Vec<&str> = Vec::new();
                for entry in cut {
                    let source = &*entry.line.source;
                    if !source.is_empty() && !sources.contains(&source) {
                        sources.push(source);
                    }
                }
                let sources = list(sources.iter().map(|from| brief(from, COMMAND)), HOSTS);
                let from = if sources.is_empty() { "" } else { ", from " };
                let drives = drives(cut);
                let text = format!(
                    "+{lines}{of}{accounts}{from}{sources}: {rest}{drives}{named} (sessions.csv, actions.csv)"
                );
                page.text(2, &text);
            }
            let detailed = || shown.iter().filter(|entry| entry.is_detailed());
            for entry in detailed().take(DETAILS) {
                detail::print(page, trace, entry, judge);
            }
            let without: Vec<&Entry> = detailed().skip(DETAILS).collect();
            if !without.is_empty() {
                let named = named(without.iter().flat_map(|entry| &entry.done));
                let lines = without.len();
                let text =
                    format!("no details of {lines} more of these lines{named} (actions.csv)");
                page.text(2, &text);
            }
        }
    }
}

/// Who among what is cut used `ADMIN$` or the share of a drive, and from where.
fn drives(cut: &[Entry]) -> String {
    let mut who: Vec<String> = Vec::new();
    for entry in cut.iter().filter(|entry| entry.has_drive()) {
        let account = super::who::name(&entry.line.account);
        let from = match &*entry.line.source {
            "" => String::new(),
            source => format!(" from {}", brief(source, COMMAND)),
        };
        let text = account + &from;
        if !who.contains(&text) {
            who.push(text);
        }
    }
    match who.is_empty() {
        true => String::new(),
        false => format!("; used ADMIN$ or a drive share: {}", list(who, HOSTS)),
    }
}

/// What is said of programs in the folders of Windows that the list does not
/// have there.
pub(super) const UNKNOWN: &str =
    "in \\Windows and not known to be a part of it, which is no verdict";

/// How often programs ran that [`UNKNOWN`] is said of, and their names.
pub(super) fn unknown<'a>(done: impl Iterator<Item = &'a Done<'a>>) -> Option<(usize, String)> {
    let mut programs = Programs::default();
    let mut runs = 0;
    for done in done.filter(|done| done.unknown && !done.rank.tool) {
        programs.add(done);
        runs += 1;
    }
    (!programs.is_empty()).then(|| (runs, programs.text(UNKNOWNS)))
}

/// The programs from elsewhere, the shells and the tools among what is cut,
/// those that are not known, and what was created.
pub(super) fn named<'a>(done: impl Iterator<Item = &'a Done<'a>> + Clone) -> String {
    let mut text = String::new();
    let programs = Programs::notable(done.clone()).text(NAMED);
    if !programs.is_empty() {
        text += &format!("; named by program: {programs}");
    }
    if let Some((_, names)) = unknown(done.clone()) {
        text += &format!("; others {UNKNOWN}: {names}");
    }
    let created = created(done);
    let early = created.partition_point(|made| !made.rank.late);
    let (early, late) = created.split_at(early);
    if !early.is_empty() {
        text += &format!("; created: {}", names(early, NAMED));
    }
    if !late.is_empty() {
        text += "; the others created are for the user that the collector ran as, and named below";
    }
    text
}
