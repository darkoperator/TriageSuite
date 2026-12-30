//! What comes first on the page, what is cut, and what is only counted. All of
//! it is decided here, with the lists of names in [`super::known`],
//! [`super::windows`], [`super::updaters`] and `action/programs.rs`, which has
//! the tools.
//!
//! What is only counted, or folded with others, needs proof that it is Windows'
//! own or an updater's: its folder and its name. A familiar name alone is none.
//!
//! These are rules of display. That something comes first says that it is worth
//! a look before the rest, not that it is malicious.
//!
//! **Order.** Of the lines of IN and LOCAL, and of the actions in each detail,
//! those come first that have, compared in this order:
//!
//! 1. nothing to do with the collector, which is told by its name. What it ran
//!    comes last, if it ran in no logon from another computer and from no folder
//!    that users can write to; else it comes after 5. So do the
//!    services that Windows installs for each user, by their names and their
//!    program, when it did so for the logon of the collector. That logon does,
//!    too, unless something of 2 or a command to read first was in it besides;
//! 2. a service or a task that was created, or a permanent WMI subscription;
//! 3. a program from elsewhere: outside `\Windows` and `\Program Files`, in one
//!    of the folders of Windows that users can write to, directly in `\Windows`
//!    and none of the few that Windows has there, or under a name of Windows
//!    in another folder than its own, which is said beside it. So is a path that
//!    only looks like one of these: with a folder or a name that ends in a blank
//!    or a dot (at the end of the text of a service or a task Windows may drop it,
//!    which is said instead), with a stream of a file, or in `\Windows` on another drive than
//!    most of its programs ran from. Of a service also one directly in
//!    `\Windows`, one of those that run commands for another computer, and a program
//!    that cannot be resolved: there is none, it has a variable whose value is
//!    not known, or no folder and no known name;
//! 4. a program that a shell started, or a WinRM session, as it can have been
//!    typed: first the tools among them. Not the `conhost.exe` of each;
//! 5. a shell, a tool, or a program that changes the system
//!    ([`is_page_tool`]). A script counts as one, and so do a write to a share,
//!    any use of `ADMIN$` or of the share of a drive such as `C$`, WMI used from another computer, a WMI consumer that runs commands, a
//!    command to read first, and what `cmd.exe /c` was started for;
//! 6. a connection to another computer that came from it;
//! 7. a link to its logon that is exact, before one by time only;
//! 8. the earlier time.
//!
//! The lines of IN and LOCAL that are equal by 1 to 3 come in this order:
//!
//! - those of a known logon that hold a command to read first, or a tool that a
//!   server program started, whoever ran it: a web shell runs as a built-in
//!   account;
//! - those of users in whose logons something ran, by 4 to 6;
//! - the desktops of users of which there is no more than the record that they
//!   began: one of those can be all that is left of a visitor;
//! - the rest, by 4 to 6: that of the system and the other built-in accounts, and
//!   what no logon is known of.
//!
//! Where lines are cut, their accounts and tools are named.
//!
//! Where programs are named with their counts, the rarest come first, and those
//! that keep others up to date, or that the collector ran, last. Paths that
//! differ in a GUID alone are one, as installers name their folders so, and so
//! are the versions of an updater, under one root and of one user. A service is
//! of an updater when its name is, too.
//!
//! **The first look** names what is notable of all logons, never what is
//! routine. Its commands to read first are chosen by a list of patterns
//! ([`super::known::pattern`]): one of each pattern, the earliest, before a
//! second of any, and among those one of each purpose in turn. The others are
//! marked `[to read]` in the details. These commands and the programs from
//! elsewhere stand under who ran them: the account, the address and the way in,
//! by the logon that they are of ([`super::who`]). Those that the same people
//! ran are together, where the first of them has its place. Nobody is named
//! where no logon is known, and what of it is known by time alone says so. Of
//! several, who did something last comes first, so that no cut hides that one;
//! and so it is with the sources of a desktop.
//!
//! A source is named only for what the records tie to it. When the desktop of
//! the logon was taken up again from another source before the action, or at the
//! host itself, the same words say so, with the last one and since when it had
//! it; so the actions on both sides of that never share a line
//! ([`super::taken`]). Security 4778 names the logon that was taken up again, which
//! is proof. Else it is the number of the desktop with its user, by the records of
//! Remote Desktop: a desktop ends at the logoff of its number, or where a new one,
//! or a record of somebody else, has that. What only the number or the account
//! name ties to a logon is "perhaps" to it, and the line says which. So is every
//! return to a desktop whose record is joined to the logon by the time alone,
//! because the two have no address in common. A return
//! from before a window that was asked for is said, too, with "before this
//! window": it is no session of the window, and nothing counts it. The name of
//! a client in a 4778 is what that client "calls itself", and no proof of
//! which computer it is. The records do not tell who began a program that was
//! waiting already.
//!
//! "At the host itself" is said of a logon (types 2 and 11) that the system asked
//! for, by one of the programs of Windows that serve the logon screen, or where
//! the record names no program; and of an unlock that no other logon asked for, unless
//! its user had a Remote Desktop session open, which has a lock screen, too.
//! One that a program of another logon asked for, as `runas` does, was made in
//! the session of that logon: its account and from where it came are named when
//! that is one session alone, of the same boot and open then, and the trace has
//! it. Its desktop is that of the logon, too, when it is taken up again. In all
//! other cases it is not known from where the user came: the prompt for another
//! account's password, and a tool that runs as the system, can be used from
//! anywhere ([`super::makers`]). A new desktop whose 4624 is gone, and whose
//! record has no address, is a "desktop logon, from where is not recorded": it
//! is in LOCAL, as nothing shows that it came from another computer.
//!
//! A disconnection from a source that no other record names was the end of
//! somebody: "was connected from X until", with no start. It is a line of its own,
//! too, but no logon. So is a connection (1149) with no desktop within a minute,
//! which proves no logon: its address counts for "came in" and for NEXT.
//!
//! Connections are in the order of [`crate::EdgeState`], the strongest first,
//! and then by time; those within the host itself follow. One of a logon without
//! a start has the note of edges.csv on whose session started something in that
//! logon, and since when somebody else had the desktop of that session. NEXT and GAPS keep
//! the order of the trace. With `--all`, what is routine follows the rest of
//! its section, and has the same limits for itself.
//!
//! **What is cut.** The limits are the constants below. What is beyond one is
//! counted where it would be, with the file that has it. Of what a detail or a
//! list of lines cuts, every program of 3 to 5 is named, and all that was
//! created. Of the places in a detail, [`RAREST`] are for the programs that ran
//! least in it, and [`LATEST`] for the last actions.
//!
//! The path of a program is given once in each detail, and is `…\name.exe` in
//! the lines below; so is that of what started one from a folder that users
//! cannot write to. What is said beside a command and would be the same as in
//! the line before it is `as the line above`. A reason that all connections
//! share is said once, above them.
//!
//! **What is only counted.** A `cmd.exe /c` with a command that then ran as a
//! program of the same logon, maybe after a `cd` to the folder of it or with
//! `2>&1`: that one has its line, and says what started the shell. And of LOCAL:
//!
//! - processes for which none of 2 to 6 holds, and that did not start one that
//!   connected to another computer: mostly updaters and parts of Windows. Those
//!   in `\Windows` that are not known to be either are counted apart, and
//!   [`UNKNOWNS`] of them named;
//! - logons whose start is not in the logs, or is routine, with nothing but
//!   those.
//!
//! These are listed when LOCAL has nothing else. Under IN, everything is.
//!
//! The programs in `\Program Files` that are no shell or tool are named once for
//! the whole page, at the end of LOCAL: [`UNKNOWNS`] of them by their last folder
//! and their name, those that ran least first, the versions of one as one.
//!
//! And in every section, the services that Windows installs for each user who signs
//! in, by the whole set of them ([`super::user_services`]): the first look and
//! the details say how many, for how many sign-ins, and what their names end in.
//!
//! **Prefetch** tells no account, no command and no folder, so its runs are
//! never lines. They are those that no process record of the program is near
//! to; other runs of it can be in the logs. LOCAL has each program, with these runs and the last of them:
//! tools first, then names that Windows does not have, then those that it has,
//! and updaters last. Beyond [`PREFETCH`] of them the last run is left out, but
//! all of the first two sorts are named; the others are counted. The first look
//! names the first two sorts.

use super::programs::{is_updater, key, shape};
use super::windows::{disguise, disguise_of_text, drive_of, is_name, is_wrong, place, Place};
use super::{known, user_services, windows};
use crate::action::programs::{is_exact, is_of_shell, is_remote_service};
use crate::action::share::is_drive;
use crate::action::text::{arguments, expand, file_name, is_named, Drive};
use crate::report::fold::{path, programs};
use crate::{Action, ActionKind, Edge, Group, Link, LogonId, Maker, Trace};
use chrono::{DateTime, TimeDelta, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

/// Lines of IN and of LOCAL.
pub(super) const LINES: usize = 20;
/// How many of those have details, the first ones that have any.
pub(super) const DETAILS: usize = 8;
/// Kinds of action in each detail, with the two below.
pub(super) const KINDS: usize = 10;
pub(super) const RAREST: usize = 3;
pub(super) const LATEST: usize = 2;
/// Lines of OUT.
pub(super) const CONNECTIONS: usize = 30;
/// Hosts of NEXT, and of those seen with it.
pub(super) const HOSTS: usize = 10;
pub(super) const GAPS: usize = 40;
/// Logons that a connection can have come from.
pub(super) const CANDIDATES: usize = 8;
/// What a line names of its programs.
pub(super) const PROGRAMS: usize = 8;
/// What the head of the page names of the programs of all logons.
pub(super) const OVERALL: usize = 16;
/// What the first look names of the services and tasks that are notable, each
/// with its command. The others are named without.
pub(super) const CREATED: usize = 10;
/// What is named, and nothing more, of what was created or cut.
pub(super) const NAMED: usize = 200;
/// Programs known only from Prefetch that have their time beside them.
pub(super) const PREFETCH: usize = 40;
/// Programs in `\Windows` that are not known to be a part of it, wherever what
/// is only counted has some.
pub(super) const UNKNOWNS: usize = 10;
/// Commands to read first, and the columns of each.
pub(super) const READ: usize = 10;
pub(super) const READ_COLUMNS: usize = 240;
/// What a line names of the logons, accounts and names behind it.
pub(super) const NAMES: usize = 3;
/// Reasons for a connection that say nothing about who it was for.
pub(super) const REASONS: usize = 12;
/// The columns of the note on whose session started the logon of a connection.
pub(super) const NOTE: usize = 600;

/// The columns that a command has where it is one of several on a line.
pub(super) const COMMAND: usize = 90;

/// How far up from a program that connected those are listed that started it.
const ANCESTORS: usize = 8;
/// How long after a logon Windows installs the services of that user.
const OF_USER: TimeDelta = TimeDelta::seconds(60);

/// What decides the place of an action, or of a line of logons by all that was
/// done in them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Rank {
    /// Of the collector.
    pub late: bool,
    pub created: bool,
    /// A program from elsewhere.
    pub outside: bool,
    /// The same, and not of the name of a collector. One of that name comes
    /// after the tools, and before what is not notable.
    pub brought: bool,
    /// Started by a shell.
    pub typed: bool,
    pub tool: bool,
    pub connected: bool,
    pub exact: bool,
}

impl Rank {
    /// The least comes first.
    pub fn key(self) -> impl Ord {
        let is_early = !self.late;
        Reverse([
            is_early,
            self.created,
            self.brought,
            self.typed && self.tool,
            self.typed,
            self.tool,
            self.outside,
            self.connected,
            self.exact,
        ])
    }

    /// Of all of them together, but for what is late when not all is.
    pub fn of(ranks: impl Iterator<Item = Rank>) -> Rank {
        ranks.reduce(Rank::and).unwrap_or_default()
    }

    pub fn and(self, other: Rank) -> Rank {
        match (self.late, other.late) {
            (true, false) => return other,
            (false, true) => return self,
            _ => {}
        }
        Rank {
            late: self.late,
            created: self.created || other.created,
            outside: self.outside || other.outside,
            brought: self.brought || other.brought,
            typed: self.typed || other.typed,
            tool: self.tool || other.tool,
            connected: self.connected || other.connected,
            exact: self.exact || other.exact,
        }
    }

    /// Whether more than an exact link speaks for it.
    pub fn is_notable(self) -> bool {
        self.created || self.outside || self.typed || self.tool || self.connected
    }
}

/// What a program is by its path.
#[derive(Debug, Clone)]
struct Kind {
    /// What it is counted by: [`key`].
    key: Rc<str>,
    outside: bool,
    tool: bool,
    /// What is said when it is not where it looks to be, or belongs.
    misplaced: Option<&'static str>,
    /// In the folders of Windows, and not known to be a part of it.
    unknown: bool,
}

/// Where a program connected to.
pub(super) struct Connected {
    pub to: String,
    /// Whether the program is of another line than the connection, and joined
    /// to it by the boot, the logon ID, the process ID and its name.
    pub by_time: bool,
}

/// A program that made a connection and is in another group.
pub(super) struct ElsewhereMaker<'a> {
    pub action: &'a Action,
    /// Its place in the groups of the trace.
    pub group: usize,
}

/// By the boot, the logon ID, the process ID and the name.
type RanIn = (u32, LogonId, u32, String);

type Ran<'a> = HashMap<RanIn, Vec<ElsewhereMaker<'a>>>;

/// Says of each action where it belongs.
pub(super) struct Judge<'a> {
    /// The one that Windows runs from, `None` when nothing tells. All actions
    /// of a trace are those of one host.
    pub drive: Option<char>,
    /// Each program by its path.
    known: HashMap<String, Kind>,
    /// The pattern of each command, by its program and its line.
    patterns: HashMap<(&'a str, &'a str), Option<usize>>,
    /// Where the programs connected to that a connection of the lead names, by
    /// the `id` of the action.
    connected: HashMap<&'a str, Connected>,
    /// The programs of other logon lines that made a connection, by the `id` of
    /// the edge.
    makers: HashMap<&'a str, Vec<ElsewhereMaker<'a>>>,
    /// Those that started them.
    ancestors: HashSet<&'a str>,
    /// Each `cmd.exe /c` that is told by the program it ran.
    wrappers: HashSet<&'a str>,
    /// Those programs, and what started their shell.
    wrapped: HashMap<&'a str, &'a str>,
    /// When the logons began that the collector ran in.
    collector: Vec<DateTime<Utc>>,
    /// What is the collector's by a name that anybody can give a program: it
    /// ran in a logon from another computer, or from a folder that users can
    /// write to, or something did that started it.
    doubted: HashSet<&'a str>,
    /// The services that Windows installs for each user who signs in, by
    /// [`super::user_services`].
    of_users: HashSet<&'a str>,
}

impl<'a> Judge<'a> {
    pub fn new(trace: &'a Trace) -> Judge<'a> {
        let mut judge = Judge {
            drive: drive_of_windows(trace),
            known: HashMap::new(),
            patterns: HashMap::new(),
            connected: HashMap::new(),
            makers: HashMap::new(),
            ancestors: HashSet::new(),
            wrappers: HashSet::new(),
            wrapped: HashMap::new(),
            collector: Vec::new(),
            doubted: HashSet::new(),
            of_users: user_services::find(&trace.actions),
        };
        for group in &trace.groups {
            judge.connect(trace, group);
            let mut actions = group.actions.iter().filter_map(|&at| trace.actions.get(at));
            if actions.any(|a| a.collector) {
                let session = group.session.and_then(|at| trace.sessions.get(at));
                judge.collector.extend(session.map(|s| s.start));
            }
        }
        judge.doubt(trace);
        judge.connect_elsewhere(trace);
        judge.unwrap(trace);
        if !judge.connected.is_empty() {
            judge.climb(trace);
        }
        judge
    }

    /// Finds the programs of a logon that its connections name: the last of
    /// that name and process ID to start before. Where the record gives no
    /// process ID, another one of the name can have connected.
    fn connect(&mut self, trace: &'a Trace, group: &Group) {
        let edges = group.edges.iter().filter_map(|&at| trace.edges.get(at));
        let mut edges = edges
            .filter(|e| e.routine.is_none() && !is_within(trace, e))
            .peekable();
        let is_known = group.session.is_some() || group.logon.is_some();
        if edges.peek().is_none() || !is_known {
            return;
        }
        // Each by its name with its process ID, and by its name alone.
        let mut named: HashMap<(String, Option<u32>), Vec<&Action>> = HashMap::new();
        let actions = group.actions.iter().filter_map(|&at| trace.actions.get(at));
        for a in actions.filter(|a| a.kind == ActionKind::Process) {
            let name = file_name(&a.image).to_lowercase();
            if a.pid.is_some() {
                named.entry((name.clone(), a.pid)).or_default().push(a);
            }
            named.entry((name, None)).or_default().push(a);
        }
        let is_here = |by: &&Maker| {
            let is_own = by.logon == group.logon || group.logon.is_none();
            by.logon.is_some() && is_own && !by.program.is_empty()
        };
        for e in edges {
            for by in e.made_by.iter().filter(is_here) {
                let ran = named.get(&(by.program.to_lowercase(), by.pid));
                let before = ran.and_then(|ran| {
                    let end = ran.partition_point(|a| a.time <= e.last);
                    ran[..end].last()
                });
                if let Some(a) = before {
                    self.join(a, e, false);
                }
            }
        }
    }

    fn join(&mut self, a: &'a Action, e: &Edge, by_time: bool) {
        self.connected.entry(&a.id).or_insert_with(|| Connected {
            to: e.to.to_string(),
            by_time,
        });
    }

    /// What a service or a task runs as the system is with the logon that
    /// installed it, and its connections are with the logon of the system.
    fn connect_elsewhere(&mut self, trace: &'a Trace) {
        let Some(boots) = &trace.boots else { return };
        let edges = trace
            .edges
            .iter()
            .filter(|e| e.routine.is_none() && e.from == trace.lead && !is_within(trace, e));
        let wanted: Vec<(&Edge, RanIn)> = edges
            .flat_map(|e| e.made_by.iter().map(move |by| (e, by)))
            .filter_map(|(e, by)| {
                let program = Some(by.program.to_lowercase()).filter(|name| !name.is_empty())?;
                Some((e, (boots.at(e.first).index, by.logon?, by.pid?, program)))
            })
            .collect();
        if wanted.is_empty() {
            return;
        }
        let mut ran: Ran = wanted
            .iter()
            .map(|(_, key)| (key.clone(), Vec::new()))
            .collect();
        for (group, of) in trace.groups.iter().enumerate() {
            let actions = of.actions.iter().filter_map(|&at| trace.actions.get(at));
            for action in actions.filter(|a| a.kind == ActionKind::Process) {
                let (Some(logon), Some(pid)) = (action.logon, action.pid) else {
                    continue;
                };
                let name = file_name(&action.image).to_lowercase();
                if let Some(known) = ran.get_mut(&(action.boot, logon, pid, name)) {
                    known.push(ElsewhereMaker { action, group });
                }
            }
        }
        for (e, key) in wanted {
            let before = ran.get(&key).into_iter().flatten();
            let before = before.filter(|made| made.action.time <= e.last);
            let Some(made) = before.max_by_key(|made| made.action.time) else {
                continue;
            };
            let is_own = trace.groups.get(made.group).is_some_and(|group| {
                let mut edges = group.edges.iter().filter_map(|&at| trace.edges.get(at));
                edges.any(|own| own.id == e.id)
            });
            if !is_own {
                self.join(made.action, e, true);
                let (action, group) = (made.action, made.group);
                let makers = self.makers.entry(&e.id).or_default();
                makers.push(ElsewhereMaker { action, group });
            }
        }
    }

    /// The programs of other logon lines that made a connection.
    pub fn makers(&self, edge: &str) -> &[ElsewhereMaker<'a>] {
        self.makers.get(edge).map_or(&[], Vec::as_slice)
    }

    fn climb(&mut self, trace: &'a Trace) {
        let by_id: HashMap<&str, &Action> = trace.actions.iter().map(|a| (&*a.id, a)).collect();
        for &id in self.connected.keys() {
            let mut at = by_id.get(id).copied();
            for _ in 0..ANCESTORS {
                let parent = at.and_then(|a| a.parent.as_deref());
                at = parent.and_then(|id| by_id.get(id).copied());
                let Some(parent) = at else { break };
                self.ancestors.insert(&parent.id);
            }
        }
    }

    /// Finds each `cmd.exe /c X` with a child that is X.
    fn unwrap(&mut self, trace: &'a Trace) {
        let processes = || {
            trace
                .actions
                .iter()
                .filter(|a| a.kind == ActionKind::Process)
        };
        let shells = processes().filter(|a| is_named(&a.image, "cmd.exe"));
        let shells = shells.filter_map(|a| Some((&*a.id, (a, given(a)?))));
        let shells: HashMap<&str, (&Action, &str)> = shells.collect();
        for child in processes().filter(|a| !shells.is_empty() && !a.command_line.is_empty()) {
            let shell = child.parent.as_deref().and_then(|id| shells.get(id));
            let Some(&(shell, command)) = shell else {
                continue;
            };
            let of = |a: &'a Action| (&a.session, a.logon, a.routine, a.collector, a.link);
            if of(shell) == of(child) && is_told_by(command, child) {
                self.wrappers.insert(&shell.id);
                self.wrapped.insert(&child.id, &shell.parent_image);
            }
        }
    }

    fn doubt(&mut self, trace: &'a Trace) {
        // Each after what started it.
        let ran: Vec<&Action> = trace.actions.iter().filter(|a| a.collector).collect();
        if ran.is_empty() {
            return;
        }
        let remote = trace.sessions.iter().filter(|s| s.is_remote());
        let remote: HashSet<&str> = remote.map(|s| &*s.id).collect();
        for a in ran {
            let is_remote = a.session.as_deref().is_some_and(|id| remote.contains(id));
            let parent = a.parent.as_deref();
            let is_of_doubted = parent.is_some_and(|id| self.doubted.contains(id));
            if is_remote || is_of_doubted || self.program(&a.image).outside {
                self.doubted.insert(&a.id);
            }
        }
    }

    /// Where a program connected to, if a connection names it.
    pub fn target(&self, id: &str) -> Option<&Connected> {
        self.connected.get(id)
    }

    /// Whether this is a shell whose command has a line of its own.
    pub fn is_wrapper(&self, a: &Action) -> bool {
        self.wrappers.contains(&*a.id)
    }

    /// What started the shell that ran this and nothing else.
    pub fn behind_shell(&self, id: &str) -> Option<&'a str> {
        self.wrapped.get(id).copied()
    }

    fn program(&mut self, image: &str) -> Kind {
        if let Some(known) = self.known.get(image) {
            return known.clone();
        }
        let path = expand(image.trim_matches('"'), self.drive.unwrap_or('c'));
        let place = place(&path);
        let disguise = disguise(image, self.drive);
        let key = match disguise {
            Some(_) => shape(image),
            None => key(image),
        };
        let is_known = disguise.is_none() && (place == Place::Own || is_updater(&key));
        let misplaced = disguise.or_else(|| is_wrong(place).filter(|_| !is_known));
        let is_elsewhere = match self.drive {
            Some(drive) => crate::action::programs::is_outside(Drive::new(drive), &path),
            None => is_outside(&path),
        };
        let is_odd = misplaced.is_some() || is_in_root(&path) && !is_known;
        let outside = is_elsewhere || is_odd;
        let is_within = windows::normal(&path).1.starts_with(r"%windir%\");
        let known = Kind {
            key: key.into(),
            outside,
            tool: is_page_tool(&path),
            misplaced,
            unknown: is_within && !outside && !is_known,
        };
        self.known.insert(image.to_owned(), known.clone());
        known
    }

    /// The pattern of [`known::pattern`] that a command matches.
    pub fn pattern(&mut self, a: &'a Action) -> Option<usize> {
        let line = match a.kind {
            ActionKind::PrefetchRun | ActionKind::Share => return None,
            // The name of a subscription's consumer is in it.
            ActionKind::Wmi => &*a.summary,
            _ => &*a.command_line,
        };
        let image = if a.kind == ActionKind::Process {
            &*a.image
        } else {
            ""
        };
        let known = self.patterns.entry((image, line));
        *known.or_insert_with(|| known::pattern(image, line))
    }

    /// What the program of an action is counted by.
    pub fn key(&mut self, a: &Action) -> Rc<str> {
        self.program(&a.image).key
    }

    /// What is said of a program in this that is not where it looks to be.
    pub fn misplaced(&mut self, a: &Action) -> Option<&'static str> {
        let is_text = matches!(a.kind, ActionKind::Service | ActionKind::Task);
        programs(a).iter().find_map(|program| {
            let said = self.program(program).misplaced?;
            let of_text = disguise_of_text(program, self.drive).filter(|_| is_text);
            Some(of_text.unwrap_or(said))
        })
    }

    /// Whether a process is in the folders of Windows, and not known to be a
    /// part of it.
    pub fn is_unknown(&mut self, a: &Action) -> bool {
        a.kind == ActionKind::Process && self.program(&a.image).unknown
    }

    /// Whether Windows installed this service for the user of the collector.
    fn is_of_collector(&self, a: &Action) -> bool {
        let is_users = a.kind == ActionKind::Service && known::is_of_a_user(&a.name, &a.image);
        let is_after = |start: &DateTime<Utc>| *start <= a.time && a.time - *start <= OF_USER;
        is_users && self.collector.iter().any(is_after)
    }

    /// Whether Windows installed this service for a user who signed in.
    pub fn is_of_user(&self, a: &Action) -> bool {
        self.of_users.contains(&*a.id)
    }

    pub fn rank(&mut self, a: &'a Action) -> Rank {
        let mut rank = Rank {
            late: a.collector && !self.doubted.contains(&*a.id) || self.is_of_collector(a),
            connected: self.connected.contains_key(&*a.id),
            exact: a.link == Link::Exact && (a.session.is_some() || a.logon.is_some()),
            ..Rank::default()
        };
        match a.kind {
            ActionKind::Process | ActionKind::PrefetchRun => {
                let known = self.program(&a.image);
                rank.outside = known.outside;
                rank.tool = known.tool || self.wrapped.contains_key(&*a.id);
                rank.typed = is_of_shell(&a.image, &a.parent_image);
            }
            ActionKind::Service | ActionKind::Task => {
                rank.created = !self.is_of_user(a);
                for program in programs(a) {
                    let known = self.program(&program);
                    let is_odd = a.kind == ActionKind::Service && is_odd_service(a, &program);
                    rank.outside |= known.outside || is_odd;
                    rank.tool |= known.tool;
                }
            }
            ActionKind::Wmi => {
                // A query for events, 5860, ends with the program that asked.
                // 5857 and 5858 are only here when from another computer.
                let event = a.sources.first().and_then(|source| source.event_id);
                rank.created = event == Some(5861);
                rank.tool = matches!(event, Some(5857 | 5858)) || runs_commands(&a.summary);
            }
            ActionKind::Script => rank.tool = true,
            ActionKind::Share => rank.tool = a.written > 0 || is_drive(&a.name),
        }
        rank.brought = rank.outside && !a.collector;
        rank.tool |= self.pattern(a).is_some();
        rank
    }

    /// Whether LOCAL lists an action, or only counts it.
    pub fn is_listed(&self, a: &Action, rank: Rank) -> bool {
        match a.kind {
            ActionKind::Process => rank.is_notable() || self.ancestors.contains(&*a.id),
            _ => true,
        }
    }
}

/// The drive that most programs in a folder `\Windows` ran from. Of two with as
/// many, the usual one.
fn drive_of_windows(trace: &Trace) -> Option<char> {
    let ran = trace.actions.iter();
    let ran = ran.filter(|a| a.kind == ActionKind::Process);
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    for drive in ran.filter_map(|a| drive_of(&a.image)) {
        *counts.entry(drive).or_default() += 1;
    }
    let most = counts.into_iter();
    let most = most.max_by_key(|&(drive, count)| (count, drive == 'c', Reverse(drive)));
    most.map(|(drive, _)| drive)
}

/// Whether the page names a program for what it is, wherever it is: a shell, a
/// tool, or one that changes the system.
pub(super) fn is_page_tool(image: &str) -> bool {
    is_exact(image)
}

pub(super) fn is_outside(path: &str) -> bool {
    crate::action::programs::is_outside(Drive::ANY, path)
}

/// Whether a program is directly in the folder of Windows.
fn is_in_root(path: &str) -> bool {
    let path = Drive::ANY.program(path).path;
    let name = path.strip_prefix(r"%windir%\");
    name.is_some_and(|name| !name.contains('\\'))
}

/// Whether the program of a service is worth a look for more than its folder.
fn is_odd_service(a: &Action, program: &str) -> bool {
    let path = path(program);
    let is_unresolved = if path.contains('\\') {
        path.contains('%')
    } else {
        !is_name(&path)
    };
    is_unresolved || is_in_root(&path) || is_remote_service(&a.name, program)
}

/// The two kinds of consumer of a WMI subscription that run what they hold.
/// The others write to a log or a file, or send mail.
fn runs_commands(summary: &str) -> bool {
    ["CommandLineEventConsumer", "ActiveScriptEventConsumer"]
        .iter()
        .any(|class| summary.contains(class))
}

/// The command that a `cmd.exe` was given with `/c`.
fn given(a: &Action) -> Option<&str> {
    let mut rest = arguments(&a.command_line, &a.image)?;
    loop {
        let flag = rest.strip_prefix('/')?;
        if let Some(command) = flag.strip_prefix(['c', 'C']) {
            let command = command.trim();
            let inner = command.strip_prefix('"').and_then(|c| c.strip_suffix('"'));
            return Some(inner.unwrap_or(command));
        }
        let (_, after) = flag.split_once(char::is_whitespace)?;
        rest = after.trim_start();
    }
}

/// Whether a program tells all of the command that a shell was given: it is
/// that one, after a change to the folder that the program is in at most, and
/// with its errors where the rest goes.
fn is_told_by(command: &str, child: &Action) -> bool {
    let command = command.trim_end();
    let command = command.strip_suffix("2>&1").unwrap_or(command);
    if is_same(command, &child.command_line) {
        return true;
    }
    let Some((before, after)) = command.split_once("&&") else {
        return false;
    };
    let mut words = before.trim().splitn(2, char::is_whitespace);
    let is_cd = words
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("cd"));
    let folder = words.next().unwrap_or("").trim().trim_matches('"');
    let own = child.image.rsplit_once('\\').map_or("", |(own, _)| own);
    let is_there = folder.trim_end_matches('\\').eq_ignore_ascii_case(own);
    is_cd && is_there && !own.is_empty() && is_same(after, &child.command_line)
}

/// Whether two commands are the same but for the folder of the program, which
/// a shell finds by itself, and for what they are quoted with.
fn is_same(a: &str, b: &str) -> bool {
    let (a, b) = (Drive::ANY.command(a), Drive::ANY.command(b));
    file_name(&a.path) == file_name(&b.path) && a.arguments == b.arguments
}

/// Whether a connection did not leave the lead: other credentials were used on
/// the host itself.
pub(super) fn is_within(trace: &Trace, e: &Edge) -> bool {
    let to = e.to.to_string();
    let is_loopback = to
        .parse()
        .is_ok_and(|ip: std::net::IpAddr| ip.is_loopback());
    e.from.eq_ignore_ascii_case(&trace.lead)
        && (is_loopback || to.eq_ignore_ascii_case(&trace.lead))
}
