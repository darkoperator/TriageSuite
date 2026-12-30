//! What ran on one host, and the session each thing ran in.
//!
//! A record that names a logon ID gives an exact link. Everything else rests
//! on a process ID, a service's command or a user, each near in time, and is
//! `TimeOnly`. Where two sessions fit equally well, none is named.

use crate::session::{record_id, BUILT_IN};
use crate::starts::SYSMON;
use crate::{Host, Link, LogonId, Method, RawEvent, Session, SourceRef};
use chrono::{DateTime, TimeDelta, Utc};
pub(crate) use find::is_sid;
use find::{built_in_user, Finder, Found, Present};
use planted::Planted;
use process::Processes;
pub use programs::is_tool;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use text::names_program;

mod behind;
mod find;
mod follow;
mod planted;
mod prefetch;
mod process;
pub(crate) mod programs;
mod script;
mod service;
pub(crate) mod share;
pub(crate) mod task;
pub(crate) mod text;
mod wmi;

const POWERSHELL: [&str; 2] = [
    "Microsoft-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
];
const WMI: &str = "Microsoft-Windows-WMI-Activity/Operational";

/// Share accesses, and logged PowerShell commands, this close to the first of
/// them make one action.
const WINDOW: TimeDelta = TimeDelta::minutes(5);
/// How many of its records an action made of many keeps as sources.
const MAX_SOURCES: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ActionKind {
    Process,
    Service,
    Task,
    Share,
    Script,
    Wmi,
    /// A run known only from Prefetch.
    PrefetchRun,
}

impl ActionKind {
    /// As the output files write it.
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::Process => "process",
            ActionKind::Service => "service",
            ActionKind::Task => "task",
            ActionKind::Share => "share",
            ActionKind::Script => "script",
            ActionKind::Wmi => "wmi",
            ActionKind::PrefetchRun => "prefetch_run",
        }
    }
}

impl fmt::Display for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct Action {
    /// Names the action's first record, so it is the same in every run over
    /// the same evidence.
    pub id: String,
    pub host: String,
    pub time: DateTime<Utc>,
    pub kind: ActionKind,
    /// One line of at most 200 characters, with control characters and those
    /// that reorder text escaped.
    pub summary: String,
    /// The service, the task, the share, the script's file, or the program's
    /// file name. "" when no record gives one, and for WMI.
    pub name: String,
    /// The account that a task is to run as, as its XML gives it.
    pub run_as: String,
    /// Of a share: the first file, the first one opened to write to, and how
    /// many accesses were to write.
    pub first_file: String,
    pub first_written: String,
    pub written: u32,
    /// The boot of the host it was in. A logon ID means something in one.
    pub boot: u32,
    /// Who did it: `DOMAIN\user`, or a SID when no record gives the name.
    pub account: String,
    /// The SID that its record gives, when the name of `account` is by other
    /// records. Else "".
    pub account_sid: String,
    pub image: String,
    pub parent_image: String,
    /// The program that asked for an installation or a task, or that used WMI.
    /// Empty when it is not known, or was on another computer.
    pub client_image: String,
    /// The command line, or the text of a script, a task or a WMI query, as
    /// the records give it.
    pub command_line: String,
    pub pid: Option<u32>,
    /// The `id` of the process that started this one, or that ran the script.
    pub parent: Option<String>,
    /// The `id` of the session it belongs to.
    pub session: Option<String>,
    /// Whether that is the session of its parent, as its own logon has no
    /// start in the logs.
    pub(crate) followed: bool,
    /// The logon ID the records give. It can differ from that of `session`: a
    /// service runs as SYSTEM and belongs to whoever installed it.
    pub logon: Option<LogonId>,
    /// The address that the record of a share gives for who used it.
    pub from_ip: Option<IpAddr>,
    /// How `session` is known; without one, whether the record gives `logon`
    /// itself. `TimeOnly` when there is neither.
    pub link: Link,
    /// The rule behind `session`, or why there is none.
    pub basis: String,
    /// Whether any record it rests on was recovered from slack.
    pub recovered: bool,
    /// Whether the evidence collector did it.
    pub collector: bool,
    /// Why its session is hidden by default. `None` for what is not known to be
    /// Windows' own work, whatever its session: what an installed service, a
    /// task or a process of a user may be behind, and shells that can be
    /// someone's.
    pub routine: Option<&'static str>,
    /// The `id` of the first installation or task behind it, when one is
    /// known: what repeats has the same.
    pub origin: Option<String>,
    pub sources: Vec<SourceRef>,
}

/// The actions of a host, and the records that could not be shown as one.
#[derive(Debug, Default)]
pub struct Linked {
    /// Sorted by time.
    pub actions: Vec<Action>,
    /// How many WMI provider (5857) and failed operation (5858) records, by
    /// event ID, name no process in the logs. They are no actions, unless
    /// they name another computer.
    pub unplaced: BTreeMap<u32, usize>,
    /// How many Prefetch runs are no action, as a process record of the same
    /// program lies near each.
    pub prefetch_covered: usize,
}

/// [`link_actions`], for a caller that does not report unplaced records.
pub fn actions(host: &Host, sessions: &mut [Session]) -> Vec<Action> {
    link_actions(host, sessions).actions
}

/// Every action of `host`. Adds to `sessions`, which must be those of `host`,
/// the methods that their actions show, and shows a session that was hidden
/// as a computer's when something was done in it.
pub fn link_actions(host: &Host, sessions: &mut [Session]) -> Linked {
    let finder = Finder::new(host, sessions);
    let kinds = Kinds::of(host);
    let mut drafts = Vec::new();
    let mut planted = Planted::new(&finder, &kinds);
    let processes = process::processes(&finder, &kinds, &mut planted, &mut drafts);
    share::shares(&finder, &kinds.shares, &mut drafts);
    script::scripts(&finder, &kinds.scripts, &processes, &mut drafts);
    let unplaced = wmi::wmi(&finder, &kinds.wmi, &processes, &mut drafts);
    let prefetch_covered = prefetch::runs(host, &kinds, &mut drafts);

    teach(sessions, &drafts);
    let mut actions: Vec<Action> = drafts
        .into_iter()
        .map(|draft| {
            let mut action = draft.finish(sessions);
            action.boot = host.boots.at(action.time).index;
            action
        })
        .collect();
    actions.sort_by(|a, b| (a.time, &a.id).cmp(&(b.time, &b.id)));
    Linked {
        actions,
        unplaced,
        prefetch_covered,
    }
}

/// The records that actions come from, each kind sorted by time.
#[derive(Default)]
struct Kinds<'a> {
    kernel: Vec<&'a RawEvent>,
    sysmon: Vec<&'a RawEvent>,
    /// 4697, and 7045.
    security: Vec<&'a RawEvent>,
    system: Vec<&'a RawEvent>,
    tasks: Vec<&'a RawEvent>,
    shares: Vec<&'a RawEvent>,
    scripts: Vec<&'a RawEvent>,
    wmi: Vec<&'a RawEvent>,
}

impl<'a> Kinds<'a> {
    fn of(host: &'a Host) -> Kinds<'a> {
        let mut kinds = Kinds::default();
        for e in &host.events {
            let on = |channel: &str| e.channel.eq_ignore_ascii_case(channel);
            let kind = match e.event_id {
                4688 if on("Security") => &mut kinds.kernel,
                4697 if on("Security") => &mut kinds.security,
                4698 | 4702 if on("Security") => &mut kinds.tasks,
                5140 | 5145 if on("Security") => &mut kinds.shares,
                7045 if on("System") => &mut kinds.system,
                1 if on(SYSMON) => &mut kinds.sysmon,
                4103 | 4104 if POWERSHELL.iter().any(|channel| on(channel)) => &mut kinds.scripts,
                5857 | 5858 | 5860 | 5861 if on(WMI) => &mut kinds.wmi,
                _ => continue,
            };
            kind.push(e);
        }
        kinds
    }

    /// The drive that most of Windows' own processes ran from.
    fn system_drive(&self) -> char {
        let kernel = self.kernel.iter().map(|e| e.fields.get("NewProcessName"));
        let sysmon = self.sysmon.iter().map(|e| e.fields.get("Image"));
        let mut counts: BTreeMap<char, usize> = BTreeMap::new();
        for drive in kernel.chain(sysmon).filter_map(text::system_drive) {
            *counts.entry(drive).or_default() += 1;
        }
        let most = counts.into_iter().max_by_key(|&(_, count)| count);
        most.map_or('c', |(drive, _)| drive)
    }
}

/// An action, and what it says about its session.
struct Draft {
    action: Action,
    owner: Option<usize>,
    /// The user, as a SID, when no name is given.
    user: String,
    method: Option<Method>,
    /// Whether a computer account that did this is worth a look.
    shows: bool,
    /// Whether it is not known to be Windows' own work, whatever its session.
    doubt: bool,
}

impl Draft {
    fn new(host: &Host, e: &RawEvent, kind: ActionKind) -> Draft {
        Draft {
            action: Action {
                id: record_id(e),
                host: host.name.clone(),
                time: e.time,
                kind,
                summary: String::new(),
                name: String::new(),
                run_as: String::new(),
                first_file: String::new(),
                first_written: String::new(),
                written: 0,
                boot: 0,
                account: String::new(),
                image: String::new(),
                parent_image: String::new(),
                client_image: String::new(),
                command_line: String::new(),
                pid: None,
                parent: None,
                session: None,
                followed: false,
                logon: None,
                from_ip: None,
                account_sid: String::new(),
                link: Link::TimeOnly,
                basis: String::new(),
                recovered: e.recovered,
                collector: false,
                routine: None,
                origin: None,
                sources: vec![SourceRef::of(host, e)],
            },
            owner: None,
            user: String::new(),
            method: None,
            shows: true,
            doubt: false,
        }
    }

    fn link(&mut self, found: Found) {
        self.owner = found.session;
        self.action.link = found.link;
        self.action.basis = found.basis;
        if self.action.recovered && found.link == Link::Exact {
            self.action.link = Link::TimeOnly;
            self.action.basis += ", from a recovered record";
        }
    }

    /// Links what a process did, when its record gives the process ID, the
    /// user, and at most the command line: to the session of that process,
    /// else of that user.
    fn link_to_client(
        &mut self,
        (pid, line): (Option<u32>, &str),
        user: &str,
        (finder, processes, present): (&Finder, &Processes, &mut Present),
        drafts: &[Draft],
    ) {
        let time = self.action.time;
        let process = pid.and_then(|pid| processes.of_user(finder, drafts, (pid, user), time));
        // Another program can have had that ID later.
        let process = process.filter(|(process, _)| {
            line.is_empty() || names_program(line, &drafts[process.draft].action.image)
        });
        let Some((process, compared)) = process else {
            // A user's service or task leaves no more than this when no
            // processes are recorded.
            self.doubt = true;
            if let Some(name) = built_in_user(user) {
                let basis = format!("run as {name}; no process record");
                self.link(Found::none(basis));
                return;
            }
            let mut found = present.of_user(user, time);
            if found.session.is_some_and(|session| finder.is_half(session)) {
                found.basis += "; which half of that elevated logon is not known";
            }
            if let Some(pid) = pid {
                found.basis += &format!("; process {pid} of that user is not in the logs");
            }
            self.link(found);
            return;
        };
        let by = &drafts[process.draft];
        let ran = &by.action;
        self.action.parent = Some(ran.id.clone());
        self.action.logon = ran.logon;
        self.action.collector = ran.collector;
        // The ID alone can be that of another.
        self.action.origin = ran.origin.clone().filter(|_| compared);
        if compared && self.action.kind == ActionKind::Wmi {
            self.action.client_image = ran.image.clone();
        }
        self.doubt = process.doubt.is_some();
        if self.action.account.is_empty() {
            // Its own SID, when the process can be another user's.
            self.action.account = if compared || user.is_empty() {
                ran.account.clone()
            } else {
                self.user.clone()
            };
        }
        let mut basis = if compared {
            "same process ID and user".to_owned()
        } else {
            "same process ID; the users could not be compared".to_owned()
        };
        if process.is_planted() || ran.followed || ran.link != Link::Exact || by.owner.is_none() {
            basis += &format!("; that process: {}", ran.basis);
        }
        self.link(Found::by_time(by.owner, basis));
    }

    fn finish(mut self, sessions: &[Session]) -> Action {
        if let Some(session) = self.owner.map(|owner| &sessions[owner]) {
            self.action.session = Some(session.id.clone());
            self.action.routine = session.routine.filter(|_| !self.doubt);
            if self.action.account.is_empty() {
                self.action.account = session.account.clone();
            }
        }
        if self.action.account.is_empty() {
            self.action.account = self.user;
        }
        self.action
    }
}

/// Adds to each session what its actions say about it.
fn teach(sessions: &mut [Session], drafts: &[Draft]) {
    let is_install = |draft: &&Draft| draft.action.kind == ActionKind::Service;
    for draft in drafts.iter().filter(|draft| !is_install(draft)) {
        teach_one(sessions, draft);
    }
    // An installation comes over SMB only when it comes from elsewhere, and
    // not from inside a desktop or a shell, which the others tell.
    let inside = [
        Method::Rdp,
        Method::Ssh,
        Method::WinRm,
        Method::Wmi,
        Method::PsDirect,
    ];
    let over_smb: Vec<bool> = sessions
        .iter()
        .map(|s| s.is_remote() && !inside.iter().any(|method| s.methods.contains(method)))
        .collect();
    for draft in drafts.iter().filter(is_install) {
        if draft.owner.is_some_and(|owner| over_smb[owner]) {
            teach_one(sessions, draft);
        } else if let Some(owner) = draft.owner {
            show_machine(&mut sessions[owner], draft);
        }
    }
}

/// Shows a computer's session in which something was done.
fn show_machine(s: &mut Session, draft: &Draft) {
    if draft.shows && s.routine == Some("machine account") {
        s.routine = None;
    }
}

fn teach_one(sessions: &mut [Session], draft: &Draft) {
    let Some(s) = draft.owner.map(|owner| &mut sessions[owner]) else {
        return;
    };
    show_machine(s, draft);
    let Some(method) = draft.method else {
        return;
    };
    if draft.action.link == Link::Exact {
        s.by_time.remove(&method);
    } else if !s.methods.contains(&method) {
        s.by_time.insert(method);
    }
    s.add_method(method);
    // As in `routine::reason`. All that SYSTEM does in a boot is one session,
    // of which such a shell and what it starts are shown.
    let built_in = s.key.is_some_and(|key| BUILT_IN.contains(&key.logon));
    if method == Method::WinRm && !built_in {
        s.routine = None;
    }
}

#[cfg(test)]
mod tests;
