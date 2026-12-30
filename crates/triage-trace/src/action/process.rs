//! Processes: their records, their parents and the sessions they ran in.

use super::behind::{Behind, TASK};
use super::find::{built_in_name, built_in_sid, is_sid, Found};
use super::follow::{follow_parent, Above, Place};
use super::planted::{Parent, Planted};
use super::programs::{
    can_be_used, is_outside, is_remote_shell, is_run_tool, is_shell, is_tool, Usable,
};
use super::text::{arguments, file_name, is_named, one_line, quoted, Drive, SUMMARY};
use super::{ActionKind, Draft, Finder, Kinds};
use crate::routine::Own;
use crate::session::{clean, split_account, BUILT_IN};
use crate::starts::{may_be_path, pair, process_id, start_of, Record, PAIR};
use crate::{Host, LogonId, Method, RawEvent, SameBoot, SourceRef};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::HashMap;

/// How much later than it started a process can be recorded.
const DELAY: TimeDelta = TimeDelta::seconds(10);
/// How long after a shell asked WMI for a process that one can start.
const ASKED: TimeDelta = TimeDelta::seconds(60);

const SYSTEM: LogonId = LogonId(0x3e7);

/// The process that asked for an installation or a task.
#[derive(Clone, Copy)]
pub(super) struct Client {
    pid: u32,
    parent: Option<u32>,
}

impl Client {
    /// `None` when it was on another computer, or is not recorded.
    pub fn of(e: &RawEvent) -> Option<Client> {
        let get = |name| process_id(e.fields.get(name)).filter(|&pid| pid != 0);
        Some(Client {
            pid: process_id(e.fields.get("ClientProcessId"))?,
            parent: get("ParentProcessId"),
        })
    }
}

/// The service or task that a process, or one above it, was started as.
#[derive(Clone)]
struct Via {
    behind: Behind,
    /// The logon Windows started it under, unless it stays in that session.
    logon: Option<LogonId>,
    /// Whether a parent in between is known only by its process ID, as the
    /// basis then says.
    by_id: bool,
}

/// Why a process is not known to be Windows' own.
#[derive(Clone)]
pub(super) struct Doubt {
    pub why: String,
    /// The same, as said of what it starts.
    passed_on: String,
    /// Whether another session than its own can be behind it. If not, only
    /// what it is or where it is speaks against it.
    of_another: bool,
}

pub(super) struct Process {
    pub pid: Option<u32>,
    parent_pid: Option<u32>,
    /// Its place among the drafts.
    pub draft: usize,
    time: DateTime<Utc>,
    guid: Option<String>,
    /// As [`Finder::user`] writes it.
    user: String,
    via: Option<Via>,
    /// Why it is not known to be Windows' own.
    pub doubt: Option<Doubt>,
    /// The nearest program above it that others can use to run theirs.
    below: Option<Usable>,
    /// Whether it is a remote shell, or comes from one.
    in_shell: bool,
    /// What it passes on to those that it starts under another logon.
    place: Option<Place>,
}

impl Process {
    /// Whether an installed service or a task is behind it.
    pub fn is_planted(&self) -> bool {
        self.via.is_some()
    }

    /// The `id` of the first installation or task that led to it, when known.
    pub fn origin(&self) -> Option<&String> {
        self.via.as_ref()?.behind.origin.as_ref()
    }
}

/// The processes of a host, in the order they started.
#[derive(Default)]
pub(super) struct Processes {
    all: Vec<Process>,
    by_pid: HashMap<u32, Vec<usize>>,
    by_guid: HashMap<String, usize>,
    /// For each built-in logon, the last that another session can be behind.
    doubted: HashMap<LogonId, usize>,
}

impl Processes {
    /// The last process with this ID that had started by then in the same
    /// boot. No record says when one ends, so it may have.
    pub fn running(&self, host: &Host, pid: u32, at: DateTime<Utc>) -> Option<&Process> {
        let same = self.by_pid.get(&pid)?;
        let started = same.partition_point(|&i| self.all[i].time <= at);
        let last = &self.all[same[started.checked_sub(1)?]];
        (host.boots.same_boot(last.time, at) != SameBoot::No).then_some(last)
    }

    /// The process that asked for something, and whether its parent is that of
    /// the record, which another process with its ID would not have.
    pub fn client(
        &self,
        host: &Host,
        client: Client,
        at: DateTime<Utc>,
    ) -> Option<(&Process, bool)> {
        let p = self.running(host, client.pid, at)?;
        match (client.parent, p.parent_pid) {
            (Some(given), Some(own)) => (given == own).then_some((p, true)),
            _ => Some((p, false)),
        }
    }

    /// The same as `running`, unless another than `user` was running it, and
    /// whether that could be compared: one record can give a SID and the other
    /// a name.
    pub fn of_user(
        &self,
        finder: &Finder,
        drafts: &[Draft],
        (pid, user): (u32, &str),
        at: DateTime<Utc>,
    ) -> Option<(&Process, bool)> {
        let p = self.running(finder.host, pid, at)?;
        if p.user.is_empty() || user.is_empty() {
            return Some((p, false));
        }
        if p.user == user {
            return Some((p, true));
        }
        let account = &drafts[p.draft].action.account;
        let bare = |name| split_account(name).1.to_lowercase();
        let (known, given) = match (is_sid(&p.user), is_sid(user)) {
            (true, false) if account.eq_ignore_ascii_case(user) => return Some((p, true)),
            (true, false) => (bare(account), bare(user)),
            (false, true) => (finder.name(user).unwrap_or("").to_owned(), bare(&p.user)),
            _ => return None,
        };
        // The same name can still be that of two accounts.
        (known.is_empty() || known == given).then_some((p, false))
    }

    /// The parent of a process that is not yet added, so that it can only be
    /// an earlier one, and whether that is sure to be in the same boot.
    fn parent(&self, host: &Host, child: &Record, drafts: &[Draft]) -> Option<(usize, bool)> {
        if child.orphan {
            return None;
        }
        let known = child.parent_guid.as_ref();
        if let Some(&parent) = known.and_then(|guid| self.by_guid.get(guid)) {
            return Some((parent, true));
        }
        // Of those with the ID, all but the last are known to have ended.
        let &last = self.by_pid.get(&child.parent_pid?)?.last()?;
        let parent = &self.all[last];
        if known.is_some() && parent.guid.is_some() {
            return None;
        }
        let start = known.and_then(|guid| start_of(guid));
        let apart = start.map(|start| (parent.time.timestamp() - start).abs());
        if apart.is_some_and(|apart| apart > DELAY.num_seconds()) {
            return None;
        }
        let image = &drafts[parent.draft].action.image;
        if !may_be_path(child.parent_image, image) {
            return None;
        }
        match host.boots.same_boot(parent.time, child.e.time) {
            SameBoot::Yes => Some((last, true)),
            // Then only a name that agrees is enough.
            SameBoot::Unknown if !child.parent_image.is_empty() => Some((last, false)),
            _ => None,
        }
    }

    /// What asked for a service or a task under a built-in logon, when another
    /// session can be behind that.
    pub fn behind(
        &self,
        host: &Host,
        client: Option<&Process>,
        logon: LogonId,
        at: DateTime<Utc>,
    ) -> Option<Found> {
        if let Some((pid, p)) = client.and_then(|p| Some((p.pid?, p))) {
            let doubt = p.doubt.as_ref().filter(|doubt| doubt.of_another)?;
            let same = built_in_sid(Some(logon)) == Some(&*p.user);
            let session = p.via.as_ref().and_then(|via| via.behind.session);
            let basis = format!("asked for by process {pid}, {}", doubt.why);
            return Some(Found::by_time(session.filter(|_| same), basis));
        }
        // No record says when a process ends, so that one of these did it
        // would be a guess.
        let last = &self.all[*self.doubted.get(&logon)?];
        let doubt = last.doubt.as_ref()?;
        (host.boots.same_boot(last.time, at) != SameBoot::No).then(|| {
            Found::none(format!(
                "which process asked for it is not recorded; one that ran as {}, too: {}",
                built_in_name(logon),
                doubt.why
            ))
        })
    }

    fn add(&mut self, record: Record, process: Process) {
        let index = self.all.len();
        let built_in = record.logon.filter(|id| BUILT_IN.contains(id));
        if let Some(logon) = built_in.filter(|_| {
            let doubt = process.doubt.as_ref();
            doubt.is_some_and(|doubt| doubt.of_another)
        }) {
            self.doubted.insert(logon, index);
        }
        if let Some(pid) = record.pid {
            self.by_pid.entry(pid).or_default().push(index);
        }
        if let Some(guid) = &process.guid {
            self.by_guid.entry(guid.clone()).or_insert(index);
        }
        self.all.push(process);
    }
}

/// Adds an action for each process, and for each service and task.
pub(super) fn processes(
    finder: &Finder,
    kinds: &Kinds,
    planted: &mut Planted,
    drafts: &mut Vec<Draft>,
) -> Processes {
    let host = finder.host;
    let kernel = kinds.kernel.iter().map(|e| Record::kernel(e)).collect();
    let sysmon = kinds.sysmon.iter().map(|e| Record::sysmon(e)).collect();
    let asks = asks_for_process(host, kinds);
    let drive = planted.drive;
    let mut found = Processes::default();
    for (mut record, also) in pair(kernel, sysmon) {
        let mut draft = Draft::new(host, record.e, ActionKind::Process);
        if let Some(also) = also {
            draft.action.time = also.time.min(record.e.time);
            draft.action.recovered |= also.recovered;
            draft.action.sources.push(SourceRef::of(host, also));
        }
        let time = draft.action.time;
        planted.until(time, &found, drafts);
        let parent = found.parent(host, &record, drafts);
        let above = parent.map(|(index, _)| &found.all[index]);
        let above_action = above.map(|p| &drafts[p.draft].action);
        let parent_image = match above_action {
            Some(action) if record.parent_image.is_empty() => action.image.clone(),
            _ => record.parent_image.to_owned(),
        };

        let own = finder.by_logon(record.logon, &record.account, time);
        let session = own.session.map(|s| &finder.sessions[s]);
        let user = [record.sid, session.map_or("", |s| &s.sid)]
            .into_iter()
            .find(|sid| !sid.is_empty())
            .or(built_in_sid(record.logon))
            .unwrap_or(&record.account);
        let user = finder.user(user);

        let line = match above_action {
            Some(action) if record.parent_line.is_empty() => &action.command_line,
            _ => record.parent_line,
        };
        let routine = session.and_then(|s| s.routine);
        let built_in = record.logon.is_some_and(|id| BUILT_IN.contains(&id));
        // Users run the same programs, so there these say nothing.
        let of_user = record.logon.is_some() && !built_in && routine.is_none();
        let by = Parent {
            pid: record.parent_pid.filter(|_| !record.orphan),
            image: &parent_image,
            command: line,
            by_user: of_user && session.is_some(),
        };
        let below = can_be_used(drive, &parent_image).or_else(|| above?.below.clone());
        let told = |behind: &Behind| !(of_user && behind.vague);
        let started = planted.started(&by, record.image, record.command_line, time);
        let unseen = match above {
            None => planted.unseen(&by, time).filter(told),
            Some(_) => None,
        };
        let unseen = unseen.map(|behind| Via {
            behind,
            logon: None,
            by_id: false,
        });
        // By its ID alone, another can have been its parent.
        let alone = record.parent_image.is_empty() && record.parent_guid.is_none();
        let alone = record.parent_pid.filter(|&pid| alone && pid != 0);
        let alone = alone.map(|pid| format!("; parent known only by process ID {pid}"));
        let mut above_via = above.and_then(|p| p.via.clone()).or(unseen);
        if let (Some(via), Some(alone)) = (&mut above_via, &alone) {
            via.behind.origin = None;
            if !via.by_id {
                via.behind.basis += alone;
            }
            via.by_id = true;
        }
        let started = started.filter(told);
        let (own_session, own_basis) = (own.session, own.basis.clone());
        let (mut link, via) = follow(own, record.logon, started, above_via.as_ref());
        let doubt = if let Some(via) = &via {
            Some(Doubt {
                why: link.basis.clone(),
                passed_on: link.basis.clone(),
                of_another: !via.behind.local,
            })
        } else if !built_in && routine.is_none() {
            Some(Doubt {
                why: "in a user's session".to_owned(),
                passed_on: "started from a user's session".to_owned(),
                of_another: true,
            })
        } else {
            let above = above.and_then(|p| p.doubt.as_ref());
            let above = above.map(|doubt| Doubt {
                why: doubt.passed_on.clone(),
                ..doubt.clone()
            });
            let above = above.or_else(|| {
                let shell = is_named(&parent_image, "WmiPrvSE.exe")
                    && asked(&asks, time).iter().any(|ask| {
                        found
                            .running(host, ask.pid, ask.at)
                            .is_some_and(|p| p.in_shell)
                    });
                shell.then(|| Doubt::new("started through WMI, which a remote shell had asked"))
            });
            let doubt = above.or_else(|| {
                let account = routine.filter(|_| !built_in);
                // On older Windows, services.exe is known by its process ID.
                let manager = by.pid.filter(|_| parent_image.is_empty());
                let manager = manager.and_then(|pid| planted.is_manager(pid, time));
                let runner = if manager == Some(true) {
                    "services.exe"
                } else {
                    &parent_image
                };
                doubt_by_parent(record.image, runner)
                    .or_else(|| {
                        let start = (record.image, record.command_line);
                        let of_system = record.logon == Some(SYSTEM);
                        let shown = is_shell(record.image) || of_system && is_tool(record.image);
                        let why = shown.then(|| planted.unknown_task(&by, start, time));
                        why.flatten().map(|why| Doubt::new(&why))
                    })
                    .or_else(|| doubt_itself(drive, record.image, below.as_ref(), account))
            });
            if let Some(doubt) = &doubt {
                link.basis += &format!("; {}", doubt.why);
            }
            doubt
        };
        if parent.is_some_and(|(_, sure)| !sure) {
            link.basis += "; a restart between it and its parent cannot be ruled out";
        }
        // Once is enough for a chain of any depth.
        let is_said = via.as_ref().is_some_and(|via| via.by_id);
        if let Some(alone) = alone.filter(|_| !is_said) {
            link.basis += &alone;
        }

        let above_place = parent.and_then(|(index, sure)| {
            let p = &found.all[index];
            Some(Above {
                place: p.place.as_ref()?,
                image: &drafts[p.draft].action.image,
                user: &p.user,
                time: p.time,
                guid: p.guid.as_ref(),
                sure,
            })
        });
        let above_place = above_place.filter(|_| link.session.is_none());
        let followed =
            above_place.and_then(|above| follow_parent(finder, (&record, &user, time), &above));
        let followed = followed.map(|(mut own, place)| {
            // What else is behind it stays said.
            own.basis += link.basis.strip_prefix(&*own_basis).unwrap_or("");
            link = own;
            place
        });

        let a = &mut draft.action;
        a.parent = above_action.map(|parent| parent.id.clone());
        a.collector = is_collector(record.image) || above_action.is_some_and(|p| p.collector);
        a.summary = summary(&record, &parent_image);
        a.pid = record.pid;
        a.logon = record.logon;
        a.image = record.image.to_owned();
        a.name = file_name(record.image).to_owned();
        a.parent_image = parent_image;
        a.command_line = record.command_line.to_owned();
        a.account = std::mem::take(&mut record.account);
        draft.method = if is_remote_shell(&a.image) {
            Some(Method::WinRm)
        } else if is_named(&a.parent_image, "WmiPrvSE.exe") {
            Some(Method::Wmi)
        } else {
            None
        };
        draft.link(link);
        draft.doubt = doubt.is_some();
        let recovered = draft.action.recovered;
        let place = match (followed, record.logon) {
            (Some(place), Some(logon)) => {
                draft.action.followed = true;
                // It is no part of what that session is.
                draft.method = None;
                place.below((record.image, logon), recovered)
            }
            _ => {
                let owner = draft.owner.filter(|_| draft.owner == own_session);
                let from = if recovered {
                    ", from a recovered record"
                } else {
                    ""
                };
                let why = own_basis + from;
                Place::own(
                    finder,
                    (record.image, record.logon),
                    (owner, draft.action.link, &why),
                )
            }
        };
        draft.action.origin = via.as_ref().and_then(|via| via.behind.origin.clone());
        let in_shell = is_remote_shell(record.image)
            || is_remote_shell(&draft.action.parent_image)
            || above.is_some_and(|p| p.in_shell);
        let process = Process {
            pid: record.pid,
            parent_pid: record.parent_pid,
            draft: drafts.len(),
            time,
            guid: record.guid.take(),
            user,
            via,
            doubt,
            below,
            in_shell,
            place,
        };
        found.add(record, process);
        drafts.push(draft);
    }
    planted.until(DateTime::<Utc>::MAX_UTC, &found, drafts);
    found
}

impl Doubt {
    /// For one that says the same of what it starts.
    fn new(why: &str) -> Doubt {
        Doubt {
            why: why.to_owned(),
            passed_on: why.to_owned(),
            of_another: false,
        }
    }
}

/// What the name of its parent says against a process, when the parent's own
/// record says nothing or is not there.
fn doubt_by_parent(image: &str, parent_image: &str) -> Option<Doubt> {
    let parent = quoted(file_name(parent_image));
    if is_remote_shell(parent_image) {
        return Some(Doubt::new(&format!(
            "started from {parent}, a remote shell"
        )));
    }
    is_run_tool(image, parent_image).then(|| Doubt {
        passed_on: format!(
            "started from {}, directly below {parent}",
            quoted(file_name(image))
        ),
        ..Doubt::new(&format!("directly below {parent}"))
    })
}

/// A record that a process asked WMI to start another.
struct Ask {
    pid: u32,
    at: DateTime<Utc>,
}

/// The script blocks and failed operations that name what WMI starts a process
/// with, in the order of time.
fn asks_for_process(host: &Host, kinds: &Kinds) -> Vec<Ask> {
    let asks = |text: &str| {
        let text = text.to_ascii_lowercase();
        text.contains("win32_process") && text.contains("create")
    };
    let of = |e: &&RawEvent, field: &str, pid| {
        let ask = Ask { pid, at: e.time };
        asks(e.fields.get(field)).then_some(ask)
    };
    let scripts = kinds.scripts.iter().filter_map(|e| {
        let field = if e.event_id == 4103 {
            "Payload"
        } else {
            "ScriptBlockText"
        };
        of(e, field, e.process_id)
    });
    // A client on another computer has its process ID there.
    let own = Own::of(host);
    let is_here = |e: &&&RawEvent| own.is_called(clean(e.fields.get("ClientMachine")), e.time);
    let failed = kinds.wmi.iter().filter(|e| e.event_id == 5858);
    let failed = failed.filter(is_here);
    let failed =
        failed.filter_map(|e| of(e, "Operation", process_id(e.fields.get("ClientProcessId"))?));
    let mut found: Vec<_> = scripts.chain(failed).collect();
    found.sort_by_key(|ask| ask.at);
    found
}

/// Those that something which WMI started at this time can be for.
fn asked(asks: &[Ask], at: DateTime<Utc>) -> &[Ask] {
    let from = asks.partition_point(|ask| at.signed_duration_since(ask.at) > ASKED);
    let to = asks.partition_point(|ask| ask.at.signed_duration_since(at) <= PAIR);
    &asks[from..to.max(from)]
}

/// What speaks against a process in a routine session, besides what started it.
/// `below` is a program above it, and `account` why the session is routine when
/// that is not one of a built-in account.
fn doubt_itself(
    drive: Drive,
    image: &str,
    below: Option<&Usable>,
    account: Option<&'static str>,
) -> Option<Doubt> {
    let doubt = |why: String, passed_on: String| Doubt {
        why,
        passed_on,
        of_another: false,
    };
    let name = || quoted(file_name(image));
    if is_remote_shell(image) {
        let started = format!("started from {}, a remote shell", name());
        return Some(doubt("a remote shell".to_owned(), started));
    }
    if let Some(used) = below.filter(|used| !used.works_with(drive, image)) {
        return Some(doubt(used.why.clone(), used.why.clone()));
    }
    if is_outside(drive, image) {
        let outside = "outside the Windows folders";
        let started = format!("started from {}, {outside}", name());
        return Some(doubt(format!("a program {outside}"), started));
    }
    let place = match account.filter(|_| is_tool(image))? {
        "service logon" => "the logon of a service account".to_owned(),
        what => format!("a logon of its own, {what}"),
    };
    let started = format!("started from {place}");
    Some(doubt(format!("in {place}"), started))
}

/// The session of a process: its own logon's, unless it can be a service or a
/// task that someone made, or comes from one. `above` is that of its parent.
fn follow(
    mut own: Found,
    logon: Option<LogonId>,
    started: Option<Behind>,
    above: Option<&Via>,
) -> (Found, Option<Via>) {
    // Windows starts a service, and a task as SYSTEM, in a logon that says
    // nothing about who made it.
    let has_own = logon.is_some_and(|id| !BUILT_IN.contains(&id));
    if let Some(behind) = started {
        // A task can run in the desktop of its user, whoever made it.
        let is_task = behind.what == TASK;
        let same = behind.session.is_none() || behind.session == own.session;
        if behind.local || (is_task || behind.unsure) && has_own && same {
            own.basis = format!("{}; {}", own.basis, behind.basis);
            let via = Via {
                behind,
                logon: None,
                by_id: false,
            };
            return (own, Some(via));
        }
        let found = Found::by_time(behind.session, behind.basis.clone());
        let via = Via {
            behind,
            logon,
            by_id: false,
        };
        return (found, Some(via));
    }
    let Some(via) = above else {
        return (own, None);
    };
    let behind = &via.behind;
    let started = if behind.vague {
        "can have been started by"
    } else {
        "started by"
    };
    let basis = format!("{started} {}: {}", behind.what, behind.basis);
    // One that the service logged on has a session of its own.
    if !behind.local && (!has_own || logon == via.logon) {
        own = Found::by_time(behind.session, basis);
    } else {
        own.basis = format!("{}; {basis}", own.basis);
    }
    (own, Some(via.clone()))
}

/// `services.exe -> updsvc.exe -k x`, with the program's real name. A command
/// line that begins with another is shown whole after it.
fn summary(record: &Record, parent_image: &str) -> String {
    let program = file_name(record.image);
    let started = match arguments(record.command_line, record.image) {
        Some(arguments) => format!("{program} {arguments}"),
        None if record.command_line.is_empty() => program.to_owned(),
        None => format!("{program}: {}", record.command_line),
    };
    let parent = file_name(parent_image);
    let text = if parent.is_empty() {
        started
    } else {
        format!("{parent} -> {started}")
    };
    one_line(&text, SUMMARY)
}

/// Velociraptor, or an offline collector by its usual names.
fn is_collector(image: &str) -> bool {
    let name = file_name(image).to_ascii_lowercase();
    let known = ["velociraptor", "collection", "collector"];
    name.ends_with(".exe") && known.iter().any(|start| name.starts_with(start))
}
