//! The logon of an SSH login, by the processes of OpenSSH's server.
//!
//! For each connection the listening sshd.exe starts another, as SYSTEM, which
//! writes the login's `Accepted` line and right after it starts a third one as
//! the user, in the user's new logon (`sshd.c`, `privsep_postauth`; from
//! version 9.8 `sshd-session.c`). All that the client runs is below that one,
//! which is there without a shell, too. Before the login there is only a
//! helper in an account of its own. So the logon is that of the process which
//! the writer of the line started after it.

use super::joins::same_domain;
use super::{clean, is_sshd, split_account, KeyBy, SourceRef, BUILT_IN, NEAR};
use crate::action::is_sid;
use crate::action::text::same_path;
use crate::routine::Own;
use crate::starts::{starts, Start};
use crate::{Host, Link, LogonId, RawEvent, SameBoot};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, HashMap, HashSet};

/// How long a client has to log in, by default. A process with the line's ID
/// that started earlier is more likely one that had ended.
const GRACE: TimeDelta = TimeDelta::seconds(120);

const LOST: &str = "whose own start is not known for certain";
const BY_ID: &str = "known only by its process ID";
const RESTART: &str = "and a restart in between cannot be ruled out";
const NO_NAMES: &str = "and the users could not be compared";
const RECOVERED: &str = "by a recovered record";

/// A login that sshd accepted.
pub(super) struct Login<'a> {
    pub e: &'a RawEvent,
    /// As the client gave it.
    pub account: &'a str,
}

/// The logon that a login's process started.
pub(super) struct Started {
    pub logon: LogonId,
    pub by: KeyBy,
    /// When its first process started.
    pub at: DateTime<Utc>,
    /// The starts of the two processes.
    pub sources: Vec<SourceRef>,
}

/// What the processes say about one login.
#[derive(Default)]
pub(super) struct Reading {
    pub started: Option<Started>,
    pub contested: Vec<(LogonId, String)>,
}

impl Reading {
    /// Gives up the logon, and says why.
    pub fn contest(&mut self, why: &str) {
        if let Some(started) = self.started.take() {
            self.contested.push(contested(started.logon, why));
        }
    }

    /// Whether the records prove the logon.
    pub fn is_exact(&self) -> bool {
        let started = self.started.as_ref();
        started.is_some_and(|started| started.by.link == Link::Exact)
    }
}

fn contested(logon: LogonId, why: &str) -> (LogonId, String) {
    let text =
        format!("by its process ID, the sshd.exe that logged an SSH login started it, but {why}");
    (logon, text)
}

/// What happens to a process ID, in the order of one instant.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    /// A process with it starts.
    Start(usize),
    /// It writes the line of a login.
    Login(usize),
    /// It starts another process.
    Child(usize),
    /// It writes that its connection ended.
    Closed,
}

/// A process that the writer of a line can have started for its user.
struct Child {
    at: usize,
    /// Why it is not certain.
    doubts: Vec<&'static str>,
    /// The start of the writer, when that is sure to be its.
    server: Option<usize>,
}

/// Reads the logon of each of `logins`. `closed` are the lines that report the
/// end of a connection.
pub(super) fn read(host: &Host, own: &Own, logins: &[Login], closed: &[&RawEvent]) -> Vec<Reading> {
    let ids: HashSet<u32> = logins.iter().map(|login| login.e.process_id).collect();
    let processes = starts(host, |id| id != 0 && ids.contains(&id));
    let mut steps: HashMap<u32, Vec<(DateTime<Utc>, Step)>> = HashMap::new();
    let mut add = |id: Option<u32>, at, step| {
        if let Some(id) = id.filter(|id| *id != 0 && ids.contains(id)) {
            steps.entry(id).or_default().push((at, step));
        }
    };
    for (n, login) in logins.iter().enumerate() {
        add(Some(login.e.process_id), login.e.time, Step::Login(n));
    }
    for e in closed {
        add(Some(e.process_id), e.time, Step::Closed);
    }
    for (i, process) in processes.iter().enumerate() {
        add(process.pid, process.time, Step::Start(i));
        add(process.parent_pid, process.time, Step::Child(i));
    }

    let mut children: Vec<Vec<Child>> = logins.iter().map(|_| Vec::new()).collect();
    for steps in steps.values_mut() {
        steps.sort_unstable();
        walk(host, (logins, &processes), steps, &mut children);
    }
    let mut readings: Vec<Reading> = logins
        .iter()
        .zip(children)
        .map(|(login, children)| choose(host, own, login, (&processes, children)))
        .collect();

    // One logon is of one login, so records that say otherwise prove neither.
    let mut times: HashMap<LogonId, Vec<usize>> = HashMap::new();
    for (n, reading) in readings.iter().enumerate() {
        if let Some(started) = &reading.started {
            times.entry(started.logon).or_default().push(n);
        }
    }
    for same in times.values().filter(|same| same.len() > 1) {
        let in_one_boot = same.windows(2).any(|pair| {
            let [a, b] = [pair[0], pair[1]].map(|n| logins[n].e.time);
            host.boots.same_boot(a, b) != SameBoot::No
        });
        if in_one_boot {
            for &n in same {
                readings[n].contest("another login, too");
            }
        }
    }
    readings
}

/// Follows one process ID through time, and adds to each login what the
/// process that wrote its line started after it.
fn walk(
    host: &Host,
    (logins, processes): (&[Login], &[Start]),
    steps: &[(DateTime<Utc>, Step)],
    children: &mut [Vec<Child>],
) {
    let mut server = None;
    let mut login = None;
    let mut closed = false;
    for &(_, step) in steps {
        match step {
            Step::Start(i) => (server, login, closed) = (Some(i), None, false),
            Step::Login(n) => {
                // One process serves one connection, so this is another one.
                if login.is_some() || closed {
                    server = None;
                }
                (login, closed) = (Some(n), false);
            }
            Step::Closed => closed = true,
            Step::Child(at) => {
                let Some(n) = login.filter(|_| !closed) else {
                    continue;
                };
                let server = server.map(|i: usize| (i, &processes[i]));
                let line: &RawEvent = logins[n].e;
                if let Some(child) = child_of(host, line, server, (at, &processes[at])) {
                    children[n].push(child);
                }
            }
        }
    }
}

/// `child`, when the process that wrote `line` can have started it. `server`
/// is the last process on record that had its ID by then.
fn child_of(
    host: &Host,
    line: &RawEvent,
    server: Option<(usize, &Start)>,
    (at, child): (usize, &Start),
) -> Option<Child> {
    let same_boot = |from: DateTime<Utc>| host.boots.same_boot(from, child.time);
    // Sysmon says that it does not know the parent.
    if child.orphan || same_boot(line.time) == SameBoot::No {
        return None;
    }
    // Its helpers and what it starts for users are not SYSTEM's.
    let server = server.filter(|(_, server)| {
        is_sshd(server.image) && server.logon.is_none_or(|id| id == LogonId::SYSTEM)
    });
    let server = server.filter(|(_, server)| same_boot(server.time) != SameBoot::No);
    // Both ran when the line was written, and one started the other.
    let by_guid =
        server.is_some_and(|(_, server)| server.guid.is_some() && server.guid == child.parent_guid);
    let server = server.filter(|(_, server)| {
        let before = line.time.signed_duration_since(server.time);
        by_guid || before <= GRACE && server.may_have_started(child)
    });
    let since = child.time.signed_duration_since(line.time);
    // The captures show less than a second.
    if !by_guid && since > NEAR {
        return None;
    }
    let mut doubts = Vec::new();
    match server {
        Some(_) if by_guid => {}
        // Before Windows 10, a 4688 does not name the parent.
        Some(_) if child.parent_image.is_empty() => doubts.push(BY_ID),
        Some((_, server)) if !same_path(server.image, child.parent_image) => return None,
        // The sshd.exe that it started as a user can have had its ID later.
        Some(_) if !is_sshd(child.image) => doubts.push(BY_ID),
        Some(_) => {}
        None => {
            let later = child
                .parent_started()
                .is_some_and(|start| start > line.time.timestamp());
            if !is_sshd(child.parent_image) || later {
                return None;
            }
            doubts.push(LOST);
        }
    }
    let first = server.map_or(line.time, |(_, server)| server.time);
    if !by_guid && same_boot(first) != SameBoot::Yes {
        doubts.push(RESTART);
    }
    let of_server = server.map_or(&[][..], |(_, server)| &server.records);
    let mut records = child.records.iter().chain(of_server).chain([&line]);
    if records.any(|e| e.recovered) {
        doubts.push(RECOVERED);
    }
    Some(Child {
        at,
        doubts,
        // By the ID alone it can be that of an earlier one, whose place the
        // writer took.
        server: server
            .filter(|_| child.parent_guid.is_some())
            .map(|(i, _)| i),
    })
}

/// The logon of a login, when all that its process started is in one, and that
/// is its user's.
fn choose(
    host: &Host,
    own: &Own,
    login: &Login,
    (processes, children): (&[Start], Vec<Child>),
) -> Reading {
    let mut logons: BTreeMap<LogonId, Vec<Child>> = BTreeMap::new();
    for child in children {
        let process = &processes[child.at];
        let logon = process.logon.filter(|id| !BUILT_IN.contains(id));
        if let Some(logon) = logon {
            logons.entry(logon).or_default().push(child);
        }
    }
    let mut reading = Reading::default();
    if logons.len() > 1 {
        let all = logons.into_keys();
        reading.contested = all.map(|id| contested(id, "another logon, too")).collect();
        return reading;
    }
    let Some((logon, mut children)) = logons.pop_first() else {
        return reading;
    };
    for child in &mut children {
        match is_of(&processes[child.at].account, login.account, own) {
            Some(true) => {}
            Some(false) => {
                reading.contested.push(contested(logon, "for another user"));
                return reading;
            }
            None => child.doubts.push(NO_NAMES),
        }
    }
    // The one that leaves the least open, and the first of those.
    let best = children.iter().min_by_key(|child| child.doubts.len());
    reading.started = best.map(|child| {
        let process = &processes[child.at];
        let mut basis =
            "its first process was started by the sshd.exe that logged the SSH login".to_owned();
        for doubt in &child.doubts {
            basis += &format!(", {doubt}");
        }
        let link = if child.doubts.is_empty() {
            Link::Exact
        } else {
            Link::TimeOnly
        };
        let of_server = child.server.map_or(&[][..], |i| &processes[i].records);
        let records = of_server.iter().chain(&process.records);
        Started {
            logon,
            by: KeyBy { link, basis },
            at: process.time,
            sources: records.map(|e| SourceRef::of(host, e)).collect(),
        }
    });
    reading
}

/// Whether the account of a process can be the one that logged in. `None` when
/// the record gives no name.
fn is_of(process: &str, login: &str, own: &Own) -> Option<bool> {
    let process = clean(process);
    if process.is_empty() || is_sid(process) {
        return None;
    }
    let user = |account| split_account(account).1.to_lowercase();
    Some(user(process) == user(login) && same_domain(process, login, own))
}
