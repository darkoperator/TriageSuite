//! Logons that OpenSSH's server makes by itself, beside that of who logs in.
//!
//! It looks a user up by a logon before it checks a password or key. If Windows
//! refuses that, it logs on as `FakeDomain\FakeUser`, which nobody is, and asks
//! again: up to three failed logons of one connection, and no password. For a
//! user that the host does not have it checks the password against `NOUSER`.

use super::{is_sshd, logon_id, Asked, Method, Session, NEAR};
use crate::starts::starts;
use crate::{Host, LogonId, RawEvent, SameBoot};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{HashMap, HashSet};

/// How long a connection may wait for its user to log in.
const GRACE: TimeDelta = TimeDelta::seconds(120);
/// STATUS_NO_SUCH_USER: a real account of one of these names gives another.
const NO_SUCH_USER: &str = "0xc0000064";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StandIn {
    /// Windows could not look the user up, or the try that follows.
    LookUp,
    /// The password was given for a user that the host does not have.
    NoUser,
}

/// What a failed logon that sshd asked for stands in for, by its 4625.
pub(super) fn of(e: &RawEvent) -> Option<StandIn> {
    let is = |field, value: &str| e.fields.get(field).trim().eq_ignore_ascii_case(value);
    let is_nobody = is("SubStatus", NO_SUCH_USER) && is("LogonType", "8");
    let user = super::clean(e.fields.get("TargetUserName"));
    if user.is_empty() {
        let is_look_up = is("LogonType", "3") && is("LogonProcessName", "sshd");
        is_look_up.then_some(StandIn::LookUp)
    } else if is_nobody && is("TargetUserName", "FakeUser") && is("TargetDomainName", "FakeDomain")
    {
        Some(StandIn::LookUp)
    } else if is_nobody && is("TargetUserName", "NOUSER") {
        Some(StandIn::NoUser)
    } else {
        None
    }
}

/// Puts the logon by which the server looked a user up with the login that it
/// then let in, where the records tell the two apart: they are one login.
pub(super) fn join_lookups(host: &Host, sessions: &mut Vec<Session>) {
    let mut logins: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, s) in sessions.iter().enumerate() {
        let is_login = !s.failed && s.methods.contains(&Method::Ssh) && s.key.is_some();
        if let Some(process) = s.process_id.filter(|_| is_login) {
            logins.entry(process).or_default().push(i);
        }
    }
    let mut pairs = Vec::new();
    for (i, s) in sessions.iter().enumerate() {
        let is_look_up = s.asked_by_sshd == Some(Asked::Unknown);
        let (Some(key), Some(process)) = (s.key.filter(|_| is_look_up), s.process_id) else {
            continue;
        };
        let is_of_it = |&login: &usize| {
            let login = &sessions[login];
            let before = login.start.signed_duration_since(s.start);
            // Of two network logons, one by time only can be the look-up itself,
            // unless the other was over by then. A password makes a logon of
            // another type.
            let is_told = login.logon_type == Some(8)
                || !login.by_time.contains(&Method::Ssh)
                || s.end_certain && s.end.is_some_and(|end| end <= login.start);
            // It comes before the password or key is checked.
            is_told
                && before >= TimeDelta::zero()
                && before <= GRACE + NEAR
                && login.user().to_lowercase() == s.user().to_lowercase()
                && login.key.is_some_and(|own| own.logon != key.logon)
                && !login.ambiguous_with.contains(&s.id)
                && !login.contested.iter().any(|(id, _)| *id == key.logon)
                && host.boots.same_boot(s.start, login.start) != SameBoot::No
        };
        let same = logins.get(&process).into_iter().flatten().copied();
        let same = same.filter(is_of_it);
        let near = same.min_by_key(|&login| {
            let apart = sessions[login].start.signed_duration_since(s.start);
            (apart.abs(), login)
        });
        pairs.extend(near.map(|login| (i, login, key.logon)));
    }
    let seen = Seen::of(host, sessions, &pairs);
    pairs.retain(|&(i, login, logon)| {
        let (asked, let_in) = (sessions[i].start, sessions[login].start);
        // An ID can be of another process seconds later.
        let started = sessions[i].process_id.and_then(|id| seen.starts.get(&id));
        let started = started.into_iter().flatten().filter(|&&at| at <= let_in);
        let is_of_one = match started.max() {
            Some(&at) => at <= asked,
            // The password's own logon is of the same process, too.
            None => {
                sessions[login].logon_type == Some(8) && let_in.signed_duration_since(asked) <= NEAR
            }
        };
        is_of_one && !seen.used.contains(&logon)
    });
    for &(i, login, logon) in &pairs {
        let sources = std::mem::take(&mut sessions[i].sources);
        sessions[login].sources.extend(sources);
        sessions[login].looked_up.push(logon);
    }
    remove(sessions, &pairs.iter().map(|&(i, ..)| i).collect());
}

/// What the starts of processes say of look-ups.
#[derive(Default)]
struct Seen {
    /// The logons that a process ran in: they were more than a look-up.
    used: HashSet<LogonId>,
    /// When processes with the server's IDs started, or a connection of theirs.
    starts: HashMap<u32, Vec<DateTime<Utc>>>,
}

impl Seen {
    fn of(host: &Host, sessions: &[Session], pairs: &[(usize, usize, LogonId)]) -> Seen {
        let mut seen = Seen::default();
        if pairs.is_empty() {
            return seen;
        }
        let logons: HashSet<LogonId> = pairs.iter().map(|&(_, _, logon)| logon).collect();
        let servers = pairs.iter().filter_map(|&(i, ..)| sessions[i].process_id);
        let servers: HashSet<u32> = servers.collect();
        for start in starts(host, |id| servers.contains(&id)) {
            if let Some(id) = start.pid.filter(|id| servers.contains(id)) {
                seen.starts.entry(id).or_default().push(start.time);
            }
        }
        // The server gives each connection a helper with a logon of its own, which
        // is there without the records of processes.
        for e in &host.events {
            let is = |field, value: &str| e.fields.get(field).trim().eq_ignore_ascii_case(value);
            if e.event_id == 4624
                && e.channel.eq_ignore_ascii_case("Security")
                && is("TargetDomainName", "VIRTUAL USERS")
                && is("LogonType", "5")
                && is_sshd(e.fields.get("ProcessName"))
            {
                let id = logon_id(e, "ProcessId").and_then(|id| u32::try_from(id.0).ok());
                if let Some(id) = id.filter(|id| servers.contains(id)) {
                    seen.starts.entry(id).or_default().push(e.time);
                }
            }
        }
        for e in &host.events {
            let on = |channel: &str| e.channel.eq_ignore_ascii_case(channel);
            let fields: &[&str] = match e.event_id {
                4688 if on("Security") => &["SubjectLogonId", "TargetLogonId"],
                1 if on("Microsoft-Windows-Sysmon/Operational") => &["LogonId"],
                _ => continue,
            };
            let ids = fields.iter().filter_map(|field| logon_id(e, field));
            seen.used.extend(ids.filter(|id| logons.contains(id)));
        }
        seen
    }
}

pub(super) fn remove(sessions: &mut Vec<Session>, merged: &HashSet<usize>) {
    let mut at = 0;
    sessions.retain(|_| {
        at += 1;
        !merged.contains(&(at - 1))
    });
}

/// Puts each failed logon of the server's own with the login, or the look-up, of
/// the same connection. Those of a connection with neither become one failed
/// logon, which says what it is.
pub(super) fn settle(host: &Host, sessions: &mut Vec<Session>) {
    let mut own = Vec::new();
    let mut others: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, s) in sessions.iter().enumerate() {
        let is_ssh = s.methods.contains(&Method::Ssh);
        match (s.stand_in, s.process_id) {
            // The line of a user of that name is with it already.
            (Some(kind), process) if !is_ssh => own.push((i, kind, process)),
            (_, Some(process)) if s.by_sshd || is_ssh => {
                others.entry(process).or_default().push(i);
            }
            _ => {}
        }
    }
    own.sort_by_key(|&(i, ..)| (sessions[i].start, i));

    let mut merged = HashSet::new();
    for (i, kind, process) in own {
        let apart = |other: usize| {
            let apart = sessions[other]
                .start
                .signed_duration_since(sessions[i].start);
            apart.abs()
        };
        let span = match kind {
            StandIn::LookUp => GRACE + NEAR,
            StandIn::NoUser => NEAR,
        };
        let is_of_it = |&other: &usize| {
            let s = &sessions[other];
            let is_like = kind == StandIn::LookUp || s.failed && s.methods.contains(&Method::Ssh);
            is_like
                && apart(other) <= span
                && host.boots.same_boot(sessions[i].start, s.start) != SameBoot::No
        };
        let same = process.and_then(|process| others.get(&process));
        let same = same.into_iter().flatten().copied().filter(is_of_it);
        if let Some(kept) = same.min_by_key(|&other| (apart(other), other)) {
            let sources = std::mem::take(&mut sessions[i].sources);
            sessions[kept].sources.extend(sources);
            merged.insert(i);
            continue;
        }
        let s = &mut sessions[i];
        s.asked_by_sshd = Some(match kind {
            StandIn::LookUp => Asked::NotFound,
            StandIn::NoUser => Asked::NoUser,
        });
        if kind == StandIn::LookUp {
            s.account.clear();
            // The next ones of this connection go with it.
            if let Some(process) = process {
                others.entry(process).or_default().push(i);
            }
        }
    }
    remove(sessions, &merged);
}
