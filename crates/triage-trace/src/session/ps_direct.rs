//! Logons by PowerShell Direct, which a Hyper-V host opens in a guest without
//! the network. The guest's service for it logs the user on as somebody at the
//! console is, and names no address. The ID of the service's process ties its
//! logons to what shows which service it is.

use super::{Method, Session, NEAR};
use crate::starts::{starts, Start};
use crate::{Host, LogonId, RawEvent, SameBoot};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};

/// The guest's service, as its `svchost.exe` is started for it.
const SERVICE: &str = "vmicvmsession";
/// How the service starts the shell, of the older protocol and of the newer.
const SOCKET: [&str; 2] = ["-so", "-V2SocketServerMode"];
/// A host with the newer protocol tries that first. An older guest takes the
/// greeting for a user's name, of which this is the end.
const GREETING: &str = "<PSDirectVMLegacy>";

/// Whether a service of Windows asked for this logon and gave no address. At the
/// logon screen `User32` asks, with one.
pub(super) fn is_by_service(e: &RawEvent) -> bool {
    let is = |field, value: &str| e.fields.get(field).trim().eq_ignore_ascii_case(value);
    is("LogonType", "2")
        && is("LogonProcessName", "Advapi")
        && is_host_of_services(e.fields.get("ProcessName"))
}

pub(super) fn is_greeting(e: &RawEvent) -> bool {
    e.event_id == 4625 && e.fields.get("TargetUserName").trim().ends_with(GREETING)
}

fn is_host_of_services(image: &str) -> bool {
    let image = image.to_ascii_lowercase();
    let path = image.get(1..);
    path.is_some_and(|path| path == r":\windows\system32\svchost.exe")
}

fn has_word(line: &str, wanted: &str) -> bool {
    line.split_whitespace()
        .any(|word| word.eq_ignore_ascii_case(wanted))
}

fn is_service(start: &Start) -> bool {
    let words: Vec<&str> = start.command_line.split_whitespace().collect();
    let is_named =
        |pair: &[&str]| pair[0].eq_ignore_ascii_case("-s") && pair[1].eq_ignore_ascii_case(SERVICE);
    is_host_of_services(start.image) && words.windows(2).any(is_named)
}

fn is_shell(start: &Start) -> bool {
    let name = start.image.rsplit('\\').next().unwrap_or("");
    let is_powershell = ["powershell.exe", "pwsh.exe"]
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known));
    is_powershell
        && is_host_of_services(start.parent_image)
        && SOCKET.iter().any(|flag| has_word(start.command_line, flag))
}

/// What is known of the processes with one ID.
#[derive(Default)]
struct Known {
    /// When one with this ID started.
    started: Vec<DateTime<Utc>>,
    /// When one was seen to be the service.
    seen: Vec<DateTime<Utc>>,
}

impl Known {
    /// Whether the process that had the ID at a time was seen to be the service.
    /// It can have started before the logs do.
    fn is_service(&self, host: &Host, at: DateTime<Utc>) -> bool {
        let next = self.started.partition_point(|&start| start <= at);
        let since = next.checked_sub(1).map(|last| self.started[last]);
        let until = self.started.get(next).copied();
        self.seen.iter().any(|&seen| {
            since.is_none_or(|since| since <= seen)
                && until.is_none_or(|until| seen < until)
                && host.boots.same_boot(seen, at) != SameBoot::No
        })
    }
}

/// Names the logons that the service made. They are from the Hyper-V host, which
/// the guest's records do not name.
pub(super) fn find(host: &Host, sessions: &mut Vec<Session>) {
    let mut known: HashMap<u32, Known> = HashMap::new();
    let mut made: HashSet<(u32, LogonId)> = HashSet::new();
    for s in sessions.iter().filter(|s| s.by_service) {
        let Some(process) = s.process_id else {
            continue;
        };
        let of = known.entry(process).or_default();
        if s.is_greeting {
            of.seen.push(s.start);
        }
        made.extend(s.key.map(|key| (process, key.logon)));
    }
    if known.is_empty() {
        return;
    }
    let ids: HashSet<u32> = known.keys().copied().collect();
    for start in starts(host, |id| ids.contains(&id)) {
        if let Some(of) = start.pid.and_then(|pid| known.get_mut(&pid)) {
            of.started.push(start.time);
            if is_service(&start) {
                of.seen.push(start.time);
            }
        }
        // Anybody can start such a shell. Only the service does so in a logon
        // that its own process asked for.
        let Some(parent) = start.parent_pid.filter(|_| is_shell(&start)) else {
            continue;
        };
        let is_made = start.logon.is_some_and(|id| made.contains(&(parent, id)));
        if let Some(of) = known.get_mut(&parent).filter(|_| is_made) {
            of.seen.push(start.time);
        }
    }
    let mut own = Vec::new();
    for (i, s) in sessions.iter_mut().enumerate() {
        let of = s.process_id.filter(|_| s.by_service);
        let of = of.and_then(|process| known.get(&process));
        if of.is_some_and(|of| of.is_service(host, s.start)) {
            s.add_method(Method::PsDirect);
            s.remote = true;
            own.push(i);
        }
    }
    join_greetings(host, sessions, &own);
}

/// Puts each greeting with the logon, or the failed one, that follows it. It is
/// of the same connection, and nobody gave a password in it.
fn join_greetings(host: &Host, sessions: &mut Vec<Session>, own: &[usize]) {
    let mut tries: HashMap<u32, Vec<usize>> = HashMap::new();
    for &i in own {
        if let Some(process) = sessions[i].process_id {
            tries.entry(process).or_default().push(i);
        }
    }
    let mut merged = HashSet::new();
    for tries in tries.values_mut() {
        tries.sort_by_key(|&i| (sessions[i].start, i));
        for pair in tries.windows(2) {
            let (greeting, next) = (pair[0], pair[1]);
            let (first, then) = (&sessions[greeting], &sessions[next]);
            let is_of_one = first.is_greeting
                && !then.is_greeting
                && then.start.signed_duration_since(first.start) <= NEAR
                && host.boots.same_boot(first.start, then.start) != SameBoot::No;
            if is_of_one {
                let sources = std::mem::take(&mut sessions[greeting].sources);
                sessions[next].sources.extend(sources);
                merged.insert(greeting);
            }
        }
    }
    super::stand_in::remove(sessions, &merged);
}
