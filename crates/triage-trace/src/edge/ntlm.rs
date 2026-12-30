//! NTLM: a 4776 gives the account and the client's name, and never the target.
//! The logon it was for is found by the account and the time.

use super::lead::OnLead;
use super::names::{Names, Who};
use super::part::Part;
use super::server::{is_success, within};
use super::{EdgeState, Target};
use crate::directory::Directory;
use crate::host::NETBIOS;
use crate::session::{clean, split_account};
use crate::{Host, Method, RawEvent, Session};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{HashMap, HashSet};

/// How far a 4776 can be from its logon.
const NEAR: TimeDelta = TimeDelta::seconds(5);
const PACKAGE: &str = "NTLM";

/// One 4776.
struct Check<'a> {
    host: &'a Host,
    e: &'a RawEvent,
    who: Who,
    /// The host reached, for a local account.
    on: Option<&'a str>,
    /// Whether the client gave the lead's name.
    leads: bool,
    failed: bool,
}

fn is_controller(host: &Host) -> bool {
    let is_ticket = |e: &&RawEvent| matches!(e.event_id, 4768 | 4769);
    let mut tickets = host.events.iter().filter(is_ticket);
    tickets.any(|e| e.channel.eq_ignore_ascii_case("Security"))
}

fn checks<'a>(names: &Names, hosts: &'a [Host]) -> Vec<Check<'a>> {
    let mut checks = Vec::new();
    for host in hosts {
        let on = (!is_controller(host)).then_some(host.name.as_str());
        for e in &host.events {
            if e.event_id != 4776 || !e.channel.eq_ignore_ascii_case("Security") {
                continue;
            }
            // The account is local to a host that is no domain controller.
            let user = names
                .who_in(on.unwrap_or(""), e.fields.get("TargetUserName"))
                .map(|who| who.at(e.time));
            let Some(who) = user else {
                continue;
            };
            checks.push(Check {
                host,
                e,
                who,
                on,
                leads: names.client_named(e.fields.get("Workstation"), e.time),
                failed: !is_success(e.fields.get("Status")),
            });
        }
    }
    checks.sort_by_key(|check| check.e.time);
    checks
}

/// When a 4776 was written, the name of its client, and the host it is of.
type Called<'a> = (DateTime<Utc>, &'a str, &'a str);

/// Says of each logon of the lead what a 4776 calls its client, if that is a
/// name that nothing else gives. It is by the account's name and the time: the
/// record does not say which host the logon was on. So nothing is said when two
/// clients gave their names.
pub(crate) fn name_clients(
    sessions: &mut [Session],
    (lead, hosts, dir): (&str, &[Host], &Directory),
) {
    let user = |name: &str| {
        let (_, user) = split_account(name);
        user.split('@').next().unwrap_or(user).to_lowercase()
    };
    let mut checks: HashMap<String, Vec<Called>> = HashMap::new();
    for host in hosts {
        let events = host.events.iter().filter(|e| {
            e.event_id == 4776 && e.channel.eq_ignore_ascii_case("Security") && !e.recovered
        });
        for e in events.filter(|e| is_success(e.fields.get("Status"))) {
            let name = clean(e.fields.get("Workstation")).trim_start_matches('\\');
            let of = checks
                .entry(user(e.fields.get("TargetUserName")))
                .or_default();
            of.push((e.time, name, &host.name));
        }
    }
    if checks.is_empty() {
        return;
    }
    checks.values_mut().for_each(|of| of.sort());
    let own = hosts.iter().filter(|host| host.name == lead);
    let own = own.flat_map(|host| host.computers.iter().chain(&host.hive_name));
    let own: HashSet<String> = own.map(String::as_str).chain([lead]).map(lower).collect();
    for s in sessions.iter_mut() {
        let is_other_way = s.auth.contains("Kerberos") || s.routine.is_some() || s.failed;
        if s.host != lead || !s.is_remote() || is_other_way {
            continue;
        }
        let Some(of) = checks.get(&user(&s.account)) else {
            continue;
        };
        let from = of.partition_point(|(at, ..)| s.start.signed_duration_since(*at) > NEAR);
        let near = of[from..].iter();
        let near = near.take_while(|(at, ..)| at.signed_duration_since(s.start) <= NEAR);
        let near: Vec<_> = near.collect();
        let Some(&&(_, name, by)) = near.first() else {
            continue;
        };
        let holder = s.from_ip.and_then(|ip| dir.by_ip(ip, s.start));
        let known = [&*s.from_name, &*s.client_name].into_iter().chain(holder);
        let is_known = known.map(lower).any(|known| known == lower(name));
        let is_one = near.iter().all(|(_, other, _)| lower(other) == lower(name));
        if name.is_empty() || is_known || !is_one || own.contains(&lower(name)) {
            continue;
        }
        s.called = format!(
            "a 4776 of {by} within 5 seconds, for an account of this name, has a client that \
             calls itself {name}"
        );
    }
}

/// A computer's name as records of NTLM write it.
fn lower(name: &str) -> String {
    let short = name.split('.').next().unwrap_or(name).to_lowercase();
    short.chars().take(NETBIOS).collect()
}

/// How many 4776 do not name their client.
pub(super) fn without_client(names: &Names, hosts: &[Host]) -> u32 {
    // On the lead itself it is somebody coming in.
    let others = hosts
        .iter()
        .filter(|host| !names.is_lead(&host.name) || is_controller(host));
    let unnamed = others.flat_map(|host| &host.events).filter(|e| {
        e.event_id == 4776
            && e.channel.eq_ignore_ascii_case("Security")
            && clean(e.fields.get("Workstation")).is_empty()
    });
    u32::try_from(unnamed.count()).unwrap_or(u32::MAX)
}

/// Adds each 4776 of the lead to the logon it was for, else as a part whose
/// target is not known.
pub(super) fn join(
    names: &Names,
    on_lead: &OnLead,
    (hosts, sessions): (&[Host], &[Session]),
    parts: &mut Vec<Part>,
) {
    let checks = checks(names, hosts);
    let mut waiting: Vec<&Check> = checks.iter().filter(|check| check.leads).collect();
    let mut by_user: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, part) in parts.iter().enumerate() {
        let is_ntlm = !part.auth.is_empty() && !part.auth.eq_ignore_ascii_case("Kerberos");
        if let Some(who) = part
            .who
            .as_ref()
            .filter(|_| part.logon.is_some() && is_ntlm)
        {
            by_user.entry(who.user.clone()).or_default().push(index);
        }
    }
    for same in by_user.values_mut() {
        same.sort_by_key(|&index| parts[index].at);
    }
    let mut taken = HashSet::new();
    // What the controller accepts, the target can still refuse.
    for refused in [false, true] {
        let mut next: HashMap<&str, usize> = HashMap::new();
        waiting.retain(|check| {
            let Some(same) = by_user.get(&check.who.user) else {
                return true;
            };
            let next = next.entry(&check.who.user).or_default();
            while same
                .get(*next)
                .is_some_and(|&i| check.e.time.signed_duration_since(parts[i].at) > NEAR)
            {
                *next += 1;
            }
            let near = same[*next..].iter().copied();
            let near = near.take_while(|&i| within(parts[i].at, check.e.time, NEAR));
            let fits = |&i: &usize| {
                let part = &parts[i];
                let failed = part.state == EdgeState::Failed;
                failed == (check.failed || refused)
                    && names.is_lead(&part.from)
                    && check
                        .on
                        .is_none_or(|on| part.to == Target::Host(on.to_owned()))
                    && part.who.as_ref().is_some_and(|who| who.may_be(&check.who))
            };
            let near: Vec<usize> = near.filter(fits).collect();
            let Some(&index) = near.iter().find(|&index| !taken.contains(index)) else {
                return true;
            };
            taken.insert(index);
            let several = near.iter().any(|&i| parts[i].to != parts[index].to);
            add(&mut parts[index], check, several);
            false
        });
    }

    let alone = Alone::of(names, sessions, &checks);
    let mut joined = HashSet::new();
    for check in waiting {
        let session = alone.session_for(names, check);
        let Some(index) = session.filter(|&index| joined.insert(index)) else {
            parts.push(unknown(names, on_lead, check));
            continue;
        };
        let mut part = Part::of_session(names, index, &sessions[index]);
        part.note("the target logged neither an address nor a name");
        part.check_machine(names);
        if let Some(who) = &part.who {
            part.cause = on_lead.by_account(who, part.at);
        }
        add(&mut part, check, false);
        parts.push(part);
    }
}

fn describe(check: &Check) -> String {
    let (host, on) = (&check.host.name, check.on.is_some());
    let accepted = if check.failed { "refused" } else { "accepted" };
    let account = if on { "a local account" } else { "the account" };
    format!("{host} {accepted} NTLM credentials of {account} (4776)")
}

fn add(part: &mut Part, check: &Check, several: bool) {
    part.proven = false;
    part.note(format!(
        "{}, within 5 seconds of the logon",
        describe(check)
    ));
    part.note("workstation name given by the client");
    if several {
        part.note("logons to other hosts are as near, so the 4776 may be of one of those");
    }
    part.recovered(check.e.recovered);
    part.sources.push(crate::SourceRef::of(check.host, check.e));
}

/// The part of a 4776 with no logon.
fn unknown(names: &Names, on_lead: &OnLead, check: &Check) -> Part {
    let to = check
        .on
        .map_or(Target::Unknown, |on| Target::Host(on.to_owned()));
    let mut part = Part::new(names, check.host, check.e, to);
    part.proven = false;
    part.cause = on_lead.by_account(&check.who, check.e.time);
    part.who = Some(check.who.clone());
    part.auth = PACKAGE.to_owned();
    part.by_server = true;
    part.methods.insert(Method::Network);
    part.note(describe(check));
    part.note("workstation name given by the client");
    if check.on.is_none() {
        part.note("a 4776 does not record the target");
    }
    if check.failed {
        part.state = EdgeState::Failed;
    }
    part.check_machine(names);
    part
}

/// NTLM logons whose target logged nothing about the client.
struct Alone<'a> {
    sessions: &'a [Session],
    by_user: HashMap<String, Vec<usize>>,
    /// The times of every 4776 of a user, whatever its client.
    checked: HashMap<&'a str, Vec<DateTime<Utc>>>,
}

impl<'a> Alone<'a> {
    fn of(names: &Names, sessions: &'a [Session], checks: &'a [Check]) -> Alone<'a> {
        let mut by_user: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, s) in sessions.iter().enumerate() {
            let bare = s.from_ip.is_none() && s.from_name.is_empty() && !s.failed;
            if !bare || !s.auth.eq_ignore_ascii_case(PACKAGE) || names.is_lead(&s.host) {
                continue;
            }
            if let Some(who) = names.who(&s.account) {
                by_user.entry(who.user).or_default().push(index);
            }
        }
        for same in by_user.values_mut() {
            same.sort_by_key(|&index| sessions[index].start);
        }
        let mut checked: HashMap<&str, Vec<DateTime<Utc>>> = HashMap::new();
        for check in checks {
            let times = checked.entry(&check.who.user).or_default();
            times.push(check.e.time);
        }
        Alone {
            sessions,
            by_user,
            checked,
        }
    }

    /// The only logon near a 4776, when that is also the only one near it.
    fn session_for(&self, names: &Names, check: &Check) -> Option<usize> {
        let same = self
            .by_user
            .get(&check.who.user)
            .filter(|_| !check.failed)?;
        let start = |index: usize| self.sessions[index].start;
        let from = same.partition_point(|&i| check.e.time.signed_duration_since(start(i)) > NEAR);
        let near = same[from..].iter().copied();
        let near = near.take_while(|&i| within(start(i), check.e.time, NEAR));
        let fits = near.filter(|&i| {
            let who = names.who(&self.sessions[i].account);
            who.is_some_and(|who| who.may_be(&check.who))
                && check.on.is_none_or(|on| on == self.sessions[i].host)
        });
        let [one] = fits.take(2).collect::<Vec<_>>()[..] else {
            return None;
        };
        let checked = self.checked.get(check.who.user.as_str())?;
        let from = checked.partition_point(|&at| start(one).signed_duration_since(at) > NEAR);
        let near = checked[from..].iter();
        let near = near.take_while(|&&at| within(at, start(one), NEAR)).count();
        (near == 1).then_some(one)
    }
}
