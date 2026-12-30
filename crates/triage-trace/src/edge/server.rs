//! Connections as the computers that were reached, and the domain controllers
//! that gave the tickets, show them.

use super::client::{Ports, DESKTOP};
use super::lead::OnLead;
use super::merge::GAP;
use super::names::{Client, Machine, Names};
use super::part::{Cause, Doubt, Origin, Part};
use super::{EdgeState, Target};
use crate::session::{address, clean, guid};
use crate::{Host, Method, RawEvent, Session};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use triage_core::timestamp::dt_to_iso8601;

/// A clock difference below this is not worth reporting.
const SKEW: i64 = 5;
/// How long a ticket lasts by default.
const LIFETIME: TimeDelta = TimeDelta::hours(10);

/// What ties a ticket to the lead.
const LEADS_ADDRESS: &str = "the lead's address";

#[derive(Default)]
pub(super) struct Found {
    pub parts: Vec<Part>,
    pub unattributed: BTreeMap<IpAddr, u32>,
    pub no_client: BTreeMap<u32, u32>,
}

/// Where the client of a session is known from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum From {
    Address(Client),
    /// The client gave the lead's name, and no record gives an address.
    LeadsName,
}

fn client_of(names: &Names, s: &Session) -> From {
    match names.client(s.from_ip, &s.host, s.start) {
        Client::None if names.client_named(&s.from_name, s.start) => From::LeadsName,
        // Every link has these addresses, so the name says more.
        Client::Unnamed(ip) if is_link_local(ip) && names.client_named(&s.from_name, s.start) => {
            From::LeadsName
        }
        client => From::Address(client),
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// Tickets by their logon GUIDs.
type Tickets = BTreeMap<String, Vec<Part>>;

/// Every logon and ticket of the lead. `explicit` are its 4648 records, each
/// with its logon GUID: one joins what has the same, else it is a part.
pub(super) fn parts(
    names: &Names,
    on_lead: &OnLead,
    (hosts, sessions): (&[Host], &[Session]),
    explicit: Vec<(Option<String>, Part)>,
) -> Found {
    let mut found = Found::default();
    let clients: Vec<From> = sessions.iter().map(|s| client_of(names, s)).collect();
    let is_leads = |(_, from): &(&Session, &From)| {
        matches!(from, From::LeadsName | From::Address(Client::Lead))
    };
    let leads = sessions.iter().zip(&clients).filter(is_leads);
    let used: HashSet<&str> = leads.filter_map(|(s, _)| s.logon_guid.as_deref()).collect();

    let mut tickets = Tickets::new();
    // Tickets that another host asked for, and the lead logged on with.
    let mut others = Tickets::new();
    // Those that another host asked for, by the address it had then.
    let mut asked_from: HashSet<(String, IpAddr)> = HashSet::new();
    for host in hosts {
        for e in &host.events {
            if !matches!(e.event_id, 4768 | 4769 | 4771)
                || !e.channel.eq_ignore_ascii_case("Security")
            {
                continue;
            }
            let ip = address(e.fields.get("IpAddress"));
            let client = names.client(ip, &host.name, e.time);
            if client != Client::Lead {
                let guid = guid(clean(e.fields.get("LogonGuid")));
                let guid = guid.filter(|guid| e.event_id == 4769 && used.contains(guid.as_str()));
                if let Some(guid) = guid {
                    if !is_ticket_granting(e) {
                        let part = ticket(names, host, e);
                        if let (Client::Other(_), Some(ip)) = (&client, ip) {
                            asked_from.insert((guid.clone(), ip));
                        }
                        others.entry(guid).or_default().push(part);
                        continue;
                    }
                }
                match client {
                    Client::Unnamed(ip) => *found.unattributed.entry(ip).or_default() += 1,
                    Client::None => *found.no_client.entry(e.event_id).or_default() += 1,
                    Client::Other(from) if is_leads_account(names, e) => {
                        let part = ticket(names, host, e);
                        found.parts.push(elsewhere(names, part, from));
                    }
                    _ => {}
                }
                continue;
            }
            let mut part = ticket(names, host, e);
            part.cause = cause_of(names, on_lead, &part);
            let guid = guid(clean(e.fields.get("LogonGuid")));
            match guid.filter(|_| part.state == EdgeState::TicketRequested && !part.domain) {
                Some(guid) => tickets.entry(guid).or_default().push(part),
                None => found.parts.push(part),
            }
        }
    }

    let mut by_guid = Tickets::new();
    for (guid, part) in explicit {
        match guid {
            Some(guid) => by_guid.entry(guid).or_default().push(part),
            None => found.parts.push(part),
        }
    }
    let ports = Ports::of(names, hosts);
    let mut joined_tickets: HashSet<&str> = HashSet::new();
    // When each logon or ticket was that has the GUID of a 4648.
    let mut joined_explicit: HashMap<&str, Vec<DateTime<Utc>>> = HashMap::new();
    let mut used_from: HashMap<&str, String> = HashMap::new();
    // When another host that had the lead's address last logged on.
    let mut others_logons = HashMap::new();
    for (index, (s, from)) in sessions.iter().zip(&clients).enumerate() {
        let guid = s.logon_guid.as_deref().unwrap_or("");
        let asked = tickets.get(guid).filter(|_| !s.failed);
        match from {
            From::Address(Client::Other(other)) => {
                if asked.is_some() {
                    used_from.insert(guid, other.clone());
                }
                let who = names.who(&s.account).map(|who| who.at(s.start));
                if who.is_some_and(|who| names.machine(&who) == Some(Machine::Lead)) {
                    let part = Part::of_session(names, index, s);
                    found.parts.push(elsewhere(names, part, other.clone()));
                }
                continue;
            }
            From::Address(Client::Itself) => continue,
            From::Address(Client::Lead) | From::LeadsName => {
                if names.is_lead(&s.host) && asked.is_none() && !is_over_network(s) {
                    continue;
                }
            }
            From::Address(Client::Unnamed(ip)) => {
                if asked.is_none() {
                    // On the lead itself it is somebody coming in.
                    if !names.is_lead(&s.host) {
                        *found.unattributed.entry(*ip).or_default() += 1;
                    }
                    continue;
                }
            }
            From::Address(Client::None) if asked.is_none() => {
                let id = s.sources.first().and_then(|source| source.event_id);
                let unknown = s.is_remote()
                    && s.from_name.is_empty()
                    && !s.methods.contains(&Method::PsDirect)
                    && !names.is_lead(&s.host);
                if let Some(id) = id.filter(|_| unknown) {
                    *found.no_client.entry(id).or_default() += 1;
                }
                continue;
            }
            From::Address(Client::None) => {}
        }
        let mut part = logon(names, (index, s), from);
        part.cause = cause_of(names, on_lead, &part);
        if let Some(asked) = asked {
            joined_tickets.insert(guid);
            add_tickets(&mut part, asked);
        }
        let by_address = names.address.map(|ip| (guid.to_owned(), ip));
        if by_address.is_some_and(|of| asked_from.contains(&of)) {
            // That record is of the host that had the address.
            part.note("a known host had the address when the ticket was asked for");
        } else if let Some(foreign) = others.get(guid).filter(|_| !s.failed) {
            add_tickets(&mut part, foreign);
            part.note("another host's address asked for that ticket");
            part.routine = None;
        }
        if let Some(explicit) = by_guid.get(guid).filter(|_| !s.failed) {
            joined_explicit.entry(guid).or_default().push(part.at);
            add_explicit(on_lead, &mut part, explicit);
        }
        part.from_port = ports.of_logon(&part.id);
        if part.state == EdgeState::LoggedOn && !matches!(part.cause, Cause::Exact(_)) {
            ports.tie(names, on_lead, &mut part, s);
        }
        // The host that asked had the same address then, so by the target's
        // clock, which is wrong, it was the lead's.
        let who = part.who.as_ref().map_or("", |who| who.user.as_str());
        let client = (s.host.as_str(), who.to_owned(), s.from_ip);
        let after = others_logons.get(&client).filter(|_| is_desktop(s));
        let is_second = after.is_some_and(|&first: &DateTime<Utc>| {
            first <= part.at && within(first, part.at, DESKTOP)
        });
        let is_others = |ip| is_second || asked_from.contains(&(guid.to_owned(), ip));
        // An address that is the lead has all that came from it.
        let ip = s
            .from_ip
            .filter(|&ip| names.address != Some(ip) && is_others(ip));
        let is_known = matches!(part.cause, Cause::Exact(_) | Cause::ByRecord(..));
        if let Some(ip) = ip.filter(|_| !s.failed && !is_known && !by_guid.contains_key(guid)) {
            *found.unattributed.entry(ip).or_default() += 1;
            if !is_no_desktop(&part) {
                others_logons.insert(client, part.at);
            }
            continue;
        }
        found.parts.push(part);
    }
    after_network_logons(on_lead, sessions, &mut found.parts);

    for (guid, asked) in &tickets {
        if joined_tickets.contains(guid.as_str()) {
            continue;
        }
        for part in asked {
            let mut part = part.clone();
            if let Some(other) = used_from.get(guid.as_str()) {
                part.note(format!("the ticket was used from {other}"));
                part.routine = None;
            }
            if let Some(explicit) = by_guid.get(guid) {
                joined_explicit.entry(guid).or_default().push(part.at);
                add_explicit(on_lead, &mut part, explicit);
            }
            found.parts.push(part);
        }
    }
    // Each 4648 is one use of the credentials. The logon of one that nothing
    // is near can be lost.
    for (guid, explicit) in &by_guid {
        let mut near = joined_explicit.remove(guid.as_str()).unwrap_or_default();
        near.sort_unstable();
        let is_alone = |part: &&Part| {
            let next = near.partition_point(|&at| at < part.at);
            let around = [next.checked_sub(1), Some(next)].into_iter().flatten();
            let mut around = around.filter_map(|i| near.get(i));
            !around.any(|&at| within(at, part.at, GAP))
        };
        found
            .parts
            .extend(explicit.iter().filter(is_alone).cloned());
    }
    found
}

/// Whether a session on a host that was reached is one at its desktop. A type 7
/// with a client's address is an old session taken up again: at the host itself
/// it unlocks the screen.
pub(super) fn is_desktop(s: &Session) -> bool {
    match s.logon_type {
        Some(7) => s.is_remote() && s.from_ip.is_some(),
        kind => matches!(kind, Some(10 | 12) | None),
    }
}

/// Whether a logon is known to be of something else than Remote Desktop.
pub(super) fn is_no_desktop(part: &Part) -> bool {
    let other = [Method::Smb, Method::Ssh, Method::WinRm, Method::Wmi];
    part.other_port || other.iter().any(|method| part.methods.contains(method))
}

const TWICE: &str = "session: that of the network logon seconds before the desktop's, as Remote \
                     Desktop logs on twice";

/// Remote Desktop logs on over the network first, and then at the desktop. The
/// second is of the session of the first when only one fits.
fn after_network_logons(on_lead: &OnLead, sessions: &[Session], parts: &mut [Part]) {
    let mut first: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    let mut desktops = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let Some(s) = part.logon.map(|i| &sessions[i]).filter(|s| !s.failed) else {
            continue;
        };
        match s.logon_type {
            Some(3) => {
                if let Some(who) = part.who.as_ref().filter(|_| !is_no_desktop(part)) {
                    let key = (s.host.as_str(), who.user.as_str());
                    first.entry(key).or_default().push(index);
                }
            }
            Some(_)
                if is_desktop(s)
                    && !matches!(part.cause, Cause::Exact(_) | Cause::ByRecord(..)) =>
            {
                desktops.push((index, s.host.as_str()));
            }
            _ => {}
        }
    }
    for same in first.values_mut() {
        same.sort_by_key(|&i| parts[i].at);
    }
    let mut found = Vec::new();
    for (index, host) in desktops {
        let part = &parts[index];
        let Some(who) = &part.who else { continue };
        let same = first.get(&(host, who.user.as_str()));
        let same = same.map_or(&[][..], Vec::as_slice);
        let since = |&i: &usize| part.at.signed_duration_since(parts[i].at);
        let near = same.partition_point(|i| since(i) > DESKTOP)
            ..same.partition_point(|i| since(i) >= TimeDelta::zero());
        let near = same
            .get(near)
            .unwrap_or_default()
            .iter()
            .map(|&i| &parts[i]);
        let near = near.filter(|first| first.from == part.from);
        let near = near.filter(|first| first.who.as_ref().is_some_and(|by| by.may_be(who)));
        let doubt = near.clone().find_map(|first| match &first.cause {
            Cause::Unclear(doubt) => Some(doubt),
            _ => None,
        });
        let origins = near.map(|first| match &first.cause {
            Cause::Exact(origin) | Cause::ByRecord(origin, _) => Some(origin),
            _ => None,
        });
        let origins: BTreeSet<Option<&Origin>> = origins.collect();
        let known = on_lead.logons(origins.iter().copied().flatten());
        let known: Vec<&Origin> = known.into_values().collect();
        let cause = match (&known[..], origins.contains(&None)) {
            // What the first leaves open, a time does not tell of the second.
            (&[], _) => match doubt.filter(|_| matches!(part.cause, Cause::ByTime(..))) {
                Some(doubt) => Cause::Unclear(doubt.clone()),
                None => continue,
            },
            (&[one], false) => Cause::ByRecord(one.clone(), TWICE.to_owned()),
            (&[_, _, ..], _) => {
                let mut doubt = Doubt {
                    why: "network logons of several sessions came seconds before the desktop's"
                        .to_owned(),
                    ..Doubt::default()
                };
                match &part.cause {
                    Cause::Unclear(open) => {
                        (doubt.may_be, doubt.open) = (open.may_be.clone(), open.open.clone())
                    }
                    Cause::ByTime(open, _) => doubt.may_be.push(open.clone()),
                    _ => {}
                }
                doubt.may_be.extend(known.into_iter().cloned());
                Cause::Unclear(doubt)
            }
            _ => continue,
        };
        found.push((index, cause));
    }
    for (index, cause) in found {
        parts[index].cause = cause;
    }
}

/// Whether a session on the lead that came from the lead is a connection, and
/// not somebody at its desktop.
fn is_over_network(s: &Session) -> bool {
    matches!(s.logon_type, None | Some(3 | 8 | 10 | 12))
}

/// By the account and the time, for what the lead's own records do not show.
fn cause_of(names: &Names, on_lead: &OnLead, part: &Part) -> Cause {
    match &part.who {
        Some(who) if names.is_own(who) => Cause::None(String::new()),
        Some(who) => on_lead.by_account(who, part.at),
        None => Cause::None("the records name no account".to_owned()),
    }
}

fn logon(names: &Names, (index, s): (usize, &Session), from: &From) -> Part {
    let mut part = Part::of_session(names, index, s);
    if s.logon_type == Some(7) && is_desktop(s) {
        part.methods.insert(Method::Rdp);
    }
    match from {
        From::Address(Client::Lead) if s.address_by_time => {
            part.proven = false;
            part.note("the target logged the lead's address near the logon in time");
        }
        From::Address(Client::Lead) => part.note("the target logged the lead's address"),
        From::LeadsName => {
            part.proven = false;
            part.note("workstation name given by the client");
        }
        From::Address(Client::Unnamed(ip)) => {
            part.note(format!(
                "no single host is known to have had the address it came from, {ip}"
            ));
        }
        From::Address(_) => part.note("the target logged no address"),
    }
    if !s.ambiguous_with.is_empty() {
        part.note("a record of it may be of another logon on the target");
    }
    let own = part.check_machine(names);
    let own_or_built_in = part.who.as_ref().is_some_and(|who| names.is_own(who));
    let proven = part.proven || (s.recovered && *from == From::Address(Client::Lead));
    part.routine = if s.failed || !proven {
        None
    } else if names.is_lead(&s.host) {
        let quiet = s.routine.is_some();
        (own_or_built_in && quiet).then_some("own machine")
    } else if own && s.routine.is_some() {
        Some("machine account")
    } else {
        None
    };
    if own && !s.failed && s.routine.is_none() {
        part.note("the computer account did something there, or opened a shell");
    }
    part
}

/// The lead's computer account, used from another host.
fn elsewhere(names: &Names, mut part: Part, from: String) -> Part {
    let own = format!("{from}'s address");
    for note in &mut part.notes {
        *note = note.replace(LEADS_ADDRESS, &own);
    }
    part.from = from;
    part.routine = None;
    part.check_machine(names);
    part
}

fn is_leads_account(names: &Names, e: &RawEvent) -> bool {
    let user = clean(e.fields.get("TargetUserName"));
    let is_machine = user.split('@').next().is_some_and(|u| u.ends_with('$'));
    let who = || names.who_in(e.fields.get("TargetDomainName"), user);
    is_machine && who().is_some_and(|who| names.machine(&who.at(e.time)) == Some(Machine::Lead))
}

/// Whether a 4769 is for a ticket-granting ticket. Only the exact name is
/// proof: a user could be called `krbtgt_1`.
fn is_ticket_granting(e: &RawEvent) -> bool {
    let service = clean(e.fields.get("ServiceName")).to_ascii_lowercase();
    service == "krbtgt" || service.starts_with("krbtgt/")
}

/// Whether a status code is zero. One that is missing is no failure.
pub(super) fn is_success(status: &str) -> bool {
    clean(status)
        .bytes()
        .all(|b| matches!(b, b'0' | b'x' | b'X'))
}

/// What a 4768, a 4769 or a 4771 says.
fn ticket(names: &Names, dc: &Host, e: &RawEvent) -> Part {
    let get = |name| clean(e.fields.get(name));
    let domain = e.event_id != 4769 || is_ticket_granting(e);
    let (to, note, managed) = if domain {
        (Target::Host(dc.name.clone()), None, false)
    } else {
        names.service(get("ServiceName"), e.time)
    };
    let mut part = Part::new(names, dc, e, to);
    part.domain = domain;
    part.managed = managed;
    part.by_server = true;
    part.who = names
        .who_in(get("TargetDomainName"), get("TargetUserName"))
        .map(|who| who.at(e.time));
    part.auth = "Kerberos".to_owned();
    let (dc, id, status) = (&dc.name, e.event_id, get("Status"));
    let own = part.check_machine(names);
    if id == 4771 || !is_success(status) {
        part.state = EdgeState::Failed;
        part.note(format!(
            "{dc} refused {LEADS_ADDRESS} ({id}, status {status})"
        ));
    } else {
        part.state = EdgeState::TicketRequested;
        part.note(format!("{dc} gave a ticket ({id}) to {LEADS_ADDRESS}"));
        let machine = part.who.as_ref().and_then(|who| names.machine(who));
        part.routine = match (domain, names.is_lead_target(&part.to)) {
            (true, _) => (machine != Some(Machine::Other)).then_some("ticket-granting ticket"),
            (_, true) => own.then_some("own machine"),
            (_, false) => own.then_some("machine account"),
        };
    }
    part.note(note.unwrap_or_default());
    part
}

/// Adds the tickets a logon was made with.
fn add_tickets(part: &mut Part, tickets: &[Part]) {
    let at = part.at;
    let apart = |ticket: &&Part| at.signed_duration_since(ticket.at).abs();
    let Some(nearest) = tickets.iter().min_by_key(apart) else {
        return;
    };
    let after = nearest.at.signed_duration_since(at);
    part.note("same logon GUID as a ticket");
    if at.signed_duration_since(nearest.at) > GAP {
        // Then too there can have been a logon, whose record is lost.
        part.note(format!(
            "the ticket was given at {}",
            dt_to_iso8601(nearest.at)
        ));
    }
    if after.num_seconds() >= SKEW {
        part.skew = Some(after.num_seconds());
        part.note("the logon has an earlier time than its ticket, so the clocks differ");
    }
    if apart(&nearest) > LIFETIME {
        part.note("the ticket is more than 10 hours away, longer than one lasts by default");
    }
    for ticket in tickets {
        if let Target::ServiceAccount(name) = &ticket.to {
            part.note(format!("the service runs as {name}"));
        }
        if !ticket.proven {
            part.proven = false;
        }
        for note in &ticket.notes {
            part.note(note.clone());
        }
        part.sources.extend(ticket.sources.iter().cloned());
    }
}

pub(super) const BOTH_HALVES: &str =
    "session: both halves of an elevated logon used credentials with that \
                           GUID; the elevated one is named";

/// Adds the 4648 records with the logon GUID of a part. Their session is that
/// of all logons with the GUID: a ticket belongs to the session that asked.
fn add_explicit(on_lead: &OnLead, part: &mut Part, all: &[Part]) {
    let exact = all.iter().filter_map(|explicit| match &explicit.cause {
        Cause::Exact(origin) => Some(origin),
        _ => None,
    });
    let exact: BTreeSet<&Origin> = exact.collect();
    let logons = on_lead.logons(exact.iter().copied());
    part.cause = match (logons.first_key_value(), all.first()) {
        (Some((_, &origin)), _) if exact.len() == 1 => Cause::Exact(origin.clone()),
        (Some((_, &whole)), _) if logons.len() == 1 => {
            Cause::ByRecord(whole.clone(), BOTH_HALVES.to_owned())
        }
        (Some(_), _) => Cause::Unclear(Doubt {
            why: format!("{} sessions used credentials with that GUID", logons.len()),
            may_be: exact.iter().map(|&origin| origin.clone()).collect(),
            open: Vec::new(),
            own: true,
        }),
        // Whoever else is logged on, somebody unknown used them.
        (None, Some(explicit)) => match &explicit.cause {
            Cause::None(why) => Doubt::of(why),
            cause => cause.clone(),
        },
        (None, None) => return,
    };
    part.note("same logon GUID as explicit credentials used on the lead (4648)");
    for explicit in all {
        part.runner = part.runner.take().or_else(|| explicit.runner.clone());
        part.made_by.extend(explicit.made_by.iter().cloned());
        part.others |= explicit.others;
        if within(explicit.at, part.at, GAP) {
            part.until = part.until.max(explicit.at);
        }
        part.methods.extend(explicit.methods.iter().copied());
        part.proven &= explicit.proven;
        part.routine = part.routine.filter(|_| explicit.routine.is_some());
        part.sources.extend(explicit.sources.iter().cloned());
    }
}

/// Whether two times are near enough for one event that two hosts logged.
pub(super) fn within(a: DateTime<Utc>, b: DateTime<Utc>, limit: TimeDelta) -> bool {
    a.signed_duration_since(b).abs() <= limit
}
