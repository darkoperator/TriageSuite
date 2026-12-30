//! The hosts around the lead: which to collect next, and which only did what
//! computers do by themselves.

use super::{count, Group, NextHost, Trace};
use crate::edge::{EdgeState, Target};
use crate::host::short;
use crate::routine::{unplaced, Unplaced, NETBIOS_LENGTH};
use crate::session::split_account;
use crate::{Directory, Method, Partial, Session};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use triage_core::timestamp::TimeRange;

/// How many notes on one name are kept.
const NOTES: usize = 3;

#[derive(Default)]
pub(super) struct Around {
    pub next: Vec<NextHost>,
    pub also_seen: Vec<(String, u32)>,
    /// The accounts that run a service on a host nobody knows, with the edges
    /// to them that are not routine.
    pub accounts: BTreeMap<String, Vec<usize>>,
    /// The names in non-routine contact that fit a collected host and
    /// another, with those hosts and the number of sessions and edges.
    pub unclear: BTreeMap<String, (Vec<String>, u32)>,
    /// The sessions from elsewhere whose client no record gives, or gives
    /// only as the lead itself. Routine ones are not among them.
    pub no_client: Vec<usize>,
    /// The routine sessions of computer accounts from an address that is not
    /// known to have been theirs.
    pub computers: Vec<usize>,
    /// The routine sessions of accounts named like a computer's, where no
    /// record shows such a computer.
    pub named_like: Vec<usize>,
}

#[derive(Default)]
struct Contact {
    /// As first written.
    name: String,
    inbound: u32,
    reconnects: u32,
    outbound: u32,
    failed: u32,
    routine: u32,
    /// Disconnections of somebody whose coming no record has.
    left: u32,
    /// Connections by Remote Desktop with no desktop after them.
    asked: u32,
    /// Logons without a start that used shares from there.
    unstarted: u32,
    /// Of the sessions, how many rest on a name that the client gave.
    by_name: u32,
    notes: BTreeSet<String>,
}

impl Contact {
    /// All that is not routine.
    fn all(&self) -> u32 {
        self.inbound
            + self.reconnects
            + self.outbound
            + self.failed
            + self.left
            + self.asked
            + self.unstarted
    }
}

/// What a name or an address in a record stands for.
#[derive(Clone)]
enum Who {
    /// The lead.
    Lead,
    Collected,
    Other {
        name: String,
        note: String,
    },
    /// A collected host or another one: the name fits these.
    Unclear(Vec<String>),
}

struct Names<'a> {
    trace: &'a Trace,
    dir: &'a Directory,
    known: HashMap<String, Who>,
    /// What to say of each address that `by_ip` does not name.
    notes: HashMap<IpAddr, String>,
}

impl Names<'_> {
    fn is_collected(&self, name: &str) -> bool {
        let mut hosts = self.trace.collected.iter();
        hosts.any(|host| host.eq_ignore_ascii_case(name))
    }

    fn whole(&self, name: &str) -> Who {
        if name.eq_ignore_ascii_case(&self.trace.lead) {
            Who::Lead
        } else if self.is_collected(name) {
            Who::Collected
        } else {
            let former = self.dir.renamed_from(name);
            let note = match former.is_empty() {
                true => String::new(),
                false => format!("{} had this name before", former.join(" and ")),
            };
            Who::Other {
                name: name.to_owned(),
                note,
            }
        }
    }

    fn named(&mut self, name: &str, at: DateTime<Utc>) -> Who {
        let is_former = !self.dir.renamed_from(name).is_empty();
        if let Some(known) = self.known.get(name).filter(|_| !is_former) {
            return known.clone();
        }
        let who = match &self.dir.resolve_at(name, at)[..] {
            [] => self.whole(name),
            [one] => self.whole(one),
            many => match self.whole(name) {
                Who::Other { name, .. } => Who::Other {
                    note: format!("the name fits {}", many.join(" and ")),
                    name,
                },
                _ => Who::Unclear(many.to_vec()),
            },
        };
        self.known.insert(name.to_owned(), who.clone());
        who
    }

    fn at(&mut self, ip: IpAddr, time: DateTime<Utc>) -> Who {
        if ip.is_loopback() {
            return Who::Lead;
        }
        if let Some(host) = self.dir.by_ip(ip, time) {
            return self.whole(host);
        }
        self.elsewhere(ip)
    }

    /// An address of which no host is known.
    fn elsewhere(&mut self, ip: IpAddr) -> Who {
        let dir = self.dir;
        let note = self.notes.entry(ip).or_insert_with(|| {
            let holders = dir.resolve(&ip.to_string(), &TimeRange::default());
            if is_link_local(ip) {
                "a link-local address: it names no host, and can be the lead's own".to_owned()
            } else if holders.is_empty() {
                String::new()
            } else {
                let holders = holders.join(" and ");
                format!("at other times, or not alone, {holders} had this address")
            }
        });
        let note = note.clone();
        Who::Other {
            name: ip.to_string(),
            note,
        }
    }
}

/// An address that every network has for itself, and no lease or record gives a
/// host.
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// Why an address says nothing about which host it is, when it does not.
pub(super) fn no_hosts(ip: IpAddr) -> Option<&'static str> {
    if ip.is_loopback() {
        Some("a loopback address: every host has it for itself")
    } else if ip.is_unspecified() {
        Some("no address of a host")
    } else {
        is_link_local(ip)
            .then_some("a link-local address: hosts in other networks can have it, too")
    }
}

/// Whether a computer logged on to itself, by an address that names no host.
pub(super) fn is_to_itself(s: &Session) -> bool {
    s.from_ip.is_some_and(is_link_local) && is_account_of(&s.host, &s.account)
}

/// Whether `account` is the computer account of `host`.
fn is_account_of(host: &str, account: &str) -> bool {
    let (_, user) = split_account(account);
    let name = short(host).chars().take(NETBIOS_LENGTH);
    let own = name.collect::<String>().to_lowercase() + "$";
    user.to_lowercase() == own
}

enum Way {
    In,
    Back,
    Left,
    Asked,
    Unstarted,
    Out,
    Failed,
}

#[derive(Default)]
struct Contacts {
    by_name: BTreeMap<String, Contact>,
    unclear: BTreeMap<String, (Vec<String>, u32)>,
}

impl Contacts {
    /// `written` is the name in the record. `note` is one more on it.
    fn add(
        &mut self,
        who: Who,
        written: &str,
        (way, routine): (Way, bool),
        note: &str,
    ) -> Option<&mut Contact> {
        let (name, own) = match who {
            Who::Lead | Who::Collected => return None,
            Who::Unclear(hosts) => {
                let entry = self.unclear.entry(written.to_owned());
                entry.or_insert((hosts, 0)).1 += u32::from(!routine);
                return None;
            }
            Who::Other { name, note } => (name, note),
        };
        let contact = self.by_name.entry(name.to_lowercase()).or_default();
        if contact.name.is_empty() {
            contact.name = name;
        }
        let notes = [own.as_str(), note].into_iter().filter(|n| !n.is_empty());
        contact.notes.extend(notes.map(str::to_owned));
        *match way {
            _ if routine => &mut contact.routine,
            Way::In => &mut contact.inbound,
            Way::Back => &mut contact.reconnects,
            Way::Left => &mut contact.left,
            Way::Asked => &mut contact.asked,
            Way::Unstarted => &mut contact.unstarted,
            Way::Out => &mut contact.outbound,
            Way::Failed => &mut contact.failed,
        } += 1;
        Some(contact)
    }
}

pub(super) fn around(trace: &Trace, dir: &Directory) -> Around {
    let mut names = Names {
        trace,
        dir,
        known: HashMap::new(),
        notes: HashMap::new(),
    };
    let mut around = Around::default();
    let mut contacts = Contacts::default();
    for (index, s) in trace.sessions.iter().enumerate() {
        if !s.is_remote() || s.is_second_half {
            continue;
        }
        let routine = s.routine.is_some();
        let way = match (s.failed, s.reconnect) {
            (true, _) => Way::Failed,
            _ if s.partial == Some(Partial::Connection) => Way::Asked,
            _ if s.partial == Some(Partial::End) => Way::Left,
            (_, true) => Way::Back,
            _ => Way::In,
        };
        let who = match s.from_ip {
            Some(ip) => names.at(ip, s.start),
            None if s.from_name.is_empty() => Who::Lead,
            None => names.named(&s.from_name, s.start),
        };
        if matches!(who, Who::Lead) {
            // A gap of its own says where these are from.
            if !routine && !s.methods.contains(&Method::PsDirect) {
                around.no_client.push(index);
            }
            continue;
        }
        // It names no host, and the account says which one this is.
        if routine && is_to_itself(s) {
            continue;
        }
        if routine {
            let from = unplaced(s, dir);
            match from {
                Some(Unplaced::Computer) => around.computers.push(index),
                Some(Unplaced::Named) => around.named_like.push(index),
                None => {}
            }
            if from.is_some() {
                continue;
            }
        }
        let shown = super::gaps::shown(&s.from_name);
        let note = match (s.from_ip, &who) {
            // The client can give any name; one with an address of its own
            // is told by that.
            (Some(_), Who::Other { name, .. }) if name.parse::<IpAddr>().is_ok() => {
                if s.from_name.is_empty() {
                    String::new()
                } else {
                    format!("gave its name as {shown}")
                }
            }
            _ => String::new(),
        };
        let by_name = s.from_ip.is_none() && !routine;
        if let Some(contact) = contacts.add(who, &s.from_name, (way, routine), &note) {
            contact.by_name += u32::from(by_name);
        }
    }
    for clients in trace.lost_clients.values() {
        for (&ip, host) in clients {
            let who = match host {
                Some(host) => names.whole(host),
                None => names.elsewhere(ip),
            };
            contacts.add(who, "", (Way::Unstarted, false), "");
        }
    }
    for (index, e) in trace.edges.iter().enumerate() {
        let routine = e.routine.is_some();
        let way = || {
            if e.state == EdgeState::Failed {
                Way::Failed
            } else {
                Way::Out
            }
        };
        if !e.from.eq_ignore_ascii_case(&trace.lead) {
            // Whoever has the lead's credentials is of more interest than
            // where they were used.
            let who = names.named(&e.from, e.first);
            let note = format!("used the computer account of {}", trace.lead);
            // To come back to a session is no new connection.
            let back = e.reconnects;
            let is_new = back == 0 || e.logons > back;
            let way = if is_new { way() } else { Way::Back };
            let contact = contacts.add(who, &e.from, (way, routine), &note);
            if let Some(contact) = contact.filter(|_| !routine) {
                contact.reconnects += if is_new { back } else { back - 1 };
            }
            continue;
        }
        match &e.to {
            Target::Host(name) => {
                let who = names.named(name, e.first);
                let note = if e.managed_account {
                    format!("can be a managed service account, {name}$")
                } else {
                    String::new()
                };
                contacts.add(who, name, (way(), routine), &note);
            }
            Target::Address(ip) => {
                let who = names.at(*ip, e.first);
                contacts.add(who, "", (way(), routine), "");
            }
            Target::ServiceAccount(name) if !routine => {
                around.accounts.entry(name.clone()).or_default().push(index);
            }
            Target::ServiceAccount(_) | Target::Unknown => {}
        }
    }

    let mut next = Vec::new();
    for (_, contact) in contacts.by_name {
        if contact.all() == 0 {
            around.also_seen.push((contact.name, contact.routine));
            continue;
        }
        let all = contact.all();
        let by_name = (contact.by_name > 0).then(|| {
            let (number, contacts) = (contact.by_name, count(all, "contact"));
            format!("{number} of {contacts} known only by the name the client gave")
        });
        let asked = (contact.asked > 0).then(|| {
            let connections = count(contact.asked, "connection");
            format!("{connections} with no desktop recorded")
        });
        let left = (contact.left > 0).then(|| {
            let ends = count(contact.left, "disconnection");
            let whose = if contact.left == 1 { "its" } else { "their" };
            format!("{ends} with no record of {whose} beginning")
        });
        let unstarted = (contact.unstarted > 0).then(|| {
            let logons = count(contact.unstarted, "logon");
            format!("shares used from it in {logons} without a start in the logs")
        });
        let first = left
            .into_iter()
            .chain(unstarted)
            .chain(asked)
            .chain(by_name);
        let notes: Vec<String> = first.chain(contact.notes).collect();
        let more = notes.len().saturating_sub(NOTES);
        let mut note = notes[..notes.len() - more].join("; ");
        if more > 0 {
            note += &format!("; and {more} more");
        }
        // Somebody was there until a disconnection, as after a return.
        let key = (
            contact.inbound + contact.outbound,
            contact.reconnects + contact.left + contact.unstarted,
            contact.failed,
        );
        let host = NextHost {
            name: contact.name,
            inbound: contact.inbound,
            reconnects: contact.reconnects,
            outbound: contact.outbound,
            failed: contact.failed,
            note,
        };
        next.push((key, host));
    }
    next.sort_by(|(a, one), (b, other)| b.cmp(a).then_with(|| one.name.cmp(&other.name)));
    around.next = next.into_iter().map(|(_, host)| host).collect();
    let also = &mut around.also_seen;
    also.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    contacts.unclear.retain(|_, (_, count)| *count > 0);
    around.unclear = contacts.unclear;
    around
}

impl Group {
    /// Whether nothing belongs to it, as to most sessions.
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty() && self.edges.is_empty()
    }
}
