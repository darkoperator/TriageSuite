//! Which logon's desktop a return is to. Security 4778 gives its logon ID. The
//! records of Remote Desktop give a user, and a number that the next desktop
//! gets when one ends.

use super::joins::{same_domain, Timeline, NEAR_RDP};
use super::text::{account, address, clean, logon_id, split_account};
use super::{Partial, Session, SessionKey, SourceRef, LSM, NEAR};
use crate::routine::Own;
use crate::{Host, LogonId, RawEvent, SameBoot};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// Two records this near give the number of a desktop to a logon ID. Those of two
/// returns from one client can be as near as `NEAR`.
const MOMENT: TimeDelta = TimeDelta::seconds(1);

/// What says that a return is to the desktop of a logon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tie {
    /// Its logon ID, in a 4778.
    Logon,
    /// The number of the desktop, which was this user's then.
    Desktop,
    /// That number, of a desktop that is the logon's by time alone.
    Time,
    /// That number, in a record that does not say whose the desktop is.
    Number,
    /// The name of the user alone.
    Account,
}

/// Somebody took up a desktop again, or left it, where no record shows since when
/// that one had it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Return {
    /// The `id` of the session that the return itself is.
    pub id: String,
    pub at: DateTime<Utc>,
    pub tie: Tie,
    /// At the host itself, and not from another computer.
    pub is_here: bool,
    pub from_ip: Option<IpAddr>,
    /// What the client calls itself.
    pub name: String,
    /// Whether the address is that of a connection near it, by its time alone.
    pub address_by_time: bool,
    /// Whether `at` is when it ended.
    pub is_end: bool,
    desktop: Option<u32>,
}

impl Return {
    /// By the record of the return, or for an unlock that has none by itself. An
    /// unlock can have been joined to that record by its time alone.
    pub fn of(s: &Session, tie: Tie) -> Return {
        if let Some(back) = &s.came_back {
            return Return {
                tie,
                ..back.clone()
            };
        }
        let name = [&s.from_name, &s.client_name];
        let name = name.into_iter().find(|name| !name.is_empty());
        Return {
            id: s.id.clone(),
            at: s.start,
            tie,
            is_here: !s.remote,
            from_ip: s.from_ip,
            name: name.cloned().unwrap_or_default(),
            address_by_time: s.address_by_time,
            is_end: s.partial == Some(Partial::End),
            desktop: s.desktop,
        }
    }

    /// From where it was, "" when no record says. `host` had the address then.
    pub fn client(&self, host: Option<&str>) -> String {
        client(self.from_ip, host, &self.name)
    }

    /// Whether the records tie it to the logon, and not only to a name or a
    /// number that can be another's.
    pub fn is_sure(&self) -> bool {
        matches!(self.tie, Tie::Logon | Tie::Desktop)
    }
}

/// An address with the name of its host, or a name that the client gave.
pub(crate) fn client(ip: Option<IpAddr>, host: Option<&str>, name: &str) -> String {
    match (ip, host, name) {
        (Some(ip), Some(host), _) => format!("{ip} ({host})"),
        (Some(ip), None, "") => ip.to_string(),
        (Some(ip), None, name) => format!("{ip} (calls itself {name})"),
        (None, _, "") => String::new(),
        (None, _, name) => format!("a client that calls itself {name}"),
    }
}

impl Session {
    /// The end of what can have been taken up again. That of a new desktop with no
    /// 4624 is only the end of its connection, and the desktop is there still.
    pub(crate) fn logoff(&self) -> Option<DateTime<Utc>> {
        self.end.filter(|_| self.key.is_some() || self.reconnect)
    }

    /// Each time that somebody took up its desktop again, or perhaps did, in the
    /// order of time. An end that is not certain rules out no record of the
    /// desktop itself.
    pub(crate) fn returns(&self) -> Vec<&Return> {
        // By its record: the return of an elevated logon is two sessions.
        let of = |back: &Return| (back.at, back.desktop, back.from_ip, back.is_here);
        let known: HashSet<_> = self
            .taken_up
            .iter()
            .chain(&self.came_back)
            .map(of)
            .collect();
        let by_name = self.maybe_taken_up.iter().filter(|back| {
            // A logon near a record of a desktop can have begun another one.
            let is_known = self.came_back.is_none() && !self.desktop_by_time;
            let own = self.desktop.filter(|_| is_known);
            let numbers = back.desktop.zip(own);
            let is_other = numbers.is_some_and(|(its, own)| {
                its != own || self.desktop_until.is_some_and(|until| until <= back.at)
            });
            !is_other && !known.contains(&of(back))
        });
        let all = self.taken_up.iter().chain(by_name);
        let mut all: Vec<&Return> = all
            .filter(|back| {
                let end = self
                    .logoff()
                    .filter(|_| self.end_certain || !back.is_sure());
                // Windows can log a disconnection after the logoff.
                let after = if back.is_end { NEAR } else { TimeDelta::zero() };
                let is_over = end.is_some_and(|end| back.at.signed_duration_since(end) > after);
                back.id != self.id && back.at >= self.start && !is_over
            })
            .collect();
        all.sort_by_key(|back| (back.at, &back.id));
        all
    }
}

/// A record of a desktop, by Remote Desktop, the Security log or both.
#[derive(Clone)]
pub(super) struct Record<'a> {
    pub e: &'a RawEvent,
    pub account: String,
    /// The address, or `LOCAL` for the console.
    pub address: &'a str,
    /// The 4778 of this return, or the 4779 of this end.
    pub resumed: Option<&'a RawEvent>,
    /// Whether its 4778 can be of another desktop than that of its number.
    is_doubtful: bool,
}

impl<'a> Record<'a> {
    pub fn is_back(&self) -> bool {
        matches!(self.e.event_id, 25 | 4778)
    }

    /// Whether it is a disconnection.
    pub fn is_end(&self) -> bool {
        matches!(self.e.event_id, 24 | 4779)
    }

    pub fn ip(&self) -> Option<IpAddr> {
        address(self.address)
    }

    /// Whether Remote Desktop wrote it, with the number of the desktop.
    fn is_numbered(&self) -> bool {
        matches!(self.e.event_id, 24 | 25)
    }

    /// Whether it says that it is of the console.
    pub fn is_console(&self) -> bool {
        self.address.eq_ignore_ascii_case("LOCAL")
    }

    pub fn user(&self) -> &str {
        split_account(&self.account).1
    }

    /// The number of the desktop, "" where the record gives none.
    pub fn number(&self) -> &'a str {
        self.e.fields.get("SessionID")
    }

    /// The logon that a return is to, by its 4778, or that an end is of.
    pub fn logon(&self) -> Option<LogonId> {
        logon_id(self.resumed?, "LogonID")
    }

    /// What the client says its name is.
    pub fn client_name(&self, own: &Own) -> &'a str {
        let name = self
            .resumed
            .map_or("", |e| clean(e.fields.get("ClientName")));
        let is_none = self.is_console() || name.eq_ignore_ascii_case("Unknown");
        if is_none || own.is_called(name, self.e.time) {
            ""
        } else {
            name
        }
    }
}

/// Where a 4778 says that the desktop is used from. A switch between the users
/// of the console names no client.
fn client_of(e: &RawEvent) -> &str {
    let given = clean(e.fields.get("ClientAddress"));
    let is_console = clean(e.fields.get("SessionName")).eq_ignore_ascii_case("Console");
    if is_console && address(given).is_none() {
        "LOCAL"
    } else {
        given
    }
}

/// The records of desktops in the order of time, each 4778 with the 25 of the
/// same return. Two of one user, which are to different desktops or of different
/// logons and near each other, are not told apart.
pub(super) fn records<'a>(host: &Host, own: &Own, events: &[&'a RawEvent]) -> Vec<Record<'a>> {
    let mut all: Vec<Record> = events
        .iter()
        .map(|&e| match e.event_id {
            4778 | 4779 => Record {
                e,
                account: account(
                    clean(e.fields.get("AccountDomain")),
                    clean(e.fields.get("AccountName")),
                ),
                address: client_of(e),
                resumed: Some(e),
                is_doubtful: false,
            },
            _ => {
                let (domain, user) = split_account(clean(e.fields.get("User")));
                Record {
                    e,
                    account: account(domain, user),
                    address: clean(e.fields.get("Address")),
                    resumed: None,
                    is_doubtful: false,
                }
            }
        })
        .collect();
    // The 4778 and 4779, and those of Remote Desktop, each of returns and ends.
    let place = |r: &Record| 2 * usize::from(r.is_end()) + usize::from(r.is_numbered());
    let mut kinds: [Timeline; 4] = Default::default();
    let is_one = |r: &Record| r.is_back() || r.is_end();
    for (n, record) in all.iter().enumerate().filter(|(_, r)| is_one(r)) {
        kinds[place(record)].insert(record.user(), record.e.time, n);
    }
    let fits = |a: &Record, b: &Record| {
        // Two records of one return say the same of where it was from, or in the
        // same moment one of them does not say it.
        let is_moment = a.e.time.signed_duration_since(b.e.time).abs() <= MOMENT;
        let is_blank = a.address.is_empty() || b.address.is_empty();
        let is_same = a.ip() == b.ip() && a.is_console() == b.is_console();
        let is_same = is_same || is_blank && is_moment;
        is_same
            && same_domain(&a.account, &b.account, own)
            && host.boots.same_boot(a.e.time, b.e.time) != SameBoot::No
    };
    let near = |n: usize| {
        let record: &Record = &all[n];
        let others = &kinds[place(record) ^ 1];
        let (mut near, is_all) = others.near(record.user(), record.e.time, NEAR);
        near.retain(|&other| fits(record, &all[other]));
        // Of which desktop, or of which logon.
        let what = |n: &usize| match all[*n].e.event_id {
            24 | 25 => all[*n].number(),
            _ => clean(all[*n].e.fields.get("LogonID")),
        };
        let is_one = near
            .iter()
            .all(|n| what(n).eq_ignore_ascii_case(what(&near[0])));
        if is_all && is_one {
            near
        } else {
            Vec::new()
        }
    };
    let mut pairs = Vec::new();
    for n in (0..all.len()).filter(|&n| matches!(all[n].e.event_id, 4778 | 4779)) {
        for other in near(n) {
            if near(other).contains(&n) {
                let apart = all[n].e.time.signed_duration_since(all[other].e.time);
                pairs.push((apart.abs(), n, other));
            }
        }
    }
    pairs.sort_unstable();
    let (mut merged, mut done) = (HashSet::new(), HashSet::new());
    for (apart, resumed, back) in pairs {
        if merged.contains(&resumed) || !done.insert(back) {
            continue;
        }
        merged.insert(resumed);
        all[back].resumed = Some(all[resumed].e);
        all[back].is_doubtful = apart > MOMENT;
        if all[back].address.is_empty() {
            all[back].address = all[resumed].address;
        }
    }
    let all = all.into_iter().enumerate();
    let all = all.filter(|(n, _)| !merged.contains(n));
    all.map(|(_, record)| record).collect()
}

/// The logoff of a desktop.
pub(super) struct Logoff {
    at: DateTime<Utc>,
    /// Whose it was.
    user: String,
    /// The sessions that say from where it was used.
    pub known: Vec<usize>,
    held: Option<Held>,
}

impl Logoff {
    pub fn new(record: &Record, held: Option<Held>, own: Option<usize>) -> Logoff {
        let of_held = held
            .iter()
            .flat_map(|held| held.sessions.iter().chain(&held.returns));
        Logoff {
            at: record.e.time,
            user: record.user().to_lowercase(),
            known: of_held.copied().chain(own).collect(),
            held,
        }
    }

    /// Whether a disconnection can be of the desktop that ended with it.
    pub fn is_before(&self, holders: &Holders, sessions: &[Session], record: &Record) -> bool {
        record.e.time.signed_duration_since(self.at) <= NEAR
            && self.user == record.user().to_lowercase()
            && !holders.is_of_later(sessions, record, self.at)
    }
}

/// Who has the desktop of a number, and since when.
pub(super) struct Held {
    account: String,
    at: DateTime<Utc>,
    /// The sessions of its logon, none when it is not known.
    sessions: Vec<usize>,
    /// Then those of a return to it, which can be the logon itself.
    returns: Vec<usize>,
}

/// The desktops of a host, as its records are read one by one.
pub(super) struct Holders<'a> {
    host: &'a Host,
    own: &'a Own<'a>,
    by_key: HashMap<SessionKey, Vec<usize>>,
    held: HashMap<String, Held>,
    /// The number of the desktop that each session has.
    numbers: HashMap<usize, String>,
    /// The logons of each user that have a desktop.
    by_user: HashMap<String, Vec<usize>>,
}

impl<'a> Holders<'a> {
    pub fn new(host: &'a Host, own: &'a Own<'a>, sessions: &[Session]) -> Holders<'a> {
        let mut by_key: HashMap<SessionKey, Vec<usize>> = HashMap::new();
        let mut by_user: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, s) in sessions.iter().enumerate().filter(|(_, s)| !s.failed) {
            if let Some(key) = s.key {
                by_key.entry(key).or_default().push(i);
                if matches!(s.logon_type, Some(2 | 7 | 10..=13)) {
                    by_user.entry(s.user().to_lowercase()).or_default().push(i);
                }
            }
        }
        Holders {
            host,
            own,
            by_key,
            held: HashMap::new(),
            numbers: HashMap::new(),
            by_user,
        }
    }

    pub fn end(
        &mut self,
        sessions: &mut [Session],
        number: &str,
        at: DateTime<Utc>,
    ) -> Option<Held> {
        let held = self.held.remove(number)?;
        for i in held.sessions.iter().chain(&held.returns) {
            self.numbers.remove(i);
            sessions[*i].desktop_until = Some(at);
        }
        Some(held)
    }

    /// Whether the records have the source of a disconnection already, or it
    /// has none: of the logon that it names, else of the desktop, whose sessions
    /// are `known`.
    pub fn is_known(&self, sessions: &[Session], record: &Record, known: &[usize]) -> bool {
        let source = (record.ip(), record.is_console());
        if source == (None, false) {
            return true;
        }
        let at = record.e.time;
        // No record gives the number of some logons.
        let same = self.by_user.get(&record.user().to_lowercase());
        let unnumbered = same.into_iter().flatten().copied().filter(|&i| {
            let s = &sessions[i];
            s.desktop.is_none()
                && s.start <= at
                && s.end
                    .is_none_or(|end| at.signed_duration_since(end) <= NEAR)
                && self.host.boots.same_boot(s.start, at) != SameBoot::No
        });
        let mut all = self.by_logon(sessions, record);
        if all.is_empty() {
            all = known.iter().copied().chain(unnumbered).collect();
        }
        all.into_iter().any(|i| {
            let s = &sessions[i];
            let ips = s.from_ip.iter().chain(&s.other_ips);
            let own = ips.map(|ip| (Some(*ip), false));
            let own = own.chain((!s.remote).then_some((None, true)));
            let returns = s.taken_up.iter().chain(&s.came_back);
            let returns =
                returns.map(|back| (back.from_ip.filter(|_| !back.is_here), back.is_here));
            own.chain(returns).any(|of| of == source)
        })
    }

    /// Adds a disconnection to the logon that its record names, else to the one
    /// that is known to have the desktop of that number.
    pub fn note_end(&self, sessions: &mut [Session], record: &Record) {
        let mut of = self.by_logon(sessions, record);
        if of.is_empty() && record.logon().is_none() && !record.is_doubtful {
            let held = self.held.get(record.number());
            let is_same = |held: &&Held| {
                let is_user = self.is_same(&held.account, &record.account) == Some(true);
                is_user && !held.sessions.iter().any(|&i| sessions[i].desktop_by_time)
            };
            of = held
                .filter(is_same)
                .map_or(of, |held| held.sessions.clone());
        }
        for i in of {
            sessions[i].disconnected.insert(record.e.time);
        }
    }

    /// Adds the logoff of a desktop to the logon that is known to have it.
    pub fn note_logoff(&self, sessions: &mut [Session], record: &Record) {
        let Some(held) = self.held.get(record.number()) else {
            return;
        };
        if self.is_same(&held.account, &record.account) != Some(true) {
            return;
        }
        for &i in &held.sessions {
            let s = &mut sessions[i];
            if !s.desktop_by_time {
                s.signed_out = s.signed_out.or(Some(record.e.time));
            }
        }
    }

    /// Gives a desktop that ended back to who had it, for what is logged after.
    pub fn put_back(&mut self, number: &str, logoff: &mut Logoff) {
        if let Some(held) = logoff.held.take() {
            self.held.insert(number.to_owned(), held);
        }
    }

    pub fn take_away(&mut self, number: &str, logoff: &mut Logoff) {
        logoff.held = self.held.remove(number);
    }

    /// Whether two accounts are one; `None` where a record names no user.
    fn is_same(&self, a: &str, b: &str) -> Option<bool> {
        let (one, other) = (split_account(a).1, split_account(b).1);
        if one.is_empty() || other.is_empty() {
            return None;
        }
        Some(one.to_lowercase() == other.to_lowercase() && same_domain(a, b, self.own))
    }

    /// The desktop of `record` is one of these sessions.
    pub fn begin(&mut self, sessions: &mut [Session], record: &Record, own: Vec<usize>) {
        self.hold(sessions, (record.number(), record), (own, Vec::new()));
    }

    fn hold(
        &mut self,
        sessions: &mut [Session],
        (number, record): (&str, &Record),
        (own, returns): (Vec<usize>, Vec<usize>),
    ) {
        if number.is_empty() {
            return;
        }
        self.end(sessions, number, record.e.time);
        for &i in &own {
            self.numbers.insert(i, number.to_owned());
            sessions[i].desktop_until = None;
        }
        let held = Held {
            account: record.account.clone(),
            at: record.e.time,
            sessions: own,
            returns,
        };
        self.held.insert(number.to_owned(), held);
    }

    /// Ends the claim of a user on a desktop that a record gives another one, or
    /// that was one of another boot.
    pub fn check(&mut self, sessions: &mut [Session], record: &Record) {
        let Some(held) = self.held.get(record.number()) else {
            return;
        };
        let is_other = self.is_same(&held.account, &record.account) == Some(false);
        if is_other || self.host.boots.same_boot(held.at, record.e.time) == SameBoot::No {
            self.end(sessions, record.number(), record.e.time);
        }
    }

    /// The session, with its other half, of the logon that a 4778 names.
    fn by_logon(&self, sessions: &[Session], record: &Record) -> Vec<usize> {
        let at = record.e.time;
        let boot = self.host.boots.at(at).index;
        let of = |logon| {
            let same = self.by_key.get(&SessionKey { boot, logon });
            let mut same = same.into_iter().flatten().copied().filter(|&i| {
                let s = &sessions[i];
                s.start.signed_duration_since(at) <= NEAR
                    && s.end
                        .is_none_or(|end| at.signed_duration_since(end) <= NEAR)
                    && self.host.boots.same_boot(s.start, at) == SameBoot::Yes
                    && self.is_same(&s.account, &record.account) == Some(true)
            });
            let first = same.next()?;
            same.next().is_none().then_some(first)
        };
        let Some(first) = record.logon().and_then(of) else {
            return Vec::new();
        };
        let logon = sessions[first].key.map(|key| key.logon);
        let half = sessions[first].linked.and_then(of);
        let half = half.filter(|&half| sessions[half].linked == logon && half != first);
        [Some(first), half].into_iter().flatten().collect()
    }

    /// Whether the logon that a record names began after `at`.
    pub fn is_of_later(&self, sessions: &[Session], record: &Record, at: DateTime<Utc>) -> bool {
        let logon = self.by_logon(sessions, record);
        logon.first().is_some_and(|&i| sessions[i].start > at)
    }

    /// The number of the desktop of a return, also where only a 4778 is there.
    pub fn number_of(&self, sessions: &[Session], record: &Record) -> String {
        if !record.number().is_empty() {
            return record.number().to_owned();
        }
        let logon = self.by_logon(sessions, record);
        let number = logon.first().and_then(|i| self.numbers.get(i));
        number.cloned().unwrap_or_default()
    }

    /// A 25 with its 4778, or a 24 with its 4779, or the two apart where they are
    /// of two returns or ends: the
    /// desktop of that number is another logon's. One that has no 4624 is that,
    /// too, if it began at another time, but by the time alone: the logon ID is
    /// right then, and the number is taken for nobody's.
    pub fn apart<'r>(&self, sessions: &[Session], record: &Record<'r>) -> Vec<Record<'r>> {
        let whole = |is_doubtful| {
            vec![Record {
                is_doubtful,
                ..record.clone()
            }]
        };
        let resumed = record.resumed.filter(|_| record.is_numbered());
        let Some((e, logon)) = resumed.zip(record.logon()) else {
            return whole(record.is_doubtful);
        };
        let number = record.number();
        let own = self.by_logon(sessions, record);
        let is_by_time = own.iter().any(|&i| sessions[i].desktop_by_time);
        let known = own.first().and_then(|i| self.numbers.get(i));
        let known = known.filter(|_| !is_by_time);
        let is_other = |&i: &usize| sessions[i].key.is_some_and(|key| key.logon != logon);
        let start = own.first().map(|&i| sessions[i].start);
        let is_apart = |&i: &usize| {
            let s = &sessions[i];
            let apart = start.map(|start| s.start.signed_duration_since(start).abs());
            s.sources.iter().any(is_new) && apart.is_some_and(|apart| apart > NEAR_RDP)
        };
        let held = self.held.get(number).map_or(&[][..], |held| &held.sessions);
        let is_others = !held.is_empty() && held.iter().all(is_other);
        let is_elsewhere = known.is_some_and(|known| known != number);
        if !is_elsewhere && !is_others {
            return whole(record.is_doubtful || held.iter().any(is_apart));
        }
        // One can have got the address of the other.
        let back = Record {
            address: clean(record.e.fields.get("Address")),
            resumed: None,
            is_doubtful: !is_elsewhere,
            ..record.clone()
        };
        let resumed = Record {
            e,
            address: client_of(e),
            ..record.clone()
        };
        vec![back, resumed]
    }

    /// Ties a return, whose own sessions are `own`, to the logon that it is to.
    pub fn take_up(&mut self, sessions: &mut [Session], record: &Record, own: &[usize]) {
        let Some(&first) = own.first() else {
            return;
        };
        let number = self.number_of(sessions, record);
        let mut logon = self.by_logon(sessions, record);
        logon.retain(|i| !own.contains(i));
        let is_of = |i: &usize, logon| sessions[*i].key.is_some_and(|key| key.logon == logon);
        let given = record.logon();
        let given = given.filter(|&logon| !own.iter().any(|i| is_of(i, logon)));
        for &i in own {
            sessions[i].returned_to = given;
            sessions[i].came_back = Some(Return {
                id: sessions[i].id.clone(),
                at: record.e.time,
                tie: Tie::Account,
                is_here: record.is_console(),
                from_ip: record.ip(),
                name: record.client_name(self.own).to_owned(),
                desktop: clean(record.number()).parse().ok(),
                address_by_time: false,
                is_end: false,
            });
        }
        let tie = if logon.is_empty() {
            self.by_number(sessions, record, given)
        } else {
            let is_held = |held: &Held| held.sessions == logon;
            if !record.is_doubtful && !self.held.get(&number).is_some_and(is_held) {
                self.hold(sessions, (&number, record), (logon.clone(), Vec::new()));
            }
            // The 4778 gives the logon ID to the desktop of that number.
            let given = clean(record.number()).parse().ok();
            if let Some(given) = given.filter(|_| !record.is_doubtful) {
                // A claim on another one, by time, ends with that.
                let others = self.held.iter_mut().filter(|(held, _)| **held != number);
                for (_, held) in others {
                    held.sessions.retain(|i| !logon.contains(i));
                }
                for &i in &logon {
                    sessions[i].desktop = Some(given);
                    sessions[i].desktop_by_time = false;
                }
            }
            Some((logon, Tie::Logon))
        };
        let Some((to, tie)) = tie else {
            // The next one with that number can be tied to nothing older.
            if !self.held.contains_key(&number) {
                self.hold(sessions, (&number, record), (Vec::new(), own.to_vec()));
            }
            // The start of the logon that it names is not in the logs.
            let boot = self.host.boots.at(record.e.time).index;
            let is_lost = |logon| !self.by_key.contains_key(&SessionKey { boot, logon });
            let is_tied = given.is_some_and(is_lost);
            own.iter().for_each(|&i| sessions[i].is_tied = is_tied);
            return;
        };
        let to: Vec<usize> = to.into_iter().filter(|i| !own.contains(i)).collect();
        // The 4624 of that desktop can be one that its record was not joined to.
        let is_clear = |&i: &usize| sessions[i].ambiguous_with.is_empty();
        let is_tied = !matches!(tie, Tie::Time | Tie::Number) && to.iter().all(is_clear);
        let is_double = tie == Tie::Logon && !to.is_empty();
        for &i in own {
            sessions[i].is_tied = is_tied;
            sessions[i].is_double = is_double && sessions[i].key.is_none();
        }
        let back = Return::of(&sessions[first], tie);
        for i in to {
            sessions[i].taken_up.push(back.clone());
        }
    }

    /// The desktop that a disconnection is of, `None` where another record gives
    /// that source for it already. `was` is what the disconnection ended.
    pub fn left(
        &mut self,
        sessions: &mut [Session],
        record: &Record,
        was: &BTreeSet<usize>,
    ) -> Option<Left> {
        let logon = self.by_logon(sessions, record);
        let given = record.logon();
        let held = self.held.get(record.number());
        let returns = held.map_or_else(Vec::new, |held| held.returns.clone());
        let tie = if logon.is_empty() {
            self.by_number(sessions, record, given)
        } else {
            Some((logon, Tie::Logon))
        };
        let to = tie.as_ref().map_or(&[][..], |(to, _)| to);
        // No record gives the number of some logons.
        let same = self.by_user.get(&record.user().to_lowercase());
        let unnumbered = same.into_iter().flatten().filter(|&&i| {
            let s = &sessions[i];
            let at = record.e.time;
            tie.is_none()
                && s.desktop.is_none()
                && s.start <= at
                && s.end.is_none_or(|end| at <= end)
                && self.host.boots.same_boot(s.start, at) != SameBoot::No
        });
        let source = (record.ip(), record.is_console());
        let is_of = |i: &usize| last_source(&sessions[*i]) == source;
        let mut others = returns.iter().chain(was).chain(unnumbered).copied();
        let own = if source == (None, false) {
            if !to.is_empty() || others.next().is_some() {
                return None;
            }
            None
        } else if to.iter().any(is_of) {
            return None;
        } else {
            let begun = to.iter().map(|&i| sessions[i].start).max();
            others.find(|i| {
                let s = &sessions[*i];
                let is_others =
                    given.is_some() && s.returned_to.is_some_and(|to| given != Some(to));
                is_of(i) && !is_others && begun.is_none_or(|begun| begun <= s.start)
            })
        };
        let is_named = tie.as_ref().is_some_and(|(_, tie)| *tie == Tie::Logon);
        (own.is_none() || is_named).then_some(Left { own, given, tie })
    }

    /// Adds that disconnection, which is session `own`.
    pub fn add_left(&self, sessions: &mut [Session], record: &Record, own: usize, left: Left) {
        let Left { given, tie, .. } = left;
        let s = &mut sessions[own];
        // Of a return it is known since when.
        let back = s.came_back.clone().unwrap_or_else(|| Return {
            at: record.e.time,
            from_ip: record.ip(),
            is_here: record.is_console(),
            is_end: true,
            ..Return::of(s, Tie::Account)
        });
        let boot = s.boot;
        let is_lost = |logon| !self.by_key.contains_key(&SessionKey { boot, logon });
        s.returned_to = given;
        s.is_tied = match &tie {
            Some((_, tie)) => !matches!(tie, Tie::Time | Tie::Number),
            None => given.is_some_and(is_lost),
        };
        if s.partial.is_some() {
            s.came_back = Some(back.clone());
        }
        let Some((to, tie)) = tie else { return };
        for i in to {
            sessions[i].taken_up.push(Return {
                tie,
                ..back.clone()
            });
        }
    }

    /// Whose the desktop of that number is then.
    fn by_number(
        &mut self,
        sessions: &mut [Session],
        record: &Record,
        given: Option<LogonId>,
    ) -> Option<(Vec<usize>, Tie)> {
        let held = self.held.get(record.number())?;
        if held.sessions.is_empty() {
            return None;
        }
        // The 4778 names another logon.
        let is_other = |&i: &usize| sessions[i].key.is_some_and(|key| Some(key.logon) != given);
        if given.is_some() && held.sessions.iter().all(is_other) {
            self.end(sessions, record.number(), record.e.time);
            return None;
        }
        let is_by_time = held.sessions.iter().any(|&i| sessions[i].desktop_by_time);
        let tie = match self.is_same(&held.account, &record.account) {
            Some(_) if !record.is_doubtful && is_by_time => Tie::Time,
            Some(_) if !record.is_doubtful => Tie::Desktop,
            _ => Tie::Number,
        };
        Some((held.sessions.clone(), tie))
    }
}

/// A disconnection of somebody whose coming no record shows.
pub(super) struct Left {
    /// The session of that source, where there is one and only the logon that it
    /// was to is new.
    pub own: Option<usize>,
    /// The logon that a 4779 names.
    given: Option<LogonId>,
    /// The sessions of its desktop, and what says so.
    tie: Option<(Vec<usize>, Tie)>,
}

/// From where a desktop was used last, by what is known so far, and whether that
/// is the host itself.
pub(super) fn last_source(s: &Session) -> (Option<IpAddr>, bool) {
    let last = s.taken_up.last().or(s.came_back.as_ref());
    let (ip, is_here) = last.map_or((s.from_ip, !s.remote), |back| (back.from_ip, back.is_here));
    (ip.filter(|_| !is_here), is_here)
}

/// Gives returns whose address no record of their own has that of a connection,
/// by the time alone: `from` has it by the `id` of the session of the return.
pub(super) fn from_connections(sessions: &mut [Session], from: &HashMap<String, IpAddr>) {
    let all = sessions.iter_mut();
    let all = all.flat_map(|s| s.taken_up.iter_mut().chain(&mut s.came_back));
    for back in all.filter(|back| back.from_ip.is_none() && !back.is_here) {
        if let Some(&ip) = from.get(&back.id) {
            (back.from_ip, back.address_by_time) = (Some(ip), true);
        }
    }
}

/// Gives the desktops of each user the returns, and the ends, that nothing ties to one.
pub(super) fn add_loose(sessions: &mut [Session]) {
    let user = |s: &Session| (s.boot, s.user().to_lowercase());
    let mut loose: HashMap<(u32, String), Vec<Return>> = HashMap::new();
    let returns = sessions.iter().filter(|s| s.reconnect && !s.failed);
    for s in returns.filter(|s| !s.is_tied && !s.is_second_half) {
        let back = Return::of(s, Tie::Account);
        loose.entry(user(s)).or_default().push(back);
    }
    let loose: HashMap<_, Arc<[Return]>> = loose
        .into_iter()
        .map(|(user, all)| (user, all.into()))
        .collect();
    for s in sessions.iter_mut().filter(|s| !s.failed) {
        if let Some(all) = loose.get(&user(s)) {
            s.maybe_taken_up = all.clone();
        }
    }
}

/// Whether a session has the record of its beginning as a desktop.
pub(super) fn is_new(source: &SourceRef) -> bool {
    matches!(source.event_id, Some(21 | 22)) && source.channel.as_deref() == Some(LSM)
}
