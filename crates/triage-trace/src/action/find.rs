//! Which session a logon ID, a user or a time means.

use super::text::one_line;
use crate::routine::Own;
use crate::session::{account, address, clean, client, logon_id, split_account, BUILT_IN};
use crate::starts::SYSMON;
use crate::{Host, Link, LogonId, SameBoot, Session, SessionKey};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// A process can be created this long before the 4624 of its logon is written.
const EARLY: TimeDelta = TimeDelta::seconds(2);

/// Of the sessions of one logon ID with no known end, how many are compared.
const COMPARED: usize = 64;

/// The user of each built-in logon ID, and the name Windows writes for it.
const BUILT_IN_USERS: [(LogonId, &str, &str); 3] = [
    (LogonId::SYSTEM, "S-1-5-18", "SYSTEM"),
    (LogonId(0x3e5), "S-1-5-19", "LOCAL SERVICE"),
    (LogonId(0x3e4), "S-1-5-20", "NETWORK SERVICE"),
];

/// How long before its first use a logon without a start counts as begun.
const UNSEEN: TimeDelta = TimeDelta::seconds(60);

/// How many of several open sessions are named.
const CANDIDATES: usize = 3;

/// The records that give the logon ID of whoever did something.
const USES: [u32; 9] = [1102, 4648, 4672, 4688, 4697, 4698, 4702, 5140, 5145];

/// A logon that records show in use and none shows the start of.
struct Unstarted {
    logon: LogonId,
    account: String,
    boot: u32,
    first: DateTime<Utc>,
    end: Option<DateTime<Utc>>,
    /// The other computer that its records of shares give.
    from: Option<IpAddr>,
}

impl Unstarted {
    fn is_open(&self, boot: u32, at: DateTime<Utc>) -> bool {
        self.boot == boot
            && self.first.signed_duration_since(at) <= UNSEEN
            && self.end.is_none_or(|end| end >= at)
    }

    fn candidate(&self) -> Candidate {
        let from = self.from.map_or(String::new(), |ip| {
            format!(" from {ip} by its share records")
        });
        let account = one_line(&self.account, NAME);
        Candidate {
            who: format!("{account}{from}, whose start is not in the logs"),
            logon: Some(self.logon),
        }
    }
}

/// The most characters of an account in a basis.
const NAME: usize = 80;

/// A session, by its index, or why there is none.
#[derive(Debug, Clone)]
pub(super) struct Found {
    pub session: Option<usize>,
    pub link: Link,
    pub basis: String,
}

impl Found {
    pub fn none(basis: impl Into<String>) -> Found {
        Found {
            session: None,
            link: Link::TimeOnly,
            basis: basis.into(),
        }
    }

    pub fn by_time(session: Option<usize>, basis: impl Into<String>) -> Found {
        Found {
            session,
            ..Found::none(basis)
        }
    }
}

/// The sessions of one logon ID, each list sorted by start.
#[derive(Default)]
struct SameId {
    /// With no certain end.
    open: Vec<usize>,
    closed: Vec<usize>,
    /// For each of `closed`, the latest end of it and those before it.
    latest_end: Vec<DateTime<Utc>>,
}

pub(super) struct Finder<'a> {
    pub host: &'a Host,
    pub sessions: &'a [Session],
    by_logon: HashMap<LogonId, SameId>,
    /// The SID of each account name, in lower case; `None` when it has had
    /// more than one.
    sids: HashMap<String, Option<String>>,
    /// The name of each SID, in lower case and without its domain.
    names: HashMap<String, String>,
    /// The other session of an elevated logon, for both.
    halves: HashMap<usize, usize>,
    /// The sessions whose 4624 names a logon as their other half.
    linked: HashMap<LogonId, Vec<usize>>,
    /// The SSH logins that sshd's processes tie to a logon without being
    /// joined to it.
    contested: HashMap<LogonId, Vec<usize>>,
    /// The SSH logins whose user sshd looked up with a logon.
    looked_up: HashMap<LogonId, Vec<usize>>,
    /// By user, as [`Finder::user`] writes it, each in the order of first use.
    unstarted: HashMap<String, Vec<Unstarted>>,
}

impl<'a> Finder<'a> {
    pub fn new(host: &'a Host, sessions: &'a [Session]) -> Finder<'a> {
        let mut by_logon: HashMap<LogonId, SameId> = HashMap::new();
        let mut sids: HashMap<String, Option<String>> = HashMap::new();
        let mut names = HashMap::new();
        let mut contested: HashMap<LogonId, Vec<usize>> = HashMap::new();
        let mut linked: HashMap<LogonId, Vec<usize>> = HashMap::new();
        let mut looked_up: HashMap<LogonId, Vec<usize>> = HashMap::new();
        for (index, s) in by_start(sessions) {
            if let Some(other) = s.linked.filter(|_| !s.failed) {
                linked.entry(other).or_default().push(index);
            }
            for logon in &s.looked_up {
                looked_up.entry(*logon).or_default().push(index);
            }
            for (logon, _) in &s.contested {
                contested.entry(*logon).or_default().push(index);
            }
            if let Some(key) = s.key.filter(|_| !s.failed) {
                let same = by_logon.entry(key.logon).or_default();
                match logon_end(s) {
                    None => same.open.push(index),
                    Some(end) => {
                        let latest = same.latest_end.last().map_or(end, |&last| last.max(end));
                        same.closed.push(index);
                        same.latest_end.push(latest);
                    }
                }
            }
            if !s.sid.is_empty() && !s.account.is_empty() {
                let user = split_account(&s.account).1.to_lowercase();
                names.insert(s.sid.to_uppercase(), user);
                let sid = Some(s.sid.to_uppercase());
                let known = sids.entry(s.account.to_lowercase());
                let known = known.or_insert_with(|| sid.clone());
                if *known != sid {
                    *known = None;
                }
            }
        }
        for (_, sid, name) in BUILT_IN_USERS {
            let name = account("NT AUTHORITY", name).to_lowercase();
            sids.insert(name, Some(sid.to_owned()));
        }
        let mut finder = Finder {
            host,
            sessions,
            by_logon,
            sids,
            names,
            halves: halves(sessions),
            linked,
            contested,
            looked_up,
            unstarted: HashMap::new(),
        };
        finder.unstarted = finder.find_unstarted();
        finder
    }

    fn find_unstarted(&self) -> HashMap<String, Vec<Unstarted>> {
        let own = Own::of(self.host);
        let mut all: HashMap<(u32, LogonId), Option<(String, Unstarted)>> = HashMap::new();
        for e in &self.host.events {
            let is_sysmon = e.event_id == 1 && e.channel.eq_ignore_ascii_case(SYSMON);
            if !is_sysmon && !e.channel.eq_ignore_ascii_case("Security") {
                continue;
            }
            let boot = || self.host.boots.at(e.time).index;
            let get = |name| clean(e.fields.get(name));
            if matches!(e.event_id, 4634 | 4647) {
                let logon = logon_id(e, "TargetLogonId");
                let known = logon.and_then(|logon| all.get_mut(&(boot(), logon))?.as_mut());
                if let Some((_, known)) = known.filter(|_| !e.recovered) {
                    known.end = known.end.max(Some(e.time));
                }
                continue;
            }
            let logon = match is_sysmon {
                true => logon_id(e, "LogonId"),
                false => logon_id(e, "SubjectLogonId").filter(|_| USES.contains(&e.event_id)),
            };
            let Some(logon) = logon.filter(|id| !BUILT_IN.contains(id)) else {
                continue;
            };
            let known = all.entry((boot(), logon)).or_insert_with(|| {
                let name = match is_sysmon {
                    true => get("User").to_owned(),
                    false => account(get("SubjectDomainName"), get("SubjectUserName")),
                };
                let sid = get("SubjectUserSid");
                let user = self.user(if sid.is_empty() { &name } else { sid });
                let is_lost = !user.is_empty() && self.is_lost(logon, usize::MAX, e.time);
                is_lost.then(|| {
                    let unstarted = Unstarted {
                        logon,
                        account: if name.is_empty() {
                            sid.to_owned()
                        } else {
                            name
                        },
                        boot: boot(),
                        first: e.time,
                        end: None,
                        from: None,
                    };
                    (user, unstarted)
                })
            });
            if let (Some((_, known)), 5140 | 5145) = (known, e.event_id) {
                let ip = address(get("IpAddress")).filter(|&ip| !own.is_address(ip, e.time));
                known.from = known.from.or(ip);
            }
        }
        let mut found: HashMap<String, Vec<Unstarted>> = HashMap::new();
        for (user, unstarted) in all.into_values().flatten() {
            found.entry(user).or_default().push(unstarted);
        }
        for known in found.values_mut() {
            known.sort_by_key(|of| (of.first, of.logon));
        }
        found
    }

    /// The logons of a user that were in use by then, or soon after, and whose
    /// start is not in the logs. The latest first.
    fn unstarted(&self, user: &str, at: DateTime<Utc>) -> Vec<&Unstarted> {
        let Some(known) = self.unstarted.get(user) else {
            return Vec::new();
        };
        let boot = self.host.boots.at(at).index;
        let begun = known.partition_point(|of| of.first.signed_duration_since(at) <= UNSEEN);
        let latest = known[..begun].iter().rev().take(COMPARED);
        latest.filter(|of| of.is_open(boot, at)).collect()
    }

    /// Those of everybody that came from another computer.
    fn unstarted_remote(&self, at: DateTime<Utc>) -> Vec<&Unstarted> {
        let mut all: Vec<&Unstarted> = self
            .unstarted
            .keys()
            .flat_map(|user| self.unstarted(user, at))
            .filter(|of| of.from.is_some())
            .collect();
        all.sort_by_key(|of| std::cmp::Reverse((of.first, of.logon)));
        all
    }

    /// Who a session is of and from where, as one of several.
    fn candidate(&self, session: usize) -> Candidate {
        let s = &self.sessions[session];
        let account = one_line(&s.account, NAME);
        let from = client(s.from_ip, None, &s.from_name);
        let from = match (from.is_empty(), s.is_remote()) {
            (false, _) => format!(" from {}", one_line(&from, NAME)),
            (true, true) => " from a computer that is not recorded".to_owned(),
            (true, false) => " on the host".to_owned(),
        };
        Candidate {
            who: format!("{account}{from}"),
            logon: s.key.map(|key| key.logon),
        }
    }

    /// The name of a user given by SID, in lower case and without its domain.
    pub fn name(&self, sid: &str) -> Option<&str> {
        self.names.get(sid).map(String::as_str)
    }

    /// Whether `session` stands for both halves of an elevated logon.
    pub fn is_half(&self, session: usize) -> bool {
        self.halves.contains_key(&session)
    }

    /// Whether the other half stands for both: the elevated one does, as only
    /// that one can install a service.
    fn yields(&self, session: usize) -> bool {
        let elevated = |i: usize| (self.sessions[i].elevated, std::cmp::Reverse(i));
        let other = self.halves.get(&session);
        other.is_some_and(|&other| elevated(other) > elevated(session))
    }

    /// When a session, with its other half, certainly ended.
    fn ended(&self, session: usize) -> Option<DateTime<Utc>> {
        let end = certain_end(&self.sessions[session])?;
        match self.halves.get(&session) {
            Some(&other) => Some(end.max(certain_end(&self.sessions[other])?)),
            None => Some(end),
        }
    }

    /// One form for a user that some records name and others give the SID of.
    /// "" for none.
    pub fn user(&self, sid_or_name: &str) -> String {
        if is_sid(sid_or_name) {
            return sid_or_name.to_uppercase();
        }
        let name = sid_or_name.to_lowercase();
        self.sids.get(&name).cloned().flatten().unwrap_or(name)
    }

    /// The session that had this logon ID at that time. `account` is the user
    /// the record names, or "".
    pub fn by_logon(&self, id: Option<LogonId>, account: &str, at: DateTime<Utc>) -> Found {
        let Some(id) = id else {
            return Found::none("the record gives no logon ID");
        };
        let mut found = self.session_of(id, account, at);
        if let Some(why) = self.contest_of(id, at) {
            found.basis += &format!("; {why}");
        }
        found
    }

    /// Whether nothing in the logs shows the start of a logon, nor that it is
    /// of another session than `of`.
    pub fn is_lost(&self, id: LogonId, of: usize, at: DateTime<Utc>) -> bool {
        let may_be =
            |&&i: &&usize| self.host.boots.same_boot(self.sessions[i].start, at) != SameBoot::No;
        let started = self.by_logon.get(&id).is_some_and(|same| {
            let mut all = same.open.iter().chain(&same.closed);
            all.any(|i| may_be(&i))
        });
        let halves = self.linked.get(&id).into_iter().flatten();
        let of_another = halves.filter(may_be).any(|&i| i != of);
        let mut looked_up = self.looked_up.get(&id).into_iter().flatten();
        let is_look_up = looked_up.any(|i| may_be(&i));
        !started && !is_look_up && !of_another && self.contest_of(id, at).is_none()
    }

    /// Why an SSH login that can be this logon's was not joined to it.
    fn contest_of(&self, id: LogonId, at: DateTime<Utc>) -> Option<&str> {
        let logins = self.contested.get(&id)?.iter().rev();
        let mut logins = logins.map(|&i| &self.sessions[i]);
        let s = logins.find(|s| {
            let begun = s.start.signed_duration_since(at) <= EARLY;
            begun && self.host.boots.same_boot(s.start, at) != SameBoot::No
        })?;
        let mut whys = s.contested.iter().filter(|(logon, _)| *logon == id);
        whys.next().map(|(_, why)| &**why)
    }

    fn session_of(&self, id: LogonId, account: &str, at: DateTime<Utc>) -> Found {
        let missing = || {
            let known = BUILT_IN_USERS.iter().find(|user| user.0 == id);
            let which = match known {
                Some((_, _, name)) => format!("runs as {name} by its logon ID"),
                None => format!("logon {:#x} by its ID", id.0),
            };
            // The record itself says which logon it was.
            Found {
                session: None,
                link: Link::Exact,
                basis: format!("{which}; the start of that logon is not in the logs"),
            }
        };
        let Some(same) = self.by_logon.get(&id) else {
            return missing();
        };
        let fits = if BUILT_IN.contains(&id) {
            self.of_boot(same, at)
        } else {
            self.fitting(same, account, at)
        };
        match self.choose(&fits, at) {
            Some(session) => self.same_id(session, at),
            None if !fits.is_empty() => Found::none(format!(
                "2 or more sessions with logon {:#x} fit, and which one cannot be told",
                id.0
            )),
            None if self.logged_off(same, at) => {
                Found::none(format!("logon {:#x} had logged off by then", id.0))
            }
            None => missing(),
        }
    }

    fn same_id(&self, session: usize, at: DateTime<Utc>) -> Found {
        let s = &self.sessions[session];
        let mut found = Found {
            session: Some(session),
            link: Link::Exact,
            basis: "same logon ID".to_owned(),
        };
        if let Some(by) = &s.key_by {
            found.link = by.link;
            found.basis += &format!("; {}", by.basis);
        }
        if self.host.boots.same_boot(s.start, at) != SameBoot::Yes {
            found.link = Link::TimeOnly;
            found.basis += ", but a restart in between cannot be ruled out";
        }
        if s.recovered {
            found.link = Link::TimeOnly;
            found.basis += ", from a recovered record";
        }
        found
    }

    /// A built-in session lasts as long as its boot, and its start is only
    /// that of the first record of it that is left.
    fn of_boot(&self, same: &SameId, at: DateTime<Utc>) -> Vec<usize> {
        let boot = self.host.boots.at(at).index;
        let of = |&i: &usize| self.sessions[i].key.map_or(0, |key| key.boot);
        let first = same.open.partition_point(|i| of(i) < boot);
        let found = same.open.get(first).filter(|i| of(i) == boot);
        found.copied().into_iter().collect()
    }

    /// Up to three from each list that had begun, or were about to, and are
    /// not known to have ended. Where a restart may lie in between, the ID can
    /// be another logon's, so the user must be the same.
    fn fitting(&self, same: &SameId, account: &str, at: DateTime<Utc>) -> Vec<usize> {
        let user = |account| split_account(account).1.to_lowercase();
        let named = user(account);
        let begun = |&i: &usize| self.sessions[i].start.signed_duration_since(at) <= EARLY;
        let in_boot = |i: &usize| {
            let s = &self.sessions[*i];
            match self.host.boots.same_boot(s.start, at) {
                SameBoot::Yes => true,
                SameBoot::No => false,
                SameBoot::Unknown => {
                    named.is_empty() || s.account.is_empty() || user(&s.account) == named
                }
            }
        };
        let open = &same.open[..same.open.partition_point(begun)];
        let latest = open.iter().rev().copied().take(COMPARED);
        let mut fits: Vec<usize> = latest.filter(in_boot).take(3).collect();

        let count = same.closed.partition_point(begun);
        let closed = same.closed[..count].iter().zip(&same.latest_end).rev();
        let ending = closed
            .take_while(|(_, &latest)| latest >= at)
            .map(|(&i, _)| i)
            .filter(|&i| logon_end(&self.sessions[i]).is_none_or(|end| end >= at))
            .filter(in_boot);
        fits.extend(ending.take(3));
        fits.sort_by_key(|&i| self.sessions[i].start);
        fits
    }

    /// The only one, or the one that all others had certainly ended for, or
    /// the one that was certainly still open while others were yet to begin.
    fn choose(&self, fits: &[usize], at: DateTime<Utc>) -> Option<usize> {
        let (&last, others) = fits.split_last()?;
        let end = |i: usize| logon_end(&self.sessions[i]);
        if others.iter().all(|&i| end(i).is_some_and(|end| end <= at)) {
            return Some(last);
        }
        let (&first, others) = fits.split_first()?;
        let open = end(first).is_some_and(|end| end > at);
        let to_come = others.iter().all(|&i| self.sessions[i].start > at);
        (open && to_come && self.sessions[first].start <= at).then_some(first)
    }

    fn logged_off(&self, same: &SameId, at: DateTime<Utc>) -> bool {
        let begun = same
            .closed
            .partition_point(|&i| self.sessions[i].start <= at);
        let last = begun.checked_sub(1).and_then(|i| same.closed.get(i));
        last.is_some_and(|&i| {
            self.host.boots.same_boot(self.sessions[i].start, at) == SameBoot::Yes
        })
    }
}

/// The sessions open, or about to be, at a time that only moves forward.
#[derive(Default)]
struct Group {
    /// Sorted by start.
    all: Vec<usize>,
    begun: usize,
    /// By certain end.
    open: BTreeSet<(DateTime<Utc>, usize)>,
    /// The same, by their place in `all`.
    begun_open: BTreeSet<(DateTime<Utc>, usize)>,
    boot: u32,
}

impl Group {
    fn at<'f>(&mut self, finder: &Finder, at: DateTime<Utc>) -> Open<'f> {
        let boots = &finder.host.boots;
        while let Some(&index) = self.all.get(self.begun) {
            let s = &finder.sessions[index];
            if s.start.signed_duration_since(at) > EARLY {
                break;
            }
            let end = finder.ended(index).unwrap_or(DateTime::<Utc>::MAX_UTC);
            self.open.insert((end, index));
            self.begun_open.insert((s.start, index));
            self.begun += 1;
        }
        while self.open.first().is_some_and(|&(end, _)| end < at) {
            if let Some((_, index)) = self.open.pop_first() {
                self.begun_open
                    .remove(&(finder.sessions[index].start, index));
            }
        }
        let boot = boots.at(at).index;
        if boot != self.boot {
            self.boot = boot;
            let is_of_boot =
                |&(_, i): &(_, usize)| boots.at(finder.sessions[i].start).index == boot;
            self.open.retain(is_of_boot);
            self.begun_open.retain(is_of_boot);
        }
        Open {
            count: self.open.len(),
            first: self.open.first().map(|&(_, session)| session),
            latest: self
                .begun_open
                .iter()
                .rev()
                .take(COMPARED)
                .copied()
                .collect(),
            unstarted: Vec::new(),
            endless: self
                .open
                .last()
                .is_some_and(|&(end, _)| end == DateTime::<Utc>::MAX_UTC),
        }
    }
}

/// Finds the session a record belongs to when it gives no logon ID, by who was
/// logged on. Ask in the order of time.
pub(super) struct Present<'a> {
    finder: &'a Finder<'a>,
    users: HashMap<String, Group>,
    remote: Group,
}

impl<'a> Present<'a> {
    pub fn new(finder: &'a Finder<'a>) -> Present<'a> {
        let mut users: HashMap<String, Group> = HashMap::new();
        let mut remote = Group::default();
        for (index, s) in by_start(finder.sessions).filter(|(_, s)| !s.failed) {
            if finder.yields(index) {
                continue;
            }
            if !s.is_double {
                let name = if s.sid.is_empty() { &s.account } else { &s.sid };
                let user = finder.user(name);
                users.entry(user).or_default().all.push(index);
            }
            if s.is_remote() {
                remote.all.push(index);
            }
        }
        Present {
            finder,
            users,
            remote,
        }
    }

    /// The only session of `user`, as [`Finder::user`] writes it.
    pub fn of_user(&mut self, user: &str, at: DateTime<Utc>) -> Found {
        if user.is_empty() {
            return Found::none("the record names no user");
        }
        // The computer's own account logs on over the network as SYSTEM, too.
        if let Some((id, _, name)) = BUILT_IN_USERS.iter().find(|(_, sid, _)| *sid == user) {
            let found = self.finder.by_logon(Some(*id), "", at);
            return match found.session {
                Some(_) => {
                    Found::by_time(found.session, "the only session of the same user open then")
                }
                None => Found::none(format!("runs as {name}; its logon is not in the logs")),
            };
        }
        let mut open = match self.users.get_mut(user) {
            Some(group) => group.at(self.finder, at),
            None => Open::default(),
        };
        // OpenSSH gives a name without its domain, which can be this user.
        let name = self.finder.name(user);
        let of_name = name.and_then(|name| self.users.get_mut(name));
        let of_name = of_name.map_or(Open::default(), |group| group.at(self.finder, at));
        let whose = if open.count == 0 && of_name.count == 1 {
            " of a user of that name"
        } else {
            " of the same user"
        };
        open.count += of_name.count;
        open.first = open.first.or(of_name.first);
        open.endless |= of_name.endless;
        open.latest.extend(of_name.latest);
        open.unstarted = self.finder.unstarted(user, at);
        if let Some(name) = name.filter(|name| *name != user) {
            open.unstarted.extend(self.finder.unstarted(name, at));
        }
        open.only(self.finder, "session", whose)
    }

    pub fn remote(&mut self, at: DateTime<Utc>) -> Found {
        let mut open = self.remote.at(self.finder, at);
        open.unstarted = self.finder.unstarted_remote(at);
        open.only(self.finder, "remote session", "")
    }
}

/// How many sessions of a group are open, and one of them.
#[derive(Default)]
struct Open<'a> {
    count: usize,
    first: Option<usize>,
    /// Those that began last, with their start.
    latest: Vec<(DateTime<Utc>, usize)>,
    /// The logons in use whose start is not in the logs. Each can be the one
    /// that is asked for as well.
    unstarted: Vec<&'a Unstarted>,
    /// Whether one of them is only not known to have ended.
    endless: bool,
}

impl Open<'_> {
    fn only(&self, finder: &Finder, what: &str, whose: &str) -> Found {
        let endless = self.endless || self.unstarted.iter().any(|of| of.end.is_none());
        match self.count + self.unstarted.len() {
            0 => Found::none(format!("no {what}{whose} is known to be open then")),
            1 if self.count == 0 => Found::none(format!(
                "no {what}{whose} is known to be open then, but a logon that was in use is {}",
                self.candidates(finder)
            )),
            1 => {
                let open = if endless {
                    "not known to have ended"
                } else {
                    "open then"
                };
                Found::by_time(self.first, format!("the only {what}{whose} {open}"))
            }
            n => {
                let open = if endless {
                    "are not known to have ended"
                } else {
                    "were open then"
                };
                Found::none(format!(
                    "{n} {what}s{whose} {open}, and which one cannot be told: one of {}",
                    self.candidates(finder)
                ))
            }
        }
    }

    /// Those that began last, as what is done over the network comes soon
    /// after the logon; an account from one computer is named once. That is an
    /// order, and says nothing of which it was.
    fn candidates(&self, finder: &Finder) -> String {
        let sessions = self.latest.iter();
        let sessions = sessions.map(|&(start, i)| (start, finder.candidate(i)));
        let unstarted = self.unstarted.iter().map(|of| (of.first, of.candidate()));
        let mut all: Vec<_> = sessions.chain(unstarted).collect();
        all.sort_by_key(|&(start, _)| std::cmp::Reverse(start));
        let mut named: Vec<(Candidate, usize)> = Vec::new();
        for (_, candidate) in all {
            match named
                .iter_mut()
                .find(|(known, _)| known.who.to_lowercase() == candidate.who.to_lowercase())
            {
                Some((_, count)) => *count += 1,
                None => named.push((candidate, 1)),
            }
        }
        named.truncate(CANDIDATES);
        let shown: usize = named.iter().map(|(_, count)| count).sum();
        let texts = named.into_iter().map(|(candidate, count)| {
            let Candidate { who, logon } = candidate;
            match (count, logon) {
                (1, Some(logon)) => format!("{who} (logon {:#x})", logon.0),
                (1, None) => who,
                (n, _) => format!("{who} ({n} sessions)"),
            }
        });
        let mut texts: Vec<String> = texts.collect();
        let more = (self.count + self.unstarted.len()).saturating_sub(shown);
        if more > 0 {
            texts.push(format!("+{more} more"));
        }
        texts.join(", ")
    }
}

/// A session that can be meant, with its account and from where.
struct Candidate {
    who: String,
    logon: Option<LogonId>,
}

pub(crate) fn is_sid(text: &str) -> bool {
    text.get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case("S-1-"))
}

/// The SID of a built-in logon ID.
pub(super) fn built_in_sid(id: Option<LogonId>) -> Option<&'static str> {
    let mut users = BUILT_IN_USERS.iter();
    users.find(|user| Some(user.0) == id).map(|user| user.1)
}

/// The name of a built-in user, as [`Finder::user`] writes it.
pub(super) fn built_in_user(user: &str) -> Option<&'static str> {
    let mut users = BUILT_IN_USERS.iter();
    users.find(|(_, sid, _)| *sid == user).map(|user| user.2)
}

pub(super) fn built_in_name(id: LogonId) -> &'static str {
    let mut users = BUILT_IN_USERS.iter();
    users.find(|user| user.0 == id).map_or("", |user| user.2)
}

/// The pairs of sessions that name each other as one elevated logon.
fn halves(sessions: &[Session]) -> HashMap<usize, usize> {
    let linked = |(index, s)| {
        let s: &Session = s;
        Some((index, s, s.key?, s.linked?))
    };
    let linked: Vec<_> = sessions.iter().enumerate().filter_map(linked).collect();
    let by_id: HashMap<_, _> = linked
        .iter()
        .map(|&(index, _, key, other)| ((key.boot, key.logon, other), index))
        .collect();
    let pair = |&(index, s, key, other): &(usize, &Session, SessionKey, LogonId)| {
        let &half = by_id.get(&(key.boot, other, key.logon))?;
        let apart = sessions[half].start.signed_duration_since(s.start).abs();
        (half != index && apart <= EARLY).then_some((index, half))
    };
    linked.iter().filter_map(pair).collect()
}

fn certain_end(s: &Session) -> Option<DateTime<Utc>> {
    s.end.filter(|_| s.end_certain)
}

/// When the logon of a session certainly ended. The end of its connection is
/// not that: what it left running can go on.
fn logon_end(s: &Session) -> Option<DateTime<Utc>> {
    certain_end(s).filter(|_| s.key_by.is_none())
}

fn by_start(sessions: &[Session]) -> impl Iterator<Item = (usize, &Session)> {
    let mut order: Vec<_> = sessions.iter().enumerate().collect();
    order.sort_by_key(|(_, s)| s.start);
    order.into_iter()
}
