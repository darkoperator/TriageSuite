//! The sessions and processes on the lead that a connection came from.

use super::client::DESKTOP;
use super::merge::GAP;
use super::names::{Names, Who};
use super::part::{Cause, Doubt, Origin, Whose};
use crate::session::{clean, is_sshd, logon_id, record_id, split_account, BUILT_IN};
use crate::{Action, ActionKind, Host, Link, LogonId, Method, RawEvent, SameBoot, Session};
use chrono::{DateTime, TimeDelta, Utc};
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use triage_core::timestamp::dt_to_iso8601;

/// A process can act this long before the 4624 of its logon, or before its own
/// record, is written.
const EARLY: TimeDelta = TimeDelta::seconds(2);
/// A 4672 can come this long before the 4624 of its logon.
const PRIVILEGES: TimeDelta = TimeDelta::seconds(5);
/// Of the sessions with one logon ID, how many are compared.
const COMPARED: usize = 64;
/// A 4647 is the start of a logoff. Without the 4634 of its end, the logon is
/// taken to be open this long after.
const LOGOFF: TimeDelta = TimeDelta::seconds(30);
pub(super) const DURING_LOGOFF: &str = "during its logoff";
/// Of the logons that a connection can be of, how many are listed.
pub(super) const LISTED: usize = 32;
/// The Security log of a boot starts this soon after it.
const STARTING: TimeDelta = TimeDelta::minutes(2);
/// Said of how many there were.
pub(super) const SEVERAL: &str =
    "sessions of that account were open on the lead, and which one cannot be told";
const NEW_CREDENTIALS: &str = "new credentials for this account (logon type 9)";
/// Said of a lead that is an address without a name.
const SHARED_ADDRESS: &str = "the lead is an uncollected address, which several \
                                         computers can share (gateway, VPN, NAT)";

/// Who was logged on from each instant on.
type Timeline = Vec<(DateTime<Utc>, Open)>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Open {
    Nobody,
    /// Only logons over the network, which bring no credentials to go on with.
    Network,
    One(usize),
    /// The latest [`LISTED`] by their start, and how many there are.
    Several(Vec<usize>, usize),
}

/// A logon that connections can come from.
struct Candidate {
    origin: Origin,
    /// The account it is on other computers.
    who: Who,
    /// `None`: before the log, or the boot, starts.
    from: Option<DateTime<Utc>>,
    /// When a record first shows it.
    first: DateTime<Utc>,
    /// Its last instant.
    to: Option<DateTime<Utc>>,
    /// When its logoff was asked for.
    leaving: Option<DateTime<Utc>>,
    network: bool,
    logon_type: Option<u32>,
    basis: String,
}

/// Who of some candidates was logged on, and from when on.
fn timeline(all: &[Candidate], of: impl Iterator<Item = usize>) -> Timeline {
    let mut changes = Vec::new();
    for index in of {
        let candidate = &all[index];
        let from = candidate.from.unwrap_or(DateTime::<Utc>::MIN_UTC);
        changes.push((from, true, index));
        if let Some(end) = candidate.to.filter(|&end| end >= from) {
            // It is open through its last instant.
            let after = end.checked_add_signed(TimeDelta::nanoseconds(1));
            changes.push((after.unwrap_or(end), false, index));
        }
    }
    changes.sort_unstable();
    let (mut open, mut network) = (BTreeSet::new(), HashSet::new());
    let mut timeline = Timeline::new();
    for (time, starts, index) in changes {
        let place = (all[index].from, index);
        match (all[index].network, starts) {
            (true, true) => network.insert(index),
            (true, false) => network.remove(&index),
            (false, true) => open.insert(place),
            (false, false) => open.remove(&place),
        };
        let now = match (open.len(), open.first()) {
            (1, Some(&(_, one))) => Open::One(one),
            (0, _) | (_, None) if network.is_empty() => Open::Nobody,
            (0, _) | (_, None) => Open::Network,
            (count, _) => {
                let latest = open.iter().rev().take(LISTED).map(|&(_, index)| index);
                Open::Several(latest.collect(), count)
            }
        };
        match timeline.last_mut() {
            Some(last) if last.0 == time => last.1 = now,
            _ => timeline.push((time, now)),
        }
    }
    timeline
}

fn open_at(timeline: &Timeline, at: DateTime<Utc>) -> &Open {
    let open = step_at(timeline, at).and_then(|i| timeline.get(i));
    open.map_or(&Open::Nobody, |(_, open)| open)
}

/// The last change of a timeline by then.
fn step_at(timeline: &Timeline, at: DateTime<Utc>) -> Option<usize> {
    let passed = timeline.partition_point(|&(from, _)| from <= at);
    passed.checked_sub(1)
}

/// What the lead's Security log covers.
struct Covered {
    first: DateTime<Utc>,
    /// `None` when only its wanted records are known.
    last: Option<DateTime<Utc>>,
    damaged: bool,
}

impl Covered {
    fn of(host: &Host) -> Option<Covered> {
        let logs = || {
            let logs = host.coverage.iter();
            logs.filter(|c| c.channel.eq_ignore_ascii_case("Security"))
        };
        let live = security(host).filter(|e| !e.recovered).map(|e| e.time);
        let first = logs().filter_map(|c| c.first).chain(live).min()?;
        Some(Covered {
            first,
            last: logs().filter_map(|c| c.last).max(),
            damaged: logs().any(|c| {
                let lost = c.skipped.chunks_skipped > 0 || c.skipped.records_skipped > 0;
                lost || c.error.is_some() || c.skipped.stopped.is_some()
            }),
        })
    }
}

/// The logoffs and the boots of the lead.
#[derive(Default)]
struct Logoffs {
    /// The 4647 of each logon ID, in time.
    asked: HashMap<LogonId, Vec<DateTime<Utc>>>,
    done: HashSet<(LogonId, DateTime<Utc>)>,
    /// The first record of each boot.
    boots: Vec<(u32, DateTime<Utc>)>,
}

impl Logoffs {
    fn of(host: &Host) -> Logoffs {
        let mut found = Logoffs::default();
        for e in &host.events {
            let boot = host.boots.at(e.time).index;
            if found.boots.last().is_none_or(|&(last, _)| last < boot) {
                found.boots.push((boot, e.time));
            }
        }
        for e in security(host).filter(|e| matches!(e.event_id, 4634 | 4647)) {
            let Some(id) = logon_id(e, "TargetLogonId") else {
                continue;
            };
            if e.event_id == 4647 {
                found.asked.entry(id).or_default().push(e.time);
            } else {
                found.done.insert((id, e.time));
            }
        }
        found
    }

    /// The first record after the boot that a time is in.
    fn next_boot(&self, at: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let next = self.boots.partition_point(|&(_, first)| first <= at);
        self.boots.get(next).map(|&(_, first)| first)
    }

    /// How long a logon is open whose logoff was asked for, with no record of
    /// its end.
    fn after(&self, asked: DateTime<Utc>) -> DateTime<Utc> {
        let end = asked.checked_add_signed(LOGOFF).unwrap_or(asked);
        self.next_boot(asked).map_or(end, |boot| end.min(boot))
    }

    /// When a session's logoff was asked for, and its last instant.
    fn of_session(&self, s: &Session) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
        let (Some(key), Some(end)) = (s.key, s.end) else {
            return (None, s.end);
        };
        let asked = self.asked.get(&key.logon).and_then(|asked| {
            let before = asked.partition_point(|&at| at <= end).checked_sub(1)?;
            asked.get(before).copied().filter(|&at| at >= s.start)
        });
        let is_lone = asked == Some(end) && !self.done.contains(&(key.logon, end));
        (asked, Some(if is_lone { self.after(end) } else { end }))
    }
}

fn security(host: &Host) -> impl Iterator<Item = &RawEvent> {
    let events = host.events.iter();
    events.filter(|e| e.channel.eq_ignore_ascii_case("Security"))
}

pub(super) struct OnLead<'a> {
    /// The lead, when it was collected.
    host: Option<&'a Host>,
    covered: Option<Covered>,
    names: &'a Names<'a>,
    sessions: Vec<&'a Session>,
    logoffs: Logoffs,
    by_id: HashMap<&'a str, usize>,
    by_logon: HashMap<LogonId, Vec<usize>>,
    candidates: Vec<Candidate>,
    /// How many of them are of a known account. The others are in `for_anyone`.
    of_accounts: usize,
    /// The earlier logons with new credentials for an account that is not
    /// known.
    for_anyone: Timeline,
    by_origin: HashMap<Origin, usize>,
    /// The elevated half of a logon by the other, which is no candidate.
    halves: HashMap<Origin, Origin>,
    /// The accounts of Windows and of its services, as this lead calls them.
    services: HashMap<(String, String), Service>,
    by_user: HashMap<String, Vec<usize>>,
    actions: Vec<&'a Action>,
    by_pid: HashMap<u32, Vec<usize>>,
    /// By the file and the number of each record a process rests on.
    by_record: HashMap<(&'a str, u64), usize>,
    timelines: RefCell<HashMap<(String, String), Timeline>>,
}

/// What a service runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Service {
    /// SYSTEM and the like, one logon for much of Windows, which acts for
    /// anyone.
    Windows,
    /// An account made for the service, or for a pool of the web server.
    Virtual,
}

impl Service {
    pub fn of_sid(sid: &str) -> Option<Service> {
        let is_virtual = ["S-1-5-80-", "S-1-5-82-"];
        match sid {
            "S-1-5-18" | "S-1-5-19" | "S-1-5-20" => Some(Service::Windows),
            sid if is_virtual.iter().any(|of| sid.starts_with(of)) => Some(Service::Virtual),
            _ => None,
        }
    }
}

/// What a process is known to be when a record names it.
pub(super) enum Running<'a> {
    /// The process, and whether that is certain.
    Is(&'a Action, bool),
    NotLogged,
}

impl<'a> OnLead<'a> {
    /// `sessions` and `actions` are those of every host.
    pub fn new(
        names: &'a Names<'a>,
        hosts: &'a [Host],
        sessions: &'a [Session],
        actions: &'a [Action],
    ) -> OnLead<'a> {
        let own = sessions.iter().filter(|s| names.is_lead(&s.host));
        let looked_up: HashSet<LogonId> = own.flat_map(|s| s.looked_up.iter().copied()).collect();
        let mut sessions: Vec<&Session> = sessions
            .iter()
            .filter(|s| names.is_lead(&s.host) && !s.failed)
            .collect();
        sessions.sort_by_key(|s| s.start);
        let mut by_logon: HashMap<LogonId, Vec<usize>> = HashMap::new();
        for (index, s) in sessions.iter().enumerate() {
            if let Some(key) = s.key {
                by_logon.entry(key.logon).or_default().push(index);
            }
        }
        let mut actions: Vec<&Action> = actions
            .iter()
            .filter(|a| a.kind == ActionKind::Process && names.is_lead(&a.host))
            .collect();
        actions.sort_by_key(|a| a.time);
        let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut by_record = HashMap::new();
        for (index, action) in actions.iter().enumerate() {
            if let Some(pid) = action.pid {
                by_pid.entry(pid).or_default().push(index);
            }
            for source in &action.sources {
                if let Some(record) = source.record_id {
                    by_record.insert((source.file.as_str(), record), index);
                }
            }
        }
        let host = hosts.iter().find(|h| names.is_lead(&h.name));
        let logoffs = host.map(Logoffs::of).unwrap_or_default();
        let halves = halves(&sessions, &by_logon);
        let mut candidates = known(names, (host, &logoffs), &sessions, &halves);
        let earlier =
            host.map(|host| earlier(names, (host, &logoffs), &sessions, &by_logon, looked_up));
        let (more, for_anyone) = earlier.unwrap_or_default();
        let doubles = doubles(names, &sessions, &more);
        candidates.retain(|c| !doubles.contains(&c.origin));
        candidates.extend(more);
        let of_accounts = candidates.len();
        candidates.extend(for_anyone);
        let for_anyone = timeline(&candidates, of_accounts..candidates.len());
        let origins = candidates.iter().map(|c| c.origin.clone());
        let by_origin = origins.zip(0..).collect();
        let service = |s: &&Session| {
            let is_windows = s.key.is_some_and(|key| BUILT_IN.contains(&key.logon));
            let service = is_windows.then_some(Service::Windows);
            let who = names.who(&s.account)?;
            Some(((who.domain, who.user), service.or(Service::of_sid(&s.sid))?))
        };
        let services = sessions.iter().filter_map(service).collect();
        let mut by_user: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, candidate) in candidates.iter().enumerate().take(of_accounts) {
            let user = candidate.who.user.clone();
            by_user.entry(user).or_default().push(index);
        }
        let half = |(&half, &whole): (&usize, &usize)| {
            (Origin::of(sessions[half]), Origin::of(sessions[whole]))
        };
        let halves = halves.iter().map(half).collect();
        OnLead {
            host,
            of_accounts,
            halves,
            covered: host.and_then(Covered::of),
            names,
            by_id: (0..)
                .zip(&sessions)
                .map(|(i, s)| (s.id.as_str(), i))
                .collect(),
            sessions,
            logoffs,
            by_logon,
            candidates,
            for_anyone,
            by_origin,
            services,
            by_user,
            actions,
            by_pid,
            by_record,
            timelines: RefCell::default(),
        }
    }

    /// Why the lead's Security log says nothing of a time.
    pub fn not_covered(&self, at: DateTime<Utc>) -> Option<String> {
        self.host?;
        let Some(covered) = &self.covered else {
            return Some("the lead's Security log was not collected".to_owned());
        };
        if at < covered.first {
            let first = dt_to_iso8601(covered.first);
            return Some(format!("the lead's Security log starts later ({first})"));
        }
        let last = covered.last?;
        // The clocks of two hosts can differ that much.
        (at.signed_duration_since(last) > GAP).then(|| {
            let last = dt_to_iso8601(last);
            format!("the lead's Security log ends earlier ({last})")
        })
    }

    /// The session with a logon ID, which a record of `user` gives.
    pub fn by_logon(&self, id: LogonId, user: Option<&Who>, at: DateTime<Utc>) -> Cause {
        if BUILT_IN.contains(&id) && self.host.is_some() {
            return Cause::None(format!(
                "logon {:#x} is of the system, which can act for any user",
                id.0
            ));
        }
        self.by_subject(id, user, at)
    }

    /// The session that gave credentials, by the logon ID in its 4648. That
    /// proves it for those of the system too.
    pub fn by_subject(&self, id: LogonId, user: Option<&Who>, at: DateTime<Utc>) -> Cause {
        let Some(host) = self.host else {
            return Cause::None(self.not_collected());
        };
        let text = format!("{:#x}", id.0);
        // Records call SYSTEM by its name, or by the computer's.
        let user = user.filter(|_| !BUILT_IN.contains(&id));
        let same = self.by_logon.get(&id).map_or(&[][..], Vec::as_slice);
        let begun = |&i: &usize| self.sessions[i].start.signed_duration_since(at) <= EARLY;
        let begun = &same[..same.partition_point(begun)];
        let agrees = |s: &Session| {
            let known = split_account(&s.account).1.to_lowercase();
            known.is_empty() || user.is_none_or(|user| user.user == known)
        };
        let fits = begun.iter().rev().take(COMPARED).filter(|&&i| {
            let s = self.sessions[i];
            let end = || self.logoffs.of_session(s).1;
            let ended = s.end_certain && end().is_some_and(|end| end < at);
            !ended && agrees(s) && host.boots.same_boot(s.start, at) != SameBoot::No
        });
        match fits.collect::<Vec<_>>()[..] {
            [] => Cause::Exact(Origin::Logon {
                boot: host.boots.at(at).index,
                logon: id,
            }),
            [&one] => {
                let s = self.sessions[one];
                let sure = host.boots.same_boot(s.start, at) == SameBoot::Yes;
                let by_time = |basis: &str| Cause::ByTime(Origin::of(s), basis.to_owned());
                match (sure, s.recovered) {
                    (true, false) => Cause::Exact(Origin::of(s)),
                    (_, true) => by_time("session: same logon ID, from a recovered record"),
                    (false, _) => by_time(
                        "session: same logon ID, but a restart in between cannot be ruled out",
                    ),
                }
            }
            [&one, ..] => Cause::Unclear(Doubt {
                why: format!(
                    "2 or more sessions with logon {text} fit, and which one cannot be told"
                ),
                may_be: vec![Origin::of(self.sessions[one])],
                open: Vec::new(),
                own: true,
            }),
        }
    }

    fn not_collected(&self) -> String {
        match self.names.address {
            Some(_) => SHARED_ADDRESS.to_owned(),
            None => "the lead's logs were not collected".to_owned(),
        }
    }

    /// What every edge of this lead has to say.
    pub fn caveat(&self) -> Option<&'static str> {
        self.names.address.map(|_| SHARED_ADDRESS)
    }

    /// The only logon that an account's connections can come from.
    pub fn by_account(&self, who: &Who, at: DateTime<Utc>) -> Cause {
        let cause = self.of_account(who, at);
        let one = match open_at(&self.for_anyone, at) {
            Open::Nobody | Open::Network => return cause,
            Open::One(one) => Some(one),
            Open::Several(latest, _) => latest.last(),
        };
        let mut doubt = Doubt {
            why: one.map_or(String::new(), |&one| self.candidates[one].basis.clone()),
            open: vec![(None, at)],
            ..Doubt::default()
        };
        match cause {
            Cause::ByTime(..) => doubt.open.push((whose(who), at)),
            Cause::None(_) => {}
            Cause::Unclear(known) if !known.open.is_empty() => {
                doubt.why = known.why;
                doubt.open.extend(known.open);
            }
            cause => return cause,
        }
        Cause::Unclear(doubt)
    }

    /// Reads who of an account was logged on from each instant on.
    fn on_timeline<T>(&self, whose: &Whose, read: impl FnOnce(&Timeline) -> T) -> T {
        let Some((user, domain)) = whose else {
            return read(&self.for_anyone);
        };
        let mut timelines = self.timelines.borrow_mut();
        let key = (user.clone(), domain.clone());
        let timeline = timelines
            .entry(key)
            .or_insert_with(|| timeline(&self.candidates, self.of(whose)));
        read(timeline)
    }

    /// The candidates of an account.
    fn of<'s>(&'s self, whose: &'s Whose) -> impl Iterator<Item = usize> + 's {
        let anyone = match whose {
            Some(_) => 0..0,
            None => self.of_accounts..self.candidates.len(),
        };
        let own = whose.iter().flat_map(move |(user, domain)| {
            let same = self.by_user.get(user).into_iter().flatten().copied();
            same.filter(move |&i| self.candidates[i].who.may_be_of(domain))
        });
        own.chain(anyone)
    }

    fn is_of(&self, candidate: usize, whose: &Whose) -> bool {
        let who = &self.candidates[candidate].who;
        match whose {
            Some((user, domain)) => {
                candidate < self.of_accounts && who.user == *user && who.may_be_of(domain)
            }
            None => candidate >= self.of_accounts,
        }
    }

    /// The logons that an edge from `first` on can be of, and how many there
    /// are: `own` have a record of it, `timed` fit by a time, and all of the
    /// accounts in `open` were logged on then. Those with a record are first,
    /// and then the latest that began before the edge.
    pub fn can_be<'s>(
        &'s self,
        own: &BTreeSet<&'s Origin>,
        timed: &BTreeSet<&'s Origin>,
        open: &BTreeMap<&Whose, BTreeSet<DateTime<Utc>>>,
        first: DateTime<Utc>,
    ) -> (Vec<&'s Origin>, usize) {
        let began = |i: usize| self.candidates[i].from.is_none_or(|from| from <= first);
        // Nearly always nobody came or went during an edge.
        let still = match open.iter().next() {
            Some((&whose, at)) if open.len() == 1 => self.on_timeline(whose, |timeline| {
                let steps = [at.first(), at.last()];
                let [Some(&a), Some(&b)] = steps else {
                    return None;
                };
                match timeline.get(step_at(timeline, a)?)? {
                    _ if step_at(timeline, a) != step_at(timeline, b) => None,
                    (_, Open::Several(latest, count)) if latest.iter().all(|&i| began(i)) => {
                        Some((latest.clone(), *count))
                    }
                    _ => None,
                }
            }),
            _ => None,
        };
        let was_open = |i: usize, at: &BTreeSet<DateTime<Utc>>| {
            let one = &self.candidates[i];
            let from = one.from.unwrap_or(DateTime::<Utc>::MIN_UTC);
            let next = at.range(from..).next();
            !one.network && next.is_some_and(|&next| one.to.is_none_or(|to| next <= to))
        };
        let (found, mut count) = still.unwrap_or_else(|| {
            let all = open
                .iter()
                .flat_map(|(whose, at)| self.of(whose).filter(|&i| was_open(i, at)));
            let all: BTreeSet<usize> = all.collect();
            let count = all.len();
            (all.into_iter().collect(), count)
        });
        // A record can be of a logon that is not among those.
        let is_among = |origin: &Origin| {
            let known = self.by_origin.get(origin);
            known.is_some_and(|&i| {
                let mut open = open.iter();
                open.any(|(whose, at)| was_open(i, at) && self.is_of(i, whose))
            })
        };
        let (own, timed) = (
            self.logons(own.iter().copied()),
            self.logons(timed.iter().copied()),
        );
        let named: BTreeSet<&Origin> = own.keys().chain(timed.keys()).copied().collect();
        count += named.iter().filter(|origin| !is_among(origin)).count();
        let found = found.iter().map(|&i| &self.candidates[i].origin);
        let all: BTreeSet<&Origin> = named.into_iter().chain(found).collect();
        let place = |whole: &&'s Origin| {
            let start = match whole {
                Origin::Session(id) => self.by_id.get(id.as_str()),
                Origin::Logon { .. } => None,
            };
            let start = start.map(|&i| self.sessions[i].start);
            let is_later = start.is_some_and(|start| start > first);
            (!own.contains_key(whole), is_later, Reverse(start), *whole)
        };
        let mut all: Vec<_> = all.iter().map(place).collect();
        all.sort_unstable();
        all.truncate(LISTED);
        let all = all.into_iter().map(|(.., whole)| whole);
        // The half that has the record.
        let all = all.map(|whole| own.get(whole).copied().unwrap_or(whole));
        (all.collect(), count)
    }

    /// The elevated half of a logon with two, else the logon itself.
    pub fn whole<'s>(&'s self, origin: &'s Origin) -> &'s Origin {
        self.halves.get(origin).unwrap_or(origin)
    }

    /// Whole logons, each with the half to name: the only one that is given,
    /// else the elevated one.
    pub fn logons<'s>(
        &'s self,
        origins: impl Iterator<Item = &'s Origin>,
    ) -> BTreeMap<&'s Origin, &'s Origin> {
        let mut logons = BTreeMap::new();
        for origin in origins {
            let whole = self.whole(origin);
            let half = logons.entry(whole).or_insert(origin);
            if *half != origin {
                *half = whole;
            }
        }
        logons
    }

    /// The other half of an elevated logon.
    pub fn other_half(&self, origin: &Origin) -> Option<LogonId> {
        let Origin::Session(id) = origin else {
            return None;
        };
        let linked = self.sessions[*self.by_id.get(id.as_str())?].linked?;
        let mut same = self.by_logon.get(&linked)?.iter();
        let whole = self.whole(origin);
        let is_half = |&&i: &&usize| self.whole(&Origin::of(self.sessions[i])) == whole;
        same.find(is_half).map(|_| linked)
    }

    /// The only logon of an account that is open, as far as the log gives
    /// their accounts.
    pub fn of_account(&self, who: &Who, at: DateTime<Utc>) -> Cause {
        if self.host.is_none() {
            return Cause::None(self.not_collected());
        }
        if let Some(why) = self.not_covered(at) {
            return Doubt::of(why);
        }
        let whose = whose(who);
        let (open, is_empty) = self.on_timeline(&whose, |timeline| {
            (open_at(timeline, at).clone(), timeline.is_empty())
        });
        match open {
            Open::Nobody if self.covered.as_ref().is_some_and(|c| c.damaged) => Doubt::of(
                "the lead's Security log is damaged, and what is left shows no session of that \
                 account then",
            ),
            Open::Nobody if is_empty => {
                Cause::None("no session of that account was open on the lead".to_owned())
            }
            Open::Nobody => Cause::None(
                "the sessions of that account that the lead logged are of other times".to_owned(),
            ),
            Open::Network => {
                Cause::None("only network logons of that account were open".to_owned())
            }
            Open::One(one) => {
                let one = &self.candidates[one];
                let mut basis = one.basis.clone();
                if matches!(one.origin, Origin::Session(_)) && self.starts_late(at) {
                    basis = format!("{basis}, as far as the log shows");
                }
                if one.leaving.is_some_and(|asked| asked < at) {
                    basis = format!("{basis}, {DURING_LOGOFF}");
                }
                Cause::ByTime(one.origin.clone(), basis)
            }
            Open::Several(..) => Cause::Unclear(Doubt {
                why: SEVERAL.to_owned(),
                open: vec![(whose, at)],
                ..Doubt::default()
            }),
        }
    }

    /// Whether logons of the boot that a time is in can be missing, because the
    /// Security log starts later.
    fn starts_late(&self, at: DateTime<Utc>) -> bool {
        let (Some(host), Some(covered)) = (self.host, &self.covered) else {
            return false;
        };
        let boot = host.boots.at(at).index;
        let boots = self.logoffs.boots.iter();
        let mut begun = boots.filter(|&&(index, _)| index == boot && index > 0);
        begun
            .next()
            .is_none_or(|&(_, begun)| covered.first.signed_duration_since(begun) > STARTING)
    }

    /// The service that runs under an account, which can act for any user.
    pub fn service(&self, who: &Who) -> Option<Service> {
        if matches!(who.domain.as_str(), "nt service" | "iis apppool") {
            return Some(Service::Virtual);
        }
        if self.names.is_own(who) {
            return Some(Service::Windows);
        }
        let key = (who.domain.clone(), who.user.clone());
        self.services.get(&key).copied()
    }

    /// Whether a logon is one that Windows starts a service in, or one of its
    /// own.
    pub fn is_services(&self, origin: &Origin) -> bool {
        let id = self.describe(origin).0;
        if id.is_some_and(|id| matches!(id.0, 0x3e4 | 0x3e5 | 0x3e7)) {
            return true;
        }
        let logon_type = match origin {
            Origin::Session(id) => {
                let session = self.by_id.get(id.as_str()).map(|&i| self.sessions[i]);
                session.and_then(|s| s.logon_type)
            }
            Origin::Logon { .. } => {
                let known = self.by_origin.get(origin).map(|&i| &self.candidates[i]);
                known.and_then(|known| known.logon_type)
            }
        };
        logon_type == Some(5)
    }

    /// Whether an account is the lead itself on other computers.
    pub fn is_own(&self, who: &Who) -> bool {
        self.names.is_own(who)
    }

    /// The ID of a logon, and in words with its start and its type.
    pub fn describe(&self, origin: &Origin) -> (Option<LogonId>, String) {
        let kind = |kind: Option<u32>| kind.map(|kind| format!("type {kind}, "));
        match origin {
            Origin::Session(id) => {
                let s = self.by_id.get(id.as_str()).map(|&i| self.sessions[i]);
                let Some((s, key)) = s.and_then(|s| Some((s, s.key?))) else {
                    return (None, format!("a session without a logon ID ({id})"));
                };
                let (from, kind) = (dt_to_iso8601(s.start), kind(s.logon_type));
                let text = format!(
                    "logon {:#x} ({}from {from})",
                    key.logon.0,
                    kind.unwrap_or_default()
                );
                (Some(key.logon), text)
            }
            Origin::Logon { logon, .. } => {
                let known = self.by_origin.get(origin).map(|&i| &self.candidates[i]);
                let logon_type = known.and_then(|known| known.logon_type);
                let lost = match logon_type {
                    Some(9) => "its start and its account on other computers are",
                    _ => "its start is",
                };
                let kind = kind(logon_type).unwrap_or_default();
                let text = format!("logon {:#x} ({kind}{lost} not in the log)", logon.0);
                (Some(*logon), text)
            }
        }
    }

    /// The account that what a session runs is on other computers, when it was
    /// given new credentials.
    pub fn new_credentials(&self, cause: &Cause) -> Option<Who> {
        let (Cause::Exact(Origin::Session(id))
        | Cause::ByRecord(Origin::Session(id), _)
        | Cause::ByTime(Origin::Session(id), _)) = cause
        else {
            return None;
        };
        let s = self.sessions[*self.by_id.get(id.as_str())?];
        self.names.who(outbound(s)?)
    }

    /// The process that a record of its start is about.
    pub fn started(&self, file: &str, record: u64) -> Option<&'a Action> {
        Some(self.actions[*self.by_record.get(&(file, record))?])
    }

    /// The last process with an ID that had started by then. `image` is "" and
    /// `user` is `None` where the record does not give them.
    pub fn running(
        &self,
        pid: u32,
        (image, user): (&str, Option<&Who>),
        at: DateTime<Utc>,
    ) -> Running<'a> {
        let (Some(host), Some(same)) = (self.host, self.by_pid.get(&pid)) else {
            return Running::NotLogged;
        };
        let started = |&i: &usize| self.actions[i].time.signed_duration_since(at) <= EARLY;
        let last = same.partition_point(started).checked_sub(1);
        let Some(&last) = last.and_then(|last| same.get(last)) else {
            return Running::NotLogged;
        };
        let action = self.actions[last];
        // One log keeps the blanks at the end of a name, and another may not.
        let name = |path: &str| {
            let name = path.rsplit('\\').next().unwrap_or(path);
            name.trim_end().to_lowercase()
        };
        let other_image = !image.is_empty() && name(image) != name(&action.image);
        let ran_by = self
            .names
            .who(&action.account)
            .map(|who| who.at(action.time));
        let other_user = user.zip(ran_by).is_some_and(|(a, b)| a.user != b.user);
        match host.boots.same_boot(action.time, at) {
            _ if other_image || other_user => Running::NotLogged,
            SameBoot::No => Running::NotLogged,
            same => Running::Is(action, same == SameBoot::Yes),
        }
    }

    /// The session a process ran in. `sure` is whether it is that process.
    /// That of a service can be the one that installed it: see `of_service`.
    /// One that has its session from its parent is named by its own logon, as
    /// the other records of that logon are.
    pub fn of_process(&self, action: &Action, sure: bool) -> Cause {
        let session = action.session.as_ref().filter(|_| !action.followed);
        self.of_session(action, session, sure)
    }

    /// The service's own logon.
    pub fn of_service(&self, action: &Action, sure: bool) -> Cause {
        self.of_session(action, None, sure)
    }

    fn of_session(&self, action: &Action, session: Option<&String>, sure: bool) -> Cause {
        let not_known = || {
            Cause::None(format!(
                "the session of the process that connected is not known: {}",
                action.basis
            ))
        };
        let cause = match (session, action.logon) {
            (_, Some(id)) if BUILT_IN.contains(&id) => return self.by_logon(id, None, action.time),
            (Some(session), _) if action.link == Link::Exact => {
                Cause::Exact(Origin::Session(session.clone()))
            }
            (Some(session), _) => {
                Cause::ByTime(Origin::Session(session.clone()), action.basis.clone())
            }
            // Its logon has no start in the log.
            (None, Some(id)) => {
                let user = self
                    .names
                    .who(&action.account)
                    .map(|who| who.at(action.time));
                match self.by_logon(id, user.as_ref(), action.time) {
                    Cause::Exact(origin) if action.recovered => {
                        Cause::ByTime(origin, "from a recovered record".to_owned())
                    }
                    cause => cause,
                }
            }
            _ => return not_known(),
        };
        match cause {
            Cause::Exact(origin) if !sure => {
                let basis = format!(
                    "session: that of the process that connected ({})",
                    action.basis
                );
                Cause::ByRecord(origin, basis)
            }
            Cause::ByTime(origin, basis) => {
                let basis = format!("session: that of the process that connected ({basis})");
                Cause::ByTime(origin, basis)
            }
            cause => cause,
        }
    }
}

fn whose(who: &Who) -> Whose {
    Some((who.user.clone(), who.domain.clone()))
}

/// The account that a logon with new credentials uses elsewhere.
fn outbound(s: &Session) -> Option<&str> {
    let of = s.outbound_account.as_deref();
    of.filter(|_| s.logon_type == Some(9))
}

/// The sessions of the lead, but for the lesser half of each elevated logon.
fn known(
    names: &Names,
    (host, logoffs): (Option<&Host>, &Logoffs),
    sessions: &[&Session],
    halves: &HashMap<usize, usize>,
) -> Vec<Candidate> {
    // OpenSSH's logon can be a network logon, but it holds what was typed.
    let by_sshd = |e: &&RawEvent| e.event_id == 4624 && is_sshd(e.fields.get("ProcessName"));
    let by_sshd = host.into_iter().flat_map(security).filter(by_sshd);
    let by_sshd: HashSet<String> = by_sshd.map(record_id).collect();
    let candidate = |(index, s): (usize, &&Session)| {
        if halves.contains_key(&index) || s.is_double {
            return None;
        }
        let new = outbound(s);
        let ssh = s.methods.contains(&Method::Ssh) || by_sshd.contains(&s.id);
        let network = match s.logon_type {
            Some(3) => !ssh,
            // Known from a record of WinRM only.
            None => s.methods.contains(&Method::WinRm),
            _ => false,
        };
        let mut basis = "session: the only one of that account open on the lead then".to_owned();
        if new.is_some() {
            basis = format!("session: the only one open on the lead then with {NEW_CREDENTIALS}");
        }
        let (leaving, to) = logoffs.of_session(s);
        Some(Candidate {
            origin: Origin::of(s),
            who: names.who(new.unwrap_or(&s.account))?.at(s.start),
            from: Some(s.start),
            first: s.start,
            to,
            leaving,
            network: network || s.sid == "S-1-5-7",
            logon_type: s.logon_type,
            basis,
        })
    };
    sessions.iter().enumerate().filter_map(candidate).collect()
}

/// What the records of a logon ID without a 4624 say.
struct Seen {
    who: Who,
    first: DateTime<Utc>,
    /// Its 4647, and its 4634.
    asked: Option<DateTime<Utc>>,
    done: Option<DateTime<Utc>>,
    logon_type: Option<u32>,
    /// Whether it opened a share here, as only a network logon does.
    share: bool,
}

/// The logons that later records show, and whose own 4624 is not in the log.
/// Second those whose account on other computers is lost with it.
fn earlier(
    names: &Names,
    (host, logoffs): (&Host, &Logoffs),
    sessions: &[&Session],
    by_logon: &HashMap<LogonId, Vec<usize>>,
    looked_up: HashSet<LogonId>,
) -> (Vec<Candidate>, Vec<Candidate>) {
    let mut seen: BTreeMap<(Origin, String), Seen> = BTreeMap::new();
    let boots = &logoffs.boots;
    // The ID of a session, or of the other half of its logon.
    let is_known = |id: LogonId, e: &RawEvent, who: &Who| {
        let is_of = |&&index: &&usize| {
            let s = sessions[index];
            let begun = s.start.signed_duration_since(e.time) <= PRIVILEGES;
            begun
                && match host.boots.same_boot(s.start, e.time) {
                    SameBoot::Yes => true,
                    SameBoot::No => false,
                    SameBoot::Unknown => split_account(&s.account).1.to_lowercase() == who.user,
                }
        };
        let same = by_logon.get(&id).into_iter().flatten().rev().take(COMPARED);
        { same }.any(|index| is_of(&index))
    };
    // Those by which the host's SSH server only looked up a user are no logins.
    let mut linked = looked_up;
    linked.extend(sessions.iter().filter_map(|s| s.linked));
    for e in &host.events {
        if e.recovered || !e.channel.eq_ignore_ascii_case("Security") {
            continue;
        }
        let boot = host.boots.at(e.time).index;
        let side = match e.event_id {
            4634 | 4647 => "Target",
            4648 | 4672 | 4688 | 4697 | 4698 | 5140 | 5145 => "Subject",
            _ => continue,
        };
        let id = logon_id(e, &format!("{side}LogonId"));
        let Some(id) = id.filter(|id| !BUILT_IN.contains(id) && !linked.contains(id)) else {
            continue;
        };
        let get = |name: &str| clean(e.fields.get(&format!("{side}{name}")));
        let who = names
            .who_in(get("DomainName"), get("UserName"))
            .map(|who| who.at(e.time));
        let Some(who) = who.filter(|who| !is_known(id, e, who)) else {
            continue;
        };
        let key = (Origin::Logon { boot, logon: id }, who.user.clone());
        let logon = seen.entry(key).or_insert(Seen {
            who,
            first: e.time,
            asked: None,
            done: None,
            logon_type: None,
            share: false,
        });
        if side == "Target" {
            let time = match e.event_id {
                4647 => &mut logon.asked,
                _ => &mut logon.done,
            };
            *time = Some(e.time);
            let logon_type = clean(e.fields.get("LogonType")).parse().ok();
            logon.logon_type = logon.logon_type.or(logon_type);
        }
        logon.share |= matches!(e.event_id, 5140 | 5145);
    }
    let start_of = |boot: u32| {
        let at = boots.partition_point(|&(index, _)| index < boot);
        let of = boots
            .get(at)
            .filter(|&&(index, _)| index == boot && index > 0);
        of.map(|&(_, time)| time)
    };
    let candidate = |((origin, _), logon): ((Origin, String), Seen)| {
        let Origin::Logon { boot, logon: id } = origin else {
            return None;
        };
        let next = boots.partition_point(|&(index, _)| index <= boot);
        let next = boots.get(next).map(|&(_, time)| time);
        Some(Candidate {
            origin,
            who: logon.who,
            from: start_of(boot).filter(|&start| start <= logon.first),
            first: logon.first,
            to: logon
                .done
                .or(logon.asked.map(|asked| logoffs.after(asked)))
                .or(next),
            leaving: logon.asked,
            network: match logon.logon_type {
                Some(9) => false,
                logon_type => logon.share || logon_type == Some(3),
            },
            logon_type: logon.logon_type,
            basis: if logon.logon_type == Some(9) {
                format!(
                    "logon {:#x} had new credentials (logon type 9) for an account that is not \
                     in the log",
                    id.0
                )
            } else {
                format!(
                    "logon {:#x} of that account was active; its start is not in the log",
                    id.0
                )
            },
        })
    };
    let (lost, known): (BTreeMap<_, _>, BTreeMap<_, _>) = seen
        .into_iter()
        .partition(|(_, logon)| logon.logon_type == Some(9));
    (
        known.into_iter().filter_map(candidate).collect(),
        lost.into_iter().filter_map(candidate).collect(),
    )
}

/// The new desktops with no 4624 that can be one of the `lost` logons: one of the
/// same user and boot that is first seen while the desktop is there. As its own
/// logon ID is lost, too, it is no second logon to choose from.
fn doubles(names: &Names, sessions: &[&Session], lost: &[Candidate]) -> HashSet<Origin> {
    let mut by_user: HashMap<(u32, &str), Vec<&Candidate>> = HashMap::new();
    for c in lost.iter().filter(|c| !c.network) {
        if let Origin::Logon { boot, .. } = c.origin {
            by_user.entry((boot, &c.who.user)).or_default().push(c);
        }
    }
    let is_double = |s: &&&Session| {
        let Some(who) = names.who(&s.account).filter(|_| s.is_desktop_alone()) else {
            return false;
        };
        let same = by_user.get(&(s.boot, &who.user)).into_iter().flatten();
        same.take(COMPARED).any(|c| {
            c.who.may_be_of(&who.domain)
                && c.first.signed_duration_since(s.start) >= -DESKTOP
                && s.end.is_none_or(|end| c.first <= end)
        })
    };
    let doubles = sessions.iter().filter(is_double);
    doubles.map(|s| Origin::of(s)).collect()
}

/// Of the two sessions of each elevated logon, the one that is not elevated,
/// and the other.
fn halves(sessions: &[&Session], by_logon: &HashMap<LogonId, Vec<usize>>) -> HashMap<usize, usize> {
    let is_other = |index: usize, other: usize| {
        let (s, o) = (sessions[index], sessions[other]);
        index != other && is_half_of(s, o)
    };
    let yields = |index: usize| {
        let s = sessions[index];
        let same = s
            .linked
            .and_then(|id| by_logon.get(&id))
            .into_iter()
            .flatten();
        let mut same = same.copied().filter(|&other| is_other(index, other));
        same.find(|&other| (sessions[other].elevated, index) > (s.elevated, other))
    };
    let all = (0..sessions.len()).filter_map(|index| Some((index, yields(index)?)));
    all.collect()
}

/// Whether two sessions name each other as one elevated logon.
pub(super) fn is_half_of(a: &Session, b: &Session) -> bool {
    let (Some(x), Some(y)) = (a.key, b.key) else {
        return false;
    };
    a.host == b.host
        && x.boot == y.boot
        && a.linked == Some(y.logon)
        && b.linked == Some(x.logon)
        && a.start.signed_duration_since(b.start).abs() <= EARLY
}
