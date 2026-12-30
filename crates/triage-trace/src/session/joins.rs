//! Joins the records of Remote Desktop, WinRM and OpenSSH to the logons they
//! report.

use super::returns::{self, is_new, last_source, records, Holders, Logoff, Record, Return};
use super::sshd::{self, Login, Reading};
use super::stand_in;
use super::text::{
    account, address, clean, shell_of, split_account, ssh_disconnected, ssh_login, ssh_not_let_in,
    SshLogin,
};
use super::{record_id, Asked, Method, Partial, Session, SessionKey, SourceRef, NEAR};
use crate::routine::Own;
use crate::{Host, Link, LogonId, RawEvent, SameBoot};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

/// The same for Remote Desktop, which logs on before and after connecting.
pub(super) const NEAR_RDP: TimeDelta = TimeDelta::seconds(30);
/// How long a logon with no logoff may still open WinRM shells.
const OPEN: TimeDelta = TimeDelta::hours(2);
/// How many logons on either side of a record are compared with it, so that a
/// burst by one user costs no more than its length.
const CANDIDATES: usize = 64;
/// How many of the logons that a line may report are listed.
const LISTED: usize = 8;

/// The IDs of the first of the sessions a line may belong to, and how many
/// more there are.
fn may_be_same(candidates: &[usize], sessions: &[Session]) -> (Vec<String>, u32) {
    let listed = candidates.iter().take(LISTED);
    let more = candidates.len().saturating_sub(LISTED);
    (
        listed.map(|&i| sessions[i].id.clone()).collect(),
        u32::try_from(more).unwrap_or(u32::MAX),
    )
}

/// Things by a key, such as the user's name, and time.
#[derive(Default)]
pub(super) struct Timeline(HashMap<String, BTreeSet<(DateTime<Utc>, usize)>>);

impl Timeline {
    /// The sessions `key` gives a key, by their start.
    fn of(sessions: &[Session], key: impl Fn(&Session) -> Option<String>) -> Timeline {
        let mut index = Timeline::default();
        for (i, s) in sessions.iter().enumerate() {
            if let Some(key) = key(s) {
                index.insert(&key, s.start, i);
            }
        }
        index
    }

    pub(super) fn insert(&mut self, key: &str, at: DateTime<Utc>, index: usize) {
        if !key.is_empty() {
            let entry = self.0.entry(key.to_lowercase()).or_default();
            entry.insert((at, index));
        }
    }

    fn has(&self, key: &str, at: DateTime<Utc>, index: usize) -> bool {
        let entry = self.0.get(&key.to_lowercase());
        entry.is_some_and(|entry| entry.contains(&(at, index)))
    }

    fn remove(&mut self, key: &str, at: DateTime<Utc>, index: usize) {
        if let Some(entry) = self.0.get_mut(&key.to_lowercase()) {
            entry.remove(&(at, index));
        }
    }

    /// What `key` has within `span` of `at`, nearest first and the earlier of
    /// two as near, and whether that is all: no more than [`CANDIDATES`] on
    /// either side are given.
    pub(super) fn near(&self, key: &str, at: DateTime<Utc>, span: TimeDelta) -> (Vec<usize>, bool) {
        let Some(starts) = self.0.get(&key.to_lowercase()) else {
            return (Vec::new(), true);
        };
        let distance = |start: DateTime<Utc>| start.signed_duration_since(at).abs();
        let close = |&&(start, _): &&(DateTime<Utc>, usize)| distance(start) <= span;
        let before = starts.range(..(at, 0)).rev().take_while(close);
        let after = starts.range((at, 0)..).take_while(close);
        let mut found: Vec<_> = before.take(CANDIDATES + 1).copied().collect();
        let mut all = found.len() <= CANDIDATES;
        found.truncate(CANDIDATES);
        let earlier = found.len();
        found.extend(after.take(CANDIDATES + 1));
        if found.len() - earlier > CANDIDATES {
            all = false;
            found.pop();
        }
        found.sort_by_key(|&(start, index)| (distance(start), start, index));
        (found.into_iter().map(|(_, index)| index).collect(), all)
    }
}

/// The lines of one user, and where the client changes from one to the next.
#[derive(Default)]
struct Lines {
    all: BTreeSet<(DateTime<Utc>, usize)>,
    changes: BTreeSet<(DateTime<Utc>, usize)>,
}

/// Tells whether other clients of a user are near, at a cost that does not
/// grow with how many lines are.
struct Clients {
    /// Each line's client; `None` when the line does not say.
    ips: Vec<Option<IpAddr>>,
    users: HashMap<String, Lines>,
}

impl Clients {
    /// `lines` are each one's user, time and client.
    fn new<'a>(lines: impl Iterator<Item = (&'a str, DateTime<Utc>, Option<IpAddr>)>) -> Clients {
        let mut clients = Clients {
            ips: Vec::new(),
            users: HashMap::new(),
        };
        for (n, (user, at, ip)) in lines.enumerate() {
            clients.ips.push(ip);
            let user = clients.users.entry(user.to_lowercase()).or_default();
            user.all.insert((at, n));
        }
        for user in clients.users.values_mut() {
            let mut last = None;
            for &(at, n) in &user.all {
                if last.is_some_and(|last: usize| clients.ips[last] != clients.ips[n]) {
                    user.changes.insert((at, n));
                }
                last = Some(n);
            }
        }
        clients
    }

    /// Forgets line `n`, whose logon is known.
    fn remove(&mut self, user: &str, at: DateTime<Utc>, n: usize) {
        let Some(user) = self.users.get_mut(&user.to_lowercase()) else {
            return;
        };
        user.all.remove(&(at, n));
        user.changes.remove(&(at, n));
        if let Some(&next) = user.all.range((at, n)..).next() {
            let before = user.all.range(..(at, n)).next_back();
            if before.is_some_and(|&(_, before)| self.ips[before] != self.ips[next.1]) {
                user.changes.insert(next);
            } else {
                user.changes.remove(&next);
            }
        }
    }

    /// Whether a line within `span` of `at` has another client than `ip`.
    fn others(&self, user: &str, at: DateTime<Utc>, span: TimeDelta, ip: Option<IpAddr>) -> bool {
        let Some(user) = self.users.get(&user.to_lowercase()) else {
            return false;
        };
        let from = at.checked_sub_signed(span).unwrap_or(at);
        let to = at.checked_add_signed(span).unwrap_or(at);
        let Some(&first) = user.all.range((from, 0)..=(to, usize::MAX)).next() else {
            return false;
        };
        self.ips[first.1] != ip
            || user
                .changes
                .range((from, 0)..=(to, usize::MAX))
                .any(|&change| change != first)
    }
}

/// Whether a session can be the logon behind a connection by `account` from
/// `ip`. One that names another client cannot.
fn fits(s: &Session, account: &str, ip: Option<IpAddr>, own: &Own) -> bool {
    (s.from_ip.is_none() || ip.is_none() || s.from_ip == ip)
        && same_domain(&s.account, account, own)
}

/// Whether two accounts of one user name can be one. A domain has a DNS and a
/// NetBIOS name, so only two of a kind can be compared, but a local user is
/// not a domain's.
pub(super) fn same_domain(a: &str, b: &str, own: &Own) -> bool {
    let (a, b) = (split_account(a).0, split_account(b).0);
    let local = |domain| domain == "." || own.is_name(domain);
    a.is_empty()
        || b.is_empty()
        || if local(a) || local(b) {
            local(a) && local(b)
        } else {
            a.contains('.') != b.contains('.') || a.to_lowercase() == b.to_lowercase()
        }
}

/// A line of the OpenSSH log that says a client logged on, or failed to.
struct Line {
    at: DateTime<Utc>,
    account: String,
    ip: Option<IpAddr>,
    /// The process that wrote it.
    process_id: Option<u32>,
}

impl Line {
    fn user(&self) -> &str {
        split_account(&self.account).1
    }
}

enum Found {
    Logon(usize),
    /// It could be any of these: the likelier kind first, then the nearer.
    Unclear(Vec<usize>),
    None,
}

/// Joins OpenSSH lines to the logons they report, when the processes do not
/// tell. Neither names the other, so this rests on time: a line joins a logon
/// only when that is the only one it can be, or when every client near is the
/// same. That holds as long as both records of each login are there. When a
/// 4624 is lost, its line can still join another logon of the same account.
struct Joins<'a> {
    own: &'a Own<'a>,
    lines: Vec<Line>,
    /// Of the lines not yet known to belong to one certain logon.
    clients: Clients,
    /// The logons with no line yet.
    free: Timeline,
    /// Those with one that may be another's of the same client.
    taken: Timeline,
    /// Both of these, by user and process ID as [`process_key`] writes them.
    by_process: Timeline,
}

impl<'a> Joins<'a> {
    fn new(own: &'a Own<'a>, lines: Vec<Line>, sessions: &[Session], failed: bool) -> Joins<'a> {
        // A shell with no 4624 has no logon type either, and is not a login.
        let shell = |s: &Session| s.logon_type.is_none() && s.methods.contains(&Method::WinRm);
        let wanted = |s: &Session| {
            s.failed == failed && matches!(s.logon_type, None | Some(3 | 8)) && !shell(s)
        };
        Joins {
            own,
            clients: Clients::new(lines.iter().map(|l| (l.user(), l.at, l.ip))),
            lines,
            free: Timeline::of(sessions, |s| wanted(s).then(|| s.user().to_owned())),
            taken: Timeline::default(),
            by_process: Timeline::of(sessions, |s| {
                (wanted(s) && s.by_sshd).then(|| process_key(s.user(), s.process_id))
            }),
        }
    }

    /// The logon line `n` reports, and takes it. With `by_process`, only if
    /// one has the line's process ID.
    fn take(&mut self, n: usize, sessions: &[Session], by_process: bool) -> Found {
        let line = &self.lines[n];
        let (mut fitting, mut all) = self.same_process(line, sessions);
        if fitting.is_empty() {
            if by_process {
                return Found::None;
            }
            for index in [&self.free, &self.taken] {
                let (near, all_near) = index.near(line.user(), line.at, NEAR);
                fitting.extend(near);
                all &= all_near;
            }
            self.keep_fitting(&mut fitting, line, sessions);
        }
        if fitting.is_empty() {
            return Found::None;
        }
        fitting.sort_by_key(|&i| {
            let s = &sessions[i];
            let distance = s.start.signed_duration_since(line.at).abs();
            // One with the line's process ID, then one before the line.
            let process = s.process_id.is_some() && s.process_id == line.process_id;
            (!process, s.start > line.at, distance, i)
        });
        let certain = all && fitting.len() == 1;
        let span = NEAR * 2;
        if !certain && self.clients.others(line.user(), line.at, span, line.ip) {
            return Found::Unclear(fitting);
        }
        let is_free = |i: &&usize| {
            let s = &sessions[**i];
            self.free.has(s.user(), s.start, **i)
        };
        let Some(&best) = fitting.iter().find(is_free) else {
            return Found::Unclear(fitting);
        };
        let s = &sessions[best];
        self.free.remove(s.user(), s.start, best);
        if certain {
            let process = process_key(s.user(), s.process_id);
            self.by_process.remove(&process, s.start, best);
            self.clients.remove(line.user(), line.at, n);
        } else {
            self.taken.insert(s.user(), s.start, best);
        }
        Found::Logon(best)
    }

    /// Leaves line `n` out of what follows, and its logon, when it has a 4624.
    fn settle(&mut self, n: usize, logon: Option<(usize, &Session)>) {
        let line = &self.lines[n];
        self.clients.remove(line.user(), line.at, n);
        if let Some((i, s)) = logon {
            self.free.remove(s.user(), s.start, i);
            let process = process_key(s.user(), s.process_id);
            self.by_process.remove(&process, s.start, i);
        }
    }

    /// The logons that the process which wrote the line asked for, if any, and
    /// those that do not say who did. On Windows Server 2022 the two records of
    /// sshd agree in it, but an ID can be another process's seconds later, so a
    /// join by this is still marked as by time.
    fn same_process(&self, line: &Line, sessions: &[Session]) -> (Vec<usize>, bool) {
        let near = |id| {
            let key = process_key(line.user(), id);
            let (mut near, all) = self.by_process.near(&key, line.at, NEAR);
            self.keep_fitting(&mut near, line, sessions);
            (near, all)
        };
        if line.process_id.is_none() {
            return (Vec::new(), true);
        }
        let (mut same, all) = near(line.process_id);
        if same.is_empty() {
            return (same, true);
        }
        let (unsaid, all_unsaid) = near(None);
        same.extend(unsaid);
        (same, all && all_unsaid)
    }

    /// Drops what cannot be the line's logon. When sshd asked for one, no
    /// other counts.
    fn keep_fitting(&self, logons: &mut Vec<usize>, line: &Line, sessions: &[Session]) {
        logons.retain(|&i| fits(&sessions[i], &line.account, line.ip, self.own));
        // The server looks the user up by a logon that ends before it lets
        // anybody in. With a key the login's own begins after the line.
        logons.retain(|&i| {
            let s = &sessions[i];
            let is_over = s.end_certain && s.end.is_some_and(|end| end <= line.at);
            !(s.by_sshd && is_over)
        });
        if logons.iter().any(|&i| sessions[i].by_sshd) {
            logons.retain(|&i| sessions[i].by_sshd);
        }
    }
}

fn process_key(user: &str, id: Option<u32>) -> String {
    format!("{user}|{}", id.unwrap_or(0))
}

/// Ends a session that has no logoff record of its own at its disconnection.
fn disconnect(host: &Host, s: &mut Session, e: &RawEvent) {
    let same = host.boots.same_boot(s.start, e.time);
    if same != SameBoot::No {
        s.end = Some(e.time);
        s.end_certain = same == SameBoot::Yes && !e.recovered;
        s.sources.push(SourceRef::of(host, e));
    }
}

/// LSM 21 (logon) and 25 (reconnection), and what ends them: 23 (logoff) and
/// 24 (disconnection). They fire at the console too, with the address `LOCAL`,
/// and with none for the window of a virtual machine. A 22, the start of the
/// shell, follows a 21, and is read only where that is lost. Security 4778 and
/// 4779 are a reconnection and a disconnection, too, by the ID of the logon.
pub(super) fn add_rdp(host: &Host, own: &Own, sessions: &mut Vec<Session>, events: &[&RawEvent]) {
    let events = records(host, own, &without_known_shells(host, events));
    let desktops = Desktops::new(host, own, sessions, &events);
    let mut holders = Holders::new(host, own, sessions);
    // The sessions with no 4624, by the number Windows gives a desktop, and
    // those of a 4778 by the logon that it is to.
    let mut open = HashMap::<String, usize>::new();
    let mut resumed = HashMap::<LogonId, usize>::new();
    // The last logoff of each number.
    let mut logoffs = HashMap::<&str, Logoff>::new();
    let mut waiting: Vec<Record> = events.into_iter().rev().collect();
    while let Some(record) = waiting.pop() {
        holders.check(sessions, &record);
        let mut parts = holders.apart(sessions, &record);
        if parts.len() > 1 {
            parts.reverse();
            waiting.extend(parts);
            continue;
        }
        let record = &parts.remove(0);
        let e = record.e;
        if record.is_end() {
            // Windows can log one after the logoff. It adds nothing, unless it
            // is all that is left of somebody.
            let logoff = logoffs.get_mut(record.number());
            let mut logoff = logoff.filter(|off| off.is_before(&holders, sessions, record));
            if let Some(off) = &mut logoff {
                if holders.is_known(sessions, record, &off.known) {
                    continue;
                }
                holders.put_back(record.number(), off);
            } else {
                holders.note_end(sessions, record);
            }
            let logon = record.logon().and_then(|logon| resumed.remove(&logon));
            let was = open.remove(record.number()).into_iter().chain(logon);
            let was = BTreeSet::from_iter(was);
            for &i in &was {
                if sessions[i].end.is_some() {
                    continue;
                }
                disconnect(host, &mut sessions[i], e);
                if let Some(e) = record.resumed.filter(|e| e.event_id != record.e.event_id) {
                    sessions[i].sources.push(SourceRef::of(host, e));
                }
                sessions[i].end_certain &= !is_from_other(&sessions[i], record);
            }
            if let Some(left) = holders.left(sessions, record, &was) {
                let own = left.own;
                let own = own.unwrap_or_else(|| desktops.left(sessions, record));
                holders.add_left(sessions, record, own, left);
                if let Some(off) = &mut logoff {
                    off.known.push(own);
                }
            }
            if let Some(off) = logoff {
                holders.take_away(record.number(), off);
            }
            continue;
        }
        // No number stands for one desktop, as long as Remote Desktop gives it.
        let number = match e.event_id {
            4778 => Some(holders.number_of(sessions, record)).filter(|number| !number.is_empty()),
            _ => Some(record.number().to_owned()),
        };
        let was_open = number.as_ref().and_then(|number| open.remove(number));
        if e.event_id == 23 {
            holders.note_logoff(sessions, record);
            let held = holders.end(sessions, record.number(), e.time);
            logoffs.insert(record.number(), Logoff::new(record, held, was_open));
            if let Some(i) = was_open {
                disconnect(host, &mut sessions[i], e);
            }
            continue;
        }
        logoffs.remove(record.number());
        // The record of its disconnection is lost: it ended by now.
        let before = record.logon().and_then(|logon| resumed.remove(&logon));
        for i in BTreeSet::from_iter(was_open.into_iter().chain(before)) {
            if sessions[i].end.is_none() {
                disconnect(host, &mut sessions[i], e);
                sessions[i].end_certain = false;
            }
        }
        let is_known = sessions.len();
        let own_sessions = desktops.add(sessions, record);
        if own_sessions.contains(&is_known) {
            if let Some(number) = number {
                open.insert(number, is_known);
            }
            if let Some(logon) = record.logon() {
                resumed.insert(logon, is_known);
            }
        }
        if !record.is_back() {
            holders.begin(sessions, record, own_sessions);
        } else if own_sessions.iter().all(|&i| sessions[i].reconnect) {
            holders.take_up(sessions, record, &own_sessions);
        }
    }
}

/// The records without those of a shell in a desktop whose logon is there: the
/// last one of its number is of the same user and boot, or one follows at once.
fn without_known_shells<'a>(host: &Host, events: &[&'a RawEvent]) -> Vec<&'a RawEvent> {
    let user = |e: &'a RawEvent| clean(e.fields.get("User")).to_lowercase();
    let key = |e: &'a RawEvent| format!("{}|{}", e.fields.get("SessionID"), user(e));
    let mut logons = Timeline::default();
    for (n, e) in events.iter().enumerate().filter(|(_, e)| e.event_id == 21) {
        logons.insert(&key(e), e.time, n);
    }
    let mut begun = HashMap::<&str, &RawEvent>::new();
    let mut kept = Vec::with_capacity(events.len());
    for &e in events {
        let number = e.fields.get("SessionID");
        if e.event_id == 22 {
            let is_same = |last: &&&'a RawEvent| {
                user(last) == user(e) && host.boots.same_boot(last.time, e.time) != SameBoot::No
            };
            let is_known = begun.get(number).filter(is_same).is_some();
            if is_known || !logons.near(&key(e), e.time, NEAR_RDP).0.is_empty() {
                continue;
            }
        }
        match e.event_id {
            21 | 22 => {
                begun.insert(number, e);
            }
            23 => {
                begun.remove(number);
            }
            _ => {}
        }
        kept.push(e);
    }
    kept
}

/// Whether a record of a desktop can be of this logon: its own did not end, and is
/// not that of another logon ID.
fn can_have(s: &Session, record: &Record) -> bool {
    let is_new = s.sources.iter().any(is_new);
    let is_named = |logon| s.key.is_some_and(|key| key.logon == logon);
    let is_other = is_new && record.logon().is_some_and(|logon| !is_named(logon));
    let is_over = s.desktop_until.is_some_and(|until| until <= record.e.time);
    // A return is to the logon that its 4778 names, and is not that one.
    let is_itself = record.is_back() && record.logon().is_some_and(is_named);
    !is_other && !is_itself && !is_over
}

/// Finds the logons that Remote Desktop connections made.
struct Desktops<'a> {
    host: &'a Host,
    own: &'a Own<'a>,
    clients: Clients,
    /// Desktop logons and unlocks.
    desktops: Timeline,
    /// Logons that can begin a desktop, at the console, too.
    new: Timeline,
    /// Network logons, by user and client. Network level authentication makes
    /// one before the desktop, and so does opening a share.
    networks: Timeline,
    by_key: HashMap<SessionKey, usize>,
    /// Users with a logon at the console, and its boot.
    at_console: HashSet<(String, u32)>,
    /// The records with no address, by user.
    unnamed: Timeline,
    /// Those of them that say `LOCAL`.
    local: Timeline,
    /// The new desktops by user, and from where each one was.
    begun: (Timeline, Vec<Record<'a>>),
}

impl<'a> Desktops<'a> {
    fn new(
        host: &'a Host,
        own: &'a Own<'a>,
        sessions: &[Session],
        events: &[Record<'a>],
    ) -> Desktops<'a> {
        let connections = events
            .iter()
            .filter(|r| matches!(r.e.event_id, 21 | 22 | 25 | 4778));
        let (mut unnamed, mut local) = (Timeline::default(), Timeline::default());
        for (n, record) in connections.clone().enumerate() {
            if record.ip().is_none() {
                unnamed.insert(record.user(), record.e.time, n);
            }
            if record.is_console() {
                local.insert(record.user(), record.e.time, n);
            }
        }
        let mut begun = (Timeline::default(), Vec::new());
        for record in connections.clone().filter(|record| !record.is_back()) {
            begun.0.insert(record.user(), record.e.time, begun.1.len());
            begun.1.push(record.clone());
        }
        // `LOCAL` is the console. A virtual machine's own window makes a type
        // 10 logon too, and leaves the address blank.
        let connections = connections.filter_map(|record| {
            let ip = record.ip();
            let is_client = ip.is_some() || record.address.is_empty();
            is_client.then_some((record.user(), record.e.time, ip))
        });
        let desktops = Timeline::of(sessions, |s| {
            let desktop = matches!(s.logon_type, Some(7 | 10 | 12 | 13));
            (!s.failed && desktop).then(|| s.user().to_owned())
        });
        let new = Timeline::of(sessions, |s| {
            let desktop =
                matches!(s.logon_type, Some(2 | 10..=12)) && s.asked_by.is_none() && !s.by_service;
            (!s.failed && desktop).then(|| s.user().to_owned())
        });
        let networks = Timeline::of(sessions, |s| {
            let other = [Method::WinRm, Method::Ssh];
            let claimed = other.iter().any(|m| s.methods.contains(m));
            let network = !s.failed && s.logon_type == Some(3) && !claimed;
            s.from_ip
                .filter(|_| network)
                .map(|ip| client_key(s.user(), ip))
        });
        let console = sessions
            .iter()
            .filter(|s| !s.failed && !s.by_service && matches!(s.logon_type, Some(2 | 11)));
        Desktops {
            host,
            own,
            clients: Clients::new(connections),
            desktops,
            new,
            networks,
            by_key: sessions
                .iter()
                .enumerate()
                .filter_map(|(i, s)| Some((s.key?, i)))
                .collect(),
            at_console: console
                .filter_map(|s| Some((s.user().to_lowercase(), s.key?.boot)))
                .collect(),
            unnamed,
            local,
            begun,
        }
    }

    /// Whether a logon is more likely of another record: it has another one
    /// already, or that of a new desktop from the same client follows, or for a return is
    /// near.
    fn is_of_other(&self, s: &Session, record: &Record) -> bool {
        let at = record.e.time;
        let is_here = matches!(s.logon_type, Some(2 | 11));
        // A loopback address is that of a tunnel, or of none.
        let from = s.from_ip.filter(|ip| !is_here && !ip.is_loopback());
        let is_other = |begun: &Record| {
            let is_next = at < s.start && begun.e.time > at;
            let is_from = from.is_none() || begun.ip() == from;
            let is_from = is_from && begun.is_console() == is_here;
            is_from && (is_next || record.is_back() && begun.number() != record.number())
        };
        let (near, _) = self.begun.0.near(s.user(), s.start, NEAR_RDP);
        let number: Option<u32> = clean(record.number()).parse().ok();
        let is_taken = s.came_back.is_some()
            || s.desktop.zip(number).is_some_and(|(its, own)| its != own)
            || !record.is_back() && s.sources.iter().any(is_new);
        is_taken || s.logon_type != Some(7) && near.into_iter().any(|n| is_other(&self.begun.1[n]))
    }

    /// A desktop by a record that names no client. One that was taken up again
    /// was so at the host itself, or from a computer that is not known; of a new
    /// one that is not at the console nothing says from where it was. Adds the
    /// record to the logon that it made, or gives a session of its own.
    fn without_client(&self, sessions: &mut Vec<Session>, record: &Record) -> Vec<usize> {
        let (is_console, is_back) = (record.is_console(), record.is_back());
        let may_be = match self.find_unnamed(sessions, record) {
            Found::Logon(i) => {
                let both = self.halves(sessions, i);
                for &i in &both {
                    self.cite(&mut sessions[i], record);
                    sessions[i].reconnect |= is_back;
                    // `LOCAL`, or nothing, is no address to compare.
                    sessions[i].desktop_by_time |= !is_back;
                }
                return both;
            }
            Found::Unclear(logons) => logons,
            Found::None => Vec::new(),
        };
        let mut s = Session::new(self.host, record.e, record.account.clone());
        s.remote = is_back && !is_console;
        s.at_screen = is_console;
        s.methods.insert(match (is_console, is_back) {
            (true, _) => Method::Console,
            (false, true) => Method::Rdp,
            (false, false) => Method::Other,
        });
        self.alone(sessions, record, (s, may_be))
    }

    /// Adds a record of a desktop to the logon that it is of, or as a session
    /// of its own. Returns those sessions: an elevated logon has two.
    fn add(&self, sessions: &mut Vec<Session>, record: &Record) -> Vec<usize> {
        let e = record.e;
        let Some(ip) = record.ip() else {
            return self.without_client(sessions, record);
        };
        let may_be = match self.find(sessions, record, ip) {
            Found::Logon(i) => {
                let both = self.halves(sessions, i);
                for &i in &both {
                    let s = &mut sessions[i];
                    // Windows logs the logon first. One after its desktop has an
                    // order that speaks against it, also from the same address.
                    let is_same = s.from_ip == Some(ip) && !s.address_by_time;
                    let is_same = is_same && s.start <= e.time;
                    s.desktop_by_time |= !record.is_back() && !is_same;
                    s.connected(Method::Rdp, Some(ip), SourceRef::of(self.host, e));
                    s.sources.pop();
                    self.cite(s, record);
                    s.remote = true;
                    // Of a new logon there is a 21, too.
                    s.reconnect = !s.sources.iter().any(is_new);
                }
                return both;
            }
            Found::Unclear(logons) => logons,
            Found::None => Vec::new(),
        };
        // The Security log is often the first to roll over.
        let mut s = Session::new(self.host, e, record.account.clone());
        s.from_ip = Some(ip);
        s.remote = true;
        s.methods.insert(Method::Rdp);
        self.alone(sessions, record, (s, may_be))
    }

    /// Adds a session of a record alone, which can be one of the logons `may_be`.
    fn alone(
        &self,
        sessions: &mut Vec<Session>,
        record: &Record,
        (mut s, may_be): (Session, Vec<usize>),
    ) -> Vec<usize> {
        s.sources.clear();
        self.cite(&mut s, record);
        s.reconnect = record.is_back();
        (s.ambiguous_with, s.ambiguous_more) = may_be_same(&may_be, sessions);
        sessions.push(s);
        vec![sessions.len() - 1]
    }

    /// Adds a session that only the record of its end shows.
    fn left(&self, sessions: &mut Vec<Session>, record: &Record) -> usize {
        let e = record.e;
        let mut s = Session::new(self.host, e, record.account.clone());
        let is_console = record.is_console();
        s.partial = Some(Partial::End);
        (s.end, s.end_certain) = (Some(e.time), !e.recovered);
        (s.from_ip, s.remote) = (record.ip(), !is_console);
        s.methods.insert(if is_console {
            Method::Console
        } else {
            Method::Rdp
        });
        let own = self.alone(sessions, record, (s, Vec::new()))[0];
        sessions[own].reconnect = true;
        // It is no second one that something can have been done in.
        sessions[own].is_double = true;
        own
    }

    /// What every session has of a record of its desktop.
    fn cite(&self, s: &mut Session, record: &Record) {
        s.sources.push(SourceRef::of(self.host, record.e));
        if let Some(e) = record.resumed.filter(|e| e.event_id != record.e.event_id) {
            s.sources.push(SourceRef::of(self.host, e));
        }
        s.desktop = clean(record.number()).parse().ok().or(s.desktop);
        let name = record.client_name(self.own);
        if !name.is_empty() {
            s.client_name = name.to_owned();
        }
    }

    fn halves(&self, sessions: &[Session], i: usize) -> Vec<usize> {
        let half = self.other_half(sessions, i);
        [Some(i), half].into_iter().flatten().collect()
    }

    /// The logon of a record with no address. At the console it is an unlock, or
    /// for a new desktop a logon there, that names no other computer; and else a
    /// desktop logon with no address. It is only the one that there is, with no
    /// other record of the user near. An unlock, or a logon at the console, near
    /// one that is not at the console can be of somebody else.
    fn find_unnamed(&self, sessions: &[Session], record: &Record) -> Found {
        let (e, account) = (record.e, &*record.account);
        let (is_console, user) = (record.is_console(), record.user());
        let logons = if record.is_back() {
            &self.desktops
        } else {
            &self.new
        };
        let (mut near, all) = logons.near(user, e.time, NEAR_RDP);
        let recorded = |i: usize| sessions[i].from_ip.filter(|_| !sessions[i].address_by_time);
        let is_desktop = |i: usize| matches!(sessions[i].logon_type, Some(10 | 12));
        near.retain(|&i| {
            if !can_have(&sessions[i], record) {
                return false;
            }
            let is_named = recorded(i).is_some_and(|ip| !ip.is_loopback());
            !is_named
                && !(is_console && is_desktop(i))
                && same_domain(&sessions[i].account, account, self.own)
        });
        let (next, mut near): (Vec<usize>, Vec<usize>) = near
            .into_iter()
            .partition(|&i| self.is_of_other(&sessions[i], record));
        let [first, ref others @ ..] = near[..] else {
            return match next[..] {
                [] => Found::None,
                _ => Found::Unclear(next),
            };
        };
        let is_one = match others {
            [] => true,
            [other] => self.other_half(sessions, first) == Some(*other),
            _ => false,
        };
        let can_be = is_desktop(first) != is_console && !sessions[first].address_by_time;
        // Of this record itself, too, where the address is blank.
        let own = if is_console {
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        } else {
            None
        };
        let span = NEAR_RDP * 2;
        let is_alone = self.unnamed.near(user, e.time, span).0.len() == 1
            && !self.clients.others(user, e.time, span, own);
        if all && is_one && can_be && is_alone {
            Found::Logon(first)
        } else {
            near.extend(next);
            Found::Unclear(near)
        }
    }

    /// The logon of a connection from `ip` at `at`. The nearest desktop logon
    /// or unlock that names the client is the connection's. Otherwise one with no
    /// address is, unless another client is near. A share is opened by the
    /// same kind of logon as network level authentication, and an unlock with
    /// no address can be someone at the console, so either of those must be
    /// the only logon there is.
    fn find(&self, sessions: &[Session], record: &Record, ip: IpAddr) -> Found {
        let (account, at, user) = (&*record.account, record.e.time, record.user());
        let (mut near, all) = self.desktops.near(user, at, NEAR_RDP);
        let is_unlock = |i: usize| sessions[i].logon_type == Some(7);
        // An unlock is of a new desktop only if no other logon is near.
        let can_unlock = record.is_back() || near.iter().all(|&i| is_unlock(i));
        near.retain(|&i| {
            let s = &sessions[i];
            let is_of = can_unlock || !is_unlock(i);
            is_of && can_have(s, record) && same_domain(&s.account, account, self.own)
        });
        let is_of_other = |i: &usize| self.is_of_other(&sessions[*i], record);
        let mut others;
        (others, near) = near.into_iter().partition(is_of_other);
        // The nearest before the connection, else the nearest after.
        near.sort_by_key(|&i| {
            let start = sessions[i].start;
            (start > at, start.signed_duration_since(at).abs(), i)
        });
        let is_desktop = |i: usize| matches!(sessions[i].logon_type, Some(10 | 12));
        // An address from an earlier connection is not in the logon's record.
        let recorded = |i: usize| sessions[i].from_ip.filter(|_| !sessions[i].address_by_time);
        let named = |i: usize| recorded(i) == Some(ip);
        let of = |desktop: bool, wanted: &dyn Fn(usize) -> bool| -> Vec<usize> {
            let near = near.iter().copied();
            near.filter(|&i| is_desktop(i) == desktop && wanted(i))
                .collect()
        };
        if let Some(&i) = near.iter().find(|&&i| named(i)) {
            return Found::Logon(i);
        }

        let known = |i: usize| sessions[i].from_ip;
        others.retain(|&i| known(i).is_none_or(|from| from == ip || from.is_loopback()));
        let blank = of(true, &|i| {
            let is_none = |from: Option<IpAddr>| from.is_none_or(|from| from.is_loopback());
            is_none(recorded(i)) && (is_none(known(i)) || known(i) == Some(ip))
        });
        let unlocks = of(false, &|i| {
            record.is_back() && known(i).is_none_or(|from| from == ip || from.is_loopback())
        });
        let (mut networks, all_networks) = self.networks.near(&client_key(user, ip), at, NEAR_RDP);
        networks.retain(|&i| {
            let s = &sessions[i];
            s.start <= at && can_have(s, record) && same_domain(&s.account, account, self.own)
        });
        let (taken, networks): (Vec<_>, Vec<_>) = networks.into_iter().partition(is_of_other);
        others.extend(taken);
        // A logon this near can have its own line as far away again.
        let rivals = self.clients.others(user, at, NEAR_RDP * 2, Some(ip));
        // And an unlock can be of who came back to the console then.
        let is_local = !self.local.near(user, at, NEAR_RDP * 2).0.is_empty();
        match (blank.first(), networks.as_slice(), unlocks.as_slice()) {
            (Some(&i), _, _) if !rivals => return Found::Logon(i),
            (None, &[i], []) if all && all_networks => return Found::Logon(i),
            (None, [], &[i]) if all && !rivals && !is_local && !self.at_console(user, at) => {
                return Found::Logon(i);
            }
            (None, [], []) if others.is_empty() => return Found::None,
            _ => {}
        }
        Found::Unclear([blank, networks, unlocks, others].concat())
    }

    fn at_console(&self, user: &str, at: DateTime<Utc>) -> bool {
        let boot = self.host.boots.at(at).index;
        self.at_console.contains(&(user.to_lowercase(), boot))
    }

    /// An elevated desktop logon is two sessions that name each other.
    fn other_half(&self, sessions: &[Session], index: usize) -> Option<usize> {
        let s = &sessions[index];
        let key = SessionKey {
            boot: s.key?.boot,
            logon: s.linked?,
        };
        let other = *self.by_key.get(&key)?;
        let same = sessions[other].linked == Some(s.key?.logon) && other != index;
        (same && fits(&sessions[other], &s.account, s.from_ip, self.own)).then_some(other)
    }
}

/// Whether a disconnection is from another source than a session was last used
/// from: the record of the end of that one is lost.
fn is_from_other(s: &Session, record: &Record) -> bool {
    let source = (record.ip(), record.is_console());
    source != (None, false) && last_source(s) != source
}

fn client_key(user: &str, ip: IpAddr) -> String {
    format!("{user}|{ip}")
}

/// How far a desktop can be from the connection that it came of.
const CONNECTED: TimeDelta = TimeDelta::seconds(60);

/// The desktops and returns that a connection by Remote Desktop can be of.
struct Reached {
    /// By user, and by address, as a connection does not always name the user.
    near: Timeline,
    /// From where each was. Not at the console.
    from: Vec<Option<IpAddr>>,
    /// The sessions from another computer that no record names, by user.
    unnamed: Timeline,
}

impl Reached {
    fn new(sessions: &[Session], records: &[Record]) -> Reached {
        let is_begin = |r: &&Record| !r.is_end() && r.e.event_id != 23 && !r.is_console();
        let records = records.iter().filter(is_begin);
        let records = records.map(|r| (r.user(), r.e.time, r.ip()));
        let is_desktop = |s: &&Session| {
            let is_remote = s.remote || s.from_ip.is_some();
            !s.failed && !s.at_screen && is_remote && matches!(s.logon_type, Some(7 | 10 | 12))
        };
        let logons = sessions.iter().filter(is_desktop);
        let logons = logons.map(|s| (s.user(), s.start, s.from_ip));
        let (mut near, mut from) = (Timeline::default(), Vec::new());
        for (user, at, ip) in records.chain(logons) {
            near.insert(user, at, from.len());
            if let Some(ip) = ip {
                near.insert(&client_key("", ip), at, from.len());
            }
            from.push(ip);
        }
        let is_unnamed = |s: &Session| {
            let is_back = |back: &Return| !back.is_here && back.from_ip.is_none();
            let is_desktop = s.remote && matches!(s.logon_type, Some(10 | 12));
            let is_one =
                is_desktop || s.is_unsourced_desktop() || s.came_back.as_ref().is_some_and(is_back);
            !s.failed && s.from_ip.is_none() && s.partial.is_none() && is_one
        };
        let unnamed = Timeline::of(sessions, |s| is_unnamed(s).then(|| s.user().to_owned()));
        Reached {
            near,
            from,
            unnamed,
        }
    }

    /// Whether a record tells of the connection: one with its address, or any,
    /// where it has none itself.
    fn is_told(&self, user: &str, at: DateTime<Utc>, ip: Option<IpAddr>) -> bool {
        let of_client = ip.map(|ip| client_key("", ip));
        let key = match (user, &of_client) {
            ("", Some(key)) => key,
            _ => user,
        };
        let (near, _) = self.near.near(key, at, CONNECTED);
        near.iter().any(|&n| ip.is_none() || self.from[n] == ip)
    }

    /// The first session after the connection that no record gives an address.
    fn first(&self, sessions: &[Session], user: &str, at: DateTime<Utc>) -> Option<usize> {
        let (near, _) = self.unnamed.near(user, at, CONNECTED);
        let after = near
            .into_iter()
            .filter(|&i| at.signed_duration_since(sessions[i].start) <= NEAR);
        after.min_by_key(|&i| (sessions[i].start, i))
    }
}

/// 1149, a connection by Remote Desktop. Where a desktop of the same user and
/// address is near, that tells of it. Else a desktop near it from a computer
/// that no record names gets its address, by the time alone, when there is no
/// other connection which that can be of. It is one of its own where there is
/// none; the console never tells of it.
pub(super) fn add_connections(
    host: &Host,
    own: &Own,
    sessions: &mut Vec<Session>,
    (asked, events): (&[&RawEvent], &[&RawEvent]),
) {
    if asked.is_empty() {
        return;
    }
    let reached = Reached::new(sessions, &records(host, own, events));
    let read = |e: &RawEvent| {
        let get = |name| clean(e.fields.get(name)).to_owned();
        let user = split_account(&get("Param1")).1.to_owned();
        (
            account(&get("Param2"), &get("Param1")),
            user,
            address(&get("Param3")),
        )
    };
    let mut alone = Vec::new();
    // Those that can be of a session, by that.
    let mut found = BTreeMap::<usize, Vec<(IpAddr, &RawEvent)>>::new();
    for &e in asked {
        let (_, user, ip) = read(e);
        if reached.is_told(&user, e.time, ip) {
            continue;
        }
        let first = reached.first(sessions, &user, e.time);
        match ip.filter(|ip| !ip.is_loopback()).zip(first) {
            Some((ip, first)) => found.entry(first).or_default().push((ip, e)),
            None => alone.push(e),
        }
    }
    let keys = sessions.iter().enumerate().filter(|_| !found.is_empty());
    let by_key: HashMap<SessionKey, usize> = keys.filter_map(|(i, s)| Some((s.key?, i))).collect();
    let mut returns = HashMap::<String, IpAddr>::new();
    for (i, of) in found {
        let ip = of[0].0;
        if of.iter().any(|(other, _)| *other != ip) {
            alone.extend(of.into_iter().map(|(_, e)| e));
            continue;
        }
        let key = sessions[i].key.zip(sessions[i].linked);
        let half = key.and_then(|(key, linked)| {
            let half = *by_key.get(&SessionKey {
                boot: key.boot,
                logon: linked,
            })?;
            let s = &sessions[half];
            (s.linked == Some(key.logon) && s.from_ip.is_none()).then_some(half)
        });
        for i in [Some(i), half].into_iter().flatten() {
            for (_, e) in &of {
                sessions[i].connected(Method::Rdp, Some(ip), SourceRef::of(host, e));
            }
            sessions[i].remote = true;
            returns.insert(sessions[i].id.clone(), ip);
        }
    }
    if !returns.is_empty() {
        returns::from_connections(sessions, &returns);
    }
    for e in alone {
        let (account, _, ip) = read(e);
        let mut s = Session::new(host, e, account);
        s.partial = Some(Partial::Connection);
        s.end = Some(e.time);
        (s.from_ip, s.remote, s.is_double) = (ip, true, true);
        s.methods.insert(Method::Rdp);
        sessions.push(s);
    }
}

/// WinRM 91, a shell opened by a client. It may name the account and address
/// at the end of its text, and the account's SID as the record's user. One
/// logon can open several. A share can be opened by a logon that looks the
/// same, so a shell joins only when there is one logon it can be. When another
/// client of the user has a shell near, it joins none: its own logon can be an
/// older one, and the one near the other client's. Nor does it join a new one
/// while an earlier one of its client may be open. The shells that join none
/// become sessions, one for those of an account and client within [`NEAR`].
pub(super) fn add_winrm(host: &Host, own: &Own, sessions: &mut Vec<Session>, shells: &[&RawEvent]) {
    let wanted =
        |s: &Session| !s.failed && s.logon_type == Some(3) && !s.asked_locally && !s.by_sshd;
    let users = Timeline::of(sessions, |s| wanted(s).then(|| s.user().to_owned()));
    let sids = Timeline::of(sessions, |s| wanted(s).then(|| s.sid.clone()));
    let clients = |user: fn(&RawEvent) -> &str| {
        let lines = shells.iter().map(|e| (user(e), e.time, shell_of(e).1));
        Clients::new(lines.filter(|(user, ..)| !user.is_empty()))
    };
    let clients_by_user = clients(|e| split_account(shell_of(e).0).1);
    let clients_by_sid = clients(|e| &e.user_sid);
    // The logons each client's shells joined, by the user's name and by SID,
    // and when each last had a shell, or one that may be its.
    let mut joined = HashMap::<(String, Option<IpAddr>), Vec<(usize, DateTime<Utc>)>>::new();
    // The newest session of each account and client with no 4624, and the
    // logons it may be.
    let mut alone = HashMap::<(String, IpAddr), (usize, Vec<usize>)>::new();
    for e in shells {
        let (name, ip) = shell_of(e);
        let (domain, user) = split_account(name);
        let account = account(domain, user);
        let (mut near, all_users) = users.near(user, e.time, NEAR);
        let (by_sid, all_sids) = sids.near(&e.user_sid, e.time, NEAR);
        near.extend(by_sid);
        near.sort_unstable();
        near.dedup();
        near.retain(|&i| fits(&sessions[i], &account, ip, own));
        // WinRM logons have no address of their own, and those for shares do.
        let unaddressed = |i: usize| sessions[i].from_ip.is_none() || sessions[i].address_by_time;
        if near.iter().any(|&i| unaddressed(i)) {
            near.retain(|&i| unaddressed(i));
        }
        let mut earlier = Vec::new();
        for key in [user, &e.user_sid] {
            let Some(logons) = joined.get_mut(&(key.to_lowercase(), ip)) else {
                continue;
            };
            logons.retain(|&(i, last)| {
                e.time.signed_duration_since(last) <= OPEN && may_be_open(host, &sessions[i], e)
            });
            for (i, last) in logons {
                if same_domain(&sessions[*i].account, &account, own) {
                    *last = e.time;
                    earlier.push(*i);
                }
            }
        }
        // The other's logon and shell can each be `NEAR` further away.
        let rivals = |i: usize| {
            let (user, sid) = (sessions[i].user(), &sessions[i].sid);
            clients_by_user.others(user, e.time, NEAR * 2, ip)
                || clients_by_sid.others(sid, e.time, NEAR * 2, ip)
        };
        let only = match near.as_slice() {
            &[i] if all_users && all_sids && !rivals(i) => {
                Some(i).filter(|i| earlier.iter().all(|earlier| earlier == i))
            }
            _ => None,
        };
        if let Some(i) = only {
            let s = &mut sessions[i];
            s.connected(Method::WinRm, ip, SourceRef::of(host, e));
            s.remote = s.from_ip.is_none_or(|ip| !own.is_address(ip, s.start));
            if earlier.is_empty() {
                let last = s.start.max(e.time);
                for key in BTreeSet::from([s.user().to_lowercase(), s.sid.to_lowercase()]) {
                    if !key.is_empty() {
                        joined.entry((key, ip)).or_default().push((i, last));
                    }
                }
            }
            continue;
        }
        near.extend(earlier);
        near.sort_unstable();
        near.dedup();

        // The record's user can be the service's own instead of the client.
        let sid = Some(e.user_sid.as_str())
            .filter(|sid| sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-"))
            .unwrap_or("");
        let who = if account.is_empty() {
            sid.to_owned()
        } else {
            account.to_lowercase()
        };
        let client = ip.filter(|_| !who.is_empty()).map(|ip| (who, ip));
        if let Some((i, may_be)) = client.as_ref().and_then(|client| alone.get_mut(client)) {
            if e.time.signed_duration_since(sessions[*i].start) <= NEAR {
                sessions[*i].sources.push(SourceRef::of(host, e));
                sessions[*i].recovered &= e.recovered;
                // Enough to count from; see `ambiguous_more`.
                if may_be.len() < CANDIDATES {
                    near.retain(|i| !may_be.contains(i));
                    may_be.extend(near);
                    let (listed, more) = may_be_same(may_be, sessions);
                    sessions[*i].ambiguous_with = listed;
                    sessions[*i].ambiguous_more = more;
                }
                continue;
            }
        }
        let mut s = Session::new(host, e, account);
        s.sid = sid.to_owned();
        s.from_ip = ip;
        s.remote = ip.is_none_or(|ip| !own.is_address(ip, e.time));
        s.methods.insert(Method::WinRm);
        (s.ambiguous_with, s.ambiguous_more) = may_be_same(&near, sessions);
        if let Some(client) = client {
            alone.insert(client, (sessions.len(), near));
        }
        sessions.push(s);
    }
}

/// Whether nothing shows that `s` had ended when `e` was written.
fn may_be_open(host: &Host, s: &Session, e: &RawEvent) -> bool {
    let ended = s.end_certain && s.end.is_some_and(|end| end <= e.time);
    !ended && host.boots.same_boot(s.start, e.time) != SameBoot::No
}

/// OpenSSH 4. sshd asks Windows for a network logon, or with a password a
/// cleartext one, so each login has its own 4624 or 4625 at most.
pub(super) fn add_ssh(host: &Host, own: &Own, sessions: &mut Vec<Session>, events: &[&RawEvent]) {
    let refusals = events.iter().filter_map(|&e| {
        let (user, ip) = ssh_not_let_in(e.fields.get("payload"))?;
        Some((e, user, ip))
    });
    let refusals: Vec<_> = refusals.collect();
    let events = events
        .iter()
        .map(|e| (*e, ssh_login(e.fields.get("payload"))));
    let events: Vec<_> = events.collect();
    for failed in [false, true] {
        let logins: Vec<_> = events
            .iter()
            .filter_map(|&(e, login)| Some((e, login?)))
            .filter(|(_, login)| login.failed == failed)
            .collect();
        let readings = if failed {
            Vec::new()
        } else {
            read_processes(host, own, &events, &logins)
        };
        join_ssh(host, own, sessions, &logins, readings);
    }

    // The sessions with no 4624 end with their connection, which the client's
    // address and port name.
    let mut open = HashMap::<(IpAddr, u16), usize>::new();
    let alone: HashMap<String, usize> = sessions
        .iter()
        .enumerate()
        .filter(|(_, s)| s.key.is_none() || s.key_by.is_some())
        .filter(|(_, s)| !s.failed && s.methods.contains(&Method::Ssh))
        .map(|(i, s)| (s.id.clone(), i))
        .collect();
    for (e, login) in events {
        if let Some(client) = ssh_disconnected(e.fields.get("payload")) {
            if let Some(i) = open.remove(&client) {
                disconnect(host, &mut sessions[i], e);
            }
        } else if let Some(login) = login.filter(|login| !login.failed) {
            let Some(ip) = login.ip else { continue };
            open.remove(&(ip, login.port));
            if let Some(&i) = alone.get(&record_id(e)) {
                open.insert((ip, login.port), i);
            }
        }
    }
    judge_lookups(host, sessions, &refusals);
    stand_in::join_lookups(host, sessions);
    stand_in::settle(host, sessions);
}

/// How long a client can take to give a password or key: sshd's own limit is two
/// minutes, unless it is set otherwise.
const GRACE: TimeDelta = TimeDelta::minutes(2);

/// Tells the logons that sshd asked for to look up a user from those of a login.
/// `refusals` are the lines of connections that ended before the user was let
/// in. Such a line and the logons are of one process, which serves one client.
fn judge_lookups(host: &Host, sessions: &mut Vec<Session>, refusals: &[(&RawEvent, &str, IpAddr)]) {
    let mut by_process: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, s) in sessions.iter_mut().enumerate() {
        let is_other = !s.by_sshd || s.methods.contains(&Method::Ssh) && !s.failed;
        if is_other || s.failed && !s.methods.contains(&Method::Ssh) {
            continue;
        }
        if !s.failed {
            if s.logon_type != Some(3) {
                continue;
            }
            s.asked_by_sshd = Some(Asked::Unknown);
        }
        if let Some(process) = s.process_id {
            by_process.entry(process).or_default().push(i);
        }
    }
    let mut merged = HashSet::new();
    for &(e, user, ip) in refusals {
        let user = split_account(user).1.to_lowercase();
        let is_of_it = |&i: &usize| {
            let s = &sessions[i];
            let before = e.time.signed_duration_since(s.start);
            before >= -NEAR
                && before <= GRACE + NEAR
                && !merged.contains(&i)
                && s.user().to_lowercase() == user
                && host.boots.same_boot(s.start, e.time) != SameBoot::No
        };
        let same = by_process.get(&e.process_id).into_iter().flatten();
        let same: Vec<usize> = same.copied().filter(is_of_it).collect();
        // A password that was refused has a failed logon of its own.
        let failed = same.iter().copied().find(|&i| sessions[i].failed);
        let Some(kept) = failed.or(same.first().copied()) else {
            continue;
        };
        let lookups = same.iter().copied();
        let lookups = lookups.filter(|&i| i != kept && !sessions[i].failed);
        let lookups: Vec<usize> = lookups.collect();
        for &i in &lookups {
            let sources = std::mem::take(&mut sessions[i].sources);
            sessions[kept].sources.extend(sources);
            let logon = sessions[i].key.map(|key| key.logon);
            sessions[kept].looked_up.extend(logon);
        }
        merged.extend(lookups);
        let s = &mut sessions[kept];
        if s.failed {
            continue;
        }
        s.connected(Method::Ssh, Some(ip), SourceRef::of(host, e));
        s.by_time.remove(&Method::Ssh);
        s.address_by_time = false;
        s.asked_by_sshd = Some(Asked::NotLetIn);
        s.failed = true;
        s.looked_up.extend(s.key.map(|key| key.logon));
        (s.key, s.linked) = (None, None);
        (s.end, s.end_certain) = (None, false);
    }
    let mut at = 0;
    sessions.retain(|_| {
        at += 1;
        !merged.contains(&(at - 1))
    });
}

/// What sshd's processes say about each of `logins`.
fn read_processes(
    host: &Host,
    own: &Own,
    lines: &[(&RawEvent, Option<SshLogin>)],
    logins: &[(&RawEvent, SshLogin)],
) -> Vec<Reading> {
    let accepted = logins.iter().map(|&(e, login)| Login {
        e,
        account: login.user,
    });
    let closed = lines.iter().map(|&(e, _)| e);
    let closed = closed.filter(|e| ssh_disconnected(e.fields.get("payload")).is_some());
    let (accepted, closed): (Vec<_>, Vec<_>) = (accepted.collect(), closed.collect());
    sshd::read(host, own, &accepted, &closed)
}

/// The 4624 sessions by logon ID, each list in the order of their records.
struct ByLogon(HashMap<LogonId, Vec<usize>>);

impl ByLogon {
    fn of(sessions: &[Session]) -> ByLogon {
        let mut by_logon: HashMap<LogonId, Vec<usize>> = HashMap::new();
        for (i, s) in sessions.iter().enumerate() {
            if let Some(key) = s.key.filter(|_| !s.failed) {
                by_logon.entry(key.logon).or_default().push(i);
            }
        }
        ByLogon(by_logon)
    }

    /// The sessions that can have had this logon ID at that time.
    fn at(&self, host: &Host, sessions: &[Session], id: LogonId, at: DateTime<Utc>) -> Vec<usize> {
        let same = self.0.get(&id).into_iter().flatten().copied();
        let may_be = |&i: &usize| {
            let s = &sessions[i];
            let begun = s.start.signed_duration_since(at) <= NEAR;
            let ended = s.end_certain && s.end.is_some_and(|end| end < at);
            begun && !ended && host.boots.same_boot(s.start, at) != SameBoot::No
        };
        same.filter(may_be).collect()
    }
}

const OTHER_4624: &str = "that login has another logon by its 4624";
const DENIED: &str = "its 4624 gives another user or address";

/// The ways to find a login's logon, each for those that the ones before it
/// left.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// The processes prove its ID, and a 4624 has that.
    SameId,
    /// A 4624 with the line's process ID.
    ByProcess,
    /// The processes prove its ID, and its 4624 is lost.
    IdAlone,
    /// The processes make an ID likely, and a 4624 has that.
    LikelyId,
    /// By time, and else by processes that prove nothing.
    Near,
}

/// Joins lines that all succeeded, or all failed, to their logons. The others
/// become sessions. `readings` are what the processes say about each line.
fn join_ssh(
    host: &Host,
    own: &Own,
    sessions: &mut Vec<Session>,
    logins: &[(&RawEvent, SshLogin)],
    mut readings: Vec<Reading>,
) {
    let failed = logins.first().is_some_and(|(_, login)| login.failed);
    let lines = logins.iter().map(|(e, login)| {
        let (domain, user) = split_account(login.user);
        Line {
            at: e.time,
            account: account(domain, user),
            ip: login.ip,
            process_id: Some(e.process_id).filter(|&id| id != 0),
        }
    });
    let mut joins = Joins::new(own, lines.collect(), sessions, failed);
    let by_logon = ByLogon::of(sessions);
    readings.resize_with(logins.len(), Reading::default);
    // The 4624 of the logon that the processes give each line, unless that
    // denies it.
    let mut holders = vec![None; logins.len()];
    for (n, reading) in readings.iter_mut().enumerate() {
        let Some(started) = &reading.started else {
            continue;
        };
        match *by_logon.at(host, sessions, started.logon, started.at) {
            [] => {}
            [i] if fits(
                &sessions[i],
                &joins.lines[n].account,
                joins.lines[n].ip,
                own,
            ) && same_user(&sessions[i], &joins.lines[n]) =>
            {
                holders[n] = Some(i);
            }
            _ => reading.contest(DENIED),
        }
    }

    let mut waiting: Vec<usize> = (0..logins.len()).collect();
    for way in [
        Way::SameId,
        Way::ByProcess,
        Way::IdAlone,
        Way::LikelyId,
        Way::Near,
    ] {
        waiting.retain(|&n| {
            let (e, login) = &logins[n];
            let reading = &mut readings[n];
            let is_exact = reading.is_exact();
            let found = match way {
                Way::SameId | Way::LikelyId => {
                    let Some(i) = holders[n].filter(|_| is_exact || way == Way::LikelyId) else {
                        return true;
                    };
                    if sessions[i].methods.contains(&Method::Ssh) {
                        reading.contest("another login, too");
                        return true;
                    }
                    joins.settle(n, Some((i, &sessions[i])));
                    Found::Logon(i)
                }
                Way::IdAlone if is_exact => Found::None,
                Way::IdAlone => return true,
                Way::ByProcess | Way::Near => joins.take(n, sessions, way == Way::ByProcess),
            };
            let may_be = match found {
                Found::Logon(i) => {
                    let started = reading.started.as_ref().map(|started| started.logon);
                    let same = started == sessions[i].key.map(|key| key.logon);
                    if started.is_some() && !same {
                        reading.contest(OTHER_4624);
                    }
                    report(host, &mut sessions[i], (e, login.ip), reading);
                    return false;
                }
                _ if way == Way::ByProcess => return true,
                Found::Unclear(logons) => logons,
                Found::None => Vec::new(),
            };
            let mut s = Session::new(host, e, joins.lines[n].account.clone());
            s.failed = login.failed;
            s.auth = login.method.to_owned();
            s.from_ip = login.ip;
            s.process_id = joins.lines[n].process_id;
            s.remote = true;
            s.methods.insert(Method::Ssh);
            if let Some(started) = reading.started.take() {
                let logon = started.logon;
                s.key = Some(SessionKey {
                    boot: s.boot,
                    logon,
                });
                if started.by.link == Link::TimeOnly {
                    s.by_time.insert(Method::Ssh);
                }
                s.key_by = Some(started.by);
                s.sources.extend(started.sources);
                joins.settle(n, None);
            }
            // Of what is only likely, the logons near can be this one, too.
            (s.ambiguous_with, s.ambiguous_more) = may_be_same(&may_be, sessions);
            s.contested.append(&mut reading.contested);
            sessions.push(s);
            false
        });
    }
}

/// Whether a 4624 names the user of a line, or nobody.
fn same_user(s: &Session, line: &Line) -> bool {
    s.user().is_empty() || s.user().to_lowercase() == line.user().to_lowercase()
}

/// Adds the line of a login to its 4624's session, and what the processes say.
fn report(
    host: &Host,
    s: &mut Session,
    (line, ip): (&RawEvent, Option<IpAddr>),
    reading: &mut Reading,
) {
    s.connected(Method::Ssh, ip, SourceRef::of(host, line));
    s.remote = true;
    s.contested.append(&mut reading.contested);
    let Some(started) = reading.started.take() else {
        return;
    };
    let sure = host.boots.same_boot(s.start, started.at) == SameBoot::Yes && !s.recovered;
    if started.by.link == Link::Exact && sure {
        s.by_time.remove(&Method::Ssh);
        s.address_by_time = false;
    }
    s.sources.extend(started.sources);
}
