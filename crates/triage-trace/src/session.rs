//! Logon sessions, from the records of one host.

use crate::routine::{reason, Own};
use crate::{Host, LogonId, RawEvent, SameBoot};
use chrono::{DateTime, TimeDelta, Utc};
use joins::{add_connections, add_rdp, add_ssh, add_winrm, same_domain};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use triage_core::timestamp::{dt_to_iso8601, TimeRange};

mod joins;
mod ps_direct;
mod rdp_refused;
mod returns;
mod sshd;
mod stand_in;
mod text;

pub(crate) use rdp_refused::desktop_client;
pub(crate) use returns::{client, Return, Tie};
pub(crate) use text::{
    account, address, clean, guid, logon_id, split_account, ssh_invalid, ssh_login,
};

const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
const RCM: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational";
const WINRM: &str = "Microsoft-Windows-WinRM/Operational";
const OPENSSH: &str = "OpenSSH/Operational";
/// OpenSSH's server. Version 9.8 split it into these.
const SSHD: [&str; 3] = ["sshd.exe", "sshd-session.exe", "sshd-auth.exe"];

/// Whether a program is one of OpenSSH's server.
pub(crate) fn is_sshd(image: &str) -> bool {
    let name = image.rsplit('\\').next().unwrap_or(image);
    SSHD.iter().any(|sshd| name.eq_ignore_ascii_case(sshd))
}

/// The programs of Windows that log on who signs in at the host. One of those
/// that ask for a password in a desktop, such as `consent.exe`, tells nothing of
/// where its user is, and a tool that runs as the system can be used from
/// anywhere.
const LOGON_SCREEN: [&str; 4] = ["svchost.exe", "winlogon.exe", "wininit.exe", "lsass.exe"];

/// Whether a program is one of those, or the record does not name it.
fn is_logon_screen(image: &str) -> bool {
    let image = image.to_ascii_lowercase();
    let own = image
        .get(1..)
        .and_then(|path| path.strip_prefix(r":\windows\system32\"));
    clean(&image).is_empty() || own.is_some_and(|name| LOGON_SCREEN.contains(&name))
}

/// How far from a logon the records of what made it can be.
const NEAR: TimeDelta = TimeDelta::seconds(5);
/// LOCAL SERVICE, NETWORK SERVICE, ANONYMOUS and SYSTEM: sessions that last
/// as long as the boot, and get a new 4624 for each use.
pub(crate) const BUILT_IN: [LogonId; 4] = [
    LogonId(0x3e4),
    LogonId(0x3e5),
    LogonId(0x3e6),
    LogonId::SYSTEM,
];

/// The record, or file, a statement rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRef {
    pub host: String,
    pub file: String,
    pub channel: Option<String>,
    pub event_id: Option<u32>,
    pub record_id: Option<u64>,
    /// When the record was written; `None` for a file or a whole log. Record
    /// numbers start again when a log is cleared, so a number alone can name
    /// two records.
    pub time: Option<DateTime<Utc>>,
}

impl SourceRef {
    pub(crate) fn of(host: &Host, e: &RawEvent) -> SourceRef {
        SourceRef {
            host: host.name.clone(),
            file: e.file.display().to_string(),
            channel: Some(e.channel.clone()),
            event_id: Some(e.event_id),
            record_id: Some(e.record_id),
            time: Some(e.time),
        }
    }
}

/// Whether records prove a link, or are only near each other in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Exact,
    TimeOnly,
}

impl Link {
    /// As the output files write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Link::Exact => "exact",
            Link::TimeOnly => "time_only",
        }
    }
}

impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// How a session was made. The first six are named only with evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Method {
    WinRm,
    Wmi,
    Rdp,
    Ssh,
    Smb,
    PsDirect,
    Network,
    Console,
    Service,
    Other,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::WinRm => "WinRM",
            Method::Wmi => "WMI",
            Method::Rdp => "RDP",
            Method::Ssh => "SSH",
            Method::Smb => "SMB",
            Method::PsDirect => "PowerShell Direct",
            Method::Network => "network logon",
            Method::Console => "console",
            Method::Service => "service",
            Method::Other => "other",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// What ties other records to a session. Two sessions can share one: Windows
/// may log an ID on again after its logoff, and [`crate::BootMap`] cannot tell
/// boots apart where `System` records are lost. So compare the times too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey {
    pub boot: u32,
    pub logon: LogonId,
}

/// How a logon ID is known that no 4624 gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBy {
    pub link: Link,
    pub basis: String,
}

/// A session whose beginning no record shows, and what is there instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Partial {
    /// A disconnection: somebody was there until then.
    End,
    /// A connection by Remote Desktop with no desktop after it.
    Connection,
}

/// What a logon is that OpenSSH's server asked Windows for by itself, to look up
/// a user, and that no line in its log says was let in. It does so before it
/// checks a password or key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Asked {
    /// Its log says that the connection ended before the user was let in.
    NotLetIn,
    /// Nothing tells whether the user was let in.
    Unknown,
    /// Windows refused the look-up, so there was no logon at all.
    NotFound,
    /// It checked a password for a user that the host does not have.
    NoUser,
}

impl Asked {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Asked::NotLetIn => "the SSH connection ended before the server let the user in",
            Asked::Unknown => {
                "made by the SSH server, which does so before it checks a password, too: it does \
                 not show that somebody logged in"
            }
            Asked::NotFound => {
                "the SSH server could not look the user up in Windows, and no record tells of a \
                 password or key; each is one connection (the server then tries as \
                 FakeDomain\\FakeUser, which nobody typed)"
            }
            Asked::NoUser => {
                "NOUSER is the SSH server's own name for a user that the host does not have"
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    /// Names the record the session was first seen in, so it is the same in
    /// every run over the same evidence.
    pub id: String,
    pub host: String,
    /// `None` for a failed logon, and for one known only from the records of
    /// Remote Desktop, WinRM or OpenSSH, which have no logon ID, unless the
    /// processes of OpenSSH's server give it.
    pub key: Option<SessionKey>,
    /// For a `key` with no 4624.
    pub key_by: Option<KeyBy>,
    /// `DOMAIN\user`, or `user` when the record gives no domain.
    pub account: String,
    pub sid: String,
    pub logon_type: Option<u32>,
    pub auth: String,
    pub start: DateTime<Utc>,
    /// The logoff, else the next boot. For a session with no 4624, the end of
    /// its connection. `None`: not known to have ended.
    pub end: Option<DateTime<Utc>>,
    /// Whether a live logoff or disconnection record, surely of this boot,
    /// gave `end`.
    pub end_certain: bool,
    /// As recorded, so it can be the host's own.
    pub from_ip: Option<IpAddr>,
    /// Another computer's name, as the client gave it.
    pub from_name: String,
    /// Lower case, without braces.
    pub logon_guid: Option<String>,
    /// The account that a logon with new credentials (type 9) uses on other
    /// computers. On this one it stays `account`.
    pub outbound_account: Option<String>,
    /// The other half of an elevated logon.
    pub linked: Option<LogonId>,
    pub methods: BTreeSet<Method>,
    pub failed: bool,
    pub elevated: bool,
    /// Known only from records recovered from slack.
    pub recovered: bool,
    /// Why the session is hidden by default.
    pub routine: Option<&'static str>,
    /// What is odd about the address that a computer account came from, where
    /// that is why it is not routine.
    pub(crate) out_of_place: String,
    /// What else a client calls itself that can be this one's, and where that
    /// is said. "" for nothing.
    pub(crate) called: String,
    /// The record the session was first seen in, then the others.
    pub sources: Vec<SourceRef>,
    /// The methods that rest only on records near the logon in time.
    pub by_time: BTreeSet<Method>,
    /// Whether `from_ip` rests only on such a record.
    pub address_by_time: bool,
    /// What other records of it have for `from_ip`.
    pub other_ips: BTreeSet<IpAddr>,
    /// For an SSH, WinRM or Remote Desktop session with no 4624 of its own:
    /// the IDs of the sessions it may be, when which one could not be told.
    pub ambiguous_with: Vec<String>,
    /// How many more there were than `ambiguous_with` lists. A lower bound:
    /// only the logons nearest in time are compared, so a burst can hold more.
    pub ambiguous_more: u32,
    /// Whether somebody came back to a Remote Desktop session that was there:
    /// no new logon, and what ran in it can be older.
    pub reconnect: bool,
    /// It has no start and no logon of its own then, and `start` is the time of
    /// that one record.
    pub partial: Option<Partial>,
    /// The number Windows gave its desktop, by a Remote Desktop record. It
    /// means something in one boot.
    pub desktop: Option<u32>,
    /// The boot of the host it began in, as in [`SessionKey`].
    pub boot: u32,
    pub(crate) remote: bool,
    /// The logon on the host whose process asked for this one, as `runas` does.
    /// `None` where the record names none, or one that is built in, such as the
    /// system's.
    pub asked_by: Option<LogonId>,
    /// The `id` of the session that `asked_by` is, where it is one alone and
    /// was open then.
    pub(crate) made_in: Option<String>,
    /// Whether Windows itself asked for it, for somebody at the host.
    pub(crate) at_screen: bool,
    /// The logon whose desktop somebody took up again, by a 4778. It can be one
    /// whose start is not in the logs.
    pub returned_to: Option<LogonId>,
    /// What the client of a return calls itself, by a 4778. No proof of what
    /// it is.
    pub client_name: String,
    /// Whether nothing but the time says that the record of a new desktop is of
    /// this logon: they name no address that is the same, or the record is before
    /// the logon.
    pub(crate) desktop_by_time: bool,
    /// Of a return: what its record says.
    came_back: Option<Return>,
    /// When its desktop is known to have ended, or to be of somebody else.
    desktop_until: Option<DateTime<Utc>>,
    /// The returns to its desktop.
    pub(crate) taken_up: Vec<Return>,
    /// When somebody was disconnected from its desktop, or left it so, in the
    /// order of time. Not the end of a connection that a logoff brings.
    pub(crate) disconnected: BTreeSet<DateTime<Utc>>,
    /// When its user signed out of the desktop, by the record of the user's own
    /// logoff or of the end of the desktop. A 4634 alone does not show it: one
    /// half of an elevated logon can end long before the other.
    pub(crate) signed_out: Option<DateTime<Utc>>,
    /// All returns of its user in that boot that no record ties to a desktop.
    /// See [`Session::returns`].
    pub(crate) maybe_taken_up: Arc<[Return]>,
    /// Of a return: whether it is known to which logon it is.
    is_tied: bool,
    /// Whether it is a return to the desktop of a session with a logon ID, by a
    /// 4778, or by a record that names no other computer. It is no second one to
    /// choose from.
    pub(crate) is_double: bool,
    /// Whether it is the elevated half, or the other, of a logon or a return that
    /// is another session already: the two are one.
    pub(crate) is_second_half: bool,
    /// Whether a process on the host asked for the logon, whoever ran it.
    asked_locally: bool,
    /// Whether that process is OpenSSH's, and its ID.
    by_sshd: bool,
    process_id: Option<u32>,
    /// Whether a service of Windows asked for a logon as at the console, and
    /// whether that is no more than the greeting of PowerShell Direct.
    pub(crate) by_service: bool,
    is_greeting: bool,
    /// Of a failed logon that OpenSSH's server made by itself.
    stand_in: Option<stand_in::StandIn>,
    pub(crate) asked_by_sshd: Option<Asked>,
    /// The logons by which OpenSSH's server only looked up the user of this one:
    /// other records can name them.
    pub(crate) looked_up: Vec<LogonId>,
    /// Logons that sshd's processes tie to this SSH login and that were not
    /// joined to it, and why not.
    pub(crate) contested: Vec<(LogonId, String)>,
}

impl Session {
    /// A session with only what every kind of record gives.
    fn new(host: &Host, e: &RawEvent, account: String) -> Session {
        Session {
            id: record_id(e),
            host: host.name.clone(),
            key: None,
            key_by: None,
            account,
            sid: String::new(),
            logon_type: None,
            auth: String::new(),
            start: e.time,
            end: None,
            end_certain: false,
            from_ip: None,
            from_name: String::new(),
            logon_guid: None,
            outbound_account: None,
            linked: None,
            methods: BTreeSet::new(),
            failed: false,
            elevated: false,
            recovered: e.recovered,
            routine: None,
            out_of_place: String::new(),
            called: String::new(),
            sources: vec![SourceRef::of(host, e)],
            by_time: BTreeSet::new(),
            address_by_time: false,
            other_ips: BTreeSet::new(),
            ambiguous_with: Vec::new(),
            ambiguous_more: 0,
            reconnect: false,
            partial: None,
            desktop: None,
            boot: host.boots.at(e.time).index,
            remote: false,
            asked_by: None,
            made_in: None,
            at_screen: false,
            returned_to: None,
            client_name: String::new(),
            desktop_by_time: false,
            came_back: None,
            desktop_until: None,
            taken_up: Vec::new(),
            disconnected: BTreeSet::new(),
            signed_out: None,
            maybe_taken_up: Arc::default(),
            is_tied: false,
            is_double: false,
            is_second_half: false,
            asked_locally: false,
            by_sshd: false,
            process_id: None,
            by_service: false,
            is_greeting: false,
            stand_in: None,
            asked_by_sshd: None,
            looked_up: Vec::new(),
            contested: Vec::new(),
        }
    }

    /// Whether it came from another computer, or arrived the way one does.
    pub fn is_remote(&self) -> bool {
        self.remote
    }

    /// Whether it is a new desktop known only from a record that names no client.
    pub(crate) fn is_desktop_alone(&self) -> bool {
        let first = self.sources.first().and_then(|source| source.event_id);
        self.key.is_none() && !self.remote && matches!(first, Some(21 | 22))
    }

    /// The same, and not at the console: nothing says from where it was.
    pub(crate) fn is_unsourced_desktop(&self) -> bool {
        self.is_desktop_alone() && !self.at_screen
    }

    /// Whether any of the session lies in `w`. A failed logon is an instant.
    pub fn active_in(&self, w: &TimeRange) -> bool {
        let last = if self.failed {
            Some(self.start)
        } else {
            self.end
        };
        w.end.is_none_or(|end| self.start <= end)
            && w.start
                .is_none_or(|start| last.is_none_or(|last| start <= last))
    }

    /// Records evidence of a method, which replaces what the logon type alone
    /// suggested. A console session can still use WMI or SMB.
    pub fn add_method(&mut self, method: Method) {
        self.methods.remove(&Method::Network);
        self.methods.remove(&Method::Other);
        if method == Method::Rdp {
            self.methods.remove(&Method::Console);
        }
        self.methods.insert(method);
    }

    /// Adds a record of a connection from `ip` that is near in time.
    fn connected(&mut self, method: Method, ip: Option<IpAddr>, source: SourceRef) {
        if !self.methods.contains(&method) {
            self.by_time.insert(method);
        }
        self.add_method(method);
        // A loopback address is that of a tunnel, or of none.
        let is_real = ip.is_some_and(|ip| !ip.is_loopback());
        let is_open = self.from_ip.is_none_or(|ip| is_real && ip.is_loopback());
        if is_open {
            self.other_ips.extend(self.from_ip.filter(|_| ip.is_some()));
            self.from_ip = ip;
            self.address_by_time = ip.is_some();
        }
        self.sources.push(source);
    }

    fn user(&self) -> &str {
        split_account(&self.account).1
    }
}

/// A name for a record that is the same wherever and whenever it is read.
pub(crate) fn record_id(e: &RawEvent) -> String {
    let time = dt_to_iso8601(e.time);
    format!("{}/{}/{}/{time}", e.computer, e.channel, e.record_id)
}

/// Every logon to `host`, and every failed one, sorted by time. A record whose
/// logon is not in the logs makes no session, except those that report a
/// Remote Desktop, WinRM or SSH connection, a return, or the end of one,
/// themselves.
pub fn sessions(host: &Host) -> Vec<Session> {
    let own = Own::of(host);
    let mut logons = Logons {
        host,
        own: &own,
        sessions: Vec::new(),
        latest: HashMap::new(),
        privileges: HashMap::new(),
    };
    let (mut rdp, mut shells, mut ssh) = (Vec::new(), Vec::new(), Vec::new());
    let mut asked = Vec::new();
    for e in &host.events {
        let on = |channel: &str| e.channel.eq_ignore_ascii_case(channel);
        match e.event_id {
            4624 if on("Security") => logons.logon(e),
            4625 if on("Security") => {
                let failure = logons.read(e);
                logons.sessions.push(failure);
            }
            4634 | 4647 if on("Security") => logons.logoff(e),
            4672 if on("Security") => logons.privileges(e),
            21..=25 if on(LSM) => rdp.push(e),
            4778 | 4779 if on("Security") => rdp.push(e),
            1149 if on(RCM) => asked.push(e),
            91 if on(WINRM) => shells.push(e),
            4 if on(OPENSSH) => ssh.push(e),
            _ => {}
        }
    }
    let mut sessions = logons.sessions;
    ps_direct::find(host, &mut sessions);
    // Remote Desktop last: it leaves the logons of the others alone.
    add_winrm(host, &own, &mut sessions, &shells);
    add_ssh(host, &own, &mut sessions, &ssh);
    add_rdp(host, &own, &mut sessions, &rdp);
    add_connections(host, &own, &mut sessions, (&asked, &rdp));
    rdp_refused::find(host, &mut sessions);

    let boots = boundaries(host);
    for s in &mut sessions {
        s.routine = reason(s, &own);
        // An unlock from another computer is somebody who comes back.
        s.reconnect |= !s.failed && s.logon_type == Some(7) && s.remote && s.from_ip.is_some();
        if s.end.is_none() && !s.failed {
            let next = boots.partition_point(|&boot| boot <= s.start);
            s.end = boots.get(next).copied();
        }
    }
    doubt_unlocks(&mut sessions);
    find_makers(host, &mut sessions);
    sessions.sort_by(|a, b| (a.start, &a.id).cmp(&(b.start, &b.id)));
    find_doubles(host, &own, &mut sessions);
    find_halves(&mut sessions);
    returns::add_loose(&mut sessions);
    sessions
}

/// An unlock that names no client is of somebody at the host, but not while its
/// user has a Remote Desktop session open: that has a lock screen, too. The
/// record of a return to the console tells.
fn doubt_unlocks(sessions: &mut [Session]) {
    type Span = (DateTime<Utc>, DateTime<Utc>);
    let user = |s: &Session| (s.boot, s.user().to_lowercase());
    let mut remote: HashMap<(u32, String), Vec<Span>> = HashMap::new();
    for s in sessions.iter().filter(|s| !s.failed) {
        let is_rdp = matches!(s.logon_type, Some(10 | 12)) || s.methods.contains(&Method::Rdp);
        if s.remote && is_rdp || s.is_unsourced_desktop() {
            // Of one that only its end shows nobody knows since when it was there.
            let start = match s.partial {
                Some(Partial::End) => DateTime::<Utc>::MIN_UTC,
                _ => s.start,
            };
            let end = s.end.unwrap_or(DateTime::<Utc>::MAX_UTC);
            remote.entry(user(s)).or_default().push((start, end));
        }
    }
    for open in remote.values_mut() {
        open.sort_unstable();
        // The latest end of each and all before it.
        let mut last = DateTime::<Utc>::MIN_UTC;
        for (_, end) in open {
            last = last.max(*end);
            *end = last;
        }
    }
    let unlocks = sessions.iter_mut().filter(|s| s.logon_type == Some(7));
    for s in unlocks.filter(|s| s.at_screen && !s.reconnect) {
        let open = remote.get(&user(s)).map_or(&[][..], Vec::as_slice);
        let begun = open.partition_point(|&(start, _)| start <= s.start);
        s.at_screen = !open[..begun].last().is_some_and(|&(_, end)| s.start <= end);
    }
    // Then nothing says that it was at the console.
    let unlocks = sessions.iter_mut().filter(|s| s.logon_type == Some(7));
    for s in unlocks.filter(|s| !s.remote && !s.at_screen && !s.reconnect) {
        if s.methods.remove(&Method::Console) && s.methods.is_empty() {
            s.methods.insert(Method::Other);
        }
    }
}

/// Finds the logons and the returns that are the other half of one before them:
/// an elevated logon has two IDs that name each other. The sessions are in the
/// order of time.
fn find_halves(sessions: &mut [Session]) {
    let returns = sessions.iter().enumerate();
    let returns = returns.filter(|(_, s)| !s.failed);
    let returns =
        returns.filter_map(|(i, s)| Some(((s.boot, s.reconnect), s.key?.logon, s.linked?, i)));
    let mut first: HashMap<((u32, bool), LogonId, LogonId), usize> = HashMap::new();
    let mut second = Vec::new();
    for (kind, own, other, i) in returns {
        let half = first.get(&(kind, other, own));
        let near = |&&half: &&usize| {
            let apart = sessions[i]
                .start
                .signed_duration_since(sessions[half].start);
            apart <= NEAR
        };
        if half.filter(near).is_some() {
            second.push(i);
        } else {
            first.insert((kind, own, other), i);
        }
    }
    for i in second {
        sessions[i].is_second_half = true;
    }
}

/// Finds the sessions that others were made in. An ID that two sessions of a
/// boot had tells neither.
fn find_makers(host: &Host, sessions: &mut [Session]) {
    let mut by_key: HashMap<SessionKey, Vec<usize>> = HashMap::new();
    for (index, s) in sessions.iter().enumerate() {
        if let Some(key) = s.key {
            by_key.entry(key).or_default().push(index);
        }
    }
    let maker = |s: &Session| {
        let (boot, logon) = (s.boot, s.asked_by?);
        let [only] = by_key.get(&SessionKey { boot, logon })?[..] else {
            return None;
        };
        let maker = &sessions[only];
        let is_open = maker.start <= s.start && maker.end.is_none_or(|end| s.start <= end);
        let same = host.boots.same_boot(maker.start, s.start) == SameBoot::Yes;
        (is_open && same && maker.id != s.id).then(|| maker.id.clone())
    };
    let makers: Vec<Option<String>> = sessions.iter().map(maker).collect();
    for (s, maker) in sessions.iter_mut().zip(makers) {
        s.made_in = maker;
    }
}

/// How many desktops of a user a return with no address is compared with.
const DESKTOPS: usize = 64;

/// Finds the returns to a desktop that another session has already. The
/// sessions are in the order of time.
fn find_doubles(host: &Host, own: &Own, sessions: &mut [Session]) {
    let mut desktops: HashMap<(u32, String), Vec<usize>> = HashMap::new();
    for (index, s) in sessions.iter().enumerate() {
        let is_desktop = matches!(s.logon_type, Some(2 | 7 | 10..=13));
        if is_desktop && !s.by_service && !s.failed && s.key.is_some() {
            let user = (s.boot, s.user().to_lowercase());
            desktops.entry(user).or_default().push(index);
        }
    }
    let is_there = |s: &Session, other: &Session| {
        other.end.is_none_or(|end| s.start <= end)
            && (other.desktop.is_none() || other.desktop == s.desktop)
            && same_domain(&other.account, &s.account, own)
            && host.boots.same_boot(other.start, s.start) != SameBoot::No
    };
    let is_double = |s: &Session| {
        if !s.reconnect || s.key.is_some() || s.from_ip.is_some() {
            return false;
        }
        let Some(same) = desktops.get(&(s.boot, s.user().to_lowercase())) else {
            return false;
        };
        let begun = same.partition_point(|&other| sessions[other].start <= s.start);
        let last = same[..begun].iter().rev().take(DESKTOPS);
        last.into_iter().any(|&other| is_there(s, &sessions[other]))
    };
    let doubles: Vec<bool> = sessions.iter().map(is_double).collect();
    for (s, is_double) in sessions.iter_mut().zip(doubles) {
        s.is_double |= is_double;
    }
}

/// The time of each boot. A boundary is always the time of an event.
fn boundaries(host: &Host) -> Vec<DateTime<Utc>> {
    let mut found = Vec::new();
    let mut index = 0;
    for e in &host.events {
        let boot = host.boots.at(e.time).index;
        if boot > index {
            index = boot;
            found.push(e.time);
        }
    }
    found
}

/// Sessions as the Security log gives them, one event at a time.
struct Logons<'a> {
    host: &'a Host,
    own: &'a Own<'a>,
    sessions: Vec<Session>,
    /// The newest session of each ID.
    latest: HashMap<LogonId, usize>,
    /// 4672 records whose 4624 has not come yet: Windows writes them first.
    privileges: HashMap<LogonId, &'a RawEvent>,
}

impl<'a> Logons<'a> {
    /// A 4624 or 4625, without a key.
    fn read(&self, e: &RawEvent) -> Session {
        let get = |name| clean(e.fields.get(name));
        let mut s = Session::new(
            self.host,
            e,
            account(get("TargetDomainName"), get("TargetUserName")),
        );
        s.failed = e.event_id == 4625;
        s.logon_type = get("LogonType").parse().ok();
        s.sid = Some(get("TargetUserSid"))
            .filter(|&sid| sid != "S-1-0-0")
            .unwrap_or("")
            .to_owned();
        s.auth = get("AuthenticationPackageName").to_owned();
        s.logon_guid = guid(get("LogonGuid"));
        s.outbound_account = Some(get("TargetOutboundUserName"))
            .filter(|user| !user.is_empty())
            .map(|user| account(get("TargetOutboundDomainName"), user));
        s.linked = logon_id(e, "TargetLinkedLogonId");
        s.from_ip = address(get("IpAddress"));

        let asked_by = logon_id(e, "SubjectLogonId");
        s.asked_locally = asked_by.is_some();
        s.asked_by = asked_by.filter(|id| !BUILT_IN.contains(id));
        s.by_sshd = matches!(s.logon_type, Some(3 | 8)) && is_sshd(get("ProcessName"));
        if s.failed && s.by_sshd {
            s.stand_in = stand_in::of(e);
        }
        // A process ID is written as a logon ID is, with 0 for none.
        s.process_id = logon_id(e, "ProcessId").and_then(|id| u32::try_from(id.0).ok());

        // At a desktop, WorkstationName is the host's own.
        let client = match s.logon_type {
            None | Some(3 | 8) => get("WorkstationName"),
            _ => "",
        };
        if !self.own.is_called(client, e.time) {
            s.from_name = client.to_owned();
        }
        s.remote = match (s.logon_type, s.from_ip) {
            // Remote Desktop, even when its address is the end of a tunnel.
            (Some(10 | 12), _) => true,
            (_, Some(ip)) => !self.own.is_address(ip, e.time),
            _ if s.by_sshd || !s.from_name.is_empty() => true,
            _ if self.own.is_machine_account(&s.account) => false,
            // WinRM logons have no address. The client gives WorkstationName,
            // so the host's own name there does not make a logon local.
            (Some(3), None) => !s.asked_locally,
            _ => false,
        };
        s.by_service = !s.remote
            && s.from_ip.is_none()
            && asked_by == Some(LogonId::SYSTEM)
            && ps_direct::is_by_service(e);
        s.is_greeting = s.by_service && ps_direct::is_greeting(e);
        s.at_screen = !s.remote
            && !s.by_service
            && match s.logon_type {
                Some(2 | 11) => {
                    asked_by == Some(LogonId::SYSTEM)
                        && is_logon_screen(e.fields.get("ProcessName"))
                }
                // Not each record of an unlock says who asked for it.
                Some(7) => s.asked_by.is_none(),
                _ => false,
            };
        s.methods.insert(match s.logon_type {
            Some(10) => Method::Rdp,
            Some(3 | 8) if s.remote => Method::Network,
            Some(2 | 7 | 11) if !s.remote && !s.by_service => Method::Console,
            Some(5) => Method::Service,
            _ => Method::Other,
        });
        s
    }

    fn logon(&mut self, e: &'a RawEvent) {
        let mut s = self.read(e);
        let Some(id) = logon_id(e, "TargetLogonId") else {
            self.sessions.push(s);
            return;
        };
        let boot = self.host.boots.at(e.time).index;
        s.key = Some(SessionKey { boot, logon: id });
        let built_in = BUILT_IN.contains(&id);
        if let Some(index) = self.latest.get(&id).copied() {
            let same = if built_in {
                self.sessions[index].key == s.key
            } else {
                let known = &self.sessions[index];
                known.end.is_none()
                    && self.host.boots.same_boot(known.start, e.time) == SameBoot::Yes
            };
            if same {
                let known = &mut self.sessions[index];
                known.recovered &= s.recovered;
                if !built_in {
                    merge(known, s);
                }
                return;
            }
        }
        if let Some(before) = self.privileges.remove(&id) {
            let near = e.time.signed_duration_since(before.time) <= NEAR;
            if near && self.host.boots.same_boot(before.time, e.time) != SameBoot::No {
                elevate(self.host, &mut s, before);
            }
        }
        self.latest.insert(id, self.sessions.len());
        self.sessions.push(s);
    }

    /// Whether a later record of a session's logon ID is about that session:
    /// `Some(true)` for sure, `Some(false)` as far as is known.
    fn belongs(&self, index: usize, e: &RawEvent, user: &str) -> Option<bool> {
        let s = &self.sessions[index];
        match self.host.boots.same_boot(s.start, e.time) {
            SameBoot::Yes => Some(true),
            SameBoot::No => None,
            // The ID may be another boot's, whose start is lost.
            SameBoot::Unknown => {
                let same = user.is_empty()
                    || s.user().is_empty()
                    || user.to_lowercase() == s.user().to_lowercase();
                same.then_some(false)
            }
        }
    }

    fn logoff(&mut self, e: &RawEvent) {
        let id = logon_id(e, "TargetLogonId").filter(|id| !BUILT_IN.contains(id));
        let Some(index) = id.and_then(|id| self.latest.get(&id).copied()) else {
            return;
        };
        let user = clean(e.fields.get("TargetUserName"));
        let Some(sure) = self.belongs(index, e, split_account(user).1) else {
            return;
        };
        let certain = sure && !e.recovered;
        let s = &mut self.sessions[index];
        // 4647 asks for the logoff, and a 4634 reports it soon after: the
        // later one is the end, unless it is the less certain.
        if s.end.is_none() || certain || !s.end_certain {
            s.end = Some(e.time);
            s.end_certain = certain;
            s.sources.push(SourceRef::of(self.host, e));
        }
        if e.event_id == 4647 && certain {
            s.signed_out = s.signed_out.or(Some(e.time));
        }
    }

    fn privileges(&mut self, e: &'a RawEvent) {
        let Some(id) = logon_id(e, "SubjectLogonId") else {
            return;
        };
        let user = clean(e.fields.get("SubjectUserName"));
        let index = self.latest.get(&id).copied().filter(|&index| {
            self.sessions[index].end.is_none()
                && self.belongs(index, e, split_account(user).1).is_some()
        });
        match index {
            Some(index) => elevate(self.host, &mut self.sessions[index], e),
            None => {
                self.privileges.insert(id, e);
            }
        }
    }
}

/// Marks a session elevated by a 4672. A built-in one cites only its first
/// record.
fn elevate(host: &Host, s: &mut Session, e: &RawEvent) {
    let built_in = s.key.is_some_and(|key| BUILT_IN.contains(&key.logon));
    if !s.elevated && !built_in {
        s.sources.push(SourceRef::of(host, e));
    }
    s.elevated = true;
}

/// Adds what a second 4624 of the same session says.
fn merge(known: &mut Session, again: Session) {
    known.sources.extend(again.sources);
    let is_loopback = |ip: Option<IpAddr>| ip.is_some_and(|ip| ip.is_loopback());
    let is_real = again.from_ip.is_some() && !is_loopback(again.from_ip);
    let other = if is_real && is_loopback(known.from_ip) {
        std::mem::replace(&mut known.from_ip, again.from_ip)
    } else {
        again.from_ip
    };
    known.from_ip = known.from_ip.or(other);
    known
        .other_ips
        .extend(other.filter(|_| other != known.from_ip));
    known.logon_guid = known.logon_guid.take().or(again.logon_guid);
    known.outbound_account = known.outbound_account.take().or(again.outbound_account);
    known.linked = known.linked.or(again.linked);
    known.asked_by = known.asked_by.or(again.asked_by);
    known.at_screen &= again.at_screen;
    if known.from_name.is_empty() {
        known.from_name = again.from_name;
    }
    if again.remote && !known.remote {
        known.remote = true;
        known.methods = again.methods;
    }
}

#[cfg(test)]
mod tests;
