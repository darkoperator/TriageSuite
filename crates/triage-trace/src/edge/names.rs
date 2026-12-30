//! Which computer, and which account, the text of a record means.

use super::Target;
use crate::host::short;
use crate::session::{account, address, clean, split_account};
use crate::{Directory, Host, LogonId, Session};
use chrono::{DateTime, Utc};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use triage_core::timestamp::TimeRange;

/// The computer's own accounts, as English Windows writes them.
const BUILT_IN_USERS: [&str; 3] = ["system", "local service", "network service"];

/// An account, in a form that compares.
#[derive(Debug, Clone)]
pub(super) struct Who {
    /// Lower case.
    pub user: String,
    /// Lower case, "" when the record gives none. The NetBIOS name of a DNS
    /// domain, where one is known.
    pub domain: String,
    /// As the record gives it: `DOMAIN\user`.
    pub shown: String,
    /// The time of the record, by which the name of a computer is told.
    at: Option<DateTime<Utc>>,
}

/// The time says nothing of who it is.
impl PartialEq for Who {
    fn eq(&self, other: &Who) -> bool {
        (&self.user, &self.domain, &self.shown) == (&other.user, &other.domain, &other.shown)
    }
}

impl Eq for Who {}

impl Who {
    /// The same, of a record of `at`.
    pub fn at(mut self, at: DateTime<Utc>) -> Who {
        self.at = Some(at);
        self
    }

    /// Whether both can be one account, as far as their domains tell.
    pub fn may_be(&self, other: &Who) -> bool {
        self.user == other.user && self.may_be_of(&other.domain)
    }

    /// Whether a user of the same name in `domain` can be this one.
    pub fn may_be_of(&self, domain: &str) -> bool {
        may_be_domain(&self.domain, domain)
    }

    pub fn is_built_in(&self) -> bool {
        self.domain == "nt authority" && BUILT_IN_USERS.contains(&self.user.as_str())
    }

    /// The ID that its logon has on every computer.
    pub fn built_in_logon(&self) -> Option<LogonId> {
        let id = match self.user.as_str() {
            _ if !self.is_built_in() => return None,
            "system" => 0x3e7,
            "local service" => 0x3e5,
            _ => 0x3e4,
        };
        Some(LogonId(id))
    }

    /// `DWM-1` or `UMFD-0`, which only Windows can log on under these domains.
    pub fn is_window_manager(&self) -> bool {
        matches!(self.domain.as_str(), "window manager" | "font driver host")
    }
}

/// A DNS domain whose NetBIOS name is not known matches the NetBIOS name that
/// its first label suggests.
fn may_be_domain(a: &str, b: &str) -> bool {
    let (dns, other) = if a.contains('.') { (a, b) } else { (b, a) };
    a.is_empty()
        || b.is_empty()
        || a == b
        || (dns.contains('.') && !other.contains('.') && short(dns) == other)
}

/// The time furthest from `yes`, where something is so, on the way to `no`,
/// where it is not.
fn furthest(
    mut yes: DateTime<Utc>,
    mut no: DateTime<Utc>,
    is_so: impl Fn(DateTime<Utc>) -> bool,
) -> DateTime<Utc> {
    loop {
        let half = no.signed_duration_since(yes) / 2;
        let middle = yes.checked_add_signed(half).unwrap_or(yes);
        if middle == yes || middle == no {
            return yes;
        }
        match is_so(middle) {
            true => yes = middle,
            false => no = middle,
        }
    }
}

/// Who made a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Client {
    Lead,
    Other(String),
    /// The host that wrote the record, and not the lead.
    Itself,
    /// Nothing names the address then, or two hosts claim it.
    Unnamed(IpAddr),
    None,
}

/// What an account that ends in `$` is to the lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Machine {
    /// The lead's own computer account.
    Lead,
    /// That of another computer.
    Other,
    /// A managed service account, or a computer nothing else names.
    Unknown,
}

pub(super) struct Names<'a> {
    pub lead: String,
    /// The lead, when it is an address: whoever is behind it while nothing
    /// gives it a name.
    pub address: Option<IpAddr>,
    dir: &'a Directory,
    /// What each name was found to mean.
    resolved: RefCell<HashMap<String, Vec<String>>>,
    /// The computers among the names, in lower case. The rest can be managed
    /// service accounts.
    computers: HashSet<String>,
    /// The DNS domains of the collected hosts.
    suffixes: HashSet<String>,
    /// The account of each SID.
    accounts: HashMap<&'a str, &'a str>,
    ambiguous: RefCell<BTreeMap<String, u32>>,
}

impl<'a> Names<'a> {
    pub fn new(
        lead: &str,
        hosts: &'a [Host],
        dir: &'a Directory,
        sessions: &'a [Session],
    ) -> Names<'a> {
        let mut names = Names {
            lead: lead.to_owned(),
            address: None,
            dir,
            resolved: RefCell::default(),
            computers: HashSet::new(),
            suffixes: HashSet::new(),
            accounts: HashMap::new(),
            ambiguous: RefCell::default(),
        };
        if let Some(ip) = address(lead).filter(|ip| !ip.is_loopback()) {
            names.lead = ip.to_string();
            names.address = Some(ip);
        } else if let [one] = &names.dir.asked(lead, &TimeRange::default())[..] {
            names.lead = one.clone();
        }
        if names.address.is_none() {
            names.computers.insert(names.lead.to_lowercase());
        }
        for host in hosts {
            names.computers.insert(host.name.to_lowercase());
            let suffix = host.fqdn.split_once('.').map(|(_, suffix)| suffix);
            names.suffixes.extend(suffix.map(str::to_lowercase));
        }
        let computers = names.seen_computers(hosts);
        names.computers.extend(computers);
        for s in sessions {
            if !s.sid.is_empty() && !s.account.is_empty() {
                names.accounts.entry(&s.sid).or_insert(&s.account);
            }
        }
        names
    }

    /// The hosts that had the address that is the lead, in time, each with the
    /// first and the last moment, within the time of the records.
    pub fn held_by(&self, hosts: &[Host]) -> Vec<(String, DateTime<Utc>, DateTime<Utc>)> {
        let Some(ip) = self.address else {
            return Vec::new();
        };
        let holder = |at| self.dir.by_ip(ip, at);
        let events = hosts.iter().flat_map(|h| &h.events);
        let mut times: Vec<DateTime<Utc>> = events.map(|e| e.time).collect();
        times.sort_unstable();
        times.dedup();
        let mut held: Vec<(String, DateTime<Utc>, DateTime<Utc>)> = Vec::new();
        let mut before: Option<(Option<&str>, DateTime<Utc>)> = None;
        for at in times {
            let now = holder(at);
            let last = before.map(|(_, at)| at);
            if now != before.and_then(|(name, _)| name) {
                // It changed between two records: when is asked for.
                if let (Some((_, _, end)), Some((Some(name), last))) = (held.last_mut(), before) {
                    *end = furthest(last, at, |at| holder(at) == Some(name));
                }
                if let Some(name) = now {
                    let first = last.map_or(at, |last| furthest(at, last, |at| holder(at) == now));
                    held.push((name.to_owned(), first, at));
                }
            } else if let (Some((_, _, end)), Some(_)) = (held.last_mut(), now) {
                *end = at;
            }
            before = Some((now, at));
        }
        held
    }

    /// The computers that a record names as a client, or that asked for a
    /// ticket from an address that is theirs.
    fn seen_computers(&self, hosts: &[Host]) -> HashSet<String> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut computers = HashSet::new();
        for e in hosts.iter().flat_map(|h| &h.events) {
            if !e.channel.eq_ignore_ascii_case("Security") {
                continue;
            }
            let name = match e.event_id {
                4624 | 4625 => e.fields.get("WorkstationName"),
                4776 => e.fields.get("Workstation"),
                4768 | 4769 => e.fields.get("TargetUserName"),
                _ => continue,
            };
            let ticket = matches!(e.event_id, 4768 | 4769);
            if ticket && !name.split('@').next().is_some_and(|n| n.ends_with('$')) {
                continue;
            }
            if clean(name).is_empty() || seen.contains(name) {
                continue;
            }
            let found = self.resolve_at(name, Some(e.time));
            if ticket {
                let ip = address(e.fields.get("IpAddress"));
                let holder = ip.and_then(|ip| self.dir.by_ip(ip, e.time));
                if !holder.is_some_and(|holder| found.iter().any(|f| f == holder)) {
                    continue;
                }
            }
            seen.insert(name);
            computers.extend(found.iter().map(|name| name.to_lowercase()));
        }
        computers
    }

    /// What a name in a record of `at` means.
    fn resolve_at(&self, name: &str, at: Option<DateTime<Utc>>) -> Vec<String> {
        match at.filter(|_| !self.dir.renamed_from(name).is_empty()) {
            Some(at) => self.dir.resolve_at(name, at),
            None => self.resolve(name),
        }
    }

    fn resolve(&self, name: &str) -> Vec<String> {
        if let Some(known) = self.resolved.borrow().get(name) {
            return known.clone();
        }
        let found = self.dir.resolve(name, &TimeRange::default());
        let mut resolved = self.resolved.borrow_mut();
        resolved.insert(name.to_owned(), found.clone());
        found
    }

    pub fn is_lead(&self, host: &str) -> bool {
        host.eq_ignore_ascii_case(&self.lead)
    }

    fn is_computer(&self, host: &str) -> bool {
        self.computers.contains(&host.to_lowercase())
    }

    pub fn ambiguous(self) -> Vec<(String, u32)> {
        self.ambiguous.into_inner().into_iter().collect()
    }

    /// The client at an address, in a record of `on`.
    pub fn client(&self, ip: Option<IpAddr>, on: &str, at: DateTime<Utc>) -> Client {
        let Some(ip) = ip else {
            return Client::None;
        };
        let holder = if ip.is_loopback() {
            Some(on)
        } else {
            self.dir.by_ip(ip, at)
        };
        match holder {
            Some(name) if self.is_lead(name) => Client::Lead,
            Some(_) if ip.is_loopback() => Client::Itself,
            Some(name) => Client::Other(name.to_owned()),
            None if self.address == Some(ip) => Client::Lead,
            None => Client::Unnamed(ip),
        }
    }

    /// Whether a name that a client gave for itself is the lead's. One that
    /// can also be another host's is counted.
    pub fn client_named(&self, name: &str, at: DateTime<Utc>) -> bool {
        let name = clean(name);
        if name.is_empty() {
            return false;
        }
        if let Some(lead) = self.address {
            let given = address(name.trim_start_matches('\\'));
            return given == Some(lead) && self.dir.by_ip(lead, at).is_none();
        }
        let found = self.resolve_at(name, Some(at));
        let lead = found.iter().any(|name| self.is_lead(name));
        if lead && found.len() > 1 {
            let mut ambiguous = self.ambiguous.borrow_mut();
            *ambiguous.entry(name.to_owned()).or_default() += 1;
            return false;
        }
        lead
    }

    /// `None` when the text names nobody.
    pub fn who(&self, text: &str) -> Option<Who> {
        let (domain, user) = split_account(clean(text));
        if user.is_empty() {
            return None;
        }
        let shown = account(domain, user);
        let domain = domain.trim_end_matches('.').to_lowercase();
        let known = self.dir.netbios.get(&domain).cloned();
        Some(Who {
            user: user.to_lowercase(),
            domain: known.unwrap_or(domain),
            shown,
            at: None,
        })
    }

    pub fn who_in(&self, domain: &str, user: &str) -> Option<Who> {
        let user = clean(user);
        if user.contains(['@', '\\']) {
            return self.who(user);
        }
        self.who(&account(clean(domain), user))
    }

    pub fn who_is_sid(&self, sid: &str) -> Option<Who> {
        let built_in = match sid {
            "S-1-5-18" => r"NT AUTHORITY\SYSTEM",
            "S-1-5-19" => r"NT AUTHORITY\LOCAL SERVICE",
            "S-1-5-20" => r"NT AUTHORITY\NETWORK SERVICE",
            _ => self.accounts.get(sid).copied().unwrap_or(sid),
        };
        self.who(built_in)
    }

    /// What a computer account is to the lead; `None` for any other account.
    /// A local user can be called `evil$`: its domain is a computer.
    pub fn machine(&self, who: &Who) -> Option<Machine> {
        let name = who.user.strip_suffix('$').filter(|n| !n.is_empty())?;
        let local = |found: &Vec<String>| found.iter().any(|host| self.is_computer(host));
        if !who.domain.is_empty() && local(&self.resolve_at(&who.domain, who.at)) {
            return None;
        }
        let found = if who.domain.is_empty() {
            self.resolve_at(name, who.at)
        } else {
            self.resolve_at(&format!("{name}$@{}", who.domain), who.at)
        };
        Some(match &found[..] {
            [one] if self.is_lead(one) => Machine::Lead,
            [one] if self.is_computer(one) => Machine::Other,
            _ => Machine::Unknown,
        })
    }

    /// Whether only the lead itself acts under this account.
    pub fn is_own(&self, who: &Who) -> bool {
        who.is_built_in() || self.machine(who) == Some(Machine::Lead)
    }

    /// The target an address or a name means, and what to say about that.
    pub fn target(&self, text: &str, at: DateTime<Utc>) -> (Target, Option<String>) {
        let name = bare(text);
        if name.is_empty() {
            return (Target::Unknown, None);
        }
        if name.eq_ignore_ascii_case("localhost") || name == "." {
            return (self.itself(), None);
        }
        if name.parse::<IpAddr>().is_ok() || name.contains('%') {
            // The unspecified address is no target.
            let Some(ip) = address(name) else {
                return (Target::Unknown, None);
            };
            return (self.target_at(ip, at), None);
        }
        match &self.resolve_at(name, Some(at))[..] {
            [one] => (Target::Host(one.clone()), None),
            [] => (Target::Host(self.as_written(name)), None),
            many => {
                let note = format!("the name {name} fits {}", many.join(" and "));
                (Target::Host(self.as_written(name)), Some(note))
            }
        }
    }

    pub fn target_at(&self, ip: IpAddr, at: DateTime<Utc>) -> Target {
        if ip.is_loopback() {
            return self.itself();
        }
        match self.dir.by_ip(ip, at) {
            Some(name) => Target::Host(name.to_owned()),
            None => Target::Address(ip),
        }
    }

    fn itself(&self) -> Target {
        match self.address {
            Some(ip) => Target::Address(ip),
            None => Target::Host(self.lead.clone()),
        }
    }

    /// Without the domain that the collected hosts are in.
    fn as_written(&self, name: &str) -> String {
        let name = name.trim_end_matches('$');
        let own = |(_, suffix): &(&str, &str)| self.suffixes.contains(&suffix.to_lowercase());
        match name.split_once('.').filter(own) {
            Some((name, _)) => name.to_owned(),
            None => name.to_owned(),
        }
    }

    /// The target of a ticket: `ServiceName` of a 4769. Last whether that can be a
    /// managed service account instead of a computer.
    pub fn service(&self, name: &str, at: DateTime<Utc>) -> (Target, Option<String>, bool) {
        let name = clean(name);
        if name.contains('/') {
            let (target, note) = self.target(spn_host(name), at);
            return (target, note, false);
        }
        if name.is_empty() {
            return (Target::Unknown, None, false);
        }
        if !name.ends_with('$') {
            return (Target::ServiceAccount(name.to_owned()), None, false);
        }
        let (target, note) = self.target(name, at);
        let known = matches!(&target, Target::Host(host) if self.is_computer(host));
        let managed = !known && note.is_none();
        let unsure = managed.then(|| format!("{name} is a computer or managed service account"));
        (target, note.or(unsure), managed)
    }

    pub fn is_lead_target(&self, target: &Target) -> bool {
        matches!(target, Target::Host(host) if self.is_lead(host))
    }
}

/// The host of `TERMSRV/FS02` or `HOST/fs02.corp.test:5985/x`; the text
/// itself when it has no service.
pub(super) fn spn_host(text: &str) -> &str {
    let text = clean(text);
    match text.split_once('/') {
        Some((_, host)) => host.split('/').next().unwrap_or(host),
        None => text,
    }
}

/// The host of `fs02/wsman?PSVersion=5.1` or `http://fs02:5985/wsman`.
pub(super) fn url_host(text: &str) -> &str {
    let text = clean(text);
    let text = text.split_once("://").map_or(text, |(_, rest)| rest);
    text.split(['/', '?']).next().unwrap_or(text)
}

/// The host of `\FS02.corp.test\share`.
pub(super) fn share_host(text: &str) -> &str {
    let text = clean(text).trim_start_matches('\\');
    text.split('\\').next().unwrap_or(text)
}

/// A name or address without its port, brackets and final dot.
fn bare(text: &str) -> &str {
    let text = clean(text).trim_start_matches('\\');
    if let Some(inside) = text.strip_prefix('[') {
        return inside.split(']').next().unwrap_or(inside);
    }
    let text = match text.split_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => text,
    };
    match text.strip_suffix('.') {
        Some(name) if !name.is_empty() => name,
        _ => text,
    }
}
