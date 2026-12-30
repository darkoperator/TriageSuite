//! The report on one host: what [`crate::sessions`], [`crate::link_actions`]
//! and [`crate::outbound`] found, cut to a window and an account; what the
//! evidence cannot show; and the hosts to collect next.
//!
//! It holds the sessions and actions of the lead alone. Those of the other
//! collected hosts serve to find where the lead went, and a gap counts them.

use crate::routine::{show_elsewhere, Own};
use crate::session::{address, Return};
use crate::{
    link_actions, outbound, read_hosts, sessions, Action, BootMap, CaptureRoot, Directory, Edge,
    Host, Link, LogonId, Session, SourceRef,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use triage_core::timestamp::{dt_to_iso8601, TimeRange};

mod alike;
mod files;
pub(crate) mod fold;
mod gaps;
mod next;
mod paths;
mod select;

pub use alike::{alike, Alike};
pub use files::{write, write_json, CSV_FILES};
pub use fold::{fold, Fold, Listed};

/// Of the form that `trace.json` has.
pub const SCHEMA_VERSION: u32 = 1;
/// How many addresses without a name an error shows.
const ADDRESSES: usize = 20;

#[derive(Debug, Clone)]
pub struct Options {
    /// A short name, an FQDN or an address.
    pub host: String,
    /// Limits what is reported, not what is read.
    pub window: TimeRange,
    /// The one account to report on, with or without its domain.
    pub user: Option<String>,
    pub threads: usize,
}

/// Something the evidence cannot show, or that a reader has to know to read
/// the rest right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    /// The same in every run over the same evidence with the same options.
    pub id: String,
    /// The host it is about.
    pub host: String,
    /// When what it tells of happened, if that is one moment.
    pub time: Option<DateTime<Utc>>,
    pub kind: &'static str,
    /// One line, with control characters escaped.
    pub summary: String,
    /// Who did it, for a cleared log.
    pub account: String,
    /// What it rests on, where the summary does not say.
    pub basis: String,
    /// How many records, logs or addresses it is about.
    pub count: Option<u64>,
    /// All of what the summary names only the first of.
    pub items: Vec<String>,
    pub sources: Vec<SourceRef>,
}

/// An uncollected host that the lead was in contact with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHost {
    /// An address when no evidence names the host.
    pub name: String,
    /// Sessions on the lead that came from it. Two can be one login, when
    /// the records leave that open.
    pub inbound: u32,
    /// How often somebody came back from it to a Remote Desktop session that
    /// was there. They are in none of the others.
    pub reconnects: u32,
    /// Edges to it, or from it with the lead's computer account. One that is
    /// nothing but reconnections is among those.
    pub outbound: u32,
    /// Failed logons on the lead that came from it, and edges to it on which
    /// everything failed. They are in neither of the others.
    pub failed: u32,
    /// What makes the name uncertain; "" for nothing.
    pub note: String,
}

/// What belongs together: the actions and edges of one session, or of one
/// logon whose start is not in the log, or those of no known session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub host: String,
    /// The index of the session in [`Trace::sessions`].
    pub session: Option<usize>,
    /// The logon ID of the session, or the one the records give when they do
    /// not hold its start. With neither: no session known.
    pub logon: Option<LogonId>,
    /// Indexes in [`Trace::actions`], in the order of time.
    pub actions: Vec<usize>,
    /// Indexes in [`Trace::edges`], in the order of time.
    pub edges: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct Trace {
    pub schema_version: u32,
    /// By the name the evidence gives it.
    pub lead: String,
    pub window: TimeRange,
    pub user: Option<String>,
    /// The hosts that captures were read of.
    pub collected: Vec<String>,
    /// The lead's, and like the next two sorted by time. A session of before
    /// or after the window is here when something in the window belongs to it.
    pub sessions: Vec<Session>,
    pub actions: Vec<Action>,
    pub edges: Vec<Edge>,
    /// Each session once, then each logon without one; last what has neither.
    /// Every action and edge is in one group.
    pub groups: Vec<Group>,
    /// The returns to logons whose start is not in the logs, and the ends that
    /// name one, by the boot and the logon ID; those outside the window, too.
    pub(crate) lost_returns: BTreeMap<(u32, LogonId), Vec<Return>>,
    /// The other computers that the records of shares give for logons whose
    /// start is not in the logs, by the boot and the logon ID: each address
    /// with its host, if one is known.
    pub(crate) lost_clients: BTreeMap<(u32, LogonId), BTreeMap<IpAddr, Option<String>>>,
    /// Those of the lead; none when it was not collected.
    pub boots: Option<BootMap>,
    /// The host that had a session's address then, by the session's `id`.
    pub clients: BTreeMap<String, String>,
    /// The most important first.
    pub gaps: Vec<Gap>,
    /// The hosts to collect next, those most in contact first; those with
    /// nothing but failures after the others.
    pub next: Vec<NextHost>,
    /// Uncollected hosts with routine traffic alone, and how many sessions
    /// and edges.
    pub also_seen: Vec<(String, u32)>,
    /// How many logs could not be read in full.
    pub unread_logs: u32,
    /// The same of the other sources: SYSTEM hives and Prefetch files.
    pub unread_sources: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceError {
    /// No capture or record names the host.
    HostNotFound {
        known: Vec<String>,
        /// The addresses with logons that no name is known for, those with the
        /// most first.
        addresses: Vec<String>,
        /// The files that could not be read in full, and so can name it.
        unread_files: u32,
    },
    /// The address says nothing about which host it is.
    AddressRefused { address: IpAddr, why: &'static str },
    /// Several hosts can be meant.
    AmbiguousHost { names: Vec<String> },
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TraceError::HostNotFound {
                known,
                addresses,
                unread_files,
            } => {
                f.write_str("host not found")?;
                if known.is_empty() {
                    f.write_str(", and the evidence names no other")?;
                } else {
                    write!(f, "; hosts seen: {}", escaped(known).join(", "))?;
                }
                if !addresses.is_empty() {
                    let shown = few(addresses, ADDRESSES);
                    write!(f, "; addresses without a name: {shown}")?;
                }
                if *unread_files > 0 {
                    let files = count(unread_files, "file");
                    write!(f, "; {files} could not be read in full, and can name it")?;
                }
                Ok(())
            }
            TraceError::AddressRefused { address, why } => write!(f, "{address} is {why}"),
            TraceError::AmbiguousHost { names } => {
                write!(f, "the host can be any of {}", escaped(names).join(", "))?;
                match gaps::typed(names) {
                    typed if typed.len() == names.len() => f.write_str(": trace one of them"),
                    typed if typed.is_empty() => Ok(()),
                    typed => write!(f, "; can be traced by name: {}", typed.join(", ")),
                }
            }
        }
    }
}

impl std::error::Error for TraceError {}

/// Names out of the evidence, for a terminal and the next `--host`.
fn escaped(names: &[String]) -> Vec<String> {
    names.iter().map(|name| gaps::to_type(name)).collect()
}

/// Reads the captures and reports on the host that `opts` names.
pub fn trace(roots: &[CaptureRoot], opts: &Options) -> Result<Trace, TraceError> {
    let roots = paths::labelled(roots);
    let mut hosts = read_hosts(&roots, opts.threads);
    paths::relabel(&mut hosts, &roots);
    assemble(hosts, opts)
}

/// What was found and is not in the report, or only as a number.
#[derive(Default)]
struct Left {
    /// The other collected hosts, with their sessions and actions in the
    /// window.
    others: Vec<(String, usize, usize)>,
    /// As in [`crate::Linked`], of the lead.
    unplaced: BTreeMap<u32, usize>,
    prefetch_covered: usize,
    by_user: select::Others,
    /// The logons of a computer to itself from each link-local address.
    to_itself: BTreeMap<IpAddr, u32>,
    /// When the lead is an address that no name is known for.
    address: Option<AddressLead>,
    /// Why the lead's name is not the one that was asked for.
    other_name: Option<String>,
    /// Whether anything rests on a domain controller's records, before the
    /// cut to one account.
    used_controller: bool,
}

/// What the collected hosts recorded of an address in the window.
#[derive(Default)]
struct AddressLead {
    sessions: usize,
    failed: usize,
    /// On domain controllers.
    tickets: usize,
    /// As in [`Outbound::held_by`]: what came from it then is theirs.
    held: Vec<(String, DateTime<Utc>, DateTime<Utc>)>,
    /// Who else had it at other times, or can have had it.
    holders: Vec<String>,
}

pub(crate) fn assemble(mut hosts: Vec<Host>, opts: &Options) -> Result<Trace, TraceError> {
    tell_apart(&mut hosts);
    let dir = Directory::build(&hosts);
    let window = opts.window;
    let mut names = dir.asked(&opts.host, &window);
    let asked = address(&opts.host);
    // Hosts that had an address in turn are no question of which one is meant.
    if names.len() > 1 && asked.is_none_or(|ip| is_shared(&dir, ip, &names)) {
        return Err(TraceError::AmbiguousHost { names });
    }
    let refused = asked.and_then(|ip| Some((ip, next::no_hosts(ip)?)));
    if let (Some((address, why)), true) = (refused, names.is_empty()) {
        return Err(TraceError::AddressRefused { address, why });
    }
    let is_claimed = !names.is_empty();
    let named = match asked {
        Some(ip) => only_holder(&dir, &hosts, ip, &window),
        None => names.pop(),
    };
    // An address that no name is known for, or not all the time, is a lead, too.
    let nameless = asked.filter(|_| named.is_none());
    let lead = named.or(nameless.map(|ip| ip.to_string()));
    let Some(lead) = lead else {
        return Err(not_found(&dir, &hosts));
    };

    // Everything is linked before anything is cut, so that no link depends on
    // the window.
    let mut left = Left::default();
    let (mut all, mut done) = (Vec::new(), Vec::new());
    for host in &hosts {
        let mut of_host = sessions(host);
        // Before the actions, which are routine as their sessions are.
        show_elsewhere(host, &hosts, &mut of_host, &dir);
        let mut linked = link_actions(host, &mut of_host);
        if host.name == lead {
            left.unplaced = std::mem::take(&mut linked.unplaced);
            left.prefetch_covered = linked.prefetch_covered;
        } else {
            let active = of_host.iter().filter(|s| s.active_in(&window)).count();
            let within = linked.actions.iter().filter(|a| window.contains(a.time));
            left.others
                .push((host.name.clone(), active, within.count()));
        }
        let own = of_host.iter().filter(|s| next::is_to_itself(s));
        for ip in own.filter_map(|s| s.from_ip) {
            *left.to_itself.entry(ip).or_default() += 1;
        }
        all.append(&mut of_host);
        done.append(&mut linked.actions);
    }
    let mut out = outbound(&lead, &hosts, &dir, &all, &done);
    if let Some(ip) = nameless {
        let from = all
            .iter()
            .filter(|s| s.from_ip == Some(ip) && dir.by_ip(ip, s.start).is_none());
        let is_seen = from.clone().next().is_some() || !out.edges.is_empty();
        if !is_seen && !is_claimed && !is_recorded(&hosts, ip) {
            return Err(not_found(&dir, &hosts));
        }
        let within = from.filter(|s| s.active_in(&window));
        let (failed, sessions): (Vec<_>, Vec<_>) = within.partition(|s| s.failed);
        let held = std::mem::take(&mut out.held_by);
        let mut holders = dir.resolve(&opts.host, &TimeRange::default());
        holders.retain(|name| !held.iter().any(|(holder, ..)| holder == name));
        left.address = Some(AddressLead {
            sessions: sessions.len(),
            failed: failed.len(),
            tickets: gaps::tickets_of((&hosts, &dir), ip, &window),
            held,
            holders,
        });
        out.unattributed.retain(|&(of, _)| of != ip);
    }
    let accounts = opts.user.as_ref().map(|_| {
        let mut accounts = select::Accounts::default();
        for host in &hosts {
            accounts.learn(host, host.name == lead);
        }
        accounts
    });
    all.retain(|s| s.host == lead);
    done.retain(|a| a.host == lead);

    crate::edge::name_clients(&mut all, (&lead, &hosts, &dir));
    let edges = std::mem::take(&mut out.edges);
    let boots = hosts.iter().find(|h| h.name == lead).map(|h| &h.boots);
    let boot = |at| boots.map_or(0, |boots| boots.at(at).index);
    let found = select::Found {
        sessions: all,
        actions: done,
        edges,
    };
    let user = opts.user.as_ref().zip(accounts.as_ref());
    let user = user.map(|(user, accounts)| select::User::new(user, &dir, accounts));
    let logons = user.as_ref().map(|user| found.logons_of(user, &boot));
    let lost_returns = found.lost_returns();
    let found = found.within(&window);
    let controllers = gaps::controllers(&hosts);
    let cites = |e: &Edge| gaps::cites_controller(e, &controllers);
    left.used_controller = found.edges.iter().any(cites);
    let found = match user.as_ref().zip(logons.as_ref()) {
        Some(of) => found.of_user(of, &boot, &mut left.by_user),
        None => found,
    };
    let select::Found {
        sessions,
        mut actions,
        edges,
    } = found;
    name_sids(&hosts, &lead, &mut actions);

    let clients = sessions.iter().filter_map(|s| {
        let host = dir.by_ip(s.from_ip?, s.start)?;
        Some((s.id.clone(), host.to_owned()))
    });
    let own = hosts.iter().find(|host| host.name == lead).map(Own::of);
    let mut lost_clients: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
    for a in actions.iter().filter(|a| a.session.is_none()) {
        let (Some(logon), Some(ip)) = (a.logon, a.from_ip) else {
            continue;
        };
        let holder = dir.by_ip(ip, a.time);
        let is_own = own.as_ref().is_some_and(|own| own.is_address(ip, a.time));
        if !is_own && holder != Some(&lead) {
            let known = lost_clients.entry((a.boot, logon)).or_default();
            known.insert(ip, holder.map(str::to_owned));
        }
    }
    let mut trace = Trace {
        schema_version: SCHEMA_VERSION,
        window,
        user: opts.user.clone(),
        collected: hosts.iter().map(|h| h.name.clone()).collect(),
        clients: clients.collect(),
        lost_returns,
        lost_clients,
        boots: boots.cloned(),
        groups: groups(&lead, (&sessions, &actions, &edges), &boot),
        lead,
        sessions,
        actions,
        edges,
        gaps: Vec::new(),
        next: Vec::new(),
        also_seen: Vec::new(),
        unread_logs: 0,
        unread_sources: 0,
    };
    left.other_name = other_name(&opts.host, &trace.lead, &hosts).or_else(|| {
        let mut others = dir.renamed_from(&opts.host);
        others.retain(|name| *name != trace.lead);
        (!others.is_empty()).then(|| {
            format!(
                "{} had that name before: trace that computer by its present name to see what it \
                 did under this one",
                others.join(" and ")
            )
        })
    });
    let around = next::around(&trace, &dir);
    (trace.unread_logs, trace.unread_sources) = gaps::unread(&hosts);
    trace.gaps = gaps::gaps(&trace, (&hosts, &dir), (&out, &left), &around);
    trace.next = around.next;
    trace.also_seen = around.also_seen;
    Ok(trace)
}

/// Gives what has no more than a SID the name that other records have for it.
fn name_sids(hosts: &[Host], lead: &str, actions: &mut [Action]) {
    let is_sid = |a: &&mut Action| select::is_of_one_domain(&a.account);
    let mut nameless = actions.iter_mut().filter(is_sid).peekable();
    if nameless.peek().is_none() {
        return;
    }
    let mut accounts = select::Accounts::default();
    for host in hosts {
        accounts.learn(host, host.name == lead);
    }
    for a in nameless {
        if let Some(name) = accounts.name_of(&a.account) {
            a.account_sid = std::mem::replace(&mut a.account, name.to_owned());
        }
    }
}

/// Why a report on `lead` is what `asked` gets, if that is another name.
fn other_name(asked: &str, lead: &str, hosts: &[Host]) -> Option<String> {
    let of = |name| crate::host::short(name).to_ascii_lowercase();
    // As the directory reads it: `\\NAME`, `NAME$` and `NAME$@REALM`.
    let name = asked.trim().rsplit('\\').next()?;
    let name = name.split('@').next()?.trim_end_matches('$');
    if address(asked) == address(lead) && of(name) == of(lead) {
        return None;
    }
    let host = hosts.iter().find(|host| host.name == lead);
    let computers = host.map_or(&[][..], |host| &host.computers);
    let hive = host.and_then(|host| host.hive_name.as_ref());
    let why = if address(asked).is_some() {
        "which had that address for all of the time".to_owned()
    } else if computers.iter().any(|known| of(known) == of(name)) {
        let names: Vec<String> = computers.iter().map(|name| gaps::shown(name)).collect();
        format!(
            "whose logs name both: {}. It was renamed, or the capture mixes hosts; if so, give \
             the files of each host as a capture of its own",
            few(&names, 5)
        )
    } else if host.is_some()
        && of(lead)
            .chars()
            .take(crate::host::NETBIOS)
            .eq(of(name).chars())
    {
        "as that is its name cut to the length of a computer account's".to_owned()
    } else if hive.is_some_and(|hive| of(hive) == of(name)) {
        "whose SYSTEM hive has that name. It was renamed, or the capture mixes hosts".to_owned()
    } else {
        "as the records use both names for one computer".to_owned()
    };
    let asked = gaps::shown(asked.trim());
    Some(format!(
        "asked for {asked}, but this report is on {lead}, {why}"
    ))
}

impl Trace {
    /// Where a logon without a start came from, by the records of shares.
    fn lost_client(&self, group: &Group) -> Option<&BTreeMap<IpAddr, Option<String>>> {
        let logon = group.logon.filter(|_| group.session.is_none())?;
        let boot = self.actions.get(*group.actions.first()?)?.boot;
        self.lost_clients.get(&(boot, logon))
    }

    /// What sessions of the lead started by then in a logon whose own start is
    /// not in the log.
    fn started_in(&self, logon: LogonId, by: DateTime<Utc>) -> impl Iterator<Item = &Action> {
        let boot = |at| self.boots.as_ref().map(|boots| boots.at(at).index);
        let actions = self.actions.iter();
        actions.filter(move |a| {
            a.followed && a.logon == Some(logon) && a.time <= by && boot(a.time) == boot(by)
        })
    }
}

/// Whether two of `names` had the address at once.
fn is_shared(dir: &Directory, ip: IpAddr, names: &[String]) -> bool {
    let of_it = dir.conflicts().iter().filter(|(of, _)| *of == ip);
    of_it
        .flat_map(|(_, hosts)| hosts)
        .filter(|host| names.contains(host))
        .count()
        > 1
}

/// The host that had the address for the whole window, as far as there are
/// records of that time.
fn only_holder(dir: &Directory, hosts: &[Host], ip: IpAddr, window: &TimeRange) -> Option<String> {
    let events = hosts.iter().flat_map(|host| &host.events);
    let times = events.map(|e| e.time).filter(|&at| window.contains(at));
    let mut times: Vec<DateTime<Utc>> = times.collect();
    if times.is_empty() {
        // Nothing was recorded then: what is known of its ends has to do.
        times.extend([window.start, window.end].into_iter().flatten());
    }
    let holder = dir.by_ip(ip, *times.first()?)?;
    let mut same = times.iter().map(|&at| dir.by_ip(ip, at) == Some(holder));
    same.all(|is| is).then(|| holder.to_owned())
}

/// The error for a host that nothing names, with all that can be asked for.
fn not_found(dir: &Directory, hosts: &[Host]) -> TraceError {
    let mut counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
    for s in hosts.iter().flat_map(sessions) {
        let ip = s.from_ip.filter(|&ip| next::no_hosts(ip).is_none());
        if let Some(ip) = ip.filter(|&ip| dir.by_ip(ip, s.start).is_none()) {
            *counts.entry(ip).or_default() += 1;
        }
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|&(ip, count)| (std::cmp::Reverse(count), ip));
    let (logs, sources) = gaps::unread(hosts);
    TraceError::HostNotFound {
        known: dir.known(),
        addresses: counts.iter().map(|(ip, _)| ip.to_string()).collect(),
        unread_files: logs.saturating_add(sources),
    }
}

/// Whether any record gives an address as an end of a connection.
fn is_recorded(hosts: &[Host], ip: IpAddr) -> bool {
    const FIELDS: [&str; 5] = [
        "IpAddress",
        "Address",
        "ClientIP",
        "SourceIp",
        "DestinationIp",
    ];
    let mut events = hosts.iter().flat_map(|host| &host.events);
    events.any(|e| {
        let mut given = FIELDS.iter().map(|field| address(e.fields.get(field)));
        given.any(|given| given == Some(ip))
    })
}

/// Gives collected hosts of one name in different domains their whole names,
/// as everything found is told apart by the name of its host.
fn tell_apart(hosts: &mut [Host]) {
    let mut named: HashMap<String, u32> = HashMap::new();
    for host in &*hosts {
        *named.entry(host.name.to_lowercase()).or_default() += 1;
    }
    let mut taken: HashMap<String, u32> = HashMap::new();
    for host in hosts {
        if named[&host.name.to_lowercase()] > 1 {
            host.name = host.fqdn.clone();
        }
        let same = taken.entry(host.name.to_lowercase()).or_default();
        *same += 1;
        if *same > 1 {
            // Captures that name no computer, under one label.
            host.name = format!("{} ({same})", host.name);
        }
    }
}

/// `boot` numbers the boots of the lead: a logon ID means something in one.
fn groups(
    lead: &str,
    (sessions, actions, edges): (&[Session], &[Action], &[Edge]),
    boot: &dyn Fn(DateTime<Utc>) -> u32,
) -> Vec<Group> {
    #[derive(PartialEq, Eq, Hash)]
    enum Key<'a> {
        Session(&'a str),
        Logon(&'a str, u32, LogonId),
        None(&'a str),
    }
    let new = |host: &str, session, logon| Group {
        host: host.to_owned(),
        session,
        logon,
        actions: Vec::new(),
        edges: Vec::new(),
    };
    let mut groups: Vec<Group> = Vec::new();
    let mut index: HashMap<Key, usize> = HashMap::new();
    for (at, s) in sessions.iter().enumerate() {
        index.insert(Key::Session(&s.id), groups.len());
        groups.push(new(&s.host, Some(at), s.key.map(|key| key.logon)));
    }
    let mut without: Vec<(DateTime<Utc>, Group)> = Vec::new();
    let known = groups.len();
    let mut place = |host, session: &'_ Option<String>, logon: Option<LogonId>, time| {
        let session = session.as_deref().map(Key::Session);
        if let Some(group) = session.and_then(|key| index.get(&key).copied()) {
            return group;
        }
        let key = match logon {
            Some(logon) => Key::Logon(host, boot(time), logon),
            None => Key::None(host),
        };
        *index.entry(key).or_insert_with(|| {
            without.push((time, new(host, None, logon)));
            known + without.len() - 1
        })
    };
    let of_actions: Vec<usize> = actions
        .iter()
        .map(|a| place(&a.host, &a.session, a.logon, a.time))
        .collect();
    let of_edges: Vec<usize> = edges
        .iter()
        .map(|e| place(&e.from, &e.session, e.logon, e.first))
        .collect();
    let times: Vec<_> = without.iter().map(|(time, _)| *time).collect();
    groups.extend(without.into_iter().map(|(_, group)| group));
    for (at, group) in of_actions.into_iter().enumerate() {
        groups[group].actions.push(at);
    }
    for (at, group) in of_edges.into_iter().enumerate() {
        groups[group].edges.push(at);
    }
    let mut rest: Vec<_> = times.into_iter().zip(groups.split_off(known)).collect();
    // The lead's own first, and by time.
    rest.sort_by_key(|(time, group)| (group.logon.is_none(), group.host != lead, *time));
    groups.extend(rest.into_iter().map(|(_, group)| group));
    groups
}

/// A time as a summary writes it, to the second.
pub(crate) fn clock(time: DateTime<Utc>) -> String {
    let text = dt_to_iso8601(time);
    match text.split_once('.') {
        Some((seconds, _)) => format!("{seconds}Z"),
        None => text,
    }
}

/// `link` as the files give it: a link to nothing is none.
fn link_of(link: Link, session: &Option<String>, logon: Option<LogonId>) -> Option<&'static str> {
    (session.is_some() || logon.is_some()).then(|| link.as_str())
}

/// `1 session`, `2 sessions`.
fn count<N: fmt::Display>(number: N, one: &str) -> String {
    let number = number.to_string();
    let plural = if number == "1" { "" } else { "s" };
    format!("{number} {one}{plural}")
}

/// The first `most` of `items`, and how many more there are.
fn few<T: AsRef<str>>(items: &[T], most: usize) -> String {
    let shown: Vec<&str> = items.iter().take(most).map(AsRef::as_ref).collect();
    let more = items.len().saturating_sub(shown.len());
    let shown = shown.join(", ");
    if more > 0 {
        format!("{shown} and {more} more")
    } else {
        shown
    }
}

#[cfg(test)]
pub(crate) mod tests;
