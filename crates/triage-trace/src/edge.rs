//! Where one host, the lead, went next: its connections to other computers,
//! as its own records, those of the computers it reached and those of domain
//! controllers show them.
//!
//! What one record says is a [`part::Part`]. Records that give the same logon
//! GUID are one part, the rest are merged by [`merge`] when they agree on the
//! target and the account and are near each other in time. A ticket alone is
//! never a logon, and where two answers fit equally well none is given.

use crate::{Action, Directory, Host, Link, LogonId, Method, Session, SourceRef};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::IpAddr;

mod attach;
mod client;
mod lead;
mod maker;
mod merge;
mod names;
mod ntlm;
pub(crate) use ntlm::name_clients;
mod part;
mod server;

/// How far a connection got, the strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EdgeState {
    LoggedOn,
    /// A domain controller gave a ticket for the target. Whether it was used
    /// is not known.
    TicketRequested,
    Attempted,
    Failed,
}

impl EdgeState {
    /// As the output files write it.
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeState::LoggedOn => "logged_on",
            EdgeState::TicketRequested => "ticket_requested",
            EdgeState::Attempted => "attempted",
            EdgeState::Failed => "failed",
        }
    }
}

impl fmt::Display for EdgeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    /// By the name [`Directory`] gives it, else as the record writes it.
    Host(String),
    /// An address that no evidence names at that time.
    Address(IpAddr),
    /// Whatever host runs a service under this account.
    ServiceAccount(String),
    Unknown,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Host(name) => f.pad(name),
            Target::Address(ip) => f.pad(&ip.to_string()),
            Target::ServiceAccount(name) => f.pad(&format!("service run by {name}, host unknown")),
            Target::Unknown => f.pad("?"),
        }
    }
}

/// The connections of one session's account to one target by one method, none
/// more than five minutes after the one before.
#[derive(Debug, Clone)]
pub struct Edge {
    /// Names a record that no other edge rests on, so it is the same in every
    /// run over the same evidence.
    pub id: String,
    /// The lead, by its name or, when none is known, its address. Another host
    /// only when the lead's computer account was used from there.
    pub from: String,
    pub to: Target,
    /// Whether `to` is a name that a managed service account can have as well as
    /// a computer: only a ticket gives it, and nothing shows such a computer.
    pub managed_account: bool,
    /// The account used on the target. When no record gives it, the one that
    /// ran the program that connected, which can be another. "" for neither.
    pub account: String,
    /// Empty when nothing shows how it connected.
    pub methods: BTreeSet<Method>,
    /// The authentication packages, joined with `, `.
    pub auth: String,
    pub state: EdgeState,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    /// How often it connected, at least 1: by Remote Desktop, where the client
    /// or the target has a record of each time. By another method all that is in
    /// one edge counts as one.
    pub connections: u32,
    /// Sessions on the target. The two halves of an elevated logon, and
    /// records that may be of one login, count once.
    pub logons: u32,
    /// How many of `logons` came back to a Remote Desktop session that was
    /// there.
    pub reconnects: u32,
    pub failures: u32,
    /// The `id` of the session on the lead that it came from.
    pub session: Option<String>,
    /// The logon on the lead that it came from, when the log does not hold the
    /// start of that logon, so that it is no session. Actions of it have the
    /// same `logon`.
    pub logon: Option<LogonId>,
    /// The logons on the lead that it can have come from, at most 32: first
    /// those with a record of it, then the latest that began before it. Of the
    /// two halves of an elevated logon only one is here. Empty when `session`
    /// or `logon` is known.
    pub candidates: Vec<LogonId>,
    /// How many more there were.
    pub candidates_more: u32,
    /// How `session` or `logon` is known: a time never makes it exact, only a
    /// logon GUID, a source port, or the lead's own record of the connection.
    /// With neither, whether the records prove that the lead made the
    /// connection, or a time or a name the client gave does.
    pub link: Link,
    /// The rules behind the edge and its session, or why it has none.
    pub basis: String,
    /// How far the target's clock is behind the domain controller's: a logon
    /// cannot come before its ticket. `None` when less than 5 seconds.
    pub clock_skew_secs: Option<i64>,
    /// The programs on the lead that made the connection, and those that gave
    /// credentials for it, in the order of time, each once.
    pub made_by: Vec<Maker>,
    /// Why it is hidden by default.
    pub routine: Option<&'static str>,
    pub sources: Vec<SourceRef>,
}

/// A program on the lead that made a connection, or gave credentials for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Maker {
    /// The name of its file, "" when no record gives it.
    pub program: String,
    /// The account that ran it, "" when no record gives it.
    pub account: String,
    /// The logon it ran in. When no record of its start is tied to the
    /// connection it is known only by `pid`, which the basis then says.
    pub logon: Option<LogonId>,
    pub pid: Option<u32>,
    /// Whether it is a service, or the kernel, which can act for any user.
    pub service: bool,
    /// Whether it only gave credentials (4648), and no record shows that it
    /// connected itself.
    pub credentials_only: bool,
}

/// The edges, and the records that may be the lead's and are in none. What
/// somebody at the lead does on the lead itself is no edge, unless it took
/// other credentials.
#[derive(Debug, Default)]
pub struct Outbound {
    /// Sorted by time.
    pub edges: Vec<Edge>,
    /// How many logons and tickets came from each address that no host, or more
    /// than one, is known to have had at that time. So too a logon whose ticket
    /// another host asked for from the same address.
    pub unattributed: Vec<(IpAddr, u32)>,
    /// How many gave as their client a name that the lead shares with another
    /// host, by that name.
    pub ambiguous_names: Vec<(String, u32)>,
    /// How many records of a connection give neither the client's name nor its
    /// address, by event ID.
    pub no_client: BTreeMap<u32, u32>,
    /// When the lead is an address: the hosts that had it, by name, each with
    /// the first and the last moment, within the time of the records. Sorted by
    /// time. What came from the address then is theirs, and no edge here. At any
    /// other time nobody is known to have had it, or two hosts claim it.
    pub held_by: Vec<(String, DateTime<Utc>, DateTime<Utc>)>,
}

/// The connections `lead` made. It need not be one of `hosts`, and can be an
/// address: that of whoever is behind it, with no session, at the times when no
/// single host is known to have it; see [`Outbound::held_by`]. `sessions` and
/// `actions` are those of all the hosts, after [`crate::link_actions`].
pub fn outbound(
    lead: &str,
    hosts: &[Host],
    dir: &Directory,
    sessions: &[Session],
    actions: &[Action],
) -> Outbound {
    let names = names::Names::new(lead, hosts, dir, sessions);
    let on_lead = lead::OnLead::new(&names, hosts, sessions, actions);
    let explicit = client::explicit(&names, &on_lead, hosts);
    let mut parts = client::connections(&names, &on_lead, hosts);
    let mut found = server::parts(&names, &on_lead, (hosts, sessions), explicit);
    let absorbed = found.parts.iter().flat_map(|part| &part.absorbed);
    let absorbed: HashSet<&str> = absorbed.map(String::as_str).collect();
    parts.retain(|part| !absorbed.contains(part.id.as_str()));
    parts.append(&mut found.parts);
    ntlm::join(&names, &on_lead, (hosts, sessions), &mut parts);
    let held_by = names.held_by(hosts);
    let no_client = ntlm::without_client(&names, hosts);
    if no_client > 0 {
        found.no_client.insert(4776, no_client);
    }
    Outbound {
        edges: merge::merge(&names, &on_lead, sessions, parts),
        unattributed: found.unattributed.into_iter().collect(),
        ambiguous_names: names.ambiguous(),
        no_client: found.no_client,
        held_by,
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod worlds;
