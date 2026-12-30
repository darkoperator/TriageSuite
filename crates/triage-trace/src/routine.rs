//! What a host does by itself all day, which the report hides and counts.

use crate::directory::host_address;
use crate::host::short;
use crate::session::{split_account, Method, Session};
use crate::{Address, Directory, Host, LogonId};
use chrono::{DateTime, Utc};
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

/// The characters a NetBIOS name keeps of a longer one.
pub(crate) const NETBIOS_LENGTH: usize = 15;

/// The names and addresses that are the host itself.
pub(crate) struct Own<'a> {
    /// Lower case.
    names: HashSet<String>,
    /// Those that another computer can have since a time.
    former: Vec<(String, DateTime<Utc>)>,
    addresses: &'a [Address],
}

impl Own<'_> {
    pub fn of(host: &Host) -> Own<'_> {
        let mut names = HashSet::new();
        for name in host.computers.iter().chain(&host.hive_name) {
            let name = name.to_lowercase();
            names.insert(short(&name).chars().take(NETBIOS_LENGTH).collect());
            names.insert(short(&name).to_owned());
            names.insert(name);
        }
        names.remove("");
        let former = host.former.iter().flat_map(|(name, &(_, since))| {
            let name = name.to_lowercase();
            [short(&name).to_owned(), name].map(|name| (name, since))
        });
        Own {
            names,
            former: former.collect(),
            addresses: &host.addresses,
        }
    }

    /// `text` may be a short name, an FQDN or `\\NAME`.
    pub fn is_name(&self, text: &str) -> bool {
        let name = text.trim().trim_start_matches('\\');
        self.names.contains(&name.to_lowercase())
    }

    /// The same in a record of `at`: a former name can be another computer's
    /// once this one has the present name.
    pub fn is_called(&self, text: &str, at: DateTime<Utc>) -> bool {
        let name = text.trim().trim_start_matches('\\').to_lowercase();
        let mut former = self.former.iter();
        self.names.contains(&name) && !former.any(|(old, since)| *old == name && *since <= at)
    }

    pub fn is_address(&self, ip: IpAddr, at: DateTime<Utc>) -> bool {
        ip.is_loopback()
            || self.addresses.iter().any(|a| {
                a.ip == ip
                    && a.first.is_none_or(|first| first <= at)
                    && a.last.is_none_or(|last| at <= last)
            })
    }

    /// Whether an address is none of the host's, as far as those it had then
    /// are known: of this kind, as its hive has IPv4 addresses alone where the
    /// others come from the router. A link-local one is in no hive.
    fn is_elsewhere(&self, ip: IpAddr, at: DateTime<Utc>) -> bool {
        let then = |a: &&Address| {
            a.first.is_none_or(|first| first <= at) && a.last.is_none_or(|last| at <= last)
        };
        // Before its lease, an adapter had an address that is not known.
        if !self.addresses.iter().all(|a| then(&a)) {
            return false;
        }
        let mut known = self.addresses.iter();
        host_address(&ip.to_string()).is_some()
            && known.any(|a| a.ip.is_ipv4() == ip.is_ipv4())
            && !self.is_address(ip, at)
    }

    /// Whether `account` is this computer's own.
    pub fn is_machine_account(&self, account: &str) -> bool {
        machine_name(account).is_some_and(|name| self.is_name(name))
    }
}

/// The computer whose account this looks like.
fn machine_name(account: &str) -> Option<&str> {
    let (_, user) = split_account(account);
    user.strip_suffix('$').filter(|name| !name.is_empty())
}

/// Why a session is routine. A user can be given any name, so a name alone
/// does not make one routine.
pub(crate) fn reason(s: &Session, own: &Own) -> Option<&'static str> {
    // Failures against such accounts are what guessing looks like, no computer
    // logs on by itself over RDP or SSH, and a shell is always worth a look.
    let shown = [Method::Rdp, Method::Ssh, Method::WinRm, Method::PsDirect];
    if s.failed || shown.iter().any(|method| s.methods.contains(method)) {
        return None;
    }
    if s.logon_type == Some(5) || is_boot_logon(s) {
        return Some("service logon");
    }
    if is_manager_logon(s) {
        return Some("window manager");
    }
    let (domain, _) = split_account(&s.account);
    // The domain is the host's own name for a local user, such as `evil$`.
    let at_desktop = matches!(s.logon_type, Some(2 | 7 | 10..=13));
    if machine_name(&s.account).is_none() || at_desktop || own.is_name(domain) {
        return None;
    }
    if own.is_machine_account(&s.account) && !s.is_remote() {
        Some("own machine")
    } else {
        Some("machine account")
    }
}

/// Shows the logons of computer accounts that came from elsewhere than their
/// computer, as its secret or a relayed logon would be used. The hive of a
/// collected computer says which addresses are its own. Of another one, where no
/// computer is known to have had the address, or none is known by the account's
/// name, they stay routine, and a gap names them.
pub(crate) fn show_elsewhere(
    host: &Host,
    hosts: &[Host],
    sessions: &mut [Session],
    dir: &Directory,
) {
    let owns: Vec<(&str, Own)> = hosts.iter().map(|h| (&*h.name, Own::of(h))).collect();
    for s in sessions {
        let Some(ip) = s.from_ip.filter(|_| s.routine == Some("machine account")) else {
            continue;
        };
        let (_, user) = split_account(&s.account);
        let name = user.trim_end_matches('$');
        let holder = dir.by_ip(ip, s.start);
        let (of, was) = named_by(&s.account, s.start, dir);
        // The collected computers whose account it is, with their addresses.
        let its = owns.iter().filter(|(host, own)| {
            let is_of = of.iter().any(|name| name == host);
            is_of && own.is_name(name)
        });
        let its: Vec<&(&str, Own)> = its.collect();
        let is_known = its.len() == of.len() || its.iter().any(|(of, _)| *of == host.name);
        let is_away = !its.is_empty() && its.iter().all(|(_, own)| own.is_elsewhere(ip, s.start));
        let place = if is_known && is_away {
            holder
                .filter(|holder| !its.iter().any(|(of, _)| of == holder))
                .map_or("is not known to be its own".to_owned(), given_to)
        } else {
            let mut names = of.iter().chain(&was);
            let is_computer = names.clone().any(|name| dir.is_computer(name));
            let is_other = |&holder: &&str| {
                is_computer && dir.is_computer(holder) && !names.any(|name| name == holder)
            };
            match holder.filter(is_other) {
                Some(holder) => given_to(holder),
                None => continue,
            }
        };
        s.routine = None;
        s.out_of_place = format!("the computer account of {name}, from an address that {place}");
    }
}

/// The hosts that the name of an account can mean at `at`, and those that had
/// it before.
fn named_by(account: &str, at: DateTime<Utc>, dir: &Directory) -> (Vec<String>, Vec<String>) {
    let (domain, user) = split_account(account);
    let account = format!("{user}@{domain}");
    (dir.resolve_at(&account, at), dir.renamed_from(&account))
}

/// Who had the address of a session of an account named like a computer's.
#[derive(Default)]
pub(crate) struct Holders {
    /// By their SYSTEM hives.
    pub hives: BTreeSet<String>,
    /// By tickets alone.
    pub tickets: BTreeSet<String>,
    /// Whether tickets give it to the account itself.
    pub is_own: bool,
    /// Where tickets of the account came from, whenever.
    pub own: BTreeSet<IpAddr>,
}

impl Holders {
    pub fn add(&mut self, s: &Session, dir: &Directory) {
        let Some(ip) = s.from_ip else {
            return;
        };
        let (mut names, was) = named_by(&s.account, s.start, dir);
        names.extend(was);
        for (name, by_hive) in dir.given(ip, s.start) {
            if names.contains(&name) {
                self.is_own = true;
            } else if by_hive {
                self.hives.insert(name);
            } else {
                self.tickets.insert(name);
            }
        }
        self.own
            .extend(names.iter().flat_map(|name| dir.asked_from(name)));
    }

    /// Whether all its tickets came from elsewhere, and others had the address.
    pub fn is_away(&self, ip: IpAddr) -> bool {
        let is_others = !self.hives.is_empty() || !self.tickets.is_empty();
        is_others && !self.is_own && !self.own.is_empty() && !self.own.contains(&ip)
    }
}

/// What a gap says of a hidden logon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unplaced {
    /// The account of a computer, from an address not known to be its own.
    Computer,
    /// An account named like that of a computer, which no record shows.
    Named,
}

/// Whether a routine logon of an account named like a computer's came from an
/// address that is not known to be that computer's.
pub(crate) fn unplaced(s: &Session, dir: &Directory) -> Option<Unplaced> {
    let ip = s.from_ip?;
    let holder = dir.by_ip(ip, s.start);
    if machine_name(&s.account).is_none() {
        return holder.is_none().then_some(Unplaced::Computer);
    }
    let (mut names, was) = named_by(&s.account, s.start, dir);
    names.extend(was);
    if holder.is_some_and(|holder| names.iter().any(|name| name == holder)) {
        return None;
    }
    if !names.iter().any(|name| dir.is_computer(name)) {
        return Some(Unplaced::Named);
    }
    // Its service accounts ask for tickets from its address, too.
    let around = dir.around(ip, s.start);
    let (own, others): (Vec<_>, Vec<_>) = around.iter().partition(|name| names.contains(name));
    let is_at_home = !own.is_empty() && !others.iter().any(|name| dir.is_computer(name));
    (!is_at_home).then_some(Unplaced::Computer)
}

fn given_to(holder: &str) -> String {
    format!("the records give to {holder}")
}

/// Windows records the logon of SYSTEM at each boot as type 0, the later ones
/// of the same session as type 5.
fn is_boot_logon(s: &Session) -> bool {
    let is_system = s.key.is_some_and(|key| key.logon == LogonId::SYSTEM);
    s.logon_type == Some(0) && is_system && s.sid.eq_ignore_ascii_case("S-1-5-18")
}

/// Whether a user has a name such as `DWM-1` or `UMFD-0`.
pub(crate) fn is_window_manager(user: &str) -> bool {
    let user = user.to_ascii_uppercase();
    let number = user.strip_prefix("DWM-").or(user.strip_prefix("UMFD-"));
    number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The logons of these, by their SID, or by name when nobody came from
/// elsewhere under it.
fn is_manager_logon(s: &Session) -> bool {
    is_window_manager(split_account(&s.account).1)
        && (!s.is_remote()
            || ["S-1-5-90-", "S-1-5-96-"]
                .iter()
                .any(|p| s.sid.starts_with(p)))
}
