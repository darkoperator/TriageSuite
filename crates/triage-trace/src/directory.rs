//! Which names and addresses belong to which host.

use crate::host::{same_name, short, Host};
use chrono::{DateTime, TimeDelta, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::net::IpAddr;
use triage_core::timestamp::TimeRange;

/// An address that can identify a host: not loopback, unspecified or
/// link-local. An IPv4-mapped one is its IPv4 address.
pub(crate) fn host_address(text: &str) -> Option<IpAddr> {
    // An IPv6 address may carry a zone: `fe80::1%4`.
    let text = text.split('%').next().unwrap_or(text).trim();
    let ip = text.parse::<IpAddr>().ok()?.to_canonical();
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    (!ip.is_loopback() && !ip.is_unspecified() && !link_local).then_some(ip)
}

/// A host's name as a record or a query writes it: `\\NAME`, `NAME$` and
/// `NAME$@REALM` are all `NAME`.
fn host_name(text: &str) -> Option<&str> {
    let name = text.trim().trim_start_matches('\\');
    let name = name.split('@').next().unwrap_or(name).trim_end_matches('$');
    (!name.is_empty() && name != "-").then_some(name)
}

/// The fields of Security events that name a host.
const NAMING: &[(u32, &str)] = &[
    (4624, "WorkstationName"),
    (4625, "WorkstationName"),
    (4768, "TargetUserName"),
    (4769, "TargetUserName"),
    (4769, "ServiceName"),
    (4776, "Workstation"),
];

#[derive(Debug)]
struct Known {
    name: String,
    domains: Domains,
    /// Not empty for a holder nobody can name: the hosts it could be.
    could_be: BTreeSet<usize>,
}

/// The characters of a NetBIOS name: what machine accounts and workstation
/// names keep of a longer one.
const NETBIOS_LENGTH: usize = 15;

/// How far from its sightings a ticket still says who had an address: DHCP
/// leases outlast the tickets asked for under them.
const TOLERANCE: TimeDelta = TimeDelta::hours(24);

/// What a claim rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A collected host's own SYSTEM hive.
    Hive,
    /// Tickets asked for from the address.
    Ticket,
    /// The time around a ticket claim that no claim covers.
    Nearby,
}

/// An address one host had over a time.
#[derive(Debug, Clone, Copy)]
struct Claim {
    source: Source,
    host: usize,
    first: Option<DateTime<Utc>>,
    last: Option<DateTime<Utc>>,
}

impl Claim {
    /// Whether all of `from..=to` lies in the claim; a `None` bound is open.
    fn covers(&self, from: Option<DateTime<Utc>>, to: Option<DateTime<Utc>>) -> bool {
        self.first
            .is_none_or(|first| from.is_some_and(|f| first <= f))
            && self.last.is_none_or(|last| to.is_some_and(|t| t <= last))
    }

    /// Whether any of the claim lies in `from..=to`; a `None` bound is open.
    fn overlaps(&self, from: Option<DateTime<Utc>>, to: Option<DateTime<Utc>>) -> bool {
        let ordered = |a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>| {
            a.zip(b).is_none_or(|(a, b)| a <= b)
        };
        ordered(self.first, to) && ordered(from, self.last)
    }
}

/// The earlier of two upper bounds, where `None` is no bound.
fn earlier(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    a.into_iter().chain(b).min()
}

/// A first and last instant, where `None` is no bound.
type Span = (Option<DateTime<Utc>>, Option<DateTime<Utc>>);

/// The times no claim covers, each as its first and last instant.
fn gaps(claims: &[Claim]) -> Vec<Span> {
    // Times are whole 100 ns ticks, so a nanosecond steps off a claim.
    let step = TimeDelta::nanoseconds(1);
    let after = |t: DateTime<Utc>| t.checked_add_signed(step).unwrap_or(t);
    let before = |t: DateTime<Utc>| t.checked_sub_signed(step).unwrap_or(t);

    let mut ranges: Vec<_> = claims
        .iter()
        .filter(|c| c.first.zip(c.last).is_none_or(|(a, b)| a <= b))
        .map(|c| (c.first, c.last))
        .collect();
    ranges.sort_by_key(|&(first, _)| first);
    let mut gaps = Vec::new();
    // `None`: nothing covered yet; `Some(None)`: covered for ever.
    let mut reached: Option<Option<DateTime<Utc>>> = None;
    for (first, last) in ranges {
        match (reached, first) {
            (None, Some(first)) => gaps.push((None, Some(before(first)))),
            (Some(Some(end)), Some(first)) if end < first => {
                gaps.push((Some(after(end)), Some(before(first))));
            }
            _ => {}
        }
        reached = Some(match reached {
            None => last,
            Some(end) => end.zip(last).map(|(a, b)| a.max(b)),
        });
    }
    if let Some(Some(end)) = reached {
        gaps.push((Some(after(end)), None));
    }
    gaps
}

/// What each ticket claim still answers for where no claim covers the time:
/// up to [`TOLERANCE`] from its sightings, and no further than halfway to a
/// sighting on the gap's other side. At exactly halfway both answer.
fn nearby(claims: &[Claim]) -> Vec<Claim> {
    let tickets = || claims.iter().filter(|c| c.source == Source::Ticket);
    let sorted = |time: fn(&Claim) -> Option<DateTime<Utc>>| {
        let mut ends: Vec<_> = tickets().filter_map(|c| Some((time(c)?, c.host))).collect();
        ends.sort_unstable();
        ends
    };
    let (firsts, lasts) = (sorted(|c| c.first), sorted(|c| c.last));
    let mut nearby = Vec::new();
    for (start, end) in gaps(claims) {
        // The last sighting before the gap and the first one after it.
        let before = start.map_or(0, |s| lasts.partition_point(|&(l, _)| l < s));
        let after = end.map_or(firsts.len(), |e| firsts.partition_point(|&(f, _)| f <= e));
        let left = lasts[..before].last().map(|&(l, _)| l);
        let right = firsts.get(after).map(|&(f, _)| f);
        let half = left.zip(right).map(|(l, r)| r.signed_duration_since(l) / 2);
        if let Some(left) = left {
            let reach = left.checked_add_signed(TOLERANCE);
            let midpoint = half.and_then(|h| left.checked_add_signed(h));
            let last = earlier(earlier(reach, midpoint), end);
            let at_left = lasts[..before]
                .iter()
                .rev()
                .take_while(|&&(l, _)| l == left);
            nearby.extend(at_left.map(|&(_, host)| Claim {
                source: Source::Nearby,
                host,
                first: start,
                last,
            }));
        }
        if let Some(right) = right {
            let reach = right.checked_sub_signed(TOLERANCE);
            let midpoint = half.and_then(|h| right.checked_sub_signed(h));
            let first = reach.max(midpoint).max(start);
            let at_right = firsts[after..].iter().take_while(|&&(f, _)| f == right);
            nearby.extend(at_right.map(|&(_, host)| Claim {
                source: Source::Nearby,
                host,
                first,
                last: end,
            }));
        }
    }
    // A gap longer than the reach leaves some claims ending before they start.
    nearby.retain(|c| c.first.zip(c.last).is_none_or(|(a, b)| a <= b));
    nearby
}

/// The one holder of an address from each instant on, `None` for nobody or
/// more than one.
type Timeline = Vec<(DateTime<Utc>, Option<usize>)>;

/// The claims swept into a [`Timeline`]. Hosts below `collected` are the
/// collected ones; while a hive claim holds, the rest are outweighed.
fn timeline(claims: &[Claim], collected: usize) -> Timeline {
    let mut changes = Vec::new();
    for claim in claims {
        let first = claim.first.unwrap_or(DateTime::<Utc>::MIN_UTC);
        if claim.last.is_some_and(|last| last < first) {
            continue;
        }
        changes.push((first, true, claim));
        // A claim holds through its last instant.
        let end = claim
            .last
            .and_then(|last| last.checked_add_signed(TimeDelta::nanoseconds(1)));
        if let Some(end) = end {
            changes.push((end, false, claim));
        }
    }
    changes.sort_by_key(|&(time, ..)| time);

    let mut timeline = Timeline::new();
    let mut hives = 0usize;
    // How many claims each host holds now: the collected, then the others.
    let mut held = [HashMap::<usize, usize>::new(), HashMap::new()];
    let mut changes = changes.into_iter().peekable();
    while let Some((time, starts, claim)) = changes.next() {
        let others = usize::from(claim.host >= collected);
        let count = held[others].entry(claim.host).or_default();
        let hive = usize::from(claim.source == Source::Hive);
        if starts {
            *count += 1;
            hives += hive;
        } else {
            *count = count.saturating_sub(1);
            hives = hives.saturating_sub(hive);
            if *count == 0 {
                held[others].remove(&claim.host);
            }
        }
        if changes.peek().is_some_and(|next| next.0 == time) {
            continue;
        }
        let [ours, theirs] = &held;
        let counted = if hives > 0 { 0 } else { theirs.len() };
        let holder = (ours.len() + counted == 1)
            .then(|| ours.keys().chain(theirs.keys()).next().copied())
            .flatten();
        timeline.push((time, holder));
    }
    timeline
}

/// The hosts whose claims overlap another host's.
fn at_once(claims: &[Claim]) -> BTreeSet<usize> {
    let mut claims: Vec<_> = claims
        .iter()
        .filter(|c| c.first.zip(c.last).is_none_or(|(a, b)| a <= b))
        .collect();
    claims.sort_by_key(|c| c.first);
    let mut found = BTreeSet::new();
    // The claims still running, soonest to end first, and how many each
    // host has among them.
    let mut running = BinaryHeap::new();
    let mut hosts = HashMap::<usize, usize>::new();
    // Hosts that had nobody beside them when they were added.
    let mut alone = Vec::new();
    for claim in claims {
        while let Some(&Reverse((end, host))) = running.peek() {
            if claim.first.is_none_or(|first| end >= first) {
                break;
            }
            running.pop();
            let count = hosts.entry(host).or_default();
            *count = count.saturating_sub(1);
            if *count == 0 {
                hosts.remove(&host);
            }
        }
        if hosts.len() > usize::from(hosts.contains_key(&claim.host)) {
            found.insert(claim.host);
            found.extend(alone.drain(..).filter(|h| hosts.contains_key(h)));
        } else if !found.contains(&claim.host) {
            alone.push(claim.host);
        }
        let end = claim.last.unwrap_or(DateTime::<Utc>::MAX_UTC);
        running.push(Reverse((end, claim.host)));
        *hosts.entry(claim.host).or_default() += 1;
    }
    found
}

/// One place a record names a host.
struct Mention<'a> {
    /// The short name, as the record spells it.
    name: &'a str,
    /// The domain the record gives the name.
    domain: Option<String>,
    /// Whether it is a computer that the record shows, and not an account: the
    /// name of a client with its address, in the logon of another account.
    is_computer: bool,
    /// The address and time, when the record shows the host was there.
    seen: Option<(IpAddr, DateTime<Utc>)>,
    time: DateTime<Utc>,
}

/// Whether a host is in a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum In {
    Same,
    Other,
    CannotTell,
}

/// What is known of the domain a host is in, as [`domain`] gives it.
#[derive(Debug, Default)]
struct Domains {
    /// Its DNS domains, each with its NetBIOS name where one is known.
    dns: BTreeMap<String, Option<String>>,
    /// The NetBIOS domain of a host no DNS domain is known for.
    netbios: Option<String>,
}

impl Domains {
    /// The NetBIOS names of its domains, `None` for one not known.
    fn netbios(&self) -> impl Iterator<Item = Option<&str>> {
        let alone = self.dns.is_empty().then_some(&self.netbios);
        self.dns.values().chain(alone).map(Option::as_deref)
    }

    /// DNS names compare whole. A NetBIOS domain compares with the host's
    /// own; where that is not known, the first DNS label can only match.
    fn holds(&self, domain: Option<&str>) -> In {
        let Some(domain) = domain else {
            return In::CannotTell;
        };
        let label = |(dns, netbios): (&String, &Option<String>)| {
            netbios.is_none() && dns.split('.').next() == Some(domain)
        };
        let (same, known) = if domain.contains('.') {
            (self.dns.contains_key(domain), !self.dns.is_empty())
        } else {
            let same = self.netbios().any(|n| n == Some(domain)) || self.dns.iter().any(label);
            (same, self.netbios().all(|n| n.is_some()))
        };
        match (same, known) {
            (true, _) => In::Same,
            (false, true) => In::Other,
            (false, false) => In::CannotTell,
        }
    }

    /// Whether this host is provably in another domain than `holder`, which
    /// is in `domain`.
    fn apart(&self, holder: &Domains, domain: Option<&str>) -> bool {
        if !self.dns.is_empty() && !holder.dns.is_empty() {
            return !self.dns.keys().any(|d| holder.dns.contains_key(d));
        }
        let differ = |a: Option<&str>| {
            a.is_some() && holder.netbios().all(|b| b.is_some_and(|b| Some(b) != a))
        };
        self.holds(domain) == In::Other || self.netbios().all(differ)
    }
}

/// A known host that could be called by a name.
#[derive(Debug, Clone, Copy)]
struct Owner<'a> {
    host: usize,
    collected: bool,
    /// The name is the host's own, not one cut from it or its hive's.
    real: bool,
    domains: &'a Domains,
}

/// Who a name under a domain is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Host(usize),
    /// A host of its own: no known one can be in the domain.
    Separate,
    /// It could be several hosts, and the name as written is none of the
    /// collected ones'.
    AsWritten,
    /// Any name could be the wrong one.
    Unclear,
}

/// The owners a sighting under `domain` could be.
fn possible<'a>(domain: Option<&str>, owners: &[Owner<'a>]) -> Vec<Owner<'a>> {
    let could = |o: &&Owner| o.domains.holds(domain) != In::Other;
    owners.iter().filter(could).copied().collect()
}

/// The one rule for what a name means, given every known host that could be
/// called by it. A wrong host is worse than none.
fn decide(domain: Option<&str>, owners: &[Owner]) -> Answer {
    let possible = possible(domain, owners);
    if possible.is_empty() {
        return Answer::Separate;
    }
    let same = |o: &&Owner| o.domains.holds(domain) == In::Same;
    if let [one] = owners.iter().filter(same).collect::<Vec<_>>()[..] {
        let apart = |o: &Owner| o.host == one.host || o.domains.apart(one.domains, domain);
        if owners.iter().all(apart) {
            return Answer::Host(one.host);
        }
    }
    match possible[..] {
        [one] if one.collected && domain.is_none() => Answer::Host(one.host),
        // Its own account, perhaps: a further host could split it in two.
        [one] if one.collected => Answer::Unclear,
        _ if owners.iter().any(|o| o.collected && o.real) => Answer::Unclear,
        _ => Answer::AsWritten,
    }
}

/// A domain to compare: lower case, `None` when the text gives none. The
/// workgroup a machine is in before it joins a domain is none.
fn domain(text: &str) -> Option<String> {
    let text = text.trim().trim_end_matches('.').to_ascii_lowercase();
    (!matches!(&*text, "" | "-" | "workgroup")).then_some(text)
}

/// The domain a name, FQDN or `NAME$@REALM` carries.
fn domain_of(text: &str) -> Option<String> {
    let (name, realm) = match text.split_once('@') {
        Some((name, realm)) => (name, Some(realm)),
        None => (text, None),
    };
    let dotted = host_name(name)
        .filter(|n| n.parse::<IpAddr>().is_err())
        .and_then(|n| domain(n.split_once('.')?.1));
    dotted.or_else(|| domain(realm?))
}

/// The hosts the Security logs name.
fn mentions(hosts: &[Host]) -> Vec<Mention<'_>> {
    let security = hosts
        .iter()
        .flat_map(|h| &h.events)
        .filter(|e| e.channel.eq_ignore_ascii_case("Security"));
    let mut mentions = Vec::new();
    for event in security {
        for &(id, field) in NAMING {
            if id != event.event_id {
                continue;
            }
            let text = event.fields.get(field);
            // A Kerberos account or service is a machine when it ends `$`.
            let kerberos = matches!(id, 4768 | 4769);
            let account = text.split('@').next().unwrap_or(text);
            if kerberos && !account.ends_with('$') {
                continue;
            }
            let Some(name) = host_name(text).filter(|n| n.parse::<IpAddr>().is_err()) else {
                continue;
            };
            // A recovered record is old news: it names a host, and says
            // nothing about where the host is.
            let asked = kerberos && field == "TargetUserName" && !event.recovered;
            let seen = asked
                .then(|| host_address(event.fields.get("IpAddress")))
                .flatten()
                .map(|ip| (ip, event.time));
            // A 4768 names the account's domain beside it.
            let beside = (id == 4768 && field == "TargetUserName")
                .then(|| domain(event.fields.get("TargetDomainName")))
                .flatten();
            let name = short(name);
            if !name.is_empty() {
                let domain = domain_of(text).or(beside);
                let account = host_name(event.fields.get("TargetUserName"));
                let is_own = account.is_some_and(|of| same_name(short(of), name));
                let has_address = || host_address(event.fields.get("IpAddress")).is_some();
                mentions.push(Mention {
                    name,
                    domain,
                    is_computer: field == "WorkstationName" && !is_own && has_address(),
                    seen,
                    time: event.time,
                });
            }
        }
    }
    mentions
}

/// One machine's sightings at an address as claims. They are one range,
/// unless more than [`TOLERANCE`] passed and another machine was seen there
/// in between: the address was handed on, and back again. `sightings` are
/// sorted.
fn runs(sightings: &[(DateTime<Utc>, usize)]) -> Vec<Claim> {
    let mut runs: Vec<Claim> = Vec::new();
    // Each host's current run, and the sighting it last took.
    let mut current = HashMap::<usize, (usize, usize)>::new();
    for (at, &(time, host)) in sightings.iter().enumerate() {
        let extended = current.get(&host).is_some_and(|&(run, seen)| {
            let Some(run) = runs.get_mut(run) else {
                return false;
            };
            let long = run
                .last
                .is_some_and(|last| time.signed_duration_since(last) > TOLERANCE);
            // Its own sightings all extend a run, so anything between the
            // last one and this is another machine's.
            let handed_back = long && at > seen.saturating_add(1);
            if !handed_back {
                run.last = Some(time);
            }
            !handed_back
        });
        match current.get_mut(&host) {
            Some(entry) if extended => entry.1 = at,
            _ => {
                current.insert(host, (runs.len(), at));
                runs.push(Claim {
                    source: Source::Ticket,
                    host,
                    first: Some(time),
                    last: Some(time),
                });
            }
        }
    }
    runs
}

/// The NetBIOS domain of a host, from the newest record its own system
/// account wrote there. Any other account in a record can be another
/// machine's, with the same name once cut.
fn netbios_domain(host: &Host, names: &BTreeMap<String, bool>) -> Option<String> {
    let own = host.events.iter().filter(|e| {
        let account = e.fields.get("SubjectUserName").strip_suffix('$');
        e.channel.eq_ignore_ascii_case("Security")
            && e.fields.get("SubjectUserSid") == "S-1-5-18"
            && account.is_some_and(|a| names.contains_key(&a.to_ascii_lowercase()))
    });
    let domains = own.filter_map(|e| Some((e.time, domain(e.fields.get("SubjectDomainName"))?)));
    let newest = domains.filter(|(_, d)| !d.contains('.')).max()?;
    Some(newest.1)
}

/// What a longer name is cut to as a NetBIOS name.
fn netbios(name: &str) -> Option<String> {
    let long = name.chars().count() > NETBIOS_LENGTH;
    long.then(|| name.chars().take(NETBIOS_LENGTH).collect())
}

/// A host by its index, and the last time it is known to have had a name.
type HadUntil = (usize, Option<DateTime<Utc>>);

/// Which names and addresses belong to which host, collected or only seen in
/// another's records.
#[derive(Debug)]
pub struct Directory {
    /// The collected ones first.
    hosts: Vec<Known>,
    collected: usize,
    /// Every name a host could be called by, lower case, to the hosts and
    /// whether it is really theirs.
    names: HashMap<String, BTreeMap<usize, bool>>,
    /// Every name, lower case, that a collected host had before its present
    /// one, with the last time it is known to have had it. `None`: the records
    /// do not tell when that was. Another computer can have the name since.
    former: HashMap<String, Vec<HadUntil>>,
    /// The names of the hosts that something else shows to be computers than the
    /// logons and the tickets of their accounts: a managed service account and
    /// the name of a cluster have those, too.
    computers: BTreeSet<String>,
    /// The addresses that tickets of each host were asked for from, by its name.
    asked_from: HashMap<String, BTreeSet<IpAddr>>,
    /// The hosts kept under an ambiguous name as written.
    as_written: HashMap<String, usize>,
    /// The holders nobody can name, by the name as written.
    unclear: HashMap<String, usize>,
    /// The NetBIOS name of each DNS domain a collected host teaches it for.
    pub(crate) netbios: HashMap<String, String>,
    claims: BTreeMap<IpAddr, Vec<Claim>>,
    timelines: BTreeMap<IpAddr, Timeline>,
    conflicts: Vec<(IpAddr, Vec<String>)>,
}

impl Directory {
    pub fn build(hosts: &[Host]) -> Directory {
        let mentions = mentions(hosts);
        let mut directory = Directory {
            hosts: Vec::new(),
            collected: hosts.len(),
            names: HashMap::new(),
            former: HashMap::new(),
            computers: BTreeSet::new(),
            asked_from: HashMap::new(),
            as_written: HashMap::new(),
            unclear: HashMap::new(),
            netbios: HashMap::new(),
            claims: BTreeMap::new(),
            timelines: BTreeMap::new(),
            conflicts: Vec::new(),
        };
        // Collected hosts first, so that a record's mention of one finds it.
        directory.add_collected(hosts);
        directory.read_mentions(&mentions);
        let mut clashes = Vec::new();
        for (&ip, claims) in &mut directory.claims {
            let clashing = at_once(claims);
            // Added after: being near a sighting never makes a conflict.
            let nearby = nearby(claims);
            claims.extend(nearby);
            let mut timeline = timeline(claims, directory.collected);
            for (_, holder) in &mut timeline {
                *holder = holder.filter(|&h| directory.hosts[h].could_be.is_empty());
            }
            directory.timelines.insert(ip, timeline);
            if !clashing.is_empty() {
                clashes.push((ip, clashing));
            }
        }
        directory.conflicts = clashes
            .into_iter()
            .map(|(ip, hosts)| (ip, directory.sorted_names(hosts)))
            .collect();
        directory
    }

    fn add_collected(&mut self, hosts: &[Host]) {
        // The NetBIOS names the hosts of each DNS domain give it.
        let mut taught: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (index, host) in hosts.iter().enumerate() {
            let mut names = BTreeMap::new();
            let mut domains = Domains::default();
            for name in host.computers.iter().chain([&host.name, &host.fqdn]) {
                domains.dns.extend(domain_of(name).map(|d| (d, None)));
                let label = short(name).to_ascii_lowercase();
                if same_name(short(name), short(&host.fqdn)) || *name == host.name {
                    names.insert(label, true);
                    continue;
                }
                let until = host.former.get(name).map(|&(until, _)| until);
                for name in netbios(&label).into_iter().chain([label]) {
                    let known = self.former.entry(name).or_default();
                    match known.iter_mut().find(|(host, _)| *host == index) {
                        Some((_, last)) => {
                            *last = last.zip(until).map(|(one, other)| one.max(other));
                        }
                        None => known.push((index, until)),
                    }
                }
            }
            let hive = host.hive_name.as_ref().map(|n| n.to_ascii_lowercase());
            let hive = hive.filter(|name| !self.had(index, name));
            let cut: Vec<_> = names.keys().filter_map(|n| netbios(n)).collect();
            for name in cut.into_iter().chain(hive) {
                names.entry(name).or_insert(false);
            }
            domains.netbios = netbios_domain(host, &names);
            // The newest name's domain is the one the newest record means.
            if let Some((dns, netbios)) = domain_of(&host.fqdn).zip(domains.netbios.clone()) {
                taught.entry(dns).or_default().insert(netbios);
            }
            self.add(host.name.clone(), domains, names);
            for address in &host.addresses {
                self.claim(
                    address.ip,
                    Claim {
                        source: Source::Hive,
                        host: index,
                        first: address.first,
                        last: address.last,
                    },
                );
            }
        }
        // Hosts that disagree teach nothing.
        let agreed = taught.into_iter().filter(|(_, names)| names.len() == 1);
        self.netbios = agreed
            .flat_map(|(dns, names)| names.into_iter().map(move |n| (dns.clone(), n)))
            .collect();
        for host in &mut self.hosts {
            for (dns, netbios) in &mut host.domains.dns {
                *netbios = self.netbios.get(dns).cloned();
            }
        }
    }

    /// Whether a collected host had a name before its present one.
    fn had(&self, host: usize, name: &str) -> bool {
        let known = self.former.get(name).into_iter().flatten();
        known.into_iter().any(|&(known, _)| known == host)
    }

    /// The collected hosts that a former name was still of at `at`.
    fn still(&self, name: &str, domain: Option<&str>, at: DateTime<Utc>) -> Vec<usize> {
        let known = self.former.get(name).into_iter().flatten();
        let known = known.filter(|&&(host, until)| {
            until.is_some_and(|until| at <= until)
                && self.hosts[host].domains.holds(domain) != In::Other
        });
        known.map(|&(host, _)| host).collect()
    }

    fn add(
        &mut self,
        name: String,
        domains: Domains,
        names: impl IntoIterator<Item = (String, bool)>,
    ) -> usize {
        let index = self.hosts.len();
        self.hosts.push(Known {
            name,
            domains,
            could_be: BTreeSet::new(),
        });
        for (name, real) in names {
            self.names.entry(name).or_default().insert(index, real);
        }
        index
    }

    /// Every known host that could be called `name`.
    fn owners(&self, name: &str) -> Vec<Owner<'_>> {
        let hosts = self.names.get(name).into_iter().flatten();
        hosts
            .map(|(&host, &real)| Owner {
                host,
                collected: host < self.collected,
                real,
                domains: &self.hosts[host].domains,
            })
            .collect()
    }

    /// Names from the Security logs, and the addresses machine accounts asked
    /// a DC for tickets from.
    fn read_mentions(&mut self, mentions: &[Mention]) {
        // Of the spellings of a name the least is shown, whatever the order.
        let mut spelled: HashMap<String, &str> = HashMap::new();
        let mut sightings: BTreeMap<(String, Option<&str>), Vec<_>> = BTreeMap::new();
        let mut seen: BTreeMap<IpAddr, Vec<(DateTime<Utc>, usize)>> = BTreeMap::new();
        for mention in mentions {
            let name = mention.name.to_ascii_lowercase();
            if let [host] = self.still(&name, mention.domain.as_deref(), mention.time)[..] {
                if let Some((ip, time)) = mention.seen {
                    seen.entry(ip).or_default().push((time, host));
                }
                continue;
            }
            let shown = spelled.entry(name.clone()).or_insert(mention.name);
            *shown = mention.name.min(shown);
            let seen = sightings.entry((name, mention.domain.as_deref()));
            seen.or_default().extend(mention.seen);
        }
        self.add_recorded(sightings.keys(), &spelled);

        let mut computers: BTreeSet<usize> = (0..self.collected).collect();
        let shown = mentions.iter().filter(|mention| mention.is_computer);
        let shown = shown.map(|mention| {
            let name = mention.name.to_ascii_lowercase();
            (name, mention.domain.as_deref())
        });
        let shown: BTreeSet<(String, Option<&str>)> = shown.collect();
        for (key, sightings) in sightings {
            let (name, domain) = &key;
            let host = self.place(name, *domain, spelled[name]);
            if shown.contains(&key) {
                computers.insert(host);
            }
            for (ip, time) in sightings {
                seen.entry(ip).or_default().push((time, host));
            }
        }
        for (ip, mut sightings) in seen {
            sightings.sort_unstable();
            for run in runs(&sightings) {
                self.claim(ip, run);
            }
        }
        self.tell_apart();
        let names = computers.iter().map(|&host| self.hosts[host].name.clone());
        self.computers = names.collect();
        for (&ip, claims) in &self.claims {
            for claim in claims.iter().filter(|c| c.source == Source::Ticket) {
                let name = self.hosts[claim.host].name.clone();
                self.asked_from.entry(name).or_default().insert(ip);
            }
        }
    }

    /// Adds the hosts only records show. What could explain a name goes
    /// first: a long name before one cut from it, a DNS domain before a
    /// NetBIOS one, and a name with no domain last. Names that tie are of
    /// provably different hosts, so their order does not matter.
    fn add_recorded<'a>(
        &mut self,
        sightings: impl Iterator<Item = &'a (String, Option<&'a str>)>,
        spelled: &HashMap<String, &str>,
    ) {
        let mut sightings: Vec<_> = sightings.collect();
        sightings.sort_by_key(|(name, domain)| {
            let dns = domain.map(|d| d.contains('.'));
            (netbios(name).is_none(), Reverse(dns))
        });
        for (name, domain) in sightings {
            if decide(*domain, &self.owners(name)) != Answer::Separate {
                continue;
            }
            let mut domains = Domains::default();
            match domain {
                Some(d) if d.contains('.') => {
                    let netbios = self.netbios.get(*d).cloned();
                    domains.dns.insert((*d).to_owned(), netbios);
                }
                _ => domains.netbios = domain.map(str::to_owned),
            }
            let cut = netbios(name).map(|cut| (cut, false));
            let names = cut.into_iter().chain([(name.clone(), true)]);
            self.add(spelled[name].to_owned(), domains, names);
        }
    }

    /// The host a sighting is of, or the holder that stands for it.
    fn place(&mut self, name: &str, domain: Option<&str>, spelled: &str) -> usize {
        let owners = self.owners(name);
        let answer = decide(domain, &owners);
        match (answer, &owners[..]) {
            (Answer::Host(host), _) => return host,
            // A short name and its FQDN are one host when nobody else could
            // be called so. Otherwise that host's domain would be claimed for
            // a sighting that may not be of it.
            (Answer::AsWritten, [one]) if one.real => return one.host,
            _ => {}
        }
        let unclear = answer == Answer::Unclear;
        let could_be: Vec<_> = possible(domain, &owners).iter().map(|o| o.host).collect();
        let kept = if unclear {
            &self.unclear
        } else {
            &self.as_written
        };
        let host = kept.get(name).copied().unwrap_or_else(|| {
            let shown = if unclear {
                format!("{spelled} (unclear)")
            } else {
                spelled.to_owned()
            };
            let host = self.add(shown, Domains::default(), []);
            let kept = if unclear {
                &mut self.unclear
            } else {
                &mut self.as_written
            };
            kept.insert(name.to_owned(), host);
            host
        });
        if unclear {
            self.hosts[host].could_be.extend(could_be);
        }
        host
    }

    /// Shows the domain of a host only records name where another host is
    /// shown by the same name.
    fn tell_apart(&mut self) {
        let mut shown: HashMap<String, usize> = HashMap::new();
        for host in &self.hosts {
            *shown.entry(host.name.to_ascii_lowercase()).or_default() += 1;
        }
        for host in self.hosts.iter_mut().skip(self.collected) {
            let domain = host
                .domains
                .dns
                .keys()
                .next()
                .or(host.domains.netbios.as_ref());
            if let Some(domain) = domain {
                if shown[&host.name.to_ascii_lowercase()] > 1 {
                    host.name = format!("{}.{domain}", host.name);
                }
            }
        }
    }

    fn claim(&mut self, ip: IpAddr, claim: Claim) {
        self.claims.entry(ip).or_default().push(claim);
    }

    fn sorted_names(&self, hosts: impl IntoIterator<Item = usize>) -> Vec<String> {
        let mut names: Vec<String> = hosts
            .into_iter()
            .map(|i| self.hosts[i].name.clone())
            .collect();
        names.sort_by_cached_key(|n| n.to_ascii_lowercase());
        names.dedup();
        names
    }

    /// The hosts that had `ip` at some time in `from..=to`. A collected
    /// host's hive outweighs the tickets of a name nothing was collected
    /// from (a service account on that host asks for tickets too).
    fn claimants(
        &self,
        ip: IpAddr,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> BTreeSet<usize> {
        let Some(claims) = self.claims.get(&ip.to_canonical()) else {
            return BTreeSet::new();
        };
        let hives: Vec<&Claim> = claims.iter().filter(|c| c.source == Source::Hive).collect();
        let outweighed = |claim: &Claim| {
            claim.source == Source::Ticket
                && claim.host >= self.collected
                // All of the claim that was asked about.
                && hives
                    .iter()
                    .any(|hive| hive.covers(claim.first.max(from), earlier(claim.last, to)))
        };
        claims
            .iter()
            .filter(|c| c.overlaps(from, to) && !outweighed(c))
            .map(|c| c.host)
            .collect()
    }

    /// The one host that had `ip` at `at`: `None` when unknown, when two
    /// claim it, or when nobody can tell which host the holder was.
    pub fn by_ip(&self, ip: IpAddr, at: DateTime<Utc>) -> Option<&str> {
        let timeline = self.timelines.get(&ip.to_canonical())?;
        let passed = timeline.partition_point(|&(from, _)| from <= at);
        let (_, holder) = timeline.get(passed.checked_sub(1)?)?;
        Some(&self.hosts[(*holder)?].name)
    }

    /// Whether something else shows a computer of this name, as this gives it,
    /// than the logons and the tickets of its account.
    pub(crate) fn is_computer(&self, name: &str) -> bool {
        self.computers.contains(name)
    }

    /// The addresses that tickets of a host, as this names it, were asked for
    /// from.
    pub(crate) fn asked_from(&self, name: &str) -> impl Iterator<Item = IpAddr> + '_ {
        self.asked_from.get(name).into_iter().flatten().copied()
    }

    /// The hosts that had `ip` at `at`, and whether by their hive.
    pub(crate) fn given(&self, ip: IpAddr, at: DateTime<Utc>) -> Vec<(String, bool)> {
        let at = Some(at);
        let claims = self.claims.get(&ip.to_canonical());
        let by_hive = |host: usize| {
            let mut claims = claims.into_iter().flatten();
            claims.any(|c| c.source == Source::Hive && c.host == host && c.overlaps(at, at))
        };
        let hosts = self.claimants(ip, at, at).into_iter();
        hosts
            .map(|host| (self.hosts[host].name.clone(), by_hive(host)))
            .collect()
    }

    /// The hosts that can have had `ip` at `at`, by what is known of the day
    /// before and the day after.
    pub(crate) fn around(&self, ip: IpAddr, at: DateTime<Utc>) -> Vec<String> {
        let from = at.checked_sub_signed(TOLERANCE);
        let to = at.checked_add_signed(TOLERANCE);
        self.sorted_names(self.claimants(ip, from, to))
    }

    /// The hosts that a name in a record of `at` can mean, as
    /// [`Directory::resolve`]. A former name is of its host until that got the
    /// present one, and says nothing of it after that.
    pub fn resolve_at(&self, name: &str, at: DateTime<Utc>) -> Vec<String> {
        let label = |name| short(name).to_ascii_lowercase();
        let still = host_name(name).map(|host| {
            let domain = domain_of(name);
            self.still(&label(host), domain.as_deref(), at)
        });
        match still {
            Some(hosts) if !hosts.is_empty() => self.sorted_names(hosts),
            _ => self.resolve(name, &TimeRange::default()),
        }
    }

    /// The hosts that somebody means who asks for `query`: those of
    /// [`Directory::resolve`], else those that once had the name.
    pub fn asked(&self, query: &str, window: &TimeRange) -> Vec<String> {
        let found = self.resolve(query, window);
        if found.is_empty() {
            self.renamed_from(query)
        } else {
            found
        }
    }

    /// The hosts that had this name before their present one, whenever.
    pub fn renamed_from(&self, name: &str) -> Vec<String> {
        if self.former.is_empty() {
            return Vec::new();
        }
        let label = host_name(name).map(|name| short(name).to_ascii_lowercase());
        let domain = domain_of(name);
        let known = label.and_then(|label| self.former.get(&label));
        let known = known.into_iter().flatten().map(|&(host, _)| host);
        let is_of = |&host: &usize| self.hosts[host].domains.holds(domain.as_deref()) != In::Other;
        self.sorted_names(known.filter(is_of))
    }

    /// The hosts `query` (a name, FQDN, machine account or address) can mean:
    /// all of them when it is ambiguous. `window` limits which hosts an
    /// address can mean.
    pub fn resolve(&self, query: &str, window: &TimeRange) -> Vec<String> {
        if let Ok(ip) = query.trim().parse::<IpAddr>() {
            let holders = self.claimants(ip, window.start, window.end);
            return self.sorted_names(holders.into_iter().flat_map(|holder| {
                let could_be = &self.hosts[holder].could_be;
                let named = could_be.is_empty().then_some(holder);
                could_be.iter().copied().chain(named)
            }));
        }
        let domain = domain_of(query);
        let Some(name) = host_name(query) else {
            return Vec::new();
        };
        let name = short(name).to_ascii_lowercase();
        let owners = self.owners(&name);
        match decide(domain.as_deref(), &owners) {
            Answer::Host(host) => self.sorted_names([host]),
            Answer::Separate => Vec::new(),
            Answer::AsWritten | Answer::Unclear => {
                let possible = possible(domain.as_deref(), &owners);
                let written = self.as_written.get(&name).copied();
                self.sorted_names(possible.iter().map(|o| o.host).chain(written))
            }
        }
    }

    /// Every host seen, collected or not.
    pub fn known(&self) -> Vec<String> {
        let named = |&host: &usize| self.hosts[host].could_be.is_empty();
        self.sorted_names((0..self.hosts.len()).filter(named))
    }

    /// Addresses that two or more hosts claim at once, with those hosts. One
    /// nobody can name has the name as written and ` (unclear)`.
    pub fn conflicts(&self) -> &[(IpAddr, Vec<String>)] {
        &self.conflicts
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod worlds;
