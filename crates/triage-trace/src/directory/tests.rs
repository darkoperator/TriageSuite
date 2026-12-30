//! The rule for a name, and what it makes of whole directories.

use super::*;
use crate::testing::ev;
use crate::{Address, BootMap, RawEvent};
use triage_core::timestamp::parse_rfc3339_utc;

fn address(ip: &str, first: Option<&str>, last: Option<&str>) -> Address {
    let time = |t: Option<&str>| t.and_then(parse_rfc3339_utc);
    Address {
        ip: ip.parse().unwrap(),
        first: time(first),
        last: time(last),
    }
}

fn host(name: &str, address: Address) -> Host {
    Host {
        name: name.to_owned(),
        fqdn: format!("{name}.corp.test"),
        hive_name: None,
        computers: Vec::new(),
        former: BTreeMap::new(),
        addresses: vec![address],
        events: Vec::new(),
        boots: BootMap::default(),
        coverage: Vec::new(),
        prefetch: Vec::new(),
    }
}

#[test]
fn an_undated_address_conflicts_with_any_other_claim_on_it() {
    let dated = Some("2026-03-11T10:00:00Z");
    let directory = Directory::build(&[
        host("WS01", address("10.0.0.5", None, None)),
        host("WS02", address("10.0.0.5", dated, dated)),
    ]);
    let at = |t: &str| directory.by_ip("10.0.0.5".parse().unwrap(), parse_rfc3339_utc(t).unwrap());
    assert_eq!(at("2026-03-11T09:00:00Z"), Some("WS01"));
    assert_eq!(at("2026-03-11T10:00:00Z"), None);
    assert_eq!(directory.conflicts().len(), 1);
}

/// Of one the records do not tell when the host was renamed.
#[test]
fn a_former_name_in_two_forms_is_as_uncertain_as_the_less_certain_one() {
    let time = |text: &str| parse_rfc3339_utc(text).unwrap();
    let (last, since) = ("2026-03-11T10:00:00Z", "2026-03-11T10:01:00Z");
    for told in ["OLD01.corp.test", "OLD01.old.test"] {
        let mut ws = host("WS01", address("10.0.0.5", None, None));
        ws.computers = vec!["OLD01.corp.test".into(), "OLD01.old.test".into()];
        ws.former.insert(told.into(), (time(last), time(since)));
        let directory = Directory::build(&[ws]);
        let found = directory.resolve_at("OLD01", time("2026-03-11T09:00:00Z"));
        assert!(found.is_empty(), "{told}: {found:?}");
        assert_eq!(directory.renamed_from("OLD01"), ["WS01"]);
    }
}

#[test]
fn any_claim_times_are_accepted() {
    let ends = [
        None,
        Some(DateTime::<Utc>::MIN_UTC),
        Some(DateTime::<Utc>::MAX_UTC),
    ];
    for first in ends {
        for last in ends {
            for source in [Source::Hive, Source::Ticket] {
                let claim = Claim {
                    source,
                    host: 0,
                    first,
                    last,
                };
                nearby(&[claim, claim]);
                timeline(&[claim, claim], 0);
                at_once(&[claim, claim]);
            }
        }
    }
}

#[test]
fn a_recovered_record_names_a_host_but_claims_no_address() {
    let mut ticket = crate::testing::ev(
        "Security",
        4769,
        "2026-03-11T10:00:00Z",
        &[("TargetUserName", "WS09$"), ("IpAddress", "10.0.0.9")],
    );
    ticket.recovered = true;
    let mut dc = host("DC01", address("10.0.0.1", None, None));
    dc.events.push(ticket);
    let directory = Directory::build(&[dc]);
    assert_eq!(directory.known(), ["DC01", "WS09"]);
    let at = parse_rfc3339_utc("2026-03-11T10:00:00Z").unwrap();
    assert_eq!(directory.by_ip("10.0.0.9".parse().unwrap(), at), None);
}

/// What is known of one owner's domain: DNS name, NetBIOS name.
type Facts = (Option<&'static str>, Option<&'static str>);

const DNS: [Option<&str>; 3] = [None, Some("corp.test"), Some("other.test")];
const NETBIOS: [Option<&str>; 3] = [None, Some("corp"), Some("cts")];
const SIGHTED: [Option<&str>; 5] = [
    None,
    Some("corp.test"),
    Some("other.test"),
    Some("corp"),
    Some("cts"),
];

/// Which owners are in `sighted`, in every world the facts allow. A world
/// gives corp.test and other.test each a NetBIOS name, and puts each owner
/// in one of them or in a third domain. The one assumption is
/// that CORP is corp.test, unless the facts say otherwise.
fn worlds(sighted: &str, facts: &[Facts]) -> BTreeSet<Vec<bool>> {
    const DOMAINS: [&str; 3] = ["corp.test", "other.test", "third.test"];
    let denied = facts.contains(&(Some("corp.test"), Some("cts")));
    let mut found = BTreeSet::new();
    for corp in ["corp", "cts", "c"] {
        for other in ["corp", "cts", "o"] {
            for third in ["corp", "cts", "t"] {
                let netbios = [corp, other, third];
                let assumed = sighted != "corp" || denied || corp == "corp";
                if corp == other || other == third || corp == third || !assumed {
                    continue;
                }
                for world in 0..3usize.pow(facts.len() as u32) {
                    let home = |i: usize| world / 3usize.pow(i as u32) % 3;
                    let agrees = |(i, &(dns, nb)): (usize, &Facts)| {
                        dns.is_none_or(|d| d == DOMAINS[home(i)])
                            && nb.is_none_or(|n| n == netbios[home(i)])
                    };
                    if facts.iter().enumerate().all(agrees) {
                        let is_in = |i| [DOMAINS[home(i)], netbios[home(i)]].contains(&sighted);
                        found.insert((0..facts.len()).map(is_in).collect());
                    }
                }
            }
        }
    }
    found
}

/// Every answer of the rule for up to three owners, against what must hold
/// of any answer.
#[test]
fn the_rule_names_a_host_only_when_it_is_provably_the_one() {
    let kinds: Vec<Facts> = DNS
        .iter()
        .flat_map(|&dns| NETBIOS.map(|netbios| (dns, netbios)))
        .collect();
    let flags = [(false, false), (false, true), (true, false), (true, true)];
    let domains = |&(dns, netbios): &Facts| Domains {
        dns: dns
            .into_iter()
            .map(|d| (d.to_owned(), netbios.map(str::to_owned)))
            .collect(),
        netbios: netbios.map(str::to_owned),
    };
    let mut named = 0;
    for count in 0..=3u32 {
        for pick in 0..kinds.len().pow(count) {
            let facts: Vec<Facts> = (0..count)
                .map(|i| kinds[pick / kinds.len().pow(i) % kinds.len()])
                .collect();
            let known: Vec<Domains> = facts.iter().map(domains).collect();
            for sighted in SIGHTED {
                let worlds = sighted.map(|s| worlds(s, &facts));
                for flag in 0..4usize.pow(count) {
                    let owners: Vec<Owner> = known
                        .iter()
                        .enumerate()
                        .map(|(host, domains)| {
                            let (collected, real) = flags[flag / 4usize.pow(host as u32) % 4];
                            Owner {
                                host,
                                collected,
                                real,
                                domains,
                            }
                        })
                        .collect();
                    let answer = decide(sighted, &owners);
                    let case = || format!("{sighted:?} {owners:?}: {answer:?}");
                    let lead = owners.iter().any(|o| o.collected && o.real);
                    match (answer, &worlds) {
                        (Answer::Host(host), Some(worlds)) => {
                            named += 1;
                            let only: Vec<bool> = (0..owners.len()).map(|i| i == host).collect();
                            assert!(worlds.iter().all(|w| *w == only), "{}", case());
                        }
                        // Nothing gives a domain: only a lone one is meant.
                        (Answer::Host(_), None) => {
                            assert!(owners.len() == 1 && owners[0].collected, "{}", case());
                        }
                        (Answer::Separate, Some(worlds)) => {
                            assert!(worlds.iter().all(|w| !w.contains(&true)), "{}", case());
                        }
                        (Answer::Separate, None) => assert!(owners.is_empty(), "{}", case()),
                        (Answer::AsWritten, _) => assert!(!lead, "{}", case()),
                        (Answer::Unclear, _) => {
                            let possible = possible(sighted, &owners);
                            let lone = possible.len() == 1 && possible[0].collected;
                            assert!(lead || lone, "{}", case());
                        }
                    }
                    // Two that are both in the domain never give a name.
                    let same = |o: &&Owner| o.domains.holds(sighted) == In::Same;
                    if owners.iter().filter(same).count() > 1 {
                        let named = matches!(answer, Answer::Host(_) | Answer::Separate);
                        assert!(!named, "{}", case());
                    }
                    let mut turned = owners.clone();
                    for _ in 0..owners.len() {
                        turned.rotate_left(1);
                        assert_eq!(decide(sighted, &turned), answer, "{}", case());
                        let mut swapped = turned.clone();
                        swapped.reverse();
                        assert_eq!(decide(sighted, &swapped), answer, "{}", case());
                        // One host more or less never makes it another.
                        let fewer = decide(sighted, &turned[1..]);
                        if let (Answer::Host(a), Answer::Host(b)) = (answer, fewer) {
                            assert_eq!(a, b, "{}", case());
                        }
                    }
                }
            }
        }
    }
    assert!(named > 0);
}

const CUT: &str = "LAPTOP-ENGINEER";
const TEN: &str = "2026-03-11T10:00:00Z";

fn captured(fqdn: &str, hive: Option<&str>, events: Vec<RawEvent>) -> Host {
    let name = fqdn.split('.').next().unwrap();
    let mut host = host(name, address("10.9.9.9", None, None));
    host.fqdn = fqdn.to_owned();
    host.computers = vec![fqdn.to_owned()];
    host.addresses = Vec::new();
    host.hive_name = hive.map(str::to_owned);
    host.events = events;
    host
}

/// A record in which the host's own account has the NetBIOS `domain`.
fn own(account: &str, domain: &str) -> RawEvent {
    let account = format!("{account}$");
    let fields = [
        ("SubjectUserSid", "S-1-5-18"),
        ("SubjectUserName", &*account),
        ("SubjectDomainName", domain),
    ];
    ev("Security", 4624, "2026-03-11T08:00:00Z", &fields)
}

/// A ticket for `NAME$` from 10.0.0.5: `domain` is a realm when it has a
/// dot, a 4768's NetBIOS domain when it has none, or nothing.
fn asks(name: &str, domain: &str) -> RawEvent {
    let account = format!("{name}$");
    let qualified = format!("{account}@{domain}");
    let from = ("IpAddress", "10.0.0.5");
    if domain.contains('.') {
        let fields = [("TargetUserName", &*qualified), from];
        return ev("Security", 4769, TEN, &fields);
    }
    let fields = [
        ("TargetUserName", &*account),
        ("TargetDomainName", domain),
        from,
    ];
    ev("Security", 4768, TEN, &fields)
}

fn asker(directory: &Directory) -> Option<&str> {
    let at = parse_rfc3339_utc(TEN).unwrap();
    directory.by_ip("10.0.0.5".parse().unwrap(), at)
}

/// Who a sighting is, and what a query for the same name can mean.
#[derive(Debug, Clone, Copy)]
enum Is {
    /// This collected host.
    Collected(&'static str),
    /// This host, which only records show.
    Recorded(&'static str),
    /// Ambiguous, kept under the name as written; a query lists that and
    /// these.
    Kept(&'static [&'static str]),
    /// Ambiguous: no address and no further host; a query lists these.
    Nobody(&'static [&'static str]),
}

/// Another host of the case: its FQDN, and how it is known.
#[derive(Debug, Clone, Copy)]
enum Other {
    /// A DC's record names it.
    Seen(&'static str),
    /// It is collected; its own records may give a NetBIOS domain.
    Captured(&'static str, &'static str),
}

/// The name asked for, the other hosts, the holder's own NetBIOS domain
/// if its records give one, the sighting's domain, and who it is.
type Row = (
    &'static str,
    &'static [Other],
    &'static str,
    &'static str,
    Is,
);

/// Each case of a table, row by row. The holder of [`CUT`] is
/// LAPTOP-ENGINEERING-07, of the hive name KIOSK it is WS01, and WS02 is
/// its own; all are collected and in corp.test.
#[test]
fn a_name_means_a_host_only_when_nobody_else_could_own_it() {
    use Is::{Collected, Kept, Nobody, Recorded};
    use Other::{Captured, Seen};
    const HIVE: &str = "KIOSK";
    const L7: &str = "LAPTOP-ENGINEERING-07";
    const L8: &str = "LAPTOP-ENGINEERING-08";
    const L9: &str = "LAPTOP-ENGINEERING-09";
    const CUT_OTHER: &str = "LAPTOP-ENGINEER.other.test";
    const L7_OTHER: &str = "LAPTOP-ENGINEERING-07.other.test";
    const SEEN_CUT: &[Other] = &[Seen("laptop-engineer.other.test")];
    const SEEN_9: &[Other] = &[Seen("LAPTOP-ENGINEERING-09")];
    const SEEN_9_CORP: &[Other] = &[Seen("LAPTOP-ENGINEERING-09.corp.test")];
    const SEEN_9_OTHER: &[Other] = &[Seen("LAPTOP-ENGINEERING-09.other.test")];
    const SEEN_7_OTHER: &[Other] = &[Seen(L7_OTHER)];
    const L8_CORP: &[Other] = &[Captured("LAPTOP-ENGINEERING-08.corp.test", "")];
    const L8_OTHER: &[Other] = &[Captured("LAPTOP-ENGINEERING-08.other.test", "")];
    const L8_OTH: &[Other] = &[Captured("LAPTOP-ENGINEERING-08.other.test", "OTH")];
    const REAL_CORP: &[Other] = &[Captured("LAPTOP-ENGINEER.corp.test", "")];
    const REAL_OTHER: &[Other] = &[Captured(CUT_OTHER, "")];
    const THREE: &[Other] = &[
        Captured("LAPTOP-ENGINEERING-08.other.test", ""),
        Captured("LAPTOP-ENGINEERING-09.third.test", ""),
    ];
    const KIOSK_CORP: &[Other] = &[Captured("KIOSK.corp.test", "")];
    const KIOSK_OTHER: &[Other] = &[Captured("KIOSK.other.test", "")];
    #[rustfmt::skip]
    let rows: &[Row] = &[
        // Nobody else.
        (CUT, &[], "", "", Collected(L7)),
        (CUT, &[], "", "CORP.TEST", Collected(L7)),
        (CUT, &[], "", "OTHER.TEST", Recorded(CUT)),
        (CUT, &[], "", "CORP", Collected(L7)),
        (CUT, &[], "", "CTS", Nobody(&[L7])),
        (CUT, &[], "CTS", "CTS", Collected(L7)),
        (CUT, &[], "CTS", "CORP", Recorded(CUT)),
        (CUT, &[], "CTS", "CORP.TEST", Collected(L7)),
        // A record-only owner of another domain.
        (CUT, SEEN_CUT, "", "", Kept(&[CUT_OTHER, L7])),
        (CUT, SEEN_CUT, "", "CORP.TEST", Collected(L7)),
        (CUT, SEEN_CUT, "", "OTHER.TEST", Recorded(CUT)),
        (CUT, SEEN_CUT, "", "CORP", Collected(L7)),
        (CUT, SEEN_CUT, "", "CTS", Kept(&[CUT_OTHER, L7])),
        (CUT, SEEN_CUT, "CTS", "CTS", Collected(L7)),
        (CUT, SEEN_CUT, "CTS", "OTH", Kept(&[CUT_OTHER])),
        (CUT, SEEN_9_OTHER, "", "", Kept(&[L7, L9])),
        (CUT, SEEN_9_OTHER, "", "CORP.TEST", Collected(L7)),
        (CUT, SEEN_9_OTHER, "", "CORP", Collected(L7)),
        (CUT, SEEN_9_OTHER, "", "OTHER.TEST", Recorded(L9)),
        (CUT, SEEN_7_OTHER, "", "", Kept(&[L7, L7_OTHER])),
        (CUT, SEEN_7_OTHER, "", "CORP.TEST", Collected(L7)),
        (CUT, SEEN_7_OTHER, "", "OTHER.TEST", Recorded(L7_OTHER)),
        // A record-only owner of the same or an unknown domain.
        (CUT, SEEN_9, "", "", Kept(&[L7, L9])),
        (CUT, SEEN_9, "", "CORP.TEST", Kept(&[L7, L9])),
        (CUT, SEEN_9, "", "CORP", Kept(&[L7, L9])),
        (CUT, SEEN_9, "", "OTHER.TEST", Kept(&[L9])),
        (CUT, SEEN_9, "CTS", "CTS", Kept(&[L7, L9])),
        (CUT, SEEN_9_CORP, "", "", Kept(&[L7, L9])),
        (CUT, SEEN_9_CORP, "", "CORP.TEST", Kept(&[L7, L9])),
        (CUT, SEEN_9_CORP, "CTS", "CTS", Kept(&[L7, L9])),
        (CUT, SEEN_9_CORP, "", "OTHER.TEST", Recorded(CUT)),
        // What one host teaches holds for its whole DNS domain.
        (CUT, SEEN_9_CORP, "CTS", "OTH", Recorded(CUT)),
        (CUT, L8_CORP, "CTS", "OTH", Recorded(CUT)),
        // A second collected owner.
        (CUT, L8_CORP, "", "", Kept(&[L7, L8])),
        (CUT, L8_CORP, "", "CORP.TEST", Kept(&[L7, L8])),
        (CUT, L8_CORP, "", "CORP", Kept(&[L7, L8])),
        (CUT, L8_CORP, "CTS", "CTS", Kept(&[L7, L8])),
        (CUT, L8_CORP, "", "OTHER.TEST", Recorded(CUT)),
        (CUT, L8_OTHER, "", "", Kept(&[L7, L8])),
        (CUT, L8_OTHER, "", "CORP.TEST", Collected(L7)),
        (CUT, L8_OTHER, "", "OTHER.TEST", Collected(L8)),
        (CUT, L8_OTHER, "", "CORP", Collected(L7)),
        (CUT, L8_OTHER, "", "OTHER", Collected(L8)),
        (CUT, L8_OTHER, "", "CTS", Kept(&[L7, L8])),
        (CUT, L8_OTHER, "CTS", "CTS", Collected(L7)),
        (CUT, L8_OTHER, "CTS", "OTHER", Collected(L8)),
        (CUT, L8_OTHER, "CTS", "OTH", Nobody(&[L8])),
        (CUT, L8_OTH, "CTS", "OTH", Collected(L8)),
        (CUT, L8_OTH, "CTS", "CTS", Collected(L7)),
        (CUT, L8_OTH, "CTS", "THIRD", Recorded(CUT)),
        // A second collected host whose real name it is.
        (CUT, REAL_OTHER, "", "", Nobody(&[CUT, L7])),
        (CUT, REAL_OTHER, "", "CORP", Collected(L7)),
        (CUT, REAL_OTHER, "", "CORP.TEST", Collected(L7)),
        (CUT, REAL_OTHER, "", "OTHER.TEST", Collected(CUT)),
        (CUT, REAL_OTHER, "", "CTS", Nobody(&[CUT, L7])),
        (CUT, REAL_OTHER, "CTS", "CTS", Collected(L7)),
        (CUT, REAL_OTHER, "", "THIRD.TEST", Recorded("LAPTOP-ENGINEER.third.test")),
        (CUT, REAL_CORP, "", "", Nobody(&[CUT, L7])),
        (CUT, REAL_CORP, "", "CORP", Nobody(&[CUT, L7])),
        (CUT, REAL_CORP, "", "CORP.TEST", Nobody(&[CUT, L7])),
        (CUT, REAL_CORP, "CTS", "CTS", Nobody(&[CUT, L7])),
        (CUT, REAL_CORP, "", "OTHER.TEST", Recorded(CUT_OTHER)),
        // Three collected owners.
        (CUT, THREE, "", "", Kept(&[L7, L8, L9])),
        (CUT, THREE, "", "CORP", Collected(L7)),
        (CUT, THREE, "", "CORP.TEST", Collected(L7)),
        (CUT, THREE, "", "THIRD.TEST", Collected(L9)),
        (CUT, THREE, "", "CTS", Kept(&[L7, L8, L9])),
        (CUT, THREE, "CTS", "CTS", Collected(L7)),
        // The hive's computer name.
        (HIVE, &[], "", "", Collected("WS01")),
        (HIVE, &[], "", "CORP.TEST", Collected("WS01")),
        (HIVE, &[], "", "OTHER.TEST", Recorded(HIVE)),
        (HIVE, &[], "", "CTS", Nobody(&["WS01"])),
        (HIVE, &[], "CTS", "CTS", Collected("WS01")),
        (HIVE, &[Seen("kiosk.other.test")], "", "", Kept(&["KIOSK.other.test", "WS01"])),
        (HIVE, &[Seen("kiosk.other.test")], "", "CORP.TEST", Collected("WS01")),
        (HIVE, KIOSK_CORP, "", "", Nobody(&[HIVE, "WS01"])),
        (HIVE, KIOSK_CORP, "", "CORP.TEST", Nobody(&[HIVE, "WS01"])),
        (HIVE, KIOSK_OTHER, "", "", Nobody(&[HIVE, "WS01"])),
        (HIVE, KIOSK_OTHER, "", "CORP", Collected("WS01")),
        (HIVE, KIOSK_OTHER, "CTS", "CTS", Collected("WS01")),
        (HIVE, KIOSK_OTHER, "", "CORP.TEST", Collected("WS01")),
        (HIVE, KIOSK_OTHER, "", "OTHER.TEST", Collected(HIVE)),
        (HIVE, KIOSK_OTHER, "", "THIRD.TEST", Recorded("KIOSK.third.test")),
        // A name that is really the host's own.
        ("WS02", &[], "", "", Collected("WS02")),
        ("WS02", &[], "", "CORP", Collected("WS02")),
        ("WS02", &[], "", "CORP.TEST", Collected("WS02")),
        ("WS02", &[], "", "CTS", Nobody(&["WS02"])),
        ("WS02", &[], "", "OTHER.TEST", Recorded("WS02.other.test")),
        ("WS02", &[], "CTS", "OTH", Recorded("WS02.oth")),
        ("WS02", &[Seen("ws02.other.test")], "", "", Nobody(&["WS02", "WS02.other.test"])),
        ("WS02", &[Seen("ws02.other.test")], "", "CORP", Collected("WS02")),
    ];
    let mut wrong = Vec::new();
    for &(name, others, learned, domain, is) in rows {
        let account = |fqdn: &str| fqdn.split('.').next().unwrap()[..].to_owned();
        let teach = |account: &str, domain: &str| match domain {
            "" => Vec::new(),
            _ => vec![own(account, domain)],
        };
        let holder = match name {
            CUT => captured("LAPTOP-ENGINEERING-07.corp.test", None, teach(CUT, learned)),
            HIVE => captured("WS01.corp.test", Some(HIVE), teach(HIVE, learned)),
            _ => captured("WS02.corp.test", None, teach(name, learned)),
        };
        let mut collected = vec!["DC01".to_owned(), holder.name.clone()];
        let mut hosts = vec![holder];
        let mut records = vec![asks(name, domain)];
        for &other in others {
            match other {
                Seen(name) => records.push(ev(
                    "Security",
                    4776,
                    "2026-03-11T09:00:00Z",
                    &[("Workstation", name)],
                )),
                Captured(fqdn, learned) => {
                    let mut account = account(fqdn);
                    account.truncate(15);
                    hosts.push(captured(fqdn, None, teach(&account, learned)));
                    collected.push(hosts.last().unwrap().name.clone());
                }
            }
        }
        let query = match domain {
            "" => format!("{name}$"),
            _ => format!("{name}$@{domain}"),
        };
        for reversed in [false, true] {
            if reversed {
                records.reverse();
                hosts.reverse();
            }
            let build = |records: &[RawEvent]| {
                let dc = captured("DC01.corp.test", None, records.to_vec());
                let hosts = [&[dc], &hosts[..]].concat();
                Directory::build(&hosts)
            };
            let directory = build(&records);
            let asker = asker(&directory);
            let resolved = directory.resolve(&query, &TimeRange::default());
            let lower = |d: &Directory| -> Vec<String> {
                d.known().iter().map(|n| n.to_lowercase()).collect()
            };
            let mut unasked = records.clone();
            unasked.retain(|r| r.fields.get("IpAddress").is_empty());
            let nothing_new = lower(&directory) == lower(&build(&unasked));
            let is_new = |n: &str| {
                directory.known().iter().any(|k| k == n) && !collected.iter().any(|c| c == n)
            };
            let right = match is {
                Collected(n) => {
                    asker == Some(n)
                        && resolved == [n]
                        && nothing_new
                        && collected.iter().any(|c| c == n)
                }
                Recorded(n) => asker == Some(n) && resolved.contains(&n.to_owned()) && is_new(n),
                Kept(could) => {
                    let mut all = [&[name], could].concat();
                    all.sort_unstable();
                    asker == Some(name) && is_new(name) && resolved == all
                }
                Nobody(could) => asker.is_none() && nothing_new && resolved == could,
            };
            if !right || !directory.conflicts().is_empty() {
                wrong.push(format!(
                    "{name} {others:?} learned={learned:?} domain={domain:?} want {is:?}: \
                     by_ip={asker:?} resolve={resolved:?} known={:?}",
                    directory.known()
                ));
            }
        }
    }
    let count = wrong.len();
    assert!(count == 0, "{count} wrong:\n{}", wrong.join("\n"));
}

/// The same host under its NetBIOS domain and its realm is one host.
#[test]
fn a_second_collected_owner_does_not_split_a_host_in_two() {
    for other in [
        "LAPTOP-ENGINEERING-08.other.test",
        "LAPTOP-ENGINEER.other.test",
    ] {
        for (learned, domain) in [("", "CORP"), ("CTS", "CTS")] {
            let teach = (!learned.is_empty()).then(|| own(CUT, learned));
            let teach = teach.into_iter().collect();
            let directory = Directory::build(&[
                captured(
                    "DC01.corp.test",
                    None,
                    vec![asks(CUT, domain), asks(CUT, "CORP.TEST")],
                ),
                captured("LAPTOP-ENGINEERING-07.corp.test", None, teach),
                captured(other, None, Vec::new()),
            ]);
            assert_eq!(asker(&directory), Some("LAPTOP-ENGINEERING-07"), "{other}");
            assert!(directory.conflicts().is_empty(), "{other} {domain}");
            assert_eq!(directory.known().len(), 3, "{other} {domain}");
        }
    }
}

#[test]
fn only_a_hosts_own_system_account_teaches_its_netbios_domain() {
    let logon = |sid, fields: [&'static str; 2]| {
        let fields = [
            ("SubjectUserSid", sid),
            (fields[0], "LAPTOP-ENGINEER$"),
            (fields[1], "OTH"),
        ];
        ev("Security", 4624, "2026-03-11T08:00:00Z", &fields)
    };
    let target = logon("S-1-5-18", ["TargetUserName", "TargetDomainName"]);
    let network = logon(
        "S-1-5-21-1-2-3-1104",
        ["SubjectUserName", "SubjectDomainName"],
    );
    let later = |mut event: RawEvent| {
        event.time += TimeDelta::hours(1);
        event
    };
    let cases = [
        (vec![target.clone()], None),
        (vec![network.clone()], None),
        (vec![own("FS02", "OTH")], None),
        (vec![own(CUT, "corp.test")], None),
        (vec![own(CUT, "WORKGROUP")], None),
        (vec![own(CUT, "CTS"), own(CUT, "cts")], Some("cts")),
        (
            vec![own(CUT, "CTS"), later(target), later(network)],
            Some("cts"),
        ),
        (vec![own("LAPTOP-ENGINEERING-07", "CTS")], Some("cts")),
        // The newest record wins, and a workgroup is no domain.
        (vec![later(own(CUT, "CTS")), own(CUT, "OLD")], Some("cts")),
        (
            vec![own(CUT, "CTS"), later(own(CUT, "Workgroup"))],
            Some("cts"),
        ),
    ];
    for (events, learned) in cases {
        let shown = format!("{events:?}");
        let holder = captured("LAPTOP-ENGINEERING-07.corp.test", None, events);
        let dc = |domain| captured("DC01.corp.test", None, vec![asks(CUT, domain)]);
        let own = Directory::build(&[dc("CTS"), holder.clone()]);
        let foreign = Directory::build(&[dc("OTH"), holder]);
        let known = learned.is_some();
        assert_eq!(
            asker(&own),
            known.then_some("LAPTOP-ENGINEERING-07"),
            "{shown}"
        );
        assert_eq!(asker(&foreign), known.then_some(CUT), "{shown}");
    }
}

/// What the DC records, with a second host's own records of its NetBIOS
/// domain, and WS02 and WS05 of corp.test, neither of which teaches it.
fn with_teachers(records: Vec<RawEvent>, teachers: &[(&str, &str)]) -> Directory {
    let mut hosts = vec![
        captured("DC01.corp.test", None, records),
        captured("WS02.corp.test", None, Vec::new()),
        captured("WS05.corp.test", None, Vec::new()),
    ];
    for &(fqdn, netbios) in teachers {
        let name = fqdn.split('.').next().unwrap();
        hosts.push(captured(fqdn, None, vec![own(name, netbios)]));
    }
    Directory::build(&hosts)
}

#[test]
fn one_host_teaches_its_dns_domains_netbios_name() {
    let cases: [(&[(&str, &str)], _); 5] = [
        (&[("FS01.corp.test", "CTS")], Some("WS02")),
        (
            &[("FS01.corp.test", "CTS"), ("FS03.corp.test", "CTS")],
            Some("WS02"),
        ),
        (
            &[("FS01.corp.test", "CTS"), ("FS03.corp.test", "OLD")],
            None,
        ),
        (&[("FS01.other.test", "CTS")], None),
        (&[("FS01.corp.test", "OLD")], Some("WS02.cts")),
    ];
    for (teachers, holder) in cases {
        let directory = with_teachers(vec![asks("WS02", "CTS")], teachers);
        assert_eq!(asker(&directory), holder, "{teachers:?}");
    }
}

fn moved(mut ticket: RawEvent, hours: i64) -> RawEvent {
    ticket.time += TimeDelta::hours(hours);
    ticket
}

/// Who had 10.0.0.5 this many hours after ten.
fn holder(directory: &Directory, hours: i64) -> Option<&str> {
    let at = parse_rfc3339_utc(TEN).unwrap() + TimeDelta::hours(hours);
    directory.by_ip("10.0.0.5".parse().unwrap(), at)
}

/// WS05 asks at ten and `back` hours later, and WS02 in between, `unclear`
/// hours after ten, under a NetBIOS domain nothing teaches.
fn unclear_between(unclear: i64, back: i64) -> [RawEvent; 3] {
    [
        asks("WS05", "CORP.TEST"),
        moved(asks("WS02", "CTS"), unclear),
        moved(asks("WS05", "CORP.TEST"), back),
    ]
}

#[test]
fn an_unclear_holder_ends_another_hosts_range() {
    let directory = with_teachers(unclear_between(48, 96).to_vec(), &[]);
    for (hours, name) in [
        (0, Some("WS05")),
        (48, None),
        (60, None),
        (96, Some("WS05")),
    ] {
        assert_eq!(holder(&directory, hours), name, "{hours}");
    }
    assert!(directory.conflicts().is_empty());
    assert_eq!(directory.known(), ["DC01", "WS02", "WS05"]);
    // Whom the address can mean, near the unclear sighting and overall.
    let near = parse_rfc3339_utc(TEN).unwrap() + TimeDelta::hours(48);
    let window = TimeRange {
        start: Some(near),
        end: Some(near),
    };
    assert_eq!(directory.resolve("10.0.0.5", &window), ["WS02"]);
    let all = TimeRange::default();
    assert_eq!(directory.resolve("10.0.0.5", &all), ["WS02", "WS05"]);
    assert_eq!(directory.resolve("WS02 (unclear)", &all), [""; 0]);
}

#[test]
fn the_nearest_claim_can_be_one_nobody_can_name() {
    let [ws05, ws02, _] = unclear_between(10, 0);
    let directory = with_teachers(vec![ws05, ws02], &[]);
    for (hours, name) in [(4, Some("WS05")), (6, None), (10, None), (20, None)] {
        assert_eq!(holder(&directory, hours), name, "{hours}");
    }
}

#[test]
fn an_overlap_with_an_unclear_holder_is_a_conflict() {
    let both = vec!["WS02 (unclear)".to_owned(), "WS05".to_owned()];
    let address: IpAddr = "10.0.0.5".parse().unwrap();
    let records = unclear_between(2, 4).to_vec();
    let directory = with_teachers(records.clone(), &[]);
    assert_eq!(holder(&directory, 2), None);
    assert_eq!(directory.conflicts(), [(address, both.clone())]);

    // The hive of a collected host still outweighs it.
    let mut lead = captured("WS05.corp.test", None, Vec::new());
    lead.addresses.push(Address {
        ip: address,
        first: None,
        last: None,
    });
    let directory = Directory::build(&[
        captured("DC01.corp.test", None, records),
        captured("WS02.corp.test", None, Vec::new()),
        lead,
    ]);
    assert_eq!(holder(&directory, 2), Some("WS05"));
    assert_eq!(
        directory.resolve("10.0.0.5", &TimeRange::default()),
        ["WS05"]
    );
    assert_eq!(directory.conflicts(), [(address, both)]);
}

#[test]
fn a_domain_is_shown_only_for_a_host_the_sighting_is_provably_of() {
    let seen = |name| {
        ev(
            "Security",
            4776,
            "2026-03-11T08:00:00Z",
            &[("Workstation", name)],
        )
    };
    for bare in [true, false] {
        let mut records = vec![seen("laptop-engineer.third.test"), asks(CUT, "OTH")];
        records.extend(bare.then(|| seen(CUT)));
        let directory = Directory::build(&[
            captured("DC01.corp.test", None, records),
            captured(
                "LAPTOP-ENGINEERING-07.corp.test",
                None,
                vec![own(CUT, "CTS")],
            ),
        ]);
        assert_eq!(asker(&directory), Some(CUT), "{bare}");
    }
}
