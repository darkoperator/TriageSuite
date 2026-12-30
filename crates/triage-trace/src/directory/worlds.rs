//! Random networks whose truth is known, against the names the directory gives
//! their tickets. In all of them Active Directory's rules hold: an account name
//! of 15 characters is one machine's in its domain, and a ticket names a domain.

use super::*;
use crate::testing::ev;
use crate::{Address, BootMap, RawEvent};

/// A domain's DNS and NetBIOS names; no label gives the NetBIOS one away.
const DOMAINS: [(&str, &str); 3] = [
    ("corp.test", "CTS"),
    ("other.test", "OTH"),
    ("third.test", "THIRD"),
];

/// Names that are cut alike, or that another machine has in its hive.
const ALIKE: [&str; 7] = [
    "LAPTOP-ENGINEERING-07",
    "LAPTOP-ENGINEERING-08",
    "LAPTOP-ENGINEERING-09",
    "LAPTOP-ENGINEER",
    "WS01",
    "WS02",
    "KIOSK",
];

/// Addresses change hands every three days, and tickets are asked for on the
/// first of them, so that no two holders are within a day of each other.
const LEASES: usize = 4;
const LEASE: i64 = 3 * 24 * 60;
const DAY: i64 = 24 * 60;

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }

    fn percent(&mut self, chance: usize) -> bool {
        self.below(100) < chance
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

/// What a kind of network is like; chances are in percent.
#[derive(Clone, Copy)]
struct Kind {
    machines: usize,
    domains: usize,
    /// Names from [`ALIKE`], some of them hive names, not ordinary ones.
    alike: bool,
    collected: usize,
    /// A collected machine's own records give its NetBIOS domain.
    teaches: usize,
    /// They also give the workgroup it was in before.
    workgroup: bool,
    /// A ticket gives the NetBIOS domain, not the DNS one.
    netbios: usize,
}

struct Machine {
    name: String,
    hive: Option<String>,
    domain: (&'static str, &'static str),
    collected: bool,
    fixed: bool,
    /// Its address in each lease.
    addresses: [usize; LEASES],
}

fn cut(name: &str) -> String {
    name.chars().take(15).collect()
}

impl Machine {
    fn random(random: &mut Random, kind: Kind) -> Machine {
        let alike = |random: &mut Random| ALIKE[random.below(ALIKE.len())].to_owned();
        let name = if kind.alike {
            alike(random)
        } else if random.percent(30) {
            format!(
                "{:03}LAPTOP-ENGINEERING-{}",
                random.below(1000),
                random.below(10)
            )
        } else {
            format!("WS{:04}", random.below(10_000))
        };
        let hive = (kind.alike && random.percent(25)).then(|| alike(random));
        Machine {
            name,
            hive,
            domain: DOMAINS[random.below(kind.domains)],
            collected: random.percent(kind.collected),
            fixed: random.percent(40),
            addresses: [0; LEASES],
        }
    }

    /// Every name a record could give it.
    fn called(&self) -> Vec<String> {
        let names = [Some(&self.name), self.hive.as_ref()];
        let names = names.into_iter().flatten();
        names.flat_map(|n| [cut(n), n.clone()]).collect()
    }

    fn fqdn(&self) -> String {
        format!("{}.{}", self.name, self.domain.0)
    }
}

fn network(random: &mut Random, kind: Kind) -> Vec<Machine> {
    let mut machines = vec![Machine {
        name: "DC01".to_owned(),
        hive: None,
        domain: DOMAINS[0],
        collected: true,
        fixed: true,
        addresses: [0; LEASES],
    }];
    for _ in 0..kind.machines {
        let new = Machine::random(random, kind);
        let called = new.called();
        let taken = |m: &Machine| m.called().iter().any(|n| called.contains(n));
        let same_domain = |m: &&Machine| m.domain == new.domain;
        if !machines.iter().filter(same_domain).any(taken) {
            machines.push(new);
        }
    }
    let moving: Vec<usize> = (0..machines.len())
        .filter(|&m| !machines[m].fixed)
        .collect();
    for (own, machine) in machines.iter_mut().enumerate() {
        machine.addresses = [own; LEASES];
    }
    // One lease is dealt out over several machines, so there is no one array to iterate.
    #[allow(clippy::needless_range_loop)]
    for lease in 0..LEASES {
        let mut addresses = moving.clone();
        random.shuffle(&mut addresses);
        for (&machine, address) in moving.iter().zip(addresses) {
            machines[machine].addresses[lease] = address;
        }
    }
    machines
}

fn time(minute: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_773_000_000 + minute * 60, 0).unwrap()
}

fn record(id: u32, minute: i64, fields: &[(&str, &str)]) -> RawEvent {
    ev("Security", id, &time(minute).to_rfc3339(), fields)
}

fn address(number: usize) -> IpAddr {
    IpAddr::from([10, 0, 0, u8::try_from(number + 1).unwrap()])
}

/// A ticket: when, by which machine, and from which address.
type Ticket = (i64, usize, usize);

/// What the DC records of the machines, and the tickets among it.
fn dc_records(
    random: &mut Random,
    kind: Kind,
    machines: &[Machine],
) -> (Vec<RawEvent>, Vec<Ticket>) {
    let (mut records, mut tickets) = (Vec::new(), Vec::new());
    for (index, machine) in machines.iter().enumerate() {
        for seen in [cut(&machine.name), machine.name.clone(), machine.fqdn()] {
            if random.percent(30) {
                records.push(record(4776, 0, &[("Workstation", &seen)]));
            }
        }
        for _ in 0..=random.below(5) {
            let lease = random.below(LEASES);
            let minute = lease as i64 * LEASE + random.below(DAY as usize) as i64;
            let hive = machine.hive.as_ref().filter(|_| random.percent(30));
            let account = format!("{}$", cut(hive.unwrap_or(&machine.name)));
            let from = address(machine.addresses[lease]).to_string();
            let (dns, netbios) = machine.domain;
            let domain = if random.percent(kind.netbios) {
                netbios
            } else {
                dns
            };
            records.push(record(
                4768,
                minute,
                &[
                    ("TargetUserName", &account),
                    ("TargetDomainName", domain),
                    ("IpAddress", &from),
                ],
            ));
            tickets.push((minute, index, machine.addresses[lease]));
        }
    }
    (records, tickets)
}

fn capture(random: &mut Random, kind: Kind, machine: &Machine) -> Host {
    let account = format!("{}$", cut(&machine.name));
    let own = |minute, domain| {
        let fields = [
            ("SubjectUserSid", "S-1-5-18"),
            ("SubjectUserName", &*account),
            ("SubjectDomainName", domain),
        ];
        record(4624, minute, &fields)
    };
    let mut events = Vec::new();
    if random.percent(kind.teaches) {
        if kind.workgroup {
            events.push(own(0, "WORKGROUP"));
        }
        events.push(own(1, machine.domain.1));
    }
    let hive = |first, last, lease: usize| Address {
        ip: address(machine.addresses[lease]),
        first,
        last,
    };
    let last = LEASES - 1;
    let start = last as i64 * LEASE;
    let addresses = if machine.fixed {
        vec![hive(None, None, 0)]
    } else if random.percent(60) {
        vec![hive(Some(time(start)), Some(time(start + DAY)), last)]
    } else {
        Vec::new()
    };
    Host {
        name: machine.name.clone(),
        fqdn: machine.fqdn(),
        hive_name: machine.hive.clone(),
        computers: vec![machine.fqdn()],
        former: BTreeMap::new(),
        addresses,
        events,
        boots: BootMap::default(),
        coverage: Vec::new(),
        prefetch: Vec::new(),
    }
}

#[derive(Debug, Default)]
struct Tally {
    tickets: usize,
    unnamed: usize,
    wrong: Vec<String>,
}

fn run(seed: u64, kind: Kind, tally: &mut Tally) {
    let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let machines = network(&mut random, kind);
    let (mut records, tickets) = dc_records(&mut random, kind, &machines);
    let mut order: Vec<usize> = (0..machines.len()).collect();
    order.retain(|&m| machines[m].collected);
    random.shuffle(&mut order);
    let mut hosts = Vec::new();
    for &machine in &order {
        let mut host = capture(&mut random, kind, &machines[machine]);
        if machine == 0 {
            host.events.append(&mut records);
        }
        hosts.push(host);
    }
    let directory = Directory::build(&hosts);
    let holder = |ip: IpAddr, at| {
        let timeline = directory.timelines.get(&ip)?;
        let passed = timeline.partition_point(|&(from, _)| from <= at);
        timeline.get(passed.checked_sub(1)?)?.1
    };

    for (minute, machine, number) in tickets {
        tally.tickets += 1;
        let asker = &machines[machine];
        let Some(host) = holder(address(number), time(minute)) else {
            tally.unnamed += 1;
            continue;
        };
        let shown = directory.hosts[host].name.to_ascii_lowercase();
        let (name, domain) = shown.split_once('.').unwrap_or((&shown, ""));
        let right = if let Some(&collected) = order.get(host) {
            collected == machine
        } else {
            // Its name, no domain but its own, and no other collected host's.
            let named = asker.called().iter().any(|n| n.eq_ignore_ascii_case(name));
            let (dns, netbios) = asker.domain;
            let another =
                |&m: &usize| m != machine && machines[m].name.eq_ignore_ascii_case(&shown);
            named
                && (domain.is_empty() || domain == dns || netbios.eq_ignore_ascii_case(domain))
                && !order.iter().any(another)
        };
        if !right {
            tally.wrong.push(format!(
                "seed {seed}: {} at minute {minute} answered {shown}",
                asker.fqdn()
            ));
        }
    }
    // Between sightings a holder may have left no trace, but a host is never
    // given an address it did not have at all.
    for number in 0..machines.len() {
        let at = time(random.below(LEASES * LEASE as usize) as i64);
        let collected = holder(address(number), at).and_then(|h| order.get(h));
        if collected.is_some_and(|&m| !machines[m].addresses.contains(&number)) {
            let name = collected.map(|&m| machines[m].fqdn());
            tally
                .wrong
                .push(format!("seed {seed}: {name:?} never had address {number}"));
        }
    }
}

fn runs_of(kind: Kind, seeds: u64) -> Tally {
    let mut tally = Tally::default();
    for seed in 1..=seeds {
        run(seed, kind, &mut tally);
    }
    tally
}

const ORDINARY: Kind = Kind {
    machines: 25,
    domains: 1,
    alike: false,
    collected: 30,
    teaches: 90,
    workgroup: false,
    netbios: 30,
};

/// Few machines, most names alike, in three domains.
const HARD: Kind = Kind {
    machines: 6,
    domains: 3,
    alike: true,
    collected: 60,
    teaches: 50,
    workgroup: false,
    netbios: 40,
};

#[test]
fn no_ticket_is_given_another_machines_name_or_domain() {
    let kinds = [
        ("ordinary", ORDINARY, 100),
        ("hard", HARD, 1500),
        (
            "hard, workgroup",
            Kind {
                workgroup: true,
                ..HARD
            },
            500,
        ),
        ("hard, nothing learned", Kind { teaches: 0, ..HARD }, 500),
        (
            "hard, few collected",
            Kind {
                collected: 30,
                ..HARD
            },
            500,
        ),
        ("hard, one domain", Kind { domains: 1, ..HARD }, 500),
    ];
    let mut failed = Vec::new();
    for (name, kind, seeds) in kinds {
        let tally = runs_of(kind, seeds);
        assert!(tally.tickets > 1000, "{name}: {}", tally.tickets);
        if let Some(first) = tally.wrong.first() {
            failed.push(format!("{name}: {} wrong, {first}", tally.wrong.len()));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn an_ordinary_network_that_gives_its_netbios_name_has_its_tickets_named() {
    let kinds = [
        ("taught by most", ORDINARY),
        (
            "workgroup first",
            Kind {
                workgroup: true,
                ..ORDINARY
            },
        ),
        // A few of the captures still teach it for the whole domain.
        (
            "taught by few",
            Kind {
                teaches: 40,
                ..ORDINARY
            },
        ),
    ];
    let mut failed = Vec::new();
    for (name, kind) in kinds {
        let tally = runs_of(kind, 200);
        if tally.unnamed * 200 > tally.tickets {
            failed.push(format!(
                "{name}: {}/{} unnamed",
                tally.unnamed, tally.tickets
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
