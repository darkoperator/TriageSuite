//! A lead that is an address without a name.

use super::*;

const GATEWAY: &str = "10.0.0.254";

fn hosts() -> Vec<Host> {
    vec![
        ws(vec![
            logon("10:00:00", "bob", "0x111", GATEWAY),
            logon("10:10:00", "eve", "0x112", GATEWAY),
            logon("10:20:00", "eve", "0x113", "10.0.0.66"),
        ]),
        host(
            "FS02",
            "10.0.0.9",
            vec![failure("11:00:00", "eve", GATEWAY)],
        ),
    ]
}

#[test]
fn an_address_without_a_name_can_be_the_lead() {
    let trace = report(hosts(), &on(GATEWAY));
    assert_eq!(trace.lead, GATEWAY);
    assert!(trace.sessions.is_empty() && trace.actions.is_empty());
    let shared = gap(&trace, "address_lead");
    for text in [
        "gateway",
        "VPN",
        "NAT",
        "2 sessions, 1 failed logon and 0 tickets",
    ] {
        assert!(shared.summary.contains(text), "{}", shared.summary);
    }
    assert_eq!(gap(&trace, "lead_not_collected").host, GATEWAY);
    // What is its own is not said to be of nobody.
    let others = gap(&trace, "unattributed_address");
    assert_eq!(others.items, ["10.0.0.66 (1)"]);
    let empty = between(on(GATEWAY), "10:05:00", "10:08:00");
    let shared = report(hosts(), &empty);
    let shared = gap(&shared, "address_lead");
    assert!(
        shared
            .summary
            .contains("1 session, 0 failed logons and 0 tickets in the window"),
        "{}",
        shared.summary
    );
}

/// What a controller has of an address is looked for, and not only edges.
#[test]
fn tickets_of_an_address_are_not_said_to_be_missing() {
    let ticket = |clock, from| {
        let fields = [
            ("TargetUserName", "bob"),
            ("TargetDomainName", "CORP"),
            ("ServiceName", "krbtgt"),
            ("IpAddress", from),
        ];
        at("Security", 4768, clock, &fields)
    };
    let said = |events, opts: &Options| {
        let mut all = hosts();
        all.push(dc(events));
        let trace = report(all, opts);
        let gaps = trace.gaps.iter();
        let mut of_lead = gaps.filter(|g| g.kind == "no_events_found" && g.host == GATEWAY);
        of_lead.next().map(|g| g.summary.clone())
    };
    let none = said(vec![ticket("09:00:00", "10.0.0.66")], &on(GATEWAY)).unwrap();
    assert!(none.starts_with("no tickets for 10.0.0.254"), "{none}");
    assert!(none.contains("NTLM checks give no address"), "{none}");
    let own = || vec![ticket("09:00:00", GATEWAY)];
    assert_eq!(said(own(), &on(GATEWAY)), None);
    let later = between(on(GATEWAY), "09:30:00", "10:30:00");
    assert!(said(own(), &later).is_some());
}

#[test]
fn what_came_from_the_address_are_its_edges() {
    let trace = report(hosts(), &on(GATEWAY));
    let edges: Vec<_> = trace
        .edges
        .iter()
        .map(|e| {
            (
                &*e.from,
                e.to.to_string(),
                &*e.account,
                e.logons,
                e.failures,
            )
        })
        .collect();
    assert_eq!(
        edges,
        [
            (GATEWAY, "WS01".to_owned(), r"CORP\bob", 1, 0),
            (GATEWAY, "WS01".to_owned(), r"CORP\eve", 1, 0),
            (GATEWAY, "FS02".to_owned(), r"CORP\eve", 0, 1),
        ]
    );
}

#[test]
fn an_address_that_can_be_any_host_is_refused() {
    for (address, why) in [
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("::ffff:127.0.0.1", "loopback"),
        ("fe80::1%4", "link-local"),
        ("169.254.1.2", "link-local"),
    ] {
        let events = vec![logon("10:00:00", "bob", "0x111", address)];
        let error = assemble(vec![ws(events)], &on(address)).unwrap_err();
        assert!(
            matches!(error, TraceError::AddressRefused { .. }),
            "{error:?}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}

#[test]
fn an_unknown_host_brings_the_addresses_that_can_be_asked_for() {
    for wrong in ["WS99", "10.9.9.9"] {
        let error = assemble(hosts(), &on(wrong)).unwrap_err();
        let known = ["FS02", "WS01"].map(String::from).to_vec();
        let addresses = [GATEWAY, "10.0.0.66"].map(String::from).to_vec();
        assert!(
            error
                .to_string()
                .contains("addresses without a name: 10.0.0.254, 10.0.0.66"),
            "{error}"
        );
        assert_eq!(
            error,
            TraceError::HostNotFound {
                known,
                addresses,
                unread_files: 0
            }
        );
    }
}

#[test]
fn an_address_is_a_host_only_while_it_has_a_name() {
    let mut lead = ws(vec![logon("10:00:00", "bob", "0x111", "10.0.0.77")]);
    let mut other = host("FS02", "", vec![]);
    let day = |clock| Some(time(clock));
    other.addresses.push(Address {
        ip: "10.0.0.77".parse().unwrap(),
        first: day("01:00:00"),
        last: day("02:00:00"),
    });
    lead.events
        .push(logon("12:00:00", "bob", "0x112", "10.0.0.77"));
    let hosts = || vec![lead.clone(), other.clone()];
    let early = report(hosts(), &between(on("10.0.0.77"), "01:10:00", "01:20:00"));
    assert_eq!(early.lead, "FS02");
    let late = Directory::build(&hosts())
        .resolve("10.0.0.77", &between(on(""), "11:00:00", "13:00:00").window);
    if late.is_empty() {
        let late = report(hosts(), &between(on("10.0.0.77"), "11:00:00", "13:00:00"));
        assert_eq!(late.lead, "10.0.0.77");
        assert!(gap(&late, "address_lead").summary.contains("FS02"));
    }
}

/// Hosts that had [`GATEWAY`] from the first to the second time, and a server
/// that logged who came from it at nine, eleven, one, half past two and four.
fn held(by: &[(&str, &str, &str)]) -> Vec<Host> {
    let came = [
        ("09:00:00", "bob"),
        ("11:00:00", "eve"),
        ("13:00:00", "ann"),
        ("14:30:00", "eve"),
        ("16:00:00", "bob"),
    ];
    let logons = (1..).zip(came).map(|(number, (clock, user))| {
        let id = format!("0x{number}1");
        logon(clock, user, &id, GATEWAY)
    });
    let mut hosts = vec![host("FS02", "10.0.0.9", logons.collect())];
    for (name, first, last) in by {
        let mut holder = host(name, GATEWAY, vec![]);
        holder.addresses[0].first = Some(time(first));
        holder.addresses[0].last = Some(time(last));
        hosts.push(holder);
    }
    hosts
}

const IN_TURN: [(&str, &str, &str); 2] = [
    ("PC02", "10:00:00", "12:00:00"),
    ("PC03", "14:00:00", "15:00:00"),
];

#[test]
fn an_address_that_hosts_had_in_turn_points_to_them() {
    let trace = report(held(&IN_TURN), &on(GATEWAY));
    assert_eq!(trace.lead, GATEWAY);
    let accounts: Vec<&str> = trace.edges.iter().map(|e| &*e.account).collect();
    assert_eq!(accounts, [r"CORP\bob", r"CORP\ann", r"CORP\bob"]);
    // It comes first: what these hosts did is not in this report.
    let gap = &trace.gaps[0];
    assert_eq!((gap.kind, &*gap.host), ("address_held_by", GATEWAY));
    assert_eq!(gap.count, Some(2));
    assert_eq!(
        gap.items,
        [
            "PC02 from 2026-03-11T10:00:00Z to 2026-03-11T12:00:00Z",
            "PC03 from 2026-03-11T14:00:00Z to 2026-03-11T15:00:00Z",
        ]
    );
    for text in [&*gap.items[0], &*gap.items[1], "by name", "no single known"] {
        assert!(gap.summary.contains(text), "{text}: {}", gap.summary);
    }
    let shared = super::gap(&trace, "address_lead");
    assert!(shared.summary.contains("3 sessions"), "{}", shared.summary);
    assert!(!shared.summary.contains("no name is known"), "{shared:?}");
    // Without a holder there is nothing to point to.
    assert!(!has(&report(hosts(), &on(GATEWAY)), "address_held_by"));
}

#[test]
fn an_address_is_the_host_that_had_it_for_the_whole_period() {
    // For all of the window, and not for all of the logs.
    let window = between(on(GATEWAY), "10:30:00", "11:30:00");
    assert_eq!(report(held(&IN_TURN), &window).lead, "PC02");
    // The window goes on after the last record that could show another.
    let evening = [("PC04", "15:30:00", "17:00:00")];
    let window = between(on(GATEWAY), "15:45:00", "23:00:00");
    assert_eq!(report(held(&evening), &window).lead, "PC04");
    // Part of the window: the rest is of nobody, and is reported.
    let window = between(on(GATEWAY), "10:30:00", "13:30:00");
    let trace = report(held(&IN_TURN), &window);
    assert_eq!(trace.lead, GATEWAY);
    assert_eq!(trace.edges.len(), 1);
    // A window without a record.
    let window = between(on(GATEWAY), "10:10:00", "10:20:00");
    assert_eq!(report(held(&IN_TURN), &window).lead, "PC02");
}

#[test]
fn an_address_of_two_hosts_at_once_is_an_error_that_names_them() {
    let at_once = [
        ("PC02", "08:00:00", "15:00:00"),
        ("PC03", "14:00:00", "20:00:00"),
    ];
    let names = vec!["PC02".to_owned(), "PC03".to_owned()];
    let error = assemble(held(&at_once), &on(GATEWAY)).unwrap_err();
    assert_eq!(error, TraceError::AmbiguousHost { names });
    // Not while one alone had it.
    let window = between(on(GATEWAY), "10:30:00", "11:30:00");
    assert_eq!(report(held(&at_once), &window).lead, "PC02");
}

/// The tickets of who had the address then are not those of the address.
#[test]
fn tickets_of_a_holder_are_not_counted_for_the_address() {
    let mut hosts = held(&IN_TURN);
    hosts.push(dc(vec![
        ticket("11:00:00", "eve", "FS02$", GATEWAY),
        ticket("13:00:00", "ann", "FS02$", GATEWAY),
    ]));
    let trace = report(hosts, &on(GATEWAY));
    let shared = gap(&trace, "address_lead");
    assert!(shared.summary.contains("1 ticket "), "{}", shared.summary);
}
