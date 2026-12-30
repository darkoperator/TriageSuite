use super::*;
use crate::testing::ev;
use crate::{link_actions, sessions, Address, BootMap, LogonId, RawEvent};
use triage_core::timestamp::parse_rfc3339_utc;

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const RDP_CLIENT: &str = "Microsoft-Windows-TerminalServices-RDPClient/Operational";
const WINRM: &str = "Microsoft-Windows-WinRM/Operational";
const SMB: &str = "Microsoft-Windows-SmbClient/Connectivity";
const LEAD: &str = "10.0.0.5";
const G1: &str = "{11111111-aaaa-bbbb-cccc-000000000001}";
const G2: &str = "{11111111-aaaa-bbbb-cccc-000000000002}";
const BOB: &str = "S-1-5-21-1-2-3-1104";

pub(super) fn time(clock: &str) -> DateTime<Utc> {
    parse_rfc3339_utc(&format!("2026-03-11T{clock}Z")).unwrap()
}

type Field<'a> = (&'a str, &'a str);

fn at(channel: &str, id: u32, clock: &str, fields: &[Field]) -> RawEvent {
    ev(channel, id, &format!("2026-03-11T{clock}Z"), fields)
}

fn security(id: u32, clock: &str, base: &[Field], more: &[Field]) -> RawEvent {
    // The first value of a name is the one kept.
    at("Security", id, clock, &[more, base].concat())
}

/// A host in `corp.test` that had `ip` all along, "" for none known.
pub(super) fn host(name: &str, ip: &str, mut events: Vec<RawEvent>) -> Host {
    events.sort_by_key(|e| e.time);
    for (number, e) in (1..).zip(&mut events) {
        e.record_id = number;
        e.computer = format!("{name}.corp.test");
    }
    let spans = [(time("00:00:00"), time("23:59:59"))];
    let address = |ip| Address {
        ip,
        first: None,
        last: None,
    };
    Host {
        name: name.into(),
        fqdn: format!("{name}.corp.test"),
        computers: vec![format!("{name}.corp.test")],
        former: BTreeMap::new(),
        hive_name: None,
        addresses: ip.parse().ok().map(address).into_iter().collect(),
        boots: BootMap::with_system_spans(&events, &spans),
        events,
        coverage: Vec::new(),
        prefetch: Vec::new(),
    }
}

pub(super) fn trace(lead: &str, hosts: &[Host]) -> Outbound {
    let dir = Directory::build(hosts);
    let (mut all, mut actions) = (Vec::new(), Vec::new());
    for host in hosts {
        let mut of_host = sessions(host);
        actions.extend(link_actions(host, &mut of_host).actions);
        all.append(&mut of_host);
    }
    outbound(lead, hosts, &dir, &all, &actions)
}

/// WS01 is the lead, FS02 a target and DC01 the domain controller.
fn run(ws: Vec<RawEvent>, fs: Vec<RawEvent>, mut dc: Vec<RawEvent>) -> Vec<Edge> {
    // Shows that DC01 is one, and that WS01 is a computer.
    dc.push(ticket("00:00:01", "WS01$", "WS01$", &[]));
    let hosts = [
        host("DC01", "10.0.0.1", dc),
        host("FS02", "10.0.0.9", fs),
        host("WS01", LEAD, ws),
    ];
    let mut edges = trace("WS01", &hosts).edges;
    edges.retain(|e| e.first > time("00:00:01"));
    edges
}

#[track_caller]
fn one(edges: Vec<Edge>) -> Edge {
    assert_eq!(edges.len(), 1, "{edges:#?}");
    edges.into_iter().next().unwrap()
}

fn on(name: &str) -> Target {
    Target::Host(name.into())
}

fn ticket(clock: &str, user: &str, service: &str, more: &[Field]) -> RawEvent {
    let user = format!("{user}@CORP.TEST");
    let base = [
        ("TargetUserName", &*user),
        ("TargetDomainName", "CORP.TEST"),
        ("ServiceName", service),
        ("IpAddress", "::ffff:10.0.0.5"),
        ("Status", "0x0"),
    ];
    security(4769, clock, &base, more)
}

fn logon(clock: &str, user: &str, id: &str, more: &[Field]) -> RawEvent {
    let base = [
        ("TargetUserName", user),
        ("TargetDomainName", "CORP.TEST"),
        ("TargetUserSid", if user == "bob" { BOB } else { "" }),
        ("TargetLogonId", id),
        ("LogonType", "3"),
        ("IpAddress", LEAD),
        ("AuthenticationPackageName", "Kerberos"),
    ];
    security(4624, clock, &base, more)
}

/// Somebody at the lead's desktop.
fn desktop(clock: &str, user: &str, id: &str) -> RawEvent {
    let more = [("LogonType", "2"), ("IpAddress", "127.0.0.1")];
    logon(clock, user, id, &more)
}

fn explicit(clock: &str, server: &str, id: &str, more: &[Field]) -> RawEvent {
    let base = [
        ("SubjectUserSid", BOB),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP.TEST"),
        ("SubjectLogonId", id),
        ("TargetUserName", "adm"),
        ("TargetDomainName", "CORP.TEST"),
        ("TargetServerName", server),
        ("TargetInfo", server),
    ];
    security(4648, clock, &base, more)
}

fn ntlm(clock: &str, user: &str, workstation: &str, status: &str) -> RawEvent {
    let fields = [
        ("TargetUserName", user),
        ("Workstation", workstation),
        ("Status", status),
    ];
    security(4776, clock, &fields, &[])
}

fn connect(clock: &str, port: &str, more: &[Field]) -> RawEvent {
    let base = [
        ("Initiated", "true"),
        ("SourceIp", LEAD),
        ("DestinationIp", "10.0.0.9"),
        ("DestinationPort", port),
        ("ProcessId", "4660"),
        ("Image", r"C:\Windows\System32\powershell.exe"),
        ("User", r"CORP.TEST\bob"),
    ];
    at(SYSMON, 3, clock, &[more, &base].concat())
}

fn process(clock: &str, id: &str) -> RawEvent {
    let fields = [
        ("SubjectUserSid", BOB),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP.TEST"),
        ("SubjectLogonId", id),
        ("NewProcessId", "0x1234"),
        ("NewProcessName", r"C:\Windows\System32\powershell.exe"),
    ];
    security(4688, clock, &fields, &[])
}

fn by(mut e: RawEvent, sid: &str) -> RawEvent {
    e.user_sid = sid.into();
    e
}

fn records(edge: &Edge) -> Vec<(&str, u32)> {
    let of = |s: &SourceRef| s.event_id.unwrap();
    edge.sources
        .iter()
        .map(|s| (s.host.as_str(), of(s)))
        .collect()
}

#[test]
fn a_ticket_alone_is_requested_and_no_logon() {
    let e = one(run(
        vec![],
        vec![],
        vec![ticket("10:00:00", "bob", "FS02$", &[])],
    ));
    assert_eq!((e.state, &e.to), (EdgeState::TicketRequested, &on("FS02")));
    assert_eq!((e.logons, e.failures, e.routine), (0, 0, None));
    assert_eq!(
        (e.from.as_str(), e.account.as_str()),
        ("WS01", r"CORP.TEST\bob")
    );
}

#[test]
fn a_ticket_and_its_logon_are_one_edge_at_the_logons_time() {
    let guid = [("LogonGuid", G1)];
    let e = one(run(
        vec![],
        vec![logon("12:00:00", "bob", "0x51", &guid)],
        vec![ticket("10:00:00", "bob", "FS02$", &guid)],
    ));
    assert_eq!(
        (e.state, e.link, &e.to),
        (EdgeState::LoggedOn, Link::Exact, &on("FS02"))
    );
    assert_eq!((e.first, e.last), (time("12:00:00"), time("12:00:00")));
    assert_eq!(records(&e), [("FS02", 4624), ("DC01", 4769)]);
    assert_eq!((e.logons, e.clock_skew_secs), (1, None));
}

#[test]
fn a_ticket_used_again_hours_later_is_cited_by_both_edges() {
    let guid = [("LogonGuid", G1)];
    let logons = ["10:00:00", "10:03:00", "13:00:00"];
    let logons = logons.iter().zip(["0x51", "0x52", "0x53"]);
    let edges = run(
        vec![],
        logons.map(|(at, id)| logon(at, "bob", id, &guid)).collect(),
        vec![ticket("09:59:59", "bob", "FS02$", &guid)],
    );
    let counts: Vec<u32> = edges.iter().map(|e| e.logons).collect();
    assert_eq!(counts, [2, 1]);
    for e in &edges {
        assert!(records(e).contains(&("DC01", 4769)), "{e:#?}");
        assert_eq!(e.state, EdgeState::LoggedOn);
    }
    assert_ne!(edges[0].id, edges[1].id);
    let given = "the ticket was given at 2026-03-11T09:59:59";
    assert!(!edges[0].basis.contains(given), "{}", edges[0].basis);
    assert!(edges[1].basis.contains(given), "{}", edges[1].basis);
}

#[test]
fn a_logon_needs_no_ticket() {
    let e = one(run(
        vec![],
        vec![logon("10:00:00", "bob", "0x51", &[])],
        vec![],
    ));
    assert_eq!(
        (e.state, e.logons, e.routine),
        (EdgeState::LoggedOn, 1, None)
    );
    assert_eq!(e.methods, [Method::Network].into());
}

#[test]
fn a_logon_before_its_ticket_shows_how_far_the_clocks_differ() {
    for (logged, skew) in [
        ("09:58:30", Some(90)),
        ("09:59:56", None),
        ("10:01:30", None),
    ] {
        let guid = [("LogonGuid", G1)];
        let e = one(run(
            vec![],
            vec![logon(logged, "bob", "0x51", &guid)],
            vec![ticket("10:00:00", "bob", "FS02$", &guid)],
        ));
        assert_eq!(
            (e.clock_skew_secs, e.state),
            (skew, EdgeState::LoggedOn),
            "{logged}"
        );
        assert_eq!(e.first, time(logged));
    }
}

#[test]
fn a_ticket_far_from_its_logon_says_so() {
    let guid = [("LogonGuid", G1)];
    for (logged, far) in [("20:30:00", true), ("19:30:00", false)] {
        let e = one(run(
            vec![],
            vec![logon(logged, "bob", "0x51", &guid)],
            vec![ticket("10:00:00", "bob", "FS02$", &guid)],
        ));
        assert_eq!(e.basis.contains("more than 10 hours"), far, "{}", e.basis);
    }
}

#[test]
fn service_names_are_hosts_accounts_or_the_lead_itself() {
    let to = |user: &str, service: &str| {
        let e = one(run(
            vec![],
            vec![],
            vec![ticket("10:00:00", user, service, &[])],
        ));
        (e.to, e.routine)
    };
    assert_eq!(
        to("bob", "svc_sql"),
        (Target::ServiceAccount("svc_sql".into()), None)
    );
    assert_eq!(
        to("bob", "krbtgt"),
        (on("DC01"), Some("ticket-granting ticket"))
    );
    assert_eq!(to("bob", "krbtgt_evil").1, None);
    assert_eq!(to("WS01$", "WS01$"), (on("WS01"), Some("own machine")));
    assert_eq!(to("WS01$", "FS02$"), (on("FS02"), Some("machine account")));
    assert_eq!(to("bob", "TERMSRV/FS02"), (on("FS02"), None));
    assert_eq!(to("bob", "HOST/fs02.corp.test:5985"), (on("FS02"), None));
    assert_eq!(to("bob", ""), (Target::Unknown, None));
}

#[test]
fn a_dollar_name_nothing_shows_as_a_computer_may_be_a_service_account() {
    let asked = |service| {
        one(run(
            vec![],
            vec![],
            vec![ticket("10:00:00", "bob", service, &[])],
        ))
    };
    let e = asked("gmsa_web$");
    assert_eq!(e.to, on("gmsa_web"));
    assert!(
        e.basis.contains("computer or managed service account"),
        "{}",
        e.basis
    );
    assert!(!asked("FS02$").basis.contains("managed service account"));
}

#[test]
fn a_service_accounts_ticket_that_was_used_names_its_host() {
    let guid = [("LogonGuid", G1)];
    let e = one(run(
        vec![],
        vec![logon("10:00:01", "bob", "0x51", &guid)],
        vec![ticket("10:00:00", "bob", "svc_sql", &guid)],
    ));
    assert_eq!((&e.to, e.state), (&on("FS02"), EdgeState::LoggedOn));
    assert!(
        e.basis.contains("the service runs as svc_sql"),
        "{}",
        e.basis
    );
}

#[test]
fn a_ticket_used_from_another_host_is_no_logon_of_the_leads() {
    let guid = [("LogonGuid", G1)];
    let from_dc = [("LogonGuid", G1), ("IpAddress", "10.0.0.1")];
    let e = one(run(
        vec![],
        vec![logon("10:00:01", "bob", "0x51", &from_dc)],
        vec![ticket("10:00:00", "bob", "FS02$", &guid)],
    ));
    assert_eq!((e.state, e.logons), (EdgeState::TicketRequested, 0));
    assert!(e.basis.contains("used from DC01"), "{}", e.basis);
}

#[test]
fn ntlm_names_no_target_unless_a_logon_is_near() {
    let checked = vec![ntlm("10:00:00", "bob", "WS01", "0x0")];
    let e = one(run(vec![], vec![], checked.clone()));
    assert_eq!(
        (&e.to, e.link, e.logons),
        (&Target::Unknown, Link::TimeOnly, 0)
    );
    assert_eq!((e.state, e.auth.as_str()), (EdgeState::Attempted, "NTLM"));
    assert!(e.basis.contains("workstation name given by the client"));

    for (ip, name) in [(LEAD, "WS01"), ("-", "WS01"), ("-", "-")] {
        let near = |at| {
            let auth = ("AuthenticationPackageName", "NTLM");
            let more = [auth, ("IpAddress", ip), ("WorkstationName", name)];
            vec![logon(at, "bob", "0x51", &more)]
        };
        let e = one(run(vec![], near("10:00:03"), checked.clone()));
        assert_eq!((&e.to, e.link, e.logons), (&on("FS02"), Link::TimeOnly, 1));
        assert_eq!(records(&e), [("FS02", 4624), ("DC01", 4776)]);
        let apart = run(vec![], near("10:00:06"), checked.clone());
        let known = if name == "-" { 1 } else { 2 };
        assert_eq!(apart.len(), known, "{apart:#?}");
    }
}

#[test]
fn an_ntlm_logon_of_two_possible_clients_is_nobodys() {
    let more = [("AuthenticationPackageName", "NTLM"), ("IpAddress", "-")];
    let e = one(run(
        vec![],
        vec![logon("10:00:02", "bob", "0x51", &more)],
        vec![
            ntlm("10:00:00", "bob", "WS01", "0x0"),
            ntlm("10:00:01", "bob", "KIOSK", "0x0"),
        ],
    ));
    assert_eq!((e.to, e.logons), (Target::Unknown, 0));
}

#[test]
fn a_4776_on_a_member_is_for_a_local_account_there() {
    let e = one(run(
        vec![],
        vec![ntlm("10:00:00", "admin", "WS01", "0x0")],
        vec![],
    ));
    assert_eq!((&e.to, e.account.as_str()), (&on("FS02"), r"FS02\admin"));
    assert_eq!((e.link, e.state), (Link::TimeOnly, EdgeState::Attempted));
}

#[test]
fn refusals_are_failures_and_never_routine() {
    let tgt = |id, status| {
        let fields = [
            ("TargetUserName", "WS01$"),
            ("ServiceName", "krbtgt/CORP.TEST"),
            ("IpAddress", LEAD),
            ("Status", status),
        ];
        security(id, "10:00:00", &fields, &[])
    };
    let refused = [
        (
            ticket("10:00:00", "bob", "FS02$", &[("Status", "0x7")]),
            on("FS02"),
        ),
        (
            ticket("10:00:00", "WS01$", "FS02$", &[("Status", "0x20")]),
            on("FS02"),
        ),
        (tgt(4771, "0x18"), on("DC01")),
        (tgt(4768, "0x6"), on("DC01")),
        (
            ntlm("10:00:00", "bob", "WS01", "0xc000006a"),
            Target::Unknown,
        ),
    ];
    for (record, to) in refused {
        let e = one(run(vec![], vec![], vec![record]));
        assert_eq!((e.state, e.failures, e.logons), (EdgeState::Failed, 1, 0));
        assert_eq!((e.to, e.routine), (to, None));
    }
    let e = one(run(vec![], vec![], vec![tgt(4768, "0x0")]));
    assert_eq!(
        (e.state, e.routine),
        (EdgeState::TicketRequested, Some("ticket-granting ticket"))
    );
}

#[test]
fn a_refused_logon_that_two_hosts_logged_is_one_failure() {
    let mut refused = logon(
        "10:00:01",
        "bob",
        "0x0",
        &[("AuthenticationPackageName", "NTLM")],
    );
    refused.event_id = 4625;
    let e = one(run(
        vec![],
        vec![refused],
        vec![ntlm("10:00:00", "bob", "WS01", "0xc000006a")],
    ));
    assert_eq!(
        (e.state, e.failures, &e.to),
        (EdgeState::Failed, 1, &on("FS02"))
    );
}

#[test]
fn explicit_credentials_give_their_session() {
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
    ];
    let e = one(run(ws, vec![], vec![]));
    assert_eq!(
        (e.state, &e.to, e.link),
        (EdgeState::Attempted, &on("FS02"), Link::Exact)
    );
    assert!(e.session.is_some());
    assert_eq!(e.account, r"CORP.TEST\adm");
}

#[test]
fn explicit_credentials_give_the_session_of_the_logons_with_their_guid() {
    let (guid, target) = ([("LogonGuid", G1)], [("TargetLogonGuid", G1)]);
    let edges = run(
        vec![
            desktop("09:00:00", "bob", "0xb0b"),
            explicit("10:00:00", "FS02", "0xb0b", &target),
        ],
        vec![
            logon("10:00:01", "adm", "0x51", &guid),
            logon("13:00:00", "adm", "0x52", &guid),
        ],
        vec![ticket("10:00:00", "adm", "FS02$", &guid)],
    );
    assert_eq!(edges.len(), 2, "{edges:#?}");
    for e in &edges {
        assert_eq!((e.state, e.link), (EdgeState::LoggedOn, Link::Exact));
        assert!(e.session.is_some());
        assert_eq!(records(e).len(), 3);
    }
}

#[test]
fn explicit_credentials_far_from_any_logon_are_an_attempt_then() {
    let (guid, target) = ([("LogonGuid", G1)], [("TargetLogonGuid", G1)]);
    let edges = run(
        vec![
            explicit("10:00:00", "FS02", "0xb0b", &target),
            explicit("12:59:59", "FS02", "0xb0b", &target),
        ],
        vec![logon("13:00:00", "adm", "0x52", &guid)],
        vec![],
    );
    let states: Vec<_> = edges.iter().map(|e| (e.state, e.first)).collect();
    let (early, late) = (time("10:00:00"), time("13:00:00"));
    assert_eq!(
        states,
        [(EdgeState::Attempted, early), (EdgeState::LoggedOn, late)]
    );
}

#[test]
fn a_recovered_4648_proves_nothing() {
    let mut old = explicit("10:00:00", "FS02", "0xb0b", &[]);
    old.recovered = true;
    let e = one(run(
        vec![desktop("09:00:00", "bob", "0xb0b"), old],
        vec![],
        vec![],
    ));
    assert_eq!((e.link, e.session.is_some()), (Link::TimeOnly, true));
    assert!(e.basis.contains("recovered record"), "{}", e.basis);
}

#[test]
fn sysmon_connections_are_linked_through_their_process() {
    let ports = [
        ("22", Some(Method::Ssh)),
        ("135", None),
        ("445", Some(Method::Smb)),
        ("3389", Some(Method::Rdp)),
        ("5985", Some(Method::WinRm)),
        ("5986", Some(Method::WinRm)),
    ];
    for (port, method) in ports {
        let ws = vec![
            desktop("09:00:00", "bob", "0xb0b"),
            desktop("09:00:00", "bob", "0xb0c"),
            process("09:30:00", "0xb0c"),
            connect("10:00:00", port, &[]),
        ];
        let e = one(run(ws, vec![], vec![]));
        assert_eq!(
            (e.state, &e.to, e.link),
            (EdgeState::Attempted, &on("FS02"), Link::Exact)
        );
        assert_eq!(e.methods, method.into_iter().collect(), "{port}");
        assert!(e.session.unwrap().contains("/2/"), "the second desktop's");
    }
    let others = [
        connect("10:00:00", "443", &[]),
        connect("10:00:00", "445", &[("Initiated", "false")]),
    ];
    assert!(run(others.to_vec(), vec![], vec![]).is_empty());
}

/// The records of a logon that is not in the logs all give the same cause,
/// also when what ran in it was started from a session.
#[test]
fn a_connection_under_a_lost_logon_names_that_logon() {
    let child = security(
        4688,
        "09:40:00",
        &[
            ("SubjectUserSid", BOB),
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP.TEST"),
            ("SubjectLogonId", "0xb0b"),
            ("TargetUserName", "bob"),
            ("TargetDomainName", "CORP.TEST"),
            ("TargetLogonId", "0xbad"),
            ("ProcessId", "0x1234"),
            ("ParentProcessName", r"C:\Windows\System32\powershell.exe"),
            ("NewProcessId", "0x1238"),
            ("NewProcessName", r"C:\Windows\System32\cmd.exe"),
        ],
        &[],
    );
    let image = ("Image", r"C:\Windows\System32\cmd.exe");
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        process("09:30:00", "0xb0b"),
        child,
        explicit("10:00:00", "FS02", "0xbad", &[]),
        connect("10:00:00", "445", &[("ProcessId", "4664"), image]),
    ];
    let e = one(run(ws, vec![], vec![]));
    assert_eq!(e.session, None, "{e:#?}");
    assert!(e.basis.contains("0xbad"), "{}", e.basis);
}

#[test]
fn what_the_kernel_opens_is_of_no_session_and_nobody() {
    let kernel = [
        ("ProcessId", "4"),
        ("Image", "System"),
        ("User", r"NT AUTHORITY\SYSTEM"),
    ];
    let ws = || {
        vec![
            logon(
                "00:00:02",
                "SYSTEM",
                "0x3e7",
                &[("LogonType", "0"), ("IpAddress", "-")],
            ),
            desktop("09:00:00", "bob", "0xb0b"),
            connect("10:00:00", "445", &kernel),
        ]
    };
    let e = one(run(ws(), vec![], vec![]));
    assert_eq!(
        (e.account.as_str(), &e.session, e.routine),
        ("", &None, None)
    );
    // With one account's logon near it, it is part of that.
    let e = one(run(
        ws(),
        vec![logon("10:00:01", "bob", "0x51", &[])],
        vec![],
    ));
    assert_eq!((e.account.as_str(), e.logons), (r"CORP.TEST\bob", 1));
    assert_eq!(e.methods, [Method::Smb].into());
    // With two, it could be either's.
    let two = vec![
        logon("10:00:01", "bob", "0x51", &[]),
        logon("10:00:01", "eve", "0x52", &[]),
    ];
    assert_eq!(run(ws(), two, vec![]).len(), 3);
}

#[test]
fn a_users_attempt_is_not_hidden_among_the_computers_logons() {
    let kernel = [("ProcessId", "4"), ("User", r"NT AUTHORITY\SYSTEM")];
    let e = one(run(
        vec![connect("10:00:00", "445", &kernel)],
        vec![logon("10:00:01", "WS01$", "0x51", &[])],
        vec![],
    ));
    assert_eq!((e.state, e.routine), (EdgeState::LoggedOn, None));
}

#[test]
fn client_programs_name_the_target() {
    let shown = |channel, id, name, value| {
        let e = by(at(channel, id, "10:00:00", &[(name, value)]), BOB);
        let e = one(run(
            vec![desktop("09:00:00", "bob", "0xb0b"), e],
            vec![],
            vec![],
        ));
        assert_eq!(
            (e.state, e.link),
            (EdgeState::Attempted, Link::TimeOnly).to_owned()
        );
        (e.to, e.methods, e.session.is_some())
    };
    let (rdp, winrm) = ([Method::Rdp].into(), [Method::WinRm].into());
    assert_eq!(
        shown(RDP_CLIENT, 1024, "Value", "fs02.corp.test"),
        (on("FS02"), rdp, true)
    );
    let rdp = [Method::Rdp].into();
    assert_eq!(
        shown(RDP_CLIENT, 1102, "Value", "10.0.0.9"),
        (on("FS02"), rdp, true)
    );
    let named = shown(WINRM, 6, "connection", "FS02/wsman?PSVersion=5.1.19041.1");
    assert_eq!(named, (on("FS02"), winrm, true));
    let winrm = [Method::WinRm].into();
    let named = shown(WINRM, 6, "connection", "http://10.0.0.77:5985/wsman");
    assert_eq!(named.0, Target::Address("10.0.0.77".parse().unwrap()));
    assert_eq!(named.1, winrm);
}

#[test]
fn smb_client_events_are_attempts_and_its_errors_failures() {
    let smb = |channel, id, fields: &[Field]| {
        let ws = vec![
            desktop("09:00:00", "bob", "0xb0b"),
            at(channel, id, "10:00:00", fields),
        ];
        one(run(ws, vec![], vec![]))
    };
    for (id, name) in [
        (30805, r"\FS02.corp.test"),
        (30806, r"\FS02"),
        (30807, r"\FS02\c$"),
    ] {
        let e = smb(SMB, id, &[("ServerName", name)]);
        assert_eq!(
            (e.state, &e.to),
            (EdgeState::Attempted, &on("FS02")),
            "{id}"
        );
        assert_eq!((e.methods, e.session), ([Method::Smb].into(), None));
    }
    let security = "Microsoft-Windows-SmbClient/Security";
    // 0xb0b in decimal.
    let e = smb(
        security,
        31001,
        &[("ServerName", r"\FS02"), ("LogonId", "2827")],
    );
    assert_eq!(
        (e.state, e.failures, e.link),
        (EdgeState::Failed, 1, Link::Exact)
    );
    assert!(e.session.is_some());
    let e = smb(security, 31010, &[("ShareName", r"\FS02\c$")]);
    assert_eq!((e.state, e.to), (EdgeState::Failed, on("FS02")));
}

#[test]
fn the_name_and_the_address_a_desktop_client_logs_are_one_connection() {
    let ws = vec![
        at(RDP_CLIENT, 1024, "10:00:00", &[("Value", "KIOSK")]),
        at(RDP_CLIENT, 1102, "10:00:02", &[("Value", "10.0.0.77")]),
    ];
    let e = one(run(ws, vec![], vec![]));
    assert_eq!((&e.to, e.sources.len()), (&on("KIOSK"), 2));
}

#[test]
fn a_ticket_is_of_a_session_only_when_one_alone_fits() {
    let asked = || vec![ticket("10:00:00", "bob", "FS02$", &[])];
    let one_open = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "eve", "0xe"),
    ];
    let e = one(run(one_open, vec![], asked()));
    assert_eq!((e.session.is_some(), e.link), (true, Link::TimeOnly));
    let two = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:30:00", "bob", "0xb0c"),
    ];
    let e = one(run(two, vec![], asked()));
    assert_eq!(e.session, None);
    assert!(
        e.basis.contains("2 sessions of that account"),
        "{}",
        e.basis
    );
    let later = vec![desktop("10:30:00", "bob", "0xb0b")];
    assert_eq!(one(run(later, vec![], asked())).session, None);
}

#[test]
fn the_two_halves_of_an_elevated_logon_are_one_session() {
    let half = |id, other, elevated| {
        let mut e = vec![logon(
            "09:00:00",
            "bob",
            id,
            &[
                ("LogonType", "2"),
                ("IpAddress", "-"),
                ("TargetLinkedLogonId", other),
            ],
        )];
        if elevated {
            e.push(security(4672, "09:00:00", &[("SubjectLogonId", id)], &[]));
        }
        e
    };
    let ws = [half("0xa1", "0xa2", true), half("0xa2", "0xa1", false)].concat();
    let e = one(run(
        ws,
        vec![],
        vec![ticket("10:00:00", "bob", "FS02$", &[])],
    ));
    assert!(e.session.is_some(), "{}", e.basis);

    let half = |id, other| {
        let more = [("LogonType", "10"), ("TargetLinkedLogonId", other)];
        logon("10:00:00", "bob", id, &more)
    };
    let e = one(run(
        vec![],
        vec![half("0xa1", "0xa2"), half("0xa2", "0xa1")],
        vec![],
    ));
    assert_eq!(e.logons, 1);
}

#[test]
fn an_exact_session_wins_over_one_by_time() {
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "adm", "0xad"),
        explicit("10:00:00", "FS02", "0xb0b", &[GUID]),
    ];
    let fs = logon("10:00:04", "adm", "0x51", &[("LogonGuid", GUID.1)]);
    let e = one(run(ws, vec![fs], vec![]));
    assert_eq!((e.state, e.link), (EdgeState::LoggedOn, Link::Exact));
    assert!(e.session.unwrap().contains("/1/"));
}

#[test]
fn two_exact_sessions_are_two_edges() {
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
        explicit("10:01:00", "FS02", "0xb0c", &[]),
        explicit("10:02:00", "FS02", "0xb0b", &[]),
    ];
    let edges = run(ws.clone(), vec![], vec![]);
    let of = |e: &Edge| e.session.as_ref().map(|s| s.contains("/1/"));
    let shown: Vec<_> = edges.iter().map(|e| (of(e), e.link)).collect();
    let exact = |first| (Some(first), Link::Exact);
    assert_eq!(shown, [exact(true), exact(false)]);
    assert_eq!(
        (edges[0].last, edges[0].sources.len()),
        (time("10:02:00"), 2)
    );
    // A logon among them can be of either.
    let e = one(run(ws, vec![logon("10:00:30", "adm", "0x51", &[])], vec![]));
    assert_eq!((e.session, e.logons), (None, 1));
    assert!(e.basis.contains("fit equally well"), "{}", e.basis);
}

#[test]
fn a_name_the_client_gave_is_time_only() {
    let more = [("IpAddress", "-"), ("WorkstationName", "WS01")];
    let e = one(run(
        vec![],
        vec![logon("10:00:00", "bob", "0x51", &more)],
        vec![],
    ));
    assert_eq!((e.state, e.link), (EdgeState::LoggedOn, Link::TimeOnly));
    assert!(e.basis.contains("workstation name given by the client"));
}

#[test]
fn an_address_that_nothing_names_is_counted_and_not_attributed() {
    let more = [("IpAddress", "10.0.0.200"), ("WorkstationName", "WS01")];
    let hosts = [
        host(
            "DC01",
            "10.0.0.1",
            vec![ticket("10:00:00", "bob", "FS02$", &more[..1])],
        ),
        host(
            "FS02",
            "10.0.0.9",
            vec![logon("10:00:00", "bob", "0x51", &more)],
        ),
        host("WS01", LEAD, vec![]),
    ];
    let found = trace("WS01", &hosts);
    assert!(found.edges.is_empty(), "{:#?}", found.edges);
    assert_eq!(found.unattributed, [("10.0.0.200".parse().unwrap(), 2)]);
}

#[test]
fn a_ticket_proves_whose_logon_it_is_when_the_address_does_not() {
    let guid = ("LogonGuid", G1);
    for ip in ["10.0.0.200", "-"] {
        let e = one(run(
            vec![],
            vec![logon("10:00:01", "bob", "0x51", &[guid, ("IpAddress", ip)])],
            vec![ticket("10:00:00", "bob", "FS02$", &[guid])],
        ));
        assert_eq!(
            (e.state, e.link),
            (EdgeState::LoggedOn, Link::Exact),
            "{ip}"
        );
    }
}

#[test]
fn the_own_machine_is_routine_only_for_the_computers_own_accounts() {
    let own = |target: &str, subject: &'static str| {
        let more = [
            ("TargetUserName", target),
            ("SubjectUserSid", subject),
            (
                "SubjectUserName",
                if subject == BOB { "bob" } else { "WS01$" },
            ),
            ("SubjectLogonId", "0x3e7"),
        ];
        let e = one(run(
            vec![explicit("10:00:00", "localhost", "0x1", &more)],
            vec![],
            vec![],
        ));
        assert_eq!(e.to, on("WS01"));
        e.routine
    };
    assert_eq!(own("WS01$", "S-1-5-18"), Some("own machine"));
    assert_eq!(own("WS01$", BOB), None);
    // Somebody at the desktop is no connection.
    assert!(run(vec![desktop("10:00:00", "bob", "0x51")], vec![], vec![]).is_empty());
}

#[test]
fn a_computer_account_is_routine_only_from_its_own_address() {
    let e = one(run(
        vec![],
        vec![logon("10:00:00", "WS01$", "0x51", &[])],
        vec![],
    ));
    assert_eq!(e.routine, Some("machine account"));

    let e = one(run(
        vec![],
        vec![logon("10:00:00", "DC01$", "0x51", &[])],
        vec![],
    ));
    assert_eq!((e.from.as_str(), e.routine), ("WS01", None));
    assert!(e
        .basis
        .contains("computer account used from another host's address"));

    let from_dc = [("IpAddress", "10.0.0.1")];
    let e = one(run(
        vec![],
        vec![logon("10:00:00", "WS01$", "0x51", &from_dc)],
        vec![],
    ));
    assert_eq!((e.from.as_str(), e.routine), ("DC01", None));
    assert!(e
        .basis
        .contains("computer account used from another host's address"));
}

#[test]
fn a_ticket_for_the_leads_account_from_a_known_address_is_not_its_own() {
    let dc = vec![
        ticket("09:00:00", "WS01$", "WS01$", &[]),
        ticket("10:00:00", "WS01$", "FS02$", &[("IpAddress", "10.0.0.66")]),
    ];
    let (dc, jump) = (
        host("DC01", "10.0.0.1", dc),
        host("JUMP1", "10.0.0.66", vec![]),
    );
    let found = trace("WS01", &[dc.clone(), jump.clone()]).edges;
    let e = one(found.into_iter().filter(|e| e.routine.is_none()).collect());
    assert_eq!((e.from.as_str(), &e.to), ("JUMP1", &on("FS02")));
    assert!(e
        .basis
        .contains("computer account used from another host's address"));
    // With both collected the ticket makes them both claim the address.
    let found = trace("WS01", &[dc, jump, host("WS01", LEAD, vec![])]);
    assert_eq!(found.unattributed, [("10.0.0.66".parse().unwrap(), 1)]);
}

#[test]
fn a_computers_logon_that_did_something_is_shown() {
    let wrote = [
        ("SubjectUserName", "WS01$"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", "0x51"),
        ("ServiceName", "updsvc"),
        ("ServiceFileName", r"C:\Windows\updsvc.exe"),
    ];
    let fs = vec![
        logon("10:00:00", "WS01$", "0x51", &[]),
        security(4697, "10:00:05", &wrote, &[]),
    ];
    let e = one(run(vec![], fs, vec![]));
    assert_eq!(e.routine, None, "{e:#?}");
}

#[test]
fn different_named_methods_stay_apart_and_unnamed_ones_join() {
    let ws = |second| {
        vec![
            desktop("09:00:00", "bob", "0xb0b"),
            process("09:30:00", "0xb0b"),
            connect("10:00:00", "5985", &[]),
            connect("10:01:00", second, &[]),
        ]
    };
    assert_eq!(run(ws("5986"), vec![], vec![]).len(), 1);
    assert_eq!(run(ws("135"), vec![], vec![]).len(), 1);
    let edges = run(
        ws("3389"),
        vec![],
        vec![ticket("10:00:00", "bob", "FS02$", &[])],
    );
    assert_eq!(edges.len(), 2, "{edges:#?}");
    // The ticket is for both, and names neither edge.
    assert!(edges.iter().all(|e| records(e).contains(&("DC01", 4769))));
    assert_ne!(edges[0].id, edges[1].id);
}

#[test]
fn records_near_in_time_with_other_domains_or_far_apart_stay_apart() {
    let local = [("TargetDomainName", "FS02")];
    let fs = vec![
        logon("10:00:00", "adm", "0x51", &[]),
        logon("10:00:00", "adm", "0x52", &local),
        logon("10:05:01", "adm", "0x53", &local),
        logon("10:10:02", "adm", "0x54", &local),
    ];
    assert_eq!(run(vec![], fs, vec![]).len(), 4);
    let fs = vec![
        logon("10:00:00", "adm", "0x51", &[("TargetDomainName", "CORP")]),
        logon("10:05:00", "adm", "0x52", &[]),
        logon("10:10:00", "ADM", "0x53", &[("TargetDomainName", "")]),
    ];
    assert_eq!(one(run(vec![], fs, vec![])).logons, 3);
}

#[test]
fn a_program_with_other_credentials_is_one_connection_with_its_logon() {
    let ws = |more: Vec<RawEvent>| {
        let own = vec![
            desktop("09:00:00", "bob", "0xb0b"),
            process("09:30:00", "0xb0b"),
            connect("10:00:00", "5985", &[]),
        ];
        [own, more].concat()
    };
    let fs = || vec![logon("10:00:01", "adm", "0x51", &[])];
    let e = one(run(ws(vec![]), fs(), vec![]));
    assert_eq!(
        (e.account.as_str(), e.link),
        (r"CORP.TEST\adm", Link::TimeOnly)
    );
    assert!(e.session.is_some());
    assert!(e.basis.contains(r"run by CORP.TEST\bob"), "{}", e.basis);
    // Were adm there too, it could be adm's own connection.
    let edges = run(ws(vec![desktop("09:00:00", "adm", "0xad")]), fs(), vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
}

#[test]
fn a_program_with_other_credentials_is_not_its_owners_earlier_connection() {
    // bob connects as bob, and minutes later as adm.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        process("09:30:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
        connect("10:03:00", "5985", &[]),
        explicit("10:03:00", "FS02", "0xb0b", &[]),
    ];
    let fs = vec![
        logon("10:00:01", "bob", "0x51", &[]),
        logon("10:03:01", "adm", "0x52", &[]),
    ];
    let edges = run(ws, fs, vec![]);
    let bobs: Vec<_> = edges
        .iter()
        .filter(|e| e.account.ends_with("bob"))
        .collect();
    assert_eq!(bobs.len(), 1, "{edges:#?}");
    assert!(bobs[0].last < time("10:01:00"), "{:#?}", bobs[0]);
    // The later one is adm's, run by bob.
    assert_eq!(edges.len(), 2, "{edges:#?}");
    let adms = edges.iter().find(|e| e.account.ends_with("adm")).unwrap();
    assert!(
        adms.basis.contains(r"run by CORP.TEST\bob"),
        "{}",
        adms.basis
    );
}

#[test]
fn a_program_is_not_joined_to_credentials_used_in_another_session() {
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
        process("09:30:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
        explicit("10:00:01", "FS02", "0xb0c", &[]),
    ];
    let edges = run(ws, vec![], vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    assert!(edges.iter().all(|e| e.link == Link::Exact));
    assert_ne!(edges[0].session, edges[1].session);
}

#[test]
fn a_program_is_not_joined_to_credentials_that_somebody_else_used() {
    // The logs give the session of neither.
    let by_eve = [
        ("SubjectUserName", "eve"),
        ("SubjectUserSid", "S-1-5-21-1-2-3-1105"),
    ];
    let ws = |more: &[Field]| {
        vec![
            desktop("09:00:00", "kim", "0xc"),
            connect("10:00:00", "5985", &[]),
            explicit("10:00:01", "FS02", "0xe", more),
        ]
    };
    assert_eq!(run(ws(&by_eve), vec![], vec![]).len(), 2);
    assert_eq!(run(ws(&[]), vec![], vec![]).len(), 1);
}

#[test]
fn a_shell_that_may_be_a_known_logon_is_counted_once() {
    let mut opened = at(
        WINRM,
        91,
        "10:00:01",
        &[("resourceUri", r"x (CORP.TEST\bob clientIP: 10.0.0.5)")],
    );
    opened.user_sid = BOB.into();
    let fs = vec![
        logon("10:00:00", "bob", "0x51", &[]),
        logon("10:00:01", "bob", "0x52", &[]),
        opened,
    ];
    let e = one(run(vec![], fs, vec![]));
    assert_eq!((e.logons, e.sources.len()), (2, 3), "{e:#?}");
}

#[test]
fn a_lead_that_was_not_collected_still_has_edges() {
    let hosts = [host(
        "DC01",
        "10.0.0.1",
        vec![
            ticket("09:59:00", "WS01$", "WS01$", &[]),
            ticket("10:00:00", "bob", "FS02$", &[("LogonGuid", G2)]),
        ],
    )];
    let found = trace("ws01.corp.test", &hosts).edges;
    let shown = found.into_iter().filter(|e| e.routine.is_none());
    let e = one(shown.collect());
    assert_eq!((e.from.as_str(), &e.to), ("WS01", &on("FS02")));
    assert!(e.basis.contains("logs were not collected"), "{}", e.basis);
}

#[test]
fn hostile_fields_never_panic() {
    let texts = [
        "",
        "$",
        "@",
        "\\",
        "/",
        "::",
        "[",
        "[::1",
        ":",
        "x:9",
        "\u{202e}$",
        "http://",
        "%",
    ];
    for text in texts {
        let all: Vec<Field> = [
            "TargetUserName",
            "ServiceName",
            "IpAddress",
            "Status",
            "Workstation",
            "Value",
            "TargetServerName",
            "TargetInfo",
            "connection",
            "ServerName",
            "ShareName",
            "LogonId",
            "DestinationIp",
            "DestinationHostname",
            "User",
            "SubjectLogonId",
            "LogonGuid",
            "IpPort",
            "ProcessId",
            "ProcessName",
            "ClientIP",
        ]
        .into_iter()
        .map(|name| (name, text))
        .chain([
            ("Initiated", "true"),
            ("DestinationPort", "445"),
            ("SourcePort", "50123"),
        ])
        .collect();
        let line = format!("Accepted {text} for {text} from {text} port {text} ssh2");
        let of = |channel: &str, ids: &[u32]| -> Vec<RawEvent> {
            ids.iter()
                .map(|&id| at(channel, id, "10:00:00", &all))
                .collect()
        };
        let events = [
            of("Security", &[4624, 4625, 4648, 4768, 4769, 4771, 4776]),
            of(SYSMON, &[3]),
            of(RDP_CLIENT, &[1024, 1102]),
            of(WINRM, &[6]),
            of(SMB, &[30805, 30806, 30807, 31001, 31010]),
            of(RDP_SERVER, &[131]),
            vec![at(SSH, 4, "10:00:00", &[("payload", &line)])],
        ]
        .concat();
        run(events.clone(), events.clone(), events);
    }
}

#[test]
fn a_ticket_granting_ticket_with_the_same_guid_is_no_part_of_the_logon() {
    let guid = [("LogonGuid", G1)];
    let edges = run(
        vec![],
        vec![logon("10:00:01", "bob", "0x51", &guid)],
        vec![
            ticket("10:00:00", "bob", "FS02$", &guid),
            ticket("10:00:00", "bob", "krbtgt", &guid),
        ],
    );
    let shown: Vec<_> = edges
        .iter()
        .map(|e| (&e.to, e.routine, e.sources.len()))
        .collect();
    let tgt = Some("ticket-granting ticket");
    assert_eq!(shown, [(&on("DC01"), tgt, 1), (&on("FS02"), None, 2)]);
}

#[test]
fn a_client_name_that_two_hosts_have_is_counted_and_not_attributed() {
    let more = [("IpAddress", "-"), ("WorkstationName", "WS01")];
    let mut other = host("WS01", "10.0.0.6", vec![]);
    other.name = "WS01.lab.test".into();
    other.fqdn = "WS01.lab.test".into();
    other.computers = vec![other.fqdn.clone()];
    let mut lead = host("WS01", LEAD, vec![]);
    lead.name = lead.fqdn.clone();
    let fs = host(
        "FS02",
        "10.0.0.9",
        vec![logon("10:00:00", "bob", "0x51", &more)],
    );
    let found = trace("WS01.corp.test", &[lead, other, fs]);
    assert!(found.edges.is_empty(), "{:#?}", found.edges);
    assert_eq!(found.ambiguous_names, [("WS01".to_owned(), 1)]);
}

#[test]
fn a_connection_by_another_method_is_not_joined() {
    let kernel = [("ProcessId", "4"), ("User", r"NT AUTHORITY\SYSTEM")];
    let ws = |port| {
        vec![
            explicit(
                "10:00:00",
                "FS02",
                "0xb0b",
                &[("TargetInfo", "TERMSRV/FS02")],
            ),
            connect("10:00:01", port, &kernel),
        ]
    };
    assert_eq!(run(ws("445"), vec![], vec![]).len(), 2);
    assert_eq!(run(ws("3389"), vec![], vec![]).len(), 1);
}

#[test]
fn the_kernels_connection_to_the_own_machine_can_be_a_users() {
    let to_self = |pid| {
        let system = r"NT AUTHORITY\SYSTEM";
        let more = [
            ("ProcessId", pid),
            ("User", system),
            ("DestinationIp", "127.0.0.1"),
        ];
        one(run(vec![connect("10:00:00", "445", &more)], vec![], vec![])).routine
    };
    assert_eq!(to_self("4"), None);
    assert_eq!(to_self("700"), Some("own machine"));
}

#[test]
fn a_session_that_ended_is_not_the_one() {
    let end = |clock| security(4634, clock, &[("TargetLogonId", "0xb0b")], &[]);
    let ws = |more: Vec<RawEvent>| {
        let own = vec![desktop("08:00:00", "bob", "0xb0b"), end("09:00:00")];
        [own, more].concat()
    };
    let asked = || vec![ticket("10:00:00", "bob", "FS02$", &[])];
    assert_eq!(one(run(ws(vec![]), vec![], asked())).session, None);
    let second = ws(vec![desktop("09:30:00", "bob", "0xb0c")]);
    assert!(one(run(second, vec![], asked())).session.is_some());
}

#[test]
fn a_computer_account_that_a_target_refuses_is_shown() {
    let mut refused = logon("10:00:00", "WS01$", "0x0", &[]);
    refused.event_id = 4625;
    let e = one(run(vec![], vec![refused], vec![]));
    assert_eq!(
        (e.state, e.failures, e.routine),
        (EdgeState::Failed, 1, None)
    );
}

#[test]
fn each_4776_is_of_one_logon() {
    let more = [("AuthenticationPackageName", "NTLM")];
    let fs = vec![
        logon("10:00:01", "bob", "0x51", &more),
        logon("10:00:02", "bob", "0x52", &more),
    ];
    let checks = ["10:00:01", "10:00:02", "10:00:03"];
    let dc = checks.map(|at| ntlm(at, "bob", "WS01", "0x0"));
    let edges = run(vec![], fs, dc.to_vec());
    let shown: Vec<_> = edges
        .iter()
        .map(|e| (&e.to, e.logons, e.sources.len()))
        .collect();
    assert_eq!(shown, [(&on("FS02"), 2, 4), (&Target::Unknown, 0, 1)]);
}

fn logoff(clock: &str, user: &str, id: &str) -> RawEvent {
    let fields = [
        ("TargetUserName", user),
        ("TargetDomainName", "CORP.TEST"),
        ("TargetLogonId", id),
        ("LogonType", "2"),
    ];
    security(4634, clock, &fields, &[])
}

/// Bob's ticket for FS02 at ten, with these records on the lead.
fn at_ten(ws: Vec<RawEvent>) -> Edge {
    let asked = vec![ticket("10:00:00", "bob", "FS02$", &[])];
    let edges = run(ws, vec![], asked);
    let to_fs = edges.into_iter().filter(|e| e.to == on("FS02"));
    one(to_fs.collect())
}

const BOBS: Option<LogonId> = Some(LogonId(0xb0b));

#[test]
fn a_logon_whose_start_is_not_in_the_log_is_named_by_its_id() {
    let e = at_ten(vec![
        process("08:00:00", "0xb0b"),
        logoff("17:00:00", "bob", "0xb0b"),
    ]);
    assert_eq!((&e.session, e.logon, e.link), (&None, BOBS, Link::TimeOnly));
    let basis = "logon 0xb0b of that account was active; its start is not in the log";
    assert!(e.basis.contains(basis), "{}", e.basis);
    // Its logoff alone tells, as it does that it had ended.
    let start = || desktop("08:00:00", "eve", "0xe");
    assert_eq!(
        at_ten(vec![start(), logoff("17:00:00", "bob", "0xb0b")]).logon,
        BOBS
    );
    let e = at_ten(vec![start(), logoff("09:00:00", "bob", "0xb0b")]);
    assert_eq!((&e.session, e.logon), (&None, None));
    assert!(!e.basis.contains("was open"), "{}", e.basis);
    // It stays open when no logoff is logged, until the next boot.
    assert_eq!(at_ten(vec![process("08:00:00", "0xb0b")]).logon, BOBS);
    let boot = at("System", 12, "09:00:00", &[]);
    assert_eq!(at_ten(vec![process("08:00:00", "0xb0b"), boot]).logon, None);
}

#[test]
fn a_logon_without_a_start_counts_beside_the_sessions() {
    let e = at_ten(vec![
        process("08:00:00", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
    ]);
    assert_eq!((&e.session, e.logon), (&None, None));
    assert!(
        e.basis.contains("2 sessions of that account"),
        "{}",
        e.basis
    );
    // The records of a session are not another logon.
    let e = at_ten(vec![
        desktop("08:00:00", "bob", "0xb0b"),
        process("09:00:00", "0xb0b"),
        logoff("17:00:00", "bob", "0xb0b"),
    ]);
    assert_eq!((e.session.is_some(), e.logon), (true, None));
}

#[test]
fn a_record_that_gives_a_logon_without_a_start_is_exact() {
    let e = one(run(
        vec![explicit("10:00:00", "FS02", "0xb0b", &[])],
        vec![],
        vec![],
    ));
    assert_eq!((&e.session, e.logon, e.link), (&None, BOBS, Link::Exact));
    let ws = vec![
        process("09:00:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
    ];
    let e = one(run(ws, vec![], vec![]));
    assert_eq!((&e.session, e.logon, e.link), (&None, BOBS, Link::Exact));
}

#[test]
fn what_the_lead_log_does_not_cover_is_said() {
    let e = at_ten(vec![desktop("11:00:00", "bob", "0xb0b")]);
    let starts = "the lead's Security log starts later (2026-03-11T11:00:00";
    assert!(e.basis.contains(starts), "{}", e.basis);
    assert!(!e.basis.contains("was open"), "{}", e.basis);

    let none = "no session of that account was open on the lead";
    let eve = || desktop("08:00:00", "eve", "0xe");
    let e = at_ten(vec![eve()]);
    assert!(e.basis.contains(none), "{}", e.basis);
    // The log does show the account.
    let e = at_ten(vec![eve(), desktop("10:30:00", "bob", "0xb0b")]);
    assert!(!e.basis.contains(none), "{}", e.basis);
}

#[test]
fn new_credentials_count_for_the_account_they_are_of() {
    let runas = || {
        let more = [
            ("LogonType", "9"),
            ("IpAddress", "::1"),
            ("TargetOutboundUserName", "adm"),
            ("TargetOutboundDomainName", "CORP.TEST"),
        ];
        vec![
            desktop("08:00:00", "bob", "0xb0b"),
            logon("09:00:00", "bob", "0x999", &more),
        ]
    };
    let named = |ws, user| {
        let e = one(run(
            ws,
            vec![],
            vec![ticket("10:00:00", user, "FS02$", &[])],
        ));
        (
            e.session
                .and_then(|s| s.split('/').nth(2).map(str::to_owned)),
            e.link,
            e.basis,
        )
    };
    let (session, link, basis) = named(runas(), "adm");
    assert_eq!((session.as_deref(), link), (Some("2"), Link::TimeOnly));
    assert!(
        basis.contains("new credentials for this account (logon type 9)"),
        "{basis}"
    );
    // Bob's own can only be of his desktop.
    assert_eq!(named(runas(), "bob").0.as_deref(), Some("1"));
    let both = [runas(), vec![desktop("08:30:00", "adm", "0xad")]].concat();
    assert_eq!(named(both, "adm").0, None);

    // A program there connects as the new account.
    let ws = [
        runas(),
        vec![
            process("09:30:00", "0x999"),
            connect("10:00:00", "5985", &[]),
        ],
    ];
    let e = one(run(
        ws.concat(),
        vec![logon("10:00:01", "adm", "0x51", &[])],
        vec![],
    ));
    assert_eq!((e.state, e.link), (EdgeState::LoggedOn, Link::TimeOnly));
    assert!(e.session.unwrap().contains("/2/"));
    assert_eq!(e.account, r"CORP.TEST\adm");
}

#[test]
fn a_network_logon_at_the_lead_is_no_origin() {
    let at_nine = |more: &[Field]| {
        let base = [("IpAddress", "10.0.0.66")];
        vec![logon("09:00:00", "bob", "0xb0b", &[more, &base].concat())]
    };
    let e = at_ten(at_nine(&[]));
    assert_eq!((&e.session, e.logon), (&None, None));
    let basis = "only network logons of that account were open";
    assert!(e.basis.contains(basis), "{}", e.basis);
    // It hides no desktop.
    let desk = vec![desktop("08:00:00", "bob", "0xb0c")];
    assert!(at_ten([at_nine(&[]), desk].concat()).session.is_some());
    // These hold a password or a key.
    let sshd = [("ProcessName", r"C:\Windows\System32\OpenSSH\sshd.exe")];
    for more in [&[("LogonType", "8")][..], &sshd] {
        assert!(at_ten(at_nine(more)).session.is_some(), "{more:?}");
    }
    // A record can tie it.
    let ws = [
        at_nine(&[]),
        vec![explicit("10:00:00", "FS02", "0xb0b", &[])],
    ];
    let e = one(run(ws.concat(), vec![], vec![]));
    assert_eq!((e.session.is_some(), e.link), (true, Link::Exact));
}

#[test]
fn a_network_logon_without_a_start_is_no_origin_either() {
    let share = security(
        5140,
        "09:00:00",
        &[
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP.TEST"),
            ("SubjectLogonId", "0xb0b"),
        ],
        &[],
    );
    let mut ended = logoff("17:00:00", "bob", "0xb0b");
    ended.fields = crate::event::Fields::from_pairs(&[
        ("TargetUserName", "bob"),
        ("TargetDomainName", "CORP.TEST"),
        ("TargetLogonId", "0xb0b"),
        ("LogonType", "3"),
    ]);
    let start = || desktop("08:00:00", "eve", "0xe");
    for record in [share, ended] {
        let e = at_ten(vec![start(), record]);
        assert_eq!((&e.session, e.logon), (&None, None));
        assert!(e.basis.contains("only network logons"), "{}", e.basis);
    }
}

#[test]
fn an_edge_is_exact_only_when_each_logon_is_tied() {
    let ws = || {
        vec![
            desktop("09:00:00", "bob", "0xb0b"),
            explicit("10:00:00", "FS02", "0xb0b", &[GUID]),
        ]
    };
    let tied = [("LogonGuid", GUID.1)];
    let logons = |tied: &[&[Field]]| {
        let all = tied.iter().zip(["0x51", "0x52", "0x53"]);
        all.map(|(more, id)| logon("10:00:01", "adm", id, more))
            .collect::<Vec<_>>()
    };
    let e = one(run(ws(), logons(&[&tied, &tied]), vec![]));
    assert_eq!((e.link, e.session.is_some()), (Link::Exact, true));
    let e = one(run(ws(), logons(&[&tied, &[], &[]]), vec![]));
    assert_eq!((e.link, e.logons), (Link::TimeOnly, 3));
    assert!(e.session.is_some());
    let basis = "2 of 3 logons are tied to it only by time";
    assert!(e.basis.contains(basis), "{}", e.basis);
}

#[test]
fn an_edge_is_split_where_the_session_changes() {
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("10:01:00", "adm", "0xad"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
    ];
    let fs = vec![
        logon("10:00:01", "adm", "0x51", &[]),
        // Too long after Bob's use of the credentials to be from it.
        logon("10:05:01", "adm", "0x52", &[]),
        logon("10:06:00", "adm", "0x53", &[]),
    ];
    let edges = run(ws, fs, vec![]);
    let shown: Vec<_> = edges
        .iter()
        .map(|e| {
            let session = e.session.as_ref().and_then(|s| s.split('/').nth(2));
            (session.unwrap(), e.link, e.logons)
        })
        .collect();
    assert_eq!(shown, [("1", Link::TimeOnly, 1), ("3", Link::TimeOnly, 2)]);
}

#[test]
fn records_that_show_no_client_are_counted() {
    let none = [("IpAddress", "-")];
    let hosts = [
        host(
            "DC01",
            "10.0.0.1",
            vec![
                ticket("09:00:00", "bob", "FS02$", &none),
                ntlm("10:00:00", "bob", "", "0x0"),
                ntlm("11:00:00", "bob", "-", "0x0"),
                ntlm("11:30:00", "bob", "KIOSK", "0x0"),
            ],
        ),
        host(
            "FS02",
            "10.0.0.9",
            vec![
                logon("10:00:00", "bob", "0x51", &none),
                logon(
                    "12:00:00",
                    "bob",
                    "0x52",
                    &[none[0], ("WorkstationName", "KIOSK")],
                ),
                // Nobody connected for these.
                desktop("13:00:00", "bob", "0x53"),
                logon("13:00:00", "svc", "0x54", &[none[0], ("LogonType", "5")]),
            ],
        ),
        host("WS01", LEAD, vec![logon("10:00:00", "bob", "0x55", &none)]),
    ];
    let found = trace("WS01", &hosts);
    assert!(found.edges.is_empty(), "{:#?}", found.edges);
    let counted: Vec<_> = found.no_client.into_iter().collect();
    assert_eq!(counted, [(4624, 1), (4769, 1), (4776, 2)]);
}

#[test]
fn two_sessions_that_used_credentials_of_one_guid_are_none() {
    let (guid, target) = ([("LogonGuid", G1)], [("TargetLogonGuid", G1)]);
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
        explicit("10:00:00", "FS02", "0xb0b", &target),
        explicit("10:00:30", "FS02", "0xb0c", &target),
    ];
    let e = one(run(
        ws,
        vec![logon("10:00:01", "adm", "0x51", &guid)],
        vec![],
    ));
    assert_eq!((&e.session, e.logon), (&None, None));
    assert!(
        e.basis
            .contains("2 sessions used credentials with that GUID"),
        "{}",
        e.basis
    );
}

#[test]
fn an_edge_lasts_to_the_end_of_its_4648() {
    let (guid, target) = ([("LogonGuid", G1)], [("TargetLogonGuid", G1)]);
    let ws = vec![explicit("10:03:00", "FS02", "0xb0b", &target)];
    let e = one(run(
        ws,
        vec![logon("10:00:00", "adm", "0x51", &guid)],
        vec![],
    ));
    assert_eq!((e.first, e.last), (time("10:00:00"), time("10:03:00")));
}

#[test]
fn a_ticket_says_whose_address_asked() {
    let e = one(run(
        vec![],
        vec![],
        vec![ticket("10:00:00", "bob", "FS02$", &[])],
    ));
    assert!(
        e.basis
            .contains("DC01 gave a ticket (4769) to the lead's address"),
        "{}",
        e.basis
    );
}

#[test]
fn a_contested_address_is_not_said_to_be_nobodys() {
    let guid = ("LogonGuid", G1);
    let from = ("IpAddress", "10.0.0.200");
    let e = one(run(
        vec![],
        vec![logon("10:00:01", "bob", "0x51", &[guid, from])],
        vec![ticket("10:00:00", "bob", "FS02$", &[guid])],
    ));
    let basis = "no single host is known to have had the address it came from, 10.0.0.200";
    assert!(e.basis.contains(basis), "{}", e.basis);
}

#[test]
fn a_link_local_address_leaves_the_name_to_tell() {
    for ip in ["fe80::5", "169.254.3.4"] {
        let from = |name| {
            let more = [("IpAddress", ip), ("WorkstationName", name)];
            let hosts = [
                host(
                    "FS02",
                    "10.0.0.9",
                    vec![logon("10:00:00", "bob", "0x51", &more)],
                ),
                host("WS01", LEAD, vec![]),
            ];
            trace("WS01", &hosts)
        };
        let e = one(from("WS01").edges);
        assert_eq!((&e.to, e.link), (&on("FS02"), Link::TimeOnly));
        assert!(
            e.basis.contains("workstation name given by the client"),
            "{}",
            e.basis
        );
        let found = from("KIOSK");
        assert!(found.edges.is_empty());
        assert_eq!(found.unattributed, [(ip.parse().unwrap(), 1)]);
    }
}

#[test]
fn somebody_who_logs_on_at_the_lead_goes_nowhere() {
    let (guid, target) = (("LogonGuid", G1), ("TargetLogonGuid", G1));
    let system = [
        ("SubjectUserSid", "S-1-5-18"),
        ("SubjectUserName", "WS01$"),
        ("TargetUserName", "bob"),
        target,
    ];
    let ws = vec![
        explicit("10:00:00", "localhost", "0x3e7", &system),
        logon(
            "10:00:00",
            "bob",
            "0xb0b",
            &[("LogonType", "2"), ("IpAddress", "127.0.0.1"), guid],
        ),
        // His share on his own machine.
        logon("11:00:00", "bob", "0xb0c", &[]),
        connect("11:00:00", "5985", &[("DestinationIp", "127.0.0.1")]),
    ];
    let edges = run(
        ws,
        vec![],
        vec![ticket("10:00:00", "bob", "WS01$", &[guid])],
    );
    assert!(edges.is_empty(), "{edges:#?}");
    // Other credentials are worth a look.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        explicit("10:00:00", "localhost", "0xb0b", &[]),
    ];
    let e = one(run(ws, vec![], vec![]));
    assert_eq!((e.to, e.routine), (on("WS01"), None));
}

#[test]
fn the_records_of_another_program_are_no_part_of_an_exact_edge() {
    // Two of Bob's sessions are open, and the second program is in neither.
    let other = connect(
        "10:02:00",
        "5985",
        &[("ProcessId", "99"), ("Image", "other.exe")],
    );
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
        process("09:30:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
        other,
    ];
    let e = one(run(ws, vec![], vec![]));
    assert_eq!(e.session, None);
    let basis = "but 2 sessions of that account were open on the lead";
    assert!(e.basis.contains(basis), "{}", e.basis);
}

#[test]
fn credentials_near_several_edges_are_of_the_one_they_are_with() {
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
    ];
    let by_rdp = |clock, id| logon(clock, "adm", id, &[("LogonType", "10")]);
    let mut shell = at(
        WINRM,
        91,
        "10:04:01",
        &[("resourceUri", r"x (CORP.TEST\adm clientIP: 10.0.0.5)")],
    );
    shell.user_sid = "S-1-5-21-1-2-3-1106".into();
    let edges = run(ws, vec![by_rdp("10:00:01", "0x51"), shell], vec![]);
    let shown: Vec<_> = edges
        .iter()
        .map(|e| (e.link, e.session.is_some()))
        .collect();
    assert_eq!(edges.len(), 2, "{edges:#?}");
    assert_eq!(shown[0], (Link::TimeOnly, true));
    assert!(!shown[1].1, "{edges:#?}");
}

#[test]
fn a_program_far_from_the_logon_gives_it_no_session() {
    let ws = || {
        vec![
            desktop("09:00:00", "bob", "0xb0b"),
            process("09:30:00", "0xb0b"),
            connect("10:00:00", "5985", &[]),
        ]
    };
    let at = |clock| one(run(ws(), vec![logon(clock, "adm", "0x51", &[])], vec![])).session;
    assert!(at("10:00:05").is_some());
    assert_eq!(at("10:04:00"), None);
}

const GUID: Field = ("TargetLogonGuid", "{6f7f6d3c-8c3b-7b7e-3d6c-0d3a5b0e9f11}");

/// A connection of a program on the lead, by its source port.
fn dialed(clock: &str, from_port: &str, to_port: &str) -> RawEvent {
    connect(clock, to_port, &[("SourcePort", from_port)])
}

/// Two desktops of Bob, and a process in the first.
fn two_desktops() -> Vec<RawEvent> {
    vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
        process("09:30:00", "0xb0b"),
    ]
}

#[test]
fn seconds_do_not_make_a_logon_exact() {
    // The program is certain, and only one session of Bob is open.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        process("09:30:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
    ];
    let e = one(run(ws, vec![logon("10:00:00", "bob", "0x51", &[])], vec![]));
    assert_eq!((e.session.is_some(), e.link), (true, Link::TimeOnly));
    let basis = "the lead's own record is from this session; 1 of 1 logons are tied to it only \
                 by time";
    assert!(e.basis.contains(basis), "{}", e.basis);
}

#[test]
fn a_ticket_seconds_from_a_program_can_be_of_another_session() {
    let mut ws = two_desktops();
    ws.push(connect("10:00:01", "5985", &[]));
    let e = |clock| {
        let asked = vec![ticket(clock, "bob", "FS02$", &[])];
        one(run(ws.clone(), vec![], asked))
    };
    let near = e("10:00:00");
    assert_eq!((near.session.is_some(), near.link), (true, Link::TimeOnly));
    let e = e("10:00:10");
    assert_eq!(e.session, None, "{e:#?}");
    assert!(
        e.basis.contains("2 sessions of that account"),
        "{}",
        e.basis
    );
    assert!(
        e.basis.contains("the lead's own record is from"),
        "{}",
        e.basis
    );
}

#[test]
fn an_edge_of_the_leads_own_records_stays_exact() {
    let mut ws = two_desktops();
    ws.push(connect("10:00:01", "5985", &[]));
    let e = one(run(ws, vec![], vec![]));
    assert_eq!((e.session.is_some(), e.link), (true, Link::Exact));
}

#[test]
fn a_shared_source_port_ties_a_logon_to_a_session() {
    let tied = |from: &str, ip_port: &str, clock: &str, more: &[Field]| {
        let mut ws = two_desktops();
        // No port that tells a method, as of a remote procedure call.
        let mut fields = vec![("SourcePort", from)];
        fields.extend(more);
        ws.push(connect("10:00:00", "49670", &fields));
        let fs = logon(clock, "bob", "0x51", &[("IpPort", ip_port)]);
        one(run(ws, vec![fs], vec![]))
    };
    let e = tied("50123", "50123", "10:01:00", &[]);
    assert_eq!((e.session.is_some(), e.link), (true, Link::Exact), "{e:#?}");
    assert!(e.basis.contains("same source port"), "{}", e.basis);
    assert!(records(&e).contains(&("WS01", 3)), "{e:#?}");
    for (from, ip_port, clock, more) in [
        ("50123", "50124", "10:00:00", &[][..]),
        ("50123", "50123", "10:01:01", &[]),
        ("0", "0", "10:00:00", &[]),
        ("-", "-", "10:00:00", &[]),
        ("", "", "10:00:00", &[]),
        (
            "50123",
            "50123",
            "10:00:00",
            &[("DestinationIp", "10.0.0.1")],
        ),
        ("50123", "50123", "10:00:00", &[("SourceIp", "10.0.0.6")]),
        ("50123", "50123", "10:00:00", &[("Initiated", "false")]),
    ] {
        let e = tied(from, ip_port, clock, more);
        assert_eq!(e.session, None, "{from} {ip_port} {clock} {more:?}: {e:#?}");
    }
}

#[test]
fn a_port_after_a_known_clock_difference() {
    let guid = ("LogonGuid", "{6f7f6d3c-8c3b-7b7e-3d6c-0d3a5b0e9f11}");
    let mut ws = two_desktops();
    ws.push(dialed("10:02:00", "50123", "49670"));
    let fs = logon("10:00:00", "bob", "0x51", &[("IpPort", "50123"), guid]);
    let dc = ticket("10:02:00", "bob", "FS02$", &[guid]);
    let e = one(run(ws, vec![fs], vec![dc]));
    assert_eq!((e.session.is_some(), e.link), (true, Link::Exact), "{e:#?}");
}

#[test]
fn a_recovered_record_ties_no_port() {
    let tied = |lead: bool, target: bool| {
        let mut ws = two_desktops();
        ws.push(dialed("10:00:00", "50123", "49670"));
        ws.last_mut().unwrap().recovered = lead;
        let mut fs = logon("10:00:01", "bob", "0x51", &[("IpPort", "50123")]);
        fs.recovered = target;
        one(run(ws, vec![fs], vec![])).session.is_some()
    };
    assert!(tied(false, false));
    assert!(!tied(true, false) && !tied(false, true));
}

#[test]
fn a_port_of_two_sessions_ties_nothing() {
    let mut ws = two_desktops();
    let mut other = process("09:30:00", "0xb0c");
    other.fields = {
        let fields = [
            ("SubjectUserSid", BOB),
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP.TEST"),
            ("SubjectLogonId", "0xb0c"),
            ("NewProcessId", "0x99"),
            ("NewProcessName", r"C:\Windows\System32\powershell.exe"),
        ];
        security(4688, "09:30:00", &fields, &[]).fields
    };
    ws.push(other);
    ws.push(dialed("10:00:00", "50123", "49670"));
    let again = [("SourcePort", "50123"), ("ProcessId", "153")];
    ws.push(connect("10:00:20", "49670", &again));
    let fs = logon("10:00:01", "bob", "0x51", &[("IpPort", "50123")]);
    let e = one(run(ws, vec![fs], vec![]));
    assert_eq!(e.session, None, "{e:#?}");
}

#[test]
fn credentials_near_a_logon_are_a_candidate_beside_the_owners_session() {
    // Bob used Adm's credentials, and Adm was there too.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:30:00", "adm", "0xad"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
    ];
    let e = |clock| {
        let fs = vec![logon(clock, "adm", "0x51", &[])];
        one(run(ws.clone(), fs, vec![]))
    };
    let near = e("10:00:05");
    assert!(near.session.unwrap().contains("/1/"));
    let basis = "1 other session of that account was open";
    assert_eq!(
        (near.link, near.basis.contains(basis)),
        (Link::TimeOnly, true)
    );
    let e = e("10:00:06");
    assert_eq!(e.session, None, "{e:#?}");
    assert!(e.basis.contains("fit equally well"), "{}", e.basis);
    assert_eq!(e.candidates, [LogonId(0xb0b), LogonId(0xad)]);
    // Eve used them too: those with a record are still first.
    let mut ws = ws;
    ws.push(desktop("08:00:00", "eve", "0xe"));
    ws.push(explicit("10:00:00", "FS02", "0xe", &[]));
    let fs = vec![logon("10:00:06", "adm", "0x51", &[])];
    let edges = run(ws, fs, vec![]);
    let e = edges.iter().find(|e| e.logons == 1).unwrap();
    let all = [0xb0b, 0xe, 0xad].map(LogonId);
    assert_eq!(e.candidates, all, "{edges:#?}");

    // A ticket beside Bob's connection can be of that or of Adm's session.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:30:00", "adm", "0xad"),
        explicit("10:00:00", "FS02", "0xb0b", &[GUID]),
    ];
    let fs = vec![logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)])];
    let dc = vec![ticket("10:00:30", "adm", "FS02$", &[])];
    let edges = run(ws, fs, dc);
    let e = edges.iter().find(|e| e.logons == 0).unwrap();
    assert_eq!(e.candidates, [all[0], all[2]]);
}

#[test]
fn a_logon_with_proof_is_an_edge_beside_those_without() {
    let guid = "{6f7f6d3c-8c3b-7b7e-3d6c-0d3a5b0e9f11}";
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "adm", "0xad"),
        desktop("09:00:00", "adm", "0xae"),
        explicit("10:00:00", "FS02", "0xb0b", &[("TargetLogonGuid", guid)]),
    ];
    let fs = vec![
        logon("10:00:01", "adm", "0x51", &[("LogonGuid", guid)]),
        logon("10:01:00", "adm", "0x52", &[]),
    ];
    let edges = run(ws, fs, vec![]);
    let shown: Vec<_> = edges
        .iter()
        .map(|e| (e.link, e.session.is_some()))
        .collect();
    assert_eq!(edges.len(), 2, "{edges:#?}");
    assert_eq!(shown[0], (Link::Exact, true));
    assert!(!shown[1].1, "{edges:#?}");
}

#[test]
fn a_logon_is_open_until_its_logoff_is_done() {
    let boot = at("System", 12, "10:00:05", &[]);
    let off = |id, clock| {
        security(
            id,
            clock,
            &[
                ("TargetUserName", "bob"),
                ("TargetDomainName", "CORP.TEST"),
                ("TargetLogonId", "0xb0b"),
            ],
            &[],
        )
    };
    let begun = || desktop("09:00:00", "bob", "0xb0b");
    // Its start is lost, but a process shows it.
    let earlier = || process("09:30:00", "0xb0b");
    let at = |mut ws: Vec<RawEvent>, clock| {
        ws.push(desktop("08:00:00", "eve", "0xe0e"));
        one(run(ws, vec![logon(clock, "bob", "0x51", &[])], vec![]))
    };
    for start in [&begun as &dyn Fn() -> RawEvent, &earlier] {
        let named = |ws, clock| {
            let e = at(ws, clock);
            let named = e.session.is_some() || e.logon.is_some();
            (named, e.basis.contains("during its logoff"))
        };
        let lone = || vec![start(), off(4647, "10:00:00")];
        assert_eq!(named(lone(), "09:59:59"), (true, false));
        assert_eq!(named(lone(), "10:00:30"), (true, true));
        assert_eq!(named(lone(), "10:00:31"), (false, false));
        let both = |done| vec![start(), off(4647, "10:00:00"), off(4634, done)];
        assert_eq!(named(both("10:00:02"), "10:00:02"), (true, true));
        assert_eq!(named(both("10:00:02"), "10:00:03"), (false, false));
        assert_eq!(named(both("10:01:00"), "10:00:50"), (true, true));
        assert_eq!(
            named(vec![start(), off(4634, "10:00:00")], "10:00:01"),
            (false, false)
        );
    }
    let same = vec![begun(), off(4647, "10:00:00"), off(4634, "10:00:00")];
    assert_eq!(at(same, "10:00:01").session, None);
    // Nor after a restart.
    for start in [begun(), earlier()] {
        let restarted = vec![start, off(4647, "10:00:00"), boot.clone()];
        let e = at(restarted, "10:00:10");
        assert_eq!((e.session, e.logon), (None, None));
    }
    // A record with the ID is of that session too.
    let used = explicit("10:00:10", "FS02", "0xb0b", &[]);
    let e = one(run(
        vec![begun(), off(4647, "10:00:00"), used],
        vec![],
        vec![],
    ));
    assert_eq!((e.session.is_some(), e.link), (true, Link::Exact));
    // Another that is open then counts too.
    let two = vec![
        begun(),
        off(4647, "10:00:00"),
        desktop("09:59:00", "bob", "0xb0c"),
    ];
    let e = at(two, "10:00:10");
    assert_eq!((e.session, e.link), (None, Link::Exact));
}

#[test]
fn a_connection_that_shows_no_session_is_not_proven_by_one_near_it() {
    let kernel = [
        ("ProcessId", "4"),
        ("Image", "System"),
        ("User", r"NT AUTHORITY\SYSTEM"),
    ];
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        explicit("10:00:00", "FS02", "0xb0b", &[GUID]),
        connect("10:04:00", "445", &kernel),
    ];
    let e = one(run(ws.clone(), vec![], vec![]));
    assert_eq!((e.session.is_some(), e.link), (true, Link::TimeOnly));
    // The logon is proven, whoever opened that connection.
    let fs = logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]);
    let e = one(run(ws, vec![fs], vec![]));
    assert_eq!((e.session.is_some(), e.link), (true, Link::Exact));
}

#[test]
fn a_program_that_can_be_of_another_session_leaves_none_named() {
    // Bob used Adm's credentials in one session; which of his two the program
    // ran in is not known.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
        connect("10:04:00", "5985", &[]),
    ];
    let e = one(run(ws, vec![], vec![]));
    assert_eq!(e.session, None, "{e:#?}");
}

#[test]
fn new_credentials_of_an_unknown_account_can_be_of_anyone() {
    // Only the logoff is left of Eve's logon, so which account it had for other
    // computers is lost.
    let off = |kind: &str| {
        let fields = [
            ("TargetUserName", "eve"),
            ("TargetDomainName", "CORP.TEST"),
            ("TargetLogonId", "0x9e"),
            ("LogonType", kind),
        ];
        security(4634, "11:00:00", &fields, &[])
    };
    let at = |kind, clock| {
        let ws = vec![desktop("09:00:00", "bob", "0xb0b"), off(kind)];
        one(run(ws, vec![], vec![ticket(clock, "bob", "FS02$", &[])]))
    };
    assert!(at("2", "10:00:00").session.is_some());
    let e = at("9", "10:00:00");
    assert_eq!(e.session, None);
    let basis = "logon 0x9e had new credentials (logon type 9) for an account that is not in \
                 the log";
    assert!(e.basis.contains(basis), "{}", e.basis);
    assert!(at("9", "11:00:01").session.is_some());
}

#[test]
fn a_client_programs_record_takes_nothing_from_a_logon_that_is_proven() {
    // The record of the Remote Desktop client names no session, and Bob has
    // two.
    let asked = by(at(RDP_CLIENT, 1024, "10:00:01", &[("Value", "FS02")]), BOB);
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        desktop("09:00:00", "bob", "0xb0c"),
        explicit("10:00:00", "FS02", "0xb0b", &[GUID]),
        asked,
    ];
    let more = [("LogonGuid", GUID.1), ("LogonType", "10")];
    let e = one(run(
        ws,
        vec![logon("10:00:02", "adm", "0x51", &more)],
        vec![],
    ));
    assert_eq!((e.session.is_some(), e.link), (true, Link::Exact), "{e:#?}");
    let basis = "1 of 1 records of client programs are tied to it only by time";
    assert!(e.basis.contains(basis), "{}", e.basis);
}

#[test]
fn later_logons_of_a_row_are_of_the_only_session_known() {
    // Nobody else is known who could have used Adm's credentials.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
    ];
    let fs = vec![
        logon("10:04:00", "adm", "0x51", &[]),
        logon("10:08:00", "adm", "0x52", &[]),
    ];
    let e = one(run(ws, fs, vec![]));
    assert_eq!((e.session.is_some(), e.logons), (true, 2));
    assert_eq!(e.link, Link::TimeOnly);
}

#[test]
fn a_logon_of_an_unknown_account_does_not_part_one_connection() {
    let lost = [
        ("TargetUserName", "eve"),
        ("TargetDomainName", "CORP.TEST"),
        ("TargetLogonId", "0x9e"),
        ("LogonType", "9"),
    ];
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        process("09:30:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
        security(4634, "11:00:00", &lost, &[]),
    ];
    let e = one(run(ws, vec![logon("10:00:01", "adm", "0x51", &[])], vec![]));
    assert_eq!((e.logons, e.session), (1, None));
}

#[test]
fn a_port_tells_which_of_two_sessions_used_the_credentials() {
    let mut ws = two_desktops();
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    ws.push(explicit("10:00:00", "FS02", "0xb0c", &[GUID]));
    ws.push(dialed("10:00:01", "50123", "49670"));
    let more = [("LogonGuid", GUID.1), ("IpPort", "50123")];
    let e = one(run(
        ws,
        vec![logon("10:00:02", "adm", "0x51", &more)],
        vec![],
    ));
    assert_eq!(e.link, Link::Exact);
    assert!(e.session.unwrap().contains("/1/"));
}

#[test]
fn a_port_that_another_session_used_minutes_away_ties_nothing() {
    // With clocks that differ, either can be this one.
    let edge = |other: &str| {
        let mut ws = two_desktops();
        let more = [("NewProcessId", "0x99"), ("SubjectLogonId", "0xb0c")];
        let base = [
            ("SubjectUserSid", BOB),
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP.TEST"),
            ("NewProcessName", r"C:\Windows\System32\powershell.exe"),
        ];
        ws.push(security(4688, "09:30:00", &base, &more));
        ws.push(dialed("10:00:00", "50123", "49670"));
        let again = [("SourcePort", "50123"), ("ProcessId", "153")];
        ws.push(connect(other, "49670", &again));
        let fs = logon("10:00:30", "bob", "0x51", &[("IpPort", "50123")]);
        one(run(ws, vec![fs], vec![]))
    };
    assert_eq!(edge("10:10:31").link, Link::Exact);
    for other in ["10:10:30", "09:50:30"] {
        let e = edge(other);
        assert_eq!(e.session, None, "{other}: {e:#?}");
    }
}

const RDP_SERVER: &str = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
const SSH: &str = "OpenSSH/Operational";
const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";

/// A service that started as `id`, and its connection to FS02.
fn service(user: &str, id: &str, port: &str) -> Vec<RawEvent> {
    let fields = [
        ("SubjectUserName", "WS01$"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", id),
        ("NewProcessId", "0x300"),
        ("NewProcessName", SVCHOST),
    ];
    let more = [
        ("ProcessId", "768"),
        ("Image", SVCHOST),
        ("User", user),
        ("SourcePort", "50300"),
    ];
    let (domain, name) = user.split_once('\\').unwrap();
    let own = [
        ("LogonType", "5"),
        ("IpAddress", "-"),
        ("TargetDomainName", domain),
    ];
    vec![
        logon("00:00:10", name, id, &own),
        security(4688, "00:00:12", &fields, &[]),
        connect("10:00:00", port, &more),
    ]
}

#[test]
fn what_a_service_opens_is_of_no_session() {
    // The last is what a German Windows calls SYSTEM.
    for (user, id) in [
        (r"NT AUTHORITY\NETWORK SERVICE", "0x3e4"),
        (r"NT AUTHORITY\LOCAL SERVICE", "0x3e5"),
        (r"NT AUTHORITY\SYSTEM", "0x3e7"),
        (r"NT-AUTORIT\u{c4}T\SYSTEM", "0x3e7"),
    ] {
        let user = user.replace(r"\u{c4}", "\u{c4}");
        let fs = || vec![logon("10:00:01", "bob", "0x51", &[("IpPort", "50300")])];
        let mut ws = service(&user, id, "135");
        let e = one(run(ws.clone(), vec![], vec![]));
        assert_eq!((&e.session, e.logon), (&None, None), "{user}: {e:#?}");
        assert!(e.basis.contains("svchost.exe"), "{}", e.basis);
        assert!(e.basis.contains("can act for any user"), "{}", e.basis);

        // The one desktop of Bob is the only one, by time.
        ws.push(desktop("09:00:00", "bob", "0xb0b"));
        let e = one(run(ws.clone(), fs(), vec![]));
        assert_eq!(e.link, Link::TimeOnly, "{user}: {e:#?}");
        assert!(e.session.unwrap().contains("/3/"), "{user}");
        ws.push(desktop("09:00:00", "bob", "0xb0c"));
        let e = one(run(ws, fs(), vec![]));
        assert_eq!(e.session, None, "{user}: {e:#?}");
        assert_eq!(e.candidates, [LogonId(0xb0b), LogonId(0xb0c)]);
    }
}

#[test]
fn credentials_that_a_service_used_are_of_its_session() {
    let system = [
        ("SubjectUserSid", "S-1-5-18"),
        ("SubjectUserName", "WS01$"),
        ("ProcessName", SVCHOST),
        GUID,
    ];
    let mut ws = service(r"NT AUTHORITY\SYSTEM", "0x3e7", "1");
    ws.push(desktop("09:00:00", "adm", "0xad"));
    ws.push(explicit("10:00:00", "FS02", "0x3e7", &system));
    let fs = logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]);
    // Adm's own desktop is no answer for the logon after it either.
    let desktop = on_desktop("10:00:03", "adm", "0x52");
    let all = [vec![], vec![fs.clone()], vec![fs, desktop]];
    for (fs, link) in all
        .into_iter()
        .zip([Link::Exact, Link::Exact, Link::TimeOnly])
    {
        let e = one(run(ws.clone(), fs, vec![]));
        assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
        assert_eq!(e.link, link, "{e:#?}");
        let by = r"credentials given by svchost.exe as CORP.TEST\WS01$, logon 0x3e7";
        assert!(e.basis.contains(by), "{}", e.basis);
    }
    // Without its start, and beside Adm's desktop by time only.
    ws.remove(0);
    let e = one(run(ws.clone(), vec![], vec![]));
    assert_eq!((e.logon, e.link), (Some(LogonId(0x3e7)), Link::Exact));
    let near = vec![logon("10:00:01", "adm", "0x51", &[])];
    let e = one(run(ws, near, vec![]));
    assert_eq!((e.logon, e.link), (Some(LogonId(0x3e7)), Link::TimeOnly));
    assert!(e.basis.contains("1 other session of"), "{}", e.basis);
}

#[test]
fn the_logons_that_an_edge_can_be_of_are_listed() {
    let lost = [
        ("TargetUserName", "eve"),
        ("TargetDomainName", "CORP.TEST"),
        ("TargetLogonId", "0x9e"),
        ("LogonType", "9"),
    ];
    let asked = || vec![ticket("10:00:00", "bob", "FS02$", &[])];
    let mut ws = vec![
        desktop("09:20:00", "bob", "0xb0c"),
        desktop("09:10:00", "bob", "0xb0b"),
        desktop("09:15:00", "eve", "0xe0e"),
    ];
    let e = one(run(ws.clone(), vec![], asked()));
    assert_eq!((&e.session, e.logon), (&None, None));
    // The latest first.
    assert_eq!(e.candidates, [LogonId(0xb0c), LogonId(0xb0b)]);
    assert_eq!(e.candidates_more, 0);
    let basis = "2 sessions of that account were open on the lead, and which one cannot be told: \
                 logon 0xb0c (type 2, from 2026-03-11T09:20:00.0000000Z), \
                 logon 0xb0b (type 2, from 2026-03-11T09:10:00.0000000Z)";
    assert!(e.basis.contains(basis), "{}", e.basis);

    ws.push(security(4634, "11:00:00", &lost, &[]));
    let e = one(run(ws, vec![], asked()));
    assert_eq!(
        e.candidates,
        [LogonId(0xb0c), LogonId(0xb0b), LogonId(0x9e)]
    );
    let basis = "logon 0x9e (type 9, its start and its account on other computers are not in the \
                 log)";
    assert!(e.basis.contains(basis), "{}", e.basis);

    // With one session it is that one or the other, and named neither.
    let ws = vec![
        desktop("09:10:00", "bob", "0xb0b"),
        security(4634, "11:00:00", &lost, &[]),
    ];
    let e = one(run(ws, vec![], asked()));
    assert_eq!(e.candidates, [LogonId(0xb0b), LogonId(0x9e)], "{e:#?}");
}

/// Bob's desktops from nine o'clock on, one a second.
fn many_desktops(count: usize) -> Vec<RawEvent> {
    let one = |n: usize| {
        let clock = format!("09:00:{n:02}");
        desktop(&clock, "bob", &format!("{:#x}", 0xb00 + n))
    };
    (0..count).map(one).collect()
}

#[test]
fn the_latest_candidates_are_listed_and_all_counted() {
    let asked = |clock| ticket(clock, "bob", "FS02$", &[]);
    let e = one(run(many_desktops(40), vec![], vec![asked("10:00:00")]));
    let latest: Vec<LogonId> = (8..40).rev().map(|n| LogonId(0xb00 + n)).collect();
    assert_eq!((&e.candidates, e.candidates_more), (&latest, 8));
    assert!(e.basis.contains("40 sessions of that account"));
    assert!(e.basis.contains("logon 0xb20 (type 2"), "{}", e.basis);
    assert!(e.basis.ends_with("and 32 more"), "{}", e.basis);

    // One ends and one starts between two tickets: 41 could have asked for
    // the first or the second.
    let own = [("TargetUserName", "bob"), ("TargetLogonId", "0xb05")];
    let mut ws = many_desktops(40);
    ws.push(security(4634, "10:00:30", &own, &[]));
    ws.push(desktop("10:00:40", "bob", "0xbff"));
    // Bob reaches the lead from elsewhere: that connects to nothing by itself.
    let from = [("IpAddress", "10.0.0.7")];
    ws.push(logon("09:30:00", "bob", "0xbfe", &from));
    let dc = vec![asked("10:00:00"), asked("10:01:00")];
    let e = one(run(ws, vec![], dc));
    assert_eq!((&e.candidates, e.candidates_more), (&latest, 9), "{e:#?}");
}

#[test]
fn a_candidate_with_its_own_record_comes_first() {
    let mut ws = many_desktops(40);
    ws.push(process("09:30:00", "0xb01"));
    ws.push(connect("10:00:00", "5985", &[]));
    let edge = |clock| {
        one(run(
            ws.clone(),
            vec![logon(clock, "bob", "0x51", &[])],
            vec![],
        ))
    };
    let e = edge("10:00:20");
    assert_eq!((e.candidates.len(), e.candidates_more), (32, 8), "{e:#?}");
    assert_eq!(e.candidates[..2], [LogonId(0xb01), LogonId(0xb27)]);
    let basis = "this connection; 39 other sessions of that account were open";
    assert!(edge("10:00:01").basis.contains(basis));
}

/// The two halves of Bob's desktop: 0xa1 is elevated, 0xa2 is not.
fn elevated_desktop() -> Vec<RawEvent> {
    let half = |id, other, token| {
        let more = [
            ("LogonType", "2"),
            ("IpAddress", "127.0.0.1"),
            ("TargetLinkedLogonId", other),
            ("ElevatedToken", token),
        ];
        logon("09:00:00", "bob", id, &more)
    };
    vec![
        half("0xa1", "0xa2", "%%1842"),
        half("0xa2", "0xa1", "%%1843"),
    ]
}

#[test]
fn the_halves_of_an_elevated_logon_are_one_candidate() {
    // A record of the lesser half, and a logon near it or not.
    let of = |half: &str, more: &[RawEvent], clock: &str| {
        let mut ws = elevated_desktop();
        ws.push(process("09:30:00", half));
        ws.push(connect("10:00:00", "5985", &[]));
        ws.extend(more.iter().cloned());
        one(run(ws, vec![logon(clock, "bob", "0x51", &[])], vec![]))
    };
    for clock in ["10:00:01", "10:00:20"] {
        for (half, session) in [("0xa1", "/1/"), ("0xa2", "/2/")] {
            let e = of(half, &[], clock);
            assert!(e.session.as_ref().unwrap().contains(session), "{e:#?}");
            assert_eq!(e.link, Link::TimeOnly);
            assert!(e.basis.contains("the other half"), "{}", e.basis);
        }
    }
    let with = |more: &[RawEvent], clock: &str| of("0xa2", more, clock);
    let other = [desktop("08:00:00", "bob", "0xb0b")];
    let e = with(&other, "10:00:01");
    assert!(e.session.as_ref().unwrap().contains("/3/"), "{e:#?}");
    assert!(e.basis.contains("; 1 other session of"), "{}", e.basis);
    let e = with(&other, "10:00:20");
    assert_eq!(e.candidates, [LogonId(0xa2), LogonId(0xb0b)], "{e:#?}");

    // Remote Desktop, by its port from the lesser half, after a ticket.
    let mut ws = elevated_desktop();
    ws.push(process("09:30:00", "0xa2"));
    ws.push(connect("10:00:00", "3389", &[("SourcePort", "50123")]));
    let fields = [("ConnType", "TCP"), ("ClientIP", "10.0.0.5:50123")];
    let fs = vec![
        at(RDP_SERVER, 131, "10:00:00", &fields),
        on_desktop("10:00:03", "bob", "0x52"),
    ];
    let asked = vec![ticket("09:59:59", "bob", "FS02$", &[])];
    let e = one(run(ws, fs, asked));
    assert!(e.session.as_ref().unwrap().contains("/2/"), "{e:#?}");
    assert!(e.basis.contains("the other half"), "{}", e.basis);

    // Without a record it is the elevated half, or the other.
    let dc = vec![ticket("10:00:00", "bob", "FS02$", &[])];
    let e = one(run(elevated_desktop(), vec![], dc));
    assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
    let basis = "the other half of its elevated logon (0xa2) fits as well";
    assert!(e.basis.contains(basis), "{}", e.basis);
}

#[test]
fn credentials_that_both_halves_used_are_of_their_logon() {
    let mut ws = elevated_desktop();
    ws.push(security(
        4672,
        "09:00:00",
        &[("SubjectLogonId", "0xa1")],
        &[],
    ));
    // The elevated one is named, whichever was logged first.
    for elevated in ["/1/", "/2/"] {
        let own = [GUID, ("TargetUserName", "bob")];
        let used = ["0xa1", "0xa2"].map(|id| explicit("10:00:00", "FS02", id, &own));
        let all = [ws.clone(), used.to_vec()].concat();
        let fs = vec![logon("10:00:01", "bob", "0x51", &[("LogonGuid", GUID.1)])];
        let e = one(run(all.clone(), fs.clone(), vec![]));
        assert!(e.session.as_ref().unwrap().contains(elevated), "{e:#?}");
        assert_eq!(e.link, Link::TimeOnly);
        assert!(e.basis.contains("both halves"), "{}", e.basis);
        // A ticket near it says no more of the halves.
        let dc = vec![ticket("10:00:00", "bob", "FS02$", &[])];
        let e = one(run(all, fs, dc));
        assert!(e.session.as_ref().unwrap().contains(elevated), "{e:#?}");
        assert!(!e.basis.contains("the other half"), "{}", e.basis);
        ws.swap(0, 1);
    }
}

#[test]
fn a_program_is_joined_to_credentials_of_the_other_half() {
    // Only the user of the program is known, so it is of the elevated half.
    let mut ws = elevated_desktop();
    ws.push(explicit("10:00:00", "FS02", "0xa2", &[GUID]));
    let fields = [("Value", "FS02")];
    ws.push(by(at(RDP_CLIENT, 1024, "10:00:00", &fields), BOB));
    // Somebody else connects with other credentials.
    ws.push(desktop("09:10:00", "eve", "0xe"));
    let other = "{22222222-2222-2222-2222-222222222222}";
    let svc = [("TargetUserName", "svc"), ("LogonGuid", other)];
    ws.push(explicit("10:00:00", "FS02", "0xe", &svc));
    let fs = vec![
        logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
        logon("10:00:01", "svc", "0x52", &[("LogonGuid", other)]),
    ];
    let edges = run(ws, fs, vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    let e = edges.iter().find(|e| e.account.ends_with("adm")).unwrap();
    assert!(e.session.as_ref().unwrap().contains("/2/"), "{e:#?}");
    assert_eq!(e.link, Link::Exact);
}

#[test]
fn a_named_edge_lists_no_candidates() {
    let ws = vec![desktop("09:00:00", "bob", "0xb0b")];
    let e = one(run(
        ws,
        vec![],
        vec![ticket("10:00:00", "bob", "FS02$", &[])],
    ));
    assert!(e.session.is_some() && e.candidates.is_empty());
}

/// Adm's desktop on FS02, from the lead.
fn on_desktop(clock: &str, user: &str, id: &str) -> RawEvent {
    logon(clock, user, id, &[("LogonType", "10"), ("IpPort", "0")])
}

#[test]
fn a_desktop_is_of_the_session_of_the_network_logon_before_it() {
    let at = |desktop: &str, more: &[RawEvent]| {
        let mut ws = two_desktops();
        ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
        // Adm is at the lead too, twice.
        ws.push(self::desktop("09:00:00", "adm", "0xad"));
        ws.push(self::desktop("09:00:00", "adm", "0xae"));
        ws.extend(more.iter().cloned());
        let fs = vec![
            logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
            on_desktop(desktop, "adm", "0x52"),
        ];
        run(ws, fs, vec![])
    };
    for clock in ["10:00:03", "10:00:31"] {
        let e = one(at(clock, &[]));
        assert_eq!((e.logons, e.link), (2, Link::TimeOnly), "{e:#?}");
        assert!(e.session.unwrap().contains("/1/"));
        assert!(
            e.basis.contains("Remote Desktop logs on twice"),
            "{}",
            e.basis
        );
    }
    assert_eq!(at("10:00:32", &[]).len(), 2);
    assert_eq!(at("10:00:00", &[]).len(), 2);
}

#[test]
fn a_desktop_that_is_taken_up_again_is_one_edge() {
    let again = |more: &[Field]| {
        let more = [more, &[("LogonType", "7"), ("IpPort", "0")]].concat();
        logon("10:00:03", "adm", "0x52", &more)
    };
    let edges = |ws: Vec<RawEvent>, second| {
        let fs = vec![
            logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
            second,
        ];
        run(ws, fs, vec![])
    };
    let mut ws = two_desktops();
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    ws.push(desktop("09:00:00", "adm", "0xad"));
    let e = one(edges(ws.clone(), again(&[])));
    assert_eq!((e.logons, e.link), (2, Link::TimeOnly), "{e:#?}");
    assert!(e.session.unwrap().contains("/1/"));
    assert_eq!(e.methods, [Method::Rdp].into());
    // Somebody at the desktop of FS02 itself unlocks it.
    let local = [("IpAddress", "127.0.0.1")];
    let e = one(edges(ws, again(&local)));
    assert_eq!(e.logons, 1, "{e:#?}");

    // By the port in RdpCoreTS 131, without a network logon.
    let mut ws = two_desktops();
    ws.push(desktop("09:00:00", "adm", "0xad"));
    ws.push(dialed("10:00:00", "50123", "3389"));
    let fields = [("ConnType", "TCP"), ("ClientIP", "10.0.0.5:50123")];
    let fs = vec![at(RDP_SERVER, 131, "10:00:00", &fields), again(&[])];
    let e = one(run(ws, fs, vec![]));
    assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
}

#[test]
fn a_share_is_not_the_first_half_of_a_desktop() {
    let edges = |service| {
        let mut ws = two_desktops();
        ws.push(explicit(
            "10:00:00",
            "FS02",
            "0xb0b",
            &[GUID, ("TargetInfo", service)],
        ));
        let fs = vec![
            logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
            on_desktop("10:00:20", "adm", "0x52"),
        ];
        run(ws, fs, vec![])
    };
    let e = one(edges("TERMSRV/FS02"));
    assert_eq!((e.logons, e.session.is_some()), (2, true));
    // What it ran on FS02 shows the same.
    let mut ws = two_desktops();
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    let by_wmi = [
        ("SubjectLogonId", "0x51"),
        ("NewProcessId", "0x99"),
        ("NewProcessName", r"C:\Windows\System32\cmd.exe"),
        (
            "ParentProcessName",
            r"C:\Windows\System32\wbem\WmiPrvSE.exe",
        ),
    ];
    let accepted = "Accepted password for adm from 10.0.0.5 port 50700 ssh2";
    for by in [
        security(4688, "10:00:02", &by_wmi, &[]),
        at(
            SSH,
            4,
            "10:00:01",
            &[("process", "sshd"), ("payload", accepted)],
        ),
    ] {
        let fs = vec![
            logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
            by,
            on_desktop("10:00:20", "adm", "0x52"),
        ];
        let edges = run(ws.clone(), fs, vec![]);
        let of_desktop = edges.iter().find(|e| e.last == time("10:00:20")).unwrap();
        assert_eq!((&of_desktop.session, of_desktop.logons), (&None, 1));
    }
    for service in ["cifs/FS02", "WSMAN/FS02"] {
        let edges = edges(service);
        let of_desktop = edges.iter().find(|e| e.last == time("10:00:20")).unwrap();
        assert_eq!((&of_desktop.session, of_desktop.logons), (&None, 1));
    }
}

#[test]
fn a_logon_from_the_port_of_another_connection_is_not_of_the_record() {
    let kernel = [
        ("SourcePort", "50999"),
        ("ProcessId", "4"),
        ("User", r"NT AUTHORITY\SYSTEM"),
    ];
    let edge = |from: &str| {
        let mut ws = two_desktops();
        // A program that asks the endpoint mapper all the time.
        ws.push(dialed("10:00:00", "50123", "135"));
        ws.push(connect("10:00:01", "445", &kernel));
        one(run(
            ws,
            vec![logon("10:00:01", "bob", "0x51", &[("IpPort", from)])],
            vec![],
        ))
    };
    assert!(edge("0").session.is_some());
    let e = edge("50999");
    assert_eq!((&e.session, e.candidates.len()), (&None, 2), "{e:#?}");

    // The kernel got the same port minutes later: that is another connection.
    for port in ["50999", "50123"] {
        let mut ws = two_desktops();
        ws.push(dialed("10:00:00", port, "5985"));
        ws.push(connect("10:05:00", "445", &kernel));
        let from = [("IpPort", "50999")];
        let fs = vec![logon("10:00:01", "bob", "0x51", &from)];
        let edges = run(ws, fs, vec![]);
        let e = edges.iter().find(|e| e.logons == 1).unwrap();
        assert!(e.session.is_some(), "{edges:#?}");
    }
}

/// A web shell's logon and process, 0x5e1 and 0x384.
const POOL: &str = r"IIS APPPOOL\Shop";
const POOL_SID: &str = "S-1-5-82-1-2-3-4-5";
const SHELL: &str = r"C:\inetpub\nc.exe";
const OF_SHELL: &str = r"made by nc.exe as IIS APPPOOL\Shop, logon 0x5e1";

fn web_shell() -> Vec<RawEvent> {
    let own = [
        ("LogonType", "5"),
        ("IpAddress", "-"),
        ("TargetDomainName", "IIS APPPOOL"),
        ("TargetUserSid", POOL_SID),
    ];
    let fields = [
        ("SubjectUserSid", "S-1-5-18"),
        ("SubjectUserName", "WS01$"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", "0x3e7"),
        ("TargetUserSid", POOL_SID),
        ("TargetUserName", "Shop"),
        ("TargetDomainName", "IIS APPPOOL"),
        ("TargetLogonId", "0x5e1"),
        ("NewProcessId", "0x384"),
        ("NewProcessName", SHELL),
    ];
    vec![
        logon("00:00:10", "Shop", "0x5e1", &own),
        security(4688, "00:00:12", &fields, &[]),
    ]
}

/// What the web shell opens from port 50300.
fn by_shell(clock: &str, port: &str) -> RawEvent {
    let more = [
        ("ProcessId", "900"),
        ("Image", SHELL),
        ("User", POOL),
        ("SourcePort", "50300"),
    ];
    connect(clock, port, &more)
}

/// The lead's computer account at FS02.
fn computers(clock: &str, id: &str, port: &str) -> RawEvent {
    logon(clock, "WS01$", id, &[("IpPort", port)])
}

/// Two services gave credentials for one account at one target.
#[test]
fn a_connection_is_not_put_with_the_credentials_of_another_service() {
    let sid = "S-1-5-80-1-2-3-4-5";
    let own = [
        ("LogonType", "5"),
        ("IpAddress", "-"),
        ("TargetDomainName", "NT SERVICE"),
        ("TargetUserSid", sid),
    ];
    let of_sql = [
        ("SubjectUserSid", sid),
        ("SubjectUserName", "MSSQL"),
        ("SubjectDomainName", "NT SERVICE"),
        ("SubjectLogonId", "0x5e2"),
        ("NewProcessId", "0x4d"),
        ("NewProcessName", r"C:\sql\sqlservr.exe"),
    ];
    let of_shop = [
        ("SubjectUserSid", POOL_SID),
        ("SubjectUserName", "Shop"),
        ("SubjectDomainName", "IIS APPPOOL"),
    ];
    let from_sql = [
        ("User", r"NT SERVICE\MSSQL"),
        ("ProcessId", "77"),
        ("Image", r"C:\sql\sqlservr.exe"),
    ];
    let mut ws = web_shell();
    ws.extend([
        logon("00:00:11", "MSSQL", "0x5e2", &own),
        security(4688, "00:00:13", &of_sql, &[]),
        explicit("10:00:00", "FS02", "0x5e1", &of_shop),
        by_shell("10:00:01", "5985"),
        // Nearer in time to what the other did.
        connect("10:01:30", "5985", &from_sql),
        explicit("10:04:00", "FS02", "0x5e2", &of_sql[..3]),
    ]);
    let edges = run(ws, vec![], vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    for (e, start) in edges.iter().zip(["/1/", "/2/"]) {
        assert!(e.session.as_ref().unwrap().contains(start), "{edges:#?}");
        assert_eq!(e.link, Link::Exact);
        let both = e.basis.contains("Shop, logon 0x5e1") && e.basis.contains("MSSQL, logon 0x5e2");
        assert!(!both, "{edges:#?}");
    }
}

/// SYSTEM logs on all day, also seconds after somebody opened a desktop.
#[test]
fn a_logon_of_the_computer_is_not_that_of_a_desktop_near_it() {
    let fields = [("ClientIP", "10.0.0.5:50300")];
    // The first is near enough in time, the second only for a desktop.
    let of_system = ["10:00:03", "10:00:20"].map(|clock| computers(clock, "0x900", ""));
    let mut ws = web_shell();
    ws.push(by_shell("10:00:00", "3389"));
    let by_user = vec![
        logon("09:00:00", "bob", "0xb0b", &[("LogonType", "2")]),
        process("09:00:01", "0xb0b"),
        connect("10:00:00", "3389", &[("SourcePort", "50300")]),
    ];
    let both = [&ws, &by_user].map(|ws| of_system.clone().map(|e| (ws, e)));
    for (ws, e) in both.into_iter().flatten() {
        let fs = vec![at(RDP_SERVER, 131, "10:00:00", &fields), e];
        let edges = run(ws.clone(), fs, vec![]);
        let of_computer = edges.iter().filter(|e| e.logons > 0);
        let [e] = of_computer.collect::<Vec<_>>()[..] else {
            panic!("{edges:#?}")
        };
        assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
        assert!(e.routine.is_some(), "{e:#?}");
        assert_eq!(edges.len(), 2, "{edges:#?}");
    }
}

#[test]
fn a_virtual_account_proves_its_own_session() {
    let names = [
        (r"NT SERVICE\MSSQLSERVER", "S-1-5-80-1-2-3-4-5"),
        (POOL, POOL_SID),
        // As Windows in another language calls them.
        (r"NT-DIENST\Spool", "S-1-5-80-9-2-3-4-5"),
    ];
    for (user, sid) in names {
        let (domain, name) = user.split_once('\\').unwrap();
        let own = [
            ("LogonType", "5"),
            ("IpAddress", "-"),
            ("TargetDomainName", domain),
            ("TargetUserSid", sid),
        ];
        let subject = [
            ("SubjectUserSid", sid),
            ("SubjectUserName", name),
            ("SubjectDomainName", domain),
        ];
        let start = logon("00:00:10", name, "0x5e1", &own);
        let connected = connect("10:00:00", "5985", &[("User", user)]);
        let asked = by(at(RDP_CLIENT, 1024, "10:00:00", &[("Value", "FS02")]), sid);
        let used = explicit("10:00:00", "FS02", "0x5e1", &subject);
        // No process record: by its account and the time, but for the 4648.
        for (e, link) in [
            (&connected, Link::TimeOnly),
            (&asked, Link::TimeOnly),
            (&used, Link::Exact),
        ] {
            let e = one(run(vec![start.clone(), e.clone()], vec![], vec![]));
            assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
            assert_eq!(e.link, link, "{e:#?}");
            assert!(e.basis.contains(&format!("as {user}")), "{}", e.basis);
        }
        let e = one(run(vec![used], vec![], vec![]));
        assert_eq!((e.logon, e.link), (Some(LogonId(0x5e1)), Link::Exact));
        // Nothing shows its logon.
        for e in [connected, asked] {
            let e = one(run(vec![e], vec![], vec![]));
            assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
            assert!(e.basis.contains("a logon that is not known"), "{}", e.basis);
        }
    }
}

#[test]
fn a_web_shell_that_connects_as_itself_is_named() {
    let ws = |port: &str| [web_shell(), vec![by_shell("10:00:00", port)]].concat();
    let is_shells = |e: &Edge| e.session.as_ref().is_some_and(|id| id.contains("/1/"));
    let e = one(run(ws("5985"), vec![], vec![]));
    assert!(is_shells(&e) && e.link == Link::Exact, "{e:#?}");
    assert_eq!((e.account.as_str(), e.routine), (POOL, None));
    assert!(e.basis.contains(OF_SHELL), "{}", e.basis);

    // By its port, also one that tells no method. A logon of SYSTEM's beside it
    // is another connection, and stays hidden.
    for port in ["5985", "49670"] {
        let fs = vec![
            computers("10:00:01", "0x51", "50300"),
            computers("10:00:03", "0x52", "50999"),
        ];
        let edges = run(ws(port), fs, vec![]);
        let (shown, hidden): (Vec<_>, Vec<_>) =
            edges.into_iter().partition(|e| e.routine.is_none());
        let e = one(shown);
        assert!(is_shells(&e) && e.link == Link::Exact, "{e:#?}");
        assert_eq!((e.logons, e.state), (1, EdgeState::LoggedOn));
        assert!(e.basis.contains(OF_SHELL), "{}", e.basis);
        assert_eq!(one(hidden).session, None);
    }

    // By time, which cannot tell it from SYSTEM's.
    let fs = vec![
        computers("09:58:00", "0x50", ""),
        computers("10:00:01", "0x51", ""),
    ];
    let edges = run(ws("5985"), fs, vec![]);
    let e = one(edges.into_iter().filter(|e| e.routine.is_none()).collect());
    assert!(is_shells(&e), "{e:#?}");
    assert_eq!((e.logons, e.link), (1, Link::TimeOnly), "{e:#?}");
    let basis = "SYSTEM and every service use the computer's account too";
    assert!(e.basis.contains(basis), "{}", e.basis);
    // One that is minutes away tells nothing.
    let fs = vec![computers("09:58:00", "0x50", "")];
    let edges = run(ws("5985"), fs, vec![]);
    let e = one(edges.into_iter().filter(|e| e.routine.is_none()).collect());
    assert!(is_shells(&e) && e.link == Link::Exact, "{e:#?}");
    assert_eq!(e.logons, 0);
}

#[test]
fn a_service_that_acts_for_a_user_has_no_session() {
    for port in ["135", "5985", "49670"] {
        for from in ["50300", ""] {
            if (port, from) == ("49670", "") {
                continue; // Nothing ties it.
            }
            let mut ws = web_shell();
            ws.push(by_shell("10:00:00", port));
            let fs = || vec![logon("10:00:01", "bob", "0x51", &[("IpPort", from)])];
            let e = one(run(ws.clone(), fs(), vec![]));
            assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
            assert!(e.account.ends_with("bob"), "{e:#?}");
            assert!(e.basis.contains(OF_SHELL), "{}", e.basis);
            assert!(e.basis.contains("can act for any user"), "{}", e.basis);
            // Bob's desktop is the only one of his, which proves nothing.
            ws.push(desktop("09:00:00", "bob", "0xb0b"));
            is_of_shell_or(&one(run(ws, fs(), vec![])), 0xb0b);
        }
    }
    // One of two users can be the one: the connection is shown, with its doubt.
    let mut ws = web_shell();
    ws.push(by_shell("10:00:00", "5985"));
    let fs = vec![
        logon("10:00:01", "bob", "0x51", &[]),
        logon("10:00:01", "eve", "0x52", &[]),
    ];
    let edges = run(ws.clone(), fs, vec![]);
    assert_eq!(edges.len(), 3, "{edges:#?}");
    let e = edges.iter().find(|e| e.logons == 0).unwrap();
    assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
    assert_eq!(e.candidates, [LogonId(0x5e1)]);
    assert!(e.basis.contains("can have acted for"), "{}", e.basis);
    // A logon that is proven to be of a session is not the service's.
    ws.push(desktop("09:00:00", "bob", "0xb0b"));
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    let fs = vec![logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)])];
    let edges = run(ws, fs, vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    for (e, session) in edges.iter().zip(["/1/", "/3/"]) {
        assert!(e.session.as_ref().unwrap().contains(session), "{e:#?}");
        assert_eq!(e.link, Link::Exact);
    }
}

/// The edge names no session, and says why: the web shell can have acted for
/// the user whose desktop is `other`.
#[track_caller]
fn is_of_shell_or(e: &Edge, other: u64) {
    assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
    assert_eq!(e.candidates, [LogonId(0x5e1), LogonId(other)], "{e:#?}");
    let why = format!(
        "no session: a service that can have acted for {}",
        e.account
    );
    assert!(e.basis.contains(&why), "{}", e.basis);
    assert!(e.basis.contains(OF_SHELL), "{}", e.basis);
}

#[test]
fn what_a_service_made_for_a_user_is_not_that_users_desktop() {
    let shell = |port| {
        let mut ws = web_shell();
        ws.push(desktop("09:00:00", "bob", "0xb0b"));
        ws.push(by_shell("10:00:00", port));
        ws
    };
    // Only a ticket, of a target that was not collected.
    let asked = vec![ticket("10:00:00", "bob", "FS07$", &[])];
    let mut ws = shell("5985");
    ws[3] = connect(
        "10:00:00",
        "5985",
        &[
            ("ProcessId", "900"),
            ("Image", SHELL),
            ("User", POOL),
            ("DestinationIp", ""),
            ("DestinationHostname", "FS07"),
        ],
    );
    is_of_shell_or(&one(run(ws, vec![], asked)), 0xb0b);

    // OpenSSH gives the port.
    let line = format!("Accepted password for corp\\\\bob from {LEAD} port 50300 ssh2");
    let line = at(SSH, 4, "10:00:01", &[("payload", &line)]);
    is_of_shell_or(&one(run(shell("22"), vec![line], vec![])), 0xb0b);

    // A tunnel to Remote Desktop.
    let client = format!("{LEAD}:50300");
    let fs = vec![
        at(RDP_SERVER, 131, "10:00:00", &[("ClientIP", &client)]),
        logon("10:00:01", "bob", "0x51", &[("IpPort", "0")]),
        on_desktop("10:00:03", "bob", "0x52"),
    ];
    is_of_shell_or(&one(run(shell("3389"), fs, vec![])), 0xb0b);

    // Bob's own program connected too, and one of the two logged on.
    let mut ws = shell("5985");
    ws.push(process("09:30:00", "0xb0b"));
    ws.push(connect("10:00:00", "5985", &[("SourcePort", "50123")]));
    let fs = vec![logon("10:00:01", "bob", "0x51", &[])];
    let e = one(run(ws, fs, vec![]));
    assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
    assert_eq!(e.candidates, [LogonId(0xb0b), LogonId(0x5e1)], "{e:#?}");
}

#[test]
fn the_session_of_a_service_is_where_its_program_ran() {
    let where_it_ran = "a service can act for another user: the session is where its program ran, \
                        and not who was behind it";
    let says = |e: &Edge| {
        assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
        assert_eq!(e.basis.matches(where_it_ran).count(), 1, "{}", e.basis);
        let contrary = "does not tell the session";
        assert!(!e.basis.contains(contrary), "{}", e.basis);
        e.link
    };
    let ws = || [web_shell(), vec![by_shell("10:00:00", "5985")]].concat();
    assert_eq!(says(&one(run(ws(), vec![], vec![]))), Link::Exact);
    // By its port, and by time.
    for (port, link) in [("50300", Link::Exact), ("", Link::TimeOnly)] {
        let fs = vec![computers("10:00:01", "0x51", port)];
        assert_eq!(says(&one(run(ws(), fs, vec![]))), link);
    }
    // With credentials that it was given, beside its connection or without.
    let subject = [
        ("SubjectUserSid", POOL_SID),
        ("SubjectUserName", "Shop"),
        ("SubjectDomainName", "IIS APPPOOL"),
        ("ProcessName", SHELL),
        GUID,
    ];
    let given = explicit("10:00:00", "FS02", "0x5e1", &subject);
    for (ws, port) in [(web_shell(), ""), (ws(), ""), (ws(), "50300")] {
        let ws = [ws, vec![given.clone()]].concat();
        let more = [("LogonGuid", GUID.1), ("IpPort", port)];
        let fs = vec![logon("10:00:01", "adm", "0x51", &more)];
        assert_eq!(says(&one(run(ws, fs, vec![]))), Link::Exact);
    }
    // Its port says that it can act for others, and its credentials are its own.
    let no_guid = &subject[..4];
    let given = explicit("10:00:00", "FS02", "0x5e1", no_guid);
    let ws = [ws(), vec![given.clone()]].concat();
    let fs = vec![logon("10:00:01", "adm", "0x51", &[("IpPort", "50300")])];
    assert_eq!(says(&one(run(ws, fs, vec![]))), Link::TimeOnly);
    // The start of its logon is not in the log.
    let e = one(run(vec![given], vec![], vec![]));
    assert_eq!(
        (e.logon, e.link),
        (Some(LogonId(0x5e1)), Link::Exact),
        "{e:#?}"
    );
    assert!(e.basis.contains(where_it_ran), "{}", e.basis);
    // A service with an account of the domain.
    let own = [("LogonType", "5"), ("IpAddress", "-")];
    let ws = vec![
        logon("09:00:00", "bob", "0xb0b", &own),
        process("09:30:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
    ];
    assert_eq!(says(&one(run(ws, vec![], vec![]))), Link::Exact);
    // A user's program is the user's.
    let ws = vec![
        desktop("09:00:00", "bob", "0xb0b"),
        process("09:30:00", "0xb0b"),
        connect("10:00:00", "5985", &[]),
    ];
    let e = one(run(ws, vec![], vec![]));
    assert!(!e.basis.contains("a service can act"), "{}", e.basis);
}

#[test]
fn a_service_near_a_proven_logon_takes_nothing_from_it() {
    let mut ws = web_shell();
    ws.push(desktop("09:00:00", "bob", "0xb0b"));
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    ws.push(explicit("10:04:00", "FS02", "0xb0c", &[]));
    ws.push(by_shell("10:00:02", "5985"));
    let fs = vec![
        logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
        logon("10:04:01", "adm", "0x52", &[]),
    ];
    let edges = run(ws, fs, vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    let e = &edges[0];
    assert!(e.session.as_ref().unwrap().contains("/3/"), "{e:#?}");
    assert_eq!((e.logons, e.link), (1, Link::Exact), "{e:#?}");
    // The other one can be what the shell did.
    assert_eq!((&edges[1].session, edges[1].logon), (&None, None));
    assert!(edges[1].basis.contains(OF_SHELL), "{}", edges[1].basis);
}

#[test]
fn services_act_for_no_user_when_they_are_the_computer() {
    let sid = "S-1-5-80-1-2-3-4-5";
    let own = [
        ("LogonType", "5"),
        ("IpAddress", "-"),
        ("TargetDomainName", "NT SERVICE"),
        ("TargetUserSid", sid),
    ];
    let of_sql = [
        ("SubjectUserSid", sid),
        ("SubjectUserName", "MSSQL"),
        ("SubjectDomainName", "NT SERVICE"),
        ("SubjectLogonId", "0x5e2"),
        ("NewProcessId", "0x4d"),
        ("NewProcessName", r"C:\sql\sqlservr.exe"),
    ];
    let by_sql = [
        ("ProcessId", "77"),
        ("Image", r"C:\sql\sqlservr.exe"),
        ("User", r"NT SERVICE\MSSQL"),
        ("SourcePort", "50400"),
    ];
    let mut ws = web_shell();
    ws.push(logon("00:00:10", "MSSQL", "0x5e2", &own));
    ws.push(security(4688, "00:00:12", &of_sql, &[]));
    ws.push(by_shell("10:00:00", "5985"));
    ws.push(connect("10:00:00", "5985", &by_sql));
    let fs = vec![computers("10:00:01", "0x51", "")];
    let edges = run(ws, fs, vec![]);
    let e = edges.iter().find(|e| e.logons == 1).unwrap();
    assert_eq!((&e.session, e.candidates.len()), (&None, 2), "{e:#?}");
    assert!(!e.basis.contains("can have acted for"), "{}", e.basis);
    // Nor when nothing is known of the service's logon.
    let fs = vec![computers("10:00:01", "0x51", "")];
    for e in run(vec![by_shell("10:00:00", "5985")], fs, vec![]) {
        assert!(!e.basis.contains("can have acted for"), "{}", e.basis);
    }
}

#[test]
fn a_logon_from_another_port_is_not_the_services() {
    let ws = [
        web_shell(),
        vec![
            by_shell("10:00:00", "5985"),
            desktop("09:00:00", "bob", "0xb0b"),
        ],
    ]
    .concat();
    let edges = |clock, id: &str, port| {
        let fs = vec![logon(clock, "bob", id, &[("IpPort", port)])];
        run(ws.clone(), fs, vec![])
    };
    for clock in ["10:00:01", "10:04:00", "09:56:00"] {
        for (port, joins) in [("50999", false), ("", true), ("0", true)] {
            let edges = edges(clock, "0x51", port);
            if joins {
                is_of_shell_or(&one(edges), 0xb0b);
                continue;
            }
            assert_eq!(edges.len(), 2, "{clock} {edges:#?}");
            let e = edges.iter().find(|e| e.logons == 1).unwrap();
            assert!(e.session.as_ref().unwrap().contains("/3/"), "{e:#?}");
            assert!(!e.basis.contains(OF_SHELL), "{}", e.basis);
            // The shell's own.
            let e = edges.iter().find(|e| e.logons == 0).unwrap();
            assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
            assert_eq!(e.link, Link::Exact);
        }
    }
    // One of several logons in an edge is enough, wherever it is.
    for (first, second) in [("50999", ""), ("", "50999")] {
        let fs = vec![
            logon("10:01:00", "bob", "0x51", &[("IpPort", first)]),
            logon("10:02:00", "bob", "0x52", &[("IpPort", second)]),
        ];
        let e = one(run(ws.clone(), fs, vec![]));
        assert_eq!(e.logons, 2);
        assert!(e.basis.contains(OF_SHELL), "{}", e.basis);
    }
    // Nor the computer's, seconds from it.
    let edges = run(
        ws.clone(),
        vec![computers("10:00:01", "0x51", "50999")],
        vec![],
    );
    let (hidden, shown): (Vec<_>, Vec<_>) = edges.into_iter().partition(|e| e.routine.is_some());
    assert_eq!((one(hidden).logons, one(shown).link), (1, Link::Exact));
    // A failure has a port too.
    for (port, count) in [("50999", 2), ("", 1)] {
        let mut failed = logon("10:01:00", "bob", "0x0", &[("IpPort", port)]);
        failed.event_id = 4625;
        let edges = run(ws.clone(), vec![failed], vec![]);
        assert_eq!(edges.len(), count, "{edges:#?}");
    }
    // One of another port is no user that it can have acted for.
    let fs = vec![
        logon("10:01:00", "eve", "0x51", &[("IpPort", "50999")]),
        logon("10:01:00", "bob", "0x52", &[]),
    ];
    let edges = run(ws, fs, vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    is_of_shell_or(
        edges.iter().find(|e| e.account.ends_with("bob")).unwrap(),
        0xb0b,
    );
}

#[test]
fn a_service_that_gives_credentials_is_one_edge_with_its_program() {
    let subject = [
        ("SubjectUserSid", POOL_SID),
        ("SubjectUserName", "Shop"),
        ("SubjectDomainName", "IIS APPPOOL"),
        ("ProcessName", SHELL),
        GUID,
    ];
    let mut ws = web_shell();
    ws.push(explicit("10:00:00", "FS02", "0x5e1", &subject));
    ws.push(by_shell("10:00:00", "5985"));
    let fs = vec![logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)])];
    let e = one(run(ws.clone(), fs, vec![]));
    assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
    assert_eq!((e.link, e.logons), (Link::Exact, 1), "{e:#?}");
    // By time, and with adm's desktop open.
    ws.push(desktop("09:00:00", "adm", "0xad"));
    let fs = vec![logon("10:00:01", "adm", "0x51", &[])];
    let e = one(run(ws, fs, vec![]));
    assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
    assert_eq!((e.link, e.logons), (Link::TimeOnly, 1), "{e:#?}");
}

#[test]
fn new_credentials_that_a_web_shell_took_are_not_the_computers() {
    let new = [
        ("LogonType", "9"),
        ("IpAddress", "::1"),
        ("TargetDomainName", "IIS APPPOOL"),
        ("TargetUserSid", POOL_SID),
        ("TargetOutboundUserName", "adm"),
        ("TargetOutboundDomainName", "CORP.TEST"),
    ];
    let guid = ("ProcessGuid", "{11111111-0000-0000-0000-000000000001}");
    let fields = [
        guid,
        ("ProcessId", "901"),
        ("Image", SHELL),
        ("User", POOL),
        ("LogonId", "0x5e9"),
    ];
    let mut ws = web_shell();
    ws.push(logon("09:00:00", "Shop", "0x5e9", &new));
    ws.push(at(SYSMON, 1, "09:01:00", &fields));
    let more = [guid, ("ProcessId", "901"), ("Image", SHELL), ("User", POOL)];
    ws.push(connect("10:00:00", "5985", &more));
    let fs = vec![logon("10:00:01", "adm", "0x51", &[])];
    let e = one(run(ws.clone(), fs, vec![]));
    assert!(e.session.as_ref().unwrap().contains("/3/"), "{e:#?}");
    assert_eq!(e.link, Link::TimeOnly);
    // It is not the computer on the network, as other programs of the pool are.
    let edges = run(ws, vec![computers("10:00:01", "0x900", "")], vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    for e in edges {
        assert_eq!(e.routine.is_some(), e.logons > 0, "{e:#?}");
        assert_eq!(e.session.is_some(), e.logons == 0, "{e:#?}");
    }
}

/// Another program can have had the port in between.
#[test]
fn a_port_that_is_used_all_the_time_does_not_name_the_service() {
    let of = |uses: usize| {
        let mut ws = web_shell();
        ws.push(by_shell("10:00:00", "5985"));
        let clock = |i: usize| format!("09:{:02}:{:02}", 55 + i / 60, i % 60);
        ws.extend((0..uses).map(|i| by_shell(&clock(i), "8530")));
        let fs = vec![logon("10:00:01", "bob", "0x51", &[("IpPort", "50300")])];
        let edges = run(ws, fs, vec![]);
        let e = edges.into_iter().find(|e| e.logons > 0).unwrap();
        e.basis.contains("same source port")
    };
    assert!(of(3));
    assert!(!of(70));
}

#[test]
fn the_maker_of_a_connection_is_always_named() {
    let bob = || vec![desktop("09:00:00", "bob", "0xb0b")];
    let basis = |ws: Vec<RawEvent>| one(run(ws, vec![], vec![])).basis;
    let of = |more: Vec<RawEvent>| basis([bob(), more].concat());
    let started = process("09:30:00", "0xb0b");
    let known = r"made by powershell.exe as CORP.TEST\bob, logon 0xb0b";
    let text = of(vec![started.clone(), connect("10:00:00", "5985", &[])]);
    assert!(text.contains(known), "{text}");
    let text = of(vec![connect("10:00:00", "5985", &[])]);
    let unknown = r"made by powershell.exe as CORP.TEST\bob, in a logon that is not known";
    assert!(text.contains(unknown), "{text}");
    // The writer's process ID can be used again.
    let mut asked = by(at(RDP_CLIENT, 1024, "10:00:00", &[("Value", "FS02")]), BOB);
    asked.process_id = 0x1234;
    let text = of(vec![started, asked]);
    assert!(
        text.contains(&format!("{known} by its process ID")),
        "{text}"
    );
    for (user, id) in [
        (r"NT AUTHORITY\NETWORK SERVICE", "0x3e4"),
        (r"NT AUTHORITY\LOCAL SERVICE", "0x3e5"),
        (r"NT AUTHORITY\SYSTEM", "0x3e7"),
    ] {
        let known = format!("made by svchost.exe as {user}, logon {id}");
        let mut ws = service(user, id, "135");
        let text = basis(ws.clone());
        assert!(text.contains(&known), "{text}");
        // Their IDs are the same on every computer.
        ws.drain(..2);
        let text = basis(ws);
        assert!(text.contains(&known), "{text}");
    }
    // It is named however much else there is to say.
    let mut ws = bob();
    ws.push(process("09:30:00", "0xb0b"));
    ws.push(connect("10:00:00", "5985", &[("SourcePort", "50123")]));
    let used = [
        GUID,
        ("TargetUserName", "bob"),
        ("TargetInfo", "WSMAN/FS02"),
    ];
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &used));
    let shown = [GUID_OF_LOGON, ("IpPort", "50123")];
    let e = one(run(
        ws,
        vec![logon("10:00:01", "bob", "0x51", &shown)],
        vec![ticket("10:12:00", "bob", "FS02$", &[GUID_OF_LOGON])],
    ));
    assert!(e.basis.contains(known), "{}", e.basis);
    let given = r"credentials given by a program as CORP.TEST\bob, logon 0xb0b";
    assert!(e.basis.contains(given), "{}", e.basis);
}

#[test]
fn a_service_at_its_own_machine_stays_hidden() {
    let to_itself = [
        ("DestinationIp", "127.0.0.1"),
        ("ProcessId", "900"),
        ("Image", SHELL),
        ("User", POOL),
    ];
    let mut ws = web_shell();
    ws.push(connect("10:00:00", "135", &to_itself));
    let e = one(run(ws, vec![], vec![]));
    assert_eq!((&e.to, e.routine), (&on("WS01"), Some("own machine")));
}

/// B2: what the kernel or a system process opened for a session is no evidence
/// against that session's own use of the credentials.
#[test]
fn a_port_of_the_kernel_says_nothing_against_credentials() {
    let system = r"NT AUTHORITY\SYSTEM";
    for (pid, image, port) in [("4", "System", "445"), ("768", SVCHOST, "135")] {
        let opened = [
            ("SourcePort", "50999"),
            ("ProcessId", pid),
            ("Image", image),
            ("User", system),
        ];
        let ws = || {
            vec![
                desktop("07:00:00", "bob", "0xb0b"),
                desktop("07:10:00", "adm", "0xad"),
                explicit("10:00:00", "FS02", "0xb0b", &[]),
                connect("10:00:00", port, &opened),
            ]
        };
        let fs = || vec![logon("10:00:01", "adm", "0x51", &[("IpPort", "50999")])];
        let e = one(run(ws(), fs(), vec![]));
        assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
        assert_eq!(e.link, Link::TimeOnly);
    }
    // The port of a program whose session is known does.
    let ws = vec![
        desktop("07:00:00", "bob", "0xb0b"),
        desktop("07:10:00", "adm", "0xad"),
        desktop("07:20:00", "adm", "0xae"),
        by_adm("09:30:00", "0xae"),
        explicit("10:00:00", "FS02", "0xb0b", &[]),
        connect(
            "10:00:00",
            "49670",
            &[
                ("SourcePort", "50999"),
                ("ProcessId", "153"),
                ("User", r"CORP.TEST\adm"),
            ],
        ),
        connect("10:05:00", "49670", &[("SourcePort", "50999")]),
    ];
    let fs = vec![logon("10:00:01", "adm", "0x51", &[("IpPort", "50999")])];
    let edges = run(ws, fs, vec![]);
    let e = edges.iter().find(|e| e.logons == 1).unwrap();
    assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
}

fn by_adm(clock: &str, id: &str) -> RawEvent {
    let fields = [
        ("SubjectUserSid", "S-1-5-21-1-2-3-1200"),
        ("SubjectUserName", "adm"),
        ("SubjectDomainName", "CORP.TEST"),
        ("SubjectLogonId", id),
        ("NewProcessId", "0x99"),
        ("NewProcessName", r"C:\Windows\System32\powershell.exe"),
    ];
    security(4688, clock, &fields, &[])
}

/// B3.
#[test]
fn a_logon_from_a_port_to_something_else_starts_no_desktop() {
    let edges = |to_port: &str| {
        let mut ws = two_desktops();
        ws.push(dialed("10:00:00", "50123", to_port));
        let fs = vec![
            logon("10:00:01", "bob", "0x51", &[("IpPort", "50123")]),
            on_desktop("10:00:16", "bob", "0x52"),
        ];
        run(ws, fs, vec![])
    };
    let e = one(edges("3389"));
    assert_eq!((e.logons, e.session.is_some()), (2, true), "{e:#?}");
    for port in ["135", "49670", "5985"] {
        let edges = edges(port);
        let e = edges.iter().find(|e| e.last == time("10:00:16")).unwrap();
        assert_eq!((&e.session, e.logons), (&None, 1), "{e:#?}");
        let e = edges.iter().find(|e| e.last != time("10:00:16")).unwrap();
        assert_eq!((e.link, e.session.is_some()), (Link::Exact, true));
    }
}

/// B4.
#[test]
fn a_logon_tied_by_time_says_that_the_other_half_fits() {
    let fits = "the other half of its elevated logon (0xa1) fits as well";
    let of = |more: Vec<RawEvent>, fs: Vec<RawEvent>| {
        let mut ws = elevated_desktop();
        ws.push(process("09:30:00", "0xa2"));
        ws.push(connect("10:00:00", "5985", &[("SourcePort", "50123")]));
        ws.extend(more);
        one(run(ws, fs, vec![]))
    };
    let near = || vec![logon("10:00:01", "bob", "0x51", &[])];
    let other = vec![desktop("08:00:00", "bob", "0xb0b")];
    for (more, fs, says) in [
        (vec![], near(), true),
        (other, near(), true),
        (vec![], vec![], false),
        (
            vec![],
            vec![logon("10:00:01", "bob", "0x51", &[("IpPort", "50123")])],
            false,
        ),
    ] {
        let e = of(more, fs);
        assert!(e.session.is_some(), "{e:#?}");
        assert_eq!(e.basis.contains(fits), says, "{e:#?}");
    }
    // With credentials of somebody who was not there.
    let e = of(vec![], vec![logon("10:00:01", "adm", "0x51", &[])]);
    assert!(e.session.is_some() && e.basis.contains(fits), "{e:#?}");
}

#[test]
fn a_target_that_may_be_a_managed_account_is_marked() {
    let asked = |service| {
        let dc = vec![ticket("10:00:00", "bob", service, &[])];
        one(run(vec![], vec![], dc))
    };
    assert!(asked("gmsa_web$").managed_account);
    for service in ["FS02$", "svc_sql", "HOST/fs07.corp.test", ""] {
        assert!(!asked(service).managed_account, "{service}");
    }
    // The logon shows which computer it was.
    let e = one(run(
        vec![],
        vec![logon("10:00:01", "bob", "0x51", &[GUID_OF_LOGON])],
        vec![ticket("10:00:00", "bob", "gmsa_web$", &[GUID_OF_LOGON])],
    ));
    assert_eq!((&e.to, e.managed_account), (&on("FS02"), false));
}

const GATEWAY: &str = "10.0.0.99";
const SHARED: &str = "the lead is an uncollected address, which several computers can share";

/// FS02 and the controller, asked for an address.
fn seen_from(lead: &str, fs: Vec<RawEvent>, dc: Vec<RawEvent>) -> Outbound {
    let hosts = [
        host("DC01", "10.0.0.1", dc),
        host("FS02", "10.0.0.9", fs),
        host("WS01", LEAD, vec![desktop("09:00:00", "bob", "0xb0b")]),
    ];
    trace(lead, &hosts)
}

#[test]
fn an_address_without_a_name_can_be_the_lead() {
    let from = ("IpAddress", GATEWAY);
    let mapped = ("IpAddress", "::ffff:10.0.0.99");
    let fs = || {
        vec![
            logon("10:00:01", "bob", "0x51", &[from, GUID_OF_LOGON]),
            logon("12:00:00", "eve", "0x52", &[from]),
            logon("12:00:00", "adm", "0x53", &[]),
        ]
    };
    let dc = || {
        vec![
            ticket("10:00:00", "bob", "FS02$", &[mapped, GUID_OF_LOGON]),
            ticket("14:00:00", "bob", "FS07$", &[mapped]),
            security(
                4771,
                "15:00:00",
                &[("TargetUserName", "adm"), ("Status", "0x18"), mapped],
                &[],
            ),
        ]
    };
    for lead in [GATEWAY, "::ffff:10.0.0.99", " 10.0.0.99 "] {
        let found = seen_from(lead, fs(), dc());
        let shown = found.edges.iter().map(|e| (e.state, e.to.to_string()));
        assert_eq!(
            shown.collect::<Vec<_>>(),
            [
                (EdgeState::LoggedOn, "FS02".to_owned()),
                (EdgeState::LoggedOn, "FS02".to_owned()),
                (EdgeState::TicketRequested, "FS07".to_owned()),
                (EdgeState::Failed, "DC01".to_owned()),
            ],
            "{:#?}",
            found.edges
        );
        for e in &found.edges {
            assert_eq!(e.from, GATEWAY);
            assert_eq!((&e.session, e.logon, e.candidates.len()), (&None, None, 0));
            assert_eq!((e.link, e.routine), (Link::Exact, None));
            assert_eq!(e.basis.matches(SHARED).count(), 1, "{}", e.basis);
        }
        assert_eq!(records(&found.edges[0]).len(), 2);
        assert!(found.unattributed.is_empty(), "{:?}", found.unattributed);
    }
    // For another lead it is still nobody's.
    let found = seen_from("WS01", fs(), dc());
    assert_eq!(found.unattributed, [(GATEWAY.parse().unwrap(), 5)]);
    assert!(found.edges.iter().all(|e| !e.basis.contains(SHARED)));
}

/// The hosts that had the lead's address, by the hour and minute.
fn held(found: &Outbound) -> Vec<String> {
    let clock = |at: &DateTime<Utc>| at.format("%d %H:%M").to_string();
    let of = found.held_by.iter();
    of.map(|(name, first, last)| format!("{name} {} to {}", clock(first), clock(last)))
        .collect()
}

#[test]
fn an_address_is_the_lead_only_while_it_has_no_name() {
    let from = ("IpAddress", GATEWAY);
    // PC02 had it from ten to noon and PC03 from two to three.
    let seen = |pc02: (&str, &str), pc03: (&str, &str)| {
        let mut hosts = vec![
            host("DC01", "10.0.0.1", vec![]),
            host(
                "FS02",
                "10.0.0.9",
                vec![
                    logon("09:00:00", "bob", "0x51", &[from]),
                    logon("11:00:00", "eve", "0x52", &[from]),
                    logon("13:00:00", "adm", "0x53", &[from]),
                    logon("14:30:00", "eve", "0x54", &[from]),
                    logon("16:00:00", "bob", "0x55", &[from]),
                ],
            ),
        ];
        for (name, (first, last)) in [("PC02", pc02), ("PC03", pc03)] {
            let mut new = host(name, GATEWAY, vec![]);
            new.addresses[0].first = Some(time(first));
            new.addresses[0].last = Some(time(last));
            hosts.push(new);
        }
        trace(GATEWAY, &hosts)
    };
    let found = seen(("10:00:00", "12:00:00"), ("14:00:00", "15:00:00"));
    let logged_on = |found: &Outbound| -> Vec<DateTime<Utc>> {
        assert!(found
            .edges
            .iter()
            .all(|e| e.from == GATEWAY && e.session.is_none()));
        found.edges.iter().map(|e| e.first).collect()
    };
    let [nine, at_one, four] = ["09:00:00", "13:00:00", "16:00:00"].map(time);
    assert_eq!(
        logged_on(&found),
        [nine, at_one, four],
        "{:#?}",
        found.edges
    );
    let day = nine.format("%d");
    let both = [
        format!("PC02 {day} 10:00 to {day} 12:00"),
        format!("PC03 {day} 14:00 to {day} 15:00"),
    ];
    assert_eq!(held(&found), both);
    let (name, first, last) = &found.held_by[0];
    assert_eq!(name, "PC02");
    assert_eq!((*first, *last), (time("10:00:00"), time("12:00:00")));
    assert!(found.unattributed.is_empty(), "{:?}", found.unattributed);
    // PC02 asked for a ticket, and it is used when the address has no name: the
    // logon came from the address, and the ticket did not.
    let mut pc02 = host("PC02", GATEWAY, vec![]);
    pc02.addresses[0].last = Some(time("12:00:00"));
    let used = logon("13:00:00", "bob", "0x51", &[from, GUID_OF_LOGON]);
    let asked = ticket("11:00:00", "bob", "FS02$", &[from, GUID_OF_LOGON]);
    let hosts = [
        host("DC01", "10.0.0.1", vec![asked]),
        host("FS02", "10.0.0.9", vec![used]),
        pc02,
    ];
    let found = trace(GATEWAY, &hosts);
    let e = one(found.edges);
    assert_eq!(
        (e.first, records(&e)),
        (time("13:00:00"), vec![("FS02", 4624)])
    );
    assert!(
        e.basis.contains("a known host had the address"),
        "{}",
        e.basis
    );
    assert!(found.unattributed.is_empty(), "{:?}", found.unattributed);
    // One host alone, too, and as far as there are records.
    let found = seen(("10:00:00", "12:00:00"), ("20:00:00", "21:00:00"));
    assert_eq!(logged_on(&found).len(), 4, "{:#?}", found.edges);
    assert_eq!(held(&found), both[..1]);
    // While two have it, it has no single name.
    let found = seen(("10:00:00", "15:00:00"), ("14:00:00", "20:00:00"));
    assert_eq!(logged_on(&found), [nine, time("14:30:00")]);
    assert_eq!(
        held(&found),
        [
            format!("PC02 {day} 10:00 to {day} 13:59"),
            format!("PC03 {day} 15:00 to {day} 16:00"),
        ]
    );
}

#[test]
fn an_address_that_always_has_a_name_gets_nothing_and_points_to_it() {
    let fs = || vec![logon("10:00:00", "bob", "0x51", &[])];
    let dc = || vec![ticket("08:00:00", "WS01$", "WS01$", &[])];
    let found = seen_from(LEAD, fs(), dc());
    assert!(found.edges.is_empty(), "{:#?}", found.edges);
    let expected = ("WS01".to_owned(), time("08:00:00"), time("10:00:00"));
    assert_eq!(found.held_by, [expected]);
    // By its name it has them, with its sessions, and nobody held the name.
    let found = seen_from("WS01", fs(), dc());
    let e = found.edges.iter().find(|e| e.routine.is_none()).unwrap();
    assert_eq!((e.from.as_str(), e.session.is_some()), ("WS01", true));
    assert!(found.held_by.is_empty(), "{:?}", found.held_by);
    // Loopback is every host itself.
    for lead in ["127.0.0.1", "::1", "0.0.0.0", ""] {
        let more = [("IpAddress", lead)];
        let fs = vec![logon("10:00:00", "bob", "0x51", &more)];
        assert!(seen_from(lead, fs, vec![]).edges.is_empty(), "{lead}");
    }
}

#[test]
fn computers_behind_an_address_without_a_name_are_shown() {
    // Two computers ask from it, so that it has no single name.
    let from = ("IpAddress", GATEWAY);
    let dc = vec![
        ticket("09:00:00", "PC02$", "FS02$", &[from]),
        ticket("09:00:01", "PC03$", "FS02$", &[from]),
        ticket("09:30:00", "PC02$", "FS02$", &[from]),
        ticket("09:30:01", "PC03$", "FS02$", &[from]),
    ];
    let fs = vec![logon("09:15:00", "bob", "0x51", &[from])];
    let found = seen_from(GATEWAY, fs, dc);
    let of_bob = found.edges.iter().find(|e| e.account.ends_with("bob"));
    assert_eq!(of_bob.unwrap().logons, 1);
    for e in found.edges.iter().filter(|e| e.account.ends_with('$')) {
        assert_eq!(e.routine, None, "{e:#?}");
        assert!(!e.basis.contains("another host's address"), "{}", e.basis);
    }
}

#[test]
fn a_client_that_gives_the_address_as_its_name_is_the_lead_by_time() {
    let dc = vec![
        ticket("00:00:01", "FS02$", "FS02$", &[("IpAddress", "10.0.0.9")]),
        ntlm("10:00:00", "adm", GATEWAY, "0xc000006a"),
    ];
    let e = one(seen_from(GATEWAY, vec![], dc).edges);
    assert_eq!((e.state, e.link), (EdgeState::Failed, Link::TimeOnly));
    // PC02 has the address at ten, and somebody else before and two days on.
    let from = ("IpAddress", GATEWAY);
    let named = |clock| ticket(clock, "PC02$", "FS02$", &[from]);
    let other = |mut e: RawEvent| {
        e.time += chrono::TimeDelta::days(3);
        e
    };
    let dc = vec![
        named("09:59:00"),
        named("10:01:00"),
        other(ticket("09:00:00", "PC03$", "FS02$", &[from])),
        ntlm("10:00:00", "adm", GATEWAY, "0xc000006a"),
        other(ntlm("23:59:00", "eve", GATEWAY, "0xc000006a")),
    ];
    let edges = seen_from(GATEWAY, vec![], dc).edges;
    let failed = edges.iter().filter(|e| e.state == EdgeState::Failed);
    let failed: Vec<&str> = failed.map(|e| e.account.as_str()).collect();
    assert!(!failed.contains(&"adm"), "{edges:#?}");
}

#[test]
fn an_address_without_a_name_is_said_to_be_one_whatever_a_record_lacks() {
    let from = ("IpAddress", GATEWAY);
    let fs = vec![logon("10:00:00", "", "0x51", &[from])];
    let dc = vec![ticket("12:00:00", "", "FS02$", &[from])];
    let edges = seen_from(GATEWAY, fs, dc).edges;
    assert!(!edges.is_empty());
    for e in edges {
        assert_eq!(e.basis.matches(SHARED).count(), 1, "{e:#?}");
    }
}

#[test]
fn a_desktop_after_network_logons_of_two_sessions_is_of_neither() {
    let guid = "{6f7f6d3c-8c3b-7b7e-3d6c-0d3a5b0e9f12}";
    let mut ws = two_desktops();
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    ws.push(explicit(
        "10:00:05",
        "FS02",
        "0xb0c",
        &[("TargetLogonGuid", guid)],
    ));
    let fs = vec![
        logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
        logon("10:00:06", "adm", "0x53", &[("LogonGuid", guid)]),
        on_desktop("10:00:20", "adm", "0x52"),
    ];
    let edges = run(ws, fs, vec![]);
    let of_desktop = |e: &&Edge| e.last == time("10:00:20");
    let e = edges.iter().find(of_desktop).unwrap();
    assert_eq!((&e.session, e.logons), (&None, 1), "{e:#?}");
    assert_eq!(e.candidates, [LogonId(0xb0b), LogonId(0xb0c)], "{e:#?}");
}

#[test]
fn the_port_in_the_log_of_openssh_ties_its_logon() {
    let tied = |port: &str, process: u32| {
        let mut ws = two_desktops();
        ws.push(dialed("10:00:00", "50123", "22"));
        let line = format!("Accepted password for corp\\\\bob from {LEAD} port {port} ssh2");
        let mut line = at(SSH, 4, "10:00:21", &[("payload", &line)]);
        line.process_id = process;
        let more = [
            ("LogonType", "8"),
            ("IpAddress", "-"),
            ("ProcessName", r"C:\OpenSSH\sshd.exe"),
            ("ProcessId", "0x7d0"),
        ];
        let fs = vec![logon("10:00:20", "bob", "0x51", &more), line];
        one(run(ws, fs, vec![]))
    };
    let e = tied("50123", 2000);
    assert_eq!((e.logons, e.link), (1, Link::Exact), "{e:#?}");
    assert!(e.session.unwrap().contains("/1/"));
    assert!(e.basis.contains("same source port"), "{}", e.basis);
    // Which logon the line is of rests on time.
    let e = tied("50123", 0);
    assert_eq!((e.session.is_some(), e.link), (true, Link::TimeOnly));
    assert_eq!(tied("50124", 2000).session, None);
}

#[test]
fn a_line_of_openssh_that_can_be_read_in_two_ways_ties_nothing() {
    let edge = |user: &str| {
        let mut ws = two_desktops();
        ws.push(dialed("10:00:00", "50123", "22"));
        let line = format!("Accepted password for {user} from {LEAD} port 50124 ssh2");
        let fs = vec![at(SSH, 4, "10:00:20", &[("payload", &line)])];
        run(ws, fs, vec![])
    };
    for user in ["bob", "bob from 10.0.0.5 port 50123 ssh2"] {
        let edges = edge(user);
        let logged_on = edges.iter().find(|e| e.logons > 0).unwrap();
        assert_eq!(logged_on.session, None, "{logged_on:#?}");
    }
}

#[test]
fn a_line_of_openssh_without_a_logon_is_tied_by_its_port() {
    let mut ws = two_desktops();
    ws.push(dialed("10:00:00", "50123", "22"));
    let line = format!("Accepted publickey for bob from {LEAD} port 50123 ssh2: RSA SHA256:x");
    let fs = vec![at(SSH, 4, "10:00:20", &[("payload", &line)])];
    let e = one(run(ws, fs, vec![]));
    assert_eq!((e.logons, e.link), (1, Link::Exact), "{e:#?}");
    assert!(e.session.is_some());
}

const SSHD: &str = r"C:\Windows\System32\OpenSSH\sshd.exe";

/// A 4688 of an sshd.exe that SYSTEM starts.
fn sshd(clock: &str, (pid, parent): (&str, &str), id: &str, user: &str) -> RawEvent {
    let fields = [
        ("SubjectLogonId", "0x3e7"),
        ("SubjectUserName", "FS02$"),
        ("TargetLogonId", id),
        ("TargetUserName", user),
        ("NewProcessId", pid),
        ("ProcessId", parent),
        ("NewProcessName", SSHD),
        ("ParentProcessName", SSHD),
    ];
    security(4688, clock, &fields, &[])
}

/// More on the target about a login never makes the edge weaker.
#[test]
fn what_else_shows_an_ssh_login_does_not_weaken_its_edge() {
    let line = format!("Accepted publickey for bob from {LEAD} port 50123 ssh2: RSA SHA256:x");
    let mut line = at(SSH, 4, "10:00:20", &[("payload", &line)]);
    line.process_id = 0x7d0;
    let server = sshd("10:00:19", ("0x7d0", "0x300"), "0x3e7", "SYSTEM");
    let child = sshd("10:00:21", ("0x7d4", "0x7d0"), "0x51", "bob");
    let plain = [("LogonType", "3"), ("IpAddress", "-")];
    let logon = logon("10:00:20", "bob", "0x51", &plain);
    for more in [
        vec![],
        vec![server.clone()],
        // The logon of the last two is known, first likely and then for sure.
        vec![child.clone()],
        vec![server.clone(), child.clone()],
        vec![server, child, logon],
    ] {
        let mut ws = two_desktops();
        ws.push(dialed("10:00:00", "50123", "22"));
        let count = more.len();
        let fs = [vec![line.clone()], more].concat();
        let e = one(run(ws, fs, vec![]));
        assert_eq!((e.logons, e.link), (1, Link::Exact), "{count}: {e:#?}");
        assert!(e.session.unwrap().contains("/1/"));
    }
}

/// An SSH login of the lead to itself is a connection, also when the processes
/// give its logon.
#[test]
fn a_login_of_the_lead_to_itself_is_over_the_network_with_a_logon_id_too() {
    let line = format!("Accepted password for WS01$ from {LEAD} port 50123 ssh2");
    let mut line = at(SSH, 4, "10:00:20", &[("payload", &line)]);
    line.process_id = 0x7d0;
    let server = sshd("10:00:19", ("0x7d0", "0x300"), "0x3e7", "SYSTEM");
    let child = sshd("10:00:21", ("0x7d4", "0x7d0"), "0x51", "WS01$");
    for more in [vec![], vec![server, child]] {
        let ws = [vec![line.clone()], more].concat();
        assert_eq!(one(run(ws, vec![], vec![])).logons, 1);
    }
}

#[test]
fn the_only_session_with_its_own_record_is_named_by_time() {
    let edge = |logged: &str, more: &[RawEvent]| {
        let mut ws = two_desktops();
        ws.push(desktop("09:00:00", "bob", "0xb0d"));
        ws.push(connect("10:00:00", "5985", &[]));
        ws.extend(more.iter().cloned());
        one(run(ws, vec![logon(logged, "bob", "0x51", &[])], vec![]))
    };
    for clock in ["09:59:55", "10:00:05"] {
        let e = edge(clock, &[]);
        assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
        assert_eq!((e.link, e.candidates.len()), (Link::TimeOnly, 0));
        let basis = "the only session with its own record of this connection; 2 other sessions \
                     of that account were open";
        assert!(e.basis.contains(basis), "{}", e.basis);
    }
    let e = edge("10:00:06", &[]);
    assert_eq!((&e.session, e.candidates.len()), (&None, 3), "{e:#?}");
    // Another session has one too.
    let other = explicit("10:00:03", "FS02", "0xb0c", &[("TargetUserName", "bob")]);
    let e = edge("10:00:01", &[other]);
    assert_eq!((&e.session, e.candidates.len()), (&None, 3), "{e:#?}");
}

#[test]
fn an_own_record_names_nothing_when_the_clocks_differ() {
    let guid = ("LogonGuid", G1);
    let mut ws = two_desktops();
    ws.push(connect("10:00:00", "5985", &[]));
    // Another logon shows that FS02 is a minute behind.
    let fs = vec![
        logon("10:00:01", "bob", "0x51", &[]),
        logon("11:59:00", "eve", "0x52", &[guid]),
    ];
    let dc = vec![ticket("12:00:00", "eve", "FS02$", &[guid])];
    let edges = run(ws, fs, dc);
    let e = edges.iter().find(|e| e.account.ends_with("bob")).unwrap();
    assert_eq!((&e.session, e.candidates.len()), (&None, 2), "{e:#?}");
}

#[test]
fn a_service_or_the_kernel_is_no_own_record() {
    for (id, pid) in [("0x3e7", "768"), ("0x3e7", "4")] {
        let mut ws = service(r"NT AUTHORITY\SYSTEM", id, "5985");
        ws.pop();
        let more = [("ProcessId", pid), ("User", r"NT AUTHORITY\SYSTEM")];
        ws.push(connect("10:00:00", "5985", &more));
        ws.extend(two_desktops());
        let fs = vec![logon("10:00:01", "bob", "0x51", &[])];
        let e = one(run(ws, fs, vec![]));
        assert_eq!((&e.session, e.candidates.len()), (&None, 2), "{e:#?}");
    }
}

#[test]
fn the_port_of_a_desktop_connection_names_its_session_by_time() {
    let edges = |client: &str, more: &[RawEvent]| {
        let mut ws = two_desktops();
        ws.push(desktop("09:00:00", "adm", "0xad"));
        ws.push(desktop("09:00:00", "adm", "0xae"));
        ws.push(dialed("10:00:00", "50123", "3389"));
        let fields = [("ConnType", "TCP"), ("ClientIP", client)];
        let mut fs = vec![
            at(RDP_SERVER, 131, "10:00:00", &fields),
            logon("10:00:10", "adm", "0x51", &[("IpPort", "0")]),
            on_desktop("10:00:20", "adm", "0x52"),
        ];
        fs.extend(more.iter().cloned());
        run(ws, fs, vec![])
    };
    let e = one(edges("10.0.0.5:50123", &[]));
    assert!(e.session.as_ref().unwrap().contains("/1/"), "{e:#?}");
    assert_eq!((e.logons, e.link), (2, Link::TimeOnly));
    assert!(e.basis.contains("RdpCoreTS 131"), "{}", e.basis);
    assert!(records(&e).contains(&("FS02", 131)), "{e:#?}");

    let second = [("ConnType", "TCP"), ("ClientIP", "10.0.0.5:50124")];
    let second = at(RDP_SERVER, 131, "10:00:05", &second);
    for edges in [
        edges("10.0.0.5:50124", &[]),
        edges("10.0.0.6:50123", &[]),
        edges("10.0.0.5", &[]),
        edges(":", &[]),
        edges("10.0.0.5:50123", &[second]),
    ] {
        assert!(edges.iter().all(|e| e.session.is_none() || e.logons == 0));
    }
    // Another client's connection changes nothing.
    let other = [("ConnType", "TCP"), ("ClientIP", "10.0.0.6:50123")];
    let other = at(RDP_SERVER, 131, "10:00:05", &other);
    assert!(one(edges("10.0.0.5:50123", &[other])).session.is_some());
    // A logon with a port of its own is no Remote Desktop's.
    let share = logon("10:00:12", "adm", "0x53", &[("IpPort", "50999")]);
    let of_share = edges("10.0.0.5:50123", &[share]);
    let of_share = of_share.iter().find(|e| e.logons == 1).unwrap();
    assert_eq!(of_share.session, None, "{of_share:#?}");
}

#[test]
fn desktop_connections_of_two_sessions_name_neither() {
    let mut ws = two_desktops();
    let more = [("NewProcessId", "0x99"), ("SubjectLogonId", "0xb0c")];
    let base = [
        ("SubjectUserSid", BOB),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP.TEST"),
        ("NewProcessName", r"C:\Windows\System32\powershell.exe"),
    ];
    ws.push(security(4688, "09:30:00", &base, &more));
    ws.push(dialed("10:00:00", "50123", "3389"));
    let second = [("SourcePort", "50124"), ("ProcessId", "153")];
    ws.push(connect("10:00:02", "3389", &second));
    let client = |clock, client| {
        let fields = [("ConnType", "TCP"), ("ClientIP", client)];
        at(RDP_SERVER, 131, clock, &fields)
    };
    let fs = vec![
        client("10:00:00", "10.0.0.5:50123"),
        client("10:00:02", "10.0.0.5:50124"),
        on_desktop("10:00:20", "bob", "0x52"),
    ];
    let edges = run(ws, fs, vec![]);
    let e = edges.iter().find(|e| e.logons > 0).unwrap();
    assert_eq!((&e.session, e.candidates.len()), (&None, 2), "{e:#?}");
}

#[test]
fn a_log_that_starts_after_the_boot_says_so() {
    let basis = "the only one of that account open on the lead then";
    let short = "the only one of that account open on the lead then, as far as the log shows";
    let boot = |clock| at("System", 12, clock, &[]);
    let edge = |ws: Vec<RawEvent>| {
        one(run(
            ws,
            vec![],
            vec![ticket("10:00:00", "bob", "FS02$", &[])],
        ))
        .basis
    };
    let begun = || desktop("09:00:00", "bob", "0xb0b");
    // The log starts before the boot, and after it.
    let eve = desktop("08:00:00", "eve", "0xe0e");
    let whole = edge(vec![eve, boot("08:30:00"), begun()]);
    assert!(whole.contains(basis) && !whole.contains(short), "{whole}");
    let cut = edge(vec![boot("08:30:00"), begun()]);
    assert!(cut.contains(short), "{cut}");
    // Of the boot nothing is known.
    assert!(edge(vec![begun()]).contains(short));
    // A logon whose start is not there says so already.
    let fields = [
        ("SubjectUserSid", BOB),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP.TEST"),
        ("NewProcessName", r"C:\Windows\System32\cmd.exe"),
    ];
    let ids = [("NewProcessId", "0x99"), ("SubjectLogonId", "0xb0b")];
    let begun = security(4688, "09:30:00", &fields, &ids);
    let unseen = edge(vec![begun]);
    assert!(unseen.contains("start is not in the log"), "{unseen}");
    assert!(!unseen.contains("as far as the log shows"), "{unseen}");
}

#[test]
fn an_address_that_was_another_hosts_when_the_ticket_was_given() {
    // PC03 got the lead's address at noon, and FS02's clock is behind.
    let edges = |ws: Vec<RawEvent>, asked_from: &str, kind: &str, more: &[RawEvent]| {
        let guid = [("LogonGuid", GUID.1)];
        let asked = [GUID_OF_LOGON, ("IpAddress", asked_from)];
        let fs = vec![
            logon("11:59:30", "bob", "0x51", &guid),
            logon("11:59:40", "bob", "0x52", &[("LogonType", kind)]),
        ];
        let dc = vec![
            ticket("00:00:01", "WS01$", "WS01$", &[]),
            ticket("12:01:00", "bob", "FS02$", &asked),
        ];
        let fs = [fs, more.to_vec()].concat();
        let mut lead = host("WS01", LEAD, ws);
        lead.addresses[0].last = Some(time("11:59:59"));
        let mut other = host("PC03", LEAD, vec![]);
        other.addresses[0].first = Some(time("12:00:00"));
        let hosts = [
            host("DC01", "10.0.0.1", dc),
            host("FS02", "10.0.0.9", fs),
            host("PC04", "10.0.0.7", vec![]),
            lead,
            other,
        ];
        let mut found = trace("WS01", &hosts);
        found.edges.retain(|e| e.routine.is_none());
        found
    };
    // An old desktop that is taken up again is one too.
    for kind in ["10", "7"] {
        let found = edges(vec![], LEAD, kind, &[]);
        assert!(found.edges.is_empty(), "{:#?}", found.edges);
        assert_eq!(found.unattributed, [(LEAD.parse().unwrap(), 2)]);
    }
    // The first was for a share, so the desktop is another connection.
    let share = [
        ("SubjectUserName", "bob"),
        ("SubjectLogonId", "0x51"),
        ("ShareName", r"\\*\data"),
    ];
    let share = security(5140, "11:59:31", &share, &[]);
    let found = edges(vec![], LEAD, "10", &[share]);
    assert_eq!(found.unattributed, [(LEAD.parse().unwrap(), 1)]);
    assert_eq!(found.edges.len(), 1, "{:#?}", found.edges);
    let edge = |ws, asked_from| edges(ws, asked_from, "10", &[]);
    // A ticket can be taken to another host, whose address then says more.
    let found = edge(vec![], "10.0.0.7");
    assert_eq!(found.edges.len(), 1, "{:#?}", found.edges);
    assert_eq!(found.edges[0].link, Link::Exact);
    // So does the lead's own record, also when it names no session.
    for id in ["0xb0b", "-"] {
        let ws = vec![
            desktop("09:00:00", "bob", "0xb0b"),
            explicit("11:59:30", "FS02", id, &[GUID]),
        ];
        let found = edge(ws, LEAD);
        assert_eq!(found.edges.len(), 1, "{:#?}", found.edges);
    }
}

#[test]
fn a_client_programs_record_by_a_service_is_of_no_session() {
    let system = r"NT AUTHORITY\SYSTEM";
    let asked = by(
        at(RDP_CLIENT, 1024, "10:00:00", &[("Value", "FS02")]),
        "S-1-5-18",
    );
    let fields = [("ServerName", r"\\FS02"), ("LogonId", "999")];
    let refused = at(SMB, 31001, "10:00:00", &fields);
    for e in [asked, refused] {
        let mut ws = service(system, "0x3e7", "1");
        ws.push(e);
        let e = one(run(ws, vec![], vec![]));
        assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
    }
}

#[test]
fn credentials_of_one_guid_are_own_records_of_both_sessions() {
    let mut ws = two_desktops();
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    ws.push(explicit("10:00:00", "FS02", "0xb0c", &[GUID]));
    ws.push(explicit("10:00:01", "FS02", "0xb0b", &[]));
    let fs = vec![logon("10:00:02", "adm", "0x51", &[("LogonGuid", GUID.1)])];
    let e = one(run(ws, fs, vec![]));
    assert_eq!((&e.session, e.candidates.len()), (&None, 2), "{e:#?}");
}

#[test]
fn a_program_of_unknown_session_is_beside_the_desktop_it_opened() {
    let own = ("TargetUserName", "bob");
    let mut ws = two_desktops();
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID, own]));
    ws.push(by(
        at(RDP_CLIENT, 1024, "10:00:00", &[("Value", "FS02")]),
        BOB,
    ));
    let fs = vec![
        logon("10:00:10", "bob", "0x51", &[("LogonGuid", GUID.1)]),
        on_desktop("10:00:20", "bob", "0x52"),
        // Of a session that is not known, too far from any record.
        logon("10:04:00", "bob", "0x53", &[]),
    ];
    let edges = run(ws, fs, vec![]);
    let shown: Vec<_> = edges
        .iter()
        .map(|e| (e.logons, e.session.is_some()))
        .collect();
    assert_eq!(shown, [(2, true), (1, false)], "{edges:#?}");
    assert!(records(&edges[0]).contains(&("WS01", 1024)));
}

#[test]
fn an_edge_begins_with_the_first_of_its_records() {
    let mut ws = two_desktops();
    let other = [("ProcessId", "99"), ("Image", "other.exe")];
    ws.push(connect("09:56:00", "5985", &other));
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[]));
    ws.push(explicit("10:04:00", "FS02", "0xb0c", &[]));
    let edges = run(ws, vec![], vec![]);
    assert_eq!(edges.len(), 2, "{edges:#?}");
    assert_eq!(records(&edges[0]).len(), 2, "{edges:#?}");
    assert_eq!(edges[0].first, time("09:56:00"));
}

#[test]
fn a_desktop_after_a_network_logon_of_nobody_known_is_of_none() {
    let mut ws = two_desktops();
    ws.push(explicit("10:00:00", "FS02", "0xb0b", &[GUID]));
    ws.push(desktop("09:00:00", "adm", "0xad"));
    ws.push(desktop("09:00:00", "adm", "0xae"));
    let fs = vec![
        logon("10:00:01", "adm", "0x51", &[("LogonGuid", GUID.1)]),
        logon("10:00:15", "adm", "0x53", &[]),
        on_desktop("10:00:20", "adm", "0x52"),
    ];
    let edges = run(ws, fs, vec![]);
    let of_desktop = edges.iter().find(|e| e.last == time("10:00:20")).unwrap();
    assert_eq!(of_desktop.session, None, "{edges:#?}");
}

#[test]
fn a_ticket_that_fits_two_edges_gives_neither_its_session() {
    let service = |clock, info| explicit(clock, "FS02", "0xb0b", &[("TargetInfo", info)]);
    // Minutes and seconds apart.
    for [first, asked, last] in [
        ["10:00:00", "10:01:00", "10:02:00"],
        ["10:00:00", "10:00:02", "10:00:04"],
    ] {
        let mut ws = two_desktops();
        ws.push(service(first, "TERMSRV/FS02"));
        ws.push(service(last, "cifs/FS02"));
        ws.push(explicit(asked, "FS02", "0xb0c", &[GUID]));
        let dc = vec![ticket(asked, "adm", "FS02$", &[GUID_OF_LOGON])];
        let edges = run(ws, vec![], dc);
        assert_eq!(edges.len(), 2, "{edges:#?}");
        for e in &edges {
            assert_eq!((&e.session, e.candidates.len()), (&None, 2), "{e:#?}");
        }
    }
}

const GUID_OF_LOGON: Field = ("LogonGuid", GUID.1);

const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

#[test]
fn an_edge_counts_the_logons_that_only_came_back() {
    let lsm = |id, clock| {
        let fields = [("User", r"CORP\bob"), ("Address", LEAD), ("SessionID", "2")];
        at(LSM, id, clock, &fields)
    };
    let kind = |clock, id: &str, kind| logon(clock, "bob", id, &[("LogonType", kind)]);
    let counts = |fs| {
        let e = one(run(vec![], fs, vec![]));
        (e.logons, e.reconnects)
    };
    // By Remote Desktop's records alone.
    assert_eq!(counts(vec![lsm(25, "10:00:00")]), (1, 1));
    assert_eq!(counts(vec![lsm(21, "10:00:00")]), (1, 0));
    // An unlock from another computer, with or without them.
    assert_eq!(counts(vec![kind("10:00:00", "0x51", "7")]), (1, 1));
    let new = || vec![kind("10:00:00", "0x51", "10"), lsm(21, "10:00:01")];
    assert_eq!(counts(new()), (1, 0));
    assert_eq!(counts([new(), vec![lsm(25, "10:00:03")]].concat()), (1, 0));
    let again = vec![kind("10:03:00", "0x52", "7"), lsm(25, "10:03:01")];
    assert_eq!(counts([new(), again].concat()), (2, 1));
    // The first logon was over the network.
    let both = vec![kind("10:00:00", "0x51", "3"), kind("10:00:02", "0x52", "7")];
    assert_eq!(counts(both), (2, 1));
    // No failure is one.
    let mut failed = kind("10:00:00", "0x0", "7");
    failed.event_id = 4625;
    assert_eq!(counts(vec![failed]), (0, 0));
}

#[test]
fn an_edge_gives_its_makers_as_fields() {
    let maker = |program: &str, account: &str, logon: u64, pid| Maker {
        program: program.into(),
        account: account.into(),
        logon: (logon != 0).then_some(LogonId(logon)),
        pid: Some(pid),
        service: false,
        credentials_only: false,
    };
    let bob = |logon| maker("powershell.exe", r"CORP.TEST\bob", logon, 0x1234);
    let started = || {
        vec![
            desktop("09:00:00", "bob", "0xb0b"),
            process("09:30:00", "0xb0b"),
        ]
    };
    let with = |ws: Vec<RawEvent>, more: Vec<RawEvent>| {
        one(run([ws, more].concat(), vec![], vec![])).made_by
    };
    // Twice the same is one, however the record names the account.
    let mut asked = by(at(RDP_CLIENT, 1024, "10:00:30", &[("Value", "FS02")]), BOB);
    asked.process_id = 0x1234;
    let made = with(started(), vec![connect("10:00:00", "3389", &[]), asked]);
    assert_eq!(made, [bob(0xb0b)]);
    assert_eq!(
        with(vec![], vec![connect("10:00:00", "5985", &[])]),
        [bob(0)]
    );

    // Who gave credentials, in the order of time and not of strength.
    let cmd = [
        ("ProcessName", r"C:\Windows\System32\cmd.exe"),
        ("ProcessId", "0x77"),
    ];
    let given = |clock| explicit(clock, "FS02", "0xb0b", &cmd);
    let only = Maker {
        credentials_only: true,
        ..maker("cmd.exe", r"CORP.TEST\bob", 0xb0b, 0x77)
    };
    let connected = || connect("10:00:20", "5985", &[]);
    let made = with(started(), vec![given("10:00:10"), connected()]);
    assert_eq!(made, [only.clone(), bob(0xb0b)]);
    let made = with(started(), vec![given("10:00:30"), connected()]);
    assert_eq!(made, [bob(0xb0b), only]);
    // One that gave them and connected did not only give them.
    let same = [
        ("ProcessName", r"C:\Windows\System32\PowerShell.exe"),
        ("ProcessId", "0x1234"),
    ];
    let same = [&same[..], &[("SubjectDomainName", "CORP")]].concat();
    let same = |clock| explicit(clock, "FS02", "0xb0b", &same);
    let made = with(started(), vec![connected(), same("10:00:30")]);
    assert_eq!(made, [bob(0xb0b)]);
    let made = with(started(), vec![same("10:00:10"), connected()]);
    assert_eq!(
        (made.len(), made[0].credentials_only),
        (1, false),
        "{made:?}"
    );

    // Services: one with its own account, one of Windows, and the kernel.
    let ws = [web_shell(), vec![by_shell("10:00:00", "5985")]].concat();
    let shell = Maker {
        service: true,
        ..maker("nc.exe", POOL, 0x5e1, 900)
    };
    assert_eq!(with(ws, vec![]), [shell]);
    let made = with(service(r"NT AUTHORITY\SYSTEM", "0x3e7", "5985"), vec![]);
    let system = r"NT AUTHORITY\SYSTEM";
    let windows = Maker {
        service: true,
        ..maker("svchost.exe", system, 0x3e7, 768)
    };
    assert_eq!(made, [windows]);
    let kernel = [("ProcessId", "4"), ("User", system), ("Image", "System")];
    let made = with(vec![], vec![connect("10:00:00", "445", &kernel)]);
    let kernel = Maker {
        service: true,
        ..maker("System", system, 0x3e7, 4)
    };
    assert_eq!(made, [kernel]);

    // Nobody, where no record of the lead shows who.
    let e = one(run(
        vec![],
        vec![logon("10:00:00", "bob", "0x51", &[])],
        vec![],
    ));
    assert!(e.made_by.is_empty());
}

#[test]
fn the_systems_own_logons_are_those_of_services() {
    for (id, user) in [
        ("0x3e7", "WS01$"),
        ("0x3e4", "NETWORK SERVICE"),
        ("0x3e5", "LOCAL SERVICE"),
    ] {
        let subject = [
            ("SubjectUserSid", ""),
            ("SubjectUserName", user),
            ("SubjectDomainName", "ANY"),
        ];
        let given = explicit("10:00:00", "FS02", id, &subject);
        // Its start in the log, by a type that says nothing, and not.
        let started = logon("00:00:10", user, id, &[("LogonType", "0")]);
        for ws in [vec![given.clone()], vec![started, given]] {
            let e = one(run(ws, vec![], vec![]));
            assert!(e.session.is_some() || e.logon.is_some(), "{e:#?}");
            assert!(e.basis.contains("is where its program ran"), "{}", e.basis);
        }
    }
}

#[test]
fn a_desktop_from_another_port_is_not_the_services() {
    let ws = || {
        let desktop = desktop("09:00:00", "bob", "0xb0b");
        [web_shell(), vec![by_shell("10:00:00", "3389"), desktop]].concat()
    };
    let edges = |ports: &[&str]| {
        let mut fs = vec![on_desktop("10:03:05", "bob", "0x51")];
        fs.extend(ports.iter().map(|port| {
            let client = format!("{LEAD}:{port}");
            at(RDP_SERVER, 131, "10:03:00", &[("ClientIP", &client)])
        }));
        run(ws(), fs, vec![])
    };
    let of_bob = edges(&["50999"]);
    assert_eq!(of_bob.len(), 2, "{of_bob:#?}");
    let e = of_bob.iter().find(|e| e.logons == 1).unwrap();
    assert!(e.session.as_ref().unwrap().contains("/3/"), "{e:#?}");
    // The shell's own port, none, or two, of which either can be the desktop's.
    for ports in [&["50300"][..], &[], &["50999", "50998"]] {
        is_of_shell_or(&one(edges(ports)), 0xb0b);
    }
}

/// Sysmon and the Security log do not agree on the blanks at the end of a
/// name, and a program made to pass for another can have some.
#[test]
fn blanks_at_the_end_of_a_name_do_not_make_another_process() {
    let named = |started: &str, connected: &str| {
        let mut start = process("09:01:00", "0x51");
        start.fields = {
            let fields = [
                ("SubjectUserSid", BOB),
                ("SubjectUserName", "bob"),
                ("SubjectDomainName", "CORP.TEST"),
                ("SubjectLogonId", "0x51"),
                ("NewProcessId", "0x1234"),
                ("NewProcessName", started),
            ];
            security(4688, "09:01:00", &fields, &[]).fields
        };
        let ws = vec![
            desktop("09:00:00", "bob", "0x51"),
            start,
            connect("09:01:01", "445", &[("Image", connected)]),
        ];
        let edge = one(run(ws, vec![], vec![]));
        (edge.session.is_some(), edge.link)
    };
    let same = named(r"C:\Temp\tool.exe", r"C:\Temp\tool.exe");
    assert_eq!(same, (true, Link::Exact));
    for (started, connected) in [
        (r"C:\Temp\tool.exe ", r"C:\Temp\tool.exe"),
        (r"C:\Temp\tool.exe", r"C:\Temp\tool.exe  "),
        (r"C:\Temp\Tool.exe ", r"C:\Temp\tool.exe "),
    ] {
        assert_eq!(named(started, connected), same, "{started:?} {connected:?}");
    }
    let other = named(r"C:\Temp\tool.exe ", r"C:\Temp\tool2.exe");
    assert_ne!(other, same);
}

/// A desktop whose 4624 is gone can be the logon that other
/// records show, and is no second one beside it then.
#[test]
fn a_new_desktop_without_an_id_is_no_rival_of_a_lost_logon() {
    let desk = |clock, user: &str, address| {
        let user = format!(r"CORP\{user}");
        let fields = [("User", &*user), ("Address", address), ("SessionID", "2")];
        at(LSM, 21, clock, &fields)
    };
    for address in ["", "LOCAL"] {
        for clock in ["07:00:00", "08:00:01"] {
            let e = at_ten(vec![
                desk(clock, "bob", address),
                process("08:00:00", "0xb0b"),
            ]);
            assert_eq!((&e.session, e.logon, e.link), (&None, BOBS, Link::TimeOnly));
        }
        // That logon was there before the desktop, so there are two.
        let e = at_ten(vec![
            process("08:00:00", "0xb0b"),
            desk("09:00:00", "bob", address),
        ]);
        assert_eq!((&e.session, e.logon), (&None, None));
        // Alone, it is what is known, and by time only.
        let covered = desktop("07:00:00", "eve", "0xe");
        let e = at_ten(vec![covered, desk("08:00:00", "bob", address)]);
        assert_eq!((e.session.is_some(), e.link), (true, Link::TimeOnly));
    }
}
