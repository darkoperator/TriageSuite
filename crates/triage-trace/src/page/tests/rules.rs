//! The rules of display, one by one.

use super::*;
use crate::{Edge, EdgeState, Link, LogonId, Method, Target};
use std::collections::BTreeSet;

/// Where each text first is, in the order given.
#[track_caller]
/// Where a line breaks makes no difference.
pub(super) fn in_order(page: &str, texts: &[&str]) {
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut from = 0;
    for text in texts {
        match page[from..].find(text) {
            Some(at) => from += at,
            None => panic!("no {text:?} after the ones before it in:\n{page}"),
        }
    }
}

fn used(clock: &str, id: &str, ran: &[(&str, &str)]) -> Vec<RawEvent> {
    let mut events = vec![logon(&format!("{clock}:00"), "bob", id, "10.0.0.7")];
    events.extend((1..).zip(ran).map(|(second, (image, line))| {
        process(&format!("{clock}:{second:02}"), "bob", id, image, line)
    }));
    events
}

/// A connection of the lead, as the records could show it.
pub(super) fn edge(to: &str, clock: &str) -> Edge {
    Edge {
        id: format!("edge/{to}/{clock}"),
        from: "WS01".into(),
        to: Target::Host(to.into()),
        managed_account: false,
        account: r"CORP\bob".into(),
        methods: BTreeSet::from([Method::Smb]),
        auth: "Kerberos".into(),
        state: EdgeState::LoggedOn,
        first: time(clock),
        last: time(clock),
        logons: 2,
        connections: 1,
        reconnects: 0,
        failures: 0,
        session: None,
        logon: None,
        candidates: Vec::new(),
        candidates_more: 0,
        link: Link::Exact,
        basis: "the target logged the lead's address; no session: nothing fits".into(),
        clock_skew_secs: None,
        made_by: Vec::new(),
        routine: None,
        sources: Vec::new(),
    }
}

/// A trace with these edges, each in the group of no known logon.
pub(super) fn with_edges(edges: Vec<Edge>) -> Trace {
    let mut trace = report(vec![ws(vec![])], &on("WS01"));
    trace.groups.push(crate::Group {
        host: "WS01".into(),
        session: None,
        logon: None,
        actions: Vec::new(),
        edges: (0..edges.len()).collect(),
    });
    trace.edges = edges;
    trace
}

#[test]
fn the_most_notable_logon_and_action_come_first() {
    let mut events = Vec::new();
    events.extend(used("10:00", "0x111", &[(WHOAMI, "whoami")]));
    events.extend(used(
        "10:10",
        "0x112",
        &[(WHOAMI, "whoami"), (CMD, "cmd.exe /c a")],
    ));
    events.extend(used(
        "10:20",
        "0x113",
        &[(CMD, "cmd.exe /c b"), (TOOL, "tool.exe")],
    ));
    events.extend(used("10:30", "0x114", &[(WHOAMI, "whoami")]));
    events.push(service("10:30:30", "0x114", "updsvc", WHOAMI));
    let page = page(events);
    let came = section(&page, "IN");
    in_order(
        &came,
        &[
            "[1] 1 logon, 2026-03-11T10:30",
            "[2] 1 logon, 2026-03-11T10:20",
        ],
    );
    in_order(
        &came,
        &[
            "[2] 1 logon",
            "[3] 1 logon, 2026-03-11T10:10",
            "[4] 1 logon",
        ],
    );
    // Then the details, and in them the same order.
    in_order(
        &came,
        &["[4] ", "[1] in detail", "updsvc", "whoami", "[2] in detail"],
    );
    in_order(
        &came,
        &["[2] in detail", "tool.exe", "cmd.exe /c b", "[3] in detail"],
    );
    // The full path of what is in a folder that anyone can write to.
    assert!(line(&came, "[2] 1 logon").len() < 200);
    in_order(&came, &["[2] 1 logon", TOOL, "[3] 1 logon"]);
}

#[test]
fn whatever_a_limit_cuts_is_counted() {
    let mut events = Vec::new();
    for n in 0..40 {
        let image = format!(r"C:\Users\Public\t{n}.exe");
        let id = format!("0x{:x}", 0x1000 + n);
        events.extend(used(&format!("10:{n:02}"), &id, &[(&image, "x")]));
    }
    let mut trace = report(vec![ws(events)], &on("WS01"));
    let edges = (0..35).map(|n| edge(&format!("FS{n:02}"), &format!("11:{n:02}:00")));
    trace.edges = edges.collect();
    let next = |n: u32, inbound| NextHost {
        name: format!("NEW{n:02}"),
        inbound,
        reconnects: 0,
        outbound: 0,
        failed: 1,
        note: String::new(),
    };
    trace.next = (0..13).map(|n| next(n, u32::from(n < 11))).collect();
    let page = render(&trace, &wide(false));
    let came = section(&page, "IN");
    in_order(
        &came,
        &[
            "+20 more lines of CORP\\bob, from 10.0.0.7: 20 logons, 20 processes; named by program: ",
            r"C:\Users\Public\t39.exe 1x",
            "sessions.csv",
        ],
    );
    assert_eq!(came.matches("in detail").count(), 8);
    let more = line(&came, "no details of 12 more");
    assert!(more.contains("named by program"), "{more}");
    assert!(came.contains(r"C:\Users\Public\t19.exe 1x"), "{came}");
    let more = line(&section(&page, "OUT"), "+5 more lines").to_owned();
    assert!(more.contains("5 connections") && more.contains("edges.csv"));
    let more = line(&section(&page, "NEXT"), "+3 more").to_owned();
    assert!(more.contains("2 of them with failures only"), "{more}");
    assert!(more.contains("trace.json"), "{more}");
}

#[test]
fn a_folded_line_says_all_that_it_does_not_show() {
    let upkeep = r"C:\Windows\System32\upkeep.exe";
    let mut ran: Vec<(&str, String)> = (0..4).map(|n| (upkeep, format!("up {n}"))).collect();
    let words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];
    ran.extend(words.map(|word| (upkeep, format!("up /{word}"))));
    ran.push((upkeep, String::new()));
    ran.extend((0..2).map(|_| (WHOAMI, String::new())));
    let ran: Vec<(&str, &str)> = ran.iter().map(|(image, line)| (*image, &**line)).collect();
    let page = page(used("10:00", "0x111", &ran));
    let came = section(&page, "IN");
    let fold = line(&came, "11x ");
    assert!(fold.contains("10:00:01Z to 10:00:11Z"), "{fold}");
    in_order(
        &came,
        &["11x ", "up /foxtrot", "+2 other kinds of command not shown"],
    );
    assert!(came.contains("3 commands differ in numbers only"), "{came}");
    assert!(came.contains("1 of 11 without a command line in the records"));
    assert!(line(&came, "2x ").contains("no command lines were recorded"));
}

#[test]
fn a_line_says_what_few_of_its_logons_did() {
    let mut events = Vec::new();
    for n in 0..30 {
        let line = match n {
            20..=29 => format!("cmd.exe /c odd{n}"),
            _ => "cmd.exe /c a".to_owned(),
        };
        let id = format!("0x{:x}", 0x1000 + n);
        events.extend(used(&format!("10:{n:02}"), &id, &[(CMD, &line)]));
    }
    let page = page(events);
    let entry = line(&page, "not in all of them");
    assert!(entry.contains("1 of 30: cmd.exe /c odd29"), "{entry}");
    assert!(entry.contains("+8 more"), "{entry}");
}

#[test]
fn a_link_is_never_exact_beside_nothing() {
    let page = page(vec![
        process("10:00:00", "bob", "0x999", TOOL, "tool.exe a"),
        at(
            "System",
            7045,
            "10:02:00",
            &[("ServiceName", "updsvc"), ("ImagePath", TOOL)],
        ),
    ]);
    let local = section(&page, "LOCAL");
    let entry = line(&local, "0x999");
    assert!(entry.contains("start is not in the logs"), "{entry}");
    let entry = line(&local, "no logon known");
    assert!(entry.contains("1 service"), "{entry}");
    let installed = line(&local, "service installed: updsvc");
    assert!(!installed.contains("exact"), "{installed}");
    assert!(!installed.contains("time only"), "{installed}");
}

#[test]
fn a_connection_names_at_most_eight_logons_it_can_be_of() {
    let mut one = edge("FS02", "11:00:00");
    one.candidates = (1..=12).map(LogonId).collect();
    one.candidates_more = 3;
    one.link = Link::TimeOnly;
    one.basis = "the target logged the lead's address; no session: 15 logons fit equally well; \
                 a service can act for any user, so the logon it runs in does not tell the session"
        .into();
    let mut proven = edge("FS03", "11:01:00");
    proven.logon = Some(LogonId(0x222));
    proven.basis = "made by svchost.exe as SYSTEM, logon 0x222; a system process can act for any \
                    user; a record on the lead gives logon 0x222, whose start is not in the log"
        .into();
    let mut timed = edge("FS04", "11:02:00");
    timed.logon = Some(LogonId(0x223));
    timed.link = Link::TimeOnly;
    timed.basis = "logon 0x223 of that account was active".into();
    let page = render(&with_edges(vec![one, proven, timed]), &wide(false));
    let out = section(&page, "OUT");
    let known = line(&out, "0x8, ").to_owned() + line(&out, "+7 more");
    assert!(!known.contains("0x9"), "{known}");
    in_order(&out, &["FS02", "a service can act for any user", "FS03"]);
    in_order(
        &out,
        &[
            "FS03",
            "logon 0x222",
            "not in the logs",
            "a system process can act for any",
        ],
    );
    let tails: Vec<&str> = out.lines().filter(|l| l.ends_with("; exact")).collect();
    assert_eq!(tails.len(), 1, "{out}");
    in_order(
        &out,
        &[
            "FS04",
            "0x223",
            "time only: logon 0x223 of that account was active",
        ],
    );
}

/// The kept notes of a line of many connections say which hold for few.
#[test]
fn connections_that_are_alike_are_one_line() {
    let mut all: Vec<Edge> = (0..20)
        .map(|n| edge("FS02", &format!("11:{n:02}:00")))
        .collect();
    all[7].basis += "; a service can act for any user";
    all[3].state = EdgeState::Failed;
    (all[3].logons, all[3].failures) = (0, 4);
    let page = render(&with_edges(all), &wide(false));
    let out = section(&page, "OUT");
    assert!(line(&out, "OUT ").contains("20 connections"), "{out}");
    let entry = line(&out, "38 logons in 19 connections");
    assert!(
        entry.contains("2026-03-11T11:00:00Z to 11:19:00Z"),
        "{entry}"
    );
    assert!(
        out.contains("a service can act for any user (1 of 19)"),
        "{out}"
    );
    assert!(line(&out, "failed 4 times").contains("FS02"), "{out}");
}

#[test]
fn an_address_as_the_lead_is_said_to_be_many_machines() {
    let events = vec![logon("10:00:00", "bob", "0x111", "10.0.0.254")];
    let page = render(&report(vec![ws(events)], &on("10.0.0.254")), &wide(false));
    let first = page.lines().next().unwrap();
    for text in ["10.0.0.254", "not collected", "many machines"] {
        assert!(first.contains(text), "{first}");
    }
    assert!(section(&page, "IN").contains("not collected"), "{page}");
}

#[test]
fn a_logon_without_an_id_does_not_look_unused() {
    let fields = [(
        "payload",
        "Accepted password for bob from 10.0.0.7 port 50000 ssh2",
    )];
    let page = page(vec![at("OpenSSH/Operational", 4, "10:00:00", &fields)]);
    let came = section(&page, "IN");
    assert!(came.contains("by SSH"), "{came}");
    assert!(came.contains("what ran in it is not known"), "{came}");
}

/// Everything about a session that is not certain reaches the page.
#[test]
fn what_is_not_certain_of_a_logon_is_said() {
    let mut trace = report(
        vec![ws(vec![logon("10:00:00", "bob", "0x111", "10.0.0.7")])],
        &on("WS01"),
    );
    let s = &mut trace.sessions[0];
    s.by_time.insert(Method::Smb);
    s.address_by_time = true;
    s.recovered = true;
    s.ambiguous_with = vec!["a".into(), "b".into()];
    s.ambiguous_more = 1;
    s.outbound_account = Some(r"CORP\adm".into());
    let page = render(&trace, &wide(false));
    for text in [
        "SMB by records near in time only",
        "the address by a record near in time only",
        "known only from recovered records",
        "can be the same login as at least 3 others",
        r"uses CORP\adm on other computers",
    ] {
        assert!(page.contains(text), "{text}\n{page}");
    }
}

#[test]
fn a_million_actions_take_seconds() {
    let mut trace = report(
        vec![ws(used(
            "10:00",
            "0x111",
            &[(TOOL, "tool.exe 1"), (WHOAMI, "whoami")],
        ))],
        &on("WS01"),
    );
    let many = 20_000;
    let one = trace.actions.clone();
    trace.actions = (0..many)
        .map(|n| {
            let mut a = one[n % 2].clone();
            a.id = format!("{n}");
            a.command_line = format!("tool.exe {n}");
            a
        })
        .collect();
    trace.groups[0].actions = (0..many).collect();
    let took = || {
        let start = std::time::Instant::now();
        let page = render(&trace, &wide(false));
        assert!(page.contains("20000 processes"), "{page}");
        start.elapsed()
    };
    // 50 times as much is to take a few seconds in a release build. A computer
    // that is busy makes one run slow, and a slow page makes all of them slow.
    let times: Vec<_> = (0..3).map(|_| took()).collect();
    assert!(times.iter().any(|time| time.as_secs() < 5), "{times:?}");
}

#[test]
fn a_controller_is_no_reason_to_call_a_ticket_a_logon() {
    let hosts = vec![
        ws(vec![]),
        dc(vec![ticket("10:00:00", "bob", "FS02$", "10.0.0.5")]),
    ];
    let page = render(&report(hosts, &on("WS01")), &wide(false));
    let entry = line(&section(&page, "OUT"), "FS02").to_owned();
    assert!(entry.contains("ticket requested, use not known"), "{entry}");
    assert!(!entry.contains("logon"), "{entry}");
    assert!(section(&page, "NEXT").contains("FS02"), "{page}");
}

#[test]
fn two_reasons_of_one_connection_are_not_two_connections() {
    let mut one = edge("FS02", "11:00:00");
    one.basis = "made by powershell.exe, logon 0x11 by its process ID; made by powershell.exe, \
                 logon 0x22 by its process ID"
        .into();
    let page = render(&with_edges(vec![one]), &wide(false));
    let out = section(&page, "OUT");
    in_order(&out, &["logon 0x11", "logon 0x22"]);
    assert!(!out.contains("connections have one"), "{out}");
}
