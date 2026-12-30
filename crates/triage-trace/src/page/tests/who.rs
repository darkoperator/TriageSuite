//! Who ran what, and how that is known.

use super::rules::{edge, with_edges};
use super::*;
use crate::report::tests::between;
use crate::{Host, Link, LogonId, Maker, Method};

const SSHD: &str = r"C:\Windows\System32\OpenSSH\sshd.exe";
const EVIL: &str = r"C:\w\mimikatz.exe";
const DUMP: &str = "mimikatz.exe sekurlsa::x";

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The first look, on one line.
fn head(page: &str) -> String {
    words(page.split("\nIN ").next().unwrap())
}

/// The line that sshd writes when `user` logs on from `ip`.
fn accepted(clock: &str, user: &str, ip: &str) -> RawEvent {
    let text = format!("Accepted publickey for {user} from {ip} port 7 ssh2: ECDSA SHA256:abc");
    let mut e = at("OpenSSH/Operational", 4, clock, &[("payload", &text)]);
    e.process_id = 0x1078;
    e
}

/// An SSH login, and what sshd started for it, all of it in the logs.
fn by_ssh(ran: &[(&str, &str, &str)]) -> Vec<RawEvent> {
    let system = |clock: &str, more: &[Field]| {
        let own = [
            ("SubjectUserName", "WS01$"),
            ("SubjectLogonId", "0x3e7"),
            ("ParentProcessName", SSHD),
        ];
        let fields: Vec<Field> = more.iter().chain(&own).copied().collect();
        with(process(clock, "bob", "0x3e7", SSHD, "sshd.exe"), &fields)
    };
    let server = [("NewProcessId", "0x1078"), ("ProcessId", "0xc30")];
    let child = [
        ("NewProcessId", "0x810"),
        ("ProcessId", "0x1078"),
        ("TargetUserName", "bob"),
        ("TargetDomainName", "CORP"),
        ("TargetLogonId", "0xd1965"),
    ];
    let mut events = vec![
        system("10:00:00", &server),
        accepted("10:00:01", "bob", "10.0.0.9"),
        system("10:00:02", &child),
    ];
    for (clock, image, line) in ran {
        let fields = [("ProcessId", "0x810"), ("ParentProcessName", SSHD)];
        events.push(with(process(clock, "bob", "0xd1965", image, line), &fields));
    }
    events
}

/// Integration I3.
#[test]
fn the_first_look_says_who_ran_what_once() {
    let page = page(by_ssh(&[
        ("10:01:00", EVIL, DUMP),
        ("10:02:00", TOOL, "tool.exe"),
    ]));
    let first = head(&page);
    let who = "by bob from 10.0.0.9 by SSH";
    let programs = first.split("programs from elsewhere").nth(1).unwrap();
    let (programs, commands) = programs.split_once("commands to read first").unwrap();
    assert_eq!(programs.matches(who).count(), 1, "{page}");
    assert!(programs.find(who) < programs.find(EVIL), "{page}");
    assert!(programs.find(who) < programs.find(TOOL), "{page}");
    assert_eq!(commands.matches(who).count(), 1, "{page}");
    assert!(commands.find(who) < commands.find(DUMP), "{page}");
    assert!(!first.contains("time only"), "{page}");
}

/// Integration I3: programs of the same people stand together, and each
/// program is there once.
#[test]
fn programs_stand_under_those_who_ran_them() {
    let mut events = by_ssh(&[("10:01:00", EVIL, DUMP), ("10:02:00", TOOL, "tool.exe")]);
    events.push(logon("11:00:00", "eve", "0x222", "10.0.0.7"));
    events.push(process("11:01:00", "eve", "0x222", TOOL, "tool.exe"));
    events.push(process("11:02:00", "eve", "0x222", r"C:\w\e.exe", "e.exe"));
    let first = head(&page(events));
    let programs = first.split("programs from elsewhere").nth(1).unwrap();
    let programs = programs.split("commands to read").next().unwrap();
    let eve = r"by CORP\eve from 10.0.0.7 by network logon";
    for text in [
        format!("by bob from 10.0.0.9 by SSH: {EVIL} 1x"),
        format!(r"{eve}: C:\w\e.exe 1x"),
        format!("{eve}; by bob from 10.0.0.9 by SSH: {TOOL} 2x"),
    ] {
        assert!(programs.contains(&text), "{text}\n{programs}");
    }
}

/// Integration I3: nobody is named where the logon is not known.
#[test]
fn nobody_is_named_for_what_has_no_known_logon() {
    // Two can have done it.
    let page = page(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        logon("10:00:30", "eve", "0x222", "10.0.0.7"),
        at(
            "System",
            7045,
            "10:01:00",
            &[("ServiceName", "upd"), ("ImagePath", DUMP)],
        ),
    ]);
    let first = head(&page);
    let commands = first.split("commands to read first").nth(1).unwrap();
    assert!(commands.contains("in no known logon: 2026"), "{page}");
    assert!(!commands.contains("bob") && !commands.contains("10.0.0.7"));
}

/// Integration I3: a logon whose start the logs do not hold came from nowhere
/// that is known.
#[test]
fn a_logon_without_a_start_has_an_account_and_no_source() {
    let page = page(vec![
        logon("09:00:00", "bob", "0x111", "10.0.0.7"),
        process("10:01:00", "bob", "0x999", TOOL, "tool.exe"),
    ]);
    let first = head(&page);
    let programs = first.split("programs from elsewhere").nth(1).unwrap();
    let said = r"by CORP\bob in a logon whose start is not in the logs, so from where is not known";
    assert!(programs.contains(said), "{page}");
    assert!(!programs.contains("by CORP\\bob from"), "{page}");
}

fn traced(change: impl Fn(&mut Trace)) -> String {
    let events = vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        process("10:01:00", "bob", "0x111", EVIL, DUMP),
    ];
    let mut trace = report(vec![ws(events)], &on("WS01"));
    change(&mut trace);
    head(&render(&trace, &wide(false)))
}

/// Integration I3: a link by time is never given as a fact.
#[test]
fn who_is_known_by_time_only_is_said_to_be() {
    let who = r"by CORP\bob from 10.0.0.7 by network logon";
    let sure = traced(|_| {});
    assert_eq!(sure.matches(who).count(), 2, "{sure}");
    assert!(!sure.contains("time only"), "{sure}");
    let linked = traced(|trace| trace.actions[0].link = Link::TimeOnly);
    let said = format!("{who}, time only");
    assert_eq!(linked.matches(&said).count(), 2, "{linked}");
    let address = traced(|trace| trace.sessions[0].address_by_time = true);
    let said = format!("{who} (the address by time only)");
    assert_eq!(address.matches(&said).count(), 2, "{address}");
    let way = traced(|trace| {
        trace.sessions[0].by_time.insert(Method::Smb);
    });
    assert_eq!(way.matches("(SMB by time only)").count(), 2, "{way}");
}

/// Integration I3: one command of several people has all of them.
#[test]
fn a_command_that_several_ran_names_them_all() {
    let mut events = Vec::new();
    for (n, user) in ["amy", "bob", "cid", "dan", "eve"].iter().enumerate() {
        let (id, ip) = (format!("0x{n}11"), format!("10.0.0.{}", n + 20));
        events.push(logon(&format!("1{n}:00:00"), user, &id, &ip));
        events.push(process(&format!("1{n}:01:00"), user, &id, EVIL, DUMP));
    }
    // A name for some of it is none for all of it.
    events.push(at(
        "System",
        7045,
        "16:00:00",
        &[("ServiceName", "upd"), ("ImagePath", TOOL)],
    ));
    events.push(process("16:01:00", "", "", EVIL, DUMP));
    let page = page(events);
    let first = head(&page);
    let commands = first.split("commands to read first").nth(1).unwrap();
    assert!(commands.contains(r"by CORP\eve from 10.0.0.24"), "{first}");
    assert!(
        commands.contains("; +2 more; in no known logon: 6x 2026"),
        "{first}"
    );
}

/// Integration I3: one person is not two for how a record writes the name.
#[test]
fn an_account_in_two_cases_is_one() {
    let mut events = Vec::new();
    for (n, user) in ["bob", "BOB"].iter().enumerate() {
        let id = format!("0x{n}11");
        events.push(logon(&format!("1{n}:00:00"), user, &id, "10.0.0.7"));
        events.push(process(&format!("1{n}:01:00"), user, &id, TOOL, "tool.exe"));
    }
    // Else they are on one line.
    events.push(process("11:02:00", "BOB", "0x111", CMD, "cmd.exe"));
    let first = head(&page(events)).to_lowercase();
    assert_eq!(first.matches(r"by corp\bob from").count(), 1, "{first}");
}

/// Integration I2.
#[test]
fn a_logon_id_from_the_processes_of_sshd_is_said_to_be_one() {
    let hosts = vec![ws(by_ssh(&[("10:01:00", TOOL, "x")]))];
    let mut trace = report(hosts, &on("WS01"));
    let at = trace.sessions.iter().position(|s| s.key_by.is_some());
    let at = at.expect("a login with the logon of its processes");
    let page = render(&trace, &wide(false));
    let came = words(&section(&page, "IN"));
    let said = "logon 0xd1965 (logon ID from the process records of its sshd.exe)";
    assert!(came.contains(said), "{page}");
    assert!(!came.contains("near in time"), "{page}");
    // The line of the logon has said it.
    let again = "was started by the sshd.exe that logged";
    assert!(!came.contains(again), "{page}");

    let s = &mut trace.sessions[at];
    s.by_time.insert(Method::Ssh);
    let by = s.key_by.as_mut().unwrap();
    (by.link, by.basis) = (Link::TimeOnly, "known only by its process ID".into());
    let page = render(&trace, &wide(false));
    let came = words(&section(&page, "IN"));
    let said = "logon ID from the process records of its sshd.exe, time only: known only by its \
                process ID";
    assert!(came.contains(said), "{page}");
    assert!(!came.contains("near in time"), "{page}");
}

/// Integration I2.
#[test]
fn an_ssh_login_without_a_logon_id_says_why() {
    let mut events = by_ssh(&[("10:01:00", TOOL, "x")]);
    events.push(accepted("08:00:00", "eve", "10.0.0.9"));
    let said = "no logon ID, as it came before the first process record in the logs \
                (2026-03-11T10:00:00Z)";
    let all = page(events.clone());
    assert!(words(&section(&all, "IN")).contains(said), "{all}");
    // Records of before the window can be in the logs.
    let window = between(on("WS01"), "07:00:00", "12:00:00");
    let part = render(&report(vec![ws(events)], &window), &wide(false));
    let came = words(&section(&part, "IN"));
    assert!(came.contains("eve"), "{part}");
    assert!(!came.contains("before the first process record"), "{part}");

    let eve = || vec![accepted("08:00:00", "eve", "10.0.0.9")];
    let without = page(eve());
    let came = words(&section(&without, "IN"));
    let said = "no logon ID, as no process record is in the logs";
    assert!(came.contains(said), "{without}");

    let mut trace = report(vec![ws(eve())], &on("WS01"));
    let why = "the sshd.exe started it, but another login, too";
    trace.sessions[0].contested = vec![(LogonId(0x77), why.into())];
    let page = render(&trace, &wide(false));
    let came = words(&section(&page, "IN"));
    let said = format!("not joined to logon 0x77: {why}");
    assert!(came.contains(&said), "{page}");
}

/// What ran before the window is not "nothing".
#[test]
fn a_window_says_that_nothing_is_known_of_it_alone() {
    let events = vec![logon("11:00:00", "eve", "0x222", "10.0.0.7")];
    let all = page(events.clone());
    let came = section(&all, "IN");
    assert!(!came.contains("this window"), "{all}");
    let window = between(on("WS01"), "10:00:00", "12:00:00");
    let page = render(&report(vec![ws(events)], &window), &wide(false));
    let said = "nothing is known to have run in them in this window";
    assert!(section(&page, "IN").contains(said), "{page}");
}

const GATEWAY: &str = "10.0.0.254";

/// A trace of an address that two hosts had, one after the other.
fn held() -> Trace {
    let named = |name: &str, first, last| {
        let mut host: Host = ws(vec![]);
        host.name = name.into();
        host.fqdn = format!("{name}.corp.test");
        host.computers = vec![host.fqdn.clone()];
        host.addresses[0].ip = GATEWAY.parse().unwrap();
        host.addresses[0].first = Some(time(first));
        host.addresses[0].last = Some(time(last));
        host
    };
    let came = [
        ("11:00:00", "0x1"),
        ("13:00:00", "0x2"),
        ("14:30:00", "0x3"),
    ];
    let came = came.map(|(clock, id)| logon(clock, "bob", id, GATEWAY));
    let hosts = vec![
        ws(came.to_vec()),
        named("PC02", "10:00:00", "12:00:00"),
        named("PC03", "14:00:00", "15:00:00"),
    ];
    report(hosts, &on(GATEWAY))
}

/// Integration I4.
#[test]
fn an_address_that_hosts_had_names_them_near_the_top() {
    let page = render(&held(), &wide(false));
    let top: Vec<&str> = page.lines().take(8).collect();
    let top = words(&top.join("\n"));
    for text in [
        "trace it by name",
        "PC02 from 2026-03-11T11:00:00Z to 2026-03-11T12:00:00Z",
        "PC03 from 2026-03-11T14:00:00Z to 2026-03-11T14:30:00Z",
        "no single known host",
    ] {
        assert!(top.contains(text), "{text}\n{page}");
    }
    assert!(!super::page(vec![]).contains("trace it by name"));
}

/// Integration I4: the hosts are limited, and the rest is counted.
#[test]
fn an_address_of_many_hosts_counts_the_rest() {
    let mut trace = held();
    let mut gaps = trace.gaps.iter_mut();
    let gap = gaps.find(|gap| gap.kind == "address_held_by");
    gap.unwrap().items = (0..25).map(|n| format!("PC{n} from a to b")).collect();
    let page = render(&trace, &wide(false));
    let top = head(&page);
    assert!(top.contains("PC9 from a"), "{page}");
    assert!(!top.contains("PC10 from a"), "{page}");
    assert!(top.contains("+15 more (gaps.csv)"), "{page}");
}

fn maker(program: &str, logon: Option<u64>, pid: Option<u32>) -> Maker {
    Maker {
        program: program.into(),
        account: r"CORP\bob".into(),
        logon: logon.map(LogonId),
        pid,
        service: false,
        credentials_only: false,
    }
}

/// The lines of the actions that connected, when an edge has these makers.
fn connected(made_by: Vec<Maker>, basis: &str) -> Vec<String> {
    let ran = |clock, pid| {
        let e = process(clock, "bob", "0x111", TOOL, &format!("tool.exe {pid}"));
        with(e, &[("NewProcessId", pid)])
    };
    let events = vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        ran("10:01:00", "0x500"),
        ran("10:02:00", "0x600"),
    ];
    let mut trace = report(vec![ws(events)], &on("WS01"));
    let mut e = edge("FS02", "11:00:00");
    (e.made_by, e.basis) = (made_by, basis.into());
    e.session = Some(trace.sessions[0].id.clone());
    e.logon = Some(LogonId(0x111));
    trace.groups[0].edges = vec![0];
    trace.edges = vec![e];
    let page = render(&trace, &wide(false));
    let came = section(&page, "IN");
    let lines = came
        .lines()
        .filter(|line| line.contains("connected to FS02"));
    lines.map(str::to_owned).collect()
}

/// Integration I1.
#[test]
fn a_program_connected_when_the_edge_names_its_logon_and_process() {
    // The one of that process ID, not the last of the name.
    let by_id = connected(vec![maker("Tool.exe", Some(0x111), Some(0x500))], "");
    assert_eq!(by_id.len(), 1, "{by_id:?}");
    assert!(by_id[0].contains("0x500"), "{by_id:?}");
    let by_name = connected(vec![maker("tool.exe", Some(0x111), None)], "");
    assert_eq!(by_name.len(), 1, "{by_name:?}");
    assert!(by_name[0].contains("0x600"), "{by_name:?}");
    // Another logon's, another process, and one that is known by its ID alone.
    let words = r"made by tool.exe as CORP\bob, logon 0x111";
    for other in [
        maker("tool.exe", Some(0x222), None),
        maker("tool.exe", Some(0x111), Some(0x700)),
        maker("", None, Some(0x600)),
    ] {
        let found = connected(vec![other.clone()], words);
        assert!(found.is_empty(), "{other:?}: {found:?}");
    }
    assert!(connected(Vec::new(), words).is_empty());
}

/// Integration I5: that the maker can act for others is never cut.
#[test]
fn what_a_service_made_can_be_for_others_whatever_is_cut() {
    let many = (1..20).map(|n| format!("reason {}", "x".repeat(n)));
    let many = many.collect::<Vec<_>>().join("; ");
    let caveat = "a service can act for another user: the session is where its program ran";
    let mut said = edge("FS02", "11:00:00");
    said.basis = format!("{many}; {caveat}");
    let mut unsaid = edge("FS03", "11:01:00");
    unsaid.basis = format!("one; {many}");
    let system = maker("svchost.exe", Some(0x3e7), Some(700));
    unsaid.made_by = vec![Maker {
        service: true,
        ..system
    }];
    let page = render(&with_edges(vec![said, unsaid]), &wide(false));
    let out = words(&section(&page, "OUT"));
    assert!(out.contains(caveat), "{page}");
    let after = out.split("FS03").nth(1).unwrap();
    let field = "made by a service or the kernel, which can act for any user";
    assert!(after.contains(field), "{page}");
}

/// Integration I6: the run has no process record; the program can have some.
#[test]
fn prefetch_says_that_the_run_has_no_process_record() {
    let mut host = ws(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        process("10:01:00", "bob", "0x111", TOOL, "tool.exe"),
    ]);
    let run = |clock| PrefetchRun {
        exe: "TOOL.EXE".into(),
        time: time(clock),
        file: "TOOL.EXE-1.pf".into(),
    };
    host.prefetch = vec![run("10:01:00"), run("12:00:00")];
    let page = render(&report(vec![host], &on("WS01")), &wide(false));
    let local = words(&section(&page, "LOCAL"));
    let said = "1 Prefetch run of 1 program, with no process record of that program near its time";
    assert!(local.contains(said), "{page}");
    let first = head(&page);
    let said = "runs known only from Prefetch, by the program's name alone";
    assert!(first.contains(said), "{page}");
}
