//! Whole intrusions, and whether the page shows the attacker's part of each.

use super::taken_up::words;
use super::*;
use crate::report::tests::host;
use crate::ActionKind;

const ELSEWHERE: &str = "10.0.5.5";

/// A network logon by NTLM of a client that calls itself `name`.
fn ntlm(clock: &str, user: &str, id: &str, ip: &str, name: &str) -> RawEvent {
    let more = [
        ("WorkstationName", name),
        ("AuthenticationPackageName", "NTLM"),
    ];
    with(logon(clock, user, id, ip), &more)
}

/// An access to a share. `file` is "" for a 5140.
fn share(clock: &str, (user, id, ip): (&str, &str, &str), of: (&str, &str, &str)) -> RawEvent {
    let (name, file, mask) = of;
    let name = format!(r"\\*\{name}");
    let fields = [
        ("SubjectUserName", user),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", id),
        ("IpAddress", ip),
        ("ShareName", &*name),
        ("RelativeTargetName", file),
        ("AccessMask", mask),
    ];
    let id = if file.is_empty() { 5140 } else { 5145 };
    at("Security", id, clock, &fields)
}

fn see(hosts: Vec<crate::Host>, lead: &str) -> (Trace, String) {
    let trace = report(hosts, &on(lead));
    let page = render(&trace, &wide(false));
    (trace, page)
}

/// The controller, which shows where two computers are.
fn controller(mut events: Vec<RawEvent>) -> crate::Host {
    for clock in ["07:30:00", "09:30:00", "11:30:00"] {
        events.push(ticket(clock, "WS01$", "WS01$", "10.0.0.5"));
        events.push(ticket(clock, "WS02$", "WS02$", "10.0.0.6"));
    }
    host("DC01", "10.0.0.1", events)
}

/// The names of a controller's account relayed to it, or used with its hash.
fn as_controller(ip: &str) -> Vec<RawEvent> {
    let by = ("DC01$", "0xb1000", ip);
    vec![
        ntlm("10:00:00", "DC01$", "0xb1000", ip, "KALI"),
        ntlm("10:00:01", "DC01$", "0xb1001", ip, "KALI"),
        ntlm("10:00:02", "DC01$", "0xb1002", ip, "KALI"),
        share("10:00:03", by, ("IPC$", "drsuapi", "0x3")),
        share("10:00:04", by, ("IPC$", "samr", "0x3")),
    ]
}

#[test]
fn the_controllers_own_account_from_another_address_is_shown() {
    let (trace, page) = see(vec![controller(as_controller(ELSEWHERE))], "DC01");
    let inbound = words(&section(&page, "IN"));
    assert!(inbound.contains(r"3 logons"), "{page}");
    assert!(inbound.contains(r"CORP\DC01$ from 10.0.5.5"), "{page}");
    assert!(
        inbound.contains(
            "the computer account of DC01, from an address that is not known to be its own"
        ),
        "{page}"
    );
    assert!(inbound.contains("drsuapi"), "{page}");
    assert!(
        section(&page, "NEXT").contains("10.0.5.5: 3 logons"),
        "{page}"
    );
    assert!(
        !page.contains("in routine traffic alone: 10.0.5.5"),
        "{page}"
    );
    assert!(trace.sessions.iter().all(|s| s.routine.is_none()));
    let row = &records(&written(&trace)["sessions.csv"])[0];
    assert!(row["basis"].contains("not known to be its own"), "{row:?}");
}

#[test]
fn a_computers_account_from_another_known_host_is_shown() {
    let by = ("WS01$", "0xb1000", "10.0.0.6");
    let events = vec![
        ntlm("10:00:00", "WS01$", "0xb1000", "10.0.0.6", "WS02"),
        share("10:00:01", by, ("C$", r"Users\x\secret.kdbx", "0x1")),
    ];
    let app = host("APP03", "10.0.0.9", events);
    let both = vec![at_work("WS01", "10.0.0.5"), at_work("WS02", "10.0.0.6")];
    let (_, page) = see(vec![app, controller(both)], "APP03");
    let inbound = words(&section(&page, "IN"));
    assert!(
        inbound.contains(r"CORP\WS01$ from 10.0.0.6 (WS02)"),
        "{page}"
    );
    assert!(
        inbound.contains(
            "the computer account of WS01, from an address that the records give to WS02"
        ),
        "{page}"
    );
    assert!(inbound.contains("secret.kdbx"), "{page}");
    assert!(section(&page, "NEXT").contains("WS02"), "{page}");
}

#[test]
fn a_computers_account_from_an_address_of_nobody_is_named_in_the_gaps() {
    let by = ("WS02$", "0xb1000", ELSEWHERE);
    let events = vec![
        ntlm("10:00:00", "WS02$", "0xb1000", ELSEWHERE, "KALI"),
        share("10:00:01", by, ("IPC$", "svcctl", "0x3")),
        share("10:00:01", by, ("IPC$", "winreg", "0x3")),
        share("10:00:03", by, ("ADMIN$", r"Temp\aBcD.tmp", "0x120089")),
        logon("11:00:00", "WS01$", "0xb2000", "10.0.0.5"),
    ];
    let app = host("APP03", "10.0.0.9", events);
    let (trace, page) = see(
        vec![app, controller(vec![at_work("WS02", "10.0.0.6")])],
        "APP03",
    );
    let gap = trace
        .gaps
        .iter()
        .find(|gap| gap.kind == "computer_account_from");
    let gap = gap.unwrap_or_else(|| panic!("{page}"));
    assert_eq!(gap.count, Some(1));
    assert_eq!(gap.items.len(), 1, "{:?}", gap.items);
    for part in [
        r"CORP\WS02$ from 10.0.5.5; its own tickets came from 10.0.0.6 (1",
        "KALI",
        "ADMIN$",
        "svcctl",
    ] {
        assert!(gap.summary.contains(part), "{part}: {}", gap.summary);
    }
    assert!(
        !page.contains("in routine traffic alone: 10.0.5.5"),
        "{page}"
    );
    assert!(page.contains("in routine traffic alone: WS01"), "{page}");
}

/// The other side: what computers do by themselves stays out of the way.
#[test]
fn a_computers_account_from_its_own_addresses_stays_routine() {
    let is_quiet = |ip: &str, user: &str| {
        let own = logon("10:00:00", user, "0xb1000", ip);
        let dc = controller(vec![at_work("WS01", "10.0.0.5"), own]);
        let (trace, page) = see(vec![dc], "DC01");
        let gaps = trace.gaps.iter();
        let gaps = gaps
            .filter(|gap| gap.kind == "computer_account_from")
            .count();
        let mut sessions = trace.sessions.iter();
        let own = sessions.find(|s| s.account.ends_with(user)).unwrap();
        assert!(own.routine.is_some(), "{ip}: {page}");
        gaps == 0
    };
    assert!(is_quiet("10.0.0.5", "WS01$"));
    assert!(is_quiet("10.0.0.1", "DC01$"));
    assert!(is_quiet("::1", "DC01$"));
    // Every host has such an address for itself, and no hive or lease has it.
    assert!(is_quiet("fe80::5", "DC01$"));
    // Of its addresses of this kind none is known.
    assert!(!is_quiet("2001:db8::5", "DC01$"));
    // Nobody is known to have it.
    assert!(!is_quiet("10.0.7.7", "WS01$"));
}

#[test]
fn an_address_the_host_can_have_had_before_its_lease_proves_nothing() {
    let mut dc = controller(vec![logon("08:00:00", "DC01$", "0xb1000", "10.0.0.77")]);
    dc.addresses[0].first = Some(time("09:00:00"));
    let (trace, _) = see(vec![dc], "DC01");
    assert!(trace.sessions[0].routine.is_some());
}

/// WS01 was OLD01 until 08:00. A new computer has that name since, or whoever
/// says so.
fn renamed(is_told: bool) -> crate::Host {
    let mut host = ws(vec![logon("09:00:00", "bob", "0x111", "10.0.0.7")]);
    host.computers.insert(0, "OLD01.corp.test".into());
    if is_told {
        let change = (time("08:00:00"), time("08:01:00"));
        host.former.insert("OLD01.corp.test".into(), change);
    }
    host
}

#[test]
fn a_former_name_is_of_its_computer_until_it_was_renamed() {
    let events = vec![
        ticket("07:00:00", "OLD01$", "OLD01$", "10.0.0.40"),
        logon("07:10:00", "bob", "0xa1", "10.0.0.40"),
        with(
            logon("07:20:00", "bob", "0xa2", "-"),
            &[("WorkstationName", "OLD01")],
        ),
        ticket("11:59:00", "OLD01$", "OLD01$", "10.0.0.50"),
        logon("12:00:00", "bob", "0xb1", "10.0.0.50"),
        with(
            logon("12:10:00", "bob", "0xb2", "-"),
            &[("WorkstationName", "OLD01")],
        ),
    ];
    for is_told in [true, false] {
        let hosts = vec![host("DC01", "10.0.0.1", events.clone()), renamed(is_told)];
        let (trace, page) = see(hosts, "DC01");
        let of = |id: u64| {
            let is_it = |s: &&crate::Session| s.key.is_some_and(|key| key.logon.0 == id);
            let s = trace.sessions.iter().find(is_it).unwrap();
            trace.clients.get(&s.id).map(String::as_str)
        };
        assert_eq!(of(0xb1), Some("OLD01"), "{page}");
        assert_eq!(
            of(0xa1),
            Some(if is_told { "WS01" } else { "OLD01" }),
            "{page}"
        );
        // The new one was not collected, and has to be.
        let next = trace.next.iter().find(|next| next.name == "OLD01");
        let next = next.unwrap_or_else(|| panic!("{page}"));
        assert_eq!(next.inbound, if is_told { 2 } else { 4 }, "{page}");
        assert!(next.note.contains("WS01 had this name before"), "{page}");
    }
}

#[test]
fn the_former_name_on_the_host_itself_is_another_computer_later() {
    let named = |clock, id| {
        with(
            logon(clock, "bob", id, "-"),
            &[("WorkstationName", "OLD01")],
        )
    };
    let mut host = ws(vec![named("07:00:00", "0xa1"), named("12:00:00", "0xa2")]);
    let former = renamed(true);
    (host.computers, host.former) = (former.computers, former.former);
    let (trace, _) = see(vec![host], "WS01");
    let names: Vec<&str> = trace.sessions.iter().map(|s| &*s.from_name).collect();
    assert_eq!(names, ["", "OLD01"]);
}

#[test]
fn asking_for_a_former_name_gives_the_host_unless_another_has_it() {
    let hosts = vec![renamed(true), controller(vec![])];
    assert_eq!(report(hosts, &on("OLD01")).lead, "WS01");
    let later = ticket("12:00:00", "OLD01$", "OLD01$", "10.0.0.50");
    let hosts = vec![renamed(true), controller(vec![later])];
    let trace = report(hosts, &on("OLD01"));
    assert_eq!(trace.lead, "OLD01");
    let gap = &trace.gaps[0];
    assert_eq!(gap.kind, "other_name_asked");
    assert!(
        gap.summary.contains("WS01 had that name before"),
        "{}",
        gap.summary
    );
}

/// A service in the System log, which gives its installer and no logon ID.
fn installed(clock: &str, sid: &str, name: &str, command: &str) -> RawEvent {
    let fields = [("ServiceName", name), ("ImagePath", command)];
    RawEvent {
        user_sid: sid.to_owned(),
        ..at("System", 7045, clock, &fields)
    }
}

/// Users of a file server, with three logons each and a file read in each.
fn office(users: usize) -> Vec<RawEvent> {
    let mut events = Vec::new();
    for user in 0..users {
        let (name, ip) = (format!("user{user:02}"), format!("10.0.3.{}", user + 1));
        for visit in 0..3 {
            let (clock, id) = (
                format!("0{}:{user:02}:00", 7 + visit),
                format!("{:#x}", 0xc0000 + user * 16 + visit),
            );
            events.push(logon(&clock, &name, &id, &ip));
            events.push(share(&clock, (&name, &id, &ip), ("Data", "x.docx", "0x1")));
        }
    }
    events
}

#[test]
fn who_installed_a_service_comes_before_the_busiest_clients() {
    let mut events = office(30);
    events.push(ntlm("11:30:00", "bob", "0xb1000", ELSEWHERE, "KALI"));
    events.push(service("11:30:02", "0xb1000", "upd", r"C:\Windows\upd.exe"));
    let (_, page) = see(vec![ws(events)], "WS01");
    for start in ["collect next: 10.0.5.5, ", "logons, from 10.0.5.5 "] {
        assert!(words(&page).contains(start), "{start}: {page}");
    }
    let next = section(&page, "NEXT");
    assert!(next.lines().nth(1).unwrap().contains("10.0.5.5"), "{next}");
    assert!(
        next.contains("those whose logons did something notable first"),
        "{next}"
    );
}

#[test]
fn who_used_an_administrative_share_is_not_cut() {
    let mut events = office(30);
    let by = ("svc_backup", "0xb1000", ELSEWHERE);
    events.push(ntlm("11:30:00", by.0, by.1, by.2, "KALI"));
    events.push(share(
        "11:30:02",
        by,
        ("C$", r"Windows\NTDS\ntds.dit", "0x1"),
    ));
    let (_, page) = see(vec![ws(events)], "WS01");
    let inbound = section(&page, "IN");
    let first = inbound.lines().nth(1).unwrap();
    assert!(first.contains(r"[1] 1 logon"), "{page}");
    assert!(first.contains(r"CORP\svc_backup from 10.0.5.5"), "{page}");
    assert!(inbound.contains("ntds.dit"), "{page}");
    assert!(page.contains("collect next: 10.0.5.5, "), "{page}");
    // Reading an ordinary one is what clients do.
    assert!(!inbound.contains("used C$"), "{page}");
}

#[test]
fn cut_lines_that_used_an_administrative_share_are_named() {
    let mut events = Vec::new();
    for user in 0..24 {
        let (name, ip) = (format!("adm{user:02}"), format!("10.0.4.{}", user + 1));
        let (clock, id) = (format!("08:{user:02}:00"), format!("{:#x}", 0xd0000 + user));
        events.push(logon(&clock, &name, &id, &ip));
        events.push(share(&clock, (&name, &id, &ip), ("ADMIN$", "x.log", "0x1")));
    }
    let page = words(&page(events));
    let cut = page
        .split("+4 more lines")
        .nth(1)
        .unwrap_or_else(|| panic!("{page}"));
    let expected = r"used ADMIN$ or a drive share: CORP\adm20 from 10.0.4.21, CORP\adm21 from";
    assert!(cut.contains(expected), "{page}");
    assert!(cut.contains(r"CORP\adm23 from 10.0.4.24"), "{page}");
}

#[test]
fn of_several_open_sessions_the_candidates_are_named() {
    let events = vec![
        logon("09:00:00", "bob", "0xa0000", "10.0.1.99"),
        logon("09:10:00", "bob", "0xa0001", "10.0.1.98"),
        logon("09:20:00", "bob", "0xa0002", "10.0.1.97"),
        ntlm("10:00:00", "bob", "0xb1000", ELSEWHERE, "KALI"),
        installed("10:00:02", BOB, "upd", r"C:\Windows\upd.exe"),
    ];
    let (trace, page) = see(vec![ws(events)], "WS01");
    let service = &trace.actions[0];
    assert_eq!(service.session, None);
    let basis = &service.basis;
    assert!(basis.contains("4 sessions of the same user"), "{basis}");
    // The latest to begin first, and never as the one.
    let one_of = "one of CORP\\bob from 10.0.5.5 (calls itself KALI) (logon 0xb1000), \
                  CORP\\bob from 10.0.1.97";
    assert!(basis.contains(one_of), "{basis}");
    assert!(basis.contains("+1 more"), "{basis}");
    assert!(
        words(&page).contains("one of CORP\\bob from 10.0.5.5"),
        "{page}"
    );
}

/// The owner has a desktop open, and the 4624 of whoever used his name from
/// another computer is lost.
#[test]
fn a_logon_without_its_start_is_one_that_was_open() {
    let by = ("bob", "0xb1000", "10.0.1.20");
    let owner = [("LogonType", "10")];
    let write = share("10:00:01", by, ("ADMIN$", "upd.exe", "0x2"));
    let write = with(write, &[("SubjectUserSid", BOB)]);
    let events = vec![
        with(logon("09:00:00", "bob", "0xa0000", "10.0.1.99"), &owner),
        write,
        installed("10:00:02", BOB, "upd", r"%SystemRoot%\upd.exe"),
    ];
    let (trace, page) = see(vec![ws(events)], "WS01");
    let is_service = |a: &&crate::Action| a.kind == ActionKind::Service;
    let service = trace.actions.iter().find(is_service).unwrap();
    assert_eq!(service.session, None, "{}", service.basis);
    assert!(
        !service.basis.contains("the only session"),
        "{}",
        service.basis
    );
    for text in [
        "from 10.0.1.99 (logon 0xa0000)",
        "from 10.0.1.20 by its share records, whose start is not in the logs (logon 0xb1000)",
    ] {
        assert!(service.basis.contains(text), "{text}: {}", service.basis);
    }
    let inbound = words(&section(&page, "IN"));
    let known =
        r"CORP\bob, logon 0xb1000: start is not in the logs, from 10.0.1.20 by its share records";
    assert!(inbound.contains(known), "{page}");
    let next = section(&page, "NEXT");
    assert!(next.lines().nth(1).unwrap().contains("10.0.1.20"), "{page}");
    let files = written(&trace);
    let shares = records(&files["actions.csv"]);
    let row = shares.iter().find(|row| row["kind"] == "share").unwrap();
    assert_eq!(row["from_ip"], "10.0.1.20");
    assert!(
        row["basis"].contains("the share record gives the address 10.0.1.20"),
        "{row:?}"
    );
}

/// Without another, what is known of it is said, and it is no session.
#[test]
fn a_logon_without_its_start_alone_is_named_and_not_linked() {
    let by = ("bob", "0xb1000", "10.0.1.20");
    let write = share("10:00:01", by, ("ADMIN$", "upd.exe", "0x2"));
    let events = vec![
        with(write, &[("SubjectUserSid", BOB)]),
        installed("10:00:02", BOB, "upd", r"C:\Windows\upd.exe"),
        // It had logged off by then.
        with(
            logoff("10:30:00", "bob", "0xb1000"),
            &[("TargetUserSid", BOB)],
        ),
        installed("11:00:00", BOB, "late", r"C:\Windows\late.exe"),
    ];
    let (trace, _) = see(vec![ws(events)], "WS01");
    let services = trace
        .actions
        .iter()
        .filter(|a| a.kind == ActionKind::Service);
    let [first, late] = services.collect::<Vec<_>>()[..] else {
        panic!("{:?}", trace.actions);
    };
    assert!(
        first.basis.contains("from 10.0.1.20 by its share records"),
        "{}",
        first.basis
    );
    assert!(!late.basis.contains("10.0.1.20"), "{}", late.basis);
    assert!(first.session.is_none() && late.session.is_none());
}

/// A program that the System log's service started as SYSTEM.
fn as_system(clock: &str, image: &str, line: &str, ids: [&str; 2], parent: &str) -> RawEvent {
    let fields = [
        ("SubjectUserSid", "S-1-5-18"),
        ("SubjectUserName", "FS02$"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", "0x3e7"),
        ("NewProcessId", ids[0]),
        ("ProcessId", ids[1]),
        ("NewProcessName", image),
        ("ParentProcessName", parent),
        ("CommandLine", line),
    ];
    at("Security", 4688, clock, &fields)
}

/// A service installed from another computer goes on as the system.
fn went_on_as_system(name: &str) -> (Trace, String) {
    let (dropped, system32) = (r"C:\Windows\kXwq.exe", r"C:\Windows\System32\");
    let (cmd, wmic) = (
        format!("{system32}cmd.exe"),
        format!(r"{system32}wbem\{name}"),
    );
    let used = [
        ("SubjectUserSid", "S-1-5-18"),
        ("SubjectUserName", "FS02$"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", "0x3e7"),
        ("TargetUserName", "da_root"),
        ("TargetDomainName", "CORP"),
        ("TargetServerName", "DC01"),
        ("ProcessId", "0x500"),
        ("ProcessName", &*format!(r"{system32}wbem\WMIC.exe")),
    ];
    let start = [
        ("TargetUserSid", "S-1-5-18"),
        ("TargetUserName", "SYSTEM"),
        ("TargetDomainName", "NT AUTHORITY"),
        ("LogonType", "0"),
        ("IpAddress", "-"),
    ];
    let events = vec![
        at("System", 12, "07:00:00", &[]),
        with(logon("07:00:01", "SYSTEM", "0x3e7", "-"), &start),
        ntlm("09:33:03", "bob", "0x83001", ELSEWHERE, "WS01"),
        installed("09:33:05", BOB, "WinMgmtHelper", dropped),
        as_system(
            "09:33:06",
            dropped,
            dropped,
            ["0x300", "0x200"],
            &format!("{system32}services.exe"),
        ),
        as_system("09:33:20", &cmd, "cmd.exe", ["0x400", "0x300"], dropped),
        as_system(
            "09:40:00",
            &wmic,
            "wmic /node:DC01 process call create x",
            ["0x500", "0x400"],
            &cmd,
        ),
        at("Security", 4648, "09:40:01", &used),
    ];
    see(vec![host("FS02", "10.0.0.7", events)], "FS02")
}

#[test]
fn what_a_service_did_as_the_system_is_not_nothing() {
    let (trace, page) = went_on_as_system("WMIC.exe");
    assert!(
        trace.edges.iter().any(|e| e.to.to_string() == "DC01"),
        "{page}"
    );
    assert!(!page.contains("nothing is known to have run"), "{page}");
    let inbound = words(&section(&page, "IN"));
    assert!(
        inbound.contains("connected to DC01 (OUT), by time only"),
        "{page}"
    );
    let out = words(&section(&page, "OUT"));
    let said = "WMIC.exe (process 1280), which made it, is under [1] by time only";
    assert!(out.contains(said), "{page}");
}

#[test]
fn a_program_of_another_name_did_not_connect() {
    let (_, page) = went_on_as_system("wbemtest.exe");
    assert!(!page.contains("connected to DC01"), "{page}");
    assert!(!page.contains("which made it"), "{page}");
}

/// Velociraptor's name is as easy to take as any other.
#[test]
fn a_program_that_is_the_collector_by_its_name_alone_is_not_put_last() {
    let ran = |id: &str, image: &str| {
        let mut events = vec![
            process("10:01:00", "bob", id, image, "collector.exe -x"),
            process(
                "10:02:00",
                "bob",
                id,
                r"C:\Windows\System32\whoami.exe",
                "whoami",
            ),
        ];
        events.push(logon("10:00:00", "bob", id, ELSEWHERE));
        events
    };
    for image in [
        r"C:\Program Files\Kit\collector.exe",
        r"C:\Users\Public\collector.exe",
    ] {
        let mut events = ran("0x222", image);
        for user in 0..4 {
            let id = format!("0x33{user}");
            events.push(logon("09:00:00", "eve", &id, "10.0.0.9"));
        }
        let (_, page) = see(vec![ws(events)], "WS01");
        // One from elsewhere is notable, as any other is.
        let is_next = words(&page).contains("collect next: 10.0.5.5, ");
        assert_eq!(is_next, image.contains("Public"), "{page}");
        let first = section(&page, "IN").lines().nth(1).unwrap().to_owned();
        assert!(first.contains("bob"), "{page}");
    }
}

#[test]
fn a_sid_has_the_one_name_that_the_records_give_it() {
    let named = |clock: &str, user: &str| {
        with(
            logon(clock, user, "0x99", "10.0.0.7"),
            &[("TargetUserSid", BOB)],
        )
    };
    let end = || logoff("09:30:00", "bob", "0x99");
    let service = || installed("12:00:00", BOB, "upd", r"C:\Windows\upd.exe");
    let (trace, _) = see(
        vec![ws(vec![named("08:00:00", "bob"), end(), service()])],
        "WS01",
    );
    assert_eq!(trace.actions[0].account, r"CORP\bob");
    assert_eq!(trace.actions[0].account_sid, BOB);
    let row = &records(&written(&trace)["actions.csv"])[0];
    assert_eq!(row["account_sid"], BOB);

    // One that was renamed has two.
    let events = vec![
        named("08:00:00", "bob"),
        named("09:00:00", "bobby"),
        end(),
        service(),
    ];
    let (trace, _) = see(vec![ws(events)], "WS01");
    assert_eq!(trace.actions[0].account, BOB);
    assert_eq!(trace.actions[0].account_sid, "");
}

#[test]
fn an_elevated_logon_is_one_logon() {
    let half = |clock: &str, id: &str, other: &str| {
        with(
            logon(clock, "bob", id, "10.0.0.7"),
            &[("TargetLinkedLogonId", other)],
        )
    };
    let events = vec![
        half("10:00:00", "0x111", "0x222"),
        half("10:00:00", "0x222", "0x111"),
    ];
    let (_, page) = see(vec![ws(events)], "WS01");
    assert!(page.contains("came in: 1 logon, from 10.0.0.7"), "{page}");
    assert!(page.contains("[1] 1 logon, "), "{page}");
    assert!(page.contains("0x111") && page.contains("0x222"), "{page}");

    // Two that are not each other's halves are two.
    let events = vec![
        half("10:00:00", "0x111", "0x222"),
        half("10:00:00", "0x333", "0x444"),
    ];
    let (_, page) = see(vec![ws(events)], "WS01");
    assert!(page.contains("came in: 2 logons"), "{page}");
}

/// The client of a tunnel is named by the controller alone.
#[test]
fn the_name_that_a_4776_gives_its_client_is_shown() {
    let check = |clock: &str, name: &str| {
        let fields = [
            ("TargetUserName", "bob"),
            ("Workstation", name),
            ("Status", "0x0"),
        ];
        at("Security", 4776, clock, &fields)
    };
    let came = || {
        let desktop = [
            ("LogonType", "10"),
            ("AuthenticationPackageName", "Negotiate"),
        ];
        vec![with(
            logon("10:00:01", "bob", "0x111", "10.0.0.6"),
            &desktop,
        )]
    };
    let page_of = |checks: Vec<RawEvent>| see(vec![ws(came()), controller(checks)], "WS01");
    let (trace, page) = page_of(vec![check("10:00:00", "KALI")]);
    let said = "a 4776 of DC01 within 5 seconds, for an account of this name, has a client that \
                calls itself KALI";
    assert!(words(&section(&page, "IN")).contains(said), "{page}");
    let row = &records(&written(&trace)["sessions.csv"])[0];
    assert!(row["basis"].contains("calls itself KALI"), "{row:?}");
    // The client is known by that name, or two gave theirs, or it was later.
    let two = vec![check("10:00:00", "KALI"), check("10:00:02", "PC7")];
    for checks in [
        vec![check("10:00:00", "WS02")],
        two,
        vec![check("10:01:00", "KALI")],
    ] {
        let (_, page) = page_of(checks);
        assert!(!page.contains("calls itself"), "{page}");
    }
}

/// A user of a computer, by a record that gives the computer's name and address.
fn at_work(name: &str, ip: &str) -> RawEvent {
    ntlm("07:45:00", "eve", "0xa0001", ip, name)
}

/// The summaries of the gaps of a kind.
fn gaps_of(trace: &Trace, kind: &str) -> String {
    let gaps = trace.gaps.iter().filter(|gap| gap.kind == kind);
    let texts: Vec<&str> = gaps.map(|gap| &*gap.summary).collect();
    texts.join("\n")
}

const LIKE: &str = "named like a computer's: a managed service account, a cluster name, or a \
                    computer known by its tickets alone. If it is a computer, and the address is \
                    not its own, somebody used its secret or relayed its logon: ";

/// That `user` counts as routine, and that GAPS names it with `from` and says of
/// no computer that it is misused.
fn is_named_without_blame(hosts: Vec<crate::Host>, user: &str, from: &[&str]) {
    let (trace, page) = see(hosts, "APP03");
    let account = format!(r"CORP\{user}");
    let own = || trace.sessions.iter().filter(|s| s.account == account);
    assert!(own().count() > 0, "{page}");
    assert!(own().all(|s| s.routine.is_some()), "{page}");
    let said = gaps_of(&trace, "account_like_computer");
    assert!(said.contains(LIKE), "{page}");
    for ip in from {
        assert!(said.contains(&format!("{account} from {ip}")), "{page}");
        assert!(
            !words(&page).contains(&format!("collect next: {ip}")),
            "{page}"
        );
    }
    let blamed = gaps_of(&trace, "computer_account_from");
    assert!(!blamed.contains(user), "{page}");
}

#[test]
fn a_managed_service_account_is_no_stolen_computer_account() {
    let used = |ip: &str| logon("10:00:00", "gmsa_sql$", "0xb1000", ip);
    let app = |events: Vec<RawEvent>| host("APP03", "10.0.0.9", events);
    // On a server that is known, without tickets of the account.
    let hosts = vec![
        app(vec![at_work("WS02", "10.0.0.6"), used("10.0.0.6")]),
        controller(vec![]),
    ];
    is_named_without_blame(hosts, "gmsa_sql$", &["10.0.0.6"]);
    // On a server that nothing names.
    let hosts = vec![app(vec![used("10.0.7.7")]), controller(vec![])];
    is_named_without_blame(hosts, "gmsa_sql$", &["10.0.7.7"]);

    // With tickets of both. The server's own logons are nobody's misuse.
    let tickets = || {
        let of = |clock: &str| ticket(clock, "gmsa_sql$", "APP03$", "10.0.0.6");
        let server = at_work("WS02", "10.0.0.6");
        controller(vec![server, of("07:20:00"), of("09:45:00"), of("11:45:00")])
    };
    let server = logon("10:05:00", "WS02$", "0xb2000", "10.0.0.6");
    let hosts = || vec![app(vec![used("10.0.0.6"), server.clone()]), tickets()];
    is_named_without_blame(hosts(), "gmsa_sql$", &["10.0.0.6"]);
    let (trace, page) = see(hosts(), "APP03");
    assert_eq!(gaps_of(&trace, "computer_account_from"), "", "{page}");
    let like = gaps_of(&trace, "account_like_computer");
    assert!(!like.contains("WS02$"), "{page}");

    // On two servers, with tickets from one of them.
    let events = vec![
        used("10.0.0.6"),
        logon("10:10:00", "gmsa_sql$", "0xb3000", "10.0.0.5"),
    ];
    let hosts = vec![app(events), tickets()];
    let one = &items_of(&hosts);
    assert_eq!(one.len(), 2, "{one:?}");
    let away = "10.0.0.5, which tickets give to WS01; its own tickets came from 10.0.0.6 (";
    assert!(one[0].contains(away), "{one:?}");
    let home = "10.0.0.6, which tickets give to it and to WS02 (";
    assert!(one[1].contains(home), "{one:?}");
    is_named_without_blame(hosts, "gmsa_sql$", &["10.0.0.6", "10.0.0.5"]);

    // With tickets from both.
    let both = ["07:21:00", "11:46:00"].map(|c| ticket(c, "gmsa_sql$", "APP03$", "10.0.0.5"));
    let own = ["07:20:00", "11:45:00"].map(|c| ticket(c, "gmsa_sql$", "APP03$", "10.0.0.6"));
    let events = vec![
        used("10.0.0.6"),
        logon("10:10:00", "gmsa_sql$", "0xb3000", "10.0.0.5"),
    ];
    let tickets = controller(both.into_iter().chain(own).collect());
    let hosts = vec![app(events), tickets];
    for (ip, server) in [("10.0.0.5", "WS01"), ("10.0.0.6", "WS02")] {
        let said = format!("{ip}, which tickets give to it and to {server} (1 logon)");
        let items = items_of(&hosts);
        assert!(items.iter().any(|item| item.contains(&said)), "{items:?}");
    }
    is_named_without_blame(hosts, "gmsa_sql$", &["10.0.0.6", "10.0.0.5"]);
}

/// What GAPS says of each account named like a computer's.
fn items_of(hosts: &[crate::Host]) -> Vec<String> {
    let (trace, _) = see(hosts.to_vec(), "APP03");
    let gaps = trace.gaps.iter();
    let gaps = gaps.filter(|gap| gap.kind == "account_like_computer");
    gaps.flat_map(|gap| gap.items.clone()).collect()
}

/// A controller knows most workstations by their tickets alone.
#[test]
fn a_stolen_account_of_a_computer_known_by_tickets_is_told_by_them() {
    let by = ("WS01$", "0xb1000", "10.0.0.6");
    let events = vec![
        ntlm("10:00:00", "WS01$", "0xb1000", "10.0.0.6", "WS02"),
        share("10:00:01", by, ("C$", r"Users\x\secret.kdbx", "0x1")),
        // With nothing known of it, and more often.
        logon("10:30:00", "SQLCL1$", "0xb2000", "10.0.0.6"),
        logon("10:31:00", "SQLCL1$", "0xb2001", "10.0.0.6"),
    ];
    let app = host("APP03", "10.0.0.9", events);
    let (trace, page) = see(vec![app, controller(vec![])], "APP03");
    let said = format!(
        "3 logons on APP03 count as routine, of accounts {LIKE}\
         CORP\\WS01$ from 10.0.0.6, which tickets give to WS02; its own tickets came from \
         10.0.0.5 (1 logon, from a client that calls itself WS02; used C$: \
         Users\\x\\secret.kdbx), \
         CORP\\SQLCL1$ from 10.0.0.6, which tickets give to WS02 (2 logons)"
    );
    assert_eq!(gaps_of(&trace, "account_like_computer"), said);
    let kinds: Vec<&str> = trace.gaps.iter().map(|gap| gap.kind).collect();
    let place = kinds
        .iter()
        .position(|kind| *kind == "account_like_computer");
    let tail = kinds.len() - place.unwrap();
    assert!(tail > 2, "{kinds:?}");
    let next = words(&section(&page, "NEXT"));
    assert!(!next.contains("routine traffic alone: WS02"), "{page}");
    assert!(
        next.contains("GAPS names the addresses of 3 more routine logons"),
        "{page}"
    );
}

#[test]
fn one_logon_counts_and_several_count() {
    let events = vec![logon("10:00:00", "SQLCL1$", "0xb1000", "10.0.0.6")];
    let hosts = vec![host("APP03", "10.0.0.9", events), controller(vec![])];
    let (trace, _) = see(hosts, "APP03");
    let said = gaps_of(&trace, "account_like_computer");
    let start = "1 logon on APP03 counts as routine, of an account named like a computer's";
    assert!(said.starts_with(start), "{said}");

    let events = vec![logon("10:00:00", "WS02$", "0xb1000", ELSEWHERE)];
    let dc = controller(vec![at_work("WS02", "10.0.0.6")]);
    let (trace, _) = see(vec![host("APP03", "10.0.0.9", events), dc], "APP03");
    let said = gaps_of(&trace, "computer_account_from");
    let start = "1 logon of a computer account on APP03 came from an address that";
    assert!(said.starts_with(start), "{said}");
    assert!(said.contains("It counts as routine"), "{said}");
}

/// The hive of the controller has its addresses, so it does not matter how the
/// other computer is known, or whether it is.
#[test]
fn a_collected_computers_account_from_elsewhere_is_shown_on_any_host() {
    let relayed = |ip: &str| {
        let events = vec![ntlm("10:00:00", "DC01$", "0xb1000", ip, "DC01")];
        vec![host("APP03", "10.0.0.9", events), controller(vec![])]
    };
    for (ip, name, said) in [
        ("10.0.0.6", "WS02", "the records give to WS02"),
        (ELSEWHERE, ELSEWHERE, "is not known to be its own"),
    ] {
        let (trace, page) = see(relayed(ip), "APP03");
        assert!(trace.sessions[0].routine.is_none(), "{page}");
        let said = format!("the computer account of DC01, from an address that {said}");
        assert!(words(&section(&page, "IN")).contains(&said), "{page}");
        assert!(
            words(&page).contains(&format!("collect next: {name}")),
            "{page}"
        );
    }
    // What it had before its lease is not known.
    let mut hosts = relayed(ELSEWHERE);
    hosts[1].addresses[0].first = Some(time("11:00:00"));
    let (trace, page) = see(hosts, "APP03");
    assert!(trace.sessions[0].routine.is_some(), "{page}");
    // Its own.
    let (trace, page) = see(relayed("10.0.0.1"), "APP03");
    assert!(trace.sessions[0].routine.is_some(), "{page}");
}

/// Its tickets alone made the server's address its own.
#[test]
fn a_server_is_no_stranger_at_the_address_of_its_service_account() {
    let tickets = vec![
        ticket("09:00:00", "gmsa_sql$", "APP03$", "10.0.0.8"),
        ticket("11:00:00", "gmsa_sql$", "APP03$", "10.0.0.8"),
    ];
    let events = vec![
        at_work("SRV02", "10.0.0.8"),
        logon("10:00:00", "SRV02$", "0xb1000", "10.0.0.8"),
    ];
    let hosts = vec![host("APP03", "10.0.0.9", events), controller(tickets)];
    let (trace, page) = see(hosts, "APP03");
    let mut own = trace.sessions.iter().filter(|s| s.account.contains('$'));
    assert!(own.all(|s| s.routine.is_some()), "{page}");
    assert!(!page.contains("the computer account of SRV02"), "{page}");
}

#[test]
fn a_cluster_name_is_no_stolen_computer_account() {
    let events = vec![
        at_work("WS02", "10.0.0.6"),
        logon("10:00:00", "SQLCL1$", "0xb1000", "10.0.0.6"),
        logon("11:00:00", "SQLCL1$", "0xb2000", "10.0.0.5"),
    ];
    let hosts = vec![host("APP03", "10.0.0.9", events), controller(vec![])];
    is_named_without_blame(hosts, "SQLCL1$", &["10.0.0.6", "10.0.0.5"]);
}

/// Its own logons prove no computer, whatever name the client gives.
#[test]
fn a_computer_account_that_somebody_made_is_named() {
    let events = vec![ntlm("10:00:00", "EVIL$", "0xb1000", ELSEWHERE, "EVIL")];
    let hosts = vec![host("APP03", "10.0.0.9", events), controller(vec![])];
    is_named_without_blame(hosts, "EVIL$", &[ELSEWHERE]);
}

/// The host has a lease since 09:00 and an adapter with a fixed address. What
/// the first one had before the lease is not known.
#[test]
fn a_second_adapter_does_not_tell_what_the_first_one_had() {
    let mut dc = controller(vec![logon("08:00:00", "DC01$", "0xb1000", "10.0.0.77")]);
    let mut second = dc.addresses[0].clone();
    second.ip = "10.9.0.1".parse().unwrap();
    dc.addresses[0].first = Some(time("09:00:00"));
    dc.addresses.push(second);
    let (trace, page) = see(vec![dc], "DC01");
    assert!(trace.sessions[0].routine.is_some(), "{page}");
}

#[test]
fn a_program_with_a_collectors_name_is_the_last_of_those_from_elsewhere() {
    let events = vec![
        logon("10:00:00", "bob", "0x111", ELSEWHERE),
        process(
            "10:01:00",
            "bob",
            "0x111",
            r"C:\kit\collector.exe",
            "collector.exe",
        ),
        process("10:02:00", "bob", "0x111", TOOL, "tool.exe"),
        process("10:03:00", "bob", "0x111", TOOL, "tool.exe"),
    ];
    let page = page(events);
    let head = words(page.split("\nIN ").next().unwrap());
    let at = |text: &str| head.find(text).unwrap_or_else(|| panic!("{text}: {page}"));
    assert!(at("tool.exe 2x") < at("collector.exe [collector"), "{page}");
}

#[test]
fn cut_lines_name_their_addresses() {
    let mut events = Vec::new();
    for user in 0..22 {
        let (name, ip) = (format!("user{user:02}"), format!("10.0.4.{}", user + 1));
        let (clock, id) = (format!("08:{user:02}:00"), format!("{:#x}", 0xd0000 + user));
        events.push(logon(&clock, &name, &id, &ip));
    }
    let page = words(&page(events));
    let said = r"+2 more lines of CORP\user20, CORP\user21, from 10.0.4.21, 10.0.4.22: 2 logons";
    assert!(page.contains(said), "{page}");
}
