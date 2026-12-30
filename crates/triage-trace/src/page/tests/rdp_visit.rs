//! A visit by Remote Desktop, as the lab recorded one: what was typed comes
//! before what Windows starts at each sign-in, the services of a sign-in are
//! one text, and each connection and disconnection counts.

use super::returns::switched;
use super::taken_up::{back, desktop, rdp, typed, words};
use super::*;
use crate::Method;

const SHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const SVCHOST: &str = r"C:\Windows\system32\svchost.exe";
const CLIENT: &str = "Microsoft-Windows-TerminalServices-RDPClient/Operational";

/// What Server 2022 installs at a sign-in.
const OF_A_USER: [(&str, &str); 14] = [
    ("CaptureService", "-k LocalService -p"),
    ("cbdhsvc", "-k ClipboardSvcGroup -p"),
    ("CDPUserSvc", "-k UnistackSvcGroup"),
    ("ConsentUxUserSvc", "-k DevicesFlow"),
    ("CredentialEnrollmentManagerUserSvc", ""),
    ("DeviceAssociationBrokerSvc", "-k DevicesFlow -p"),
    ("DevicePickerUserSvc", "-k DevicesFlow"),
    ("DevicesFlowUserSvc", "-k DevicesFlow"),
    ("PimIndexMaintenanceSvc", "-k UnistackSvcGroup"),
    ("PrintWorkflowUserSvc", "-k PrintWorkflow"),
    ("UdkUserSvc", "-k UdkSvcGroup"),
    ("UnistoreSvc", "-k UnistackSvcGroup"),
    ("UserDataSvc", "-k UnistackSvcGroup"),
    ("WpnUserService", "-k UnistackSvcGroup"),
];

/// Those, or the first `most` of them, as the system installs them.
fn of_a_user(clock: &str, ending: &str, most: usize) -> Vec<RawEvent> {
    let all = OF_A_USER.iter().take(most);
    let all = all.map(|(name, arguments)| {
        let command = match *arguments {
            "" => r"C:\Windows\system32\CredentialEnrollmentManager.exe".to_owned(),
            arguments => format!("{SVCHOST} {arguments}"),
        };
        service(clock, "0x3e7", &format!("{name}_{ending}"), &command)
    });
    all.collect()
}

fn by(parent: &str, clock: &str, image: &str, line: &str) -> RawEvent {
    let made_by = [("ParentProcessName", parent)];
    with(process(clock, "bob", "0x111", image, line), &made_by)
}

fn head(page: &str) -> String {
    words(page.split("\nIN ").next().unwrap())
}

#[test]
fn what_a_shell_started_comes_before_what_windows_does() {
    let mut events = Vec::new();
    // More than the details have places for, and all of it earlier.
    for n in 0..20 {
        let image = format!(r"C:\Windows\System32\part{n:02}.exe");
        events.push(by(SVCHOST, &format!("10:01:{n:02}"), &image, "x"));
    }
    let window = r"C:\Windows\System32\conhost.exe";
    events.push(by(
        r"C:\Windows\explorer.exe",
        "10:02:00",
        SHELL,
        "powershell",
    ));
    events.push(by(SHELL, "10:02:00", window, "conhost.exe 0xffffffff"));
    events.push(by(SHELL, "10:02:05", WHOAMI, "whoami.exe"));
    // It goes on after, too.
    for n in 0..20 {
        let image = format!(r"C:\Windows\System32\late{n:02}.exe");
        events.push(by(SVCHOST, &format!("10:03:{n:02}"), &image, "x"));
    }
    let page = page(rdp(events));
    let head = head(&page);
    let said = r"which can have been typed: by CORP\bob from 10.0.0.7 by RDP: whoami.exe 1x";
    assert!(head.contains(said), "{page}");
    assert!(!head.contains("conhost"), "{page}");
    let came = section(&page, "IN");
    assert!(came.contains("ran whoami.exe, powershell.exe,"), "{page}");
    let detail = came.split("in detail").nth(1).unwrap();
    let first = detail.lines().nth(1).unwrap();
    assert!(first.contains("powershell.exe -> whoami.exe"), "{page}");
}

/// Windows has a program of that name in one folder alone.
#[test]
fn a_program_with_the_name_of_the_window_of_a_shell_is_not_left_out() {
    let events = vec![by(SHELL, "10:02:00", r"C:\w\conhost.exe", "conhost.exe -x")];
    let page = page(rdp(events));
    assert!(head(&page).contains(r"C:\w\conhost.exe"), "{page}");
}

/// At the host itself it is listed, and not only counted.
#[test]
fn local_lists_what_a_shell_started() {
    let mut events = vec![typed("10:00:00", "bob", "0x111", "2", "127.0.0.1")];
    events.push(by(CMD, "10:02:05", WHOAMI, "whoami"));
    let local = section(&page(events), "LOCAL");
    assert!(local.contains("cmd.exe -> whoami.exe"), "{local}");
}

#[test]
fn the_services_of_each_sign_in_are_one_text() {
    let mut events = of_a_user("10:00:02", "1a2b3", 14);
    events.extend(of_a_user("11:00:02", "4c5d6", 14));
    events.push(service("10:30:00", "0x111", "updsvc", TOOL));
    let page = page(rdp(events));
    let said = "28 services that Windows installs for each user who signs in, by their names and \
                commands (2 sets, with names that end in _1a2b3, _4c5d6)";
    let head = head(&page);
    assert!(head.contains(said), "{page}");
    assert!(
        head.contains("created: 1 service; to look at first"),
        "{page}"
    );
    assert!(!page.contains("cbdhsvc"), "{page}");
    assert!(words(&section(&page, "LOCAL")).contains(said), "{page}");
}

/// Anybody can give a service such a name.
#[test]
fn a_service_with_the_name_of_one_of_a_user_is_shown() {
    let odd = |command: &str, id: &str| service("10:00:03", id, "aarsvc_1a2b3", command);
    let own = format!("{SVCHOST} -k AarSvcGroup -p");
    let whole = || of_a_user("10:00:02", "1a2b3", 14);
    let with = |more: RawEvent| {
        let mut events = whole();
        events.push(more);
        page(rdp(events))
    };
    // This one is right, and of the set.
    assert!(!with(odd(&own, "0x3e7")).contains("aarsvc"));
    for (command, id) in [
        // Another group, another program, one of that name elsewhere, more in
        // the command, and a logon of somebody.
        (format!("{SVCHOST} -k netsvcs"), "0x3e7"),
        (TOOL.to_owned(), "0x3e7"),
        (r"C:\w\svchost.exe -k AarSvcGroup -p".to_owned(), "0x3e7"),
        (format!("{own} & cmd.exe"), "0x3e7"),
        (own.clone(), "0x111"),
    ] {
        let page = with(odd(&command, id));
        let head = head(&page);
        assert!(head.contains("aarsvc_1a2b3"), "{command} {id}\n{page}");
        assert!(head.contains("14 services that Windows installs"), "{page}");
    }
    // Alone, with another ending or at another time it is of no set.
    for other in [
        service("10:00:03", "0x3e7", "aarsvc_9f9f9", &own),
        service("10:30:00", "0x3e7", "aarsvc_1a2b3", &own),
    ] {
        assert!(head(&with(other)).contains("aarsvc_"));
    }
    // Which of two is that of Windows cannot be told.
    let twice = format!("{SVCHOST} -k ClipboardSvcGroup -p");
    let twice = service("10:00:40", "0x3e7", "cbdhsvc_1a2b3", &twice);
    assert!(head(&with(twice)).contains("cbdhsvc_1a2b3"));
    let few = page(rdp(of_a_user("10:00:02", "1a2b3", 7)));
    assert!(head(&few).contains("cbdhsvc_1a2b3"), "{few}");
}

/// As the lab has it: sign-in, disconnection, return, sign-out. The connection
/// ends after the logoff, which is no disconnection.
#[test]
fn a_line_says_when_somebody_was_disconnected_and_was_back() {
    let end = |clock: &str| desktop(24, clock, "bob", "2", "10.0.0.7");
    let events = rdp(vec![
        end("10:20:00"),
        back("10:21:00", "2", "10.0.0.7"),
        end("10:40:00"),
        back("10:50:00", "2", "10.0.0.66"),
        desktop(23, "11:00:00", "bob", "2", ""),
        end("11:00:01"),
        logoff("11:00:00", "bob", "0x111"),
        // The desktop of somebody else, who has another number.
        typed("10:10:00", "eve", "0x222", "10", "10.0.0.8"),
        desktop(21, "10:10:01", "eve", "3", "10.0.0.8"),
        desktop(24, "10:45:00", "eve", "3", "10.0.0.8"),
    ]);
    let trace = report(vec![ws(events)], &on("WS01"));
    let page = render(&trace, &wide(false));
    let came = words(&section(&page, "IN"));
    let said = "disconnected at 2026-03-11T10:20:00Z and taken up again at 2026-03-11T10:21:00Z \
                from 10.0.0.7, at 2026-03-11T10:40:00Z and taken up again at 2026-03-11T10:50:00Z \
                from 10.0.0.66";
    assert!(came.contains(said), "{page}");
    assert!(
        came.contains("disconnected at 2026-03-11T10:45:00Z"),
        "{page}"
    );
    assert!(!came.contains("disconnected at 2026-03-11T11:00"), "{page}");
    let files = written(&trace);
    let rows = records(&files["sessions.csv"]);
    let of = |id: &str| rows.iter().find(|row| row["logon"] == id).unwrap();
    let left = &of("0x111")["disconnected"];
    assert_eq!(left.matches("2026-03-11T").count(), 2, "{left}");
    assert!(of("0x222")["disconnected"].contains("10:45:00"));
}

/// The number of a desktop can be that of another user by then, and a 4779 names
/// the logon.
#[test]
fn a_disconnection_is_only_of_the_logon_that_it_is_tied_to() {
    let left = |more: RawEvent| {
        let trace = report(vec![ws(rdp(vec![more]))], &on("WS01"));
        let of = |id| trace.sessions.iter().find(move |s| s.key.is_some_and(id));
        let own = of(|key: crate::SessionKey| key.logon.0 == 0x111).unwrap();
        own.disconnected.len()
    };
    assert_eq!(left(desktop(24, "10:30:00", "bob", "2", "10.0.0.7")), 1);
    assert_eq!(left(desktop(24, "10:30:00", "eve", "2", "10.0.0.7")), 0);
    assert_eq!(left(desktop(24, "10:30:00", "bob", "5", "10.0.0.7")), 0);
    let named = |id| switched(4779, "10:30:00", ("bob", id), "10.0.0.7");
    assert_eq!(left(named("0x111")), 1);
    assert_eq!(left(named("0x999")), 0);
}

/// A return makes a type 7 logon with no address beside its own.
#[test]
fn an_unlock_in_a_remote_desktop_session_is_not_called_the_console() {
    let unlock = || typed("10:50:00", "bob", "0x333", "7", "-");
    let row = |events: Vec<RawEvent>| {
        let trace = report(vec![ws(events)], &on("WS01"));
        let files = written(&trace);
        let rows = records(&files["sessions.csv"]);
        let row = rows.into_iter().find(|row| row["logon"] == "0x333");
        row.unwrap()
    };
    let remote = row(rdp(vec![unlock()]));
    assert_eq!(remote["methods"], Method::Other.as_str());
    assert!(remote["summary"].contains("logged on, logon type 7,"));
    let here = row(vec![unlock()]);
    assert_eq!(here["methods"], Method::Console.as_str());
}

/// OUT: each start of the client is a connection, also where they are so near
/// that they are on one line.
#[test]
fn each_connection_of_the_remote_desktop_client_counts() {
    let dial = |clock: &str| {
        let mut e = at(CLIENT, 1024, clock, &[("Value", "FS02")]);
        e.user_sid = BOB.to_owned();
        e
    };
    let dials = || vec![dial("10:00:00"), dial("10:01:30"), dial("10:03:00")];
    let out = |hosts| section(&render(&report(hosts, &on("WS01")), &wide(false)), "OUT");
    let alone = out(vec![ws(dials())]);
    assert!(alone.starts_with("OUT 3 connections"), "{alone}");
    assert!(
        alone.contains("attempted, outcome not known, 3 connections"),
        "{alone}"
    );

    // The same by the target alone: two desktops, and a return to one.
    let arrived = || {
        let came = |clock, id| typed(clock, "bob", id, "10", "10.0.0.5");
        let events = vec![
            came("10:00:05", "0x111"),
            desktop(21, "10:00:06", "bob", "2", "10.0.0.5"),
            came("10:01:35", "0x222"),
            desktop(21, "10:01:36", "bob", "3", "10.0.0.5"),
            desktop(25, "10:03:05", "bob", "3", "10.0.0.5"),
        ];
        crate::report::tests::host("FS02", "10.0.0.2", events)
    };
    for own in [Vec::new(), dials()] {
        let out = out(vec![ws(own), arrived()]);
        let said = "2 logons, 1 reconnection in 3 connections";
        assert!(out.contains(said), "{out}");
    }
}

const SERVER: &str = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";

fn dialed(clock: &str, kind: &str, client: &str) -> RawEvent {
    let fields = [("ConnType", kind), ("ClientIP", client)];
    at(SERVER, 131, clock, &fields)
}

/// A failure as the lab has those of Remote Desktop: with the address, no port.
fn refused(clock: &str, ip: &str, port: &str) -> RawEvent {
    let fields = [("IpPort", port), ("AuthenticationPackageName", "NTLM")];
    with(failure(clock, "eve", ip), &fields)
}

/// The methods of the failures, and those of them that rest on time.
fn ways(events: Vec<RawEvent>) -> Vec<(String, String)> {
    let files = written(&report(vec![ws(events)], &on("WS01")));
    let rows = records(&files["sessions.csv"]).into_iter();
    let rows = rows.filter(|row| row["failed"] == "true");
    rows.map(|row| (row["methods"].clone(), row["by_time"].clone()))
        .collect()
}

#[test]
fn a_failed_logon_just_after_a_connection_of_remote_desktop_is_one() {
    let events = vec![
        dialed("10:00:00", "TCP", "10.0.0.8:52758"),
        refused("10:00:16", "10.0.0.8", "0"),
        dialed("10:00:30", "TCP", "10.0.0.8:52761"),
        refused("10:00:30", "10.0.0.8", "0"),
    ];
    let rdp = || ("RDP".to_owned(), "RDP".to_owned());
    assert_eq!(ways(events.clone()), [rdp(), rdp()]);
    let page = page(events);
    let came = words(&section(&page, "IN"));
    assert!(came.contains("2 failed logons,"), "{page}");
    assert!(came.contains(r"CORP\eve from 10.0.0.8 by RDP"), "{page}");
    assert!(came.contains("RDP by records near in time only"), "{page}");
    assert!(!came.contains("network logon"), "{page}");
}

#[test]
fn a_failed_logon_of_something_else_stays_a_network_logon() {
    let tcp = |clock| dialed(clock, "TCP", "10.0.0.8:52758");
    let failed = || refused("10:01:30", "10.0.0.8", "0");
    let other = ("network logon".to_owned(), String::new());
    for (what, events) in [
        ("no connection", vec![failed()]),
        ("long before", vec![tcp("10:00:00"), failed()]),
        ("after it", vec![failed(), tcp("10:01:31")]),
        (
            "over UDP",
            vec![dialed("10:01:20", "UDP", "[10.0.0.8]:4998"), failed()],
        ),
        (
            "another address",
            vec![dialed("10:01:20", "TCP", "10.0.0.9:4998"), failed()],
        ),
        // A share gives the port.
        (
            "a port",
            vec![tcp("10:01:20"), refused("10:01:30", "10.0.0.8", "50111")],
        ),
        // It let somebody in.
        (
            "a logon",
            vec![
                tcp("10:01:20"),
                logon("10:01:25", "bob", "0x111", "10.0.0.8"),
                failed(),
            ],
        ),
    ] {
        assert_eq!(ways(events), std::slice::from_ref(&other), "{what}");
    }
    // One connection makes one logon.
    let twice = ways(vec![
        tcp("10:01:20"),
        failed(),
        refused("10:01:31", "10.0.0.8", "0"),
    ]);
    assert_eq!(twice[0].0, "RDP");
    assert_eq!(twice[1], other);
}

/// The two halves of an elevated logon, as the lab has them: only one has a
/// logoff, and its desktop is that of both.
fn elevated(later: Vec<RawEvent>) -> Vec<RawEvent> {
    let half = |id, other| {
        let e = typed("10:00:00", "bob", id, "10", "10.0.0.7");
        with(e, &[("TargetLinkedLogonId", other)])
    };
    let mut events = vec![
        half("0x111", "0x112"),
        half("0x112", "0x111"),
        desktop(21, "10:00:01", "bob", "2", "10.0.0.7"),
    ];
    events.extend(later);
    events
}

#[test]
fn a_line_says_when_somebody_signed_out() {
    let asked = || {
        let e = logoff("11:00:00", "bob", "0x112");
        RawEvent {
            event_id: 4647,
            ..e
        }
    };
    let ended = || desktop(23, "11:00:00", "bob", "2", "");
    let out = |events| {
        let trace = report(vec![ws(events)], &on("WS01"));
        let files = written(&trace);
        let rows = records(&files["sessions.csv"]);
        let rows = rows.iter().filter(|row| !row["signed_out"].is_empty());
        let page = words(&section(&render(&trace, &wide(false)), "IN"));
        (
            rows.count(),
            page.contains("signed out at 2026-03-11T11:00:00Z"),
        )
    };
    assert_eq!(out(elevated(vec![asked(), ended()])), (2, true));
    assert_eq!(out(elevated(vec![ended()])), (2, true));
    assert_eq!(out(elevated(vec![asked()])), (1, true));
    // One half alone can end long before the desktop does.
    let half = logoff("11:00:00", "bob", "0x111");
    assert_eq!(out(elevated(vec![half])), (0, false));
    // The desktop of somebody else, and one of another number.
    let eve = desktop(23, "11:00:00", "eve", "2", "");
    assert_eq!(out(elevated(vec![eve])), (0, false));
    let third = desktop(23, "11:00:00", "bob", "3", "");
    assert_eq!(out(elevated(vec![third])), (0, false));
    // It follows the disconnections.
    let left = desktop(24, "10:20:00", "bob", "2", "10.0.0.7");
    let page = page(elevated(vec![left, asked(), ended()]));
    let said = "disconnected at 2026-03-11T10:20:00Z; signed out at 2026-03-11T11:00:00Z";
    assert!(words(&page).contains(said), "{page}");
}

#[test]
fn a_reconnection_names_the_lines_of_its_logon() {
    let unlock = |id, other| {
        let e = typed("10:50:00", "bob", id, "7", "10.0.0.66");
        with(e, &[("TargetLinkedLogonId", other)])
    };
    let events = elevated(vec![
        by(CMD, "10:10:00", WHOAMI, "whoami"),
        back("10:50:00", "2", "10.0.0.66"),
        unlock("0x333", "0x334"),
        unlock("0x334", "0x333"),
    ]);
    let page = page(events);
    let came = words(&section(&page, "IN"));
    let line = |text: &str| {
        let of = came.split(" [").find(|line| line.contains(text));
        of.unwrap()
            .split(']')
            .next()
            .unwrap()
            .trim_start_matches('[')
            .to_owned()
    };
    let mut both = [line("0x111"), line("0x112")];
    both.sort();
    let both = both.map(|number| format!("[{number}]")).join(", ");
    let said = format!("which was there before: what ran in it is on {both}");
    assert!(came.contains(&said), "{said}\n{page}");
    assert!(!came.contains("can be on another line"), "{page}");
}

/// No number ties it to that logon, or the logon is before the window.
#[test]
fn a_reconnection_that_is_not_tied_to_a_logon_names_none() {
    let unsure = "what ran in it can be on another line";
    let other = page(rdp(vec![back("10:50:00", "5", "10.0.0.66")]));
    assert!(words(&other).contains(unsure), "{other}");
}
