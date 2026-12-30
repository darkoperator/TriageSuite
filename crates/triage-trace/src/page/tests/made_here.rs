//! From where somebody used a logon that was made on the host itself: at its
//! logon screen, or by a program in another logon.

use super::taken_up::{back, desktop, parts, rdp, typed, words};
use super::*;

const EVIL: &str = r"C:\w\mimikatz.exe";
const DUMP: &str = "mimikatz.exe sekurlsa::x";
const UNSURE: &str = "in a logon made on the host; from where its user came is not known";

/// A logon of `user` that a program of `by` asked for.
fn asked(clock: &str, user: &str, id: &str, kind: &str, by: &str) -> RawEvent {
    let more = [("LogonType", kind), ("SubjectLogonId", by)];
    with(logon(clock, user, id, "::1"), &more)
}

fn evil(clock: &str, user: &str, id: &str) -> RawEvent {
    process(clock, user, id, EVIL, DUMP)
}

#[track_caller]
fn says(events: Vec<RawEvent>, who: &str) -> String {
    let page = page(events);
    let (programs, commands) = parts(&page);
    for text in [&programs, &commands] {
        assert!(text.contains(&format!("{who}:")), "{who}\n{page}");
    }
    page
}

#[test]
fn a_logon_made_in_a_known_session_names_who_was_in_it() {
    for kind in ["2", "7", "9", "11"] {
        let page = says(
            rdp(vec![
                asked("10:30:00", "adm", "0x222", kind, "0x111"),
                evil("10:31:00", "adm", "0x222"),
            ]),
            &format!(
                r"by CORP\adm in a logon (type {kind}) made on the host by CORP\bob from 10.0.0.7 by RDP"
            ),
        );
        let local = words(&section(&page, "LOCAL"));
        let said = format!(
            r"CORP\adm in a logon (type {kind}) made on the host by CORP\bob from 10.0.0.7 by RDP, logon 0x222"
        );
        assert!(local.contains(&said), "{page}");
    }
    // Of one that asked for it in turn, too.
    says(
        rdp(vec![
            asked("10:30:00", "adm", "0x222", "2", "0x111"),
            asked("10:40:00", "eve", "0x333", "9", "0x222"),
            evil("10:41:00", "eve", "0x333"),
        ]),
        r"by CORP\eve in a logon (type 9) made on the host by CORP\adm in a logon (type 2) made on the host by CORP\bob from 10.0.0.7 by RDP",
    );
}

#[test]
fn a_logon_made_in_no_known_session_has_no_place() {
    let made = || {
        vec![
            asked("10:30:00", "adm", "0x222", "2", "0x111"),
            evil("10:31:00", "adm", "0x222"),
        ]
    };
    let unsure = format!(r"by CORP\adm {UNSURE} (logon type 2)");
    says(made(), &unsure);
    // Two sessions of the boot had that logon.
    let mut twice = rdp(made());
    let off = [("TargetUserName", "bob"), ("TargetLogonId", "0x111")];
    twice.push(at("Security", 4634, "10:10:00", &off));
    twice.push(typed("10:20:00", "bob", "0x111", "10", "10.0.0.8"));
    says(twice, &unsure);
    // It is in the logs, and outside of what the trace was asked for.
    let mut options = on("WS01");
    options.user = Some("adm".into());
    let trace = report(vec![ws(rdp(made()))], &options);
    assert_eq!(trace.sessions.len(), 1);
    let (programs, _) = parts(&render(&trace, &wide(false)));
    assert!(programs.contains(&unsure), "{programs}");
}

/// Windows' own prompt for a password can be answered from anywhere, and so can
/// a program that runs as the system.
#[test]
fn only_what_windows_asked_for_at_its_screen_is_at_the_host_itself() {
    let from = |kind, by, program| {
        let more = [
            ("LogonType", kind),
            ("SubjectLogonId", by),
            ("ProcessName", program),
        ];
        vec![
            with(logon("10:30:00", "adm", "0x222", "::1"), &more),
            evil("10:31:00", "adm", "0x222"),
        ]
    };
    for kind in ["2", "11"] {
        let screen = r"C:\Windows\System32\svchost.exe";
        let at_screen = r"by CORP\adm at the host itself by console";
        says(from(kind, "0x3e7", screen), at_screen);
        let unsure = format!(r"by CORP\adm {UNSURE} (logon type {kind})");
        says(from(kind, "0x0", screen), &unsure);
        says(from(kind, "0x111", screen), &unsure);
        says(from(kind, "0x3e7", r"C:\Windows\PSEXESVC.exe"), &unsure);
        says(
            from(kind, "0x3e7", r"C:\Windows\System32\consent.exe"),
            &unsure,
        );
    }
}

/// Logons that name each other in a circle have no first one.
#[test]
fn logons_that_asked_for_each_other_come_to_an_end() {
    let page = page(vec![
        asked("10:00:00", "adm", "0x222", "2", "0x111"),
        asked("10:00:00", "bob", "0x111", "2", "0x222"),
        evil("10:31:00", "adm", "0x222"),
    ]);
    assert!(parts(&page).0.contains(UNSURE), "{page}");
}

/// What ran in it is of whoever had the desktop that it was made in.
#[test]
fn a_logon_made_in_a_desktop_goes_over_with_it() {
    let events = |clock| {
        rdp(vec![
            back("11:00:00", "2", "10.0.0.66"),
            asked("10:30:00", "adm", "0x222", "2", "0x111"),
            evil(clock, "adm", "0x222"),
            // Another desktop of the account that it is of is not its own.
            desktop(25, "10:40:00", "adm", "5", "10.0.0.99"),
        ])
    };
    let made = r"by CORP\adm in a logon (type 2) made on the host by CORP\bob from 10.0.0.7 by RDP";
    says(events("10:50:00"), made);
    let page = says(
        events("11:30:00"),
        &format!("{made}, taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z"),
    );
    assert!(!section(&page, "LOCAL").contains("10.0.0.99"), "{page}");
}

#[test]
fn a_logon_at_the_screen_that_made_another_is_said_to_be_there() {
    says(
        vec![
            typed("10:00:00", "bob", "0x111", "2", "127.0.0.1"),
            asked("10:30:00", "adm", "0x222", "2", "0x111"),
            evil("10:31:00", "adm", "0x222"),
        ],
        r"by CORP\adm in a logon (type 2) made on the host by CORP\bob at the host itself by console",
    );
}

/// What of the other session rests on time says so.
#[test]
fn what_is_known_by_time_of_the_other_session_says_so() {
    let more = [("LogonType", "10"), ("SubjectLogonId", "0x3e7")];
    let events = vec![
        with(logon("10:00:00", "bob", "0x111", "-"), &more),
        desktop(21, "10:00:01", "bob", "2", "10.0.0.7"),
        asked("10:30:00", "adm", "0x222", "2", "0x111"),
        evil("10:31:00", "adm", "0x222"),
    ];
    says(
        events,
        r"by CORP\adm in a logon (type 2) made on the host by CORP\bob from 10.0.0.7 by RDP (the address by time only)",
    );
}

/// Somebody at the logon screen is not on one line with a tool.
#[test]
fn logons_that_were_made_in_different_ways_are_on_lines_of_their_own() {
    let events = vec![
        typed("09:00:00", "bob", "0x111", "2", "127.0.0.1"),
        process("09:01:00", "bob", "0x111", TOOL, "tool.exe"),
        asked("10:00:00", "bob", "0x222", "2", "0x999"),
        process("10:01:00", "bob", "0x222", TOOL, "tool.exe"),
    ];
    let page = page(events);
    let local = words(&section(&page, "LOCAL"));
    assert!(
        local.contains(r"bob at the host itself by console, logon 0x111"),
        "{page}"
    );
    assert!(
        local.contains(&format!("bob {UNSURE} (logon type 2), logon 0x222")),
        "{page}"
    );
}

/// One line of logons made in several sessions names them.
#[test]
fn a_line_names_the_sessions_that_its_logons_were_made_in() {
    let mut events = rdp(vec![typed("09:00:00", "eve", "0x444", "2", "127.0.0.1")]);
    for (n, by) in [(1, "0x111"), (2, "0x444"), (3, "0x111")] {
        let id = format!("0x22{n}");
        events.push(asked(&format!("11:0{n}:00"), "adm", &id, "2", by));
        let ran = process(&format!("11:0{n}:30"), "adm", &id, TOOL, "tool.exe");
        events.push(ran);
    }
    let local = words(&section(&page(events), "LOCAL"));
    let said = r"in a logon (type 2) made on the host by CORP\bob from 10.0.0.7 by RDP; CORP\eve at the host itself by console, logon 0x221, 0x222, 0x223";
    assert!(local.contains(said), "{local}");
}

/// A tool of bob, who is at a desktop from 10.0.0.7, starts a shell in a logon
/// whose start is not in the logs, and that goes on to FS02.
fn passed(later: Vec<RawEvent>) -> Vec<RawEvent> {
    let shell = |clock: &str, logons: [&str; 2], [image, parent]: [&str; 2], ids: [&str; 2]| {
        let fields = [
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", logons[0]),
            ("TargetUserName", "bob"),
            ("TargetDomainName", "CORP"),
            ("TargetLogonId", logons[1]),
            ("NewProcessId", ids[0]),
            ("ProcessId", ids[1]),
            ("NewProcessName", image),
            ("ParentProcessName", parent),
        ];
        at("Security", 4688, clock, &fields)
    };
    let (explorer, cmd) = (r"C:\Windows\explorer.exe", r"C:\Windows\System32\cmd.exe");
    let mut events = rdp(vec![
        shell(
            "10:01:00",
            ["0x111", "0x111"],
            [TOOL, explorer],
            ["0x100", "0x10"],
        ),
        shell(
            "10:02:00",
            ["0x111", "0xbeef"],
            [cmd, TOOL],
            ["0x200", "0x100"],
        ),
    ]);
    events.extend(later);
    events
}

fn explicit(clock: &str) -> RawEvent {
    let fields = [
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", "0xbeef"),
        ("TargetUserName", "adm"),
        ("TargetDomainName", "CORP"),
        ("TargetServerName", "FS02"),
    ];
    at("Security", 4648, clock, &fields)
}

/// The page has the note of edges.csv.
#[test]
fn a_connection_of_a_lost_logon_says_whose_session_started_it() {
    let trace = report(vec![ws(passed(vec![explicit("10:30:00")]))], &on("WS01"));
    let note = r"made in logon 0xbeef, where cmd.exe was started in the session of CORP\bob from 10.0.0.7 by RDP";
    let edges = &records(&written(&trace)["edges.csv"]);
    assert!(edges[0]["basis"].ends_with(note), "{edges:?}");
    let out = words(&section(&render(&trace, &wide(false)), "OUT"));
    let said = format!("logon 0xbeef, whose start is not in the logs; {note}; ");
    assert!(out.contains(&said), "{out}");
}

/// Whoever had that desktop when the connection was made.
#[test]
fn a_connection_says_that_the_desktop_behind_it_was_taken_up() {
    let events = passed(vec![
        back("11:00:00", "2", "10.0.0.66"),
        explicit("10:30:00"),
        explicit("11:30:00"),
    ]);
    let out = words(&section(&page(events), "OUT"));
    let note = r"in the session of CORP\bob from 10.0.0.7 by RDP";
    let taken = "taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z";
    assert!(out.contains(&format!("{note} (1 of 2)")), "{out}");
    assert!(out.contains(&format!("{note}, {taken} (1 of 2)")), "{out}");
}
