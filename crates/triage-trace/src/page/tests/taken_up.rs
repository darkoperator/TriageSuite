//! Findings of round 4: from where somebody did something, when the desktop
//! was taken up again from elsewhere, or a logon was made on the host itself.

use super::*;
use crate::{Host, Method};

const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
const EVIL: &str = r"C:\w\mimikatz.exe";
const DUMP: &str = "mimikatz.exe sekurlsa::x";
const BY: &str = r"by CORP\bob from 10.0.0.7 by RDP";
const UNSURE: &str = "in a logon made on the host; from where its user came is not known";

pub(super) fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn head(page: &str) -> String {
    words(page.split("\nIN ").next().unwrap())
}

/// What the first look says of the programs, and of the commands.
pub(super) fn parts(page: &str) -> (String, String) {
    let head = head(page);
    let programs = head.split("programs from elsewhere").nth(1).unwrap();
    let (programs, commands) = programs.split_once("commands to read first").unwrap();
    (programs.to_owned(), commands.to_owned())
}

pub(super) fn desktop(id: u32, clock: &str, user: &str, number: &str, ip: &str) -> RawEvent {
    let user = format!(r"CORP\{user}");
    let fields = [("User", &*user), ("SessionID", number), ("Address", ip)];
    at(LSM, id, clock, &fields)
}

pub(super) fn typed(clock: &str, user: &str, id: &str, kind: &str, ip: &str) -> RawEvent {
    let more = [("LogonType", kind), ("SubjectLogonId", "0x3e7")];
    with(logon(clock, user, id, ip), &more)
}

/// A desktop of bob from 10.0.0.7, and what `later` adds.
pub(super) fn rdp(later: Vec<RawEvent>) -> Vec<RawEvent> {
    let mut events = vec![
        typed("10:00:00", "bob", "0x111", "10", "10.0.0.7"),
        desktop(21, "10:00:01", "bob", "2", "10.0.0.7"),
    ];
    events.extend(later);
    events
}

pub(super) fn back(clock: &str, number: &str, ip: &str) -> RawEvent {
    desktop(25, clock, "bob", number, ip)
}

fn evil(clock: &str) -> RawEvent {
    process(clock, "bob", "0x111", EVIL, DUMP)
}

fn tool(clock: &str) -> RawEvent {
    process(clock, "bob", "0x111", TOOL, "tool.exe")
}

/// Finding B1.
#[test]
fn a_desktop_taken_up_from_elsewhere_says_so() {
    let page = page(rdp(vec![
        back("11:00:00", "2", "10.0.0.66"),
        evil("12:00:00"),
    ]));
    let said = "taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z";
    let (programs, commands) = parts(&page);
    for text in [&programs, &commands] {
        assert!(text.contains(&format!("{BY}, {said}:")), "{page}");
    }
    let came = words(&section(&page, "IN"));
    let line = came.split(" [").find(|line| line.contains("0x111"));
    assert!(line.is_some_and(|line| line.contains(said)), "{page}");
    let detail = came.split("in detail").nth(1).unwrap();
    assert!(detail.contains(said), "{page}");
}

/// Finding B1: what came before it was done from the first address.
#[test]
fn each_side_of_a_reconnection_has_its_line() {
    let page = page(rdp(vec![
        tool("10:30:00"),
        evil("10:31:00"),
        back("11:00:00", "2", "10.0.0.66"),
        tool("12:00:00"),
        evil("12:01:00"),
        process("12:02:00", "bob", "0x111", r"C:\w\late.exe", "late.exe"),
    ]));
    let after = format!("{BY}, taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z");
    let (programs, commands) = parts(&page);
    assert!(
        programs.contains(&format!(r"{after}: C:\w\late.exe 1x")),
        "{page}"
    );
    for text in [&programs, &commands] {
        assert!(text.contains(&format!("{after}; {BY}: ")), "{page}");
    }
    // Actions of both sides are not one line of the detail.
    let came = section(&page, "IN");
    let detail = came.split("in detail").nth(1).unwrap();
    assert!(!detail.contains("2x "), "{page}");
    assert_eq!(words(detail).matches("tool.exe").count(), 2, "{page}");
}

/// Finding B1.
#[test]
fn of_several_reconnections_the_last_before_the_action_counts() {
    let events = |clock| {
        rdp(vec![
            back("11:00:00", "2", "10.0.0.66"),
            back("11:30:00", "2", "10.0.0.66"),
            back("12:00:00", "2", "10.0.0.67"),
            back("13:00:00", "2", "10.0.0.7"),
            evil(clock),
        ])
    };
    for (clock, said) in [
        ("10:59:59", ""),
        (
            "11:00:00",
            ", taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z",
        ),
        (
            "11:59:00",
            ", taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z",
        ),
        (
            "12:59:00",
            ", taken up again from 10.0.0.67 at 2026-03-11T12:00:00Z (before that from 10.0.0.66)",
        ),
        (
            "13:59:00",
            ", taken up again from 10.0.0.7 at 2026-03-11T13:00:00Z (before that from 2 others, \
             see IN)",
        ),
    ] {
        let (programs, _) = parts(&page(events(clock)));
        assert!(programs.contains(&format!("{BY}{said}:")), "{programs}");
    }
}

/// Finding B1: the same source, another desktop, another boot, a failure.
#[test]
fn a_reconnection_that_is_no_other_source_changes_nothing() {
    for later in [
        back("11:00:00", "2", "10.0.0.7"),
        back("11:00:00", "3", "10.0.0.66"),
        desktop(21, "11:00:00", "eve", "2", "10.0.0.66"),
    ] {
        let page = page(rdp(vec![later, evil("12:00:00")]));
        let (programs, _) = parts(&page);
        assert!(programs.contains(&format!("{BY}:")), "{page}");
        assert!(!page.contains("taken up again"), "{page}");
    }
    let boot = at("System", 12, "10:59:00", &[]);
    let page = page(rdp(vec![
        boot,
        back("11:00:00", "2", "10.0.0.66"),
        evil("12:00:00"),
    ]));
    assert!(!page.contains("taken up again"), "{page}");
}

/// Finding B1.
#[test]
fn a_reconnection_without_an_address_is_said_to_be_one() {
    let (programs, _) = parts(&page(rdp(vec![
        back("11:00:00", "2", ""),
        evil("12:00:00"),
    ])));
    let said = "taken up again from a computer the records do not name at 2026-03-11T11:00:00Z";
    assert!(programs.contains(&format!("{BY}, {said}:")), "{programs}");
    // The 4624 of the unlock has no address. The 25 has, and the desktop.
    let events = vec![
        typed("11:00:00", "bob", "0x222", "7", "-"),
        back("11:00:01", "2", "10.0.0.66"),
        evil("12:00:00"),
    ];
    let (programs, _) = parts(&page(rdp(events)));
    let said = "taken up again from 10.0.0.66 at 2026-03-11T11:00:01Z";
    assert!(programs.contains(said), "{programs}");
}

/// Finding B1: the records of a console logon give no number of its desktop.
#[test]
fn a_console_logon_taken_up_by_rdp_is_no_longer_at_the_host() {
    for (kind, before, after) in [
        (
            "11",
            r"by CORP\bob at the host itself by console".to_owned(),
            r"by CORP\bob in a logon made on the host by console".to_owned(),
        ),
        (
            "2",
            r"by CORP\bob at the host itself by console".to_owned(),
            r"by CORP\bob in a logon made on the host by console".to_owned(),
        ),
    ] {
        let events = vec![
            typed("10:00:00", "bob", "0x111", kind, "127.0.0.1"),
            tool("10:30:00"),
            back("11:00:00", "1", "10.0.0.66"),
            evil("12:00:00"),
        ];
        let page = page(events);
        let (programs, _) = parts(&page);
        let taken = "perhaps taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z (by its \
                     account name only)";
        assert!(
            programs.contains(&format!("{after}, {taken}: {EVIL} 1x")),
            "{page}"
        );
        assert!(programs.contains(&format!("{before}: {TOOL} 1x")), "{page}");
        let local = words(&section(&page, "LOCAL"));
        assert!(local.contains(taken), "{page}");
    }
}

/// An unlock from elsewhere that no record gives the desktop of can be of any
/// desktop of its user.
#[test]
fn an_unlock_from_elsewhere_is_perhaps_of_the_desktop() {
    let mut events = rdp(vec![evil("12:00:00")]);
    events.push(typed("11:00:00", "bob", "0x222", "7", "10.0.0.66"));
    let page = page(events);
    let (programs, _) = parts(&page);
    let said = "perhaps taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z (by its account \
                name only)";
    assert!(programs.contains(&format!("{BY}, {said}:")), "{page}");
}

/// Logons that were used alike are on one line, and not all of them were taken
/// up again.
#[test]
fn a_line_of_several_logons_says_how_many_were_taken_up() {
    let mut events = Vec::new();
    for (n, minute) in ["10", "20", "30"].into_iter().enumerate() {
        let (id, number) = (format!("0x{n}11"), format!("{}", n + 2));
        let clock = |second| format!("10:{minute}:{second}");
        events.push(typed(&clock("00"), "bob", &id, "10", "10.0.0.7"));
        events.push(desktop(21, &clock("01"), "bob", &number, "10.0.0.7"));
        events.push(process(&clock("30"), "bob", &id, TOOL, "tool.exe"));
    }
    events.push(back("11:00:00", "3", "10.0.0.66"));
    let one = words(&section(&page(events.clone()), "IN"));
    let said = "from 10.0.0.7 by RDP, 1 of them taken up again from 10.0.0.66 at \
                2026-03-11T11:00:00Z, logon";
    assert!(one.contains(said), "{one}");
    events.push(back("10:50:00", "2", "10.0.0.67"));
    let two = words(&section(&page(events), "IN"));
    let said = "2 of them taken up again, the last from 10.0.0.66 at 2026-03-11T11:00:00Z, logon";
    assert!(two.contains(said), "{two}");
}

/// The desktop of another known logon is not that of the console.
#[test]
fn a_reconnection_to_another_logon_of_the_account_is_not_the_consoles() {
    let mut events = rdp(vec![back("11:00:00", "2", "10.0.0.66")]);
    events.push(typed("09:00:00", "bob", "0x222", "11", "127.0.0.1"));
    events.push(process("12:00:00", "bob", "0x222", EVIL, DUMP));
    // One that logged off before cannot be taken up.
    events.push(typed("08:00:00", "eve", "0x333", "11", "127.0.0.1"));
    events.push(process("08:01:00", "eve", "0x333", TOOL, "tool.exe"));
    events.push(at(
        "Security",
        4634,
        "08:02:00",
        &[("TargetUserName", "eve"), ("TargetLogonId", "0x333")],
    ));
    events.push(desktop(25, "11:00:00", "eve", "5", "10.0.0.66"));
    let page = page(events);
    let local = words(&section(&page, "LOCAL"));
    assert!(!local.contains("taken up again"), "{page}");
}

/// Finding B2.
#[test]
fn only_a_logon_at_the_console_is_at_the_host_itself() {
    for (kind, said) in [
        ("2", "at the host itself by console".to_owned()),
        ("9", format!("{UNSURE} (logon type 9)")),
        ("7", "at the host itself by console".to_owned()),
        ("11", "at the host itself by console".to_owned()),
    ] {
        let mut events = rdp(vec![]);
        events.push(typed("10:30:00", "eve", "0x222", kind, "::1"));
        events.push(process("10:31:00", "eve", "0x222", EVIL, DUMP));
        let page = page(events);
        let (programs, commands) = parts(&page);
        let who = format!(r"by CORP\eve {said}:");
        for text in [&programs, &commands] {
            assert!(text.contains(&who), "{kind}: {page}");
        }
        let local = words(&section(&page, "LOCAL"));
        assert!(local.contains(&said), "{kind}: {page}");
        let label = local.split(" [").next().unwrap();
        assert!(!label.contains("at the host itself"), "{page}");
    }
}

/// Finding B2: a service has no place that its user came from.
#[test]
fn a_service_account_is_not_said_to_be_at_the_host() {
    let page = page(vec![
        typed("10:00:00", "svc", "0x222", "5", "-"),
        process("10:31:00", "svc", "0x222", EVIL, DUMP),
    ]);
    let (programs, _) = parts(&page);
    assert!(programs.contains(r"by CORP\svc by service:"), "{page}");
}

/// Finding M1.
#[test]
fn an_action_of_another_account_than_its_logon_names_both() {
    let ran = |account: &str| {
        let mut trace = report(vec![ws(rdp(vec![evil("10:30:00")]))], &on("WS01"));
        trace.actions[0].account = account.into();
        parts(&render(&trace, &wide(false))).0
    };
    let both = ran(r"WS01\eve");
    let said = r"by CORP\bob as WS01\eve from 10.0.0.7 by RDP:";
    assert!(both.contains(said), "{both}");
    for same in [
        r"CORP\BOB",
        r"corp.test\bob",
        "bob",
        "",
        "S-1-5-21-1-2-3-1104",
    ] {
        let one = ran(same);
        assert!(one.contains(&format!("{BY}:")), "{same}: {one}");
    }
    let other = ran(r"OTHER\bob");
    assert!(other.contains(r"as OTHER\bob"), "{other}");
}

/// Finding M2.
#[test]
fn what_came_after_a_logoff_says_so() {
    let off = [("TargetUserName", "bob"), ("TargetLogonId", "0x111")];
    let page = page(rdp(vec![
        at("Security", 4634, "10:30:00", &off),
        evil("12:00:00"),
    ]));
    let (programs, _) = parts(&page);
    let said = r"by CORP\bob in a logon that had logged off by then, so from where is not known:";
    assert!(programs.contains(said), "{page}");
    let local = words(&section(&page, "LOCAL"));
    let said = "logon 0x111: had logged off by then, so from where is not known";
    assert!(local.contains(said), "{page}");
    assert!(!page.contains("start is not in the logs"), "{page}");
}

/// A trace of one user or a window has the sessions of it alone.
#[test]
fn a_host_without_reconnections_says_nothing_of_them() {
    let host: Host = ws(rdp(vec![evil("12:00:00")]));
    let trace = report(vec![host], &on("WS01"));
    assert!(trace.sessions[0].methods.contains(&Method::Rdp));
    let page = render(&trace, &wide(false));
    assert!(!page.contains("taken up"), "{page}");
}

/// The last address is not that of somebody at the console.
#[test]
fn a_desktop_taken_up_at_the_host_says_so() {
    let first = |later: Vec<RawEvent>| {
        let mut events = later;
        events.push(evil("12:00:00"));
        let page = page(rdp(events));
        (parts(&page).0, page)
    };
    let (programs, page) = first(vec![back("11:00:00", "2", "LOCAL")]);
    let said = "taken up again at the host itself at 2026-03-11T11:00:00Z";
    assert!(programs.contains(&format!("{BY}, {said}:")), "{page}");
    let local = words(&section(&page, "LOCAL"));
    let line = r"1 reconnection, 2026-03-11T11:00:00Z, CORP\bob at the host itself by console";
    assert!(local.contains(line), "{page}");
    // It is no session from another computer.
    let came = words(&section(&page, "IN"));
    assert!(
        came.contains("IN 1 logon, 0 reconnections, 0 failed from"),
        "{came}"
    );

    let (programs, page) = first(vec![back("11:00:00", "2", "")]);
    let said = "taken up again from a computer the records do not name at 2026-03-11T11:00:00Z";
    assert!(programs.contains(&format!("{BY}, {said}:")), "{page}");
    let came = words(&section(&page, "IN"));
    assert!(
        came.contains("IN 1 logon, 1 reconnection, 0 failed from"),
        "{came}"
    );
    let line = r"CORP\bob by RDP, from a computer the records do not name";
    assert!(came.contains(line), "{page}");

    let (programs, page) = first(vec![
        back("10:30:00", "2", "10.0.0.66"),
        back("11:00:00", "2", "LOCAL"),
        back("11:30:00", "2", "local"),
    ]);
    let said = "taken up again at the host itself at 2026-03-11T11:00:00Z (before that from \
                10.0.0.66)";
    assert!(programs.contains(&format!("{BY}, {said}:")), "{page}");
}

#[test]
fn a_desktop_at_the_host_that_is_taken_up_there_is_the_same() {
    let events = |later: Vec<RawEvent>| {
        let mut events = vec![typed("10:00:00", "bob", "0x111", "2", "127.0.0.1")];
        events.extend(later);
        events.push(evil("12:00:00"));
        events
    };
    let (programs, _) = parts(&page(events(vec![back("11:00:00", "1", "LOCAL")])));
    let at_host = r"by CORP\bob at the host itself by console:";
    assert!(programs.contains(at_host), "{programs}");
    // Between them it was not.
    let (programs, _) = parts(&page(events(vec![
        back("10:30:00", "1", "10.0.0.66"),
        back("11:00:00", "1", "LOCAL"),
    ])));
    let said = r"by CORP\bob in a logon made on the host by console, perhaps taken up again at the host itself at 2026-03-11T11:00:00Z (by its account name only) (before that from 10.0.0.66):";
    assert!(programs.contains(said), "{programs}");
}

/// Windows gives the number of a desktop that ended to the next one.
#[test]
fn a_reconnection_is_to_the_last_desktop_of_that_number() {
    let events = rdp(vec![
        tool("10:30:00"),
        typed("11:00:00", "bob", "0x222", "10", "10.0.0.7"),
        desktop(21, "11:00:01", "bob", "2", "10.0.0.7"),
        process("11:30:00", "bob", "0x222", TOOL, "tool.exe"),
        back("12:00:00", "2", "10.0.0.66"),
        evil("12:30:00"),
    ]);
    let page = page(events);
    let (programs, _) = parts(&page);
    // The logoff of the first is not in the logs, but it had no desktop then.
    assert!(programs.contains(&format!("{BY}: ")), "{page}");
    assert!(!programs.contains("taken up again"), "{page}");
    let came = words(&section(&page, "IN"));
    let of = |id: &str| {
        let line = came.split(" [").find(|line| line.contains(id)).unwrap();
        line.contains("taken up again from 10.0.0.66")
    };
    assert_eq!((of("0x111"), of("0x222")), (false, true), "{page}");
}

/// Of several at the host, those that nobody took up are there still.
#[test]
fn a_line_of_logons_at_the_host_says_which_were_taken_up() {
    let mut events = Vec::new();
    for (hour, id) in [("09", "0x111"), ("13", "0x222")] {
        events.push(typed(&format!("{hour}:00:00"), "bob", id, "2", "::1"));
        events.push(process(
            &format!("{hour}:10:00"),
            "bob",
            id,
            TOOL,
            "tool.exe",
        ));
    }
    events.push(back("11:00:00", "1", "10.0.0.66"));
    let local = words(&section(&page(events), "LOCAL"));
    let said = r"CORP\bob at the host itself by console, 1 of them perhaps taken up again from 10.0.0.66 at 2026-03-11T11:00:00Z (by its account name only), logon";
    assert!(local.contains(said), "{local}");
}

#[test]
fn a_new_desktop_without_a_source_is_no_logon_from_elsewhere() {
    let of = |address| {
        let page = page(vec![
            desktop(21, "10:00:00", "bob", "2", address),
            back("11:00:00", "2", "10.0.0.66"),
        ]);
        let came = words(&section(&page, "IN"));
        assert!(
            came.contains("IN 0 logons, 1 reconnection, 0 failed"),
            "{came}"
        );
        words(&section(&page, "LOCAL"))
    };
    let local = of("");
    let said = r"LOCAL 1 logon not known to be from another computer [2] 1 logon, 2026-03-11T10:00:00Z, CORP\bob in a desktop logon, from where is not recorded";
    assert!(local.contains(said), "{local}");
    let local = of("LOCAL");
    let said = r"CORP\bob in a logon made on the host by console, taken up again from 10.0.0.66";
    assert!(local.contains(said), "{local}");
}

/// Round 3, P4.
#[test]
fn a_return_with_two_logons_is_one() {
    let half = |id: &str, linked: &str| {
        let e = typed("11:00:00", "bob", id, "7", "10.0.0.66");
        with(e, &[("TargetLinkedLogonId", linked)])
    };
    let halves = || {
        vec![
            half("0x7", "0x8"),
            half("0x8", "0x7"),
            back("11:00:01", "2", "10.0.0.66"),
        ]
    };
    let trace = report(vec![ws(rdp(halves()))], &on("WS01"));
    let next = trace.next.iter().find(|host| host.name == "10.0.0.66");
    assert_eq!(next.unwrap().reconnects, 1);
    let came = words(&section(&render(&trace, &wide(false)), "IN"));
    assert!(
        came.contains("IN 1 logon, 1 reconnection, 0 failed"),
        "{came}"
    );
    assert!(came.contains("] 1 reconnection, "), "{came}");
    // What ran in one of them puts it on a line of its own.
    let mut events = rdp(halves());
    events.push(process("11:01:00", "bob", "0x8", TOOL, "tool.exe"));
    let came = words(&section(&page(events), "IN"));
    assert!(
        came.contains("IN 1 logon, 1 reconnection, 0 failed"),
        "{came}"
    );
    assert!(
        came.contains("] the other half of a reconnection, "),
        "{came}"
    );
}

/// Round 3, P5: the last source is the first to be named, and never cut.
#[test]
fn the_last_source_is_named_first() {
    let mut events = rdp(vec![evil("10:30:00")]);
    for n in 0..5 {
        events.push(back(&format!("1{n}:40:00"), "2", &format!("10.0.0.6{n}")));
        events.push(evil(&format!("1{n}:50:00")));
    }
    let page = page(events);
    let (programs, commands) = parts(&page);
    for text in [&programs, &commands] {
        let first = text.split("; by ").next().unwrap();
        assert!(
            first.contains("from 10.0.0.64 at 2026-03-11T14:40:00Z"),
            "{text}"
        );
        assert!(text.contains("+3 more: "), "{text}");
    }
    let came = words(&section(&page, "IN"));
    let said = "taken up again from 10.0.0.64 at 2026-03-11T14:40:00Z, from 10.0.0.63 at 2026-03-11T13:40:00Z, from 10.0.0.62 at 2026-03-11T12:40:00Z, +2 more times before";
    assert!(came.contains(said), "{came}");
}
