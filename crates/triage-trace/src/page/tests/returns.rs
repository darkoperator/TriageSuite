//! Integration, round 3: to whose desktop somebody came back. An investigator
//! goes to the address, so it is that of the records, or both are named.

use super::taken_up::{back, desktop, parts, rdp, typed, words};
use super::*;

const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
const EVIL: &str = r"C:\w\mimikatz.exe";
const DUMP: &str = "mimikatz.exe sekurlsa::x";
const BY: &str = r"by CORP\bob from 10.0.0.7 by RDP";
const AT_ELEVEN: &str = "at 2026-03-11T11:00:00Z";

/// Security 4778, or 4779. No capture holds one: the fields are those of
/// Microsoft's documentation.
pub(super) fn switched(
    id: u32,
    clock: &str,
    (user, logon): (&str, &str),
    address: &str,
) -> RawEvent {
    let session = if address == "LOCAL" {
        ("Console", "Unknown")
    } else {
        ("RDP-Tcp#6", "KALI")
    };
    let fields = [
        ("AccountName", user),
        ("AccountDomain", "CORP"),
        ("LogonID", logon),
        ("SessionName", session.0),
        ("ClientName", session.1),
        ("ClientAddress", address),
    ];
    at("Security", id, clock, &fields)
}

pub(super) fn ran(clock: &str, user: &str, id: &str) -> RawEvent {
    process(clock, user, id, EVIL, DUMP)
}

fn noon() -> chrono::DateTime<chrono::Utc> {
    triage_core::timestamp::parse_rfc3339_utc("2026-03-11T12:00:00Z").unwrap()
}

pub(super) fn programs(events: Vec<RawEvent>) -> String {
    parts(&page(events)).0
}

fn eve_at_the_host() -> RawEvent {
    typed("10:30:00", "eve", "0x222", "2", "127.0.0.1")
}

/// Bob on desktop 2 from .7, then eve on it at the console, and somebody at .66
/// takes it up. Without eve's 21 her account is all that says so.
#[test]
fn the_desktop_of_a_number_is_of_the_last_who_had_it() {
    let events = |more: Vec<RawEvent>| {
        let mut events = rdp(more);
        events.push(eve_at_the_host());
        events.push(ran("12:00:00", "eve", "0x222"));
        events.push(ran("12:10:00", "bob", "0x111"));
        events
    };
    let new = || desktop(21, "10:30:01", "eve", "2", "LOCAL");
    let far = || desktop(25, "11:00:00", "eve", "2", "10.0.0.66");
    let exact = |address| switched(4778, "11:00:00", ("eve", "0x222"), address);
    let eve = r"by CORP\eve in a logon made on the host by console,";
    // `LOCAL` and her logon at the console have no address in common.
    let by_time = format!(
        "{eve} perhaps taken up again from 10.0.0.66 {AT_ELEVEN} (its desktop by time only)"
    );
    let named = format!("{eve} taken up again from 10.0.0.66 (calls itself KALI) {AT_ELEVEN}");
    let perhaps = format!(
        "{eve} perhaps taken up again from 10.0.0.66 {AT_ELEVEN} (by its account name only)"
    );
    for (more, said) in [
        (vec![new(), far()], &by_time),
        (vec![far()], &perhaps),
        (vec![new(), far(), exact("10.0.0.66")], &named),
        (vec![far(), exact("10.0.0.66")], &named),
        (vec![exact("10.0.0.66")], &named),
    ] {
        let text = programs(events(more));
        assert!(text.contains(&**said), "{said}\n{text}");
        assert_eq!(text.matches("taken up again").count(), 1, "{text}");
        assert!(
            text.contains(&format!("; {BY}: ")) || text.contains(&format!(" {BY}; ")),
            "{text}"
        );
    }
}

/// Eve came back to a desktop of which nothing says that it was new, with the
/// number that bob's had.
#[test]
fn a_return_of_another_user_is_not_to_the_desktop_of_the_first() {
    for more in [
        vec![],
        vec![switched(4778, "11:00:00", ("eve", "0x222"), "10.0.0.66")],
    ] {
        let mut events = rdp(vec![desktop(25, "11:00:00", "eve", "2", "10.0.0.66")]);
        events.extend(more);
        events.push(ran("12:00:00", "bob", "0x111"));
        let text = programs(events.clone());
        assert!(text.contains(&format!("{BY}: ")), "{text}");
        // Nor is one of bob after it.
        events.push(back("11:30:00", "2", "10.0.0.67"));
        let text = programs(events);
        assert!(!text.contains(", taken up again"), "{text}");
    }
}

/// The logoff of the first is lost in the Security log, and not in the other.
#[test]
fn a_desktop_ends_with_its_logoff_and_with_the_next() {
    let gone = || desktop(23, "10:20:00", "bob", "2", "");
    let new = || desktop(21, "10:40:00", "bob", "2", "");
    let far = || back("11:00:00", "2", "10.0.0.66");
    for (more, is_loose) in [
        (vec![gone(), new(), far()], false),
        (vec![new(), far()], false),
        (vec![gone(), far()], true),
    ] {
        let mut events = rdp(more);
        events.push(ran("12:00:00", "bob", "0x111"));
        let page = page(events.clone());
        let (text, _) = parts(&page);
        assert!(text.contains(&format!("{BY}: ")), "{text}");
        let local = words(&section(&page, "LOCAL"));
        let of_new =
            "in a desktop logon, from where is not recorded, taken up again from 10.0.0.66";
        assert_eq!(local.contains(of_new), !is_loose, "{page}");
        // The 4778 knows better than the numbers.
        events.push(switched(4778, "11:00:01", ("bob", "0x111"), "10.0.0.66"));
        let text = programs(events);
        let said = format!("{BY}, taken up again from 10.0.0.66 (calls itself KALI) {AT_ELEVEN}:");
        assert!(text.contains(&said), "{text}");
    }
}

#[test]
fn a_return_that_names_nobody_is_no_fact() {
    let nobody = [("User", ""), ("SessionID", "2"), ("Address", "10.0.0.66")];
    let nobody = at(LSM, 25, "11:00:00", &nobody);
    let text = programs(rdp(vec![nobody, ran("12:00:00", "bob", "0x111")]));
    let said = format!("{BY}, perhaps taken up again from 10.0.0.66 {AT_ELEVEN} (by the number of its desktop only):");
    assert!(text.contains(&said), "{text}");
}

/// P2: what is before the window decides who did what is in it.
#[test]
fn a_return_of_before_the_window_still_tells_the_source() {
    for more in [
        vec![],
        vec![switched(4778, "11:00:00", ("bob", "0x111"), "10.0.0.66")],
    ] {
        let name = if more.is_empty() {
            ""
        } else {
            " (calls itself KALI)"
        };
        let mut events = rdp(vec![
            back("11:00:00", "2", "10.0.0.66"),
            desktop(24, "11:30:00", "bob", "2", "10.0.0.66"),
            ran("12:30:00", "bob", "0x111"),
        ]);
        events.extend(more);
        let mut options = on("WS01");
        options.window.start = Some(noon());
        let trace = report(vec![ws(events)], &options);
        assert_eq!(trace.sessions.len(), 1);
        let page = render(&trace, &wide(false));
        let said =
            format!("{BY}, taken up again from 10.0.0.66{name} {AT_ELEVEN}, before this window:");
        let (text, commands) = parts(&page);
        for text in [&text, &commands] {
            assert!(text.contains(&said), "{page}");
        }
        let came = words(&section(&page, "IN"));
        assert!(
            came.contains("IN 1 logon, 0 reconnections, 0 failed"),
            "{came}"
        );
        assert!(came.contains(&said[13..said.len() - 1]), "{came}");
    }
}

#[test]
fn a_4778_ties_a_return_to_its_logon() {
    let run = || ran("12:00:00", "bob", "0x111");
    // The return to the console.
    let events = rdp(vec![
        switched(4778, "11:00:00", ("bob", "0x111"), "LOCAL"),
        run(),
    ]);
    let page = page(events);
    let said = format!("{BY}, taken up again at the host itself {AT_ELEVEN}:");
    assert!(parts(&page).0.contains(&said), "{page}");
    assert!(
        words(&section(&page, "IN")).contains("IN 1 logon, 0 reconnections, 0 failed"),
        "{page}"
    );
    // It is one return with its 25.
    let both = || {
        vec![
            back("11:00:00", "2", "10.0.0.66"),
            switched(4778, "11:00:01", ("bob", "0x111"), "::ffff:10.0.0.66"),
        ]
    };
    let trace = report(vec![ws(rdp(both()))], &on("WS01"));
    assert_eq!(trace.sessions.len(), 2);
    let next = trace.next.iter().find(|host| host.name == "10.0.0.66");
    assert_eq!(next.unwrap().reconnects, 1);
    // Of a logon whose start is not in the logs.
    let mut events = both();
    events.push(run());
    let page = super::page(events);
    let said = r"by CORP\bob in a logon whose start is not in the logs, so from where is not known, taken up again from 10.0.0.66 (calls itself KALI) at 2026-03-11T11:00:00Z:";
    assert!(parts(&page).0.contains(said), "{page}");
    let local = words(&section(&page, "LOCAL"));
    assert!(
        local.contains("not known, taken up again from 10.0.0.66"),
        "{page}"
    );
}

/// What joins the logon and its desktop is their time alone.
#[test]
fn a_source_by_time_alone_is_no_fact() {
    let events = |address, more: Vec<RawEvent>| {
        let first = vec![
            typed("10:00:00", "bob", "0x111", "10", address),
            desktop(21, "10:00:01", "bob", "2", "10.0.0.7"),
            ran("12:00:00", "bob", "0x111"),
        ];
        [first, more].concat()
    };
    let far = || back("11:00:00", "2", "10.0.0.66");
    let by_time = format!("{BY} (the address by time only)");
    let text = programs(events("-", vec![]));
    assert!(text.contains(&format!("{by_time}: ")), "{text}");
    let text = programs(events("-", vec![far()]));
    let said = format!(
        "{by_time}, perhaps taken up again from 10.0.0.66 {AT_ELEVEN} (its desktop by time only):"
    );
    assert!(text.contains(&said), "{text}");
    let text = programs(events("10.0.0.7", vec![far()]));
    let said = format!("{BY}, taken up again from 10.0.0.66 {AT_ELEVEN}:");
    assert!(text.contains(&said), "{text}");
}
