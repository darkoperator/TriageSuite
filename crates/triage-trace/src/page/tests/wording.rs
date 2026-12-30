//! Sentences that must not say more, or other, than the records.

use super::rules::{edge, with_edges};
use super::*;
use crate::report::tests::between;
use crate::{EdgeState, Link, Target};

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Finding C3.
#[test]
fn the_header_of_local_counts_what_is_only_counted() {
    let page = page(vec![
        process("10:00:00", "bob", "0x111", TOOL, "x"),
        process("10:01:00", "eve", "0x112", WHOAMI, "whoami"),
        process("10:02:00", "adm", "0x113", WHOAMI, "whoami"),
    ]);
    let header = line(&page, "LOCAL ").to_owned();
    for text in [
        "3 logons",
        "3 of them without a start in the logs",
        "2 of them only counted below",
    ] {
        assert!(header.contains(text), "{text}\n{page}");
    }
}

/// Finding I5.
#[test]
fn credentials_used_on_the_host_itself_are_no_connection() {
    let mut own = edge("WS01", "11:00:00");
    own.to = Target::Host("ws01".into());
    own.state = EdgeState::Attempted;
    own.logons = 0;
    let page = render(
        &with_edges(vec![own, edge("FS02", "11:01:00")]),
        &wide(false),
    );
    let out = section(&page, "OUT");
    assert!(
        line(&out, "OUT ").contains("1 connection to other computers"),
        "{page}"
    );
    assert!(
        line(&out, "OUT ").contains("other credentials used on WS01 itself 1 time"),
        "{page}"
    );
    assert!(
        !page.contains("went to: WS01") && !page.contains("WS01 ("),
        "{page}"
    );
    assert!(page.contains("went to: FS02"), "{page}");
    assert!(!out.contains("WS01 -> ws01"), "{page}");
}

#[test]
fn reconnections_are_apart_from_logons_in_out() {
    let mut e = edge("FS02", "11:00:00");
    (e.logons, e.reconnects) = (3, 1);
    let page = render(&with_edges(vec![e]), &wide(false));
    let out = section(&page, "OUT");
    assert!(
        out.contains("2 logons, 1 reconnection in 1 connection"),
        "{page}"
    );
}

#[test]
fn a_reason_that_all_connections_share_is_given_once() {
    let mut edges = vec![
        edge("FS02", "11:00:00"),
        edge("FS03", "11:01:00"),
        edge("FS04", "11:02:00"),
    ];
    for e in &mut edges {
        e.basis = "the target logged the lead's address; no session: x y z".into();
        e.link = Link::Exact;
    }
    edges[2].basis += "; and a skew";
    let page = render(&with_edges(edges), &wide(false));
    let out = words(&section(&page, "OUT"));
    assert_eq!(out.matches("no session: x y z").count(), 1, "{page}");
    assert_eq!(out.matches("and a skew").count(), 1, "{page}");
}

#[test]
fn the_first_look_has_nothing_routine_even_with_all() {
    let trace = report(
        vec![ws(vec![logon("10:00:00", "SRV9$", "0x111", "10.0.0.9")])],
        &on("WS01"),
    );
    let page = render(&trace, &wide(true));
    let head = page.split("\nIN ").next().unwrap();
    assert!(!head.contains("came in"), "{page}");
    assert!(section(&page, "IN").contains("SRV9$"), "{page}");
}

#[test]
fn a_lead_that_was_not_collected_is_the_first_to_collect() {
    let trace = report(
        vec![ws(vec![logon("10:00:00", "bob", "0x111", "10.0.0.7")])],
        &on("10.0.0.7"),
    );
    let next = section(&render(&trace, &wide(false)), "NEXT");
    assert!(
        next.starts_with("NEXT 10.0.0.7 itself was not collected"),
        "{next}"
    );
}

#[test]
fn accesses_to_ipc_are_pipe_opens_and_add_up() {
    let open = |clock: &str, name: &str| {
        at(
            "Security",
            5145,
            clock,
            &[
                ("SubjectUserName", "bob"),
                ("SubjectDomainName", "CORP"),
                ("SubjectLogonId", "0x111"),
                ("ShareName", r"\\*\IPC$"),
                ("RelativeTargetName", name),
                ("AccessMask", "0x3"),
            ],
        )
    };
    let mut events = vec![logon("08:00:00", "bob", "0x111", "10.0.0.7")];
    events.extend(["08:01:00", "08:01:01", "20:00:00"].map(|clock| open(clock, "samr")));
    let page = page(events);
    let came = words(&section(&page, "IN"));
    assert!(
        came.contains(r"\\*\IPC$: 3 pipe opens, the first samr"),
        "{page}"
    );
}

#[test]
fn a_logon_says_how_and_when_as_the_records_do() {
    let batch = with(
        logon("10:00:00", "bob", "0x111", "-"),
        &[("LogonType", "4")],
    );
    let nameless = with(
        logon("10:01:00", "eve", "0x112", "-"),
        &[("LogonType", "10")],
    );
    let mut trace = report(vec![ws(vec![batch, nameless])], &on("WS01"));
    trace.sessions[1].reconnect = true;
    trace.sessions[1].desktop = Some(3);
    let page = render(&trace, &wide(false));
    assert!(!page.contains("by other"), "{page}");
    assert!(page.contains("by logon type 4"), "{page}");
    assert!(
        page.contains("by RDP, from a computer the records do not name"),
        "{page}"
    );
    assert!(
        page.contains("Windows session 3 of the boot running on 2026-03-11"),
        "{page}"
    );
    assert!(!page.contains("of boot "), "{page}");
}

#[test]
fn what_the_collector_did_comes_last() {
    let user = "BluetoothUserService_1a2b3";
    let host = r"C:\Windows\System32\svchost.exe -k BthAppGroup";
    let console = |clock: &str, user: &str, id: &str| {
        with(logon(clock, user, id, "-"), &[("LogonType", "2")])
    };
    let mut trace = report(
        vec![ws(vec![
            console("09:00:00", "adm", "0x222"),
            process(
                "09:01:00",
                "adm",
                "0x222",
                r"C:\Program Files\kit\get.exe",
                "get.exe",
            ),
            process("09:02:00", "adm", "0x222", CMD, "cmd.exe"),
            service("09:00:05", "0x3e7", user, host),
            console("10:00:00", "bob", "0x111"),
            process("10:01:00", "bob", "0x111", CMD, "cmd.exe"),
            process("10:02:00", "eve", "0x333", CMD, "cmd.exe"),
        ])],
        &on("WS01"),
    );
    let kit = trace.actions.iter_mut().find(|a| a.image.contains("get"));
    kit.unwrap().collector = true;
    let page = render(&trace, &wide(false));
    assert!(line(&page, "[1] ").contains(r"CORP\bob"), "{page}");
    assert!(line(&page, "[2] ").contains(r"CORP\eve"), "{page}");
    assert!(line(&page, "[4] ").contains(r"CORP\adm"), "{page}");
}

#[test]
fn a_window_that_a_narrow_terminal_cannot_hold_is_wrapped() {
    let trace = report(
        vec![ws(vec![process("10:01:00", "bob", "0x111", TOOL, "x")])],
        &between(on("WS01"), "10:00:00", "11:00:00"),
    );
    for width in [0, 40, 59, 60] {
        let opts = PageOptions {
            width,
            ..wide(false)
        };
        let page = render(&trace, &opts);
        let longest = page.lines().map(|line| line.chars().count()).max();
        assert!(longest <= Some(MIN_WIDTH), "{page}");
    }
    assert_eq!(MIN_WIDTH, 60);
}
