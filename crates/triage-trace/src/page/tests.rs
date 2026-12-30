use super::*;
use crate::report::tests::{
    at, between, dc, failure, logoff, logon, on, process, records, report, ticket, time, with,
    written, ws, Field, BOB,
};
use crate::{NextHost, PrefetchRun, RawEvent, Trace};

mod disguised;
mod first_look;
mod hidden;
mod imitation;
mod intrusions;
mod made_here;
mod manual;
mod partial;
mod paths;
mod ps_direct;
mod rdp_visit;
mod returns;
mod rules;
mod taken_up;
mod who;
mod wording;
mod worlds;

const CMD: &str = r"C:\Windows\System32\cmd.exe";
const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";
const TOOL: &str = r"C:\Users\Public\tool.exe";

fn wide(all: bool) -> PageOptions {
    PageOptions {
        all,
        color: false,
        width: 200,
    }
}

/// The page of `WS01`, 200 characters wide.
fn page(events: Vec<RawEvent>) -> String {
    render(&report(vec![ws(events)], &on("WS01")), &wide(false))
}

/// The lines of one section, with its label.
fn section(page: &str, label: &str) -> String {
    let labels = ["IN ", "LOCAL ", "OUT ", "NEXT ", "GAPS "];
    let is_label = |line: &str| labels.iter().any(|label| line.starts_with(label));
    let mut lines = page.lines();
    let first = lines
        .find(|line| line.starts_with(&format!("{label} ")))
        .unwrap_or_else(|| panic!("no {label}: {page}"));
    let rest = lines.take_while(|line| !is_label(line));
    let all: Vec<&str> = std::iter::once(first).chain(rest).collect();
    all.join("\n")
}

#[track_caller]
fn line<'a>(page: &'a str, text: &str) -> &'a str {
    page.lines()
        .find(|line| line.contains(text))
        .unwrap_or_else(|| panic!("no {text:?} in:\n{page}"))
}

/// A service installed in a logon, "" for none.
fn service(clock: &str, id: &str, name: &str, command: &str) -> RawEvent {
    let fields: [Field; 5] = [
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", id),
        ("ServiceName", name),
        ("ServiceFileName", command),
    ];
    at("Security", 4697, clock, &fields)
}

#[test]
fn the_sections_come_in_order_and_none_is_empty() {
    let page = page(vec![]);
    let labels = ["IN", "LOCAL", "OUT", "NEXT", "GAPS"];
    let found: Vec<&str> = page
        .lines()
        .filter_map(|line| line.split(' ').next())
        .filter(|word| labels.contains(word))
        .collect();
    assert_eq!(found, labels);
    for label in ["IN", "LOCAL", "OUT", "NEXT"] {
        let section = section(&page, label);
        assert!(section.contains("none found"), "{section}");
    }
}

#[test]
fn an_action_ends_with_how_its_session_is_known() {
    let page = page(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        process("10:01:00", "bob", "0x111", TOOL, "tool.exe -x"),
        at(
            "System",
            7045,
            "10:02:00",
            &[("ServiceName", "updsvc"), ("ImagePath", TOOL)],
        ),
    ]);
    let ran = line(&section(&page, "IN"), "tool.exe -x").to_owned();
    assert!(ran.ends_with("  exact"), "{ran}");
    assert!(ran.contains("explorer.exe -> "), "{ran}");
    // The record of the System log names no logon.
    let installed = line(&page, "service installed: updsvc");
    assert!(!installed.ends_with("exact"), "{installed}");
}

#[test]
fn what_the_collector_did_is_marked() {
    let mut trace = report(
        vec![ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            process("10:01:00", "bob", "0x111", TOOL, "tool.exe"),
        ])],
        &on("WS01"),
    );
    trace.actions[0].collector = true;
    let page = render(&trace, &wide(false));
    let ran = line(&section(&page, "IN"), "-> C:").to_owned();
    assert!(ran.contains("[collector, by its name]"), "{ran}");
}

/// A limit of lines for a logon, and the rest counted.
#[test]
fn a_logon_shows_ten_kinds_of_action_and_counts_the_rest() {
    let mut events = vec![logon("10:00:00", "bob", "0x111", "10.0.0.7")];
    for n in 0..25 {
        let line = format!("tool.exe {n}");
        let clock = format!("10:{:02}:00", n + 1);
        events.push(process(&clock, "bob", "0x111", TOOL, &line));
    }
    let page = page(events);
    let shown = page
        .lines()
        .filter(|line| line.contains("explorer.exe -> "));
    let shown = shown.count();
    assert_eq!(shown, 10, "{page}");
    let more = line(&page, "+15 more kinds");
    assert!(more.contains("15 processes"), "{more}");
    assert!(more.contains("actions.csv"), "{more}");
}

#[test]
fn logons_that_are_alike_are_one_line() {
    let events = (0..300).map(|n| {
        let clock = format!("{:02}:{:02}:00", 10 + n / 60, n % 60);
        logon(&clock, "bob", &format!("0x{:x}", 0x1000 + n), "10.0.0.7")
    });
    let page = page(events.collect());
    let known: Vec<&str> = page.lines().filter(|l| l.contains("300 logons")).collect();
    let entry = known.iter().find(|l| l.contains("[1]")).expect("a line");
    for text in ["2026-03-11T10:00:00Z to 14:59:00Z", r"CORP\bob", "10.0.0.7"] {
        assert!(entry.contains(text), "{entry}");
    }
}

#[test]
fn logons_reconnections_and_failures_are_counted_apart() {
    let mut events = vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        failure("09:00:00", "bob", "10.0.0.7"),
        failure("09:00:01", "bob", "10.0.0.7"),
    ];
    let unlock = [("LogonType", "7")];
    events.push(with(logon("11:00:00", "bob", "0x112", "10.0.0.7"), &unlock));
    let page = page(events);
    let head = line(&page, "IN ");
    assert!(head.contains("1 logon, 1 reconnection, 2 failed"), "{head}");
}

#[test]
fn local_shows_what_is_worth_a_look_and_counts_the_rest() {
    let system = |clock, image, line| {
        with(
            process(clock, "WS01$", "0x3e7", image, line),
            &[("SubjectUserSid", "S-1-5-18")],
        )
    };
    let shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let client = r"C:\Program Files\Files\files.exe";
    let mut events = vec![
        system("10:00:00", shell, "powershell.exe -c x"),
        process("10:01:00", "bob", "0x222", TOOL, "tool.exe"),
        process(
            "10:02:00",
            "bob",
            "0x222",
            r"C:\Windows\System32\backgroundTaskHost.exe",
            "backgroundTaskHost.exe",
        ),
        service("10:03:00", "0x222", "updsvc", TOOL),
        with(
            process("10:04:00", "bob", "0x222", r"C:\Windows\explorer.exe", ""),
            &[("NewProcessId", "0x500")],
        ),
        with(
            process("10:05:00", "bob", "0x222", client, "files.exe FS02"),
            &[("NewProcessId", "0x600"), ("ProcessId", "0x500")],
        ),
        process(
            "10:05:30",
            "bob",
            "0x222",
            r"C:\Program Files\Files\other.exe",
            "other.exe",
        ),
    ];
    events.push(at(
        "Security",
        4648,
        "10:06:00",
        &[
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x222"),
            ("TargetUserName", "adm"),
            ("TargetDomainName", "CORP"),
            ("TargetServerName", "FS02"),
            ("ProcessName", client),
            ("ProcessId", "0x600"),
        ],
    ));
    let page = page(events);
    let local = section(&page, "LOCAL");
    for text in ["powershell.exe -c x", TOOL, "service installed: updsvc"] {
        assert!(local.contains(text), "{text}\n{local}");
    }
    // The program that connected, and the one that started it.
    let tied = line(&local, "files.exe FS02");
    assert!(tied.contains("explorer.exe -> "), "{tied}");
    assert!(local.contains("connected to FS02"), "{local}");
    assert!(local
        .lines()
        .any(|l| l.contains("-> explorer.exe") || l.contains("  explorer.exe")));
    assert!(!local.contains("backgroundTaskHost.exe"), "{local}");
    // Only named at the end.
    assert_eq!(local.matches("other.exe").count(), 1, "{local}");
    assert!(local.contains(r"Files\other.exe 1x"), "{local}");
    assert!(local.contains("not listed: 2 processes"), "{local}");
}

#[test]
fn gaps_end_with_what_is_hidden_as_routine() {
    let machine = |clock, id| logon(clock, "SRV9$", id, "10.0.0.9");
    let mut events = vec![machine("10:00:00", "0x111"), machine("10:01:00", "0x112")];
    let service = [("LogonType", "5")];
    events.push(with(logon("10:02:00", "svc", "0x113", "-"), &service));
    let trace = report(vec![ws(events)], &on("WS01"));
    let hidden = render(&trace, &wide(false));
    let gaps = section(&hidden, "GAPS");
    let last: String = gaps.lines().rev().take(3).collect();
    assert!(gaps.contains("hidden as routine (--all shows"), "{gaps}");
    assert!(last.contains("machine account: 2 logons"), "{gaps}");
    assert!(last.contains("service logon: 1 logon"), "{gaps}");
    assert!(!section(&hidden, "IN").contains("SRV9$"));
    let all = render(&trace, &wide(true));
    assert!(!all.contains("hidden as routine"), "{all}");
    assert!(section(&all, "IN").contains("SRV9$"), "{all}");
    assert!(section(&all, "IN").contains("[routine: machine account]"));
}

#[test]
fn hostile_text_stays_on_its_line() {
    let evil = "a\u{1b}[31m\r\nLOCAL fake\u{202e}b    exact";
    let long = format!("{TOOL} {}", "A".repeat(5000));
    let mut events = vec![
        logon(
            "10:00:00",
            "b\u{1b}[2J\u{202e}ob\nOUT x",
            "0x111",
            "10.0.0.7",
        ),
        process("10:01:00", "bob", "0x111", TOOL, evil),
        process("10:02:00", "bob", "0x111", TOOL, &long),
        service("10:03:00", "0x111", "s\nNEXT x\u{1b}", "\u{202e}x\r\n"),
    ];
    events.push(with(
        logon("11:00:00", "eve", "0x112", "10.0.0.8"),
        &[("WorkstationName", "K\u{1b}\nGAPS x")],
    ));
    let trace = report(vec![ws(events)], &on("WS01"));
    for width in [0, 1, 40, 60, 100, 200, 1000, usize::MAX] {
        let opts = PageOptions {
            width,
            ..wide(false)
        };
        let page = render(&trace, &opts);
        let bad = |c: char| c.is_control() && c != '\n' || c == '\u{202e}';
        assert!(!page.contains(bad), "{page}");
        let labels = ["IN ", "LOCAL ", "OUT ", "NEXT ", "GAPS "];
        for label in labels {
            let found = page.lines().filter(|line| line.starts_with(label));
            assert_eq!(found.count(), 1, "{label} {page}");
        }
        let longest = page.lines().map(|line| line.chars().count()).max();
        assert!(longest <= Some(width.max(MIN_WIDTH)), "{width}: {page}");
    }
    let page = render(&trace, &wide(false));
    let ran = line(&page, r"\u{1b}[31m\r\nLOCAL fake\u{202e}b exact");
    assert!(ran.ends_with("  exact"), "{ran}");
    let cut = line(&page, "AAAA");
    assert!(cut.contains("…") && cut.ends_with("  exact"), "{cut}");
}

/// The files keep what the page escapes.
#[test]
fn the_files_keep_evidence_as_it_is() {
    let trace = report(
        vec![ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            process(
                "10:01:00",
                "bob",
                "0x111",
                TOOL,
                "=cmd|' /C calc'!A0\nsecond",
            ),
        ])],
        &on("WS01"),
    );
    let rows = records(&written(&trace)["actions.csv"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["command_line"], "=cmd|' /C calc'!A0\nsecond");
}

#[test]
fn colour_says_nothing_that_the_text_does_not() {
    let trace = report(
        vec![ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            process("10:01:00", "bob", "0x111", TOOL, "x\u{1b}[31m"),
        ])],
        &on("WS01"),
    );
    let plain = render(&trace, &wide(false));
    let opts = PageOptions {
        color: true,
        ..wide(false)
    };
    let coloured = render(&trace, &opts);
    assert_ne!(plain, coloured);
    let bare = coloured.replace("\u{1b}[1m", "").replace("\u{1b}[0m", "");
    assert_eq!(bare, plain);
}
