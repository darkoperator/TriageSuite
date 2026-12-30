//! Logons that were used alike.

use super::*;

const TOOL: &str = r"C:\Users\Public\tool.exe";
const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";

/// Logon `n` of `bob`, minutes after 10, with what ran in it.
fn used(n: u32, ip: &str, ran: &[(&str, &str)]) -> Vec<RawEvent> {
    let id = format!("0x{:x}00", n + 1);
    let clock = |s: usize| format!("10:{n:02}:{s:02}");
    let mut events = vec![logon(&clock(0), "bob", &id, ip)];
    let runs = ran.iter().enumerate();
    events.extend(runs.map(|(s, (image, line))| process(&clock(s + 1), "bob", &id, image, line)));
    events
}

fn lines(events: Vec<RawEvent>) -> Vec<Alike> {
    let trace = report(vec![ws(events)], &on("WS01"));
    alike(&trace, &trace.groups)
}

#[test]
fn logons_with_the_same_programs_are_one_line() {
    let mut events = Vec::new();
    for n in 0..20 {
        let line = format!("tool.exe {}", ["a", "b", "c"][n as usize % 3]);
        events.extend(used(n, "10.0.0.7", &[(TOOL, &line), (WHOAMI, "whoami 1")]));
    }
    events.extend(used(
        30,
        "10.0.0.8",
        &[(TOOL, "tool.exe a"), (WHOAMI, "whoami")],
    ));
    events.extend(used(31, "10.0.0.7", &[(TOOL, "tool.exe a")]));
    events.extend(used(32, "10.0.0.7", &[]));
    let lines = lines(events);
    let shown: Vec<_> = lines
        .iter()
        .map(|l| (l.count, &*l.source, l.programs.join(" "), l.forms))
        .collect();
    // One whose folder anyone can write to is given with it.
    let both = format!("{TOOL} whoami.exe");
    assert_eq!(
        shown,
        [
            (20, "10.0.0.7", both.clone(), 4),
            (1, "10.0.0.8", both, 2),
            (1, "10.0.0.7", TOOL.to_owned(), 1),
            (1, "10.0.0.7", String::new(), 0),
        ]
    );
    let first = &lines[0];
    assert_eq!(
        (first.first, first.last),
        (time("10:00:00"), time("10:19:02"))
    );
    assert_eq!(
        (&*first.account, first.logged, first.remote),
        (r"CORP\bob", true, true)
    );
}

/// Nothing that was done is lost in a line.
#[test]
fn a_logon_in_which_more_was_done_is_a_line_of_its_own() {
    let mut events = Vec::new();
    for n in 0..4 {
        events.extend(used(n, "10.0.0.7", &[(WHOAMI, "whoami")]));
    }
    let subject = |id| {
        [
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", id),
        ]
    };
    let service = [("ServiceName", "x"), ("ServiceFileName", TOOL)];
    events.push(at(
        "Security",
        4697,
        "10:01:30",
        &[&subject("0x200")[..], &service].concat(),
    ));
    let target = [("TargetUserName", "adm"), ("TargetServerName", "FS02")];
    events.push(at(
        "Security",
        4648,
        "10:02:30",
        &[&subject("0x300")[..], &target].concat(),
    ));
    // Of no logon in the log, and one that failed.
    events.push(process("10:40:00", "bob", "0x999", WHOAMI, "whoami"));
    events.push(failure("10:50:00", "bob", "10.0.0.7"));
    let lines = lines(events);
    let shown: Vec<_> = lines
        .iter()
        .map(|l| (l.count, l.others.len(), l.targets.len(), l.logged, l.failed))
        .collect();
    assert_eq!(
        shown,
        [
            (2, 0, 0, true, false),
            (1, 1, 0, true, false),
            (1, 0, 1, true, false),
            (1, 0, 0, false, false),
            (1, 0, 0, true, true),
        ]
    );
    assert_eq!(lines[3].account, r"CORP\bob");
}

/// 30 logons that differ in what `more` gives for the 18th.
fn thirty(
    ran: impl Fn(bool) -> (&'static str, &'static str),
    more: impl Fn(bool, u32) -> Vec<RawEvent>,
) -> Vec<Alike> {
    let of = |n: u32| {
        let id = format!("0x{:x}00", n + 1);
        let own = [
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", &*id),
        ];
        let more = more(n == 17, n).into_iter().map(|e| with(e, &own));
        [used(n, "10.0.0.7", &[ran(n == 17)]), more.collect()].concat()
    };
    lines((0..30).flat_map(of).collect())
}

fn plain(_: bool) -> (&'static str, &'static str) {
    (WHOAMI, "whoami")
}

fn sizes(lines: &[Alike]) -> Vec<usize> {
    let mut sizes: Vec<usize> = lines.iter().map(|l| l.count).collect();
    sizes.sort_unstable();
    sizes
}

#[test]
fn one_odd_service_share_or_folder_is_a_line_of_its_own() {
    let at_second = |n: u32| format!("10:{n:02}:30");
    let service = |odd, n| {
        let path = if odd {
            r"C:\Users\Public\evil.exe"
        } else {
            r"C:\Program Files\A\a.exe"
        };
        vec![at(
            "Security",
            4697,
            &at_second(n),
            &[("ServiceName", "upd"), ("ServiceFileName", path)],
        )]
    };
    assert_eq!(sizes(&thirty(plain, service)), [1, 29]);
    let named = |odd, n| {
        let name = if odd { "x" } else { "upd" };
        vec![at(
            "Security",
            4697,
            &at_second(n),
            &[("ServiceName", name), ("ServiceFileName", WHOAMI)],
        )]
    };
    assert_eq!(sizes(&thirty(plain, named)), [1, 29]);
    let share = |odd, n| {
        let name = if odd { r"\\*\C$" } else { r"\\*\docs" };
        vec![at("Security", 5140, &at_second(n), &[("ShareName", name)])]
    };
    assert_eq!(sizes(&thirty(plain, share)), [1, 29]);
    let folder = |odd| {
        let image = if odd {
            r"C:\Windows\whoami.exe"
        } else {
            WHOAMI
        };
        (image, "whoami")
    };
    let lines = thirty(folder, |_, _| Vec::new());
    assert_eq!(sizes(&lines), [1, 29]);
    // One name for two programs would say nothing.
    let programs: Vec<&str> = lines.iter().map(|l| &*l.programs[0]).collect();
    assert_eq!(programs, [WHOAMI, r"C:\Windows\whoami.exe"]);
}

#[test]
fn a_line_prints_what_few_of_its_logons_did() {
    let command = |odd| (WHOAMI, if odd { "whoami /evil" } else { "whoami" });
    let lines = thirty(command, |_, _| Vec::new());
    let odd = [("whoami /evil", 1), ("whoami", 29)].map(|(text, n)| (text.to_owned(), n));
    assert_eq!((lines.len(), lines[0].forms), (1, 2));
    assert_eq!((&lines[0].odd[..], lines[0].odd_more), (&odd[..], 0));
    assert_eq!(lines[0].different_by_kind[&ActionKind::Process], 2);

    // A file on a share is told by neither the name nor the number.
    let file = |odd, n: u32| {
        let file = if odd { "evil.exe" } else { "a.txt" };
        let fields = [("ShareName", r"\\*\C$"), ("RelativeTargetName", file)];
        vec![at("Security", 5145, &format!("10:{n:02}:30"), &fields)]
    };
    let lines = thirty(plain, file);
    assert_eq!((lines.len(), &*lines[0].odd[0].0), (1, r"\\*\C$: evil.exe"));

    // Numbers that all have are not odd, and a script is one by all its text.
    let mut events = Vec::new();
    for n in 0..9 {
        let line = format!("upkeep {n}");
        events.extend(used(n, "10.0.0.7", &[(r"C:\Windows\upkeep.exe", &line)]));
        let id = format!("0x{:x}", 0x500 + n);
        let own = events.len() - 1;
        events[own] = with(events[own].clone(), &[("NewProcessId", &*id)]);
        let text = format!("script {}", n.min(7));
        let fields = [
            ("ScriptBlockText", &*text),
            ("ScriptBlockId", &*id),
            ("MessageNumber", "1"),
            ("MessageTotal", "1"),
        ];
        let mut e = at(
            "Microsoft-Windows-PowerShell/Operational",
            4104,
            &format!("10:{n:02}:30"),
            &fields,
        );
        (e.user_sid, e.process_id) = (BOB.into(), 0x500 + n);
        events.push(e);
    }
    let lines = self::lines(events);
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    let kinds = [ActionKind::Process, ActionKind::Script].map(|kind| line.different_by_kind[&kind]);
    assert_eq!((kinds, line.forms), ([9, 8], 1));
    assert_eq!((line.odd.len(), line.odd_more), (5, 3));
    // The latest first among those in as many.
    assert_eq!(line.odd[0], ("script 6".to_owned(), 1));
    // Of one logon, nothing is odd.
    let alone = self::lines(used(0, "10.0.0.7", &[(WHOAMI, "a"), (TOOL, "b")]));
    assert!(alone[0].odd.is_empty() && alone[0].odd_more == 0);
}
