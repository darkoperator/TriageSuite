//! What the rows say, and what they must not.

use super::*;
use std::path::Path;

const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

fn desktop(id: u32, clock: &str, number: &str, ip: &str) -> RawEvent {
    let fields = [
        ("User", r"CORP\bob"),
        ("SessionID", number),
        ("Address", ip),
    ];
    at(LSM, id, clock, &fields)
}

#[test]
fn a_reconnection_is_no_logon() {
    let mut events: Vec<RawEvent> = (0..6)
        .map(|n| desktop(25, &format!("1{n}:00:00"), "2", "10.0.0.7"))
        .collect();
    events.push(desktop(21, "09:00:00", "2", "10.0.0.7"));
    events.push(desktop(25, "20:00:00", "2", "10.0.0.8"));
    let unlock = [("LogonType", "7")];
    events.push(with(logon("21:00:00", "bob", "0x7", "10.0.0.8"), &unlock));
    // At the console, it is somebody who was there.
    events.push(with(logon("22:00:00", "bob", "0x8", "-"), &unlock));
    let trace = report(vec![ws(events)], &on("WS01"));
    let reconnects = trace.sessions.iter().map(|s| s.reconnect);
    assert_eq!(reconnects.filter(|&is| is).count(), 8);
    let near: Vec<_> = trace
        .next
        .iter()
        .map(|h| (&*h.name, h.inbound, h.reconnects))
        .collect();
    assert_eq!(near, [("10.0.0.7", 1, 6), ("10.0.0.8", 0, 2)]);
    let json = json(&trace);
    assert_eq!(json["next"][0]["reconnects"], 6);
    let summaries: Vec<&str> = json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["summary"].as_str().unwrap())
        .collect();
    assert_eq!(summaries[0], r"CORP\bob logged on from 10.0.0.7, RDP");
    assert_eq!(
        summaries[1],
        r"CORP\bob reconnected to an RDP session from 10.0.0.7"
    );
    let last = &json["sessions"][7];
    assert_eq!(
        (&last["reconnect"], &last["windows_session"]),
        (&true.into(), &2.into())
    );
    // They are one line on the page: 6 from one address.
    let lines = alike(&trace, &trace.groups);
    let of: Vec<usize> = lines
        .iter()
        .filter(|l| l.reconnect)
        .map(|l| l.count)
        .collect();
    assert_eq!(of, [6, 1, 1]);
}

/// Windows writes a 4624 of type 10 for it, too.
#[test]
fn a_logon_that_a_reconnection_made_is_one() {
    let rdp = |clock, id, ip| with(logon(clock, "bob", id, ip), &[("LogonType", "10")]);
    let events = vec![
        rdp("09:00:00", "0x1", "10.0.0.7"),
        desktop(21, "09:00:01", "2", "10.0.0.7"),
        desktop(24, "09:30:00", "2", "10.0.0.7"),
        rdp("10:00:00", "0x2", "10.0.0.66"),
        desktop(25, "10:00:01", "2", "10.0.0.66"),
    ];
    let trace = report(vec![ws(events)], &on("WS01"));
    let of: Vec<_> = trace
        .sessions
        .iter()
        .map(|s| (s.key.is_some(), s.reconnect))
        .collect();
    assert_eq!(of, [(true, false), (true, true)]);
}

/// `runas` makes a logon in another, and the system those of the logon screen.
#[test]
fn the_logon_that_asked_for_another_is_in_the_files() {
    let asked = |clock, id, by| {
        let more = [("LogonType", "2"), ("SubjectLogonId", by)];
        with(logon(clock, "bob", id, "::1"), &more)
    };
    let events = vec![
        asked("09:00:00", "0x111", "0x3e7"),
        asked("10:00:00", "0x222", "0x111"),
    ];
    let trace = report(vec![ws(events)], &on("WS01"));
    let json = json(&trace);
    assert!(json["sessions"][0]["asked_by"].is_null());
    assert_eq!(json["sessions"][1]["asked_by"], "0x111");
}

#[test]
fn a_logon_id_in_the_record_is_exact_without_the_start_of_that_logon() {
    let mut run = process("10:00:00", "bob", "0x35a1b0", r"C:\a.exe", "a");
    run = with(run, &[("NewProcessId", "0x100")]);
    let fields = [
        ("ScriptBlockText", "x"),
        ("MessageNumber", "1"),
        ("MessageTotal", "1"),
    ];
    let mut script = at(
        "Microsoft-Windows-PowerShell/Operational",
        4104,
        "10:01:00",
        &fields,
    );
    script.process_id = 0x100;
    let mut lost = process("10:02:00", "bob", "0x354661", r"C:\b.exe", "b");
    lost.recovered = true;
    let trace = report(vec![ws(vec![run, script, lost])], &on("WS01"));
    let json = json(&trace);
    let of = |n: usize| {
        (
            json["actions"][n]["link"].as_str(),
            json["actions"][n]["basis"].as_str().unwrap().to_owned(),
        )
    };
    let missing = "logon 0x35a1b0 by its ID; the start of that logon is not in the logs";
    assert_eq!(of(0), (Some("exact"), missing.to_owned()));
    assert_eq!(trace.actions[0].session, None);
    let (link, basis) = of(1);
    assert_eq!(link, Some("time_only"));
    assert!(basis.contains(missing), "{basis}");
    assert_eq!(of(2).0, Some("time_only"));
}

#[test]
fn a_boot_is_part_of_what_a_logon_id_means() {
    let run = |clock| process(clock, "bob", "0x999", r"C:\Windows\a.exe", "a");
    let events = vec![
        run("10:00:00"),
        at("System", 12, "12:00:00", &[]),
        run("12:10:00"),
    ];
    let trace = report(vec![ws(events)], &on("WS01"));
    assert_eq!(fold(&trace.actions.iter().collect::<Vec<_>>()).len(), 2);
    let json = json(&trace);
    let boot = |n: usize| json["actions"][n]["boot"].as_u64().unwrap();
    assert_eq!(boot(0) + 1, boot(1));
    let edge = [
        ("SubjectUserName", "bob"),
        ("SubjectLogonId", "0x999"),
        ("TargetUserName", "adm"),
        ("TargetServerName", "FS02"),
    ];
    let events = vec![
        at("System", 12, "09:00:00", &[]),
        logon("10:00:00", "bob", "0x1", "10.0.0.7"),
        at("Security", 4648, "10:00:00", &edge),
    ];
    let trace = report(vec![ws(events)], &on("WS01"));
    let json = super::json(&trace);
    assert_eq!(
        (&json["sessions"][0]["boot"], &json["edges"][0]["boot"]),
        (&1.into(), &1.into())
    );
}

#[test]
fn what_is_named_and_not_in_the_files_is_marked() {
    let of = |e: RawEvent, pid: &str, parent: &str| {
        with(e, &[("NewProcessId", pid), ("ProcessId", parent)])
    };
    let parent = r"C:\Windows\explorer.exe";
    let events = vec![
        of(
            process("09:00:00", "bob", "0x5", parent, "p"),
            "0x20",
            "0x4",
        ),
        of(
            process("10:00:00", "bob", "0x5", parent, "c"),
            "0x21",
            "0x20",
        ),
        of(
            process("10:01:00", "bob", "0x5", r"C:\d.exe", "d"),
            "0x22",
            "0x21",
        ),
    ];
    let trace = report(
        vec![ws(events)],
        &between(on("WS01"), "09:30:00", "11:00:00"),
    );
    let json = json(&trace);
    let of = |n: usize| {
        (
            json["actions"][n]["parent"].is_string(),
            json["actions"][n]["parent_listed"].clone(),
        )
    };
    assert_eq!([of(0), of(1)], [(true, false.into()), (true, true.into())]);
    assert_eq!(json["actions"][0]["origin_listed"], Value::Null);
}

/// All files are made before one is written, so a run that cannot end leaves
/// nothing behind.
#[test]
fn no_file_is_left_when_one_cannot_be_made() {
    let trace = report(vec![ws(vec![])], &on("WS01"));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("trace.json"), "old").unwrap();
    let error = write(&trace, dir.path()).unwrap_err();
    assert!(error.to_string().contains("trace.json"), "{error}");
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["trace.json"]);
    assert_eq!(
        std::fs::read(dir.path().join("trace.json")).unwrap(),
        b"old"
    );
    // A folder that cannot be made is named, too.
    let error = write(&trace, &dir.path().join("trace.json")).unwrap_err();
    assert!(error.to_string().contains("trace.json"), "{error}");
}

fn collection(root: &Path) {
    let logs = root.join("Windows/System32/winevt/Logs");
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::write(logs.join("Security.evtx"), "no log at all").unwrap();
    std::fs::write(logs.join("Other.evtx"), "no log at all").unwrap();
    std::fs::create_dir_all(root.join("Windows/Prefetch")).unwrap();
    std::fs::write(root.join("Windows/Prefetch/A.EXE-1.pf"), "no such thing").unwrap();
}

/// The files can go to a customer.
#[test]
fn no_path_of_the_examiners_machine_is_in_any_file() {
    let dir = tempfile::tempdir().unwrap();
    let own = dir.path().to_str().unwrap();
    let mut roots = Vec::new();
    // Two of one label, and one whose label is a path itself.
    for (folder, label) in [("a", "case"), ("b", "case"), ("c", &*format!("{own}/c"))] {
        let root = dir.path().join(folder);
        collection(&root);
        roots.push(CaptureRoot {
            label: label.into(),
            root,
        });
    }
    let trace = trace(&roots, &on("case")).unwrap();
    let files = written(&trace);
    for (name, text) in &files {
        assert!(!text.contains(own), "{name}: {text}");
        assert!(!text.contains(dir.path().file_name().unwrap().to_str().unwrap()));
    }
    let gaps = &files["gaps.csv"];
    for file in [
        "case/Windows/System32/winevt/Logs/Security.evtx",
        "case (2)/Windows/",
        "c/Windows/Prefetch/A.EXE-1.pf",
    ] {
        assert!(gaps.contains(file), "{file}: {gaps}");
    }
}

#[test]
fn an_edge_says_what_made_it_and_what_only_came_back() {
    let sysmon = |clock, pid: &str, image: &str| {
        let fields = [
            ("Image", image),
            ("User", r"CORP\bob"),
            ("ProcessId", pid),
            ("Initiated", "true"),
            ("SourceIp", "10.0.0.5"),
            ("DestinationIp", "10.0.0.9"),
            ("DestinationPort", "3389"),
        ];
        at(SYSMON, 3, clock, &fields)
    };
    let mstsc = r"C:\Windows\System32\mstsc.exe";
    let hosts = vec![
        ws(vec![
            process("09:59:00", "bob", "0x111", mstsc, "mstsc"),
            sysmon("10:00:00", "256", mstsc),
        ]),
        host(
            "FS02",
            "10.0.0.9",
            vec![
                desktop(21, "10:00:01", "2", "10.0.0.5"),
                desktop(25, "10:01:00", "2", "10.0.0.5"),
                desktop(25, "10:02:00", "2", "10.0.0.5"),
            ],
        ),
    ];
    let trace = report(hosts, &on("WS01"));
    let back: u32 = trace.edges.iter().map(|e| e.reconnects).sum();
    assert_eq!(back, 2, "{:#?}", trace.edges);
    let json = json(&trace);
    let rows = json["edges"].as_array().unwrap();
    let all: u64 = rows.iter().map(|r| r["reconnects"].as_u64().unwrap()).sum();
    assert_eq!(all, 2);
    let said: Vec<&str> = rows
        .iter()
        .map(|r| r["summary"].as_str().unwrap())
        .collect();
    let said = said.join(" | ");
    assert!(said.contains("1 logon, 2 reconnections"), "{said}");
    let made = rows.iter().find(|r| r["made_by"] != Value::Array(vec![]));
    let made = &made.unwrap()["made_by"][0];
    let keys: Vec<&String> = made.as_object().unwrap().keys().collect();
    let expected = [
        "program",
        "account",
        "logon",
        "pid",
        "service",
        "credentials_only",
    ];
    assert_eq!(keys, expected);
    assert_eq!(
        (&made["program"], &made["account"], &made["pid"]),
        (&"mstsc.exe".into(), &r"CORP\bob".into(), &256.into())
    );
    let files = written(&trace);
    let cells = records(&files["edges.csv"]);
    let cells: Vec<&str> = cells.iter().map(|row| &*row["made_by"]).collect();
    let cell = cells.join("");
    let start = r"mstsc.exe as CORP\bob, logon 0x111, process 256";
    assert!(cell.starts_with(start), "{cell}");
}

/// Somebody who came back with the lead's own account made no new connection.
#[test]
fn a_neighbour_counts_reconnections_apart_from_edges() {
    let hosts = vec![
        ws(vec![]),
        dc(vec![ticket("10:00:00", "bob", "FS02$", "10.0.0.5")]),
    ];
    let dir = Directory::build(&hosts);
    let mut trace = report(hosts, &on("WS01"));
    trace.edges.retain(|e| e.routine.is_none());
    let mut edge = trace.edges.pop().unwrap();
    (edge.from, edge.to) = ("NEW9".into(), Target::Host("DC01".into()));
    edge.state = EdgeState::LoggedOn;
    for (logons, reconnects, expected) in [(3, 2, (0, 2, 1)), (2, 2, (0, 2, 0)), (1, 0, (0, 0, 1))]
    {
        (edge.logons, edge.reconnects) = (logons, reconnects);
        trace.edges = vec![edge.clone()];
        let found = super::super::next::around(&trace, &dir).next;
        let of = &found[0];
        assert_eq!(of.name, "NEW9");
        assert_eq!((of.inbound, of.reconnects, of.outbound), expected);
    }
}

/// A desktop taken up again with no address in the record is no next host, and
/// says what it is.
#[test]
fn a_reconnection_with_no_address_says_from_where_it_can_be() {
    let of = |address| {
        let events = vec![desktop(25, "10:00:00", "2", address)];
        let trace = report(vec![ws(events)], &on("WS01"));
        assert!(trace.next.is_empty());
        let summary = json(&trace)["sessions"][0]["summary"].clone();
        let gaps = trace.gaps.iter();
        let mut gaps = gaps.filter(|gap| gap.kind == "no_client_recorded");
        (summary.as_str().unwrap().to_owned(), gaps.next().is_some())
    };
    let here = r"CORP\bob took up a desktop again at the host itself";
    assert_eq!(of("LOCAL"), (here.to_owned(), false));
    let far = r"CORP\bob reconnected to an RDP session from a computer the records do not name";
    assert_eq!(of(""), (far.to_owned(), true));
}

/// A new desktop whose 4624 is gone, with no address.
#[test]
fn a_new_desktop_with_no_address_has_no_source_and_no_link() {
    for (address, said) in [
        (
            "",
            r"CORP\bob logged on at a desktop, from where is not recorded",
        ),
        ("LOCAL", r"CORP\bob logged on at the host itself, console"),
    ] {
        let events = vec![desktop(21, "10:00:00", "2", address)];
        let trace = report(vec![ws(events)], &on("WS01"));
        assert!(trace.next.is_empty());
        assert!(trace
            .gaps
            .iter()
            .all(|gap| gap.kind != "no_client_recorded"));
        let row = &json(&trace)["sessions"][0];
        assert_eq!(row["summary"], said);
        assert!(row["link"].is_null());
        assert_eq!(
            (&row["remote"], &row["reconnect"]),
            (&false.into(), &false.into())
        );
    }
}

/// The files say who took a desktop up again, also
/// before the window that was asked for.
#[test]
fn a_logon_names_the_returns_to_its_desktop() {
    let resumed = [
        ("AccountName", "bob"),
        ("AccountDomain", "CORP"),
        ("LogonID", "0x7"),
        ("SessionName", "RDP-Tcp#6"),
        ("ClientName", "KALI"),
        ("ClientAddress", "10.0.0.66"),
    ];
    let far = [("LogonType", "10")];
    let events = || {
        vec![
            with(logon("10:00:00", "bob", "0x7", "10.0.0.7"), &far),
            desktop(21, "10:00:01", "2", "10.0.0.7"),
            desktop(25, "11:00:00", "2", "10.0.0.66"),
            at("Security", 4778, "11:00:00", &resumed),
            desktop(24, "11:20:00", "2", ""),
            desktop(25, "11:30:00", "2", "LOCAL"),
            desktop(24, "11:35:00", "2", ""),
            desktop(25, "11:40:00", "3", "10.0.0.8"),
            desktop(24, "11:50:00", "3", ""),
        ]
    };
    let rows = |options: &Options| {
        let trace = report(vec![ws(events())], options);
        json(&trace)["sessions"].as_array().unwrap().clone()
    };
    let all = rows(&on("WS01"));
    let told: Vec<&str> = all[0]["taken_up"]
        .as_array()
        .unwrap()
        .iter()
        .map(|back| back.as_str().unwrap())
        .collect();
    let [proven, here] = told[..] else {
        panic!("{told:#?}")
    };
    let says = "2026-03-11T11:00:00.0000000Z from 10.0.0.66 (calls itself KALI), by the logon ID: ";
    assert!(proven.starts_with(says), "{proven}");
    assert!(proven.ends_with(all[1]["id"].as_str().unwrap()));
    let says = "2026-03-11T11:30:00.0000000Z at the host itself, by the number of the desktop: ";
    assert!(here.starts_with(says), "{here}");
    assert_eq!(
        (&all[1]["returned_to"], &all[1]["client_name"]),
        (&"0x7".into(), &"KALI".into())
    );
    assert!(all[0]["returned_to"].is_null());

    let cut = rows(&between(on("WS01"), "12:00:00", "13:00:00"));
    assert_eq!(cut.len(), 1);
    assert_eq!(cut[0]["taken_up"], all[0]["taken_up"]);
}

/// A terminal shows the JSON, and must not act on what is in it.
#[test]
fn json_escapes_what_a_terminal_acts_on() {
    let command = "a\u{9b}31m\u{202e}b\u{200b}c\u{7f}\u{e0041} é \u{1f600}";
    let ran = process("10:00:00", "bob", "0x111", r"C:\a.exe", command);
    let trace = report(vec![ws(vec![ran])], &on("WS01"));
    let mut out = Vec::new();
    crate::write_json(&trace, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    for c in ['\u{9b}', '\u{202e}', '\u{200b}', '\u{7f}', '\u{e0041}'] {
        assert!(!text.contains(c), "{c:?}: {text}");
    }
    assert!(
        text.contains(r"\u009b31m\u202eb\u200bc\u007f\udb40\udc41 é"),
        "{text}"
    );
    let read: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(read["actions"][0]["command_line"], command);
}
