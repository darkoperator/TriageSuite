use super::*;
use crate::testing::ev;
use crate::{ActionKind, Address, BootMap, Coverage, EdgeState, PrefetchRun, RawEvent, Target};
use serde_json::Value;
use std::collections::HashSet;
use triage_core::timestamp::parse_rfc3339_utc;
use triage_evtx::ReadReport;

mod address;
mod folds;
mod gap_kinds;
mod logons;
mod rows;
mod shells;
mod users;
pub(crate) mod worlds;

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
pub(crate) const BOB: &str = "S-1-5-21-1-2-3-1104";
const SERVICES: &str = r"C:\Windows\System32\services.exe";

pub(crate) type Field<'a> = (&'a str, &'a str);

pub(crate) fn time(clock: &str) -> DateTime<Utc> {
    parse_rfc3339_utc(&format!("2026-03-11T{clock}Z")).unwrap()
}

pub(crate) fn at(channel: &str, id: u32, clock: &str, fields: &[Field]) -> RawEvent {
    ev(channel, id, &format!("2026-03-11T{clock}Z"), fields)
}

pub(crate) fn with(e: RawEvent, more: &[Field]) -> RawEvent {
    // The first value of a name is the one kept.
    let names = [
        "TargetUserName",
        "TargetDomainName",
        "TargetUserSid",
        "TargetLogonId",
        "LogonType",
        "IpAddress",
        "WorkstationName",
        "SubjectLogonId",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectUserSid",
        "NewProcessId",
        "ProcessId",
        "NewProcessName",
        "ParentProcessName",
        "CommandLine",
        "ServiceName",
        "ServiceFileName",
        "ClientProcessId",
        "TaskName",
        "TaskContent",
        "ShareName",
        "RelativeTargetName",
        "AccessMask",
        "Status",
        "Workstation",
        "LogonGuid",
        "AuthenticationPackageName",
        "TargetOutboundUserName",
        "TargetOutboundDomainName",
    ];
    let old: Vec<(String, String)> = names
        .iter()
        .map(|name| ((*name).to_owned(), e.fields.get(name).to_owned()))
        .filter(|(_, value)| !value.is_empty())
        .collect();
    let old = old.iter().map(|(name, value)| (&**name, &**value));
    let fields: Vec<Field> = more.iter().copied().chain(old).collect();
    RawEvent {
        fields: crate::Fields::from_pairs(&fields),
        ..e
    }
}

/// Of `user` from `ip`, "-" for none.
pub(crate) fn logon(clock: &str, user: &str, id: &str, ip: &str) -> RawEvent {
    let fields = [
        ("TargetUserName", user),
        ("TargetDomainName", "CORP"),
        ("TargetUserSid", if user == "bob" { BOB } else { "" }),
        ("TargetLogonId", id),
        ("LogonType", "3"),
        ("IpAddress", ip),
        ("AuthenticationPackageName", "Kerberos"),
    ];
    at("Security", 4624, clock, &fields)
}

pub(crate) fn failure(clock: &str, user: &str, ip: &str) -> RawEvent {
    let e = logon(clock, user, "0x0", ip);
    RawEvent {
        event_id: 4625,
        ..e
    }
}

pub(crate) fn logoff(clock: &str, user: &str, id: &str) -> RawEvent {
    let fields = [("TargetUserName", user), ("TargetLogonId", id)];
    at("Security", 4634, clock, &fields)
}

pub(crate) fn process(clock: &str, user: &str, id: &str, image: &str, line: &str) -> RawEvent {
    let fields = [
        ("SubjectUserName", user),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", id),
        ("NewProcessId", "0x100"),
        ("ProcessId", "0x10"),
        ("NewProcessName", image),
        ("ParentProcessName", r"C:\Windows\explorer.exe"),
        ("CommandLine", line),
    ];
    at("Security", 4688, clock, &fields)
}

pub(crate) fn ticket(clock: &str, user: &str, service: &str, ip: &str) -> RawEvent {
    let user = format!("{user}@CORP.TEST");
    let ip = format!("::ffff:{ip}");
    let fields = [
        ("TargetUserName", &*user),
        ("TargetDomainName", "CORP.TEST"),
        ("ServiceName", service),
        ("IpAddress", &ip),
        ("Status", "0x0"),
    ];
    at("Security", 4769, clock, &fields)
}

/// A host in `corp.test` with a log for each channel of its events. `ip` is
/// its address all along, "" for none known.
pub(crate) fn host(name: &str, ip: &str, mut events: Vec<RawEvent>) -> Host {
    events.sort_by_key(|e| e.time);
    for (number, e) in (1..).zip(&mut events) {
        e.record_id = number;
        e.computer = format!("{name}.corp.test");
    }
    let mut coverage: Vec<Coverage> = Vec::new();
    for e in &events {
        match coverage.iter_mut().find(|c| c.channel == e.channel) {
            Some(c) => c.last = Some(e.time),
            None => coverage.push(log(&e.channel, Some((e.time, e.time)))),
        }
    }
    let spans = [(time("00:00:00"), time("23:59:59"))];
    let address = |ip| Address {
        ip,
        first: None,
        last: None,
    };
    Host {
        name: name.into(),
        fqdn: format!("{name}.corp.test"),
        computers: vec![format!("{name}.corp.test")],
        former: BTreeMap::new(),
        hive_name: None,
        addresses: ip.parse().ok().map(address).into_iter().collect(),
        boots: BootMap::with_system_spans(&events, &spans),
        events,
        coverage,
        prefetch: Vec::new(),
    }
}

fn log(channel: &str, span: Option<(DateTime<Utc>, DateTime<Utc>)>) -> Coverage {
    Coverage {
        channel: channel.to_owned(),
        file: format!("{}.evtx", channel.replace('/', "%4")).into(),
        first: span.map(|s| s.0),
        last: span.map(|s| s.1),
        skipped: ReadReport::default(),
        error: None,
        foreign: None,
    }
}

pub(crate) fn on(lead: &str) -> Options {
    Options {
        host: lead.to_owned(),
        window: TimeRange::default(),
        user: None,
        threads: 1,
    }
}

pub(crate) fn between(mut opts: Options, from: &str, to: &str) -> Options {
    opts.window = TimeRange {
        start: Some(time(from)),
        end: Some(time(to)),
    };
    opts
}

fn of(user: &str, mut opts: Options) -> Options {
    opts.user = Some(user.to_owned());
    opts
}

/// The controller, whose log shows that WS01 is a computer.
pub(crate) fn dc(mut events: Vec<RawEvent>) -> Host {
    events.push(ticket("00:00:01", "WS01$", "WS01$", "10.0.0.5"));
    host("DC01", "10.0.0.1", events)
}

pub(crate) fn ws(events: Vec<RawEvent>) -> Host {
    host("WS01", "10.0.0.5", events)
}

#[track_caller]
pub(crate) fn report(hosts: Vec<Host>, opts: &Options) -> Trace {
    assemble(hosts, opts).unwrap()
}

#[track_caller]
fn gap<'a>(trace: &'a Trace, kind: &str) -> &'a Gap {
    let mut found = trace.gaps.iter().filter(|gap| gap.kind == kind);
    found
        .next()
        .unwrap_or_else(|| panic!("no {kind}: {:#?}", trace.gaps))
}

fn has(trace: &Trace, kind: &str) -> bool {
    trace.gaps.iter().any(|gap| gap.kind == kind)
}

fn accounts<'a>(of: impl IntoIterator<Item = &'a String>) -> Vec<&'a str> {
    let mut found: Vec<&str> = of.into_iter().map(String::as_str).collect();
    found.sort_unstable();
    found
}

fn next(trace: &Trace) -> Vec<(&str, u32, u32, u32)> {
    let hosts = trace.next.iter();
    hosts
        .map(|h| (&*h.name, h.inbound, h.outbound, h.failed))
        .collect()
}

/// The files of a report, by name.
pub(crate) fn written(trace: &Trace) -> BTreeMap<String, String> {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path().join("trace");
    write(trace, &dir).unwrap();
    let files = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap());
    let read = |e: std::fs::DirEntry| {
        let name = e.file_name().into_string().unwrap();
        (name, std::fs::read_to_string(e.path()).unwrap())
    };
    files.map(read).collect()
}

fn json(trace: &Trace) -> Value {
    let mut out = Vec::new();
    write_json(trace, &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// The records of a CSV file, each a map from column to cell.
pub(crate) fn records(text: &str) -> Vec<BTreeMap<String, String>> {
    let mut reader = csv::Reader::from_reader(text.as_bytes());
    reader.deserialize().map(|row| row.unwrap()).collect()
}

#[test]
fn every_item_has_the_common_keys() {
    let hosts = vec![
        ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            process("10:01:00", "bob", "0x111", r"C:\x\a.exe", "a"),
        ]),
        dc(vec![ticket("10:02:00", "bob", "FS02$", "10.0.0.5")]),
    ];
    let trace = report(hosts, &on("ws01"));
    let json = json(&trace);
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["lead"], "WS01");
    for list in ["sessions", "actions", "edges", "gaps"] {
        let items = json[list].as_array().unwrap();
        assert!(!items.is_empty(), "{list}");
        for item in items {
            let keys = item.as_object().unwrap();
            for key in [
                "id", "host", "time_utc", "kind", "summary", "account", "link", "basis", "routine",
                "sources",
            ] {
                assert!(keys.contains_key(key), "{list} {key}");
            }
            for source in item["sources"].as_array().unwrap() {
                let keys: Vec<&String> = source.as_object().unwrap().keys().collect();
                let all = [
                    "host",
                    "file",
                    "channel",
                    "event_id",
                    "record_id",
                    "time_utc",
                ];
                assert_eq!(keys, all);
            }
        }
    }
    let session = &json["sessions"][0];
    assert_eq!(session["kind"], "session");
    assert_eq!(session["time_utc"], "2026-03-11T10:00:00.0000000Z");
    assert_eq!(session["logon"], "0x111");
    assert_eq!(session["link"], "exact");
    assert_eq!(session["routine"], Value::Null);
    let action = &json["actions"][0];
    assert_eq!(
        (&action["kind"], &action["link"]),
        (&"process".into(), &"exact".into())
    );
    assert_eq!(action["session"], session["id"]);
    assert_eq!(json["edges"][0]["kind"], "edge");
    let gap = &json["gaps"][0];
    assert_eq!(gap["kind"], trace.gaps[0].kind);
    assert_eq!(
        (&gap["link"], &gap["routine"]),
        (&Value::Null, &Value::Null)
    );
}

#[test]
fn json_and_csv_hold_the_same_rows_and_columns() {
    let hosts = vec![
        ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            process("10:01:00", "bob", "0x111", r"C:\x\a.exe", "a"),
        ]),
        dc(vec![ticket("10:02:00", "bob", "FS02$", "10.0.0.5")]),
    ];
    let trace = report(hosts, &on("WS01"));
    let files = written(&trace);
    let names: Vec<&String> = files.keys().collect();
    assert_eq!(
        names,
        [
            "actions.csv",
            "edges.csv",
            "gaps.csv",
            "sessions.csv",
            "trace.json"
        ]
    );
    let json: Value = serde_json::from_str(&files["trace.json"]).unwrap();
    let empty = Trace {
        sessions: Vec::new(),
        actions: Vec::new(),
        edges: Vec::new(),
        gaps: Vec::new(),
        ..trace.clone()
    };
    let without = written(&empty);
    let lists = ["sessions", "actions", "edges", "gaps"];
    for (list, (name, columns)) in lists.iter().zip(CSV_FILES) {
        assert_eq!(name, format!("{list}.csv"));
        let rows = json[list].as_array().unwrap();
        assert_eq!(files[name].lines().next().unwrap(), columns, "{list}");
        let keys: Vec<&str> = rows[0].as_object().unwrap().keys().map(|k| &**k).collect();
        assert_eq!(keys.join(","), columns, "{list}");
        assert_eq!(records(&files[name]).len(), rows.len(), "{list}");
        assert_eq!(without[name], format!("{columns}\n"));
    }
}

#[test]
fn a_file_that_is_there_is_never_replaced() {
    let trace = report(vec![ws(vec![])], &on("WS01"));
    let dir = tempfile::tempdir().unwrap();
    write(&trace, dir.path()).unwrap();
    let error = write(&trace, dir.path()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(error.to_string().contains("sessions.csv"));
}

#[test]
fn a_cell_keeps_the_evidence_as_it_is() {
    let line = "=cmd|' /C calc'!A0\r\nsecond \"line\", \u{202e}x";
    let hosts = vec![ws(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        process("10:01:00", "bob", "0x111", r"C:\x\a.exe", line),
        process("10:02:00", "bob", "0x111", r"C:\x\a.exe", "b"),
    ])];
    let trace = report(hosts, &on("WS01"));
    let files = written(&trace);
    let rows = records(&files["actions.csv"]);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["command_line"], line);
    assert!(!rows[0]["summary"].contains(['\n', '\u{202e}']));
    assert_eq!(json(&trace)["actions"][0]["command_line"], line);
}

#[test]
fn a_session_is_in_the_window_while_it_is_active() {
    let hosts = || {
        vec![ws(vec![
            logon("08:00:00", "bob", "0x111", "10.0.0.7"),
            logon("08:10:00", "eve", "0x222", "10.0.0.7"),
            logoff("08:20:00", "eve", "0x222"),
            process("08:15:00", "bob", "0x111", r"C:\x\early.exe", ""),
            process("10:15:00", "bob", "0x111", r"C:\x\late.exe", ""),
            logon("12:00:00", "ann", "0x333", "10.0.0.7"),
        ])]
    };
    let trace = report(hosts(), &between(on("WS01"), "10:00:00", "11:00:00"));
    assert_eq!(
        accounts(trace.sessions.iter().map(|s| &s.account)),
        [r"CORP\bob"]
    );
    let images = trace.actions.iter().map(|a| &a.image);
    assert_eq!(accounts(images), [r"C:\x\late.exe"]);
    assert_eq!(report(hosts(), &on("WS01")).sessions.len(), 3);
}

/// What it installed can run long after a session ended, and names it.
#[test]
fn what_is_in_the_window_brings_its_session() {
    let install = at(
        "Security",
        4697,
        "09:59:20",
        &[
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x111"),
            ("ServiceName", "upd"),
            ("ServiceFileName", r"C:\Windows\upd.exe"),
        ],
    );
    let started = with(
        process(
            "10:00:10",
            "WS01$",
            "0x3e7",
            r"C:\Windows\upd.exe",
            r"C:\Windows\upd.exe",
        ),
        &[("ParentProcessName", SERVICES)],
    );
    let hosts = vec![ws(vec![
        logon("08:00:00", "bob", "0x111", "10.0.0.7"),
        install,
        logoff("09:59:30", "bob", "0x111"),
        started,
    ])];
    let trace = report(hosts, &between(on("WS01"), "10:00:00", "11:00:00"));
    assert_eq!(trace.actions.len(), 1);
    assert_eq!(trace.sessions.len(), 1, "{:#?}", trace.actions);
    assert_eq!(
        trace.actions[0].session.as_ref(),
        Some(&trace.sessions[0].id)
    );
    assert_eq!(trace.groups[0].actions, [0]);
}

#[test]
fn a_user_is_matched_however_the_records_write_it() {
    let events = vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        with(
            logon("10:00:10", "Bob@CORP.TEST", "0x112", "10.0.0.7"),
            &[("TargetDomainName", "-")],
        ),
        logon("10:00:20", "bobby", "0x113", "10.0.0.7"),
        with(
            logon("10:00:30", "bob", "0x114", "10.0.0.7"),
            &[
                ("TargetDomainName", "OTHER"),
                ("TargetUserSid", "S-1-5-21-9-9-9-1104"),
            ],
        ),
    ];
    for (user, sessions) in [
        ("bob", 3),
        ("BOB", 3),
        (r"corp\bob", 2),
        ("bob@corp.test", 3),
        (r"other\BOB", 2),
        (BOB, 1),
        ("bo", 0),
        ("", 0),
    ] {
        let trace = report(vec![ws(events.clone())], &of(user, on("WS01")));
        assert_eq!(trace.sessions.len(), sessions, "{user}");
        let gap = gap(&trace, "user_only");
        assert_eq!(gap.count, Some(4 - sessions as u64), "{user}");
        assert_eq!(gap.summary.contains("nothing found"), sessions == 0);
    }
}

#[test]
fn a_user_keeps_what_its_sessions_did_and_the_sessions_it_acted_in() {
    let new_credentials = with(
        logon("10:00:20", "ann", "0x113", "-"),
        &[
            ("LogonType", "9"),
            ("TargetOutboundUserName", "bob"),
            ("TargetOutboundDomainName", "CORP"),
        ],
    );
    let explicit = at(
        "Security",
        4648,
        "10:05:00",
        &[
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x111"),
            ("TargetUserName", "adm"),
            ("TargetDomainName", "CORP"),
            ("TargetServerName", "FS02"),
        ],
    );
    let hosts = vec![ws(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        logon("10:00:10", "eve", "0x112", "10.0.0.8"),
        new_credentials,
        process("10:01:00", "eve", "0x112", r"C:\x\hers.exe", ""),
        process("10:02:00", "bob", "0x112", r"C:\x\his.exe", ""),
        // Of a logon whose start is not in the log.
        process("10:03:00", "bob", "0x999", r"C:\x\orphan.exe", ""),
        process("10:03:10", "", "0x999", r"C:\x\nameless.exe", ""),
        process("10:03:20", "eve", "0x998", r"C:\x\other.exe", ""),
        explicit,
    ])];
    let trace = report(hosts, &of("bob", on("WS01")));
    assert_eq!(
        accounts(trace.sessions.iter().map(|s| &s.account)),
        [r"CORP\ann", r"CORP\bob", r"CORP\eve"]
    );
    let images = trace.actions.iter().map(|a| &a.image);
    assert_eq!(
        accounts(images),
        [r"C:\x\his.exe", r"C:\x\nameless.exe", r"C:\x\orphan.exe"]
    );
    // It went on under another account.
    assert_eq!(
        accounts(trace.edges.iter().map(|e| &e.account)),
        [r"CORP\adm"]
    );
}

#[test]
fn a_host_nobody_names_is_an_error_that_lists_the_others() {
    let hosts = || vec![dc(vec![]), host("FS02", "", vec![]), ws(vec![])];
    let known = ["DC01", "FS02", "WS01"].map(String::from).to_vec();
    for wrong in ["WS99", "", "10.9.9.9", "$"] {
        let error = assemble(hosts(), &on(wrong)).unwrap_err();
        let not_found = TraceError::HostNotFound {
            known: known.clone(),
            addresses: Vec::new(),
            unread_files: 0,
        };
        assert_eq!(error, not_found, "{wrong}");
    }
    for right in ["ws01", "WS01.corp.test", "10.0.0.5", r"\\WS01"] {
        assert_eq!(report(hosts(), &on(right)).lead, "WS01", "{right}");
    }
    let error = trace(&[], &on("WS01")).unwrap_err();
    let (known, addresses) = (Vec::new(), Vec::new());
    assert_eq!(
        error,
        TraceError::HostNotFound {
            known,
            addresses,
            unread_files: 0
        }
    );
}

#[test]
fn hosts_of_one_name_are_told_apart_by_their_domains() {
    let mut other = ws(vec![logon("10:00:00", "eve", "0x111", "10.0.0.8")]);
    other.fqdn = "WS01.other.test".into();
    other.computers = vec![other.fqdn.clone()];
    other.addresses.clear();
    let hosts = || {
        let own = ws(vec![logon("10:00:00", "bob", "0x111", "10.0.0.7")]);
        vec![own, other.clone()]
    };
    let names = vec!["WS01.corp.test".to_owned(), "WS01.other.test".to_owned()];
    let error = assemble(hosts(), &on("WS01")).unwrap_err();
    assert_eq!(error, TraceError::AmbiguousHost { names });
    let trace = report(hosts(), &on("ws01.other.test"));
    assert_eq!(
        accounts(trace.sessions.iter().map(|s| &s.account)),
        [r"CORP\eve"]
    );
}

#[test]
fn a_lead_nobody_collected_has_edges_alone() {
    let hosts = vec![dc(vec![
        ticket("10:00:00", "bob", "FS02$", "10.0.0.5"),
        process("10:01:00", "eve", "0x5", r"C:\x\on_dc.exe", ""),
    ])];
    let trace = report(hosts, &on("WS01"));
    let edges: Vec<_> = trace.edges.iter().filter(|e| e.routine.is_none()).collect();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].to, Target::Host("FS02".into()));
    assert!(trace.actions.is_empty() && trace.sessions.is_empty());
    assert_eq!(gap(&trace, "lead_not_collected").host, "WS01");
    // What ran on the controller is not lost without a word.
    let left = gap(&trace, "other_hosts");
    assert_eq!((&*left.host, left.count), ("DC01", Some(1)));
    assert_eq!(next(&trace), [("FS02", 0, 1, 0)]);
    let files = written(&trace);
    assert_eq!(files["actions.csv"].lines().count(), 1);
}

#[test]
fn next_lists_uncollected_neighbours_by_how_much_contact_there_was() {
    let mut named = logon("10:00:00", "bob", "0x111", "-");
    named = with(named, &[("WorkstationName", "JUMP1")]);
    let hosts = vec![
        ws(vec![
            named,
            logon("10:10:00", "bob", "0x112", "10.0.0.77"),
            logon("10:20:00", "bob", "0x113", "10.0.0.77"),
            with(
                logon("10:30:00", "bob", "0x114", "10.0.0.77"),
                &[("WorkstationName", "KALI")],
            ),
            logon("10:40:00", "bob", "0x115", "10.0.0.1"),
            logon("10:50:00", "SRV9$", "0x116", "10.0.0.99"),
            // The lead itself, by an address that names nobody.
            logon("10:51:00", "WS01$", "0x117", "fe80::1"),
            logon("10:52:00", "SRV9$", "0x118", "fe80::2"),
            failure("11:00:00", "bob", "10.0.0.88"),
            failure("11:00:01", "bob", "10.0.0.88"),
            failure("11:00:02", "bob", "10.0.0.88"),
            failure("11:00:03", "bob", "10.0.0.88"),
        ]),
        dc(vec![
            ticket("10:00:00", "bob", "FS02$", "10.0.0.5"),
            ticket("11:00:00", "bob", "FS02$", "10.0.0.5"),
            ticket("12:00:00", "bob", "DC01$", "10.0.0.5"),
            ticket("12:10:00", "bob", "svc_sql", "10.0.0.5"),
            ticket("12:20:00", "WS01$", "FS03$", "10.0.0.5"),
            ticket("12:30:00", "WS01$", "FS02$", "10.0.0.5"),
        ]),
    ];
    let trace = report(hosts, &on("WS01"));
    // Failures come last however many there are: guessing is no contact.
    assert_eq!(
        next(&trace),
        [
            ("10.0.0.77", 3, 0, 0),
            ("FS02", 0, 2, 0),
            ("JUMP1", 1, 0, 0),
            ("10.0.0.88", 0, 0, 4)
        ]
    );
    assert_eq!(trace.next[0].note, "gave its name as KALI");
    assert_eq!(
        trace.next[2].note,
        "1 of 1 contact known only by the name the client gave"
    );
    let seen: Vec<_> = trace.also_seen.iter().map(|(n, c)| (&**n, *c)).collect();
    assert_eq!(seen, [("FS03", 1)]);
    // Not said to be routine alone of an address nobody is known to have had.
    // Nothing but its own logons shows a computer of the name.
    let computers = gap(&trace, "account_like_computer");
    let of = |ip| format!(r"CORP\SRV9$ from {ip} (1 logon)");
    assert_eq!(computers.items, [of("10.0.0.99"), of("fe80::2")]);
    let service = gap(&trace, "service_account_host");
    assert!(service.summary.contains("svc_sql"), "{}", service.summary);
    assert_eq!(service.count, Some(1));
}

/// Its name says which host it is not.
#[test]
fn next_says_when_a_name_can_be_an_account() {
    let hosts = vec![
        ws(vec![]),
        dc(vec![ticket("10:00:00", "bob", "gmsa1$", "10.0.0.5")]),
    ];
    let trace = report(hosts, &on("WS01"));
    assert_eq!(next(&trace), [("gmsa1", 0, 1, 0)]);
    assert!(
        trace.next[0].note.contains("managed service account"),
        "{:#?}",
        trace.edges
    );
}

#[test]
fn a_name_of_a_collected_host_and_another_is_no_next_host() {
    // FS02 is collected in corp.test, and a host of that name asked for
    // tickets in other.test.
    let mut other = ticket("09:00:00", "x", "krbtgt", "10.0.9.9");
    other = with(other, &[("TargetUserName", "FS02$@OTHER.TEST")]);
    let explicit = at(
        "Security",
        4648,
        "10:05:00",
        &[
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x111"),
            ("TargetUserName", "adm"),
            ("TargetDomainName", "CORP"),
            ("TargetServerName", "FS02"),
        ],
    );
    let hosts = vec![
        ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            explicit,
        ]),
        host("FS02", "10.0.0.9", vec![]),
        dc(vec![other]),
    ];
    let trace = report(hosts, &on("WS01"));
    assert_eq!(next(&trace), [("10.0.0.7", 1, 0, 0)]);
    let unclear = gap(&trace, "ambiguous_name");
    assert!(unclear.summary.contains("FS02"), "{}", unclear.summary);
}

/// The one login whose start is lost, by its ID.
#[test]
fn what_has_no_session_is_grouped_by_its_logon() {
    let explicit = at(
        "Security",
        4648,
        "10:05:00",
        &[
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x999"),
            ("TargetUserName", "adm"),
            ("TargetDomainName", "CORP"),
            ("TargetServerName", "FS02"),
        ],
    );
    let mut lead = ws(vec![
        logon("09:00:00", "eve", "0x111", "10.0.0.7"),
        process("10:01:00", "eve", "0x111", r"C:\x\a.exe", ""),
        process("10:03:00", "bob", "0x999", r"C:\x\b.exe", ""),
        process("10:04:00", "bob", "0x999", r"C:\x\c.exe", ""),
        process("10:04:30", "ann", "0x998", r"C:\x\d.exe", ""),
        explicit,
        // After a restart the ID is another logon's.
        at("System", 12, "12:00:00", &[]),
        process("12:03:00", "ann", "0x999", r"C:\x\e.exe", ""),
    ]);
    lead.prefetch.push(PrefetchRun {
        exe: "OLD.EXE".into(),
        time: time("01:00:00"),
        file: "OLD.EXE-1.pf".into(),
    });
    let trace = report(vec![lead], &on("WS01"));
    let found: Vec<_> = trace
        .groups
        .iter()
        .map(|g| {
            let logon = g.logon.map(|logon| logon.0);
            (g.session, logon, g.actions.len(), g.edges.len())
        })
        .collect();
    assert_eq!(
        found,
        [
            (Some(0), Some(0x111), 1, 0),
            (None, Some(0x999), 2, 1),
            (None, Some(0x998), 1, 0),
            (None, Some(0x999), 1, 0),
            (None, None, 1, 0),
        ]
    );
    let json = json(&trace);
    assert_eq!(json["edges"][0]["logon"], "0x999");
    // Nothing is named, so nothing is linked.
    assert_eq!(json["actions"][0]["kind"], "prefetch_run");
    assert_eq!(json["actions"][0]["link"], Value::Null);
}

#[test]
fn both_files_state_every_uncertainty() {
    let hosts = vec![
        ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            process("10:01:00", "bob", "0x111", r"C:\x\a.exe", "a"),
            logoff("10:02:00", "bob", "0x111"),
        ]),
        dc(vec![ticket("10:02:00", "bob", "FS02$", "10.0.0.5")]),
    ];
    let mut trace = report(hosts, &on("WS01"));
    let s = &mut trace.sessions[0];
    s.by_time.insert(crate::Method::Ssh);
    s.address_by_time = true;
    s.end_certain = false;
    s.ambiguous_with = vec!["one".into(), "two".into()];
    s.ambiguous_more = 3;
    s.outbound_account = Some(r"CORP\adm".into());
    s.recovered = true;
    let a = &mut trace.actions[0];
    a.recovered = true;
    a.origin = Some("first".into());
    a.client_image = "asker.exe".into();
    a.link = Link::TimeOnly;
    let e = trace
        .edges
        .iter_mut()
        .find(|e| e.routine.is_none())
        .unwrap();
    e.session = None;
    e.logon = None;
    e.link = Link::Exact;
    e.candidates = vec![LogonId(0x111), LogonId(0x222)];
    e.candidates_more = 4;
    e.clock_skew_secs = Some(90);
    let edge = trace
        .edges
        .iter()
        .position(|e| e.routine.is_none())
        .unwrap();

    let files = written(&trace);
    let json: Value = serde_json::from_str(&files["trace.json"]).unwrap();
    let s = &json["sessions"][0];
    assert_eq!(s["by_time"], serde_json::json!(["SSH"]));
    assert_eq!(s["address_by_time"], true);
    assert_eq!(s["end_certain"], false);
    assert_eq!(s["ambiguous_with"], serde_json::json!(["one", "two"]));
    assert_eq!(s["ambiguous_more"], 3);
    assert_eq!(s["outbound_account"], r"CORP\adm");
    assert_eq!(
        (&s["recovered"], &s["link"]),
        (&true.into(), &"time_only".into())
    );
    let basis = s["basis"].as_str().unwrap();
    for text in [
        "SSH by records near in time",
        "at least 5 others",
        "not certain",
        "recovered",
    ] {
        assert!(basis.contains(text), "{basis}");
    }
    let a = &json["actions"][0];
    assert_eq!(a["recovered"], true);
    assert_eq!(a["origin"], "first");
    assert_eq!(a["client_image"], "asker.exe");
    let e = &json["edges"][edge];
    assert_eq!(e["link"], Value::Null);
    assert_eq!(e["candidates"], serde_json::json!(["0x111", "0x222"]));
    assert_eq!(e["candidates_more"], 4);
    assert_eq!(e["clock_skew_secs"], 90);

    let s = &records(&files["sessions.csv"])[0];
    assert_eq!(s["ambiguous_with"], "one; two");
    assert_eq!((&*s["ambiguous_more"], &*s["by_time"]), ("3", "SSH"));
    let e = &records(&files["edges.csv"])[edge];
    assert_eq!((&*e["candidates"], &*e["link"]), ("0x111; 0x222", ""));
    assert_eq!(&*records(&files["actions.csv"])[0]["recovered"], "true");
}

#[test]
fn a_session_row_says_how_its_logon_id_is_known() {
    let sshd = |clock, (pid, parent), id: &str, user: &str| {
        let image = r"C:\Windows\System32\OpenSSH\sshd.exe";
        let fields = [
            ("SubjectLogonId", "0x3e7"),
            ("TargetLogonId", id),
            ("TargetUserName", user),
            ("NewProcessId", pid),
            ("ProcessId", parent),
            ("NewProcessName", image),
            ("ParentProcessName", image),
        ];
        at("Security", 4688, clock, &fields)
    };
    let text = "Accepted password for bob from 10.0.0.7 port 50000 ssh2";
    let mut line = at("OpenSSH/Operational", 4, "10:00:01", &[("payload", text)]);
    line.process_id = 0x7d0;
    let server = sshd("10:00:00", ("0x7d0", "0x300"), "0x3e7", "SYSTEM");
    let child = sshd("10:00:02", ("0x7d4", "0x7d0"), "0x51", "bob");
    let known = "its first process was started by the sshd.exe that logged the SSH login";
    for (events, link, from, more) in [
        (
            vec![server, line.clone(), child.clone()],
            "exact",
            "Security 4688, record 3",
            "",
        ),
        (
            vec![line, child],
            "time_only",
            "Security 4688, record 2",
            ", whose own start is not known for certain",
        ),
    ] {
        let json = json(&report(vec![ws(events)], &on("WS01")));
        let all = json["sessions"].as_array().unwrap();
        let s = all.iter().find(|s| s["logon"] == "0x51").unwrap();
        assert_eq!(s["link"], link);
        let basis = format!("OpenSSH/Operational 4; the logon ID by {from}: {known}{more}");
        assert_eq!(s["basis"], basis);
    }
}

/// Guessing from one source: each failure on the lead is a row, and those on
/// a target are counted by the edge.
#[test]
fn the_number_of_failed_logons_reaches_the_files() {
    let clock = |n: u32| format!("10:{:02}:{:02}", n / 60, n % 60);
    let inbound = (0..500).map(|n| failure(&clock(n), "bob", "10.0.0.88"));
    let outbound = (0..500).map(|n| failure(&clock(n), "bob", "10.0.0.5"));
    let hosts = vec![
        ws(inbound.collect()),
        host("FS02", "10.0.0.9", outbound.collect()),
        dc(vec![]),
    ];
    let trace = report(hosts, &on("WS01"));
    assert_eq!(next(&trace), [("10.0.0.88", 0, 0, 500)]);
    let files = written(&trace);
    let failed = records(&files["sessions.csv"]);
    assert_eq!(failed.iter().filter(|s| s["failed"] == "true").count(), 500);
    assert!(failed.iter().all(|s| s["link"].is_empty()));
    let edges = trace.edges.iter().filter(|e| e.state == EdgeState::Failed);
    assert_eq!(edges.map(|e| e.failures).sum::<u32>(), 500);
    let rows = records(&files["edges.csv"]);
    let row = rows.iter().find(|e| e["state"] == "failed").unwrap();
    assert!(
        row["summary"].contains("500 failures"),
        "{}",
        row["summary"]
    );
    // A cell has room for so many; the JSON names all.
    assert!(row["sources"].ends_with("480 more in trace.json"));
    assert_eq!(row["source_count"], "500");
}
