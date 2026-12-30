//! The report on synthetic logs and on real hosts, and its files.

use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use triage_core::timestamp::{parse_rfc3339_utc, TimeRange};
use triage_testkit::captures;
use triage_testkit::evtx::{data_event, Body, Event, EvtxBuilder};
use triage_trace::{
    fold, link_actions, read_hosts, sessions, trace, write, write_json, Action, ActionKind,
    CaptureRoot, Link, Method, Options, Session, Trace, CSV_FILES,
};

/// The report on a WS01 whose Security log holds one logon, record 123, and
/// whose System log is empty.
fn one_logon() -> Trace {
    let data = [
        ("TargetUserName", "bob"),
        ("TargetDomainName", "CORP"),
        ("TargetLogonId", "0x111"),
        ("LogonType", "3"),
        ("IpAddress", "10.0.0.7"),
    ];
    let event = Event {
        event_id: 4624,
        record_id: 123,
        system_time: "2026-03-11T10:00:00.1234567Z",
        channel: "Security",
        provider: "Microsoft-Windows-Security-Auditing",
        computer: "WS01.corp.test",
        body: Body::EventData(&data),
    };
    let mut security = EvtxBuilder::new();
    let chunk = security.chunk();
    chunk.record(123, 0, |c| data_event(c, &event), None);
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("Security.evtx"), security.build()).unwrap();
    fs::write(dir.path().join("System.evtx"), EvtxBuilder::new().build()).unwrap();
    let root = CaptureRoot {
        label: "WS01".into(),
        root: dir.path().to_path_buf(),
    };
    let opts = Options {
        host: "WS01".into(),
        window: TimeRange {
            start: None,
            end: None,
        },
        user: None,
        threads: 1,
    };
    trace(&[root], &opts).expect("the lead is the only one")
}

/// Record numbers start again when a log is cleared: the time tells two
/// records with one number apart.
#[test]
fn each_source_has_the_time_of_its_record() {
    let mut out = Vec::new();
    write_json(&one_logon(), &mut out).unwrap();
    let json: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(json["schema_version"], 1);
    let session = &json["sessions"][0];
    let source = &session["sources"][0];
    assert_eq!(source["record_id"], 123);
    assert_eq!(source["time_utc"], "2026-03-11T10:00:00.1234567Z");
    assert_eq!(source["time_utc"], session["time_utc"]);
    // This one rests on a log, not on a record of it.
    let mut gaps = json["gaps"].as_array().unwrap().iter();
    let empty = gaps.find(|gap| gap["kind"] == "log_empty").unwrap();
    let log = empty["sources"][0].as_object().unwrap();
    assert_eq!(log["channel"], "System");
    assert_eq!(log.get("time_utc"), Some(&Value::Null));
}

#[test]
fn the_csv_files_do_not_change() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("trace");
    write(&one_logon(), &out).unwrap();
    let mut rows = csv::Reader::from_path(out.join("sessions.csv")).unwrap();
    let at = rows.headers().unwrap().iter().position(|h| h == "sources");
    let row = rows.records().next().unwrap().unwrap();
    assert_eq!(&row[at.unwrap()], "WS01 Security 4624 #123");
    let names = CSV_FILES.map(|(name, _)| name);
    assert_eq!(
        names,
        ["sessions.csv", "actions.csv", "edges.csv", "gaps.csv"]
    );
    for (name, header) in CSV_FILES {
        let text = fs::read_to_string(out.join(name)).unwrap();
        assert_eq!(text.lines().next(), Some(header), "{name}");
    }
}

/// The report on `lead` for 2026-02-22, from the captures that are there.
fn report(lead: &str) -> Trace {
    let present = ["STCL1", "STDC1"].into_iter().filter_map(|host| {
        Some(CaptureRoot {
            label: host.into(),
            root: captures::find(host)?.path.join("uploads"),
        })
    });
    let roots: Vec<CaptureRoot> = present.collect();
    let window = TimeRange {
        start: parse_rfc3339_utc("2026-02-22T00:00:00Z"),
        end: parse_rfc3339_utc("2026-02-23T00:00:00Z"),
    };
    let opts = Options {
        host: lead.into(),
        window,
        user: None,
        threads: 4,
    };
    trace(&roots, &opts).expect("the lead is one of them")
}

/// Either capture will do. The controller is the one that others reached, and
/// the client is one to collect while it is not there.
#[test]
fn a_real_host_names_who_came_and_whom_to_collect_next() {
    let is_there = |host| captures::find(host).is_some();
    let has_client = is_there("STCL1");
    if has_client {
        check(&report("STCL1"));
    }
    if !is_there("STDC1") {
        let own = captures::root().join("Collection-STDC1");
        assert!(has_client || triage_testkit::skip_if_missing(&own, "captures"));
        return;
    }
    let controller = report("STDC1");
    check(&controller);
    let next: Vec<&str> = controller.next.iter().map(|h| &*h.name).collect();
    let ca = controller.next.iter().find(|h| h.name == "STCA1").unwrap();
    assert_eq!(ca.inbound, 22);
    assert!(!next.contains(&"STCL2"));
    assert_eq!(next.contains(&"STCL1"), !has_client, "{next:?}");
    let seen: Vec<&str> = controller.also_seen.iter().map(|(n, _)| &**n).collect();
    // Its own link-local address is no neighbour.
    assert_eq!(seen, ["STCL2"]);
}

/// The files hold all that was found, and what was done on that day without a
/// routine reason fits on a page.
fn check(trace: &Trace) {
    assert_eq!(trace.unread_logs, 0);
    let mut out = Vec::new();
    write_json(trace, &mut out).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    for (list, count) in [
        ("sessions", trace.sessions.len()),
        ("actions", trace.actions.len()),
        ("edges", trace.edges.len()),
        ("gaps", trace.gaps.len()),
    ] {
        let rows = json[list].as_array().unwrap();
        let ids: HashSet<&str> = rows.iter().filter_map(|row| row["id"].as_str()).collect();
        assert_eq!((rows.len(), ids.len()), (count, count), "{list}");
    }
    let all: Vec<&Action> = trace.actions.iter().collect();
    let folds = fold(&all);
    let ids: HashSet<&String> = folds.iter().flat_map(|f| &f.ids).collect();
    assert_eq!(ids.len(), all.len());
    // What was done there without a routine reason fits on a page.
    let shown = folds.iter().filter(|f| f.routine.is_none()).count();
    assert!(shown < 60, "{shown} folds");
}

/// Who ran mimikatz on the controller, and from where. Its Security log of
/// those days is gone, so OpenSSH's log and Sysmon tell it together, from when
/// Sysmon was installed.
#[test]
fn ssh_logins_have_the_logons_that_their_processes_ran_in() {
    let own = captures::root().join("Collection-STDC1");
    let Some(host) = captures::find("STDC1") else {
        assert!(triage_testkit::skip_if_missing(&own, "captures"));
        return;
    };
    let root = CaptureRoot {
        label: "STDC1".into(),
        root: host.path.join("uploads"),
    };
    let opts = Options {
        host: "STDC1".into(),
        window: TimeRange {
            start: parse_rfc3339_utc("2026-02-08T00:00:00Z"),
            end: parse_rfc3339_utc("2026-02-15T00:00:00Z"),
        },
        user: None,
        threads: 4,
    };
    let trace = trace(&[root], &opts).expect("the lead is the only one");
    let logins = trace.sessions.iter();
    let logins = logins.filter(|s| s.methods.contains(&Method::Ssh) && !s.failed);
    let (known, unknown): (Vec<_>, Vec<_>) = logins.partition(|s| s.key.is_some());
    assert_eq!((known.len(), unknown.len()), (163, 115));
    let is_exact = |s: &&Session| s.key_by.as_ref().is_some_and(|by| by.link == Link::Exact);
    assert!(known.iter().all(is_exact));
    let from: HashSet<_> = known
        .iter()
        .map(|s| s.from_ip.unwrap().to_string())
        .collect();
    assert_eq!(from, HashSet::from(["10.200.200.1".to_owned()]));
    let ids: HashSet<&str> = known.iter().map(|s| &*s.id).collect();
    let ran = trace.actions.iter();
    let ran = ran.filter(|a| a.kind == ActionKind::Process && a.name == "mimikatz.exe");
    let by_login = |a: &Action| {
        let of_one = a.session.as_deref().is_some_and(|id| ids.contains(id));
        a.link == Link::Exact && of_one
    };
    let ran: Vec<bool> = ran.map(by_login).collect();
    assert_eq!(ran, vec![true; 124]);
    // Pass-the-hash starts a shell under a logon of its own, which no record
    // shows, and which is still of the login that ran mimikatz.
    let shells = trace.actions.iter();
    let shells = shells.filter(|a| a.basis.starts_with("started by"));
    let shells: Vec<_> = shells
        .map(|a| (&*a.name, a.logon.unwrap().0, by_login(a)))
        .collect();
    let of = |logon| ("cmd.exe", logon, true);
    assert_eq!(shells, [of(0x1d_8e1e), of(0x1f_f42b)]);
}

/// Windows wrote process records on this host only while it started, so they
/// show none of what Prefetch says ran in between.
#[test]
fn runs_that_no_process_record_shows_are_listed() {
    let own = captures::root().join("Collection-DESKTOP-OA8SHHC");
    let Some(host) = captures::find("DESKTOP-OA8SHHC") else {
        assert!(triage_testkit::skip_if_missing(&own, "captures"));
        return;
    };
    let root = CaptureRoot {
        label: "client".into(),
        root: host.path.join("uploads"),
    };
    let hosts = read_hosts(&[root], 4);
    let [host] = &hosts[..] else {
        panic!("{} hosts", hosts.len());
    };
    assert!(host.events.iter().any(|e| e.event_id == 4688));
    let linked = link_actions(host, &mut sessions(host));
    let runs = linked.actions.iter();
    let runs = runs.filter(|a| a.kind == ActionKind::PrefetchRun).count();
    assert_eq!(
        (host.prefetch.len(), runs, linked.prefetch_covered),
        (840, 840, 0)
    );
}
