//! The report on a real host, and what it says about its neighbours.

use std::collections::HashSet;
use triage_core::timestamp::{parse_rfc3339_utc, TimeRange};
use triage_testkit::captures;
use triage_trace::{
    fold, link_actions, read_hosts, sessions, trace, write_json, Action, ActionKind, CaptureRoot,
    Link, Method, Options, Session, Trace,
};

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
