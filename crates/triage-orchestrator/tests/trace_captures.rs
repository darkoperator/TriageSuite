//! `TriageSuite trace` on real captures: lateral movement between two of them.
//! The figures were counted in the raw records, apart from this tool. One test
//! for each thing that is found, so that a failure names it.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Stdio;
use std::sync::OnceLock;
use tempfile::TempDir;
use triage_testkit::{captures, skip_if_missing, suite};

const STAMP: &str = "20260222T000000";
const DAY: [&str; 4] = [
    "--start",
    "2026-02-22T00:00:00Z",
    "--end",
    "2026-02-23T00:00:00Z",
];
/// Where the SSH logins came from: a host that was not collected.
const OUTSIDE: &str = "10.200.200.1";

/// `trace.json` of the report on `lead`, from the captures of `hosts`. `None`
/// when one is missing and that is allowed.
fn trace(hosts: &[&str], lead: &str, args: &[&str]) -> Option<Value> {
    let mut command = suite::command(env!("CARGO_BIN_EXE_TriageSuite"));
    command.arg("trace");
    for host in hosts {
        let Some(capture) = captures::find(host) else {
            let path = captures::root().join(format!("Collection-{host}"));
            assert!(skip_if_missing(&path, "captures"));
            return None;
        };
        command.arg(capture.path);
    }
    let out = TempDir::new().unwrap();
    command.args(["--host", lead, "--out"]).arg(out.path());
    command.args(args).env("TRIAGE_RUN_STAMP", STAMP);
    let output = command.stdin(Stdio::null()).output().unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{err}");
    let folder = out.path().join(format!("trace/{lead}-{STAMP}"));
    let json = fs::read(folder.join("trace.json")).unwrap();
    Some(serde_json::from_slice(&json).unwrap())
}

/// The report on STDC1 for all that its logs hold.
fn whole_period() -> Option<&'static Value> {
    static REPORT: OnceLock<Option<Value>> = OnceLock::new();
    let report = REPORT.get_or_init(|| trace(&["STCL1", "STDC1"], "STDC1", &[]));
    report.as_ref()
}

fn rows<'a>(report: &'a Value, list: &str) -> &'a [Value] {
    report[list].as_array().unwrap()
}

fn text<'a>(row: &'a Value, field: &str) -> &'a str {
    row[field].as_str().unwrap_or_default()
}

fn names<'a>(report: &'a Value, list: &str) -> Vec<&'a str> {
    rows(report, list)
        .iter()
        .map(|row| text(row, "name"))
        .collect()
}

/// The account's name without its domain, in small letters.
fn user(row: &Value) -> String {
    let account = text(row, "account");
    let name = account.rsplit('\\').next().unwrap_or(account);
    name.to_ascii_lowercase()
}

/// The record numbers of a row's sources with that event ID.
fn records(row: &Value, event_id: u64) -> Vec<u64> {
    let sources = rows(row, "sources").iter();
    let of = sources.filter(|source| source["event_id"] == event_id);
    of.map(|source| source["record_id"].as_u64().unwrap())
        .collect()
}

/// The SSH logins of `administrator` from outside.
fn ssh_logins(report: &Value) -> Vec<&Value> {
    let is_one = |s: &&Value| {
        s["methods"] == serde_json::json!(["SSH"])
            && s["from_ip"] == OUTSIDE
            && s["failed"] == false
            && text(s, "account") == "administrator"
    };
    rows(report, "sessions").iter().filter(is_one).collect()
}

#[test]
fn the_client_logged_on_to_the_controller_32_times() {
    let both = ["STCL1", "STDC1"];
    let Some(client) = trace(&both, "STCL1", &DAY) else {
        return;
    };
    let controller = trace(&both, "STDC1", &DAY).unwrap();
    let guids: BTreeMap<u64, &str> = rows(&controller, "sessions")
        .iter()
        .flat_map(|s| records(s, 4624).into_iter().map(move |r| (r, s)))
        .map(|(record, s)| (record, text(s, "logon_guid")))
        .collect();

    let to_controller = |e: &&Value| user(e) == "administrator" && e["to"] == "STDC1";
    let edges = rows(&client, "edges").iter().filter(to_controller);
    let (logons, others): (Vec<_>, Vec<_>) = edges.partition(|e| e["state"] == "logged_on");
    let count = logons.iter().map(|e| e["logons"].as_u64().unwrap());
    assert_eq!(count.sum::<u64>(), 32);
    // A ticket to ask for others with (krbtgt), which no logon can show.
    let others: Vec<_> = others
        .iter()
        .map(|e| (text(e, "state"), text(e, "routine"), records(e, 4769)))
        .collect();
    let ticket = (
        "ticket_requested",
        "ticket-granting ticket",
        vec![1_850_785],
    );
    assert_eq!(others, [ticket]);

    let of = |edges: &[&Value]| -> BTreeSet<&str> {
        let records = edges.iter().flat_map(|e| records(e, 4624));
        records.map(|record| guids[&record]).collect()
    };
    let all = of(&logons);
    assert!(!all.contains(""), "{all:?}");
    assert_eq!(all.len(), 4, "{all:?}");
    let with_ticket: Vec<&Value> = logons
        .into_iter()
        .filter(|e| !records(e, 4769).is_empty())
        .collect();
    assert_eq!(of(&with_ticket).len(), 3);
    assert_eq!(names(&client, "next"), [""; 0]);
}

#[test]
fn the_controller_names_who_came_and_whom_to_collect_next() {
    let Some(report) = trace(&["STCL1", "STDC1"], "STDC1", &DAY) else {
        return;
    };
    let from = |host: &str| {
        let sessions = rows(&report, "sessions").iter();
        let of = sessions.filter(|s| {
            user(s) == "administrator" && s["from_host"] == host && s["failed"] == false
        });
        of.count()
    };
    assert_eq!((from("STCL1"), from("STCA1")), (32, 22));
    let next = names(&report, "next");
    assert!(next.contains(&"STCA1"), "{next:?}");
    assert!(!next.contains(&"STCL2"), "{next:?}");
    assert!(names(&report, "also_seen").contains(&"STCL2"));
}

#[test]
fn ssh_logins_came_from_a_host_that_was_not_collected() {
    let Some(report) = whole_period() else {
        return;
    };
    assert_eq!(ssh_logins(report).len(), 278);
    assert!(names(report, "next").contains(&OUTSIDE));
}

#[test]
fn an_ssh_login_has_the_logon_id_of_what_ran_in_it() {
    let Some(report) = whole_period() else {
        return;
    };
    let logins = ssh_logins(report);
    let known = logins.iter().filter(|s| s["logon"].is_string());
    assert_eq!(known.count(), 163);
}

#[test]
fn every_mimikatz_run_belongs_to_an_ssh_login() {
    let Some(report) = whole_period() else {
        return;
    };
    let is_run = |a: &&Value| {
        let image = text(a, "image").to_ascii_lowercase();
        a["kind"] == "process" && image.ends_with(r"\mimikatz.exe")
    };
    let runs: Vec<_> = rows(report, "actions").iter().filter(is_run).collect();
    assert_eq!(runs.len(), 124);
    let logins = ssh_logins(report);
    let logins: BTreeSet<&str> = logins.into_iter().map(|s| text(s, "id")).collect();
    let is_of_one = |a: &&&Value| a["link"] == "exact" && logins.contains(text(a, "session"));
    assert_eq!(runs.iter().filter(is_of_one).count(), 124);
}

#[test]
fn prefetch_shows_the_runs_that_no_process_record_does() {
    let Some(report) = trace(&["DESKTOP-OA8SHHC"], "DESKTOP-OA8SHHC", &[]) else {
        return;
    };
    let actions = rows(&report, "actions").iter();
    let runs: Vec<_> = actions.filter(|a| a["kind"] == "prefetch_run").collect();
    let programs: BTreeSet<&str> = runs.iter().map(|a| text(a, "name")).collect();
    assert!(programs.contains("POWERSHELL.EXE"), "{programs:?}");
    assert_eq!(runs.len(), 840);
}
