//! From a trace row to the event rows it was read from: the right record, or
//! a word on why there is none.

mod common;

use common::{analyst, n};
use oxl_engine::{
    load_file, load_run, load_traces, remove_source, row_view, source_records, Case, EngineError,
    FileOptions, RecordMatch, SourceRecord, EVENT_RELATION,
};
use oxl_fixtures::{event_records_run, trace_events, trace_folder, EventRecord, TraceSpec};
use std::path::Path;

const RUN: &str = "20260106000000-tttt";
const TRACE: &str = "WS01-2026-03-14T101500Z";

struct Loaded {
    case: Case,
    dir: oxl_fixtures::TempDir,
}

impl Loaded {
    fn new() -> Loaded {
        let dir = oxl_fixtures::tempdir().unwrap();
        let case = oxl_fixtures::new_case(dir.path());
        Loaded { dir, case }
    }

    /// `trace_events` and the trace `TRACE` of WS01.
    fn whole() -> Loaded {
        let mut l = Loaded::new();
        l.events(RUN, &trace_events());
        l.trace(TRACE, "WS01", true);
        l
    }

    /// The trace of `lead`, and after it the logon it cites from each of
    /// `hosts`.
    fn trace_first(lead: &str, hosts: &[&'static str]) -> Loaded {
        let mut l = Loaded::new();
        l.trace(TRACE, lead, true);
        l.logons(RUN, hosts);
        l
    }

    /// A run with the same logon record of each of `hosts`.
    fn logons(&mut self, run_id: &str, hosts: &[&'static str]) {
        let of = |host: &&'static str| EventRecord {
            host,
            ..logon(LOGON)
        };
        self.events(run_id, &hosts.iter().map(of).collect::<Vec<_>>());
    }

    /// Data of `host` that is no events: a loose file.
    fn no_events(&mut self, host: &str) {
        let file = self.dir.path().join(format!("{host}.csv"));
        std::fs::write(&file, "a,b\n1,x\n").unwrap();
        let options = FileOptions {
            name: None,
            host: Some(host.into()),
        };
        load_file(&mut self.case, &file, options, None, &analyst()).unwrap();
    }

    fn events(&mut self, run_id: &str, records: &[EventRecord]) {
        let run = event_records_run(self.dir.path(), run_id, records, true);
        load_run(&mut self.case, &run, &analyst()).unwrap();
    }

    fn trace(&mut self, name: &str, lead: &str, source_times: bool) {
        let spec = TraceSpec {
            name,
            lead,
            source_times,
        };
        let folder = trace_folder(self.dir.path(), spec);
        self.load_trace(&folder);
    }

    fn load_trace(&mut self, folder: &Path) {
        let report = load_traces(&mut self.case, folder, &analyst()).unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }

    /// The row `id` of `relation`.
    fn row(&self, relation: &str, id: &str) -> i64 {
        n(
            &self.case,
            &format!("SELECT _ox_row FROM {relation} WHERE id = '{id}'"),
        )
    }

    /// Every record the row `id` of `relation` cites.
    fn records(&self, relation: &str, id: &str) -> Vec<SourceRecord> {
        let list = source_records(&self.case, self.row(relation, id), 1000, 0).unwrap();
        assert!(!list.truncated);
        list.items
    }

    /// What was found of the one record the row `id` of `relation` cites.
    fn found(&self, relation: &str, id: &str) -> RecordMatch {
        let [one] = self.records(relation, id).try_into().unwrap();
        one.found
    }

    /// The only event row of `host`.
    fn logon_of(&self, host: &str) -> i64 {
        n(
            &self.case,
            &format!("SELECT _ox_row FROM {EVENT_RELATION} WHERE _triage_host = '{host}'"),
        )
    }

    /// The event rows of WS01's logon record 11 at `time`.
    fn logon_at(&self, time: &str) -> i64 {
        n(
            &self.case,
            &format!(
                "SELECT _ox_row FROM {EVENT_RELATION} WHERE _triage_host = 'WS01' \
                 AND Channel = 'Security' AND EventId = 4624 AND EventRecordId = 11 \
                 AND TimeCreated__text = '{time}'"
            ),
        )
    }
}

const LOGON: &str = "2026-01-05T02:40:00.0000000Z";
const EARLIER: &str = "2026-01-05T01:00:00.0000000Z";

fn logon(time: &str) -> EventRecord {
    EventRecord {
        host: "WS01",
        channel: "Security",
        event_id: 4624,
        record_id: 11,
        time: time.into(),
    }
}

fn spec(name: &str) -> TraceSpec<'_> {
    TraceSpec {
        name,
        lead: "WS01",
        source_times: true,
    }
}

/// Change the `trace.json` of `folder`.
fn edit_json(folder: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = folder.join("trace.json");
    let mut json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    edit(&mut json);
    std::fs::write(path, json.to_string()).unwrap();
}

fn checked(row_id: i64) -> RecordMatch {
    RecordMatch::Row {
        row_id,
        time_checked: true,
    }
}

#[test]
fn a_record_is_found() {
    let l = Loaded::whole();
    let row = n(
        &l.case,
        "SELECT _ox_row FROM evtxtriage_events WHERE Channel = 'Sysmon'",
    );
    assert_eq!(
        l.records("trace_actions", "a1"),
        [SourceRecord {
            host: "WS01".into(),
            file: "Sysmon.evtx".into(),
            channel: Some("Sysmon".into()),
            event_id: Some(1),
            record_id: Some(3),
            time: Some("2026-01-05T02:15:44.3800000Z".into()),
            found: checked(row),
        }]
    );
    // A row of `trace_sources` cites the one record it names.
    let source = n(
        &l.case,
        "SELECT _ox_row FROM trace_sources WHERE channel = 'Sysmon'",
    );
    let page = |offset| source_records(&l.case, source, 1, offset).unwrap();
    assert_eq!(page(0).items[0].found, checked(row));
    assert_eq!((page(0).items.len(), page(0).truncated), (1, false));
    assert_eq!(page(1).items, []);
}

/// The trace spells its host another way than the case: the record is found
/// by the case's spelling.
#[test]
fn a_host_of_another_spelling_is_found() {
    let mut l = Loaded::new();
    l.events(RUN, &trace_events());
    l.trace(TRACE, "ws01.acme.local", true);
    let [record] = l.records("trace_sessions", "s1").try_into().unwrap();
    assert_eq!(record.host, "WS01");
    assert_eq!(record.found, checked(l.logon_at(LOGON)));
}

/// The same number is in the log twice, and at the right time also in another
/// log and with another event ID.
#[test]
fn the_time_tells_a_reused_number_apart() {
    let l = Loaded::whole();
    assert_eq!(l.found("trace_sessions", "s1"), checked(l.logon_at(LOGON)));
}

/// EvtxTriage and a trace write seven decimals, one more than a `TIMESTAMP`
/// holds, and an event's time can be written another way.
#[test]
fn seven_decimals_and_the_format_do_not_decide() {
    const WRITTEN: &str = "2026-01-05T02:40:00.1234567Z";
    for (written, is_same) in [
        (WRITTEN, true),
        ("2026-01-05 02:40:00.1234567", true),
        ("2026-01-05T02:40:00.1234467Z", false),
        ("not-a-time", false),
    ] {
        let mut l = Loaded::new();
        l.events(RUN, &[logon(written), logon(EARLIER)]);
        let folder = trace_folder(l.dir.path(), spec(TRACE));
        for name in ["trace.json", "sessions.csv"] {
            let text = std::fs::read_to_string(folder.join(name)).unwrap();
            std::fs::write(folder.join(name), text.replace(LOGON, WRITTEN)).unwrap();
        }
        l.load_trace(&folder);
        let [record] = l.records("trace_sessions", "s1").try_into().unwrap();
        assert_eq!(record.time.as_deref(), Some(WRITTEN));
        let expected = if is_same {
            checked(l.logon_at(written))
        } else {
            RecordMatch::NotFound
        };
        assert_eq!(record.found, expected, "{written}");
    }
}

/// The events of a run whose columns have no types.
#[test]
fn text_columns_are_matched_too() {
    let mut l = Loaded::new();
    let run = event_records_run(l.dir.path(), RUN, &trace_events(), false);
    load_run(&mut l.case, &run, &analyst()).unwrap();
    l.trace(TRACE, "WS01", true);
    let row = n(
        &l.case,
        &format!(
            "SELECT _ox_row FROM {EVENT_RELATION} WHERE Channel = 'Security' \
             AND EventId = '4624' AND EventRecordId = '11' AND TimeCreated LIKE '%T02:40%'"
        ),
    );
    assert_eq!(l.found("trace_sessions", "s1"), checked(row));
}

#[test]
fn without_a_time_both_are_listed() {
    let mut l = Loaded::new();
    l.events(RUN, &trace_events());
    l.trace(TRACE, "WS01", false);
    assert_eq!(
        l.found("trace_sessions", "s1"),
        RecordMatch::Several {
            row_ids: vec![l.logon_at(EARLIER), l.logon_at(LOGON)],
            total: 2,
            time_checked: false,
        }
    );
    // The only one of its number is offered, and said not to be sure.
    assert!(matches!(
        l.found("trace_sessions", "s2"),
        RecordMatch::Row {
            time_checked: false,
            ..
        }
    ));
}

/// A time that cannot be read is no time to compare.
#[test]
fn a_source_time_that_does_not_convert_is_not_checked() {
    let mut l = Loaded::new();
    l.events(RUN, &trace_events());
    let folder = trace_folder(l.dir.path(), spec(TRACE));
    edit_json(&folder, |json| {
        json["actions"][0]["sources"][0]["time_utc"] = "at noon".into();
    });
    l.load_trace(&folder);
    assert!(matches!(
        l.found("trace_actions", "a1"),
        RecordMatch::Row {
            time_checked: false,
            ..
        }
    ));
}

#[test]
fn a_record_that_is_missing() {
    let l = Loaded::whole();
    let edge = l.records("trace_edges", "e1");
    // Record 42 is there at another time only, 82 on another host only.
    let missing: Vec<i64> = edge
        .iter()
        .filter(|r| r.found == RecordMatch::NotFound)
        .map(|r| r.record_id.unwrap())
        .collect();
    assert_eq!(missing, [42, 82]);
}

/// A recovered copy has its record's number and time.
#[test]
fn a_record_that_is_there_twice_is_listed_twice() {
    let l = Loaded::whole();
    let RecordMatch::Several {
        row_ids,
        total: 2,
        time_checked: true,
    } = &l.records("trace_edges", "e1")[5].found
    else {
        panic!("not two");
    };
    assert_eq!(row_ids.len(), 2);
}

/// Twenty are listed, and the number says how many there are.
#[test]
fn a_cut_list_says_how_many_there_are() {
    for copies in [20, 21, 23] {
        let mut l = Loaded::new();
        l.events(RUN, &vec![logon(LOGON); copies]);
        l.trace(TRACE, "WS01", true);
        let first = n(&l.case, "SELECT min(_ox_row) FROM evtxtriage_events");
        assert_eq!(
            l.found("trace_sessions", "s1"),
            RecordMatch::Several {
                row_ids: (first..first + 20).collect(),
                total: copies as u64,
                time_checked: true,
            }
        );
    }
}

/// The trace was loaded before its hosts' events. (the trace's lead, the
/// hosts with events, the one whose record it is)
#[test]
fn events_loaded_after_the_trace_are_found_by_the_host_rules() {
    let table: [(&str, &[&'static str], &str); 5] = [
        ("ws01", &["WS01"], "WS01"),
        ("WS01", &["WS01.corp.local"], "WS01.corp.local"),
        ("WS01.corp.local", &["WS01"], "WS01"),
        // An exact spelling wins.
        ("WS01", &["WS01", "WS01.corp.local"], "WS01"),
        (
            "WS01.corp.local",
            &["WS01", "WS01.corp.local", "WS01.lab.local"],
            "WS01.corp.local",
        ),
    ];
    for (lead, hosts, host) in table {
        let l = Loaded::trace_first(lead, hosts);
        assert_eq!(
            l.found("trace_sessions", "s1"),
            checked(l.logon_of(host)),
            "{lead} {hosts:?}"
        );
        // Its other record is not in the case, and the host is.
        assert_eq!(l.found("trace_sessions", "s2"), RecordMatch::NotFound);
    }
}

/// Two runs that spell a host differently in case only are of one host.
#[test]
fn both_spellings_of_a_host_are_looked_in() {
    let mut l = Loaded::trace_first("WS01", &["WS01"]);
    let mut other = logon("2026-01-05T02:42:00.0000000Z");
    (other.host, other.record_id) = ("ws01", 13);
    l.events("20260107000000-uuuu", &[other]);
    assert_eq!(l.found("trace_sessions", "s1"), checked(l.logon_of("WS01")));
    assert_eq!(l.found("trace_sessions", "s2"), checked(l.logon_of("ws01")));
}

#[test]
fn a_name_that_can_be_several_hosts_offers_no_row() {
    let unclear = |hosts: &[&str]| RecordMatch::HostUnclear {
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
    };
    let both: &[&'static str] = &["WS01.corp.local", "WS01.lab.local"];
    let l = Loaded::trace_first("WS01", both);
    assert_eq!(l.found("trace_sessions", "s1"), unclear(both));
    // The short name can be that of the other full one.
    let l = Loaded::trace_first("WS01.corp.local", &["WS01", "WS01.lab.local"]);
    assert_eq!(l.found("trace_sessions", "s1"), unclear(&["WS01"]));

    let many: Vec<&'static str> = (10..33)
        .map(|n| &*format!("WS01.d{n}.local").leak())
        .collect();
    let l = Loaded::trace_first("WS01", &many);
    assert_eq!(l.found("trace_sessions", "s1"), unclear(&many[..20]));
}

/// What the trace itself says of its hosts' names counts too.
#[test]
fn the_trace_tells_which_host_a_short_name_is() {
    let mut l = Loaded::new();
    let folder = trace_folder(l.dir.path(), spec(TRACE));
    edit_json(&folder, |json| {
        json["edges"][0]["sources"][0]["host"] = "WS01.corp.local".into();
    });
    l.load_trace(&folder);
    l.logons(RUN, &["WS01.corp.local", "WS01.lab.local"]);
    assert_eq!(
        l.found("trace_sessions", "s1"),
        checked(l.logon_of("WS01.corp.local"))
    );
}

/// A trace can have rows in some of its files only.
#[test]
fn a_trace_without_gaps_has_its_records() {
    let mut l = Loaded::new();
    l.events(RUN, &trace_events());
    let folder = trace_folder(l.dir.path(), spec(TRACE));
    edit_json(&folder, |json| json["gaps"] = serde_json::json!([]));
    let gaps = folder.join("gaps.csv");
    let text = std::fs::read_to_string(&gaps).unwrap();
    std::fs::write(&gaps, format!("{}\n", text.lines().next().unwrap())).unwrap();
    l.load_trace(&folder);
    assert_eq!(n(&l.case, "SELECT count(*) FROM trace_gaps"), 0);
    assert_eq!(l.found("trace_sessions", "s1"), checked(l.logon_at(LOGON)));
}

/// Two full names are two hosts, also when the case had the short one as the
/// trace was loaded.
#[test]
fn a_host_of_another_domain_is_never_taken() {
    let l = Loaded::trace_first("WS01.corp.local", &["WS01.lab.local"]);
    assert_eq!(l.found("trace_sessions", "s1"), RecordMatch::HostNotInCase);

    let mut l = Loaded::new();
    l.no_events("WS01");
    l.trace(TRACE, "WS01.corp.local", true);
    l.logons(RUN, &["WS01.lab.local"]);
    let [record] = l.records("trace_sessions", "s1").try_into().unwrap();
    assert_eq!(record.host, "WS01.corp.local");
    let hosts = vec!["WS01".to_string()];
    assert_eq!(record.found, RecordMatch::HostUnclear { hosts });
}

/// A host without events is one a short name can be too, also when it came
/// after the trace was joined to the other.
#[test]
fn a_host_without_events_makes_a_name_unclear() {
    let hosts: Vec<String> = ["WS01.corp.local", "WS01.lab.local"]
        .map(String::from)
        .into();
    let mut l = Loaded::trace_first("WS01", &["WS01.lab.local"]);
    let lab = checked(l.logon_of("WS01.lab.local"));
    assert_eq!(l.found("trace_sessions", "s1"), lab);
    l.no_events("WS01.corp.local");
    let unclear = RecordMatch::HostUnclear { hosts };
    assert_eq!(l.found("trace_sessions", "s1"), unclear);

    let mut l = Loaded::new();
    l.logons(RUN, &["WS01.lab.local"]);
    l.trace(TRACE, "WS01", true);
    let [record] = l.records("trace_sessions", "s1").try_into().unwrap();
    let lab = checked(l.logon_of("WS01.lab.local"));
    assert_eq!(
        (record.host.as_str(), record.found),
        ("WS01.lab.local", lab)
    );
    l.no_events("WS01.corp.local");
    let [record] = l.records("trace_sessions", "s1").try_into().unwrap();
    assert_eq!((record.host.as_str(), record.found), ("WS01", unclear));
}

/// The name is that of a host without events, by its spelling or by the
/// rules, and the events are another host's.
#[test]
fn a_resolved_host_without_events_is_not_in_the_case() {
    for (lead, silent) in [
        ("WS01", "WS01"),
        ("ws01", "WS01"),
        ("WS01.corp.local", "WS01.corp.local"),
    ] {
        let mut l = Loaded::trace_first(lead, &["WS01.lab.local"]);
        l.no_events(silent);
        let [record] = l.records("trace_sessions", "s1").try_into().unwrap();
        assert_eq!(
            (record.host.as_str(), record.found),
            (silent, RecordMatch::HostNotInCase),
            "{lead}"
        );
    }
}

/// The hosts of traces are none the case has data of.
#[test]
fn another_traces_spellings_change_nothing() {
    let mut l = Loaded::trace_first("WS01", &["WS01.lab.local"]);
    for (day, lead) in [("15", "WS01.corp.local"), ("16", "WS01"), ("17", "ws01")] {
        l.trace(&format!("WS01-2026-03-{day}T080000Z"), lead, true);
    }
    let row = format!("SELECT _ox_row FROM trace_sessions WHERE trace = '{TRACE}' AND id = 's1'");
    let list = source_records(&l.case, n(&l.case, &row), 10, 0).unwrap();
    assert_eq!(list.items[0].host, "WS01.lab.local");
    assert_eq!(list.items[0].found, checked(l.logon_of("WS01.lab.local")));
}

#[test]
fn a_host_not_in_the_case() {
    let mut l = Loaded::new();
    l.trace(TRACE, "WS01", true);
    // The case has no events at all, then those of other hosts.
    let action = |l: &Loaded| l.found("trace_actions", "a2");
    assert_eq!(action(&l), RecordMatch::HostNotInCase);
    l.events(RUN, &trace_events());
    assert_eq!(action(&l), RecordMatch::HostNotInCase);
    // FS02 is in the case with other data than events.
    l.no_events("FS02");
    assert_eq!(action(&l), RecordMatch::HostNotInCase);
}

/// SRV01 has a record that is FS02's in all but the host. Once FS02 has
/// events of another log, its record is one that is not found.
#[test]
fn another_hosts_record_is_not_offered() {
    let mut l = Loaded::whole();
    l.events(
        "20260107000000-uuuu",
        &[EventRecord {
            host: "FS02",
            ..logon(LOGON)
        }],
    );
    assert_eq!(l.found("trace_actions", "a2"), RecordMatch::NotFound);

    // One row citing records of both hosts: each is looked up on its own.
    let mut l = Loaded::new();
    l.events(RUN, &trace_events());
    let folder = trace_folder(l.dir.path(), spec(TRACE));
    edit_json(&folder, |json| {
        for n in [0, 7] {
            json["edges"][0]["sources"][n]["host"] = "SRV01".into();
        }
    });
    l.load_trace(&folder);
    let edge = l.records("trace_edges", "e1");
    // WS01 has record 12, and SRV01 has record 82.
    assert_eq!(edge[0].found, RecordMatch::NotFound);
    assert!(matches!(edge[1].found, RecordMatch::Row { .. }));
    assert!(matches!(edge[7].found, RecordMatch::Row { .. }));
}

#[test]
fn a_gap_that_names_a_log() {
    let l = Loaded::whole();
    assert_eq!(
        l.records("trace_gaps", "g1"),
        [SourceRecord {
            host: "FS02".into(),
            file: "Security.evtx".into(),
            channel: Some("Security".into()),
            event_id: None,
            record_id: None,
            time: None,
            found: RecordMatch::LogOnly,
        }]
    );
}

/// A CSV row names 20 records; every one is listed here, in pages.
#[test]
fn the_twenty_first_source_is_there_too() {
    let l = Loaded::whole();
    let edge = l.row("trace_edges", "e1");
    let page = |limit, offset| source_records(&l.case, edge, limit, offset).unwrap();
    let all = page(1000, 0);
    assert_eq!((all.items.len(), all.truncated), (25, false));
    let numbers: Vec<i64> = all.items.iter().map(|r| r.record_id.unwrap()).collect();
    assert_eq!(numbers, (0..25).map(|n| 12 + n * 10).collect::<Vec<_>>());
    assert!(matches!(all.items[20].found, RecordMatch::Row { .. }));
    let first = page(20, 0);
    assert_eq!(
        (&first.items[..], first.truncated),
        (&all.items[..20], true)
    );
    let rest = page(20, 20);
    assert_eq!((&rest.items[..], rest.truncated), (&all.items[20..], false));
}

const LATER: &str = "20260107000000-uuuu";
/// The time of record 13, which `s2` cites.
const NEXT: &str = "2026-01-05T02:42:00.0000000Z";

fn next_logon() -> EventRecord {
    EventRecord {
        record_id: 13,
        ..logon(NEXT)
    }
}

fn superseded(row_ids: &[i64]) -> RecordMatch {
    RecordMatch::Superseded {
        row_ids: row_ids.to_vec(),
        total: row_ids.len() as u64,
        time_checked: true,
    }
}

impl Loaded {
    /// The event row of WS01's record 13.
    fn next(&self) -> i64 {
        n(
            &self.case,
            &format!(
                "SELECT _ox_row FROM {EVENT_RELATION} WHERE _triage_host = 'WS01' \
                 AND Channel = 'Security' AND EventId = 4624 AND EventRecordId = 13"
            ),
        )
    }

    fn remove_run(&mut self, run_id: &str) {
        let source = n(
            &self.case,
            &format!("SELECT id FROM ox.source WHERE run_id = '{run_id}'"),
        );
        remove_source(&mut self.case, source, true, &analyst()).unwrap();
    }
}

/// A later run of WS01 replaced the one that had the records: the new one's
/// row counts, and what it lacks is in the earlier run still. Red when only
/// the active rows are read (`not_found`), or a superseded one is a `row`.
#[test]
fn a_record_only_a_superseded_run_has_says_so() {
    let mut l = Loaded::whole();
    let (before, next) = (l.logon_at(LOGON), l.next());
    l.events(LATER, &[logon(LOGON), logon(EARLIER)]);
    let now = l.logon_at(LOGON);
    assert_ne!(before, now);
    assert_eq!(l.found("trace_sessions", "s1"), checked(now));
    assert_eq!(l.found("trace_sessions", "s2"), superseded(&[next]));
    let row = row_view(&l.case, next, "UTC").unwrap();
    assert_eq!(
        row.detail.standing,
        Some(oxl_engine::RowStanding::Superseded)
    );

    // The one row cites records of both, and one that neither has.
    let edge = l.records("trace_edges", "e1");
    assert!(matches!(edge[0].found, RecordMatch::Superseded { .. }));
    assert_eq!(edge[3].found, RecordMatch::NotFound);
    assert_eq!(edge[7].found, RecordMatch::NotFound);
    let RecordMatch::Superseded { row_ids, total, .. } = &edge[5].found else {
        panic!("{:?}", edge[5]);
    };
    assert_eq!((row_ids.len(), *total), (2, 2));

    // Removing the new run brings the old one back; removing the old one
    // too leaves nothing. Red when a removed run is looked in.
    l.remove_run(LATER);
    assert_eq!(l.found("trace_sessions", "s2"), checked(next));
    l.events(LATER, &[logon(LOGON)]);
    l.remove_run(RUN);
    assert_eq!(l.found("trace_sessions", "s2"), RecordMatch::NotFound);
}

/// Each earlier run has the record, and each is told.
#[test]
fn a_record_of_two_superseded_runs_is_listed_twice() {
    let mut l = Loaded::new();
    l.trace(TRACE, "WS01", true);
    let mut rows = Vec::new();
    for run in [RUN, LATER] {
        l.events(run, &[next_logon()]);
        rows.push(l.next());
    }
    l.events("20260108000000-vvvv", &[logon(LOGON)]);
    assert_eq!(l.found("trace_sessions", "s2"), superseded(&rows));
}

#[test]
fn a_superseded_record_without_a_time_is_not_checked() {
    let mut l = Loaded::new();
    l.events(RUN, &trace_events());
    l.trace(TRACE, "WS01", false);
    let next = l.next();
    l.events(LATER, &[logon(LOGON)]);
    assert_eq!(
        l.found("trace_sessions", "s2"),
        RecordMatch::Superseded {
            row_ids: vec![next],
            total: 1,
            time_checked: false,
        }
    );
}

/// The host, by the same rules as ever: another's superseded record is not
/// offered, and an unclear name offers none. Red when the superseded rows
/// are matched without their host, or the table without its replaced hosts.
#[test]
fn a_superseded_record_of_another_host_is_not_offered() {
    let mut l = Loaded::trace_first("WS01.corp.local", &["WS01.lab.local"]);
    let other = || EventRecord {
        host: "WS01.lab.local",
        ..logon(EARLIER)
    };
    l.events(LATER, &[other()]);
    assert_eq!(l.found("trace_sessions", "s1"), RecordMatch::HostNotInCase);

    let both: &[&'static str] = &["WS01.corp.local", "WS01.lab.local"];
    let mut l = Loaded::trace_first("WS01", both);
    l.events(LATER, &[other()]);
    assert!(matches!(
        l.found("trace_sessions", "s1"),
        RecordMatch::HostUnclear { .. }
    ));

    // One run, of which one host was replaced and the other was not.
    let mut l = Loaded::trace_first("WS01", &["WS01", "SRV01"]);
    let first = l.logon_of("WS01");
    l.trace("SRV01-2026-03-14T101500Z", "SRV01", true);
    l.events(LATER, &[logon(EARLIER)]);
    let of = |l: &Loaded, trace: &str| {
        let row =
            format!("SELECT _ox_row FROM trace_sessions WHERE trace = '{trace}' AND id = 's1'");
        let list = source_records(&l.case, n(&l.case, &row), 10, 0).unwrap();
        list.items[0].found.clone()
    };
    assert_eq!(of(&l, TRACE), superseded(&[first]));
    let active = checked(l.logon_of("SRV01"));
    assert_eq!(of(&l, "SRV01-2026-03-14T101500Z"), active);
}

/// The newer run read the host's logs and found no event in them.
#[test]
fn a_host_whose_only_events_are_superseded_is_in_the_case() {
    let mut l = Loaded::whole();
    let next = l.next();
    l.events(LATER, &[logon(LOGON)]);
    let path = l.case.path().to_path_buf();
    let Loaded { case, dir } = l;
    drop(case);
    duckdb::Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE ox.source_dataset SET rows = 0 WHERE active AND host = 'WS01'")
        .unwrap();
    let case = Case::open(&path).unwrap();
    let l = Loaded { case, dir };
    assert_eq!(l.found("trace_sessions", "s2"), superseded(&[next]));
}

/// The runs differ in what columns they have. Red when the lookup names a
/// column its table lacks, or takes an active run without numbers for the end
/// of the search.
#[test]
fn a_superseded_run_is_read_by_its_own_columns() {
    // The newer one has no record numbers, then the earlier one.
    let mut l = Loaded::whole();
    let next = l.next();
    let run = oxl_fixtures::two_hosts_logons(l.dir.path());
    load_run(&mut l.case, &run, &analyst()).unwrap();
    assert_eq!(l.found("trace_sessions", "s2"), superseded(&[next]));

    let mut l = Loaded::new();
    let run = oxl_fixtures::two_hosts_logons(l.dir.path());
    load_run(&mut l.case, &run, &analyst()).unwrap();
    l.trace(TRACE, "WS01", true);
    l.events(LATER, &[next_logon()]);
    assert_eq!(l.found("trace_sessions", "s2"), checked(l.next()));
    assert_eq!(l.found("trace_sessions", "s1"), RecordMatch::NotFound);
}

/// Two traces have rows of the same ids, and a trace loaded after one was
/// removed can have its name.
#[test]
fn each_trace_has_its_own_records() {
    let mut l = Loaded::whole();
    let removed = l.row("trace_sessions", "s1");
    let source = row_view(&l.case, removed, "UTC").unwrap().detail.source_id;
    l.trace("WS01-2026-03-15T080000Z", "SRV01", true);
    for (trace, host) in [(TRACE, "WS01"), ("WS01-2026-03-15T080000Z", "SRV01")] {
        let row = n(
            &l.case,
            &format!("SELECT _ox_row FROM trace_edges WHERE trace = '{trace}'"),
        );
        let list = source_records(&l.case, row, 1000, 0).unwrap().items;
        assert_eq!(list.len(), 25);
        assert!(list.iter().all(|r| r.host == host), "{trace}");
    }
    remove_source(&mut l.case, source, true, &analyst()).unwrap();
    // As `row_view`, which shows such a row without its fields.
    assert_eq!(row_view(&l.case, removed, "UTC").unwrap().fields.len(), 0);
    let list = source_records(&l.case, removed, 50, 0).unwrap();
    assert_eq!((list.items, list.truncated), (vec![], false));
}

#[test]
fn a_row_that_is_not_a_traces_is_refused() {
    let mut l = Loaded::whole();
    let invalid = |r: oxl_engine::Result<_>| match r {
        Err(EngineError::Invalid(why)) => why,
        other => panic!("{other:?}"),
    };
    let event = l.logon_at(LOGON);
    let why = invalid(source_records(&l.case, event, 50, 0).map(|l| l.items.len()));
    assert!(why.contains("not from a trace"), "{why}");
    let session = l.row("trace_sessions", "s1");
    for limit in [0, 1001] {
        invalid(source_records(&l.case, session, limit, 0).map(|l| l.items.len()));
    }
    invalid(source_records(&l.case, session, 50, u64::MAX).map(|l| l.items.len()));
    assert!(matches!(
        source_records(&l.case, 999_999, 50, 0),
        Err(EngineError::NotFound(_))
    ));
    // A gap's log is no record, so it needs no events to say so.
    let log = l.row("trace_gaps", "g1");
    let events = n(&l.case, "SELECT min(id) FROM ox.source WHERE kind = 'run'");
    remove_source(&mut l.case, events, true, &analyst()).unwrap();
    let list = source_records(&l.case, log, 50, 0).unwrap();
    assert_eq!(list.items[0].found, RecordMatch::LogOnly);
}

/// A loose file named as the events are is no output of EvtxTriage.
#[test]
fn a_loose_file_does_not_count_as_events() {
    let mut l = Loaded::new();
    let path = l.dir.path().join("events.csv");
    let text = format!("EventRecordId,TimeCreated,EventId,Channel\n11,{LOGON},4624,Security\n");
    std::fs::write(&path, text).unwrap();
    let options = FileOptions {
        name: Some(EVENT_RELATION.into()),
        host: Some("WS01".into()),
    };
    load_file(&mut l.case, &path, options, None, &analyst()).unwrap();
    assert_eq!(n(&l.case, "SELECT count(*) FROM evtxtriage_events"), 1);
    l.trace(TRACE, "WS01", true);
    assert_eq!(l.found("trace_sessions", "s1"), RecordMatch::HostNotInCase);
}

/// Events without record numbers cannot be told apart, and that is said.
#[test]
fn events_without_a_needed_column_are_an_error() {
    let mut l = Loaded::new();
    let run = oxl_fixtures::two_hosts_logons(l.dir.path());
    load_run(&mut l.case, &run, &analyst()).unwrap();
    l.trace(TRACE, "WS01", true);
    let session = l.row("trace_sessions", "s1");
    match source_records(&l.case, session, 50, 0) {
        Err(EngineError::Invalid(why)) => assert!(why.contains("EventRecordId"), "{why}"),
        other => panic!("{other:?}"),
    }
}
