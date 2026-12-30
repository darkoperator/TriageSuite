//! The record sheets' computed views: an IOC's sightings, which are Find
//! everywhere (exact, case ignored) for its value (ruling S5), and an
//! account's logon summary, counted from the event-log dataset's Security
//! logons with each count carrying the filter that opens its rows (S6).

mod common;

use common::analyst;
use oxl_engine::Outcome;
use oxl_engine::{
    count, delete_record, find, ioc_sightings, load_file, load_run, logon_summary, parse_filter,
    set_display_zone, upsert_account, upsert_ioc, AccountSpec, Case, EngineError, FileOptions,
    FilterNode, FindMode, FindRequest, GridQuery, IocSpec, IocType, LogonOutcome, RecordKind,
};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

const EVENTS: &str = "evtxtriage_events";

/// A new case with `two_hosts_logons` loaded. Keep the directory alive for
/// as long as the case.
fn loaded() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::two_hosts_logons(&d.path().join("run"));
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    (d, case)
}

fn ioc(case: &mut Case, t: IocType, value: &str) -> i64 {
    upsert_ioc(
        case,
        &IocSpec {
            id: None,
            ioc_type: t,
            value: value.into(),
            tool: None,
            attack_ids: Vec::new(),
            note: String::new(),
        },
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap()
    .id
}

fn account(case: &mut Case, name: &str, domain: Option<&str>) -> i64 {
    upsert_account(
        case,
        &AccountSpec {
            name: name.into(),
            domain: domain.map(str::to_string),
            ..Default::default()
        },
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap()
    .id
}

fn not_cancelled() -> AtomicBool {
    AtomicBool::new(false)
}

/// `svch0st.exe` is a whole cell in WS01's Sysmon process creation
/// (`PayloadData1`) and, upper-cased, in WS01's prefetch
/// (`ExecutableName`). It is only part of `svch0st.exe:443` and of
/// Hayabusa's `Proc: svch0st.exe ¦ …`, which an exact find leaves out. So
/// the sightings span two datasets, ignore case, and are not a contains
/// search; each total is checked against `find` itself.
#[test]
fn sightings_are_find_exact_for_the_value() {
    let (_d, mut case) = loaded();
    let id = ioc(&mut case, IocType::FileName, "svch0st.exe");
    let s = ioc_sightings(&case, id, &not_cancelled()).unwrap();

    assert_eq!(s.hits, 2);
    assert_eq!(
        s.relations,
        [
            ("evtxtriage_events".to_string(), 1),
            ("petriage_timeline".to_string(), 1)
        ]
    );
    assert_eq!(s.hosts, ["WS01"]);
    // The Sysmon event is at 02:15:44.380, the prefetch run at 02:15:44.412.
    assert_eq!(s.first.as_deref(), Some("2026-01-05T02:15:44.380000Z"));
    assert_eq!(s.last.as_deref(), Some("2026-01-05T02:15:44.412000Z"));

    let found = find(
        &case,
        &FindRequest {
            value: "svch0st.exe".into(),
            mode: FindMode::Exact,
            hosts: Vec::new(),
            from: None,
            to: None,
            relations: Vec::new(),
            break_down: Vec::new(),
        },
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    assert_eq!(s.hits, found.hits.iter().map(|h| h.count).sum::<u64>());
    let mut by_relation: BTreeMap<String, u64> = BTreeMap::new();
    for h in &found.hits {
        *by_relation.entry(h.relation.clone()).or_default() += h.count;
    }
    assert_eq!(s.relations, by_relation.into_iter().collect::<Vec<_>>());
    assert_eq!(
        s.first,
        found.hits.iter().filter_map(|h| h.first.clone()).min()
    );
    assert_eq!(
        s.last,
        found.hits.iter().filter_map(|h| h.last.clone()).max()
    );
}

/// The first and last sighting are also given in the case's display zone,
/// as a record's first and last seen are, for the panel to show.
#[test]
fn sightings_times_are_also_shown_in_the_display_zone() {
    let (_d, mut case) = loaded();
    let id = ioc(&mut case, IocType::FileName, "svch0st.exe");
    let s = ioc_sightings(&case, id, &not_cancelled()).unwrap();
    assert_eq!(s.first_shown.as_deref(), Some("2026-01-05 02:15:44.380000"));
    assert_eq!(s.last_shown.as_deref(), Some("2026-01-05 02:15:44.412000"));
    set_display_zone(&mut case, "Europe/Madrid", &analyst()).unwrap();
    let s = ioc_sightings(&case, id, &not_cancelled()).unwrap();
    assert_eq!(s.first.as_deref(), Some("2026-01-05T02:15:44.380000Z"));
    assert_eq!(s.first_shown.as_deref(), Some("2026-01-05 03:15:44.380000"));
    assert_eq!(s.last_shown.as_deref(), Some("2026-01-05 03:15:44.412000"));
}

/// The address is a whole `RemoteHost` cell on four WS01 events and on
/// SRV01's none; Hayabusa's `SrcIP: 203.0.113.7` is only part of a cell.
#[test]
fn sightings_name_the_hosts_they_come_from() {
    let (_d, mut case) = loaded();
    let id = ioc(&mut case, IocType::Ip, "203.0.113.7");
    let s = ioc_sightings(&case, id, &not_cancelled()).unwrap();
    assert_eq!(s.hits, 4);
    assert_eq!(s.relations, [("evtxtriage_events".to_string(), 4)]);
    assert_eq!(s.hosts, ["WS01"]);
    assert_eq!(s.first.as_deref(), Some("2026-01-05T02:13:58.204000Z"));
    assert_eq!(s.last.as_deref(), Some("2026-01-05T02:40:00.000000Z"));
}

#[test]
fn an_ioc_seen_nowhere_says_not_found() {
    let (_d, mut case) = loaded();
    let id = ioc(&mut case, IocType::Domain, "nowhere.example");
    let s = ioc_sightings(&case, id, &not_cancelled()).unwrap();
    assert_eq!(s.hits, 0);
    assert!(s.relations.is_empty());
    assert!(s.hosts.is_empty());
    assert_eq!((s.first, s.last), (None, None));
}

#[test]
fn sightings_stop_when_cancelled() {
    let (_d, mut case) = loaded();
    let id = ioc(&mut case, IocType::Ip, "203.0.113.7");
    let e = ioc_sightings(&case, id, &AtomicBool::new(true)).unwrap_err();
    assert!(
        matches!(&e, EngineError::Invalid(m) if m == "cancelled"),
        "{e:?}"
    );
}

/// Only a live IOC has sightings: a deleted one, whose value the sheet no
/// longer lists, is `NotFound` like an id the case never had.
#[test]
fn sightings_of_a_deleted_or_unknown_ioc_are_not_found() {
    let (_d, mut case) = loaded();
    let id = ioc(&mut case, IocType::Ip, "203.0.113.7");
    delete_record(&mut case, RecordKind::Ioc, id, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    for id in [id, 999] {
        let e = ioc_sightings(&case, id, &not_cancelled()).unwrap_err();
        assert!(matches!(e, EngineError::NotFound(_)), "{id}: {e:?}");
    }
}

/// `(outcome, logon type, host, count)` of each row of the summary.
type Counted = (LogonOutcome, u32, Option<String>, u64);

fn counted(case: &Case, account_id: i64) -> (Vec<Counted>, u64) {
    let s = logon_summary(case, account_id).unwrap();
    assert_eq!(s.source.as_deref(), Some(EVENTS));
    let rows = s
        .rows
        .iter()
        .map(|r| (r.outcome, r.logon_type, r.host.clone(), r.count))
        .collect();
    (rows, s.unparsed)
}

/// `two_hosts_logons` adds WS01's 4624 (`LogonType 10`) and 4625
/// (`LogonType 3`) for `Target: ACME\jdoe`, and a 4624 for `Target: -`.
/// The unparsed rows are that one (ruling: `-` is no account) and the four
/// Security 4624/4625 rows `two_hosts` already has, written in the older
/// form with `LogonType N` in `PayloadData1` and no `Target: ` (WS01's
/// 4625 and 4624, SRV01's two 4624s): S6 counts every row that does not
/// parse, never only those that start the right way.
#[test]
fn logon_summary_counts_by_type_and_host() {
    let (_d, mut case) = loaded();
    let jdoe = account(&mut case, "jdoe", Some("ACME"));
    let (rows, unparsed) = counted(&case, jdoe);
    let ws01 = Some("WS01".to_string());
    assert_eq!(
        rows,
        [
            (LogonOutcome::Failure, 3, ws01.clone(), 1),
            (LogonOutcome::Success, 10, ws01, 1),
        ]
    );
    assert_eq!(unparsed, 5);
}

/// S6: name and domain both match, ASCII case ignored; a record without a
/// domain matches the name in any domain.
#[test]
fn accounts_match_by_name_and_domain_with_case_ignored() {
    let (_d, mut case) = loaded();
    let other_case = account(&mut case, "JDOE", Some("acme"));
    let domainless = account(&mut case, "jdoe", None);
    let elsewhere = account(&mut case, "jdoe", Some("OTHER"));
    let someone = account(&mut case, "asmith", Some("ACME"));
    for id in [other_case, domainless] {
        let (rows, _) = counted(&case, id);
        assert_eq!(rows.iter().map(|r| r.3).sum::<u64>(), 2, "account {id}");
    }
    for id in [elsewhere, someone] {
        let (rows, unparsed) = counted(&case, id);
        assert!(rows.is_empty(), "account {id}: {rows:?}");
        assert_eq!(unparsed, 5);
    }
}

/// A Security log row of the `two_hosts_logons` event files at `03:{t}`.
fn logon(t: &str, id: u32, channel: &str, host: &str, account: &str, ty: &str) -> String {
    let log = r"C:\Windows\System32\winevt\Logs\Security.evtx";
    format!(
        "2026-01-05T03:{t}.0000000Z,{id},{channel},{host},jdoe,,Logon,{account},{log},LogonType {ty}\n"
    )
}

/// A new case with `two_hosts_logons` loaded, `ws01` and `srv01` (made by
/// `logon`) appended to each host's event file first.
fn with_logons(ws01: &[String], srv01: &[String]) -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::two_hosts_logons(&d.path().join("run"));
    for (host, rows) in [("WS01", ws01), ("SRV01", srv01)] {
        let path = root
            .join(format!("Processed-{host}-20260101000000"))
            .join("EventLogs")
            .join("evtx.csv");
        let mut text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        text.extend(rows.iter().map(String::as_str));
        std::fs::write(&path, text).unwrap();
    }
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    (d, case)
}

/// `two_hosts_logons` with more Security logons, each a near miss for
/// one leaf of a count's filter: the same account and type as the 4624
/// type 10 but a 4625, on SRV01, in another channel, for another account,
/// with another type; one spelled in other case, which is the same account
/// and is counted with the first; and one whose `target: ` is in other
/// case, which S6 does not read, so it is unparsed and no count opens it.
fn near_misses() -> (oxl_fixtures::TempDir, Case) {
    let ws01 = |t, id, channel, account| logon(t, id, channel, "WS01", account, "10");
    with_logons(
        &[
            ws01("00:00", 4625, "Security", r"Target: ACME\jdoe"),
            ws01("01:00", 4624, "Application", r"Target: ACME\jdoe"),
            ws01("02:00", 4624, "Security", r"Target: ACME\asmith"),
            logon("03:00", 4624, "Security", "WS01", r"Target: ACME\jdoe", "2"),
            ws01("04:00", 4624, "Security", r"Target: acme\JDOE"),
            ws01("06:00", 4624, "Security", r"target: ACME\jdoe"),
        ],
        &[logon(
            "05:00",
            4624,
            "Security",
            "SRV01",
            r"Target: ACME\jdoe",
            "10",
        )],
    )
}

/// Each count's filter, applied to the event-log dataset, selects exactly
/// the rows it counts: the outcome's event id, the channel, the logon type
/// and the host as well as the account, every spelling of it counted.
#[test]
fn each_logon_count_opens_its_rows() {
    let (_d, mut case) = near_misses();
    let jdoe = account(&mut case, "jdoe", Some("ACME"));
    let (rows, unparsed) = counted(&case, jdoe);
    let (ws01, srv01) = (Some("WS01".to_string()), Some("SRV01".to_string()));
    assert_eq!(
        rows,
        [
            (LogonOutcome::Success, 10, srv01, 1),
            (LogonOutcome::Success, 2, ws01.clone(), 1),
            (LogonOutcome::Failure, 3, ws01.clone(), 1),
            (LogonOutcome::Success, 10, ws01.clone(), 2),
            (LogonOutcome::Failure, 10, ws01, 1),
        ]
    );
    assert_eq!(unparsed, 6);
    let s = logon_summary(&case, jdoe).unwrap();
    for row in &s.rows {
        let opened = count(
            &case,
            &GridQuery {
                relation: EVENTS.into(),
                filter: Some(row.filter.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(opened, row.count, "{row:?}");
    }
}

#[test]
fn no_event_log_dataset_says_so() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let fw = oxl_fixtures::loose_fw_csv(d.path());
    load_file(&mut case, &fw, FileOptions::default(), None, &analyst()).unwrap();
    let jdoe = account(&mut case, "jdoe", Some("ACME"));
    let s = logon_summary(&case, jdoe).unwrap();
    assert_eq!(s.source, None);
    assert!(s.rows.is_empty());
    assert_eq!(s.unparsed, 0);
}

/// Only a live account has a summary, as only a live IOC has sightings.
#[test]
fn logon_summary_of_a_deleted_or_unknown_account_is_not_found() {
    let (_d, mut case) = loaded();
    let jdoe = account(&mut case, "jdoe", Some("ACME"));
    delete_record(&mut case, RecordKind::Account, jdoe, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    for id in [jdoe, 999] {
        let e = logon_summary(&case, id).unwrap_err();
        assert!(matches!(e, EngineError::NotFound(_)), "{id}: {e:?}");
    }
}

/// The filter of `account_id`'s count of `outcome` and `logon_type` on
/// WS01, checked to open exactly the rows it counts.
fn ws01_filter(
    case: &Case,
    account_id: i64,
    outcome: LogonOutcome,
    logon_type: u32,
) -> (u64, FilterNode) {
    let s = logon_summary(case, account_id).unwrap();
    let row = s
        .rows
        .iter()
        .find(|r| {
            r.outcome == outcome && r.logon_type == logon_type && r.host.as_deref() == Some("WS01")
        })
        .unwrap_or_else(|| panic!("no {outcome:?} type {logon_type} on WS01: {:?}", s.rows));
    let opened = count(
        case,
        &GridQuery {
            relation: EVENTS.into(),
            filter: Some(row.filter.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(opened, row.count, "{row:?}");
    // The filter is one the app can send back: it passes the document caps.
    let sent = serde_json::to_string(&row.filter).unwrap();
    assert_eq!(parse_filter(&sent).unwrap(), row.filter);
    (row.count, row.filter.clone())
}

/// Every ASCII-case spelling of `Target: ACME\jdoe` but the one
/// `two_hosts_logons` already has: 255 of them.
fn spellings() -> Vec<String> {
    let letters: Vec<char> = "ACMEjdoe".chars().collect();
    (1u32..256)
        .map(|mask| {
            let flipped: String = letters
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    if mask & (1 << i) == 0 {
                        *c
                    } else if c.is_ascii_uppercase() {
                        c.to_ascii_lowercase()
                    } else {
                        c.to_ascii_uppercase()
                    }
                })
                .collect();
            format!(r"Target: {}\{}", &flipped[..4], &flipped[4..])
        })
        .collect()
}

/// A count's filter names the account, not each way the rows spell it: a
/// count over 256 spellings has the very filter of a count over one, and
/// still opens exactly its rows.
#[test]
fn a_count_filter_does_not_grow_with_the_spellings() {
    let (_one, mut plain) = with_logons(&[], &[]);
    let jdoe = account(&mut plain, "jdoe", Some("ACME"));
    let (n, single) = ws01_filter(&plain, jdoe, LogonOutcome::Success, 10);
    assert_eq!(n, 1);

    let rows: Vec<String> = spellings()
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let t = format!("{:02}:{:02}", i / 60, i % 60);
            logon(&t, 4624, "Security", "WS01", a, "10")
        })
        .collect();
    let (_many, mut spelled) = with_logons(&rows, &[]);
    let jdoe = account(&mut spelled, "jdoe", Some("ACME"));
    let (n, many) = ws01_filter(&spelled, jdoe, LogonOutcome::Success, 10);
    assert_eq!(n, 256);
    assert_eq!(many, single);
}

/// The filters are exact for every reading S6 makes: a domainless account
/// opens its name in any domain (several, one with a `\`, blank, `-`) or
/// none, but not a longer name or a name followed by more; an account
/// with a domain is matched letter by letter in ASCII case only, so the
/// Kelvin sign (U+212A), which case-insensitive text matching folds to
/// `k`, is not `k`; and the logon type is the number however many leading
/// zeros it has, but not with anything after it.
#[test]
fn count_filters_open_exactly_what_s6_reads() {
    let ws01 = |t, account| logon(t, 4624, "Security", "WS01", account, "10");
    let (_d, mut case) = with_logons(
        &[
            ws01("00:00", "Target: jdoe"),
            ws01("01:00", r"Target: OTHER\JDOE"),
            ws01("02:00", r"Target: a\b\jdoe"),
            ws01("03:00", r"Target: \jdoe"),
            ws01("04:00", r"Target: -\jdoe"),
            ws01("05:00", r"Target: ACME\xjdoe"),
            ws01("06:00", r"Target: ACME\jdoex"),
            ws01("07:00", r"Target: ACME\jdoe\x"),
            ws01("08:00", r"Target: ACME\kim"),
            ws01("09:00", r"Target: acme\KIM"),
            ws01("10:00", "Target: ACME\\\u{212A}im"),
            ws01("11:00", r"Target: ACMEX\kim"),
            logon(
                "12:00",
                4624,
                "Security",
                "WS01",
                r"Target: ACME\kim",
                "0010",
            ),
            logon(
                "13:00",
                4624,
                "Security",
                "WS01",
                r"Target: ACME\kim",
                "10x",
            ),
        ],
        &[],
    );
    let domainless = account(&mut case, "jdoe", None);
    // The five above and `two_hosts_logons`' own `ACME\jdoe`.
    let (n, _) = ws01_filter(&case, domainless, LogonOutcome::Success, 10);
    assert_eq!(n, 6);
    let kim = account(&mut case, "KIM", Some("Acme"));
    let (n, _) = ws01_filter(&case, kim, LogonOutcome::Success, 10);
    assert_eq!(n, 3);
}

/// An account as long as a record allows, 256 characters of name and of
/// domain, makes a pattern four times as long; the filter splits it into
/// leaves within the regex cap, each pinned to its place, and still opens
/// exactly the rows counted: not one with a letter changed at either end,
/// nor one whose domain is a character longer (no domain `upsert_account`
/// would take), which only the leaves' places tell apart.
#[test]
fn a_long_account_is_matched_within_the_regex_cap() {
    let (name, domain) = ("k".repeat(256), "s".repeat(256));
    let row = |t, account: String| logon(t, 4624, "Security", "WS01", &account, "10");
    let (_d, mut case) = with_logons(
        &[
            row("00:00", format!(r"Target: {domain}\{name}")),
            row(
                "01:00",
                format!(r"Target: {}\{}", domain.to_uppercase(), name.to_uppercase()),
            ),
            row("02:00", format!(r"Target: {domain}\{}x", &name[1..])),
            row("03:00", format!(r"Target: x{}\{name}", &domain[1..])),
            row("04:00", format!(r"Target: s{domain}\{name}")),
        ],
        &[],
    );
    let id = account(&mut case, &name, Some(&domain));
    let (n, filter) = ws01_filter(&case, id, LogonOutcome::Success, 10);
    assert_eq!(n, 2);
    let FilterNode::And(leaves) = filter else {
        panic!("{filter:?}")
    };
    let patterns: Vec<String> = leaves
        .iter()
        .filter_map(|l| match l {
            FilterNode::Leaf(l) if l.column == "PayloadData1" => {
                Some(l.value.as_str().unwrap().to_string())
            }
            _ => None,
        })
        .collect();
    assert!(patterns.len() > 1, "{patterns:?}");
    assert!(patterns
        .iter()
        .all(|p| p.chars().count() <= oxl_engine::filter::MAX_REGEX));
}
