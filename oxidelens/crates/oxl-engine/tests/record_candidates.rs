//! The account and IOC candidates a promoted row offers: one test per
//! entry of the column map, each on a relation loaded with the header its
//! tool really writes; values that do not validate are left out; a record
//! the case already has is named; and nothing is ever added.

mod common;

use common::{analyst, n};
use duckdb::types::Value as SqlValue;
use oxl_engine::Outcome;
use oxl_engine::{
    candidates, delete_record, entry_candidates, load_run, load_traces, upsert_account, upsert_ioc,
    AccountSpec, Candidate, CandidateKey, Case, IocSpec, IocType, Listing, RecordKind,
};
use serde_json::{json, Value};

/// A new case with `two_hosts_logons` and `candidate_sources_run` loaded.
/// Keep the directory alive for as long as the case.
fn loaded() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let logons = oxl_fixtures::two_hosts_logons(&d.path().join("logons"));
    let sources = oxl_fixtures::candidate_sources_run(&d.path().join("sources"));
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &logons, &analyst()).unwrap();
    load_run(&mut case, &sources, &analyst()).unwrap();
    (d, case)
}

/// The one row `select` selects, and its candidates.
fn of(case: &Case, select: &str) -> Vec<Candidate> {
    candidates(case, n(case, select)).unwrap()
}

fn account(name: &str, domain: Option<&str>, sid: Option<&str>, column: &str) -> Candidate {
    Candidate {
        kind: RecordKind::Account,
        ioc_type: None,
        value: name.to_string(),
        domain: domain.map(str::to_string),
        sid: sid.map(str::to_string),
        column: column.to_string(),
        existing_id: None,
    }
}

fn ioc(t: IocType, value: &str, column: &str) -> Candidate {
    Candidate {
        kind: RecordKind::Ioc,
        ioc_type: Some(t),
        value: value.to_string(),
        domain: None,
        sid: None,
        column: column.to_string(),
        existing_id: None,
    }
}

const SECURITY_LOG: &str = r"C:\Windows\System32\winevt\Logs\Security.evtx";
const JDOE_LOGON: &str = r"select _ox_row from evtxtriage_events
     where PayloadData1 = 'Target: ACME\jdoe' and MapDescription = 'Successful logon'";

/// The candidates of `rows` that come from `column`.
fn from(rows: &[Candidate], column: &str) -> Vec<Candidate> {
    rows.iter()
        .filter(|c| c.column == column)
        .cloned()
        .collect()
}

#[test]
fn an_event_user_name_is_an_account() {
    let (_d, case) = loaded();
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(
        from(&rows, "UserName"),
        vec![account("jdoe", None, None, "UserName")]
    );
}

#[test]
fn an_event_logon_target_is_an_account_with_its_domain() {
    let (_d, case) = loaded();
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(
        from(&rows, "PayloadData1"),
        vec![account("jdoe", Some("ACME"), None, "PayloadData1")]
    );
    // `Target: -` names no account (S6), and the row's blank UserName none.
    let rows = of(
        &case,
        "select _ox_row from evtxtriage_events where PayloadData1 = 'Target: -'",
    );
    assert!(from(&rows, "PayloadData1").is_empty(), "{rows:?}");
    assert!(from(&rows, "UserName").is_empty(), "{rows:?}");
    // A PayloadData1 that is not a logon target is not read as one.
    let rows = of(
        &case,
        "select _ox_row from evtxtriage_events where PayloadData1 = 'svch0st.exe'",
    );
    assert!(from(&rows, "PayloadData1").is_empty(), "{rows:?}");
}

#[test]
fn an_event_remote_host_is_an_ip_when_it_is_one() {
    let (_d, case) = loaded();
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(
        from(&rows, "RemoteHost"),
        vec![ioc(IocType::Ip, "203.0.113.7", "RemoteHost")]
    );
    // SRV01's logon from `WS01`: a host name, not an address.
    let rows = of(
        &case,
        "select _ox_row from evtxtriage_events
         where Computer = 'SRV01' and RemoteHost = 'WS01' and TimeCreated is not null",
    );
    assert!(from(&rows, "RemoteHost").is_empty(), "{rows:?}");
}

#[test]
fn an_event_remote_host_offers_the_ip_in_its_parentheses() {
    let d = oxl_fixtures::tempdir().unwrap();
    let run = oxl_fixtures::remote_hosts_run(&d.path().join("run"));
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &run, &analyst()).unwrap();
    let remote = |i: u32| -> Vec<Candidate> {
        let row = case
            .scalar_i64_with(
                "select _ox_row from evtxtriage_events where PayloadData1 = ?",
                &[SqlValue::Text(format!(r"Target: ACME\svc{i}"))],
            )
            .unwrap();
        from(&candidates(&case, row).unwrap(), "RemoteHost")
    };
    // `NAME (IP)`, as EvtxECmd's logon maps write it: the address.
    assert_eq!(
        remote(1),
        vec![ioc(IocType::Ip, "203.0.113.7", "RemoteHost")]
    );
    assert_eq!(
        remote(2),
        vec![ioc(IocType::Ip, "2001:db8::5", "RemoteHost")]
    );
    // A bare address offers itself.
    assert_eq!(
        remote(3),
        vec![ioc(IocType::Ip, "198.51.100.9", "RemoteHost")]
    );
    // `- (-)`, a name with no address in its parentheses, and a bare name:
    // nothing.
    for i in [4, 5, 6] {
        assert!(remote(i).is_empty(), "r{i}: {:?}", remote(i));
    }
}

#[test]
fn an_amcache_file_entry_sha1_is_a_sha1() {
    let (_d, case) = loaded();
    for (select, sha1) in [
        (
            "select _ox_row from amcachetriage_unassociated_file_entries",
            "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
        ),
        (
            "select _ox_row from amcachetriage_associated_file_entries",
            "3c363836cf4e16666669a25da280a1865c2d2874",
        ),
    ] {
        let rows = of(&case, select);
        assert_eq!(rows, vec![ioc(IocType::Sha1, sha1, "SHA1")], "{select}");
    }
}

#[test]
fn a_prefetch_hash_is_a_sha1_only_at_40_digits() {
    let (_d, case) = loaded();
    let rows = of(
        &case,
        "select _ox_row from petriage_main where ExecutableName = 'SVCH0ST.EXE'",
    );
    assert_eq!(
        rows,
        vec![ioc(
            IocType::Sha1,
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "Hash"
        )]
    );
    // The prefetch header hash as PETriage writes it: eight digits.
    let rows = of(
        &case,
        "select _ox_row from petriage_main where ExecutableName = 'RCLONE.EXE'",
    );
    assert!(rows.is_empty(), "{rows:?}");
}

#[test]
fn a_download_hash_is_a_sha256() {
    let (_d, case) = loaded();
    let rows = of(
        &case,
        "select _ox_row from browsertriage_downloads where State = 'Complete'",
    );
    assert_eq!(
        from(&rows, "Hash (SHA-256)"),
        vec![ioc(
            IocType::Sha256,
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "Hash (SHA-256)"
        )]
    );
}

#[test]
fn a_download_url_is_a_url() {
    let (_d, case) = loaded();
    let rows = of(
        &case,
        "select _ox_row from browsertriage_downloads where State = 'Complete'",
    );
    assert_eq!(
        from(&rows, "Download URL"),
        vec![ioc(
            IocType::Url,
            "https://files.example.com/rclone.zip",
            "Download URL"
        )]
    );
}

#[test]
fn a_history_url_is_a_url() {
    let (_d, case) = loaded();
    let rows = of(
        &case,
        "select _ox_row from browsertriage_history where Title = 'folder'",
    );
    assert_eq!(
        rows,
        vec![ioc(
            IocType::Url,
            "https://mega.example.org/folder/abc",
            "URL"
        )]
    );
}

#[test]
fn a_typed_url_is_a_url() {
    let (_d, case) = loaded();
    let rows = of(&case, "select _ox_row from retriage_typedurls_ntuser_dat");
    assert_eq!(
        rows,
        vec![ioc(IocType::Url, "http://198.51.100.9/stage/", "Url")]
    );
}

#[test]
fn a_srum_user_name_is_an_account() {
    let (_d, case) = loaded();
    let rows = of(
        &case,
        "select _ox_row from srumetriage_network_usage where UserName = 'jdoe'",
    );
    // Its SID text is not a SID: the account is offered without one.
    assert_eq!(rows, vec![account("jdoe", None, None, "UserName")]);
    // A SID no user name was resolved for names no account.
    let rows = of(
        &case,
        "select _ox_row from srumetriage_network_usage where Sid = 'S-1-5-18'",
    );
    assert!(rows.is_empty(), "{rows:?}");
}

#[test]
fn a_srum_sid_is_the_accounts_sid() {
    let (_d, case) = loaded();
    let rows = of(
        &case,
        "select _ox_row from srumetriage_network_usage where UserName = 'svc_backup'",
    );
    assert_eq!(
        rows,
        vec![account(
            "svc_backup",
            None,
            Some("S-1-5-21-1004336348-1177238915-682003330-1001"),
            "UserName"
        )]
    );
}

#[test]
fn the_evidence_path_is_a_file_path() {
    let (_d, case) = loaded();
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(
        from(&rows, "SourceFile"),
        vec![ioc(IocType::FilePath, SECURITY_LOG, "SourceFile")]
    );
    // The whole map on one row, in its order, the evidence path last.
    assert_eq!(
        rows,
        vec![
            account("jdoe", None, None, "UserName"),
            account("jdoe", Some("ACME"), None, "PayloadData1"),
            ioc(IocType::Ip, "203.0.113.7", "RemoteHost"),
            ioc(IocType::FilePath, SECURITY_LOG, "SourceFile"),
        ]
    );
    // A relation with no evidence path column offers none.
    let rows = of(&case, "select _ox_row from retriage_typedurls_ntuser_dat");
    assert!(
        rows.iter().all(|c| c.ioc_type != Some(IocType::FilePath)),
        "{rows:?}"
    );
}

#[test]
fn a_value_that_does_not_validate_is_not_offered() {
    let (_d, case) = loaded();
    // `javascript:void(0)` is no http, https or ftp URL; `not-a-hash` no
    // SHA-256: the row offers nothing at all.
    let rows = of(
        &case,
        "select _ox_row from browsertriage_downloads where State = 'Cancelled'",
    );
    assert!(rows.is_empty(), "{rows:?}");
    let rows = of(
        &case,
        "select _ox_row from browsertriage_history where Title = 'Settings'",
    );
    assert!(rows.is_empty(), "{rows:?}");
}

#[test]
fn an_existing_record_is_named() {
    let (_d, mut case) = loaded();
    let me = analyst();
    let acme_jdoe = upsert_account(
        &mut case,
        &AccountSpec {
            name: "JDOE".into(),
            domain: Some("acme".into()),
            ..Default::default()
        },
        &me,
        None,
    )
    .and_then(Outcome::applied)
    .unwrap()
    .id;
    let ip = upsert_ioc(
        &mut case,
        &IocSpec {
            id: None,
            ioc_type: IocType::Ip,
            value: "203.0.113.7".into(),
            tool: None,
            attack_ids: Vec::new(),
            note: String::new(),
        },
        &me,
        None,
    )
    .and_then(Outcome::applied)
    .unwrap()
    .id;
    let rows = of(&case, JDOE_LOGON);
    let named = |column: &str| from(&rows, column)[0].existing_id;
    // Name and domain match with ASCII case ignored; the domainless
    // `jdoe` is another account, which the case does not have.
    assert_eq!(named("PayloadData1"), Some(acme_jdoe));
    assert_eq!(named("UserName"), None);
    assert_eq!(named("RemoteHost"), Some(ip));
    assert_eq!(named("SourceFile"), None);

    // A deleted record is not named.
    delete_record(&mut case, RecordKind::Ioc, ip, &me, None)
        .and_then(Outcome::applied)
        .unwrap();
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(from(&rows, "RemoteHost")[0].existing_id, None);
}

#[test]
fn an_account_without_a_domain_matches_any_domain() {
    let (_d, mut case) = loaded();
    let me = analyst();
    let spec = |name: &str, domain: Option<&str>| AccountSpec {
        name: name.into(),
        domain: domain.map(str::to_string),
        ..Default::default()
    };
    // No match: neither `ACME\jdoe` nor a domainless `jdoe` is recorded.
    upsert_account(&mut case, &spec("someone", None), &me, None)
        .and_then(Outcome::applied)
        .unwrap();
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(from(&rows, "PayloadData1")[0].existing_id, None);
    assert_eq!(from(&rows, "UserName")[0].existing_id, None);

    // Only a domainless `Jdoe`: S6 matches it for `ACME\jdoe` too, ASCII
    // case ignored.
    let bare = upsert_account(&mut case, &spec("Jdoe", None), &me, None)
        .and_then(Outcome::applied)
        .unwrap()
        .id;
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(from(&rows, "PayloadData1")[0].existing_id, Some(bare));
    assert_eq!(from(&rows, "UserName")[0].existing_id, Some(bare));

    // Both: the exact name and domain comes first; the domainless
    // candidate still names the domainless record.
    let exact = upsert_account(&mut case, &spec("jdoe", Some("Acme")), &me, None)
        .and_then(Outcome::applied)
        .unwrap()
        .id;
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(from(&rows, "PayloadData1")[0].existing_id, Some(exact));
    assert_eq!(from(&rows, "UserName")[0].existing_id, Some(bare));

    // A record in another domain is not this account.
    delete_record(&mut case, RecordKind::Account, exact, &me, None)
        .and_then(Outcome::applied)
        .unwrap();
    delete_record(&mut case, RecordKind::Account, bare, &me, None)
        .and_then(Outcome::applied)
        .unwrap();
    upsert_account(&mut case, &spec("jdoe", Some("OTHER")), &me, None)
        .and_then(Outcome::applied)
        .unwrap();
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(from(&rows, "PayloadData1")[0].existing_id, None);
    assert_eq!(from(&rows, "UserName")[0].existing_id, None);
}

#[test]
fn candidates_add_nothing() {
    let (_d, case) = loaded();
    let counts = |case: &Case| -> Vec<i64> {
        [
            "select count(*) from ox.account",
            "select count(*) from ox.ioc",
            "select count(*) from ox.host",
            "select count(*) from ox.entry",
            "select count(*) from ox.entry_account",
            "select count(*) from ox.entry_ioc",
            "select count(*) from ox.history",
        ]
        .iter()
        .map(|sql| n(case, sql))
        .collect()
    };
    let before = counts(&case);
    let row = n(&case, JDOE_LOGON);
    let (offered, statements) = case.statements_during(|| candidates(&case, row)).unwrap();
    assert_eq!(offered.unwrap().len(), 4);
    assert_eq!(counts(&case), before);
    let writes: Vec<&String> = statements
        .iter()
        .filter(|s| {
            let s = s.trim_start().to_ascii_uppercase();
            ["INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP"]
                .iter()
                .any(|w| s.starts_with(w))
        })
        .collect();
    assert!(writes.is_empty(), "{writes:?}");
}

#[test]
fn an_unknown_row_is_not_found() {
    let (_d, case) = loaded();
    let e = candidates(&case, 9_999_999).unwrap_err();
    assert_eq!(e.code(), "not_found");
}

#[test]
fn below_format_3_candidates_name_no_record() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = d.path().join("old.case.duckdb");
    let logons = oxl_fixtures::two_hosts_logons(&d.path().join("logons"));
    {
        let mut case = Case::create_at_format_2(&path, "Old", &analyst()).unwrap();
        load_run(&mut case, &logons, &analyst()).unwrap();
    }
    let case = Case::open_read_only(&path).unwrap();
    assert!(case.format() < 3);
    let rows = of(&case, JDOE_LOGON);
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(rows.iter().all(|c| c.existing_id.is_none()), "{rows:?}");
}

/// A new case under `dir` with `ws01_user_names_run` of `names` loaded and
/// one entry every row of it is evidence for, attached in the rows' order;
/// the case and the entry's id.
fn entry_naming(dir: &std::path::Path, names: &[&str]) -> (Case, i64) {
    let run = oxl_fixtures::ws01_user_names_run(&dir.join("run"), names);
    let mut case = oxl_fixtures::new_case(dir);
    load_run(&mut case, &run, &analyst()).unwrap();
    let first = n(&case, "select min(_ox_row) from evtxtriage_events");
    let rows: Vec<i64> = (first..).take(names.len()).collect();
    let entry = oxl_engine::new_entry(
        &mut case,
        &oxl_engine::EntryEdit {
            title: Some("logons".into()),
            ..Default::default()
        },
        &analyst(),
        None,
    )
    .unwrap()
    .id;
    oxl_engine::attach_rows(&mut case, entry, &rows, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    (case, entry)
}

/// The key of the account `name` in `domain`, both written folded.
fn account_key(name: &str, domain: Option<&str>) -> CandidateKey {
    CandidateKey {
        kind: RecordKind::Account,
        ioc_type: None,
        value: name.to_string(),
        domain: domain.map(str::to_string),
    }
}

/// An entry's candidates come from every evidence row, not the first page
/// a panel loaded: of 150 rows, row 140 names `ACME\late`, and the entry
/// offers it. Each record is offered once, as the row closest to the start
/// writes it (row 140's `ACME\late`, not row 145's `acme\LATE`). Reading
/// only the first 100 rows' candidates (as the step 3 panel did) loses
/// `ACME\late`. (What `limit` and `truncated` do is held on the smaller
/// entries below: every call reads every row of its entry.)
#[test]
fn candidates_cover_evidence_past_the_first_hundred() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut names = vec!["-"; 150];
    names[0] = r"ACME\early";
    names[139] = r"ACME\late";
    names[144] = r"acme\LATE";
    let (case, entry) = entry_naming(d.path(), &names);

    // The premise: row 140 is past the first hundred the entry lists.
    let first_page = oxl_engine::evidence(&case, entry, 100, 0).unwrap();
    assert!(first_page.truncated);
    let early: Vec<Candidate> = first_page
        .items
        .iter()
        .flat_map(|e| candidates(&case, e.row_id).unwrap())
        .collect();
    let late = account("late", Some("ACME"), None, "UserName");
    assert!(!early.contains(&late), "{early:?}");

    let all = entry_candidates(&case, entry, oxl_engine::MAX_LIMIT, None).unwrap();
    assert_eq!(
        all.items,
        vec![
            account("early", Some("ACME"), None, "UserName"),
            late.clone()
        ]
    );
    assert!(!all.truncated);
    // The page rule every listing shares, and an entry the case lacks.
    assert!(entry_candidates(&case, entry, 0, None).is_err());
    assert!(entry_candidates(&case, entry, oxl_engine::MAX_LIMIT + 1, None).is_err());
    assert_eq!(
        entry_candidates(&case, entry + 1_000, 10, None)
            .unwrap_err()
            .code(),
        "not_found"
    );
}

/// An entry's candidates page by a cursor over their record keys: of 150
/// evidence rows naming 120 distinct accounts (attached from `user119`
/// down to `user000`, then rows 121 to 150 repeating the first 30 in
/// another case), a page of 100, the page after its last key and the page
/// after that one's hold 100, 20 and 0, and only the first is `truncated`.
/// Together they are all 120, none twice, in the keys' order and not the
/// rows'.
#[test]
fn entry_candidates_pages() {
    let d = oxl_fixtures::tempdir().unwrap();
    let distinct: Vec<String> = (0..120)
        .rev()
        .map(|i| format!(r"ACME\user{i:03}"))
        .collect();
    let again: Vec<String> = (90..120)
        .rev()
        .map(|i| format!(r"acme\USER{i:03}"))
        .collect();
    let names: Vec<&str> = distinct.iter().chain(&again).map(String::as_str).collect();
    assert_eq!(names.len(), 150);
    let (case, entry) = entry_naming(d.path(), &names);

    let page = |after: Option<&CandidateKey>| entry_candidates(&case, entry, 100, after).unwrap();
    let last_key = |p: &Listing<Candidate>| p.items.last().map(Candidate::key);
    let p0 = page(None);
    let k0 = last_key(&p0).expect("the first page holds candidates");
    let p1 = page(Some(&k0));
    let k1 = last_key(&p1).expect("the second page holds candidates");
    let p2 = page(Some(&k1));
    assert_eq!(
        (p0.items.len(), p1.items.len(), p2.items.len()),
        (100, 20, 0)
    );
    assert_eq!(
        (p0.truncated, p1.truncated, p2.truncated),
        (true, false, false)
    );
    // The union: every record, as its first row wrote it, in key order.
    let union: Vec<&Candidate> = p0.items.iter().chain(&p1.items).collect();
    let values: Vec<&str> = union.iter().map(|c| c.value.as_str()).collect();
    let expected: Vec<String> = (0..120).map(|i| format!("user{i:03}")).collect();
    assert_eq!(values, expected);
    assert!(
        union.iter().all(|c| c.domain.as_deref() == Some("ACME")),
        "{union:?}"
    );
    let keys: Vec<CandidateKey> = union.iter().map(|c| c.key()).collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]), "{keys:?}");
    assert_eq!(k0, account_key("user099", Some("acme")));
}

/// A call holds its page and one more, whatever the entry holds and
/// wherever the cursor stands: of 20 distinct accounts (and 5 repeats), a
/// page of 3 never holds more than 4 candidates at once, at the start, in
/// the middle and at the end. The page's records are named by the record
/// the case has.
#[test]
fn entry_candidates_hold_a_page_and_one_more() {
    use oxl_engine::entry_candidates_held;
    let d = oxl_fixtures::tempdir().unwrap();
    let distinct: Vec<String> = (0..20).rev().map(|i| format!(r"ACME\user{i:03}")).collect();
    let again: Vec<String> = (0..5).map(|i| format!(r"acme\USER{i:03}")).collect();
    let names: Vec<&str> = distinct.iter().chain(&again).map(String::as_str).collect();
    let (mut case, entry) = entry_naming(d.path(), &names);
    let known = upsert_account(
        &mut case,
        &AccountSpec {
            name: "user017".into(),
            domain: Some("ACME".into()),
            ..Default::default()
        },
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap()
    .id;
    let held = || entry_candidates_held().expect("the call recorded what it held");
    let values = |p: &Listing<Candidate>| -> Vec<String> {
        p.items.iter().map(|c| c.value.clone()).collect()
    };
    let users = |range: std::ops::Range<usize>| -> Vec<String> {
        range.map(|i| format!("user{i:03}")).collect()
    };

    // The start: 20 records pass through, 4 are held.
    let first = entry_candidates(&case, entry, 3, None).unwrap();
    assert_eq!(held(), 4);
    assert_eq!(values(&first), users(0..3));
    assert!(first.truncated);

    // The middle, 15 records before the page: still 4.
    let after = account_key("user014", Some("acme"));
    let page = entry_candidates(&case, entry, 3, Some(&after)).unwrap();
    assert_eq!(held(), 4);
    assert_eq!(values(&page), users(15..18));
    assert!(page.truncated);
    let named: Vec<Option<i64>> = page.items.iter().map(|c| c.existing_id).collect();
    assert_eq!(named, [None, None, Some(known)]);

    // The end: the last 2, which is all it held, and then none.
    let after = page.items[2].key();
    let last = entry_candidates(&case, entry, 3, Some(&after)).unwrap();
    assert_eq!(held(), 2);
    assert_eq!(values(&last), users(18..20));
    assert!(!last.truncated);
    let after = last.items[1].key();
    let past = entry_candidates(&case, entry, 3, Some(&after)).unwrap();
    assert_eq!(held(), 0);
    assert!(past.items.is_empty());
    assert!(!past.truncated);

    // A larger page holds its own and one more, or as many as there are.
    let ten = entry_candidates(&case, entry, 10, None).unwrap();
    assert_eq!((ten.items.len(), held()), (10, 11));
    let all = entry_candidates(&case, entry, 100, None).unwrap();
    assert_eq!((all.items.len(), held()), (20, 20));

    // A refused call records nothing: not the 20 of the call before it.
    let e = entry_candidates(&case, entry, 0, None).unwrap_err();
    assert_eq!(e.code(), "invalid", "{e}");
    assert_eq!(entry_candidates_held(), None);

    // A case without the record tables answers none, and says it held
    // none.
    let old = d.path().join("old.case.duckdb");
    let old = Case::create_at_format_2(&old, "Old", &analyst()).unwrap();
    assert!(entry_candidates(&old, 1, 3, None).unwrap().items.is_empty());
    assert_eq!(entry_candidates_held(), Some(0));
}

/// A record is offered once across an entry's pages, however its rows are
/// spread and however they spell it: paged 2 at a time, nine rows naming
/// five accounts give each once, as its first row wrote it, ordered by
/// name and then domain with ASCII case ignored (`Zed` after `amy`, an
/// account without a domain before the same name with one). A cursor
/// spelled as the row spelled it resumes where its folded key does, and
/// `truncated` says a record is left: not when the page holds exactly as
/// many as there are.
#[test]
fn entry_candidates_offer_a_record_once_across_pages() {
    let d = oxl_fixtures::tempdir().unwrap();
    let names = [
        r"CORP\Dave",
        r"ACME\Zed",
        "dave",
        r"acme\ZED",
        r"ACME\amy",
        r"Corp\DAVE",
        r"acme\dave",
        "DAVE",
        "-",
        r"ACME\AMY",
    ];
    let (case, entry) = entry_naming(d.path(), &names);

    let mut found: Vec<Candidate> = Vec::new();
    let mut after: Option<CandidateKey> = None;
    let mut pages = 0;
    loop {
        let page = entry_candidates(&case, entry, 2, after.as_ref()).unwrap();
        pages += 1;
        assert!(pages <= 5, "the cursor does not advance: {found:?}");
        after = page.items.last().map(Candidate::key).or(after);
        found.extend(page.items);
        if !page.truncated {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(
        found,
        vec![
            account("amy", Some("ACME"), None, "UserName"),
            account("dave", None, None, "UserName"),
            account("dave", Some("acme"), None, "UserName"),
            account("Dave", Some("CORP"), None, "UserName"),
            account("Zed", Some("ACME"), None, "UserName"),
        ]
    );

    // The same cursor as a caller would copy it from the candidate.
    let copied = CandidateKey {
        kind: RecordKind::Account,
        ioc_type: None,
        value: "Dave".into(),
        domain: Some("CORP".into()),
    };
    let rest = entry_candidates(&case, entry, 2, Some(&copied)).unwrap();
    assert_eq!(
        rest.items,
        vec![account("Zed", Some("ACME"), None, "UserName")]
    );
    assert!(!rest.truncated);

    // One short of them all, and exactly as many as there are.
    let four = entry_candidates(&case, entry, 4, None).unwrap();
    assert_eq!(four.items, found[..4]);
    assert!(four.truncated);
    let five = entry_candidates(&case, entry, 5, None).unwrap();
    assert_eq!(five.items, found);
    assert!(!five.truncated);
}

/// A new case with a trace of the rows given (sessions, actions, edges),
/// their `id`s `r0`, `r1` and so on in each file. Keep the directory alive
/// for as long as the case.
fn traced(rows: [Vec<Value>; 3]) -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let [sessions, actions, edges] = rows.map(|rows| {
        let numbered = rows.into_iter().enumerate().map(|(i, mut row)| {
            row["id"] = format!("r{i}").into();
            row["host"] = "WS01".into();
            row["time_utc"] = "2026-01-05T02:40:00.0000000Z".into();
            row
        });
        numbered.collect::<Vec<Value>>()
    });
    let rows = [sessions, actions, edges, Vec::new()];
    let folder = oxl_fixtures::trace_of_rows(d.path(), "WS01-1", "WS01", rows);
    let mut case = oxl_fixtures::new_case(d.path());
    let report = load_traces(&mut case, &folder, &analyst()).unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    (d, case)
}

/// The candidates of row `r<i>` of `relation`.
fn of_trace(case: &Case, relation: &str, i: usize) -> Vec<Candidate> {
    of(
        case,
        &format!("select _ox_row from {relation} where id = 'r{i}'"),
    )
}

/// What `column` of `relation` offers for each of `cells`, a row for each
/// with the cells of `beside` too.
fn offered_by(relation: &str, column: &str, beside: &Value, cells: &[&str]) -> Vec<Vec<Candidate>> {
    let rows: Vec<Value> = cells
        .iter()
        .map(|cell| {
            let mut row = beside.clone();
            row[column] = (*cell).into();
            row
        })
        .collect();
    let at = ["trace_sessions", "trace_actions", "trace_edges"]
        .iter()
        .position(|r| *r == relation)
        .unwrap();
    let mut files = [const { Vec::new() }; 3];
    files[at] = rows;
    let (_d, case) = traced(files);
    (0..cells.len())
        .map(|i| of_trace(&case, relation, i))
        .collect()
}

/// Text that names an account, an address, a host and a file, for the
/// columns no candidate comes from.
const PROSE: &str = r"ACME\mallory from 198.51.100.77 on evil.example ran C:\Temp\evil.exe";
const TRACE_SID: &str = "S-1-5-21-1-2-3-1104";

#[test]
fn a_trace_session_offers_its_account_and_address() {
    let (_d, case) = traced([
        vec![json!({
            "account": r"ACME\jdoe", "sid": TRACE_SID, "from_ip": "203.0.113.7",
            "summary": PROSE, "basis": PROSE, "from_host": "evil.example",
            "from_name": "198.51.100.77", "client_name": "198.51.100.77",
            "outbound_account": r"ACME\mallory", "taken_up": PROSE,
        })],
        Vec::new(),
        Vec::new(),
    ]);
    assert_eq!(
        of_trace(&case, "trace_sessions", 0),
        vec![
            account("jdoe", Some("ACME"), Some(TRACE_SID), "account"),
            ioc(IocType::Ip, "203.0.113.7", "from_ip"),
        ]
    );
}

#[test]
fn a_trace_action_offers_its_accounts_address_and_files() {
    let (_d, case) = traced([
        Vec::new(),
        vec![json!({
            "kind": "process", "account": r"ACME\jdoe", "account_sid": TRACE_SID,
            "run_as": r"ACME\svc_task", "from_ip": "2001:db8::5",
            "image": r"C:\Users\Public\svch0st.exe", "first_file": r"Windows\Temp\drop.exe",
            "summary": PROSE, "basis": PROSE, "command_line": PROSE, "name": PROSE,
            "parent_image": r"C:\Temp\evil.exe", "client_image": r"C:\Temp\evil.exe",
            "first_written": r"Temp\evil.exe",
        })],
        Vec::new(),
    ]);
    assert_eq!(
        of_trace(&case, "trace_actions", 0),
        vec![
            account("jdoe", Some("ACME"), Some(TRACE_SID), "account"),
            account("svc_task", Some("ACME"), None, "run_as"),
            ioc(IocType::Ip, "2001:db8::5", "from_ip"),
            ioc(IocType::FilePath, r"C:\Users\Public\svch0st.exe", "image"),
            ioc(IocType::FilePath, r"Windows\Temp\drop.exe", "first_file"),
        ]
    );
}

#[test]
fn a_trace_edge_offers_its_account_and_what_its_target_is() {
    let edge = |kind: &str, to: &str| {
        json!({
            "account": r"ACME\jdoe", "to_kind": kind, "to": to, "from": "198.51.100.77",
            "summary": PROSE, "basis": PROSE, "made_by": PROSE,
        })
    };
    let (_d, case) = traced([
        Vec::new(),
        Vec::new(),
        vec![
            edge("address", "10.0.0.9"),
            edge("host", "FS02"),
            edge("service_account", "svc_sql"),
            // The suite gives no `to` with these; one that is there is not
            // read, whatever it looks like.
            edge("unknown", "10.0.0.9"),
            edge("", "10.0.0.9"),
            edge("Host", "FS02"),
            // The kind and the value do not agree.
            edge("address", "FS02"),
            edge("address", "10.0.0.9:445"),
            edge("host", "10.0.0.9"),
            edge("host", "::1"),
            edge("host", "a host, or two"),
            edge("service_account", "S-1-5-18"),
            edge("unknown", ""),
        ],
    ]);
    let offers = |i| of_trace(&case, "trace_edges", i);
    let user = account("jdoe", Some("ACME"), None, "account");
    for (i, target) in [
        ioc(IocType::Ip, "10.0.0.9", "to"),
        ioc(IocType::Hostname, "fs02", "to"),
        account("svc_sql", None, None, "to"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(offers(i), vec![user.clone(), target], "r{i}");
    }
    for i in 3..13 {
        assert_eq!(offers(i), vec![user.clone()], "r{i}");
    }
}

/// An account cell holds a SID when no record gives the name: that is no
/// account's name. What else it holds is read as in other relations.
#[test]
fn a_trace_account_is_a_name_and_not_a_sid() {
    let cells = [
        "S-1-5-18",
        TRACE_SID,
        "s-1-5-21-1",
        r"ACME\S-1-5-21-1-2-3-1104",
        "",
        "-",
        r"ACME\",
        r"ACME\WS01$",
        r"NT AUTHORITY\SYSTEM",
        "nosuchuser",
        "=cmd|' /C calc'!A0",
        "jdoe\u{1b}[31m",
    ];
    for (relation, sid) in [
        ("trace_sessions", Some("sid")),
        ("trace_actions", Some("account_sid")),
        ("trace_edges", None),
    ] {
        let mut beside = json!({});
        if let Some(column) = sid {
            // No SID, so the account is offered without one.
            beside[column] = "not a SID".into();
        }
        let offered = offered_by(relation, "account", &beside, &cells);
        for (cell, none) in cells.iter().zip(&offered).take(7) {
            assert!(none.is_empty(), "{relation} {cell:?}: {none:?}");
        }
        let named = |name, domain| vec![account(name, domain, None, "account")];
        assert_eq!(offered[7], named("WS01$", Some("ACME")));
        assert_eq!(offered[8], named("SYSTEM", Some("NT AUTHORITY")));
        assert_eq!(offered[9], named("nosuchuser", None));
        assert_eq!(offered[10], named("=cmd|' /C calc'!A0", None));
        assert!(offered[11].is_empty(), "{:?}", offered[11]);
    }
}

/// The formula of the fixture's service, from the trace as a whole.
#[test]
fn a_formula_for_an_account_is_offered_as_its_text() {
    let d = oxl_fixtures::tempdir().unwrap();
    let spec = oxl_fixtures::TraceSpec {
        name: "WS01-1",
        lead: "WS01",
        source_times: true,
    };
    let folder = oxl_fixtures::trace_folder(d.path(), spec);
    let mut case = oxl_fixtures::new_case(d.path());
    load_traces(&mut case, &folder, &analyst()).unwrap();
    assert_eq!(
        of(&case, "select _ox_row from trace_actions where id = 'a2'"),
        vec![account("=cmd|' /C calc'!A0", None, None, "account")]
    );
}

/// A task can name several principals, which the suite joins with `, `, and
/// most name theirs by SID.
#[test]
fn a_trace_task_runs_as_one_named_account_or_offers_none() {
    let cells = [
        "S-1-5-18",
        r"ACME\a, ACME\b",
        r"S-1-5-18, ACME\b",
        "a,b",
        "",
        r"NT AUTHORITY\SYSTEM",
    ];
    let offered = offered_by("trace_actions", "run_as", &json!({"kind": "task"}), &cells);
    for (cell, none) in cells.iter().zip(&offered).take(5) {
        assert!(none.is_empty(), "{cell:?}: {none:?}");
    }
    assert_eq!(
        offered[5],
        vec![account("SYSTEM", Some("NT AUTHORITY"), None, "run_as")]
    );
}

#[test]
fn a_trace_address_is_an_ip_or_nothing() {
    let cells = [
        "::1",
        "127.0.0.1",
        "10.0.0.9:445",
        "WS02",
        "10.0.0.9, 10.0.0.8",
        "",
    ];
    for relation in ["trace_sessions", "trace_actions"] {
        let offered = offered_by(relation, "from_ip", &json!({}), &cells);
        // A loopback address is offered, as in an event's RemoteHost.
        assert_eq!(offered[0], vec![ioc(IocType::Ip, "::1", "from_ip")]);
        assert_eq!(offered[1], vec![ioc(IocType::Ip, "127.0.0.1", "from_ip")]);
        for (cell, none) in cells.iter().zip(&offered).skip(2) {
            assert!(none.is_empty(), "{relation} {cell:?}: {none:?}");
        }
    }
}

/// A name is a file's when it has an extension: what Windows calls some
/// processes, a variable and a text for no name are no file.
#[test]
fn a_trace_image_is_a_path_or_a_file_name_or_nothing() {
    let paths = [
        r"\SystemRoot\System32\drivers\x.sys",
        r"C:\Temp\noextension",
        r"C:\evil.exe",
        r"\\srv\share\evil.exe",
        r"C:\Temp\a..b.exe",
    ];
    let names = ["cmd.exe", "a b.tar.gz", "x.abcdefghij"];
    let nothing = [
        "Registry",
        "MemCompression",
        "<unknown process>",
        "%COMSPEC%",
        "<unknown>.exe",
        "C:evil.exe",
        "evil.txt:hidden.exe",
        "%TOOL%.exe",
        "a\"b.exe",
        ".exe",
        " .exe",
        "cmd.",
        "x.abcdefghijk",
        "x.e e",
        "",
        r"C:\Temp\",
        r"\evil.exe",
        r"\\evil.exe",
        r"\\.\pipe\evil",
        r"C:\Temp\..\evil.exe",
        r"C:\Temp\..",
        r"C:/Temp/./evil.exe",
        r#"C:\Temp\a"b.exe"#,
    ];
    let cells = [&paths[..], &names, &nothing].concat();
    let beside = json!({"kind": "process"});
    let offered = offered_by("trace_actions", "image", &beside, &cells);
    for (i, cell) in cells.iter().enumerate() {
        let expected = if i < paths.len() {
            vec![ioc(IocType::FilePath, cell, "image")]
        } else if i < paths.len() + names.len() {
            vec![ioc(IocType::FileName, cell, "image")]
        } else {
            Vec::new()
        };
        assert_eq!(offered[i], expected, "{cell:?}");
    }
}

/// The suite cuts a service's program out of its command. Without quotes it
/// can keep too little of a path with blanks, or too much of the command.
#[test]
fn a_trace_service_image_that_may_be_cut_wrong_is_not_offered() {
    let row = |image: &str, command: &str| json!({"kind": "service", "image": image, "command_line": command});
    let path = IocType::FilePath;
    let whole = [
        (path, r"C:\Temp\upd.EXE", r"C:\Temp\upd.EXE -k x"),
        (path, r"C:\Temp\drv.sys", r" C:\Temp\drv.sys "),
        (path, r"C:\My Files\run.cmd", r#""C:\My Files\run.cmd" -x"#),
        (path, r"C:\Acme\my svc.exe", r#""C:\Acme\my svc.exe" -x"#),
        (
            path,
            r"C:\Program Files\Acme\svc.exe",
            r"C:\Program Files\Acme\svc.exe -k",
        ),
        (IocType::FileName, "cmd.exe", "cmd.exe /c x"),
    ];
    let cut = [
        (r"C:\Program", r"C:\Program Files\Acme\drv.sys"),
        (r"C:\Program", r#""C:\Program Files\Acme\drv.sys"#),
        (
            r"C:\Windows\System32\cmd run.exe",
            r"C:\Windows\System32\cmd run.exe",
        ),
        (
            r"C:\Windows\System32\cmd run.exe",
            r"C:\Windows\System32\cmd run.exe -x",
        ),
        (
            r"C:\drivers\my.sys helper.exe",
            r"C:\drivers\my.sys helper.exe",
        ),
        ("cmd run.exe", "cmd run.exe"),
        ("cmd", "cmd run.exe"),
        ("run.cmd", "run.cmd -x"),
    ];
    let rows = whole.iter().map(|(_, i, c)| row(i, c));
    let rows = rows.chain(cut.iter().map(|(i, c)| row(i, c))).collect();
    let (_d, case) = traced([Vec::new(), rows, Vec::new()]);
    for (i, (kind, image, _)) in whole.iter().enumerate() {
        assert_eq!(
            of_trace(&case, "trace_actions", i),
            vec![ioc(*kind, image, "image")]
        );
    }
    for (i, (image, command)) in cut.iter().enumerate() {
        let none = of_trace(&case, "trace_actions", whole.len() + i);
        assert!(none.is_empty(), "{image:?} of {command:?}: {none:?}");
    }
}

/// What is accessed at `IPC$` is a pipe, and `\` is the share itself.
#[test]
fn a_trace_share_offers_a_file_and_no_pipe() {
    let share = |name: &str| json!({"kind": "share", "name": name});
    let first =
        |name: &str, cells: &[&str]| offered_by("trace_actions", "first_file", &share(name), cells);
    let path = r"Windows\Temp\drop.exe";
    let offered = first(r"\\*\ADMIN$", &[path, "PSEXESVC.exe", r"\", "Windows"]);
    assert_eq!(offered[0], vec![ioc(IocType::FilePath, path, "first_file")]);
    assert_eq!(
        offered[1],
        vec![ioc(IocType::FileName, "PSEXESVC.exe", "first_file")]
    );
    assert!(
        offered[2].is_empty() && offered[3].is_empty(),
        "{offered:?}"
    );
    for share in [r"\\*\ipc$", r"\\*\IPC$\"] {
        let pipes = first(
            share,
            &["svcctl", "pipe.exe", r"Winsock2\CatalogChangeListener-1"],
        );
        assert!(pipes.iter().all(Vec::is_empty), "{share}: {pipes:?}");
    }
}

/// Text of a trace row is read as that of any other row: split at the last
/// `\` only, and an address with a zone is none.
#[test]
fn a_trace_row_is_read_by_the_rules_of_other_rows() {
    let names = [r"ACME\\jdoe", "jdoe@acme.local"];
    let zone = ["fe80::1%12"];
    for relation in ["trace_sessions", "trace_actions", "trace_edges"] {
        let offered = offered_by(relation, "account", &json!({}), &names);
        assert_eq!(
            offered[0],
            vec![account("jdoe", Some(r"ACME\"), None, "account")]
        );
        assert_eq!(
            offered[1],
            vec![account("jdoe@acme.local", None, None, "account")]
        );
    }
    for relation in ["trace_sessions", "trace_actions"] {
        let offered = offered_by(relation, "from_ip", &json!({}), &zone);
        assert!(offered[0].is_empty(), "{relation}: {offered:?}");
    }
    let edge = json!({"to_kind": "address"});
    let offered = offered_by("trace_edges", "to", &edge, &zone);
    assert!(offered[0].is_empty(), "{offered:?}");
}
