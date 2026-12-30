//! Reading captures into hosts, and the names and addresses they answer to.

use chrono::{DateTime, TimeDelta, Utc};
use std::net::IpAddr;
use std::path::Path;
use tempfile::TempDir;
use triage_core::timestamp::{parse_rfc3339_utc, TimeRange};
use triage_testkit::captures;
use triage_testkit::evtx::{data_event, Body, ChunkBuilder, Event, EvtxBuilder};
use triage_testkit::regf::RegfBuilder;
use triage_trace::{read_hosts, trace, Address, CaptureRoot, Directory, Host, Options};

const DC: &str = "DC01.corp.test";

/// One record of a synthetic log. `time` is `HH:MM:SS` on 2026-03-11.
#[derive(Clone, Copy)]
struct Rec<'a> {
    channel: &'a str,
    id: u32,
    record_id: u64,
    time: &'a str,
    computer: &'a str,
    data: &'a [(&'a str, &'a str)],
}

fn rec<'a>(channel: &'a str, id: u32, record_id: u64, time: &'a str) -> Rec<'a> {
    Rec {
        channel,
        id,
        record_id,
        time,
        computer: "WS01.corp.test",
        data: &[],
    }
}

/// `HH:MM:SS` is on 2026-03-11; a longer `time` carries its own date.
fn stamp(time: &str) -> String {
    if time.contains('T') {
        time.to_owned()
    } else {
        format!("2026-03-11T{time}")
    }
}

fn at(time: &str) -> DateTime<Utc> {
    parse_rfc3339_utc(&format!("{}Z", stamp(time))).unwrap()
}

fn window(from: &str, to: &str) -> TimeRange {
    TimeRange {
        start: Some(at(from)),
        end: Some(at(to)),
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn write(dir: &Path, name: &str, records: &[Rec]) {
    write_blocks(dir, name, &[records]);
}

fn write_blocks(dir: &Path, name: &str, blocks: &[&[Rec]]) {
    let mut builder = EvtxBuilder::new();
    let mut number = 0;
    for records in blocks {
        let chunk = builder.chunk();
        add(chunk, &mut number, records);
    }
    std::fs::write(dir.join(name), builder.build()).unwrap();
}

fn add(chunk: &mut ChunkBuilder, number: &mut u64, records: &[Rec]) {
    for r in records {
        *number += 1;
        let time = format!("{}.0000000Z", stamp(r.time));
        let event = Event {
            event_id: r.id,
            record_id: r.record_id,
            system_time: &time,
            channel: r.channel,
            provider: "Synthetic",
            computer: r.computer,
            body: Body::EventData(r.data),
        };
        chunk.record(*number, 0, |c| data_event(c, &event), None);
    }
}

fn root(dir: &TempDir) -> CaptureRoot {
    CaptureRoot {
        label: "capture".into(),
        root: dir.path().to_path_buf(),
    }
}

fn on(lead: &str) -> Options {
    Options {
        host: lead.into(),
        window: TimeRange::default(),
        user: None,
        threads: 1,
    }
}

fn read(dirs: &[&TempDir]) -> Vec<Host> {
    let roots: Vec<_> = dirs.iter().map(|d| root(d)).collect();
    read_hosts(&roots, 2)
}

fn only(mut hosts: Vec<Host>) -> Host {
    assert_eq!(hosts.len(), 1);
    hosts.remove(0)
}

fn channels(host: &Host) -> Vec<&str> {
    host.coverage.iter().map(|c| c.channel.as_str()).collect()
}

#[test]
fn a_log_is_chosen_by_its_records_and_by_its_name() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "x.evtx",
        &[rec("Security", 4624, 1, "10:00:00")],
    );
    write(
        dir.path(),
        "Security.evtx",
        &[rec("Application", 4624, 1, "10:00:00")],
    );
    let host = only(read(&[&dir]));
    // The other one should hold what it does not, and says so.
    assert_eq!(channels(&host), ["Security", "Security"]);
    let [other, log] = &host.coverage[..] else {
        panic!("{:?}", host.coverage);
    };
    assert_eq!(log.file, dir.path().join("x.evtx"));
    assert!(log.foreign.is_none() && log.first.is_some());
    assert!(other.foreign.as_ref().unwrap().contains("Application"));
    assert!(other.first.is_none());
    assert_eq!(host.events.len(), 1);
}

#[test]
fn one_record_of_another_channel_does_not_hide_a_log() {
    let dir = TempDir::new().unwrap();
    let records = [
        rec("Bogus", 1, 1, "09:00:00"),
        Rec {
            data: &[("TargetUserName", "bob"), ("TargetLogonId", "0x111")],
            ..rec("Security", 4624, 2, "10:00:00")
        },
        Rec {
            data: &[("NewProcessName", "a.exe"), ("SubjectLogonId", "0x111")],
            ..rec("Security", 4688, 3, "11:00:00")
        },
    ];
    write(dir.path(), "Security.evtx", &records);
    let host = only(read(&[&dir]));
    assert_eq!(host.events.len(), 2);
    assert_eq!(channels(&host), ["Security"]);
    let log = &host.coverage[0];
    assert_eq!(
        (log.first, log.last),
        (Some(at("10:00:00")), Some(at("11:00:00")))
    );
    let trace = trace(&[root(&dir)], &on("WS01")).unwrap();
    assert_eq!(trace.unread_logs, 1);
    assert_eq!((trace.sessions.len(), trace.actions.len()), (1, 1));
    let is_said = |gap: &triage_trace::Gap| gap.summary.contains("Security.evtx of WS01: 1 of");
    assert!(trace.gaps.iter().any(is_said), "{:?}", trace.gaps);
    let foreign = log.foreign.as_ref().unwrap();
    assert!(foreign.starts_with("1 of its records is"), "{foreign}");
    assert!(foreign.contains("Bogus"), "{foreign}");
}

#[test]
fn an_export_of_several_channels_is_read_whatever_comes_first() {
    let dir = TempDir::new().unwrap();
    let records = [
        rec("Application-Custom", 1, 1, "09:00:00"),
        rec("Security", 4624, 2, "10:00:00"),
        rec("System", 7045, 3, "11:00:00"),
    ];
    write(dir.path(), "incident.evtx", &records);
    let host = only(read(&[&dir]));
    assert_eq!(host.events.len(), 2);
    assert_eq!(channels(&host), ["Security", "System"]);
    let times: Vec<_> = host.coverage.iter().map(|c| c.first).collect();
    assert_eq!(times, [Some(at("10:00:00")), Some(at("11:00:00"))]);
    assert!(host.coverage.iter().all(|c| c.foreign.is_none()));
}

#[test]
fn a_renamed_log_that_was_left_is_named() {
    let dir = TempDir::new().unwrap();
    let app = |id, clock| rec("Application", 1, id, clock);
    let blocks: [&[Rec]; 2] = [
        &[app(1, "09:00:00")],
        &[rec("Security", 4624, 2, "10:00:00")],
    ];
    write(
        dir.path(),
        "Security.evtx",
        &[rec("Security", 4624, 1, "10:00:00")],
    );
    let logs = [
        "export.evtx",
        "copy of a log.evtx",
        // These are what they say.
        "Application.evtx",
        "Archive-Application-2026-03-11-10-00-00-000.evtx",
    ];
    for name in logs {
        write_blocks(dir.path(), name, &blocks);
    }
    // Read to its end, though of nothing that is used.
    write(dir.path(), "short.evtx", &[app(1, "09:00:00")]);
    let trace = trace(&[root(&dir)], &on("WS01")).unwrap();
    let left: Vec<_> = trace.gaps.iter().filter(|g| g.kind == "log_left").collect();
    let [gap] = &left[..] else {
        panic!("{:#?}", trace.gaps);
    };
    let said = "not read to the end: copy of a log.evtx, export.evtx, as their first records are \
                of other channels";
    assert!(gap.summary.contains(said), "{}", gap.summary);
    assert_eq!((gap.count, gap.items.len()), (Some(2), 2));
    // Nothing is known to be lost.
    assert_eq!((trace.unread_logs, trace.unread_sources), (0, 0));
}

#[test]
fn a_log_of_no_channel_that_is_used_is_left_and_no_source() {
    let dir = TempDir::new().unwrap();
    let records = [rec("Application", 4624, 1, "10:00:00")];
    write(dir.path(), "Application.evtx", &records);
    let host = only(read(&[&dir]));
    assert!(host.coverage.is_empty() && host.events.is_empty());
}

#[test]
fn coverage_spans_every_live_record_and_events_hold_only_wanted_ones() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "Security.evtx",
        &[
            rec("Security", 4000, 1, "09:00:00"),
            rec("Security", 4624, 2, "10:00:00"),
            rec("Security", 4001, 3, "11:00:00"),
        ],
    );
    let host = only(read(&[&dir]));
    let coverage = &host.coverage[0];
    assert_eq!(coverage.first, Some(at("09:00:00")));
    assert_eq!(coverage.last, Some(at("11:00:00")));
    assert!(coverage.error.is_none());
    let ids: Vec<u32> = host.events.iter().map(|e| e.event_id).collect();
    assert_eq!(ids, [4624]);
}

#[test]
fn a_bad_file_is_reported_and_the_others_are_still_read() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("junk.evtx"), b"not an event log").unwrap();
    std::fs::write(dir.path().join("BAD.EXE-1.pf"), b"not a prefetch file").unwrap();
    std::fs::create_dir(dir.path().join("config")).unwrap();
    std::fs::write(dir.path().join("config/SYSTEM"), b"not a hive").unwrap();
    write(
        dir.path(),
        "Security.evtx",
        &[rec("Security", 4624, 1, "10:00:00")],
    );
    let host = only(read(&[&dir]));
    assert_eq!(host.events.len(), 1);
    for (channel, file) in [
        ("junk", "junk.evtx"),
        ("Prefetch", "BAD.EXE-1.pf"),
        ("SYSTEM hive", "config/SYSTEM"),
    ] {
        let entry = host
            .coverage
            .iter()
            .find(|c| c.file == dir.path().join(file))
            .unwrap_or_else(|| panic!("no coverage for {file}"));
        assert_eq!(entry.channel, channel);
        assert!(entry.error.is_some(), "{file}");
    }
}

#[test]
fn an_emptied_log_of_a_wanted_channel_is_listed_without_times() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "Security.evtx", &[]);
    write(dir.path(), "Application.evtx", &[]);
    write(dir.path(), "Microsoft-Windows-WinRM%4Operational.evtx", &[]);
    let host = only(read(&[&dir]));
    assert_eq!(
        channels(&host),
        ["Microsoft-Windows-WinRM/Operational", "Security"]
    );
    assert!(host.coverage.iter().all(|c| c.first.is_none()));
    // Nothing names the computer, so the capture does.
    assert_eq!(host.name, "capture");
}

#[test]
fn a_prefetch_file_gives_one_run_per_run_time() {
    // Version 17: an 84-byte header, then 68 bytes of file information with
    // one run time at offset 36.
    let mut pf = vec![0u8; 152];
    pf[0] = 17;
    pf[4..8].copy_from_slice(b"SCCA");
    for (i, unit) in "A.EXE".encode_utf16().enumerate() {
        pf[16 + i * 2..18 + i * 2].copy_from_slice(&unit.to_le_bytes());
    }
    // 2026-01-01T00:00:00Z as a FILETIME.
    pf[120..128].copy_from_slice(&134_116_992_000_000_000u64.to_le_bytes());
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("A.EXE-1.pf"), &pf).unwrap();
    let host = only(read(&[&dir]));
    assert_eq!(host.prefetch.len(), 1);
    assert_eq!(host.prefetch[0].exe, "A.EXE");
    assert_eq!(
        host.prefetch[0].time,
        parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap()
    );
    assert!(host.coverage.is_empty());

    // What no date can be made of is a note; the file was read.
    pf[120..128].copy_from_slice(&u64::MAX.to_le_bytes());
    std::fs::write(dir.path().join("A.EXE-1.pf"), &pf).unwrap();
    assert_eq!(channels(&only(read(&[&dir]))), ["notes"]);
}

#[test]
fn the_host_is_named_by_its_newest_record() {
    let dir = TempDir::new().unwrap();
    let old = Rec {
        computer: "WIN-SETUP",
        ..rec("System", 7045, 1, "08:00:00")
    };
    write(dir.path(), "System.evtx", &[old]);
    write(
        dir.path(),
        "Security.evtx",
        &[rec("Security", 4624, 1, "10:00:00")],
    );
    let host = only(read(&[&dir]));
    assert_eq!(host.name, "WS01");
    assert_eq!(host.fqdn, "WS01.corp.test");
    assert_eq!(host.computers, ["WIN-SETUP", "WS01.corp.test"]);
    let names = Directory::build(&[host]);
    let all = TimeRange::default();
    // Until its last record with that name. Another can have it after that.
    let none: [String; 0] = [];
    assert_eq!(names.resolve_at("win-setup", at("08:00:00")), ["WS01"]);
    assert_eq!(names.resolve_at("win-setup", at("08:00:01")), none);
    assert_eq!(names.resolve("win-setup", &all), none);
    assert_eq!(names.asked("win-setup", &all), ["WS01"]);
}

#[test]
fn a_clock_that_was_set_back_does_not_tell_when_a_name_changed() {
    let dir = TempDir::new().unwrap();
    let old = Rec {
        computer: "WIN-SETUP",
        ..rec("System", 7045, 1, "11:00:00")
    };
    let records = [
        old,
        rec("System", 7045, 2, "08:00:00"),
        rec("System", 7045, 3, "12:00:00"),
    ];
    write(dir.path(), "System.evtx", &records);
    let host = only(read(&[&dir]));
    assert_eq!(host.computers, ["WIN-SETUP", "WS01.corp.test"]);
    assert!(host.former.is_empty());
    let names = Directory::build(&[host]);
    let none: [String; 0] = [];
    assert_eq!(names.resolve_at("win-setup", at("07:00:00")), none);
    assert_eq!(names.renamed_from("win-setup"), ["WS01"]);
}

#[test]
fn two_captures_of_one_computer_are_one_host() {
    let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let shared = rec("Security", 4624, 1, "10:00:00");
    write(a.path(), "Security.evtx", &[shared]);
    write(
        b.path(),
        "Security.evtx",
        &[shared, rec("Security", 4624, 2, "09:00:00")],
    );
    let host = only(read(&[&a, &b]));
    let ids: Vec<u64> = host.events.iter().map(|e| e.record_id).collect();
    assert_eq!(ids, [2, 1], "sorted by time, the shared record once");
    assert_eq!(host.coverage.len(), 2);
}

#[test]
fn a_hole_between_two_system_logs_is_an_uncertain_time() {
    let dir = TempDir::new().unwrap();
    for (name, from, to) in [
        ("a.evtx", "08:00:00", "09:00:00"),
        ("b.evtx", "11:00:00", "12:00:00"),
    ] {
        write(
            dir.path(),
            name,
            // Unwanted IDs: the file's times, not the events kept, count.
            &[rec("System", 1, 1, from), rec("System", 1, 2, to)],
        );
    }
    let boots = only(read(&[&dir])).boots;
    assert!(!boots.at(at("07:59:59")).certain);
    assert!(boots.at(at("08:00:00")).certain);
    assert!(boots.at(at("09:00:00")).certain);
    assert!(!boots.at(at("10:00:00")).certain);
    assert!(boots.at(at("11:00:00")).certain);
    assert!(boots.at(at("13:00:00")).certain);
}

/// A DC's 4769 for `account` from `address`.
fn ticket(record_id: u64, time: &str, account: &str, address: &str) -> TempDir {
    tickets(&[(record_id, time, account, address)])
}

fn tickets(list: &[(u64, &str, &str, &str)]) -> TempDir {
    let data: Vec<[(&str, &str); 2]> = list
        .iter()
        .map(|&(_, _, account, address)| [("TargetUserName", account), ("IpAddress", address)])
        .collect();
    let records: Vec<Rec> = list
        .iter()
        .zip(&data)
        .map(|(&(record_id, time, ..), data)| Rec {
            computer: DC,
            data,
            ..rec("Security", 4769, record_id, time)
        })
        .collect();
    let dir = TempDir::new().unwrap();
    write(dir.path(), "Security.evtx", &records);
    dir
}

fn directory(dirs: &[&TempDir]) -> Directory {
    Directory::build(&read(dirs))
}

#[test]
fn a_machine_accounts_ticket_maps_its_address() {
    let dc = ticket(1, "10:00:00", "WS01$@CORP.TEST", "::ffff:10.0.0.5");
    let names = directory(&[&dc]);
    assert_eq!(names.by_ip(ip("10.0.0.5"), at("10:00:00")), Some("WS01"));
    assert_eq!(
        names.by_ip(ip("::ffff:10.0.0.5"), at("10:00:00")),
        Some("WS01")
    );
    assert_eq!(names.by_ip(ip("10.0.0.6"), at("10:00:00")), None);
}

/// WS01 twice, then WS02 twice, then WS01 again at `back`, on one address.
fn ws01_returns(back: &str) -> Directory {
    let dc = tickets(&[
        (1, "10:00:00", "WS01$", "10.0.0.5"),
        (2, "11:00:00", "WS01$", "10.0.0.5"),
        (3, "12:00:00", "WS02$", "10.0.0.5"),
        (4, "13:00:00", "WS02$", "10.0.0.5"),
        (5, back, "WS01$", "10.0.0.5"),
    ]);
    directory(&[&dc])
}

#[test]
fn a_name_back_within_a_day_never_left() {
    let names = ws01_returns("14:00:00");
    let address = ip("10.0.0.5");
    assert_eq!(names.by_ip(address, at("10:30:00")), Some("WS01"));
    assert_eq!(names.by_ip(address, at("12:30:00")), None);
    assert_eq!(names.by_ip(address, at("13:30:00")), Some("WS01"));
    assert_eq!(names.conflicts().len(), 1);
}

#[test]
fn a_name_back_after_two_days_was_handed_the_address_again() {
    let names = ws01_returns("2026-03-13T14:00:00");
    let address = ip("10.0.0.5");
    assert_eq!(names.by_ip(address, at("10:30:00")), Some("WS01"));
    assert_eq!(names.by_ip(address, at("12:30:00")), Some("WS02"));
    assert_eq!(
        names.by_ip(address, at("2026-03-13T14:00:00")),
        Some("WS01")
    );
    assert!(names.conflicts().is_empty());
}

#[test]
fn interleaved_tickets_are_one_conflict_not_alternating_names() {
    let dc = tickets(&[
        (1, "10:00:00", "WS01$", "10.0.0.5"),
        (2, "10:01:00", "WS02$", "10.0.0.5"),
        (3, "10:02:00", "WS01$", "10.0.0.5"),
        (4, "10:03:00", "WS02$", "10.0.0.5"),
    ]);
    let names = directory(&[&dc]);
    for time in ["10:01:00", "10:01:30", "10:02:00"] {
        assert_eq!(names.by_ip(ip("10.0.0.5"), at(time)), None, "{time}");
    }
    assert_eq!(names.conflicts().len(), 1);
}

#[test]
fn two_uncollected_names_on_one_address_still_conflict() {
    let dc = tickets(&[
        (1, "10:00:00", "WS01$", "10.0.0.5"),
        (2, "10:00:00", "WS02$", "10.0.0.5"),
    ]);
    let names = directory(&[&dc]);
    assert_eq!(names.by_ip(ip("10.0.0.5"), at("10:00:00")), None);
    assert_eq!(
        names.conflicts(),
        [(ip("10.0.0.5"), vec!["WS01".to_owned(), "WS02".to_owned()])]
    );
}

#[test]
fn an_address_resolves_within_the_window_and_names_resolve_alike() {
    let dc = tickets(&[
        (1, "10:00:00", "WS01$", "10.0.0.5"),
        (2, "12:00:00", "WS02$", "10.0.0.5"),
    ]);
    let names = directory(&[&dc]);
    assert!(names.conflicts().is_empty());
    assert_eq!(
        names.resolve("10.0.0.5", &TimeRange::default()),
        ["WS01", "WS02"]
    );
    assert_eq!(
        names.resolve("10.0.0.5", &window("09:00:00", "10:59:59")),
        ["WS01"]
    );
    let all = TimeRange::default();
    for query in ["WS01", "ws01", "ws01$", "ws01.corp.test", "WS01$@CORP.TEST"] {
        assert_eq!(names.resolve(query, &all), ["WS01"], "{query}");
    }
    for query in ["", "-", "$", "ws09", "10.0.0.9"] {
        assert!(names.resolve(query, &all).is_empty(), "{query}");
    }
    assert_eq!(names.known(), ["DC01", "WS01", "WS02"]);
}

#[test]
fn an_address_answers_a_day_beyond_its_last_ticket() {
    let dc = ticket(1, "10:00:00", "WS01$", "10.0.0.5");
    let names = directory(&[&dc]);
    let after = |hours| {
        let time = at("10:00:00") + TimeDelta::hours(hours);
        names.by_ip(ip("10.0.0.5"), time)
    };
    for hours in [-23, 23] {
        assert_eq!(after(hours), Some("WS01"), "{hours}");
    }
    for hours in [-25, 25] {
        assert_eq!(after(hours), None, "{hours}");
    }
}

#[test]
fn the_nearer_claim_wins_between_two_owners() {
    let dc = tickets(&[
        (1, "10:00:00", "WS01$", "10.0.0.5"),
        (2, "20:00:00", "WS02$", "10.0.0.5"),
    ]);
    let names = directory(&[&dc]);
    let address = ip("10.0.0.5");
    assert_eq!(names.by_ip(address, at("14:00:00")), Some("WS01"));
    assert_eq!(names.by_ip(address, at("16:00:00")), Some("WS02"));
    assert_eq!(names.by_ip(address, at("15:00:00")), None);
    assert!(names.conflicts().is_empty());
}

#[test]
fn a_window_that_only_reaches_the_extended_range_finds_the_name() {
    let dc = ticket(1, "10:00:00", "WS01$", "10.0.0.5");
    let names = directory(&[&dc]);
    let near = window("12:00:00", "13:00:00");
    assert_eq!(names.resolve("10.0.0.5", &near), ["WS01"]);
    let day = TimeDelta::hours(25);
    let far = TimeRange {
        start: Some(at("10:00:00") + day),
        end: None,
    };
    assert!(names.resolve("10.0.0.5", &far).is_empty());
}

/// The hosts of the DC's `records` and of WS01's own capture, WS01 given the
/// address its SYSTEM hive would.
fn with_ws01_hive(dc: &TempDir, address: Address) -> Directory {
    let lead = TempDir::new().unwrap();
    write(
        lead.path(),
        "Security.evtx",
        &[rec("Security", 4624, 1, "10:00:00")],
    );
    let mut hosts = read(&[dc, &lead]);
    let ws01 = hosts.iter_mut().find(|h| h.name == "WS01").unwrap();
    ws01.addresses.push(address);
    Directory::build(&hosts)
}

#[test]
fn a_service_account_does_not_take_a_collected_hosts_address() {
    let dc = ticket(1, "10:00:00", "gmsa_sql$", "10.0.0.5");
    let names = with_ws01_hive(
        &dc,
        Address {
            ip: ip("10.0.0.5"),
            first: None,
            last: None,
        },
    );
    assert_eq!(names.by_ip(ip("10.0.0.5"), at("10:00:00")), Some("WS01"));
    assert_eq!(names.resolve("10.0.0.5", &TimeRange::default()), ["WS01"]);
    assert_eq!(names.conflicts().len(), 1);
}

#[test]
fn a_hive_lease_leaves_the_address_to_others_outside_it() {
    let dc = tickets(&[
        (1, "08:00:00", "WS02$", "10.0.0.5"),
        (2, "11:30:00", "WS02$", "10.0.0.5"),
    ]);
    let names = with_ws01_hive(
        &dc,
        Address {
            ip: ip("10.0.0.5"),
            first: Some(at("11:00:00")),
            last: Some(at("12:00:00")),
        },
    );
    let address = ip("10.0.0.5");
    assert_eq!(names.by_ip(address, at("09:00:00")), Some("WS02"));
    assert_eq!(names.by_ip(address, at("11:45:00")), Some("WS01"));
    assert_eq!(names.by_ip(address, at("13:00:00")), Some("WS02"));
    assert_eq!(
        names.resolve("10.0.0.5", &TimeRange::default()),
        ["WS01", "WS02"]
    );
    assert_eq!(
        names.resolve("10.0.0.5", &window("11:10:00", "11:50:00")),
        ["WS01"]
    );
}

#[test]
fn forwarded_events_are_reported_not_read() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "Security.evtx",
        &[rec("Security", 4624, 1, "10:00:00")],
    );
    let other = Rec {
        computer: "FS02.corp.test",
        ..rec("Security", 4624, 1, "11:00:00")
    };
    write(dir.path(), "forwardedevents.evtx", &[other]);
    let host = only(read(&[&dir]));
    assert_eq!(host.name, "WS01");
    assert_eq!(host.computers, ["WS01.corp.test"]);
    assert_eq!(host.events.len(), 1);
    assert_eq!(channels(&host), ["ForwardedEvents", "Security"]);
    assert_eq!(
        host.coverage[0].error.as_deref(),
        Some("forwarded events from other computers are not read")
    );
}

#[test]
fn an_empty_forwarded_events_log_is_not_listed() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "ForwardedEvents.evtx", &[]);
    assert!(only(read(&[&dir])).coverage.is_empty());
}

#[test]
fn a_dirty_system_hive_is_reported() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("config")).unwrap();
    let hive = RegfBuilder::new().sequence(2, 1).build();
    std::fs::write(dir.path().join("config/SYSTEM"), hive).unwrap();
    let host = only(read(&[&dir]));
    let of = |channel| {
        let mut files = host.coverage.iter().filter(|c| c.channel == channel);
        files.next().unwrap().error.as_deref().unwrap()
    };
    // That it is dirty is no failure; that it holds nothing is one.
    assert!(of("notes").contains("out of date"), "{}", of("notes"));
    assert_eq!(of("SYSTEM hive"), r"no Select\Current value");
}

#[cfg(unix)]
#[test]
fn a_transaction_log_that_cannot_be_read_is_a_failure() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("config")).unwrap();
    let log = dir.path().join("config/SYSTEM.LOG1");
    std::fs::write(&log, "x").unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o0)).unwrap();
    let hive = RegfBuilder::new().build();
    std::fs::write(dir.path().join("config/SYSTEM"), hive).unwrap();
    let host = only(read(&[&dir]));
    let hive = host.coverage.iter().find(|c| c.channel == "SYSTEM hive");
    let error = hive.unwrap().error.as_deref().unwrap();
    assert!(error.contains("SYSTEM.LOG1"), "{error}");
}

fn computers(dir: &TempDir) -> Vec<(String, String)> {
    let found = root(dir).computers(2);
    assert!(found.several.is_empty() || found.assumed.is_empty());
    let found = found.several.into_iter();
    let found = found.map(|(folder, name)| {
        let folder = folder.to_str().unwrap().replace('\\', "/");
        (folder, name.unwrap_or_default())
    });
    found.collect()
}

fn log_in(dir: &TempDir, folder: &str, computer: &str) {
    let folder = dir.path().join(folder);
    std::fs::create_dir_all(&folder).unwrap();
    let mut event = rec("Security", 4624, 1, "10:00:00");
    event.computer = computer;
    write(&folder, "Security.evtx", &[event]);
}

const LOGS: &str = "Windows/System32/winevt/Logs";

#[test]
fn folders_with_logs_of_several_computers_are_named_with_them() {
    let dir = TempDir::new().unwrap();
    log_in(&dir, &format!("case/a/C/{LOGS}"), "WS01.corp.test");
    log_in(&dir, "case/a/D/kept", "WS01.corp.test");
    log_in(&dir, "case/b", "FS02.corp.test");
    let of = |folder: &str, name: &str| (folder.to_owned(), name.to_owned());
    assert_eq!(
        computers(&dir),
        [of("case/a", "WS01"), of("case/b", "FS02")]
    );
    // The same name in two domains is two computers.
    log_in(&dir, "case/b", "WS01.lab.test");
    assert_eq!(
        computers(&dir),
        [
            of("case/a", "WS01.corp.test"),
            of("case/b", "WS01.lab.test")
        ]
    );
}

#[test]
fn folders_of_one_computer_and_one_tree_of_two_are_no_mixture() {
    let dir = TempDir::new().unwrap();
    log_in(&dir, &format!("C/{LOGS}"), "WS01.corp.test");
    log_in(&dir, &format!("shadow1/{LOGS}"), "WS01");
    assert_eq!(computers(&dir), []);
    // Within one tree: an old name, or a log somebody kept there.
    log_in(&dir, &format!("C/Windows.old/{LOGS}"), "OLD01");
    log_in(&dir, "C/Users/bob/kept", "FS02.corp.test");
    assert_eq!(computers(&dir), []);
}

fn empty_in(dir: &TempDir, file: &str) {
    let file = dir.path().join(file);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, "damaged").unwrap();
}

/// The folders taken for the same computer's as the rest.
fn assumed(dir: &TempDir) -> Vec<String> {
    assert_eq!(computers(dir), []);
    let found = root(dir).computers(2).assumed.into_iter();
    let found = found.map(|folder| folder.to_str().unwrap().replace('\\', "/"));
    found.collect()
}

#[test]
fn files_that_give_no_name_are_of_the_host_whose_data_was_sorted() {
    let dir = TempDir::new().unwrap();
    log_in(&dir, "Logs", "WS01.corp.test");
    assert_eq!(assumed(&dir), [""; 0]);
    empty_in(&dir, "Prefetch/A.EXE-1.pf");
    empty_in(&dir, "Registry/config/SYSTEM");
    // Not read, so not a host's.
    empty_in(&dir, "other/ForwardedEvents.evtx");
    empty_in(&dir, "other/notes.txt");
    assert_eq!(assumed(&dir), ["Prefetch", "Registry/config"]);
    // Another folder with logs of no name can be another's.
    empty_in(&dir, "more/Security.evtx");
    let of = |folder: &str, name: &str| (folder.to_owned(), name.to_owned());
    let found = computers(&dir);
    assert!(found.contains(&of("Logs", "WS01")), "{found:?}");
    assert!(found.contains(&of("more", "")), "{found:?}");
}

#[test]
fn a_windows_folder_that_gives_no_name_is_a_computer_of_its_own() {
    let of = |folder: &str, name: &str| (folder.to_owned(), name.to_owned());
    for file in [
        "b/C/Windows/Prefetch/A.EXE-1.pf",
        "b/C/WINDOWS/system32/config/SYSTEM",
        "b/C/Windows/System32/winevt/Logs/Security.evtx",
    ] {
        let dir = TempDir::new().unwrap();
        log_in(&dir, &format!("a/C/{LOGS}"), "WS01.corp.test");
        empty_in(&dir, file);
        assert_eq!(computers(&dir), [of("a", "WS01"), of("b", "")], "{file}");
        // Two without any name are two, as well.
        std::fs::remove_dir_all(dir.path().join("a")).unwrap();
        empty_in(&dir, "a/D/Windows/Prefetch/A.EXE-1.pf");
        assert_eq!(computers(&dir), [of("a", ""), of("b", "")], "{file}");
    }
    // What lies within the one tree is part of it.
    let dir = TempDir::new().unwrap();
    log_in(&dir, &format!("C/{LOGS}"), "WS01.corp.test");
    empty_in(&dir, "C/Windows/Prefetch/A.EXE-1.pf");
    empty_in(&dir, "C/Users/bob/kept.evtx");
    assert_eq!(assumed(&dir), [""; 0]);
}

/// A shadow copy is the same computer's as the drive beside it.
#[test]
fn a_shadow_copy_without_a_name_belongs_to_the_one_tree_beside_it() {
    let of = |folder: &str, name: &str| (folder.to_owned(), name.to_owned());
    for copy in ["VSS1/C", "vss_2", "a/HarddiskVolumeShadowCopy3"] {
        for file in [
            "Windows/Prefetch/A.EXE-1.pf",
            &format!("{LOGS}/Security.evtx"),
        ] {
            let dir = TempDir::new().unwrap();
            let beside = if copy.starts_with('a') { "a/C" } else { "C" };
            log_in(&dir, &format!("{beside}/{LOGS}"), "WS01.corp.test");
            empty_in(&dir, &format!("{copy}/{file}"));
            assert_eq!(assumed(&dir), [copy], "{file}");
            // Whose of the two it is, nobody can tell.
            log_in(&dir, &format!("x/{LOGS}"), "FS02.corp.test");
            assert!(!computers(&dir).is_empty());
        }
    }
    // Beside no tree with a name, it is one of its own.
    let dir = TempDir::new().unwrap();
    log_in(&dir, &format!("a/C/{LOGS}"), "WS01.corp.test");
    empty_in(&dir, "b/VSS1/Windows/Prefetch/A.EXE-1.pf");
    assert_eq!(computers(&dir), [of("a", "WS01"), of("b", "")]);
    // VSSX is a name like any other.
    empty_in(&dir, "a/VSSADMIN/Windows/Prefetch/A.EXE-1.pf");
    assert!(computers(&dir).contains(&of("a/VSSADMIN", "")));
}

#[test]
fn a_shadow_copy_with_an_earlier_name_is_the_same_host_if_the_tree_knows_it() {
    let dir = TempDir::new().unwrap();
    log_in(&dir, &format!("C/{LOGS}"), "WS01.corp.test");
    log_in(&dir, &format!("VSS1/C/{LOGS}"), "OLD01");
    assert_eq!(computers(&dir).len(), 2);
    let mut events = [
        rec("Security", 4624, 1, "09:00:00"),
        rec("Security", 4624, 2, "10:00:00"),
    ];
    events[0].computer = "OLD01";
    events[1].computer = "WS01.corp.test";
    write(&dir.path().join("C").join(LOGS), "Security.evtx", &events);
    assert_eq!(assumed(&dir), [""; 0]);
    // The tree of another host does not know it.
    log_in(&dir, &format!("VSS1/C/{LOGS}"), "FS02.corp.test");
    assert_eq!(computers(&dir).len(), 2);
}

/// A short name is no bridge between two domains.
#[test]
fn a_short_name_does_not_join_the_hosts_of_two_domains() {
    let dir = TempDir::new().unwrap();
    log_in(&dir, "a", "WS01");
    log_in(&dir, "b", "WS01.corp.test");
    log_in(&dir, "c", "WS01.lab.test");
    assert!(!computers(&dir).is_empty());
}

#[test]
fn a_hive_under_windows_old_is_not_the_live_one() {
    let dir = TempDir::new().unwrap();
    for old in ["Windows.old", "windows.old.000"] {
        let config = dir.path().join(old).join("Windows/System32/config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("SYSTEM"), b"not a hive").unwrap();
    }
    assert!(only(read(&[&dir])).coverage.is_empty());
}

/// Hosts from the DC's records and one capture per computer name.
fn with_leads(dc: &TempDir, computers: &[&str]) -> Vec<Host> {
    let leads: Vec<TempDir> = computers
        .iter()
        .map(|&computer| {
            let dir = TempDir::new().unwrap();
            let record = Rec {
                computer,
                ..rec("Security", 4624, 1, "10:00:00")
            };
            write(dir.path(), "Security.evtx", &[record]);
            dir
        })
        .collect();
    let dirs: Vec<&TempDir> = std::iter::once(dc).chain(&leads).collect();
    read(&dirs)
}

#[test]
fn a_long_name_answers_to_its_15_character_account() {
    let dc = ticket(1, "10:00:00", "LAPTOP-ENGINEER$", "10.0.0.5");
    let mut hosts = with_leads(&dc, &["LAPTOP-ENGINEERING-07.corp.test"]);
    hosts
        .iter_mut()
        .find(|h| h.name.starts_with("LAPTOP"))
        .unwrap()
        .addresses
        .push(Address {
            ip: ip("10.0.0.5"),
            first: None,
            last: None,
        });
    let names = Directory::build(&hosts);
    assert_eq!(names.known(), ["DC01", "LAPTOP-ENGINEERING-07"]);
    assert!(names.conflicts().is_empty());
    assert_eq!(
        names.resolve("laptop-engineer", &TimeRange::default()),
        ["LAPTOP-ENGINEERING-07"]
    );
}

#[test]
fn a_truncation_two_hosts_share_is_neither_ones_alias() {
    let dc = ticket(1, "10:00:00", "LAPTOP-ENGINEER$", "10.0.0.5");
    let hosts = with_leads(&dc, &["LAPTOP-ENGINEERING-07", "LAPTOP-ENGINEERING-08"]);
    let names = Directory::build(&hosts);
    assert_eq!(
        names.by_ip(ip("10.0.0.5"), at("10:00:00")),
        Some("LAPTOP-ENGINEER")
    );
    // A query can mean any of them.
    assert_eq!(
        names.resolve("LAPTOP-ENGINEER", &TimeRange::default()),
        [
            "LAPTOP-ENGINEER",
            "LAPTOP-ENGINEERING-07",
            "LAPTOP-ENGINEERING-08"
        ]
    );
}

/// LAPTOP-ENGINEERING-07 of corp.test, and a DC's ticket for the 15
/// character account of `realm` from 10.0.0.5, with `workstation` if given.
fn long_name_beside(realm: &str, workstation: Option<&str>) -> Directory {
    let account = format!("LAPTOP-ENGINEER$@{realm}");
    let dc = ticket(1, "10:00:00", &account, "10.0.0.5");
    if let Some(name) = workstation {
        write(
            dc.path(),
            "other.evtx",
            &[Rec {
                computer: DC,
                data: &[("Workstation", name)],
                ..rec("Security", 4776, 9, "09:00:00")
            }],
        );
    }
    let hosts = with_leads(&dc, &["LAPTOP-ENGINEERING-07.corp.test"]);
    Directory::build(&hosts)
}

#[test]
fn a_truncation_another_domain_uses_is_not_an_alias() {
    for names in [
        long_name_beside("OTHER.TEST", Some("laptop-engineer.other.test")),
        long_name_beside("OTHER.TEST", None),
    ] {
        let holder = names.by_ip(ip("10.0.0.5"), at("10:00:00")).unwrap();
        assert!(
            holder.eq_ignore_ascii_case("LAPTOP-ENGINEER")
                || holder.eq_ignore_ascii_case("laptop-engineer.other.test"),
            "{holder}"
        );
    }
}

#[test]
fn a_long_names_own_domain_account_is_still_it() {
    let names = long_name_beside("CORP.TEST", Some("laptop-engineer.other.test"));
    assert_eq!(
        names.by_ip(ip("10.0.0.5"), at("10:00:00")),
        Some("LAPTOP-ENGINEERING-07")
    );
}

#[test]
fn a_hive_name_another_domain_uses_is_not_an_alias() {
    let dc = ticket(1, "10:00:00", "KIOSK$@OTHER.TEST", "10.0.0.5");
    let mut hosts = with_leads(&dc, &["WS01.corp.test"]);
    for host in &mut hosts {
        if host.name.eq_ignore_ascii_case("WS01") {
            host.hive_name = Some("KIOSK".to_owned());
        }
    }
    let names = Directory::build(&hosts);
    assert_eq!(names.by_ip(ip("10.0.0.5"), at("10:00:00")), Some("KIOSK"));
}

#[test]
fn a_corrupt_forwarded_log_keeps_its_skipped_counts() {
    let dir = TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("ForwardedEvents.evtx"),
        triage_testkit::hostile::huge_substitution_count(),
    )
    .unwrap();
    let host = only(read(&[&dir]));
    assert!(host.coverage[0].skipped.records_skipped > 0);
}

/// The DC's 4776 records naming these workstations.
fn workstations(list: &[&str]) -> Directory {
    let data: Vec<[(&str, &str); 1]> = list.iter().map(|&w| [("Workstation", w)]).collect();
    let records: Vec<Rec> = (1..)
        .zip(&data)
        .map(|(record_id, data)| Rec {
            computer: DC,
            data,
            ..rec("Security", 4776, record_id, "10:00:00")
        })
        .collect();
    let dir = TempDir::new().unwrap();
    write(dir.path(), "Security.evtx", &records);
    directory(&[&dir])
}

#[test]
fn a_short_name_and_its_fqdn_are_one_uncollected_host() {
    let names = workstations(&["FS02", "fs02.corp.test"]);
    assert_eq!(names.known(), ["DC01", "FS02"]);
    let all = TimeRange::default();
    assert_eq!(names.resolve("fs02.corp.test", &all), ["FS02"]);
}

#[test]
fn two_domains_keep_their_hosts_apart() {
    let names = workstations(&["FS02.a.test", "FS02.b.test"]);
    let all = TimeRange::default();
    assert_eq!(names.resolve("fs02.a.test", &all), ["FS02.a.test"]);
    assert_eq!(names.resolve("fs02.b.test", &all), ["FS02.b.test"]);
}

#[test]
fn a_damaged_forwarded_log_says_what_was_wrong_with_it() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("ForwardedEvents.evtx"), b"not a log").unwrap();
    let host = only(read(&[&dir]));
    let error = host.coverage[0].error.as_deref().unwrap();
    assert!(error.starts_with("forwarded events"), "{error}");
    assert!(error.contains("EVTX parse error"), "{error}");
}

#[test]
fn loopback_and_link_local_addresses_identify_no_host() {
    let dc = tickets(&[
        (1, "10:00:00", "DC01$", "::1"),
        (2, "10:00:00", "DC01$", "127.0.0.1"),
        (3, "10:00:00", "DC01$", "fe80::1%4"),
        (4, "10:00:00", "DC01$", "::ffff:169.254.1.1"),
        (5, "10:00:00", "DC01$", "-"),
    ]);
    let names = directory(&[&dc]);
    for address in ["::1", "127.0.0.1", "fe80::1", "169.254.1.1"] {
        assert_eq!(names.by_ip(ip(address), at("10:00:00")), None, "{address}");
    }
}

#[test]
fn dc_records_name_hosts_that_were_not_collected() {
    let dir = TempDir::new().unwrap();
    let workstation = [("Workstation", "\\\\KIOSK7")];
    let service = [("TargetUserName", "u@CORP.TEST"), ("ServiceName", "FS02$")];
    write(
        dir.path(),
        "Security.evtx",
        &[
            Rec {
                computer: DC,
                data: &workstation,
                ..rec("Security", 4776, 1, "10:00:00")
            },
            Rec {
                computer: DC,
                data: &service,
                ..rec("Security", 4769, 2, "10:00:00")
            },
        ],
    );
    let names = directory(&[&dir]);
    let all = TimeRange::default();
    assert_eq!(names.resolve("kiosk7", &all), ["KIOSK7"]);
    assert_eq!(names.resolve("fs02.corp.test", &all), ["FS02"]);
    assert_eq!(names.known(), ["DC01", "FS02", "KIOSK7"]);
}

#[test]
fn a_hive_of_the_live_system_gives_addresses_on_real_captures() {
    const SWEEP: &[&str] = &["STDC1", "STCL1"];
    if triage_testkit::skip_if_missing(&captures::root(), "captures") {
        return;
    }
    for host in SWEEP {
        if !captures::in_sweep(host, SWEEP) {
            continue;
        }
        let capture = captures::find(host).expect("a swept capture is present");
        let read = only(read_hosts(
            &[CaptureRoot {
                label: (*host).into(),
                root: capture.path.join("uploads"),
            }],
            4,
        ));
        assert!(read.name.eq_ignore_ascii_case(host), "{}", read.name);
        assert!(!read.addresses.is_empty());
        assert!(!read.events.is_empty());
        assert!(read.coverage.iter().all(|c| c.error.is_none()));
        assert!(channels(&read).contains(&"SYSTEM hive"));
    }
}

/// Windows names a full log so when it starts a new one.
#[test]
fn an_archived_log_that_cannot_be_read_is_of_the_channel_in_its_name() {
    for (name, channel) in [
        ("Archive-Security-2026-03-11-10-00-00-123.evtx", "Security"),
        ("Archive-Security.evtx", "Security"),
        ("Archive-.evtx", "Archive-"),
    ] {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(name), "no log").unwrap();
        let host = only(read(&[&dir]));
        assert_eq!(channels(&host), [channel], "{name}");
        assert!(host.coverage[0].error.is_some());
    }
}
