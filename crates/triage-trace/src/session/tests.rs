use super::*;
use crate::testing::ev;
use crate::{Address, BootMap, RawEvent};
use triage_core::timestamp::parse_rfc3339_utc;
use triage_testkit::boundary::assert_total;

mod returns;
mod sshd;
mod sshd_worlds;

const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
const RCM: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational";
const WINRM: &str = "Microsoft-Windows-WinRM/Operational";
const SSH: &str = "OpenSSH/Operational";

const DWM_SID: (&str, &str) = ("TargetUserSid", "S-1-5-90-0-1");

fn time(clock: &str) -> DateTime<Utc> {
    parse_rfc3339_utc(&format!("2026-03-11T{clock}Z")).unwrap()
}

fn event(channel: &str, id: u32, clock: &str, fields: &[(&str, &str)]) -> RawEvent {
    ev(channel, id, &format!("2026-03-11T{clock}Z"), fields)
}

/// A Security record of `CORP\bob`, unless `fields` name another.
fn bob(id: u32, clock: &str, logon: &str, fields: &[(&str, &str)]) -> RawEvent {
    let mut all = fields.to_vec();
    all.extend([("TargetUserName", "bob"), ("TargetDomainName", "CORP")]);
    all.push(("TargetLogonId", logon));
    // The first value of a name is kept.
    let mut seen = std::collections::HashSet::new();
    all.retain(|(name, _)| seen.insert(*name));
    event("Security", id, clock, &all)
}

fn logon(clock: &str, id: &str, kind: &str, ip: &str) -> RawEvent {
    bob(4624, clock, id, &[("LogonType", kind), ("IpAddress", ip)])
}

fn privileges(clock: &str, id: &str) -> RawEvent {
    let fields = [("SubjectLogonId", id), ("SubjectUserName", "bob")];
    event("Security", 4672, clock, &fields)
}

fn lsm(id: u32, clock: &str, address: &str) -> RawEvent {
    let fields = [("User", r"CORP\Bob"), ("Address", address)];
    event(LSM, id, clock, &fields)
}

fn ssh(clock: &str, payload: &str) -> RawEvent {
    event(SSH, 4, clock, &[("process", "sshd"), ("payload", payload)])
}

fn boot(clock: &str) -> RawEvent {
    event("System", 12, clock, &[])
}

/// WS01.corp.test at 10.0.0.1, its System log intact from 00:00 to 23:00.
/// Records are numbered in time order.
fn host(events: Vec<RawEvent>) -> Host {
    host_covering(events, "00:00:00")
}

fn host_covering(mut events: Vec<RawEvent>, system_from: &str) -> Host {
    events.sort_by_key(|e| e.time);
    for (number, event) in (1..).zip(&mut events) {
        event.record_id = number;
    }
    Host {
        name: "WS01".into(),
        fqdn: "WS01.corp.test".into(),
        computers: vec!["OLDNAME".into(), "WS01".into(), "WS01.corp.test".into()],
        former: std::collections::BTreeMap::new(),
        hive_name: Some("WS01".into()),
        addresses: vec![Address {
            ip: ip("10.0.0.1"),
            first: None,
            last: Some(time("20:00:00")),
        }],
        boots: BootMap::with_system_spans(&events, &[(time(system_from), time("23:00:00"))]),
        events,
        coverage: Vec::new(),
        prefetch: Vec::new(),
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn run(events: Vec<RawEvent>) -> Vec<Session> {
    sessions(&host(events))
}

fn only(events: Vec<RawEvent>) -> Session {
    let mut all = run(events);
    assert_eq!(all.len(), 1, "{all:#?}");
    all.remove(0)
}

fn methods(s: &Session) -> Vec<Method> {
    s.methods.iter().copied().collect()
}

fn records(s: &Session) -> Vec<u64> {
    s.sources.iter().filter_map(|s| s.record_id).collect()
}

// Starts and ends

#[test]
fn a_logoff_ends_its_logon() {
    let s = only(vec![
        logon("10:00:00", "0x5A1F2", "3", "10.0.0.9"),
        bob(4634, "10:05:00", "0x5a1f2", &[]),
    ]);
    assert_eq!((s.start, s.end), (time("10:00:00"), Some(time("10:05:00"))));
    assert!(s.end_certain);
    assert_eq!(s.key.unwrap().logon, LogonId(0x5a1f2));
    assert_eq!((s.host.as_str(), s.account.as_str()), ("WS01", r"CORP\bob"));
    assert_eq!(s.from_ip, Some(ip("10.0.0.9")));
    assert!(s.is_remote());
    assert_eq!(records(&s), [1, 2]);
}

#[test]
fn an_id_reused_after_a_boot_is_another_session() {
    let all = run(vec![
        logon("10:00:00", "0x5a1f2", "2", "-"),
        boot("11:00:00"),
        logon("12:00:00", "0x5a1f2", "2", "-"),
        bob(4634, "12:30:00", "0x5a1f2", &[]),
    ]);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].key.unwrap().boot + 1, all[1].key.unwrap().boot);
    // No logoff: it ended when, or before, the machine restarted.
    assert_eq!(
        (all[0].end, all[0].end_certain),
        (Some(time("11:00:00")), false)
    );
    assert_eq!(
        (all[1].end, all[1].end_certain),
        (Some(time("12:30:00")), true)
    );
}

#[test]
fn a_logoff_after_a_boot_does_not_end_an_earlier_logon() {
    let s = only(vec![
        logon("10:00:00", "0x5a1f2", "2", "-"),
        boot("11:00:00"),
        bob(4634, "12:00:00", "0x5a1f2", &[]),
    ]);
    assert_eq!(s.end, Some(time("11:00:00")));
}

#[test]
fn with_no_logoff_or_later_boot_there_is_no_end() {
    let s = only(vec![
        boot("09:00:00"),
        logon("10:00:00", "0x5a1f2", "2", "-"),
    ]);
    assert_eq!((s.end, s.end_certain), (None, false));
}

#[test]
fn a_logoff_between_two_logons_of_one_id_makes_two_sessions() {
    let all = run(vec![
        logon("10:00:00", "0x5a1f2", "3", "10.0.0.9"),
        bob(4634, "10:01:00", "0x5a1f2", &[]),
        logon("10:02:00", "0x5a1f2", "3", "10.0.0.9"),
    ]);
    assert_eq!(all.len(), 2);
}

#[test]
fn a_second_logon_record_of_an_open_id_is_the_same_session() {
    let s = only(vec![
        logon("10:00:00", "0x5a1f2", "3", "-"),
        logon("10:00:01", "0x5a1f2", "3", "10.0.0.9"),
    ]);
    assert_eq!(records(&s), [1, 2]);
    assert_eq!(s.start, time("10:00:00"));
    assert_eq!(s.from_ip, Some(ip("10.0.0.9")));
}

#[test]
fn a_user_logoff_is_followed_by_the_real_one() {
    let s = only(vec![
        logon("10:00:00", "0x5a1f2", "2", "-"),
        bob(4647, "10:05:00", "0x5a1f2", &[]),
        bob(4634, "10:05:09", "0x5a1f2", &[]),
    ]);
    assert_eq!((s.end, s.end_certain), (Some(time("10:05:09")), true));
}

#[test]
fn lost_system_records_make_an_end_uncertain() {
    let events = |user| {
        let other = [("TargetUserName", user)];
        vec![
            logon("10:00:00", "0x5a1f2", "3", "10.0.0.9"),
            bob(4634, "12:00:00", "0x5a1f2", &other),
        ]
    };
    let end = |user| {
        let all = sessions(&host_covering(events(user), "11:00:00"));
        (all[0].end, all[0].end_certain)
    };
    assert_eq!(end("BOB"), (Some(time("12:00:00")), false));
    // Another account's logoff belongs to a boot whose records are lost.
    assert_eq!(end("eve"), (None, false));
}

#[test]
fn a_second_logon_record_across_lost_system_records_is_another_session() {
    // The boot the first belongs to may have ended in the lost records.
    for (user, ip) in [
        ("eve", "10.0.0.9"),
        ("bob", "10.0.0.8"),
        ("bob", "10.0.0.9"),
    ] {
        let again = [
            ("TargetUserName", user),
            ("LogonType", "3"),
            ("IpAddress", ip),
        ];
        let events = vec![
            logon("10:00:00", "0x5a1f2", "3", "10.0.0.9"),
            bob(4624, "12:00:00", "0x5a1f2", &again),
        ];
        let all = sessions(&host_covering(events, "11:00:00"));
        assert_eq!(all.len(), 2, "{user} {ip}");
    }
}

#[test]
fn recovered_records_are_marked_and_their_ends_are_uncertain() {
    let mut start = logon("10:00:00", "0x5a1f2", "3", "10.0.0.9");
    start.recovered = true;
    let mut end = bob(4634, "10:05:00", "0x5a1f2", &[]);
    let s = only(vec![start, end.clone()]);
    assert!(s.recovered && s.end_certain);

    end.recovered = true;
    let live = logon("10:00:00", "0x5a1f2", "3", "10.0.0.9");
    let s = only(vec![live.clone(), end.clone()]);
    assert!(!s.recovered);
    assert_eq!((s.end, s.end_certain), (Some(time("10:05:00")), false));

    // A live logoff outweighs a recovered one, before or after it.
    for clock in ["10:04:00", "10:06:00"] {
        let certain = bob(4634, clock, "0x5a1f2", &[]);
        let s = only(vec![live.clone(), end.clone(), certain]);
        assert_eq!((s.end, s.end_certain), (Some(time(clock)), true));
    }
}

#[test]
fn records_without_their_logon_make_no_session() {
    let all = run(vec![
        privileges("10:00:00", "0x5a1f2"),
        bob(4634, "10:01:00", "0x5a1f2", &[]),
        bob(4647, "10:02:00", "0x5a1f3", &[]),
        bob(4648, "10:03:00", "0x5a1f4", &[]),
        bob(4776, "10:04:00", "0x5a1f5", &[]),
    ]);
    assert!(all.is_empty(), "{all:#?}");
}

#[test]
fn a_built_in_id_is_one_session_a_boot() {
    let system = |clock| {
        let fields = [("TargetUserName", "SYSTEM"), ("LogonType", "5")];
        bob(4624, clock, "0x3E7", &fields)
    };
    let all = run(vec![
        system("08:00:00"),
        privileges("08:00:00", "0x3e7"),
        system("08:01:00"),
        bob(4634, "08:02:00", "0x3e7", &[]),
        system("08:03:00"),
        boot("09:00:00"),
        system("10:00:00"),
        system("11:00:00"),
    ]);
    assert_eq!(all.len(), 2);
    assert_eq!((records(&all[0]), records(&all[1])), (vec![1], vec![7]));
    assert_eq!(
        (all[0].end, all[0].end_certain),
        (Some(time("09:00:00")), false)
    );
    assert!(all[0].elevated);
    assert_eq!(all[1].end, None);
}

#[test]
fn logons_with_no_usable_id_stay_apart() {
    for id in ["", "-", "0x0", "junk"] {
        let all = run(vec![
            logon("10:00:00", id, "3", "10.0.0.9"),
            logon("10:00:01", id, "3", "10.0.0.9"),
            bob(4634, "10:00:02", id, &[]),
        ]);
        assert_eq!(all.len(), 2, "{id:?}");
        assert!(all.iter().all(|s| s.key.is_none() && s.end.is_none()));
    }
}

// What a logon record says

#[test]
fn special_privileges_elevate_whether_written_before_or_after() {
    // Windows writes 4672 just before the 4624 it belongs to.
    for clock in ["09:59:59", "10:00:00", "10:00:01"] {
        let s = only(vec![
            privileges(clock, "0x5A1F2"),
            logon("10:00:00", "0x5a1f2", "3", "10.0.0.9"),
        ]);
        assert!(s.elevated, "{clock}");
        assert_eq!(s.sources.len(), 2);
    }
    let all = run(vec![
        logon("10:00:00", "0x5a1f2", "3", "10.0.0.9"),
        bob(4634, "10:01:00", "0x5a1f2", &[]),
        privileges("10:02:00", "0x5a1f2"),
        logon("10:02:00", "0x5a1f2", "3", "10.0.0.9"),
        privileges("10:03:00", "0x5a1f3"),
    ]);
    let elevated: Vec<_> = all.iter().map(|s| s.elevated).collect();
    assert_eq!(elevated, [false, true]);
}

#[test]
fn the_halves_of_an_elevated_logon_name_each_other() {
    let half = |clock, id, other| {
        let fields = [("LogonType", "2"), ("TargetLinkedLogonId", other)];
        bob(4624, clock, id, &fields)
    };
    let all = run(vec![
        half("10:00:00", "0xa1", "0xB2"),
        half("10:00:01", "0xb2", "0xA1"),
        half("10:00:02", "0xc3", "0x0"),
    ]);
    let ids: Vec<_> = all
        .iter()
        .map(|s| (s.key.unwrap().logon, s.linked))
        .collect();
    let (a, b, c) = (LogonId(0xa1), LogonId(0xb2), LogonId(0xc3));
    assert_eq!(ids, [(a, Some(b)), (b, Some(a)), (c, None)]);
}

#[test]
fn a_failed_logon_has_no_key_and_no_end() {
    let failure = |clock| {
        let fields = [
            ("LogonType", "3"),
            ("IpAddress", "10.0.0.9"),
            ("TargetUserSid", "S-1-0-0"),
        ];
        bob(4625, clock, "0x5a1f2", &fields)
    };
    let all = run(vec![
        failure("10:00:00"),
        failure("10:00:00.5"),
        boot("11:00:00"),
    ]);
    assert_eq!(all.len(), 2);
    for s in &all {
        assert!(s.failed && s.is_remote() && !s.end_certain);
        assert_eq!((s.key, s.end, s.sid.as_str()), (None, None, ""));
        assert_eq!(methods(s), [Method::Network]);
    }
}

#[test]
fn logon_guids_have_one_form_and_zero_is_none() {
    let guid = |text| {
        let fields = [("LogonGuid", text)];
        only(vec![bob(4624, "10:00:00", "0x1", &fields)]).logon_guid
    };
    let form = "37b0cc2b-9596-742e-4f0c-f1ab13802bef";
    assert_eq!(guid(form).as_deref(), Some(form));
    let braced = "{37B0CC2B-9596-742E-4F0C-F1AB13802BEF}";
    assert_eq!(guid(braced).as_deref(), Some(form));
    for none in [
        "",
        "-",
        "{00000000-0000-0000-0000-000000000000}",
        "00000000-0000-0000-0000-000000000000",
        "37b0cc2b9596742e4f0cf1ab13802bef----",
        "37b0cc2b",
    ] {
        assert_eq!(guid(none), None, "{none:?}");
    }
}

#[test]
fn an_address_is_read_whatever_its_form() {
    for (text, expected) in [
        ("10.0.0.9", Some("10.0.0.9")),
        ("::ffff:10.0.0.9", Some("10.0.0.9")),
        ("10.0.0.9:3389", Some("10.0.0.9")),
        ("[2001:db8::9]:3389", Some("2001:db8::9")),
        ("[2001:db8::9]", Some("2001:db8::9")),
        ("fe80::9%4", Some("fe80::9")),
        ("[fe80::9%4]:22", Some("fe80::9")),
        (" ::1 ", Some("::1")),
        ("LOCAL", None),
        ("-", None),
        ("", None),
        ("0.0.0.0", None),
        ("::", None),
        ("10.0.0.999", None),
    ] {
        let s = only(vec![logon("10:00:00", "0x1", "3", text)]);
        assert_eq!(s.from_ip, expected.map(ip), "{text:?}");
    }
}

#[test]
fn a_session_with_every_field_missing_is_kept() {
    let s = only(vec![event("Security", 4624, "10:00:00", &[])]);
    assert_eq!((s.account.as_str(), s.sid.as_str()), ("", ""));
    assert_eq!((s.logon_type, s.key, s.from_ip), (None, None, None));
    assert_eq!(methods(&s), [Method::Other]);
    assert!(!s.is_remote());
}

#[test]
fn an_id_names_the_record_and_not_the_order_or_the_folder() {
    let mut a = logon("10:00:00", "0x1", "3", "10.0.0.9");
    let b = logon("11:00:00", "0x2", "3", "10.0.0.9");
    let mut both = host(vec![a.clone(), b]);
    let before = sessions(&both);
    assert_ne!(before[0].id, before[1].id);
    a.file = "/elsewhere/Security.evtx".into();
    both.events[0] = a;
    both.name = "label".into();
    assert_eq!(sessions(&both)[0].id, before[0].id);
}

// Where from, and how

#[test]
fn an_unproven_method_follows_the_logon_type() {
    use Method::*;
    for (kind, ip, method, remote) in [
        ("3", "10.0.0.9", Network, true),
        ("8", "10.0.0.9", Network, true),
        ("3", "::1", Other, false),
        ("3", "10.0.0.1", Other, false),
        ("8", "-", Other, false),
        ("2", "-", Console, false),
        ("2", "127.0.0.1", Console, false),
        ("7", "-", Console, false),
        ("11", "-", Console, false),
        ("7", "10.0.0.9", Other, true),
        ("5", "-", Service, false),
        ("4", "-", Other, false),
        ("9", "::1", Other, false),
        ("0", "-", Other, false),
        ("junk", "-", Other, false),
        ("10", "10.0.0.9", Rdp, true),
        // Windows writes this address for some Remote Desktop logons.
        ("10", "0.0.0.0", Rdp, true),
        // A tunnel ends on the host itself.
        ("10", "127.0.0.1", Rdp, true),
    ] {
        let s = only(vec![logon("10:00:00", "0x1", kind, ip)]);
        assert_eq!(
            (methods(&s), s.is_remote()),
            (vec![method], remote),
            "{kind} {ip}"
        );
    }
}

#[test]
fn a_network_logon_with_no_address_is_remote_unless_a_local_process_asked() {
    let with = |extra: &[(&str, &str)]| {
        let mut fields = vec![("LogonType", "3"), ("IpAddress", "-")];
        fields.extend(extra);
        let s = only(vec![bob(4624, "10:00:00", "0x1", &fields)]);
        (s.is_remote(), s.from_name)
    };
    // As Windows records a WinRM logon.
    assert_eq!(with(&[("SubjectLogonId", "0x0")]), (true, String::new()));
    assert_eq!(with(&[("SubjectLogonId", "0x3e7")]), (false, String::new()));
    let named = |name| with(&[("WorkstationName", name)]);
    assert_eq!(named("JUMP1"), (true, "JUMP1".to_owned()));
    // The client gives that name, so the host's own proves nothing.
    for own in ["ws01", r"\\WS01", "WS01.corp.test", "OLDNAME"] {
        assert_eq!(named(own), (true, String::new()), "{own}");
        let asked = [("WorkstationName", own), ("SubjectLogonId", "0x3e7")];
        assert_eq!(with(&asked), (false, String::new()), "{own}");
    }
}

#[test]
fn a_logon_that_sshd_asked_for_is_remote() {
    for kind in ["3", "8"] {
        let fields = [
            ("LogonType", kind),
            ("IpAddress", "-"),
            ("SubjectLogonId", "0x3e7"),
            ("ProcessName", r"C:\Windows\System32\OpenSSH\SSHD.exe"),
        ];
        let s = only(vec![bob(4624, "10:00:00", "0x1", &fields)]);
        assert!(s.is_remote());
        assert_eq!(methods(&s), [Method::Network]);
    }
}

#[test]
fn an_address_is_the_hosts_only_while_it_had_it() {
    let remote = |clock| only(vec![logon(clock, "0x1", "3", "10.0.0.1")]).is_remote();
    assert!(!remote("19:00:00"));
    assert!(remote("21:00:00"));
}

#[test]
fn a_named_method_replaces_the_general_one() {
    let mut s = only(vec![logon("10:00:00", "0x1", "3", "10.0.0.9")]);
    s.add_method(Method::Smb);
    s.add_method(Method::Wmi);
    assert_eq!(methods(&s), [Method::Wmi, Method::Smb]);
    let mut s = only(vec![logon("10:00:00", "0x1", "2", "-")]);
    s.add_method(Method::Wmi);
    assert_eq!(methods(&s), [Method::Wmi, Method::Console]);
}

#[test]
fn a_remote_desktop_connection_names_the_logons_it_made() {
    for (id, kind) in [(21, "3"), (21, "7"), (25, "7"), (25, "3")] {
        for clock in ["09:59:30", "10:00:30"] {
            // A network logon comes before the connection.
            if kind == "3" && clock < "10" {
                continue;
            }
            let s = only(vec![
                logon("10:00:00", "0x1", kind, "10.0.0.9"),
                lsm(id, clock, "10.0.0.9"),
            ]);
            assert_eq!(methods(&s), [Method::Rdp], "{id} {kind} {clock}");
            assert_eq!(s.sources.len(), 2);
        }
    }
    for local in ["LOCAL", ""] {
        // It is a desktop of its own, and not that client's.
        let all = run(vec![
            logon("10:00:00", "0x1", "3", "10.0.0.9"),
            lsm(21, "10:00:01", local),
        ]);
        let network = all.iter().find(|s| s.key.is_some()).unwrap();
        assert_eq!(methods(network), [Method::Network], "{local:?}");
        assert_eq!(all.len(), 2);
    }
}

#[test]
fn a_remote_desktop_connection_gives_its_address_to_both_halves() {
    let half = |id, other| {
        let fields = [
            ("LogonType", "10"),
            ("IpAddress", "0.0.0.0"),
            ("TargetLinkedLogonId", other),
        ];
        bob(4624, "10:00:00", id, &fields)
    };
    let all = run(vec![
        half("0xa1", "0xb2"),
        half("0xb2", "0xa1"),
        lsm(21, "10:00:01", "10.0.0.9"),
    ]);
    assert_eq!(all.len(), 2);
    for s in &all {
        assert_eq!(s.from_ip, Some(ip("10.0.0.9")));
    }
}

#[test]
fn a_remote_desktop_connection_leaves_other_logons_alone() {
    let from_elsewhere = logon("10:00:00", "0x1", "3", "10.0.0.8");
    let too_early = logon("09:59:29", "0x2", "3", "10.0.0.9");
    let service = logon("10:00:00", "0x3", "5", "-");
    let eve = [
        ("TargetUserName", "eve"),
        ("LogonType", "3"),
        ("IpAddress", "10.0.0.9"),
    ];
    // The local account of the same name.
    let local = [
        ("TargetDomainName", "WS01"),
        ("LogonType", "3"),
        ("IpAddress", "10.0.0.9"),
    ];
    let all = run(vec![
        from_elsewhere,
        too_early,
        service,
        bob(4624, "10:00:00", "0x4", &eve),
        bob(4624, "10:00:00", "0x5", &local),
        lsm(21, "10:00:00", "10.0.0.9"),
    ]);
    let rdp: Vec<_> = all
        .iter()
        .filter(|s| s.methods.contains(&Method::Rdp))
        .collect();
    assert_eq!(rdp.len(), 1);
    assert_eq!((all.len(), rdp[0].key), (6, None));
}

#[test]
fn a_remote_desktop_connection_picks_among_different_logons() {
    let start = |id, clock, kind, extra: (&'static str, &'static str)| {
        bob(4624, clock, id, &[("LogonType", kind), extra])
    };
    let rdp = |events| {
        let all = run(events);
        let named = all.iter().filter(|s| s.methods.contains(&Method::Rdp));
        named
            .map(|s| s.key.map(|key| key.logon.0))
            .collect::<Vec<_>>()
    };
    let connection = || lsm(21, "10:00:20", "10.0.0.9");
    // A process on the host asked for the second, so no client made it.
    assert_eq!(
        rdp(vec![
            start("0x1", "10:00:00", "3", ("IpAddress", "10.0.0.9")),
            start("0x2", "10:00:19", "3", ("SubjectLogonId", "0x3e7")),
            connection(),
        ]),
        [Some(1)]
    );
    assert_eq!(
        rdp(vec![
            start("0x2", "10:00:19", "3", ("SubjectLogonId", "0x3e7")),
            connection(),
        ]),
        [None]
    );
    // Many shares opened meanwhile do not hide the desktop logon.
    let mut events: Vec<_> = (0x10..0x100)
        .map(|n| logon("10:00:19", &format!("{n:#x}"), "3", "10.0.0.8"))
        .collect();
    events.push(start("0x1", "10:00:00", "10", ("IpAddress", "0.0.0.0")));
    events.push(connection());
    assert_eq!(rdp(events), [Some(1)]);
}

#[test]
fn a_reconnection_ends_what_was_connected_before() {
    let at = |clock| {
        let fields = [
            ("User", r"CORP\bob"),
            ("Address", "10.0.0.9"),
            ("SessionID", "2"),
        ];
        event(LSM, 25, clock, &fields)
    };
    let all = run(vec![at("10:00:00"), at("10:30:00")]);
    let ends: Vec<_> = all.iter().map(|s| (s.end, s.end_certain)).collect();
    assert_eq!(ends, [(Some(time("10:30:00")), false), (None, false)]);
}

#[test]
fn what_a_time_join_gave_is_marked() {
    let s = only(vec![
        logon("10:00:00", "0x1", "10", "0.0.0.0"),
        lsm(21, "10:00:01", "10.0.0.9"),
    ]);
    // The logon type says how; only the address rests on time.
    assert!(s.by_time.is_empty() && s.address_by_time);
    let s = only(vec![
        logon("10:00:00", "0x1", "7", "10.0.0.9"),
        lsm(21, "10:00:01", "10.0.0.9"),
    ]);
    assert_eq!(s.by_time.into_iter().collect::<Vec<_>>(), [Method::Rdp]);
    assert!(!s.address_by_time);
}

#[test]
fn a_remote_desktop_logon_whose_4624_is_gone_is_a_session() {
    let s = only(vec![lsm(25, "10:00:00", "10.0.0.9"), boot("11:00:00")]);
    assert_eq!((s.key, s.from_ip), (None, Some(ip("10.0.0.9"))));
    assert_eq!(
        (methods(&s), s.account.as_str()),
        (vec![Method::Rdp], r"CORP\Bob")
    );
    assert!(s.is_remote());
    assert_eq!((s.end, s.end_certain), (Some(time("11:00:00")), false));
}

#[test]
fn a_connection_or_a_disconnection_alone_is_no_logon() {
    let fields = [
        ("Param1", "bob"),
        ("Param2", "CORP"),
        ("Param3", "10.0.0.9"),
    ];
    let s = only(vec![event(RCM, 1149, "10:00:00", &fields)]);
    assert_eq!(s.partial, Some(Partial::Connection));
    assert_eq!((s.key, s.reconnect, s.is_remote()), (None, false, true));
    assert_eq!(
        (s.account.as_str(), s.from_ip),
        (r"CORP\bob", Some(ip("10.0.0.9")))
    );
    // Nor is a disconnection, but somebody was there.
    let s = only(vec![lsm(24, "10:00:00", "10.0.0.9")]);
    assert_eq!((s.partial, s.key), (Some(Partial::End), None));
    assert_eq!((s.start, s.end), (time("10:00:00"), Some(time("10:00:00"))));
    assert_eq!(s.from_ip, Some(ip("10.0.0.9")));
}

fn winrm(clock: &str, uri: &str, sid: &str) -> RawEvent {
    let mut shell = event(WINRM, 91, clock, &[("resourceUri", uri)]);
    shell.user_sid = sid.to_owned();
    shell
}

#[test]
fn a_winrm_shell_names_the_logon_of_its_account() {
    let named = r"http://schemas.microsoft.com/powershell/Microsoft.PowerShell (CORP\Bob clientIP: 10.0.0.9)";
    let sid = "S-1-5-21-1-2-3-1104";
    let start = |ip| {
        let fields = [
            ("LogonType", "3"),
            ("IpAddress", ip),
            ("TargetUserSid", sid),
        ];
        bob(4624, "10:00:00", "0x1", &fields)
    };
    for shell in [
        winrm("10:00:05", named, ""),
        winrm("09:59:55", named, "S-1-5-20"),
        winrm("10:00:05", "http://schemas.microsoft.com/powershell", sid),
    ] {
        let s = only(vec![start("10.0.0.9"), shell]);
        assert_eq!(methods(&s), [Method::WinRm]);
        assert_eq!(s.sources.len(), 2);
    }
    let s = only(vec![start("-"), winrm("10:00:05", named, sid)]);
    assert_eq!((s.from_ip, s.is_remote()), (Some(ip("10.0.0.9")), true));
    for shell in [
        winrm("10:00:06", named, sid),
        winrm("10:00:01", "", ""),
        winrm("10:00:01", r"x (CORP\eve clientIP: 10.0.0.9)", ""),
        winrm("10:00:01", r"x (CORP\bob clientIP: 10.0.0.8)", ""),
    ] {
        let all = run(vec![start("10.0.0.9"), shell]);
        assert_eq!(all.len(), 2);
        for s in &all {
            let method = if s.key.is_some() {
                Method::Network
            } else {
                Method::WinRm
            };
            assert_eq!((methods(s), s.sources.len()), (vec![method], 1));
        }
    }
}

#[test]
fn a_shell_that_joins_no_logon_is_a_session() {
    let sid = "S-1-5-21-1-2-3-1104";
    let named = |clock, user, client| {
        let uri = format!(r"shell (CORP\{user} clientIP: {client})");
        winrm(clock, &uri, sid)
    };
    let s = only(vec![named("10:00:00", "bob", "10.0.0.9")]);
    assert_eq!((s.key, s.from_ip), (None, Some(ip("10.0.0.9"))));
    assert_eq!((s.account.as_str(), s.sid.as_str()), (r"CORP\bob", sid));
    assert_eq!(methods(&s), [Method::WinRm]);
    assert!(s.is_remote() && s.ambiguous_with.is_empty());
    // The record's user can be the service's own, which is not the client.
    let s = only(vec![winrm("10:00:00", "shell", "S-1-5-20")]);
    assert_eq!((s.account.as_str(), s.sid.as_str()), ("", ""));
    assert!(!only(vec![named("10:00:00", "bob", "127.0.0.1")]).is_remote());

    // Any of these logons may be either shell's.
    let all = run(vec![
        logon("10:00:00", "0x1", "3", "-"),
        logon("10:00:01", "0x2", "3", "-"),
        named("10:00:02", "bob", "10.0.0.9"),
        named("10:00:04", "BOB", "10.0.0.9"),
        logon("10:00:08", "0x3", "3", "-"),
    ]);
    assert_eq!(all.len(), 4);
    assert_eq!(records(&all[2]), [3, 4]);
    let mut may_be = all[2].ambiguous_with.clone();
    may_be.sort();
    let logons = [&all[0].id, &all[1].id, &all[3].id];
    assert_eq!(may_be.iter().collect::<Vec<_>>(), logons);

    // One session is one account and client, for five seconds.
    let count = |second| run(vec![named("10:00:00", "bob", "10.0.0.9"), second]).len();
    assert_eq!(count(named("10:00:05", "bob", "10.0.0.9")), 1);
    assert_eq!(count(named("10:00:06", "bob", "10.0.0.9")), 2);
    assert_eq!(count(named("10:00:01", "eve", "10.0.0.9")), 2);
    assert_eq!(count(named("10:00:01", "bob", "10.0.0.8")), 2);
    // The record's user need not be the account the text names.
    let service = winrm(
        "10:00:01",
        r"shell (CORP\bob clientIP: 10.0.0.9)",
        "S-1-5-20",
    );
    assert_eq!(count(service), 1);
    // Two that name nobody are not known to be one.
    let unnamed = || winrm("10:00:00", "shell", "");
    assert_eq!(run(vec![unnamed(), unnamed()]).len(), 2);
    let nobody = || winrm("10:00:00", "shell ( clientIP: 10.0.0.9)", "");
    let all = run(vec![nobody(), nobody()]);
    assert_eq!((all.len(), all[0].from_ip), (2, Some(ip("10.0.0.9"))));
    // Nor is it an SSH login whose 4624 is lost.
    let line = "Accepted password for bob from 10.0.0.9 port 1 ssh2";
    assert_eq!(count(ssh("10:00:01", line)), 2);
}

#[test]
fn an_accepted_ssh_login_is_a_session_without_a_4624() {
    let s = only(vec![ssh(
        "10:00:00",
        "Accepted publickey for bob from 10.0.0.9 port 1 ssh2",
    )]);
    assert_eq!((s.key, s.from_ip), (None, Some(ip("10.0.0.9"))));
    assert_eq!(
        (methods(&s), s.auth.as_str()),
        (vec![Method::Ssh], "publickey")
    );
    assert_eq!(s.account, "bob");
    assert!(s.is_remote() && !s.failed);
}

#[test]
fn a_remote_desktop_session_without_a_4624_ends_when_it_disconnects() {
    let at = |id, clock, number| {
        let address = if id == 23 { "" } else { "10.0.0.9" };
        let fields = [
            ("User", r"CORP\bob"),
            ("Address", address),
            ("SessionID", number),
        ];
        event(LSM, id, clock, &fields)
    };
    for end in [23, 24] {
        let all = run(vec![
            at(21, "10:00:00", "2"),
            at(24, "10:01:00", "3"),
            at(end, "10:02:00", "2"),
            at(24, "10:03:00", "2"),
            at(25, "10:04:00", "2"),
            boot("11:00:00"),
            at(24, "12:00:00", "2"),
        ]);
        // The end of another desktop, and for a 23 what followed it.
        let (alone, all): (Vec<_>, Vec<_>) = all.into_iter().partition(|s| s.partial.is_some());
        assert_eq!(alone.len(), if end == 23 { 2 } else { 1 });
        let ends: Vec<_> = all.iter().map(|s| (s.end, s.end_certain)).collect();
        assert_eq!(
            ends,
            [
                (Some(time("10:02:00")), true),
                (Some(time("11:00:00")), false)
            ]
        );
        assert_eq!(records(&all[0]), [1, 3]);
    }
    // A logon with its own logoff record keeps that: disconnecting leaves it.
    let s = only(vec![
        logon("10:00:00", "0x1", "10", "10.0.0.9"),
        at(21, "10:00:01", "2"),
        at(24, "10:01:00", "2"),
    ]);
    assert_eq!(s.end, None);
}

#[test]
fn an_ssh_session_without_a_4624_ends_when_its_connection_does() {
    for close in [
        "Disconnected from 10.0.0.9 port 7",
        "Disconnected from user bob 10.0.0.9 port 7",
        "Connection closed by 10.0.0.9 port 7",
        "Connection reset by 10.0.0.9 port 7",
    ] {
        let all = run(vec![
            ssh(
                "10:00:00",
                "Accepted password for bob from 10.0.0.9 port 7 ssh2",
            ),
            ssh(
                "10:00:01",
                "Accepted password for bob from 10.0.0.9 port 8 ssh2",
            ),
            ssh("10:00:02", "Disconnected from 10.0.0.8 port 7"),
            ssh("10:05:00", close),
            ssh("10:06:00", close),
        ]);
        let ends: Vec<_> = all.iter().map(|s| (s.end, s.end_certain)).collect();
        assert_eq!(
            ends,
            [(Some(time("10:05:00")), true), (None, false)],
            "{close}"
        );
    }
}

#[test]
fn an_ssh_login_joins_the_logon_it_made() {
    let accepted = "Accepted password for bob from 10.0.0.9 port 1 ssh2";
    for kind in ["3", "8"] {
        // sshd asks Windows for the logon, so the record has no address.
        let fields = [("LogonType", kind), ("SubjectLogonId", "0x3e7")];
        let s = only(vec![
            bob(4624, "10:00:00", "0x1", &fields),
            ssh("10:00:05", accepted),
        ]);
        assert_eq!(methods(&s), [Method::Ssh]);
        assert!(s.key.is_some() && s.is_remote());
        assert_eq!(s.from_ip, Some(ip("10.0.0.9")));
    }
    for other in [
        logon("09:59:54", "0x1", "3", "-"),
        logon("10:00:00", "0x1", "3", "10.0.0.8"),
        logon("10:00:00", "0x1", "2", "-"),
    ] {
        assert_eq!(run(vec![other, ssh("10:00:00", accepted)]).len(), 2);
    }
    // Two logins at once are two logons.
    let all = run(vec![
        logon("10:00:00", "0x1", "8", "-"),
        logon("10:00:01", "0x2", "8", "-"),
        ssh("10:00:01", accepted),
        ssh("10:00:01", accepted),
        ssh("10:00:01", accepted),
    ]);
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|s| methods(s) == [Method::Ssh]));
}

#[test]
fn a_failed_ssh_login_is_a_failed_session() {
    let failed = "Failed password for invalid user bob from 10.0.0.9 port 1 ssh2";
    let s = only(vec![ssh("10:00:00", failed)]);
    assert!(s.failed);
    assert_eq!((s.account.as_str(), s.end), ("bob", None));
    // It never joins a logon that succeeded; its own 4625 it does.
    let joined = |id| {
        let first = bob(id, "10:00:00", "0x1", &[("LogonType", "8")]);
        run(vec![first, ssh("10:00:01", failed)]).len()
    };
    assert_eq!((joined(4624), joined(4625)), (2, 1));
}

#[test]
fn ssh_text_is_read_from_the_right() {
    let read = |text: &str| {
        let s = run(vec![ssh("10:00:00", text)]);
        s.first().map(|s| (s.account.clone(), s.from_ip))
    };
    let is = |account: &str, from: Option<&str>| Some((account.to_owned(), from.map(ip)));
    for (text, expected) in [
        (
            r"Accepted password for corp\\bob from 2001:db8::9 port 52443 ssh2",
            is(r"corp\bob", Some("2001:db8::9")),
        ),
        (
            "Accepted publickey for bob from 10.0.0.9 port 1 ssh2: ECDSA SHA256:abc",
            is("bob", Some("10.0.0.9")),
        ),
        (
            "Failed password for invalid user x from 1.2.3.4 from 10.0.0.9 port 1 ssh2",
            is("x from 1.2.3.4", Some("10.0.0.9")),
        ),
        (
            "Failed none for x from 1.2.3.4 port 5 ssh2 from 10.0.0.9 port 1 ssh2",
            is("x from 1.2.3.4 port 5 ssh2", Some("10.0.0.9")),
        ),
        (
            "Failed password for x from 1.2.3.4 port 5 ssh2: A-CERT y from 10.0.0.9 port 1 ssh2",
            is(
                "x from 1.2.3.4 port 5 ssh2: A-CERT y",
                Some("10.0.0.9"),
            ),
        ),
        // A certificate's name comes last, and is the client's to choose.
        (
            "Accepted publickey for bob from 10.0.0.9 port 1 ssh2: RSA-CERT SHA256:a ID x from 1.2.3.4 port 5 ssh2 (serial 0) CA RSA SHA256:b",
            is("bob", None),
        ),
        (
            "Accepted password for bob from UNKNOWN port 65535 ssh2",
            is("bob", None),
        ),
        ("Accepted password for bob", is("bob", None)),
        ("Accepted password", None),
        ("Server listening on 0.0.0.0 port 22.", None),
        ("Connection closed by 10.0.0.9 port 1 [preauth]", None),
        ("", None),
    ] {
        assert_eq!(read(text), expected, "{text}");
    }
}

// Routine activity

fn reason(fields: &[(&str, &str)]) -> Option<&'static str> {
    only(vec![bob(4624, "10:00:00", "0x1", fields)]).routine
}

#[test]
fn routine_logons_say_why() {
    let network = ("LogonType", "3");
    let from = |ip| ("IpAddress", ip);
    let user = |name| ("TargetUserName", name);
    let dwm = ("TargetDomainName", "Window Manager");
    for (fields, expected) in [
        (vec![("LogonType", "5")], Some("service logon")),
        (vec![network, user("WS01$")], Some("own machine")),
        (
            vec![network, user("WS01$"), from("::1")],
            Some("own machine"),
        ),
        (
            vec![network, user("ws01$"), from("10.0.0.1")],
            Some("own machine"),
        ),
        // The computer's account used from somewhere else.
        (
            vec![network, user("WS01$"), from("10.0.0.9")],
            Some("machine account"),
        ),
        (
            vec![network, user("FS02$"), from("10.0.0.9")],
            Some("machine account"),
        ),
        (
            vec![("LogonType", "2"), user("DWM-1"), dwm],
            Some("window manager"),
        ),
        (
            vec![("LogonType", "2"), user("DWM-1"), DWM_SID],
            Some("window manager"),
        ),
        (
            vec![
                ("LogonType", "2"),
                user("UMFD-0"),
                ("TargetDomainName", "Font Driver Host"),
            ],
            Some("window manager"),
        ),
        (
            vec![network, user("WS01$"), ("WorkstationName", "JUMP1")],
            Some("machine account"),
        ),
        (vec![network, from("10.0.0.9")], None),
        // A person coming through a tunnel.
        (vec![network, from("127.0.0.1")], None),
        (vec![network, user("$"), from("10.0.0.9")], None),
    ] {
        assert_eq!(reason(&fields), expected, "{fields:?}");
    }
}

#[test]
fn a_name_made_to_look_routine_is_not() {
    let from = ("IpAddress", "10.0.0.9");
    let evil = ("TargetUserName", "evil$");
    // A local user, and a computer's account at a desktop.
    let local = ("TargetDomainName", "WS01");
    assert_eq!(reason(&[("LogonType", "3"), evil, local, from]), None);
    assert_eq!(reason(&[("LogonType", "10"), evil, from]), None);
    let dwm = ("TargetUserName", "DWM-1");
    let domain = ("TargetDomainName", "Window Manager");
    assert_eq!(reason(&[("LogonType", "3"), dwm, domain, from]), None);
    // A logon that failed is what guessing looks like.
    for (kind, name) in [("3", "FS02$"), ("3", "WS01$"), ("2", "DWM-1"), ("5", "bob")] {
        let fields = [("LogonType", kind), ("TargetUserName", name)];
        let s = only(vec![bob(4625, "10:00:00", "0x1", &fields)]);
        assert_eq!(s.routine, None, "{name}");
    }
    let accepted = "Accepted password for evil$ from 10.0.0.9 port 1 ssh2";
    assert_eq!(only(vec![ssh("10:00:00", accepted)]).routine, None);
}

// The whole

#[test]
fn a_session_is_active_from_its_start_to_its_end() {
    let window = |from: Option<&str>, to: Option<&str>| TimeRange {
        start: from.map(time),
        end: to.map(time),
    };
    let mut s = only(vec![
        logon("10:00:00", "0x1", "3", "10.0.0.9"),
        bob(4634, "11:00:00", "0x1", &[]),
    ]);
    assert!(s.active_in(&window(None, None)));
    assert!(s.active_in(&window(Some("10:30:00"), Some("10:40:00"))));
    assert!(s.active_in(&window(Some("11:00:00"), None)));
    assert!(s.active_in(&window(None, Some("10:00:00"))));
    assert!(!s.active_in(&window(Some("11:00:01"), None)));
    assert!(!s.active_in(&window(None, Some("09:59:59"))));
    s.end = None;
    assert!(s.active_in(&window(Some("22:00:00"), None)));
    s.failed = true;
    assert!(!s.active_in(&window(Some("22:00:00"), None)));
}

#[test]
fn names_print_as_the_report_writes_them() {
    assert_eq!(Method::Network.to_string(), "network logon");
    assert_eq!(Method::WinRm.to_string(), "WinRM");
    assert_eq!(Link::Exact.to_string(), "exact");
    assert_eq!(Link::TimeOnly.to_string(), "time_only");
}

#[test]
fn any_field_text_is_accepted() {
    let texts = [
        "",
        "-",
        "\\",
        "\\\\",
        "@",
        "$",
        "%",
        "[",
        "]:",
        "(",
        " from ",
        " clientIP: ",
        "Accepted ",
        "Failed  for ",
        "Accepted x for ",
        "Accepted x for  from ",
        "Accepted x for é from  port  ssh2",
        "( clientIP: )",
        "é\\é",
        "\0",
        "0x0",
        "0xffffffffffffffff",
        "4294967295",
        "4294967296",
        "::ffff:",
        "{}",
        "éééééééééééééééééé",
    ];
    assert_total("sessions", &texts, |text| {
        let fields: Vec<_> = [
            "TargetUserName",
            "TargetDomainName",
            "TargetUserSid",
            "TargetLogonId",
            "LogonType",
            "TargetLinkedLogonId",
            "LogonGuid",
            "IpAddress",
            "WorkstationName",
            "SubjectLogonId",
            "SubjectUserName",
            "User",
            "Address",
            "payload",
            "resourceUri",
        ]
        .map(|name| (name, text))
        .to_vec();
        let ids = [4624, 4672, 4625, 4634, 4647].map(|id| ("Security", id));
        let rest = [(LSM, 21), (LSM, 25), (WINRM, 91), (SSH, 4)];
        let events = ids.iter().chain(&rest);
        run(events
            .map(|&(c, id)| event(c, id, "10:00:00", &fields))
            .collect())
    });
}

#[test]
fn a_burst_takes_near_linear_time() {
    let accepted = "Accepted password for bob from 10.0.0.9 port 1 ssh2";
    let mut events = Vec::new();
    for n in 1..30_000 {
        let id = format!("{n:#x}");
        events.push(logon("10:00:00", &id, "3", "10.0.0.8"));
        events.push(bob(4625, "10:00:00", &id, &[("LogonType", "3")]));
        events.push(ssh("10:00:00", accepted));
        events.push(lsm(21, "10:00:00", "10.0.0.9"));
        events.push(winrm("10:00:00", r"x (CORP\bob clientIP: 10.0.0.9)", ""));
    }
    let host = host(events);
    let started = std::time::Instant::now();
    assert!(sessions(&host).len() >= 60_000);
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

// Joins by time, against histories whose truth is known

#[derive(Debug, Clone, Copy, PartialEq)]
enum Made {
    Smb,
    /// A share logon whose record leaves the address out.
    SmbUnaddressed,
    /// A process on the host asked for it.
    Local,
    WinRm,
    /// Two shells over one logon.
    WinRmTwice,
    /// The same, the second when the logon is this much older, which is more
    /// than the window.
    WinRmLater(i64),
    /// One, and a logoff.
    WinRmClosed,
    SshKey,
    SshPassword,
    SshFailed,
    /// A new desktop. Each may have a network logon first, and then a record
    /// with the client's address or none.
    Rdp {
        nla: bool,
        addressed: bool,
    },
    /// A return to a desktop, unlocked by the logon type 7 this may have.
    Reconnect {
        nla: bool,
        unlock: Option<bool>,
    },
    /// A person at the keyboard, then an unlock with no address or loopback.
    Console {
        loopback: bool,
    },
    /// A virtual machine's own window: Remote Desktop with no client.
    VmWindow,
    /// The same to a desktop that was there.
    VmWindowBack,
    /// Somebody signs in at the keyboard. The 21 can be lost, and a 22 left.
    SignIn {
        shell_only: bool,
    },
}

/// One connection by `CORP\bob`. Times are tenths of a second.
#[derive(Debug, Clone, Copy)]
struct Connection {
    made: Made,
    client: &'static str,
    logon: i64,
    /// When the line or shell record was written.
    line: i64,
    /// The process ID in the 4624, and in the OpenSSH record.
    pids: (u32, u32),
}

/// What really happened, record by record in time order.
struct Truth {
    events: Vec<RawEvent>,
    /// Which connection each record belongs to.
    owners: Vec<usize>,
}

fn history(connections: &[Connection]) -> Truth {
    let base = time("10:00:00");
    let mut events = Vec::new();
    for (n, c) in connections.iter().enumerate() {
        let id = |k: usize| format!("{:#x}", 0x1000 + 16 * n + k);
        let mut push = |mut e: RawEvent, tenths: i64| {
            e.time = base + TimeDelta::milliseconds(100 * tenths);
            events.push((e, n));
        };
        let network = |k, ip| logon("10:00:00", &id(k), "3", ip);
        let desktop = |kind, addressed| {
            let ip = if addressed { c.client } else { "0.0.0.0" };
            logon("10:00:00", &id(0), kind, ip)
        };
        let connected = |id, address| {
            let number = n.to_string();
            let fields = [
                ("User", r"CORP\bob"),
                ("Address", address),
                ("SessionID", number.as_str()),
            ];
            event(LSM, id, "10:00:00", &fields)
        };
        let shell = || {
            let uri = format!(r"shell (CORP\bob clientIP: {})", c.client);
            winrm("10:00:00", &uri, "")
        };
        // Network level authentication comes before everything else.
        let first = c.logon.min(c.line);
        match c.made {
            Made::Smb => push(network(0, c.client), c.logon),
            Made::SmbUnaddressed => push(network(0, "-"), c.logon),
            Made::Local => {
                let fields = [("LogonType", "3"), ("SubjectLogonId", "0x3e7")];
                push(bob(4624, "10:00:00", &id(0), &fields), c.logon);
            }
            Made::WinRm => {
                push(network(0, "-"), c.logon);
                push(shell(), c.line);
            }
            Made::WinRmTwice => {
                push(network(0, "-"), c.logon);
                push(shell(), c.line);
                push(shell(), c.logon + 7);
            }
            Made::WinRmClosed => {
                push(network(0, "-"), c.logon);
                push(shell(), c.line);
                push(bob(4634, "10:00:00", &id(0), &[]), c.logon.max(c.line) + 3);
            }
            Made::WinRmLater(after) => {
                push(network(0, "-"), c.logon);
                push(shell(), c.line);
                push(shell(), c.logon + after);
            }
            Made::SshKey | Made::SshPassword | Made::SshFailed => {
                let (event, kind, text) = match c.made {
                    Made::SshKey => (4624, "3", "Accepted publickey"),
                    Made::SshPassword => (4624, "8", "Accepted password"),
                    _ => (4625, "8", "Failed password"),
                };
                let pid = match c.pids.0 {
                    0 => "-".to_owned(),
                    pid => format!("{pid:#X}").replace("0X", "0x"),
                };
                push(sshd(event, "10:00:00", &id(0), kind, &pid), c.logon);
                let text = format!("{text} for bob from {} port 7 ssh2", c.client);
                let mut line = ssh("10:00:00", &text);
                line.process_id = c.pids.1;
                push(line, c.line);
            }
            Made::Rdp { nla, addressed } => {
                if nla {
                    push(network(1, c.client), first);
                }
                push(desktop("10", addressed), c.logon);
                push(connected(21, c.client), c.line);
            }
            Made::Reconnect { nla, unlock } => {
                if nla || unlock.is_none() {
                    push(network(1, c.client), first);
                }
                if let Some(addressed) = unlock {
                    push(desktop("7", addressed), c.logon);
                }
                push(connected(25, c.client), c.line);
            }
            Made::Console { loopback } => {
                push(logon("10:00:00", &id(1), "2", "-"), first - 600);
                let ip = if loopback { "127.0.0.1" } else { "-" };
                push(logon("10:00:00", &id(0), "7", ip), c.logon);
                push(connected(25, "LOCAL"), c.line);
            }
            Made::VmWindow => {
                push(desktop("10", false), c.logon);
                push(connected(21, ""), c.line);
            }
            Made::SignIn { shell_only } => {
                push(logon("10:00:00", &id(0), "2", "127.0.0.1"), c.logon);
                push(connected(if shell_only { 22 } else { 21 }, "LOCAL"), c.line);
            }
            Made::VmWindowBack => {
                push(desktop("10", false), c.logon);
                push(connected(25, ""), c.line);
            }
        }
    }
    // Records are numbered in this order by `host`.
    events.sort_by_key(|(e, _)| e.time);
    let (events, owners) = events.into_iter().unzip();
    Truth { events, owners }
}

/// The logon of an sshd process, which has no address.
fn sshd(event: u32, clock: &str, id: &str, kind: &str, pid: &str) -> RawEvent {
    let fields = [
        ("LogonType", kind),
        ("IpAddress", "-"),
        ("SubjectLogonId", "0x3e7"),
        (
            "ProcessName",
            r"C:\Windows\System32\OpenSSH\sshd-session.exe",
        ),
        ("ProcessId", pid),
    ];
    bob(event, clock, id, &fields)
}

thread_local! {
    /// How often `check` met the limit it knows of.
    static MISPLACED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Checks that the sessions claim nothing the history does not bear out, and
/// that they hold every record. Returns how many lines have a session of their
/// own, and how many there are.
fn check(connections: &[Connection]) -> (u32, u32) {
    let truth = history(connections);
    let host = host(truth.events);
    let all = sessions(&host);
    let why = |s: &Session| format!("{connections:#?}\n{s:#?}");
    let ids: std::collections::HashSet<_> = all.iter().map(|s| &s.id).collect();
    assert_eq!(ids.len(), all.len());
    let owner = |s: &Session| truth.owners[usize::try_from(records(s)[0]).unwrap() - 1];
    let is_logon = |s: &Session| matches!(s.sources[0].event_id, Some(4624 | 4625));

    // Known limit: when no shell of a logon could be placed, nothing says that
    // its client had one. A later shell of it then joins another thing's logon
    // that is the only one near.
    let shells_own_is_unknown = |number: u64| {
        let n = truth.owners[usize::try_from(number).unwrap() - 1];
        let mut logons = all.iter().filter(|s| is_logon(s) && owner(s) == n);
        matches!(connections[n].made, Made::WinRmLater(_))
            && logons.all(|s| !s.methods.contains(&Method::WinRm))
    };
    let mut misplaced = false;
    for s in &all {
        let made = connections[owner(s)].made;
        let by_shell = matches!(
            made,
            Made::WinRm | Made::WinRmTwice | Made::WinRmLater(_) | Made::WinRmClosed
        );
        if is_logon(s) && !by_shell && s.methods.contains(&Method::WinRm) {
            let known = records(s).into_iter().any(shells_own_is_unknown);
            assert!(known, "{}", why(s));
            misplaced = true;
        }
    }
    MISPLACED.with(|count| count.set(count.get() + u32::from(misplaced)));

    let is_window = |made| matches!(made, Made::VmWindow | Made::VmWindowBack);
    // A record of a desktop that names no client.
    let is_unnamed = |number: u64| {
        let e = &host.events[usize::try_from(number).unwrap() - 1];
        let ip = address(e.fields.get("Address"));
        e.channel == LSM && ip.is_none()
    };
    let (mut alone, mut lines) = (0, 0);
    // Such a shell can leave another line without its logon, so then only the
    // records are checked.
    for s in all.iter().filter(|_| !misplaced) {
        assert!(s.ambiguous_with.iter().all(|id| ids.contains(id)));
        let c = connections[owner(s)];
        assert!(
            s.from_ip.is_none_or(|from| {
                let console = matches!(c.made, Made::Console { .. } | Made::SignIn { .. });
                let console = console && from.is_loopback();
                console || from == ip(c.client) && !is_window(c.made)
            }),
            "{}",
            why(s)
        );
        if !is_logon(s) {
            assert!(!s.remote || s.reconnect || s.from_ip.is_some());
            for number in records(s) {
                alone += u32::from(!is_unnamed(number));
                let line = truth.owners[usize::try_from(number).unwrap() - 1];
                assert_eq!(connections[line].client, c.client);
                let own = all.iter().filter(|o| is_logon(o) && owner(o) == line);
                // An older logon is known to be the client's by an earlier shell.
                let at = host.events[usize::try_from(number).unwrap() - 1].time;
                let unknown = |o: &Session| {
                    let late = at - o.start > NEAR && !o.methods.contains(&Method::WinRm);
                    late && matches!(connections[line].made, Made::WinRmLater(_))
                };
                let mut own = own.filter(|o| unknown(o) || s.ambiguous_with.contains(&o.id));
                assert!(own.next().is_some(), "{}", why(s));
            }
            continue;
        }
        assert!(s.ambiguous_with.is_empty() && s.ambiguous_more == 0);
        for number in records(s).into_iter().filter(|&number| is_unnamed(number)) {
            let line = truth.owners[usize::try_from(number).unwrap() - 1];
            assert_eq!(line, owner(s), "{}", why(s));
            assert_eq!(s.remote, is_window(c.made), "{}", why(s));
        }
        let method = match c.made {
            Made::WinRm | Made::WinRmTwice | Made::WinRmLater(_) | Made::WinRmClosed => {
                Some(Method::WinRm)
            }
            Made::SshKey | Made::SshPassword | Made::SshFailed => Some(Method::Ssh),
            Made::Rdp { .. } | Made::Reconnect { .. } | Made::VmWindowBack => Some(Method::Rdp),
            _ => None,
        };
        assert!(s.by_time.iter().all(|&m| Some(m) == method), "{}", why(s));
    }

    let mut holders = vec![0; host.events.len()];
    for number in all.iter().flat_map(records) {
        holders[usize::try_from(number).unwrap() - 1] += 1;
    }
    for (e, holders) in host.events.iter().zip(holders) {
        let connected = e.channel == LSM && address(e.fields.get("Address")).is_some();
        if [SSH, WINRM].contains(&e.channel.as_str()) || connected {
            lines += 1;
        }
        assert_eq!(holders, 1, "{connections:#?}\n{e:?}");
    }
    (alone, lines)
}

/// Repeatable numbers below a bound.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u32) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from((self.0 >> 33) % u64::from(sides)).unwrap()
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.roll(u32::try_from(from.len()).unwrap()) as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Pids {
    Missing,
    Present,
    /// Present, but Windows may give a new sshd a finished one's ID.
    Reused,
    /// Any of these, and either record may lack its own.
    Mixed,
}

fn random_history(dice: &mut Dice, pids: Pids) -> Vec<Connection> {
    let mut history: Vec<Connection> = Vec::new();
    let spread = dice.pick(&[1, 20, 80, 150, 900]);
    for n in 0..2 + dice.roll(5) {
        let flags = (dice.roll(2) == 0, dice.roll(2) == 0);
        let rdp = Made::Rdp {
            nla: flags.0,
            addressed: flags.1,
        };
        let reconnect = Made::Reconnect {
            nla: flags.0,
            unlock: dice.pick(&[None, Some(flags.1)]),
        };
        let console = Made::Console { loopback: flags.0 };
        let sign_in = Made::SignIn {
            shell_only: flags.0,
        };
        let later = Made::WinRmLater(51 + i64::from(dice.roll(200)));
        let made = dice.pick(&[
            Made::Smb,
            Made::SmbUnaddressed,
            Made::Local,
            Made::WinRm,
            Made::WinRmTwice,
            later,
            Made::WinRmClosed,
            Made::SshKey,
            Made::SshPassword,
            Made::SshFailed,
            Made::SshFailed,
            rdp,
            rdp,
            reconnect,
            reconnect,
            console,
            sign_in,
            Made::VmWindow,
            Made::VmWindowBack,
        ]);
        let logon = i64::from(dice.roll(spread));
        // Within the window, mostly soon after.
        let mut lag = dice.pick(&[-50, -20, -1, 0, 1, 1, 2, 5, 25, 50]);
        if matches!(
            made,
            Made::Rdp { .. } | Made::Reconnect { .. } | Made::VmWindow | Made::VmWindowBack
        ) {
            lag *= dice.pick(&[1, 6]);
        }
        let line = logon + lag;
        let mut pid = 100 + n;
        if matches!(pids, Pids::Reused | Pids::Mixed) && dice.roll(2) == 0 {
            let mut finished = history.iter();
            let finished = finished.find(|c| c.logon.max(c.line) < logon.min(line));
            pid = finished.map_or(pid, |c| c.pids.0.max(c.pids.1).max(1));
        }
        let mut pair = if pids == Pids::Missing {
            (0, 0)
        } else {
            (pid, pid)
        };
        if pids == Pids::Mixed {
            pair = dice.pick(&[pair, (0, pid), (pid, 0), (0, 0)]);
        }
        history.push(Connection {
            made,
            client: dice.pick(&["10.0.0.7", "10.0.0.8", "10.0.0.9"]),
            logon,
            line,
            pids: pair,
        });
    }
    history
}

#[test]
fn a_time_join_never_claims_what_did_not_happen() {
    for pids in [Pids::Missing, Pids::Present, Pids::Reused, Pids::Mixed] {
        let mut dice = Dice(7);
        let (mut alone, mut lines) = (0, 0);
        for _ in 0..5_000 {
            let (a, b) = check(&random_history(&mut dice, pids));
            alone += a;
            lines += b;
        }
        let misplaced = MISPLACED.with(|count| count.take());
        println!("{pids:?}: {alone} of {lines} lines unresolved, {misplaced} histories misplaced");
        assert!(lines > 5_000 && alone < lines && misplaced <= 10);
    }
}

#[test]
fn one_client_alone_is_joined_to_the_logons_it_made() {
    let mut dice = Dice(11);
    for _ in 0..2_000 {
        let made = dice.pick(&[
            Made::SshKey,
            Made::SshPassword,
            Made::SshFailed,
            Made::Rdp {
                nla: false,
                addressed: true,
            },
            Made::Rdp {
                nla: true,
                addressed: false,
            },
            Made::WinRmClosed,
        ]);
        // A share's logon looks like a shell's, so two in reach of one shell
        // are never told apart.
        let apart = if made == Made::WinRmClosed { 60 } else { 1 };
        let mut history = Vec::new();
        let mut at = 0;
        for _ in 0..2 + dice.roll(3) {
            // The next logon can be nearer to a line than its own.
            let lag = i64::from(dice.roll(40));
            history.push(Connection {
                made,
                client: "10.0.0.9",
                logon: at,
                line: at + lag,
                pids: (0, 0),
            });
            at += lag + apart;
        }
        let truth = self::history(&history);
        for s in run(truth.events) {
            let owners: BTreeSet<_> = records(&s)
                .iter()
                .map(|&number| truth.owners[usize::try_from(number).unwrap() - 1])
                .collect();
            assert_eq!(owners.len(), 1, "{history:#?}\n{s:#?}");
            let nla = s.logon_type == Some(3) && matches!(made, Made::Rdp { .. });
            let records = match made {
                Made::WinRmClosed => 3,
                _ if nla => 1,
                _ => 2,
            };
            assert_eq!(s.sources.len(), records, "{s:#?}");
        }
    }
}

#[test]
fn one_guessing_client_is_never_many() {
    // More failures in the window than are compared, with and without a
    // process ID, from one client and then from two.
    let burst = |pids: bool, clients: i64| {
        let connections: Vec<_> = (0..600)
            .map(|n| Connection {
                made: Made::SshFailed,
                client: ["10.0.0.9", "10.0.0.8"][usize::try_from(n % clients).unwrap()],
                logon: n / 5,
                line: n / 5,
                pids: if pids {
                    let pid = 100 + u32::try_from(n).unwrap();
                    (pid, pid)
                } else {
                    (0, 0)
                },
            })
            .collect();
        run(history(&connections).events)
    };
    for (pids, clients) in [(false, 1), (true, 1), (true, 2)] {
        let all = burst(pids, clients);
        assert_eq!(all.len(), 600, "{pids} {clients}");
        assert!(all.iter().all(|s| s.from_ip.is_some()));
    }
    let all = burst(false, 2);
    assert_eq!(all.len(), 1_200);
    let lines: Vec<_> = all
        .iter()
        .filter(|s| s.sources[0].event_id == Some(4))
        .collect();
    assert!(lines
        .iter()
        .all(|s| s.ambiguous_with.len() == 8 && s.ambiguous_more > 0));
}

#[test]
fn a_second_shell_is_not_taken_by_a_later_logon() {
    let shell = |clock, client| winrm(clock, &format!(r"shell (CORP\bob clientIP: {client})"), "");
    let all = run(vec![
        logon("10:00:00", "0xa", "3", "-"),
        shell("10:00:01", "10.0.0.9"),
        shell("10:00:03", "10.0.0.9"),
        // In reach of the second shell only, which may now be of either.
        logon("10:00:07", "0xb", "3", "-"),
    ]);
    let held: Vec<_> = all.iter().map(records).collect();
    assert_eq!(held, [vec![1, 2], vec![3], vec![4]]);
    assert_eq!(all[1].ambiguous_with, [&*all[0].id, &*all[2].id]);
    assert_eq!(all[2].from_ip, None);
}

#[test]
fn a_shell_does_not_take_the_logon_of_another_client() {
    let shell = |clock, client| winrm(clock, &format!(r"shell (CORP\bob clientIP: {client})"), "");
    let all = run(vec![
        logon("09:59:50", "0x9", "3", "-"),
        shell("09:59:50.5", "10.0.0.9"),
        logon("10:00:00", "0x8", "3", "-"),
        shell("10:00:01", "10.0.0.9"),
        shell("10:00:02", "10.0.0.8"),
    ]);
    let held: Vec<_> = all.iter().map(records).collect();
    assert_eq!(held, [vec![1, 2], vec![3], vec![4], vec![5]]);
    assert_eq!(all[0].from_ip, Some(ip("10.0.0.9")));
    assert_eq!(
        (all[1].from_ip, methods(&all[1])),
        (None, vec![Method::Network])
    );
    // The first client's earlier logon can have opened its shell too.
    assert_eq!(all[2].ambiguous_with, [&*all[0].id, &*all[1].id]);
    assert_eq!(all[3].ambiguous_with, [&*all[1].id]);

    // One record names the user, and the other gives only the SID.
    let sid = "S-1-5-21-1-2-3-1104";
    let fields = [("LogonType", "3"), ("TargetUserSid", sid)];
    let all = run(vec![
        bob(4624, "10:00:00", "0x8", &fields),
        shell("10:00:01", "10.0.0.9"),
        winrm("10:00:02", "shell ( clientIP: 10.0.0.8)", sid),
    ]);
    assert_eq!((all.len(), all[0].from_ip), (3, None));
}

#[test]
fn a_shell_joins_no_new_logon_while_its_clients_earlier_one_may_be_open() {
    let shell = |clock: &str, client: &str| {
        winrm(clock, &format!(r"shell (CORP\bob clientIP: {client})"), "")
    };
    let first = || logon("10:00:00", "0x1", "3", "-");
    // The number of sessions, and whether the second logon got the shell.
    let second = |between: Vec<RawEvent>, clock: &str, at: &str, client: &str| {
        let mut events = vec![first(), shell("10:00:01", "10.0.0.9")];
        events.extend(between);
        events.push(logon(clock, "0x2", "3", "-"));
        events.push(shell(at, client));
        let all = run(events);
        let of = |id| all.iter().find(|s| s.key.is_some_and(|k| k.logon.0 == id));
        let (one, two) = (of(1).unwrap(), of(2).unwrap());
        if let Some(alone) = all.iter().find(|s| s.key.is_none()) {
            assert_eq!(alone.ambiguous_with, [&*one.id, &*two.id]);
            assert_eq!((two.from_ip, two.methods.len()), (None, 1));
        }
        two.methods.contains(&Method::WinRm)
    };
    let minute = |between| second(between, "10:01:00", "10:01:01", "10.0.0.9");
    assert!(!minute(vec![]));
    assert!(minute(vec![bob(4634, "10:00:30", "0x1", &[])]));
    assert!(minute(vec![boot("10:00:30")]));
    // Recovered from slack, a logoff is not certain.
    let mut recovered = bob(4634, "10:00:30", "0x1", &[]);
    recovered.recovered = true;
    assert!(!minute(vec![recovered]));
    // Someone else's client says nothing about this one's.
    assert!(second(vec![], "10:01:00", "10:01:01", "10.0.0.8"));
    // Two hours after the last shell that may be the logon's.
    assert!(!second(vec![], "12:00:00", "12:00:01", "10.0.0.9"));
    assert!(second(vec![], "12:00:01", "12:00:02", "10.0.0.9"));
    // With no logon near, the shell still names the one it may be.
    let all = run(vec![
        first(),
        shell("10:00:01", "10.0.0.9"),
        shell("11:30:00", "10.0.0.9"),
        logon("13:00:00", "0x2", "3", "-"),
        shell("13:00:01", "10.0.0.9"),
    ]);
    assert_eq!(all.len(), 4);
    assert_eq!(all[1].ambiguous_with, [&*all[0].id]);
    assert_eq!(all[3].ambiguous_with, [&*all[0].id, &*all[2].id]);
}

#[test]
fn an_earlier_logon_is_the_same_users_by_sid_or_by_name_and_domain() {
    let sid = "S-1-5-21-1-2-3-1104";
    let start = |clock, id, domain| {
        let fields = [
            ("LogonType", "3"),
            ("TargetUserSid", sid),
            ("TargetDomainName", domain),
        ];
        bob(4624, clock, id, &fields)
    };
    let shell = |clock, name: &str| {
        let sid = if name.is_empty() { sid } else { "" };
        winrm(clock, &format!("shell ({name} clientIP: 10.0.0.9)"), sid)
    };
    let sessions = |domain, name| {
        run(vec![
            start("10:00:00", "0x1", "CORP"),
            shell("10:00:01", r"CORP\bob"),
            start("10:01:00", "0x2", domain),
            shell("10:01:01", name),
        ])
        .len()
    };
    assert_eq!(sessions("CORP", ""), 3);
    assert_eq!(sessions("CORP", r"CORP\bob"), 3);
    // A local user of the same name is someone else.
    assert_eq!(sessions("WS01", r"WS01\bob"), 2);
}

#[test]
fn a_quick_reconnection_joins_its_own_unlock() {
    let all = run(vec![
        logon("10:00:00", "0x1", "10", "10.0.0.9"),
        lsm(21, "10:00:01", "10.0.0.9"),
        lsm(24, "10:00:10", "10.0.0.9"),
        logon("10:00:15", "0x2", "7", "10.0.0.9"),
        lsm(25, "10:00:16", "10.0.0.9"),
    ]);
    let held: Vec<_> = all.iter().map(records).collect();
    assert_eq!(held, [[1, 2], [4, 5]]);
    // An unlock after the line is not nearer than a logon before it.
    let all = run(vec![
        logon("10:00:00", "0x1", "10", "10.0.0.9"),
        lsm(21, "10:00:05", "10.0.0.9"),
        logon("10:00:06", "0x2", "7", "10.0.0.9"),
    ]);
    assert_eq!(records(&all[0]), [1, 2]);
}

#[test]
fn a_winrm_session_is_never_routine() {
    let uri = r"shell (CORP\WS09$ clientIP: 10.0.0.9)";
    assert_eq!(only(vec![winrm("10:00:01", uri, "")]).routine, None);
    let fields = [("LogonType", "3"), ("TargetUserName", "WS09$")];
    let joined = bob(4624, "10:00:00", "0x1", &fields);
    let s = only(vec![joined, winrm("10:00:01", uri, "")]);
    assert_eq!((methods(&s), s.routine), (vec![Method::WinRm], None));
}

#[test]
fn a_shell_is_no_ones_when_two_logons_could_have_opened_it() {
    let shell = || winrm("10:00:02", r"shell (CORP\bob clientIP: 10.0.0.9)", "");
    let local = [("LogonType", "3"), ("SubjectLogonId", "0x3e7")];
    let local = || bob(4624, "10:00:01", "0x2", &local);
    let named = |events| {
        let all = run(events);
        let named = all.iter().filter(|s| s.methods.contains(&Method::WinRm));
        named
            .filter_map(|s| Some(s.key?.logon.0))
            .collect::<Vec<_>>()
    };
    let remote = |id| logon("10:00:00", id, "3", "-");
    assert_eq!(named(vec![remote("0x1"), local(), shell()]), [1]);
    assert!(named(vec![local(), shell()]).is_empty());
    // The second may have opened a share.
    assert!(named(vec![remote("0x1"), remote("0x3"), shell()]).is_empty());
}

#[test]
fn a_share_opened_before_a_desktop_is_not_the_connection() {
    // No network level authentication, and a desktop logon with no address.
    let all = run(vec![
        logon("10:00:00", "0x1", "3", "10.0.0.9"),
        logon("10:00:02", "0x2", "10", "0.0.0.0"),
        lsm(21, "10:00:03", "10.0.0.9"),
    ]);
    assert_eq!(methods(&all[0]), [Method::Network]);
    assert_eq!(all[1].from_ip, Some(ip("10.0.0.9")));
    // One opened after the connection did not make it.
    let all = run(vec![
        lsm(25, "10:00:00", "10.0.0.9"),
        logon("10:00:01", "0x1", "3", "10.0.0.9"),
    ]);
    assert_eq!((all.len(), methods(&all[1])), (2, vec![Method::Network]));
    // Two shares, or one and network level authentication: nobody can tell.
    let all = run(vec![
        logon("10:00:00", "0x1", "3", "10.0.0.9"),
        logon("10:00:02", "0x2", "3", "10.0.0.9"),
        lsm(25, "10:00:03", "10.0.0.9"),
    ]);
    assert_eq!(all.len(), 3);
    assert_eq!(
        all[2].ambiguous_with,
        [all[1].id.clone(), all[0].id.clone()]
    );
}

#[test]
fn an_unlock_at_the_console_is_not_a_reconnection() {
    let unlock = |ip| logon("10:00:00", "0x1", "7", ip);
    let connection = || lsm(25, "10:00:01", "10.0.0.9");
    let rdp = |events| {
        let all = run(events);
        let of_unlock = all.iter().find(|s| s.logon_type == Some(7)).unwrap();
        of_unlock.methods.contains(&Method::Rdp)
    };
    for ip in ["-", "127.0.0.1"] {
        let at_console = logon("09:00:00", "0x2", "2", "-");
        assert!(!rdp(vec![at_console, unlock(ip), connection()]), "{ip}");
        let network = logon("10:00:00", "0x2", "3", "10.0.0.9");
        assert!(!rdp(vec![network, unlock(ip), connection()]), "{ip}");
        // Nothing else could be the reconnection's.
        assert!(rdp(vec![unlock(ip), connection()]), "{ip}");
    }
    assert!(!rdp(vec![unlock("10.0.0.8"), connection()]));
}

#[test]
fn a_line_is_not_guessed_between_two_clients_logons() {
    let line = |clock, client| {
        ssh(
            clock,
            &format!("Accepted password for bob from {client} port 1 ssh2"),
        )
    };
    let all = run(vec![
        sshd(4624, "10:00:00", "0xa", "8", "-"),
        line("10:00:02", "10.0.0.9"),
        sshd(4624, "10:00:03", "0xb", "8", "-"),
        line("10:00:04", "10.0.0.8"),
    ]);
    let (logons, lines): (Vec<_>, Vec<_>) = all.iter().partition(|s| s.key.is_some());
    assert_eq!((logons.len(), lines.len()), (2, 2));
    for s in &logons {
        assert_eq!((methods(s), s.from_ip), (vec![Method::Network], None));
        assert!(s.by_time.is_empty() && !s.address_by_time);
        assert!(lines.iter().all(|l| l.ambiguous_with.contains(&s.id)));
    }
}

#[test]
fn the_same_process_id_tells_which_logon_a_line_reports() {
    let line = |clock, client, pid| {
        let text = format!("Accepted password for bob from {client} port 1 ssh2");
        let mut line = ssh(clock, &text);
        line.process_id = pid;
        line
    };
    let all = run(vec![
        sshd(4624, "10:00:00", "0xa", "8", "0x1F"),
        line("10:00:02", "10.0.0.9", 0x2e),
        sshd(4624, "10:00:05", "0xb", "8", "0x2E"),
        line("10:00:05", "10.0.0.8", 0x1f),
    ]);
    let from: Vec<_> = all.iter().map(|s| s.from_ip).collect();
    assert_eq!(from, [Some(ip("10.0.0.8")), Some(ip("10.0.0.9"))]);
    assert!(all
        .iter()
        .all(|s| s.address_by_time && s.by_time.contains(&Method::Ssh)));
}

#[test]
fn a_line_prefers_the_kind_of_logon_it_makes() {
    let accepted = "Accepted publickey for bob from 10.0.0.9 port 1 ssh2";
    let shell = r"shell (CORP\bob clientIP: 10.0.0.9)";
    let all = run(vec![
        logon("10:00:03", "0x1", "3", "10.0.0.9"),
        logon("10:00:01", "0x2", "3", "-"),
        sshd(4624, "10:00:00", "0x3", "3", "-"),
        ssh("10:00:03", accepted),
        winrm("10:00:03", shell, ""),
    ]);
    let named: Vec<_> = all
        .iter()
        .map(|s| (s.key.unwrap().logon.0, methods(s)))
        .collect();
    assert_eq!(
        named,
        [
            (3, vec![Method::Ssh]),
            (2, vec![Method::WinRm]),
            (1, vec![Method::Network])
        ]
    );
}

#[test]
fn every_openssh_server_process_counts_as_sshd() {
    for (name, remote) in [
        ("sshd.exe", true),
        ("SSHD-Session.exe", true),
        ("sshd-auth.exe", true),
        ("notsshd.exe", false),
        ("sshd.exe.old", false),
    ] {
        let path = format!(r"C:\Program Files\OpenSSH\{name}");
        let fields = [
            ("LogonType", "3"),
            ("SubjectLogonId", "0x3e7"),
            ("ProcessName", path.as_str()),
        ];
        let s = only(vec![bob(4624, "10:00:00", "0x1", &fields)]);
        assert_eq!(s.is_remote(), remote, "{name}");
    }
}

// Who asked for a logon

const SVCHOST: (&str, &str) = ("ProcessName", r"C:\Windows\System32\svchost.exe");

fn asked(clock: &str, id: &str, kind: &str, by: &str, more: &[(&str, &str)]) -> RawEvent {
    let mut fields = more.to_vec();
    fields.extend([("LogonType", kind), ("SubjectLogonId", by)]);
    bob(4624, clock, id, &fields)
}

#[test]
fn the_logon_that_asked_for_another_is_kept() {
    for (by, kept) in [
        ("0x111", Some(LogonId(0x111))),
        ("0x3e7", None),
        ("0x3e5", None),
        ("0x0", None),
        ("-", None),
        ("0xffffffffffffffff", Some(LogonId(u64::MAX))),
    ] {
        let s = only(vec![asked("10:00:00", "0x222", "2", by, &[SVCHOST])]);
        assert_eq!(s.asked_by, kept, "{by}");
    }
    // A second record of a session can say it when the first does not.
    let s = only(vec![
        asked("10:00:00", "0x222", "9", "0x0", &[]),
        asked("10:00:01", "0x222", "9", "0x111", &[]),
    ]);
    assert_eq!(s.asked_by, Some(LogonId(0x111)));
    let mut failed = asked("10:00:00", "0x0", "2", "0x111", &[]);
    failed.event_id = 4625;
    assert_eq!(only(vec![failed]).asked_by, Some(LogonId(0x111)));
}

/// The session it was made in is one alone that was open in that boot.
#[test]
fn a_logon_was_made_in_the_only_session_of_the_one_that_asked() {
    let first = || logon("09:00:00", "0x111", "10", "10.0.0.7");
    let runas = || asked("10:00:00", "0x222", "2", "0x111", &[SVCHOST]);
    let made_in = |events: Vec<RawEvent>| {
        let all = run(events);
        let of = |id| {
            all.iter()
                .find(|s| s.key.is_some_and(|key| key.logon == LogonId(id)))
        };
        let first = of(0x111).map(|s| s.id.clone());
        let runas = of(0x222).unwrap();
        assert_eq!(runas.asked_by, Some(LogonId(0x111)));
        runas.made_in.is_some() && runas.made_in == first
    };
    assert!(made_in(vec![first(), runas()]));
    assert!(!made_in(vec![runas()]));
    // One that had logged off, one that came later, one of another boot, and
    // an ID that was used twice.
    let off = || bob(4634, "09:30:00", "0x111", &[]);
    assert!(!made_in(vec![first(), off(), runas()]));
    let later = logon("11:00:00", "0x111", "10", "10.0.0.7");
    assert!(!made_in(vec![runas(), later]));
    assert!(!made_in(vec![first(), boot("09:30:00"), runas()]));
    let again = logon("09:40:00", "0x111", "10", "10.0.0.8");
    assert!(!made_in(vec![first(), off(), again, runas()]));
    // Nothing shows that it is the same boot.
    let all = sessions(&host_covering(vec![first(), runas()], "09:30:00"));
    assert!(all.iter().all(|s| s.made_in.is_none()), "{all:#?}");
}

/// Windows asks for who signs in at the logon screen, by one of its own
/// programs. A tool that runs as the system can ask for one as well.
#[test]
fn a_logon_at_the_screen_is_one_that_windows_asked_for() {
    let at_screen = |kind, by, program: &str| {
        let more = [("ProcessName", program)];
        only(vec![asked("10:00:00", "0x222", kind, by, &more)]).at_screen
    };
    for program in [
        r"C:\Windows\System32\svchost.exe",
        r"C:\WINDOWS\system32\winlogon.exe",
        r"D:\Windows\System32\lsass.exe",
        "-",
        "",
    ] {
        for kind in ["2", "11"] {
            assert!(at_screen(kind, "0x3e7", program), "{program}");
            assert!(!at_screen(kind, "0x111", program), "{program}");
            assert!(!at_screen(kind, "0x3e5", program), "{program}");
            assert!(!at_screen(kind, "0x0", program), "{program}");
        }
        assert!(!at_screen("9", "0x3e7", program), "{program}");
        assert!(at_screen("7", "0x3e7", program), "{program}");
        assert!(at_screen("7", "0x0", program), "{program}");
        assert!(!at_screen("7", "0x111", program), "{program}");
    }
    for program in [
        r"C:\Windows\PSEXESVC.exe",
        r"C:\Windows\System32\consent.exe",
        r"C:\Temp\svchost.exe",
        r"C:\Temp\Windows\System32\svchost.exe",
        r"\\10.0.0.7\Windows\System32\svchost.exe",
        r"C:\Windows\System32\svchost.exe ",
    ] {
        assert!(!at_screen("2", "0x3e7", program), "{program}");
    }
    // One from another computer is not at this one.
    let far = [SVCHOST, ("IpAddress", "10.0.0.7")];
    assert!(!only(vec![asked("10:00:00", "0x222", "2", "0x3e7", &far)]).at_screen);
}

// A desktop taken up again with no address in the record

fn numbered(id: u32, clock: &str, address: &str, number: &str) -> RawEvent {
    let fields = [
        ("User", r"CORP\bob"),
        ("Address", address),
        ("SessionID", number),
    ];
    event(LSM, id, clock, &fields)
}

#[test]
fn a_desktop_taken_up_without_an_address_is_kept_as_what_it_is() {
    for (address, remote, method) in [
        ("LOCAL", false, Method::Console),
        ("local", false, Method::Console),
        ("", true, Method::Rdp),
        ("-", true, Method::Rdp),
        ("somewhere", true, Method::Rdp),
    ] {
        let s = only(vec![
            numbered(25, "10:00:00", address, "2"),
            numbered(24, "10:30:00", address, "2"),
        ]);
        assert!(s.reconnect && s.key.is_none(), "{address:?}");
        assert_eq!((s.is_remote(), s.from_ip), (remote, None), "{address:?}");
        assert_eq!(methods(&s), [method], "{address:?}");
        assert_eq!((s.desktop, s.end), (Some(2), Some(time("10:30:00"))));
        assert_eq!((s.at_screen, s.sources.len()), (!remote, 2));
    }
}

#[test]
fn a_desktop_taken_up_at_the_host_is_the_unlock_that_it_made() {
    let unlock = |clock, id, ip| logon(clock, id, "7", ip);
    let console = |clock| numbered(25, clock, "LOCAL", "1");
    for ip in ["-", "127.0.0.1", "::1"] {
        let s = only(vec![unlock("10:00:00", "0x1", ip), console("10:00:01")]);
        assert!(s.reconnect && s.key.is_some() && !s.is_remote(), "{s:#?}");
        assert_eq!((methods(&s), s.desktop), (vec![Method::Console], Some(1)));
        assert_eq!(s.sources.len(), 2);
    }
    let apart = |events: Vec<RawEvent>, may_be: usize| {
        let all = run(events);
        let of: Vec<_> = all.iter().filter(|s| s.key.is_none()).collect();
        assert_eq!(of.len(), 1, "{all:#?}");
        assert_eq!(of[0].ambiguous_with.len(), may_be, "{all:#?}");
        let mut unlocks = all.iter().filter(|s| s.logon_type == Some(7));
        assert!(unlocks.all(|s| !s.reconnect || s.is_remote()), "{all:#?}");
    };
    let first = || unlock("10:00:00", "0x1", "-");
    // Two that it can be, one from elsewhere, one too early, another's line
    // near.
    apart(
        vec![first(), unlock("10:00:02", "0x2", "-"), console("10:00:01")],
        2,
    );
    apart(
        vec![unlock("10:00:00", "0x1", "10.0.0.7"), console("10:00:01")],
        0,
    );
    apart(vec![unlock("09:59:00", "0x1", "-"), console("10:00:01")], 0);
    let other = numbered(25, "10:00:03", "", "2");
    let all = run(vec![first(), console("10:00:01"), other]);
    assert!(
        all.iter().all(|s| s.key.is_none() == s.reconnect),
        "{all:#?}"
    );
}

/// The window of a virtual machine makes a logon of type 10, in two halves.
#[test]
fn a_desktop_taken_up_by_nobody_named_is_the_logon_that_it_made() {
    let half = |id, other| {
        let fields = [
            ("LogonType", "10"),
            ("IpAddress", "0.0.0.0"),
            ("TargetLinkedLogonId", other),
        ];
        bob(4624, "10:00:00", id, &fields)
    };
    let window = || numbered(25, "10:00:01", "", "2");
    let all = run(vec![half("0xa1", "0xb2"), half("0xb2", "0xa1"), window()]);
    assert_eq!(all.len(), 2);
    for s in &all {
        assert!(s.reconnect && s.is_remote() && s.from_ip.is_none());
        assert_eq!((methods(s), s.desktop), (vec![Method::Rdp], Some(2)));
    }
    // An unlock can be of somebody at the host.
    let all = run(vec![logon("10:00:00", "0x1", "7", "-"), window()]);
    let alone = all.iter().find(|s| s.key.is_none()).unwrap();
    assert_eq!((all.len(), alone.ambiguous_with.len()), (2, 1));
}

/// It is no second desktop beside the one that it took up.
#[test]
fn a_desktop_that_is_there_already_is_not_counted_twice() {
    let doubled = |events| {
        let all = run(events);
        let back = all.iter().find(|s| s.key.is_none());
        back.unwrap().is_double
    };
    let back = || numbered(25, "12:00:00", "LOCAL", "1");
    let console = || logon("09:00:00", "0x1", "2", "-");
    assert!(doubled(vec![console(), back()]));
    assert!(!doubled(vec![back()]));
    assert!(!doubled(vec![
        console(),
        bob(4634, "10:00:00", "0x1", &[]),
        back()
    ]));
    assert!(!doubled(vec![
        logon("09:00:00", "0x1", "3", "10.0.0.7"),
        back()
    ]));
    assert!(!doubled(vec![console(), boot("10:00:00"), back()]));
    // Its number says which desktop a logon by Remote Desktop has.
    for (number, is) in [("1", true), ("2", false)] {
        let rdp = logon("09:00:00", "0x1", "10", "10.0.0.7");
        let line = numbered(21, "09:00:01", "10.0.0.7", number);
        assert_eq!(doubled(vec![rdp, line, back()]), is, "{number}");
    }
    // One with an address stays as it was.
    let far = numbered(25, "12:00:00", "10.0.0.9", "1");
    assert!(!doubled(vec![console(), far]));
}

// A new desktop with no address in the record, and no 4624

#[test]
fn a_new_desktop_whose_4624_is_gone_is_kept_without_a_source() {
    for id in [21, 22] {
        for (address, at_screen, method) in [
            ("", false, Method::Other),
            ("-", false, Method::Other),
            ("LOCAL", true, Method::Console),
        ] {
            let s = only(vec![
                numbered(id, "10:00:00", address, "2"),
                numbered(24, "10:30:00", address, "2"),
            ]);
            assert!(!s.is_remote() && !s.reconnect, "{id} {address:?}");
            assert_eq!((s.key, s.from_ip, s.desktop), (None, None, Some(2)));
            assert_eq!((methods(&s), s.at_screen), (vec![method], at_screen));
            assert_eq!((s.end, s.sources.len()), (Some(time("10:30:00")), 2));
        }
    }
}

/// The start of the shell follows the logon, and says nothing new.
#[test]
fn a_shell_that_starts_in_a_known_desktop_is_no_other_logon() {
    let line = |id, clock, number| numbered(id, clock, "", number);
    for address in ["", "LOCAL", "10.0.0.7"] {
        let events = [21, 22].map(|id| numbered(id, "10:00:00", address, "2"));
        assert_eq!(run(events.to_vec()).len(), 1, "{address:?}");
    }
    // Late, and after a disconnection.
    let late = vec![
        line(21, "10:00:00", "2"),
        line(24, "10:20:00", "2"),
        line(22, "10:40:00", "2"),
    ];
    assert_eq!(run(late).len(), 1);
    // Another desktop, the next one of the number, another user, another boot.
    let two = |more: Vec<RawEvent>| {
        let mut events = vec![line(21, "10:00:00", "2")];
        events.extend(more);
        assert_eq!(run(events).len(), 2);
    };
    two(vec![line(22, "10:40:00", "3")]);
    two(vec![line(23, "10:20:00", "2"), line(22, "10:40:00", "2")]);
    two(vec![boot("10:20:00"), line(22, "10:40:00", "2")]);
    let eve = [("User", r"CORP\eve"), ("Address", ""), ("SessionID", "2")];
    two(vec![event(LSM, 22, "10:40:00", &eve)]);
    // One with an address is of a client, as a 21 is.
    let far = only(vec![numbered(22, "10:00:00", "10.0.0.7", "2")]);
    assert_eq!((far.is_remote(), far.reconnect), (true, false));
}

#[test]
fn a_new_desktop_that_a_4624_shows_is_not_shown_twice() {
    for (kind, address) in [("2", "LOCAL"), ("11", "LOCAL"), ("10", ""), ("12", "")] {
        for id in [21, 22] {
            let s = only(vec![
                logon("10:00:00", "0x1", kind, "-"),
                numbered(id, "10:00:01", address, "2"),
            ]);
            assert!(s.key.is_some() && !s.reconnect, "{kind}");
            assert_eq!((s.sources.len(), s.desktop), (2, Some(2)), "{kind}");
        }
    }
}

/// A time alone does not make it that of another computer.
#[test]
fn a_new_desktop_without_a_source_is_joined_to_no_logon_from_elsewhere() {
    for (kind, ip) in [("3", "10.0.0.7"), ("10", "10.0.0.7"), ("7", "10.0.0.7")] {
        for address in ["", "LOCAL"] {
            let all = run(vec![
                logon("10:00:00", "0x1", kind, ip),
                numbered(21, "10:00:01", address, "2"),
            ]);
            assert_eq!(all.len(), 2, "{kind} {address:?}");
            let alone = all.iter().find(|s| s.key.is_none()).unwrap();
            assert!(!alone.is_remote() && alone.ambiguous_with.is_empty());
            assert!(all.iter().all(|s| s.sources.len() == 1));
        }
    }
    // Nor to one that `runas` made, and one that it may be is listed.
    let runas = asked("10:00:00", "0x1", "2", "0x111", &[SVCHOST]);
    assert_eq!(
        run(vec![runas, numbered(21, "10:00:01", "LOCAL", "2")]).len(),
        2
    );
    let two = run(vec![
        logon("10:00:00", "0x1", "10", "-"),
        logon("10:00:02", "0x2", "10", "-"),
        numbered(21, "10:00:01", "", "2"),
    ]);
    let alone = two.iter().find(|s| s.key.is_none()).unwrap();
    assert_eq!((two.len(), alone.ambiguous_with.len()), (3, 2));
}

// Integration, round 3

/// P3: an unlock can be in the window of a Remote Desktop client.
#[test]
fn an_unlock_beside_an_open_remote_desktop_is_not_said_to_be_at_the_host() {
    let unlock = |events: Vec<RawEvent>| {
        let mut events = events;
        events.push(bob(4624, "12:00:00", "0x7", &[("LogonType", "7")]));
        let all = run(events);
        let s = all
            .into_iter()
            .find(|s| s.key.is_some_and(|k| k.logon == LogonId(7)));
        s.unwrap().at_screen
    };
    let far = || logon("10:00:00", "0x1", "10", "10.0.0.7");
    assert!(unlock(vec![]));
    assert!(!unlock(vec![far()]));
    assert!(!unlock(vec![numbered(25, "10:00:00", "10.0.0.7", "2")]));
    assert!(!unlock(vec![numbered(25, "10:00:00", "", "2")]));
    // It ended, it is of another boot or user, or came later.
    assert!(unlock(vec![far(), bob(4634, "11:00:00", "0x1", &[])]));
    assert!(unlock(vec![far(), boot("11:00:00")]));
    let eve = [
        ("LogonType", "10"),
        ("TargetUserName", "eve"),
        ("IpAddress", "10.0.0.7"),
    ];
    assert!(unlock(vec![bob(4624, "10:00:00", "0x1", &eve)]));
    assert!(unlock(vec![logon("12:00:01", "0x1", "10", "10.0.0.7")]));
    // A share is no desktop, and a record of the console says where it was.
    assert!(unlock(vec![logon("10:00:00", "0x1", "3", "10.0.0.7")]));
    assert!(unlock(vec![far(), numbered(25, "12:00:01", "LOCAL", "3")]));
}

/// P4.
#[test]
fn the_halves_of_an_unlock_are_one_return() {
    let half = |id: &str, linked: &str| {
        let fields = [
            ("LogonType", "7"),
            ("IpAddress", "10.0.0.7"),
            ("TargetLinkedLogonId", linked),
        ];
        bob(4624, "11:00:00", id, &fields)
    };
    for more in [vec![], vec![numbered(25, "11:00:01", "10.0.0.7", "2")]] {
        let halves = vec![half("0x7", "0x8"), half("0x8", "0x7")];
        let all = run([halves, more].concat());
        assert!(all.iter().all(|s| s.reconnect));
        let second: Vec<bool> = all.iter().map(|s| s.is_second_half).collect();
        assert_eq!(second, [false, true]);
    }
    let all = run(vec![half("0x7", "0x8"), half("0x9", "0x7")]);
    assert!(all.iter().all(|s| !s.is_second_half));
}
