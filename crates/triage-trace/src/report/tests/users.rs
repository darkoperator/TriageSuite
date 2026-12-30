//! `--user` against records that give a SID and no name.

use super::*;

const EVE: &str = "S-1-5-21-1-2-3-1105";

/// A script block, whose record gives the user as a SID.
fn script(clock: &str, sid: &str, text: &str) -> RawEvent {
    let fields = [
        ("ScriptBlockText", text),
        ("ScriptBlockId", text),
        ("MessageNumber", "1"),
        ("MessageTotal", "1"),
    ];
    let mut e = at(
        "Microsoft-Windows-PowerShell/Operational",
        4104,
        clock,
        &fields,
    );
    (e.user_sid, e.process_id) = (sid.into(), 0x777);
    e
}

fn scripts(trace: &Trace) -> Vec<&str> {
    trace.actions.iter().map(|a| &*a.command_line).collect()
}

#[test]
fn a_sid_is_known_by_a_logon_outside_of_the_window() {
    let events = vec![
        logon("08:00:00", "bob", "0x111", "10.0.0.7"),
        logoff("08:30:00", "bob", "0x111"),
        script("10:10:00", BOB, "iex evil"),
        script("10:11:00", EVE, "hers"),
    ];
    for opts in [on("WS01"), between(on("WS01"), "10:00:00", "11:00:00")] {
        let trace = report(vec![ws(events.clone())], &of("bob", opts));
        assert_eq!(scripts(&trace), ["iex evil"]);
        let left = gap(&trace, "user_only");
        assert!(
            left.summary
                .contains("1 of the actions with only a SID that no record names"),
            "{}",
            left.summary
        );
        assert_eq!(left.items, [format!("{EVE} (1)")]);
    }
}

#[test]
fn a_sid_is_known_by_any_record_of_any_host() {
    let named = |clock| {
        let e = process(clock, "bob", "0x222", r"C:\Windows\a.exe", "a");
        with(e, &[("SubjectUserSid", BOB)])
    };
    let of_bob = |hosts| report(hosts, &of(r"corp\bob", on("WS01")));
    let evil = script("10:10:00", BOB, "iex evil");
    let trace = of_bob(vec![ws(vec![named("09:00:00"), evil.clone()])]);
    assert_eq!(scripts(&trace), ["a", "iex evil"]);
    let other = host("FS02", "10.0.0.9", vec![named("12:00:00")]);
    let trace = of_bob(vec![ws(vec![evil.clone()]), other]);
    assert_eq!(scripts(&trace), ["iex evil"]);
    // The other way round: the SID is asked for, and a record gives the name.
    let trace = report(
        vec![ws(vec![
            named("09:00:00"),
            evil,
            process("09:01:00", "bob", "0x333", r"C:\b.exe", "b"),
        ])],
        &of(BOB, on("WS01")),
    );
    assert_eq!(scripts(&trace), ["a", "b", "iex evil"]);
}

/// Every computer has the SID of SYSTEM.
#[test]
fn a_sid_that_every_host_has_is_not_learned_from_another() {
    let system = |clock, name: &str| {
        let e = process(clock, name, "0x3e7", r"C:\Windows\a.exe", name);
        with(e, &[("SubjectUserSid", "S-1-5-18")])
    };
    let hosts = || {
        vec![
            ws(vec![
                system("09:00:00", "WS01$"),
                script("10:00:00", "S-1-5-18", "s"),
            ]),
            host("FS02", "10.0.0.9", vec![system("09:00:00", "FS02$")]),
        ]
    };
    assert_eq!(scripts(&report(hosts(), &of("FS02$", on("WS01")))), [""; 0]);
    assert_eq!(
        scripts(&report(hosts(), &of("WS01$", on("WS01")))),
        ["WS01$", "s"]
    );
}

/// `user` of `domain`, whose record gives the SID, too.
fn known(clock: &str, domain: &str, user: &str, sid: &str) -> RawEvent {
    let line = format!("{domain}-{user}");
    let id = format!("0x{}", clock.replace(':', ""));
    let e = process(clock, user, &id, r"C:\Windows\a.exe", &line);
    with(e, &[("SubjectDomainName", domain), ("SubjectUserSid", sid)])
}

const OTHER: &str = "S-1-5-21-9-9-9-1104";

/// `OTHER.TEST` can be the DNS name of `CORP`, for all that is known. That is
/// no ground to take in all that a SID did.
#[test]
fn a_sid_is_learned_only_from_a_domain_that_is_surely_the_one() {
    let events = vec![
        known("09:00:00", "CORP", "bob", BOB),
        known("09:01:00", "OTHER", "bob", OTHER),
        known("09:02:00", "OTHER.TEST", "bob", OTHER),
        script("10:00:00", BOB, "by corp"),
        script("10:01:00", OTHER, "by other"),
    ];
    let trace = report(vec![ws(events)], &of(r"corp\bob", on("WS01")));
    assert_eq!(scripts(&trace), ["CORP-bob", "OTHER.TEST-bob", "by corp"]);
    let left = gap(&trace, "user_only");
    let other = format!(r"other.test\bob ({})", OTHER.to_lowercase());
    assert!(left.summary.contains(&other), "{}", left.summary);
    assert!(left.items.iter().any(|item| item.contains(&other)));
}

#[test]
fn an_account_of_a_host_is_none_of_a_domain() {
    let (own, of_domain) = ("S-1-5-21-7-7-7-500", "S-1-5-21-1-2-3-500");
    let events = || {
        vec![
            known("09:00:00", "WS01", "adm", own),
            known("09:01:00", "CORP.TEST", "adm", of_domain),
            script("10:00:00", own, "own"),
            script("10:01:00", of_domain, "domain"),
        ]
    };
    let own = report(vec![ws(events())], &of(r"WS01\adm", on("WS01")));
    assert_eq!(scripts(&own), ["WS01-adm", "own"]);
    assert!(!gap(&own, "user_only").summary.contains("corp.test"));
    let domain = report(vec![ws(events())], &of("adm@corp.test", on("WS01")));
    assert_eq!(scripts(&domain), ["CORP.TEST-adm", "domain"]);
}

/// `Computer` in the records gives a host's full name, and an account of the
/// host has the short one, at most 15 characters of it.
#[test]
fn the_full_name_of_a_host_means_its_own_accounts() {
    for (name, short) in [
        ("WS01", "WS01"),
        ("WORKSTATION-NUMBER-1", "WORKSTATION-NUM"),
    ] {
        let own = "S-1-5-21-7-7-7-1001";
        let events = vec![
            known("09:00:00", short, "bob", own),
            known("09:01:00", "CORP", "bob", BOB),
            script("10:00:00", own, "own"),
            script("10:01:00", BOB, "domain"),
        ];
        for domain in [format!("{name}.corp.test"), name.to_owned()] {
            let hosts = vec![host(name, "10.0.0.5", events.clone())];
            let trace = report(hosts, &of(&format!(r"{domain}\bob"), on(name)));
            assert_eq!(
                scripts(&trace),
                [&*format!("{short}-bob"), "own"],
                "{domain}"
            );
        }
    }
}
