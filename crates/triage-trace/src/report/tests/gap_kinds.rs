use super::*;

const DAY: (&str, &str) = ("00:00:00", "23:59:59");

fn whole_day() -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    Some((time(DAY.0), time(DAY.1)))
}

/// The lead with an intact log of every channel, and no events.
fn complete() -> Host {
    let mut host = ws(vec![]);
    let logs = crate::event::WANTED.iter();
    host.coverage = logs.map(|(channel, _)| log(channel, whole_day())).collect();
    host.coverage.push(log("SYSTEM hive", None));
    host.coverage.push(log("Prefetch", None));
    host
}

fn log_of<'a>(host: &'a mut Host, channel: &str) -> &'a mut Coverage {
    let mut logs = host.coverage.iter_mut();
    logs.find(|c| c.channel == channel).unwrap()
}

fn full_day() -> Options {
    between(on("WS01"), DAY.0, DAY.1)
}

#[test]
fn a_complete_capture_misses_nothing_but_events() {
    let trace = report(vec![complete()], &full_day());
    let kinds: Vec<_> = trace.gaps.iter().map(|gap| gap.kind).collect();
    assert_eq!(kinds, ["no_events_found", "no_domain_controller"]);
    assert_eq!(trace.unread_logs, 0);
}

#[test]
fn log_missing() {
    let mut host = complete();
    host.coverage
        .retain(|c| c.channel != "Security" && c.channel != SYSMON);
    let trace = report(vec![host], &full_day());
    let missing: Vec<_> = trace
        .gaps
        .iter()
        .filter(|gap| gap.kind == "log_missing")
        .map(|gap| (&gap.items[..], &*gap.summary))
        .collect();
    assert_eq!(missing.len(), 2, "{missing:#?}");
    assert_eq!(missing[0].0, ["Security"]);
    assert_eq!(missing[1].0, [SYSMON]);
    assert_eq!(missing[1].1, "1 source of WS01 not in the capture: Sysmon");
    // A log that is not there says nothing about events.
    let none = gap(&trace, "no_events_found");
    assert!(!none.summary.contains(" Security 4") && !none.summary.contains("Sysmon"));
}

#[test]
fn log_empty() {
    let mut host = complete();
    let security = log_of(&mut host, "Security");
    (security.first, security.last) = (None, None);
    let trace = report(vec![host], &full_day());
    let empty = gap(&trace, "log_empty");
    assert!(empty
        .summary
        .contains("the Security log of WS01 has no records"));
    assert_eq!(empty.sources[0].file, "Security.evtx");
    assert!(!has(&trace, "log_missing"));
}

#[test]
fn starts_late() {
    let mut host = complete();
    log_of(&mut host, "Security").first = Some(time("13:20:04"));
    log_of(&mut host, SYSMON).first = Some(time("14:00:00"));
    let trace = report(vec![host.clone()], &full_day());
    let late = gap(&trace, "starts_late");
    assert!(
        late.summary
            .starts_with("the Security log of WS01 starts at 2026-03-11T13:20:04Z"),
        "{}",
        late.summary
    );
    assert_eq!(late.time, Some(time("13:20:04")));
    let late: Vec<_> = trace
        .gaps
        .iter()
        .filter(|g| g.kind == "starts_late")
        .collect();
    assert_eq!(late[1].items.len(), 1);
    // An older file of the same log covers it.
    host.coverage.push(log("security", whole_day()));
    log_of(&mut host, SYSMON).first = Some(time(DAY.0));
    assert!(!has(&report(vec![host], &full_day()), "starts_late"));
}

#[test]
fn ends_early() {
    let mut host = complete();
    log_of(&mut host, "Security").last = Some(time("13:20:04"));
    let trace = report(vec![host], &full_day());
    let end = gap(&trace, "ends_early");
    assert!(
        end.summary.contains("2026-03-11T13:20:04Z"),
        "{}",
        end.summary
    );

    let mut host = complete();
    for c in &mut host.coverage {
        c.last = c.last.map(|_| time("20:00:00"));
    }
    let trace = report(vec![host], &full_day());
    assert!(gap(&trace, "ends_early")
        .summary
        .contains("the logs of WS01 end"));
}

#[test]
fn cleared() {
    let by = [("SubjectUserName", "eve"), ("SubjectDomainName", "CORP")];
    let of = |channel| [&by[..], &[("Channel", channel)]].concat();
    let events = vec![
        at("Security", 1102, "09:00:00", &by),
        at("Security", 1102, "12:00:00", &by),
        at("System", 104, "12:00:01", &of("System")),
        at("System", 104, "12:00:02", &of("Application")),
        at("System", 104, "15:00:00", &[("Channel", "Setup")]),
    ];
    let mut host = complete();
    host.events = ws(events).events;
    let window = between(on("WS01"), "10:00:00", "11:00:00");
    let trace = report(vec![host], &window);
    let found: Vec<_> = trace.gaps.iter().filter(|g| g.kind == "cleared").collect();
    // What was cleared after the window held the window's records.
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_eq!(found[0].items, ["Application", "Security", "System"]);
    assert_eq!(found[0].account, r"CORP\eve");
    assert_eq!(found[0].time, Some(time("12:00:00")));
    assert_eq!(found[0].sources.len(), 3);
    assert!(found[1].summary.contains("Setup") && found[1].summary.contains("not recorded"));
}

#[test]
fn records_skipped_and_logs_unread() {
    let mut host = complete();
    log_of(&mut host, "Security").skipped = ReadReport {
        chunks_skipped: 2,
        records_skipped: 7,
        ..ReadReport::default()
    };
    log_of(&mut host, SYSMON).error = Some("not an event log".into());
    log_of(&mut host, "SYSTEM hive").error = Some("dirty".into());
    log_of(&mut host, "Prefetch").error = Some("bad".into());
    let mut other = log("Application", None);
    other.error = Some("bad".into());
    host.coverage.push(other);
    let mut forwarded = log("ForwardedEvents", None);
    forwarded.error = Some("not read".into());
    host.coverage.push(forwarded);
    let trace = report(vec![host], &full_day());
    let skipped = gap(&trace, "records_skipped");
    assert_eq!(skipped.count, Some(9));
    assert!(
        skipped.summary.contains("the Security log"),
        "{}",
        skipped.summary
    );
    assert!(gap(&trace, "log_unread")
        .summary
        .contains("not an event log"));
    for kind in [
        "hive_unread",
        "prefetch_unread",
        "other_logs_damaged",
        "forwarded_events",
    ] {
        assert!(has(&trace, kind), "{kind}");
    }
    // Any log counts, whatever its name; forwarded events are not used.
    assert_eq!((trace.unread_logs, trace.unread_sources), (3, 2));
}

#[test]
fn notes_on_a_source_are_no_failures() {
    let mut host = complete();
    for file in 0..12 {
        let mut note = log("notes", None);
        note.file = format!("ws/P{file}.pf").into();
        note.error = Some("run time 0xff is out of range".into());
        host.coverage.push(note);
    }
    let trace = report(vec![host], &full_day());
    assert_eq!((trace.unread_logs, trace.unread_sources), (0, 0));
    let note = gap(&trace, "source_notes");
    assert_eq!(note.count, Some(12));
    for text in ["P0.pf", "P9.pf", "2 more"] {
        assert!(note.summary.contains(text), "{}", note.summary);
    }
    assert!(!note.summary.contains("P10.pf"), "{}", note.summary);
}

#[test]
fn a_report_on_another_name_than_the_one_asked_for_says_why() {
    let mut host = complete();
    host.computers = vec!["OLD01".into(), "WS01.corp.test".into()];
    let ask = |name: &str| {
        let trace = report(vec![host.clone()], &on(name));
        assert_eq!(trace.lead, "WS01", "{name}");
        trace.gaps.first().unwrap().clone()
    };
    let gap = ask("old01");
    assert_eq!(gap.kind, "other_name_asked");
    for text in [
        "asked for old01",
        "report is on WS01",
        "OLD01, WS01.corp.test",
    ] {
        assert!(gap.summary.contains(text), "{}", gap.summary);
    }
    for own in ["WS01", "ws01.corp.test", r"\\WS01", "WS01$"] {
        assert_ne!(ask(own).kind, "other_name_asked", "{own}");
    }
}

/// What had to be escaped is not the name any more.
#[test]
fn a_name_that_cannot_be_typed_is_not_offered() {
    let ask = |names: [&str; 2]| {
        let names = names.map(String::from).to_vec();
        TraceError::AmbiguousHost { names }.to_string()
    };
    assert!(ask(["WS01.a.test", "WS01.b.test"]).ends_with("trace one of them"));
    let text = ask(["WS01.a.test", "WS01.$(x)"]);
    assert!(
        text.ends_with("can be traced by name: WS01.a.test"),
        "{text}"
    );
    let text = ask(["WS01.`x`", "WS01.$(x)"]);
    assert!(!text.contains("trace"), "{text}");
}

/// The records use one name alone: they are not the reason.
#[test]
fn the_hive_or_a_cut_name_is_the_reason_when_the_records_are_not() {
    let mut host = complete();
    host.hive_name = Some("OLD01".into());
    let why = |host: &Host, name: &str| {
        let trace = report(vec![host.clone()], &on(name));
        gap(&trace, "other_name_asked").summary.clone()
    };
    let text = why(&host, "old01");
    assert!(text.contains("whose SYSTEM hive has that name"), "{text}");
    host.name = "LAPTOP-ENGINEERING-07".into();
    host.fqdn = "LAPTOP-ENGINEERING-07.corp.test".into();
    host.computers = vec![host.fqdn.clone()];
    host.hive_name = Some("LAPTOP-ENGINEER".into());
    let text = why(&host, "laptop-engineer");
    assert!(text.contains("its name cut to the length"), "{text}");
}

/// A name is typed after `--host`, and it can hold anything.
#[test]
fn a_name_to_ask_for_runs_nothing_in_a_shell() {
    for (name, typed) in [
        ("WS01.corp.test", "WS01.corp.test"),
        ("WS01 (2)", "\"WS01 (2)\""),
        (
            "a$(x)`y`\"!%&",
            r#""a\u{24}(x)\u{60}y\u{60}\u{22}\u{21}\u{25}\u{26}""#,
        ),
    ] {
        assert_eq!(gaps::to_type(name), typed);
    }
}

#[test]
fn no_events_found() {
    let mut host = complete();
    host.events = ws(vec![process("10:00:00", "bob", "0x5", r"C:\a.exe", "a")]).events;
    let none = |window: &Options| {
        let trace = report(vec![host.clone()], window);
        gap(&trace, "no_events_found").clone()
    };
    let gap = none(&full_day());
    // What it does not mean comes first: a long list is cut at its end.
    assert!(
        gap.summary.starts_with(
            "no records of these kinds on WS01 in the window (their logs are there, and do not \
             say why; another log can still show the same): Security 4624 (logons); "
        ),
        "{}",
        gap.summary
    );
    assert!(gap
        .items
        .contains(&"Security 5140, 5145 (share access)".to_owned()));
    assert!(gap.items.contains(&"Sysmon 1, 3".to_owned()));
    let creation = "Security 4688 (process creation)".to_owned();
    assert!(!gap.items.contains(&creation));
    let earlier = none(&between(on("WS01"), "08:00:00", "09:00:00"));
    assert!(earlier.items.contains(&creation));
}

#[test]
fn clock_skew() {
    let guid = "{11111111-aaaa-bbbb-cccc-000000000001}";
    let hosts = vec![
        ws(vec![]),
        host(
            "FS02",
            "10.0.0.9",
            vec![with(
                logon("09:58:30", "bob", "0x5", "10.0.0.5"),
                &[("LogonGuid", guid)],
            )],
        ),
        dc(vec![with(
            ticket("10:00:00", "bob", "FS02$", "10.0.0.5"),
            &[("LogonGuid", guid)],
        )]),
    ];
    let trace = report(hosts, &on("WS01"));
    let skew = gap(&trace, "clock_skew");
    assert_eq!(skew.host, "FS02");
    assert!(
        skew.summary.contains("90 seconds behind"),
        "{}",
        skew.summary
    );
}

#[test]
fn address_conflict() {
    let hosts = vec![ws(vec![]), host("FS02", "10.0.0.5", vec![])];
    let trace = report(hosts, &on("WS01"));
    let conflict = gap(&trace, "address_conflict");
    assert_eq!(conflict.items, ["10.0.0.5: FS02, WS01"]);
    // One that is of no concern here is counted all the same.
    let hosts = vec![
        ws(vec![]),
        host("FS02", "10.0.0.9", vec![]),
        host("FS03", "10.0.0.9", vec![]),
    ];
    let trace = report(hosts, &on("WS01"));
    assert!(gap(&trace, "address_conflict")
        .summary
        .contains("in none of its rows"));
}

#[test]
fn several_computers() {
    let mut host = complete();
    host.computers = ["WS01.corp.test", "ws01.CORP.test", "OLD"]
        .map(String::from)
        .to_vec();
    let trace = report(vec![host.clone()], &full_day());
    assert_eq!(
        gap(&trace, "several_computers").items,
        ["WS01.corp.test", "OLD"]
    );
    // One that only older records have is a former name.
    host.computers = ["OLD", "WS01", "WS01.corp.test"].map(String::from).to_vec();
    let trace = report(vec![host], &full_day());
    assert!(!has(&trace, "several_computers"));
    assert_eq!(gap(&trace, "former_names").items, ["OLD"]);
}

#[test]
fn a_short_name_is_no_second_computer() {
    let mut host = complete();
    host.computers = ["ws01", "WS01.corp.test"].map(String::from).to_vec();
    let trace = report(vec![host.clone()], &full_day());
    assert!(!has(&trace, "several_computers"));
    host.computers.push("WS01.other.test".into());
    let trace = report(vec![host], &full_day());
    assert_eq!(
        gap(&trace, "several_computers").items,
        ["WS01.corp.test", "WS01.other.test"]
    );
}

/// The notes are there with the evidence they are about, and not without.
#[test]
fn notes_come_only_with_their_evidence() {
    const NOTES: [&str; 6] = [
        "ntlm_names_no_server",
        "tickets_are_reused",
        "collected_controllers_only",
        "prefetch_only",
        "no_command_lines",
        "no_domain_controller",
    ];
    let notes = |hosts: Vec<Host>| -> Vec<&'static str> {
        let trace = report(hosts, &on("WS01"));
        for gap in &trace.gaps {
            assert!(!gap.summary.contains("auditing off"), "{}", gap.summary);
        }
        let kinds = trace.gaps.iter().map(|gap| gap.kind);
        kinds.filter(|kind| NOTES.contains(kind)).collect()
    };
    let quiet = || {
        host(
            "DC01",
            "10.0.0.1",
            vec![ticket("10:00:00", "eve", "FS02$", "10.0.0.66")],
        )
    };
    assert_eq!(notes(vec![ws(vec![])]), ["no_domain_controller"]);
    assert_eq!(notes(vec![ws(vec![]), quiet()]), [""; 0]);
    let with_ticket = dc(vec![ticket("10:00:00", "bob", "FS02$", "10.0.0.5")]);
    assert_eq!(
        notes(vec![ws(vec![]), with_ticket]),
        ["collected_controllers_only", "tickets_are_reused"]
    );
    let ntlm = at(
        "Security",
        4776,
        "10:00:00",
        &[
            ("TargetUserName", "bob"),
            ("Workstation", "WS01"),
            ("Status", "0x0"),
        ],
    );
    let mut controller = quiet();
    let events = [controller.events.clone(), vec![ntlm]].concat();
    controller.events = host("DC01", "", events).events;
    assert_eq!(
        notes(vec![ws(vec![]), controller]),
        ["collected_controllers_only", "ntlm_names_no_server"]
    );
    let mut old = ws(vec![]);
    old.prefetch.push(PrefetchRun {
        exe: "A.EXE".into(),
        time: time("10:00:00"),
        file: "A.EXE-1.pf".into(),
    });
    assert_eq!(notes(vec![old]), ["prefetch_only", "no_domain_controller"]);
    let bare = ws(vec![process("10:00:00", "bob", "0x5", r"C:\a.exe", "")]);
    assert_eq!(
        notes(vec![bare]),
        ["no_command_lines", "no_domain_controller"]
    );
}

/// A controller that shows nothing of the lead is no proof that it went
/// nowhere, and the report says that nothing was found.
#[test]
fn a_controller_without_the_lead_is_named() {
    let other = host(
        "DC01",
        "10.0.0.1",
        vec![ticket("10:00:00", "eve", "FS02$", "10.0.0.66")],
    );
    let trace = report(vec![ws(vec![]), other], &on("WS01"));
    let none = trace
        .gaps
        .iter()
        .filter(|gap| gap.kind == "no_events_found");
    let mut none = none.filter(|gap| gap.items == ["DC01"]);
    assert!(none
        .next()
        .unwrap()
        .summary
        .starts_with("none found of WS01"));
    let address = gap(&trace, "unattributed_address");
    assert_eq!(
        (address.count, &*address.items[0]),
        (Some(1), "10.0.0.66 (1)")
    );
}

#[test]
fn some_processes_without_a_command_line_are_counted() {
    let run = |clock, line| process(clock, "bob", "0x5", r"C:\a.exe", line);
    let events = vec![
        run("10:00:00", "a"),
        run("10:01:00", ""),
        run("10:02:00", ""),
    ];
    let trace = report(vec![ws(events)], &on("WS01"));
    let bare = gap(&trace, "no_command_lines");
    assert_eq!(bare.count, Some(2));
    assert!(
        bare.summary
            .starts_with("2 of the 3 process records on WS01"),
        "{}",
        bare.summary
    );
}

/// A computer logs on to itself by such an address all day.
#[test]
fn a_computers_logons_to_itself_are_counted_apart() {
    let itself = logon("09:00:00", "DC01$", "0x5", "fe80::1");
    let trace = report(vec![ws(vec![]), dc(vec![itself])], &on("WS01"));
    let address = gap(&trace, "unattributed_address");
    assert_eq!(address.count, Some(1));
    assert!(
        address
            .summary
            .starts_with("1 logon of a computer's own account"),
        "{}",
        address.summary
    );

    let mut events: Vec<RawEvent> = (0..9)
        .map(|n| {
            logon(
                &format!("10:00:0{n}"),
                "DC01$",
                &format!("0x{n}1"),
                "fe80::1",
            )
        })
        .collect();
    events.push(logon("11:00:00", "eve", "0x99", "10.0.0.66"));
    events.push(logon("11:00:00", "eve", "0x98", "fe80::1"));
    let trace = report(vec![ws(vec![]), dc(events)], &on("WS01"));
    let address = gap(&trace, "unattributed_address");
    assert_eq!(address.count, Some(2), "{}", address.summary);
    let own = "9 more are logons of a computer's own account";
    assert!(address.summary.contains(own), "{}", address.summary);
    assert_eq!(
        address.items,
        [
            "10.0.0.66 (1)",
            "fe80::1 (1)",
            "fe80::1 (9, of the host itself)"
        ]
    );
}

#[test]
fn what_could_not_be_placed_is_counted() {
    let provider = |clock| {
        let fields = [
            ("ProviderName", "x"),
            ("HostProcess", "a.exe"),
            ("ProcessID", "9"),
        ];
        at(
            "Microsoft-Windows-WMI-Activity/Operational",
            5857,
            clock,
            &fields,
        )
    };
    let mut lead = ws(vec![
        provider("10:00:00"),
        provider("10:00:01"),
        process("10:00:02", "bob", "0x5", r"C:\a.exe", "a"),
        with(logon("10:00:03", "bob", "0x6", "-"), &[]),
    ]);
    lead.prefetch.push(PrefetchRun {
        exe: "A.EXE".into(),
        time: time("10:00:02"),
        file: "A.EXE-1.pf".into(),
    });
    let nameless = host(
        "FS02",
        "10.0.0.9",
        vec![logon("10:00:03", "bob", "0x6", "-")],
    );
    let trace = report(vec![lead, nameless], &on("WS01"));
    assert_eq!(gap(&trace, "unplaced_records").count, Some(2));
    assert_eq!(gap(&trace, "prefetch_covered").count, Some(1));
    let none: Vec<_> = trace
        .gaps
        .iter()
        .filter(|gap| gap.kind == "no_client_recorded")
        .map(|gap| (gap.count, &*gap.items[0]))
        .collect();
    assert_eq!(none.len(), 2, "{none:#?}");
    assert_eq!(none[0], (Some(1), "event 4624 (1)"));
    let session = &trace.sessions[0];
    let item = format!(
        r"2026-03-11T10:00:03Z CORP\bob, network logon: {}",
        session.id
    );
    assert_eq!(none[1], (Some(1), &*item));
    let own = trace.gaps.iter().rfind(|g| g.kind == "no_client_recorded");
    let own = own.unwrap();
    assert_eq!(
        (own.time, &*own.account),
        (Some(session.start), r"CORP\bob")
    );
    assert!(
        own.summary.contains(r"2026-03-11T10:00:03Z by CORP\bob"),
        "{}",
        own.summary
    );
}

/// Integration, round 4: of these only an end or an attempt is there.
#[test]
fn logoffs_without_start() {
    let off = |clock: &str, user: &str, id: &str, kind: &str| {
        with(logoff(clock, user, id), &[("LogonType", kind)])
    };
    let asked = |clock: &str, user: &str, id: &str| RawEvent {
        event_id: 4647,
        ..logoff(clock, user, id)
    };
    let events = vec![
        off("10:00:00", "bob", "0x111", "10"),
        // Both records of one logoff.
        asked("10:00:00", "bob", "0x111"),
        // Both halves of an elevated one.
        asked("11:00:00", "eve", "0x222"),
        asked("11:00:00.200", "eve", "0x223"),
        // Windows' own, a network logon, and one whose start is there.
        off("10:00:00", "UMFD-2", "0x333", "2"),
        off("10:00:00", "DWM-2", "0x334", "2"),
        off("10:00:00", "amy", "0x444", "3"),
        with(
            logon("10:00:00", "amy", "0x555", "10.0.0.7"),
            &[("LogonType", "10")],
        ),
        off("12:00:00", "amy", "0x555", "10"),
    ];
    let trace = report(vec![ws(events.clone())], &on("WS01"));
    let gap = gap(&trace, "logoffs_without_start");
    assert_eq!(gap.count, Some(2));
    assert!(
        gap.summary.starts_with(
            "2 logoffs from a desktop of WS01 with no record of the logon, so from where is not \
             known: bob at 2026-03-11T10:00:00Z, eve at 2026-03-11T11:00:00Z"
        ),
        "{}",
        gap.summary
    );
    assert_eq!(gap.sources.len(), 4);
    let trace = report(
        vec![ws(events)],
        &between(on("WS01"), "11:30:00", "12:30:00"),
    );
    assert!(!has(&trace, "logoffs_without_start"));
}

/// Setup sets the clock back, and starts Windows in between. The logon is of
/// after the logoff then, by the records.
#[test]
fn a_logoff_whose_logon_is_in_another_boot_has_a_start() {
    let events = |user: &str| {
        vec![
            with(logoff("10:00:00", "bob", "0x111"), &[("LogonType", "10")]),
            at("System", 6005, "10:30:00", &[]),
            with(
                logon("11:00:00", user, "0x111", "10.0.0.7"),
                &[("LogonType", "10")],
            ),
        ]
    };
    let has_gap = |user| {
        let trace = report(vec![ws(events(user))], &on("WS01"));
        has(&trace, "logoffs_without_start")
    };
    assert!(!has_gap("bob") && !has_gap("BOB"));
    // The number alone is that of another logon.
    assert!(has_gap("eve"));
}

#[test]
fn ssh_users_with_no_password() {
    let ssh = |clock: &str, text: &str| at("OpenSSH/Operational", 4, clock, &[("payload", text)]);
    let invalid = |clock, port: &str| {
        let text = format!("Invalid user oracle from 10.0.0.66 port {port}");
        ssh(clock, &text)
    };
    let failed = "Failed password for invalid user oracle from 10.0.0.66 port 1001 ssh2";
    let tried = vec![invalid("10:00:00", "1001"), ssh("10:00:04", failed)];
    assert!(!has(
        &report(vec![ws(tried.clone())], &on("WS01")),
        "ssh_users_tried"
    ));
    let more = [
        tried,
        vec![invalid("10:01:00", "1002"), invalid("10:02:00", "1003")],
    ];
    let trace = report(vec![ws(more.concat())], &on("WS01"));
    let gap = gap(&trace, "ssh_users_tried");
    assert_eq!(gap.count, Some(2));
    assert!(
        gap.summary.starts_with(
            "2 SSH connections to WS01 gave a user that it does not have, with no record of a \
             password or key after it, and are not among the failed logons: from 10.0.0.66 (2)"
        ),
        "{}",
        gap.summary
    );
}

/// The page and the files have the first one alone.
#[test]
fn a_second_address_of_a_logon_is_in_its_basis() {
    let twice = vec![
        logon("10:00:00", "bob", "0x111", "127.0.0.1"),
        logon("10:00:01", "bob", "0x111", "10.0.0.66"),
    ];
    let s = &report(vec![ws(twice)], &on("WS01")).sessions[0];
    assert_eq!(s.from_ip, "10.0.0.66".parse().ok());
    assert!(!s.address_by_time);
    assert_eq!(s.other_ips, ["127.0.0.1".parse().unwrap()].into());
    let trace = report(
        vec![ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            logon("10:00:01", "bob", "0x111", "10.0.0.66"),
            logon("10:00:02", "bob", "0x111", "10.0.0.7"),
        ])],
        &on("WS01"),
    );
    let files = written(&trace);
    let rows = records(&files["sessions.csv"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["from_ip"], "10.0.0.7");
    assert!(
        rows[0]["basis"].contains("other records of it have the address 10.0.0.66"),
        "{}",
        rows[0]["basis"]
    );
}
