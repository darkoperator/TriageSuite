use super::*;
use crate::testing::ev;
use crate::{sessions, BootMap, PrefetchRun, SessionKey};
use triage_core::timestamp::parse_rfc3339_utc;
use triage_testkit::boundary::assert_total;

mod behind;
mod follow;
mod follow_worlds;
mod origin;
mod parent;
mod planted;
mod prefetch;
mod remote;
mod shown;
mod worlds;

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
const WMI: &str = "Microsoft-Windows-WMI-Activity/Operational";
const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
const BOB: &str = "S-1-5-21-1-2-3-1104";
const EVE: &str = "S-1-5-21-1-2-3-1105";
const SERVICES: &str = r"C:\Windows\System32\services.exe";

fn time(clock: &str) -> DateTime<Utc> {
    parse_rfc3339_utc(&format!("2026-03-11T{clock}Z")).unwrap()
}

fn event(channel: &str, id: u32, clock: &str, fields: &[(&str, &str)]) -> RawEvent {
    ev(channel, id, &format!("2026-03-11T{clock}Z"), fields)
}

fn by(mut e: RawEvent, sid: &str, process: u32) -> RawEvent {
    e.user_sid = sid.to_owned();
    e.process_id = process;
    e
}

fn recovered(mut e: RawEvent) -> RawEvent {
    e.recovered = true;
    e
}

/// The System log is intact from `system_from` on.
fn host_covering(mut events: Vec<RawEvent>, system_from: &str) -> Host {
    events.sort_by_key(|e| e.time);
    name_parents(&mut events);
    for (number, event) in (1..).zip(&mut events) {
        event.record_id = number;
    }
    Host {
        name: "WS01".into(),
        fqdn: "WS01.corp.test".into(),
        computers: vec!["WS01".into(), "WS01.corp.test".into()],
        former: BTreeMap::new(),
        hive_name: None,
        addresses: Vec::new(),
        boots: BootMap::with_system_spans(&events, &[(time(system_from), time("23:59:00"))]),
        events,
        coverage: Vec::new(),
        prefetch: Vec::new(),
    }
}

/// Gives each process that has no parent's name that of its parent, as every
/// Windows since 10 does. "-" is for a name that is not known.
fn name_parents(events: &mut [RawEvent]) {
    let mut running = BTreeMap::new();
    for e in events {
        let names = match (e.event_id, &*e.channel) {
            (4688, _) => [
                "NewProcessId",
                "ProcessId",
                "NewProcessName",
                "ParentProcessName",
            ],
            (1, SYSMON) => ["ProcessId", "ParentProcessId", "Image", "ParentImage"],
            _ => continue,
        };
        let [pid, parent] =
            [names[0], names[1]].map(|name| crate::starts::process_id(e.fields.get(name)));
        let image = e.fields.get(names[2]).to_owned();
        if e.fields.get(names[3]).is_empty() {
            let known = running.get(&parent).cloned();
            let known = known.unwrap_or_else(|| r"C:\Windows\explorer.exe".to_owned());
            *e = with(e.clone(), &[(names[3], &known)]);
        }
        running.insert(pid, image);
    }
}

struct Ran {
    sessions: Vec<Session>,
    actions: Vec<Action>,
    unplaced: BTreeMap<u32, usize>,
    prefetch_covered: usize,
}

fn run_host(host: &Host) -> Ran {
    let mut sessions = sessions(host);
    let linked = link_actions(host, &mut sessions);
    Ran {
        sessions,
        actions: linked.actions,
        unplaced: linked.unplaced,
        prefetch_covered: linked.prefetch_covered,
    }
}

fn run(events: Vec<RawEvent>) -> Ran {
    run_host(&host_covering(events, "00:00:00"))
}

impl Ran {
    fn session(&self, logon: u64) -> &Session {
        let has = |s: &&Session| s.key.is_some_and(|k| k.logon == LogonId(logon));
        self.sessions.iter().find(has).unwrap()
    }

    /// The one process whose image contains `text`, or the one other action
    /// whose summary does.
    fn action(&self, text: &str) -> &Action {
        let has = |a: &&Action| match a.kind {
            ActionKind::Process => a.image.contains(text),
            _ => a.summary.contains(text),
        };
        let found: Vec<_> = self.actions.iter().filter(has).collect();
        assert_eq!(found.len(), 1, "{text}: {:#?}", self.actions);
        found[0]
    }

    #[track_caller]
    fn is(&self, text: &str, logon: u64, link: Link, basis: &str) {
        let a = self.action(text);
        let session = Some(self.session(logon).id.as_str());
        assert_eq!((a.session.as_deref(), a.link), (session, link), "{a:#?}");
        assert_eq!(a.basis, basis);
    }

    /// Its record gives a logon that has no session.
    #[track_caller]
    fn has_its_id(&self, text: &str, which: &str) {
        let a = self.action(text);
        assert_eq!((&a.session, a.link), (&None, Link::Exact), "{a:#?}");
        assert!(a.logon.is_some(), "{a:#?}");
        let basis = format!("{which}; the start of that logon is not in the logs");
        assert_eq!(a.basis, basis);
    }

    #[track_caller]
    fn has_none(&self, text: &str, basis: &str) {
        let a = self.action(text);
        assert_eq!((&a.session, a.link), (&None, Link::TimeOnly), "{a:#?}");
        // Of several, those that began last are named after it.
        let is_named = a.basis.starts_with(&format!("{basis}: one of "));
        assert!(a.basis == basis || is_named, "{}", a.basis);
    }
}

fn user(name: &'static str) -> (&'static str, &'static str) {
    match name {
        "bob" => ("CORP", BOB),
        "eve" => ("CORP", EVE),
        "SYSTEM" => ("NT AUTHORITY", "S-1-5-18"),
        _ => ("CORP", ""),
    }
}

fn logon_as(name: &'static str, clock: &str, id: &str, kind: &str, ip: &str) -> RawEvent {
    let (domain, sid) = user(name);
    let fields = [
        ("TargetUserName", name),
        ("TargetDomainName", domain),
        ("TargetUserSid", sid),
        ("TargetLogonId", id),
        ("LogonType", kind),
        ("IpAddress", ip),
    ];
    event("Security", 4624, clock, &fields)
}

/// `CORP\bob` over the network.
fn remote(clock: &str, id: &str) -> RawEvent {
    logon_as("bob", clock, id, "3", "10.0.0.9")
}

fn system(clock: &str) -> RawEvent {
    logon_as("SYSTEM", clock, "0x3e7", "5", "-")
}

fn logoff(clock: &str, id: &str) -> RawEvent {
    let fields = [("TargetLogonId", id), ("TargetUserName", "bob")];
    event("Security", 4634, clock, &fields)
}

/// 4688: `pid` and `parent` as decimal numbers.
fn created(clock: &str, image: &str, logon: &str, (pid, parent): (u32, u32)) -> RawEvent {
    created_by(clock, image, logon, (pid, parent), "")
}

fn created_by(
    clock: &str,
    image: &str,
    logon: &str,
    (pid, parent): (u32, u32),
    parent_image: &str,
) -> RawEvent {
    let fields = [
        ("NewProcessId", &*format!("{pid:#X}").replace("0X", "0x")),
        ("ProcessId", &*format!("{parent:#x}")),
        ("NewProcessName", image),
        ("ParentProcessName", parent_image),
        ("SubjectLogonId", logon),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("TargetLogonId", "0x0"),
        ("TargetUserName", "-"),
        ("CommandLine", ""),
    ];
    event("Security", 4688, clock, &fields)
}

fn with(mut e: RawEvent, fields: &[(&str, &str)]) -> RawEvent {
    let old = std::mem::take(&mut e.fields);
    let names = [
        "NewProcessId",
        "ProcessId",
        "NewProcessName",
        "ParentProcessName",
        "SubjectLogonId",
        "SubjectUserName",
        "SubjectDomainName",
        "TargetLogonId",
        "TargetUserName",
        "TargetDomainName",
        "TargetUserSid",
        "LogonType",
        "IpAddress",
        "CommandLine",
        "ServiceName",
        "ServiceFileName",
        "ImagePath",
        "Image",
        "ParentImage",
        "LogonId",
        "User",
        "ParentProcessId",
        "ProcessGuid",
        "ParentProcessGuid",
        "ShareName",
        "RelativeTargetName",
        "AccessMask",
        "ParentCommandLine",
        "ClientProcessId",
    ];
    let new = |name: &str| fields.iter().any(|(n, _)| *n == name);
    let mut all = fields.to_vec();
    all.extend(names.iter().filter(|n| !new(n)).map(|n| (*n, old.get(n))));
    e.fields = crate::Fields::from_pairs(&all);
    e
}

fn sysmon(clock: &str, image: &str, logon: &str, (pid, parent): (u32, u32)) -> RawEvent {
    let fields = [
        ("ProcessId", &*pid.to_string()),
        ("ParentProcessId", &*parent.to_string()),
        ("Image", image),
        ("LogonId", logon),
        ("User", r"CORP\bob"),
        ("ParentImage", ""),
        ("ProcessGuid", ""),
        ("ParentProcessGuid", "00000000-0000-0000-0000-000000000000"),
        ("CommandLine", &*format!("{image} -x")),
    ];
    event(SYSMON, 1, clock, &fields)
}

fn service(clock: &str, name: &str, command: &str, logon: &str) -> RawEvent {
    let fields = [
        ("ServiceName", name),
        ("ServiceFileName", command),
        ("SubjectLogonId", logon),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("SubjectUserSid", BOB),
        ("ServiceAccount", "LocalSystem"),
    ];
    event("Security", 4697, clock, &fields)
}

fn service_7045(clock: &str, name: &str, command: &str) -> RawEvent {
    let fields = [("ServiceName", name), ("ImagePath", command)];
    event("System", 7045, clock, &fields)
}

fn file(clock: &str, logon: &str, share: &str, path: &str, mask: &str) -> RawEvent {
    let fields = [
        ("SubjectLogonId", logon),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("ShareName", share),
        ("RelativeTargetName", path),
        ("AccessMask", mask),
    ];
    event("Security", 5145, clock, &fields)
}

fn script(clock: &str, process: u32, id: &str, part: (&str, &str), text: &str) -> RawEvent {
    let fields = [
        ("ScriptBlockId", id),
        ("MessageNumber", part.0),
        ("MessageTotal", part.1),
        ("ScriptBlockText", text),
    ];
    by(event(POWERSHELL, 4104, clock, &fields), BOB, process)
}

fn boot(clock: &str) -> RawEvent {
    event("System", 12, clock, &[])
}

fn records(a: &Action) -> Vec<u64> {
    a.sources.iter().filter_map(|s| s.record_id).collect()
}

// Logon IDs

#[test]
fn a_process_runs_in_the_target_logon_when_there_is_one() {
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        created("10:00:01", r"C:\Windows\a.exe", "0x3E7", (10, 4)),
        with(
            created("10:00:02", r"C:\Windows\b.exe", "0x3E7", (11, 4)),
            &[("TargetLogonId", "0x5A1F2"), ("TargetUserName", "bob")],
        ),
    ]);
    ran.is("a.exe", 0x3e7, Link::Exact, "same logon ID");
    ran.is("b.exe", 0x5a1f2, Link::Exact, "same logon ID");
    assert_eq!(ran.action("b.exe").logon, Some(LogonId(0x5a1f2)));
    assert_eq!(ran.action("b.exe").pid, Some(11));
}

#[test]
fn a_logon_that_is_not_in_the_logs_keeps_its_id() {
    let ran = run(vec![created("10:00:01", r"C:\a.exe", "0x5A1F2", (10, 4))]);
    ran.has_its_id("a.exe", "logon 0x5a1f2 by its ID");
    assert_eq!(ran.action("a.exe").logon, Some(LogonId(0x5a1f2)));
}

#[test]
fn a_process_can_come_two_seconds_before_its_logon_is_written() {
    let ran = run(vec![
        created("09:59:58", r"C:\a.exe", "0x5a1f2", (10, 4)),
        created("09:59:57.9", r"C:\b.exe", "0x5a1f2", (11, 4)),
        remote("10:00:00", "0x5a1f2"),
    ]);
    ran.is("a.exe", 0x5a1f2, Link::Exact, "same logon ID");
    ran.has_its_id("b.exe", "logon 0x5a1f2 by its ID");
}

#[test]
fn a_reused_logon_id_means_the_session_that_was_open() {
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        logoff("10:10:00", "0x5a1f2"),
        created("10:15:00", r"C:\between.exe", "0x5a1f2", (10, 4)),
        remote("10:20:00", "0x5a1f2"),
        created("10:21:00", r"C:\second.exe", "0x5a1f2", (11, 4)),
        created("10:05:00", r"C:\first.exe", "0x5a1f2", (12, 4)),
    ]);
    let ids: Vec<_> = ran.sessions.iter().map(|s| Some(s.id.clone())).collect();
    assert_eq!(ran.action("first.exe").session, ids[0]);
    assert_eq!(ran.action("second.exe").session, ids[1]);
    ran.has_none("between.exe", "logon 0x5a1f2 had logged off by then");
}

#[test]
fn a_logon_id_of_another_boot_is_another_logon() {
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        boot("11:00:00"),
        created("11:05:00", r"C:\a.exe", "0x5a1f2", (10, 4)),
    ]);
    ran.has_its_id("a.exe", "logon 0x5a1f2 by its ID");
}

#[test]
fn an_uncertain_boot_or_a_recovered_record_makes_a_link_time_only() {
    let events = vec![
        remote("10:00:00", "0x5a1f2"),
        created("10:01:00", r"C:\a.exe", "0x5a1f2", (10, 4)),
    ];
    let ran = run_host(&host_covering(events, "12:00:00"));
    let basis = "same logon ID, but a restart in between cannot be ruled out";
    ran.is("a.exe", 0x5a1f2, Link::TimeOnly, basis);

    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        recovered(created("10:01:00", r"C:\a.exe", "0x5a1f2", (10, 4))),
    ]);
    let basis = "same logon ID, from a recovered record";
    ran.is("a.exe", 0x5a1f2, Link::TimeOnly, basis);
    assert!(ran.action("a.exe").recovered);

    let ran = run(vec![
        recovered(remote("10:00:00", "0x5a1f2")),
        created("10:01:00", r"C:\a.exe", "0x5a1f2", (10, 4)),
    ]);
    ran.is("a.exe", 0x5a1f2, Link::TimeOnly, basis);
}

#[test]
fn across_a_possible_restart_the_user_must_be_the_same() {
    let process = |user| {
        let a = created("10:01:00", r"C:\a.exe", "0x5a1f2", (10, 4));
        with(a, &[("SubjectUserName", user)])
    };
    let ran = |system_from, user| {
        run_host(&host_covering(
            vec![remote("10:00:00", "0x5a1f2"), process(user)],
            system_from,
        ))
    };
    ran("12:00:00", "eve").has_its_id("a.exe", "logon 0x5a1f2 by its ID");
    assert!(ran("12:00:00", "BOB").action("a.exe").session.is_some());
    ran("00:00:00", "eve").is("a.exe", 0x5a1f2, Link::Exact, "same logon ID");
}

#[test]
fn two_sessions_that_fit_equally_are_neither_named() {
    // Which side of the lost System records each is on is unknown.
    let events = vec![
        remote("10:00:00", "0x5a1f2"),
        remote("11:00:00", "0x5a1f2"),
        created("11:01:00", r"C:\a.exe", "0x5a1f2", (10, 4)),
    ];
    let ran = run_host(&host_covering(events, "12:00:00"));
    assert_eq!(ran.sessions.len(), 2);
    let basis = "2 or more sessions with logon 0x5a1f2 fit, and which one cannot be told";
    ran.has_none("a.exe", basis);
}

#[test]
fn the_system_session_lasts_from_the_start_of_its_boot() {
    // Its first 4624 left in the log is only one of many.
    let ran = run(vec![
        boot("08:00:00"),
        created("09:00:00", r"C:\Windows\a.exe", "0x3e7", (10, 4)),
        system("10:00:00"),
        boot("11:00:00"),
        created("11:00:30", r"C:\Windows\b.exe", "0x3e7", (10, 4)),
    ]);
    ran.is("a.exe", 0x3e7, Link::Exact, "same logon ID");
    ran.has_its_id("b.exe", "runs as SYSTEM by its logon ID");
}

// Processes

#[test]
fn sysmon_and_4688_for_one_process_are_one_action() {
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        with(
            created("10:01:00", r"C:\a.exe", "0x5a1f2", (0x10, 4)),
            &[("SubjectUserName", "BOB")],
        ),
        sysmon("10:01:01.9", r"C:\A.EXE", "0x5A1F2", (16, 4)),
    ]);
    assert_eq!(ran.actions.len(), 1);
    let a = &ran.actions[0];
    assert_eq!(records(a), [2, 3]);
    assert_eq!((a.time, a.pid), (time("10:01:00"), Some(16)));
    assert_eq!(a.command_line, r"C:\A.EXE -x");
    assert_eq!(a.account, r"CORP\BOB");
    ran.is("a.exe", 0x5a1f2, Link::Exact, "same logon ID");
}

#[test]
fn records_of_two_processes_stay_two_actions() {
    let first = || created("10:01:00", r"C:\a.exe", "0x5a1f2", (16, 4));
    for other in [
        sysmon("10:01:02.1", r"C:\a.exe", "0x5a1f2", (16, 4)),
        sysmon("10:01:01", r"C:\b.exe", "0x5a1f2", (16, 4)),
        sysmon("10:01:01", r"C:\a.exe", "0x5a1f2", (17, 4)),
        sysmon("10:01:01", r"C:\a.exe", "0x5a1f3", (16, 4)),
        sysmon("10:01:01", r"C:\a.exe", "0x5a1f2", (16, 5)),
    ] {
        assert_eq!(run(vec![first(), other]).actions.len(), 2);
    }
}

#[test]
fn a_process_id_reused_within_two_seconds_pairs_with_the_nearest() {
    let ran = run(vec![
        created("10:01:00", r"C:\a.exe", "0x5a1f2", (16, 4)),
        sysmon("10:01:00.001", r"C:\a.exe", "0x5a1f2", (16, 4)),
        created("10:01:01.5", r"C:\a.exe", "0x5a1f2", (16, 4)),
        sysmon("10:01:01.501", r"C:\a.exe", "0x5a1f2", (16, 4)),
    ]);
    let found: Vec<_> = ran.actions.iter().map(records).collect();
    assert_eq!(found, [[1, 2], [3, 4]]);
}

#[test]
fn a_child_under_another_logon_keeps_its_parent() {
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        logon_as("eve", "10:00:30", "0x77", "2", "-"),
        created("10:01:00", r"C:\parent.exe", "0x5a1f2", (16, 4)),
        created_by(
            "10:02:00",
            r"C:\child.exe",
            "0x77",
            (17, 16),
            r"C:\PARENT.exe",
        ),
    ]);
    let parent = Some(ran.action("parent.exe").id.clone());
    let child = ran.actions.iter().find(|a| a.pid == Some(17)).unwrap();
    assert_eq!(child.parent, parent);
    assert_eq!(child.session, Some(ran.session(0x77).id.clone()));
    assert_eq!(child.link, Link::Exact);
}

#[test]
fn a_process_that_cannot_be_the_parent_is_not() {
    let child = || created_by("10:02:00", r"C:\child.exe", "0x77", (17, 16), r"C:\p.exe");
    let p = |clock, image| created(clock, image, "0x77", (16, 4));
    for others in [
        vec![p("10:03:00", r"C:\p.exe")],
        vec![p("10:01:00", r"C:\p.exe"), boot("10:01:30")],
        vec![p("10:01:00", r"C:\other.exe")],
        // The one with that name had exited: its ID was used again.
        vec![p("10:01:00", r"C:\p.exe"), p("10:01:30", r"C:\other.exe")],
    ] {
        let mut events = others;
        events.push(child());
        assert_eq!(run(events).action("child.exe").parent, None);
    }
    let ran = run(vec![p("10:01:00", r"C:\p.exe"), child()]);
    assert_eq!(ran.actions[1].parent, Some(ran.actions[0].id.clone()));
}

#[test]
fn sysmons_process_guid_wins_over_the_process_id() {
    let a = "11111111-0000-0000-0000-000000000001";
    let b = "11111111-0000-0000-0000-000000000002";
    let process = |clock, name, pid, guid| {
        with(
            sysmon(clock, name, "0x77", (pid, 4)),
            &[("ProcessGuid", guid)],
        )
    };
    let child = |parent| {
        with(
            sysmon("10:02:00", r"C:\c.exe", "0x77", (17, 16)),
            &[("ParentProcessGuid", parent)],
        )
    };
    let first = process("10:01:00", r"C:\a.exe", 16, a);
    // Its own record says another process has the ID now, yet a is the parent.
    let reuse = process("10:01:30", r"C:\a.exe", 16, b);
    let ran = run(vec![first.clone(), reuse.clone(), child(a)]);
    assert_eq!(ran.actions[2].parent, Some(ran.actions[0].id.clone()));
    // The parent's own record is lost, and the ID is another process's.
    let ran = run(vec![reuse, child(a)]);
    assert_eq!(ran.actions[1].parent, None);
    // A process is not its own parent, whatever a record says.
    let own = with(child(a), &[("ProcessGuid", a), ("ParentProcessGuid", a)]);
    assert_eq!(run(vec![own]).actions[0].parent, None);
}

#[test]
fn the_collector_and_what_it_starts_are_labelled() {
    let ran = run(vec![
        created("10:00:00", r"C:\t\Velociraptor-v0.7.exe", "0x77", (10, 4)),
        created("10:00:01", r"C:\Windows\cmd.exe", "0x77", (11, 10)),
        created("10:00:02", r"C:\Windows\whoami.exe", "0x77", (12, 11)),
        created("10:00:03", r"C:\t\Collection-WS01.exe", "0x77", (13, 4)),
        created("10:00:04", r"C:\t\notepad.exe", "0x77", (14, 4)),
        script("10:00:05", 11, "s", ("1", "1"), "dir"),
        created("10:00:06", r"C:\t\Collector_x.exe", "0x77", (15, 4)),
    ]);
    let labelled: Vec<_> = ran.actions.iter().map(|a| a.collector).collect();
    assert_eq!(labelled, [true, true, true, true, false, true, true]);
}

// Services

fn psexec(seconds: &str, command: &str) -> Ran {
    run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        service("10:00:10", "updsvc", command, "0x5a1f2"),
        created_by(
            seconds,
            r"C:\Windows\updsvc.exe",
            "0x3e7",
            (20, 700),
            SERVICES,
        ),
        created(
            "10:20:00",
            r"C:\Windows\System32\cmd.exe",
            "0x3e7",
            (21, 20),
        ),
        created(
            "10:21:00",
            r"C:\Windows\System32\whoami.exe",
            "0x3e7",
            (22, 21),
        ),
    ])
}

#[test]
fn a_remote_service_and_what_it_starts_follow_from_the_session() {
    for command in [
        r"%SystemRoot%\updsvc.exe",
        r"\SystemRoot\UPDSVC.exe -k x",
        r#""C:\Windows\updsvc.exe" run"#,
        r"\??\C:\windows\updsvc.exe",
        "updsvc.exe",
    ] {
        let ran = psexec("10:00:13", command);
        ran.is(
            "service installed: updsvc",
            0x5a1f2,
            Link::Exact,
            "same logon ID",
        );
        let started = ran.actions.iter().find(|a| a.pid == Some(20)).unwrap();
        assert_eq!(started.basis, "service path match, 3 s later: \"updsvc\"");
        assert_eq!(started.link, Link::TimeOnly);
        assert_eq!(started.session, ran.action("cmd.exe").session);
        let basis = "started by a service process: service path match, 3 s later: \"updsvc\"";
        ran.is("cmd.exe", 0x5a1f2, Link::TimeOnly, basis);
        ran.is("whoami.exe", 0x5a1f2, Link::TimeOnly, basis);
        assert_eq!(ran.action("cmd.exe").logon, Some(LogonId::SYSTEM));
    }
    let ran = psexec("10:01:10", r"C:\Windows\updsvc.exe");
    ran.is(
        "cmd.exe",
        0x5a1f2,
        Link::TimeOnly,
        "started by a service process: service path match, 60 s later: \"updsvc\"",
    );
}

#[test]
fn a_service_process_61_seconds_later_does_not_follow() {
    let ran = psexec("10:01:11", r"C:\Windows\updsvc.exe");
    for pid in [20, 21] {
        let a = ran.actions.iter().find(|a| a.pid == Some(pid)).unwrap();
        assert_eq!((&a.session, a.link), (&None, Link::TimeOnly));
    }
    // Nor one of another path, nor one that services.exe did not start.
    let ran = psexec("10:00:13", r"C:\Temp\updsvc.exe");
    ran.is("cmd.exe", 0x3e7, Link::Exact, "same logon ID");
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        service("10:00:10", "updsvc", r"C:\u.exe", "0x5a1f2"),
        created_by(
            "10:00:12",
            r"C:\u.exe",
            "0x3e7",
            (20, 7),
            r"C:\Windows\explorer.exe",
        ),
    ]);
    assert_eq!(ran.actions[1].session, Some(ran.session(0x3e7).id.clone()));
}

#[test]
fn a_command_service_matches_on_its_whole_command_line() {
    let ran = |command: &str, line: &str| {
        let cmd = r"C:\Windows\System32\cmd.exe";
        run(vec![
            system("09:00:00"),
            remote("10:00:00", "0x5a1f2"),
            service("10:00:10", "x", command, "0x5a1f2"),
            with(
                created_by("10:00:11", cmd, "0x3e7", (20, 700), SERVICES),
                &[("CommandLine", line)],
            ),
        ])
    };
    let line = r"C:\Windows\system32\cmd.exe /Q /c echo cd > C:\Windows\TEMP\e.bat";
    let follows = ran(r"%COMSPEC% /Q /c echo  cd > %TEMP%\e.bat", line);
    let basis = "service command match, 1 s later: \"x\"";
    let id = Some(follows.session(0x5a1f2).id.clone());
    let a = follows.actions.iter().find(|a| a.pid == Some(20)).unwrap();
    assert_eq!(
        (&a.session, a.link, a.basis.as_str()),
        (&id, Link::TimeOnly, basis)
    );

    let other = ran("cmd.exe /c whoami", line);
    let a = other.actions.iter().find(|a| a.pid == Some(20)).unwrap();
    assert_eq!(a.session, Some(other.session(0x3e7).id.clone()));
}

#[test]
fn one_path_installed_by_two_sessions_names_neither() {
    let events = |second: &str| {
        vec![
            system("09:00:00"),
            remote("10:00:00", "0x5a1f2"),
            logon_as("eve", "10:00:01", "0x77", "3", "10.0.0.8"),
            service("10:00:10", "one", r"C:\Windows\u.exe", "0x5a1f2"),
            service("10:00:15", "two", r"C:\Windows\u.exe", second),
            created_by("10:00:20", r"C:\Windows\u.exe", "0x3e7", (20, 7), SERVICES),
            created("10:00:21", r"C:\Windows\hostname.exe", "0x3e7", (21, 20)),
        ]
    };
    let ran = run(events("0x77"));
    let a = ran.actions.iter().find(|a| a.pid == Some(20)).unwrap();
    assert_eq!((&a.session, a.link), (&None, Link::TimeOnly));
    let basis = r#"services with this path were installed in the 60 s before by both "CORP\bob", logon 0x77 and "CORP\bob", logon 0x5a1f2"#;
    assert_eq!(a.basis, basis);
    let basis = format!("started by a service process: {basis}");
    ran.has_none("hostname.exe", &basis);
    let ran = run(events("0x5a1f2"));
    let basis = "started by a service process: service path match, 5 s later: \"two\", or \"one\"";
    ran.is("hostname.exe", 0x5a1f2, Link::TimeOnly, basis);
}

#[test]
fn a_service_of_a_session_that_is_not_in_the_logs_is_not_the_systems_doing() {
    let ran = run(vec![
        system("09:00:00"),
        service("10:00:10", "updsvc", r"C:\u.exe", "0x5a1f2"),
        created_by("10:00:12", r"C:\u.exe", "0x3e7", (20, 7), SERVICES),
    ]);
    let a = ran.actions.iter().find(|a| a.pid == Some(20)).unwrap();
    assert_eq!((&a.session, a.link), (&None, Link::TimeOnly));
    let basis = "service path match, 2 s later: \"updsvc\"; who installed it: \
                 logon 0x5a1f2 by its ID; the start of that logon is not in the logs";
    assert_eq!(a.basis, basis);
}

#[test]
fn a_service_the_system_installed_changes_nothing() {
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        service("10:00:10", "Per_5a1f2", r"C:\Windows\u.exe", "0x3e7"),
        created_by(
            "10:00:12",
            r"C:\Windows\u.exe",
            "0x5a1f2",
            (20, 7),
            SERVICES,
        ),
    ]);
    let a = ran.actions.iter().find(|a| a.pid == Some(20)).unwrap();
    assert_eq!(a.session, Some(ran.session(0x5a1f2).id.clone()));
    assert_eq!(a.link, Link::Exact);
}

#[test]
fn a_service_child_under_a_logon_of_its_own_stays_there() {
    // PsExec -u: the service logs the user on and starts the command there.
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        service(
            "10:00:10",
            "PSEXESVC",
            r"C:\Windows\PSEXESVC.exe",
            "0x5a1f2",
        ),
        created_by(
            "10:00:12",
            r"C:\Windows\PSEXESVC.exe",
            "0x3e7",
            (20, 7),
            SERVICES,
        ),
        logon_as("eve", "10:00:13", "0x77", "2", "-"),
        with(
            created("10:00:14", r"C:\Windows\cmd.exe", "0x3e7", (21, 20)),
            &[("TargetLogonId", "0x77"), ("TargetUserName", "eve")],
        ),
    ]);
    let basis = "same logon ID; started by a service process: \
                 service path match, 2 s later: \"PSEXESVC\"";
    ran.is("cmd.exe", 0x77, Link::Exact, basis);
}

#[test]
fn a_7045_and_a_4697_for_one_service_are_one_action() {
    // System gives the display name, Security the short one.
    for name in ["updsvc", "Update Service"] {
        let ran = run(vec![
            remote("10:00:00", "0x5a1f2"),
            service("10:00:10", "updsvc", r"C:\u.exe -s", "0x5a1f2"),
            by(service_7045("10:00:15", name, r"C:\u.exe -s"), BOB, 700),
        ]);
        assert_eq!(ran.actions.len(), 1);
        assert_eq!(records(&ran.actions[0]), [2, 3]);
        ran.is(
            "service installed: updsvc",
            0x5a1f2,
            Link::Exact,
            "same logon ID",
        );
    }
    let ran = run(vec![
        service("10:00:10", "updsvc", r"C:\u.exe", "0x5a1f2"),
        service_7045("10:00:15.1", "updsvc", r"C:\u.exe"),
        service_7045("10:00:11", "updsvc", r"C:\other.exe"),
        by(service_7045("10:00:11", "Other", r"C:\u.exe"), EVE, 700),
        by(service_7045("10:00:11", "Other", r"C:\b\u.exe"), BOB, 700),
        by(
            service_7045("10:00:11", "Other", r"%public%\u.exe"),
            BOB,
            700,
        ),
    ]);
    assert_eq!(ran.actions.len(), 6);
}

#[test]
fn a_record_under_another_name_does_not_move_an_installation() {
    // It can be of another installation, whose own 4697 is gone.
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        by(service_7045("10:00:06", "Other", r"C:\u.exe"), BOB, 700),
        service("10:00:10", "updsvc", r"C:\u.exe", "0x5a1f2"),
        created_by("10:01:08", r"C:\u.exe", "0x3e7", (20, 700), SERVICES),
    ]);
    let basis = "service path match, 58 s later: \"updsvc\"";
    let started = ran.actions.iter().find(|a| a.kind == ActionKind::Process);
    let started = started.unwrap();
    let session = Some(ran.session(0x5a1f2).id.as_str());
    assert_eq!(started.session.as_deref(), session);
    assert_eq!(
        (started.basis.as_str(), started.link),
        (basis, Link::TimeOnly)
    );
}

#[test]
fn a_7045_alone_is_the_only_remote_sessions() {
    let alone = || service_7045("10:05:00", "updsvc", r"C:\u.exe");
    let console = || logon_as("eve", "09:30:00", "0x66", "2", "-");
    let ran = run(vec![console(), remote("10:00:00", "0x5a1f2"), alone()]);
    let basis = "the only remote session not known to have ended";
    ran.is("updsvc", 0x5a1f2, Link::TimeOnly, basis);

    let other = logon_as("eve", "10:01:00", "0x77", "3", "10.0.0.8");
    let ran = run(vec![remote("10:00:00", "0x5a1f2"), other, alone()]);
    ran.has_none(
        "updsvc",
        "2 remote sessions are not known to have ended, and which one cannot be told",
    );

    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        logoff("10:01:00", "0x5a1f2"),
        alone(),
    ]);
    ran.has_none("updsvc", "no remote session is known to be open then");

    // A restart ends a session without a word.
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        boot("10:02:00"),
        alone(),
    ]);
    ran.has_none("updsvc", "no remote session is known to be open then");
}

#[test]
fn a_7045_that_names_its_user_is_that_users() {
    let alone = |sid| by(service_7045("10:05:00", "updsvc", r"C:\u.exe"), sid, 700);
    let other = || logon_as("eve", "10:01:00", "0x77", "3", "10.0.0.8");
    let bob = || remote("10:00:00", "0x5a1f2");
    let ran = run(vec![bob(), other(), alone(EVE)]);
    ran.is(
        "updsvc",
        0x77,
        Link::TimeOnly,
        "the only session of the same user not known to have ended",
    );
    // One about to be written is as good.
    let soon = logon_as("eve", "10:05:01", "0x78", "3", "10.0.0.8");
    let ran = run(vec![other(), alone(EVE), soon]);
    let basis = "2 sessions of the same user are not known to have ended, \
                 and which one cannot be told";
    ran.has_none("updsvc", basis);
    let ran = run(vec![bob(), alone(EVE)]);
    ran.has_none(
        "updsvc",
        "no session of the same user is known to be open then",
    );
    assert_eq!(ran.action("updsvc").account, EVE);
    let ran = run(vec![system("09:00:00"), bob(), alone("S-1-5-18")]);
    ran.is(
        "updsvc",
        0x3e7,
        Link::TimeOnly,
        "the only session of the same user open then",
    );
}

#[test]
fn a_session_known_only_by_a_bare_name_can_be_that_users() {
    // OpenSSH gives no domain, and here no 4624 is left of the login.
    let ssh = |clock, port| {
        let line = format!("Accepted password for BOB from 10.0.0.7 port {port} ssh2");
        let fields = [("process", "sshd"), ("payload", line.as_str())];
        event("OpenSSH/Operational", 4, clock, &fields)
    };
    let install = || by(service_7045("10:05:00", "updsvc", r"C:\u.exe"), BOB, 700);
    // Which gives the SID its name.
    let earlier = || vec![remote("08:00:00", "0x11"), logoff("08:01:00", "0x11")];
    let mut events = earlier();
    events.extend([ssh("10:00:00", 1), install()]);
    let ran = run(events.clone());
    let a = ran.action("updsvc");
    assert_eq!(a.session, Some(ran.sessions[1].id.clone()));
    let basis = "the only session of a user of that name not known to have ended";
    assert_eq!((a.basis.as_str(), a.link), (basis, Link::TimeOnly));

    events.push(ssh("10:01:00", 2));
    let basis = "2 sessions of the same user are not known to have ended, \
                 and which one cannot be told";
    run(events).has_none("updsvc", basis);
}

#[test]
fn services_exe_is_known_by_its_process_id_when_no_record_names_it() {
    // Windows before 10 does not record the parent's name.
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        service("10:00:10", "updsvc", r"C:\u.exe", "0x5a1f2"),
        by(
            service_7045("10:00:10", "updsvc", r"C:\u.exe"),
            "S-1-5-18",
            700,
        ),
        created_by("10:00:12", r"C:\u.exe", "0x3e7", (20, 700), "-"),
        created_by("10:00:13", r"C:\u.exe", "0x3e7", (21, 701), "-"),
    ]);
    let session = |pid| {
        let a = ran.actions.iter().find(|a| a.pid == Some(pid)).unwrap();
        a.session.clone()
    };
    assert_eq!(session(20), Some(ran.session(0x5a1f2).id.clone()));
    assert_eq!(session(21), Some(ran.session(0x3e7).id.clone()));
}

// Tasks and shares

#[test]
fn a_task_belongs_to_the_logon_that_made_it() {
    let task = |id, clock, content| {
        let fields = [
            ("SubjectLogonId", "0x5a1f2"),
            ("TaskName", r"\Upd"),
            (content, "<Exec>calc.exe</Exec>"),
        ];
        event("Security", id, clock, &fields)
    };
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        task(4698, "10:01:00", "TaskContent"),
        task(4702, "10:02:00", "TaskContentNew"),
    ]);
    for name in [r"task created: \Upd", r"task changed: \Upd"] {
        ran.is(name, 0x5a1f2, Link::Exact, "same logon ID");
        assert_eq!(ran.action(name).command_line, "<Exec>calc.exe</Exec>");
        assert_eq!(ran.action(name).kind, ActionKind::Task);
    }
}

#[test]
fn accesses_to_a_share_within_five_minutes_are_one_action() {
    let mut events = vec![remote("10:00:00", "0x5a1f2")];
    let read = |clock: &str, share| file(clock, "0x5a1f2", share, r"dir\a.txt", "0x120089");
    events.extend((0..60).map(|s| read(&format!("10:01:{s:02}"), r"\\*\C$")));
    events.push(file(
        "10:02:30",
        "0x5a1f2",
        r"\\*\C$",
        r"Windows\u.exe",
        "0x2",
    ));
    events.push(read("10:06:01", r"\\*\C$"));
    events.push(read("10:01:30", r"\\*\D$"));
    let ran = run(events);
    let summaries: Vec<_> = ran.actions.iter().map(|a| a.summary.as_str()).collect();
    let expected = [
        r"share \\*\C$: 61 accesses, 1 of them to write; first written: Windows\u.exe",
        r"share \\*\D$: 1 access; first: dir\a.txt",
        r"share \\*\C$: 1 access; first: dir\a.txt",
    ];
    assert_eq!(summaries, expected);
    assert_eq!(ran.actions[0].sources.len(), 50);
    ran.is("61 accesses", 0x5a1f2, Link::Exact, "same logon ID");
}

// Scripts

#[test]
fn the_parts_of_a_script_are_one_action_that_says_what_is_missing() {
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        created("10:01:00", r"C:\powershell.exe", "0x5a1f2", (30, 4)),
        script("10:01:02", 30, "abc", ("3", "3"), "end"),
        script("10:01:01", 30, "ABC", ("1", "3"), "start "),
    ]);
    let a = ran.action("part 2");
    assert_eq!(a.kind, ActionKind::Script);
    assert_eq!(a.command_line, "start end");
    assert!(
        a.summary.ends_with("[part 2 of 3 missing]"),
        "{}",
        a.summary
    );
    assert_eq!((records(a), a.pid), (vec![3, 4], Some(30)));
    assert_eq!(a.parent, Some(ran.actions[0].id.clone()));
    assert_eq!(a.account, r"CORP\bob");
    let basis = "same process ID and user";
    ran.is("part 2", 0x5a1f2, Link::TimeOnly, basis);
}

#[test]
fn a_process_of_another_boot_did_not_run_a_script() {
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        created("10:01:00", r"C:\p.exe", "0x5a1f2", (30, 4)),
        boot("10:02:00"),
        script("10:03:00", 30, "a", ("1", "1"), "whoami"),
    ]);
    let basis = "no session of the same user is known to be open then; \
                 process 30 of that user is not in the logs";
    ran.has_none("whoami", basis);
    assert_eq!(ran.action("whoami").parent, None);
}

#[test]
fn a_script_of_a_process_that_is_not_in_the_logs_goes_by_its_user() {
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        created("10:01:00", r"C:\eves.exe", "0x77", (30, 4)),
        logon_as("eve", "10:00:30", "0x77", "3", "10.0.0.8"),
        script("10:01:01", 30, "a", ("1", "1"), "whoami"),
        script("10:01:02", 31, "b", ("1", "1"), "hostname"),
    ]);
    for (name, process) in [("whoami", 30), ("hostname", 31)] {
        let basis = format!(
            "the only session of the same user not known to have ended; \
             process {process} of that user is not in the logs"
        );
        ran.is(name, 0x5a1f2, Link::TimeOnly, &basis);
        assert_eq!(ran.action(name).parent, None);
    }
}

#[test]
fn crafted_part_numbers_cost_nothing_and_long_text_is_cut() {
    let long = "x".repeat(script::MAX_BLOCK + 10);
    let ran = run(vec![
        script("10:00:01", 1, "a", ("4294967295", "4294967295"), "one"),
        script("10:00:02", 1, "b", ("7", "3"), "two"),
        script("10:00:03", 1, "c", ("x", ""), "three"),
        script("10:00:04", 1, "d", ("1", "1"), &long),
        script("10:00:05", 1, "", ("1", "1"), "four"),
        script("10:00:06", 1, "", ("1", "1"), "five"),
        script("10:00:07", 1, "e", ("1", "9"), "six"),
    ]);
    let ends: Vec<_> = ran
        .actions
        .iter()
        .map(|a| a.summary.rsplit_once('[').map_or("", |(_, end)| end))
        .collect();
    let expected = [
        "4294967294 of 4294967295 parts missing]",
        "3 of 3 parts missing]",
        "",
        "text cut at 1048576 bytes]",
        "",
        "",
        "8 of 9 parts missing]",
    ];
    assert_eq!(ends, expected);
    assert_eq!(ran.actions[3].command_line.len(), script::MAX_BLOCK);
}

#[test]
fn logged_powershell_commands_are_one_script_for_each_process() {
    let command = |clock, process, text| {
        let fields = [("Payload", text), ("ContextInfo", "Host Application = p")];
        by(event(POWERSHELL, 4103, clock, &fields), BOB, process)
    };
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        command("10:01:00", 30, "CommandInvocation(Get-Item)"),
        command("10:01:01", 30, "CommandInvocation(Get-Process)"),
        command("10:01:02", 31, "CommandInvocation(Stop-Process)"),
        command("10:09:00", 30, "CommandInvocation(Get-Date)"),
    ]);
    let counts: Vec<_> = ran.actions.iter().map(|a| a.sources.len()).collect();
    assert_eq!(counts, [2, 1, 1]);
    assert_eq!(
        ran.actions[0].summary,
        "PowerShell commands logged: 2; first: CommandInvocation(Get-Item)"
    );
    assert!(ran.actions[0].command_line.contains("Get-Process"));
}

// WMI

#[test]
fn wmi_subscriptions_carry_their_text() {
    let query = [
        ("Query", "SELECT * FROM Win32_ProcessStartTrace"),
        ("User", r"corp\BOB"),
    ];
    let consumer = [
        ("CONSUMER", "CommandLineEventConsumer=\"Run\""),
        ("ESS", "Filter"),
        ("PossibleCause", "CommandLineTemplate = \"cmd /c calc\""),
    ];
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        event(WMI, 5860, "10:01:00", &query),
        event(WMI, 5861, "10:02:00", &consumer),
    ]);
    let basis = "the only session of the same user not known to have ended";
    ran.is("Win32_ProcessStartTrace", 0x5a1f2, Link::TimeOnly, basis);
    ran.has_none("CommandLineEventConsumer", "the record names no user");
    let a = ran.action("CommandLineEventConsumer");
    assert_eq!(a.command_line, "CommandLineTemplate = \"cmd /c calc\"");
    assert_eq!(a.kind, ActionKind::Wmi);
}

#[test]
fn a_wmi_client_process_counts_only_on_this_computer() {
    let query = |machine| {
        let fields = [
            ("Query", "SELECT 1"),
            ("User", r"CORP\bob"),
            ("Processid", "30"),
            ("ClientMachine", machine),
        ];
        run(vec![
            remote("10:00:00", "0x5a1f2"),
            logon_as("bob", "10:00:01", "0x77", "2", "-"),
            created("10:01:00", r"C:\w.exe", "0x77", (30, 4)),
            event(WMI, 5860, "10:02:00", &fields),
        ])
    };
    query("WS01").is("SELECT", 0x77, Link::TimeOnly, "same process ID and user");
    let basis = "2 sessions of the same user are not known to have ended, \
                 and which one cannot be told";
    query("JUMP1").has_none("SELECT", basis);
}

#[test]
fn wmi_provider_and_error_records_of_this_computer_only_corroborate() {
    let host = |clock, pid| {
        let fields = [("ProcessID", pid), ("HostProcess", "wmiprvse.exe")];
        event(WMI, 5857, clock, &fields)
    };
    let failed = |clock, pid, machine| {
        let fields = [
            ("ClientProcessId", pid),
            ("ClientMachine", machine),
            ("User", r"CORP\bob"),
        ];
        event(WMI, 5858, clock, &fields)
    };
    let ran = run(vec![
        remote("10:00:00", "0x5a1f2"),
        created("10:01:00", r"C:\WmiPrvSE.exe", "0x3e4", (40, 4)),
        created("10:01:00", r"C:\w.exe", "0x5a1f2", (30, 4)),
        host("10:01:01", "40"),
        host("10:01:02", "30"),
        failed("10:01:03", "30", "WS01"),
        failed("10:01:04", "30", "JUMP1"),
        failed("10:01:05", "31", "WS01"),
    ]);
    assert_eq!(ran.actions.len(), 3);
    assert_eq!(ran.action("JUMP1").kind, ActionKind::Wmi);
    assert_eq!(records(ran.action("WmiPrvSE.exe")), [2, 4]);
    assert_eq!(records(ran.action("w.exe")), [3, 6]);
    assert_eq!(ran.unplaced, BTreeMap::from([(5857, 1), (5858, 1)]));
}

// Prefetch

#[test]
fn prefetch_speaks_for_a_host_with_no_process_records() {
    let mut host = host_covering(vec![remote("10:00:00", "0x5a1f2")], "00:00:00");
    host.prefetch = vec![PrefetchRun {
        exe: "PSEXEC.EXE".into(),
        time: time("10:05:00"),
        file: "PSEXEC.EXE-1.pf".into(),
    }];
    let ran = run_host(&host);
    ran.has_none(
        "PSEXEC.EXE",
        "Prefetch does not record who ran it, and no process record of this program lies near \
         this time",
    );
    let a = &ran.actions[0];
    assert_eq!(
        (a.kind, a.time),
        (ActionKind::PrefetchRun, time("10:05:00"))
    );
    let source = &a.sources[0];
    assert_eq!(source.file, "PSEXEC.EXE-1.pf");
    assert_eq!(
        (&source.channel, source.event_id, source.record_id),
        (&None, None, None)
    );
}

// What actions say about their session

fn methods(ran: &Ran) -> Vec<Method> {
    ran.session(0x5a1f2).methods.iter().copied().collect()
}

#[test]
fn actions_name_the_method_of_their_session() {
    let logon = || remote("10:00:00", "0x5a1f2");
    let process = |image, parent| created_by("10:01:00", image, "0x5a1f2", (30, 4), parent);
    let shell = process(r"C:\Windows\System32\wsmprovhost.exe", "");
    assert_eq!(methods(&run(vec![logon(), shell])), [Method::WinRm]);
    let child = process(r"C:\cmd.exe", r"C:\Windows\System32\wbem\WmiPrvSE.exe");
    assert_eq!(methods(&run(vec![logon(), child])), [Method::Wmi]);
    let access = file("10:01:00", "0x5a1f2", r"\\*\C$", "a", "0x1");
    assert_eq!(methods(&run(vec![logon(), access])), [Method::Smb]);
    let install = service("10:01:00", "u", r"C:\u.exe", "0x5a1f2");
    let ran = run(vec![logon(), install.clone()]);
    assert_eq!(methods(&ran), [Method::Smb]);
    assert!(ran.session(0x5a1f2).by_time.is_empty());
    let ran = run(vec![logon(), recovered(install)]);
    assert_eq!(methods(&ran), [Method::Smb]);
    assert_eq!(ran.session(0x5a1f2).by_time.len(), 1);
    assert_eq!(methods(&run(vec![logon()])), [Method::Network]);
}

#[test]
fn a_service_installed_by_a_process_of_this_host_did_not_come_over_smb() {
    let install = |client: &str| {
        let fields = [
            ("ServiceName", "u"),
            ("ServiceFileName", r"C:\u.exe"),
            ("SubjectLogonId", "0x5a1f2"),
            ("ClientProcessId", client),
        ];
        event("Security", 4697, "10:01:00", &fields)
    };
    let remote = || remote("10:00:00", "0x5a1f2");
    assert_eq!(methods(&run(vec![remote(), install("0")])), [Method::Smb]);
    assert_eq!(
        methods(&run(vec![remote(), install("30")])),
        [Method::Network]
    );
    let console = logon_as("bob", "10:00:00", "0x5a1f2", "2", "-");
    assert_eq!(
        methods(&run(vec![console, install("0")])),
        [Method::Console]
    );
}

#[test]
fn an_exact_action_settles_a_method_known_by_time() {
    let mut shell = event(
        "Microsoft-Windows-WinRM/Operational",
        91,
        "10:00:01",
        &[("resourceUri", r"x (CORP\bob clientIP: 10.0.0.9)")],
    );
    shell.user_sid = BOB.into();
    let ran = |last| run(vec![remote("10:00:00", "0x5a1f2"), shell.clone(), last]);
    let host = created("10:01:00", r"C:\wsmprovhost.exe", "0x5a1f2", (30, 4));
    let other = created("10:01:00", r"C:\other.exe", "0x5a1f2", (30, 4));
    let by_time = |ran: Ran| ran.session(0x5a1f2).by_time.contains(&Method::WinRm);
    assert!(by_time(ran(other)));
    assert!(by_time(ran(recovered(host.clone()))));
    assert!(!by_time(ran(host)));
}

#[test]
fn a_machine_account_that_does_something_is_shown() {
    let routine = |e: Option<RawEvent>| {
        let mut events = vec![logon_as("FS02$", "10:00:00", "0x5a1f2", "3", "10.0.0.7")];
        events.extend(e);
        let ran = run(events);
        for a in &ran.actions {
            assert_eq!(a.routine, ran.session(0x5a1f2).routine);
        }
        ran.session(0x5a1f2).routine
    };
    let access = |share, mask| Some(file("10:01:00", "0x5a1f2", share, "a", mask));
    let hidden = Some("machine account");
    assert_eq!(routine(None), hidden);
    assert_eq!(routine(access(r"\\*\SYSVOL", "0x2")), hidden);
    assert_eq!(routine(access(r"\\*\netlogon", "0x2")), hidden);
    assert_eq!(routine(access(r"\\*\IPC$", "0x12019F")), hidden);
    assert_eq!(routine(access(r"\\*\C$", "0x120089")), hidden);
    assert_eq!(routine(access(r"\\*\C$", "0x2")), None);
    assert_eq!(routine(access(r"\\*\C$", "0x10000")), None);
    let process = created("10:01:00", r"C:\a.exe", "0x5a1f2", (30, 4));
    assert_eq!(routine(Some(process)), None);
    let install = service("10:01:00", "u", r"C:\u.exe", "0x5a1f2");
    assert_eq!(routine(Some(install)), None);
    let task = event(
        "Security",
        4698,
        "10:01:00",
        &[("SubjectLogonId", "0x5a1f2")],
    );
    assert_eq!(routine(Some(task)), None);
}

#[test]
fn other_reasons_stay_and_a_shell_is_never_routine() {
    let ran = run(vec![
        system("09:00:00"),
        created("10:01:00", r"C:\Windows\a.exe", "0x3e7", (30, 4)),
    ]);
    assert_eq!(ran.actions[0].routine, Some("service logon"));
    // It does not show all else that SYSTEM did in that boot.
    let shell = r"C:\Windows\System32\wsmprovhost.exe";
    let ran = run(vec![
        system("09:00:00"),
        created("10:01:00", shell, "0x3e7", (30, 4)),
        created("10:01:01", r"C:\Windows\a.exe", "0x3e7", (31, 30)),
        created("10:01:02", r"C:\Windows\b.exe", "0x3e7", (32, 4)),
    ]);
    let routine: Vec<_> = ran.actions.iter().map(|a| a.routine).collect();
    assert_eq!(routine, [None, None, Some("service logon")]);
}

#[test]
fn a_session_that_no_logon_record_backs_can_hold_a_users_actions() {
    let connected = [("User", r"CORP\bob"), ("Address", "10.0.0.9")];
    let ran = run(vec![
        event(LSM, 21, "10:00:00", &connected),
        event(
            WMI,
            5860,
            "10:01:00",
            &[("Query", "q"), ("User", r"CORP\bob")],
        ),
    ]);
    assert_eq!(ran.actions[0].session, Some(ran.sessions[0].id.clone()));
    assert_eq!(ran.sessions[0].key.map(|k: SessionKey| k.boot), None);
}

// Hostile text

#[test]
fn a_summary_is_one_short_harmless_line() {
    let ran = run(vec![
        service(
            "10:00:00",
            "a\n\u{1b}[2J\u{202e}gpj",
            "\u{2066}x.exe",
            "0x1",
        ),
        script("10:00:01", 1, "s", ("1", "2"), &"\u{202e}é".repeat(5000)),
    ]);
    for a in &ran.actions {
        assert!(a.summary.chars().count() <= 200, "{}", a.summary);
        for text in [&a.summary, &a.basis] {
            assert!(!text
                .chars()
                .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{2066}'));
        }
    }
    assert!(ran.actions[0].summary.contains(r"a\n\u{1b}[2J\u{202e}gpj"));
    assert_eq!(ran.actions[0].command_line, "\u{2066}x.exe");
    assert!(ran.actions[1].summary.ends_with("[part 2 of 2 missing]"));
}

#[test]
fn any_text_in_any_field_is_read_without_panic() {
    let texts = [
        "",
        "-",
        "0x",
        "0xffffffffffffffff",
        "-1",
        "4294967296",
        "\"",
        "%",
        "%x",
        "\\",
        "é:\\windows",
        "a:\\windowsé",
        "\u{0}",
        "\\??\\",
        "cmd.exe",
        ".exe ",
        "٣",
        "İ:\\WINDOWS",
    ];
    assert_total("fields", &texts, |text| {
        let all = [
            "NewProcessId",
            "ProcessId",
            "NewProcessName",
            "ParentProcessName",
            "SubjectLogonId",
            "TargetLogonId",
            "CommandLine",
            "ServiceName",
            "ServiceFileName",
            "ImagePath",
            "Image",
            "LogonId",
            "User",
            "ShareName",
            "AccessMask",
            "ScriptBlockId",
            "MessageNumber",
            "MessageTotal",
            "ScriptBlockText",
            "Payload",
            "Processid",
            "ProcessID",
            "Query",
            "ClientProcessId",
            "ClientMachine",
            "ProcessGuid",
            "ParentProcessGuid",
            "TaskName",
        ]
        .map(|name| (name, text));
        let mut events = Vec::new();
        for (channel, ids) in [
            ("Security", &[4688, 4697, 4698, 4702, 5140, 5145][..]),
            ("System", &[7045]),
            (SYSMON, &[1]),
            (WMI, &[5857, 5858, 5860, 5861]),
            (POWERSHELL, &[4103, 4104]),
        ] {
            events.extend(ids.iter().map(|&id| event(channel, id, "10:00:00", &all)));
        }
        run(events).actions.len()
    });
}

#[test]
fn the_look_up_of_a_refused_ssh_user_is_no_logon_without_a_start() {
    let sshd = r"C:\Windows\System32\OpenSSH\sshd.exe";
    let logon = [
        ("TargetUserName", "bob"),
        ("TargetDomainName", "CORP"),
        ("TargetLogonId", "0xaaaaa"),
        ("LogonType", "3"),
        ("ProcessName", sshd),
        ("ProcessId", "0x1078"),
    ];
    let used = |id| [("SubjectLogonId", id), ("SubjectUserName", "bob")];
    let text = "Connection reset by authenticating user bob 10.0.0.9 port 50076 [preauth]";
    let mut line = event("OpenSSH/Operational", 4, "10:00:02", &[("payload", text)]);
    line.process_id = 0x1078;
    let events = vec![
        event("Security", 4672, "10:00:01", &used("0xaaaaa")),
        event("Security", 4624, "10:00:01", &logon),
        event("Security", 4672, "10:00:01", &used("0xbbbbb")),
        line,
    ];
    let host = host_covering(events, "00:00:01");
    let all = sessions(&host);
    assert!(all.len() == 1 && all[0].failed, "{all:#?}");
    let finder = find::Finder::new(&host, &all);
    let at = time("10:00:03");
    assert!(!finder.is_lost(LogonId(0xaaaaa), usize::MAX, at));
    assert!(finder.is_lost(LogonId(0xbbbbb), usize::MAX, at));
}
