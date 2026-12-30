//! Which installation is behind a process: the session, the basis and the
//! origin come from one answer, and nothing is hidden without proof.

use super::planted::{xml, SCHEDULER, SVCHOST};
use super::remote::{started, CMD};
use super::*;

const EVIL: &str = r"C:\Users\Public\evil.exe";
const AGENT: &str = r"C:\Program Files\Agent\agent.exe";
const W3WP: &str = r"C:\Windows\System32\inetsrv\w3wp.exe";
const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";
const NETSVCS: &str = r"C:\Windows\System32\svchost.exe -k netsvcs -p";

/// SYSTEM's logon, the scheduler, and bob's logon.
fn ran(more: Vec<RawEvent>) -> Ran {
    let mut events = vec![
        system("09:00:00"),
        started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
        remote("10:00:00", "0x5a1f2"),
    ];
    events.extend(more);
    run(events)
}

fn by_bob(clock: &str, name: &str, command: &str) -> RawEvent {
    service(clock, name, command, "0x5a1f2")
}

fn by_system(clock: &str, name: &str, command: &str, client: &str) -> RawEvent {
    let of = [("ClientProcessId", client), ("SubjectUserName", "WS01$")];
    with(service(clock, name, command, "0x3e7"), &of)
}

/// A task that `logon` creates.
fn task(clock: &str, name: &str, logon: &str, run: (&str, &str), client: &str) -> RawEvent {
    let fields = [
        ("SubjectLogonId", logon),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("TaskName", name),
        ("TaskContent", &*xml(&[run])),
        ("ClientProcessId", client),
    ];
    event("Security", 4698, clock, &fields)
}

fn service_starts(clock: &str, image: &str, pid: u32, line: &str) -> RawEvent {
    started(clock, image, (pid, 700), SERVICES, line)
}

fn later(mut e: RawEvent, days: i64) -> RawEvent {
    e.time += TimeDelta::days(days);
    e
}

/// Runs days that the usual clock does not reach.
fn run_days(mut events: Vec<RawEvent>) -> Ran {
    events.sort_by_key(|e| e.time);
    let end = events[events.len() - 1].time;
    let mut host = host_covering(events, "00:00:00");
    host.boots = BootMap::with_system_spans(&host.events, &[(time("00:00:00"), end)]);
    run_host(&host)
}

impl Ran {
    fn installation(&self, name: &str) -> Option<String> {
        Some(self.action(&format!("installed: {name}:")).id.clone())
    }

    fn origin(&self, pid: u32) -> Option<String> {
        self.pid(pid).origin.clone()
    }

    #[track_caller]
    fn is_shown(&self, pid: u32) {
        assert_eq!(self.pid(pid).routine, None, "{:#?}", self.pid(pid));
    }

    #[track_caller]
    fn is_hidden(&self, pid: u32) {
        let a = self.pid(pid);
        assert_eq!(a.routine, Some("service logon"), "{a:#?}");
    }
}

// O1: a weak match

#[test]
fn a_weak_match_has_an_origin_only_when_nothing_else_fits() {
    let shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let task_line = (shell, "-f two.ps1");
    // What is installed first and then, what starts, and the basis.
    let cases = [
        (
            by_bob("10:00:10", "one", r"cmd /c C:\a\one.exe"),
            by_bob("10:10:10", "two", r"cmd /c C:\b\two.exe"),
            service_starts("10:10:11", CMD, 20, ""),
            r#"service path match, 1 s later; command line not recorded: "two"; others from before fit, too"#,
        ),
        (
            task("10:00:10", r"\One", "0x5a1f2", (shell, "-f one.ps1"), "0"),
            task("10:10:10", r"\Two", "0x5a1f2", task_line, "0"),
            started("10:10:11", shell, (20, 900), SVCHOST, ""),
            r#"task path match, 1 s later; command line not recorded: "\Two"; others from before fit, too"#,
        ),
        (
            by_bob("10:00:10", "one", r"%A%\x\e.exe"),
            by_bob("10:10:10", "two", r"%B%\x\e.exe"),
            service_starts("10:10:11", r"C:\b\x\e.exe", 20, ""),
            r#"services "two" and "one" with this path were installed earlier by "CORP\bob", logon 0x5a1f2; part of it is a variable or a short name"#,
        ),
        (
            by_bob("10:00:10", "one", r"C:\PROGRA~1\e.exe"),
            by_bob("10:10:10", "two", r"C:\PROGRA~2\e.exe"),
            service_starts("10:10:11", r"C:\Program Files (x86)\e.exe", 20, ""),
            r#"services "two" and "one" with this path were installed earlier by "CORP\bob", logon 0x5a1f2; part of it is a variable or a short name"#,
        ),
        (
            by_bob("10:00:10", "one", NETSVCS),
            by_bob("10:10:10", "two", NETSVCS),
            service_starts("10:10:11", SVCHOST, 20, NETSVCS),
            r#"service command match, 1 s later: "two"; others from before fit, too"#,
        ),
        (
            by_bob("10:00:10", "one", r"C:\a\e.exe -a"),
            by_bob("10:10:10", "two", r"C:\a\e.exe -b"),
            service_starts("10:10:11", r"C:\a\e.exe", 20, "e.exe -c"),
            r#"service path match, 1 s later; its arguments are others: "two"; others from before fit, too"#,
        ),
        (
            by_bob("10:00:10", "one", r"C:\a\e.exe -a"),
            by_bob("10:10:10", "two", r"C:\a\e.exe -b"),
            service_starts("10:10:11", r"C:\a\e.exe", 20, ""),
            r#"service path match, 1 s later: "two"; others from before fit, too"#,
        ),
    ];
    for (first, second, start, basis) in cases {
        let child = started("10:10:12", r"C:\b\two.exe", (21, 20), "", "");
        let two = ran(vec![first, second.clone(), start.clone(), child.clone()]);
        assert_eq!(two.pid(20).basis, basis);
        assert_eq!((two.origin(20), two.origin(21)), (None, None), "{basis}");
        // The only one that fits is the origin, and the one the basis names.
        let one = ran(vec![second, start, child]);
        let install = one.actions.iter().find(|a| a.kind != ActionKind::Process);
        let origin = install.map(|a| a.id.clone());
        assert_eq!((one.origin(20), one.origin(21)), (origin.clone(), origin));
        assert!(!one.pid(20).basis.contains("others from"), "{basis}");
    }
}

#[test]
fn the_command_line_tells_which_of_two_services_started() {
    let ran = ran(vec![
        by_bob("10:00:10", "one", r"C:\a\e.exe -a"),
        by_bob("10:10:10", "two", r"C:\a\e.exe -b"),
        service_starts("10:10:11", r"C:\a\e.exe", 20, r"C:\a\e.exe -a"),
        by_bob("10:20:10", "three", &format!("{NETSVCS} -s three")),
        by_bob("10:20:11", "four", NETSVCS),
        service_starts("10:20:12", SVCHOST, 21, &format!("{NETSVCS} -s three")),
    ]);
    assert_eq!(ran.origin(20), ran.installation("one"));
    assert!(ran
        .pid(20)
        .basis
        .starts_with("service \"one\" with this path"));
    assert_eq!(ran.origin(21), ran.installation("three"));
}

#[test]
fn two_that_fit_at_once_are_both_named() {
    let ran = ran(vec![
        by_bob("10:00:10", "one", EVIL),
        by_bob("10:00:15", "two", EVIL),
        service_starts("10:00:20", EVIL, 20, EVIL),
        by_bob("10:00:30", "three", EVIL),
        by_bob("10:00:31", "four", EVIL),
        service_starts("10:00:32", EVIL, 21, EVIL),
    ]);
    let basis = "service path match, 5 s later: \"two\", or \"one\"";
    assert_eq!((&*ran.pid(20).basis, ran.origin(20)), (basis, None));
    let basis = "service path match, 1 s later: \"four\", or \"three\", or 2 more";
    assert_eq!((&*ran.pid(21).basis, ran.origin(21)), (basis, None));
    let bob = Some(ran.session(0x5a1f2).id.clone());
    assert_eq!((&ran.pid(20).session, &ran.pid(21).session), (&bob, &bob));
}

// O2: installed again

/// bob installs an agent, which installs itself again each night and runs a
/// command each morning. Its process ID is another each day.
fn updating(client: bool) -> Ran {
    let mut events = vec![
        boot("06:00:00"),
        system("06:00:05"),
        remote("07:00:00", "0x5a1f2"),
        by_bob("07:01:00", "Agent", AGENT),
    ];
    for day in 1..15 {
        let pid = 1000 + day;
        let client = if client {
            pid.to_string()
        } else {
            String::new()
        };
        let of_day = [
            boot("06:00:00"),
            system("06:00:05"),
            service_starts("06:01:00", AGENT, pid, ""),
            started("06:05:00", CMD, (3000 + day, pid), AGENT, "cmd /c inv"),
            by_system("23:00:00", "Agent", AGENT, &client),
        ];
        events.extend(of_day.map(|e| later(e, i64::from(day))));
    }
    run_days(events)
}

#[test]
fn a_tool_that_installs_itself_again_keeps_its_origin() {
    for client in [true, false] {
        let ran = updating(client);
        let first = Some(ran.actions[0].id.clone());
        assert_eq!(ran.actions[0].kind, ActionKind::Service);
        assert_eq!(ran.actions.len(), 1 + 14 * 3);
        for a in &ran.actions[1..] {
            assert_eq!((&a.origin, a.routine), (&first, None), "{a:#?}");
        }
        // The basis says why, and stays the same from day to day.
        let last = &ran.actions[ran.actions.len() - 2];
        let basis = "started by a service process: services with this path were installed \
                     earlier by both \"CORP\\WS01$\", logon 0x3e7 and \"CORP\\bob\", logon 0x5a1f2; \
                     all go back to one installation";
        assert_eq!(last.basis, basis);
        let again = "; installed before with the same name and command";
        assert_eq!(ran.actions[3].basis.ends_with(again), !client);
    }
}

#[test]
fn only_the_same_installation_takes_over_an_origin() {
    let first = || by_bob("10:00:10", "Agent", AGENT);
    let origin = |second: RawEvent| {
        let ran = ran(vec![
            logon_as("eve", "10:01:00", "0x77", "3", "10.0.0.8"),
            first(),
            started("10:01:00", AGENT, (40, 900), SVCHOST, ""),
            second,
        ]);
        let installs = ran.actions.iter().filter(|a| a.kind == ActionKind::Service);
        let installs: Vec<_> = installs.collect();
        assert!(installs[1]
            .origin
            .as_ref()
            .is_none_or(|o| *o == installs[0].id));
        installs[1].origin.is_some()
    };
    let again = r"\??\C:\PROGRAM FILES\Agent\agent.exe";
    assert!(origin(by_system("11:00:00", "AGENT", again, "")));
    assert!(origin(by_bob("11:00:00", "Agent", AGENT)));
    // Another command, another name, or another installer.
    let other = format!("{AGENT} -x");
    assert!(!origin(by_system("11:00:00", "Agent", &other, "")));
    assert!(!origin(by_system("11:00:00", "Agent2", AGENT, "")));
    assert!(!origin(by_system("11:00:00", "Agent", AGENT, "40")));
    assert!(!origin(by_system("11:00:00", "Agent", AGENT, "77")));
    assert!(!origin(service("11:00:00", "Agent", AGENT, "0x77")));
}

#[test]
fn one_path_installed_by_bob_eve_and_bob_gives_a_stable_answer() {
    for names in [["a", "b", "c"], ["a", "a", "a"]] {
        let by_eve = service("10:02:10", names[1], EVIL, "0x77");
        let ran = ran(vec![
            by_bob("10:00:10", names[0], EVIL),
            service_starts("10:01:30", EVIL, 20, ""),
            logon_as("eve", "10:02:00", "0x77", "3", "10.0.0.8"),
            with(by_eve, &[("SubjectUserName", "eve")]),
            service_starts("10:04:00", EVIL, 21, ""),
            by_bob("10:05:00", names[2], EVIL),
            service_starts("10:05:05", EVIL, 22, ""),
            service_starts("10:09:05", EVIL, 23, ""),
        ]);
        let installs = ran.actions.iter().filter(|a| a.kind == ActionKind::Service);
        let installs: Vec<_> = installs.map(|a| Some(a.id.clone())).collect();
        // The one that is there, that of the last minute, or of two neither.
        let origins = [20, 21, 22, 23].map(|pid| ran.origin(pid));
        assert_eq!(
            origins,
            [installs[0].clone(), None, installs[2].clone(), None]
        );
        for pid in [21, 23] {
            let a = ran.pid(pid);
            assert!(a.basis.contains("earlier by both"), "{a:#?}");
            assert_eq!(a.session, None);
        }
    }
}

#[test]
fn another_program_or_session_of_one_user_is_another_installer() {
    let from = |clock: &str, client: &str| {
        let e = by_bob(clock, "Agent", AGENT);
        with(e, &[("ClientProcessId", client)])
    };
    let is_again = |client: &str, more: Vec<RawEvent>| {
        let mut events = vec![
            created("10:00:05", CMD, "0x5a1f2", (40, 4)),
            created("10:00:06", WHOAMI, "0x5a1f2", (41, 4)),
            from("10:00:10", "40"),
            from("11:00:00", client),
        ];
        events.extend(more);
        let ran = ran(events);
        let mut installs = ran.actions.iter().filter(|a| a.kind == ActionKind::Service);
        installs.next_back().unwrap().origin.is_some()
    };
    assert!(is_again("40", vec![]));
    assert!(!is_again("41", vec![]));
    // After a restart, the same logon ID can be another session's.
    let restarted = vec![
        boot("10:30:00"),
        remote("10:31:00", "0x5a1f2"),
        created("10:31:05", CMD, "0x5a1f2", (40, 4)),
    ];
    assert!(!is_again("40", restarted));
}

#[test]
fn a_7045_says_who_installed_a_service_again() {
    let second = |user: &str| {
        let of = |clock, user| by(service_7045(clock, "PSEXESVC", EVIL), user, 700);
        let ran = ran(vec![
            logon_as("eve", "10:01:00", "0x77", "3", "10.0.0.8"),
            of("10:00:10", BOB),
            of("11:00:00", user),
        ]);
        let mut installs = ran.actions.iter().filter(|a| a.kind == ActionKind::Service);
        installs.next_back().unwrap().origin.is_some()
    };
    assert!(second("S-1-5-18"));
    assert!(second(BOB));
    // Its record has no logon ID, but it is not SYSTEM's.
    assert!(!second("S-1-5-21-1-2-3-1999"));
}

#[test]
fn long_names_that_begin_the_same_are_two() {
    let name = |end: &str| format!("{}{end}", "Service".repeat(20));
    let ran = ran(vec![
        by_bob("10:00:10", &name("A"), EVIL),
        by_bob("10:00:11", &name("B"), EVIL),
        service_starts("10:00:12", EVIL, 20, EVIL),
    ]);
    assert_eq!(ran.origin(20), None, "{:#?}", ran.pid(20));
}

#[test]
fn a_user_before_many_built_in_accounts_is_not_forgotten() {
    let mut events = vec![by_bob("10:00:10", "s", EVIL)];
    for n in 0..12 {
        let id = ["0x3e7", "0x3e5"][n % 2];
        let e = service(&format!("10:{:02}:00", n + 1), "s", EVIL, id);
        let mut e = with(e, &[("SubjectUserName", "x")]);
        e.fields = crate::Fields::from_pairs(&[
            ("ServiceName", "s"),
            ("ServiceFileName", EVIL),
            ("SubjectLogonId", id),
            ("ClientProcessId", "77"),
        ]);
        events.push(e);
    }
    events.push(service_starts("11:00:00", EVIL, 20, ""));
    let ran = ran(events);
    assert_eq!((&ran.pid(20).session, ran.origin(20)), (&None, None));
}

#[test]
fn a_blind_match_says_that_another_installed_it_before() {
    let by_eve = service("10:10:10", "one", CMD, "0x77");
    let ran = ran(vec![
        logon_as("eve", "10:01:00", "0x77", "3", "10.0.0.8"),
        by_bob("10:00:10", "one", CMD),
        with(by_eve, &[("SubjectUserName", "eve")]),
        service_starts("10:10:11", CMD, 20, ""),
    ]);
    let a = ran.pid(20);
    assert_eq!(
        (&a.session, &a.origin),
        (&Some(ran.session(0x77).id.clone()), &None)
    );
    assert!(a.basis.ends_with("; others from before fit, too"), "{a:#?}");
}

// O3: a parent that is not in the logs

#[test]
fn a_shell_whose_start_is_not_in_the_logs_can_be_anyones() {
    let command = r"%COMSPEC% /Q /c echo whoami";
    let of_eve = |clock, ids| {
        let e = started(clock, WHOAMI, ids, CMD, "");
        with(e, &[("SubjectLogonId", "0x77"), ("SubjectUserName", "eve")])
    };
    let unknown = |clock, ids| {
        let e = started(clock, WHOAMI, ids, CMD, "");
        with(e, &[("SubjectLogonId", "0x99"), ("SubjectUserName", "eve")])
    };
    let ran = ran(vec![
        logon_as("eve", "10:00:01", "0x77", "2", "-"),
        by_bob("10:00:10", "BTOBTO", command),
        of_eve("12:00:00", (31, 30)),
        unknown("12:00:01", (34, 30)),
        started("12:10:00", WHOAMI, (33, 32), CMD, ""),
        started("12:10:01", WHOAMI, (35, 33), WHOAMI, ""),
    ]);
    let id = |logon| Some(ran.session(logon).id.clone());
    let a = ran.pid(31);
    assert_eq!((&a.session, a.link), (&id(0x77), Link::Exact));
    assert_eq!((&*a.basis, &a.origin), ("same logon ID", &None));
    assert_eq!(
        ran.pid(34).basis,
        "logon 0x99 by its ID; the start of that logon is not in the logs"
    );
    let basis = "can have been started by a service process: service \"BTOBTO\" with this path \
                 was installed 129 min earlier by \"CORP\\bob\", logon 0x5a1f2; command line \
                 not recorded; its own start is not in the logs";
    for pid in [33, 35] {
        let a = ran.pid(pid);
        assert_eq!(
            (&a.session, a.link, &a.origin),
            (&None, Link::TimeOnly, &None)
        );
        assert_eq!((&*a.basis, a.routine), (basis, None));
    }
}

#[test]
fn a_program_of_its_own_is_known_though_its_start_is_not_in_the_logs() {
    let ran = ran(vec![
        by_bob("10:00:10", "Agent", AGENT),
        started("12:00:00", CMD, (31, 30), AGENT, ""),
    ]);
    assert_eq!(ran.origin(31), ran.installation("Agent"));
    assert!(ran
        .pid(31)
        .basis
        .starts_with("started by a service process: "));
}

#[test]
fn an_unseen_parent_that_fits_a_service_and_a_task_can_be_either() {
    for (command, line) in [(CMD, "/c a"), (EVIL, "")] {
        let ran = ran(vec![
            by_system("09:30:00", "own", &format!("{command} {line}"), ""),
            task("10:00:10", r"\T", "0x5a1f2", (command, line), "0"),
            started("12:00:00", WHOAMI, (31, 30), command, ""),
        ]);
        let a = ran.pid(31);
        // The task can be behind it, so SYSTEM is not known to be alone.
        assert_eq!((&a.session, &a.origin), (&None, &None), "{a:#?}");
        assert!(a
            .basis
            .contains("started by a task's process: task \"\\T\""));
        assert!(a.basis.contains("; or service \"own\" with this path"));
    }
}

#[test]
fn a_shell_with_no_parent_recorded_stays_in_its_users_logon() {
    let mut shell = created("12:00:00", CMD, "0x5a1f2", (20, 900));
    shell = with(shell, &[("ParentProcessName", "")]);
    let run = (CMD, "/c x");
    let mut events = vec![remote("10:00:00", "0x5a1f2")];
    events.extend([task("10:00:10", r"\T", "0x5a1f2", run, "0"), shell]);
    let ran = super::run(events);
    assert_eq!(
        (&*ran.pid(20).basis, ran.origin(20)),
        ("same logon ID", None)
    );
}

// What proves that Windows asked

#[test]
fn a_service_host_is_proof_only_when_it_says_which_service_it_runs() {
    let line = |rest: &str| format!("{NETSVCS}{rest}");
    let installed = |host: &str, parent: &str, more: Vec<RawEvent>| {
        let mut events = vec![
            started("09:30:00", SVCHOST, (50, 700), parent, host),
            by_system("10:10:00", "new", r"C:\Windows\new.exe", "50"),
            task(
                "10:10:00",
                r"\New",
                "0x3e7",
                (r"C:\Windows\new.exe", "-x"),
                "50",
            ),
            service_starts("10:10:02", r"C:\Windows\new.exe", 20, ""),
        ];
        events.extend(more);
        let ran = ran(events);
        let texts = ["installed: new:", "task created"];
        let hidden = texts.map(|text| ran.action(text).routine.is_some());
        assert_eq!(hidden[0], hidden[1]);
        // What it starts is as it is.
        assert_eq!(ran.pid(20).routine.is_some(), hidden[0]);
        hidden[0]
    };
    let own = line(" -s UserManager");
    assert!(installed(&own, SERVICES, vec![]));
    for host in ["", &line(""), &line(" -s evil"), &line(" -s gpsvc")] {
        assert!(!installed(host, SERVICES, vec![]), "{host}");
    }
    assert!(!installed(&own, CMD, vec![]));
    // Someone installed a service of that name, at any time.
    let taken = service_7045("23:00:00", "Helper (UserManager)", NETSVCS);
    assert!(!installed(&own, SERVICES, vec![taken]));
}

// SYSTEM at boot

#[test]
fn what_system_does_after_a_boot_is_routine() {
    let work = |kind: &'static str, id: &str, sid: &str| {
        let start = started("09:00:02", r"C:\Windows\a.exe", (30, 4), "", "");
        let logon = logon_as("SYSTEM", "09:00:01", id, kind, "-");
        run(vec![
            boot("09:00:00"),
            with(logon, &[("TargetUserSid", sid)]),
            with(start, &[("SubjectLogonId", id)]),
        ])
    };
    for (kind, id, sid, hidden) in [
        ("0", "0x3e7", "S-1-5-18", true),
        ("5", "0x3e7", "S-1-5-18", true),
        ("0", "0x5a1f2", "S-1-5-18", false),
        ("0", "0x3e7", BOB, false),
        ("0", "0x3e7", "", false),
        ("2", "0x3e7", "S-1-5-18", false),
    ] {
        let ran = work(kind, id, sid);
        assert_eq!(ran.pid(30).routine.is_some(), hidden, "{kind} {id} {sid}");
        assert_eq!(ran.sessions[0].routine.is_some(), hidden, "{kind} {id}");
    }
}

// Servers, and programs in other folders

#[test]
fn all_that_a_server_starts_is_shown_but_its_workers() {
    let compiler = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";
    let conhost = r"C:\Windows\System32\conhost.exe";
    let agent = r"C:\Program Files\Microsoft SQL Server\Binn\SQLAGENT.EXE";
    for (server, id) in [(W3WP, "0x44"), (W3WP, "0x3e7"), (agent, "0x3e7")] {
        let under = |image, pid, parent_pid, parent| {
            let e = started("10:10:00", image, (pid, parent_pid), parent, "");
            let mut e = with(e, &[("SubjectLogonId", id)]);
            e.time += TimeDelta::seconds(i64::from(pid));
            e
        };
        let ran = ran(vec![
            logon_as("DefaultAppPool", "09:05:00", "0x44", "5", "-"),
            under(server, 30, 700, SERVICES),
            under(WHOAMI, 31, 30, server),
            under(WHOAMI, 32, 31, WHOAMI),
            under(compiler, 33, 30, server),
            under(conhost, 34, 33, compiler),
            under(CMD, 35, 33, compiler),
            under(conhost, 36, 35, CMD),
            under(compiler, 37, 35, CMD),
            under(r"C:\Windows\Temp\conhost.exe", 38, 30, server),
        ]);
        for pid in [30, 33, 34] {
            ran.is_hidden(pid);
        }
        for pid in [31, 32, 35, 36, 37, 38] {
            ran.is_shown(pid);
            // Only that it is shown changes.
            let session = ran.session(if id == "0x44" { 0x44 } else { 0x3e7 });
            assert_eq!(ran.pid(pid).session.as_deref(), Some(&*session.id));
            assert_eq!(ran.pid(pid).link, Link::Exact);
        }
    }
}

#[test]
fn a_program_in_another_folder_is_shown_in_a_routine_session() {
    let defender = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe";
    let ran = ran(vec![
        service_starts("10:10:00", EVIL, 30, ""),
        started("10:10:01", WHOAMI, (31, 30), EVIL, ""),
        service_starts("10:10:02", defender, 32, ""),
        started("10:10:03", CMD, (33, 32), defender, ""),
        service_starts("10:10:04", AGENT, 34, ""),
        by_system("10:10:05", "x", r"C:\Windows\x.exe", "30"),
        // In a user's session nothing changes.
        created("10:10:06", EVIL, "0x5a1f2", (35, 4)),
    ]);
    ran.is_shown(30);
    ran.is_shown(31);
    for pid in [32, 33, 34] {
        ran.is_hidden(pid);
    }
    let outside = "same logon ID; a program outside the Windows folders";
    assert_eq!(ran.pid(30).basis, outside);
    let below = "same logon ID; started from \"evil.exe\", outside the Windows folders";
    assert_eq!(ran.pid(31).basis, below);
    let install = ran.action("installed: x:");
    assert_eq!((install.link, install.routine), (Link::Exact, None));
    let basis = "same logon ID; asked for by process 30, a program outside the Windows folders";
    assert_eq!(install.basis, basis);
    assert_eq!(ran.pid(35).basis, "same logon ID");
}

// What an installation that is shown starts

#[test]
fn what_an_unproven_installation_starts_is_shown_where_it_ran() {
    let updater = r"C:\Program Files\Upd\up.exe";
    let program = r"C:\Program Files\Upd\svc.exe";
    for client in ["50", "77", ""] {
        let ran = ran(vec![
            started("10:09:00", updater, (50, 900), SVCHOST, ""),
            by_system("10:10:00", "Upd", program, client),
            service_starts("10:10:01", program, 20, ""),
            started("10:10:02", WHOAMI, (21, 20), program, ""),
            service_starts("11:10:01", program, 22, ""),
        ]);
        assert_eq!(ran.action("installed: Upd").routine, None);
        for pid in [20, 21, 22] {
            let a = ran.pid(pid);
            assert_eq!((a.link, a.routine), (Link::Exact, None), "{a:#?}");
            assert_eq!(a.session, Some(ran.session(0x3e7).id.clone()));
            assert_eq!(a.origin, ran.installation("Upd"));
        }
        let installed =
            "service \"Upd\" with this path was installed 1 s earlier by \"CORP\\WS01$\", \
                         logon 0x3e7, not known to be Windows itself";
        assert_eq!(ran.pid(20).basis, format!("same logon ID; {installed}"));
        let basis = format!("same logon ID; started by a service process: {installed}");
        assert_eq!(ran.pid(21).basis, basis);
    }
}

#[test]
fn an_unproven_installation_does_not_hide_that_a_user_made_one_before() {
    let ran = ran(vec![
        by_bob("10:00:10", "evil", EVIL),
        by_system("11:00:00", "other", EVIL, ""),
        service_starts("11:00:01", EVIL, 20, ""),
    ]);
    let a = ran.pid(20);
    assert_eq!(
        (&a.session, a.link, &a.origin),
        (&None, Link::TimeOnly, &None)
    );
    assert!(a
        .basis
        .contains(r#"by both "CORP\WS01$", logon 0x3e7 and "CORP\bob""#));
}

#[test]
fn one_of_windows_own_with_the_same_arguments_is_the_better_match() {
    let program = r"C:\Windows\p.exe";
    let own = started(
        "09:30:00",
        SVCHOST,
        (50, 700),
        SERVICES,
        &format!("{NETSVCS} -s UsoSvc"),
    );
    let ran = ran(vec![
        own,
        by_system("10:10:00", "own", &format!("{program} -a"), "50"),
        by_bob("10:10:01", "bobs", &format!("{program} -b")),
        service_starts("10:10:02", program, 20, &format!("{program} -a")),
    ]);
    // It is shown, as the arguments may be bob's to choose, but not as his.
    assert_eq!((&ran.pid(20).session, ran.pid(20).routine), (&None, None));
}

// The program that asked

#[test]
fn installations_tasks_and_wmi_name_the_program_that_asked() {
    let query = |pid: &str, machine: &str| {
        let fields = [
            ("Query", "SELECT 1"),
            ("User", r"CORP\bob"),
            ("Processid", pid),
            ("ClientMachine", machine),
        ];
        event(WMI, 5860, "10:20:00", &fields)
    };
    let clients = |pid: &str, machine: &str| {
        let ran = ran(vec![
            created("10:05:00", AGENT, "0x5a1f2", (40, 4)),
            with(by_bob("10:10:00", "x", EVIL), &[("ClientProcessId", pid)]),
            task("10:10:00", r"\T", "0x5a1f2", (EVIL, ""), pid),
            query(pid, machine),
        ]);
        ["installed: x", "task created", "SELECT"].map(|text| ran.action(text).client_image.clone())
    };
    assert_eq!(clients("40", "WS01"), [AGENT; 3]);
    for (pid, machine) in [("0", "JUMP1"), ("", ""), ("77", "WS01")] {
        assert_eq!(clients(pid, machine), [""; 3], "{pid}");
    }
}
