//! Services and tasks as a way to come back, or to become SYSTEM: what comes
//! from them is never hidden as Windows' own work.

use super::remote::{execution, started, CMD};
use super::*;

pub(super) const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
pub(super) const SCHEDULER: &str = r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule";
const EVIL: &str = r"C:\Users\Public\evil.exe";
const BACK: &str = r"C:\Windows\back.exe";

pub(super) fn xml(execs: &[(&str, &str)]) -> String {
    let exec = |(command, arguments): &(&str, &str)| {
        format!("<Exec>\n<Command>{command}</Command><Arguments>{arguments}</Arguments></Exec>")
    };
    let execs: String = execs.iter().map(exec).collect();
    format!(
        "<?xml version=\"1.0\"?><Task><Settings><ExecutionTimeLimit>P3D</ExecutionTimeLimit>\
         </Settings><Actions Context=\"Author\">{execs}</Actions></Task>"
    )
}

pub(super) fn task(clock: &str, logon: &str, xml: &str, client: &str) -> RawEvent {
    let fields = [
        ("SubjectLogonId", logon),
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("TaskName", r"\WqVz"),
        ("TaskContent", xml),
        ("ClientProcessId", client),
    ];
    event("Security", 4698, clock, &fields)
}

/// The scheduler's own process, and one with `line` that it starts.
fn scheduled(clock: &str, image: &str, line: &str) -> Vec<RawEvent> {
    vec![
        started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
        started(clock, image, (20, 900), SVCHOST, line),
        started("23:00:00", r"C:\Windows\child.exe", (21, 20), image, ""),
        started("23:00:01", r"C:\Windows\grandchild.exe", (22, 21), "", ""),
    ]
}

/// bob creates a task that runs `execs`.
fn by_bob(execs: &[(&str, &str)]) -> Vec<RawEvent> {
    vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        task("10:00:10", "0x5a1f2", &xml(execs), "0"),
    ]
}

fn atexec() -> Vec<RawEvent> {
    by_bob(&[(
        "cmd.exe",
        r"/C whoami &gt; %windir%\Temp\WqVz.tmp 2&gt;&amp;1",
    )])
}

#[track_caller]
fn comes_from_a_task(ran: &Ran, logon: Option<u64>, basis: &str) {
    let session = logon.map(|logon| ran.session(logon).id.clone());
    for pid in [20, 21, 22] {
        let a = ran.pid(pid);
        assert_eq!(
            (&a.session, a.link, a.routine),
            (&session, Link::TimeOnly, None),
            "{a:#?}"
        );
        if pid == 20 {
            assert_eq!(a.basis, basis);
        } else {
            assert_eq!(a.basis, format!("started by a task's process: {basis}"));
        }
    }
}

// Restarts

#[test]
fn a_service_that_starts_after_a_restart_is_not_routine() {
    let mut events = execution(EVIL, "10:05:20", EVIL, "");
    events.extend([boot("10:03:00"), system("10:03:01")]);
    let basis =
        r#"service "evil" with this path was installed on 2026-03-11 by "CORP\bob", logon 0x5a1f2"#;
    run(events).follows(None, basis);

    // Less than a minute, but another boot.
    let mut events = execution(EVIL, "10:00:50", EVIL, "");
    events.extend([boot("10:00:30"), system("10:00:31")]);
    run(events).follows(None, basis);

    // Nobody is named by a record without a user.
    let mut events = execution(EVIL, "10:05:20", EVIL, "");
    events[1] = remote("11:30:00", "0x5a1f2");
    events[2] = service_7045("10:00:10", "evil", EVIL);
    events.extend([boot("10:03:00"), system("10:03:01")]);
    let basis = basis.replace(r#""CORP\bob", logon 0x5a1f2"#, "an unknown session");
    run(events).follows(None, &basis);
}

// Tasks

#[test]
fn what_a_task_runs_follows_from_who_made_it() {
    let line = r"cmd.exe /C whoami > C:\Windows\Temp\WqVz.tmp 2>&1";
    let mut events = atexec();
    events.extend(scheduled("10:00:12", CMD, line));
    let basis = "task command match, 2 s later: \"\\WqVz\"";
    comes_from_a_task(&run(events), Some(0x5a1f2), basis);

    // Sysmon gives the parent's command line itself.
    let mut events = atexec();
    events.extend(scheduled("10:00:12", CMD, line).split_off(1));
    let parent = [
        ("ParentImage", SVCHOST),
        ("ParentCommandLine", SCHEDULER),
        ("CommandLine", line),
        ("User", r"NT AUTHORITY\SYSTEM"),
    ];
    events[3] = with(sysmon("10:00:12", CMD, "0x3e7", (20, 900)), &parent);
    comes_from_a_task(&run(events), Some(0x5a1f2), basis);

    // With no command line recorded, cmd.exe goes by its name.
    let mut events = atexec();
    events.extend(scheduled("10:00:12", CMD, ""));
    let basis = "task path match, 2 s later; command line not recorded: \"\\WqVz\"";
    comes_from_a_task(&run(events), Some(0x5a1f2), basis);

    // Another command is not that task.
    let mut events = atexec();
    events.extend(scheduled("10:00:12", CMD, "cmd.exe /c other"));
    let other = run(events);
    assert_eq!(
        (other.pid(20).link, &other.pid(20).origin),
        (Link::Exact, &None)
    );
    assert!(!other.pid(20).basis.contains("WqVz"));
}

#[test]
fn a_task_that_runs_later_is_nobodys_but_never_routine() {
    let after = |clock, more: Vec<RawEvent>| {
        let mut events = by_bob(&[("calc.exe", ""), (EVIL, "-x")]);
        events.extend(scheduled(clock, EVIL, &format!("\"{EVIL}\" -x")));
        events.extend(more);
        run(events)
    };
    let basis =
        r#"task "\WqVz" with this command was created 5 min earlier by "CORP\bob", logon 0x5a1f2"#;
    comes_from_a_task(&after("10:05:20", vec![]), None, basis);
    let basis = basis.replace("5 min earlier", "on 2026-03-11");
    let restart = vec![
        boot("10:03:00"),
        system("10:03:01"),
        started("10:03:02", SVCHOST, (900, 700), SERVICES, SCHEDULER),
    ];
    comes_from_a_task(&after("10:05:20", restart), None, &basis);
}

#[test]
fn svchost_alone_is_not_known_to_be_the_scheduler() {
    let line = r"cmd.exe /C whoami > C:\Windows\Temp\WqVz.tmp 2>&1";
    let ran = |host: &str| {
        let mut events = atexec();
        events.extend(scheduled("10:00:12", CMD, line));
        events[3] = started("09:00:01", SVCHOST, (900, 700), SERVICES, host);
        run(events)
    };
    let basis = r#"task "\WqVz" with this command was created 2 s earlier by "CORP\bob", logon 0x5a1f2; which service of svchost.exe started it is not recorded"#;
    for host in ["", "svchost.exe -k netsvcs -p"] {
        comes_from_a_task(&ran(host), None, basis);
    }
    for host in [
        "svchost.exe -k netsvcs -p -s Appinfo",
        "svchost.exe -k DcomLaunch -p",
    ] {
        assert_eq!(ran(host).pid(20).routine, Some("service logon"));
    }
    // Windows 7 had a process for this, and hosts others in one.
    for host in ["taskeng.exe", "taskhostw.exe"] {
        let mut events = atexec();
        let host = format!(r"C:\Windows\System32\{host}");
        events.extend(scheduled("10:00:12", CMD, line).split_off(2));
        events.push(started("10:00:12", CMD, (20, 901), &host, line));
        let basis = "task command match, 2 s later: \"\\WqVz\"";
        comes_from_a_task(&run(events), Some(0x5a1f2), basis);
    }
}

#[test]
fn a_task_whose_parent_is_not_recorded_is_not_routine() {
    let mut events = by_bob(&[(EVIL, "")]);
    events.push(started("10:00:12", EVIL, (20, 900), "-", EVIL));
    let ran = run(events);
    let a = ran.pid(20);
    assert_eq!((&a.session, a.routine), (&None, None));
    assert!(
        a.basis
            .contains("; what started it is not recorded; parent known only by"),
        "{a:#?}"
    );
}

#[test]
fn a_task_with_other_arguments_is_not_that_users_doing_for_sure() {
    let mut events = by_bob(&[(EVIL, "-x")]);
    events.extend(scheduled("10:00:12", EVIL, &format!("{EVIL} -y")));
    let basis = r#"task "\WqVz" with this path was created 2 s earlier by "CORP\bob", logon 0x5a1f2; its arguments are others"#;
    comes_from_a_task(&run(events), None, basis);
}

#[test]
fn a_task_in_its_users_own_logon_stays_there() {
    let mut events = by_bob(&[(EVIL, "")]);
    events.extend([
        started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
        logon_as("bob", "09:30:00", "0x70", "2", "-"),
        with(
            started("10:30:00", EVIL, (20, 900), SVCHOST, EVIL),
            &[("TargetLogonId", "0x70"), ("TargetUserName", "bob")],
        ),
        created("10:30:01", r"C:\c.exe", "0x70", (21, 20)),
    ]);
    let ran = run(events);
    let why =
        r#"task "\WqVz" with this command was created 29 min earlier by "CORP\bob", logon 0x5a1f2"#;
    let basis = format!("same logon ID; {why}");
    assert_eq!(
        (&*ran.pid(20).basis, ran.pid(20).link),
        (&*basis, Link::Exact)
    );
    let basis = format!("same logon ID; started by a task's process: {why}");
    ran.is("c.exe", 0x70, Link::Exact, &basis);
}

#[test]
fn a_task_that_windows_made_or_changed_is_routine() {
    let mut events = atexec();
    events[2] = task("10:00:10", "0x3e4", &xml(&[(BACK, "-x")]), "900");
    // Its caller is NETWORK SERVICE, and the program that asks runs as SYSTEM.
    events[2] = with(events[2].clone(), &[("ParentProcessId", "700")]);
    events.extend(scheduled("10:00:12", BACK, &format!("{BACK} -x")));
    let ran = run(events.clone());
    assert_eq!(ran.pid(20).routine, Some("service logon"));
    // Until someone changes it.
    let changed = [
        ("SubjectLogonId", "0x5a1f2"),
        ("SubjectUserName", "bob"),
        ("TaskName", r"\WqVz"),
        ("TaskContentNew", &*xml(&[(BACK, "-x")])),
    ];
    events.push(event("Security", 4702, "10:00:11", &changed));
    assert_eq!(run(events).pid(20).routine, None);
}

#[test]
fn a_batch_file_runs_in_cmd() {
    for line in [
        r#"C:\Windows\SYSTEM32\cmd.exe /c "C:\a b\t.bat" x"#,
        r#"C:\Windows\SYSTEM32\cmd.exe /c ""C:\a b\t.bat" x""#,
    ] {
        let mut events = by_bob(&[(r"C:\a b\t.bat", "x")]);
        events.extend(scheduled("10:00:12", CMD, line));
        let basis = "task command match, 2 s later: \"\\WqVz\"";
        comes_from_a_task(&run(events), Some(0x5a1f2), basis);
    }
}

#[test]
fn odd_xml_is_read_as_far_as_it_goes() {
    let runs = |xml: &str| super::super::task::execs(xml).join("|");
    for (xml, expected) in [
        (
            "<Exec><Command>a.exe</Command><Arguments>-x</Arguments></Exec>",
            "\"a.exe\" -x",
        ),
        (
            "<t:Exec id='1'><t:Command >a.exe</t:Command></t:Exec>",
            "\"a.exe\"",
        ),
        (
            "<Exec><Command><![CDATA[a&b.exe]]></Command></Exec>",
            "\"a&b.exe\"",
        ),
        (
            "<Exec><!-- <Command>no</Command> --><Command>&#x61;&#46;exe</Command></Exec>",
            "\"a.exe\"",
        ),
        (
            "<Exec><Command>\"C:\\a b.exe\"</Command></Exec>",
            "\"C:\\a b.exe\"",
        ),
        (
            "<Exec><Arguments>-x</Arguments><Command>a</Command></Exec>",
            "\"a\" -x",
        ),
        ("<Exec><Command>a.exe", "\"a.exe\""),
        ("<Exec><Command></Command></Exec>", ""),
        ("<ExecutionTimeLimit><Command>a</Command>", ""),
        ("<Command>a</Command>", ""),
        ("<", ""),
        (
            "<Exec><Command>&#xD800;&#99999999999;&x</Command></Exec>",
            "\"&#xD800;&#99999999999;&x\"",
        ),
        (
            "&lt;Exec&gt;&lt;Command&gt;a.exe&lt;/Command&gt;",
            "\"a.exe\"",
        ),
        ("<!--", ""),
        ("<![CDATA[", ""),
    ] {
        assert_eq!(runs(xml), expected, "{xml}");
    }
    let many = "<Exec><Command>a</Command></Exec>".repeat(10_000);
    assert_eq!(super::super::task::execs(&many).len(), 32);
}

// Chains

/// PsExec -s, and in it `sc create`, which gives `client` as its process.
fn chain(client: &str) -> Vec<RawEvent> {
    let psexec = r"C:\Windows\PSEXESVC.exe";
    let sc = with(service("10:00:20", "back", BACK, "0x3e7"), &[]);
    let mut install = sc.clone();
    install.fields = crate::Fields::from_pairs(&[
        ("ServiceName", "back"),
        ("ServiceFileName", BACK),
        ("SubjectLogonId", "0x3e7"),
        ("SubjectUserName", "WS01$"),
        ("ClientProcessId", client),
    ]);
    vec![
        system("09:00:00"),
        started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
        remote("10:00:00", "0x5a1f2"),
        service("10:00:10", "PSEXESVC", psexec, "0x5a1f2"),
        started("10:00:12", psexec, (30, 700), SERVICES, ""),
        started("10:00:13", CMD, (31, 30), psexec, ""),
        install,
        started("10:00:22", BACK, (20, 700), SERVICES, ""),
        started("10:00:23", r"C:\Windows\child.exe", (21, 20), BACK, ""),
        started("10:00:24", r"C:\Windows\grandchild.exe", (22, 21), "", ""),
    ]
}

#[test]
fn a_service_installed_from_a_followed_process_is_the_same_sessions() {
    let ran = run(chain("31"));
    let why = "asked for by process 31, started by a service process: \
               service path match, 2 s later: \"PSEXESVC\"";
    ran.is("installed: back", 0x5a1f2, Link::TimeOnly, why);
    let basis = format!("service path match, 2 s later: \"back\"; who installed it: {why}");
    ran.follows(Some(0x5a1f2), &basis);
    assert!(!ran.session(0x5a1f2).methods.contains(&Method::Wmi));

    // A task, too.
    let mut events = chain("31");
    events[6] = task("10:00:20", "0x3e7", &xml(&[(BACK, "")]), "31");
    events[7] = started("10:00:22", BACK, (20, 900), SVCHOST, BACK);
    let ran = run(events);
    ran.is("task created", 0x5a1f2, Link::TimeOnly, why);
    let basis = format!("task command match, 2 s later: \"\\WqVz\"; who created it: {why}");
    comes_from_a_task(&ran, Some(0x5a1f2), &basis);
}

#[test]
fn a_service_installed_from_a_late_service_has_no_session_and_is_shown() {
    let mut events = chain("31");
    for e in events.iter_mut().skip(4) {
        e.time += TimeDelta::minutes(10);
    }
    let ran = run(events);
    let a = ran.action("installed: back");
    assert_eq!((&a.session, a.routine), (&None, None), "{a:#?}");
    assert_eq!(ran.pid(20).routine, None);
    assert_eq!(ran.pid(20).session, None);
}

#[test]
fn which_process_of_system_installed_it_is_not_guessed() {
    // Not recorded, or not in the logs: PsExec's shell can be the one.
    for client in ["", "77"] {
        let ran = run(chain(client));
        let a = ran.action("installed: back");
        assert_eq!(
            (&a.session, a.link, a.routine),
            (&None, Link::TimeOnly, None)
        );
        let why = "which process asked for it is not recorded; one that ran as SYSTEM, too: \
                   started by a service process: service path match, 2 s later: \"PSEXESVC\"";
        assert_eq!(a.basis, why);
        let basis = format!("service path match, 2 s later: \"back\"; who installed it: {why}");
        ran.follows(None, &basis);
    }
    // One of Windows' own.
    let ran = run(chain("900"));
    assert_eq!(ran.action("installed: back").routine, Some("service logon"));
    assert_eq!(ran.pid(20).routine, Some("service logon"));
    // What ran as SYSTEM before a restart is not behind it, but nothing says
    // that Windows is.
    let mut events = chain("");
    events.extend([boot("10:00:15"), system("10:00:16")]);
    let ran = run(events);
    let basis = "same logon ID; service \"back\" with this path was installed 2 s earlier by \
                 \"WS01$\", logon 0x3e7, not known to be Windows itself";
    assert_eq!(ran.pid(20).basis, basis);
    assert_eq!((ran.pid(20).link, ran.pid(20).routine), (Link::Exact, None));
}

#[test]
fn a_long_chain_keeps_its_basis_short() {
    let mut events = chain("31");
    for n in 0..40_u32 {
        let clock = format!("10:01:{n:02}");
        let path = format!(r"C:\s{n}.exe");
        let mut e = chain(&(if n == 0 { 31 } else { 99 + n }).to_string()).swap_remove(6);
        e.time = time(&clock);
        e = with(
            e,
            &[
                ("ServiceFileName", &path),
                (
                    "ClientProcessId",
                    &*(if n == 0 { 31 } else { 99 + n }).to_string(),
                ),
            ],
        );
        events.push(e);
        events.push(started(
            &format!("{clock}.5"),
            &path,
            (100 + n, 700),
            SERVICES,
            "",
        ));
    }
    let ran = run(events);
    let last = ran.pid(139);
    assert_eq!(last.session, Some(ran.session(0x5a1f2).id.clone()));
    assert!(ran.actions.iter().all(|a| a.basis.len() < 700));
}

// Scripts

#[test]
fn a_script_of_system_is_routine_only_when_its_process_is() {
    let by_system = |pid| {
        let mut e = script("10:30:00", pid, "s", ("1", "1"), "whoami");
        e.user_sid = "S-1-5-18".into();
        e
    };
    let shell = r"C:\Windows\System32\powershell.exe";
    let telemetry = r"C:\Windows\System32\CompatTelRunner.exe";
    let ran = |more: Vec<RawEvent>| {
        let mut events = vec![system("09:00:00"), by_system(40)];
        events.extend(more);
        run(events)
    };
    let alone = ran(vec![]);
    alone.has_none("whoami", "run as SYSTEM; no process record");
    assert_eq!(alone.action("whoami").routine, None);
    let own = started("10:00:00", shell, (40, 900), telemetry, "");
    let known = ran(vec![own.clone()]);
    known.is("whoami", 0x3e7, Link::TimeOnly, "same process ID and user");
    assert_eq!(known.action("whoami").routine, Some("service logon"));
    // One started by a user's process.
    let parent = created("09:59:00", telemetry, "0x5a1f2", (900, 4));
    let below = ran(vec![remote("09:30:00", "0x5a1f2"), parent, own]);
    assert_eq!(below.action("whoami").routine, None);
}

#[test]
fn what_a_users_process_starts_as_system_is_not_routine() {
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        created("10:00:01", r"C:\up.exe", "0x5a1f2", (30, 4)),
        started("10:00:02", CMD, (20, 30), r"C:\up.exe", ""),
        with(
            service("10:00:20", "back", EVIL, "0x3e7"),
            &[("ClientProcessId", "20")],
        ),
    ]);
    let basis = "same logon ID; started from a user's session";
    ran.is("cmd.exe", 0x3e7, Link::Exact, basis);
    assert_eq!(ran.pid(20).routine, None);
    let basis = "asked for by process 20, started from a user's session";
    ran.has_none("installed: back", basis);
}

#[test]
fn a_wmi_query_of_system_with_no_process_record_is_not_routine() {
    let query = [("User", r"NT AUTHORITY\SYSTEM"), ("Query", "q")];
    let ran = run(vec![
        system("09:00:00"),
        event(WMI, 5860, "10:00:00", &query),
    ]);
    ran.has_none("WMI event query", "run as SYSTEM; no process record");
    assert_eq!(ran.action("WMI event query").routine, None);
}

#[test]
fn a_task_that_runs_at_once_in_a_users_logon_is_its_creators() {
    // eve's task runs in bob's desktop, or in her own.
    for (creator, link) in [("0x77", Link::TimeOnly), ("0x5a1f2", Link::Exact)] {
        let start = started("10:00:12", EVIL, (20, 900), SVCHOST, EVIL);
        let ran = run(vec![
            started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
            remote("10:00:00", "0x5a1f2"),
            logon_as("eve", "10:00:01", "0x77", "3", "10.0.0.8"),
            task("10:00:10", creator, &xml(&[(EVIL, "")]), "0"),
            with(start, &[("TargetLogonId", "0x5a1f2")]),
        ]);
        let logon = LogonId::parse(creator).unwrap().0;
        let session = Some(ran.session(logon).id.clone());
        assert_eq!((&ran.pid(20).session, ran.pid(20).link), (&session, link));
    }
}

#[test]
fn a_late_service_with_an_account_of_its_own_has_no_session() {
    let mut events = execution(EVIL, "10:05:20", EVIL, "");
    events[3] = with(events[3].clone(), &[("TargetLogonId", "0x88")]);
    events.push(logon_as("eve", "10:05:19", "0x88", "5", "-"));
    let ran = run(events);
    assert_eq!((&ran.pid(20).session, ran.pid(20).routine), (&None, None));
}

#[test]
fn a_script_of_a_service_account_with_no_process_record_is_shown() {
    let ran = run(vec![
        logon_as("bob", "09:00:00", "0x88", "5", "-"),
        script("10:00:00", 40, "s", ("1", "1"), "whoami"),
    ]);
    let a = ran.action("whoami");
    assert_eq!(a.session, Some(ran.session(0x88).id.clone()));
    assert_eq!(
        (ran.session(0x88).routine.is_some(), a.routine),
        (true, None)
    );
}

#[test]
fn a_client_that_ran_as_another_user_gives_no_session() {
    let mut events = chain("31");
    events[5] = with(events[5].clone(), &[("SubjectLogonId", "0x3e4")]);
    let ran = run(events);
    let a = ran.action("installed: back");
    assert_eq!((&a.session, a.routine), (&None, None), "{a:#?}");
}

#[test]
fn both_records_of_a_process_say_what_started_it() {
    let mut events = atexec();
    let line = r"cmd.exe /C whoami > C:\Windows\Temp\WqVz.tmp 2>&1";
    events.push(started("10:00:12", CMD, (20, 900), SVCHOST, line));
    let parent = [("ParentImage", SVCHOST), ("ParentCommandLine", SCHEDULER)];
    events.push(with(sysmon("10:00:12", CMD, "0x3e7", (20, 900)), &parent));
    let ran = run(events);
    assert_eq!(ran.pid(20).session, Some(ran.session(0x5a1f2).id.clone()));
}

#[test]
fn an_installation_tied_to_a_hidden_session_is_shown() {
    let mut events = chain("31");
    events[2] = logon_as("bob", "10:00:00", "0x5a1f2", "5", "-");
    let ran = run(events);
    let a = ran.action("installed: back");
    assert_eq!(a.session, Some(ran.session(0x5a1f2).id.clone()));
    assert!(ran.session(0x5a1f2).routine.is_some());
    assert_eq!(a.routine, None);
}
