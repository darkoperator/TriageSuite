//! What a process ID alone is worth, and programs that are never routine.

use super::planted::{xml, SCHEDULER, SVCHOST};
use super::remote::{started, CMD};
use super::*;

const EVIL: &str = r"C:\Users\Public\evil.exe";
const AGENT: &str = r"C:\Program Files\Agent\agent.exe";
const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";
const WUAUCLT: &str = r"C:\Windows\System32\wuauclt.exe";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const WMIPRVSE: &str = r"C:\Windows\System32\wbem\WmiPrvSE.exe";
const SHELL: &str = r"C:\Windows\System32\wsmprovhost.exe";
const SYSTEM_SID: &str = "S-1-5-18";

fn ran(more: Vec<RawEvent>) -> Ran {
    let mut events = vec![
        system("09:00:00"),
        started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
        remote("10:00:00", "0x5a1f2"),
    ];
    events.extend(more);
    run(events)
}

/// A Sysmon 1 of a process of SYSTEM that knows no parent but its ID.
fn orphan(clock: &str, image: &str, ids: (u32, u32), line: &str) -> RawEvent {
    let fields = [
        ("User", r"NT AUTHORITY\SYSTEM"),
        ("CommandLine", line),
        ("ParentImage", "-"),
    ];
    with(sysmon(clock, image, "0x3e7", ids), &fields)
}

fn by_bob(clock: &str, name: &str, command: &str) -> RawEvent {
    service(clock, name, command, "0x5a1f2")
}

/// `ids` are those of the client and of its parent.
fn by_system(clock: &str, name: &str, command: &str, ids: (&str, &str)) -> RawEvent {
    let fields = [
        ("ServiceName", name),
        ("ServiceFileName", command),
        ("SubjectLogonId", "0x3e7"),
        ("SubjectUserName", "WS01$"),
        ("ClientProcessId", ids.0),
        ("ParentProcessId", ids.1),
    ];
    event("Security", 4697, clock, &fields)
}

fn task(clock: &str, logon: &str, run: (&str, &str), client: &str) -> RawEvent {
    let fields = [
        ("SubjectLogonId", logon),
        ("SubjectUserName", "bob"),
        ("TaskName", r"\T"),
        ("TaskContent", &*xml(&[run])),
        ("ClientProcessId", client),
    ];
    event("Security", 4698, clock, &fields)
}

impl Ran {
    #[track_caller]
    fn shows(&self, pid: u32, shown: bool) {
        let a = self.pid(pid);
        assert_eq!(a.routine.is_none(), shown, "{a:#?}");
    }

    fn id(&self, text: &str) -> Option<String> {
        Some(self.action(text).id.clone())
    }
}

// A process ID alone

#[test]
fn a_parent_that_sysmon_does_not_know_is_none() {
    let ran = ran(vec![
        by_bob("10:00:10", "Agent", AGENT),
        started("10:00:12", AGENT, (3560, 700), SERVICES, ""),
        // Hours later another process has that ID.
        orphan("12:00:00", WUAUCLT, (40, 3560), "wuauclt.exe /Run"),
        started("12:00:01", WHOAMI, (41, 40), WUAUCLT, ""),
        orphan("12:00:02", WUAUCLT, (42, 77), "wuauclt.exe /Run"),
        orphan("12:00:03", CMD, (43, 700), "cmd /c x"),
    ]);
    assert_eq!(ran.pid(3560).origin, ran.id("installed: Agent"));
    for (pid, parent) in [(40, 3560), (42, 77), (43, 700)] {
        let a = ran.pid(pid);
        let shell = "; it can be a task that is not known: what started it is not recorded";
        let shell = if pid == 43 { shell } else { "" };
        let basis = format!("same logon ID{shell}; parent known only by process ID {parent}");
        assert_eq!((&*a.basis, a.link), (&*basis, Link::Exact), "{a:#?}");
        assert_eq!((&a.parent, &a.origin, &*a.parent_image), (&None, &None, ""));
        // Any parent can have started a shell.
        ran.shows(pid, pid == 43);
    }
    assert_eq!(ran.pid(41).basis, "same logon ID");
    ran.shows(41, false);
}

#[test]
fn a_parent_that_the_4688_names_is_known_beside_such_a_sysmon_record() {
    let ran = ran(vec![
        by_bob("10:00:10", "Agent", AGENT),
        started("10:00:12", AGENT, (3560, 700), SERVICES, ""),
        started("12:00:00", WHOAMI, (40, 3560), AGENT, ""),
        orphan("12:00:00", WHOAMI, (40, 3560), "whoami"),
    ]);
    assert_eq!(ran.pid(40).sources.len(), 2);
    assert_eq!(ran.pid(40).parent, Some(ran.pid(3560).id.clone()));
    assert_eq!(ran.pid(40).origin, ran.id("installed: Agent"));
    assert!(!ran.pid(40).basis.contains("known only by"));
}

#[test]
fn a_4688_without_its_parents_name_keeps_the_chain_and_no_origin() {
    let ran = ran(vec![
        by_bob("10:00:10", "Agent", AGENT),
        started("10:00:12", AGENT, (3560, 700), SERVICES, ""),
        started("10:00:20", CMD, (40, 3560), "-", ""),
        started("10:00:21", WHOAMI, (41, 40), CMD, ""),
        by_system("10:00:22", "again", r"C:\Windows\x.exe", ("41", "40")),
    ]);
    let bob = Some(ran.session(0x5a1f2).id.clone());
    let note = "; parent known only by process ID 3560";
    for pid in [40, 41] {
        let a = ran.pid(pid);
        assert_eq!(
            (&a.session, a.link, &a.origin),
            (&bob, Link::TimeOnly, &None)
        );
        assert_eq!(a.basis.matches(note).count(), 1, "{a:#?}");
        ran.shows(pid, true);
    }
    assert_eq!(ran.pid(40).parent, Some(ran.pid(3560).id.clone()));
    assert_eq!(ran.action("installed: again").origin, None);
}

#[test]
fn services_exe_known_only_by_its_process_id_gives_no_origin() {
    let ran = ran(vec![
        by_bob("10:00:10", "Agent", AGENT),
        by(service_7045("10:00:10", "Agent", AGENT), BOB, 700),
        started("10:00:12", AGENT, (20, 700), "-", ""),
        started("10:00:13", WHOAMI, (21, 20), AGENT, ""),
    ]);
    let basis = "service path match, 2 s later: \"Agent\"; parent known only by process ID 700";
    let a = ran.pid(20);
    assert_eq!(
        (&*a.basis, a.link, &a.origin),
        (basis, Link::TimeOnly, &None)
    );
    assert_eq!(a.session, Some(ran.session(0x5a1f2).id.clone()));
    assert_eq!(ran.pid(21).origin, None);
}

#[test]
fn a_service_with_no_parent_known_is_found_by_its_own_program() {
    let ran = ran(vec![
        by_bob("10:00:10", "evil", EVIL),
        by(service_7045("10:00:10", "evil", EVIL), SYSTEM_SID, 700),
        orphan("10:00:12", EVIL, (20, 700), EVIL),
        with(
            orphan("10:00:13", EVIL, (21, 5), EVIL),
            &[("LogonId", "0x5a1f2"), ("User", r"CORP\bob")],
        ),
    ]);
    let a = ran.pid(20);
    assert_eq!(
        (&a.session, a.link, a.routine),
        (&None, Link::TimeOnly, None)
    );
    assert_eq!(a.origin, ran.id("installed: evil"));
    let basis = "service \"evil\" with this path was installed 2 s earlier by \"CORP\\bob\", \
                 logon 0x5a1f2; what started it is not recorded; parent known only by process ID 700";
    assert_eq!(a.basis, basis);
    // What runs in a logon of its own stays there.
    let a = ran.pid(21);
    let bob = Some(ran.session(0x5a1f2).id.clone());
    assert_eq!((&a.session, a.link), (&bob, Link::Exact), "{a:#?}");
}

#[test]
fn a_program_with_other_arguments_is_not_the_service_when_no_parent_is_known() {
    let ran = ran(vec![
        by_bob("10:00:10", "Agent", &format!("{AGENT} --service")),
        orphan("10:00:12", AGENT, (22, 700), &format!("{AGENT} --wake")),
    ]);
    ran.shows(22, false);
}

#[test]
fn what_a_user_starts_by_hand_is_no_service_of_another() {
    let by_eve = |e: RawEvent| {
        let kernel = [("SubjectLogonId", "0x77"), ("SubjectUserName", "eve")];
        let sysmon = [("LogonId", "0x77"), ("User", r"CORP\eve")];
        with(e.clone(), if e.event_id == 1 { &sysmon } else { &kernel })
    };
    for start in [
        orphan("12:00:00", AGENT, (40, 3560), AGENT),
        started("12:00:00", AGENT, (40, 3560), "-", AGENT),
        started("12:00:00", AGENT, (40, 700), "-", AGENT),
    ] {
        for as_task in [false, true] {
            let mut events = vec![
                by_bob("10:00:10", "Agent", AGENT),
                by(service_7045("10:00:10", "Agent", AGENT), SYSTEM_SID, 700),
                logon_as("eve", "11:00:00", "0x77", "2", "-"),
                by_eve(start.clone()),
                by_eve(started("12:00:01", WHOAMI, (41, 40), AGENT, "")),
            ];
            events.extend(as_task.then(|| task("10:00:20", "0x5a1f2", (AGENT, ""), "0")));
            let ran = ran(events);
            let is_manager = start.fields.get("ProcessId") == "0x2bc";
            // A task can run in the logon of any user.
            let fits = as_task && !is_manager;
            let origin = fits.then(|| ran.id("task created")).flatten();
            for pid in [40, 41] {
                let a = ran.pid(pid);
                assert_eq!(a.origin, origin, "{a:#?}");
                assert!(!a.basis.contains("service"), "{a:#?}");
                assert_eq!(a.basis.contains("task"), fits, "{a:#?}");
                assert_eq!(a.session, Some(ran.session(0x77).id.clone()));
                assert_eq!(a.link, Link::Exact);
            }
        }
    }
}

#[test]
fn a_logon_that_is_not_in_the_logs_can_be_that_of_a_service() {
    let start = orphan("12:00:00", AGENT, (40, 3560), AGENT);
    let ran = ran(vec![
        by_bob("10:00:10", "Agent", AGENT),
        with(start, &[("LogonId", "0x99"), ("User", r"CORP\eve")]),
    ]);
    assert_eq!(ran.pid(40).origin, ran.id("installed: Agent"));
}

#[test]
fn a_basis_does_not_grow_with_the_depth_of_its_chain() {
    // `every` how many names its parent.
    for every in [1, 2, 1000] {
        for logon in ["0x3e7", "0x5a1f2", "0x99"] {
            let mut events = vec![by_bob("10:00:10", "Agent", AGENT)];
            events.push(started("10:00:12", AGENT, (1000, 700), SERVICES, ""));
            for n in 1..400 {
                let parent = match n {
                    1 => AGENT,
                    n if n % every == 0 => CMD,
                    _ => "-",
                };
                let e = started("10:00:20", CMD, (1000 + n, 999 + n), parent, "");
                events.push(with(e, &[("SubjectLogonId", logon)]));
            }
            let ran = ran(events);
            let last = ran.pid(1399);
            assert!(last.parent.is_some());
            let known = "parent known only by process ID";
            let notes = last.basis.matches(known).count();
            assert_eq!(notes, usize::from(every > 1), "{last:#?}");
            let longest = ran.actions.iter().map(|a| a.basis.len()).max();
            assert!(longest < Some(300), "{longest:?}");
        }
    }
}

#[test]
fn a_parent_id_from_a_guid_must_have_started_then() {
    // 2026-03-11, 10:00:20 and 12:00:00, as Sysmon writes them.
    let guid = |t: i64| {
        format!(
            "00000000-{:04x}-{:04x}-0000-000000000000",
            t & 0xffff,
            t >> 16
        )
    };
    let parent_of = |clock: &str| {
        let start = time(clock).timestamp();
        let child = with(
            orphan("12:00:01", WHOAMI, (40, 3560), "whoami"),
            &[("ParentProcessGuid", &guid(start)), ("ParentImage", CMD)],
        );
        ran(vec![
            started("10:00:20", CMD, (3560, 900), SVCHOST, ""),
            child,
        ])
        .pid(40)
        .parent
        .is_some()
    };
    assert!(parent_of("10:00:20"));
    assert!(!parent_of("12:00:00"));
}

#[test]
fn a_client_must_have_the_parent_that_the_record_gives() {
    let install = |parent: &str, logon: &str| {
        let e = by_system("10:10:00", "new", r"C:\Windows\new.exe", ("20", parent));
        let ran = ran(vec![
            by_bob("10:00:10", "Agent", AGENT),
            started("10:00:12", AGENT, (20, 700), SERVICES, ""),
            with(e, &[("SubjectLogonId", logon), ("ParentProcessId", parent)]),
        ]);
        let a = ran.action("installed: new");
        assert_eq!(a.origin.is_some(), !a.client_image.is_empty(), "{a:#?}");
        assert!(a.origin.is_none() || a.origin == ran.id("installed: Agent"));
        assert_eq!(
            a.basis.contains("asked for by process 20"),
            a.origin.is_some()
        );
        a.origin.is_some()
    };
    assert!(install("700", "0x3e7"));
    assert!(install("", "0x3e7"));
    assert!(!install("701", "0x3e7"));
    // In another logon, only the parent can tell that it is the same process.
    assert!(install("700", "0x3e5"));
    assert!(!install("", "0x3e5"));
    assert!(!install("", "0x5a1f2"));
}

#[test]
fn a_script_must_be_of_the_program_that_the_record_gives() {
    let script_of = |host: &str| {
        let context = format!("Severity = Informational\n  Host Application = {host}\n");
        let fields = [("ContextInfo", &*context), ("Payload", "x")];
        let e = event(
            "Microsoft-Windows-PowerShell/Operational",
            4103,
            "10:10:00",
            &fields,
        );
        let ran = ran(vec![
            by_bob("10:00:10", "Agent", POWERSHELL),
            started("10:00:12", POWERSHELL, (20, 700), SERVICES, POWERSHELL),
            by(e, SYSTEM_SID, 20),
        ]);
        let a = ran.action("PowerShell commands");
        assert_eq!(a.origin.is_some(), a.parent.is_some());
        a.parent.is_some()
    };
    for host in [
        "powershell -nop",
        POWERSHELL,
        r#""C:\x y\PowerShell.exe" -c a"#,
        "",
    ] {
        assert!(script_of(host), "{host}");
    }
    assert!(!script_of(r"C:\Windows\System32\sdiagnhost.exe -Embedding"));
}

#[test]
fn a_script_whose_user_cannot_be_compared_has_no_origin() {
    let origin = |sid: &str| {
        let ran = ran(vec![
            by_bob("10:00:10", "Agent", POWERSHELL),
            started("10:00:12", POWERSHELL, (20, 700), SERVICES, POWERSHELL),
            by(script("10:10:00", 20, "a", ("1", "1"), "x"), sid, 20),
        ]);
        ran.action("script: x").origin.is_some()
    };
    assert!(origin(SYSTEM_SID));
    assert!(!origin(""));
}

#[test]
fn a_shell_below_services_exe_that_only_its_process_id_tells_is_shown() {
    let ran = ran(vec![
        by(service_7045("10:00:10", "Agent", AGENT), SYSTEM_SID, 700),
        started("10:30:00", CMD, (20, 700), "-", "cmd /c x"),
        started("10:30:01", WHOAMI, (21, 700), "-", "whoami"),
    ]);
    ran.shows(20, true);
    ran.shows(21, false);
    let basis = "same logon ID; directly below \"services.exe\"; \
                 parent known only by process ID 700";
    assert_eq!(ran.pid(20).basis, basis);
}

// Never routine

#[test]
fn a_tool_directly_below_these_is_never_routine() {
    let scrcons = r"C:\Windows\System32\wbem\scrcons.exe";
    let psexec = r"C:\Windows\PSEXESVC.exe";
    let bits = r"C:\Windows\System32\bitsadmin.exe";
    let anydesk = r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe";
    for parent in [SERVICES, WMIPRVSE, scrcons, psexec] {
        for tool in [CMD, POWERSHELL, bits, anydesk] {
            for kind in ["0", "5"] {
                let ran = run(vec![
                    boot("08:59:00"),
                    logon_as("SYSTEM", "09:00:00", "0x3e7", kind, "-"),
                    started("10:00:00", tool, (20, 700), parent, "x"),
                    started("10:00:01", WHOAMI, (21, 20), tool, ""),
                ]);
                ran.shows(20, true);
                ran.shows(21, true);
                assert_eq!(ran.pid(20).link, Link::Exact);
                let name = |path: &str| path.rsplit('\\').next().unwrap().to_owned();
                let basis = format!("same logon ID; directly below \"{}\"", name(parent));
                assert_eq!(ran.pid(20).basis, basis);
            }
        }
        shown_below(parent, WHOAMI, false);
    }
    shown_below(r"C:\Windows\System32\winlogon.exe", bits, false);
}

fn shown_below(parent: &str, image: &str, shown: bool) {
    ran(vec![started("10:00:00", image, (20, 750), parent, "x")]).shows(20, shown);
}

#[test]
fn a_shell_of_the_scheduler_with_no_known_task_is_never_routine() {
    let by_scheduler = |image: &str, line: &str, scheduler: &str, more: Vec<RawEvent>| {
        let start = with(
            sysmon("11:00:00", image, "0x3e7", (20, 900)),
            &[
                ("CommandLine", line),
                ("User", r"NT AUTHORITY\SYSTEM"),
                ("ParentImage", SVCHOST),
            ],
        );
        let mut events = vec![
            started("09:00:02", SVCHOST, (901, 700), SERVICES, scheduler),
            with(start, &[("ParentProcessId", "901")]),
            started("11:00:01", WHOAMI, (21, 20), image, ""),
        ];
        events.extend(more);
        let ran = ran(events);
        assert_eq!(ran.pid(20).routine, ran.pid(21).routine);
        ran.pid(20).routine.is_none()
    };
    let windows = |line| vec![task("10:30:00", "0x3e7", (CMD, line), "900")];
    let line = "cmd.exe /c x";
    assert!(by_scheduler(CMD, line, SCHEDULER, vec![]));
    assert!(by_scheduler(
        POWERSHELL,
        "powershell -f x",
        SCHEDULER,
        vec![]
    ));
    // Which service of svchost.exe it was is not known, so it can be.
    assert!(by_scheduler(CMD, line, "", vec![]));
    let other = r"C:\Windows\System32\svchost.exe -k netsvcs -p -s Winmgmt";
    assert!(!by_scheduler(CMD, line, other, vec![]));
    assert!(!by_scheduler(WHOAMI, "whoami", SCHEDULER, vec![]));
    // One that Windows itself created, by its whole command.
    assert!(!by_scheduler(CMD, line, SCHEDULER, windows("/c x")));
    assert!(by_scheduler(CMD, line, SCHEDULER, windows("/c y")));
    assert!(by_scheduler(CMD, "", SCHEDULER, windows("/c x")));
}

#[test]
fn a_tool_of_system_with_no_known_parent_or_task_is_never_routine() {
    let shown = |start: RawEvent| ran(vec![start]).pid(20).routine.is_none();
    let system32 = |name: &str| format!(r"C:\Windows\System32\{name}.exe");
    for tool in ["rundll32", "mshta", "regsvr32", "wscript", "bash", "wsl"] {
        let tool = system32(tool);
        assert!(shown(orphan("10:00:00", &tool, (20, 700), "x")), "{tool}");
        let nameless = started("10:00:00", &tool, (20, 750), "-", "x");
        assert!(shown(nameless), "{tool}");
        let of_scheduler = started("10:00:00", &tool, (20, 900), SVCHOST, "x");
        assert!(shown(of_scheduler), "{tool}");
        // Below any other program of Windows it is as before.
        let winlogon = system32("winlogon");
        assert!(!shown(started(
            "10:00:00",
            &tool,
            (20, 750),
            &winlogon,
            "x"
        )));
    }
    assert!(!shown(orphan("10:00:00", WHOAMI, (20, 700), "x")));

    // A task that Windows made proves it only when the scheduler started it.
    let own = |start: RawEvent| {
        let made = task("10:30:00", "0x3e7", (CMD, "/c x"), "900");
        ran(vec![made, start]).pid(20).routine.is_none()
    };
    let line = "cmd.exe /c x";
    assert!(!own(started("11:00:00", CMD, (20, 900), SVCHOST, line)));
    assert!(own(orphan("11:00:00", CMD, (20, 900), line)));
}

#[test]
fn every_shell_of_the_scheduler_is_shown_in_any_routine_logon() {
    let shells = ["cmd", "powershell", "pwsh", "bash", "sh", "wsl"];
    // For the other tools, only SYSTEM's logon counts.
    for (name, shown) in shells
        .map(|shell| (shell, true))
        .into_iter()
        .chain([("rundll32", false)])
    {
        let image = format!(r"C:\Windows\System32\{name}.exe");
        // NETWORK SERVICE
        let start = created_by("10:00:00", &image, "0x3e4", (20, 900), SVCHOST);
        let network = logon_as("NETWORK SERVICE", "09:00:00", "0x3e4", "5", "-");
        ran(vec![network, start]).shows(20, shown);
    }
}

// The minors

#[test]
fn a_weak_match_counts_what_every_weak_way_finds() {
    // The path fits the updater's, the short path bob's.
    let short = r"C:\PROGRA~1\Agent\agent.exe /i";
    let ran = ran(vec![
        by_system("10:00:10", "updater", AGENT, ("", "")),
        by_bob("10:01:10", "evil", short),
        started("10:01:12", AGENT, (20, 700), SERVICES, short),
        started("10:05:12", AGENT, (21, 700), SERVICES, ""),
    ]);
    for pid in [20, 21] {
        let a = ran.pid(pid);
        assert_eq!(
            (&a.session, a.link, &a.origin),
            (&None, Link::TimeOnly, &None),
            "{a:#?}"
        );
        assert!(a.basis.contains("by both"), "{a:#?}");
    }
}

#[test]
fn only_the_system_drive_has_windows_and_installed_programs() {
    let outside = |drive: &str, image: &str| {
        let on = |path: &str| path.replace("C:", drive);
        let mut events = vec![system("09:00:00")];
        events.extend((0..3).map(|n| {
            started(
                "09:00:01",
                &on(SVCHOST),
                (900 + n, 700),
                &on(SERVICES),
                &on(SCHEDULER),
            )
        }));
        events.push(started("10:00:00", image, (20, 900), &on(SVCHOST), ""));
        run(events).pid(20).routine.is_none()
    };
    for (drive, other) in [("C:", "D:"), ("D:", "C:")] {
        for path in [r"\Windows\System32\a.exe", r"\Program Files\a\a.exe"] {
            assert!(!outside(drive, &format!("{drive}{path}")));
            assert!(
                outside(drive, &format!("{other}{path}")),
                "{drive} {other}{path}"
            );
        }
    }
    // Nor is a svchost.exe there one that installs for Windows.
    let host = r"D:\Windows\System32\svchost.exe";
    let ran = ran(vec![
        started("09:30:00", host, (50, 700), SERVICES, SCHEDULER),
        by_system("10:10:00", "new", r"C:\Windows\new.exe", ("50", "700")),
    ]);
    assert_eq!(ran.action("installed: new").routine, None);
}

/// Blanks and dots at the end, and what a service or a task is given in quotes
/// or alone.
#[test]
fn a_service_or_task_with_such_a_path_is_never_routine_or_the_real_one() {
    const OWN: &str = r"C:\Windows\System32\svchost.exe";
    // Windows drops a blank or a dot at the end of such a text.
    for (image, is_real, joined) in [
        (OWN.to_owned(), true, true),
        (format!("{OWN} "), false, true),
        (format!("{OWN}."), false, true),
        (format!("{OWN}\u{a0}"), false, false),
        (OWN.replace(r"s\S", r"s \S"), false, false),
        (OWN.replace(r"s\S", "s\u{a0}\\S"), false, false),
        (format!("{OWN}:q.exe"), false, false),
    ] {
        let line = format!("\"{image}\" -k q");
        let new = ran(vec![
            started("09:30:00", OWN, (50, 700), SERVICES, SCHEDULER),
            by_system("10:10:00", "new", &line, ("50", "700")),
            started("10:20:00", OWN, (60, 700), SERVICES, &format!("{OWN} -k q")),
        ]);
        let service = new.action("installed: new");
        assert_eq!(service.routine.is_some(), is_real, "{image:?}");

        let events = |start: RawEvent| ran(vec![by_bob("10:00:00", "upd", &line), start]);
        let real = started("10:00:05", OWN, (60, 700), SERVICES, &format!("{OWN} -k q"));
        let is_joined = events(real).pid(60).origin.is_some();
        assert_eq!(is_joined, joined, "{image:?}");
        // It is still the service that it is.
        let own = started("10:00:05", &image, (60, 700), SERVICES, &line);
        assert!(events(own).pid(60).origin.is_some(), "{image:?}");

        let made = ran(vec![
            started("09:30:00", OWN, (50, 700), SERVICES, SCHEDULER),
            task("10:10:00", "0x3e7", (&image, "-k q"), "50"),
        ]);
        let task = made
            .actions
            .iter()
            .find(|a| a.kind == ActionKind::Task)
            .unwrap();
        assert_eq!(task.routine.is_some(), is_real, "{image:?}");
    }
}

/// Finding N1: with no quotes, neither.
#[test]
fn a_service_that_ends_in_a_blank_of_unicode_is_not_windows_own() {
    const OWN: &str = r"C:\Windows\System32\svchost.exe";
    for (line, is_real) in [
        (OWN.to_owned(), true),
        (format!("{OWN}\u{a0}"), false),
        (format!("{OWN}\u{a0} -k q"), false),
    ] {
        let new = ran(vec![
            started("09:30:00", OWN, (50, 700), SERVICES, SCHEDULER),
            by_system("10:10:00", "new", &line, ("50", "700")),
        ]);
        let service = new.action("installed: new");
        assert_eq!(service.routine.is_some(), is_real, "{line:?}");
        let task = ran(vec![
            started("09:30:00", OWN, (50, 700), SERVICES, SCHEDULER),
            task("10:10:00", "0x3e7", (&line, ""), "50"),
        ]);
        let task = task.actions.iter().find(|a| a.kind == ActionKind::Task);
        assert_eq!(task.unwrap().routine.is_some(), is_real, "{line:?}");
    }
}

/// Anyone can make the folder `C:\Windows ` or a stream of a file. Such a
/// program is not Windows' own, installs nothing for it, and is not the one
/// that a service or a task has.
#[test]
fn a_path_that_only_looks_like_one_of_windows_is_another() {
    for host in [
        r"C:\Windows \System32\svchost.exe",
        r"C:\Windows\System32 \svchost.exe",
        r"C:\Windows.\System32\svchost.exe",
        r"C:\Windows\System32\svchost.exe:q.exe",
        r"C:\Program Files \a\a.exe",
        r"C:\Windows\System32\svchost.exe ",
        r"C:\Windows\System32\svchost.exe.",
        // Finding N1.
        "C:\\Windows\\System32\\svchost.exe\u{a0}",
        "C:\\Windows\\System32\\svchost.exe\u{3000}",
        "C:\\Windows\u{a0}\\System32\\svchost.exe",
    ] {
        shown_below(SVCHOST, host, true);
        let one = ran(vec![
            started("09:30:00", host, (50, 700), SERVICES, SCHEDULER),
            by_system("10:10:00", "new", r"C:\Windows\new.exe", ("50", "700")),
        ]);
        assert_eq!(one.action("installed: new").routine, None, "{host}");
        let own = host
            .replace(" \\", r"\")
            .replace("\u{a0}\\", r"\")
            .replace(".\\", r"\")
            .replace(":q.exe", "");
        let own = own.trim_end_matches([' ', '.', '\u{a0}', '\u{3000}']);
        let own = own.to_owned();
        for (installed, started_as, joined) in [(&own, &own, true), (&own, &host.into(), false)] {
            let ran = ran(vec![
                by_bob("10:00:00", "upd", installed),
                started("10:00:05", started_as, (60, 700), SERVICES, started_as),
            ]);
            let origin = ran.pid(60).origin.is_some();
            assert_eq!(origin, joined, "{installed} {started_as}");
        }
    }
}

#[test]
fn folders_of_windows_that_users_can_write_to_are_not_its_own() {
    for folder in [
        "Temp",
        "Tasks",
        "tracing",
        r"Registration\CRMLog",
        r"System32\FxsTmp",
        r"System32\com\dmp",
        r"System32\Microsoft\Crypto\RSA\MachineKeys",
        r"System32\spool\PRINTERS",
        r"System32\spool\SERVERS",
        r"System32\spool\drivers\color",
        r"System32\Tasks",
        r"System32\Tasks\Microsoft\Windows\SyncCenter",
        r"System32\Tasks_Migrated",
        r"SysWOW64\FxsTmp",
        r"SysWOW64\com\dmp",
        r"SysWOW64\Tasks\Microsoft\Windows\PLA\System",
    ] {
        shown_below(SVCHOST, &format!(r"C:\Windows\{folder}\a.exe"), true);
        // Below the tasks' folder nothing is Windows' own.
        let inside = folder.contains(r"Tasks\");
        shown_below(SVCHOST, &format!(r"C:\Windows\{folder}2\a.exe"), inside);
    }
}

#[test]
fn a_service_that_installs_for_windows_is_known_with_its_group() {
    let hidden = |line: &str| {
        let ran = ran(vec![
            started("09:30:00", SVCHOST, (50, 700), SERVICES, line),
            by_system("10:10:00", "new", r"C:\Windows\new.exe", ("50", "700")),
        ]);
        ran.action("installed: new").routine.is_some()
    };
    let host = |rest: &str| format!("{SVCHOST} {rest}");
    for service in ["Schedule", "UserManager", "UsoSvc", "wuauserv"] {
        assert!(
            hidden(&host(&format!("-k netsvcs -p -s {service}"))),
            "{service}"
        );
        assert!(!hidden(&host(&format!("-k evilg -p -s {service}"))));
        assert!(!hidden(&host(&format!("-s {service}"))));
        assert!(!hidden(&host(&format!("-k evilg -k netsvcs -s {service}"))));
    }
    for rest in [
        "-k wsappx -p -s AppXSvc",
        "-k DcomLaunch -p -s DeviceInstall",
        "-k netsvcs -p -s DsmSvc",
    ] {
        assert!(!hidden(&host(rest)), "{rest}");
    }
}

#[test]
fn a_child_of_a_remote_shell_is_known_by_its_parents_name() {
    for shell in [SHELL, r"C:\Windows\System32\winrshost.exe"] {
        let ran = ran(vec![
            started("10:00:10", WHOAMI, (20, 19), shell, ""),
            started("10:00:11", WUAUCLT, (21, 20), WHOAMI, ""),
        ]);
        let name = shell.rsplit('\\').next().unwrap();
        let basis = format!("same logon ID; started from \"{name}\", a remote shell");
        for pid in [20, 21] {
            assert_eq!(ran.pid(pid).basis, basis);
            ran.shows(pid, true);
        }
    }
}

#[test]
fn what_a_remote_shell_starts_through_wmi_is_shown_when_a_record_says_so() {
    let create = "Invoke-CimMethod -ClassName Win32_Process -MethodName Create";
    let script = |clock, pid, text| {
        let e = script(clock, pid, "a", ("1", "1"), text);
        by(e, SYSTEM_SID, pid)
    };
    let failed_on = |machine: &str, clock, pid, operation: &str| {
        let fields = [
            ("Operation", operation),
            ("User", r"NT AUTHORITY\SYSTEM"),
            ("ClientProcessId", pid),
            ("ClientMachine", machine),
        ];
        event(WMI, 5858, clock, &fields)
    };
    let failed = |clock, pid, operation: &str| failed_on("WS01", clock, pid, operation);
    let shown = |record: RawEvent| {
        let ran = ran(vec![
            started("09:50:00", SHELL, (20, 800), SVCHOST, ""),
            started("10:00:01", CMD, (21, 20), SHELL, ""),
            started("10:00:02", POWERSHELL, (23, 21), CMD, ""),
            // The record of its shell is lost.
            started("10:00:01", WHOAMI, (24, 19), SHELL, ""),
            started("10:00:01", WUAUCLT, (22, 800), SVCHOST, ""),
            record,
            started("10:01:00", WHOAMI, (30, 60), WMIPRVSE, ""),
        ]);
        ran.pid(30).routine.is_none()
    };
    assert!(shown(script("10:00:50", 20, create)));
    for pid in [21, 23, 24] {
        assert!(shown(script("10:00:50", pid, create)), "{pid}");
    }
    let operation = "Start IWbemServices::ExecMethod - root\\cimv2 : Win32_Process::Create";
    assert!(shown(failed("10:00:50", "20", operation)));
    // Not another process, computer or text, or long before.
    assert!(!shown(failed_on("JUMP1", "10:00:50", "20", operation)));
    assert!(!shown(script("10:00:50", 22, create)));
    assert!(!shown(script(
        "10:00:50",
        20,
        "Get-CimInstance Win32_Process"
    )));
    assert!(!shown(script("09:58:00", 20, create)));
    assert!(!shown(failed(
        "10:00:50",
        "20",
        "Start IWbemServices::ExecQuery"
    )));
    assert!(!shown(failed("10:00:50", "22", operation)));
}

#[test]
fn exchange_has_more_servers() {
    let folder = r"C:\Program Files\Microsoft\Exchange Server\V15\Bin";
    for name in ["EdgeTransport.exe", "Microsoft.Exchange.Store.Worker.exe"] {
        shown_below(&format!(r"{folder}\{name}"), WHOAMI, true);
    }
}
