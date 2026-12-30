//! How tools for remote execution look in the logs, and what must be said of
//! each: above all, that nothing they start passes for Windows' own work.

use super::*;

pub(super) const CMD: &str = r"C:\Windows\System32\cmd.exe";
const INSTALLED: &str = "10:00:10";

/// A 4688 of a process that SYSTEM runs.
pub(super) fn started(
    clock: &str,
    image: &str,
    ids: (u32, u32),
    parent: &str,
    line: &str,
) -> RawEvent {
    let e = created_by(clock, image, "0x3e7", ids, parent);
    with(e, &[("CommandLine", line), ("SubjectUserName", "WS01$")])
}

/// bob installs a service with `command`; `image` starts as it at `clock` with
/// `line`, and starts `child.exe`, which starts `grandchild.exe`.
pub(super) fn execution(command: &str, clock: &str, image: &str, line: &str) -> Vec<RawEvent> {
    vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        service(INSTALLED, "evil", command, "0x5a1f2"),
        started(clock, image, (20, 700), SERVICES, line),
        started("11:00:00", r"C:\Windows\child.exe", (21, 20), image, ""),
        started("11:00:01", r"C:\Windows\grandchild.exe", (22, 21), "", ""),
    ]
}

fn eve() -> RawEvent {
    logon_as("eve", "10:00:01", "0x77", "3", "10.0.0.8")
}

impl Ran {
    pub(super) fn pid(&self, pid: u32) -> &Action {
        let mut processes = self.actions.iter();
        let is = |a: &&Action| a.kind == ActionKind::Process && a.pid == Some(pid);
        processes.find(is).unwrap()
    }

    /// The service's process and all below it have this session, or none, for
    /// this reason, and are not hidden.
    #[track_caller]
    pub(super) fn follows(&self, logon: Option<u64>, basis: &str) {
        let session = logon.map(|logon| self.session(logon).id.clone());
        for pid in [20, 21, 22] {
            let a = self.pid(pid);
            assert_eq!((&a.session, a.link), (&session, Link::TimeOnly), "{a:#?}");
            assert_eq!(a.routine, None, "{a:#?}");
            if pid == 20 {
                assert_eq!(a.basis, basis);
            } else {
                assert_eq!(a.basis, format!("started by a service process: {basis}"));
            }
        }
    }

    /// It is not that service, but never Windows' own work.
    #[track_caller]
    fn is_another_shell(&self, name: &str) {
        for pid in [20, 21, 22] {
            let a = self.pid(pid);
            let from = if pid == 20 {
                String::new()
            } else {
                format!("started from \"{name}\", ")
            };
            let basis = format!("same logon ID; {from}directly below \"services.exe\"");
            assert_eq!((&*a.basis, a.link), (&*basis, Link::Exact), "{a:#?}");
            assert_eq!(a.routine, None);
        }
    }

    /// Windows itself did it.
    #[track_caller]
    fn is_ordinary(&self) {
        for pid in [20, 21, 22] {
            let a = self.pid(pid);
            assert_eq!(a.session, Some(self.session(0x3e7).id.clone()), "{a:#?}");
            assert_eq!(
                (a.link, a.routine),
                (Link::Exact, Some("service logon")),
                "{a:#?}"
            );
        }
    }
}

#[test]
fn a_command_service_with_no_command_line_recorded_goes_by_the_program() {
    // smbexec, and Metasploit's psexec with a command.
    for command in [
        r"%COMSPEC% /Q /c echo whoami > %TEMP%\execute.bat & %COMSPEC% /Q /c %TEMP%\execute.bat",
        r"cmd /c C:\x.exe",
        r"C:\Windows\System32\cmd /c C:\x.exe",
    ] {
        let basis = "service path match, 2 s later; command line not recorded: \"evil\"";
        run(execution(command, "10:00:12", CMD, "")).follows(Some(0x5a1f2), basis);
    }
    let shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let ran = run(execution("powershell -enc AAAA", "10:00:12", shell, ""));
    let basis = "service path match, 2 s later; command line not recorded: \"evil\"";
    ran.follows(Some(0x5a1f2), basis);
    // Another program is not that service.
    let other = run(execution("cmd /c x", "10:00:12", shell, ""));
    other.is_another_shell("powershell.exe");
    // Nor is a command that is recorded and another.
    let other = run(execution("cmd /c x", "10:00:12", CMD, "cmd /c y"));
    other.is_another_shell("cmd.exe");
}

#[test]
fn two_installers_of_command_services_are_both_named_and_neither_chosen() {
    let mut events = execution("cmd /c one", "10:00:12", CMD, "");
    events.push(eve());
    events.push(with(
        service("10:00:11", "other", "cmd /c two", "0x77"),
        &[("SubjectUserName", "eve")],
    ));
    let basis = r#"services with this path were installed in the 60 s before by both "CORP\eve", logon 0x77 and "CORP\bob", logon 0x5a1f2; command line not recorded"#;
    run(events).follows(None, basis);
}

#[test]
fn a_service_started_later_is_nobodys_but_never_routine() {
    let path = r"C:\Users\Public\evil.exe";
    let ran = run(execution(path, "10:05:20", path, ""));
    let basis =
        r#"service "evil" with this path was installed 5 min earlier by "CORP\bob", logon 0x5a1f2"#;
    ran.follows(None, basis);
    assert_eq!(ran.pid(20).logon, Some(LogonId::SYSTEM));

    let ran = run(execution("cmd /c x", "10:05:20", CMD, "cmd  /c X"));
    ran.follows(None, &basis.replace("path", "command"));
    let ran = run(execution("cmd /c x", "10:05:20", CMD, ""));
    ran.follows(None, &format!("{basis}; command line not recorded"));

    // What is installed after a later restart changes nothing.
    let mut events = execution(path, "10:05:20", path, "");
    events.push(boot("12:00:00"));
    for clock in ["12:01:00", "12:02:00", "12:03:00"] {
        events.push(service(clock, "evil", path, "0x3e7"));
    }
    run(events).follows(None, basis);

    // With Windows as the installer it is ordinary.
    let path = r"C:\Windows\own.exe";
    let mut events = execution(path, "10:05:20", path, "");
    let line = r"C:\Windows\System32\svchost.exe -k netsvcs -p -s wuauserv";
    let host = r"C:\Windows\System32\svchost.exe";
    events.push(started("09:00:01", host, (900, 700), SERVICES, line));
    events[2] = with(
        service(INSTALLED, "own", path, "0x3e7"),
        &[("ClientProcessId", "900")],
    );
    run(events).is_ordinary();
}

#[test]
fn a_service_can_start_between_the_two_records_of_its_installation() {
    let path = r"C:\Windows\u.exe";
    let mut events = execution(path, "10:00:08", path, "");
    events.push(by(service_7045("10:00:06", "Display Name", path), BOB, 700));
    let basis = "service path match, 2 s later: \"evil\"";
    run(events).follows(Some(0x5a1f2), basis);
}

#[test]
fn a_late_start_that_fits_two_installers_names_both() {
    let path = r"C:\Windows\PSEXESVC.exe";
    let mut events = execution(path, "10:05:20", path, "");
    events.push(eve());
    let by_eve = |clock| {
        let e = service(clock, "PSEXESVC", r"%SystemRoot%\PSEXESVC.exe", "0x77");
        with(e, &[("SubjectUserName", "eve")])
    };
    events.push(by_eve("10:02:00"));
    let basis = r#"services with this path were installed earlier by both "CORP\eve", logon 0x77 and "CORP\bob", logon 0x5a1f2"#;
    run(events.clone()).follows(None, basis);

    // Tools use one path for everyone. The minute before decides, if it can.
    events.push(by_eve("10:05:18"));
    let basis = "service path match, 2 s later: \"PSEXESVC\"";
    run(events).follows(Some(0x77), basis);
}

#[test]
fn windows_and_a_user_can_both_have_installed_it() {
    let path = r"C:\Program Files\agent.exe";
    let mut events = execution(path, "10:05:20", path, "");
    events.push(with(
        service("10:05:19", "agent", path, "0x3e7"),
        &[("SubjectUserName", "WS01$")],
    ));
    let basis = r#"services with this path were installed earlier by both "CORP\WS01$", logon 0x3e7 and "CORP\bob", logon 0x5a1f2"#;
    run(events).follows(None, basis);
}

#[test]
fn a_path_with_a_variable_is_the_path_it_stands_for() {
    for (command, image) in [
        (r"%ProgramData%\a.exe", r"C:\ProgramData\a.exe"),
        (r"%ALLUSERSPROFILE%\a.exe -k", r"C:\ProgramData\a.exe"),
        (r"%SystemDrive%\a.exe", r"C:\a.exe"),
        (
            r"%ProgramFiles%\b c\a.exe -k",
            r"C:\Program Files\b c\a.exe",
        ),
        (
            r"%ProgramFiles(x86)%\a.exe",
            r"C:\Program Files (x86)\a.exe",
        ),
        (r#""%ProgramW6432%\a.exe""#, r"C:\Program Files\a.exe"),
        (r"%public%\a.exe", r"C:\Users\Public\a.exe"),
    ] {
        let ran = run(execution(command, "10:00:12", image, ""));
        ran.follows(Some(0x5a1f2), "service path match, 2 s later: \"evil\"");
    }
    let line = r"cmd.exe /c C:\a.bat";
    let ran = run(execution(
        r"cmd.exe /c %SystemDrive%\a.bat",
        "10:00:12",
        CMD,
        line,
    ));
    ran.follows(Some(0x5a1f2), "service command match, 2 s later: \"evil\"");
    run(execution(
        r"%ProgramFiles%\a.exe",
        "10:00:12",
        r"C:\Windows\a.exe",
        "",
    ))
    .is_ordinary();
}

#[test]
fn the_system_drive_is_the_one_windows_runs_from() {
    let mut events = execution(
        r"%ProgramData%\a.exe",
        "10:00:12",
        r"E:\ProgramData\a.exe",
        "",
    );
    let own = started("09:00:01", r"E:\Windows\System32\smss.exe", (5, 4), "", "");
    events.push(own);
    let services = [("ParentProcessName", r"E:\Windows\System32\services.exe")];
    events[3] = with(events[3].clone(), &services);
    run(events).follows(Some(0x5a1f2), "service path match, 2 s later: \"evil\"");
}

#[test]
fn what_follows_from_a_weak_service_link_says_so() {
    let path = r"C:\Windows\PSEXESVC.exe";
    let mut events = execution(path, "10:00:12", path, "");
    events[2] = service_7045(INSTALLED, "evil", path);
    let basis = "service path match, 2 s later: \"evil\"; who installed it is known only by time";
    run(events.clone()).follows(Some(0x5a1f2), basis);
    events[2] = service(INSTALLED, "evil", path, "0x99");
    let basis = "service path match, 2 s later: \"evil\"; who installed it: \
                 logon 0x99 by its ID; the start of that logon is not in the logs";
    run(events.clone()).follows(None, basis);
    // Two by that one logon are still one installer.
    events.push(service("10:00:11", "evil", path, "0x99"));
    run(events).follows(None, &basis.replace("2 s", "1 s"));
}

#[test]
fn a_service_child_with_a_routine_logon_of_its_own_is_shown() {
    let path = r"C:\Windows\u.exe";
    let mut events = execution(path, "10:05:20", path, "");
    events.push(logon_as("eve", "10:59:00", "0x78", "5", "-"));
    let own = [("TargetLogonId", "0x78"), ("TargetUserName", "eve")];
    events.push(with(started("11:00:02", CMD, (23, 20), path, ""), &own));
    events.push(created("11:00:03", r"C:\w.exe", "0x78", (24, 23)));
    events.push(by(
        script("11:00:04", 24, "s", ("1", "1"), "whoami"),
        EVE,
        24,
    ));
    let ran = run(events);
    assert_eq!(ran.session(0x78).routine, Some("service logon"));
    for a in [ran.pid(23), ran.pid(24)] {
        assert_eq!((a.link, a.routine), (Link::Exact, None), "{a:#?}");
        assert!(a
            .basis
            .starts_with("same logon ID; started by a service process: service"));
    }
    assert_eq!(ran.action("whoami").routine, None);
}

#[test]
fn names_from_the_evidence_are_quoted_in_a_basis() {
    let path = r"C:\u.exe";
    let mut events = execution(path, "10:00:12", path, "");
    events[2] = service(INSTALLED, "x\"; same logon ID\u{202e}\n", path, "0x5a1f2");
    let basis = r#"service path match, 2 s later: "x\"; same logon ID\u{202e}""#;
    run(events).follows(Some(0x5a1f2), basis);
}

// Built-in accounts

#[test]
fn a_built_in_account_whose_logon_is_gone_is_named() {
    for (id, name) in [
        ("0x3e7", "SYSTEM"),
        ("0x3e5", "LOCAL SERVICE"),
        ("0x3E4", "NETWORK SERVICE"),
    ] {
        let ran = run(vec![created("10:00:00", r"C:\Windows\a.exe", id, (1, 2))]);
        let basis = format!("runs as {name} by its logon ID");
        ran.has_its_id("a.exe", &basis);
    }
}

// Whose process it is

#[test]
fn a_process_whose_user_cannot_be_compared_gives_no_user() {
    let old = |user| {
        let e = sysmon("08:00:00", r"C:\notepad.exe", "0x99", (50, 4));
        with(e, &[("User", user)])
    };
    let script = || script("20:00:00", 50, "s", ("1", "1"), "whoami");
    let ran = run(vec![old(r"CORP\eve"), script()]);
    let a = ran.action("whoami");
    assert_eq!(a.account, BOB);
    let basis = "same process ID; the users could not be compared; \
                 that process: logon 0x99 by its ID; the start of that logon is not in the logs";
    ran.has_none("whoami", basis);

    // bob's name is known from elsewhere, so this is another's process.
    let ran = run(vec![remote("07:00:00", "0x11"), old(r"CORP\eve"), script()]);
    assert_eq!(ran.action("whoami").parent, None);
    let ran = run(vec![remote("07:00:00", "0x11"), old(r"CORP\bob"), script()]);
    assert!(ran
        .action("whoami")
        .basis
        .starts_with("same process ID and user;"));
}

#[test]
fn the_two_halves_of_an_elevated_logon_are_one_session() {
    let half = |id: &'static str, other: &'static str| {
        let fields = [
            ("TargetUserName", "bob"),
            ("TargetDomainName", "CORP"),
            ("TargetUserSid", BOB),
            ("TargetLogonId", id),
            ("TargetLinkedLogonId", other),
            ("LogonType", "10"),
            ("IpAddress", "10.0.0.9"),
        ];
        event("Security", 4624, "10:00:00", &fields)
    };
    let privileged = || {
        let fields = [("SubjectLogonId", "0x71"), ("SubjectUserName", "bob")];
        event("Security", 4672, "10:00:00", &fields)
    };
    for sid in [BOB, ""] {
        let install = by(service_7045("10:05:00", "evil", r"C:\e.exe"), sid, 700);
        let script = script("10:06:00", 9, "s", ("1", "1"), "whoami");
        let ran = run(vec![
            half("0x70", "0x71"),
            half("0x71", "0x70"),
            privileged(),
            install,
            script,
        ]);
        assert!(ran.session(0x71).elevated && !ran.session(0x70).elevated);
        let what = if sid.is_empty() {
            "remote session"
        } else {
            "session of the same user"
        };
        let basis = format!("the only {what} not known to have ended");
        ran.is("evil", 0x71, Link::TimeOnly, &basis);
        let basis = "the only session of the same user not known to have ended; \
                     which half of that elevated logon is not known; \
                     process 9 of that user is not in the logs";
        ran.is("whoami", 0x71, Link::TimeOnly, basis);
    }
    // The logon is open as long as one of them is.
    let ran = run(vec![
        half("0x70", "0x71"),
        half("0x71", "0x70"),
        privileged(),
        logoff("10:02:00", "0x71"),
        script("10:06:00", 9, "s", ("1", "1"), "whoami"),
    ]);
    assert_eq!(
        ran.action("whoami").session,
        Some(ran.session(0x71).id.clone())
    );
}

#[test]
fn a_session_is_open_only_when_its_end_is_known() {
    let install = || by(service_7045("10:05:00", "evil", r"C:\e.exe"), BOB, 700);
    let one = || vec![remote("10:00:00", "0x5a1f2"), install()];
    let basis = "the only session of the same user not known to have ended";
    run(one()).is("evil", 0x5a1f2, Link::TimeOnly, basis);
    let mut ended = one();
    ended.push(logoff("10:10:00", "0x5a1f2"));
    let basis = "the only session of the same user open then";
    run(ended.clone()).is("evil", 0x5a1f2, Link::TimeOnly, basis);
    ended.push(remote("10:01:00", "0x5a1f3"));
    let basis = "2 sessions of the same user are not known to have ended, \
                 and which one cannot be told";
    run(ended.clone()).has_none("evil", basis);
    ended.push(logoff("10:11:00", "0x5a1f3"));
    let basis = "2 sessions of the same user were open then, and which one cannot be told";
    run(ended).has_none("evil", basis);
}

// WMI from another computer

#[test]
fn a_failed_wmi_operation_from_another_computer_is_an_action() {
    let failed = |machine| {
        let fields = [
            ("ClientMachine", machine),
            ("User", r"CORP\bob"),
            ("ClientProcessId", "30"),
            (
                "Operation",
                "Start IWbemServices::ExecMethod - Win32_Process::Create",
            ),
        ];
        event(WMI, 5858, "10:01:00", &fields)
    };
    let ran = run(vec![remote("10:00:00", "0x5a1f2"), failed("JUMP1")]);
    let a = ran.action("JUMP1");
    assert_eq!(a.kind, ActionKind::Wmi);
    assert_eq!(
        a.summary,
        "WMI operation from JUMP1 failed: \
         Start IWbemServices::ExecMethod - Win32_Process::Create"
    );
    assert_eq!((a.pid, a.account.as_str()), (None, r"CORP\bob"));
    assert!(a.command_line.contains("Win32_Process"));
    let basis = "the only session of the same user not known to have ended";
    ran.is("JUMP1", 0x5a1f2, Link::TimeOnly, basis);
    assert!(ran.unplaced.is_empty());
    let ran = run(vec![failed("JUMP1")]);
    let basis = "no session of the same user is known to be open then";
    ran.has_none("JUMP1", basis);
    for local in ["WS01", "ws01.corp.test", ""] {
        let ran = run(vec![failed(local)]);
        assert_eq!((ran.actions.len(), ran.unplaced[&5858]), (0, 1));
    }
}

// Summaries

#[test]
fn a_summary_keeps_every_argument() {
    let shown = |image: &str, line: &str| {
        let e = created_by("10:00:00", image, "0x5a1f2", (20, 800), "-");
        let ran = run(vec![with(e, &[("CommandLine", line)])]);
        ran.actions[0].summary.clone()
    };
    for (image, line, summary) in [
        (
            CMD,
            r"cmd /c C:\Users\Public\evil.exe -x",
            r"cmd.exe /c C:\Users\Public\evil.exe -x",
        ),
        (
            CMD,
            r#""C:\WINDOWS\system32\cmd.exe" /c evil"#,
            "cmd.exe /c evil",
        ),
        (
            r"C:\a b\c d.exe",
            r"C:\a b\c d.exe -x e.exe",
            "c d.exe -x e.exe",
        ),
        (r"C:\a b\c.exe", r"c -x", "c.exe -x"),
        (CMD, "", "cmd.exe"),
        (r"C:\more.com", "more x", "more.com x"),
        // A command line can begin with anything.
        (
            r"C:\evil.exe",
            r"svchost.exe -k netsvcs",
            "evil.exe: svchost.exe -k netsvcs",
        ),
        (
            r"C:\evil.exe",
            r"x /c C:\evil.exe -y",
            r"evil.exe: x /c C:\evil.exe -y",
        ),
        (
            r"C:\evil.exe",
            r#""x" C:\evil.exe"#,
            r#"evil.exe: "x" C:\evil.exe"#,
        ),
    ] {
        assert_eq!(shown(image, line), summary, "{line}");
    }
}

#[test]
fn a_task_says_what_it_runs() {
    let summary = |content| {
        let fields = [
            ("SubjectLogonId", "0x5a1f2"),
            ("TaskName", r"\WqVz"),
            ("TaskContent", content),
        ];
        let ran = run(vec![event("Security", 4698, "10:00:00", &fields)]);
        ran.actions[0].summary.clone()
    };
    let two = "<Task><Exec><Command>cmd.exe</Command>\
               <Arguments>/C whoami &gt; %windir%\\x 2&gt;&amp;1</Arguments></Exec>\
               <Exec><Command>b.exe</Command></Exec></Task>";
    let expected = r"task created: \WqVz: cmd.exe /C whoami > %windir%\x 2>&1; b.exe";
    assert_eq!(summary(two), expected);
    for none in ["", "<Command>", "</Command><Command>", "<Task/>"] {
        assert_eq!(summary(none), r"task created: \WqVz");
    }
}

// Methods

#[test]
fn a_service_installed_from_inside_a_remote_shell_is_not_smb() {
    let methods = |image: &str, parent: &str| {
        let ran = run(vec![
            remote("10:00:00", "0x5a1f2"),
            service("10:00:01", "evil", r"C:\e.exe", "0x5a1f2"),
            created_by("10:00:02", image, "0x5a1f2", (20, 800), parent),
        ]);
        let methods = ran.session(0x5a1f2).methods.iter().copied();
        methods.collect::<Vec<_>>()
    };
    let provider = r"C:\Windows\System32\wbem\WmiPrvSE.exe";
    assert_eq!(methods(CMD, provider), [Method::Wmi]);
    for shell in ["wsmprovhost.exe", "winrshost.exe"] {
        let image = format!(r"C:\Windows\System32\{shell}");
        assert_eq!(methods(&image, ""), [Method::WinRm]);
    }
    assert_eq!(methods(CMD, ""), [Method::Smb]);
}

#[test]
fn a_client_process_that_cannot_be_read_does_not_mean_smb() {
    let methods = |client: &str| {
        let fields = [
            ("ServiceName", "u"),
            ("ServiceFileName", r"C:\u.exe"),
            ("SubjectLogonId", "0x5a1f2"),
            ("ClientProcessId", client),
        ];
        let install = event("Security", 4697, "10:01:00", &fields);
        let ran = run(vec![remote("10:00:00", "0x5a1f2"), install]);
        ran.session(0x5a1f2).methods.contains(&Method::Smb)
    };
    let smb = ["0", "0x0", "", "0x1f4", "500", "x", "99999999999"].map(methods);
    assert_eq!(smb, [true, true, true, false, false, false, false]);
}

/// Somebody who comes back to the desktop of a logon has no second session.
#[test]
fn a_return_to_the_desktop_at_the_host_leaves_its_session_the_only_one() {
    let lsm = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
    let back = |address| {
        let fields = [
            ("User", r"CORP\bob"),
            ("Address", address),
            ("SessionID", "1"),
        ];
        event(lsm, 25, "10:30:00", &fields)
    };
    let console = || logon_as("bob", "10:00:00", "0x77", "2", "-");
    let query = || {
        let fields = [
            ("Query", "SELECT * FROM Win32_ProcessStartTrace"),
            ("User", r"corp\BOB"),
        ];
        event(WMI, 5860, "11:00:00", &fields)
    };
    let alone = run(vec![console(), query()]);
    assert!(alone.actions[0].session.is_some());
    for address in ["LOCAL", ""] {
        let ran = run(vec![console(), back(address), query()]);
        assert_eq!(
            ran.actions[0].session, alone.actions[0].session,
            "{address:?}"
        );
    }
    // Without the start of its logon, the return is what is known.
    let ran = run(vec![back("LOCAL"), query()]);
    assert!(ran.actions[0].session.is_some() && ran.actions[0].link == Link::TimeOnly);
}
