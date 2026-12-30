//! What must not pass for Windows' own work: services in svchost.exe,
//! programs that look like one of Windows', and shells of servers.

use super::planted::{task, xml, SCHEDULER, SVCHOST};
use super::remote::{execution, started, CMD};
use super::*;

const EVIL: &str = r"C:\Users\Public\evil.exe";
const NETSVCS: &str = r"C:\Windows\System32\svchost.exe -k netsvcs -p";

#[track_caller]
fn hidden(ran: &Ran, pid: u32) {
    assert_eq!(
        ran.pid(pid).routine,
        Some("service logon"),
        "{:#?}",
        ran.pid(pid)
    );
}

#[track_caller]
fn shown(ran: &Ran, pid: u32) {
    assert_eq!(ran.pid(pid).routine, None, "{:#?}", ran.pid(pid));
}

/// It is not taken for the service, but a shell there is shown all the same.
#[track_caller]
fn is_another(ran: &Ran, pid: u32) {
    let a = ran.pid(pid);
    let basis = a.basis.strip_prefix("same logon ID; ");
    let of_shell = [
        "directly below",
        "started by the scheduler, for a task that is not known",
    ];
    let is_shell = basis.is_some_and(|basis| of_shell.iter().any(|s| basis.starts_with(s)));
    assert!(is_shell && a.link == Link::Exact, "{a:#?}");
    shown(ran, pid);
}

// Services in svchost.exe

/// bob installs `name` in svchost.exe, and a host for `serves` starts.
fn dll(name: &str, serves: &str, clock: &str) -> Ran {
    let line = format!("{NETSVCS} -s {serves}");
    let mut events = execution(NETSVCS, clock, SVCHOST, &line);
    events[2] = service(
        "10:00:10",
        name,
        r"%SystemRoot%\System32\svchost.exe -k netsvcs -p",
        "0x5a1f2",
    );
    run(events)
}

#[test]
fn a_service_in_svchost_goes_by_the_name_on_its_command_line() {
    let basis = "service command match, 2 s later: \"evil\"";
    dll("evil", "evil", "10:00:12").follows(Some(0x5a1f2), basis);
    let basis = r#"service "evil" with this command was installed 5 min earlier by "CORP\bob", logon 0x5a1f2"#;
    dll("evil", "Evil", "10:05:20").follows(None, basis);
    for clock in ["10:00:12", "10:05:20"] {
        hidden(&dll("evil", "wuauserv", clock), 20);
    }
    // One of each user has a name of its own.
    shown(&dll("evil_9f686", "evil", "10:05:20"), 20);
    hidden(&dll("evil_other", "evil", "10:05:20"), 20);
    // The command can give a name already, in any place.
    let mut events = execution("", "10:00:12", SVCHOST, "svchost.exe -k netsvcs -p -s y");
    events[2] = service("10:00:10", "x", "svchost.exe -s y -k netsvcs -p", "0x5a1f2");
    shown(&run(events), 20);
}

#[test]
fn a_7045_gives_the_name_after_the_one_to_display() {
    let mut events = execution("", "10:05:20", SVCHOST, &format!("{NETSVCS} -s evil"));
    events[2] = by(
        service_7045("10:00:10", "Update Helper (evil)", NETSVCS),
        BOB,
        700,
    );
    shown(&run(events), 20);
}

// Programs in other folders

#[test]
fn a_program_that_looks_like_one_of_windows_is_only_itself() {
    let mimic = r"C:\Windows\Temp\svchost.exe";
    for line in ["", " -k netsvcs"] {
        let own = |clock, pid| {
            let line = if line.is_empty() { "" } else { NETSVCS };
            started(clock, SVCHOST, (pid, 700), SERVICES, line)
        };
        let command = format!("{mimic}{line}");
        let given = if line.is_empty() { "" } else { &command };
        let mut events = execution(&command, "10:00:12", mimic, given);
        events.extend([own("10:00:20", 30), own("14:00:00", 31)]);
        events.push(started("14:00:01", mimic, (32, 700), SERVICES, given));
        let ran = run(events);
        assert_eq!(ran.pid(20).session, Some(ran.session(0x5a1f2).id.clone()));
        hidden(&ran, 30);
        hidden(&ran, 31);
        shown(&ran, 32);
    }
}

#[test]
fn an_interpreter_in_another_folder_is_another_program() {
    let other = r"C:\Users\Public\cmd.exe";
    for line in ["", "cmd.exe /c x"] {
        is_another(
            &run(execution(&format!("{other} /c x"), "10:00:12", CMD, line)),
            20,
        );
        shown(
            &run(execution(&format!("{other} /c x"), "10:00:12", other, line)),
            20,
        );
        // The path is looked for when none is given.
        shown(&run(execution("cmd /c x", "10:00:12", CMD, line)), 20);
    }
}

#[test]
fn a_look_alike_of_the_scheduler_starts_no_tasks() {
    for host in ["svchost.exe", "taskhostw.exe"] {
        let host = format!(r"C:\Users\Public\{host}");
        let ran = run(vec![
            system("09:00:00"),
            remote("10:00:00", "0x5a1f2"),
            task("10:00:10", "0x5a1f2", &xml(&[(EVIL, "")]), "0"),
            started("10:00:12", EVIL, (20, 900), &host, EVIL),
        ]);
        assert!(!ran.pid(20).basis.contains("task "), "{:#?}", ran.pid(20));
    }
}

#[test]
fn a_path_is_compared_as_windows_reads_it() {
    for command in [
        r"C:\Users\Public\..\Public\evil.exe",
        r"C:/Users/Public/evil.exe",
        r"C:\Users\\Public\.\evil.exe -x",
        r"%windir%\..\Users\Public\evil.exe",
        r"\\.\C:\Users\Public\evil.exe",
    ] {
        let ran = run(execution(command, "10:00:12", EVIL, ""));
        ran.follows(Some(0x5a1f2), "service path match, 2 s later: \"evil\"");
    }
}

// Paths that cannot be resolved

#[test]
fn a_variable_that_is_not_known_leaves_the_rest_to_compare() {
    let roaming = r"C:\Windows\System32\config\systemprofile\AppData\Roaming";
    let image = format!(r"{roaming}\up\evil.exe");
    let line = format!(r"cmd /c {roaming}\e.bat");
    for (command, image, line) in [
        (r"%APPDATA%\up\evil.exe", &*image, ""),
        (r"C:\%X%\up\evil.exe -x", &image, ""),
        (r"%X%evil.exe", &image, ""),
        (r"cmd /c %APPDATA%\e.bat", CMD, &line),
        (r"cmd /c %X%", CMD, &line),
        (r"%X%\cmd.exe /c a", CMD, "cmd.exe /c a"),
        (r"%X%\cmd.exe /c a", CMD, ""),
    ] {
        let ran = run(execution(command, "10:00:12", image, line));
        shown(&ran, 20);
        assert_eq!(ran.pid(20).session, None, "{command}");
        let note = "; part of it is a variable or a short name";
        assert!(ran.pid(20).basis.ends_with(note), "{:#?}", ran.pid(20));
    }
    for command in [
        r"%APPDATA%\up\other.exe",
        r"%APPDATA%\x\evil.exe",
        "%X%",
        r"cmd /c %X%\f",
    ] {
        hidden(&run(execution(command, "10:00:12", &image, "")), 20);
    }
    is_another(
        &run(execution(r"cmd /c %X%\f.bat", "10:00:12", CMD, &line)),
        20,
    );
}

#[test]
fn a_short_name_can_be_any_that_it_shortens() {
    let long = r"C:\Program Files\Up Date\evil program.exe";
    for command in [
        r"C:\PROGRA~1\UPDATE~1\EVILPR~1.EXE",
        r"C:\Program Files\Up Date\EVILPR~2.EXE -x",
    ] {
        let ran = run(execution(command, "10:00:12", long, ""));
        shown(&ran, 20);
        assert_eq!(ran.pid(20).session, None);
        hidden(
            &run(execution(
                command,
                "10:00:12",
                r"C:\Program Files\b.exe",
                "",
            )),
            20,
        );
    }
    // The record of the process can have it, too.
    let ran = run(execution(
        long,
        "10:00:12",
        r"C:\PROGRA~1\Up Date\evil program.exe",
        "",
    ));
    shown(&ran, 20);
    let shell = r"C:\Program Files\PowerShell\7\pwsh.exe";
    for (line, fits) in [
        ("pwsh.exe -c x", true),
        ("", true),
        ("pwsh.exe -c y", false),
    ] {
        let command = r"C:\PROGRA~1\PowerShell\7\pwsh.exe -c x";
        let ran = run(execution(command, "10:00:12", shell, line));
        shown(&ran, 20);
        assert_eq!(
            ran.pid(20).link,
            if fits { Link::TimeOnly } else { Link::Exact }
        );
    }
    // Names that only shorten alike are others.
    let near = r"C:\Program Files\Up Date\evil programs.exe";
    hidden(&run(execution(long, "10:00:12", near, "")), 20);
}

// A start that is not in the logs

#[test]
fn what_a_service_starts_is_known_by_its_parents_image() {
    let ran = |command: &str, parent: &str, line: &str| {
        let sysmon = with(
            sysmon("10:30:00", CMD, "0x3e7", (20, 60)),
            &[
                ("User", r"NT AUTHORITY\SYSTEM"),
                ("ParentImage", parent),
                ("ParentCommandLine", line),
            ],
        );
        run(vec![
            system("09:00:00"),
            remote("10:00:00", "0x5a1f2"),
            service("10:00:10", "evil", command, "0x5a1f2"),
            sysmon,
            started(
                "10:30:01",
                r"C:\Windows\System32\net.exe",
                (21, 20),
                CMD,
                "",
            ),
        ])
    };
    let r = ran(EVIL, EVIL, "");
    let basis = r#"started by a service process: service "evil" with this path was installed 29 min earlier by "CORP\bob", logon 0x5a1f2; its own start is not in the logs"#;
    r.has_none("cmd.exe", basis);
    for pid in [20, 21] {
        shown(&r, pid);
    }
    let line = format!("{NETSVCS} -s evil");
    shown(&ran(NETSVCS, SVCHOST, &line), 20);
    hidden(&ran(NETSVCS, SVCHOST, &format!("{NETSVCS} -s other")), 20);
    is_another(&ran(EVIL, r"C:\Windows\System32\taskhostw.exe", ""), 20);
}

// Who installs

#[test]
fn an_installation_is_routine_only_when_windows_asked_for_it() {
    let ran = |client: &str| {
        run(vec![
            system("09:00:00"),
            logon_as("bob", "09:05:00", "0x44", "5", "-"),
            started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
            started(
                "09:00:02",
                r"C:\Program Files\U\u.exe",
                (901, 700),
                SERVICES,
                "",
            ),
            started(
                "09:00:03",
                r"C:\Windows\System32\sc.exe",
                (902, 900),
                SVCHOST,
                "",
            ),
            started(
                "09:00:04",
                r"C:\Windows\Temp\s.exe",
                (903, 900),
                SVCHOST,
                "",
            ),
            started("09:00:05", r"C:\Windows\s.exe", (904, 700), SERVICES, ""),
            with(
                service("10:00:00", "a", EVIL, "0x3e7"),
                &[("ClientProcessId", client)],
            ),
            task("10:00:00", "0x3e7", &xml(&[(EVIL, "")]), client),
            service("10:00:00", "sql", EVIL, "0x44"),
        ])
    };
    let hides = |ran: &Ran, text| ran.action(text).routine.is_some();
    let own = ran("900");
    assert!(hides(&own, "installed: a") && hides(&own, "task created"));
    for client in ["901", "902", "903", "904", "77", ""] {
        let other = ran(client);
        assert!(!hides(&other, "installed: a") && !hides(&other, "task created"));
        assert!(!hides(&other, "installed: sql"));
        assert_eq!(other.action("installed: a").link, Link::Exact);
    }
}

#[test]
fn a_service_in_svchost_that_someone_installed_is_not_windows() {
    let line = format!("{NETSVCS} -s evil");
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        service("10:00:10", "evil", NETSVCS, "0x5a1f2"),
        logon_as("eve", "10:00:11", "0x44", "5", "-"),
        with(
            started("10:00:12", SVCHOST, (20, 700), SERVICES, &line),
            &[("SubjectLogonId", "0x44"), ("SubjectUserName", "eve")],
        ),
        task("10:30:00", "0x44", &xml(&[(EVIL, "")]), "20"),
    ]);
    assert_eq!(ran.action("task created").routine, None);
}

// Shells of servers and service accounts

/// `services.exe -> server -> tool -> whoami.exe`, in the logon `id`.
fn below(server: &str, tool: &str, id: &str) -> Ran {
    let under = |clock, image, ids, parent| {
        with(
            started(clock, image, ids, parent, ""),
            &[("SubjectLogonId", id)],
        )
    };
    run(vec![
        system("09:00:00"),
        logon_as("SYSTEM", "09:00:00", "0x3e4", "5", "-"),
        logon_as("SYSTEM", "09:00:00", "0x3e5", "5", "-"),
        logon_as("bob", "09:05:00", "0x44", "5", "-"),
        under("09:06:00", server, (30, 700), SERVICES),
        under("10:00:00", tool, (31, 30), server),
        under(
            "10:00:01",
            r"C:\Windows\System32\whoami.exe",
            (32, 31),
            tool,
        ),
    ])
}

#[test]
fn a_shell_of_a_server_or_a_service_account_is_shown() {
    let host = r"C:\Windows\System32\dllhost.exe";
    let iis = r"C:\Windows\System32\inetsrv\w3wp.exe";
    let sql = r"C:\Program Files\Microsoft SQL Server\MSSQL16\MSSQL\Binn\sqlservr.exe";
    for (server, id, basis) in [
        (iis, "0x3e4", "started from \"w3wp.exe\", a server program"),
        (iis, "0x3e7", "started from \"w3wp.exe\", a server program"),
        (
            sql,
            "0x44",
            "started from \"sqlservr.exe\", a server program",
        ),
        (host, "0x44", "in the logon of a service account"),
        (
            r"C:\xampp\a.exe",
            "0x3e7",
            "started from \"a.exe\", outside the Windows folders",
        ),
        (
            r"C:\Windows\Temp\a.exe",
            "0x3e7",
            "started from \"a.exe\", outside the Windows folders",
        ),
        (
            r"C:\Program Files\T\Tomcat9.exe",
            "0x3e5",
            "started from \"Tomcat9.exe\", a server program",
        ),
    ] {
        let ran = below(server, CMD, id);
        let outside = basis.contains("outside");
        assert_eq!(ran.pid(30).routine.is_none(), outside, "{server}");
        shown(&ran, 31);
        shown(&ran, 32);
        assert_eq!(ran.pid(31).basis, format!("same logon ID; {basis}"));
        assert_eq!(ran.pid(31).link, Link::Exact);
        let basis = basis.replace("in the logon", "started from the logon");
        assert_eq!(ran.pid(32).basis, format!("same logon ID; {basis}"));
    }
    // A server can start any program for someone, a service account cannot.
    shown(&below(iis, host, "0x3e4"), 31);
    shown(&below(sql, host, "0x44"), 31);
    assert!(below(host, host, "0x44").pid(31).routine.is_some());
    let agent = r"C:\Program Files\Agent\agent.exe";
    for server in [host, agent, "Registry"] {
        assert!(below(server, CMD, "0x3e7").pid(31).routine.is_some());
    }
}

#[test]
fn a_server_is_found_further_up_and_by_its_name_alone() {
    let iis = r"C:\Windows\System32\inetsrv\w3wp.exe";
    let csc = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";
    let ran = run(vec![
        system("09:00:00"),
        // Its own start is not in the logs.
        started("10:00:00", csc, (30, 29), iis, ""),
        started("10:00:01", CMD, (31, 30), csc, ""),
        with(
            service("10:00:02", "back", EVIL, "0x3e7"),
            &[("ClientProcessId", "31")],
        ),
        started("10:05:00", EVIL, (20, 700), SERVICES, ""),
    ]);
    hidden(&ran, 30);
    shown(&ran, 31);
    shown(&ran, 20);
}
