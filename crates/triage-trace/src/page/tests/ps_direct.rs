//! PowerShell Direct: a Hyper-V host opens a session in a guest, whose records
//! look like those of somebody at its console.

use super::taken_up::{desktop, words};
use super::*;
use crate::{Method, Session};

const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
const SHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const OLD: &str = "powershell.exe -so -NoLogo -NoProfile";
const NEW: &str = "powershell.exe -NoLogo -NoProfile -V2SocketServerMode -Token abc=";
const SERVICE: &str =
    r"C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s vmicvmsession";

/// A logon that a service asked for, in the process `pid`.
fn asked(id: u32, clock: &str, user: &str, logon: &str, pid: &str) -> RawEvent {
    let fields: [Field; 9] = [
        ("TargetUserName", user),
        ("TargetDomainName", "CORP"),
        ("TargetLogonId", logon),
        ("LogonType", "2"),
        ("LogonProcessName", "Advapi  "),
        ("SubjectLogonId", "0x3e7"),
        ("IpAddress", "-"),
        ("ProcessId", pid),
        ("ProcessName", SVCHOST),
    ];
    at("Security", id, clock, &fields)
}

fn by_service(clock: &str, logon: &str) -> RawEvent {
    asked(4624, clock, "bob", logon, "0x1a0")
}

fn greeting(clock: &str) -> RawEvent {
    asked(4625, clock, "\u{1}<PSDirectVMLegacy>", "0x0", "0x1a0")
}

/// A process with the ID `pid`, that `parent` with the ID `by` started.
fn start(clock: &str, (pid, image, line): (&str, &str, &str), by: &str, logon: &str) -> RawEvent {
    let more = [
        ("NewProcessId", pid),
        ("ProcessId", by),
        ("ParentProcessName", SVCHOST),
        ("SubjectLogonId", "0x3e7"),
        ("SubjectUserName", "WS01$"),
        ("TargetLogonId", logon),
        ("TargetUserName", "bob"),
        ("TargetDomainName", "CORP"),
    ];
    with(process(clock, "bob", logon, image, line), &more)
}

fn shell(clock: &str, line: &str, logon: &str) -> RawEvent {
    start(clock, ("0x500", SHELL, line), "0x1a0", logon)
}

fn service_starts(clock: &str) -> RawEvent {
    start(clock, ("0x1a0", SVCHOST, SERVICE), "0x2c0", "0x3e7")
}

fn of(events: Vec<RawEvent>) -> Trace {
    report(vec![ws(events)], &on("WS01"))
}

fn session(trace: &Trace, logon: u64) -> &Session {
    let is = |s: &&Session| s.key.is_some_and(|key| key.logon.0 == logon);
    trace.sessions.iter().find(is).unwrap()
}

fn is_direct(trace: &Trace, logon: u64) -> bool {
    let s = session(trace, logon);
    let is = s.methods.contains(&Method::PsDirect);
    assert_eq!(is, s.is_remote(), "{s:#?}");
    assert!(!s.methods.contains(&Method::Console), "{s:#?}");
    is
}

/// Each of these shows alone which service it is, before the logon or after.
#[test]
fn what_shows_the_service_of_powershell_direct() {
    for proof in [
        shell("10:00:01", OLD, "0x111"),
        shell("10:00:01", NEW, "0x111"),
        service_starts("09:00:00"),
        greeting("09:59:59"),
    ] {
        let trace = of(vec![proof, by_service("10:00:00", "0x111")]);
        assert!(is_direct(&trace, 0x111));
        let page = render(&trace, &wide(false));
        let came = words(&section(&page, "IN"));
        let from = "by PowerShell Direct, from its Hyper-V host, which the records do not name";
        assert!(came.contains(&format!(r"CORP\bob {from}")), "{page}");
        assert!(!page.contains("console"), "{page}");
        let source = "came in: 1 logon, from its Hyper-V host (PowerShell Direct)";
        assert!(page.contains(source), "{page}");
        let gaps = words(&section(&page, "GAPS"));
        assert!(
            gaps.contains("1 logon on WS01 by PowerShell Direct"),
            "{page}"
        );
        assert!(!gaps.contains("through a tunnel"), "{page}");
        let rows = records(&written(&trace)["sessions.csv"]);
        let row = rows.iter().find(|row| row["logon"] == "0x111").unwrap();
        assert_eq!(row["methods"], "PowerShell Direct");
        assert!(row["basis"].contains("by the process that asked for the logon"));
    }
}

/// Another service can log somebody on in the same way.
#[test]
fn a_service_that_is_not_known_is_not_called_powershell_direct() {
    let unproven = |more: Vec<RawEvent>| {
        let mut events = vec![by_service("10:00:00", "0x111")];
        events.extend(more);
        of(events)
    };
    let other_line = r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule";
    for more in [
        vec![],
        // Any shell, one in another logon, and one of another process.
        vec![shell("10:00:01", "powershell.exe -NoProfile", "0x111")],
        vec![shell("10:00:01", OLD, "0x222")],
        vec![start("10:00:01", ("0x500", SHELL, OLD), "0x1a4", "0x111")],
        vec![start(
            "09:00:00",
            ("0x1a0", SVCHOST, other_line),
            "0x2c0",
            "0x3e7",
        )],
        // One that is only named like it, from elsewhere.
        vec![start(
            "09:00:00",
            ("0x1a0", r"C:\w\svchost.exe", SERVICE),
            "0x2c0",
            "0x3e7",
        )],
    ] {
        let trace = unproven(more);
        assert!(!is_direct(&trace, 0x111));
        let page = render(&trace, &wide(false));
        let local = words(&section(&page, "LOCAL"));
        let said =
            "in a logon made on the host; from where its user came is not known (logon type 2)";
        assert!(local.contains(said), "{page}");
        assert!(!page.contains("at the host itself"), "{page}");
    }
}

/// Windows gives the ID of a process that ended to a new one.
#[test]
fn a_process_id_used_again_proves_nothing() {
    let again = |clock| start(clock, ("0x1a0", TOOL, "tool.exe"), "0x2c0", "0x222");
    let events = |clock| {
        vec![
            by_service("10:00:00", "0x111"),
            shell("10:00:01", OLD, "0x111"),
            again(clock),
            by_service("12:00:00", "0x333"),
        ]
    };
    let trace = of(events("11:00:00"));
    assert!(is_direct(&trace, 0x111) && !is_direct(&trace, 0x333));
    let trace = of(events("13:00:00"));
    assert!(is_direct(&trace, 0x111) && is_direct(&trace, 0x333));
}

/// The greeting is no failed logon of anybody. A wrong password is.
#[test]
fn a_greeting_goes_with_the_try_that_follows() {
    let failed = asked(4625, "11:00:01", "bob", "0x0", "0x1a0");
    let trace = of(vec![
        greeting("10:00:00"),
        by_service("10:00:01", "0x111"),
        greeting("11:00:00"),
        failed,
        // Nothing came after this one.
        greeting("12:00:00"),
    ]);
    let direct = trace.sessions.iter();
    let direct: Vec<_> = direct
        .filter(|s| s.methods.contains(&Method::PsDirect))
        .map(|s| {
            (
                s.failed,
                s.sources.len(),
                s.account.contains("PSDirectVMLegacy"),
            )
        })
        .collect();
    let expected = [(false, 2, false), (true, 2, false), (true, 1, true)];
    assert_eq!(direct, expected);
    let page = render(&trace, &wide(false));
    let gaps = words(&section(&page, "GAPS"));
    assert!(
        gaps.contains("3 logons (2 of them failed) on WS01"),
        "{page}"
    );
}

#[test]
fn somebody_at_the_console_is_still_there() {
    let console = [
        ("LogonType", "2"),
        ("SubjectLogonId", "0x3e7"),
        ("ProcessName", SVCHOST),
        ("LogonProcessName", "User32 "),
    ];
    let trace = of(vec![
        greeting("09:00:00"),
        with(logon("10:00:00", "bob", "0x111", "127.0.0.1"), &console),
        desktop(21, "10:00:01", "bob", "1", "LOCAL"),
    ]);
    assert!(!session(&trace, 0x111).is_remote());
    let page = render(&trace, &wide(false));
    assert!(
        page.contains(r"CORP\bob at the host itself by console"),
        "{page}"
    );
}

/// The desktop at the console is not that of a service's logon.
#[test]
fn a_desktop_does_not_go_with_the_logon_of_a_service() {
    let trace = of(vec![
        by_service("10:00:00", "0x111"),
        shell("10:00:01", OLD, "0x111"),
        desktop(21, "10:00:02", "bob", "1", "LOCAL"),
    ]);
    assert_eq!(session(&trace, 0x111).desktop, None);
}
