//! The example page of `docs/tools/Trace.md`.

use super::taken_up::{desktop, typed};
use super::*;

const MANUAL: &str = include_str!("../../../../../docs/tools/Trace.md");
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const WINRM_HOST: &str = r"C:\Windows\System32\wsmprovhost.exe";
const UPD: &str = r"C:\Users\Public\upd.exe";

fn example() -> Trace {
    let shell = [(
        "resourceUri",
        r"http://schemas.microsoft.com/powershell/Microsoft.PowerShell (CORP\svc_bkp clientIP: 10.0.4.9)",
    )];
    let credentials = [
        ("SubjectUserName", "svc_bkp"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", "0x5a1f2"),
        ("TargetUserName", "adm_jo"),
        ("TargetDomainName", "CORP.TEST"),
        ("TargetServerName", "FS02.corp.test"),
        ("TargetInfo", "FS02.corp.test"),
        ("ProcessId", "0x200"),
        ("ProcessName", UPD),
    ];
    let ran = |clock, id, image, line, parent| {
        let more = [("NewProcessId", id), ("ParentProcessName", parent)];
        with(process(clock, "svc_bkp", "0x5a1f2", image, line), &more)
    };
    let host = ws(vec![
        logon("14:02:07", "svc_bkp", "0x5a1f2", "10.0.4.9"),
        at(
            "Microsoft-Windows-WinRM/Operational",
            91,
            "14:02:07",
            &shell,
        ),
        ran(
            "14:02:08",
            "0x220",
            WINRM_HOST,
            "wsmprovhost.exe -Embedding",
            "svchost.exe",
        ),
        ran(
            "14:02:10",
            "0x210",
            POWERSHELL,
            "powershell.exe -nop",
            WINRM_HOST,
        ),
        ran("14:03:00", "0x200", UPD, "upd.exe -q", POWERSHELL),
        at("Security", 4648, "14:06:10", &credentials),
        typed("14:10:00", "adm_jo", "0x71c04", "10", "10.0.4.20"),
        desktop(21, "14:10:01", "adm_jo", "2", "10.0.4.20"),
        desktop(25, "14:20:00", "adm_jo", "2", "10.0.4.9"),
        with(
            process("14:21:00", "adm_jo", "0x71c04", WHOAMI, "whoami /all"),
            &[("ParentProcessName", CMD)],
        ),
    ]);
    let controller = dc(vec![
        ticket("14:00:01", "JUMP1$", "JUMP1$", "10.0.4.9"),
        ticket("14:06:12", "adm_jo", "FS02$", "10.0.0.5"),
    ]);
    let hour = between(on("WS01"), "14:00:00", "15:00:00");
    report(vec![host, controller], &hour)
}

#[test]
fn the_example_in_the_manual_is_as_the_page() {
    let options = PageOptions {
        all: false,
        color: false,
        width: 100,
    };
    let page = render(&example(), &options);
    let shown = MANUAL
        .split("```\n")
        .find(|text| text.starts_with("TRACE of WS01"));
    let mut lines = page.lines();
    for line in shown.unwrap().lines() {
        assert!(
            lines.any(|of| of == line),
            "{line:?} is not in order in:\n{page}"
        );
    }
}
