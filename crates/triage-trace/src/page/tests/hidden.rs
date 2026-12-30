//! What a page must not hide: programs known from Prefetch alone, services of
//! remote execution, and commands that come late or among many.

use super::*;
use crate::Host;

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What stands before IN.
fn head(page: &str) -> String {
    words(page.split("\nIN ").next().unwrap())
}

fn run(name: &str, clock: &str) -> PrefetchRun {
    PrefetchRun {
        exe: name.into(),
        time: time(clock),
        file: format!("{name}-{clock}.pf").into(),
    }
}

fn shown(host: Host) -> String {
    render(&report(vec![host], &on("WS01")), &wide(false))
}

#[test]
fn programs_known_from_prefetch_alone_are_named() {
    let mut runs = vec![
        run("SVCHOST.EXE", "03:00:00"),
        run("SVCHOST.EXE", "03:30:00"),
        run("MIMIKATZ.EXE", "03:01:00"),
        run("POWERSHELL.EXE", "03:02:00"),
        run("DLLHOST.EXE", "03:03:00"),
    ];
    // A program for each version is one name.
    runs.extend((1..5).map(|n| run(&format!("AM_DELTA_PATCH_1.415.{n}.0.EX"), "03:04:00")));
    let events = [
        vec![],
        vec![process("12:00:00", "bob", "0x111", TOOL, "x")],
        // One of Windows' own is enough to have hidden them all.
        vec![process("12:00:00", "bob", "0x111", WHOAMI, "x")],
    ];
    for events in events {
        let mut host = ws(events);
        host.prefetch.clone_from(&runs);
        let page = shown(host);
        let first = head(&page);
        assert!(first.contains("MIMIKATZ.EXE"), "{page}");
        assert!(first.contains("POWERSHELL.EXE"), "{page}");
        assert!(!first.contains("DLLHOST.EXE"), "{page}");
        let local = words(&section(&page, "LOCAL"));
        assert!(local.contains("9 Prefetch runs of 5 programs"), "{page}");
        let list = local.split("known only from Prefetch").nth(1).unwrap();
        let at = |name: &str| list.find(name).unwrap_or_else(|| panic!("{name}: {page}"));
        assert!(list.contains("MIMIKATZ.EXE 1x, 2026-03-11T03:01:00Z"));
        assert!(list.contains("SVCHOST.EXE 2x, last 2026-03-11T03:30:00Z"));
        assert!(at("MIMIKATZ") < at("DLLHOST") && at("DLLHOST") < at("SVCHOST"));
        assert!(at("SVCHOST") < at("AM_DELTA_PATCH"), "{page}");
        assert_eq!(list.matches("AM_DELTA_PATCH").count(), 1, "{page}");
    }
}

#[test]
fn prefetch_names_beyond_the_limit_have_no_time() {
    let mut host = ws(vec![]);
    host.prefetch = (0..45)
        .map(|n| {
            run(
                &format!(
                    "ODD{}.EXE",
                    char::from(b'A' + n % 26)
                        .to_string()
                        .repeat(1 + usize::from(n / 26))
                ),
                "03:00:00",
            )
        })
        .collect();
    let page = shown(host);
    let local = words(&section(&page, "LOCAL"));
    assert!(local.contains("45 Prefetch runs of 45 programs"), "{page}");
    let rest = local.split("without their times: ").nth(1).unwrap();
    assert_eq!(rest.matches(".EXE 1x").count(), 5, "{page}");
}

/// Of smbexec, of PsExec for Python, of PsExec, and one whose
/// program nothing tells.
const PLANTED: [(&str, &str); 5] = [
    (
        "BTOBTO",
        r"%COMSPEC% /Q /c echo cd ^> \\127.0.0.1\C$\__output",
    ),
    ("mXqe", r"%systemroot%\KgPzQwLm.exe"),
    ("PSEXESVC", r"%SystemRoot%\PSEXESVC.exe"),
    ("odd", r"%unknown%\x.exe"),
    ("kit", r"C:\Windows\System32\remcomsvc.exe"),
];

#[test]
fn services_of_remote_execution_are_in_the_first_look() {
    for (name, command) in PLANTED {
        let page = page(vec![service("10:00:00", "0x3e7", name, command)]);
        let first = head(&page);
        assert!(first.contains(&format!("service {name}: ")), "{page}");
        assert!(!page.contains("none known to run"), "{page}");
    }
}

#[test]
fn a_planted_service_is_not_lost_among_many() {
    let ordinary = |n: usize| {
        let clock = format!("09:{n:02}:00");
        let name = format!("drv{}{}", char::from(b'a' + (n % 26) as u8), n / 26);
        service(
            &clock,
            "0x3e7",
            &name,
            &format!(r"system32\drivers\{name}.sys"),
        )
    };
    let mut events: Vec<RawEvent> = (0..35).map(ordinary).collect();
    for (n, (name, command)) in PLANTED.iter().enumerate() {
        events.push(service(&format!("11:0{n}:00"), "0x3e7", name, command));
    }
    // Versions of an updater are one name.
    for n in 1..9 {
        let name = format!("GoogleUpdater Service 12{n}.0.64{n}.0");
        let clock = format!("12:0{n}:00");
        events.push(service(
            &clock,
            "0x3e7",
            &name,
            r"C:\Program Files (x86)\Google\GoogleUpdater\1.2\updater.exe",
        ));
    }
    let page = page(events);
    let first = head(&page);
    for (name, _) in PLANTED {
        assert!(first.contains(&format!("service {name}: ")), "{page}");
    }
    // The others are all named on the page.
    for n in 0..35 {
        let name = format!("drv{}{}", char::from(b'a' + (n % 26) as u8), n / 26);
        assert!(page.contains(&name), "{name}\n{page}");
    }
    assert!(first.contains("48 services"), "{page}");
    let updaters = first + &words(&section(&page, "LOCAL"));
    assert!(
        updaters.contains("GoogleUpdater Service 121.0.641.0 (+7 more names of this updater)"),
        "{page}"
    );
}

/// Finding I2.
#[test]
fn a_driver_of_windows_is_no_program_from_elsewhere() {
    for command in [
        r"system32\drivers\a.sys",
        r"\SystemRoot\System32\drivers\a.sys",
        r"\??\C:\Windows\System32\drivers\a.sys",
    ] {
        let page = page(vec![service("10:00:00", "0x3e7", "drv", command)]);
        assert!(!head(&page).contains("service drv: "), "{command}\n{page}");
        assert!(head(&page).contains("drv"), "{command}\n{page}");
    }
}

/// Finding I3.
#[test]
fn a_query_for_events_is_no_subscription() {
    let page = page(vec![at(
        "Microsoft-Windows-WMI-Activity/Operational",
        5860,
        "10:00:00",
        &[("User", r"CORP\bob"), ("Query", "SELECT * FROM x")],
    )]);
    assert!(!head(&page).contains("created"), "{page}");
    assert!(page.contains("WMI event query"), "{page}");
}

const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const ENCODED: &str = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA";

#[test]
fn a_late_command_is_not_lost_behind_many() {
    let mut events = vec![logon("08:00:00", "bob", "0x111", "10.0.0.7")];
    for n in 0..40 {
        let clock = format!("09:{n:02}:00");
        let line = format!("cmd.exe /c dir {}", "d".repeat(n + 1));
        events.push(process(&clock, "bob", "0x111", CMD, &line));
    }
    events.push(process(
        "10:00:00",
        "bob",
        "0x111",
        r"C:\Windows\System32\certutil.exe",
        "certutil -x",
    ));
    events.push(process("10:30:00", "bob", "0x111", CMD, "cmd.exe /c last"));
    events.push(process("11:00:00", "bob", "0x111", PS, ENCODED));
    let page = page(events);
    let first = head(&page);
    assert!(first.contains("commands to read first"), "{page}");
    assert!(first.contains("no verdict"), "{page}");
    assert!(
        first.contains(&format!("2026-03-11T11:00:00Z [1] {ENCODED}")),
        "{page}"
    );
    // In the detail, the one that ran once and the last one have a place.
    let came = section(&page, "IN");
    let detail = came.split("in detail").nth(1).unwrap();
    assert!(detail.contains("certutil.exe -x"), "{page}");
    assert!(detail.contains("cmd.exe /c last"), "{page}");
    let more = words(detail);
    assert!(more.contains("more kinds of action"), "{page}");
    assert!(more.contains("named by program: cmd.exe"), "{page}");
}

#[test]
fn the_commands_to_read_first_are_of_every_sort() {
    let commands = [
        r#"mimikatz.exe "sekurlsa::logonpasswords" exit"#,
        r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 7 C:\x.dmp full",
        r"reg save HKLM\SAM C:\sam",
        r#"mimikatz.exe "lsadump::dcsync /user:krbtgt""#,
        r#"mimikatz.exe "kerberos::golden /user:x""#,
        "Rubeus.exe",
        ENCODED,
        "wevtutil cl Security",
        "vssadmin delete shadows /all",
        "net user x y /add",
        r"wmic /node:FS02 process call create x",
        "powershell Set-MpPreference -DisableRealtimeMonitoring $true",
    ];
    let mut events = Vec::new();
    for n in 0..30 {
        let line = format!("mimikatz.exe sekurlsa::x{}", "y".repeat(n));
        events.push(process(
            &format!("08:{n:02}:00"),
            "bob",
            "0x111",
            TOOL,
            &line,
        ));
    }
    for (n, line) in commands.iter().enumerate() {
        events.push(process(
            &format!("09:{n:02}:00"),
            "bob",
            "0x111",
            TOOL,
            line,
        ));
    }
    events.push(process(
        "10:00:00",
        "bob",
        "0x111",
        TOOL,
        "tool.exe reg query x",
    ));
    let page = page(events);
    let first = head(&page);
    assert!(
        first.contains("10 of 42 different ones that match"),
        "{page}"
    );
    // One of each purpose, and then of the first two a second.
    for (at, line) in commands.iter().enumerate() {
        let is_shown = ![0, 5].contains(&at);
        assert_eq!(first.contains(line), is_shown, "{line}\n{page}");
    }
}

/// Finding I4.
#[test]
fn the_rarest_programs_come_first_and_updaters_last() {
    let evil = r"C:\Windows\Temp\{0e8fb44c-6aab-4c11-b676-5e35e7c6dbc5}\evil2.exe";
    let mut events = Vec::new();
    let mut second = 0;
    let mut ran = |image: &str, times: usize| {
        for _ in 0..times {
            second += 1;
            let clock = format!("10:{:02}:{:02}", second / 60, second % 60);
            events.push(process(&clock, "bob", "0x111", image, "x"));
        }
    };
    for n in 0..18 {
        ran(&format!(r"C:\Users\Public\{}.exe", "k".repeat(n + 1)), 3);
    }
    ran(
        r"C:\Users\bob\AppData\Local\Temp\0E8FB44C-6AAB-4C11-B676-5E35E7C6DBC5\DismHost.exe",
        1,
    );
    ran(evil, 1);
    let page = page(events);
    let first = head(&page);
    let list = first.split("programs from elsewhere").nth(1).unwrap();
    assert!(list.contains("evil2.exe 1x"), "{page}");
    assert!(list.find("evil2.exe") < list.find("k.exe"), "{page}");
    assert!(!list.contains("DismHost"), "{page}");
}

#[test]
fn a_command_given_to_cmd_is_one_line() {
    let child = |clock: &str, pid: &str, parent: (&str, &str), image: &str, line: &str| {
        with(
            process(clock, "bob", "0x111", image, line),
            &[
                ("NewProcessId", pid),
                ("ProcessId", parent.0),
                ("ParentProcessName", parent.1),
            ],
        )
    };
    let explorer = ("0x10", r"C:\Windows\explorer.exe");
    let page = page(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        child(
            "10:01:00",
            "0x200",
            explorer,
            CMD,
            r#"cmd.exe /c "tool.exe  "a" exit""#,
        ),
        child(
            "10:01:01",
            "0x204",
            ("0x200", CMD),
            TOOL,
            r#"tool.exe "a" exit"#,
        ),
        child(
            "10:02:00",
            "0x300",
            explorer,
            CMD,
            r#"cmd.exe /c "whoami & tool.exe b""#,
        ),
        child("10:02:01", "0x304", ("0x300", CMD), TOOL, "tool.exe b"),
    ]);
    let came = section(&page, "IN");
    let detail = came.split("in detail").nth(1).unwrap();
    assert!(!detail.contains("10:01:00Z"), "{page}");
    assert!(detail.contains("10:01:01Z cmd.exe -> "), "{page}");
    // What gives more than its child has is not left out.
    assert!(detail.contains("10:02:00Z"), "{page}");
    let words = words(detail);
    assert!(
        words.contains("1 process of cmd.exe that only ran one of the commands of this logon"),
        "{page}"
    );
}

/// The path of the program tells what a `cd` before it says.
#[test]
fn a_change_of_folder_before_a_command_is_no_second_line() {
    let run = |clock: &str, pid: &str, parent: (&str, &str), image: &str, line: &str| {
        let fields = [
            ("NewProcessId", pid),
            ("ProcessId", parent.0),
            ("ParentProcessName", parent.1),
        ];
        with(process(clock, "bob", "0x111", image, line), &fields)
    };
    let explorer = ("0x10", r"C:\Windows\explorer.exe");
    let dump = r#"tool.exe "lsadump::dcsync /user:x" exit"#;
    let there = format!(r#"cmd.exe /c "cd C:\Users\Public && {dump} 2>&1""#);
    let elsewhere = format!(r#"cmd.exe /c "cd C:\other && {dump}""#);
    let page = page(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        run("10:01:00", "0x200", explorer, CMD, &there),
        run("10:01:01", "0x204", ("0x200", CMD), TOOL, dump),
        run("10:02:00", "0x300", explorer, CMD, &elsewhere),
        run("10:02:01", "0x304", ("0x300", CMD), TOOL, dump),
    ]);
    let came = section(&page, "IN");
    let detail = came.split("in detail").nth(1).unwrap();
    assert!(!detail.contains("10:01:00Z"), "{page}");
    assert!(detail.contains("10:02:00Z"), "{page}");
    // The first look has the program, and not its shell as well.
    assert!(head(&page).contains("1 of 1 different"), "{page}");
}

/// Installers unpack themselves to a new folder for every run.
#[test]
fn an_installer_in_a_folder_of_its_own_is_an_updater() {
    let folder = r"C:\Windows\Temp\{0E8FB44C-6AAB-4C11-B676-5E35E7C6DBC5}";
    let page = page(vec![
        process(
            "10:00:00",
            "bob",
            "0x111",
            &format!(r"{folder}\.be\VC_redist.x64.exe"),
            "x",
        ),
        process("10:01:00", "bob", "0x111", TOOL, "x"),
        process("10:02:00", "bob", "0x111", TOOL, "x"),
    ]);
    let first = head(&page);
    assert!(
        first.find("tool.exe 2x") < first.find("VC_redist"),
        "{page}"
    );
}
