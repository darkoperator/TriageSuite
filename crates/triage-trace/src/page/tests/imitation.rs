//! A familiar name is no proof: what is only counted, or folded with others,
//! is Windows' own or an updater's by its folder and its name.

use super::*;
use crate::Host;

const WRONG: &str = "(a Windows name in the wrong folder)";

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn head(page: &str) -> String {
    words(page.split("\nIN ").next().unwrap())
}

/// What the head says of one thing: from its label to the next one.
#[track_caller]
fn fact(page: &str, label: &str) -> String {
    let mut lines = page.lines().skip_while(|line| !line.contains(label));
    let first = lines.next().unwrap_or_else(|| panic!("no {label}: {page}"));
    let rest = lines.take_while(|line| line.starts_with("      "));
    words(
        &std::iter::once(first)
            .chain(rest)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn local(page: &str) -> String {
    words(&section(page, "LOCAL"))
}

/// `images`, each with how often it ran, in the logon `0x222` of the host.
fn ran(images: &[(&str, usize)]) -> Vec<RawEvent> {
    let all = images
        .iter()
        .flat_map(|&(image, times)| (0..times).map(move |_| image));
    let events = all.enumerate().map(|(at, image)| {
        let clock = format!("{:02}:{:02}:{:02}", 10 + at / 3600, at / 60 % 60, at % 60);
        process(&clock, "bob", "0x222", image, "x")
    });
    events.collect()
}

fn prefetched(names: &[(&str, usize)]) -> Host {
    let mut host = ws(vec![]);
    for &(name, times) in names {
        for n in 0..times {
            host.prefetch.push(crate::PrefetchRun {
                exe: name.into(),
                time: time(&format!("03:{:02}:{:02}", n / 60, n % 60)),
                file: format!("{name}-{n}.pf").into(),
            });
        }
    }
    host
}

fn shown(host: Host) -> String {
    render(&report(vec![host], &on("WS01")), &wide(false))
}

/// Programs of Windows, none of them a tool.
const OWN: [&str; 60] = [
    "ALG.EXE",
    "APPIDTEL.EXE",
    "ARP.EXE",
    "ATBROKER.EXE",
    "ATTRIB.EXE",
    "AUTOCHK.EXE",
    "AUTOFMT.EXE",
    "BROWSER_BROKER.EXE",
    "CALC.EXE",
    "CHARMAP.EXE",
    "CHKDSK.EXE",
    "CHKNTFS.EXE",
    "CHOICE.EXE",
    "CIPHER.EXE",
    "CLEANMGR.EXE",
    "CLIP.EXE",
    "COLORCPL.EXE",
    "COMPACT.EXE",
    "CONHOST.EXE",
    "CONTROL.EXE",
    "CONVERT.EXE",
    "CTFMON.EXE",
    "DEFRAG.EXE",
    "DIALER.EXE",
    "DISKPART.EXE",
    "DLLHOST.EXE",
    "DOSKEY.EXE",
    "DRIVERQUERY.EXE",
    "DWM.EXE",
    "DXDIAG.EXE",
    "EVENTVWR.EXE",
    "EXPAND.EXE",
    "EXPLORER.EXE",
    "FC.EXE",
    "FIND.EXE",
    "FINDSTR.EXE",
    "FODHELPER.EXE",
    "FONDUE.EXE",
    "FONTVIEW.EXE",
    "GETMAC.EXE",
    "GPUPDATE.EXE",
    "HOSTNAME.EXE",
    "IPCONFIG.EXE",
    "LABEL.EXE",
    "LODCTR.EXE",
    "LOGONUI.EXE",
    "LSASS.EXE",
    "MAGNIFY.EXE",
    "MMC.EXE",
    "MSCONFIG.EXE",
    "MSIEXEC.EXE",
    "NBTSTAT.EXE",
    "NETSTAT.EXE",
    "NOTEPAD.EXE",
    "NSLOOKUP.EXE",
    "OPENFILES.EXE",
    "PING.EXE",
    "PRINT.EXE",
    "SIHOST.EXE",
    "TASKHOSTW.EXE",
];

/// Finding C1.
#[test]
fn prefetch_names_tools_and_unknown_programs_before_those_of_windows() {
    let mut names: Vec<(&str, usize)> = OWN.map(|name| (name, 1)).to_vec();
    names.push(("AM_DELTA_PATCH_1.415.1.0.EXE", 1));
    names.extend([("KEEPASS.EXE", 7), ("CERTUTIL.EXE", 8), ("ICACLS.EXE", 3)]);
    let page = shown(prefetched(&names));
    let first = fact(&page, "known only from Prefetch");
    let list = local(&page);
    let list = list.split("known only from Prefetch").nth(1).unwrap();
    for text in [&*first, list] {
        let at = |name: &str| text.find(name).unwrap_or_else(|| panic!("{name}: {page}"));
        assert!(at("ICACLS.EXE 3x") < at("CERTUTIL.EXE 8x"), "{page}");
        assert!(at("CERTUTIL.EXE 8x") < at("KEEPASS.EXE 7x"), "{page}");
    }
    assert!(!first.contains("ALG.EXE"), "{page}");
    assert!(list.find("KEEPASS") < list.find("ALG.EXE"), "{page}");
    // Of the 64, 40 have their time. The rest are Windows' own, and an updater.
    assert!(list.contains("+23 programs of Windows, 23 runs"), "{page}");
    assert!(list.contains("+1 updater, 1 run"), "{page}");
}

/// Finding C1: whatever the limit, no tool and no unknown name is a number.
#[test]
fn prefetch_names_every_unknown_program_beyond_the_limit() {
    let odd: Vec<String> = (0..70)
        .map(|n| {
            format!(
                "{}ODD.EXE",
                char::from(b'A' + n % 26)
                    .to_string()
                    .repeat(1 + usize::from(n / 26))
            )
        })
        .collect();
    let mut names: Vec<(&str, usize)> = odd.iter().map(|name| (&**name, 2)).collect();
    names.push(("RCLONE.EXE", 90));
    names.push(("ALG.EXE", 1));
    let page = shown(prefetched(&names));
    let list = local(&page);
    let list = list.split("known only from Prefetch").nth(1).unwrap();
    for name in &odd {
        assert!(list.contains(&format!(" {name} 2x")), "{name}\n{page}");
    }
    assert!(list.contains("RCLONE.EXE 90x"), "{page}");
    assert!(list.contains("+1 program of Windows, 1 run"), "{page}");
    assert!(!list.contains("ALG.EXE"), "{page}");
    // The head says where the rest is.
    let first = fact(&page, "known only from Prefetch");
    assert!(first.contains("more, named in LOCAL"), "{page}");
}

/// Finding N1.
#[test]
fn an_updater_is_one_only_in_its_own_folder() {
    let real = r"C:\Users\bob\AppData\Local\Microsoft\Teams\Update.exe";
    for planted in [
        r"C:\Users\Public\AppData\Local\Microsoft\Teams\Update.exe",
        r"C:\Users\bob\AppData\Roaming\Microsoft\MicrosoftEdgeUpdate.exe",
        r"C:\ProgramData\Google\GoogleUpdater\1.0\updater.exe",
        r"C:\Users\Public\Google\GoogleUpdate.exe",
        r"C:\Users\Public\OneDrive\OneDriveSetup.exe",
        r"C:\Users\bob\Temp\0e8fb44c-6aab-4c11-b676-5e35e7c6dbc5\DismHost.exe",
        r"C:\Windows\Temp\#\DismHost.exe",
        r"C:\Windows\Temp\{0e8fb44c-6aab-4c11-b676-5e35e7c6dbc5}\.be\VC_redist_evil.exe",
        r"C:\Users\Public\Package Cache\{0e8fb44c-6aab-4c11-b676-5e35e7c6dbc5}\VC_redist.x64.exe",
    ] {
        // As often as many others, and so before the real ones alone.
        let page = page(ran(&[(real, 1), (planted, 3)]));
        let list = fact(&page, "programs from elsewhere").replace(&format!(" {WRONG}"), "");
        assert!(list.contains(&format!("{planted} 3x")), "{page}");
        let at = |text: &str| list.find(text).unwrap_or_else(|| panic!("{text}: {page}"));
        assert!(at(planted) < at(&format!("{real} 1x")), "{page}");
    }
}

/// Finding N1.
#[test]
fn updaters_of_two_users_or_roots_are_apart() {
    let teams = |user: &str| format!(r"C:\Users\{user}\AppData\Local\Microsoft\Teams\Update.exe");
    let guid = "0E8FB44C-6AAB-4C11-B676-5E35E7C6DBC5";
    let own = [
        teams("bob"),
        teams("eve"),
        format!(r"C:\Windows\Temp\{guid}\DismHost.exe"),
        format!(r"C:\Users\bob\AppData\Local\Temp\{guid}\DismHost.exe"),
        format!(r"C:\Users\eve\AppData\Local\Temp\{guid}\DismHost.exe"),
        format!(r"D:\Users\eve\AppData\Local\Temp\{guid}\DismHost.exe"),
    ];
    let images: Vec<(&str, usize)> = own.iter().map(|image| (&**image, 1)).collect();
    let page = page(ran(&images));
    let list = fact(&page, "programs from elsewhere");
    for image in &own {
        assert!(list.contains(&format!("{image} 1x")), "{image}\n{page}");
    }
    // One of them again, in another folder of the same place, is.
    let other = r"C:\Windows\Temp\14d8eace-a796-4ed8-941f-d86db8dfde39\DismHost.exe";
    let page = super::page(ran(&[(&own[2], 1), (other, 1)]));
    let list = fact(&page, "programs from elsewhere");
    assert!(
        list.contains("DismHost.exe 2x (2 versions or folders)"),
        "{page}"
    );
}

const UPDATER: &str = r"C:\Program Files (x86)\Google\GoogleUpdater\1.2\updater.exe";

/// Finding N1.
#[test]
fn a_service_is_an_updaters_only_by_its_name_too() {
    let mut events: Vec<RawEvent> = (1..5)
        .map(|n| {
            let name = format!(
                "GoogleUpdater Service 12{n}.0.64{n}.0 (GoogleUpdaterService12{n}.0.64{n}.0)"
            );
            service(&format!("10:0{n}:00"), "0x3e7", &name, UPDATER)
        })
        .collect();
    events.push(service("11:00:00", "0x3e7", "qodd", UPDATER));
    events.push(service("11:01:00", "0x3e7", "GoogleUpdaterevil", UPDATER));
    let elsewhere = r"C:\ProgramData\Google\GoogleUpdater\1.0\updater.exe";
    let name = "GoogleUpdater Service 199.0.1.0";
    events.push(service("11:02:00", "0x3e7", name, elsewhere));
    let first = fact(&page(events), "created");
    assert!(
        first.contains(&format!("service {name}: {elsewhere}")),
        "{first}"
    );
    assert!(first.contains("qodd"), "{first}");
    assert!(first.contains("GoogleUpdaterevil"), "{first}");
    assert!(first.contains("(+3 more names of this updater)"), "{first}");
}

/// Finding N2.
#[test]
fn a_name_of_windows_in_the_wrong_folder_is_said() {
    for image in [
        r"C:\Windows\svchost.exe",
        r"C:\Windows\lsass.exe",
        r"C:\Windows\Fonts\svchost.exe",
        r"C:\Windows\System32\explorer.exe",
        r"C:\Windows\System32\wbem\services.exe",
        r"C:\Program Files\Common Files\svchost.exe",
        r"C:\Users\Public\svchost.exe",
        r"C:\Windows\regsvr32.exe",
    ] {
        let events = ran(&[(image, 2), (r"C:\Windows\System32\alg.exe", 1)]);
        let page = page(events);
        let list = fact(&page, "programs from elsewhere");
        assert!(list.contains(&format!("{image} {WRONG} 2x")), "{page}");
        let local = local(&page);
        let detail = local.split("in detail").nth(1).unwrap();
        assert!(
            detail.contains("a Windows name in the wrong folder"),
            "{page}"
        );
    }
}

#[test]
fn windows_own_programs_are_in_their_folders() {
    for image in [
        r"C:\Windows\explorer.exe",
        r"C:\Windows\regedit.exe",
        r"C:\Windows\SysWOW64\explorer.exe",
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\System32\SgrmBroker.exe",
        r"C:\Windows\System32\wbem\WmiPrvSE.exe",
        r"C:\Windows\System32\SecurityHealth\10.0.29429.1000-0\SecurityHealthHost.exe",
        r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.19041.5425_none_7e0bb22e7c8f7e0e\TiWorker.exe",
        r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\144.0.3719.115\msedgewebview2.exe",
        r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\MpCmdRun.exe",
        r"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2_x64__8wekyb3d8bbwe\Notepad\Notepad.exe",
        r"C:\Program Files\Git\usr\bin\sort.exe",
    ] {
        let page = page(ran(&[(image, 1)]));
        assert!(!page.contains("wrong folder"), "{page}");
        assert!(!page.contains("programs from elsewhere"), "{page}");
        assert!(!page.contains("not known to be a part"), "{page}");
    }
}

/// Finding N2.
#[test]
fn a_service_or_task_in_the_root_of_windows_is_ordinary_for_few() {
    let task = |command: &str| {
        let content =
            format!("<Task><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>");
        let fields = [
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x222"),
            ("TaskName", r"\qtask"),
            ("TaskContent", &*content),
        ];
        at("Security", 4698, "10:00:00", &fields)
    };
    for name in ["svchost.exe", "lsass.exe"] {
        let command = format!(r"C:\Windows\{name}");
        for event in [
            task(&command),
            service("10:00:00", "0x3e7", "qsvc", &command),
        ] {
            let first = fact(&page(vec![event]), "created");
            assert!(first.contains(&format!("{command} {WRONG}")), "{first}");
        }
    }
    let ordinary = page(vec![task(r"C:\Windows\explorer.exe")]);
    assert!(!ordinary.contains("to look at first"), "{ordinary}");
}

/// Finding N3.
#[test]
fn a_service_of_the_collectors_user_is_one_that_windows_has() {
    let events = |name: &str, command: &str| {
        vec![
            with(
                logon("10:00:00", "bob", "0x111", "-"),
                &[("LogonType", "2")],
            ),
            process("10:00:30", "bob", "0x111", TOOL, "tool.exe"),
            service("10:00:10", "0x3e7", name, command),
        ]
    };
    let of = |name: &str, command: &str| {
        let mut trace = report(vec![ws(events(name, command))], &on("WS01"));
        let kit = trace.actions.iter_mut().find(|a| a.image == TOOL);
        kit.unwrap().collector = true;
        fact(&render(&trace, &wide(false)), "created")
    };
    let user = "for the user that the collector ran as";
    for (name, command) in [
        (
            "cbdhsvc_1a2b3",
            r"C:\Windows\system32\svchost.exe -k ClipboardSvcGroup -p",
        ),
        (
            "CredentialEnrollmentManagerUserSvc_1a2b3",
            r"C:\Windows\system32\CredentialEnrollmentManager.exe",
        ),
    ] {
        assert!(of(name, command).contains(user), "{name}");
    }
    for (name, command) in [
        ("qshell_1a2b3", r"C:\Windows\System32\cmd.exe /c x"),
        ("cbdhsvc_1a2b3", r"C:\Windows\System32\cmd.exe /c x"),
        ("cbdhsvc_1a2b3", r"C:\Windows\System32\reg.exe add x"),
        ("cbdhsvc_1a2b3", r"C:\Windows\System32\alg.exe"),
        ("cbdhsvc_1a2b3", r"C:\Windows\svchost.exe -k x"),
        ("qevil_1a2b3", r"C:\Windows\System32\svchost.exe -k x"),
    ] {
        let first = of(name, command);
        assert!(!first.contains(user), "{name} {command}\n{first}");
        assert!(first.contains(name), "{first}");
    }
}

/// Finding N4.
#[test]
fn one_of_each_pattern_is_read_before_a_second_of_any() {
    let mut lines: Vec<String> = Vec::new();
    // Alone in what they are for, and early.
    lines.extend((0..6).map(|n| format!("wevtutil cl Log{}", "g".repeat(n))));
    lines.extend((0..6).map(|n| format!("vssadmin delete shadows /for={}", "x".repeat(n))));
    let apart = [
        r"rundll32 comsvcs.dll, MiniDump 7 x full",
        r"reg save HKLM\SAM x",
        r"reg save HKLM\SECURITY x",
        r"reg save HKLM\SYSTEM x",
        "ntdsutil ifm",
        "lsadump::sam",
        "lsadump::secrets",
    ];
    lines.extend(apart.map(str::to_owned));
    let events = lines.iter().enumerate().map(|(at, line)| {
        let clock = format!("10:{at:02}:00");
        process(&clock, "bob", "0x222", TOOL, line)
    });
    let page = page(events.collect());
    let first = head(&page);
    assert!(
        first.contains("10 of 19 different ones that match"),
        "{page}"
    );
    for line in &apart {
        assert!(first.contains(line), "{line}\n{page}");
    }
}

/// Finding N4.
#[test]
fn commands_that_are_not_read_first_are_marked_in_the_details() {
    let mut events: Vec<RawEvent> = (0..11)
        .map(|n| {
            let line = format!("mimikatz.exe sekurlsa::x{}", "y".repeat(n));
            process(&format!("10:{n:02}:00"), "bob", "0x222", TOOL, &line)
        })
        .collect();
    let page = page(events.clone());
    let first = head(&page);
    assert!(first.contains("10 of 11 different"), "{page}");
    assert!(first.contains("[to read]"), "{page}");
    assert!(first.contains("actions.csv"), "{page}");
    assert!(first.contains(r#""sekurlsa::""#), "{page}");
    let local = local(&page);
    let detail = local.split("in detail").nth(1).unwrap();
    assert_eq!(detail.matches("[to read]").count(), 1, "{page}");
    assert!(line(&page, "yyyyyyyyyy").contains("[to read]"), "{page}");
    // Nothing is cut, nothing is marked.
    events.pop();
    assert!(!super::page(events).contains("[to read]"));
}

#[test]
fn a_program_that_changes_the_system_is_a_tool() {
    for name in ["reg", "netsh", "icacls", "klist", "wevtutil", "takeown"] {
        let image = format!(r"C:\Windows\System32\{name}.exe");
        let line = format!("{name} harmless");
        let events = vec![
            process(
                "10:00:00",
                "bob",
                "0x222",
                r"C:\Windows\System32\alg.exe",
                "x",
            ),
            process("10:01:00", "bob", "0x222", &image, &line),
        ];
        let page = page(events);
        let tools = fact(&page, "shells and tools");
        assert!(tools.contains(&format!("{name}.exe 1x")), "{page}");
        assert!(
            local(&page).contains(&format!("{name}.exe harmless")),
            "{page}"
        );
        assert!(page.contains("not listed: 1 process "), "{page}");
        assert!(!page.contains("commands to read first"), "{page}");
    }
}

#[test]
fn unknown_names_in_the_folders_of_windows_are_counted_apart() {
    let mut images: Vec<(String, usize)> = (0..12)
        .map(|n| {
            (
                format!(r"C:\Windows\System32\q{}.exe", "o".repeat(n + 1)),
                12 - n,
            )
        })
        .collect();
    images.push((r"C:\Windows\System32\alg.exe".into(), 3));
    images.push((r"C:\Program Files\Files\files.exe".into(), 2));
    images.push((TOOL.into(), 1));
    let images: Vec<(&str, usize)> = images.iter().map(|(i, n)| (&**i, *n)).collect();
    let page = page(ran(&images));
    let local = local(&page);
    assert!(
        local.contains("not listed: 5 processes of programs"),
        "{page}"
    );
    assert!(
        local.contains("78 processes of programs in \\Windows and not known"),
        "{page}"
    );
    assert!(local.contains("no verdict"), "{page}");
    // The rarest ten.
    for n in 0..12 {
        let name = format!("q{}.exe {}x", "o".repeat(n + 1), 12 - n);
        assert_eq!(local.contains(&name), n >= 2, "{name}\n{page}");
    }
    assert!(local.contains("+2 more"), "{page}");
}

/// Also in logons where nothing else ran.
#[test]
fn unknown_names_are_told_of_logons_that_are_only_counted() {
    let mut events = ran(&[(TOOL, 1)]);
    let other = |clock: &str, image: &str| process(clock, "eve", "0x333", image, "x");
    events.push(other("12:00:00", r"C:\Windows\System32\qdeep.exe"));
    events.push(other("12:01:00", r"C:\Windows\System32\alg.exe"));
    let trace = report(vec![ws(events)], &on("WS01"));
    let page = render(&trace, &wide(false));
    assert!(
        local(&page).contains(r"C:\Windows\System32\qdeep.exe 1x"),
        "{page}"
    );
}
