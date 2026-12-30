use super::*;

/// An action of `WS01`, `n` minutes after 10.
fn action(kind: ActionKind, n: u32, edit: impl FnOnce(&mut Action)) -> Action {
    let time = time(&format!("{:02}:{:02}:00", 10 + n / 60, n % 60));
    let mut action = Action {
        id: format!("{kind}{n}"),
        host: "WS01".into(),
        time,
        kind,
        summary: String::new(),
        account: r"CORP\bob".into(),
        name: String::new(),
        run_as: String::new(),
        first_file: String::new(),
        first_written: String::new(),
        written: 0,
        boot: 1,
        image: String::new(),
        parent_image: r"C:\Windows\explorer.exe".into(),
        client_image: String::new(),
        command_line: String::new(),
        pid: None,
        parent: None,
        session: Some("s".into()),
        followed: false,
        logon: None,
        from_ip: None,
        account_sid: String::new(),
        link: Link::Exact,
        basis: "same logon ID".into(),
        recovered: false,
        collector: false,
        routine: None,
        origin: None,
        sources: Vec::new(),
    };
    edit(&mut action);
    action
}

fn ran(n: u32, image: &str, line: &str) -> Action {
    action(ActionKind::Process, n, |a| {
        a.image = image.into();
        a.command_line = line.into();
        a.summary = line.into();
    })
}

fn installed(n: u32, name: &str, command: &str) -> Action {
    action(ActionKind::Service, n, |a| {
        let end = command.find(".exe").unwrap() + 4;
        a.image = command[..end].into();
        a.name = name.into();
        a.command_line = command.into();
        a.summary = format!("service installed: {name}: {command}");
    })
}

fn task(n: u32, name: &str, command: &str) -> Action {
    action(ActionKind::Task, n, |a| {
        let exec = format!("<Exec><Command>{command}</Command></Exec>");
        a.command_line = format!("<Task><Date>{n}</Date><Actions>{exec}</Actions></Task>");
        a.name = name.into();
        a.summary = "whatever: it is not read".into();
        a.client_image = r"C:\Program Files\Agent\agent.exe".into();
    })
}

fn folded(actions: &[Action]) -> Vec<Fold> {
    let folds = fold(&actions.iter().collect::<Vec<_>>());
    let ids: Vec<&String> = folds.iter().flat_map(|f| &f.ids).collect();
    let once: HashSet<&&String> = ids.iter().collect();
    assert_eq!((ids.len(), once.len()), (actions.len(), actions.len()));
    assert!(folds.iter().all(|f| f.count == f.ids.len()));
    folds
}

fn counts(actions: &[Action]) -> Vec<usize> {
    folded(actions).iter().map(|f| f.count).collect()
}

const CMD: &str = r"C:\Windows\System32\cmd.exe";
const AGENT: &str = r"C:\Program Files\Agent\agent.exe";

/// Upkeep of Windows, for which a command line is not looked at first.
const UPKEEP: &str = r"C:\Windows\System32\upkeep.exe";

#[test]
fn what_repeats_is_one_line_and_every_other_kind_is_told() {
    let mut all: Vec<Action> = (0..200)
        .map(|n| ran(n, UPKEEP, &format!("dism /x:{n} {:08x}", n * 77_777)))
        .collect();
    all[120].command_line = "dism /all".into();
    all[121].command_line = String::new();
    all[122].parent_image = r"C:\Windows\System32\inetsrv\w3wp.exe".into();
    let folds = folded(&all);
    assert_eq!(folds.len(), 1);
    let fold = &folds[0];
    assert_eq!((fold.count, fold.unrecorded), (200, 1));
    assert_eq!((fold.first, fold.last), (all[0].time, all[199].time));
    let lines = &fold.command_lines;
    assert_eq!((lines.different, lines.forms_more()), (199, 0));
    // One text for each form, with the number of its members.
    assert_eq!(lines.shown[0], ("dism /all".to_owned(), 1));
    assert_eq!(lines.shown.last().unwrap().0, all[199].command_line);
    assert_eq!(fold.parents.different, 2);
    assert!(fold.parents.shown[0].0.ends_with("w3wp.exe"));
    assert_eq!(fold.name, UPKEEP);
}

/// Six odd lines hide the seventh, so the fold says that there are more.
#[test]
fn a_fold_counts_the_kinds_of_command_it_does_not_show() {
    let words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];
    let mut all: Vec<Action> = (0..30).map(|n| ran(n, UPKEEP, "dism /daily")).collect();
    all.extend(
        (30..)
            .zip(words)
            .map(|(n, word)| ran(n, UPKEEP, &format!("dism /{word}"))),
    );
    let folds = folded(&all);
    assert_eq!(folds.len(), 1);
    let lines = &folds[0].command_lines;
    assert_eq!(
        (lines.forms, lines.shown.len(), lines.forms_more()),
        (7, 5, 2)
    );
    // The latest first among equals.
    let shown: Vec<&str> = lines.shown.iter().map(|(line, _)| &**line).collect();
    let latest = ["/foxtrot", "/echo", "/delta", "/charlie", "/bravo"];
    assert_eq!(shown, latest.map(|word| format!("dism {word}")));
}

#[test]
fn a_command_of_a_tool_is_a_line_of_its_own() {
    let host = r"C:\Windows\System32\svchost.exe";
    let all = [
        ran(0, host, "x /a 17 0x1a2b 2026-02-22T10:00:01Z a3f9c012"),
        ran(1, host, "X /a 18 0x3c4d 2026-02-23T11:00:02Z b4f9c012"),
        ran(2, host, "x /b"),
        ran(3, host, ""),
    ];
    assert_eq!(counts(&all), [2, 1, 1]);
    assert_eq!(folded(&all)[0].command_lines.numbers_only, 1);
    // What is not a number of the work stays apart.
    for (a, b) in [
        (r"copy e.exe \\10.0.0.20\c$", r"copy e.exe \\10.0.0.21\c$"),
        ("ping 10.0.0.20", "ping 10.0.0.21"),
        ("ping 10.0.0.20:445", "ping 10.0.0.21:445"),
        ("ping fe80::1:2", "ping fe80::1:3"),
        ("x /node:10.0.0.20", "x /node:10.0.0.21"),
        ("x -h10.0.0.20", "x -h10.0.0.21"),
        ("x /node:fe80::1", "x /node:fe80::2"),
        ("x 1,10.0.0.20,2", "x 1,10.0.0.21,2"),
        ("run job1.bat", "run job2.bat"),
        (r"/tr:C:\x\1\a", r"/tr:C:\x\2\a"),
        (r#""C:\a b\u1" x"#, r#""C:\a b\u2" x"#),
        ("get http://a.test/1", "get http://a.test/2"),
        ("a.dll,#1", "a.dll,#2"),
        ("/etc/a/1", "/etc/a/2"),
        // Which class, which host and which account say what was done, too.
        (
            "rundll32.exe -sta {11111111-2222-3333-4444-555555555555}",
            "rundll32.exe -sta {99999999-2222-3333-4444-555555555555}",
        ),
        (
            "x /Processid:{ab8902b4-09ca-4bb6-b78d-a8f59079a8d5}",
            "x /Processid:{ab8902b4-09ca-4bb6-b78d-a8f59079a8d6}",
        ),
        ("mstsc /v:FS02", "mstsc /v:FS03"),
        ("mstsc /v:dc01", "mstsc /v:dc02"),
        ("winrs -r:WS-01 cmd", "winrs -r:WS-02 cmd"),
        ("ping PC-00012345", "ping PC-00012346"),
        ("ping srv1.internal", "ping srv2.internal"),
        ("ping 2k8dc1", "ping 2k8dc2"),
        ("ping 10.0.5.%i", "ping 10.0.6.%i"),
        ("x -hfe80::1", "x -hfe80::2"),
        ("x S-1-5-21-1-2-3-500", "x S-1-5-21-1-2-3-501"),
    ] {
        assert_eq!(counts(&[ran(0, host, a), ran(1, host, b)]), [1, 1], "{a}");
    }
    // But installers make up names under Temp, and only there.
    let of = |folder: &str, rest: &str| {
        [1, 2].map(|n| {
            let id = format!("{n}1111111-2222-3333-4444-555555555555");
            ran(n, CMD, &format!(r#"x "{folder}\{{{id}}}\a.exe" {rest}"#))
        })
    };
    assert_eq!(counts(&of(r"C:\Windows\Temp", "")), [2]);
    assert_eq!(counts(&of(r"%TEMP%\x", "/q")), [2]);
    assert_eq!(counts(&of(r"C:\Windows\Installer", "")), [1, 1]);
    let after = [1, 2].map(|n| {
        let id = format!("{n}1111111-2222-3333-4444-555555555555");
        ran(n, CMD, &format!(r"x C:\Temp\a.exe,{{{id}}}"))
    });
    assert_eq!(counts(&after), [1, 1]);
    let installs = [
        installed(0, "x", r"C:\Windows\System32\cmd.exe /c a"),
        installed(1, "x", r"C:\Windows\System32\cmd.exe /c b"),
    ];
    assert_eq!(counts(&installs), [1, 1]);
}

/// What a number is for is not known, and one can be all there is
/// to a change of the system.
#[test]
fn a_number_in_the_command_of_a_tool_is_no_detail() {
    let rdp = |n| format!(r#"reg add "HKLM\SYSTEM\Terminal Server" /v fDenyTSConnections /d {n}"#);
    let port = |n| format!("netsh interface portproxy add v4tov4 listenport={n}");
    for (program, a, b) in [
        ("reg", rdp(0), rdp(1)),
        ("netsh", port(8080), port(8443)),
        ("auditpol", "x 1".into(), "x 2".into()),
    ] {
        let image = format!(r"C:\Windows\System32\{program}.exe");
        let folds = folded(&[ran(0, &image, &a), ran(1, &image, &b)]);
        assert_eq!(folds.len(), 1);
        let lines = &folds[0].command_lines;
        assert_eq!((lines.forms, lines.numbers_only), (2, 0));
        assert_eq!(lines.shown, [(b, 1), (a, 1)]);
    }
    for image in [
        CMD,
        r"C:\Windows\System32\rundll32.exe",
        r"C:\Users\Public\copy.exe",
    ] {
        let all = [
            ran(0, image, "x 0 a"),
            ran(1, image, "x 1 a"),
            ran(2, image, "X  1 a"),
        ];
        assert_eq!(counts(&all), [1, 2], "{image}");
        assert_eq!(folded(&all)[1].command_lines.numbers_only, 0);
    }
    let installs = [5, 6].map(|n| installed(n, "x", &format!(r"C:\Windows\reg.exe add {n}")));
    assert_eq!(folded(&installs)[0].command_lines.forms, 2);
}

/// Of other programs a fold masks numbers, and says so.
#[test]
fn a_fold_says_that_commands_differ_in_numbers() {
    let mut all: Vec<Action> = (0..9).map(|n| ran(n, UPKEEP, &format!("x {n}"))).collect();
    all.push(ran(9, UPKEEP, "X   8"));
    let folds = folded(&all);
    let lines = &folds[0].command_lines;
    assert_eq!((folds.len(), lines.forms, lines.numbers_only), (1, 1, 8));
}

#[test]
fn a_fold_says_when_no_command_line_was_recorded() {
    let all: Vec<Action> = (0..3).map(|n| ran(n, CMD, "")).collect();
    let folds = folded(&all);
    assert_eq!((folds[0].count, folds[0].unrecorded), (3, 3));
    assert_eq!(folds[0].command_lines, Listed::default());
}

#[test]
fn what_differs_in_a_fact_is_never_one_line() {
    let edits: [fn(&mut Action); 13] = [
        |a| a.run_as = "S-1-5-18".into(),
        |a| a.host = "FS02".into(),
        |a| a.session = Some("t".into()),
        |a| a.session = None,
        |a| (a.session, a.logon) = (None, Some(LogonId(5))),
        |a| a.account = r"CORP\eve".into(),
        |a| a.image = r"C:\Users\Public\cmd.exe".into(),
        |a| a.link = Link::TimeOnly,
        |a| a.origin = Some("x".into()),
        |a| a.client_image = "x.exe".into(),
        |a| a.routine = Some("service logon"),
        |a| a.collector = true,
        |a| a.recovered = true,
    ];
    for (number, edit) in edits.into_iter().enumerate() {
        let mut other = ran(1, CMD, "cmd");
        edit(&mut other);
        assert_eq!(counts(&[ran(0, CMD, "cmd"), other]), [1, 1], "{number}");
    }
    assert_eq!(
        counts(&[ran(0, CMD, "a"), ran(1, &CMD.to_uppercase(), "a")]),
        [2]
    );
}

#[test]
fn a_boot_tells_actions_apart_only_by_a_logon_id_that_is_used_again() {
    let of = |logon: Option<u64>| {
        let mut all = [ran(0, CMD, "a"), ran(1, CMD, "a")];
        for (boot, a) in (1..).zip(&mut all) {
            (a.session, a.logon, a.boot) = (None, logon.map(LogonId), boot);
        }
        let boots: Vec<_> = folded(&all).iter().map(|f| (f.count, f.boot)).collect();
        boots
    };
    assert_eq!(of(Some(0x999)), [(1, Some(1)), (1, Some(2))]);
    for logon in [None, Some(0x3e7), Some(0x3e4), Some(0x3e5)] {
        assert_eq!(of(logon), [(2, None)], "{logon:?}");
    }
}

#[test]
fn the_first_installation_is_with_its_later_copies() {
    let first = installed(0, "upd", r"C:\Windows\upd.exe");
    let mut again = [
        installed(1, "upd", r"C:\Windows\upd.exe"),
        installed(2, "UPD", r"C:\Windows\upd.exe"),
        installed(3, "other", r"C:\Windows\upd.exe"),
    ];
    for a in &mut again {
        a.origin = Some(first.id.clone());
    }
    let all = [&[first], &again[..]].concat();
    let folds = folded(&all);
    assert_eq!(folds.iter().map(|f| f.count).collect::<Vec<_>>(), [3, 1]);
    assert_eq!(folds[0].origin.as_deref(), Some("service0"));
}

#[test]
fn a_changed_command_of_a_service_is_listed() {
    let mut all: Vec<Action> = (0..50)
        .map(|n| installed(n, "upd", r"C:\Windows\upd.exe -k a"))
        .collect();
    all[30] = installed(30, "upd", r"C:\Windows\upd.exe -k b: evil");
    let folds = folded(&all);
    assert_eq!(folds.len(), 1, "{folds:#?}");
    assert_eq!(
        folds[0].command_lines.shown[0],
        (r"C:\Windows\upd.exe -k b: evil".to_owned(), 1)
    );
    // The name has what the command has too.
    let named = installed(0, "a: b", "x.exe");
    assert_eq!(folded(&[named])[0].name, "a: b");
}

#[test]
fn tasks_of_one_program_are_one_line_with_their_names() {
    let mut all: Vec<Action> = (0..40)
        .map(|n| task(n, &format!(r"\Agent\job {n}"), &format!("{AGENT} {n}")))
        .collect();
    all[17] = task(17, r"\Updater", &format!("{AGENT} /shell"));
    // Made again, it names the first.
    all[39].origin = Some(all[3].id.clone());
    let folds = folded(&all);
    assert_eq!(folds.len(), 1, "{folds:#?}");
    assert_eq!((folds[0].names.different, &*folds[0].name), (40, ""));
    assert_eq!(folds[0].names.shown[0].0, r"\Updater");
    assert_eq!(folds[0].command_lines.shown[0].0, format!("{AGENT} /shell"));
    assert_eq!(folds[0].client_image, AGENT);
    // Without a known program that asked, a name is all there is.
    for a in &mut all {
        a.client_image.clear();
        a.origin = None;
    }
    assert_eq!(folded(&all).len(), 40);
}

#[test]
fn what_such_tasks_start_is_one_line() {
    let mut all: Vec<Action> = (0..10)
        .map(|n| task(n, &format!(r"\job{n}"), AGENT))
        .collect();
    for n in 0..10 {
        let mut started = ran(n + 20, CMD, "cmd /c x");
        started.origin = Some(all[n as usize].id.clone());
        all.push(started);
    }
    // One of a service is not theirs.
    let mut other = ran(40, CMD, "cmd /c x");
    other.origin = Some("service".into());
    all.push(other);
    let folds = folded(&all);
    assert_eq!(
        folds.iter().map(|f| f.count).collect::<Vec<_>>(),
        [10, 10, 1]
    );
    assert_eq!((&folds[1].origin, &*folds[1].client_image), (&None, AGENT));
}

#[test]
fn a_program_that_anyone_can_replace_is_a_line_of_its_own() {
    for (inside, other) in [
        (r"C:\Windows\a.exe", r"C:\Users\Public\a.exe"),
        (r"C:\Program Files\a.exe", r"C:\ProgramData\a.exe"),
        (r"C:\Windows\a.exe", r"C:\Windows\Temp\a.exe"),
        (r"C:\Windows\a.exe", r"\\10.0.0.9\s\a.exe"),
        (r"C:\Windows\a.exe", r"E:\Windows\a.exe"),
        (r"%windir%\a.exe", r"%PUBLIC%\a.exe"),
        (r"%ProgramFiles%\a.exe", r"%unknown%\a.exe"),
        (r"C:\Windows\a.exe", r"C:\Windows\System32\cmd.exe"),
        (r"C:\Windows\a.exe", "powershell.exe"),
    ] {
        let both = [installed(0, "x", inside), installed(1, "x", other)];
        assert_eq!(counts(&both), [1, 1], "{other}");
        let both = [task(0, "x", inside), task(1, "y", other)];
        assert_eq!(counts(&both), [1, 1], "{other}");
    }
    let both = [
        installed(0, "x", r"%SystemRoot%\a.exe"),
        installed(1, "x", r"C:\Windows\a.exe"),
    ];
    assert_eq!(counts(&both), [2]);
}

#[test]
fn scripts_accesses_and_runs_fold_only_when_alike() {
    let script = |n, text: &str| {
        action(ActionKind::Script, n, |a| {
            a.command_line = text.into();
            a.summary = format!("script: {}", text.chars().take(5).collect::<String>());
        })
    };
    assert_eq!(
        counts(&[
            script(0, "prompt"),
            script(1, "prompt"),
            script(2, "promp; iex $x")
        ]),
        [2, 1]
    );
    let share = |n, name: &str, file: &str, written: u32| {
        action(ActionKind::Share, n, |a| {
            a.name = name.into();
            a.written = written;
            a.first_file = "a.txt".into();
            *(if written > 0 {
                &mut a.first_written
            } else {
                &mut a.first_file
            }) = file.into();
        })
    };
    let folds = folded(&[
        share(0, r"\\*\C$", "a.txt", 0),
        share(1, r"\\*\C$", "b.txt", 0),
        share(2, r"\\*\C$", "e.exe", 1),
        share(3, r"\\*\D$", "a.txt", 0),
    ]);
    let counts: Vec<_> = folds.iter().map(|f| f.count).collect();
    assert_eq!(counts, [2, 1, 1]);
    assert_eq!(
        (&*folds[0].name, folds[0].command_lines.different),
        (r"\\*\C$", 2)
    );
    assert_eq!(folds[1].command_lines.shown[0].0, "e.exe");

    let run = |n, file: &str| {
        action(ActionKind::PrefetchRun, n, |a| {
            a.image = "A.EXE".into();
            a.sources = vec![SourceRef {
                host: "WS01".into(),
                file: file.into(),
                channel: None,
                event_id: None,
                record_id: None,
                time: None,
            }];
        })
    };
    // Another folder has another number.
    let runs = [
        run(0, r"/c/A.EXE-1.pf"),
        run(1, "/c/A.EXE-1.pf"),
        run(2, "/c/A.EXE-2.pf"),
    ];
    assert_eq!(folded(&runs).len(), 2);
}

#[test]
fn a_task_shows_whom_it_runs_as_and_the_class_it_loads() {
    let made = |n: u32, name: &str, xml: &str| {
        let clock = format!("10:00:{n:02}");
        let fields = [
            ("SubjectUserName", "bob"),
            ("SubjectLogonId", "0x111"),
            ("TaskName", name),
            ("TaskContent", xml),
            ("ClientProcessId", "0x100"),
        ];
        at("Security", 4698, &clock, &fields)
    };
    let class = |guid: &str| {
        format!(
            "<Task><Actions><ComHandler><ClassId>{{{guid}}}</ClassId><Data>d</Data></ComHandler>\
             </Actions></Task>"
        )
    };
    let runs = |user: &str| {
        format!(
            r"<Task><Triggers><LogonTrigger><UserId>eve</UserId></LogonTrigger></Triggers>
            <Principals><Principal><UserId>{user}</UserId></Principal></Principals>
            <Actions><Exec><Command>C:\Windows\a.exe</Command></Exec></Actions></Task>"
        )
    };
    let client = process("09:59:30", "bob", "0x111", AGENT, "x");
    let mut events = vec![logon("09:59:00", "bob", "0x111", "10.0.0.7"), client];
    for n in 0..5 {
        let own = class("11111111-1111-1111-1111-111111111111");
        events.push(made(n, &format!(r"\job {n}"), &own));
        events.push(made(n + 10, r"\same", &runs("bob")));
    }
    events.push(made(
        6,
        r"\job 6",
        &class("deadbeef-1111-1111-1111-111111111111"),
    ));
    events.push(made(20, r"\same", &runs("S-1-5-18")));
    let trace = report(vec![ws(events)], &on("WS01"));
    let folds = folded(&trace.actions);
    let tasks = folds.iter().filter(|f| f.kind == ActionKind::Task);
    let tasks: Vec<_> = tasks
        .map(|f| (f.count, &*f.run_as, &*f.command_lines.shown[0].0))
        .collect();
    assert_eq!(
        tasks,
        [
            (
                5,
                "",
                "COM handler {11111111-1111-1111-1111-111111111111} d"
            ),
            (
                1,
                "",
                "COM handler {deadbeef-1111-1111-1111-111111111111} d"
            ),
            (5, "bob", r"C:\Windows\a.exe"),
            (1, "S-1-5-18", r"C:\Windows\a.exe"),
        ]
    );
    let summaries = trace.actions.iter().map(|a| &a.summary);
    let of_class = summaries.filter(|text| text.contains("COM handler {deadbeef"));
    assert_eq!(of_class.count(), 1);
}

#[test]
fn an_action_has_its_name() {
    let service = at(
        "System",
        7045,
        "10:00:00",
        &[
            ("ServiceName", "Up: dater"),
            ("ImagePath", r#""C:\Program Files\a: b\u.exe" -k x"#),
        ],
    );
    let xml = "<Exec><Command>a</Command></Exec>";
    let task = [("TaskName", r"\A: b\B"), ("TaskContent", xml)];
    let access = |clock, id, more: &[Field]| {
        let share = [("ShareName", r"\\*\C$"), ("SubjectLogonId", "0x5")];
        at("Security", id, clock, &[&share[..], more].concat())
    };
    let run = process("10:03:00", "bob", "0x5", r"C:\x\a.exe", "other.exe 1");
    let trace = report(
        vec![ws(vec![
            service,
            at("Security", 4698, "10:01:00", &task),
            access("10:02:00", 5145, &[("RelativeTargetName", "r.txt")]),
            access(
                "10:02:01",
                5145,
                &[("RelativeTargetName", "e.exe"), ("AccessMask", "0x2")],
            ),
            run,
        ])],
        &on("WS01"),
    );
    let names: Vec<&str> = trace.actions.iter().map(|a| &*a.name).collect();
    assert_eq!(names, ["Up: dater", r"\A: b\B", r"\\*\C$", "a.exe"]);
    let share = &trace.actions[2];
    assert_eq!(
        (&*share.first_file, &*share.first_written, share.written),
        ("r.txt", "e.exe", 1)
    );
}

/// A command of one's choice must not cost more than its length.
#[test]
fn long_lines_are_compared_in_time() {
    let start = std::time::Instant::now();
    let long = [
        "a".repeat(1 << 20),
        "a1".repeat(1 << 19),
        "-".repeat(1 << 20),
    ];
    let all: Vec<Action> = (0..9)
        .map(|n| ran(n, CMD, &format!("{}{n}", long[n as usize % 3])))
        .collect();
    assert_eq!(folded(&all).len(), 9);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn an_account_is_one_however_its_case_is_written() {
    let mut other = ran(2, r"C:\a.exe", "a");
    other.account = r"corp\BOB".into();
    let folds = folded(&[ran(1, r"C:\a.exe", "a"), other]);
    assert_eq!(folds.len(), 1);
    assert_eq!((folds[0].count, &*folds[0].account), (2, r"CORP\bob"));
}
