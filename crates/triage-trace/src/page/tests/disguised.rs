//! Findings of round 3: paths that look like those of Windows, and are not.

use super::*;

const LSASS: &str = r"C:\Windows\System32\lsass.exe";

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn head(page: &str) -> String {
    words(page.split("\nIN ").next().unwrap())
}

/// What ran in a logon from elsewhere, one a minute, after 3 of Windows' own.
fn by_bob(images: &[&str]) -> Vec<RawEvent> {
    let mut events = vec![logon("10:00:00", "bob", "0x111", "10.0.0.7")];
    for (n, image) in [LSASS; 3].iter().chain(images).enumerate() {
        let clock = format!("10:{:02}:00", n + 1);
        events.push(process(&clock, "bob", "0x111", image, "x"));
    }
    events
}

/// What ran as SYSTEM, in a logon that is routine.
fn by_system(images: &[&str]) -> Trace {
    let system = [
        ("TargetUserSid", "S-1-5-18"),
        ("TargetDomainName", "NT AUTHORITY"),
        ("LogonType", "5"),
    ];
    let mut events = vec![with(logon("09:00:00", "SYSTEM", "0x3e7", "-"), &system)];
    for (n, image) in [LSASS; 3].iter().chain(images).enumerate() {
        let clock = format!("10:{:02}:00", n + 1);
        let e = process(&clock, "WS01$", "0x3e7", image, "x");
        events.push(with(
            e,
            &[("ParentProcessName", r"C:\Windows\System32\services.exe")],
        ));
    }
    report(vec![ws(events)], &on("WS01"))
}

const BLANK: &str =
    "(a folder or name that ends in a blank or a dot, so not the one it looks like)";
const ENDING: &str = "(ends in a blank or dot; Windows may run the one without it)";
const STREAM: &str = "(a stream of a file, and not that file)";
const DRIVE: &str = "(not on the drive that Windows runs from)";

/// Each of the four forms, with what is said of it.
const FORMS: [(&str, &str); 11] = [
    (r"C:\Windows \System32\svchost.exe", BLANK),
    (r"C:\Windows\System32 \svchost.exe", BLANK),
    (r"C:\Windows.\System32\svchost.exe", BLANK),
    (r"C:\Windows \explorer.exe", BLANK),
    (r"C:\Program Files \App\app.exe", BLANK),
    (r"C:\Windows\System32\svchost.exe ", BLANK),
    (r"C:\Windows\System32\svchost.exe.", BLANK),
    (r"D:\Windows\System32\svchost.exe", DRIVE),
    (r"E:\Windows\explorer.exe", DRIVE),
    (r"C:\Windows\System32\svchost.exe:q.exe", STREAM),
    (r"C:\Program Files\App\app.exe:q.exe", STREAM),
];

/// Finding N2.
#[test]
fn a_disguised_path_is_named_and_said_to_be_one() {
    for (image, said) in FORMS {
        let page = page(by_bob(&[image]));
        let first = head(&page);
        let list = first.split("programs from elsewhere").nth(1);
        let list = list.unwrap_or_else(|| panic!("{image}: {page}"));
        assert!(
            list.contains(&words(&format!("{image} {said} 1x"))),
            "{page}"
        );
        let came = words(&section(&page, "IN"));
        assert!(came.contains(&words(&format!("{image} {said}"))), "{page}");
    }
}

/// Finding N2: Windows' own work is hidden, and none of these is.
#[test]
fn a_disguised_path_makes_nothing_routine() {
    let own = by_system(&[r"C:\Windows\System32\wbem\wmiprvse.exe"]);
    assert!(own.actions.iter().all(|a| a.routine.is_some()), "{own:?}");
    for (image, said) in FORMS {
        let trace = by_system(&[image]);
        let ran = trace.actions.iter().find(|a| a.image == image).unwrap();
        assert_eq!(ran.routine, None, "{image}");
        let first = head(&render(&trace, &wide(false)));
        assert!(
            first.contains(&words(&format!("{image} {said} 1x"))),
            "{first}"
        );
    }
}

/// Finding N2: a service that is planted under such a path, too.
#[test]
fn a_service_with_a_disguised_path_is_looked_at_first() {
    for (image, _) in FORMS {
        let mut events = by_bob(&[]);
        events.push(service("11:00:00", "0x111", "upd", &format!("\"{image}\"")));
        let first = head(&page(events));
        let said = first.split("to look at first").nth(1);
        assert!(said.is_some_and(|said| said.contains(image)), "{first}");
    }
}

/// Windows drops a blank or a dot at the end of what a
/// service or a task is to run, and neither of a folder's name.
#[test]
fn an_ending_blank_of_a_service_or_a_task_is_told_as_what_it_is() {
    const OWN: &str = r"C:\Windows\System32\svchost.exe";
    let folder = r"C:\Windows \System32\svchost.exe";
    for (path, said) in [
        (format!("{OWN} "), ENDING),
        (format!("{OWN}."), ENDING),
        (folder.to_owned(), BLANK),
    ] {
        let task =
            format!("<Task><Actions><Exec><Command>{path}</Command></Exec></Actions></Task>");
        let fields = [
            ("SubjectUserName", "bob"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x111"),
            ("TaskName", r"\q"),
            ("TaskContent", &*task),
        ];
        for e in [
            service("11:00:00", "0x111", "upd", &format!("\"{path}\"")),
            at("Security", 4698, "11:00:00", &fields),
        ] {
            let mut events = by_bob(&[]);
            events.push(e);
            let page = words(&page(events));
            assert!(page.contains(said), "{path:?}: {page}");
            let other = if said == BLANK { ENDING } else { BLANK };
            assert!(!page.contains(other), "{path:?}: {page}");
        }
    }
}

/// Finding M3.
#[test]
fn installed_programs_are_named_however_the_path_is_written() {
    let images = [
        r"C:\Program Files\Q\q.exe",
        r"\\?\C:\Program Files\Q\q.exe",
        r"\??\C:\Program Files\Q\q.exe",
        "C:/Program Files/Q/q.exe",
        r"C:\Program Files/Q\q.exe",
    ];
    for image in images {
        let local = words(&section(&page(by_bob(&[image])), "LOCAL"));
        assert!(
            local.contains(r"verdict: Q\q.exe 1x (actions"),
            "{image}: {local}"
        );
    }
    let local = words(&section(&page(by_bob(&images)), "LOCAL"));
    assert!(local.contains(r"verdict: Q\q.exe 5x (actions"), "{local}");
}

/// Finding N2: the drive is the one that most of Windows ran from, and is said
/// when it is not the usual one.
#[test]
fn windows_on_another_drive_is_windows_when_it_runs_from_there() {
    let on_d = |image: &str| image.replace("C:", "D:");
    let own = on_d(LSASS);
    let page = page(vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        process("10:01:00", "bob", "0x111", &own, "x"),
        process(
            "10:02:00",
            "bob",
            "0x111",
            r"%SystemRoot%\explorer.exe",
            "x",
        ),
    ]);
    let first = head(&page);
    assert!(!first.contains("programs from elsewhere"), "{page}");
    assert!(
        first.contains("Windows is taken to run from drive D:"),
        "{page}"
    );
    assert!(!head(&super::page(by_bob(&[]))).contains("is taken to run"));
    // Without a program of Windows there is no telling.
    let page = super::page(vec![service("11:00:00", "", "upd", &own)]);
    let said = "the drive that Windows runs from is not known";
    assert!(head(&page).contains(said), "{page}");
}

/// Finding B3.
#[test]
fn a_service_directly_in_the_windows_folder_is_looked_at_first() {
    let page = page(vec![service(
        "11:00:00",
        "",
        "upd",
        r"C:\Windows\explorer.exe",
    )]);
    let first = head(&page);
    let said = first.split("to look at first").nth(1);
    assert!(said.is_some_and(|said| said.contains("upd")), "{page}");
}

/// Finding B4.
#[test]
fn what_the_patterns_can_miss_is_said() {
    let mut events = by_bob(&[]);
    for n in 0..12 {
        let line = format!("mimikatz.exe sekurlsa::x{n}");
        let clock = format!("11:{n:02}:00");
        events.push(process(&clock, "bob", "0x111", TOOL, &line));
    }
    let first = head(&page(events));
    let said = "a command written with ^, ` or quotes inside a word can be missed";
    assert!(first.contains(said), "{first}");
}

/// Tools of finding round 3.
#[test]
fn esentutl_and_tar_are_tools() {
    let images = ["esentutl", "tar"].map(|name| format!(r"C:\Windows\System32\{name}.exe"));
    let first = head(&page(by_bob(&[&images[0], &images[1]])));
    let said = "shells and tools: esentutl.exe 1x, tar.exe 1x";
    assert!(first.contains(said), "{first}");
}

/// What is installed is named once on the page, those that ran
/// least first, with the versions of one as one.
#[test]
fn programs_in_program_files_are_named_once_at_the_end() {
    let mut images: Vec<String> = (0..11)
        .map(|n| format!(r"C:\Program Files\Maker\p{}.exe", (b'a' + n) as char))
        .collect();
    images.push(r"C:\Program Files\Remote\1.2.3\agent.exe".into());
    images.push(r"C:\Program Files\Remote\1.2.4\agent.exe".into());
    images.push(r"C:\Program Files\WindowsApps\Some.App_1.2.0_x64__8abc\some.exe".into());
    images.push(r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe".into());
    images.push(r"C:\Program Files\PowerShell\7\pwsh.exe".into());
    images.push(r"C:\Program Files \App\app.exe".into());
    let of = |images: &[String]| {
        let images: Vec<&str> = images.iter().map(|image| &**image).collect();
        words(&section(&page(by_bob(&images)), "LOCAL"))
    };
    let said = "programs in \\Program Files that are no shell or tool, of IN and LOCAL, those \
                that ran least first, which is no verdict:";
    let local = of(&images);
    let list = local
        .split(said)
        .nth(1)
        .unwrap_or_else(|| panic!("{local}"));
    assert!(
        list.starts_with(" Maker\\pa.exe 1x, Maker\\pb.exe 1x"),
        "{list}"
    );
    assert!(
        list.contains("Maker\\pj.exe 1x, +3 more; 1 run of known updaters"),
        "{list}"
    );
    assert!(
        !list.contains("pwsh") && !list.contains("app.exe"),
        "{list}"
    );
    let few = of(&images[11..14]);
    let all = "Some.App\\some.exe 1x, Remote\\agent.exe 2x (2 versions) (actions.csv)";
    assert!(few.contains(all), "{few}");
    assert!(!of(&[]).contains("programs in \\Program Files"));
}

/// Two programs of one name in folders of one name are two.
#[test]
fn installed_programs_of_other_makers_are_not_one() {
    let images = [
        r"C:\Program Files\A\bin\x.exe",
        r"C:\Program Files\B\bin\x.exe",
    ];
    let local = words(&section(&page(by_bob(&images)), "LOCAL"));
    assert!(local.contains(r"bin\x.exe 1x, bin\x.exe 1x"), "{local}");
}
