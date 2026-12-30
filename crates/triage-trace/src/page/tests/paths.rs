//! What the page says of the programs of long paths.

use super::*;

/// Runs `images` in one logon from another computer, one each second.
fn ran(images: &[&str], width: usize) -> String {
    let mut events = vec![logon("10:00:00", "bob", "0x111", "10.0.0.7")];
    for (second, image) in (1..).zip(images) {
        let clock = format!("10:01:{second:02}");
        events.push(process(
            &clock,
            "bob",
            "0x111",
            image,
            &format!("x {second}"),
        ));
    }
    let trace = report(vec![ws(events)], &on("WS01"));
    render(
        &trace,
        &PageOptions {
            width,
            ..wide(false)
        },
    )
}

/// Two programs of one name in two folders must not look the same.
#[test]
fn a_path_is_short_only_below_a_line_that_shows_it() {
    let other = r"C:\ProgramData\tool.exe";
    let page = ran(&[TOOL, TOOL, other, TOOL, TOOL], 200);
    let page = section(&page, "IN");
    let shown = page
        .lines()
        .filter(|line| line.contains("T10:01:0") && line.contains(" -> "));
    let shown: Vec<bool> = shown.map(|line| line.contains(r"…\tool.exe")).collect();
    assert_eq!(shown, [false, true, false, false, true], "{page}");

    // The path does not fit, so nothing can refer to it.
    let long = format!(r"C:\Users\Public\{}\tool.exe", "a".repeat(80));
    let page = ran(&[&long, r"C:\Windows\System32\cmd.exe", &long], 90);
    assert!(!section(&page, "IN").contains(r"…\tool.exe"), "{page}");
}

/// Installers make a folder with a new name for every run.
#[test]
fn paths_that_differ_in_a_guid_alone_are_one() {
    let one = r"C:\Users\Public\{0e8fb44c-6aab-4c11-b676-5e35e7c6dbc5}\a.exe";
    let two = r"C:\Users\Public\{14d8eace-a796-4ed8-941f-d86db8dfde39}\a.exe";
    let page = ran(&[one, two, TOOL], 300);
    let head = line(&page, "programs from elsewhere").to_owned();
    assert!(head.contains("2x (in 2 folders that differ in a GUID)"));
    // By how rare it is, not by its GUID.
    assert!(head.find(TOOL) < head.find(one), "{head}");
    let page = ran(&[one, TOOL, TOOL], 300);
    let head = line(&page, "programs from elsewhere").to_owned();
    assert!(head.find(one) < head.find(TOOL), "{head}");
}

/// The whole path of what started a program would hide the program.
#[test]
fn a_program_is_shown_when_what_started_it_has_a_long_path() {
    let parent = format!(r"C:\Users\Public\{}\p.exe", "a".repeat(60));
    let started = with(
        process("10:01:00", "bob", "0x111", TOOL, "x"),
        &[("ParentProcessName", &parent)],
    );
    let events = vec![logon("10:00:00", "bob", "0x111", "10.0.0.7"), started];
    let page = render(&report(vec![ws(events)], &on("WS01")), &wide(false));
    let page = section(&page, "IN");
    let words = page.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(line(&page, "10:01:00Z").contains(TOOL), "{page}");
    assert!(words.contains(&format!("started by {parent}")), "{page}");
}
