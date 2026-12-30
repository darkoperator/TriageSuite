//! The head of the page, and what a line says of where its logons began.

use super::*;
use crate::report::tests::between;

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn the_head_names_what_is_notable_in_all_of_it() {
    let mut trace = report(
        vec![ws(vec![
            logon("10:00:00", "bob", "0x111", "10.0.0.7"),
            process("10:01:00", "bob", "0x111", TOOL, "tool.exe"),
            process("10:02:00", "eve", "0x999", TOOL, "tool.exe"),
            process("10:03:00", "bob", "0x111", r"C:\kit\get.exe", "get.exe"),
            service("10:04:00", "0x111", "updsvc", TOOL),
        ])],
        &on("WS01"),
    );
    let kit = trace.actions.iter_mut().find(|a| a.image.contains("get"));
    kit.unwrap().collector = true;
    let page = render(&trace, &wide(false));
    let head = words(page.split("\nIN ").next().unwrap());
    for text in [
        "came in: 1 logon, from 10.0.0.7".to_owned(),
        format!("service updsvc: {TOOL}"),
        format!("{TOOL} 2x"),
        r"C:\kit\get.exe [collector, by its name] 1x".to_owned(),
        "collect next: 10.0.0.7".to_owned(),
    ] {
        assert!(head.contains(&text), "{text}\n{page}");
    }
}

#[test]
fn a_lead_that_was_not_collected_is_not_forgotten_in_next() {
    let events = vec![logon("10:00:00", "bob", "0x111", "10.0.0.7")];
    let page = render(&report(vec![ws(events)], &on("10.0.0.7")), &wide(false));
    let next = section(&page, "NEXT");
    assert!(next.contains("itself was not collected"), "{page}");
}

#[test]
fn a_line_says_what_is_known_of_where_its_logons_began() {
    let events = vec![
        logon("08:00:00", "bob", "0x111", "10.0.0.7"),
        process("10:01:00", "bob", "0x111", TOOL, "tool.exe"),
        process("10:02:00", "eve", "0x999", TOOL, "tool.exe"),
    ];
    let opts = between(on("WS01"), "10:00:00", "11:00:00");
    let page = render(&report(vec![ws(events)], &opts), &wide(false));
    let came = words(&section(&page, "IN"));
    assert!(
        came.contains("began before this window, and no end"),
        "{page}"
    );
    let local = words(&section(&page, "LOCAL"));
    assert!(
        local.contains("first programs were started by explorer.exe"),
        "{page}"
    );
}
