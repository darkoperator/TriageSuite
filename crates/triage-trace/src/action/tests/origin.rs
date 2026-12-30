//! The first installation or task behind an action, which folds repeats.

use super::planted::{task, xml, SCHEDULER, SVCHOST};
use super::remote::{started, CMD};
use super::*;

const AGENT: &str = r"C:\Program Files\Agent\agent.exe";

#[test]
fn what_a_tool_does_has_the_installation_of_the_tool_as_its_origin() {
    let job = |clock, name, client| {
        let e = task(clock, "0x3e7", &xml(&[(CMD, "/c job")]), client);
        with_field(e, "TaskName", name)
    };
    let ran = run(vec![
        system("09:00:00"),
        started("09:00:01", SVCHOST, (900, 700), SERVICES, SCHEDULER),
        remote("10:00:00", "0x5a1f2"),
        service("10:00:10", "Agent", AGENT, "0x5a1f2"),
        started("10:05:20", AGENT, (40, 700), SERVICES, ""),
        started("10:05:21", CMD, (41, 40), AGENT, ""),
        by(
            script("10:05:22", 41, "s", ("1", "1"), "inventory"),
            "S-1-5-18",
            41,
        ),
        job("11:00:00", r"\a", "40"),
        job("12:00:00", r"\b", "40"),
        started("12:00:01", CMD, (42, 900), SVCHOST, "cmd.exe /c job"),
        started("12:30:00", r"C:\Tools\x.exe", (43, 700), SERVICES, ""),
        started("12:30:01", CMD, (44, 43), r"C:\Tools\x.exe", ""),
    ]);
    let install = ran.action("installed: Agent");
    assert_eq!(install.origin, None);
    let origin = Some(install.id.clone());
    for pid in [40, 41, 42] {
        assert_eq!(ran.pid(pid).origin, origin, "{:#?}", ran.pid(pid));
    }
    for text in ["inventory", r"created: \a", r"created: \b"] {
        assert_eq!(ran.action(text).origin, origin, "{text}");
    }
    // Known only by its image.
    assert_eq!((&ran.pid(44).origin, ran.pid(44).routine), (&None, None));
    assert_eq!(ran.pid(900).origin, None);
}

#[test]
fn one_of_several_origins_is_not_chosen() {
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        logon_as("eve", "10:00:01", "0x77", "3", "10.0.0.8"),
        service("10:00:10", "a", AGENT, "0x5a1f2"),
        service("10:00:11", "A", AGENT, "0x5a1f2"),
        started("10:30:00", AGENT, (40, 700), SERVICES, ""),
        service("10:30:11", "b", AGENT, "0x5a1f2"),
        started("11:00:00", AGENT, (42, 700), SERVICES, ""),
        service("11:00:10", "c", AGENT, "0x77"),
        started("12:00:00", AGENT, (41, 700), SERVICES, ""),
    ]);
    // The same service installed twice by one session is the first. Two that
    // run one program are equal, whoever installed them.
    assert_eq!(
        ran.pid(40).origin,
        Some(ran.action("installed: a").id.clone())
    );
    let basis = "services \"b\" and \"A\" with this path were installed earlier";
    assert!(ran.pid(42).basis.starts_with(basis), "{:#?}", ran.pid(42));
    assert_eq!(ran.pid(42).origin, None);
    assert_eq!(ran.pid(41).origin, None);
}

#[test]
fn a_tool_with_an_account_of_its_own_passes_on_its_origin() {
    let of_its_own = |e| with(e, &[("SubjectLogonId", "0x44"), ("SubjectUserName", "eve")]);
    let ran = run(vec![
        system("09:00:00"),
        remote("10:00:00", "0x5a1f2"),
        logon_as("eve", "10:00:05", "0x44", "5", "-"),
        service("10:00:10", "Agent", AGENT, "0x5a1f2"),
        of_its_own(started("10:05:20", AGENT, (40, 700), SERVICES, "")),
        task("11:00:00", "0x44", &xml(&[(CMD, "/c job")]), "40"),
    ]);
    let origin = Some(ran.action("installed: Agent").id.clone());
    assert_eq!(ran.pid(40).origin, origin);
    assert_eq!(ran.action("task created").origin, origin);
}

fn with_field(mut e: RawEvent, name: &str, value: &str) -> RawEvent {
    let names = [
        "SubjectLogonId",
        "SubjectUserName",
        "TaskContent",
        "ClientProcessId",
    ];
    let mut all: Vec<_> = names.iter().map(|n| (*n, e.fields.get(n))).collect();
    all.push((name, value));
    e.fields = crate::Fields::from_pairs(&all);
    e
}
