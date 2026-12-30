//! What is made in a logon without a start, by a shell that a session started
//! there: pass-the-hash, or `runas` whose own records are gone.

use super::*;

const TOOL: &str = r"C:\x\tool.exe";
const CMD: &str = r"C:\Windows\System32\cmd.exe";
const POWERSHELL: &str = r"C:\Windows\System32\powershell.exe";

/// A process of `user` in the second logon that one in the first started.
/// The process IDs are its own and that of its parent.
fn shell(
    clock: &str,
    user: &str,
    [creator, logon]: [&str; 2],
    [image, parent]: [&str; 2],
    ids: [&str; 2],
) -> RawEvent {
    let fields = [
        ("SubjectUserName", "bob"),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", creator),
        ("TargetUserName", user),
        ("TargetDomainName", "CORP"),
        ("TargetLogonId", logon),
        ("NewProcessId", ids[0]),
        ("ProcessId", ids[1]),
        ("NewProcessName", image),
        ("ParentProcessName", parent),
    ];
    at("Security", 4688, clock, &fields)
}

/// Credentials of `adm` for `target`, given in a logon.
fn explicit(clock: &str, user: &str, id: &str, target: &str) -> RawEvent {
    let fields = [
        ("SubjectUserName", user),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", id),
        ("TargetUserName", "adm"),
        ("TargetDomainName", "CORP"),
        ("TargetServerName", target),
    ];
    at("Security", 4648, clock, &fields)
}

/// `bob` comes in, and a tool of his starts a shell as `user` in 0xbeef, which
/// goes on to FS02. `eve` has a logon and a shell of that kind, too.
fn events(user: &str) -> Vec<RawEvent> {
    let own = |clock, user, id| {
        let ids = ["0x100", "0x10"];
        shell(
            clock,
            user,
            [id, id],
            [TOOL, r"C:\Windows\explorer.exe"],
            ids,
        )
    };
    vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        own("10:01:00", "bob", "0x111"),
        shell(
            "10:02:00",
            user,
            ["0x111", "0xbeef"],
            [CMD, TOOL],
            ["0x200", "0x100"],
        ),
        explicit("10:30:00", user, "0xbeef", "FS02"),
        logon("11:00:00", "eve", "0x222", "10.0.0.8"),
        own("11:01:00", "eve", "0x222"),
        shell(
            "11:02:00",
            "eve",
            ["0x222", "0xfeed"],
            [CMD, TOOL],
            ["0x300", "0x100"],
        ),
        explicit("11:30:00", "eve", "0xfeed", "FS03"),
    ]
}

fn targets(trace: &Trace) -> Vec<String> {
    trace.edges.iter().map(|e| e.to.to_string()).collect()
}

fn to_of(user: &str, events: Vec<RawEvent>) -> Vec<String> {
    targets(&report(vec![ws(events)], &of(user, on("WS01"))))
}

#[test]
fn a_user_keeps_the_edges_of_its_shells_under_a_lost_logon() {
    let all = report(vec![ws(events("bob"))], &on("WS01"));
    assert_eq!(targets(&all), ["FS02", "FS03"]);
    assert!(all.actions.iter().all(|a| a.session.is_some()));
    assert!(all.edges.iter().all(|e| e.session.is_none()));
    assert_eq!(to_of("bob", events("bob")), ["FS02"]);
    assert_eq!(to_of("eve", events("bob")), ["FS03"]);
    assert!(to_of("ann", events("bob")).is_empty());
}

/// It ran as another, whose start of a logon is lost, in the session of `bob`.
#[test]
fn the_user_of_the_session_and_that_of_the_shell_both_have_its_edges() {
    assert_eq!(to_of("bob", events("svc")), ["FS02"]);
    assert_eq!(to_of("svc", events("svc")), ["FS02"]);
    assert_eq!(to_of("eve", events("svc")), ["FS03"]);
}

#[test]
fn a_shell_below_such_a_shell_keeps_its_edges_too() {
    let mut events = events("bob");
    let (logons, images) = (["0xbeef", "0xcafe"], [POWERSHELL, CMD]);
    events.push(shell("10:03:00", "bob", logons, images, ["0x400", "0x200"]));
    events.push(explicit("10:31:00", "bob", "0xcafe", "FS04"));
    assert_eq!(to_of("bob", events.clone()), ["FS02", "FS04"]);
    assert_eq!(to_of("eve", events), ["FS03"]);
}

/// What has no session in that logon is kept with it.
#[test]
fn an_action_beside_such_a_shell_is_of_the_same_user() {
    let mut events = events("svc");
    let beside = [r"C:\x\beside.exe", r"C:\x\gone.exe"];
    let ids = ["0x500", "0x4f0"];
    events.push(shell("10:04:00", "", ["0xbeef", "0xbeef"], beside, ids));
    let images = |user| {
        let trace = report(vec![ws(events.clone())], &of(user, on("WS01")));
        let images = trace.actions.iter().map(|a| a.image.clone());
        images.collect::<Vec<_>>()
    };
    assert_eq!(images("bob"), [TOOL, CMD, beside[0]]);
    assert_eq!(images("svc"), [CMD, beside[0]]);
    assert_eq!(images("eve"), [TOOL, CMD]);
}

#[test]
fn a_shell_from_before_the_window_still_says_whose_its_logon_is() {
    let opts = |user| of(user, between(on("WS01"), "10:20:00", "11:00:00"));
    for user in ["bob", "svc"] {
        let trace = report(vec![ws(events(user))], &opts("bob"));
        assert_eq!(targets(&trace), ["FS02"]);
        assert!(trace.actions.is_empty());
        let trace = report(vec![ws(events(user))], &opts("eve"));
        assert!(targets(&trace).is_empty());
    }
}

/// Not only the account that was used on the target.
#[test]
fn the_line_of_such_a_logon_names_who_ran_in_it() {
    let trace = report(vec![ws(events("bob"))], &on("WS01"));
    let lines = alike(&trace, &trace.groups);
    let lost = lines.iter().filter(|line| !line.logged);
    let accounts: Vec<&str> = lost.map(|line| &*line.account).collect();
    assert_eq!(accounts, [r"CORP\adm, CORP\bob", r"CORP\adm, CORP\eve"]);
}

/// The basis in the row of each edge.
fn bases(events: Vec<RawEvent>) -> Vec<String> {
    let trace = report(vec![ws(events)], &on("WS01"));
    let mut json = Vec::new();
    write_json(&trace, &mut json).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let rows = json["edges"].as_array().unwrap().iter();
    let rows = rows.inspect(|row| assert!(row["session"].is_null()));
    let bases = rows.map(|row| row["basis"].as_str().unwrap().to_owned());
    bases.collect()
}

#[test]
fn the_row_of_an_edge_says_which_session_started_the_shell() {
    let note = |logon: &str, image: &str, user: &str, ip: &str| {
        format!(
            r"; made in logon {logon}, where {image} was started in the session of CORP\{user} from {ip} by "
        )
    };
    let found = bases(events("bob"));
    assert!(
        found[0].contains(&note("0xbeef", "cmd.exe", "bob", "10.0.0.7")),
        "{found:#?}"
    );
    assert!(
        found[1].contains(&note("0xfeed", "cmd.exe", "eve", "10.0.0.8")),
        "{found:#?}"
    );
    // Not what ran there before, from nobody knows where.
    let mut other = events("bob");
    let gone = [r"C:\x\beside.exe", r"C:\x\gone.exe"];
    let ids = ["0x500", "0x4f0"];
    other.push(shell("10:01:30", "bob", ["0xbeef", "0xbeef"], gone, ids));
    assert!(bases(other)[0].contains("0xbeef, where cmd.exe was started"));
    // One that started only later made nothing before.
    let mut late = events("bob");
    late[2].time = time("10:45:00");
    assert!(!bases(late)[0].contains("made in logon"));
    // From two sessions, neither is named.
    let mut two = events("bob");
    let ids = ["0x600", "0x100"];
    two.push(shell(
        "11:03:00",
        "bob",
        ["0x222", "0xbeef"],
        [CMD, TOOL],
        ids,
    ));
    two.push(explicit("11:04:00", "bob", "0xbeef", "FS05"));
    let of_two = bases(two);
    let of_two = of_two.iter().find(|b| b.contains("from 2 sessions"));
    assert!(of_two
        .unwrap()
        .ends_with("; made in logon 0xbeef, where programs were started from 2 sessions"));
}

#[test]
fn the_row_says_when_that_is_only_likely() {
    let mut events = events("bob");
    let (logons, images) = (["0xbeef", "0xcafe"], [POWERSHELL, CMD]);
    // Its parent is known by its process ID alone.
    events.push(shell("10:03:00", "bob", logons, images, ["0x400", "0x200"]));
    events.push(explicit("10:31:00", "bob", "0xcafe", "FS04"));
    let found = bases(events);
    let says = r"0xcafe, where powershell.exe was likely started in the session of CORP\bob";
    assert!(found[1].contains(says), "{found:#?}");
}

/// After a restart the ID is of another logon.
#[test]
fn a_shell_of_another_boot_says_nothing_of_a_logon() {
    let mut events = events("bob");
    events[3].time = time("10:50:00");
    for clock in ["09:00:00", "10:40:00"] {
        events.push(at("System", 12, clock, &[]));
    }
    assert!(!bases(events.clone())[0].contains("made in logon"));
    let trace = report(vec![ws(events.clone())], &on("WS01"));
    let lines = alike(&trace, &trace.groups);
    let line = lines.iter().find(|line| !line.logged).unwrap();
    assert_eq!(line.account, r"CORP\adm");
}

/// Windows records no processes unless it is told to.
#[test]
fn a_user_keeps_the_edges_it_gave_credentials_for() {
    let events = vec![
        logon("10:00:00", "bob", "0x111", "10.0.0.7"),
        explicit("10:30:00", "bob", "0xbeef", "FS02"),
        explicit("10:31:00", "eve", "0xfeed", "FS03"),
    ];
    assert_eq!(to_of("bob", events.clone()), ["FS02"]);
    assert_eq!(to_of("eve", events.clone()), ["FS03"]);
    assert!(to_of("ann", events).is_empty());
}
