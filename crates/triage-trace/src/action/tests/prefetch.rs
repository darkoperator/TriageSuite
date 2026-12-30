//! Which runs in Prefetch a process record shows, and that all others are
//! actions.

use super::*;

const UNSEEN: &str =
    "Prefetch does not record who ran it, and no process record of this program lies near this time";

fn run_of(exe: &str, clock: &str) -> PrefetchRun {
    PrefetchRun {
        exe: exe.into(),
        time: time(clock),
        file: format!("{exe}-1.pf").into(),
    }
}

/// The runs that become actions. All others are counted, and no run is lost.
fn unseen(events: Vec<RawEvent>, runs: &[(&str, &str)]) -> Vec<Action> {
    let mut host = host_covering(events, "00:00:00");
    host.prefetch = runs
        .iter()
        .map(|&(exe, clock)| run_of(exe, clock))
        .collect();
    let ran = run_host(&host);
    let shown = ran.actions.into_iter();
    let shown: Vec<_> = shown
        .filter(|a| a.kind == ActionKind::PrefetchRun)
        .collect();
    assert_eq!(ran.prefetch_covered + shown.len(), runs.len());
    assert!(shown.iter().all(|a| a.session.is_none()));
    shown
}

fn clocks(shown: &[Action]) -> Vec<DateTime<Utc>> {
    shown.iter().map(|a| a.time).collect()
}

fn ran_at(clock: &str, image: &str) -> RawEvent {
    created(clock, image, "0x77", (0x10, 4))
}

#[test]
fn a_run_between_the_records_of_a_start_up_is_shown() {
    // By default, 4688 is written only while Windows starts.
    let mut events = vec![
        ran_at("08:00:00", r"C:\Windows\System32\smss.exe"),
        ran_at("08:00:01", r"C:\Windows\System32\csrss.exe"),
        ran_at("12:00:00", r"C:\Windows\System32\smss.exe"),
    ];
    // The log is not quiet meanwhile.
    events.extend(["08:30:00", "09:00:00", "09:30:00", "10:30:00"].map(|at| remote(at, "0x5a1f2")));
    let shown = unseen(events, &[("MIMIKATZ.EXE", "09:10:00")]);
    assert_eq!(clocks(&shown), [time("09:10:00")]);
    assert_eq!(shown[0].image, "MIMIKATZ.EXE");
    assert_eq!(shown[0].basis, UNSEEN);
}

#[test]
fn a_run_that_a_process_record_shows_is_not_listed_twice() {
    let events = vec![
        ran_at("10:00:00", r"C:\t\Tool.exe"),
        sysmon("10:05:00", r"C:\t\other.exe", "0x77", (17, 4)),
        ran_at("10:10:00", r"\Device\HarddiskVolume2\t\third.exe"),
    ];
    let runs = [
        ("TOOL.EXE", "09:59:59.900"),
        ("OTHER.EXE", "10:05:00.900"),
        ("THIRD.EXE", "10:10:01"),
    ];
    assert!(unseen(events, &runs).is_empty());
}

#[test]
fn a_record_of_another_program_or_time_shows_no_run() {
    let events = vec![
        ran_at("10:00:00", r"C:\t\tool.exe"),
        ran_at("10:05:00", r"C:\t\mimikatz.exe\x.exe"),
        ran_at("10:05:00", r"C:\t\amimikatz.exe"),
    ];
    let runs = [
        ("TOOL.EXE", "09:59:58.900"),
        ("TOOL.EXE", "10:00:01.100"),
        ("MIMIKATZ.EXE", "10:05:00"),
    ];
    let all = runs.map(|(_, clock)| time(clock));
    assert_eq!(clocks(&unseen(events, &runs)), all);
}

#[test]
fn one_process_shows_one_run_and_that_is_the_nearest() {
    let runs = [("TOOL.EXE", "10:00:00.100"), ("TOOL.EXE", "10:00:00.800")];
    let one = ran_at("10:00:00.900", r"C:\t\tool.exe");
    let first = [time("10:00:00.100")];
    assert_eq!(clocks(&unseen(vec![one.clone()], &runs)), first);
    // Both logs can hold the same process.
    let also = sysmon("10:00:00.910", r"C:\t\tool.exe", "0x77", (16, 4));
    assert_eq!(clocks(&unseen(vec![one.clone(), also], &runs)), first);
    let second = created("10:00:00.200", r"C:\t\tool.exe", "0x77", (0x20, 4));
    assert!(unseen(vec![one, second], &runs).is_empty());
}

#[test]
fn either_record_of_a_process_can_be_near_its_run() {
    let events = vec![
        ran_at("10:00:00", r"C:\t\tool.exe"),
        sysmon("10:00:01.900", r"C:\t\tool.exe", "0x77", (16, 4)),
    ];
    for clock in ["09:59:59.500", "10:00:02.500"] {
        assert!(unseen(events.clone(), &[("TOOL.EXE", clock)]).is_empty());
    }
}

#[test]
fn a_name_that_prefetch_cut_is_still_that_of_its_program() {
    // Prefetch keeps 29 characters, as UTF-16 counts them.
    let long = r"C:\t\windowsdesktop-runtime-6.0.20-win-x64.exe";
    let cut = "WINDOWSDESKTOP-RUNTIME-6.0.20";
    assert_eq!(cut.len(), 29);
    let at = "10:00:00";
    assert!(unseen(vec![ran_at(at, long)], &[(cut, at)]).is_empty());
    // A shorter one is whole.
    let shorter = [("WINDOWSDESKTOP-RUNTIME-6.0.2", at)];
    assert_eq!(unseen(vec![ran_at(at, long)], &shorter).len(), 1);
    let exact = r"C:\t\windowsdesktop-runtime-6.0.20";
    assert!(unseen(vec![ran_at(at, exact)], &[(cut, at)]).is_empty());
    // The cut can go through a character.
    let half = format!(r"C:\t\{}😀.exe", "a".repeat(28));
    let name = format!("{}\u{fffd}", "A".repeat(28));
    assert!(unseen(vec![ran_at(at, &half)], &[(&name, at)]).is_empty());
    // Not only English letters have two cases.
    let other = ran_at(at, r"C:\t\ÜBER.exe");
    assert!(unseen(vec![other], &[("über.EXE", at)]).is_empty());
}

#[test]
fn a_record_that_names_no_program_shows_no_run() {
    for image in ["-", "", "<unknown process>", r"C:\t\"] {
        let events = vec![ran_at("10:00:00", image)];
        let shown = unseen(
            events,
            &[("TOOL.EXE", "10:00:00"), ("TOOL.EXE", "11:00:00")],
        );
        let basis = format!("{UNSEEN}, but one near it names no program");
        assert_eq!(shown[0].basis, basis, "{image}");
        assert_eq!(shown[1].basis, UNSEEN, "{image}");
    }
}
