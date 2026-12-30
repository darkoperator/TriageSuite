//! Generated histories: whatever was found is in the files once, and in one
//! fold.

use super::*;

/// A small generator (SplitMix64), so that a failure names its seed.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }

    fn of<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.below(all.len() as u64) as usize]
    }
}

const USERS: [&str; 5] = ["bob", "eve", "WS01$", "SRV9$", ""];
const IDS: [&str; 5] = ["0x111", "0x112", "0x113", "0x3e7", "0x999"];
const IPS: [&str; 6] = [
    "10.0.0.7",
    "10.0.0.9",
    "10.0.0.1",
    "10.0.0.5",
    "-",
    "127.0.0.1",
];
const PROGRAMS: [&str; 5] = [
    r"C:\Windows\System32\cmd.exe",
    r"C:\Users\Public\a.exe",
    r"C:\Windows\System32\svchost.exe",
    r"C:\Program Files\Agent\agent.exe",
    r"C:\Windows\System32\wsmprovhost.exe",
];
const PARENTS: [&str; 4] = [
    SERVICES,
    r"C:\Windows\explorer.exe",
    r"C:\Windows\System32\wbem\WmiPrvSE.exe",
    "",
];

fn event(random: &mut Random) -> RawEvent {
    let second = random.below(86_400);
    let clock = format!(
        "{:02}:{:02}:{:02}",
        second / 3600,
        second / 60 % 60,
        second % 60
    );
    let (user, id, ip) = (random.of(&USERS), random.of(&IDS), random.of(&IPS));
    let program = random.of(&PROGRAMS);
    let line = random.of(&["", "x 1", "x 2", "=y\nz"]);
    let subject = [
        ("SubjectUserName", user),
        ("SubjectDomainName", "CORP"),
        ("SubjectLogonId", id),
    ];
    let subject = |more: &[Field<'static>]| [&subject[..], more].concat();
    match random.below(12) {
        0 | 1 => with(
            logon(&clock, user, id, ip),
            &[
                ("LogonType", random.of(&["2", "3", "5", "9", "10"])),
                ("WorkstationName", random.of(&["", "JUMP1", "WS01", "FS02"])),
            ],
        ),
        2 => failure(&clock, user, ip),
        3 => logoff(&clock, user, id),
        4 => at("System", 12, &clock, &[]),
        5 => {
            let name = random.of(&["upd", "spool"]);
            let fields = subject(&[("ServiceName", name), ("ServiceFileName", program)]);
            at("Security", 4697, &clock, &fields)
        }
        6 => {
            let name = random.of(&[r"\a", r"\b", r"\c"]);
            let xml = "<Exec><Command>C:\\Users\\Public\\a.exe</Command></Exec>";
            let fields = [
                ("TaskName", name),
                ("TaskContent", xml),
                ("ClientProcessId", "256"),
            ];
            at("Security", 4698, &clock, &subject(&fields))
        }
        7 => {
            let target = random.of(&["FS02", "NEW", "10.0.0.66", "localhost"]);
            let fields = subject(&[("TargetUserName", "adm"), ("TargetServerName", target)]);
            at("Security", 4648, &clock, &fields)
        }
        8 => {
            let share = random.of(&[r"\\*\C$", r"\\*\IPC$"]);
            at("Security", 5140, &clock, &subject(&[("ShareName", share)]))
        }
        _ => with(
            process(&clock, user, id, program, line),
            &[("ParentProcessName", random.of(&PARENTS))],
        ),
    }
}

/// The log of a controller, and of a file server that the lead reaches.
fn others(random: &mut Random) -> [Host; 2] {
    let mut tickets = Vec::new();
    let mut logons = Vec::new();
    for hour in 0..24 {
        let clock = format!("{hour:02}:{:02}:00", random.below(60));
        let service = random.of(&["FS02$", "FS03$", "svc_sql", "krbtgt", "DC01$"]);
        let user = random.of(&["bob", "WS01$"]);
        tickets.push(ticket(&clock, user, service, "10.0.0.5"));
        let id = format!("0x{hour:x}00");
        logons.push(logon(&clock, "bob", &id, random.of(&IPS)));
    }
    [dc(tickets), host("FS02", "10.0.0.9", logons)]
}

/// All that a report must hold, by the rules of the window alone.
fn expected(hosts: &[Host], window: &TimeRange) -> [Vec<String>; 3] {
    let dir = Directory::build(hosts);
    let (mut all, mut done) = (Vec::new(), Vec::new());
    for host in hosts {
        let mut of_host = sessions(host);
        done.append(&mut link_actions(host, &mut of_host).actions);
        all.append(&mut of_host);
    }
    let edges = outbound("WS01", hosts, &dir, &all, &done).edges;
    let edges = edges.into_iter().filter(|e| {
        window.end.is_none_or(|end| e.first <= end)
            && window.start.is_none_or(|start| e.last >= start)
    });
    let edges: Vec<Edge> = edges.collect();
    done.retain(|a| a.host == "WS01" && window.contains(a.time));
    let named: HashSet<&String> = done
        .iter()
        .filter_map(|a| a.session.as_ref())
        .chain(edges.iter().filter_map(|e| e.session.as_ref()))
        .collect();
    all.retain(|s| s.host == "WS01" && (s.active_in(window) || named.contains(&s.id)));
    let mut ids = [
        all.into_iter().map(|s| s.id).collect::<Vec<_>>(),
        done.iter().map(|a| a.id.clone()).collect(),
        edges.iter().map(|e| e.id.clone()).collect(),
    ];
    ids.iter_mut().for_each(|ids| ids.sort());
    ids
}

/// The hosts of a generated history, and a window of it.
pub(crate) fn world(seed: u64) -> (Vec<Host>, Options) {
    let mut random = Random(seed);
    let events = (0..random.below(200)).map(|_| event(&mut random)).collect();
    let [controller, server] = others(&mut random);
    let hosts = vec![controller, server, ws(events)];
    let mut opts = on("WS01");
    if random.below(3) > 0 {
        let hour = random.below(20);
        let to = hour + random.below(4);
        opts = between(opts, &format!("{hour:02}:00:00"), &format!("{to:02}:59:59"));
    }
    (hosts, opts)
}

fn check(seed: u64) -> [usize; 3] {
    let (hosts, opts) = world(seed);
    let wanted = expected(&hosts, &opts.window);
    let trace = report(hosts, &opts);

    let files = written(&trace);
    let json: Value = serde_json::from_str(&files["trace.json"]).unwrap();
    for (list, wanted) in ["sessions", "actions", "edges"].iter().zip(&wanted) {
        let ids = json[list].as_array().unwrap().iter();
        let mut ids: Vec<String> = ids.map(|v| v["id"].as_str().unwrap().into()).collect();
        ids.sort();
        assert_eq!(&ids, wanted, "seed {seed}, {list}.json");
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
        let rows = records(&files[&format!("{list}.csv")]);
        let mut ids: Vec<String> = rows.iter().map(|row| row["id"].clone()).collect();
        ids.sort();
        assert_eq!(&ids, wanted, "seed {seed}, {list}.csv");
    }

    // Each in one group, with its session.
    let mut seen = [vec![0; trace.actions.len()], vec![0; trace.edges.len()]];
    for group in &trace.groups {
        let session = group.session.map(|at| &trace.sessions[at].id);
        for &at in &group.actions {
            seen[0][at] += 1;
            assert_eq!(trace.actions[at].session.as_ref(), session, "seed {seed}");
        }
        for &at in &group.edges {
            seen[1][at] += 1;
            assert_eq!(trace.edges[at].session.as_ref(), session, "seed {seed}");
        }
    }
    assert!(seen.iter().flatten().all(|&n| n == 1), "seed {seed}");
    let grouped = trace.groups.iter().filter(|g| g.session.is_some()).count();
    assert_eq!(grouped, trace.sessions.len());

    // Each logon on one line, which says all that was done in it.
    let lines = alike(&trace, &trace.groups);
    let mut of_lines: Vec<usize> = lines.iter().flat_map(|l| l.groups.clone()).collect();
    of_lines.sort_unstable();
    assert_eq!(of_lines, (0..trace.groups.len()).collect::<Vec<_>>());
    for line in &lines {
        assert_eq!(line.count, line.groups.len());
        let groups = line.groups.iter().map(|&at| &trace.groups[at]);
        let kinds: HashSet<ActionKind> = groups
            .flat_map(|g| &g.actions)
            .map(|&at| &trace.actions[at])
            .filter(|a| a.routine.is_none() && a.kind != ActionKind::Process)
            .map(|a| a.kind)
            .collect();
        assert!(kinds.iter().all(|kind| line.others.contains_key(kind)));
    }

    // Each in one fold, which says no more than is true of all of it.
    let by_id: HashMap<&String, &Action> = trace.actions.iter().map(|a| (&a.id, a)).collect();
    let folds = fold(&trace.actions.iter().collect::<Vec<_>>());
    let mut folded: Vec<&String> = folds.iter().flat_map(|f| &f.ids).collect();
    folded.sort();
    assert_eq!(folded, wanted[1].iter().collect::<Vec<_>>(), "seed {seed}");
    for f in &folds {
        let members: Vec<&Action> = f.ids.iter().map(|id| by_id[id]).collect();
        let lines: HashSet<&str> = members.iter().map(|a| a.command_line.trim()).collect();
        for a in members {
            assert_eq!(
                (&a.session, &a.account, a.link, a.routine, a.kind),
                (&f.session, &f.account, f.link, f.routine, f.kind),
                "seed {seed}"
            );
            assert!(f.boot.is_none_or(|boot| boot == a.boot));
            assert!(f.first <= a.time && a.time <= f.last);
        }
        if f.kind == ActionKind::Process {
            let recorded = lines.iter().filter(|line| !line.is_empty()).count();
            assert_eq!(f.command_lines.different, recorded, "seed {seed}");
            let shown = f.command_lines.shown.len();
            assert_eq!(shown + f.command_lines.forms_more(), f.command_lines.forms);
            let told: usize = f.command_lines.shown.iter().map(|(_, n)| n).sum();
            let all = told + f.unrecorded == f.count;
            assert!(all || f.command_lines.forms_more() > 0, "seed {seed}");
        }
    }

    // A collected host is never one to collect, and nobody is listed twice.
    let mut near: Vec<&String> = trace.next.iter().map(|host| &host.name).collect();
    near.extend(trace.also_seen.iter().map(|(name, _)| name));
    assert_eq!(near.iter().collect::<HashSet<_>>().len(), near.len());
    assert!(near.iter().all(|name| !trace.collected.contains(name)));
    let ids: HashSet<&String> = trace.gaps.iter().map(|gap| &gap.id).collect();
    assert_eq!(ids.len(), trace.gaps.len(), "seed {seed}");
    wanted.map(|ids| ids.len())
}

#[test]
fn whatever_was_found_is_in_the_files_once_and_in_one_fold() {
    let mut most = [0; 3];
    for seed in 0..200 {
        let found = check(seed);
        for (most, found) in most.iter_mut().zip(found) {
            *most = found.max(*most);
        }
    }
    // The histories hold something of each.
    assert!(most.iter().all(|&n| n > 10), "{most:?}");
}
