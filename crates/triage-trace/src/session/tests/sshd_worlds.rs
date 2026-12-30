//! Random days of an SSH server whose truth is known, against the logons that
//! its logins get and the sessions that what ran in them gets.

use super::sshd::{guid_at, CMD, SSHD, SYSMON};
use super::*;
use crate::{actions, Action};

const DAY: i64 = 22 * 3_600_000;
const LISTENER: u32 = 3120;

/// What a kind of day is like; chances are in percent.
#[derive(Clone, Copy, Debug)]
struct Kind {
    logins: u32,
    /// The most milliseconds between two of them.
    apart: u32,
    /// How many process IDs there are.
    ids: u32,
    sysmon: bool,
    kernel: bool,
    /// Whether a 4688 names the parent.
    named: bool,
    /// Logins with a 4624 of their own, and with one for a second logon that
    /// sshd asks for.
    logon: u32,
    second: u32,
    /// Records that are gone, of any kind.
    lost: u32,
    /// The logs of processes, and the System log, start somewhere in the day.
    late: bool,
    rolled: bool,
}

const QUIET: Kind = Kind {
    logins: 12,
    apart: 60_000,
    ids: 4000,
    sysmon: true,
    kernel: true,
    named: true,
    logon: 0,
    second: 0,
    lost: 0,
    late: false,
    rolled: false,
};
/// Several clients at once, and process IDs that come back at once.
const CROWDED: Kind = Kind {
    logins: 40,
    apart: 1_500,
    ids: 40,
    ..QUIET
};
const LOSSY: Kind = Kind {
    lost: 25,
    ..CROWDED
};

#[derive(Clone, Copy)]
struct Process {
    id: u32,
    parent: u32,
    image: &'static str,
    parent_image: &'static str,
    /// Its number and its parent's, and when each started.
    guids: [(u32, i64); 2],
}

struct Day {
    kind: Kind,
    dice: Dice,
    /// Each with the login it belongs to.
    events: Vec<(RawEvent, usize)>,
    /// Until when each process ID is in use.
    busy: HashMap<u32, i64>,
    guids: u32,
    logons: u64,
    logs_from: i64,
}

fn at(ms: i64) -> DateTime<Utc> {
    time("00:00:00") + TimeDelta::milliseconds(ms)
}

fn hex(id: impl std::fmt::LowerHex) -> String {
    format!("{id:#x}")
}

impl Day {
    fn chance(&mut self, percent: u32) -> bool {
        self.dice.roll(100) < percent
    }

    fn soon(&mut self, most: u32) -> i64 {
        i64::from(1 + self.dice.roll(most))
    }

    fn emit(&mut self, t: i64, mut e: RawEvent, login: usize) {
        if !self.chance(self.kind.lost) {
            e.time = at(t);
            self.events.push((e, login));
        }
    }

    /// An ID that no process has from `t` on.
    fn id(&mut self, t: i64, until: i64) -> u32 {
        let mut ids = self.kind.ids;
        loop {
            // More of them when all are in use.
            ids += 1;
            let id = 4000 + 4 * self.dice.roll(ids);
            if self.busy.get(&id).is_none_or(|&until| until < t) {
                self.busy.insert(id, until);
                return id;
            }
        }
    }

    fn process(&mut self, t: i64, ran: Process, (logon, user): (u64, &str), login: usize) {
        if t < self.logs_from {
            return;
        }
        let logon = hex(logon);
        let is_helper = user.starts_with("sshd_");
        if self.kind.sysmon {
            let [guid, parent_guid] = ran.guids.map(|(number, t)| guid_at(number, at(t)));
            let account = if is_helper {
                "S-1-5-111-1-2-3-4-5-4100".to_owned()
            } else {
                format!(r"CORP\{user}")
            };
            let fields = [
                ("ProcessId", &*ran.id.to_string()),
                ("ParentProcessId", &*ran.parent.to_string()),
                ("Image", ran.image),
                ("ParentImage", ran.parent_image),
                ("LogonId", &*logon),
                ("User", &*account),
                ("ProcessGuid", &*guid),
                ("ParentProcessGuid", &*parent_guid),
            ];
            self.emit(t, event(SYSMON, 1, "00:00:00", &fields), login);
        }
        if self.kind.kernel {
            let named = self.kind.named;
            let parent_image = if named { ran.parent_image } else { "" };
            let fields = [
                ("NewProcessId", &*hex(ran.id)),
                ("ProcessId", &*hex(ran.parent)),
                ("NewProcessName", ran.image),
                ("ParentProcessName", parent_image),
                ("SubjectLogonId", "0x3e7"),
                ("TargetLogonId", &*logon),
                ("TargetUserName", user),
                (
                    "TargetDomainName",
                    if is_helper { "VIRTUAL USERS" } else { "CORP" },
                ),
            ];
            self.emit(t, event("Security", 4688, "00:00:00", &fields), login);
        }
    }

    fn login(&mut self, n: usize, start: i64) {
        let user = self.dice.pick(&["bob", "bob", "bob", "eve"]);
        let client = self.dice.pick(&["10.0.0.7", "10.0.0.8", "10.0.0.9"]);
        let port = 1000 + n;
        let accepted = start + 1 + self.soon(900);
        let child_at = accepted + self.soon(400);
        let end = child_at + self.soon(3_000);
        let server = self.id(start, end);
        self.guids += 10;
        let guid = self.guids;
        let line = |text: String| {
            let mut e = ssh("00:00:00", &text);
            e.process_id = server;
            e
        };
        let sshd = Process {
            id: server,
            parent: LISTENER,
            image: SSHD,
            parent_image: SSHD,
            guids: [(guid, start), (1, 0)],
        };
        self.process(start, sshd, (0x3e7, "SYSTEM"), n);
        // Its helper, in an account that Windows makes for it.
        self.logons += 16;
        let helper = Process {
            id: self.id(start, accepted),
            parent: server,
            guids: [(guid + 1, start + 1), (guid, start)],
            ..sshd
        };
        let name = format!("sshd_{server}");
        self.process(start + 1, helper, (self.logons, &name), n);
        if self.chance(20) {
            let text = format!("Failed password for {user} from {client} port {port} ssh2");
            self.emit(accepted, line(text), n);
            let text = format!("Connection closed by {client} port {port} [preauth]");
            self.emit(child_at, line(text), n);
            return;
        }

        let id = |k| hex(0x10_0000 + self.logons + k);
        let logon = |k| {
            let mut e = super::sshd(4624, "00:00:00", &id(k), "3", &hex(server));
            let user = [("TargetUserName", user), ("TargetDomainName", "CORP")];
            let same = ["LogonType", "SubjectLogonId", "ProcessName", "ProcessId"];
            let same = same.map(|name| (name, e.fields.get(name).to_owned()));
            let mut fields: Vec<_> = same.iter().map(|(name, v)| (*name, &**v)).collect();
            let logon = id(k);
            fields.extend(user);
            fields.push(("TargetLogonId", &logon));
            e.fields = event("Security", 4624, "00:00:00", &fields).fields;
            e
        };
        let (first, second) = (logon(0), logon(1));
        if self.chance(self.kind.second) {
            self.emit(accepted - 1, second, n);
        }
        if self.chance(self.kind.logon) {
            self.emit(accepted - 1, first, n);
        }
        let text = format!("Accepted publickey for {user} from {client} port {port} ssh2");
        self.emit(accepted, line(text), n);
        let logon = 0x10_0000 + self.logons;
        let child = Process {
            id: self.id(start, end),
            parent: server,
            guids: [(guid + 2, child_at), (guid, start)],
            ..sshd
        };
        self.process(child_at, child, (logon, user), n);
        // Without one, it is a copy or a forwarded port.
        if self.chance(70) {
            // What it runs can stay after the connection.
            let stays = end + 3_200;
            let shell_at = child_at + self.soon(100);
            let shell = Process {
                id: self.id(start, stays),
                parent: child.id,
                image: CMD,
                parent_image: SSHD,
                guids: [(guid + 3, shell_at), child.guids[0]],
            };
            self.process(shell_at, shell, (logon, user), n);
            for k in 0..self.dice.roll(3) {
                let ran_at = shell_at + self.soon(3_000);
                let ran = Process {
                    id: self.id(start, stays),
                    parent: shell.id,
                    image: r"C:\t\x.exe",
                    parent_image: CMD,
                    guids: [(guid + 4 + k, ran_at), shell.guids[0]],
                };
                self.process(ran_at, ran, (logon, user), n);
            }
        }
        let text = format!("Disconnected from {client} port {port}");
        self.emit(end, line(text), n);
    }
}

/// The day, and the login of each of its records in the order of time.
fn day(kind: Kind, seed: u64) -> (Host, Vec<usize>) {
    let mut day = Day {
        kind,
        dice: Dice(seed),
        events: Vec::new(),
        busy: HashMap::new(),
        guids: 0,
        logons: 0,
        logs_from: 0,
    };
    let mut starts = Vec::new();
    let mut t = i64::from(day.dice.roll(3_600_000));
    for _ in 0..kind.logins {
        t += day.soon(kind.apart);
        starts.push(t);
    }
    let within = |day: &mut Day| starts[day.dice.roll(kind.logins) as usize];
    if kind.late {
        day.logs_from = within(&mut day);
    }
    let system_from = if kind.rolled { within(&mut day) } else { 0 };
    let restart = kind.logins / 2;
    let mut later = 0;
    for (n, &start) in starts.iter().enumerate() {
        if n == restart as usize {
            // All that ran has ended. The IDs of logons begin again.
            later = 200_000;
            day.busy.clear();
            day.logons = 0;
            if start + later > system_from {
                let e = boot("00:00:00");
                day.events.push((e, usize::MAX));
                day.events.last_mut().unwrap().0.time = at(start + later - 1);
            }
        }
        day.login(n, start + later);
    }
    assert!(t + later < DAY);
    day.events.sort_by_key(|(e, _)| e.time);
    let (events, owners) = day.events.into_iter().unzip();
    let from = at(system_from).format("%H:%M:%S%.3f").to_string();
    (host_covering(events, &from), owners)
}

#[derive(Default, Debug)]
struct Score {
    /// Accepted logins by how they got a logon: for sure, or likely.
    exact: u32,
    weak: u32,
    weak_wrong: u32,
    none: u32,
    ran: u32,
    ran_exact: u32,
    ran_wrong: u32,
}

/// Adds what is said of one day, in which nothing said for sure is wrong.
fn check(kind: Kind, seed: u64, score: &mut Score) {
    let (host, owners) = day(kind, seed);
    let mut all = sessions(&host);
    let done = actions(&host, &mut all);
    let login_of =
        |source: &SourceRef| owners[usize::try_from(source.record_id.unwrap()).unwrap() - 1];
    let is_line = |s: &&SourceRef| s.event_id == Some(4) && s.channel.as_deref() == Some(SSH);
    let mut keys = std::collections::HashSet::new();
    let mut lines = 0;
    for s in &all {
        let why = || {
            let cited: Vec<_> = (s.sources.iter())
                .map(|source| {
                    let e = &host.events[usize::try_from(source.record_id.unwrap()).unwrap() - 1];
                    format!(
                        "login {} {} {} {:?}\n",
                        login_of(source),
                        e.time,
                        e.process_id,
                        e.fields
                    )
                })
                .collect();
            format!(
                "{kind:?} {seed}: {:?} {:?} {:?}\n{}",
                s.key,
                s.key_by,
                s.contested,
                cited.concat()
            )
        };
        // A logon ID means one session, unless a restart is not on record.
        assert!(
            kind.rolled || s.key.is_none_or(|key| keys.insert(key)),
            "{}",
            why()
        );
        let of_ssh: Vec<_> = s.sources.iter().filter(is_line).map(login_of).collect();
        lines += of_ssh.len();
        if s.failed || !s.methods.contains(&Method::Ssh) {
            continue;
        }
        let line = of_ssh[0];
        // All that it cites is of the login, the server's own start too. Only
        // the 4688 that is taken for the same start as a Sysmon 1 can be that
        // of another process with its ID, seconds away.
        let (right, wrong): (Vec<_>, Vec<_>) =
            (s.sources.iter()).partition(|source| login_of(source) == line);
        let has_sysmon = right.iter().any(|source| source.event_id == Some(1));
        let is_right = wrong
            .iter()
            .all(|source| has_sysmon && source.event_id == Some(4688));
        let is_sure = !s.by_time.contains(&Method::Ssh);
        match (s.key, is_sure) {
            (None, _) => score.none += 1,
            (Some(_), true) => {
                assert!(is_right, "{}", why());
                score.exact += 1;
            }
            (Some(_), false) if is_right => score.weak += 1,
            (Some(_), false) => score.weak_wrong += 1,
        }
    }
    let is_kept = |e: &&RawEvent| {
        let text = e.fields.get("payload");
        e.channel == SSH && !text.starts_with("Disc") && !text.starts_with("Conn")
    };
    let logged = host.events.iter().filter(is_kept).count();
    assert!(lines >= logged, "{kind:?} {seed}: a line is lost");

    // The login that each session is of, by the line it was made or taken by.
    let of_session: HashMap<&str, usize> = all
        .iter()
        .map(|s| {
            let line = s.sources.iter().find(|source| is_line(source));
            (&*s.id, login_of(line.unwrap_or(&s.sources[0])))
        })
        .collect();
    let is_users = |a: &&Action| {
        a.logon != Some(LogonId::SYSTEM)
            && !(a.account.starts_with("VIRTUAL") || a.account.starts_with("S-1-5-111-"))
    };
    for a in done.iter().filter(is_users) {
        score.ran += 1;
        let Some(id) = &a.session else {
            assert!(a.logon.is_some() && a.basis.contains("0x"), "{a:#?}");
            continue;
        };
        let is_right = of_session[id.as_str()] == login_of(&a.sources[0]);
        if a.link == Link::Exact {
            // With a 4624 its logon is sure, and the login by time can be not.
            let s = all.iter().find(|s| &s.id == id).unwrap();
            let is_sure = !s.by_time.contains(&Method::Ssh);
            assert!(is_right || !is_sure, "{kind:?} {seed}: {a:#?}\n{s:#?}");
            assert!(is_right || s.key_by.is_none(), "{kind:?} {seed}: {a:#?}");
            score.ran_exact += 1;
        } else {
            score.ran_wrong += u32::from(!is_right);
        }
    }
}

fn days(kind: Kind) -> Score {
    let mut score = Score::default();
    // More of them by hand, for what is rare.
    let count = std::env::var("TRACE_WORLDS").ok();
    let count = count.and_then(|count| count.parse().ok()).unwrap_or(40);
    for seed in 1..=count {
        check(kind, seed, &mut score);
    }
    println!("{kind:?}\n    {score:?}");
    score
}

/// The logs that can give the processes.
fn each_log(kind: Kind) -> [Kind; 4] {
    let only = |sysmon, kernel, named| Kind {
        sysmon,
        kernel,
        named,
        ..kind
    };
    [
        only(true, true, true),
        only(true, false, true),
        only(false, true, true),
        only(false, true, false),
    ]
}

#[test]
fn with_all_records_every_login_has_its_logon() {
    for kind in [QUIET, CROWDED].into_iter().flat_map(each_log) {
        for logon in [0, 100] {
            let score = days(Kind { logon, ..kind });
            assert_eq!((score.none, score.weak_wrong, score.ran_wrong), (0, 0, 0));
            if kind.named {
                assert_eq!((score.weak, score.ran), (0, score.ran_exact));
            }
        }
    }
}

#[test]
fn nothing_that_is_said_for_sure_is_wrong() {
    for kind in each_log(LOSSY) {
        for (logon, second, late, rolled) in [
            (0, 0, false, false),
            (0, 0, true, false),
            (0, 0, true, true),
            (60, 30, false, false),
            (60, 30, true, true),
        ] {
            let kind = Kind {
                logon,
                second,
                late,
                rolled,
                ..kind
            };
            let score = days(kind);
            let all = score.exact + score.weak + score.weak_wrong + score.none;
            // Without a 4624 only processes tie the two, and hardly ever fail.
            let limit = if logon == 0 { all / 200 } else { all / 5 };
            assert!(score.weak_wrong <= limit, "{score:?}");
            assert!(score.exact > 0 || !kind.named || rolled, "{score:?}");
        }
    }
}
