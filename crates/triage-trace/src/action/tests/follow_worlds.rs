//! Random days of processes that start others under other logons, with the
//! session that caused each known, against the one that `link_actions` gives.
//! `TRACE_WORLDS` sets how many days there are of each kind.

use super::*;
use chrono::TimeDelta;
use std::collections::HashMap;

const SYSTEM: u64 = 0x3e7;
const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
const DLLHOST: &str = r"C:\Windows\System32\dllhost.exe";
const EXPLORER: &str = r"C:\Windows\explorer.exe";
const IMAGES: [&str; 3] = [
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\System32\whoami.exe",
    r"C:\t\tool.exe",
];
const USERS: [&str; 3] = ["bob", "eve", "ann"];

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }

    fn percent(&mut self, chance: usize) -> bool {
        self.below(100) < chance
    }
}

#[derive(Debug, Clone, Copy)]
struct Kind {
    sysmon: bool,
    kernel: bool,
    /// How many process IDs there are.
    ids: usize,
    /// How many of 100 records are gone, and of 4624 are recovered ones.
    lost: usize,
    recovered: usize,
    /// Whether there is a restart, after which logon IDs are used again.
    restart: bool,
    /// Whether the System log starts too late to show that restart.
    rolled: bool,
}

#[derive(Clone)]
struct Process {
    pid: usize,
    guid: String,
    image: &'static str,
    logon: u64,
    user: &'static str,
    /// The session that caused it, unless that is somebody unknown.
    cause: Option<usize>,
    /// Whether nothing between it and the session acts for others.
    is_plain: bool,
    ends: i64,
}

struct Day {
    random: Random,
    kind: Kind,
    now: i64,
    /// What each record is about: a session, or a process by its cause.
    truth: Vec<(Option<usize>, bool)>,
    events: Vec<RawEvent>,
    running: Vec<Process>,
    next: u64,
    /// The logon ID of each session.
    sessions: Vec<u64>,
}

fn at(ms: i64) -> DateTime<Utc> {
    time("00:00:00") + TimeDelta::milliseconds(ms)
}

impl Day {
    fn emit(&mut self, mut e: RawEvent, truth: (Option<usize>, bool)) {
        let gone = match e.event_id {
            12 => self.kind.rolled,
            _ => self.random.percent(self.kind.lost),
        };
        if gone {
            return;
        }
        e.time = at(self.now);
        self.truth.push(truth);
        self.events.push(e);
    }

    /// Starts a process from `parent`, in a logon of a user. `creator` is the
    /// logon that Windows made it from.
    fn start(
        &mut self,
        parent: &Process,
        (image, logon, user): (&'static str, u64, &'static str),
        creator: u64,
        (cause, is_plain): (Option<usize>, bool),
    ) -> Process {
        let taken = |pid| self.running.iter().any(|p: &Process| p.pid == pid);
        let free: Vec<usize> = (1..=self.kind.ids).map(|n| n * 4).collect();
        let free: Vec<usize> = free.into_iter().filter(|&pid| !taken(pid)).collect();
        let pid = free[self.random.below(free.len())];
        let unique = self.truth.len() + self.events.len() + self.next as usize;
        self.next += 1;
        let second = at(self.now).timestamp();
        let guid = format!(
            "{unique:08x}-{:04x}-{:04x}-0000-000000000001",
            second & 0xffff,
            second >> 16
        );
        let length = 5_000 + self.random.below(600_000) as i64;
        let p = Process {
            pid,
            guid,
            image,
            logon,
            user,
            cause,
            is_plain,
            ends: self.now + length,
        };
        let hex = |id: u64| format!("{id:#x}");
        let [logon, creator] = [logon, creator].map(hex);
        let ids = (pid as u32, parent.pid as u32);
        if self.kind.sysmon {
            let account = format!(r"CORP\{user}");
            let fields = [
                ("User", &*account),
                ("ParentImage", parent.image),
                ("ProcessGuid", &p.guid),
                ("ParentProcessGuid", &parent.guid),
            ];
            let e = with(sysmon("00:00:00", image, &logon, ids), &fields);
            self.emit(e, (cause, is_plain));
        }
        if self.kind.kernel {
            let e = created_by("00:00:00", image, &creator, ids, parent.image);
            let mut fields = vec![("SubjectUserName", user)];
            if creator != logon {
                fields.extend([("TargetLogonId", &*logon), ("TargetUserName", user)]);
                fields.push(("TargetDomainName", "CORP"));
            }
            self.emit(with(e, &fields), (cause, is_plain));
        }
        self.running.push(p.clone());
        p
    }

    fn logon(&mut self) -> u64 {
        self.next += 1;
        0x1000 + self.next * 16
    }

    /// A boot, with SYSTEM's processes, somebody whose logon is older than the
    /// logs, and sessions that all do something.
    fn boot(&mut self) {
        self.running.clear();
        self.next = 0;
        self.emit(ev("System", 12, "2026-03-11T00:00:00Z", &[]), (None, false));
        self.now += 1000;
        let nobody = Process {
            pid: 0,
            guid: "0".into(),
            image: r"C:\Windows\System32\smss.exe",
            logon: SYSTEM,
            user: "SYSTEM",
            cause: None,
            is_plain: false,
            ends: i64::MAX,
        };
        let mut host = self.start(&nobody, (SVCHOST, SYSTEM, "SYSTEM"), SYSTEM, (None, false));
        host.ends = i64::MAX;
        self.running[0].ends = i64::MAX;
        let old = self.logon();
        let shell = (IMAGES[0], old, "ann");
        self.start(&host, shell, SYSTEM, (None, false));

        for _ in 0..160 {
            self.now += 200 + self.random.below(30_000) as i64;
            let now = self.now;
            self.running.retain(|p| p.ends > now);
            if self.running.len() + 2 > self.kind.ids {
                continue;
            }
            let image = IMAGES[self.random.below(3)];
            if self.random.percent(12) {
                self.session(&host);
                continue;
            }
            let p = self.running[self.random.below(self.running.len())].clone();
            // Whatever is asked of an explorer.exe under another logon, or
            // for another user, can be from anyone.
            let own = p.cause.map(|session| self.sessions[session]);
            let is_plain = p.is_plain && (p.image != EXPLORER || own == Some(p.logon));
            let same = (p.cause, is_plain);
            match (p.image, self.random.below(100)) {
                // For the user of any logon that there is.
                (SVCHOST, _) => {
                    let of = self.running[self.random.below(self.running.len())].clone();
                    if of.logon != SYSTEM {
                        let run = (image, of.logon, of.user);
                        self.start(&host, run, SYSTEM, (of.cause, false));
                    }
                }
                (DLLHOST, _) => {
                    let new = (image, self.logon(), USERS[self.random.below(3)]);
                    self.start(&p, new, p.logon, (None, false));
                }
                (EXPLORER, 0..=39) => {
                    let user = USERS[self.random.below(3)];
                    let new = (image, self.logon(), user);
                    let is_own = user == p.user;
                    let of = p.cause.filter(|_| is_own);
                    self.start(&p, new, p.logon, (of, is_plain && is_own));
                }
                (_, 0..=64) => {
                    let image = match self.random.below(10) {
                        0 => DLLHOST,
                        1 => EXPLORER,
                        _ => image,
                    };
                    self.start(&p, (image, p.logon, p.user), p.logon, same);
                }
                // As for pass-the-hash, by itself or through SYSTEM's service.
                (_, 65..=89) => {
                    let by = if self.random.percent(50) {
                        p.logon
                    } else {
                        SYSTEM
                    };
                    let new = (image, self.logon(), p.user);
                    self.start(&p, new, by, same);
                }
                // With the token of the one whose logon is older.
                _ => {
                    let is_plain = is_plain && (p.image != EXPLORER || p.user == "ann");
                    let same = (p.cause, is_plain);
                    self.start(&p, (image, old, "ann"), p.logon, same);
                }
            }
        }
    }

    fn session(&mut self, host: &Process) {
        let me = self.sessions.len();
        let (id, user) = (self.logon(), USERS[self.random.below(3)]);
        self.sessions.push(id);
        let text = format!("{id:#x}");
        let mut e = logon_as(user, "00:00:00", &text, "2", "-");
        e.recovered = self.random.percent(self.kind.recovered);
        self.emit(e, (Some(me), true));
        self.now += 50;
        let image = if self.random.percent(30) {
            EXPLORER
        } else {
            IMAGES[0]
        };
        self.start(host, (image, id, user), SYSTEM, (Some(me), true));
    }
}

#[derive(Debug, Default)]
struct Score {
    exact: usize,
    weak: usize,
    weak_wrong: usize,
    /// Those with a session by their parent.
    followed: usize,
    /// Of what follows without a doubt, how much has no session.
    missed: usize,
}

fn check(kind: Kind, seed: u64, score: &mut Score) {
    let mut day = Day {
        random: Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
        kind,
        now: 0,
        truth: Vec::new(),
        events: Vec::new(),
        running: Vec::new(),
        next: 0,
        sessions: Vec::new(),
    };
    day.boot();
    if kind.restart {
        day.now += 60_000;
        day.boot();
    }
    let (events, truth) = (day.events, day.truth);
    let from = if kind.rolled { "23:00:00" } else { "00:00:00" };
    let host = host_covering(events, from);
    let ran = run_host(&host);
    let of = |s: &SourceRef| truth[usize::try_from(s.record_id.unwrap()).unwrap() - 1];
    let owners: HashMap<&str, Option<usize>> = (ran.sessions.iter())
        .map(|s| (&*s.id, of(&s.sources[0]).0))
        .collect();
    for a in ran.actions.iter().filter(|a| a.kind == ActionKind::Process) {
        let (cause, is_plain) = of(&a.sources[0]);
        score.followed += usize::from(a.followed);
        let Some(id) = a.session.as_deref() else {
            score.missed += usize::from(cause.is_some() && is_plain);
            continue;
        };
        if a.logon == Some(LogonId(SYSTEM)) {
            continue;
        }
        let is_right = cause.is_some() && owners[id] == cause;
        if a.link == Link::Exact {
            assert!(
                is_right,
                "{kind:?} {seed}: {cause:?} {:?}\n{a:#?}",
                owners[id]
            );
            score.exact += 1;
        } else if is_right {
            score.weak += 1;
        } else {
            // Its basis says how it can be wrong.
            let says = ["cannot be ruled out", "known only by its process ID"];
            assert!(says.iter().any(|why| a.basis.contains(why)), "{a:#?}");
            score.weak_wrong += 1;
        }
    }
}

const DAY: Kind = Kind {
    sysmon: true,
    kernel: true,
    ids: 60,
    lost: 0,
    recovered: 0,
    restart: true,
    rolled: false,
};

fn days(kind: Kind) -> Score {
    let count = std::env::var("TRACE_WORLDS").ok();
    let count = count.and_then(|n| n.parse().ok()).unwrap_or(40);
    let mut score = Score::default();
    for seed in 1..=count {
        check(kind, seed, &mut score);
    }
    println!("{kind:?}\n    {score:?}");
    // An ID alone tells no parent when a restart may lie between.
    let can_follow = kind.sysmon || !kind.rolled;
    assert_eq!(score.followed > 0, can_follow, "{score:?}");
    score
}

const LOGS: [(bool, bool); 3] = [(true, true), (true, false), (false, true)];

#[test]
fn with_all_records_what_a_session_starts_is_of_it() {
    for (sysmon, kernel) in LOGS {
        for ids in [60, 14] {
            let score = days(Kind {
                sysmon,
                kernel,
                ids,
                ..DAY
            });
            assert_eq!(score.weak_wrong, 0);
            // A 4688 alone cannot tell for whom SYSTEM's service made one.
            assert!(!sysmon || score.missed + score.weak == 0, "{score:?}");
        }
    }
}

#[test]
fn with_records_lost_no_exact_session_is_wrong() {
    for (sysmon, kernel) in LOGS {
        for (ids, lost, recovered, rolled) in [
            (60, 25, 0, false),
            (14, 25, 20, false),
            (14, 60, 20, false),
            (14, 0, 0, true),
            (14, 25, 20, true),
        ] {
            let score = days(Kind {
                sysmon,
                kernel,
                ids,
                lost,
                recovered,
                rolled,
                ..DAY
            });
            if rolled {
                assert_eq!(score.exact, 0);
            } else {
                assert!(score.weak_wrong * 50 <= score.exact, "{score:?}");
            }
        }
    }
}
