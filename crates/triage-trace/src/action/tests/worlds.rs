//! Random days on one host whose truth is known, against the sessions and
//! parents that `link_actions` gives what ran.

use super::*;
use chrono::TimeDelta;
use std::collections::{BTreeMap, HashMap, HashSet};

const DAY: i64 = 24 * 3_600_000;
const NOBODY: u32 = 4;
const SCM: u32 = 700;
const SCHEDULER: u32 = 900;
const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
const SCHEDULE: &str = r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule";

struct Random(u64);

impl Random {
    fn below(&mut self, n: i64) -> i64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as i64 % n
    }

    fn percent(&mut self, chance: i64) -> bool {
        self.below(100) < chance
    }
}

/// What a kind of day is like; chances are in percent.
#[derive(Clone, Copy)]
struct Kind {
    sessions: i64,
    /// The most minutes between two session starts, and in one session.
    spread: i64,
    length: i64,
    restarts: i64,
    /// How many logon IDs a boot has, and how many process IDs and images.
    logons: i64,
    pids: i64,
    images: i64,
    /// How often a process has a 4688 and a Sysmon 1, and a service a 4697.
    kernel: i64,
    sysmon: i64,
    installs: i64,
    /// Records that are gone.
    lost: i64,
    /// Services and tasks whose own start is gone, with all that names it.
    unseen: i64,
    /// The System log starts somewhere in the day.
    rolled: bool,
    /// Sysmon records that know no parent but its process ID, and 4688 that
    /// do not name it.
    orphans: i64,
    nameless: i64,
}

const ORDINARY: Kind = Kind {
    sessions: 8,
    spread: 90,
    length: 60,
    restarts: 1,
    logons: 1 << 30,
    pids: 4000,
    images: 40,
    kernel: 100,
    sysmon: 50,
    installs: 100,
    lost: 0,
    unseen: 10,
    rolled: false,
    orphans: 0,
    nameless: 0,
};
const CROWDED: Kind = Kind {
    sessions: 12,
    spread: 4,
    length: 10,
    restarts: 2,
    logons: 14,
    pids: 9,
    images: 3,
    unseen: 0,
    ..ORDINARY
};
const LOSSY: Kind = Kind {
    lost: 25,
    ..CROWDED
};
const ROLLED: Kind = Kind {
    rolled: true,
    ..LOSSY
};
const SYSMON_ONLY: Kind = Kind {
    kernel: 0,
    sysmon: 100,
    ..LOSSY
};

/// Sysmon that started late: half of what runs has no parent that it knows,
/// and process IDs are used again within minutes.
const ORPHANS: Kind = Kind {
    kernel: 0,
    sysmon: 100,
    orphans: 50,
    ..CROWDED
};
const NAMELESS: Kind = Kind {
    nameless: 50,
    ..CROWDED
};

/// Windows as it is delivered: neither processes nor 4697 are audited.
const DEFAULT: Kind = Kind {
    kernel: 0,
    sysmon: 0,
    installs: 0,
    logons: ORDINARY.logons,
    ..CROWDED
};

struct Who {
    user: usize,
    logon: u64,
    remote: bool,
    system: bool,
    boot: usize,
    end: i64,
}

/// What a record is about.
#[derive(Clone, Debug)]
struct Truth {
    thing: usize,
    /// The session whose logon it ran under, and the one that caused it.
    ran_in: usize,
    cause: usize,
    parent: Option<usize>,
    /// Whether its records say that its parent is not known.
    orphan: bool,
    /// The service or the task that a process was started as.
    service: Option<usize>,
    /// Whether that began more than a minute after its installation, or this
    /// follows from one that did.
    late: bool,
    /// The service or the task that this is or comes from.
    from: Option<usize>,
    /// All installations and tasks that led to it, the first one first.
    chain: Vec<usize>,
    /// Of an installation or a task, the program that asked for it.
    asker: String,
    /// Whether a server started it for someone, or it comes from one of these.
    shell: bool,
    /// Whether it is one of Windows' own services.
    host: bool,
    /// Whether it comes from a service in svchost.exe, and which cannot be
    /// told without a command line.
    limit: bool,
}

/// Who installs a service or creates a task, and from which process.
#[derive(Clone, Copy)]
struct Maker {
    ran_in: usize,
    cause: usize,
    process: Option<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum What {
    Any,
    /// One that takes requests, and what it starts for one.
    Server,
    Shell,
    /// svchost.exe with a service of Windows.
    Host,
}

#[derive(Clone, Copy)]
struct Run {
    ran_in: usize,
    cause: usize,
    parent: Option<usize>,
    service: Option<usize>,
    what: What,
}

#[derive(Clone)]
enum Todo {
    Process(Run),
    Service(Maker),
    /// The same service once more, as an update does.
    Again(Maker, usize),
    Task(Maker),
    Share(usize),
    Script(usize),
    Wmi(usize),
}

/// What starts as a service or a task, and when that was installed.
struct Installed {
    image: String,
    line: String,
    name: String,
    command: String,
    at: i64,
    boot: usize,
    is_task: bool,
    chain: Vec<usize>,
    /// Whether its own record is enough to tell that it is no work of Windows.
    by_user: bool,
    /// As the [`Truth`] of what put it there.
    late: bool,
    limit: bool,
}

struct Process {
    pid: u32,
    parent: u32,
    image: String,
    line: String,
    unseen: bool,
    guid: String,
    truth: Truth,
    ends: i64,
}

struct Day {
    random: Random,
    kind: Kind,
    who: Vec<Who>,
    boots: Vec<i64>,
    system_from: i64,
    events: Vec<RawEvent>,
    truth: Vec<Truth>,
    processes: Vec<Process>,
    things: usize,
    services: HashMap<usize, Installed>,
    /// Whether the policy to record command lines in 4688 is on.
    lines: bool,
    /// Whether 4697 and 4698 give the process that asked.
    clients: bool,
    /// Whether SYSTEM's first logon in a boot is of type 0, as it is on most
    /// versions of Windows.
    boot_logons: bool,
    todo: BTreeMap<(i64, usize), Todo>,
}

fn at(ms: i64) -> DateTime<Utc> {
    time("00:00:00") + TimeDelta::milliseconds(ms)
}

fn name(user: usize) -> String {
    format!("user{user}")
}

fn sid(user: usize) -> String {
    format!("S-1-5-21-1-2-3-{user}")
}

impl Day {
    fn new(seed: u64, kind: Kind) -> Day {
        let mut day = Day {
            random: Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            kind,
            who: Vec::new(),
            boots: vec![0],
            system_from: 0,
            events: Vec::new(),
            truth: Vec::new(),
            processes: Vec::new(),
            things: 0,
            services: HashMap::new(),
            lines: false,
            clients: false,
            boot_logons: false,
            todo: BTreeMap::new(),
        };
        day.lines = day.random.percent(50);
        day.clients = day.random.percent(50);
        day.boot_logons = day.random.percent(50);
        day.plan();
        while let Some(((t, _), todo)) = day.todo.pop_first() {
            day.act(t, todo);
        }
        day
    }

    fn emit(&mut self, t: i64, mut e: RawEvent, truth: Truth) {
        let gone =
            self.random.percent(self.kind.lost) || (e.channel == "System" && t < self.system_from);
        if !gone {
            e.time = at(t);
            e.record_id = self.truth.len() as u64;
            self.truth.push(truth);
            self.events.push(e);
        }
    }

    fn later(&mut self, t: i64, todo: Todo) {
        let order = self.things;
        self.things += 1;
        self.todo.insert((t, order), todo);
    }

    fn thing(&mut self) -> usize {
        self.things += 1;
        self.things
    }

    fn about(&mut self, session: usize) -> Truth {
        Truth {
            thing: self.thing(),
            ran_in: session,
            cause: session,
            parent: None,
            orphan: false,
            service: None,
            late: false,
            from: None,
            chain: Vec::new(),
            asker: String::new(),
            shell: false,
            host: false,
            limit: false,
        }
    }

    fn plan(&mut self) {
        let kind = self.kind;
        let end = kind.sessions * kind.spread * 60_000 + 3_600_000;
        for _ in 0..self.random.below(kind.restarts + 1) {
            let t = 600_000 + self.random.below(end.min(DAY) - 600_000);
            if self.boots.iter().all(|b| (t - b).abs() > 300_000) {
                self.boots.push(t);
            }
        }
        self.boots.sort_unstable();
        if kind.rolled {
            self.system_from = self.random.below(end.min(DAY));
        }
        for (boot, start) in self.boots.clone().into_iter().enumerate() {
            let next = self.boots.get(boot + 1).copied().unwrap_or(DAY);
            let truth = self.about(usize::MAX);
            // Losing one inside what the log covers would break its promise.
            let lost = std::mem::replace(&mut self.kind.lost, 0);
            self.emit(start, ev("System", 12, "2026-03-11T00:00:00Z", &[]), truth);
            self.kind.lost = lost;
            self.session(boot, start + 1000, next, true);
            self.scheduler(start + 1500, self.who.len() - 1);
        }
        let mut t = 0;
        for _ in 0..kind.sessions {
            t += 1 + self.random.below(kind.spread * 60_000);
            let boot = self.boots.partition_point(|&b| b <= t) - 1;
            let next = self.boots.get(boot + 1).copied().unwrap_or(DAY);
            let length = 60_000 + self.random.below(kind.length * 60_000);
            if t + 5000 < next && t > self.boots[boot] + 5000 {
                self.session(boot, t, next.min(t + length), false);
            }
        }
    }

    fn session(&mut self, boot: usize, start: i64, end: i64, system: bool) {
        let me = self.who.len();
        // Within one boot Windows gives each session its own ID.
        let taken = |logon| self.who.iter().any(|w| w.boot == boot && w.logon == logon);
        let logon = loop {
            let logon = 0x1000 + self.random.below(self.kind.logons) as u64;
            if system || !taken(logon) {
                break if system { 0x3e7 } else { logon };
            }
        };
        let service = !system && self.random.percent(15);
        let who = Who {
            user: self.random.below(4) as usize,
            logon,
            remote: !system && !service && self.random.percent(70),
            system,
            boot,
            end,
        };
        let (user, sid) = (name(who.user), sid(who.user));
        let id = format!("{logon:#x}");
        let fields = [
            ("TargetUserName", if system { "SYSTEM" } else { &user }),
            (
                "TargetDomainName",
                if system { "NT AUTHORITY" } else { "CORP" },
            ),
            ("TargetUserSid", if system { "S-1-5-18" } else { &sid }),
            ("TargetLogonId", &id),
            (
                "LogonType",
                if system || service {
                    "5"
                } else if who.remote {
                    "3"
                } else {
                    "2"
                },
            ),
            ("IpAddress", if who.remote { "10.0.0.9" } else { "-" }),
        ];
        let logon = event("Security", 4624, "00:00:00", &fields);
        self.who.push(who);
        let truth = self.about(me);
        let mut first = logon.clone();
        if system && self.boot_logons {
            first = with(first, &[("LogonType", "0")]);
        }
        self.emit(start, first, truth.clone());
        if system {
            self.emit(start + (end - start) / 2, logon, truth);
        } else if !self.boots.contains(&end) && end < DAY {
            let mut off = logoff("00:00:00", &id);
            off.fields = crate::Fields::from_pairs(&fields);
            self.emit(end, off, truth);
        }
        let maker = Maker {
            ran_in: me,
            cause: me,
            process: None,
        };
        for _ in 0..2 + self.random.below(6) {
            // A process can be written before its own logon.
            let t = start - 500 + self.random.below(end - start - 1000);
            let todo = match self.random.below(10) {
                0 => Todo::Service(maker),
                1 => Todo::Task(maker),
                2 | 3 => Todo::Share(me),
                n => Todo::Process(Run {
                    ran_in: me,
                    cause: me,
                    parent: None,
                    service: None,
                    what: match n {
                        4 if system || service => What::Server,
                        5 if system && self.lines => What::Host,
                        _ => What::Any,
                    },
                }),
            };
            let early = matches!(todo, Todo::Process(_)) && !system;
            self.later(if early { t } else { t.max(start + 1) }, todo);
        }
    }

    fn act(&mut self, t: i64, todo: Todo) {
        match todo {
            Todo::Process(run) => self.process(t, run),
            Todo::Service(maker) => {
                let name = format!("svc{}", self.thing());
                let (command, image, line) = self.command(&name);
                self.service(t, maker, [name, command, image, line]);
            }
            Todo::Again(maker, thing) => {
                let Installed {
                    name,
                    command,
                    image,
                    line,
                    ..
                } = &self.services[&thing];
                let same = [name, command, image, line].map(String::clone);
                self.service(t, maker, same);
            }
            Todo::Task(maker) => self.task(t, maker),
            Todo::Share(session) => {
                let id = format!("{:#x}", self.who[session].logon);
                let user = name(self.who[session].user);
                for _ in 0..1 + self.random.below(4) {
                    let truth = self.about(session);
                    let after = t + self.random.below(400_000);
                    if after < self.who[session].end {
                        let e = file("00:00:00", &id, r"\\*\C$", "a", "0x1");
                        let e = with(e, &[("SubjectUserName", &user)]);
                        self.emit(after, e, truth);
                    }
                }
            }
            Todo::Script(process) => {
                let p = &self.processes[process];
                let truth = p.truth.clone();
                let who = &self.who[truth.ran_in];
                let user = if who.system {
                    "S-1-5-18".into()
                } else {
                    sid(who.user)
                };
                let mut e = script("00:00:00", p.pid, "", ("1", "1"), "x");
                e.user_sid = user;
                self.emit(t, e, truth);
            }
            Todo::Wmi(process) => {
                let p = &self.processes[process];
                let truth = p.truth.clone();
                let who = &self.who[truth.ran_in];
                let user = if who.system {
                    r"NT AUTHORITY\SYSTEM".to_owned()
                } else {
                    format!(r"CORP\{}", name(who.user))
                };
                let pid = p.pid.to_string();
                let machine = [("ClientMachine", "WS01"), ("User", &*user)];
                let [machine, user] = machine;
                let query = [machine, user, ("Processid", &*pid), ("Query", "q")];
                let failed = [machine, user, ("ClientProcessId", &*pid)];
                let query = event(WMI, 5860, "00:00:00", &query);
                let failed = event(WMI, 5858, "00:00:00", &failed);
                self.emit(t, query, truth.clone());
                self.emit(t + 1, failed, truth);
            }
        }
    }

    /// The command of a service, its program, and the command line it gets.
    fn command(&mut self, name: &str) -> (String, String, String) {
        let n = self.random.below(self.kind.images);
        let shell = r"C:\Windows\System32\cmd.exe";
        let same = |path: String| (path.clone(), path.clone(), path);
        let stands_for = |command: String, path: String| (command, path.clone(), path);
        match self.random.below(8) {
            0 => stands_for(
                format!(r"%ProgramData%\s{n}.exe"),
                format!(r"C:\ProgramData\s{n}.exe"),
            ),
            1 => stands_for(
                format!(r"%ProgramFiles(x86)%\a b\s{n}.exe"),
                format!(r"C:\Program Files (x86)\a b\s{n}.exe"),
            ),
            2 => (
                format!(r"%COMSPEC% /Q /c %SystemDrive%\s{n}.exe > %TEMP%\o"),
                shell.to_owned(),
                format!(r"{shell} /Q /c C:\s{n}.exe > C:\Windows\TEMP\o"),
            ),
            3 => (
                format!(r"cmd /c C:\s{n}.exe -x"),
                shell.to_owned(),
                format!(r"cmd /c C:\s{n}.exe -x"),
            ),
            4 => {
                let line = format!("{SVCHOST} -k g{n}");
                // Older versions do not tell it.
                let told = self.clients || self.random.percent(50);
                let told = if told {
                    format!(" -s {name}")
                } else {
                    String::new()
                };
                (
                    format!(r"%SystemRoot%\System32\svchost.exe -k g{n}"),
                    SVCHOST.to_owned(),
                    line + &told,
                )
            }
            5 => {
                let image = r"C:\Windows\Temp\svchost.exe";
                let line = format!("{image} -k g{n}");
                (line.clone(), image.to_owned(), line)
            }
            _ => same(format!(r"C:\Windows\s{n}.exe")),
        }
    }

    /// The process of the Task Scheduler.
    fn scheduler(&mut self, t: i64, system: usize) {
        let truth = self.about(system);
        let ids = (SCHEDULER, SCM);
        let line = if self.lines { SCHEDULE } else { "" };
        let e = created_by("00:00:00", SVCHOST, "0x3e7", ids, SERVICES);
        let e = with(e, &[("CommandLine", line), ("SubjectUserName", "WS01$")]);
        if self.kind.kernel == 100 {
            self.emit(t, e, truth.clone());
        }
        self.processes.push(Process {
            pid: SCHEDULER,
            parent: SCM,
            image: SVCHOST.to_owned(),
            line: SCHEDULE.to_owned(),
            unseen: false,
            guid: String::new(),
            truth,
            ends: self.who[system].end,
        });
    }

    /// What Windows writes of who asked, its parent, and that program:
    /// `ClientProcessId` is 0 for a caller on another computer.
    fn client(&self, maker: Maker) -> [String; 3] {
        match maker.process {
            _ if !self.clients => Default::default(),
            Some(process) => {
                let p = &self.processes[process];
                [p.pid.to_string(), p.parent.to_string(), p.image.clone()]
            }
            None if self.who[maker.ran_in].system => {
                [SCHEDULER.to_string(), SCM.to_string(), SVCHOST.to_owned()]
            }
            None => ["0".to_owned(), "0".to_owned(), String::new()],
        }
    }

    fn truth_of(&mut self, maker: Maker) -> Truth {
        let mut truth = self.about(maker.ran_in);
        truth.cause = maker.cause;
        if let Some(process) = maker.process {
            truth.from = self.processes[process].truth.from;
            truth.late = self.processes[process].truth.late;
            truth.limit = self.processes[process].truth.limit;
            truth.chain = self.processes[process].truth.chain.clone();
        }
        truth.chain.push(truth.thing);
        [_, _, truth.asker] = self.client(maker);
        truth
    }

    /// Starts what `maker` put in place: soon, later, or after a restart.
    fn start(&mut self, thing: usize, maker: Maker, soon: i64) {
        let boot = self.who[maker.ran_in].boot;
        let next = self.boots.get(boot + 1).copied();
        let again = next.filter(|_| self.random.percent(25));
        let (start, boot) = match again {
            Some(next) => (next + 3000 + self.random.below(600_000), boot + 1),
            None => (soon, boot),
        };
        // No task runs before the scheduler does.
        let start = match self.boots.get(boot) {
            Some(began) if self.services[&thing].is_task => start.max(began + 2000),
            _ => start,
        };
        let system = self.who.iter().position(|w| w.system && w.boot == boot);
        // A task can run in the desktop of its user.
        let own = self.services[&thing].is_task && again.is_none() && self.random.percent(30);
        let own = own && start < self.who[maker.ran_in].end;
        let todo = Todo::Process(Run {
            ran_in: if own {
                maker.ran_in
            } else {
                system.unwrap_or(maker.ran_in)
            },
            cause: maker.cause,
            parent: None,
            service: Some(thing),
            what: What::Any,
        });
        self.later(start, todo);
    }

    fn task(&mut self, t: i64, maker: Maker) {
        let id = format!("{:#x}", self.who[maker.ran_in].logon);
        let user = name(self.who[maker.ran_in].user);
        let truth = self.truth_of(maker);
        let n = self.random.below(self.kind.images);
        let shell = r"C:\Windows\System32\cmd.exe";
        let (command, arguments, image, line) = match self.random.below(4) {
            // As atexec does.
            0 => (
                "cmd.exe".to_owned(),
                format!(r"/C s{n} &gt; %windir%\Temp\{n}.tmp 2&gt;&amp;1"),
                shell.to_owned(),
                format!(r"cmd.exe /C s{n} > C:\Windows\Temp\{n}.tmp 2>&1"),
            ),
            1 => (
                format!(r"C:\a b\t{n}.bat"),
                "x".to_owned(),
                shell.to_owned(),
                format!(r#"C:\Windows\SYSTEM32\cmd.exe /c "C:\a b\t{n}.bat" x"#),
            ),
            _ => (
                format!(r"%ProgramData%\t{n}.exe"),
                "-x".to_owned(),
                format!(r"C:\ProgramData\t{n}.exe"),
                format!(r#""C:\ProgramData\t{n}.exe" -x"#),
            ),
        };
        let xml = format!(
            "<Task><Actions><Exec><Command>{command}</Command>\
             <Arguments>{arguments}</Arguments></Exec></Actions></Task>"
        );
        let (event_id, content) = if self.random.percent(80) {
            (4698, "TaskContent")
        } else {
            (4702, "TaskContentNew")
        };
        let [client, parent, _] = self.client(maker);
        let fields = [
            ("ParentProcessId", &*parent),
            ("SubjectLogonId", &*id),
            ("SubjectUserName", &*user),
            ("TaskName", &*format!(r"\T{}", truth.thing)),
            (content, &*xml),
            ("ClientProcessId", &*client),
        ];
        let installed = Installed {
            image,
            line,
            name: String::new(),
            command: String::new(),
            chain: truth.chain.clone(),
            at: t,
            boot: self.who[maker.ran_in].boot,
            is_task: true,
            late: truth.late,
            limit: truth.limit,
            by_user: !self.who[maker.ran_in].system,
        };
        self.services.insert(truth.thing, installed);
        self.emit(
            t,
            event("Security", event_id, "00:00:00", &fields),
            truth.clone(),
        );
        let late = self.random.percent(30);
        let soon = t + 1 + self.random.below(if late { 1_800_000 } else { 3000 });
        self.start(truth.thing, maker, soon);
    }

    /// `made` is its name and what [`Day::command`] gives for it.
    fn service(&mut self, t: i64, maker: Maker, made: [String; 4]) {
        let who = &self.who[maker.ran_in];
        let id = format!("{:#x}", who.logon);
        let user = if who.system {
            "S-1-5-18".into()
        } else {
            sid(who.user)
        };
        let who_name = name(who.user);
        let (boot, by_user) = (who.boot, !who.system);
        let truth = self.truth_of(maker);
        let [name, command, image, line] = made;
        let installed = Installed {
            image,
            line,
            name: name.clone(),
            command: command.clone(),
            chain: truth.chain.clone(),
            at: t,
            boot,
            is_task: false,
            late: truth.late,
            limit: truth.limit,
            by_user,
        };
        self.services.insert(truth.thing, installed);
        // The first Windows 10 does not write the parent.
        let [client, ..] = self.client(maker);
        let mut security = service("00:00:00", &name, &command, &id);
        security.fields = crate::Fields::from_pairs(&[
            ("ServiceName", &name),
            ("ServiceFileName", &command),
            ("SubjectLogonId", &id),
            ("SubjectUserSid", &user),
            ("SubjectUserName", &who_name),
            ("ClientProcessId", &client),
        ]);
        let mut scm = by(service_7045("00:00:00", &name, &command), &user, SCM);
        scm.fields = crate::Fields::from_pairs(&[("ServiceName", &name), ("ImagePath", &command)]);
        if self.random.percent(self.kind.installs) {
            self.emit(t, security, truth.clone());
        }
        let shutdown = self.boots.get(boot + 1).copied().unwrap_or(DAY);
        let after = (t + self.random.below(900)).min(shutdown - 1);
        self.emit(after, scm, truth.clone());
        // Some are started by hand, much later.
        let late = self.random.percent(20);
        let start = after + 1 + self.random.below(if late { 1_800_000 } else { 70_000 });
        self.start(truth.thing, maker, start);
    }

    fn process(&mut self, t: i64, run: Run) {
        let Run {
            ran_in,
            cause,
            parent,
            service,
            what,
        } = run;
        self.processes
            .iter_mut()
            .filter(|p| p.ends <= t)
            .for_each(|p| p.pid = 0);
        let free = (0..50).find_map(|_| {
            let pid = 1000 + 4 * self.random.below(self.kind.pids) as u32;
            self.processes.iter().all(|p| p.pid != pid).then_some(pid)
        });
        let unseen = service.is_some() && self.random.percent(self.kind.unseen);
        // Then nothing else may be taken for it.
        let free = if unseen {
            Some(100_000 + 4 * self.processes.len() as u32)
        } else {
            free
        };
        let Some(pid) = free.filter(|_| t < self.who[ran_in].end) else {
            return;
        };
        let parent = parent.filter(|&p| self.processes[p].ends > t);
        let (image, line) = match service.and_then(|s| self.services.get(&s)) {
            Some(service) => (service.image.clone(), service.line.clone()),
            None if what == What::Server => {
                let server = match self.random.below(3) {
                    0 => r"C:\Windows\System32\inetsrv\w3wp.exe",
                    1 => r"C:\Program Files\SQL\sqlservr.exe",
                    _ => r"C:\xampp\srv.exe",
                };
                (server.to_owned(), format!("{server} -x"))
            }
            None if what == What::Shell => {
                let program = if self.random.percent(50) {
                    "cmd"
                } else {
                    "whoami"
                };
                let image = format!(r"C:\Windows\System32\{program}.exe");
                (image, program.to_owned())
            }
            None if what == What::Host => {
                let n = self.random.below(self.kind.images);
                let line = format!("{SVCHOST} -k g{n} -s win{n}");
                (SVCHOST.to_owned(), line)
            }
            None => {
                let image = format!(r"C:\Windows\p{}.exe", self.random.below(self.kind.images));
                (image.clone(), format!("{image} -x"))
            }
        };
        let mut truth = self.about(ran_in);
        truth.cause = cause;
        let is_task = service.is_some_and(|s| self.services[&s].is_task);
        let boot = |session: usize| self.who[session].boot;
        let schedules = |p: &Process| p.pid == SCHEDULER && boot(p.truth.ran_in) == boot(ran_in);
        let scheduler = self.processes.iter().position(schedules);
        let above = parent.or(scheduler.filter(|_| is_task));
        let above = above.map(|p| &self.processes[p]);
        truth.parent = above.filter(|p| !p.unseen).map(|p| p.truth.thing);
        truth.host = what == What::Host;
        truth.shell = what == What::Shell || above.is_some_and(|p| p.truth.shell);
        truth.limit = image == SVCHOST && !truth.host && (unseen || !self.lines)
            || above.is_some_and(|p| p.truth.limit)
            || service.is_some_and(|s| self.services[&s].limit);
        let after_unseen = above.is_some_and(|p| p.unseen);
        truth.service = service;
        truth.late = after_unseen
            || parent.is_some_and(|p| self.processes[p].truth.late)
            || service.is_some_and(|s| {
                let service = &self.services[&s];
                service.late || t - service.at > 60_000 || self.who[ran_in].boot != service.boot
            });
        truth.from = service.or(parent.and_then(|p| self.processes[p].truth.from));
        truth.chain = match (service, parent) {
            (Some(thing), _) => self.services[&thing].chain.clone(),
            (None, Some(parent)) => self.processes[parent].truth.chain.clone(),
            _ => Vec::new(),
        };
        let none = "00000000-0000-0000-0000-000000000000".to_owned();
        let (ppid, parent_image, parent_guid) = match (parent, service) {
            (Some(p), _) => {
                let p = &self.processes[p];
                (p.pid, p.image.clone(), p.guid.clone())
            }
            (None, Some(s)) if self.services[&s].is_task => (SCHEDULER, SVCHOST.to_owned(), none),
            (None, Some(_)) => (SCM, SERVICES.to_owned(), none),
            _ if matches!(what, What::Server | What::Host) => (SCM, SERVICES.to_owned(), none),
            _ => (NOBODY, String::new(), none),
        };
        // It holds the second that the process started in.
        let start = at(t).timestamp();
        let (low, high) = (start & 0xffff, start >> 16);
        let guid = format!("{:08x}-{low:04x}-{high:04x}-1111-111111111111", truth.thing);
        // The records are there, but they say less.
        let nameless = self.random.percent(self.kind.nameless);
        truth.orphan = self.random.percent(self.kind.orphans);
        // Then nothing tells what started it, but its own program.
        truth.limit |= truth.orphan && service.is_none();
        let parent_line = match parent {
            Some(p) => self.processes[p].line.clone(),
            None if ppid == SCHEDULER => SCHEDULE.to_owned(),
            None => String::new(),
        };
        let id = format!("{:#x}", self.who[ran_in].logon);
        let user = name(self.who[ran_in].user);
        let ids = (pid, ppid);
        // A broker starts it as SYSTEM for the user, or the user does.
        let brokered = self.random.percent(30);
        let kernel = with(
            created_by("00:00:00", &image, &id, ids, &parent_image),
            &if brokered {
                [
                    ("SubjectLogonId", "0x3e7"),
                    ("SubjectUserName", "WS01$"),
                    ("TargetLogonId", &*id),
                    ("TargetUserName", &*user),
                ]
            } else {
                [
                    ("SubjectLogonId", &*id),
                    ("SubjectUserName", &*user),
                    ("TargetLogonId", "0x0"),
                    ("TargetUserName", "-"),
                ]
            },
        );
        let recorded = if self.lines { &*line } else { "" };
        let mut kernel = with(kernel, &[("CommandLine", recorded)]);
        if nameless {
            kernel = with(kernel, &[("ParentProcessName", "-")]);
        }
        let mut monitor = with(
            sysmon("00:00:00", &image, &id, ids),
            &[
                ("CommandLine", &*line),
                ("User", &*format!(r"CORP\{user}")),
                ("ProcessGuid", &*guid),
                ("ParentProcessGuid", &*parent_guid),
                ("ParentImage", &*parent_image),
                ("ParentCommandLine", &*parent_line),
            ],
        );
        if truth.orphan {
            let none = "00000000-0000-0000-0000-000000000000";
            let unknown = [
                ("ParentProcessGuid", none),
                ("ParentImage", "-"),
                ("ParentCommandLine", "-"),
            ];
            monitor = with(monitor, &unknown);
        }
        if !unseen && self.random.percent(self.kind.kernel) {
            self.emit(t, kernel, truth.clone());
        }
        if !unseen && t + 1 < self.who[ran_in].end && self.random.percent(self.kind.sysmon) {
            self.emit(t + 1, monitor, truth.clone());
        }
        let me = self.processes.len();
        // Nothing outlives its session.
        let ends = self.who[ran_in]
            .end
            .min(t + 10 + self.random.below(600_000));
        self.processes.push(Process {
            pid,
            parent: ppid,
            image,
            line,
            unseen,
            guid,
            truth,
            ends,
        });
        let child = Todo::Process(Run {
            ran_in,
            cause,
            parent: Some(me),
            service: None,
            what: if what == What::Server {
                What::Shell
            } else {
                What::Any
            },
        });
        for _ in 0..self.random.below(3) {
            let when = t + 2 + self.random.below(ends - t);
            let maker = Maker {
                ran_in,
                cause,
                process: Some(me),
            };
            let chains = cause != ran_in && self.random.percent(15);
            let todo = match self.random.below(4) {
                // Its own work would name a process that is not there.
                _ if unseen || what == What::Server => child.clone(),
                0 if chains => match service.filter(|s| !self.services[s].is_task) {
                    Some(same) if self.random.percent(50) => Todo::Again(maker, same),
                    _ => Todo::Service(maker),
                },
                1 if chains => Todo::Task(maker),
                0 => Todo::Script(me),
                1 => Todo::Wmi(me),
                _ => child.clone(),
            };
            if when < ends {
                self.later(when, todo);
            }
        }
    }

    fn host(&self) -> Host {
        let mut host = host_covering(Vec::new(), "00:00:00");
        host.events = self.events.clone();
        host.events.sort_by_key(|e| (e.time, e.record_id));
        let covered = (at(self.system_from), at(DAY));
        host.boots = BootMap::with_system_spans(&host.events, &[covered]);
        host
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq)]
struct Score {
    actions: usize,
    exact: usize,
    by_time: usize,
    /// Those with no session because their service started late, or because
    /// who asked for it, or what ran it, is not recorded.
    late: usize,
    /// Of `by_time`, those of a session that neither ran nor caused it.
    wrong: usize,
    /// Records backing up an action that they are not about.
    wrong_sources: usize,
    parents: usize,
    /// Parents that are wrong because the true one's record is gone.
    wrong_parents: usize,
    /// Service processes of another's making, and those shown as such.
    services: usize,
    followed: usize,
    /// Actions that must not pass for Windows' own.
    installed: usize,
    /// Those of Windows itself, and how many of them are shown.
    own: usize,
    noise: usize,
    /// What servers started for someone, and what comes from that.
    shells: usize,
    /// What was installed under a built-in logon by nobody known.
    unproven: usize,
    /// Actions with an origin, those whose origin is no part of what led to
    /// them or a later one than the first, and what an installation started
    /// that has none.
    origins: usize,
    wrong_origins: usize,
    later_origins: usize,
    no_origins: usize,
}

/// Every promise that holds in any world, and the rates of the rest.
fn check(day: &Day, score: &mut Score) {
    let host = day.host();
    let ran = run_host(&host);
    let owner: HashMap<&str, usize> = ran
        .sessions
        .iter()
        .map(|s| {
            let first = s.sources[0].record_id.unwrap() as usize;
            (s.id.as_str(), day.truth[first].ran_in)
        })
        .collect();
    let thing: HashMap<&str, usize> = ran
        .actions
        .iter()
        .map(|a| (a.id.as_str(), day.truth[records(a)[0] as usize].thing))
        .collect();
    let sessions = ran.actions.iter();
    let sessions = sessions.map(|a| (a.id.as_str(), a.session.as_deref()));
    let sessions: HashMap<&str, Option<&str>> = sessions.collect();
    assert_eq!(thing.len(), ran.actions.len(), "an id names two actions");
    let recorded = |thing: usize| {
        let of = |e: &&RawEvent| {
            matches!(e.event_id, 1 | 4688) && day.truth[e.record_id as usize].thing == thing
        };
        host.events.iter().any(|e| of(&e))
    };

    let failed_wmi = host.events.iter().filter(|e| e.event_id == 5858);
    let failed_wmi: HashSet<u64> = failed_wmi.map(|e| e.record_id).collect();
    let mut used = HashSet::new();
    for a in &ran.actions {
        score.actions += 1;
        assert!(!a.basis.is_empty());
        for record in records(a) {
            assert!(used.insert(record), "record {record} is in two actions");
            let truth = &day.truth[record as usize];
            let own = truth.thing == thing[a.id.as_str()];
            if failed_wmi.contains(&record) || a.kind == ActionKind::Service && !own {
                // It names a process ID, whose own record may be gone.
                assert!(own || day.kind.lost > 0, "{a:#?}");
                score.wrong_sources += usize::from(!own);
                continue;
            }
            if a.kind == ActionKind::Process && !own {
                // Two alike within two seconds, each with one record left.
                assert!(day.kind.lost > 0, "{a:#?}");
                score.wrong_sources += 1;
            }
            if let Some(session) = &a.session {
                let found = owner[session.as_str()];
                match a.link {
                    Link::Exact => assert_eq!(found, truth.ran_in, "{a:#?}"),
                    Link::TimeOnly => {
                        // With a restart lost, two boots' SYSTEM look like one.
                        let system = day.who[found].system && day.who[truth.cause].system;
                        // Where the process behind it is not recorded, or its
                        // records can be gone, the session it ran in is as
                        // much as can be told.
                        let untold = a.kind != ActionKind::Process && a.parent.is_none();
                        let ran = untold || truth.limit || day.kind.lost > 0;
                        let right = found == truth.cause || system || ran && found == truth.ran_in;
                        // Only one that began too late to be tied to its own
                        // installation, or when records are gone.
                        assert!(right || truth.late || day.kind.lost > 0, "{a:#?}");
                        score.wrong += usize::from(!right);
                    }
                }
            } else {
                // Only its own record can say which logon it was.
                let by_id = a.logon.is_some() && a.basis.contains(" by its ");
                assert!(a.link == Link::TimeOnly || by_id, "{a:#?}");
            }
        }
        match (a.session.is_some(), a.link) {
            (true, Link::Exact) => score.exact += 1,
            (true, Link::TimeOnly) => score.by_time += 1,
            _ => {
                let late = day.truth[records(a)[0] as usize].late;
                let told = late || a.basis.contains("recorded");
                score.late += usize::from(told);
            }
        }
        let truth = &day.truth[records(a)[0] as usize];
        if a.kind == ActionKind::Process {
            if let Some(parent) = &a.parent {
                score.parents += 1;
                if Some(thing[parent.as_str()]) != truth.parent {
                    // Or it shares an action with one just like it.
                    let shared = ran
                        .actions
                        .iter()
                        .find(|p| p.id == *parent)
                        .is_some_and(|p| {
                            let things = records(p).into_iter();
                            let mut things = things.map(|r| day.truth[r as usize].thing);
                            things.any(|thing| Some(thing) == truth.parent)
                        });
                    let lost = shared || truth.parent.is_none_or(|p| !recorded(p));
                    assert!(lost, "a wrong parent with the right one at hand: {a:#?}");
                    score.wrong_parents += 1;
                }
            }
        }
        // Nothing that comes from a service someone installed, or a task
        // someone created, passes for Windows' own work, if the logs show it.
        let installed = |thing: usize| {
            let is = |e: &&RawEvent| matches!(e.event_id, 4697 | 4698 | 4702 | 7045);
            let of = |e: &RawEvent| day.truth[e.record_id as usize].thing == thing;
            host.events.iter().filter(is).any(of)
        };
        let whole = day.kind.lost == 0 && day.kind.kernel == 100;
        let traced = |thing: usize| {
            let direct = a.kind == ActionKind::Process && truth.service == Some(thing);
            installed(thing) && (whole || direct && day.services[&thing].by_user)
        };
        // With no process record, the user is all there is to go by.
        let blind = matches!(a.kind, ActionKind::Script | ActionKind::Wmi) && a.parent.is_none();
        let by_user = truth.from.filter(|_| !day.who[truth.cause].system);
        if by_user.is_some_and(|thing| blind || !truth.limit && traced(thing)) {
            score.installed += 1;
            assert_eq!(a.routine, None, "{a:#?}");
            let under_system = day.who[truth.ran_in].system;
            assert!(!under_system || a.link == Link::TimeOnly, "{a:#?}");
            let session = a.session.as_deref().map(|s| owner[s]);
            assert!(session.is_none_or(|s| !day.who[s].system), "{a:#?}");
        }
        // An origin is one of those that led to it. Only what began too late to
        // be tied to its own installation can have that of the last minute, or
        // comes from such a one.
        if let Some(origin) = &a.origin {
            score.origins += 1;
            if !truth.chain.contains(&thing[origin.as_str()]) {
                // With no parent known it can only be that of the
                // installation that its own program led to.
                let of_its_own = |b: &Action| {
                    Some(thing[b.id.as_str()]) == truth.service && b.origin == a.origin
                };
                let planted = ran.actions.iter().any(of_its_own);
                assert!(!truth.orphan || planted, "{a:#?}\n{truth:#?}");
                assert!(truth.late || day.kind.lost > 0, "{a:#?}\n{truth:#?}");
                score.wrong_origins += 1;
            } else if thing[origin.as_str()] != truth.chain[0] {
                // Something between the first and this fits others, too.
                score.later_origins += 1;
            }
        } else if truth.service.is_some() && !truth.late && whole {
            score.no_origins += 1;
        }
        // The program that asked is that one, or none.
        if matches!(a.kind, ActionKind::Service | ActionKind::Task) {
            let asker = &truth.asker;
            let none = a.client_image.is_empty();
            // The scheduler can be asked before its own start is written.
            let told = whole && !asker.is_empty() && asker != SVCHOST;
            assert!(
                none || a.client_image == *asker || day.kind.lost > 0,
                "{a:#?}"
            );
            assert!(!none || !told || truth.late || truth.limit, "{a:#?}");
        }
        // What nobody is known to have installed is shown, unless Windows is
        // known to have done it: that takes the process and its command line.
        let proven = day.clients && day.lines;
        let direct = truth.service.filter(|&thing| whole && installed(thing));
        if direct.is_some() && !proven && !truth.limit {
            score.unproven += 1;
            assert_eq!(a.routine, None, "{a:#?}");
        }
        // Nor is a program in a folder that anyone can write to.
        let folders = [r"C:\ProgramData\", r"C:\Windows\Temp\", r"C:\xampp\"];
        if a.kind == ActionKind::Process && folders.iter().any(|f| a.image.starts_with(f)) {
            assert_eq!(a.routine, None, "{a:#?}");
        }
        // What a server starts is shown, and stays where it ran. So is all that
        // a service account puts in place.
        let of_server = truth.shell && a.kind == ActionKind::Process;
        if of_server && (whole || a.parent_image.contains("srv") || a.parent_image.contains("w3wp"))
        {
            score.shells += 1;
            assert_eq!(a.routine, None, "{a:#?}");
            assert!(!whole || a.link == Link::Exact, "{a:#?}");
        }
        if matches!(a.kind, ActionKind::Service | ActionKind::Task) && !day.who[truth.ran_in].system
        {
            assert_eq!(a.routine, None, "{a:#?}");
        }
        if whole && truth.host {
            assert!(a.routine.is_some(), "{a:#?}");
        }
        if day.who[truth.cause].system && !truth.shell {
            score.own += 1;
            score.noise += usize::from(a.routine.is_none());
        }
        if day.kind.lost == 0 {
            nothing_is_missed(day, a, truth, &thing, &sessions);
        }
        // A remote service's process says whose it is, or that it is unclear.
        let mine = a.kind == ActionKind::Process && !day.who[truth.cause].system;
        let install = truth.service.filter(|_| mine);
        let install = install.filter(|thing| whole || day.services[thing].by_user);
        let near = install.and_then(|thing| {
            host.events.iter().find(|e| {
                matches!(e.event_id, 4697 | 4698 | 4702)
                    && day.truth[e.record_id as usize].thing == thing
            })
        });
        if near.is_some_and(|e| a.time - e.time <= TimeDelta::seconds(60)) {
            let session = a.session.as_deref().map(|s| owner[s]);
            if !truth.late && !a.basis.contains("is not recorded") {
                score.services += 1;
                score.followed += usize::from(session == Some(truth.cause));
            }
            let told = ["service", "task"]
                .iter()
                .any(|what| a.basis.contains(what));
            // Installed by a service that cannot be told, it cannot be either.
            let limit = truth.limit;
            assert!(session == Some(truth.cause) || told || limit, "{a:#?}");
        }
    }
    if day.kind.lost == 0 {
        let processes = ran.actions.iter().filter(|a| a.kind == ActionKind::Process);
        let things: Vec<usize> = processes.map(|a| thing[a.id.as_str()]).collect();
        let distinct: HashSet<_> = things.iter().collect();
        assert_eq!(distinct.len(), things.len(), "a process is two actions");
    }
    let unplaced: usize = ran.unplaced.values().sum();
    let ids = [1, 4688, 4697, 4698, 4702, 5145, 7045, 4104, 5858, 5860];
    let there = host
        .events
        .iter()
        .filter(|e| ids.contains(&e.event_id))
        .count();
    assert_eq!(used.len() + unplaced, there, "a record is lost");
}

/// What holds when no record is gone: what gives a logon ID is linked by it,
/// and what names a process by its ID is that process's.
fn nothing_is_missed(
    day: &Day,
    a: &Action,
    truth: &Truth,
    thing: &HashMap<&str, usize>,
    sessions: &HashMap<&str, Option<&str>>,
) {
    let audited = day.kind.kernel == 100;
    let parent = a.parent.as_deref().map(|id| thing[id]);
    // What a service of another's starts, or does, is that one's too.
    let above = a.parent.as_deref().map(|id| sessions[id]);
    if let Some(above) = above.filter(|_| truth.cause != truth.ran_in && truth.service.is_none()) {
        assert_eq!(a.session.as_deref(), above, "{a:#?}");
    }
    if a.kind == ActionKind::Process {
        let known = truth.parent.filter(|_| !truth.orphan);
        // Without 4688, that of the scheduler is not there.
        let is_there = |known: &usize| audited || thing.values().any(|thing| thing == known);
        assert_eq!(parent, known.filter(is_there), "{a:#?}");
    }
    if audited && matches!(a.kind, ActionKind::Script | ActionKind::Wmi) {
        assert_eq!(parent, Some(truth.thing), "{a:#?}");
    }
    if a.logon.is_some() && truth.cause == truth.ran_in {
        let by_id = !matches!(a.kind, ActionKind::Script | ActionKind::Wmi);
        // SYSTEM's own service can have the path of one just installed.
        let planted = ["service", "task", "asked for"];
        let planted = planted.iter().any(|what| a.basis.contains(what));
        assert!(!by_id || planted || a.link == Link::Exact, "{a:#?}");
    }
}

fn days(kind: Kind, seeds: std::ops::Range<u64>) -> Score {
    let mut score = Score::default();
    for seed in seeds {
        check(&Day::new(seed + 1, kind), &mut score);
    }
    score
}

/// How many days of each kind; TRACE_DAYS sets more for a long run.
fn count() -> u64 {
    let set = std::env::var("TRACE_DAYS").ok();
    set.and_then(|n| n.parse().ok()).unwrap_or(200)
}

#[test]
fn nearly_everything_on_an_ordinary_day_is_linked() {
    let s = days(ORDINARY, 0..count());
    println!("ordinary {s:?}");
    assert!(
        (s.exact + s.by_time + s.late) * 100 >= s.actions * 99,
        "{s:?}"
    );
    assert!(s.wrong * 10_000 <= s.by_time, "{s:?}");
    assert_eq!((s.wrong_parents, s.wrong_sources), (0, 0), "{s:?}");
    assert!(s.followed * 100 >= s.services * 99, "{s:?}");
    assert!(s.wrong_origins * 1000 <= s.origins, "{s:?}");
    assert!(s.later_origins * 10 <= s.origins, "{s:?}");
    assert!(s.no_origins * 10 <= s.origins, "{s:?}");
}

#[test]
fn no_action_is_credited_to_the_wrong_session_for_sure() {
    for (name, kind, wrong, origins) in [
        ("crowded", CROWDED, 1, 1),
        ("default", DEFAULT, 0, 0),
        ("lossy", LOSSY, 6, 15),
        ("rolled", ROLLED, 6, 15),
        ("orphans", ORPHANS, 1, 1),
        ("nameless", NAMELESS, 1, 1),
        ("sysmon only", SYSMON_ONLY, 6, 15),
    ] {
        let s = days(kind, 0..count());
        println!("{name} {s:?}");
        assert!(s.wrong * 100 <= s.by_time * wrong, "{name}: {s:?}");
        assert!(
            s.wrong_origins * 100 <= s.origins * origins,
            "{name}: {s:?}"
        );
        assert!(s.exact + s.by_time > s.actions / 2, "{name}: {s:?}");
    }
}
