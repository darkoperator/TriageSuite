//! Which installation or task is behind a process, and how sure that is.
//!
//! [`Services::behind`] is the one place that decides it. The session, the
//! basis and the origin of a process, and that it is not Windows' own, all
//! come from the same installations: those that its answer rests on.

use super::programs::is_system;
use super::service::service_names;
use super::text::{after_variable, expand, file_name, is_short, shortened, Command, Drive};
use crate::{Host, SameBoot};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeSet, HashMap};

/// How long after its installation a service's process still counts as its own,
/// and one of a task.
const START: TimeDelta = TimeDelta::seconds(60);
/// How many installations by different sessions in turn are told apart.
const TURNS: usize = 8;
/// Programs that run others, so that their path says little.
const INTERPRETERS: [&str; 9] = [
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "msiexec.exe",
];
/// One of them, too, but with many services of Windows in every boot.
pub(super) const SVCHOST: &str = "svchost.exe";

/// What started a process, as a basis calls it.
const SERVICE: &str = "a service process";
pub(super) const TASK: &str = "a task's process";

/// Who installed a service, or created or changed a task.
#[derive(Clone)]
pub(super) enum Installer {
    /// A session, and what to add when it is not known by its logon ID.
    Session(usize, Option<String>),
    /// Windows itself, for sure. Its services run as they would without one.
    Windows,
    /// A process in a built-in logon that is not known to be Windows' own, and
    /// what is known against it, if anything. No session but that logon is
    /// behind it.
    Local(Option<String>),
    /// Not known, and why.
    Unknown(String),
}

/// A service, or one command of a task.
#[derive(Clone)]
pub(super) struct Service {
    pub time: DateTime<Utc>,
    /// As a basis shows it, which can be shorter.
    pub name: String,
    /// `installed`, `created` or `changed`.
    pub verb: &'static str,
    pub installer: Installer,
    /// The account and logon that installed it, as a basis shows them.
    pub by: String,
    /// The `id` of the first installation or task that led to it.
    pub origin: String,
}

impl Installer {
    /// Whether no session but a built-in logon is behind it.
    fn is_local(&self) -> bool {
        matches!(self, Installer::Windows | Installer::Local(_))
    }

    /// Whether both can be the same, without the names they go by. Why more is
    /// not known can differ each time, and says nothing.
    pub fn is_same(&self, other: &Installer) -> bool {
        match (self, other) {
            (Installer::Session(a, _), Installer::Session(b, _)) => a == b,
            (Installer::Unknown(_), Installer::Unknown(_)) => true,
            _ => self.is_local() && other.is_local(),
        }
    }
}

impl Service {
    fn same_installer(&self, other: &Service) -> bool {
        let is_session = matches!(self.installer, Installer::Session(..));
        self.installer.is_same(&other.installer) && (is_session || self.by == other.by)
    }
}

/// What a process can be the start of.
pub(super) struct Start<'a> {
    pub image: &'a str,
    pub command: &'a str,
    pub at: DateTime<Utc>,
    /// Why it is not sure that a service or a task was started at all.
    pub unsure: Option<&'static str>,
    /// Whether nothing says so but its own image: neither its record nor what
    /// started it is in the logs.
    pub alone: bool,
}

/// What is known of the service or the task that a process was started as.
#[derive(Clone)]
pub(super) struct Behind {
    /// [`SERVICE`] or [`TASK`].
    pub what: &'static str,
    /// The session of who made it.
    pub session: Option<usize>,
    /// The installations that fit, and how they do.
    pub basis: String,
    /// The `id` of the first installation or task that led to it, if all that
    /// fit go back to one.
    pub origin: Option<String>,
    /// Whether nobody made it but a process in a built-in logon, so that the
    /// logon it runs in is as much as there is to find.
    pub local: bool,
    /// Whether every service that uses this program would fit as well.
    pub vague: bool,
    /// Whether it is not sure that a service or a task was started at all.
    pub unsure: bool,
}

impl Behind {
    /// That it is this or `other`, and nothing tells which.
    pub fn or(self, other: Behind) -> Behind {
        // The one that Windows is not known for comes first.
        let (first, second) = if self.local && !other.local {
            (other, self)
        } else {
            (self, other)
        };
        Behind {
            what: first.what,
            session: None,
            basis: format!("{}; or {}", first.basis, second.basis),
            origin: first.origin.filter(|o| second.origin.as_ref() == Some(o)),
            local: first.local && second.local,
            vague: first.vague || second.vague,
            unsure: first.unsure || second.unsure,
        }
    }
}

/// One way to look for what a process is the start of.
struct Way<'a> {
    what: &'static str,
    note: &'static str,
    alike: Vec<&'a Alike>,
    /// Whether what it finds within a minute is enough for a session.
    enough: bool,
    sure: Sure,
}

/// Whether what a way finds is what was started.
#[derive(Clone, Copy, PartialEq)]
enum Sure {
    /// The whole command is the same.
    Yes,
    /// Only when all with this path have the same arguments.
    IfAlike,
    /// Others would be found just as well.
    No,
}

/// One of the services found under a key. The other fields are the places of
/// others among them.
struct Step {
    service: usize,
    /// Where the row with the same installer, name, origin or command that it
    /// is in begins.
    installer: usize,
    name: usize,
    origin: usize,
    command: usize,
    /// The last one up to here that Windows itself did not install, and that
    /// more than a built-in logon can be behind.
    others: Option<usize>,
    users: Option<usize>,
}

/// Services found under one key, sorted by time.
#[derive(Default)]
struct Alike(Vec<Step>);

/// Services by what follows a variable in their command.
#[derive(Default)]
struct Rests {
    by_rest: HashMap<(String, String), Alike>,
    lengths: BTreeSet<usize>,
}

/// The services of a host, or its tasks.
#[derive(Default)]
pub(super) struct Services {
    are_tasks: bool,
    all: Vec<Service>,
    /// The whole command of each of `all`, in one form, and its name.
    commands: Vec<String>,
    names: Vec<String>,
    by_path: HashMap<String, Alike>,
    by_command: HashMap<String, Alike>,
    /// By the rest of a path or a command, and the program whose arguments
    /// have the variable, else "".
    rests: Rests,
    /// By their path as [`shortened`], and of these, those with a short name.
    by_shortened: HashMap<String, Alike>,
    short: HashMap<String, Alike>,
    letter: char,
    drive: Drive,
}

/// The services that a process can be.
struct Fits {
    /// The last one of each installer, and of each name, the latest first.
    installers: Vec<usize>,
    names: Vec<usize>,
    /// Whether there can be more than these.
    more_installers: bool,
    more_names: bool,
    /// Whether all go back to one installation, and have one command.
    one_origin: bool,
    one_command: bool,
    /// Whether any is not Windows' own, and whether another session than a
    /// built-in logon can be behind any.
    others: bool,
    users: bool,
}

impl Fits {
    fn has_one_installer(&self) -> bool {
        !self.more_installers && self.installers.len() == 1
    }

    /// Whether it is one service: a name is never that of two at a time, so
    /// one that was installed again took the place of the one before.
    fn is_one(&self) -> bool {
        self.has_one_installer() && !self.more_names && self.names.len() == 1
    }
}

impl Services {
    /// None yet. `drive` is that of Windows.
    pub fn new(are_tasks: bool, drive: char) -> Services {
        Services {
            are_tasks,
            letter: drive,
            drive: Drive::new(drive),
            ..Services::default()
        }
    }

    /// Adds what was installed, in the order of time. `name` is the service's
    /// as its record gives it.
    pub fn add(&mut self, command: &str, name: &str, service: Service) {
        let index = self.all.len();
        self.all.push(service);
        let command = expand(command, self.letter);
        let exact = self.drive.installed(&command);
        self.commands.push(exact.of(&exact.path));
        // Case makes no difference in it.
        self.names.push(name.to_lowercase());
        // Windows can drop a blank or a dot at the end of it.
        let without = self.drive.command(&command);
        let without = (exact.is_literal() && !without.is_literal()).then_some(without);
        for command in without.into_iter().chain([exact]) {
            self.find_by(index, command, name);
        }
    }

    /// Lets the one at `index` be found by this command.
    fn find_by(&mut self, index: usize, mut command: Command, name: &str) {
        let (all, texts) = (&self.all, [&*self.names, &*self.commands]);
        let push = |alike: &mut Alike| alike.push(all, texts, index);
        let name_of_program = file_name(&command.path).to_owned();
        push(self.by_path.entry(command.path.clone()).or_default());

        let short = shortened(&command.path);
        if is_short(&command.path) {
            push(self.short.entry(short.clone()).or_default());
            if runs_others(&command.path) {
                push(self.short.entry(command.of(&short)).or_default());
            }
        }
        push(self.by_shortened.entry(short).or_default());

        let mut rest = |program: &str, text: &str| {
            // With nothing left of a path, any program would fit.
            let rest = after_variable(text).filter(|rest| {
                let stem = rest.strip_suffix(".exe").unwrap_or(rest);
                !program.is_empty() || !stem.is_empty()
            });
            if let Some(rest) = rest {
                let key = (program.to_owned(), rest.to_owned());
                push(self.rests.by_rest.entry(key).or_default());
                self.rests.lengths.insert(rest.len());
            }
        };
        rest("", &command.path);

        let mut commands = Vec::new();
        if is_system(self.drive, &command.path, SVCHOST) {
            let given = command.take_service();
            let base = command.of(&command.path);
            let names = service_names(name).into_iter().chain(given);
            let names: BTreeSet<String> = names.collect();
            commands.extend(names.iter().map(|name| format!("{base} -s {name}")));
            commands.push(base);
        } else {
            let line = command.of(&command.path);
            if runs_others(&command.path) {
                rest(&name_of_program, &line);
            } else if self.are_tasks
                && (name_of_program.ends_with(".bat") || name_of_program.ends_with(".cmd"))
            {
                rest("cmd.exe", &line);
                commands.push(format!("cmd.exe /c {line}"));
                push(self.by_path.entry("cmd.exe".to_owned()).or_default());
            }
            commands.push(line);
        }
        for command in commands {
            push(self.by_command.entry(command).or_default());
        }
    }

    fn ways(&self, start: &Start) -> Vec<Way<'_>> {
        const BLIND: &str = "; command line not recorded";
        const PARTLY: &str = "; part of it is a variable or a short name";
        const OTHER: &str = "; its arguments are others";
        let image = self.drive.program(start.image);
        let is_literal = image.is_literal();
        let path = image.path;
        let mut command = self.drive.command(start.command);
        let program = file_name(&path);
        let blind = start.command.is_empty();
        // It can be given by the name of its program alone, which is then
        // looked for in the folders of Windows.
        let mut names = vec![path.as_str()];
        names.extend(Some(program).filter(|&name| name != path && !is_literal));
        let by_path = || names.iter().filter_map(|&name| self.by_path.get(name));

        let others = runs_others(&path);
        let hosts = is_system(self.drive, &path, SVCHOST);
        let served = hosts.then(|| command.take_service()).flatten();
        let whole = |name: &&str| {
            let line = command.of(name);
            self.by_command.get(&match &served {
                Some(service) => format!("{line} -s {service}"),
                None => line,
            })
        };
        let way = |what, note, sure, alike| Way {
            what,
            note,
            alike,
            enough: true,
            sure,
        };
        let mut ways = Vec::new();
        if !blind {
            let what = if others || self.are_tasks {
                "command"
            } else {
                "path"
            };
            // Without its name, it can be any service of its group.
            let sure = if hosts && served.is_none() {
                Sure::No
            } else {
                Sure::Yes
            };
            ways.push(way(
                what,
                "",
                sure,
                names.iter().filter_map(whole).collect(),
            ));
            // A service always runs with the command that it is installed with:
            // with others, it takes services.exe as the parent to be one.
            let is_likely = self.are_tasks || start.unsure.is_none();
            if !others && is_likely {
                ways.push(Way {
                    enough: !self.are_tasks,
                    ..way("path", OTHER, Sure::No, by_path().collect())
                });
            }
        } else if others {
            ways.push(way("path", BLIND, Sure::No, by_path().collect()));
        } else {
            let note = if self.are_tasks { BLIND } else { "" };
            ways.push(way("path", note, Sure::IfAlike, by_path().collect()));
        }

        // Then no more than that it can be the same is known.
        let short = shortened(&path);
        let (what, mut partly) = if others && !blind {
            let mut partly = self.rests.find(program, &command.of(&path));
            partly.extend(self.short.get(&command.of(&short)));
            ("command", partly)
        } else {
            let mut partly = self.rests.find("", &path);
            partly.extend(self.short.get(&short));
            ("path", partly)
        };
        if is_short(&path) && (!others || blind) {
            partly.extend(self.by_shortened.get(&short));
        }
        ways.push(Way {
            enough: false,
            ..way(what, PARTLY, Sure::No, partly)
        });
        ways
    }

    /// What is behind a process that services.exe or the scheduler started, if
    /// it can be a service or a task of the retained logs. `None` when it
    /// cannot, or only one that Windows itself made.
    pub fn behind(&self, host: &Host, start: &Start) -> Option<Behind> {
        let ways = self.ways(start);
        let near = |alike: &[&Alike], within| self.fits(host, alike, start.at, within);
        // What is not sure can as well be any other that fits, in any way.
        let every = || ways.iter().flat_map(|way| way.alike.iter().copied());
        let every = || every().collect::<Vec<_>>();
        let mut better = false;
        let mut found = None;
        for way in &ways {
            let fits = near(&way.alike, None);
            let sure = match way.sure {
                Sure::Yes => true,
                Sure::IfAlike => fits.others && near(&every(), None).one_command,
                Sure::No => false,
            };
            if fits.others && (sure || found.is_none()) {
                // One of Windows' own fits better, so this is no match to go by.
                found = Some((way, way.enough && !better, sure.then_some(fits)));
                if sure {
                    break;
                }
            } else {
                better |= !fits.installers.is_empty();
            }
        }
        let (way, enough, all) = found?;
        let sure = all.is_some();
        let alike = if sure { way.alike.clone() } else { every() };
        let all = all.unwrap_or_else(|| near(&alike, None));

        // The minute before decides, if it can: some tools use one path for
        // everyone.
        let recent = near(&alike, Some(START));
        let soon = enough
            && start.unsure.is_none()
            && near(&way.alike, Some(START)).others
            // When only SYSTEM did it then, someone may have done so before.
            && recent.users == all.users;
        // Many of Windows' own services run in it, and all look the same.
        let blind = start.command.is_empty();
        if blind && !soon && is_system(self.drive, start.image, SVCHOST) {
            return None;
        }
        let fits = if soon { &recent } else { &all };
        let vague = start.alone && blind && runs_others(&self.drive.program(start.image).path);
        let known = if sure { fits } else { &all };
        let origin = self.origin(known).filter(|_| !vague);

        let local = !fits.users;
        let (session, mut basis) = if soon && !local && fits.has_one_installer() {
            self.started(way, start.at, fits)
        } else {
            (None, self.earlier(host, way, start, fits, soon))
        };
        let same = (&all.names, &all.installers) == (&fits.names, &fits.installers);
        if soon && !sure && !same {
            basis += "; others from before fit, too";
        }
        if origin.is_some() && !known.is_one() {
            basis += "; all go back to one installation";
        }
        Some(Behind {
            what: if self.are_tasks { TASK } else { SERVICE },
            session,
            basis,
            origin: origin.map(str::to_owned),
            local,
            vague,
            unsure: start.unsure.is_some(),
        })
    }

    /// Whether one of these, by its whole command, is what was started.
    pub fn has(&self, host: &Host, start: &Start) -> bool {
        self.ways(start).iter().any(|way| {
            let fits = self.fits(host, &way.alike, start.at, None);
            way.sure == Sure::Yes && !fits.installers.is_empty()
        })
    }

    /// The one origin of all that fit.
    fn origin(&self, fits: &Fits) -> Option<&str> {
        let last = fits.installers.first()?;
        let known = fits.one_origin || fits.is_one();
        known.then(|| &*self.all[*last].origin)
    }

    /// The session of what was installed in the last minute by one installer.
    fn started(&self, way: &Way, at: DateTime<Utc>, fits: &Fits) -> (Option<usize>, String) {
        let service = &self.all[fits.installers[0]];
        let later = at.signed_duration_since(service.time).num_seconds();
        let names = self.names(fits, ", or ");
        let (kind, what, note) = (self.kind(), way.what, way.note);
        let basis = format!("{kind} {what} match, {later} s later{note}: {names}");
        let who = |how: &str| format!("{basis}; who {} it{how}", service.verb);
        match &service.installer {
            Installer::Session(session, None) => (Some(*session), basis),
            Installer::Session(session, Some(how)) => (Some(*session), who(how)),
            Installer::Unknown(why) => (None, who(&format!(": {why}"))),
            Installer::Windows | Installer::Local(_) => (None, basis),
        }
    }

    /// Who installed what fits, when that gives no session.
    fn earlier(&self, host: &Host, way: &Way, start: &Start, fits: &Fits, soon: bool) -> String {
        let (kind, what, note) = (self.kind(), way.what, way.note);
        let done = if self.are_tasks {
            "created"
        } else {
            "installed"
        };
        let by = self.installers(fits);
        let unsure = start.unsure.map_or(String::new(), |why| format!("; {why}"));
        if !fits.is_one() {
            let when = if soon {
                "in the 60 s before"
            } else {
                "earlier"
            };
            // Of several installers, who they are says more.
            let names = if fits.has_one_installer() {
                format!(" {}", self.names(fits, " and "))
            } else {
                String::new()
            };
            return format!(
                "{kind}s{names} with this {what} were {done} {when} by {by}{note}{unsure}"
            );
        }
        let service = &self.all[fits.installers[0]];
        let boot = host.boots.same_boot(service.time, start.at);
        let age = start.at.signed_duration_since(service.time);
        let when = if boot == SameBoot::No {
            format!("on {}", service.time.date_naive())
        } else if age < START {
            format!("{} s earlier", age.num_seconds())
        } else {
            format!("{} min earlier", age.num_minutes())
        };
        let mut basis = format!(
            "{kind} {} with this {what} was {} {when} by {by}{note}{unsure}",
            service.name, service.verb
        );
        if boot == SameBoot::Unknown {
            basis += "; a restart in between cannot be ruled out";
        }
        basis
    }

    fn kind(&self) -> &'static str {
        if self.are_tasks {
            "task"
        } else {
            "service"
        }
    }

    /// Those of `alike` installed before `at`: all, or those no more than
    /// `reach` before it and not before a restart.
    fn fits(
        &self,
        host: &Host,
        alike: &[&Alike],
        at: DateTime<Utc>,
        reach: Option<TimeDelta>,
    ) -> Fits {
        let (mut installers, mut names) = (Vec::new(), Vec::new());
        let mut fits = Fits {
            installers: Vec::new(),
            names: Vec::new(),
            more_installers: false,
            more_names: false,
            one_origin: true,
            one_command: true,
            others: false,
            users: false,
        };
        let mut first: Option<usize> = None;
        for Alike(steps) in alike {
            let time = |step: &Step| self.all[step.service].time;
            let to = steps.partition_point(|step| time(step) <= at);
            let from = steps[..to].partition_point(|step| {
                reach.is_some_and(|reach| {
                    at.signed_duration_since(time(step)) > reach
                        || host.boots.same_boot(time(step), at) == SameBoot::No
                })
            });
            let Some(last) = steps[from..to].last() else {
                continue;
            };
            fits.others |= last.others.is_some_and(|place| place >= from);
            fits.users |= last.users.is_some_and(|place| place >= from);
            let first = *first.get_or_insert(last.service);
            fits.one_origin &=
                last.origin <= from && self.all[first].origin == self.all[last.service].origin;
            fits.one_command &=
                last.command <= from && self.commands[first] == self.commands[last.service];
            let turns = |found: &mut Vec<usize>, row: fn(&Step) -> usize| {
                let mut to = to;
                for _ in 0..TURNS {
                    if to <= from {
                        break;
                    }
                    found.push(steps[to - 1].service);
                    to = row(&steps[to - 1]);
                }
                to > from
            };
            fits.more_installers |= turns(&mut installers, |step| step.installer);
            fits.more_names |= turns(&mut names, |step| step.name);
        }
        let all = &self.all;
        fits.installers = distinct(installers, |&a, &b| all[a].same_installer(&all[b]));
        fits.names = distinct(names, |&a, &b| self.names[a] == self.names[b]);
        fits
    }

    /// The names of what fits, at most two.
    fn names(&self, fits: &Fits, between: &str) -> String {
        let names: Vec<_> = fits.names.iter().map(|&i| &*self.all[i].name).collect();
        let rest = match names.len().saturating_sub(2) {
            _ if fits.more_names => format!("{between}others"),
            0 => String::new(),
            n => format!("{between}{n} more"),
        };
        names[..names.len().min(2)].join(between) + &rest
    }

    fn installers(&self, fits: &Fits) -> String {
        let mut by: Vec<&str> = Vec::new();
        for &i in &fits.installers {
            if !by.contains(&&*self.all[i].by) {
                by.push(&self.all[i].by);
            }
        }
        let others = match by.len().saturating_sub(2) {
            _ if fits.more_installers => ", and perhaps others".to_owned(),
            0 => String::new(),
            n => format!(", and {n} more"),
        };
        let both = if by.len() > 1 { "both " } else { "" };
        let known = by[..by.len().min(2)].join(" and ");
        let against = match &self.all[fits.installers[0]].installer {
            _ if fits.users => String::new(),
            Installer::Local(Some(why)) if fits.is_one() => format!(": {why}"),
            _ => ", not known to be Windows itself".to_owned(),
        };
        format!("{both}{known}{others}{against}")
    }
}

/// The last ones first, without those that are like a later one.
fn distinct(mut found: Vec<usize>, alike: impl Fn(&usize, &usize) -> bool) -> Vec<usize> {
    found.sort_unstable_by(|a, b| b.cmp(a));
    let mut kept: Vec<usize> = Vec::new();
    for i in found {
        if !kept.iter().any(|other| alike(other, &i)) {
            kept.push(i);
        }
    }
    kept
}

impl Alike {
    /// `names` and `commands` are those of `all`.
    fn push(&mut self, all: &[Service], [names, commands]: [&[String]; 2], index: usize) {
        let here = self.0.len();
        let new = &all[index];
        let last = self.0.last();
        if last.is_some_and(|last| last.service == index) {
            return;
        }
        let row = |same: &dyn Fn(usize) -> bool, start: fn(&Step) -> usize| {
            let last = last.filter(|last| same(last.service));
            last.map_or(here, start)
        };
        let step = Step {
            service: index,
            installer: row(&|i| all[i].same_installer(new), |step| step.installer),
            name: row(&|i| names[i] == names[index], |step| step.name),
            origin: row(&|i| all[i].origin == new.origin, |step| step.origin),
            command: row(&|i| commands[i] == commands[index], |step| step.command),
            others: match new.installer {
                Installer::Windows => last.and_then(|last| last.others),
                _ => Some(here),
            },
            users: if new.installer.is_local() {
                last.and_then(|last| last.users)
            } else {
                Some(here)
            },
        };
        self.0.push(step);
    }
}

impl Rests {
    /// Those whose rest `text` ends with.
    fn find(&self, program: &str, text: &str) -> Vec<&Alike> {
        let rest = |&length: &usize| text.get(text.len().checked_sub(length)?..);
        let rests = self.lengths.iter().filter_map(rest);
        let key = |rest: &str| (program.to_owned(), rest.to_owned());
        rests
            .filter_map(|rest| self.by_rest.get(&key(rest)))
            .collect()
    }
}

fn runs_others(path: &str) -> bool {
    is_system(Drive::ANY, path, SVCHOST) || INTERPRETERS.contains(&file_name(path))
}
