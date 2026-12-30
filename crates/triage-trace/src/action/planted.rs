//! What someone put in place for Windows to start, and who that was.

use super::behind::{Behind, Installer, Service, Services, Start};
use super::find::{built_in_sid, Found, Present};
use super::process::{Client, Process, Processes};
use super::programs::{is_system, is_windows_own};
use super::service::{installations, installed_by, service_names, Installed};
use super::task::Scheduled;
use super::text::{one_line, quoted, Command, Drive};
use super::{Draft, Finder, Kinds};
use crate::session::BUILT_IN;
use crate::{Host, Link, LogonId, SameBoot};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::iter::Peekable;
use std::vec::IntoIter;

/// The most of one basis that another repeats, in characters.
const REASON: usize = 300;

/// Who made something.
#[derive(Clone)]
struct Made {
    installer: Installer,
    /// The account and logon, as a basis shows them.
    by: String,
    origin: String,
    /// The program that asked for it, if known.
    client: String,
}

/// What stays the same when a service or a task is installed again: whether it
/// is a task, its name, and its commands.
type Same = (bool, String, Vec<Command>);

/// An installation, or a task that was created or changed.
struct New {
    /// Until it is linked, which gives `installer`.
    draft: Option<Draft>,
    installer: Option<Made>,
    task: bool,
    /// As its record gives it.
    raw_name: String,
    /// As a basis shows it.
    name: String,
    verb: &'static str,
    commands: Vec<String>,
    client: Option<Client>,
    /// Whether it has no record but a 7045, which gives no logon ID.
    system_only: bool,
    /// When it was recorded: what it starts can run between two records.
    times: Vec<DateTime<Utc>>,
}

impl New {
    fn service(host: &Host, i: &Installed) -> New {
        let mut draft = i.draft(host);
        let system_only = i.e.event_id == 7045;
        if system_only {
            draft.user = i.e.user_sid.clone();
        }
        New {
            draft: Some(draft),
            installer: None,
            task: false,
            raw_name: i.name.to_owned(),
            name: quoted(i.name),
            verb: "installed",
            commands: vec![i.command.to_owned()],
            client: i.client(),
            system_only,
            times: i.times(),
        }
    }

    fn task(task: Scheduled) -> New {
        New {
            times: vec![task.draft.action.time],
            draft: Some(task.draft),
            installer: None,
            task: true,
            raw_name: task.name.to_owned(),
            name: quoted(task.name),
            verb: task.verb,
            commands: task.commands,
            client: task.client,
            system_only: false,
        }
    }
}

/// The services and tasks of a host, known up to a time that moves forward.
pub(super) struct Planted<'a> {
    finder: &'a Finder<'a>,
    present: Present<'a>,
    new: Vec<New>,
    /// The records to come of each of `new`, sorted by time.
    to_come: Peekable<IntoIter<(DateTime<Utc>, usize)>>,
    services: Services,
    tasks: Services,
    /// When services.exe wrote a record, and its process ID.
    managers: Vec<(DateTime<Utc>, u32)>,
    pub drive: Drive,
    /// The names of all services that the logs saw installed, at any time.
    names: HashSet<String>,
    /// The last installation of each service and task.
    known: HashMap<Same, Made>,
}

impl<'a> Planted<'a> {
    pub fn new(finder: &'a Finder<'a>, kinds: &Kinds) -> Planted<'a> {
        let host = finder.host;
        let services = installations(&kinds.security, &kinds.system);
        let services = services.iter().map(|i| New::service(host, i));
        let tasks = kinds.tasks.iter().map(|e| Scheduled::new(host, e));
        let new: Vec<_> = services.chain(tasks.map(New::task)).collect();
        let services = new.iter().filter(|new| !new.task);
        let names = services.flat_map(|new| service_names(&new.raw_name));
        let names = names.collect();
        let times = |(index, new): (usize, &New)| {
            let times = new.times.iter().map(|&time| (time, index));
            times.collect::<Vec<_>>()
        };
        let mut to_come: Vec<_> = new.iter().enumerate().flat_map(times).collect();
        to_come.sort_unstable();
        let drive = kinds.system_drive();
        let managers = kinds.system.iter().filter(|e| e.process_id != 0);
        Planted {
            finder,
            present: Present::new(finder),
            new,
            to_come: to_come.into_iter().peekable(),
            services: Services::new(false, drive),
            tasks: Services::new(true, drive),
            managers: managers.map(|e| (e.time, e.process_id)).collect(),
            drive: Drive::new(drive),
            names,
            known: HashMap::new(),
        }
    }

    /// Adds an action for each installation and task up to `at`. `processes`
    /// holds those that had started by then.
    pub fn until(&mut self, at: DateTime<Utc>, processes: &Processes, drafts: &mut Vec<Draft>) {
        while let Some((time, index)) = self.to_come.next_if(|&(time, _)| time <= at) {
            if let Some(mut draft) = self.new[index].draft.take() {
                let made = self.make(index, &mut draft, time, processes, drafts);
                self.new[index].installer = Some(made);
                drafts.push(draft);
            }
            let new = &self.new[index];
            let Some(made) = &new.installer else {
                continue;
            };
            let kind = if new.task {
                &mut self.tasks
            } else {
                &mut self.services
            };
            for command in &new.commands {
                let service = Service {
                    time,
                    name: new.name.clone(),
                    verb: new.verb,
                    installer: made.installer.clone(),
                    by: made.by.clone(),
                    origin: made.origin.clone(),
                };
                kind.add(command, &new.raw_name, service);
            }
        }
    }

    /// Links an installation to its session, and says whose it is.
    fn make(
        &mut self,
        index: usize,
        draft: &mut Draft,
        first: DateTime<Utc>,
        processes: &Processes,
        drafts: &[Draft],
    ) -> Made {
        let pid = self.new[index].client;
        let built_in = self.built_in(draft);
        let client = pid.and_then(|pid| processes.client(self.finder.host, pid, first));
        // Another process can have had the ID that this one got.
        let logon = draft.action.logon;
        let is_asker = |p: &Process| logon.is_some() && drafts[p.draft].action.logon == logon;
        let client = client.filter(|&(p, sure)| sure || is_asker(p));
        let client = client.map(|(p, _)| p);
        let program = client.map(|p| &drafts[p.draft].action);
        draft.action.client_image = program.map_or(String::new(), |p| p.image.clone());
        let is_windows = client.is_some_and(|p| p.doubt.is_none())
            && program.is_some_and(|p| {
                is_windows_own(
                    self.drive,
                    &p.image,
                    &p.parent_image,
                    &p.command_line,
                    &self.names,
                )
            });

        let installer = self.link(index, draft, (first, is_windows), (processes, client));
        draft.doubt = !matches!(installer, Installer::Windows);
        let by = installed_by(self.finder, draft);
        let new = &self.new[index];
        let commands: Vec<_> = new
            .commands
            .iter()
            .map(|c| self.drive.installed(c))
            .collect();
        // Windows installs nothing under a path that only looks like its own.
        draft.doubt |= commands.iter().any(Command::is_literal);
        let named = !new.raw_name.is_empty() && !commands.is_empty();
        let same = named.then(|| (new.task, new.raw_name.to_lowercase(), commands));
        let action = &mut draft.action;
        action.origin = client.and_then(|p| p.origin().cloned());
        if action.origin.is_none() {
            // Installed again, by the same as far as that is known. An update
            // often does not say which process it is.
            let system = built_in.is_some();
            let again = same.as_ref().and_then(|same| self.known.get(same));
            let again = again.filter(|before| match pid {
                None if system => true,
                Some(_) if system && action.client_image.is_empty() => false,
                _ => {
                    let client = &action.client_image;
                    before.client.eq_ignore_ascii_case(client)
                        && before.installer.is_same(&installer)
                        && before.by == by
                }
            });
            if let Some(before) = again {
                action.origin = Some(before.origin.clone());
                action.basis += "; installed before with the same name and command";
            }
        }
        let made = Made {
            installer,
            by,
            origin: action.origin.as_ref().unwrap_or(&action.id).clone(),
            client: action.client_image.clone(),
        };
        if let Some(same) = same {
            self.known.insert(same, made.clone());
        }
        made
    }

    /// The built-in logon that it was done in, by its logon ID or its user.
    fn built_in(&self, draft: &Draft) -> Option<LogonId> {
        let user = self.finder.user(&draft.user);
        let is_its = |id: &&LogonId| built_in_sid(Some(**id)) == Some(&*user);
        let logon = draft.action.logon.or(BUILT_IN.iter().find(is_its).copied());
        logon.filter(|id| BUILT_IN.contains(id))
    }

    /// Links an installation to its session, and returns who installed it.
    /// `first` is the time of its first record.
    fn link(
        &mut self,
        index: usize,
        draft: &mut Draft,
        (first, is_windows): (DateTime<Utc>, bool),
        (processes, client): (&Processes, Option<&Process>),
    ) -> Installer {
        let (finder, new) = (self.finder, &self.new[index]);
        let time = draft.action.time;
        let user = finder.user(&draft.user);
        let found = if !new.system_only {
            finder.by_logon(draft.action.logon, &draft.action.account, time)
        } else if user.is_empty() {
            self.present.remote(time)
        } else {
            self.present.of_user(&user, time)
        };
        let Some(logon) = self.built_in(draft) else {
            draft.link(found);
            return match draft.owner {
                Some(session) => {
                    let by_time = draft.action.link == Link::TimeOnly;
                    let how = by_time.then(|| " is known only by time".to_owned());
                    Installer::Session(session, how)
                }
                None => Installer::Unknown(draft.action.basis.clone()),
            };
        };
        if let Some(behind) = processes.behind(finder.host, client, logon, first) {
            let why = one_line(&behind.basis, REASON);
            draft.link(Found {
                basis: why.clone(),
                ..behind
            });
            return match draft.owner {
                Some(session) => Installer::Session(session, Some(format!(": {why}"))),
                None => Installer::Unknown(why),
            };
        }
        draft.link(found);
        if is_windows {
            return Installer::Windows;
        }
        let asked = client.and_then(|p| {
            let why = one_line(&p.doubt.as_ref()?.why, REASON);
            Some(format!("asked for by process {}, {why}", p.pid?))
        });
        if let Some(why) = &asked {
            draft.action.basis += &format!("; {why}");
        }
        Installer::Local(asked)
    }

    /// What is behind a process that Windows started as a service or a task.
    /// `None` when nobody but Windows can have made it.
    pub fn started(
        &self,
        parent: &Parent,
        image: &str,
        command: &str,
        at: DateTime<Utc>,
    ) -> Option<Behind> {
        let host = self.finder.host;
        let mut start = Start {
            image,
            command,
            at,
            unsure: None,
            alone: parent.image.is_empty(),
        };
        let by_manager = if parent.image.is_empty() {
            parent.pid.and_then(|pid| self.is_manager(pid, at))
        } else {
            Some(is_system(self.drive, parent.image, "services.exe"))
        };
        let by_hand = parent.image.is_empty() && parent.by_user;
        if by_manager == Some(true) {
            if by_hand {
                return None;
            }
            start.alone = false;
            let mut behind = self.services.behind(host, &start)?;
            if parent.image.is_empty() {
                behind.origin = None;
            }
            return Some(behind);
        }
        start.unsure = parent.schedules(self.drive)?;
        if by_manager.is_none() && !by_hand {
            return self.either(&start);
        }
        self.tasks.behind(host, &start)
    }

    /// What to say of a program that the scheduler started, or can have
    /// started, when no task is known by its whole command. Without a known
    /// parent, a task with that command proves nothing.
    pub fn unknown_task(
        &self,
        parent: &Parent,
        (image, command): (&str, &str),
        at: DateTime<Utc>,
    ) -> Option<String> {
        let unsure = parent.schedules(self.drive)?;
        let start = Start {
            image,
            command,
            at,
            unsure: None,
            alone: false,
        };
        let is_known = !parent.image.is_empty() && self.tasks.has(self.finder.host, &start);
        (!is_known).then(|| match unsure {
            None => "started by the scheduler, for a task that is not known".to_owned(),
            Some(why) => format!("it can be a task that is not known: {why}"),
        })
    }

    /// The service or the task that this can be, when nothing tells which.
    fn either(&self, start: &Start) -> Option<Behind> {
        let host = self.finder.host;
        let service = self.services.behind(host, start);
        let task = self.tasks.behind(host, start);
        match (service, task) {
            (Some(service), Some(task)) => Some(service.or(task)),
            (service, task) => service.or(task),
        }
    }

    /// The same for a parent whose own start is not in the logs, by what the
    /// record of its child says of it. That is never enough for a session.
    pub fn unseen(&self, parent: &Parent, at: DateTime<Utc>) -> Option<Behind> {
        if parent.image.is_empty() {
            return None;
        }
        let start = Start {
            image: parent.image,
            command: parent.command,
            at,
            unsure: Some("its own start is not in the logs"),
            alone: true,
        };
        self.either(&start)
    }

    /// Whether `pid` was services.exe at that time, if that is known: it runs
    /// as long as Windows does.
    pub fn is_manager(&self, pid: u32, at: DateTime<Utc>) -> Option<bool> {
        let host = self.finder.host;
        let after = self.managers.partition_point(|&(time, _)| time <= at);
        let near = after.saturating_sub(1)..(after + 1).min(self.managers.len());
        let boot = |&(time, _): &(DateTime<Utc>, u32)| host.boots.same_boot(time, at);
        let near = &self.managers[near];
        let is = |m: &(DateTime<Utc>, u32)| m.1 == pid && boot(m) != SameBoot::No;
        let is_other = |m: &(DateTime<Utc>, u32)| m.1 != pid && boot(m) == SameBoot::Yes;
        let known = near.iter().any(is).then_some(true);
        known.or_else(|| near.iter().any(is_other).then_some(false))
    }
}

/// What is recorded of the process that started another.
pub(super) struct Parent<'a> {
    pub pid: Option<u32>,
    pub image: &'a str,
    pub command: &'a str,
    /// Whether what it started runs in the logon of a user, who can start the
    /// program of any service by hand.
    pub by_user: bool,
}

impl Parent<'_> {
    /// Whether it can be the Task Scheduler, and why that is not sure.
    fn schedules(&self, drive: Drive) -> Option<Option<&'static str>> {
        if self.image.is_empty() {
            return Some(Some("what started it is not recorded"));
        }
        // Before Windows 10 it had processes of its own for this.
        let hosts = ["taskeng.exe", "taskhostw.exe"];
        if hosts.iter().any(|host| is_system(drive, self.image, host)) {
            return Some(None);
        }
        if !is_system(drive, self.image, "svchost.exe") {
            return None;
        }
        let after = |flag: &str| {
            let mut words = self.command.split_whitespace();
            words.find(|word| word.eq_ignore_ascii_case(flag))?;
            words.next()
        };
        let is = |word: &str, name: &str| word.eq_ignore_ascii_case(name);
        match (after("-s"), after("-k")) {
            (Some(service), _) => is(service, "Schedule").then_some(None),
            (None, Some(group)) if !is(group, "netsvcs") => None,
            _ => Some(Some(
                "which service of svchost.exe started it is not recorded",
            )),
        }
    }
}
