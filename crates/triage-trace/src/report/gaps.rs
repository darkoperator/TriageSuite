//! What the evidence cannot show, and what has to be known to read the rest
//! right. That there are no records of a kind is all a log can say: why there
//! are none it does not tell, and another log can hold what it does not.

use super::next::Around;
use super::{clock, count, few, Gap, Left, Trace};
use crate::action::share::is_drive;
use crate::action::text::one_line;
use crate::event::{is_wanted_channel, WANTED};
use crate::host::{FORWARDED, LEFT, NOTES, PREFETCH, SYSTEM_HIVE};
use crate::routine::{is_window_manager, Holders};
use crate::session::{account, address, clean, logon_id, split_account, ssh_invalid, ssh_login};
use crate::{
    Action, ActionKind, Coverage, Directory, Edge, Host, Method, Outbound, RawEvent, Session,
    SourceRef, Target,
};
use chrono::{DateTime, TimeDelta, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use triage_core::timestamp::TimeRange;
use triage_evtx::ReadReport;

/// The longest summary, in characters. What it leaves out is in `items`.
const SUMMARY: usize = 600;
/// How many names a summary gives.
const FEW: usize = 5;
/// How many files a summary names.
const FILES: usize = 10;
/// Logs cleared by one account, no further apart, are one gap.
const TOGETHER: TimeDelta = TimeDelta::minutes(5);
/// A Security log that ends this long before the others had stopped.
const STOPPED: TimeDelta = TimeDelta::hours(1);
/// How long a client of OpenSSH can take to give a password.
const LOGIN: TimeDelta = TimeDelta::minutes(10);
/// The channel of coverage that is about folders, and not about a log.
const FOLDERS: &str = "files";

/// The kinds, the most important first.
const ORDER: [&str; 45] = [
    "other_name_asked",
    "address_held_by",
    "address_lead",
    "lead_not_collected",
    "user_only",
    "input_unread",
    "cleared",
    "computer_account_from",
    "account_like_computer",
    "log_missing",
    "log_empty",
    "log_unread",
    "log_left",
    "other_logs_damaged",
    "hive_unread",
    "prefetch_unread",
    "records_skipped",
    "starts_late",
    "ends_early",
    "no_events_found",
    "no_command_lines",
    "prefetch_only",
    "no_domain_controller",
    "collected_controllers_only",
    "ntlm_names_no_server",
    "tickets_are_reused",
    "service_account_host",
    "ambiguous_name",
    "ambiguous_client",
    "hyper_v_host",
    "unattributed_address",
    "address_conflict",
    "no_client_recorded",
    "logoffs_without_start",
    "ssh_users_tried",
    "clock_skew",
    "several_computers",
    "hive_names_another",
    "one_host_assumed",
    "former_names",
    "forwarded_events",
    "source_notes",
    "unplaced_records",
    "prefetch_covered",
    "other_hosts",
];

/// What the Security log of any host is asked for.
const LOGONS: (&str, &[u32]) = ("logons", &[4624]);
/// What else that of the lead is asked for.
const ON_LEAD: [(&str, &[u32]); 6] = [
    ("failed logons", &[4625]),
    ("use of explicit credentials", &[4648]),
    ("process creation", &[4688]),
    ("service installation", &[4697]),
    ("scheduled tasks", &[4698, 4702]),
    ("share access", &[5140, 5145]),
];
const TICKETS: [u32; 3] = [4768, 4769, 4771];
const NTLM: u32 = 4776;

/// Text of the evidence within a summary.
pub(super) fn shown(text: &str) -> String {
    one_line(text, 80)
}

/// A name of the evidence that is shown where one is looked for to type after
/// `--host`. What a shell acts on is escaped, so that pasting it runs nothing,
/// and it is quoted when it has a space or something escaped.
pub(super) fn to_type(name: &str) -> String {
    let is_plain = |c: char| c.is_alphanumeric() || "-_.:".contains(c);
    let mut safe = String::new();
    for c in name.chars() {
        if is_plain(c) || " ()".contains(c) {
            safe.push(c);
        } else {
            safe.extend(c.escape_unicode());
        }
    }
    let safe = shown(&safe);
    if name.chars().all(is_plain) {
        safe
    } else {
        format!("\"{safe}\"")
    }
}

/// The names that can be typed after `--host` as [`to_type`] shows them. One
/// that is escaped or cut there is not the host's name any more.
pub(super) fn typed<T: AsRef<str>>(names: &[T]) -> Vec<String> {
    let names = names.iter().map(AsRef::as_ref);
    let whole = names.filter(|name| to_type(name).trim_matches('"') == *name);
    whole.map(to_type).collect()
}

fn on(e: &RawEvent, channel: &str) -> bool {
    e.channel.eq_ignore_ascii_case(channel)
}

/// Whether the host's log holds what only a domain controller writes.
fn is_controller(host: &Host) -> bool {
    let mut events = host.events.iter();
    events.any(|e| TICKETS.contains(&e.event_id) && on(e, "Security"))
}

pub(super) fn controllers(hosts: &[Host]) -> HashSet<String> {
    let hosts = hosts.iter().filter(|host| is_controller(host));
    hosts.map(|host| host.name.clone()).collect()
}

/// How many tickets the domain controllers gave, or refused, to an address
/// while no single host is known to have had it.
pub(super) fn tickets_of(
    (hosts, dir): (&[Host], &Directory),
    ip: IpAddr,
    window: &TimeRange,
) -> usize {
    let events = hosts.iter().filter(|host| is_controller(host));
    let of_it = events.flat_map(|host| &host.events).filter(|e| {
        e.channel.eq_ignore_ascii_case("Security")
            && TICKETS.contains(&e.event_id)
            && window.contains(e.time)
            && address(e.fields.get("IpAddress")) == Some(ip)
            && dir.by_ip(ip, e.time).is_none()
    });
    of_it.count()
}

fn cites(edge: &Edge, ids: &[u32]) -> bool {
    edge.sources.iter().any(|s| {
        let security = s.channel.as_deref().unwrap_or("");
        security.eq_ignore_ascii_case("Security") && s.event_id.is_some_and(|id| ids.contains(&id))
    })
}

/// Whether an edge rests on a record of one of `controllers`.
pub(super) fn cites_controller(edge: &Edge, controllers: &HashSet<String>) -> bool {
    let theirs = |s: &&SourceRef| controllers.contains(&s.host);
    let mut sources = edge.sources.iter().filter(theirs);
    sources.any(|s| {
        s.event_id
            .is_some_and(|id| id == NTLM || TICKETS.contains(&id))
    })
}

/// The logs, and the folders that can hold more, that could not be read in
/// full; then the other sources. One log that is damaged and names no channel
/// can be of any. Forwarded events are never used.
pub(super) fn unread(hosts: &[Host]) -> (u32, u32) {
    let files = hosts.iter().flat_map(|host| &host.coverage);
    let lost = files.filter(|c| c.is_damaged() && ![FORWARDED, NOTES].contains(&&*c.channel));
    let is_other = |c: &&Coverage| [PREFETCH, SYSTEM_HIVE].contains(&&*c.channel);
    let (others, logs): (Vec<_>, Vec<_>) = lost.partition(is_other);
    // One log can be of several channels.
    let number = |files: Vec<&Coverage>| {
        let files: HashSet<_> = files.iter().map(|c| (&c.file, &c.error)).collect();
        u32::try_from(files.len()).unwrap_or(u32::MAX)
    };
    (number(logs), number(others))
}

/// The place of a gap's kind in [`ORDER`].
fn rank(gap: &Gap) -> usize {
    let place = ORDER.iter().position(|kind| *kind == gap.kind);
    place.unwrap_or(ORDER.len())
}

impl Trace {
    /// Adds the gap for what never got to [`super::trace`]: archives that could
    /// not be used, and files that one could not give. Each item says which,
    /// and why. Returns what the gap says.
    pub fn add_unread(&mut self, items: &[String]) -> &str {
        let items: Vec<String> = items.iter().map(|item| one_line(item, SUMMARY)).collect();
        // Each is a sentence with commas of its own.
        let mut shown = items
            .iter()
            .take(FILES)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        if items.len() > FILES {
            shown += &format!("; and {} more", items.len() - FILES);
        }
        let text = format!(
            "not all of the input could be read, and what is lost is not in this report: {shown}"
        );
        self.insert("input_unread", text, items)
    }

    /// Adds the gap for `folders` of the raw capture `label` whose files give
    /// no computer name: they are read as the same host's.
    pub fn add_assumed(&mut self, label: &str, folders: &[String]) {
        let items: Vec<String> = folders.iter().map(|folder| shown(folder)).collect();
        let give = if items.len() == 1 {
            ("gives", "is")
        } else {
            ("give", "are")
        };
        let text = format!(
            "{} in {} {} no computer name, and {} taken for the same host's as the rest",
            few(&items, FEW),
            shown(label),
            give.0,
            give.1
        );
        self.insert("one_host_assumed", text, items);
    }

    /// Adds a gap to a finished report, and returns what it says.
    fn insert(&mut self, kind: &'static str, text: String, items: Vec<String>) -> &str {
        let mut gaps = Gaps {
            trace: self,
            hosts: &[],
            found: Vec::new(),
        };
        let gap = gaps.add(kind, &self.lead, text);
        gap.count = Some(items.len() as u64);
        gap.items = items;
        let [gap] = &mut gaps.finish()[..] else {
            return "";
        };
        let at = self.gaps.partition_point(|other| rank(other) <= rank(gap));
        self.gaps.insert(at, gap.clone());
        &self.gaps[at].summary
    }
}

/// The gaps of a report, as they are found.
struct Gaps<'a> {
    trace: &'a Trace,
    hosts: &'a [Host],
    found: Vec<Gap>,
}

pub(super) fn gaps(
    trace: &Trace,
    (hosts, dir): (&[Host], &Directory),
    (out, left): (&Outbound, &Left),
    around: &Around,
) -> Vec<Gap> {
    let mut gaps = Gaps {
        trace,
        hosts,
        found: Vec::new(),
    };
    let lead = &trace.lead;
    if !gaps.is_collected(lead) {
        gaps.add(
            "lead_not_collected",
            lead,
            format!(
                "{lead} was not collected: what other hosts recorded of it is all there is, and \
                 not who came in or what ran there"
            ),
        );
    }
    for host in hosts {
        gaps.coverage(host);
        gaps.left_early(host);
        gaps.cleared(host);
        gaps.events(host);
        gaps.computers(host);
        gaps.hive(host);
        if host.name == *lead {
            gaps.logoffs(host);
            gaps.ssh_users(host);
        }
    }
    gaps.controllers(left);
    gaps.standing();
    gaps.outbound(out, (dir, left));
    gaps.around(around, dir);
    gaps.left(left);
    gaps.finish()
}

impl Gaps<'_> {
    fn is_collected(&self, name: &str) -> bool {
        self.hosts.iter().any(|host| host.name == name)
    }

    fn add(&mut self, kind: &'static str, host: &str, summary: String) -> &mut Gap {
        self.found.push(Gap {
            id: String::new(),
            host: host.to_owned(),
            time: None,
            kind,
            summary: one_line(&summary, SUMMARY),
            account: String::new(),
            basis: String::new(),
            count: None,
            items: Vec::new(),
            sources: Vec::new(),
        });
        let last = self.found.len() - 1;
        &mut self.found[last]
    }

    fn finish(self) -> Vec<Gap> {
        let mut found = self.found;
        let lead = &self.trace.lead;
        // What was added first stays so: it is in the order of weight or time.
        found.sort_by(|a, b| {
            let key = |gap: &Gap| (rank(gap), gap.host != *lead);
            (key(a), &a.host).cmp(&(key(b), &b.host))
        });
        let mut numbers: BTreeMap<(String, &str), usize> = BTreeMap::new();
        for gap in &mut found {
            let number = numbers.entry((gap.host.clone(), gap.kind)).or_default();
            *number += 1;
            gap.id = format!("gap/{}/{}/{number}", gap.host, gap.kind);
        }
        found
    }

    /// `, in the window` when there is one.
    fn when(&self) -> &'static str {
        if self.trace.window.is_unbounded() {
            ""
        } else {
            " in the window"
        }
    }

    /// What was counted before anything was cut.
    fn over_all(&self) -> &'static str {
        if self.trace.window.is_unbounded() && self.trace.user.is_none() {
            ""
        } else {
            ", counted over all of the logs"
        }
    }

    fn coverage(&mut self, host: &Host) {
        let name = &host.name;
        let of = |channel: &str| -> Vec<&Coverage> {
            let files = host.coverage.iter();
            files
                .filter(|c| c.channel.eq_ignore_ascii_case(channel))
                .collect()
        };
        let (mut missing, mut empty, mut late) = (Vec::new(), Vec::new(), Vec::new());
        let (mut empty_files, mut late_files) = (Vec::new(), Vec::new());
        let mut newest: Option<DateTime<Utc>> = None;
        for &(channel, _) in WANTED {
            let files = of(channel);
            let first = files.iter().filter_map(|c| c.first).min();
            newest = newest.max(files.iter().filter_map(|c| c.last).max());
            if files.is_empty() {
                missing.push(channel);
            } else if first.is_none() && !files.iter().any(|c| c.is_damaged()) {
                empty.push(channel);
                empty_files.extend(files.iter().map(|c| file_of(host, c)));
            }
            let Some(first) = first else {
                continue;
            };
            let start = self.trace.window.start;
            if channel == "Security" {
                if start.is_none_or(|start| first > start) {
                    let first_file = files.iter().filter(|c| c.first == Some(first));
                    let sources = first_file.map(|c| file_of(host, c)).collect();
                    let text = format!(
                        "the Security log of {name} starts at {}: nothing before that is in it",
                        clock(first)
                    );
                    let gap = self.add("starts_late", name, text);
                    gap.time = Some(first);
                    gap.sources = sources;
                }
            } else if start.is_some_and(|start| first > start) {
                late.push(format!("{channel} from {}", clock(first)));
                late_files.extend(files.iter().map(|c| file_of(host, c)));
            }
        }
        self.absent(host, "log_missing", &mut missing, Vec::new());
        self.absent(host, "log_empty", &mut empty, empty_files);
        if !late.is_empty() {
            let text = format!(
                "{} of {name} with no record from the start of the window: {}",
                count(late.len(), "other log"),
                few(&late, FEW)
            );
            let gap = self.add("starts_late", name, text);
            gap.count = Some(late.len() as u64);
            gap.items = late;
            gap.sources = late_files;
        }
        self.end(host, &of("Security"), newest);
        self.damage(host);
    }

    /// Logs that are not there, or have no records.
    fn absent(
        &mut self,
        host: &Host,
        kind: &'static str,
        channels: &mut Vec<&str>,
        files: Vec<SourceRef>,
    ) {
        let name = &host.name;
        let what = if kind == "log_missing" {
            "is not in the capture"
        } else {
            "has no records"
        };
        let of = |channel: &str| -> Vec<SourceRef> {
            let is_its = |s: &&SourceRef| {
                let own = s.channel.as_deref().unwrap_or("");
                own.eq_ignore_ascii_case(channel)
            };
            files.iter().filter(is_its).cloned().collect()
        };
        let main = [
            (
                "Security",
                "logons, processes, tasks and share access are known only as far as other logs \
                 show them",
            ),
            (
                "System",
                "restarts are not known, so links by a logon or process ID are less sure, and \
                 service installations can be missing",
            ),
        ];
        for (channel, lost) in main {
            if channels.contains(&channel) {
                channels.retain(|c| *c != channel);
                let text = format!("the {channel} log of {name} {what}: {lost}");
                let gap = self.add(kind, name, text);
                gap.items = vec![channel.to_owned()];
                gap.sources = of(channel);
            }
        }
        let mut rest: Vec<String> = channels.iter().map(|c| (*c).to_owned()).collect();
        let mut sources: Vec<SourceRef> = Vec::new();
        for channel in &rest {
            sources.extend(of(channel));
        }
        if kind == "log_missing" {
            let has = |channel: &str| host.coverage.iter().any(|c| c.channel == channel);
            if !has(SYSTEM_HIVE) {
                rest.push(format!("{SYSTEM_HIVE} (its own addresses)"));
            }
            if host.prefetch.is_empty() && !has(PREFETCH) {
                rest.push(format!("{PREFETCH} files"));
            }
        }
        if !rest.is_empty() {
            let short: Vec<&str> = rest.iter().map(|c| short(c)).collect();
            let what = if kind == "log_missing" {
                "not in the capture"
            } else {
                "without records"
            };
            let text = format!(
                "{} of {name} {what}: {}",
                count(rest.len(), "source"),
                few(&short, WANTED.len() + 2)
            );
            let gap = self.add(kind, name, text);
            gap.count = Some(rest.len() as u64);
            gap.items = rest;
            gap.sources = sources;
        }
    }

    /// Whether the evidence, or the Security log alone, ends too early.
    fn end(&mut self, host: &Host, security: &[&Coverage], newest: Option<DateTime<Utc>>) {
        let name = &host.name;
        let Some(newest) = newest else {
            return;
        };
        let end = self.trace.window.end;
        if end.is_some_and(|end| newest < end) {
            let text = format!(
                "the logs of {name} end at {}, before the window does",
                clock(newest)
            );
            self.add("ends_early", name, text).time = Some(newest);
        }
        let Some(last) = security.iter().filter_map(|c| c.last).max() else {
            return;
        };
        let until = end.map_or(newest, |end| end.min(newest));
        if until.signed_duration_since(last) > STOPPED {
            let sources = security.iter().map(|c| file_of(host, c)).collect();
            let text = format!(
                "the last record in the Security log of {name} is of {}, and other logs of it go \
                 on until {}",
                clock(last),
                clock(newest)
            );
            let gap = self.add("ends_early", name, text);
            gap.time = Some(last);
            gap.sources = sources;
        }
    }

    /// The logs that were left after their first records. Nothing is known to
    /// be lost.
    fn left_early(&mut self, host: &Host) {
        let files = host.coverage.iter().filter(|c| c.channel == LEFT);
        let sources: Vec<SourceRef> = files.clone().map(|c| file_of(host, c)).collect();
        let names = files.map(|c| {
            let name = c.file.file_name().unwrap_or_default().to_string_lossy();
            one_line(&name, 60)
        });
        let mut names: Vec<String> = names.collect();
        names.sort();
        if names.is_empty() {
            return;
        }
        let of = if names.len() == 1 { "its" } else { "their" };
        let text = format!(
            "of {}, not read to the end: {}, as {of} first records are of other channels",
            host.name,
            few(&names, FEW)
        );
        let gap = self.add("log_left", &host.name, text);
        gap.count = Some(names.len() as u64);
        gap.items = names;
        gap.sources = sources.into_iter().take(FILES).collect();
    }

    /// What could not be read.
    fn damage(&mut self, host: &Host) {
        let name = &host.name;
        let mut prefetch: Vec<&Coverage> = Vec::new();
        let (mut others, mut notes) = (Vec::new(), Vec::new());
        for c in host.coverage.iter().filter(|c| c.is_damaged()) {
            let error = c.error.as_deref().unwrap_or("");
            let source = file_of(host, c);
            if c.channel == PREFETCH || c.channel == NOTES {
                let of = if c.channel == NOTES {
                    &mut notes
                } else {
                    &mut prefetch
                };
                of.push(c);
                continue;
            }
            let kind = match &*c.channel {
                FORWARDED => "forwarded_events",
                SYSTEM_HIVE => "hive_unread",
                channel if channel == FOLDERS || is_wanted_channel(channel) => "log_unread",
                _ => {
                    others.push(c);
                    continue;
                }
            };
            if !error.is_empty() {
                let what = match kind {
                    "forwarded_events" => format!("ForwardedEvents of {name}: {error}"),
                    "hive_unread" => format!("SYSTEM hive of {name}: {error}"),
                    _ if c.channel == FOLDERS => format!("in the capture of {name}, {error}"),
                    _ => format!(
                        "the {} log of {name} could not be read in full: {error}",
                        short(&c.channel)
                    ),
                };
                self.add(kind, name, what).sources = vec![source.clone()];
            }
            if let Some(foreign) = &c.foreign {
                let file = c.file.file_name().unwrap_or_default().to_string_lossy();
                let text = format!("{} of {name}: {foreign}", one_line(&file, 60));
                self.add(kind, name, text).sources = vec![source.clone()];
            }
            let ReadReport {
                chunks_skipped: chunks,
                records_skipped: records,
                stopped,
                unrefined,
                without_id,
            } = &c.skipped;
            let mut lost = Vec::new();
            if *chunks > 0 {
                lost.push(format!("{chunks} damaged chunks (64 KB blocks) skipped"));
            }
            if *records > 0 {
                lost.push(format!("at least {records} damaged records skipped"));
            }
            lost.extend(stopped.clone());
            lost.extend(unrefined.clone());
            let mut count = chunks.saturating_add(*records);
            if let Some(without) = without_id {
                lost.push(format!("{without}: not used, look at them in the log"));
                count = count.saturating_add(without.count);
            }
            if !lost.is_empty() {
                let text = format!(
                    "the {} log of {name} is damaged: {}",
                    short(&c.channel),
                    lost.join("; ")
                );
                let gap = self.add("records_skipped", name, text);
                gap.count = Some(count);
                gap.items = lost;
                gap.sources = vec![source];
            }
        }
        self.files(
            host,
            "prefetch_unread",
            "Prefetch files not read",
            &prefetch,
        );
        self.files(
            host,
            "other_logs_damaged",
            "damaged logs that do not say of which channel they are",
            &others,
        );
        let what = "notes on files that were read";
        self.files(host, "source_notes", what, &notes);
    }

    fn files(&mut self, host: &Host, kind: &'static str, what: &str, files: &[&Coverage]) {
        if files.is_empty() {
            return;
        }
        let items = files.iter().map(|c| {
            let error = c.error.as_deref().unwrap_or("parts of it were skipped");
            (c.file.file_name().unwrap_or_default(), c, error)
        });
        let named = items.clone().map(|(name, _, error)| {
            // Room for ten of them.
            format!(
                "{}: {}",
                one_line(&name.to_string_lossy(), 60),
                one_line(error, 60)
            )
        });
        let named: Vec<String> = named.collect();
        let items = items.map(|(_, c, error)| format!("{}: {error}", c.file.display()));
        let items: Vec<String> = items.collect();
        let files_of = format!("{} of {}: {what}", files.len(), host.name);
        let text = format!("{files_of}: {}", few(&named, FILES));
        let gap = self.add(kind, &host.name, text);
        gap.count = Some(files.len() as u64);
        gap.items = items;
        gap.sources = files.iter().map(|c| file_of(host, c)).collect();
    }

    /// Cleared logs. One that was cleared after the window took the window's
    /// records with it.
    fn cleared(&mut self, host: &Host) {
        struct Clearing<'a> {
            by: String,
            last: DateTime<Utc>,
            events: Vec<&'a RawEvent>,
            logs: BTreeSet<String>,
        }
        let start = self.trace.window.start;
        let mut found: Vec<Clearing> = Vec::new();
        for e in &host.events {
            let log = match e.event_id {
                1102 if on(e, "Security") => "Security",
                104 if on(e, "System") => clean(e.fields.get("Channel")),
                _ => continue,
            };
            if start.is_some_and(|start| e.time < start) {
                continue;
            }
            let get = |name| clean(e.fields.get(name));
            let by = account(get("SubjectDomainName"), get("SubjectUserName"));
            let log = if log.is_empty() { "a log" } else { log };
            let near =
                |c: &&mut Clearing| c.by == by && e.time.signed_duration_since(c.last) <= TOGETHER;
            // Events are in the order of time, so only the last few are near.
            match found.iter_mut().rev().take(FEW).find(near) {
                Some(clearing) => {
                    clearing.last = e.time;
                    clearing.events.push(e);
                    clearing.logs.insert(log.to_owned());
                }
                None => found.push(Clearing {
                    by,
                    last: e.time,
                    events: vec![e],
                    logs: BTreeSet::from([log.to_owned()]),
                }),
            }
        }
        for clearing in found {
            let Some(first) = clearing.events.first().map(|e| e.time) else {
                continue;
            };
            let logs: Vec<String> = clearing.logs.into_iter().collect();
            let by = if clearing.by.is_empty() {
                "an account that is not recorded".to_owned()
            } else {
                shown(&clearing.by)
            };
            let (verb, whose) = if logs.len() == 1 {
                ("was", "its")
            } else {
                ("were", "their")
            };
            let text = format!(
                "{} of {} {verb} cleared at {} by {by}: {whose} records from before that were removed",
                few(&logs, FEW),
                host.name,
                clock(first)
            );
            let gap = self.add("cleared", &host.name, text);
            gap.time = Some(first);
            gap.account = clearing.by;
            gap.count = Some(logs.len() as u64);
            gap.items = logs;
            if clearing.events.iter().any(|e| e.recovered) {
                gap.basis = "from a recovered record".to_owned();
            }
            let events = clearing.events.iter();
            gap.sources = events.map(|e| SourceRef::of(host, e)).collect();
        }
    }

    /// Logs with records, but none of the events that were asked for.
    fn events(&mut self, host: &Host) {
        let name = &host.name;
        let has_records = |channel: &str| {
            let mut files = host.coverage.iter();
            files.any(|c| c.channel.eq_ignore_ascii_case(channel) && c.first.is_some())
        };
        let window = self.trace.window;
        let mut seen: HashSet<(&str, u32)> = HashSet::new();
        for e in host.events.iter().filter(|e| window.contains(e.time)) {
            let channel = WANTED.iter().find(|(channel, _)| on(e, channel));
            seen.extend(channel.map(|(channel, _)| (*channel, e.event_id)));
        }
        let none = |channel: &'static str, ids: &[u32]| {
            has_records(channel) && !ids.iter().any(|&id| seen.contains(&(channel, id)))
        };
        let numbers = |ids: &[u32]| {
            let ids: Vec<String> = ids.iter().map(u32::to_string).collect();
            ids.join(", ")
        };
        let is_lead = *name == self.trace.lead;
        let mut asked = vec![LOGONS];
        if is_lead {
            asked.extend(ON_LEAD);
        }
        if is_controller(host) {
            asked.push(("tickets", &TICKETS));
        }
        let mut items = Vec::new();
        for (what, ids) in asked {
            if none("Security", ids) {
                items.push(format!("Security {} ({what})", numbers(ids)));
            }
        }
        if is_lead {
            if none("System", &[7045]) {
                items.push("System 7045 (service installation)".to_owned());
            }
            let main = ["Security", "System"];
            for &(channel, ids) in WANTED.iter().filter(|(c, _)| !main.contains(c)) {
                if none(channel, ids) {
                    items.push(format!("{} {}", short(channel), numbers(ids)));
                }
            }
        }
        if items.is_empty() {
            return;
        }
        let text = format!(
            "no records of these kinds on {name}{} (their logs are there, and do not say why; another \
             log can still show the same): {}",
            self.when(),
            items.join("; ")
        );
        let gap = self.add("no_events_found", name, text);
        gap.count = Some(items.len() as u64);
        gap.items = items;
    }

    /// Users that were at a desktop until they logged off, by nothing but that.
    fn logoffs(&mut self, host: &Host) {
        let name = &host.name;
        let window = self.trace.window;
        // A clock that was set back puts the start in a boot after its end.
        let of = |e: &RawEvent| {
            let user = clean(e.fields.get("TargetUserName")).to_lowercase();
            Some((logon_id(e, "TargetLogonId")?, user))
        };
        let security = || host.events.iter().filter(|e| on(e, "Security"));
        let begun = security().filter(|e| e.event_id == 4624);
        let begun: HashSet<_> = begun.filter_map(of).collect();
        let is_desktop = |e: &RawEvent| match e.event_id {
            4634 => matches!(clean(e.fields.get("LogonType")), "2" | "10"),
            id => id == 4647,
        };
        let mut lost: BTreeMap<_, (DateTime<Utc>, String)> = BTreeMap::new();
        let mut sources = Vec::new();
        for e in security().filter(|e| is_desktop(e) && window.contains(e.time)) {
            let user = clean(e.fields.get("TargetUserName"));
            let Some(key) = of(e).filter(|of| !begun.contains(of)) else {
                continue;
            };
            let key = (host.boots.at(e.time).index, key.0);
            if is_window_manager(user) {
                continue;
            }
            let account = account(clean(e.fields.get("TargetDomainName")), user);
            lost.entry(key).or_insert((e.time, account));
            sources.push(SourceRef::of(host, e));
        }
        if lost.is_empty() {
            return;
        }
        let mut lost: Vec<_> = lost.into_values().collect();
        lost.sort();
        let items = lost.iter().map(|(at, account)| {
            let account = if account.is_empty() {
                "an account that is not recorded".to_owned()
            } else {
                shown(account)
            };
            format!("{account} at {}", clock(*at))
        });
        let mut items: Vec<String> = items.collect();
        // The two halves of an elevated logon end together.
        items.dedup();
        let text = format!(
            "{} from a desktop of {name} with no record of the logon, so from where is not \
             known: {}",
            count(items.len(), "logoff"),
            few(&items, FEW)
        );
        let gap = self.add("logoffs_without_start", name, text);
        gap.count = Some(items.len() as u64);
        gap.items = items;
        gap.sources = sources;
    }

    /// Users that a client of OpenSSH named, and then gave nothing for.
    fn ssh_users(&mut self, host: &Host) {
        let name = &host.name;
        let window = self.trace.window;
        let ssh = || {
            let events = host.events.iter();
            events.filter(|e| e.event_id == 4 && on(e, "OpenSSH/Operational"))
        };
        let mut tried: HashMap<(IpAddr, u16), Vec<DateTime<Utc>>> = HashMap::new();
        for e in ssh() {
            let login = ssh_login(e.fields.get("payload"));
            if let Some((ip, port)) = login.and_then(|login| Some((login.ip?, login.port))) {
                tried.entry((ip, port)).or_default().push(e.time);
            }
        }
        let is_tried = |client: &(IpAddr, u16), at: DateTime<Utc>| {
            let tried = tried.get(client).into_iter().flatten();
            let mut after = tried.map(|tried| tried.signed_duration_since(at));
            after.any(|after| after.abs() <= LOGIN)
        };
        let mut clients: BTreeMap<IpAddr, usize> = BTreeMap::new();
        let mut sources = Vec::new();
        for e in ssh().filter(|e| window.contains(e.time)) {
            let client = ssh_invalid(e.fields.get("payload"));
            if let Some(client) = client.filter(|client| !is_tried(client, e.time)) {
                *clients.entry(client.0).or_default() += 1;
                sources.push(SourceRef::of(host, e));
            }
        }
        if clients.is_empty() {
            return;
        }
        let mut clients: Vec<_> = clients.into_iter().collect();
        clients.sort_by_key(|&(ip, count)| (Reverse(count), ip));
        let all: usize = clients.iter().map(|(_, count)| count).sum();
        let clients = clients.iter().map(|(ip, count)| format!("{ip} ({count})"));
        let clients: Vec<String> = clients.collect();
        let are = if all == 1 { "is" } else { "are" };
        let text = format!(
            "{} to {name} gave a user that it does not have, with no record of a password or key after it, and {are} not \
             among the failed logons: from {}",
            count(all, "SSH connection"),
            few(&clients, FEW)
        );
        let gap = self.add("ssh_users_tried", name, text);
        gap.count = Some(all as u64);
        gap.items = clients;
        gap.sources = sources;
    }

    fn computers(&mut self, host: &Host) {
        let is_present = |name: &String| crate::host::same_name(name, &host.fqdn);
        // Windows setup gives a name of its own, before the first with this.
        let former = host.computers.iter().position(is_present).unwrap_or(0);
        let mut names: Vec<String> = Vec::new();
        for name in &host.computers {
            if !names.iter().any(|known| known.eq_ignore_ascii_case(name)) {
                names.push(name.clone());
            }
        }
        // A computer has a short name until it joins a domain.
        let whole = names.clone();
        names.retain(|name| {
            let mut others = whole.iter().filter(|other| *other != name);
            !others.any(|other| crate::host::short(other).eq_ignore_ascii_case(name))
        });
        if names.len() < 2 {
            return;
        }
        let is_earlier = host.computers[former..].iter().all(is_present);
        let (kind, text) = if is_earlier {
            names.retain(|name| !is_present(name));
            let names = few(&names, FEW);
            let text = format!(
                "the first records of {} name it otherwise: {names}. It was set up or renamed \
                 then, or the capture holds older logs of another host",
                host.name
            );
            ("former_names", text)
        } else {
            let text = format!(
                "the logs of {} name several computers: {}. It was renamed, or the capture mixes \
                 hosts",
                host.name,
                few(&names, FEW)
            );
            ("several_computers", text)
        };
        let gap = self.add(kind, &host.name, text);
        gap.count = Some(names.len() as u64);
        gap.items = names;
    }

    /// The name in a SYSTEM hive that none of the logs has.
    fn hive(&mut self, host: &Host) {
        let hive = host.hive_name.as_ref();
        let Some(hive) = hive.filter(|hive| !crate::host::knows_hive(&host.computers, hive)) else {
            return;
        };
        if host.computers.is_empty() {
            return;
        }
        let text = format!(
            "the SYSTEM hive of {} names another computer, {}, than all of its logs: {}. It was \
             renamed, or the capture mixes hosts",
            host.name,
            shown(hive),
            few(&host.computers, FEW)
        );
        self.add("hive_names_another", &host.name, text).items = vec![hive.clone()];
    }

    /// Whether domain controllers could show where the lead went.
    fn controllers(&mut self, left: &Left) {
        let mut names: Vec<String> = controllers(self.hosts).into_iter().collect();
        names.sort();
        let lead = &self.trace.lead.clone();
        if names.is_empty() {
            let text = format!(
                "no collected log holds the tickets of a domain controller (4768, 4769): where \
                 {lead} went is known only from its own records and those of collected hosts"
            );
            self.add("no_domain_controller", lead, text);
        } else if let (Some(address), false) = (&left.address, left.used_controller) {
            if address.tickets == 0 {
                let text = format!(
                    "no tickets for {lead}{} on {}; their NTLM checks give no address, and could \
                     not be searched for it",
                    self.when(),
                    few(&names, FEW)
                );
                self.add("no_events_found", lead, text).items = names;
            }
        } else if !left.used_controller {
            let text = format!(
                "none found of {lead}{} in the tickets and NTLM checks on {}",
                self.when(),
                few(&names, FEW)
            );
            self.add("no_events_found", lead, text).items = names;
        } else {
            let own = controllers(self.hosts);
            let used = |e: &&Edge| cites_controller(e, &own);
            let edges = self.trace.edges.iter().filter(used).count();
            if edges > 0 {
                let text = format!(
                    "tickets and NTLM checks are known only from {}: another domain controller \
                     can have handled more, and logons with local accounts reach none",
                    few(&names, FEW)
                );
                let gap = self.add("collected_controllers_only", lead, text);
                gap.count = Some(edges as u64);
                gap.items = names;
            }
        }
    }

    /// What has to be known of the evidence that the report rests on.
    fn standing(&mut self) {
        let trace = self.trace;
        let lead = &trace.lead;
        let edges = |ids: &[u32]| trace.edges.iter().filter(|e| cites(e, ids)).count();
        let ntlm = edges(&[NTLM]);
        if ntlm > 0 {
            let unknown = trace.edges.iter().filter(|e| e.to == Target::Unknown);
            let unknown = unknown.filter(|e| cites(e, &[NTLM])).count();
            let text = format!(
                "NTLM checks (4776) name the client, not the server it reached: {} with an \
                 unknown target",
                count(unknown, "connection")
            );
            self.add("ntlm_names_no_server", lead, text).count = Some(ntlm as u64);
        }
        let tickets = edges(&[4769]);
        if tickets > 0 {
            let text = "a ticket is used again for hours: few tickets do not mean few logons, and \
                        a ticket alone is no logon";
            let gap = self.add("tickets_are_reused", lead, text.to_owned());
            gap.count = Some(tickets as u64);
        }
        let of = |kind: ActionKind| trace.actions.iter().filter(move |a| a.kind == kind);
        let runs = of(ActionKind::PrefetchRun).count();
        if runs > 0 {
            let text = format!(
                "{} on {lead} known only from Prefetch, which does not say who ran it or with \
                 what arguments, and keeps the last 8 run times of a program at most",
                count(runs, "program run")
            );
            self.add("prefetch_only", lead, text).count = Some(runs as u64);
        }
        let processes = of(ActionKind::Process).count();
        let bare = of(ActionKind::Process).filter(|a| a.command_line.is_empty());
        let bare = bare.count();
        if bare > 0 {
            let which = if bare == processes {
                "none".to_owned()
            } else {
                format!("{bare}")
            };
            let has = if bare == processes { "has" } else { "without" };
            let text = format!(
                "{which} of the {} on {lead} {has} a command line",
                count(processes, "process record")
            );
            self.add("no_command_lines", lead, text).count = Some(bare as u64);
        }
    }

    /// What may be the lead's and could not be told.
    fn outbound(&mut self, out: &Outbound, (dir, left): (&Directory, &Left)) {
        let lead = &self.trace.lead.clone();
        let over_all = self.over_all();
        let mut by_address = Vec::new();
        let mut to_itself = Vec::new();
        for &(ip, number) in &out.unattributed {
            let own = left.to_itself.get(&ip).map_or(0, |&own| own.min(number));
            if own < number {
                by_address.push((ip, number - own));
            }
            if own > 0 {
                to_itself.push((ip, own));
            }
        }
        by_address.sort_by_key(|&(ip, count)| (std::cmp::Reverse(count), ip));
        if !by_address.is_empty() || !to_itself.is_empty() {
            let total: u64 = by_address.iter().map(|&(_, n)| u64::from(n)).sum();
            let items = by_address.iter().map(|(ip, n)| format!("{ip} ({n})"));
            let mut items: Vec<String> = items.collect();
            let shown = if items.is_empty() {
                String::new()
            } else {
                format!("; any can be of {lead}: {}", few(&items, FEW))
            };
            let own: u64 = to_itself.iter().map(|&(_, n)| u64::from(n)).sum();
            let of_itself = to_itself.iter();
            items.extend(of_itself.map(|(ip, n)| format!("{ip} ({n}, of the host itself)")));
            // Any other host can have such an address for itself, too.
            let mut text = format!(
                "{} (logons, connections and tickets) on collected hosts from addresses that no single host is \
                 known to have had then{over_all}{shown}",
                count(total, "record")
            );
            if total == 0 {
                text = format!(
                    "{} of a computer's own account{over_all} from link-local addresses, which are \
                     no single host's: as when it logs on to itself",
                    count(own, "logon")
                );
            } else if own > 0 {
                text += &format!(". {own} more are logons of a computer's own account from a link-local address, as \
                     when it logs on to itself");
            }
            let gap = self.add("unattributed_address", lead, text);
            gap.count = Some(if total == 0 { own } else { total });
            gap.items = items;
        }
        if !out.ambiguous_names.is_empty() {
            let names = out.ambiguous_names.iter();
            let total: u64 = names.clone().map(|&(_, n)| u64::from(n)).sum();
            let items: Vec<String> = names.map(|(name, n)| format!("{name} ({n})")).collect();
            let text = format!(
                "{} on collected hosts with a client name that can be {lead} or another \
                 host{over_all}: {}",
                count(total, "record"),
                few(&items, FEW)
            );
            let gap = self.add("ambiguous_name", lead, text);
            gap.count = Some(total);
            gap.items = items;
        }
        if !out.no_client.is_empty() {
            let total: u64 = out.no_client.values().map(|&n| u64::from(n)).sum();
            let items = out.no_client.iter();
            let items: Vec<String> = items.map(|(id, n)| format!("event {id} ({n})")).collect();
            let text = format!(
                "{} of a connection on collected hosts without a client{over_all}; any can be of \
                 {lead}: {}",
                count(total, "record"),
                few(&items, FEW)
            );
            let gap = self.add("no_client_recorded", lead, text);
            gap.count = Some(total);
            gap.items = items;
        }
        self.clocks();
        self.conflicts(out, dir);
    }

    /// The guests that somebody reached with PowerShell Direct.
    fn hyper_v_hosts(&mut self) {
        let mut guests: BTreeMap<&str, Vec<&Session>> = BTreeMap::new();
        for s in &self.trace.sessions {
            if s.methods.contains(&Method::PsDirect) {
                guests.entry(&s.host).or_default().push(s);
            }
        }
        for (guest, sessions) in guests {
            let of = |s: &&Session| format!("{} by {}", clock(s.start), shown(&s.account));
            let failed = match sessions.iter().filter(|s| s.failed).count() {
                0 => String::new(),
                failed => format!(" ({failed} of them failed)"),
            };
            let items: Vec<String> = sessions.iter().map(of).collect();
            let text = format!(
                "{}{failed} on {guest} by PowerShell Direct, which leaves no trace on the network: from the \
                 Hyper-V host that {guest} runs on. Its records do not say which host that is or \
                 who used it there: collect that host. {}",
                count(sessions.len(), "logon"),
                few(&items, FEW)
            );
            let first = sessions.iter().filter_map(|s| s.sources.first());
            let sources = first.take(FILES).cloned().collect();
            let gap = self.add("hyper_v_host", guest, text);
            gap.count = Some(sessions.len() as u64);
            gap.items = items;
            gap.sources = sources;
        }
    }

    fn clocks(&mut self) {
        let mut skews: BTreeMap<String, (i64, u64, Vec<SourceRef>)> = BTreeMap::new();
        for e in &self.trace.edges {
            let Some(skew) = e.clock_skew_secs else {
                continue;
            };
            let entry = skews.entry(e.to.to_string()).or_default();
            entry.1 += 1;
            if skew >= entry.0 {
                (entry.0, entry.2) = (skew, e.sources.clone());
            }
        }
        for (host, (skew, edges, sources)) in skews {
            let text = format!(
                "the clock of {host} is at least {skew} seconds behind that of the domain \
                 controller: a logon comes before its ticket. Times are given as recorded"
            );
            let gap = self.add("clock_skew", &host, text);
            gap.count = Some(edges);
            gap.sources = sources;
        }
    }

    /// Addresses of two hosts at once: each one that matters here, and how
    /// many others there are.
    fn conflicts(&mut self, out: &Outbound, dir: &Directory) {
        let trace = self.trace;
        let clients = trace.sessions.iter().filter_map(|s| s.from_ip);
        let targets = trace.edges.iter().filter_map(|e| match e.to {
            Target::Address(ip) => Some(ip),
            _ => None,
        });
        let unnamed = out.unattributed.iter().map(|&(ip, _)| ip);
        let used: HashSet<IpAddr> = clients.chain(targets).chain(unnamed).collect();
        let (mut near, mut far) = (Vec::new(), Vec::new());
        for (ip, names) in dir.conflicts() {
            let text = format!("{ip}: {}", names.join(", "));
            if used.contains(ip) || names.contains(&trace.lead) {
                near.push(text);
            } else {
                far.push(text);
            }
        }
        for (items, whose) in [
            (near, "in this report or of the lead"),
            (far, "in none of its rows"),
        ] {
            if items.is_empty() {
                continue;
            }
            let addresses = if items.len() == 1 {
                "address"
            } else {
                "addresses"
            };
            let text = format!(
                "{} {addresses} {whose} had two or more hosts at once, so they name none for that \
                 time: {}",
                items.len(),
                few(&items, FEW)
            );
            let gap = self.add("address_conflict", &trace.lead, text);
            gap.count = Some(items.len() as u64);
            gap.items = items;
        }
    }

    fn around(&mut self, around: &Around, dir: &Directory) {
        let trace = self.trace;
        let lead = &trace.lead;
        for (name, edges) in &around.accounts {
            let text = format!(
                "{} to a service run by {}, on a host the records do not name: find where that \
                 account runs",
                count(edges.len(), "connection"),
                shown(name)
            );
            let gap = self.add("service_account_host", lead, text);
            gap.count = Some(edges.len() as u64);
            gap.items = vec![name.clone()];
            let first = edges.first().map(|&index| &trace.edges[index]);
            gap.sources = first.map_or_else(Vec::new, |edge| edge.sources.clone());
        }
        for (name, (hosts, number)) in &around.unclear {
            let text = format!(
                "{} with {}: the name fits {}, and which of them it was is not known",
                count(*number, "contact"),
                shown(name),
                hosts.join(" and ")
            );
            let gap = self.add("ambiguous_name", lead, text);
            gap.count = Some(u64::from(*number));
            gap.items = hosts.clone();
        }
        if !around.no_client.is_empty() {
            let sessions = around.no_client.iter().map(|&index| &trace.sessions[index]);
            let of = |s: &Session| {
                let by = if s.account.is_empty() {
                    "an account that is not recorded".to_owned()
                } else {
                    shown(&s.account)
                };
                (clock(s.start), by)
            };
            let when = sessions.clone().map(|s| {
                let (time, by) = of(s);
                format!("{time} by {by}")
            });
            let text = format!(
                "{} on {lead} came from another computer that the records do not name, or came \
                 through a tunnel that ends on {lead}: {}",
                count(around.no_client.len(), "session"),
                few(&when.collect::<Vec<_>>(), FEW)
            );
            let items = sessions.clone().map(|s| {
                let (time, by) = of(s);
                let methods: Vec<&str> = s.methods.iter().map(|m| m.as_str()).collect();
                format!("{time} {by}, {}: {}", methods.join(" and "), s.id)
            });
            let items = items.collect();
            let one = match &around.no_client[..] {
                [only] => Some(&trace.sessions[*only]),
                _ => None,
            };
            let first = sessions.filter_map(|s| s.sources.first().cloned());
            let sources = first.collect();
            let gap = self.add("no_client_recorded", lead, text);
            gap.count = Some(around.no_client.len() as u64);
            gap.items = items;
            gap.sources = sources;
            if let Some(s) = one {
                gap.time = Some(s.start);
                gap.account = s.account.clone();
            }
        }
        self.hyper_v_hosts();
        self.computers_from(&around.computers, dir);
        self.named_like(&around.named_like, dir);
        let ambiguous = trace.sessions.iter();
        let ambiguous = ambiguous.filter(|s| !s.ambiguous_with.is_empty());
        let ids: Vec<String> = ambiguous.map(|s| s.id.clone()).collect();
        if !ids.is_empty() {
            let text = format!(
                "{} on {lead} can be the same login as another one listed: which one it is \
                 could not be told, so both are counted",
                count(ids.len(), "session")
            );
            let gap = self.add("ambiguous_client", lead, text);
            gap.count = Some(ids.len() as u64);
            gap.items = ids;
        }
    }

    /// Computer accounts from an address of nobody known. Most are at home
    /// there; one that is not is a stolen secret, or a relayed logon.
    fn computers_from(&mut self, sessions: &[usize], dir: &Directory) {
        let items = self.accounts_from(sessions, dir);
        if items.is_empty() {
            return;
        }
        let (of, from, they) = match sessions.len() {
            1 => ("a computer account", "an address", "It counts"),
            _ => ("computer accounts", "addresses", "They count"),
        };
        let text = format!(
            "{} of {of} on {} came from {from} that no single host is known to have had then, or \
             that only tickets give to another name. {they} as routine, but if one is not that \
             computer's address, somebody used its secret or relayed its logon: {}",
            count(sessions.len(), "logon"),
            self.trace.lead,
            few(&items, FEW)
        );
        self.add_accounts("computer_account_from", text, items, sessions);
    }

    /// Accounts that end in `$`, where nothing but logons and tickets shows a
    /// computer of the name, as with most workstations that were not collected.
    fn named_like(&mut self, sessions: &[usize], dir: &Directory) {
        let items = self.accounts_from(sessions, dir);
        if items.is_empty() {
            return;
        }
        let counts = if sessions.len() == 1 {
            "counts"
        } else {
            "count"
        };
        let accounts: BTreeSet<String> = sessions
            .iter()
            .map(|&index| self.trace.sessions[index].account.to_lowercase())
            .collect();
        let of = match accounts.len() {
            1 => "an account",
            _ => "accounts",
        };
        let text = format!(
            "{} on {} {counts} as routine, of {of} named like a computer's: a managed service \
             account, a cluster name, or a computer known by its tickets alone. If it is a \
             computer, and the address is not its own, somebody used its secret or relayed its \
             logon: {}",
            count(sessions.len(), "logon"),
            self.trace.lead,
            few(&items, FEW)
        );
        self.add_accounts("account_like_computer", text, items, sessions);
    }

    fn add_accounts(
        &mut self,
        kind: &'static str,
        text: String,
        items: Vec<String>,
        sessions: &[usize],
    ) {
        let trace = self.trace;
        let first = sessions
            .iter()
            .filter_map(|&index| trace.sessions[index].sources.first());
        let sources = first.take(FILES).cloned().collect();
        let gap = self.add(kind, &trace.lead, text);
        gap.count = Some(sessions.len() as u64);
        gap.items = items;
        gap.sources = sources;
    }

    /// Each account and address of the sessions, with who had the address, the
    /// number of logons and what they used. First those that came from an address
    /// of others, and whose own tickets all came from elsewhere.
    fn accounts_from(&self, sessions: &[usize], dir: &Directory) -> Vec<String> {
        #[derive(Default)]
        struct From<'a> {
            count: usize,
            names: BTreeSet<&'a str>,
            did: BTreeSet<String>,
            uses_drives: bool,
            ids: Vec<&'a str>,
            holders: Holders,
        }
        let trace = self.trace;
        let lead = &trace.lead;
        let mut did: HashMap<&str, Vec<&Action>> = HashMap::new();
        for a in &trace.actions {
            if let Some(session) = &a.session {
                did.entry(session).or_default().push(a);
            }
        }
        let mut all: BTreeMap<(String, Option<IpAddr>), From> = BTreeMap::new();
        for s in sessions.iter().map(|&index| &trace.sessions[index]) {
            let from = all
                .entry((s.account.to_lowercase(), s.from_ip))
                .or_default();
            from.count += 1;
            from.names.insert(&s.from_name);
            from.ids.push(&s.id);
            from.holders.add(s, dir);
            for a in did.get(&*s.id).into_iter().flatten() {
                from.uses_drives |= a.kind == ActionKind::Share && is_drive(&a.name);
                from.did.insert(match a.kind {
                    ActionKind::Share => {
                        let share = a.name.rsplit('\\').next().unwrap_or(&a.name);
                        let file = if a.first_file.is_empty() { "" } else { ": " };
                        shown(&format!("{share}{file}{}", a.first_file))
                    }
                    _ => shown(&a.summary),
                });
            }
        }
        let of_trace = |from: &From| {
            let id = from.ids.first()?;
            trace.sessions.iter().find(|s| s.id == *id)
        };
        let mut rows: Vec<_> = all
            .values()
            .filter_map(|from| {
                let s = of_trace(from)?;
                let (_, user) = split_account(&s.account);
                let name = user.trim_end_matches('$');
                let is_own = crate::host::short(lead).eq_ignore_ascii_case(name);
                // The client can give any name, but one that relays gives its own.
                let other: Vec<&str> = from
                    .names
                    .iter()
                    .copied()
                    .filter(|other| {
                        !other.is_empty() && !crate::host::short(other).eq_ignore_ascii_case(name)
                    })
                    .collect();
                let ip = s.from_ip?;
                let mut text = format!(
                    "{} from {ip}{} ({}",
                    shown(&s.account),
                    had_by(&from.holders),
                    count(from.count, "logon")
                );
                if !other.is_empty() {
                    text += &format!(
                        ", from a client that calls itself {}",
                        shown(&few(&other, 2))
                    );
                }
                if !from.did.is_empty() {
                    let did: Vec<&String> = from.did.iter().collect();
                    text += &format!("; used {}", few(&did, 3));
                }
                let key = (
                    !from.holders.is_away(ip),
                    !is_own,
                    !from.uses_drives,
                    other.is_empty(),
                    from.count,
                );
                Some((key, text + ")"))
            })
            .collect();
        rows.sort();
        rows.into_iter().map(|(_, text)| text).collect()
    }

    /// The hosts that had the address that is the lead. What came from it then
    /// is theirs, and not in this report.
    fn held_by(&mut self, held: &[(String, DateTime<Utc>, DateTime<Utc>)]) {
        let lead = &self.trace.lead;
        let window = self.trace.window;
        let mut held: Vec<_> = held.iter().collect();
        held.sort_by_key(|(_, first, last)| !window.overlaps(*first, *last));
        let items = held.iter().map(|(name, first, last)| {
            format!("{name} from {} to {}", clock(*first), clock(*last))
        });
        let items: Vec<String> = items.collect();
        let mut names: Vec<&str> = Vec::new();
        for (name, ..) in &held {
            if !names.contains(&&**name) {
                names.push(name);
            }
        }
        if names.is_empty() {
            return;
        }
        let typed = typed(&names);
        let hint = if typed.is_empty() {
            String::new()
        } else {
            format!(", so trace {} by name", few(&typed, FEW))
        };
        let text = format!(
            "{lead} was the address of {}: what came from it then is not in this report{hint}. At \
             all other times it had no single known host",
            few(&items, FEW)
        );
        let gap = self.add("address_held_by", lead, text);
        gap.count = Some(items.len() as u64);
        gap.items = items;
        gap.basis = "by its registry, or by the tickets its computer account asked for from \
                     there, up to 24 hours before and after them"
            .to_owned();
    }

    /// What was found and is not among the rows.
    fn left(&mut self, left: &Left) {
        let trace = self.trace;
        let lead = &trace.lead;
        if let Some(why) = &left.other_name {
            self.add("other_name_asked", lead, why.clone());
        }
        if let Some(address) = &left.address {
            self.held_by(&address.held);
            let (what, when) = if address.held.is_empty() {
                ("is an address that no name is known for", "")
            } else {
                (
                    "is an address that had no single known host at times",
                    " at those times",
                )
            };
            let mut text = format!(
                "{lead} {what}, and can be many machines (a gateway, VPN or NAT): {}, {} and \
                 {}{} came from it on collected hosts{when}",
                count(address.sessions, "session"),
                count(address.failed, "failed logon"),
                count(address.tickets, "ticket"),
                self.when()
            );
            if !address.holders.is_empty() {
                let holders = address.holders.join(" and ");
                text += &format!(". At other times {holders} had it, or can have had it");
            }
            let gap = self.add("address_lead", lead, text);
            gap.count = Some((address.sessions + address.failed + address.tickets) as u64);
            gap.items = address.holders.clone();
        }
        let over_all = self.over_all();
        let unplaced: usize = left.unplaced.values().sum();
        if unplaced > 0 {
            let items = left.unplaced.iter();
            let items: Vec<String> = items.map(|(id, n)| format!("event {id} ({n})")).collect();
            let text = format!(
                "{} on {lead} with no process in the logs to name, and so no actions \
                 here{over_all}: {}",
                count(unplaced, "WMI record"),
                items.join(", ")
            );
            let gap = self.add("unplaced_records", lead, text);
            gap.count = Some(unplaced as u64);
            gap.items = items;
        }
        if left.prefetch_covered > 0 {
            let number = left.prefetch_covered;
            let text = format!(
                "{} in Prefetch on {lead} not listed, as a process record of the same program lies \
                 near each{over_all}",
                count(number, "run time")
            );
            self.add("prefetch_covered", lead, text).count = Some(number as u64);
        }
        let of_all = if trace.user.is_some() {
            ", of all accounts,"
        } else {
            ""
        };
        for (host, sessions, actions) in &left.others {
            if sessions + actions == 0 {
                continue;
            }
            let typed = typed(&[host]).pop();
            let hint = typed.map(|name| format!(": trace {name} to see them"));
            let text = format!(
                "{} and {} on {host}{}{of_all} are not in this report, which is on {lead}{}",
                count(*sessions, "session"),
                count(*actions, "action"),
                self.when(),
                hint.unwrap_or_default()
            );
            let gap = self.add("other_hosts", host, text);
            gap.count = Some((sessions + actions) as u64);
        }
        if let Some(user) = &trace.user {
            let of = &left.by_user;
            let (sessions, actions, edges) = (of.sessions, of.actions, of.edges);
            let unknown: usize = of.unknown_sids.values().sum();
            let mut notes = String::new();
            if of.nameless > 0 {
                notes += &format!(
                    ", {} of the actions with no account in the records",
                    of.nameless
                );
            }
            if unknown > 0 {
                notes += &format!(
                    ", {unknown} of the actions with only a SID that no record names: they can be \
                     of {}",
                    shown(user)
                );
            }
            if !of.others.is_empty() {
                notes += &format!(
                    ". Can be the same account: {}; what names it is reported, and what gives \
                     only the SID is left out",
                    few(&of.others, FEW)
                );
            }
            let sids = of.unknown_sids.iter();
            let sids = sids.map(|(sid, n)| format!("{sid} ({n})"));
            let sids = sids.chain(of.others.iter().cloned()).collect();
            let none = trace.sessions.is_empty() && trace.actions.is_empty();
            let found = if none && trace.edges.is_empty() {
                "nothing found of it; "
            } else {
                ""
            };
            let text = format!(
                "only the account {} is reported: {found}{}, {} and {} of others left out{notes}",
                shown(user),
                count(sessions, "session"),
                count(actions, "action"),
                count(edges, "connection")
            );
            let gap = self.add("user_only", lead, text);
            gap.count = Some((sessions + actions + edges) as u64);
            gap.items = sids;
        }
    }
}

/// Who had the address that an account came from, as far as it is known.
fn had_by(holders: &Holders) -> String {
    let names = |names: &BTreeSet<String>| {
        let names: Vec<&String> = names.iter().collect();
        shown(&few(&names, 3))
    };
    let mut text = String::new();
    if !holders.hives.is_empty() {
        text += &format!(", the address of {}", names(&holders.hives));
    }
    if !holders.tickets.is_empty() {
        let own = if holders.is_own { "it and to " } else { "" };
        text += &format!(", which tickets give to {own}{}", names(&holders.tickets));
    }
    if !holders.is_own && !holders.own.is_empty() {
        let own: Vec<String> = holders.own.iter().map(IpAddr::to_string).collect();
        text += &format!("; its own tickets came from {}", few(&own, 3));
    }
    text
}

fn file_of(host: &Host, c: &Coverage) -> SourceRef {
    let is_log = ![PREFETCH, SYSTEM_HIVE, FOLDERS, LEFT].contains(&&*c.channel);
    SourceRef {
        host: host.name.clone(),
        file: c.file.display().to_string(),
        channel: is_log.then(|| c.channel.clone()),
        event_id: None,
        record_id: None,
        time: None,
    }
}

/// A channel without what most have in common.
fn short(channel: &str) -> &str {
    let name = channel.strip_prefix("Microsoft-Windows-");
    let name = name.unwrap_or(channel);
    name.strip_suffix("/Operational").unwrap_or(name)
}
