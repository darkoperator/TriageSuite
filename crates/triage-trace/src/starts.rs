//! The records of process starts: 4688 of the Security log, and Sysmon 1.

use crate::action::text::same_path;
use crate::session::{account, clean, guid, logon_id};
use crate::{Host, LogonId, RawEvent};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::HashMap;

pub const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";

/// How far apart the 4688 and the Sysmon 1 of one process can be.
pub const PAIR: TimeDelta = TimeDelta::seconds(2);
/// In a burst, records are compared only this far.
const COMPARED: usize = 8;

/// What a 4688 or a Sysmon 1 says.
pub struct Record<'a> {
    pub e: &'a RawEvent,
    pub pid: Option<u32>,
    pub parent_pid: Option<u32>,
    pub image: &'a str,
    pub parent_image: &'a str,
    pub command_line: &'a str,
    pub parent_line: &'a str,
    pub logon: Option<LogonId>,
    /// The logon of the process that made it, which a 4688 gives.
    pub creator: Option<LogonId>,
    pub account: String,
    pub sid: &'a str,
    pub guid: Option<String>,
    pub parent_guid: Option<String>,
    /// Whether it says that no more than the ID of its parent is known, which
    /// another process can have had, too.
    pub orphan: bool,
}

/// A process ID, which 4688 writes in hex and Sysmon in decimal.
pub fn process_id(text: &str) -> Option<u32> {
    let text = clean(text);
    match LogonId::parse(text) {
        Some(LogonId(id)) => u32::try_from(id).ok(),
        None => text.parse().ok(),
    }
}

/// The path of a program in a record, as it is: a blank at its end is a part of
/// its name.
fn image<'a>(e: &'a RawEvent, name: &str) -> &'a str {
    let path = e.fields.get(name);
    if clean(path).is_empty() {
        ""
    } else {
        path
    }
}

impl<'a> Record<'a> {
    pub fn kernel(e: &'a RawEvent) -> Record<'a> {
        let get = |name| clean(e.fields.get(name));
        // The process runs in the target logon when there is one.
        let target = logon_id(e, "TargetLogonId");
        let (domain, user, sid) = if target.is_some() && !get("TargetUserName").is_empty() {
            ("TargetDomainName", "TargetUserName", "TargetUserSid")
        } else if target.is_none() {
            ("SubjectDomainName", "SubjectUserName", "SubjectUserSid")
        } else {
            ("", "", "")
        };
        Record {
            e,
            pid: process_id(get("NewProcessId")),
            parent_pid: process_id(get("ProcessId")),
            image: image(e, "NewProcessName"),
            parent_image: image(e, "ParentProcessName"),
            command_line: get("CommandLine"),
            parent_line: "",
            logon: target.or_else(|| logon_id(e, "SubjectLogonId")),
            creator: logon_id(e, "SubjectLogonId"),
            account: account(get(domain), get(user)),
            sid: Some(get(sid)).filter(|&sid| sid != "S-1-0-0").unwrap_or(""),
            guid: None,
            parent_guid: None,
            orphan: false,
        }
    }

    pub fn sysmon(e: &'a RawEvent) -> Record<'a> {
        let get = |name| clean(e.fields.get(name));
        let parent_guid = guid(get("ParentProcessGuid"));
        Record {
            e,
            pid: process_id(get("ProcessId")),
            parent_pid: process_id(get("ParentProcessId")),
            image: image(e, "Image"),
            parent_image: image(e, "ParentImage"),
            command_line: get("CommandLine"),
            parent_line: get("ParentCommandLine"),
            logon: logon_id(e, "LogonId"),
            creator: None,
            account: get("User").to_owned(),
            sid: "",
            guid: guid(get("ProcessGuid")),
            orphan: parent_guid.is_none() && get("ParentImage").is_empty(),
            parent_guid,
        }
    }

    /// Whether both can be about one process. The captures never had two
    /// records of one process that differ in any of these.
    fn agrees(&self, other: &Record) -> bool {
        fn may_be<T: PartialEq>(a: Option<T>, b: Option<T>) -> bool {
            a.is_none() || b.is_none() || a == b
        }
        may_be(self.logon, other.logon)
            && may_be(self.parent_pid, other.parent_pid)
            && may_be_path(self.image, other.image)
    }

    /// Adds what Sysmon's record of the same process says. The kernel's own
    /// is right about the account.
    fn merge(&mut self, sysmon: Record<'a>) {
        let longer = |a: &'a str, b: &'a str| if b.len() > a.len() { b } else { a };
        // The 4688 can name a parent that Sysmon did not see.
        self.orphan = sysmon.orphan && self.parent_image.is_empty();
        self.command_line = longer(self.command_line, sysmon.command_line);
        self.parent_image = longer(self.parent_image, sysmon.parent_image);
        self.image = longer(self.image, sysmon.image);
        self.parent_line = sysmon.parent_line;
        self.logon = self.logon.or(sysmon.logon);
        self.parent_pid = self.parent_pid.or(sysmon.parent_pid);
        self.guid = sysmon.guid;
        self.parent_guid = sysmon.parent_guid;
        if self.account.is_empty() {
            self.account = sysmon.account;
        }
    }
}

/// The second that a process started in, which Sysmon keeps in its GUID.
pub fn start_of(guid: &str) -> Option<i64> {
    let mut parts = guid.trim_matches(['{', '}']).split('-').skip(1);
    let (low, high) = (parts.next()?, parts.next()?);
    i64::from_str_radix(&format!("{high}{low}"), 16).ok()
}

/// Two images, unless both are given and differ.
pub fn may_be_path(a: &str, b: &str) -> bool {
    a.is_empty() || b.is_empty() || same_path(a, b)
}

/// Joins each Sysmon record to the 4688 of the same process, the nearest
/// first, and returns all processes in the order they started.
pub fn pair<'a>(
    mut kernel: Vec<Record<'a>>,
    sysmon: Vec<Record<'a>>,
) -> Vec<(Record<'a>, Option<&'a RawEvent>)> {
    let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
    for (index, record) in kernel.iter().enumerate() {
        if let Some(pid) = record.pid {
            by_pid.entry(pid).or_default().push(index);
        }
    }
    let mut pairs = Vec::new();
    for (index, record) in sysmon.iter().enumerate() {
        let same = record.pid.and_then(|pid| by_pid.get(&pid));
        let same = same.map_or(&[][..], Vec::as_slice);
        for (apart, &k) in nearest(same, record.e.time, PAIR, |&k| kernel[k].e.time) {
            if kernel[k].agrees(record) {
                pairs.push((apart, k, index));
            }
        }
    }
    pairs.sort_unstable();
    let mut also = vec![None; kernel.len()];
    let mut sysmon: Vec<_> = sysmon.into_iter().map(Some).collect();
    for (_, k, index) in pairs {
        if also[k].is_none() {
            if let Some(record) = sysmon[index].take() {
                also[k] = Some(record.e);
                kernel[k].merge(record);
            }
        }
    }
    let alone = sysmon.into_iter().flatten().map(|record| (record, None));
    let mut all: Vec<_> = kernel.into_iter().zip(also).chain(alone).collect();
    all.sort_by_key(|(record, also)| {
        let time = also.map_or(record.e.time, |also| also.time.min(record.e.time));
        (time, record.e.record_id)
    });
    all
}

/// The start of a process, for what else rests on process IDs.
pub struct Start<'a> {
    pub time: DateTime<Utc>,
    pub pid: Option<u32>,
    pub parent_pid: Option<u32>,
    pub image: &'a str,
    pub parent_image: &'a str,
    pub command_line: &'a str,
    pub logon: Option<LogonId>,
    pub account: String,
    pub guid: Option<String>,
    pub parent_guid: Option<String>,
    /// As in [`Record`].
    pub orphan: bool,
    /// The 4688, the Sysmon 1, or both.
    pub records: Vec<&'a RawEvent>,
}

impl Start<'_> {
    /// The second that its parent started in, when its record says so.
    pub fn parent_started(&self) -> Option<i64> {
        start_of(self.parent_guid.as_ref()?)
    }

    /// Whether nothing that Sysmon says of its parent denies that it is this.
    pub fn may_have_started(&self, child: &Start) -> bool {
        if self.guid.is_some() && child.parent_guid.is_some() {
            return self.guid == child.parent_guid;
        }
        let apart = child
            .parent_started()
            .map(|start| (self.time.timestamp() - start).abs());
        // Its second is cut off, and both logs give a start at once.
        apart.is_none_or(|apart| apart <= 1)
    }
}

/// The processes on record whose ID, or whose parent's, is `wanted`, in the
/// order they started.
pub fn starts(host: &Host, wanted: impl Fn(u32) -> bool) -> Vec<Start<'_>> {
    let mut kernel = Vec::new();
    let mut sysmon = Vec::new();
    for e in &host.events {
        let on = |channel: &str| e.channel.eq_ignore_ascii_case(channel);
        let (names, is_kernel) = match e.event_id {
            4688 if on("Security") => (["NewProcessId", "ProcessId"], true),
            1 if on(SYSMON) => (["ProcessId", "ParentProcessId"], false),
            _ => continue,
        };
        let ids = names.map(|name| process_id(e.fields.get(name)));
        if !ids.into_iter().flatten().any(&wanted) {
            continue;
        }
        if is_kernel {
            kernel.push(Record::kernel(e));
        } else {
            sysmon.push(Record::sysmon(e));
        }
    }
    let mut found = Vec::new();
    for (record, also) in pair(kernel, sysmon) {
        let time = also.map_or(record.e.time, |also| also.time.min(record.e.time));
        found.push(Start {
            time,
            pid: record.pid,
            parent_pid: record.parent_pid,
            image: record.image,
            parent_image: record.parent_image,
            command_line: record.command_line,
            logon: record.logon,
            account: record.account,
            guid: record.guid,
            parent_guid: record.parent_guid,
            orphan: record.orphan,
            records: [record.e].into_iter().chain(also).collect(),
        });
    }
    found
}

/// The image of each process on record, and the times of its records.
pub fn images<'a>(
    kernel: &[&'a RawEvent],
    sysmon: &[&'a RawEvent],
) -> Vec<(&'a str, Vec<DateTime<Utc>>)> {
    let kernel = kernel.iter().map(|e| Record::kernel(e)).collect();
    let sysmon = sysmon.iter().map(|e| Record::sysmon(e)).collect();
    let of = |(record, also): (Record<'a>, Option<&RawEvent>)| {
        let times = [record.e].into_iter().chain(also).map(|e| e.time);
        (record.image, times.collect())
    };
    pair(kernel, sysmon).into_iter().map(of).collect()
}

/// Up to [`COMPARED`] of `sorted` on each side of `at`, no further than
/// `reach`, with how far each is.
pub fn nearest<T>(
    sorted: &[T],
    at: DateTime<Utc>,
    reach: TimeDelta,
    time: impl Fn(&T) -> DateTime<Utc>,
) -> Vec<(TimeDelta, &T)> {
    let middle = sorted.partition_point(|item| time(item) < at);
    let apart = |item| (time(item).signed_duration_since(at).abs(), item);
    let near = |found: &(TimeDelta, &T)| found.0 <= reach;
    let before = sorted[..middle].iter().rev().map(apart).take_while(near);
    let after = sorted[middle..].iter().map(apart).take_while(near);
    before.take(COMPARED).chain(after.take(COMPARED)).collect()
}
