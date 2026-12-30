//! The runs in Prefetch that no process record shows. How much the logs say of
//! the time does not count: by default Windows writes a 4688 only while it
//! starts, so a log with many records can still show none of what ran.

use super::text::{file_name, one_line, SUMMARY};
use super::{Action, ActionKind, Draft, Kinds};
use crate::starts::{images, nearest};
use crate::{Host, Link, PrefetchRun, SourceRef};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{HashMap, HashSet};
use triage_core::timestamp::dt_to_iso8601;

/// How far a run's time can be from the record of its process. Both are when
/// it started: of 384 runs in a capture with full auditing, 383 are within
/// 0.16 s of a record of their program, and the other's next is 2.5 s away.
const APART: TimeDelta = TimeDelta::seconds(1);
/// How much of a program's name Prefetch keeps, in UTF-16 units.
const KEPT: usize = 29;

/// Adds an action for each run that no process record shows, and returns how
/// many others there are. A process shows one run, the nearest.
pub(super) fn runs(host: &Host, kinds: &Kinds, drafts: &mut Vec<Draft>) -> usize {
    // The times of the records of each process, by its name.
    let mut by_name: HashMap<String, Vec<(DateTime<Utc>, usize)>> = HashMap::new();
    let mut nameless = Vec::new();
    for (index, (image, times)) in images(&kinds.kernel, &kinds.sysmon).into_iter().enumerate() {
        let times = times.into_iter().map(|time| (time, index));
        match name_of(image) {
            Some(name) => by_name.entry(name).or_default().extend(times),
            None => nameless.extend(times),
        }
    }
    for times in by_name.values_mut().chain([&mut nameless]) {
        times.sort_unstable();
    }

    let mut pairs = Vec::new();
    for (n, run) in host.prefetch.iter().enumerate() {
        let same = by_name.get(&run.exe.to_lowercase());
        let same = same.map_or(&[][..], Vec::as_slice);
        for (apart, &(_, process)) in nearest(same, run.time, APART, |&(time, _)| time) {
            pairs.push((apart, n, process));
        }
    }
    pairs.sort_unstable();
    let mut covered = vec![false; host.prefetch.len()];
    let mut used = HashSet::new();
    for (_, n, process) in pairs {
        if !covered[n] && used.insert(process) {
            covered[n] = true;
        }
    }

    for (run, _) in host.prefetch.iter().zip(&covered).filter(|(_, &is)| !is) {
        let mut draft = draft(host, run);
        if !nearest(&nameless, run.time, APART, |&(time, _)| time).is_empty() {
            draft.action.basis += ", but one near it names no program";
        }
        drafts.push(draft);
    }
    covered.into_iter().filter(|&is| is).count()
}

/// The name that Prefetch gives a program. `None` when the path has none.
/// Sysmon writes `<unknown process>` for one that it could not read.
fn name_of(image: &str) -> Option<String> {
    let name = file_name(image);
    if name.is_empty() || name.starts_with('<') {
        return None;
    }
    // Lower case comes last, as it can change the length.
    let units: Vec<u16> = name.encode_utf16().take(KEPT).collect();
    Some(String::from_utf16_lossy(&units).to_lowercase())
}

fn draft(host: &Host, run: &PrefetchRun) -> Draft {
    let file = run.file.display().to_string();
    let time = dt_to_iso8601(run.time);
    Draft {
        action: Action {
            id: format!("{}/Prefetch/{}/{time}", host.name, file_name(&file)),
            host: host.name.clone(),
            time: run.time,
            kind: ActionKind::PrefetchRun,
            summary: one_line(&format!("ran: {}", run.exe), SUMMARY),
            name: run.exe.clone(),
            run_as: String::new(),
            first_file: String::new(),
            first_written: String::new(),
            written: 0,
            boot: 0,
            account: String::new(),
            image: run.exe.clone(),
            parent_image: String::new(),
            client_image: String::new(),
            command_line: String::new(),
            pid: None,
            parent: None,
            session: None,
            followed: false,
            logon: None,
            from_ip: None,
            account_sid: String::new(),
            link: Link::TimeOnly,
            basis: "Prefetch does not record who ran it, and no process record of this program \
                    lies near this time"
                .to_owned(),
            recovered: false,
            collector: false,
            routine: None,
            origin: None,
            sources: vec![SourceRef {
                host: host.name.clone(),
                file,
                channel: None,
                event_id: None,
                record_id: None,
                time: None,
            }],
        },
        owner: None,
        user: String::new(),
        method: None,
        shows: false,
        doubt: false,
    }
}
