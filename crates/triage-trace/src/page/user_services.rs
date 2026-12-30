//! The services that Windows installs for each user who signs in: a set of a dozen
//! or more within moments, with one ending to all their names.
//!
//! A service of such a name is no proof, as anybody can give one that. So all
//! of these have to hold, and one that breaks a rule is shown as any other:
//!
//! - its name and its whole command are those that Windows has for it;
//! - the system installed it, and no logon of somebody;
//! - at least [`SET`] different ones have the same ending and are of one minute,
//!   and none of them is there twice.
//!
//! What the record of a service does not have is the file that `svchost.exe`
//! loads for it.

use super::known::whole_service_of_a_user;
use super::logons::Done;
use super::order::NAMES;
use super::text::{list, number};
use crate::{Action, ActionKind, LogonId};
use chrono::TimeDelta;
use std::collections::{HashMap, HashSet};

/// The fewest that are a set. Server 2022 installs 14, and Windows 11 24.
const SET: usize = 8;
const AT_ONCE: TimeDelta = TimeDelta::seconds(60);

/// The `id` of each of them.
pub(super) fn find(actions: &[Action]) -> HashSet<&str> {
    let mut sets: HashMap<(u32, String), Vec<(usize, &Action)>> = HashMap::new();
    for a in actions.iter().filter(|a| a.kind == ActionKind::Service) {
        let is_of_system = a.logon.is_none_or(|logon| logon == LogonId::SYSTEM);
        let known = whole_service_of_a_user(&a.name, &a.image, &a.command_line);
        if let Some((service, ending)) = known.filter(|_| is_of_system) {
            sets.entry((a.boot, ending)).or_default().push((service, a));
        }
    }
    let is_set = |set: &&Vec<(usize, &Action)>| {
        let different: HashSet<usize> = set.iter().map(|(service, _)| *service).collect();
        let times = || set.iter().map(|(_, a)| a.time);
        let is_at_once = times()
            .min()
            .zip(times().max())
            .is_some_and(|(first, last)| last.signed_duration_since(first) <= AT_ONCE);
        different.len() >= SET && different.len() == set.len() && is_at_once
    };
    let sets = sets.values().filter(is_set);
    sets.flatten().map(|(_, a)| &*a.id).collect()
}

/// What is said of them, "" for none.
pub(super) fn text<'a>(done: impl Iterator<Item = &'a Done<'a>>) -> String {
    let mut sets: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    let mut all: Vec<&Action> = done.map(|done| done.action).collect();
    all.sort_by_key(|a| a.time);
    for a in &all {
        let ending = a.name.rsplit_once('_').map_or("", |(_, ending)| ending);
        if seen.insert((a.boot, ending.to_lowercase())) {
            sets.push(format!("_{ending}"));
        }
    }
    if sets.is_empty() {
        return String::new();
    }
    format!(
        "{} that Windows installs for each user who signs in, by their names and commands ({}, with \
         names that end in {})",
        number(all.len(), "service"),
        number(sets.len(), "set"),
        list(sets.into_iter(), NAMES)
    )
}
