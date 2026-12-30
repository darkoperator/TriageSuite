//! The services, tasks and WMI subscriptions that were created, each once.

use super::logons::Done;
use super::order::{Rank, COMMAND};
use super::programs::{mark, shape};
use super::text::{brief, list, number};
use super::updaters::updater_of;
use crate::report::fold::path;
use crate::{Action, ActionKind};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Made<'a> {
    /// The first of them.
    pub action: &'a Action,
    pub rank: Rank,
    count: usize,
    names: BTreeSet<&'a str>,
    commands: BTreeSet<&'a str>,
    is_updater: bool,
    misplaced: Option<&'static str>,
}

/// What was created, in the order of [`super::order`], each name and program
/// once, and the versions of an updater as one.
pub(super) fn created<'a>(done: impl Iterator<Item = &'a Done<'a>>) -> Vec<Made<'a>> {
    let mut found: BTreeMap<(ActionKind, String, String), Made> = BTreeMap::new();
    for done in done.filter(|done| done.rank.created) {
        let (a, rank) = (done.action, done.rank);
        let program = match a.kind {
            ActionKind::Service => shape(&path(&a.image)),
            _ => String::new(),
        };
        let updater = match a.kind {
            ActionKind::Service => updater_of(&a.name, &a.image),
            _ => None,
        };
        let updater = updater.filter(|_| !rank.outside);
        let name = match (&updater, a.kind) {
            (Some(known), _) => format!("*{known}"),
            (None, ActionKind::Wmi) => a.summary.to_lowercase(),
            (None, _) => a.name.to_lowercase(),
        };
        let program = if updater.is_some() {
            String::new()
        } else {
            program
        };
        let made = found.entry((a.kind, name, program)).or_insert(Made {
            action: a,
            rank,
            count: 0,
            names: BTreeSet::new(),
            commands: BTreeSet::new(),
            is_updater: updater.is_some(),
            misplaced: None,
        });
        made.count += 1;
        made.rank = made.rank.and(rank);
        made.misplaced = made.misplaced.or(done.misplaced);
        made.names.insert(&a.name);
        made.commands.insert(&a.command_line);
        if a.time < made.action.time {
            made.action = a;
        }
    }
    let mut found: Vec<Made> = found.into_values().collect();
    found.sort_by_key(|made| (made.rank.key(), made.is_updater, made.action.time));
    found
}

impl Made<'_> {
    /// Whether what it runs is worth a look.
    pub fn is_notable(&self) -> bool {
        self.rank.outside || self.rank.tool
    }

    /// `service` and `a`, with how many it stands for.
    fn parts(&self) -> (&'static str, String) {
        let a = self.action;
        let subscription = a.summary.strip_prefix("WMI subscription: ");
        let (kind, name) = match a.kind {
            ActionKind::Service => ("service", &*a.name),
            ActionKind::Task => ("task", &*a.name),
            _ => ("WMI subscription", subscription.unwrap_or(&a.summary)),
        };
        let name = if name.is_empty() {
            "without a name"
        } else {
            name
        };
        let mut text = brief(name, COMMAND);
        if self.names.len() > 1 {
            text += &format!(
                " (+{} of this updater)",
                number(self.names.len() - 1, "more name")
            );
        } else if self.count > 1 {
            text += &format!(" ({} times)", self.count);
        }
        (kind, text)
    }

    /// With the command, too.
    pub fn text(&self) -> String {
        let a = self.action;
        let (kind, name) = self.parts();
        let command = match a.kind {
            ActionKind::Service => &*a.command_line,
            // `task created: \a: a.exe -x`
            ActionKind::Task => {
                let after = a.summary.split_once(&*a.name).map(|(_, after)| after);
                after.unwrap_or("").trim_start_matches([':', ' '])
            }
            _ => return format!("{kind} {name}"),
        };
        let command = match command {
            "" => "no command recorded".to_owned(),
            command => brief(command, COMMAND),
        };
        let place = mark(self.misplaced);
        let forms = match self.commands.len() {
            0 | 1 => String::new(),
            more => format!(" (the first of {more} commands)"),
        };
        format!("{kind} {name}: {command}{place}{forms}")
    }
}

/// The names alone of the first `most`, each kind said once before its own.
pub(super) fn names<'a, 'b: 'a>(
    made: impl IntoIterator<Item = &'a Made<'b>>,
    most: usize,
) -> String {
    let mut last = "";
    let names = made.into_iter().map(|made| {
        let (kind, name) = made.parts();
        if std::mem::replace(&mut last, kind) == kind {
            name
        } else {
            format!("{kind} {name}")
        }
    });
    list(names, most)
}
