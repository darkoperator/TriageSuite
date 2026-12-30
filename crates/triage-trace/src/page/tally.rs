//! Counts that are never added up: a reconnection is no logon.

use super::text::number;
use crate::{Action, ActionKind, Alike, Edge, EdgeState, Partial};
use std::collections::BTreeMap;
use std::fmt;
use std::ops::AddAssign;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Tally {
    pub logons: usize,
    pub reconnections: usize,
    pub failed: usize,
    /// Ends of sessions whose beginning no record shows.
    pub ends: usize,
    /// Connections by Remote Desktop with no desktop after them.
    pub asked: usize,
    pub actions: BTreeMap<ActionKind, usize>,
    pub connections: usize,
    /// Tickets, which are not known to have been used.
    pub tickets: usize,
}

impl Tally {
    /// The logons of a line, whether the logs hold their start or not.
    pub fn of_logons(line: &Alike) -> Tally {
        let mut tally = Tally::default();
        match (line.unplaced, line.failed, line.reconnect) {
            (true, ..) => {}
            _ if line.partial == Some(Partial::End) => tally.ends = line.count,
            _ if line.partial == Some(Partial::Connection) => tally.asked = line.count,
            (_, true, _) => tally.failed = line.count,
            (_, _, true) => tally.reconnections = line.count.saturating_sub(line.halves),
            _ => tally.logons = line.count.saturating_sub(line.halves),
        }
        tally
    }

    pub fn of_actions<'a>(actions: impl IntoIterator<Item = &'a Action>) -> Tally {
        let mut tally = Tally::default();
        for a in actions {
            tally.count(a);
        }
        tally
    }

    pub fn count(&mut self, a: &Action) {
        *self.actions.entry(a.kind).or_default() += 1;
    }

    pub fn connect(&mut self, e: &Edge) {
        match e.state {
            EdgeState::TicketRequested => self.tickets += 1,
            _ => self.connections += e.connections as usize,
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Tally::default()
    }
}

impl AddAssign<&Tally> for Tally {
    fn add_assign(&mut self, other: &Tally) {
        self.logons += other.logons;
        self.reconnections += other.reconnections;
        self.failed += other.failed;
        self.ends += other.ends;
        self.asked += other.asked;
        self.connections += other.connections;
        self.tickets += other.tickets;
        for (kind, count) in &other.actions {
            *self.actions.entry(*kind).or_default() += count;
        }
    }
}

impl fmt::Display for Tally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let logons = [
            (self.logons, "logon"),
            (self.reconnections, "reconnection"),
            (self.failed, "failed logon"),
            (self.ends, "disconnection"),
            (self.asked, "RDP connection"),
        ];
        let actions = self.actions.iter().map(|(kind, count)| {
            let one = match kind {
                ActionKind::Process => "process",
                ActionKind::Service => "service",
                ActionKind::Task => "task",
                ActionKind::Share => "share access",
                ActionKind::Script => "script",
                ActionKind::Wmi => "WMI record",
                ActionKind::PrefetchRun => "Prefetch run",
            };
            (*count, one)
        });
        let edges = [
            (self.connections, "connection"),
            (self.tickets, "ticket request"),
        ];
        let all = logons.into_iter().chain(actions).chain(edges);
        let all = all.filter(|(count, _)| *count > 0);
        let all: Vec<String> = all.map(|(count, one)| number(count, one)).collect();
        if all.is_empty() {
            return f.write_str("nothing");
        }
        f.write_str(&all.join(", "))
    }
}
