//! The sessions that logons on the host itself were made in, as with `runas`.
//! Who used such a logon was where the user of that session was.

use super::taken::{after, after_lost, last_of, Taken};
use super::who::{by_time, name, place, Made};
use crate::{Alike, Group, Link, Session, Trace};
use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// How many sessions are looked at, one made in the other. Records can name
/// each other in a circle.
const DEPTH: usize = 4;

/// The sessions of a trace, and which of them others were made in.
pub(super) struct Makers<'a> {
    trace: &'a Trace,
    by_id: HashMap<&'a str, usize>,
    /// The line that each session is on.
    lines: HashMap<usize, &'a Alike>,
}

impl<'a> Makers<'a> {
    pub fn of(trace: &'a Trace, lines: &'a [Alike]) -> Makers<'a> {
        let sessions = trace.sessions.iter().enumerate();
        let mut on = HashMap::new();
        for line in lines {
            let groups = line.groups.iter().filter_map(|&at| trace.groups.get(at));
            on.extend(groups.filter_map(|group| Some((group.session?, line))));
        }
        Makers {
            trace,
            by_id: sessions.map(|(at, s)| (&*s.id, at)).collect(),
            lines: on,
        }
    }

    /// The session that one was made in, when the trace has it.
    fn maker(&self, s: &Session) -> Option<(usize, &'a Session, &'a Alike)> {
        let at = *self.by_id.get(s.made_in.as_deref()?)?;
        let maker = self.trace.sessions.get(at)?;
        (!s.is_remote()).then_some((at, maker, *self.lines.get(&at)?))
    }

    /// How a logon on the host was made. `is_taken` is whether the desktop that
    /// it was made in, or its own, has gone over to another source.
    pub fn made(&self, s: &Session, is_taken: bool) -> Made {
        self.made_within(s, is_taken, DEPTH)
    }

    fn made_within(&self, s: &Session, is_taken: bool, depth: usize) -> Made {
        if s.at_screen {
            return Made::AtScreen;
        }
        if s.is_unsourced_desktop() {
            return Made::Desktop;
        }
        let maker = self.maker(s).filter(|_| depth > 0);
        let Some((_, maker, line)) = maker else {
            return Made::NotKnown;
        };
        let made = self.made_within(maker, is_taken, depth - 1);
        let types = maker.logon_type.into_iter().collect();
        let place = place(line, &types, &[made].into(), is_taken).text;
        let mut text = name(&maker.account) + &place + &by_time(maker);
        if maker
            .key_by
            .as_ref()
            .is_some_and(|by| by.link == Link::TimeOnly)
        {
            text += " (its logon ID by time only)";
        }
        Made::In(text)
    }

    /// How a session is known to have gone over to another source by `then`,
    /// "" for not.
    pub fn taken_by(&self, s: &Session, then: DateTime<Utc>) -> String {
        let at = self.by_id.get(&*s.id).copied();
        let known = at.and_then(|at| {
            let (s, line) = (self.trace.sessions.get(at)?, *self.lines.get(&at)?);
            Some(self.taken(at, s, line))
        });
        let taken = known.unwrap_or_default();
        last_of(&taken[..taken.partition_point(|taken| taken.since <= then)])
    }

    /// Each time that the desktop of a session of `line` went over to another
    /// source: that of the first of those that it was made in.
    pub fn taken(&self, at: usize, s: &'a Session, line: &'a Alike) -> Vec<Taken> {
        let mut first = (at, s, line);
        for _ in 0..DEPTH {
            let Some(maker) = self.maker(first.1) else {
                break;
            };
            first = maker;
        }
        let mut taken = after(self.trace, first.1, &first.2.source);
        let end = s.logoff().filter(|_| s.end_certain);
        taken.retain(|taken| end.is_none_or(|end| taken.since <= end));
        taken
    }

    /// The same of a logon whose start is not in the logs.
    pub fn taken_of_lost(&self, group: &Group) -> Vec<Taken> {
        let actions = group.actions.iter().map(|&at| self.trace.actions.get(at));
        let first = actions.flatten().next();
        let boots = self.trace.boots.as_ref();
        let known = group.logon.zip(first).zip(boots);
        known.map_or(Vec::new(), |((logon, first), boots)| {
            let boot = boots.at(first.time).index;
            after_lost(self.trace, boot, logon)
        })
    }
}
