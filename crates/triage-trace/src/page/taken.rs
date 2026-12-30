//! Desktops that were taken up again from somewhere else. What ran after that
//! is of the logon that began it, and maybe of somebody else.

use super::logons::NOT_NAMED;
use super::order::{COMMAND, NAMES};
use super::text::brief;
use crate::report::clock;
use crate::session::{Return, Tie};
use crate::{LogonId, Method, Session, Trace};
use chrono::{DateTime, Utc};
use std::net::IpAddr;

/// From where a desktop was used.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// At the host itself.
    Here,
    /// From another computer, that no record names.
    NotNamed,
    Client(Option<IpAddr>, String),
}

impl Source {
    /// `client` is what the line of a session has of it, "" for nothing.
    fn of(s: &Session, client: &str) -> Source {
        if !s.is_remote() && (s.at_screen || s.reconnect) {
            Source::Here
        } else if client.is_empty() {
            Source::NotNamed
        } else {
            Source::Client(s.from_ip, client.to_owned())
        }
    }

    fn is(&self, other: &Source) -> bool {
        match (self, other) {
            // The name can be known of one of them alone.
            (Source::Client(Some(a), _), Source::Client(Some(b), _)) => a == b,
            (Source::Client(_, a), Source::Client(_, b)) => a.eq_ignore_ascii_case(b),
            _ => self == other,
        }
    }
}

/// From when on a desktop was used from another source than before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Taken {
    /// From when on something can be of that source.
    pub since: DateTime<Utc>,
    /// When it took the desktop up, or left it.
    pub at: DateTime<Utc>,
    /// Whether only the end of it is known.
    pub is_end: bool,
    source: Source,
    /// Whether the address is known by its time alone.
    address_by_time: bool,
    /// What ties it to the desktop of the logon.
    tie: Tie,
    /// Whether the window begins later.
    is_before: bool,
}

/// Each time that the desktop of a logon from `source` went over to another
/// source. A return that no record ties to a desktop can be to any of its user,
/// and is one only where the page would name a place for it.
pub(super) fn after(trace: &Trace, s: &Session, source: &str) -> Vec<Taken> {
    let is_named = may_have_desktop(s) && !(s.is_remote() && source.is_empty());
    let returns = s.returns().into_iter();
    let returns = returns.filter(|back| back.tie != Tie::Account || is_named);
    let last = Some(Source::of(s, source)).filter(|source| *source != Source::NotNamed);
    changes(trace, returns, last)
}

/// Those of the returns that are from another source than the one before. One
/// whose end alone is known can have come at any time since that one.
fn changes<'a>(
    trace: &Trace,
    returns: impl Iterator<Item = &'a Return>,
    mut last: Option<Source>,
) -> Vec<Taken> {
    let mut found = Vec::new();
    let mut known = DateTime::<Utc>::MIN_UTC;
    for back in returns {
        let since = if back.is_end { known } else { back.at };
        known = back.at;
        let client = back.client(trace.clients.get(&back.id).map(String::as_str));
        let source = match (back.is_here, client.is_empty()) {
            (true, _) => Source::Here,
            (_, true) => Source::NotNamed,
            _ => Source::Client(back.from_ip, client),
        };
        if last.as_ref().is_some_and(|last| source.is(last)) {
            continue;
        }
        last = Some(source.clone());
        found.push(Taken {
            since,
            at: back.at,
            is_end: back.is_end,
            source,
            address_by_time: back.address_by_time,
            tie: back.tie,
            is_before: trace.window.start.is_some_and(|start| back.at < start),
        });
    }
    found
}

/// The same of a logon whose start is not in the logs, by the ID that a 4778
/// or a 4779 gives.
pub(super) fn after_lost(trace: &Trace, boot: u32, logon: LogonId) -> Vec<Taken> {
    let all = trace.lost_returns.get(&(boot, logon));
    changes(trace, all.into_iter().flatten(), None)
}

/// Whether the last of them left at the end of what somebody did in the window,
/// and the records tie that to the logon.
pub(super) fn is_end(taken: &[Taken]) -> bool {
    let is_so = |last: &Taken| last.is_end && last.is_sure() && !last.is_before;
    taken.last().is_some_and(is_so)
}

/// Whether a logon is one of those that have a desktop.
fn may_have_desktop(s: &Session) -> bool {
    !s.by_service && matches!(s.logon_type, Some(2 | 7 | 10..=13))
        || s.methods.contains(&Method::Rdp)
}

impl Taken {
    /// The other computer that it is, if a record names one.
    pub fn client(&self) -> Option<&str> {
        match &self.source {
            Source::Client(_, source) => Some(source),
            _ => None,
        }
    }

    fn from(&self) -> String {
        let source = match &self.source {
            Source::Here => return "at the host itself".to_owned(),
            Source::NotNamed => NOT_NAMED.to_owned(),
            Source::Client(_, source) => brief(source, COMMAND),
        };
        let how = if self.address_by_time {
            " (the address by time only)"
        } else {
            ""
        };
        format!("from {source}{how}")
    }

    fn text(&self) -> String {
        let when = if self.is_before {
            ", before this window"
        } else {
            ""
        };
        let at = if self.is_end { "until" } else { "at" };
        format!("{} {at} {}{when}", self.from(), clock(self.at))
    }

    /// Whether the records tie it to the logon.
    pub fn is_sure(&self) -> bool {
        matches!(self.tie, Tie::Logon | Tie::Desktop)
    }

    fn how(&self) -> (&'static str, &'static str) {
        let what = match (self.is_end, self.is_sure(), &self.source) {
            // What is on the page came after it.
            (true, true, Source::Here) if self.is_before => "last used",
            (true, true, _) if self.is_before => "last connected",
            (false, true, _) => "taken up again",
            (false, false, _) => "perhaps taken up again",
            (true, true, Source::Here) => "was used",
            (true, false, Source::Here) => "perhaps used",
            (true, true, _) => "was connected",
            (true, false, _) => "perhaps connected",
        };
        let how = match self.tie {
            Tie::Logon | Tie::Desktop => "",
            Tie::Time => " (its desktop by time only)",
            Tie::Number => " (by the number of its desktop only)",
            Tie::Account => " (by its account name only)",
        };
        (what, how)
    }
}

/// What is said of an action after all of `taken`, "" for none: the last of
/// them, and that there were others.
pub(super) fn last_of(taken: &[Taken]) -> String {
    let Some((last, before)) = taken.split_last() else {
        return String::new();
    };
    let (what, how) = last.how();
    let mut others: Vec<&Taken> = Vec::new();
    for one in before {
        let is_same = |other: &&Taken| other.source.is(&one.source);
        if !is_same(&last) && !others.iter().any(is_same) {
            others.push(one);
        }
    }
    let others = match others[..] {
        [] => String::new(),
        [one] => format!(" (before that {})", one.from()),
        _ if others.iter().any(|one| one.source == Source::Here) => {
            format!(
                " (before that from {} others, see IN and LOCAL)",
                others.len()
            )
        }
        _ => format!(" (before that from {} others, see IN)", others.len()),
    };
    format!("{what} {}{how}{others}", last.text())
}

/// The last of them, for several logons.
pub(super) fn latest_of(taken: &[Taken]) -> String {
    taken.last().map_or_else(String::new, |last| {
        let (what, how) = last.how();
        format!("{what}, the last {}{how}", last.text())
    })
}

/// What is said of a logon: all of them, as far as there is room, and the last
/// one first.
pub(super) fn all_of(taken: &[Taken]) -> String {
    let Some(last) = taken.last() else {
        return String::new();
    };
    let shown: Vec<&Taken> = taken.iter().rev().take(NAMES).collect();
    // Returns, and those that only an end is known of, each in one go.
    let runs = shown.chunk_by(|a, b| a.is_end == b.is_end);
    let runs = runs.map(|run| {
        // Of all of them no more than of the least certain.
        let last = run.first().copied().unwrap_or(last);
        let mut all = taken.iter().filter(|one| one.is_end == last.is_end);
        let (what, how) = all.find(|one| !one.is_sure()).unwrap_or(last).how();
        let texts: Vec<String> = run.iter().map(|one| one.text()).collect();
        format!("{what} {}{how}", texts.join(", "))
    });
    let mut text = runs.collect::<Vec<_>>().join(", ");
    if taken.len() > NAMES {
        text += &format!(
            ", +{} more times before (sessions.csv)",
            taken.len() - NAMES
        );
    }
    text
}
