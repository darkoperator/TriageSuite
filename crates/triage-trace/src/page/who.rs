//! Who did something: the account, the address it came from, and the way in. It
//! is said of what has a known logon alone, and with what of it rests on time.

use super::entry::BY_SHARES;
use super::logons::from_unnamed;
use super::order::{COMMAND, NAMES};
use super::taken::{is_end, last_of, Taken};
use super::text::brief;
use crate::session::{split_account, BUILT_IN};
use crate::{Action, Alike, Group, Link, Method, Session};
use chrono::{DateTime, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// Of what no logon is known for. No account that a record gives is named then.
const NOBODY: &str = "in no known logon";

const SYSTEM: &str = "S-1-5-18";

/// Who did an action of a group of `line`, whose desktop was `taken` up again
/// before it.
pub(super) fn who(
    line: &Alike,
    (group, s, made): (&Group, Option<&Session>, Option<Made>),
    a: &Action,
    taken: &[Taken],
) -> String {
    let Some(s) = s else {
        return without_start(line, group, a, taken);
    };
    let mut text = format!("by {}", name(&line.account));
    if is_another(s, &a.account) {
        text += &format!(" as {}", name(&a.account));
    }
    let is_built_in = group.logon.is_some_and(|id| BUILT_IN.contains(&id));
    let types = s.logon_type.into_iter().collect();
    let made = made.into_iter().collect();
    let place = place(line, &types, &made, !taken.is_empty());
    if !(is_built_in && place.is_plain) {
        text += &place.text;
    }
    let is_by_time = a.link == Link::TimeOnly;
    if !is_by_time {
        text += &by_time(s);
    }
    if !taken.is_empty() {
        text += &format!(", {}", last_of(taken));
    }
    if is_by_time {
        text += ", time only";
    }
    text
}

/// What of a session rests on time alone.
pub(super) fn by_time(s: &Session) -> String {
    let mut by_time: Vec<&str> = s.by_time.iter().map(|method| method.as_str()).collect();
    if s.address_by_time {
        by_time.insert(0, "the address");
    }
    if by_time.is_empty() {
        return String::new();
    }
    format!(" ({} by time only)", by_time.join(" and "))
}

/// How a logon on the host itself was made.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Made {
    /// In the session that this says: who it is of, and from where.
    In(String),
    /// At the logon screen.
    AtScreen,
    /// A new desktop, by a record that does not say from where.
    Desktop,
    NotKnown,
}

/// From where a logon came, and how.
pub(super) struct Place {
    pub text: String,
    /// Whether it is no more than the way in.
    is_plain: bool,
}

/// From where the logons of a line came, whose types these are. On the host
/// itself only one that Windows asked for at its logon screen is of somebody
/// there. `runas` makes one of the same type in another logon, which `made`
/// names when it is known.
pub(super) fn place(
    line: &Alike,
    types: &BTreeSet<u32>,
    made: &BTreeSet<Made>,
    is_taken: bool,
) -> Place {
    let ways = methods(&line.methods, types);
    let by = if ways.is_empty() {
        String::new()
    } else {
        format!(" by {}", ways.join(" and "))
    };
    let plain = |text| Place {
        text,
        is_plain: true,
    };
    let of = |text| Place {
        text,
        is_plain: false,
    };
    if line.remote {
        return if line.source.is_empty() {
            of(format!("{by}, from {}", from_unnamed(&line.methods)))
        } else {
            of(format!(" from {}{by}", brief(&line.source, COMMAND)))
        };
    }
    let of_types = || {
        let types: Vec<String> = types.iter().map(u32::to_string).collect();
        types.join(" and ")
    };
    let is_at_screen = |made: &Made| *made == Made::AtScreen;
    if !made.is_empty() && made.iter().all(is_at_screen) {
        return of(if is_taken {
            format!(" in a logon made on the host{by}")
        } else {
            format!(" at the host itself{by}")
        });
    }
    if !made.is_empty() && made.iter().all(|made| *made == Made::Desktop) {
        return of(" in a desktop logon, from where is not recorded".to_owned());
    }
    let sessions = made.iter().filter_map(|made| match made {
        Made::In(session) => Some(&**session),
        _ => None,
    });
    let mut sessions: Vec<&str> = sessions.collect();
    if !sessions.is_empty() {
        let more = sessions.len().saturating_sub(NAMES);
        let more = format!("+{more} more");
        if sessions.len() > NAMES {
            sessions.truncate(NAMES);
            sessions.push(&more);
        }
        if made.iter().any(|made| !matches!(made, Made::In(_))) {
            sessions.push("a logon that is not known");
        }
        let kind = match types.len() {
            0 => String::new(),
            1 => format!(" (type {})", of_types()),
            _ => format!(" (types {})", of_types()),
        };
        let sessions = sessions.join("; ");
        return of(format!(" in a logon{kind} made on the host by {sessions}"));
    }
    let all_are = |known: &[u32]| !types.is_empty() && types.iter().all(|t| known.contains(t));
    // The system, the scheduler and the services log on by themselves.
    if all_are(&[0, 4, 5]) {
        return plain(by);
    }
    // They are at the console no more than the rest is.
    let ways = if [2, 7, 11].iter().any(|kind| types.contains(kind)) {
        format!("logon type {}", of_types())
    } else {
        ways.join(" and ")
    };
    of(format!(
        " in a logon made on the host; from where its user came is not known ({ways})"
    ))
}

/// Whether an action ran as another account than that of its logon. Records
/// write one in several ways: with its domain in short, as a SID, and the
/// system as the computer.
fn is_another(s: &Session, account: &str) -> bool {
    let (domain, user) = split_account(account);
    let (own_domain, own_user) = split_account(&s.account);
    if user.is_empty() || own_user.is_empty() || account.eq_ignore_ascii_case(&s.sid) {
        return false;
    }
    if s.sid == SYSTEM && (user.ends_with('$') || account == SYSTEM) {
        return false;
    }
    let is_name = |domain: &str| !domain.is_empty() && domain != ".";
    let differ = is_name(domain)
        && is_name(own_domain)
        && domain.contains('.') == own_domain.contains('.')
        && domain.to_lowercase() != own_domain.to_lowercase();
    user.to_lowercase() != own_user.to_lowercase() || differ
}

/// The records of what ran can give the account of a logon whose start is lost,
/// but not where it came from.
fn without_start(line: &Alike, group: &Group, a: &Action, taken: &[Taken]) -> String {
    let Some(logon) = group.logon else {
        return NOBODY.to_owned();
    };
    let mut text = format!("by {}", name(&a.account));
    let is_built_in = BUILT_IN.contains(&logon);
    if !is_built_in {
        text += match Lost::of(a) {
            Lost::Start => " in a logon whose start is not in the logs",
            Lost::LoggedOff => " in a logon that had logged off by then",
            Lost::Several => " in a logon that can be one of several",
        };
        // Who left it was there, if nobody knows from when on.
        if !line.source.is_empty() {
            let source = brief(&line.source, COMMAND);
            text += &format!(", from {source} {BY_SHARES}");
        } else if !is_end(taken) {
            text += ", so from where is not known";
        }
        if !taken.is_empty() {
            text += &format!(", {}", last_of(taken));
        }
    }
    if a.link == Link::TimeOnly && (is_built_in || Lost::of(a) == Lost::Start) {
        text += ", time only";
    }
    text
}

/// Why no session is known for an action whose record gives a logon ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Lost {
    Start,
    LoggedOff,
    Several,
}

impl Lost {
    /// By the words that `action/find.rs` has for it.
    pub fn of(a: &Action) -> Lost {
        let mut notes = a.basis.split("; ").filter(|note| note.contains("logon 0x"));
        let is_off = |note: &str| note.ends_with(" had logged off by then");
        match notes.find(|note| is_off(note) || note.starts_with("2 or more sessions")) {
            Some(note) if is_off(note) => Lost::LoggedOff,
            Some(_) => Lost::Several,
            None => Lost::Start,
        }
    }

    /// As the line of the logon has it.
    pub fn text(self) -> &'static str {
        match self {
            Lost::Start => "start is not in the logs",
            Lost::LoggedOff => "had logged off by then",
            Lost::Several => "can be one of several",
        }
    }
}

pub(super) fn name(name: &str) -> String {
    match name {
        "" => "an account that is not recorded".to_owned(),
        name => brief(name, COMMAND),
    }
}

/// The ways in, with the logon types `types` where no more is known.
fn methods(methods: &BTreeSet<Method>, types: &BTreeSet<u32>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for method in methods {
        if *method != Method::Other {
            names.push(method.as_str().to_owned());
            continue;
        }
        if types.is_empty() {
            names.push("a way that is not recorded".to_owned());
        }
        names.extend(types.iter().map(|kind| match kind {
            0 => "logon type 0 (the system itself)".to_owned(),
            4 => "logon type 4 (batch)".to_owned(),
            kind => format!("logon type {kind}"),
        }));
    }
    names
}

/// Who did something, by the words of [`who`], and when each last did.
#[derive(Default)]
pub(super) struct By(BTreeMap<Rc<str>, DateTime<Utc>>);

impl By {
    pub fn add(&mut self, who: &Rc<str>, at: DateTime<Utc>) {
        if let Some(last) = self.0.get_mut(who) {
            *last = at.max(*last);
        } else {
            self.0.insert(who.clone(), at);
        }
    }

    pub fn extend(&mut self, other: &By) {
        for (who, &at) in &other.0 {
            self.add(who, at);
        }
    }

    /// The same for the same people.
    pub fn names(&self) -> Vec<&str> {
        self.0.keys().map(|who| &**who).collect()
    }
}

/// All who did the same, [`NAMES`] of them by name, and always that it is not
/// known of some. Who did something last is the first, and so never cut.
pub(super) fn all_of(by: &By) -> String {
    let mut named: Vec<_> = by.0.iter().filter(|(who, _)| &***who != NOBODY).collect();
    named.sort_by_key(|&(who, &at)| (Reverse(at), who));
    let mut shown: Vec<String> = named.iter().map(|(who, _)| who.to_string()).collect();
    let more = shown.len().saturating_sub(NAMES);
    shown.truncate(NAMES);
    if more > 0 {
        shown.push(format!("+{more} more"));
    }
    if by.0.contains_key(NOBODY) {
        shown.push(NOBODY.to_owned());
    }
    shown.join("; ")
}
