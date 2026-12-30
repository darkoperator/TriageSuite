//! The session of a process whose own logon has no start in the logs: that of
//! the process that started it, as after `runas /netonly` and pass-the-hash.
//!
//! Much is started for somebody else: SYSTEM's services start what users run,
//! and what a server or explorer.exe starts can be for another user. Of those,
//! and wherever the records leave a doubt about the parent, nothing follows.

use super::find::{Finder, Found};
use super::programs::acts_for_others;
use super::text::{file_name, is_named, quoted};
use crate::session::BUILT_IN;
use crate::starts::{start_of, Record};
use crate::{Link, LogonId};
use chrono::{DateTime, Utc};

/// The session that a process passes on to what it starts under another logon.
#[derive(Clone)]
pub(super) struct Place {
    session: usize,
    link: Link,
    /// Why the session is only likely.
    why: String,
    /// The logon that the process itself ran in.
    logon: LogonId,
    /// Whether it has the session from its own parent.
    followed: bool,
}

/// The parent of a process, as its own record shows it.
pub(super) struct Above<'a> {
    pub place: &'a Place,
    pub image: &'a str,
    pub user: &'a str,
    pub time: DateTime<Utc>,
    pub guid: Option<&'a String>,
    /// Whether it is sure to be of the same boot.
    pub sure: bool,
}

/// How a parent is known.
#[derive(PartialEq)]
enum Proof {
    /// By its GUID, or by its ID and the time that it started.
    Process,
    /// By its ID and name, and it ran in the logon that the record says the
    /// process was made from.
    Logon,
}

impl Place {
    /// What a process in its own session passes on. `why` says how the session
    /// is known.
    pub fn own(
        finder: &Finder,
        (image, logon): (&str, Option<LogonId>),
        (session, link, why): (Option<usize>, Link, &str),
    ) -> Option<Place> {
        let logon = logon.filter(|id| !BUILT_IN.contains(id))?;
        let session = session?;
        // As that of a service with an account of its own, which works for all.
        let is_routine = finder.sessions[session].routine.is_some();
        (!is_routine && !acts_for_others(image)).then(|| Place {
            session,
            link,
            why: why.to_owned(),
            logon,
            followed: false,
        })
    }

    /// The same for one that has its session from its parent.
    pub fn below(mut self, (image, logon): (&str, LogonId), recovered: bool) -> Option<Place> {
        if acts_for_others(image) || is_named(image, "explorer.exe") {
            return None;
        }
        if recovered {
            self.weaken("its parent is known only from a recovered record");
        }
        self.logon = logon;
        self.followed = true;
        Some(self)
    }

    /// Each reason is said once, however long the chain.
    fn weaken(&mut self, why: &str) {
        if self.link == Link::Exact {
            self.link = Link::TimeOnly;
            self.why = why.to_owned();
        } else if !self.why.contains(why) {
            self.why += ", and ";
            self.why += why;
        }
    }
}

/// The session of a process by its parent, and what it passes on.
pub(super) fn follow_parent(
    finder: &Finder,
    (record, user, at): (&Record, &str, DateTime<Utc>),
    above: &Above,
) -> Option<(Found, Place)> {
    let logon = record.logon.filter(|id| !BUILT_IN.contains(id))?;
    let mut place = above.place.clone();
    if !finder.is_lost(logon, place.session, at) {
        return None;
    }
    // What another user runs can have been asked of explorer.exe by anyone.
    if is_named(above.image, "explorer.exe") && (user.is_empty() || user != above.user) {
        return None;
    }
    // By its logon alone, the parent can be another in that logon, which need
    // not have come from the session.
    let proof = proof(record, above)?;
    if proof == Proof::Logon && place.followed {
        place.weaken("its parent is known only by its process ID");
    }
    let mut basis = format!(
        "started by {} of that session, under another logon ({:#x}) whose start is not in the \
         logs",
        quoted(file_name(above.image)),
        logon.0
    );
    if place.link == Link::TimeOnly {
        basis += &format!("; that session: {}", place.why);
    }
    let found = Found {
        session: Some(place.session),
        link: place.link,
        basis,
    };
    Some((found, place))
}

/// `None` when the records leave open whether this is the parent.
fn proof(record: &Record, above: &Above) -> Option<Proof> {
    let logon = above.place.logon;
    // A 4688 says from which logon the process was made. Windows' own services
    // do that for others and name the one that asked as the parent.
    let by_user = record.creator.filter(|id| !BUILT_IN.contains(id));
    if by_user.is_some_and(|id| id != logon) {
        return None;
    }
    if above.guid.is_some() && above.guid == record.parent_guid.as_ref() {
        return Some(Proof::Process);
    }
    if !above.sure || record.parent_image.is_empty() || above.image.is_empty() {
        return None;
    }
    // Only one of the two is in Sysmon's log, whose GUIDs hold the second that
    // a process started in.
    let started = record.parent_guid.as_deref().and_then(start_of);
    if started.is_some_and(|start| (above.time.timestamp() - start).abs() <= 1) {
        return Some(Proof::Process);
    }
    by_user.map(|_| Proof::Logon)
}
