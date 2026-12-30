//! What one record, or several of one logon GUID, say about a connection.

use super::maker::Made;
use super::names::{Machine, Names, Who};
use super::{EdgeState, Target};
use crate::session::record_id;
use crate::{Host, LogonId, Method, Partial, RawEvent, Session, SourceRef};
use chrono::{DateTime, Utc};
use std::collections::BTreeSet;
use std::fmt;

pub(super) const OTHERS_ACCOUNT: &str = "computer account used from another host's address";
const BEHIND_ADDRESS: &str = "a computer account, used from an address that is not known to be its";

/// Where on the lead a connection came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Origin {
    /// The `id` of a session.
    Session(String),
    /// A logon whose start is not in the log.
    Logon { boot: u32, logon: LogonId },
}

impl Origin {
    pub fn of(s: &Session) -> Origin {
        Origin::Session(s.id.clone())
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Session(id) => f.pad(id),
            Origin::Logon { logon, .. } => f.pad(&format!("logon {:#x}", logon.0)),
        }
    }
}

/// What a part says of its origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Cause {
    /// A record on the lead names its logon ID.
    Exact(Origin),
    /// Through a record on the lead that names it, but one step on the way to
    /// this part rests on a time; with the rule.
    ByRecord(Origin, String),
    /// By a user and a time only, with the rule.
    ByTime(Origin, String),
    /// Two or more fit, or one that cannot be told.
    Unclear(Doubt),
    /// No session fits, with the reason.
    None(String),
}

/// The user and the domain of an account. `None`: any account, as the one is
/// not known that a logon has on other computers.
pub(super) type Whose = Option<(String, String)>;

/// Why the origin of a part cannot be told.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Doubt {
    pub why: String,
    /// Those it can be that a record names.
    pub may_be: Vec<Origin>,
    /// Whose logons were open, and when: it can be any of them too.
    pub open: Vec<(Whose, DateTime<Utc>)>,
    /// Whether each of them has a record of its own of the connection.
    pub own: bool,
}

impl Doubt {
    pub fn of(why: impl Into<String>) -> Cause {
        Cause::Unclear(Doubt {
            why: why.into(),
            ..Doubt::default()
        })
    }
}

/// The session that a part is of, however that is known.
pub(super) fn origin_of(cause: &Cause) -> Option<&Origin> {
    match cause {
        Cause::Exact(origin) | Cause::ByRecord(origin, _) | Cause::ByTime(origin, _) => {
            Some(origin)
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub(super) struct Part {
    /// Of the record it was first made from.
    pub id: String,
    pub at: DateTime<Utc>,
    /// Of the last record it is made of, where that is later.
    pub until: DateTime<Utc>,
    pub from: String,
    pub to: Target,
    /// Whether `to` can be a managed service account instead of a computer.
    pub managed: bool,
    /// A logon to the domain and not to the controller itself, which must not
    /// be taken for a connection to that host.
    pub domain: bool,
    /// The account used on the target.
    pub who: Option<Who>,
    /// Who ran the program that connected, or used these credentials.
    pub runner: Option<Who>,
    /// Those with evidence, and what the logon type suggests.
    pub methods: BTreeSet<Method>,
    pub auth: String,
    pub state: EdgeState,
    /// The session on the target, by its index.
    pub logon: Option<usize>,
    /// Whether it is a logon or a ticket, and not a record of the lead.
    pub by_server: bool,
    /// Whether it is a connection that the lead's Remote Desktop client began.
    pub is_dial: bool,
    /// The port on the lead, where the record gives it.
    pub from_port: Option<u16>,
    /// The program, the account and the logon behind each record of the lead.
    pub made_by: Vec<Made>,
    /// Whether a service with an account of its own connected. On other
    /// computers it is the lead's computer account, or whoever it acts for:
    /// then `cause`, its own session, is not that of the connection.
    pub by_service: bool,
    /// The records of such services that have the source port of a logon.
    pub absorbed: Vec<String>,
    /// Whether somebody on the lead used another account's credentials.
    pub others: bool,
    /// Whether it is a failure the lead itself saw, which the target may have
    /// logged too.
    pub seen_by_client: bool,
    /// Whether no time, recovered record or name the client gave is needed to
    /// say that the lead made it.
    pub proven: bool,
    pub cause: Cause,
    /// Whose the lead's connections from the port of a logon are, when they do
    /// not tie it to a session.
    pub dialed: Vec<Cause>,
    /// Whether a logon came from the port of a connection to something else
    /// than Remote Desktop.
    pub other_port: bool,
    pub skew: Option<i64>,
    pub routine: Option<&'static str>,
    pub notes: Vec<String>,
    pub sources: Vec<SourceRef>,
}

impl Part {
    /// An attempt by the lead that a record shows.
    pub fn new(names: &Names, host: &Host, e: &RawEvent, to: Target) -> Part {
        let mut part = Part::at(names, e.time, to, vec![SourceRef::of(host, e)]);
        part.id = record_id(e);
        part.recovered(e.recovered);
        part
    }

    /// A session on a computer that was reached.
    pub fn of_session(names: &Names, index: usize, s: &Session) -> Part {
        let to = Target::Host(s.host.clone());
        let mut part = Part::at(names, s.start, to, s.sources.clone());
        part.id = s.id.clone();
        part.who = names.who(&s.account).map(|who| who.at(s.start));
        part.methods = s.methods.clone();
        part.auth = s.auth.clone();
        part.logon = Some(index);
        part.by_server = true;
        part.state = if s.failed {
            EdgeState::Failed
        } else if s.partial == Some(Partial::Connection) {
            EdgeState::Attempted
        } else {
            EdgeState::LoggedOn
        };
        part.recovered(s.recovered);
        part
    }

    fn at(names: &Names, at: DateTime<Utc>, to: Target, sources: Vec<SourceRef>) -> Part {
        Part {
            id: String::new(),
            at,
            until: at,
            from: names.lead.clone(),
            to,
            managed: false,
            domain: false,
            who: None,
            runner: None,
            methods: BTreeSet::new(),
            auth: String::new(),
            state: EdgeState::Attempted,
            logon: None,
            by_server: false,
            is_dial: false,
            from_port: None,
            made_by: Vec::new(),
            by_service: false,
            absorbed: Vec::new(),
            others: false,
            seen_by_client: false,
            proven: true,
            cause: Cause::None(String::new()),
            dialed: Vec::new(),
            other_port: false,
            skew: None,
            routine: None,
            notes: Vec::new(),
            sources,
        }
    }

    pub fn note(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !note.is_empty() && !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    pub fn recovered(&mut self, recovered: bool) {
        if recovered {
            self.proven = false;
            self.note("from a recovered record");
        }
    }

    /// Says why the account being a computer's is worth a look, and returns
    /// whether it is the lead's own, used by the lead.
    pub fn check_machine(&mut self, names: &Names) -> bool {
        let machine = self.who.as_ref().and_then(|who| names.machine(who));
        let from_lead = names.is_lead(&self.from);
        match machine {
            Some(Machine::Other) if names.address.is_some() => self.note(BEHIND_ADDRESS),
            Some(Machine::Lead) if !from_lead => self.note(OTHERS_ACCOUNT),
            Some(Machine::Other) if from_lead => self.note(OTHERS_ACCOUNT),
            Some(Machine::Unknown) => {
                self.note("the account is a computer's or a managed service account");
            }
            _ => {}
        }
        machine == Some(Machine::Lead) && from_lead
    }
}
