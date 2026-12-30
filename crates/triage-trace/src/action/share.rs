//! Accesses to shares, many records to an action.

use super::text::{one_line, SUMMARY};
use super::{ActionKind, Draft, Finder, MAX_SOURCES, WINDOW};
use crate::session::{account, address, clean, logon_id};
use crate::{Link, LogonId, Method, RawEvent, SourceRef};
use std::collections::HashMap;
use std::net::IpAddr;

/// The rights that change a file: to write or append data or attributes, to
/// delete it or what it holds, and to set its permissions or owner.
const WRITE: u64 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000;
/// Shares that every computer of a domain uses.
const ORDINARY: [&str; 3] = ["SYSVOL", "NETLOGON", "IPC$"];

/// What accesses of one action have in common, besides their time.
type Key<'a> = (
    Option<LogonId>,
    Option<usize>,
    bool,
    bool,
    (&'a str, &'a str),
    Option<IpAddr>,
);

struct Accesses<'a> {
    draft: Draft,
    share: &'a str,
    count: usize,
    written: usize,
    /// The first file, and the first one opened to write to.
    first: &'a str,
    first_written: &'a str,
}

pub(super) fn shares(finder: &Finder, events: &[&RawEvent], drafts: &mut Vec<Draft>) {
    let mut all: Vec<Accesses> = Vec::new();
    let mut latest: HashMap<Key, usize> = HashMap::new();
    for e in events {
        let get = |name| clean(e.fields.get(name));
        let (share, user) = (get("ShareName"), get("SubjectUserName"));
        let logon = logon_id(e, "SubjectLogonId");
        let found = finder.by_logon(logon, user, e.time);
        let exact = found.link == Link::Exact;
        let ip = address(get("IpAddress"));
        let key = (logon, found.session, exact, e.recovered, (share, user), ip);

        let known = latest.get(&key).copied().filter(|&index| {
            let first = all[index].draft.action.time;
            e.time.signed_duration_since(first) <= WINDOW
        });
        let index = known.unwrap_or_else(|| {
            let mut draft = Draft::new(finder.host, e, ActionKind::Share);
            draft.action.account = account(get("SubjectDomainName"), user);
            draft.action.logon = logon;
            draft.action.sources.clear();
            draft.method = Some(Method::Smb);
            draft.shows = false;
            draft.link(found);
            draft.action.from_ip = ip;
            let of_session = draft.owner.and_then(|owner| finder.sessions[owner].from_ip);
            if let Some(ip) = ip.filter(|own| ip != of_session && !own.is_loopback()) {
                let said = format!("; the share record gives the address {ip}");
                draft.action.basis += &said;
            }
            all.push(Accesses {
                draft,
                share,
                count: 0,
                written: 0,
                first: "",
                first_written: "",
            });
            latest.insert(key, all.len() - 1);
            all.len() - 1
        });

        let accesses = &mut all[index];
        accesses.count += 1;
        let sources = &mut accesses.draft.action.sources;
        if sources.len() < MAX_SOURCES {
            sources.push(SourceRef::of(finder.host, e));
        }
        let file = get("RelativeTargetName");
        if accesses.first.is_empty() {
            accesses.first = file;
        }
        if LogonId::parse(get("AccessMask")).is_some_and(|mask| mask.0 & WRITE != 0) {
            accesses.written += 1;
            if accesses.first_written.is_empty() {
                accesses.first_written = file;
            }
            accesses.draft.shows |= !is_ordinary(share);
        }
    }
    drafts.extend(all.into_iter().map(|mut accesses| {
        accesses.draft.action.summary = accesses.summary();
        let a = &mut accesses.draft.action;
        a.name = accesses.share.to_owned();
        a.first_file = accesses.first.to_owned();
        a.first_written = accesses.first_written.to_owned();
        a.written = u32::try_from(accesses.written).unwrap_or(u32::MAX);
        accesses.draft
    }));
}

/// Whether a share is a whole drive or Windows' folder, such as `\\*\C$` and
/// `\\*\ADMIN$`, which administrators alone can use.
pub(crate) fn is_drive(share: &str) -> bool {
    let name = share.rsplit('\\').next().unwrap_or(share);
    let is_letter = || matches!(name.as_bytes(), [letter, b'$'] if letter.is_ascii_alphabetic());
    name.eq_ignore_ascii_case("ADMIN$") || is_letter()
}

/// `\\*\SYSVOL` and its like.
fn is_ordinary(share: &str) -> bool {
    let name = share.rsplit('\\').next().unwrap_or(share);
    ORDINARY
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

impl Accesses<'_> {
    fn summary(&self) -> String {
        let plural = if self.count == 1 { "" } else { "es" };
        let mut text = format!("share {}: {} access{plural}", self.share, self.count);
        if self.written > 0 {
            text += &format!(", {} of them to write", self.written);
        }
        if !self.first_written.is_empty() {
            text += &format!("; first written: {}", self.first_written);
        } else if !self.first.is_empty() {
            text += &format!("; first: {}", self.first);
        }
        one_line(&text, SUMMARY)
    }
}
