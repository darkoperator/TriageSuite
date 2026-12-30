//! Services: the records of their installation, and what they are called.

use super::process::Client;
use super::text::{one_line, quoted, split_command, trimmed, Drive, SUMMARY};
use super::{ActionKind, Draft, Finder};
use crate::session::{account, clean, logon_id};
use crate::starts::{nearest, process_id};
use crate::{Host, Method, RawEvent, SourceRef};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::HashMap;

/// How far apart the Security and System records of one installation can be.
const PAIR: TimeDelta = TimeDelta::seconds(5);

pub(super) struct Installed<'a> {
    pub e: &'a RawEvent,
    pub name: &'a str,
    pub command: &'a str,
    /// The System record that is about the same installation.
    pub also: Option<&'a RawEvent>,
}

fn installed<'a>(e: &'a RawEvent, command: &str) -> Installed<'a> {
    Installed {
        e,
        name: clean(e.fields.get("ServiceName")),
        command: match e.fields.get(command) {
            text if clean(text).is_empty() => "",
            text => trimmed(text),
        },
        also: None,
    }
}

/// The installations that 4697 records (`security`) and 7045 ones (`system`)
/// are about.
pub(super) fn installations<'a>(
    security: &[&'a RawEvent],
    system: &[&'a RawEvent],
) -> Vec<Installed<'a>> {
    let security = security.iter().map(|e| installed(e, "ServiceFileName"));
    let system = system.iter().map(|e| installed(e, "ImagePath"));
    let (mut found, mut alone): (Vec<_>, Vec<_>) = (security.collect(), system.collect());
    pair(&mut found, &mut alone);
    found.append(&mut alone);
    found
}

/// Moves each System record that is about the same installation as a Security
/// one to it, the nearest first.
fn pair<'a>(security: &mut [Installed<'a>], system: &mut Vec<Installed<'a>>) {
    let key = |i: &Installed| Drive::ANY.command(i.command);
    let mut alike: HashMap<_, Vec<usize>> = HashMap::new();
    for (index, i) in security.iter().enumerate() {
        alike.entry(key(i)).or_default().push(index);
    }
    let mut pairs = Vec::new();
    for (index, i) in system.iter().enumerate() {
        let Some(alike) = alike.get(&key(i)) else {
            continue;
        };
        let near: Vec<_> = nearest(alike, i.e.time, PAIR, |&k| security[k].e.time);
        let named = |k: usize| security[k].name.eq_ignore_ascii_case(i.name);
        for &(apart, &k) in &near {
            // System gives the display name, which can be another. Then it
            // must be the only one, and the same user's.
            let user = clean(security[k].e.fields.get("SubjectUserSid"));
            let by_same = !user.is_empty() && user.eq_ignore_ascii_case(&i.e.user_sid);
            if named(k) || near.len() == 1 && by_same {
                pairs.push((!named(k), apart, k, index));
            }
        }
    }
    pairs.sort_unstable();
    let mut taken = vec![false; system.len()];
    for (_, _, k, index) in pairs {
        if security[k].also.is_none() && !taken[index] {
            security[k].also = Some(system[index].e);
            taken[index] = true;
        }
    }
    let mut taken = taken.into_iter();
    system.retain(|_| !taken.next().unwrap_or(false));
}

impl Installed<'_> {
    /// When it was installed: by the first record, unless the names differ, as
    /// the second can then be another installation's.
    fn time(&self) -> DateTime<Utc> {
        let named = |also: &&RawEvent| {
            let name = clean(also.fields.get("ServiceName"));
            name.eq_ignore_ascii_case(self.name)
        };
        let also = self.also.filter(named);
        also.map_or(self.e.time, |also| also.time.min(self.e.time))
    }

    pub fn draft(&self, host: &Host) -> Draft {
        let e = self.e;
        let mut draft = Draft::new(host, e, ActionKind::Service);
        let a = &mut draft.action;
        a.time = self.time();
        let get = |field| clean(e.fields.get(field));
        a.account = account(get("SubjectDomainName"), get("SubjectUserName"));
        a.logon = logon_id(e, "SubjectLogonId");
        a.image = split_command(self.command).0.to_owned();
        a.command_line = self.command.to_owned();
        a.name = self.name.to_owned();
        let text = format!("service installed: {}: {}", self.name, self.command);
        a.summary = one_line(&text, SUMMARY);
        if let Some(also) = self.also {
            a.recovered |= also.recovered;
            a.sources.push(SourceRef::of(host, also));
        }
        // A caller on another computer has no process here. System does not
        // say, nor do older versions of Security.
        let client = get("ClientProcessId");
        let remote = client.is_empty() || process_id(client) == Some(0);
        draft.method = remote.then_some(Method::Smb);
        draft
    }

    pub fn client(&self) -> Option<Client> {
        Client::of(self.e)
    }

    /// The times of its records, in order.
    pub fn times(&self) -> Vec<DateTime<Utc>> {
        let time = self.time();
        let earlier = self.also.map(|also| also.time).filter(|&also| also < time);
        earlier.into_iter().chain([time]).collect()
    }
}

/// What svchost.exe can call a service: its name, which a 7045 can give after
/// the one to display, `Updater (upd)`. One that each user gets has the user's
/// number at its end, which svchost.exe leaves out: `cbdhsvc_9f686`.
pub(super) fn service_names(name: &str) -> Vec<String> {
    let name = name.to_lowercase();
    let inner = name
        .strip_suffix(')')
        .and_then(|name| name.rsplit_once('('));
    let mut names: Vec<_> = inner.map(|(_, name)| name.to_owned()).into_iter().collect();
    names.push(name);
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit());
    let each = names.iter().filter_map(|name| {
        let (start, number) = name.rsplit_once('_')?;
        is_number(number).then(|| start.to_owned())
    });
    let each: Vec<_> = each.collect();
    names.extend(each);
    names
}

/// `"CORP\bob", logon 0x5a1f2`, from the record or the session it is linked to.
pub(super) fn installed_by(finder: &Finder, draft: &Draft) -> String {
    let session = draft.owner.map(|owner| &finder.sessions[owner]);
    let account = [
        draft.action.account.as_str(),
        session.map_or("", |s| s.account.as_str()),
        draft.user.as_str(),
    ]
    .into_iter()
    .find(|name| !name.is_empty())
    .map_or("an unknown session".to_owned(), quoted);
    let logon = draft
        .action
        .logon
        .or(session.and_then(|s| Some(s.key?.logon)));
    match logon {
        Some(logon) => format!("{account}, logon {:#x}", logon.0),
        None => account,
    }
}
