//! A line of IN or LOCAL: who logged on, how, and what is not certain of it.

use super::created::created;
use super::logons::{groups, sessions, Done, Entries, Entry};
use super::order::{Rank, COMMAND, NAMES, PROGRAMS};
use super::programs::{forms, mark, program_name, short, COLLECTOR};
use super::taken::{all_of, is_end, latest_of, Taken};
use super::tally::Tally;
use super::text::{brief, list, number, when, Page};
use super::user_services;
use super::who::{self, Lost};
use crate::report::clock;
use crate::session::{Tie, BUILT_IN};
use crate::{Action, ActionKind, Alike, Group, Link, LogonId, Method, Partial, Session, Trace};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The most characters of a note that names computers of the evidence.
const SAID: usize = 160;

pub(super) fn hex(logon: LogonId) -> String {
    format!("{:#x}", logon.0)
}

impl Entry<'_> {
    pub fn print(&self, page: &mut Page, trace: &Trace, entries: &Entries) {
        let line = self.line;
        let mut text = format!("[{}] {}", self.number, self.who(trace, entries));
        let done = Tally {
            logons: 0,
            reconnections: 0,
            failed: 0,
            ends: 0,
            asked: 0,
            ..self.tally.clone()
        };
        if !done.is_empty() {
            text += &format!("; {done}");
        }
        let ran = self.ran();
        if !ran.is_empty() {
            text += &format!("; ran {ran}");
        }
        let created = created(self.listed());
        if let Some(first) = created.first() {
            text += &format!("; created {}", first.text());
            if created.len() > 1 {
                text += &format!(" (+{} more)", created.len() - 1);
            }
        }
        if !line.unplaced {
            let is_lead = |to: &&String| to.eq_ignore_ascii_case(&trace.lead);
            let (own, others): (Vec<&String>, Vec<&String>) =
                line.targets.iter().partition(is_lead);
            if !others.is_empty() {
                let targets = others.iter().map(|to| brief(to, COMMAND));
                text += &format!("; went on to {} (OUT)", list(targets, NAMES));
            }
            if !own.is_empty() {
                text += "; used other credentials on the host itself (OUT)";
            }
        }
        if let Some(reason) = line.routine {
            text += &format!(" [routine: {reason}]");
        }
        page.text(2, &text);
        if !line.odd.is_empty() {
            let odd = line.odd.iter().take(NAMES);
            let odd = odd.map(|(text, n)| format!("{n} of {}: {}", line.count, brief(text, 60)));
            let more = line.odd_more + line.odd.len().saturating_sub(NAMES);
            let mut text = format!(
                "not in all of them: {}",
                odd.collect::<Vec<_>>().join(" | ")
            );
            if more > 0 {
                text += &format!(" | +{more} more");
            }
            page.text(6, &text);
        }
        let notes = notes(trace, entries, self);
        if !notes.is_empty() {
            page.text(6, &notes.join("; "));
        }
    }

    /// Who logged on, how often, when, from where and how.
    fn who(&self, trace: &Trace, entries: &Entries) -> String {
        let line = self.line;
        let account = if line.account.is_empty() {
            "an account that is not recorded".to_owned()
        } else {
            let names = line.account.split(", ").map(|name| brief(name, COMMAND));
            list(names, NAMES)
        };
        let when = when(line.first, line.last);
        if line.unplaced {
            return format!("no logon known, {when}, {account}");
        }
        let ids = self.ids(trace);
        if !line.logged {
            let is_built_in = |group: &Group| group.logon.is_some_and(|id| BUILT_IN.contains(&id));
            let logons = number(line.count, "logon");
            let lost = self.done.iter().map(|done| Lost::of(done.action));
            let mut lost: BTreeSet<Lost> = lost.collect();
            if lost.is_empty() {
                lost.insert(Lost::Start);
            }
            let lost: Vec<&str> = lost.into_iter().map(Lost::text).collect();
            let lost = lost.join(", or ");
            let taken = groups(trace, line).map(|group| entries.taken(trace, line, group));
            let last = taken.filter(|taken| !taken.is_empty()).max_by_key(|taken| {
                let last = taken.last();
                last.map(|taken| taken.at)
            });
            // Who left it was there, if nobody knows from when on.
            let is_told = |last: &Vec<Taken>| line.count == 1 && is_end(last);
            let is_known = last.as_ref().is_some_and(is_told);
            let from = if !line.source.is_empty() {
                &format!(", from {} {BY_SHARES}", brief(&line.source, COMMAND))
            } else if is_known || groups(trace, line).any(is_built_in) {
                ""
            } else {
                ", so from where is not known"
            };
            let mut text = format!("{logons}, {when}, {account}, {ids}: {lost}{from}");
            if let Some(last) = last {
                text += &match line.count {
                    1 => format!(", {}", all_of(&last)),
                    _ => format!(", some of them {}", latest_of(&last)),
                };
            }
            return text;
        }
        let logons = Tally::of_logons(line);
        let logons = match (logons.is_empty(), line.halves) {
            (false, _) => logons.to_string(),
            (true, halves) => {
                let one = if line.reconnect {
                    "reconnection"
                } else {
                    "elevated logon"
                };
                match halves {
                    1 => format!(
                        "the other half of {} {one}",
                        if line.reconnect { "a" } else { "an" }
                    ),
                    halves => format!("the other halves of {halves} {one}s"),
                }
            }
        };
        let mut text = format!("{logons}, {when}, {account}");
        let types = sessions(trace, line).filter_map(|s| s.logon_type);
        let types = types.collect();
        // The reconnections of a line that is of them have lines of their own.
        let is_one = !line.reconnect || !self.done.is_empty();
        let taken: Vec<_> = groups(trace, line)
            .filter(|_| is_one)
            .map(|group| entries.taken(trace, line, group))
            .filter(|taken| !taken.is_empty())
            .collect();
        let is_taken = !taken.is_empty() && taken.len() == line.count;
        let made = entries.made(trace, line, is_taken);
        text += &who::place(line, &types, &made, is_taken).text;
        text += match line.partial {
            Some(Partial::End) => ": who was there until then, by nothing but this record",
            Some(Partial::Connection) => ": connected, no desktop recorded",
            None => "",
        };
        let last = taken
            .iter()
            .max_by_key(|taken| taken.last().map(|taken| taken.at));
        if let Some(last) = last {
            text += &match (line.count, taken.len()) {
                (1, _) => format!(", {}", all_of(last)),
                (_, 1) if line.halves == 0 => format!(", 1 of them {}", all_of(last)),
                (all, some) if all == some && all - line.halves == 1 => {
                    format!(", {}", latest_of(last))
                }
                (_, some) if line.halves > 0 => {
                    format!(", {some} of its {} {}", all_ids(line), latest_of(last))
                }
                (_, some) => format!(", {some} of them {}", latest_of(last)),
            };
        }
        if !ids.is_empty() {
            text += &format!(", {ids}");
        }
        text
    }

    fn ids(&self, trace: &Trace) -> String {
        let ids = groups(trace, self.line).filter_map(|group| group.logon);
        // The system has the same one in every boot.
        let mut known = HashSet::new();
        let ids = ids.filter(|id| known.insert(*id));
        let ids = list(ids.map(hex), NAMES);
        if ids.is_empty() {
            return ids;
        }
        let of_sshd = sessions(trace, self.line).filter(|s| {
            let by = s.key_by.as_ref();
            by.is_some_and(|by| by.link == Link::Exact)
        });
        let of_sshd = match of_sshd.count() {
            0 => String::new(),
            count if count == self.line.count => format!(" ({OF_SSHD})"),
            count => format!(" ({OF_SSHD}: {count} of {})", self.line.count),
        };
        format!("logon {ids}{of_sshd}")
    }

    /// The programs, in the order of [`super::order`].
    fn ran(&self) -> String {
        let mut names: HashMap<&str, (&Done, Rank, HashSet<String>, bool)> = HashMap::new();
        let mut others: HashSet<String> = HashSet::new();
        for done in &self.done {
            let image = &*done.action.image;
            if done.action.kind != ActionKind::Process || image.is_empty() {
                continue;
            }
            if done.listed || done.wrapper {
                let name = names.entry(&*done.key);
                let name = name.or_insert((done, done.rank, HashSet::new(), true));
                name.1 = name.1.and(done.rank);
                name.2.insert(image.to_lowercase());
                name.3 &= done.action.collector;
            } else {
                others.insert(image.to_lowercase());
            }
        }
        let mut sorted: Vec<_> = names.into_iter().collect();
        sorted.sort_by(|a, b| {
            let (key, other) = (a.1 .1.key(), b.1 .1.key());
            key.cmp(&other).then_with(|| a.0.cmp(b.0))
        });
        let shown = sorted.iter().map(|(key, (first, _, paths, is_collector))| {
            let place = mark(first.misplaced);
            let collector = if *is_collector { COLLECTOR } else { "" };
            let name = brief(program_name(&first.action.image), COMMAND);
            name + &place + collector + &forms(key, paths.len())
        });
        let mut text = list(shown, PROGRAMS);
        if !others.is_empty() {
            let other = number(others.len(), "other program");
            text += &if text.is_empty() {
                other
            } else {
                format!(" and {other}")
            };
        }
        text
    }
}

/// What started the first programs of logons whose start is not in the logs. It
/// can tell how somebody came in.
fn starters(entry: &Entry) -> String {
    let line = entry.line;
    let is_built_in = |done: &Done| done.action.logon.is_some_and(|id| BUILT_IN.contains(&id));
    if line.logged || line.unplaced || entry.done.iter().any(is_built_in) {
        return String::new();
    }
    let ran = entry.done.iter().map(|done| done.action);
    let ran: Vec<&Action> = ran.filter(|a| a.kind == ActionKind::Process).collect();
    let own: HashSet<&str> = ran.iter().map(|a| &*a.id).collect();
    let mut counts: BTreeMap<String, (&str, usize)> = BTreeMap::new();
    for a in ran {
        let is_own = a
            .parent
            .as_deref()
            .is_some_and(|parent| own.contains(parent));
        if !is_own && !a.parent_image.is_empty() {
            let known = counts.entry(a.parent_image.to_lowercase());
            known.or_insert((&a.parent_image, 0)).1 += 1;
        }
    }
    let mut counts: Vec<_> = counts.into_values().collect();
    counts.sort_by_key(|&(image, count)| (Reverse(count), image));
    let names = counts.iter().map(|(image, _)| brief(short(image), COMMAND));
    list(names, NAMES)
}

/// How it is known from where somebody came whose logon has no start.
pub(super) const BY_SHARES: &str = "by its share records";

/// How the logon ID of an SSH login is known that has no 4624.
const OF_SSHD: &str = "logon ID from the process records of its sshd.exe";

/// Why an SSH login has no logon ID, where the logs tell. Those of before a
/// window, or of other accounts, are not here to tell.
fn without_id(entries: &Entries, s: &Session) -> String {
    let is_all = entries.is_all && s.methods.contains(&Method::Ssh);
    match entries.first_process {
        _ if !is_all || !s.contested.is_empty() => String::new(),
        None => ", as no process record is in the logs".to_owned(),
        Some(first) if s.start < first => format!(
            ", as it came before the first process record in the logs ({})",
            clock(first)
        ),
        Some(_) => String::new(),
    }
}

/// What the line of these logons says of how each of their IDs is known, when
/// that is sure and one for all.
pub(super) fn said_of_ids<'a>(trace: &'a Trace, line: &Alike) -> Option<&'a str> {
    let groups = line.groups.iter().filter_map(|&at| trace.groups.get(at));
    let mut said = groups.map(|group| {
        let by = trace.sessions.get(group.session?)?.key_by.as_ref()?;
        (by.link == Link::Exact).then_some(&*by.basis)
    });
    let first = said.next()??;
    said.all(|other| other == Some(first)).then_some(first)
}

/// How a note on disconnections begins.
const LEFT: &str = "disconnected at ";

/// When somebody was disconnected from the desktop of a logon in the window, the
/// last times of it, and when somebody was back.
fn disconnections(trace: &Trace, s: &Session) -> String {
    let returns = s.returns();
    let all: Vec<_> = s.disconnected.iter().copied().collect();
    let of_window: Vec<usize> = (0..all.len())
        .filter(|&n| trace.window.contains(all[n]))
        .collect();
    let more = of_window.len().saturating_sub(NAMES);
    let texts = of_window[more..].iter().map(|&n| {
        let (at, next) = (all[n], all.get(n + 1));
        let mut back = returns.iter().filter(|back| {
            let is_sure = matches!(back.tie, Tie::Logon | Tie::Desktop);
            let is_next = back.at >= at && next.is_none_or(|&next| back.at <= next);
            is_sure && !back.is_end && is_next
        });
        let back = back.next().map_or(String::new(), |back| {
            let client = back.client(trace.clients.get(&back.id).map(String::as_str));
            let from = match (back.is_here, &*client) {
                (true, _) => " at the host itself".to_owned(),
                (_, "") => String::new(),
                (_, client) => format!(" from {}", brief(client, COMMAND)),
            };
            format!(" and taken up again at {}{from}", clock(back.at))
        });
        format!("{}{back}", clock(at))
    });
    let texts: Vec<String> = texts.collect();
    if texts.is_empty() {
        return String::new();
    }
    let before = match more {
        0 => String::new(),
        more => format!(", and {} before (sessions.csv)", number(more, "more time")),
    };
    format!("{LEFT}{}{before}", texts.join(", at "))
}

/// When the users of these logons signed out of a desktop of Remote Desktop in
/// the window, and of how many logons that is.
fn signed_out(trace: &Trace, line: &Alike) -> Option<(String, usize)> {
    let of_rdp = sessions(trace, line)
        .filter(|s| !s.reconnect && s.partial.is_none() && s.methods.contains(&Method::Rdp));
    let all = of_rdp.filter_map(|s| s.signed_out);
    let all: Vec<_> = all.filter(|&at| trace.window.contains(at)).collect();
    let (first, last) = (all.iter().min()?, all.iter().max()?);
    // The two halves of one logon end together, and not each has a record of it.
    if line.count.saturating_sub(line.halves) <= 1 {
        return Some((format!("signed out at {}", clock(*first)), line.count));
    }
    let text = match all.len() {
        1 => format!("signed out at {}", clock(*last)),
        _ => format!("signed out, the last at {}", clock(*last)),
    };
    Some((text, all.len()))
}

/// What is not certain of the logons of a line, and how many it is of.
/// The logons of a line, of which an elevated one has two IDs.
pub(super) fn all_ids(line: &Alike) -> String {
    match line.halves {
        0 => line.count.to_string(),
        _ => format!("{} logon IDs", line.count),
    }
}

fn notes(trace: &Trace, entries: &Entries, entry: &Entry) -> Vec<String> {
    let line = entry.line;
    let mut notes: Vec<(String, usize)> = Vec::new();
    let mut note = |text: String| match notes.iter_mut().find(|(known, _)| *known == text) {
        Some((_, count)) => *count += 1,
        None => notes.push((text, 1)),
    };
    for s in sessions(trace, line) {
        let left = disconnections(trace, s);
        if !left.is_empty() {
            note(left);
        }
        if s.partial == Some(Partial::End) {
            note("since when is not known, nor what ran in it".to_owned());
        } else if s.partial == Some(Partial::Connection) {
            note("no record tells if somebody logged on with it".to_owned());
        } else if s.reconnect {
            // Lines of one account differ in this.
            let desktop = s.desktop.map_or(String::new(), |desktop| {
                let day = entries.boots.get(&s.boot).unwrap_or(&s.start);
                let day = day.format("%Y-%m-%d");
                format!("Windows session {desktop} of the boot running on {day}, which ")
            });
            let desktop = match &*desktop {
                "" => "a session that ",
                desktop => desktop,
            };
            let what = match entries.back_to(s) {
                Some(lines) => {
                    let lines = lines.iter().map(|number| format!("[{number}]"));
                    format!("is on {}", list(lines, NAMES))
                }
                None => "can be on another line".to_owned(),
            };
            note(format!(
                "back to {desktop}was there before: what ran in it {what}"
            ));
        } else if s.key.is_none() && !s.failed {
            let why = without_id(entries, s);
            let is_own = |done: &Done| done.action.session.as_ref() == Some(&s.id);
            let what = if entry.done.iter().any(is_own) {
                "what is here is of it by time only, and more can be on another line"
            } else {
                "what ran in it is not known, or is on another line"
            };
            note(format!("the records give no logon ID{why}: {what}"));
        }
        let ran_none = || !s.key.is_some_and(|key| entries.ran_in.contains(&key));
        if let Some(asked) = s.asked_by_sshd.filter(|_| s.failed || ran_none()) {
            note(asked.as_str().to_owned());
        }
        if let Some(by) = s.key_by.as_ref().filter(|by| by.link == Link::TimeOnly) {
            note(format!("{OF_SSHD}, time only: {}", by.basis));
        }
        let mut contested: BTreeMap<&str, Vec<LogonId>> = BTreeMap::new();
        for (logon, why) in &s.contested {
            contested.entry(why).or_default().push(*logon);
        }
        for (why, logons) in contested {
            let logons = list(logons.into_iter().map(hex), NAMES);
            note(format!("not joined to logon {logons}: {why}"));
        }
        if trace.window.start.is_some_and(|start| s.start < start) {
            let end = if s.end.is_none() {
                ", and no end of it is in the logs"
            } else {
                ""
            };
            note(format!("began before this window{end}"));
        }
        // The line of the login itself, which the note above is of.
        let is_own = |method: &Method| s.key_by.is_some() && *method == Method::Ssh;
        for method in s.by_time.iter().filter(|method| !is_own(method)) {
            note(format!("{method} by records near in time only"));
        }
        if !s.out_of_place.is_empty() {
            note(brief(&s.out_of_place, SAID));
        }
        if !s.called.is_empty() {
            note(brief(&s.called, SAID));
        }
        if s.address_by_time {
            note("the address by a record near in time only".to_owned());
        }
        if s.recovered {
            note("known only from recovered records".to_owned());
        }
        if !s.ambiguous_with.is_empty() {
            let others = s.ambiguous_with.len() + s.ambiguous_more as usize;
            let least = if s.ambiguous_more > 0 {
                "at least "
            } else {
                ""
            };
            let others = number(others, "other");
            note(format!("can be the same login as {least}{others}"));
        }
        if let Some(account) = &s.outbound_account {
            let account = brief(account, COMMAND);
            note(format!("uses {account} on other computers"));
        }
    }
    if let Some((text, count)) = signed_out(trace, line) {
        let is_left = |(text, _): &(String, usize)| text.starts_with(LEFT);
        let at = notes.iter().rposition(is_left).map_or(0, |last| last + 1);
        notes.insert(at, (text, count));
    }
    let starters = starters(entry);
    if !starters.is_empty() {
        // Of all of them together.
        notes.push((
            format!("the first programs were started by {starters}"),
            line.count,
        ));
    }
    let more = notes.len().saturating_sub(PROGRAMS);
    let mut texts: Vec<String> = notes
        .into_iter()
        .take(PROGRAMS)
        .map(|(text, count)| {
            if count == line.count {
                text
            } else {
                format!("{text} ({count} of {})", all_ids(line))
            }
        })
        .collect();
    if more > 0 {
        texts.push(format!("+{more} more notes (sessions.csv)"));
    }
    if !entry.is_detailed() {
        let of_users = user_services::text(entry.done.iter().filter(|done| done.of_user));
        texts.extend((!of_users.is_empty()).then_some(of_users));
    }
    let is_open = |s: &Session| s.key.is_some() && !s.failed && !s.reconnect;
    // What ran as the system is with whoever installed or started it.
    let ran_elsewhere = |s: &Session| s.key.is_some_and(|key| entries.ran_in.contains(&key));
    let is_open = |s: &Session| is_open(s) && !ran_elsewhere(s);
    if line.logged && entry.tally.actions.is_empty() && sessions(trace, line).all(is_open) {
        let hidden = if line.hidden > 0 && line.routine.is_none() {
            "nothing but what is routine is known to have been done in them"
        } else {
            "nothing is known to have run in them"
        };
        let is_part = trace.window.start.is_some() || trace.window.end.is_some();
        let when = if is_part { " in this window" } else { "" };
        texts.push(format!("{hidden}{when}"));
    }
    texts
}
