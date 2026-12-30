//! OUT: where the host went, a line for connections that are alike.

use super::entry::hex;
use super::logons::Entries;
use super::order::{is_within, Judge, CANDIDATES, COMMAND, CONNECTIONS, NAMES, NOTE, REASONS};
use super::tally::Tally;
use super::text::{brief, list, number, when, Page};
use crate::action::text::file_name;
use crate::report::fold::masked;
use crate::{Edge, EdgeState, Link, Target, Trace};
use std::collections::{HashMap, HashSet};

/// Part of what `outbound` says of a connection that a service or the system
/// made: it can be for any user, or for another than the session's. That is
/// never cut.
const FOR_OTHERS: &str = "can act for a";

pub(super) fn print(
    page: &mut Page,
    trace: &Trace,
    (entries, judge): (&Entries, &Judge),
    all: bool,
) {
    let mut lines: Vec<Vec<&Edge>> = Vec::new();
    let mut places: HashMap<_, usize> = HashMap::new();
    let mut tally = Tally::default();
    let mut within = 0;
    for e in trace.edges.iter().filter(|e| all || e.routine.is_none()) {
        if is_within(trace, e) {
            within += 1;
        } else {
            tally.connect(e);
        }
        let from = (&e.from, &e.session, e.logon, e.link.as_str());
        let to = (&e.to, e.managed_account, e.state, &e.methods);
        let with = (e.account.to_lowercase(), &e.auth, e.routine);
        let key = (from, to, with, (&e.candidates, e.candidates_more));
        let place = *places.entry(key).or_insert_with(|| {
            lines.push(Vec::new());
            lines.len() - 1
        });
        lines[place].push(e);
    }
    let text = if lines.is_empty() {
        "none found; see GAPS for what the logs cannot show".to_owned()
    } else {
        let mut text = if tally.is_empty() {
            "no connections to other computers found; see GAPS for what the logs cannot show"
                .to_owned()
        } else {
            format!("{tally} to other computers")
        };
        if within > 0 {
            let lead = brief(&trace.lead, COMMAND);
            let times = number(within, "time");
            text += &format!("; other credentials used on {lead} itself {times}");
        }
        text
    };
    page.section("OUT", &text);
    lines.sort_by_key(|line| {
        let first = line.iter().map(|e| e.first).min();
        let e = line.first();
        e.map(|e| (e.routine.is_some(), is_within(trace, e), e.state, first))
    });
    let is_routine = |line: &Vec<&Edge>| line.first().is_some_and(|e| e.routine.is_some());
    let routine = lines.partition_point(|line| !is_routine(line));
    let (others, routine) = lines.split_at(routine);
    for part in [others, routine] {
        let (shown, cut) = part.split_at(part.len().min(CONNECTIONS));
        let shared = shared(shown);
        if !shared.is_empty() {
            page.text(2, &format!("all of these: {}", shared.join("; ")));
        }
        let mut last = String::new();
        for line in shown {
            connections(page, trace, (entries, judge), (line, &shared), &mut last);
        }
        if !cut.is_empty() {
            let mut rest = Tally::default();
            cut.iter().flatten().for_each(|e| rest.connect(e));
            let targets = cut.iter().flatten().map(|e| target(e));
            let mut targets: Vec<String> = targets.collect();
            targets.sort();
            targets.dedup();
            let lines = number(cut.len(), "more line");
            let to = list(targets, CANDIDATES);
            page.text(2, &format!("+{lines}: {rest}, to {to} (edges.csv)"));
        }
    }
}

fn target(e: &Edge) -> String {
    match &e.to {
        Target::Unknown => "a target that is not recorded".to_owned(),
        to => brief(&to.to_string(), COMMAND),
    }
}

/// One line for connections that differ in nothing but their time and records.
fn connections(
    page: &mut Page,
    trace: &Trace,
    (entries, judge): (&Entries, &Judge),
    (edges, shared): (&[&Edge], &[&str]),
    before: &mut String,
) {
    let Some(e) = edges.first() else { return };
    let account = match &*e.account {
        "" => "an account that is not recorded".to_owned(),
        account => brief(account, COMMAND),
    };
    let mut text = if is_within(trace, e) {
        format!("within {} itself, {account}", brief(&e.from, COMMAND))
    } else {
        format!("{} -> {}, {account}", brief(&e.from, COMMAND), target(e))
    };
    let methods: Vec<&str> = e.methods.iter().map(|method| method.as_str()).collect();
    if !methods.is_empty() {
        text += &format!(", {}", methods.join(" and "));
    }
    if !e.auth.is_empty() {
        text += &format!(" ({})", brief(&e.auth, COMMAND));
    }
    let sum = |of: fn(&Edge) -> u32| edges.iter().map(|e| of(e) as usize).sum::<usize>();
    let failures = sum(|e| e.failures);
    let connections = || number(sum(|e| e.connections), "connection");
    text += &match e.state {
        EdgeState::LoggedOn => {
            let (logons, back) = (sum(|e| e.logons), sum(|e| e.reconnects));
            let mut kinds = Vec::new();
            if logons > back || back == 0 {
                kinds.push(number(logons.saturating_sub(back), "logon"));
            }
            if back > 0 {
                kinds.push(number(back, "reconnection"));
            }
            let logons = kinds.join(", ");
            format!(": {logons} in {}", connections())
        }
        EdgeState::TicketRequested => {
            let requests = number(edges.len(), "ticket request");
            format!(": ticket requested, use not known, {requests}")
        }
        EdgeState::Attempted => {
            format!(": attempted, outcome not known, {}", connections())
        }
        EdgeState::Failed if failures > 0 => {
            let times = number(failures, "time");
            format!(": failed {times} in {}", connections())
        }
        EdgeState::Failed => format!(": failed, {}", connections()),
    };
    if failures > 0 && e.state != EdgeState::Failed {
        text += &format!(", and {}", number(failures, "failure"));
    }
    let first = edges.iter().map(|e| e.first).min().unwrap_or(e.first);
    let last = edges.iter().map(|e| e.last).max().unwrap_or(e.last);
    text += &format!(", {}", when(first, last));
    if let Some(reason) = e.routine {
        text += &format!(" [routine: {reason}]");
    }
    page.text(2, &text);
    let origin = origin(trace, (entries, judge), (edges, shared), e);
    if origin == *before {
        page.text(6, "as the line above");
    } else {
        page.text(6, &origin);
        *before = origin;
    }
}

/// The reasons that each connection of several lines rests on.
fn shared<'a>(lines: &[Vec<&'a Edge>]) -> Vec<&'a str> {
    let first = lines.first().and_then(|line| line.first());
    let Some(first) = first.filter(|_| lines.len() > 1) else {
        return Vec::new();
    };
    let has = |e: &Edge, text: &str| e.basis.split("; ").any(|other| other == text);
    let reasons = first.basis.split("; ").filter(|text| !text.is_empty());
    let is_shared = |text: &&str| lines.iter().flatten().all(|e| has(e, text));
    reasons.filter(is_shared).collect()
}

/// Which logon of the lead they came from, and how that is known.
fn origin(
    trace: &Trace,
    (entries, judge): (&Entries, &Judge),
    (edges, shared): (&[&Edge], &[&str]),
    e: &Edge,
) -> String {
    let is_told = e.session.is_none() && e.logon.is_some();
    let mut reasons = reasons(edges, shared, is_told);
    let is_said = |text: &str| text.contains(FOR_OTHERS);
    let by_service = |e: &&Edge| e.made_by.iter().any(|by| by.service);
    if edges.iter().any(by_service) && !is_said(&reasons) && !shared.iter().any(|s| is_said(s)) {
        if !reasons.is_empty() {
            reasons += "; ";
        }
        reasons += "made by a service or the kernel, which can act for any user";
    }
    if reasons.is_empty() {
        reasons = "as said of all of them".to_owned();
    }
    let is_own = |group: &crate::Group| match &e.session {
        Some(id) => {
            let session = group.session.and_then(|at| trace.sessions.get(at));
            session.is_some_and(|s| s.id == *id)
        }
        None => {
            group.session.is_none() && group.logon.is_some() && {
                let own = group.edges.iter().filter_map(|&at| trace.edges.get(at));
                own.clone().any(|own| own.id == e.id)
            }
        }
    };
    let has_logon = e.session.is_some() || e.logon.is_some();
    let mut text = String::new();
    if e.from != trace.lead {
        text += &format!("{}'s own account was used from another host; ", trace.lead);
    }
    if e.managed_account {
        text += "the target can be the name of a managed service account, not of a host; ";
    }
    let skew = edges.iter().filter_map(|e| e.clock_skew_secs);
    if let Some(skew) = skew.max_by_key(|skew| skew.unsigned_abs()) {
        let (skew, way) = (
            skew.unsigned_abs(),
            if skew < 0 { "ahead of" } else { "behind" },
        );
        text += &format!("the target's clock was up to {skew} s {way} the controller's; ");
    }
    if !has_logon {
        if !e.candidates.is_empty() {
            let shown = e.candidates.iter().take(CANDIDATES).copied().map(hex);
            let shown: Vec<String> = shown.collect();
            let more = e.candidates.len() - shown.len() + e.candidates_more as usize;
            text += &format!("can be of logon {}", shown.join(", "));
            if more > 0 {
                text += &format!(", +{more} more");
            }
            text += "; ";
        }
        if e.link == Link::TimeOnly {
            text += &format!("that {} made it rests on a time or a name; ", e.from);
        }
        return text + &reasons;
    }
    let at = trace.groups.iter().position(is_own);
    let number = at.and_then(|at| entries.number_of(at));
    let line = number.map_or(String::new(), |number| format!("[{number}], "));
    let group = at.and_then(|at| trace.groups.get(at));
    let logon = e.logon.or_else(|| group.and_then(|group| group.logon));
    text += &format!("from {line}");
    text += &match (logon, &e.session) {
        (Some(id), None) => format!("logon {}, whose start is not in the logs", hex(id)),
        (Some(id), _) => format!("logon {}", hex(id)),
        (None, Some(id)) => format!("session {}", brief(id, COMMAND)),
        (None, None) => String::new(),
    };
    for note in started_by(trace, entries, edges) {
        text += &format!("; {note}");
    }
    let made = made_elsewhere(entries, judge, edges);
    if !made.is_empty() {
        text += &format!("; {made}");
    }
    match e.link {
        Link::TimeOnly => format!("{text}; time only: {reasons}"),
        Link::Exact => format!("{text}; {reasons}; exact"),
    }
}

/// The programs that made the connections of a line and are on another line than
/// their logon: what a service ran is with whoever installed it.
fn made_elsewhere(entries: &Entries, judge: &Judge, edges: &[&Edge]) -> String {
    let mut made: Vec<String> = Vec::new();
    for maker in edges.iter().flat_map(|e| judge.makers(&e.id)) {
        let Some(number) = entries.number_of(maker.group) else {
            continue;
        };
        let program = brief(file_name(&maker.action.image), COMMAND);
        let pid = maker
            .action
            .pid
            .map_or(String::new(), |pid| format!(" (process {pid})"));
        let text = format!("{program}{pid}, which made it, is under [{number}] by time only");
        if !made.contains(&text) {
            made.push(text);
        }
    }
    list(made, NAMES)
}

/// Whose session started something in the logon of the connections of a line,
/// when that logon has no start in the logs: the words of edges.csv, and whether
/// its desktop had been taken up again by then.
fn started_by(trace: &Trace, entries: &Entries, edges: &[&Edge]) -> Vec<String> {
    let mut notes: Vec<(String, usize)> = Vec::new();
    for e in edges {
        let (text, session) = trace.started_by(e);
        if text.is_empty() {
            continue;
        }
        // One name in it can be as long as the evidence has it.
        let mut text = brief(&text, NOTE);
        let taken = session.map(|s| entries.makers.taken_by(s, e.first));
        if let Some(taken) = taken.filter(|taken| !taken.is_empty()) {
            text += &format!(", {taken}");
        }
        match notes.iter_mut().find(|(known, _)| *known == text) {
            Some((_, count)) => *count += 1,
            None => notes.push((text, 1)),
        }
    }
    let more = notes.len().saturating_sub(NAMES);
    let of = |count| match count == edges.len() {
        true => String::new(),
        false => format!(" ({count} of {})", edges.len()),
    };
    let shown = notes.into_iter().take(NAMES);
    let mut shown: Vec<String> = shown.map(|(text, n)| text + &of(n)).collect();
    if more > 0 {
        shown.push(format!("+{more} more such sessions (edges.csv)"));
    }
    shown
}

struct Reason<'a> {
    text: &'a str,
    count: usize,
    /// Whether others that it stands for have other numbers or times.
    differs: bool,
}

/// What the connections of a line rest on, each reason once, with the number of
/// them it is given for when that is not all. `is_told`: whether the page has
/// said already that the start of the logon is not in the logs. `shared` was
/// said above all lines.
fn reasons(edges: &[&Edge], shared: &[&str], is_told: bool) -> String {
    let mut known: HashMap<String, usize> = HashMap::new();
    let mut found: Vec<Reason> = Vec::new();
    for e in edges {
        let mut counted = HashSet::new();
        let reasons = e.basis.split("; ").filter(|text| !shared.contains(text));
        for text in reasons.filter(|text| !is_told || *text != "its start is not in the log") {
            // One connection can have two that differ in a number alone.
            let kind = match edges {
                [_] => text.to_owned(),
                _ => masked(text),
            };
            let place = *known.entry(kind).or_insert_with(|| {
                found.push(Reason {
                    text,
                    count: 0,
                    differs: false,
                });
                found.len() - 1
            });
            found[place].count += usize::from(counted.insert(place));
            found[place].differs |= found[place].text != text;
        }
    }
    let total = found.len();
    let mut at = 0;
    found.retain(|reason| {
        at += 1;
        at <= REASONS || reason.text.contains(FOR_OTHERS)
    });
    let more = total - found.len();
    let shown = found.into_iter().map(|reason| {
        let of = format!("{} of {}", reason.count, edges.len());
        let text = reason.text;
        match (reason.count == edges.len(), reason.differs) {
            (true, false) => text.to_owned(),
            (false, false) => format!("{text} ({of})"),
            (true, true) => {
                let all = edges.len();
                format!("{text} (each of the {all} connections has one like it, this is the first)")
            }
            (false, true) => {
                let (count, all) = (reason.count, edges.len());
                format!(
                    "{text} ({count} of the {all} connections have one like it, this is the first)"
                )
            }
        }
    });
    let mut shown: Vec<String> = shown.collect();
    if more > 0 {
        shown.push(format!("+{more} more reasons (edges.csv)"));
    }
    shown.join("; ")
}
