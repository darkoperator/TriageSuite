//! Generated histories: whatever is not routine is on the page or in a count
//! on it.

use super::*;
use crate::report::tests::worlds::world;
use crate::{alike, ActionKind};
use std::collections::BTreeMap;

/// How often each thing is counted in a text: `3 logons, 2 services`.
type Counts = BTreeMap<&'static str, usize>;

const NOUNS: [(&str, &str); 12] = [
    ("reconnection", "reconnection"),
    ("failed logon", "failed logon"),
    ("logon", "logon"),
    ("process", "process"),
    ("service", "service"),
    ("task", "task"),
    ("share access", "share"),
    ("script", "script"),
    ("WMI record", "wmi"),
    ("Prefetch run", "prefetch"),
    ("connection", "connection"),
    ("ticket request", "connection"),
];

fn counted(text: &str) -> Counts {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut counts = Counts::new();
    for (at, word) in words.iter().enumerate() {
        let Ok(number) = word.parse::<usize>() else {
            continue;
        };
        let after = words[at + 1..].iter().take(2).copied();
        let after = after.collect::<Vec<_>>().join(" ");
        let found = NOUNS.iter().find(|(noun, _)| {
            let rest = after.strip_prefix(noun);
            rest.is_some_and(|rest| {
                let rest = rest
                    .strip_prefix("es")
                    .or(rest.strip_prefix('s'))
                    .unwrap_or(rest);
                !rest.starts_with(char::is_alphabetic)
            })
        });
        if let Some((_, noun)) = found {
            *counts.entry(noun).or_default() += number;
        }
    }
    counts
}

fn add(to: &mut Counts, from: Counts) {
    for (noun, number) in from {
        *to.entry(noun).or_default() += number;
    }
}

/// The text beside the label of a section.
fn heading(section: &str) -> String {
    let lines = section.lines().enumerate();
    let lines = lines.take_while(|(at, line)| *at == 0 || line.starts_with("    "));
    let words = lines.flat_map(|(_, line)| line.split_whitespace());
    words.collect::<Vec<_>>().join(" ")
}

/// The number before some words, 0 without them.
fn before(text: &str, words: &str) -> usize {
    let start = text.split(words).next().filter(|start| *start != text);
    let number = start.and_then(|start| start.split_whitespace().next_back());
    number.map_or(0, |number| number.parse().unwrap())
}

/// The items of a section: each line at `indent`, with those further in.
fn items(section: &str, indent: usize) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    for line in section.lines().skip(1) {
        let depth = line.len() - line.trim_start().len();
        if depth <= indent {
            items.push(String::new());
        }
        if let Some(item) = items.last_mut().filter(|_| depth >= indent) {
            *item += line;
            item.push('\n');
        }
    }
    items.retain(|item| !item.trim().is_empty());
    items
}

fn kind(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Process => "process",
        ActionKind::Service => "service",
        ActionKind::Task => "task",
        ActionKind::Share => "share",
        ActionKind::Script => "script",
        ActionKind::Wmi => "wmi",
        ActionKind::PrefetchRun => "prefetch",
    }
}

/// What a page has to account for in IN and in LOCAL, by the trace alone.
fn expected(trace: &Trace) -> [Counts; 2] {
    let mut found = [Counts::new(), Counts::new()];
    for line in alike(trace, &trace.groups) {
        if line.routine.is_some() {
            continue;
        }
        let place = &mut found[usize::from(!line.remote)];
        let noun = match (line.unplaced, line.failed, line.reconnect) {
            (true, ..) => None,
            (_, true, _) => Some("failed logon"),
            (_, _, true) => Some("reconnection"),
            _ => Some("logon"),
        };
        if let Some(noun) = noun {
            *place.entry(noun).or_default() += line.count;
        }
        for group in line.groups.iter().map(|&at| &trace.groups[at]) {
            let actions = group.actions.iter().map(|&at| &trace.actions[at]);
            for a in actions.filter(|a| a.routine.is_none()) {
                *place.entry(kind(a.kind)).or_default() += 1;
            }
        }
    }
    // Which connections came from a logon is said there, and counted in OUT.
    found
}

/// Every number of a heading is that of the trace.
fn check_headings(trace: &Trace, page: &str, expected: &[Counts; 2]) {
    let of = |counts: &Counts, noun| counts.get(noun).copied().unwrap_or(0);
    let came = heading(&section(page, "IN"));
    let local = heading(&section(page, "LOCAL"));
    for (noun, words) in [("logon", " logon"), ("reconnection", " reconnection")] {
        assert_eq!(before(&came, words), of(&expected[0], noun), "{page}");
        let own = local.replace("failed logon", "failure");
        assert_eq!(before(&own, words), of(&expected[1], noun), "{page}");
    }
    let failed = before(&came, " failed from other");
    assert_eq!(failed, of(&expected[0], "failed logon"), "{page}");
    let failed = before(&local, " failed logon");
    assert_eq!(failed, of(&expected[1], "failed logon"), "{page}");

    let lines = alike(trace, &trace.groups);
    let without = lines
        .iter()
        .filter(|line| line.routine.is_none() && !line.remote && !line.unplaced && !line.logged);
    let without: usize = without.map(|line| line.count).sum();
    let words = " of them without a start in the logs";
    assert_eq!(before(&local, words), without, "{page}");
    let counted = items(&section(page, "LOCAL"), 2);
    let counted = counted
        .iter()
        .find(|item| item.trim().starts_with("only counted"));
    let counted = counted.map_or(0, |item| before(&item.replace("failed ", ""), " logon"));
    let words = " of them only counted below";
    assert_eq!(before(&local, words), counted, "{page}");

    let edges = || trace.edges.iter().filter(|e| e.routine.is_none());
    let (own, others): (Vec<_>, Vec<_>) = edges()
        .partition(|e| e.from == trace.lead && e.to.to_string().eq_ignore_ascii_case(&trace.lead));
    let is_ticket = |e: &&&crate::Edge| e.state == crate::EdgeState::TicketRequested;
    let tickets = others.iter().filter(is_ticket).count();
    let out = heading(&section(page, "OUT"));
    assert_eq!(before(&out, " ticket request"), tickets, "{page}");
    let connections = before(&out, " connection");
    assert_eq!(connections, others.len() - tickets, "{page}");
    assert_eq!(before(&out, " time"), own.len(), "{page}");
}

fn check(seed: u64, width: usize) {
    let (hosts, opts) = world(seed);
    let trace = report(hosts, &opts);
    let page = render(
        &trace,
        &PageOptions {
            width,
            ..wide(false)
        },
    );
    let fits = page.lines().all(|line| line.chars().count() <= width);
    assert!(fits, "seed {seed}\n{page}");

    let expected = expected(&trace);
    check_headings(&trace, &page, &expected);
    for (label, expected) in ["IN", "LOCAL"].iter().zip(expected) {
        let section = section(&page, label);
        let mut found = Counts::new();
        let mut each: BTreeMap<String, Counts> = BTreeMap::new();
        for item in items(&section, 2) {
            if !item.contains("] in detail") {
                let counts = counted(&item);
                if let Some((number, _)) = item.trim().split_once(']') {
                    each.insert(number.to_owned(), counts.clone());
                }
                add(&mut found, counts);
                continue;
            }
            // A line of a detail stands for as many as it says, and the rest
            // of that logon is counted below them.
            let number = item.trim().split_once(']').unwrap().0;
            let mut told = 0;
            for part in items(&item, 6) {
                let first = part.split_whitespace().next().unwrap();
                let times = first
                    .strip_suffix('x')
                    .and_then(|n| n.parse::<usize>().ok());
                told += match times {
                    Some(times) => times,
                    None if first.starts_with("2026-") => 1,
                    None => counted(&part).values().sum(),
                };
            }
            let logon = ["logon", "reconnection", "failed logon", "connection"];
            let all = each[number]
                .iter()
                .filter(|(noun, _)| !logon.contains(noun));
            let all: usize = all.map(|(_, number)| number).sum();
            assert_eq!(told, all, "seed {seed}, [{number}] of {label}\n{page}");
        }
        found.remove("connection");
        found.retain(|_, number| *number > 0);
        assert_eq!(found, expected, "seed {seed}, {label}\n{page}");
    }

    let out = section(&page, "OUT");
    let mut found = Counts::new();
    for item in items(&out, 2) {
        add(&mut found, counted(&item));
    }
    let edges = trace.edges.iter().filter(|e| e.routine.is_none()).count();
    let told = found.get("connection").copied().unwrap_or(0);
    assert_eq!(told, edges, "seed {seed}\n{page}");
}

#[test]
fn whatever_is_not_routine_is_on_the_page_or_counted_on_it() {
    for seed in 0..60 {
        for width in [60, 100, 200] {
            check(seed, width);
        }
    }
}
