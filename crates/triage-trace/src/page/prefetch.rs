//! Runs that only Prefetch knows of. Their programs can have others that the
//! logs show.

use super::order::{is_page_tool, OVERALL, PREFETCH};
use super::programs::{forms, is_updater, key};
use super::text::{list, number, safe, Page};
use super::windows::is_name;
use crate::report::clock;
use crate::Action;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashSet};

/// What a program can be by its name alone, in the order of [`super::order`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sort {
    Tool,
    /// Not known to be of Windows.
    Unknown,
    Windows,
    Updater,
}

struct Run<'a> {
    key: String,
    sort: Sort,
    name: &'a str,
    count: usize,
    last: DateTime<Utc>,
    names: HashSet<String>,
}

impl Run<'_> {
    /// Whether it is named, whatever the limits.
    fn is_notable(&self) -> bool {
        self.sort < Sort::Windows
    }

    fn text(&self) -> String {
        let forms = forms(&self.key, self.names.len());
        format!("{} {}x{forms}", safe(self.name), self.count)
    }
}

/// Each program once, in the order of [`super::order`].
fn programs<'a>(runs: &[&'a Action]) -> Vec<Run<'a>> {
    let mut found: BTreeMap<String, Run> = BTreeMap::new();
    for &a in runs {
        let key = key(&a.image);
        let known = found.entry(key.clone()).or_insert_with(|| Run {
            sort: if is_page_tool(&a.image) {
                Sort::Tool
            } else if is_updater(&key) {
                Sort::Updater
            } else if is_name(&a.image) {
                Sort::Windows
            } else {
                Sort::Unknown
            },
            key,
            name: &a.image,
            count: 0,
            last: a.time,
            names: HashSet::new(),
        });
        known.count += 1;
        known.last = known.last.max(a.time);
        known.names.insert(a.image.to_lowercase());
    }
    let mut found: Vec<Run> = found.into_values().collect();
    found.sort_by_key(|run| (run.sort, run.count));
    found
}

/// Those for the first look.
pub(super) fn first_look(runs: &[&Action]) -> String {
    let runs = programs(runs);
    let runs = runs.iter().filter(|run| run.is_notable());
    let texts: Vec<String> = runs.map(Run::text).collect();
    let more = if texts.len() > OVERALL {
        ", named in LOCAL"
    } else {
        ""
    };
    list(texts, OVERALL) + more
}

pub(super) fn print(page: &mut Page, runs: &[&Action]) {
    if runs.is_empty() {
        return;
    }
    let all = programs(runs);
    let text = format!(
        "known only from Prefetch, which gives no account, logon, command or folder: {} of {}, \
         with no process record of that program near its time; tools, then names not known to be \
         of Windows, then those of Windows, then updaters, each with those of the fewest such \
         runs first:",
        number(runs.len(), "Prefetch run"),
        number(all.len(), "program")
    );
    page.text(2, &text);
    let (shown, cut) = all.split_at(all.len().min(PREFETCH));
    let mut texts: Vec<String> = Vec::new();
    for run in shown {
        let last = if run.count > 1 { "last " } else { "" };
        texts.push(format!("{}, {last}{}", run.text(), clock(run.last)));
    }
    if !texts.is_empty() {
        page.text(6, &texts.join("; "));
    }
    let named: Vec<String> = cut
        .iter()
        .filter(|run| run.is_notable())
        .map(Run::text)
        .collect();
    let mut rest = Vec::new();
    if !named.is_empty() {
        rest.push(format!("without their times: {}", named.join(", ")));
    }
    for (sort, one, more) in [
        (Sort::Windows, "program of Windows", "programs of Windows"),
        (Sort::Updater, "updater", "updaters"),
    ] {
        let counts = cut.iter().filter(|run| run.sort == sort);
        let counts: Vec<usize> = counts.map(|run| run.count).collect();
        if !counts.is_empty() {
            let noun = if counts.len() == 1 { one } else { more };
            let runs = number(counts.iter().sum(), "run");
            rest.push(format!("+{} {noun}, {runs}", counts.len()));
        }
    }
    if !rest.is_empty() {
        page.text(6, &format!("{} (actions.csv)", rest.join("; ")));
    }
}
