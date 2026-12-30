//! PowerShell: script blocks (4104) and logged commands (4103).

use super::find::Present;
use super::process::Processes;
use super::text::{one_line, SUMMARY};
use super::{ActionKind, Draft, Finder, MAX_SOURCES, WINDOW};
use crate::session::clean;
use crate::{Host, RawEvent, SourceRef};
use std::collections::{BTreeMap, HashMap};

/// The most text kept of one script, in bytes, and of all scripts of a host.
pub(super) const MAX_BLOCK: usize = 1 << 20;
const MAX_HOST: usize = 64 << 20;

/// One action's records, and their text in the order to show it.
struct Script<'a> {
    draft: Draft,
    process: u32,
    parts: BTreeMap<u32, &'a str>,
    /// Text whose part number makes no sense, or was already there.
    loose: Vec<&'a str>,
    total: u32,
    /// For logged commands, which have no parts.
    commands: usize,
    path: &'a str,
}

impl<'a> Script<'a> {
    fn new(host: &Host, e: &'a RawEvent) -> Script<'a> {
        let mut draft = Draft::new(host, e, ActionKind::Script);
        draft.user = e.user_sid.clone();
        draft.action.sources.clear();
        draft.action.recovered = false;
        draft.action.pid = Some(e.process_id).filter(|&id| id != 0);
        Script {
            draft,
            process: e.process_id,
            parts: BTreeMap::new(),
            loose: Vec::new(),
            total: 0,
            commands: 0,
            path: "",
        }
    }

    fn part(&mut self, host: &Host, e: &'a RawEvent) {
        let number = |name| e.fields.get(name).trim().parse().unwrap_or(0);
        let (part, total): (u32, u32) = (number("MessageNumber"), number("MessageTotal"));
        let text = e.fields.get("ScriptBlockText");
        self.total = self.total.max(total);
        if part == 0 || part > total || self.parts.contains_key(&part) {
            self.loose.push(text);
        } else {
            self.parts.insert(part, text);
        }
        if self.path.is_empty() {
            self.path = clean(e.fields.get("Path"));
        }
        self.source(host, e);
    }

    fn command(&mut self, host: &Host, e: &'a RawEvent) {
        if self.commands == 0 {
            // It names the program, its command line and the user.
            self.path = e.fields.get("ContextInfo").trim();
        }
        self.commands += 1;
        self.loose.push(e.fields.get("Payload"));
        if self.commands <= MAX_SOURCES {
            self.source(host, e);
        }
    }

    fn source(&mut self, host: &Host, e: &RawEvent) {
        self.draft.action.recovered |= e.recovered;
        self.draft.action.sources.push(SourceRef::of(host, e));
    }

    fn missing(&self) -> Option<String> {
        let found = u32::try_from(self.parts.len()).unwrap_or(u32::MAX);
        let missing = self.total.saturating_sub(found);
        let gap = (1..)
            .zip(self.parts.keys())
            .find(|(want, have)| want != *have);
        let gap = gap.map_or(found.saturating_add(1), |(want, _)| want);
        match missing {
            0 => None,
            1 => Some(format!("part {gap} of {} missing", self.total)),
            _ => Some(format!("{missing} of {} parts missing", self.total)),
        }
    }

    /// Fills in the text, taking what it keeps from `budget`.
    fn finish(mut self, budget: &mut usize) -> Draft {
        let limit = MAX_BLOCK.min(*budget);
        let mut text = String::new();
        let mut cut = false;
        let context = (self.commands > 0).then_some(self.path);
        let end = if self.commands > 0 { "\n" } else { "" };
        for piece in context
            .into_iter()
            .chain(self.parts.values().copied())
            .chain(self.loose.iter().copied())
        {
            for piece in [piece, end] {
                let room = floor(piece, limit - text.len());
                text.push_str(&piece[..room]);
                cut |= room < piece.len();
            }
        }
        *budget -= text.len();

        let mut notes = String::new();
        if cut {
            notes += &format!(" [text cut at {} bytes]", text.len());
        }
        if let Some(missing) = self.missing() {
            notes += &format!(" [{missing}]");
        }
        let begins = if self.commands > 0 {
            let first = self.loose.first().map_or("", |first| first.trim());
            format!(
                "PowerShell commands logged: {}; first: {first}",
                self.commands
            )
        } else {
            let mut pieces = self.parts.values().chain(&self.loose);
            let first = pieces.find(|piece| !piece.trim().is_empty());
            let first = first.map_or("", |first| first.trim());
            match self.path {
                "" => format!("script: {first}"),
                path => format!("script {path}: {first}"),
            }
        };
        let a = &mut self.draft.action;
        a.summary = one_line(&begins, SUMMARY.saturating_sub(notes.len())) + &notes;
        a.command_line = text;
        if self.commands == 0 {
            a.name = self.path.to_owned();
        }
        self.draft
    }
}

/// The command line of the program that logged commands ran in, as they give
/// it. A script block does not.
fn host_application<'a>(script: &Script<'a>) -> &'a str {
    let context = if script.commands > 0 { script.path } else { "" };
    let line = context.split_once("Host Application = ");
    let line = line.map_or("", |(_, line)| line);
    let ends = line.find(['\r', '\n']).into_iter().chain(line.find(",  "));
    &line[..ends.min().unwrap_or(line.len())]
}

/// The most bytes of `text`, up to `max`, that are whole characters.
fn floor(text: &str, max: usize) -> usize {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Adds an action for each script block, and one for what each process logged
/// in five minutes.
pub(super) fn scripts(
    finder: &Finder,
    events: &[&RawEvent],
    processes: &Processes,
    drafts: &mut Vec<Draft>,
) {
    let host = finder.host;
    let mut all: Vec<Script> = Vec::new();
    let mut blocks: HashMap<(String, u32, &str), usize> = HashMap::new();
    let mut logged: HashMap<(&str, u32, &str), usize> = HashMap::new();
    for &e in events {
        let user = e.user_sid.as_str();
        if e.event_id == 4103 {
            let key = (e.channel.as_str(), e.process_id, user);
            let known = logged.get(&key).copied().filter(|&index| {
                let first = all[index].draft.action.time;
                e.time.signed_duration_since(first) <= WINDOW
            });
            let index = known.unwrap_or_else(|| {
                all.push(Script::new(host, e));
                all.len() - 1
            });
            logged.insert(key, index);
            all[index].command(host, e);
        } else {
            let id = clean(e.fields.get("ScriptBlockId")).to_ascii_lowercase();
            let key = (id, e.process_id, user);
            let known = blocks.get(&key).copied().filter(|_| !key.0.is_empty());
            let index = known.unwrap_or_else(|| {
                all.push(Script::new(host, e));
                all.len() - 1
            });
            blocks.insert(key, index);
            all[index].part(host, e);
        }
    }

    let mut present = Present::new(finder);
    let mut budget = MAX_HOST;
    for script in all {
        let process = Some(script.process).filter(|&id| id != 0);
        let line = host_application(&script).to_owned();
        let mut draft = script.finish(&mut budget);
        let user = finder.user(&draft.user);
        draft.link_to_client(
            (process, &line),
            &user,
            (finder, processes, &mut present),
            drafts,
        );
        drafts.push(draft);
    }
}
