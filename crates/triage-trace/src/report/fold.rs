//! One line for what repeats. The files list every row; only the page folds.

use crate::action::programs::{is_exact, is_outside, is_tool};
use crate::action::task::Content;
use crate::action::text::{expand, file_name, is_named, Drive};
use crate::session::BUILT_IN;
use crate::{Action, ActionKind, Link, LogonId};
use chrono::{DateTime, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv6Addr;

/// How many different texts of its members a fold shows.
const SHOWN: usize = 5;
/// A run of hexadecimal digits this long, with a digit in it, is a number.
const HEX: usize = 8;
/// An IPv6 address with the end of it as an IPv4 one, in characters.
const LONGEST_ADDRESS: usize = 45;

/// The different texts that the members of a fold have for one thing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listed {
    /// How many there are.
    pub different: usize,
    /// Of how many forms: `x 17` and `x 18` are of one.
    pub forms: usize,
    /// How many more commands there are than forms, but for case and spaces:
    /// they differ from others in numbers only, or in a GUID that was made up
    /// for a folder under Temp. A page has to say so.
    pub numbers_only: usize,
    /// One text for each of at most 5 forms, the latest, with the number of
    /// members of that form. The rarest first, the latest first among equals.
    pub shown: Vec<(String, usize)>,
}

/// A text of a member, its form, and when that member was.
type Told<'a> = (&'a str, String, DateTime<Utc>);

impl Listed {
    /// How many forms have no text here. A page has to say so.
    pub fn forms_more(&self) -> usize {
        self.forms.saturating_sub(self.shown.len())
    }

    fn of<'a>(texts: impl Iterator<Item = Told<'a>>) -> Listed {
        let mut different: HashSet<&str> = HashSet::new();
        let mut commands: HashSet<String> = HashSet::new();
        let mut forms: HashMap<String, (usize, DateTime<Utc>, &str)> = HashMap::new();
        for (text, form, time) in texts.filter(|(text, ..)| !text.is_empty()) {
            different.insert(text);
            commands.insert(plain(text));
            let known = forms.entry(form).or_insert((0, time, text));
            known.0 += 1;
            if time >= known.1 {
                (known.1, known.2) = (time, text);
            }
        }
        let mut found: Vec<_> = forms.into_values().collect();
        found.sort_by_key(|&(count, time, text)| (count, Reverse(time), text));
        let forms = found.len();
        let shown = found.into_iter().take(SHOWN);
        Listed {
            different: different.len(),
            forms,
            numbers_only: commands.len().saturating_sub(forms),
            shown: shown.map(|(n, _, text)| (text.to_owned(), n)).collect(),
        }
    }
}

/// `line` in lower case, with one space where there is any.
pub(super) fn plain(line: &str) -> String {
    let words: Vec<String> = words(line).map(str::to_lowercase).collect();
    words.join(" ")
}

/// `line` without what programs number their work with, if not `exact`. Paths,
/// names of files and addresses stay whole, as they say what was done and to
/// whom.
fn form(line: &str, exact: bool) -> String {
    let mut out = String::with_capacity(line.len());
    for word in words(line) {
        if out.ends_with(|c: char| !c.is_whitespace()) {
            out.push(' ');
        }
        if names_a_file(word) {
            out.push_str(&path_form(word));
        } else if exact {
            out.push_str(&word.to_lowercase());
        } else {
            mask(word, &mut out);
        }
    }
    out
}

/// The words of a line. What is in quotes belongs to one.
fn words(line: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let words = line.split(move |c: char| {
        quoted ^= c == '"';
        c.is_whitespace() && !quoted
    });
    words.filter(|word| !word.is_empty())
}

/// Whether there is a path, a URL or the name of a file in a word: `/x` is a
/// switch, `/x/y` and `a.exe` are not.
fn names_a_file(word: &str) -> bool {
    let inner = word.trim_start_matches(['"', '\'', '/']);
    if word.contains('\\') || inner.contains('/') {
        return true;
    }
    let mut parts = word.split('.');
    let mut before = parts.next().unwrap_or("");
    parts.any(|part| {
        let named = before.ends_with(|c: char| c.is_alphanumeric() || c == '_');
        before = part;
        let end = part.find(|c: char| !c.is_ascii_alphanumeric());
        let extension = &part[..end.unwrap_or(part.len())];
        named && extension.len() <= 5 && extension.starts_with(|c: char| c.is_ascii_alphabetic())
    })
}

/// A word with a path in it. Installers make up a GUID for a folder under
/// Temp; anywhere else, it says which class or program is meant.
fn path_form(word: &str) -> String {
    let word = word.to_lowercase();
    let mut out = String::with_capacity(word.len());
    let mut rest = &*word;
    let mut in_temp = false;
    while let Some(c) = rest.chars().next() {
        let is_temp = |folder: &&&str| rest.starts_with(**folder);
        let mut size = c.len_utf8();
        if let Some(folder) = [r"\temp\", r"%temp%\"].iter().find(is_temp) {
            in_temp = true;
            size = folder.len();
        } else if matches!(c, '"' | '\'' | ',' | ';' | '=' | '|' | '&' | '<' | '>')
            || c.is_whitespace()
        {
            in_temp = false;
        } else if let Some(after) = after_guid(rest).filter(|_| in_temp) {
            out.push('#');
            rest = after;
            continue;
        }
        let (taken, after) = rest.split_at(size);
        out.push_str(taken);
        rest = after;
    }
    out
}

/// Adds `text` to `out` with a `#` for each number, time and run of
/// hexadecimal digits. Addresses, GUIDs and names, as of hosts, stay.
fn mask(text: &str, out: &mut String) {
    let is_of_name = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.');
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let end = |is: &dyn Fn(char) -> bool| rest.find(|c| !is(c)).unwrap_or(rest.len());
        let address = address_at(rest);
        let (size, shown) = if address > 0 {
            (address, true)
        } else if let Some(after) = after_guid(rest) {
            (rest.len() - after.len(), true)
        } else if c.is_alphanumeric() {
            let name = end(&is_of_name);
            if rest[name..].starts_with("::") {
                // An address right behind a letter, as in `-hfe80::1`.
                (end(&|c| is_of_name(c) || c == ':'), true)
            } else {
                (name, !is_number(&rest[..name]))
            }
        } else {
            (c.len_utf8(), true)
        };
        let (taken, after) = rest.split_at(size);
        if shown {
            out.push_str(&taken.to_lowercase());
        } else {
            out.push('#');
        }
        rest = after;
    }
}

/// Whether what could be a name is a number, a time, or a long run of
/// hexadecimal digits: `17`, `0x1a`, `2026-02-22T10`, `a3f9c012`. The start of
/// an address, as in `10.0.5.%i`, is none.
fn is_number(text: &str) -> bool {
    let is_part = |part: &str| part.len() <= 3 && part.bytes().all(|b| b.is_ascii_digit());
    if text.split('.').count() > 2 && text.split('.').all(is_part) {
        return false;
    }
    let is_hex = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit());
    let has_digit = text.bytes().any(|b| b.is_ascii_digit());
    let is_of_time = |b: u8| b.is_ascii_digit() || b"-_.TtZz".contains(&b);
    text.starts_with(|c: char| c.is_ascii_digit()) && text.bytes().all(is_of_time)
        || text.len() >= HEX && has_digit && is_hex(text)
        || text.strip_prefix("0x").is_some_and(is_hex)
}

/// The length of the address that `text` begins with, or 0. Four numbers are
/// one whatever their size, as programs read `010.0.0.1`, too.
fn address_at(text: &str) -> usize {
    let is_of = |b: &u8| b.is_ascii_hexdigit() || matches!(b, b':' | b'.');
    let run = text.bytes().take(LONGEST_ADDRESS + 1).take_while(is_of);
    let run = text[..run.count()].trim_end_matches('.');
    if run.parse::<Ipv6Addr>().is_ok() {
        return run.len();
    }
    let four = run.split(':').next().unwrap_or(run);
    let parts: Vec<&str> = four.split('.').collect();
    let is_number =
        |part: &&str| matches!(part.len(), 1..=3) && part.bytes().all(|b| b.is_ascii_digit());
    if parts.len() == 4 && parts.iter().all(is_number) {
        four.len()
    } else {
        0
    }
}

/// [`mask`] for what is no command, where a path tells no more than its form.
pub(crate) fn masked(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    mask(text, &mut out);
    out
}

/// What follows a GUID that `text` begins with.
fn after_guid(text: &str) -> Option<&str> {
    let (start, after) = text.split_at_checked(36)?;
    let mut bytes = start.bytes().enumerate();
    let is_guid = bytes.all(|(at, b)| match at {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    });
    is_guid.then_some(after)
}

/// Actions that differ in nothing but their time and what is listed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fold {
    pub host: String,
    pub kind: ActionKind,
    pub session: Option<String>,
    /// The logon they ran in, when `session` is not known.
    pub logon: Option<LogonId>,
    /// The boot, where that logon ID can be another logon in another one.
    pub boot: Option<u32>,
    pub account: String,
    /// The account that these tasks are to run as.
    pub run_as: String,
    /// The program, service, task or share. "" when `names` holds more than
    /// one.
    pub name: String,
    /// Of the first member.
    pub summary: String,
    pub link: Link,
    /// The installation or task behind all of them.
    pub origin: Option<String>,
    /// The program that asked for them, or for the tasks behind them.
    pub client_image: String,
    pub routine: Option<&'static str>,
    pub collector: bool,
    pub recovered: bool,
    /// At least 1.
    pub count: usize,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    /// The `id` of each member, in the order given.
    pub ids: Vec<String>,
    pub names: Listed,
    /// What they ran; for shares, the first file of each member, or the first it
    /// wrote to. When `forms_more` is not 0, a page has to say that there are
    /// kinds of command it does not show.
    pub command_lines: Listed,
    /// How many members have no command line in the records. When that is
    /// `count`, none was recorded, and nothing says that they did the same.
    pub unrecorded: usize,
    /// The programs that started them.
    pub parents: Listed,
    /// How each is linked to its session.
    pub bases: Listed,
}

/// What stands for the origin of an action.
#[derive(PartialEq, Eq, Hash)]
enum Source<'a> {
    Origin(&'a str),
    /// In lower case.
    Client(String),
    None,
}

#[derive(PartialEq, Eq, Hash)]
struct Key<'a> {
    host: &'a str,
    session: Option<&'a str>,
    logon: Option<LogonId>,
    boot: Option<u32>,
    /// In lower case, as records differ in that.
    account: String,
    run_as: String,
    kind: ActionKind,
    /// In lower case; "" for tasks that `source` keeps together.
    name: String,
    /// Sorts of programs and accesses that are never one line.
    class: String,
    /// The form of the command, for programs whose every kind of command is a
    /// line of its own.
    form: Option<String>,
    link: &'static str,
    source: Source<'a>,
    marks: (Option<&'static str>, bool, bool),
}

struct Member<'a> {
    name: String,
    line: String,
    form: String,
    action: &'a Action,
}

/// The actions that others name as their origin.
struct Origins<'a> {
    by_id: HashMap<&'a str, &'a Action>,
    /// Each that one of its own kind names: what is installed again.
    first: HashSet<(&'a str, ActionKind)>,
}

impl<'a> Origins<'a> {
    /// The task behind an action, when it is known who asked for that task.
    fn task_of(&self, a: &Action) -> Option<&'a Action> {
        let is_new = matches!(a.kind, ActionKind::Service | ActionKind::Task);
        let task = self.by_id.get(a.origin.as_deref()?).filter(|_| !is_new)?;
        (task.kind == ActionKind::Task && !task.client_image.is_empty()).then_some(task)
    }

    fn source(&self, a: &'a Action) -> Source<'a> {
        let client = |a: &Action| Source::Client(a.client_image.to_lowercase());
        let has_client = !a.client_image.is_empty();
        if a.kind == ActionKind::Task && has_client {
            return client(a);
        }
        if let Some(task) = self.task_of(a) {
            return client(task);
        }
        match a.origin.as_deref() {
            Some(origin) => Source::Origin(origin),
            None if self.first.contains(&(&*a.id, a.kind)) => Source::Origin(&a.id),
            None if has_client => client(a),
            None => Source::None,
        }
    }
}

/// Folds actions that repeat. Each is in one fold, and the folds are in the
/// order of their first member.
///
/// Give it all actions that are to be shown, of any number of sessions: what
/// a task starts can fold only when the task is among them.
pub fn fold(actions: &[&Action]) -> Vec<Fold> {
    let again = actions
        .iter()
        .filter_map(|a| Some((a.origin.as_deref()?, a.kind)));
    let origins = Origins {
        by_id: actions.iter().map(|a| (&*a.id, *a)).collect(),
        first: again.collect(),
    };
    let mut index: HashMap<Key, usize> = HashMap::new();
    let mut folds: Vec<Vec<Member>> = Vec::new();
    for &action in actions {
        let Said { name, line, form } = said(action);
        let key = Key::of(action, (&name, &form), origins.source(action));
        let at = *index.entry(key).or_insert_with(|| {
            folds.push(Vec::new());
            folds.len() - 1
        });
        folds[at].push(Member {
            name,
            line,
            form,
            action,
        });
    }
    let folds = folds.iter().filter_map(|members| finish(members, &origins));
    let mut folds: Vec<Fold> = folds.collect();
    folds.sort_by(|a, b| (a.first, &a.ids).cmp(&(b.first, &b.ids)));
    folds
}

impl<'a> Key<'a> {
    fn of(a: &'a Action, (name, form): (&str, &str), source: Source<'a>) -> Key<'a> {
        let any_name = a.kind == ActionKind::Task && matches!(source, Source::Client(_));
        Key {
            host: &a.host,
            session: a.session.as_deref(),
            logon: a.logon.filter(|_| a.session.is_none()),
            boot: boot_of(a),
            account: a.account.to_lowercase(),
            run_as: a.run_as.to_lowercase(),
            kind: a.kind,
            name: if any_name {
                String::new()
            } else {
                name.to_lowercase()
            },
            class: class(a),
            form: is_watched(a).then(|| form.to_owned()),
            link: a.link.as_str(),
            source,
            marks: (a.routine, a.collector, a.recovered),
        }
    }
}

/// The boot of an action whose logon ID can be another logon in another boot. A
/// session is of one boot, and a built-in logon is the same in all.
fn boot_of(a: &Action) -> Option<u32> {
    let logon = a.logon.filter(|_| a.session.is_none())?;
    (!BUILT_IN.contains(&logon)).then_some(a.boot)
}

fn finish(members: &[Member], origins: &Origins) -> Option<Fold> {
    let a = members.first()?.action;
    let all = || members.iter().map(|m| m.action);
    let list = |of: fn(&'_ Action) -> &'_ str, form: fn(&str) -> String| {
        Listed::of(all().map(|a| (of(a), form(of(a)), a.time)))
    };
    let names = Listed::of(
        members
            .iter()
            .map(|m| (&*m.name, masked(&m.name), m.action.time)),
    );
    let lines = members
        .iter()
        .map(|m| (&*m.line, m.form.clone(), m.action.time));
    let origin = match origins.source(a) {
        Source::Origin(origin) => Some(origin.to_owned()),
        Source::Client(_) | Source::None => None,
    };
    let client = origins.task_of(a).unwrap_or(a);
    Some(Fold {
        host: a.host.clone(),
        kind: a.kind,
        session: a.session.clone(),
        logon: a.logon.filter(|_| a.session.is_none()),
        boot: boot_of(a),
        account: a.account.clone(),
        run_as: a.run_as.clone(),
        name: match &names.shown[..] {
            [(name, _)] if names.different == 1 => name.clone(),
            // The case of a letter makes no other name.
            _ if members
                .iter()
                .all(|m| m.name.eq_ignore_ascii_case(&members[0].name)) =>
            {
                members[0].name.clone()
            }
            _ => String::new(),
        },
        summary: a.summary.clone(),
        link: a.link,
        origin,
        client_image: client.client_image.clone(),
        routine: a.routine,
        collector: a.collector,
        recovered: a.recovered,
        count: members.len(),
        first: all().map(|a| a.time).min()?,
        last: all().map(|a| a.time).max()?,
        ids: all().map(|a| a.id.clone()).collect(),
        names,
        command_lines: Listed::of(lines),
        unrecorded: members.iter().filter(|m| m.line.is_empty()).count(),
        parents: list(|a| &a.parent_image, plain),
        bases: list(|a| &a.basis, masked),
    })
}

/// The name an action folds by, what it ran, and the form of that.
pub(super) struct Said {
    pub name: String,
    pub line: String,
    pub form: String,
}

pub(super) fn said(a: &Action) -> Said {
    // A tool can be anywhere under any name.
    let is_exact = |path: String| is_exact(&path) || is_outside(Drive::ANY, &path);
    let exact = programs(a).iter().any(|program| is_exact(path(program)));
    let line = a.command_line.trim();
    let (name, line) = match a.kind {
        // Without an image it is known by its record alone.
        ActionKind::Process if a.image.is_empty() => (a.summary.clone(), line.to_owned()),
        ActionKind::Process => (a.image.clone(), line.to_owned()),
        ActionKind::Service => (a.name.clone(), line.to_owned()),
        ActionKind::Task => {
            let content = Content::of(line);
            let execs = content.execs.iter().map(|(c, a)| format!("{c} {a}"));
            let mut form = form(&execs.collect::<Vec<_>>().join("; "), exact);
            // The ID of a class says what is loaded.
            for (class, data) in &content.handlers {
                form += &format!("; {} {data}", class.to_lowercase());
            }
            return Said {
                name: a.name.clone(),
                line: content.shown().join("; "),
                form,
            };
        }
        ActionKind::Share if a.written > 0 => (a.name.clone(), a.first_written.clone()),
        ActionKind::Share => (a.name.clone(), a.first_file.clone()),
        // Two scripts are alike only when they are the same.
        ActionKind::Script | ActionKind::Wmi => (
            format!("{}\n{}", a.summary, a.command_line),
            line.to_owned(),
        ),
        // The file is named for the program and its folder.
        ActionKind::PrefetchRun => {
            let file = a.sources.first().map_or("", |source| &source.file);
            (format!("{} ({})", a.image, file_name(file)), String::new())
        }
    };
    Said {
        name,
        form: form(&line, exact),
        line,
    }
}

/// The path of a program that is written in quotes or with a variable.
pub(crate) fn path(program: &str) -> String {
    expand(program.trim_matches('"'), 'c').to_string()
}

/// The programs that an action starts, or has Windows start.
pub(crate) fn programs(a: &Action) -> Vec<String> {
    match a.kind {
        ActionKind::Process | ActionKind::Service => vec![a.image.clone()],
        ActionKind::Task => {
            let execs = Content::of(&a.command_line).execs;
            execs.into_iter().map(|(command, _)| command).collect()
        }
        _ => Vec::new(),
    }
}

/// Whether each kind of command is a line of its own: of a shell and the like,
/// of a program in a folder that users write to, and of svchost.exe, whose
/// name says nothing. So is a class that a task loads.
fn is_watched(a: &Action) -> bool {
    let is_watched = |program: &String| {
        let path = path(program);
        is_tool(&path) || is_outside(Drive::ANY, &path) || is_named(&path, "svchost.exe")
    };
    programs(a).iter().any(is_watched)
        || a.kind == ActionKind::Task && !Content::of(&a.command_line).handlers.is_empty()
}

/// What keeps an installation of a program in a folder that users write to
/// apart from the others, and so one of a shell; and a share that was written
/// to from one that was read.
fn class(a: &Action) -> String {
    match a.kind {
        ActionKind::Service | ActionKind::Task => {}
        ActionKind::Share => {
            let written = a.written > 0;
            return if written { "written" } else { "" }.to_owned();
        }
        _ => return String::new(),
    }
    let kinds: BTreeSet<String> = programs(a).iter().map(|p| place(p)).collect();
    kinds.into_iter().collect::<Vec<_>>().join(" ")
}

fn place(program: &str) -> String {
    let path = path(program);
    let folder = if !path.contains(['\\', '/']) {
        "no folder"
    } else if is_outside(Drive::ANY, &path) {
        "outside"
    } else {
        // A copy of the Windows folder on another drive is not Windows.
        path.get(..2).unwrap_or("")
    };
    let tool = if is_tool(&path) { ", tool" } else { "" };
    format!("{folder}{tool}")
}
