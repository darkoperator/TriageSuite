//! Scheduled tasks: their records, and what their XML says they run.

use super::process::Client;
use super::text::{one_line, trimmed, SUMMARY};
use super::{ActionKind, Draft};
use crate::session::{account, clean, logon_id};
use crate::{Host, RawEvent};

/// How many programs of one task are read, which is what Windows allows.
const MAX_EXECS: usize = 32;
/// `#x10FFFF;`, and some zeros.
const LONGEST_ENTITY: usize = 16;

/// A task that was created or changed.
pub(super) struct Scheduled<'a> {
    pub draft: Draft,
    pub name: &'a str,
    /// What was done, as a basis says it.
    pub verb: &'static str,
    pub commands: Vec<String>,
    /// The process that asked for it, which Windows records since 10 1903.
    pub client: Option<Client>,
}

impl<'a> Scheduled<'a> {
    pub fn new(host: &Host, e: &'a RawEvent) -> Scheduled<'a> {
        let get = |name| clean(e.fields.get(name));
        let mut draft = Draft::new(host, e, ActionKind::Task);
        let a = &mut draft.action;
        let (verb, content) = match e.event_id {
            4698 => ("created", get("TaskContent")),
            _ => ("changed", get("TaskContentNew")),
        };
        a.account = account(get("SubjectDomainName"), get("SubjectUserName"));
        a.logon = logon_id(e, "SubjectLogonId");
        a.command_line = content.to_owned();
        let name = get("TaskName");
        let mut summary = format!("task {verb}: {name}");
        let content = Content::of(content);
        a.name = name.to_owned();
        let shown = content.shown();
        if !shown.is_empty() {
            summary += &format!(": {}", shown.join("; "));
        }
        a.summary = one_line(&summary, SUMMARY);
        a.run_as = content.run_as;
        Scheduled {
            draft,
            name,
            verb,
            commands: content.execs.iter().map(command_line).collect(),
            client: Client::of(e),
        }
    }
}

/// The program is one field, so it is quoted whatever is in it.
fn command_line((command, arguments): &(String, String)) -> String {
    let command = command.trim_matches('"');
    format!("\"{command}\" {arguments}").trim().to_owned()
}

/// What a task's XML says of what it does.
#[derive(Default)]
pub(crate) struct Content {
    /// The command and the arguments of each `Exec`.
    pub execs: Vec<(String, String)>,
    /// The class ID and the data of each `ComHandler`, which loads whatever is
    /// registered under that ID.
    pub handlers: Vec<(String, String)>,
    /// The user or the group of each `Principal`, joined with `, `.
    pub run_as: String,
}

impl Content {
    pub fn of(xml: &str) -> Content {
        let (mut execs, mut handlers, mut run_as) = (Vec::new(), Vec::new(), Vec::new());
        for (container, (first, second)) in parts(xml) {
            match container {
                Container::Exec if execs.len() < MAX_EXECS => execs.push((first, second)),
                Container::Handler if handlers.len() < MAX_EXECS => {
                    handlers.push((first, second));
                }
                Container::Principal if !run_as.contains(&first) => run_as.push(first),
                _ => {}
            }
        }
        Content {
            execs,
            handlers,
            run_as: run_as.join(", "),
        }
    }

    /// What it runs, each as a reader would write it.
    pub fn shown(&self) -> Vec<String> {
        let line =
            |start: &str, (a, b): &(String, String)| format!("{start}{a} {b}").trim().to_owned();
        let execs = self.execs.iter().map(|run| line("", run));
        let handlers = self.handlers.iter().map(|run| line("COM handler ", run));
        execs.chain(handlers).collect()
    }
}

/// The elements of a task that say what it does, or for whom.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    Exec,
    Handler,
    Principal,
}

impl Container {
    fn named(name: &str) -> Option<Container> {
        match name {
            "Exec" => Some(Container::Exec),
            "ComHandler" => Some(Container::Handler),
            "Principal" => Some(Container::Principal),
            _ => None,
        }
    }
}

/// Each such element of a task's XML that has the first of its two texts. It
/// reads what it can of XML that is cut or not well formed.
fn parts(xml: &str) -> Vec<(Container, (String, String))> {
    let whole;
    let mut rest = xml;
    // Text that was not decoded when it was read.
    if !xml.contains('<') {
        whole = decoded(xml);
        rest = &whole;
    }
    let mut found = Vec::new();
    let mut open: Option<(Container, (String, String))> = None;
    // The element that text belongs to.
    let mut within = "";
    while !rest.is_empty() {
        let (text, markup) = rest.split_at(rest.find('<').unwrap_or(rest.len()));
        let data = markup.strip_prefix("<![CDATA[");
        let data = data.map(|data| data.split_once("]]>").unwrap_or((data, "")));
        let into =
            open.as_mut()
                .and_then(|(container, (first, second))| match (container, within) {
                    (Container::Exec, "Command")
                    | (Container::Handler, "ClassId")
                    | (Container::Principal, "UserId" | "GroupId") => Some(first),
                    (Container::Exec, "Arguments") | (Container::Handler, "Data") => Some(second),
                    _ => None,
                });
        if let Some(into) = into {
            into.push_str(&decoded(text));
            into.push_str(data.map_or("", |(raw, _)| raw));
        }
        if let Some((_, after)) = data {
            rest = after;
            continue;
        }
        if let Some(comment) = markup.strip_prefix("<!--") {
            rest = comment.split_once("-->").map_or("", |(_, after)| after);
            continue;
        }
        let (tag, after) = markup.split_once('>').unwrap_or((markup, ""));
        rest = after;
        let tag = tag.trim_start_matches('<');
        let (closes, tag) = match tag.strip_prefix('/') {
            Some(tag) => (true, tag),
            None => (tag.ends_with('/'), tag),
        };
        let end = tag.find(|c: char| c.is_whitespace() || c == '/');
        let name = &tag[..end.unwrap_or(tag.len())];
        let name = name.rsplit(':').next().unwrap_or(name);
        within = if closes { "" } else { name };
        if let Some(container) = Container::named(name) {
            found.extend(open.take());
            open = (!closes).then(|| (container, Default::default()));
        }
    }
    found.extend(open);
    let trimmed = |(container, (a, b)): (Container, (String, String))| {
        // A blank after the program is a part of its path, unless the XML is
        // laid out in lines.
        let after = &a[a.trim_end().len()..];
        let a = if container == Container::Exec && !after.contains(['\r', '\n']) {
            a.trim_start()
        } else {
            trimmed(&a)
        };
        (container, (a.to_owned(), b.trim().to_owned()))
    };
    let found = found.into_iter().map(trimmed);
    found
        .filter(|(_, (first, _))| !first.trim().is_empty())
        .collect()
}

/// `text` with its entities as characters, and what is none left as it is.
fn decoded(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let mut name = rest[1..].char_indices().take(LONGEST_ENTITY);
        let end = name.find(|&(_, c)| c == ';').map(|(end, _)| end);
        let entity = end.and_then(|end| {
            let (name, after) = (&rest[1..][..end], &rest[1..][end + 1..]);
            let number = |digits, radix| char::from_u32(u32::from_str_radix(digits, radix).ok()?);
            let c = match name {
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "amp" => '&',
                _ => match name.strip_prefix("#x") {
                    Some(digits) => number(digits, 16)?,
                    None => number(name.strip_prefix('#')?, 10)?,
                },
            };
            Some((c, after))
        });
        match entity {
            Some((c, after)) => {
                out.push(c);
                rest = after;
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
pub(super) fn execs(xml: &str) -> Vec<String> {
    Content::of(xml).execs.iter().map(command_line).collect()
}
