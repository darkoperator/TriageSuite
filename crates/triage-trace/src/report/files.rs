//! `trace.json` and the four CSV files. One row type serves both, so neither
//! can lack what the other says. Every row is written: folding is the page's.

use super::{clock, count, link_of, Gap, NextHost, Trace};
use crate::action::text::{is_unsafe, one_line, SUMMARY};
use crate::session::{self, Tie};
use crate::{
    Action, ActionKind, Edge, EdgeState, Link, LogonId, Maker, Method, Partial, Session, SourceRef,
    Target,
};
use chrono::{DateTime, Utc};
use serde::ser::{SerializeMap, Serializer};
use serde::Serialize;
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use triage_core::output::dataset::CsvSink;
use triage_core::timestamp::dt_to_iso8601;

/// How many of its sources a CSV row names. A spreadsheet cell has limits,
/// and one edge can rest on thousands of failures; the JSON has them all.
const CSV_SOURCES: usize = 20;

/// The name and the header line of each CSV file.
pub const CSV_FILES: [(&str, &str); 4] = [
    ("sessions.csv", SESSION_COLUMNS),
    ("actions.csv", ACTION_COLUMNS),
    ("edges.csv", EDGE_COLUMNS),
    ("gaps.csv", GAP_COLUMNS),
];

/// Writes the report to `dir`, which is made if need be. It never replaces a
/// file: all are made before one is written, and those of a run that fails are
/// taken away again. `trace.json` is written last, so that where it is whole,
/// the rest is too.
pub fn write(trace: &Trace, dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| named(dir, &e))?;
    let mut made = Vec::new();
    let done = write_all(trace, dir, &mut made);
    if done.is_err() {
        for path in made {
            // The first error is the one to tell.
            let _ = std::fs::remove_file(path);
        }
    }
    done
}

/// `made` gets the path of each file that this made.
fn write_all(trace: &Trace, dir: &Path, made: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut create = |name: &str| {
        let path = dir.join(name);
        let file = File::create_new(&path).map_err(|e| named(&path, &e))?;
        made.push(path.clone());
        Ok::<_, io::Error>((BufWriter::new(file), path))
    };
    let [sessions_csv, actions_csv, edges_csv, gaps_csv] = CSV_FILES;
    let (sessions, of_sessions) = create(sessions_csv.0)?;
    let (actions, of_actions) = create(actions_csv.0)?;
    let (edges, of_edges) = create(edges_csv.0)?;
    let (gaps, of_gaps) = create(gaps_csv.0)?;
    let (json, of_json) = create("trace.json")?;
    let listed = listed(trace);
    let rows = trace.sessions.iter().map(|s| SessionRow::of(trace, s));
    write_csv(sessions, sessions_csv.1, rows).map_err(|e| named(&of_sessions, &e))?;
    let rows = trace.actions.iter().map(|a| ActionRow::of(a, &listed));
    write_csv(actions, actions_csv.1, rows).map_err(|e| named(&of_actions, &e))?;
    let rows = trace.edges.iter().map(|e| EdgeRow::of(trace, e));
    write_csv(edges, edges_csv.1, rows).map_err(|e| named(&of_edges, &e))?;
    let rows = trace.gaps.iter().map(GapRow::of);
    write_csv(gaps, gaps_csv.1, rows).map_err(|e| named(&of_gaps, &e))?;
    write_json(trace, json).map_err(|e| named(&of_json, &e))
}

fn named(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// The IDs of the actions that have a row.
fn listed(trace: &Trace) -> HashSet<&str> {
    trace.actions.iter().map(|a| &*a.id).collect()
}

/// The document of `trace.json`, one row at a time.
pub fn write_json(trace: &Trace, mut out: impl Write) -> io::Result<()> {
    let mut sink = serde_json::Serializer::with_formatter(&mut out, Escaped);
    Document(trace).serialize(&mut sink)?;
    out.write_all(b"\n")?;
    out.flush()
}

/// JSON whose text can go to a terminal: what a control or a character that
/// changes how others are shown would do there is not done. A reader gets the
/// same values.
struct Escaped;

impl serde_json::ser::Formatter for Escaped {
    fn write_string_fragment<W>(&mut self, out: &mut W, fragment: &str) -> io::Result<()>
    where
        W: ?Sized + Write,
    {
        let mut rest = fragment;
        while let Some((at, c)) = rest.char_indices().find(|&(_, c)| is_unsafe(c)) {
            out.write_all(&rest.as_bytes()[..at])?;
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(out, "\\u{unit:04x}")?;
            }
            rest = &rest[at + c.len_utf8()..];
        }
        out.write_all(rest.as_bytes())
    }
}

/// `columns` heads a file that has no rows.
fn write_csv<R: Serialize>(
    mut out: impl Write,
    columns: &str,
    rows: impl Iterator<Item = R>,
) -> io::Result<()> {
    let mut rows = rows.peekable();
    if rows.peek().is_none() {
        writeln!(out, "{columns}")?;
        return out.flush();
    }
    let mut sink = CsvSink::new(out);
    for row in rows {
        sink.write(&row)?;
    }
    sink.finish()
}

struct Document<'a>(&'a Trace);

impl Serialize for Document<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Window {
            start_utc: Option<String>,
            end_utc: Option<String>,
        }
        #[derive(Serialize)]
        struct Seen<'a> {
            name: &'a str,
            count: u32,
        }
        let t = self.0;
        let seen = t.also_seen.iter().map(|(name, count)| Seen {
            name,
            count: *count,
        });
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("schema_version", &t.schema_version)?;
        map.serialize_entry("lead", &t.lead)?;
        map.serialize_entry("user", &t.user)?;
        let window = Window {
            start_utc: t.window.start.map(dt_to_iso8601),
            end_utc: t.window.end.map(dt_to_iso8601),
        };
        map.serialize_entry("window", &window)?;
        map.serialize_entry("collected", &t.collected)?;
        map.serialize_entry("unread_logs", &t.unread_logs)?;
        map.serialize_entry("unread_sources", &t.unread_sources)?;
        map.serialize_entry("next", &Rows(|| t.next.iter().map(NextRow::of)))?;
        map.serialize_entry("also_seen", &Rows(|| seen.clone()))?;
        map.serialize_entry("gaps", &Rows(|| t.gaps.iter().map(GapRow::of)))?;
        let listed = listed(t);
        let sessions = || t.sessions.iter().map(|s| SessionRow::of(t, s));
        map.serialize_entry("sessions", &Rows(sessions))?;
        map.serialize_entry(
            "actions",
            &Rows(|| t.actions.iter().map(|a| ActionRow::of(a, &listed))),
        )?;
        map.serialize_entry("edges", &Rows(|| t.edges.iter().map(|e| EdgeRow::of(t, e))))?;
        map.end()
    }
}

/// A list whose rows are made as they are written.
struct Rows<F>(F);

impl<F, I> Serialize for Rows<F>
where
    F: Fn() -> I,
    I: Iterator,
    I::Item: Serialize,
{
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq((self.0)())
    }
}

/// Whether a row goes to a CSV file, where a list has to be one cell. Serde
/// gives no hint of the format; `triage_core`'s `DotNetBool` tells it this way
/// too.
fn is_csv<S>() -> bool {
    std::any::type_name::<S>().contains("csv::")
}

/// A list in JSON, and its items with `; ` between them in CSV.
struct Many<T>(Vec<T>);

impl<T: Serialize + fmt::Display> Serialize for Many<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !is_csv::<S>() {
            return s.collect_seq(&self.0);
        }
        let texts: Vec<String> = self.0.iter().map(T::to_string).collect();
        s.serialize_str(&texts.join("; "))
    }
}

/// All of a row's sources in JSON, the first in CSV.
struct Sources<'a>(&'a [SourceRef]);

impl Serialize for Sources<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Source<'a> {
            host: &'a str,
            file: &'a str,
            channel: Option<&'a str>,
            event_id: Option<u32>,
            record_id: Option<u64>,
            time_utc: Option<String>,
        }
        if !is_csv::<S>() {
            return s.collect_seq(self.0.iter().map(|source| Source {
                host: &source.host,
                file: &source.file,
                channel: source.channel.as_deref(),
                event_id: source.event_id,
                record_id: source.record_id,
                time_utc: source.time.map(time),
            }));
        }
        let mut texts: Vec<String> = self.0.iter().take(CSV_SOURCES).map(cited).collect();
        let more = self.0.len().saturating_sub(CSV_SOURCES);
        if more > 0 {
            texts.push(format!("{more} more in trace.json"));
        }
        s.serialize_str(&texts.join("; "))
    }
}

/// The programs that made a connection: each with its fields in JSON, the
/// first as text in CSV.
struct Makers<'a>(&'a [Maker]);

impl Serialize for Makers<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Row<'a> {
            program: &'a str,
            account: &'a str,
            logon: Option<String>,
            pid: Option<u32>,
            service: bool,
            credentials_only: bool,
        }
        if !is_csv::<S>() {
            return s.collect_seq(self.0.iter().map(|by| Row {
                program: &by.program,
                account: &by.account,
                logon: by.logon.map(hex),
                pid: by.pid,
                service: by.service,
                credentials_only: by.credentials_only,
            }));
        }
        let mut texts: Vec<String> = self.0.iter().take(CSV_SOURCES).map(maker).collect();
        let more = self.0.len().saturating_sub(CSV_SOURCES);
        if more > 0 {
            texts.push(format!("{more} more in trace.json"));
        }
        s.serialize_str(&texts.join("; "))
    }
}

/// `mstsc.exe as CORP\bob, logon 0x5a1f2, process 4660`.
fn maker(by: &Maker) -> String {
    let or = |text: &str, unknown: &str| if text.is_empty() { unknown } else { text }.to_owned();
    let mut text = or(&by.program, "a program that is not recorded");
    text += &format!(" as {}", or(&by.account, "an account that is not recorded"));
    if let Some(logon) = by.logon {
        text += &format!(", logon {}", hex(logon));
    }
    if let Some(pid) = by.pid {
        text += &format!(", process {pid}");
    }
    if by.service {
        text += ", a service";
    }
    if by.credentials_only {
        text += ", only gave credentials";
    }
    text
}

/// `WS01 Security 4624 #123`, or the file of what is no event.
fn cited(source: &SourceRef) -> String {
    match (&source.channel, source.event_id, source.record_id) {
        (Some(channel), Some(event), Some(record)) => {
            format!("{} {channel} {event} #{record}", source.host)
        }
        _ => format!("{} {}", source.host, source.file),
    }
}

/// As event records write it: JSON numbers lose the last digits of a big one.
fn hex(logon: LogonId) -> String {
    format!("{:#x}", logon.0)
}

fn time(time: DateTime<Utc>) -> String {
    dt_to_iso8601(time)
}

fn methods<'a>(of: impl IntoIterator<Item = &'a Method>) -> Many<&'static str> {
    Many(of.into_iter().map(|method| method.as_str()).collect())
}

/// How many returns a session has at most that nothing but a name ties to it.
const RETURNS: usize = 20;

const SESSION_COLUMNS: &str =
    "id,host,time_utc,kind,summary,account,link,basis,routine,end_utc,end_certain,logon,boot,\
failed,reconnect,known_by,returned_to,windows_session,taken_up,disconnected,signed_out,remote,methods,by_time,from_ip,from_host,from_name,client_name,address_by_time,logon_type,auth,elevated,\
asked_by,linked_logon,outbound_account,sid,logon_guid,recovered,ambiguous_with,ambiguous_more,source_count,\
sources";

#[derive(Serialize)]
struct SessionRow<'a> {
    id: &'a str,
    host: &'a str,
    time_utc: String,
    kind: &'static str,
    summary: String,
    account: &'a str,
    /// `null` where the records give no logon ID to link by.
    link: Option<&'static str>,
    basis: String,
    routine: Option<&'static str>,
    end_utc: Option<String>,
    end_certain: bool,
    logon: Option<String>,
    /// The boot it was in, counted by host: a logon ID means something in one.
    boot: u32,
    failed: bool,
    /// Somebody came back to a session that was there: no new logon.
    reconnect: bool,
    /// The only record of a session that nothing shows the beginning of.
    known_by: Option<&'static str>,
    /// The logon whose desktop that is, by the ID in a 4778.
    returned_to: Option<String>,
    /// The number of its desktop.
    windows_session: Option<u32>,
    /// When and from where somebody took up its desktop again, those of before
    /// the window, too.
    taken_up: Many<String>,
    /// When somebody was disconnected from its desktop, by the records that are
    /// tied to it.
    disconnected: Many<String>,
    /// When its user signed out of the desktop.
    signed_out: Option<String>,
    remote: bool,
    methods: Many<&'static str>,
    by_time: Many<&'static str>,
    from_ip: Option<String>,
    from_host: Option<&'a str>,
    from_name: &'a str,
    /// What the client of a return calls itself.
    client_name: &'a str,
    address_by_time: bool,
    logon_type: Option<u32>,
    auth: &'a str,
    elevated: bool,
    /// The logon on the host whose program asked for it, as `runas` does.
    asked_by: Option<String>,
    linked_logon: Option<String>,
    outbound_account: Option<&'a str>,
    sid: &'a str,
    logon_guid: Option<&'a str>,
    recovered: bool,
    ambiguous_with: Many<&'a str>,
    ambiguous_more: u32,
    source_count: usize,
    sources: Sources<'a>,
}

impl<'a> SessionRow<'a> {
    fn of(trace: &'a Trace, s: &'a Session) -> SessionRow<'a> {
        let by_time = !s.by_time.is_empty()
            || s.address_by_time
            || s.recovered
            || !s.ambiguous_with.is_empty();
        let link = if by_time { "time_only" } else { "exact" };
        let from_host = trace.clients.get(&s.id).map(String::as_str);
        SessionRow {
            id: &s.id,
            host: &s.host,
            time_utc: time(s.start),
            kind: "session",
            summary: session_summary(s, from_host),
            account: &s.account,
            link: s.key.map(|_| link),
            basis: session_basis(s),
            routine: s.routine,
            end_utc: s.end.map(time),
            end_certain: s.end_certain,
            logon: s.key.map(|key| hex(key.logon)),
            boot: s.boot,
            failed: s.failed,
            reconnect: s.reconnect,
            known_by: s.partial.map(|partial| match partial {
                Partial::End => "its end",
                Partial::Connection => "a connection with no desktop",
            }),
            returned_to: s.returned_to.map(hex),
            windows_session: s.desktop,
            taken_up: taken_up(trace, s),
            disconnected: Many(s.disconnected.iter().copied().map(time).collect()),
            signed_out: s.signed_out.map(time),
            remote: s.is_remote(),
            methods: methods(&s.methods),
            by_time: methods(&s.by_time),
            from_ip: s.from_ip.map(|ip| ip.to_string()),
            from_host,
            from_name: &s.from_name,
            client_name: &s.client_name,
            address_by_time: s.address_by_time,
            logon_type: s.logon_type,
            auth: &s.auth,
            elevated: s.elevated,
            asked_by: s.asked_by.map(hex),
            linked_logon: s.linked.map(hex),
            outbound_account: s.outbound_account.as_deref(),
            sid: &s.sid,
            logon_guid: s.logon_guid.as_deref(),
            recovered: s.recovered,
            ambiguous_with: Many(s.ambiguous_with.iter().map(String::as_str).collect()),
            ambiguous_more: s.ambiguous_more,
            source_count: s.sources.len(),
            sources: Sources(&s.sources),
        }
    }
}

/// The returns to a desktop: all that records tie to it, and the last of those
/// that are of its user alone.
fn taken_up(trace: &Trace, s: &Session) -> Many<String> {
    let returns = s.returns();
    let by_name = returns.iter().filter(|back| back.tie == Tie::Account);
    let mut before = by_name.count().saturating_sub(RETURNS);
    let more = (before > 0).then(|| format!("+{before} more before, by the account name only"));
    let shown = returns.into_iter().filter(|back| {
        let is_cut = back.tie == Tie::Account && before > 0;
        before -= usize::from(is_cut);
        !is_cut
    });
    let shown = shown.map(|back| {
        let from = back.client(trace.clients.get(&back.id).map(String::as_str));
        let from = match (back.is_here, &*from) {
            (true, _) => "at the host itself".to_owned(),
            (_, "") => "from a computer the records do not name".to_owned(),
            (_, from) if back.address_by_time => format!("from {from} (the address by time only)"),
            (_, from) => format!("from {from}"),
        };
        let until = if back.is_end { "until " } else { "" };
        let how = match back.tie {
            Tie::Logon => "by the logon ID",
            Tie::Desktop => "by the number of the desktop",
            Tie::Time => "perhaps, by the number of a desktop that is the logon's by time only",
            Tie::Number => "perhaps, by the number of the desktop only",
            Tie::Account => "perhaps, by the account name only",
        };
        one_line(
            &format!("{until}{} {from}, {how}: {}", time(back.at), back.id),
            SUMMARY,
        )
    });
    Many(more.into_iter().chain(shown).collect())
}

fn who(s: &Session) -> &str {
    if s.account.is_empty() {
        "an account that is not recorded"
    } else {
        &s.account
    }
}

/// `CORP\bob came in from 10.0.4.9 (JUMP1), WinRM, logon 0x5a1f2`.
fn session_summary(s: &Session, from_host: Option<&str>) -> String {
    let who = who(s);
    let client = client(s, from_host);
    let from = match (client.is_empty(), s.reconnect && s.is_remote()) {
        (true, true) => " from a computer the records do not name".to_owned(),
        (true, false) => String::new(),
        _ => format!(" from {client}"),
    };
    let verb = match (s.failed, s.reconnect) {
        _ if s.partial == Some(Partial::Connection) => "connected, with no desktop recorded,",
        _ if s.partial == Some(Partial::End) && !s.is_remote() => {
            "left a desktop at the host itself"
        }
        _ if s.partial == Some(Partial::End) => "was disconnected from an RDP session, used",
        (true, _) => "failed to log on",
        (_, true) if !s.is_remote() => "took up a desktop again at the host itself",
        (_, true) => "reconnected to an RDP session",
        _ if s.is_unsourced_desktop() => "logged on at a desktop, from where is not recorded",
        _ if s.at_screen && s.key.is_none() => "logged on at the host itself",
        _ => "logged on",
    };
    let methods: Vec<&str> = s.methods.iter().map(|method| method.as_str()).collect();
    let mut text = format!("{who} {verb}{from}");
    if !s.reconnect && !s.is_unsourced_desktop() {
        text += &match s.logon_type {
            // What Windows has a type for, and no record says more of.
            Some(kind) if s.methods.iter().eq([&Method::Other]) => format!(", logon type {kind}"),
            _ => format!(", {}", methods.join(" and ")),
        };
    }
    if let Some(key) = s.key {
        text += &format!(", logon {}", hex(key.logon));
    }
    one_line(&text, SUMMARY)
}

/// Where a session came from, as far as the records say. "" when they do not.
pub(super) fn client(s: &Session, from_host: Option<&str>) -> String {
    let mut names = [&s.from_name, &s.client_name].into_iter();
    let name = names.find(|name| !name.is_empty());
    session::client(s.from_ip, from_host, name.map_or("", String::as_str))
}

/// The records of process starts that a session rests on.
fn processes(s: &Session) -> String {
    let mut logs: Vec<(String, Vec<String>)> = Vec::new();
    for source in &s.sources {
        let (Some(id @ (1 | 4688)), Some(record)) = (source.event_id, source.record_id) else {
            continue;
        };
        let log = format!("{} {id}", source.channel.as_deref().unwrap_or(""));
        match logs.iter_mut().find(|(known, _)| *known == log) {
            Some((_, records)) => records.push(record.to_string()),
            None => logs.push((log, vec![record.to_string()])),
        }
    }
    let of = |(log, records): (String, Vec<String>)| {
        let s = if records.len() > 1 { "s" } else { "" };
        format!("{log}, record{s} {}", records.join(" and "))
    };
    let logs: Vec<String> = logs.into_iter().map(of).collect();
    logs.join(" and ")
}

fn session_basis(s: &Session) -> String {
    let mut basis = Vec::new();
    let record = s.sources.first().map_or_else(String::new, |source| {
        let channel = source.channel.as_deref().unwrap_or("");
        let id = source.event_id.map_or(String::new(), |id| id.to_string());
        format!("{channel} {id}")
    });
    basis.push(match (s.failed, s.key) {
        (true, _) => format!("{record}, a failed logon, which has no session"),
        (false, Some(_)) => record,
        (false, None) => format!("{record}, which gives no logon ID"),
    });
    match s.partial {
        Some(Partial::End) => basis.push(
            "the record of the end of a session: no record shows since when it was from there"
                .to_owned(),
        ),
        Some(Partial::Connection) => basis.push(
            "a connection with no record of a desktop within 60 s: it proves no logon".to_owned(),
        ),
        None => {}
    }
    if s.reconnect && s.partial.is_none() {
        basis.push("the session was there before, and what ran in it can be older".to_owned());
    }
    if !s.out_of_place.is_empty() {
        basis.push(s.out_of_place.clone());
    }
    if !s.called.is_empty() {
        basis.push(s.called.clone());
    }
    if let Some(logon) = s.returned_to {
        let logon = hex(logon);
        let is_back = |source: &SourceRef| source.event_id == Some(4778);
        let is_back = s.sources.iter().any(is_back);
        let record = if is_back { 4778 } else { 4779 };
        basis.push(format!(
            "the desktop is that of logon {logon}, by Security {record}"
        ));
    }
    if s.methods.contains(&Method::PsDirect) {
        basis.push(
            "PowerShell Direct by the process that asked for the logon: it is from the Hyper-V \
             host, which no record names"
                .to_owned(),
        );
    } else if s.by_service {
        basis.push(
            "a service of Windows asked for the logon, and nothing says for whom: it is not that \
             of the logon screen"
                .to_owned(),
        );
    }
    if let Some(asked) = s.asked_by_sshd {
        basis.push(asked.as_str().to_owned());
    }
    if !s.looked_up.is_empty() {
        let logons: Vec<String> = s.looked_up.iter().map(|&id| hex(id)).collect();
        let logons = logons.join(" and ");
        basis.push(format!("logon {logons} was only to look up the user"));
    }
    if let Some(by) = &s.key_by {
        basis.push(format!("the logon ID by {}: {}", processes(s), by.basis));
    }
    // What is said of the logon ID says why an SSH login is only likely.
    let by_time = s.by_time.iter();
    let by_time = by_time.filter(|&&method| method != Method::Ssh || s.key_by.is_none());
    let by_time: Vec<&str> = by_time.map(|method| method.as_str()).collect();
    if !by_time.is_empty() {
        let by_time = by_time.join(" and ");
        basis.push(format!("{by_time} by records near in time"));
    }
    if s.address_by_time {
        basis.push("the address by a record near in time".to_owned());
    }
    if !s.other_ips.is_empty() {
        let others: Vec<String> = s.other_ips.iter().map(|ip| ip.to_string()).collect();
        let others = others.join(", ");
        basis.push(format!("other records of it have the address {others}"));
    }
    if s.desktop_by_time {
        let joined = "joined to the record of its desktop by time alone";
        basis.push(joined.to_owned());
    }
    if !s.ambiguous_with.is_empty() {
        let others = s.ambiguous_with.len() + s.ambiguous_more as usize;
        let least = if s.ambiguous_more > 0 {
            "at least "
        } else {
            ""
        };
        basis.push(format!("can be the same login as {least}{others} others"));
    }
    if let Some(end) = s.end.filter(|_| !s.end_certain) {
        basis.push(format!("its end, {}, is not certain", clock(end)));
    }
    if s.recovered {
        basis.push("known only from recovered records".to_owned());
    }
    basis.join("; ")
}

const ACTION_COLUMNS: &str =
    "id,host,time_utc,kind,summary,account,account_sid,link,basis,routine,session,logon,boot,from_ip,name,\
run_as,first_file,first_written,written,image,parent_image,client_image,command_line,pid,parent,\
parent_listed,origin,origin_listed,recovered,collector,source_count,sources";

#[derive(Serialize)]
struct ActionRow<'a> {
    id: &'a str,
    host: &'a str,
    time_utc: String,
    kind: &'static str,
    summary: &'a str,
    account: &'a str,
    account_sid: &'a str,
    link: Option<&'static str>,
    basis: &'a str,
    routine: Option<&'static str>,
    session: Option<&'a str>,
    logon: Option<String>,
    boot: u32,
    /// Of a share, by its own record.
    from_ip: Option<String>,
    name: &'a str,
    /// Of a task.
    run_as: &'a str,
    /// Of a share, like the next two.
    first_file: &'a str,
    first_written: &'a str,
    /// How many accesses were to write; `null` for what is no share.
    written: Option<u32>,
    image: &'a str,
    parent_image: &'a str,
    client_image: &'a str,
    /// As the records give it: a cell that begins with `=` stays so.
    command_line: &'a str,
    pid: Option<u32>,
    parent: Option<&'a str>,
    /// Whether that one has a row in these files. If not, it is outside of the
    /// window, or of another account.
    parent_listed: Option<bool>,
    origin: Option<&'a str>,
    origin_listed: Option<bool>,
    recovered: bool,
    collector: bool,
    source_count: usize,
    sources: Sources<'a>,
}

impl<'a> ActionRow<'a> {
    fn of(a: &'a Action, listed: &HashSet<&str>) -> ActionRow<'a> {
        let is_listed = |id: &Option<String>| id.as_deref().map(|id| listed.contains(id));
        ActionRow {
            id: &a.id,
            host: &a.host,
            time_utc: time(a.time),
            kind: a.kind.as_str(),
            summary: &a.summary,
            account: &a.account,
            account_sid: &a.account_sid,
            link: link_of(a.link, &a.session, a.logon),
            basis: &a.basis,
            routine: a.routine,
            session: a.session.as_deref(),
            logon: a.logon.map(hex),
            boot: a.boot,
            from_ip: a.from_ip.map(|ip| ip.to_string()),
            name: &a.name,
            run_as: &a.run_as,
            first_file: &a.first_file,
            first_written: &a.first_written,
            written: (a.kind == ActionKind::Share).then_some(a.written),
            image: &a.image,
            parent_image: &a.parent_image,
            client_image: &a.client_image,
            command_line: &a.command_line,
            pid: a.pid,
            parent: a.parent.as_deref(),
            parent_listed: is_listed(&a.parent),
            origin: a.origin.as_deref(),
            origin_listed: is_listed(&a.origin),
            recovered: a.recovered,
            collector: a.collector,
            source_count: a.sources.len(),
            sources: Sources(&a.sources),
        }
    }
}

const EDGE_COLUMNS: &str =
    "id,host,time_utc,kind,summary,account,link,basis,routine,last_utc,from,to,to_kind,\
state,methods,auth,connections,logons,reconnects,failures,session,logon,boot,candidates,candidates_more,\
clock_skew_secs,made_by,\
source_count,sources";

#[derive(Serialize)]
struct EdgeRow<'a> {
    id: &'a str,
    host: &'a str,
    time_utc: String,
    kind: &'static str,
    summary: String,
    account: &'a str,
    link: Option<&'static str>,
    basis: String,
    routine: Option<&'static str>,
    last_utc: String,
    from: &'a str,
    /// `null` when the target is not known.
    to: Option<String>,
    /// `host`, `address`, `service_account` or `unknown`.
    to_kind: &'static str,
    state: &'static str,
    methods: Many<&'static str>,
    auth: &'a str,
    connections: u32,
    logons: u32,
    /// How many of `logons` came back to a session that was there.
    reconnects: u32,
    failures: u32,
    session: Option<&'a str>,
    logon: Option<String>,
    /// That of the host it is from; `null` when that was not collected, or is
    /// not the lead.
    boot: Option<u32>,
    candidates: Many<String>,
    candidates_more: u32,
    clock_skew_secs: Option<i64>,
    made_by: Makers<'a>,
    source_count: usize,
    sources: Sources<'a>,
}

impl<'a> EdgeRow<'a> {
    fn of(trace: &'a Trace, e: &'a Edge) -> EdgeRow<'a> {
        let boots = trace.boots.as_ref().filter(|_| e.from == trace.lead);
        let (to, to_kind) = match &e.to {
            Target::Host(name) => (Some(name.clone()), "host"),
            Target::Address(ip) => (Some(ip.to_string()), "address"),
            Target::ServiceAccount(name) => (Some(name.clone()), "service_account"),
            Target::Unknown => (None, "unknown"),
        };
        EdgeRow {
            id: &e.id,
            host: &e.from,
            time_utc: time(e.first),
            kind: "edge",
            summary: edge_summary(e),
            account: &e.account,
            link: link_of(e.link, &e.session, e.logon),
            basis: edge_basis(trace, e),
            routine: e.routine,
            last_utc: time(e.last),
            from: &e.from,
            to,
            to_kind,
            state: e.state.as_str(),
            methods: methods(&e.methods),
            auth: &e.auth,
            connections: e.connections,
            logons: e.logons,
            reconnects: e.reconnects,
            failures: e.failures,
            session: e.session.as_deref(),
            logon: e.logon.map(hex),
            boot: boots.map(|boots| boots.at(e.first).index),
            candidates: Many(e.candidates.iter().copied().map(hex).collect()),
            candidates_more: e.candidates_more,
            clock_skew_secs: e.clock_skew_secs,
            made_by: Makers(&e.made_by),
            source_count: e.sources.len(),
            sources: Sources(&e.sources),
        }
    }
}

impl Trace {
    /// Which session started something in the logon of an edge, when the start
    /// of that logon is not in the log. That is no proof of what made the edge.
    /// "" where nothing did, and no session where more than one did. The page
    /// has the same words.
    pub(crate) fn started_by(&self, e: &Edge) -> (String, Option<&Session>) {
        let logon = e
            .logon
            .filter(|_| e.session.is_none() && e.from == self.lead);
        let Some(logon) = logon else {
            return (String::new(), None);
        };
        let shells: Vec<&Action> = self.started_in(logon, e.last).collect();
        let ids: HashSet<&str> = shells.iter().filter_map(|a| a.session.as_deref()).collect();
        let session = self.sessions.iter().find(|s| ids.contains(&*s.id));
        let (Some(shell), Some(s)) = (shells.first(), session) else {
            return (String::new(), None);
        };
        let logon = hex(logon);
        if ids.len() > 1 {
            let sessions = count(ids.len(), "session");
            let text =
                format!("made in logon {logon}, where programs were started from {sessions}");
            return (text, None);
        }
        let likely = match shell.link {
            Link::Exact => "",
            Link::TimeOnly => "likely ",
        };
        let mut text = format!(
            "made in logon {logon}, where {} was {likely}started in the session of {}",
            shell.name,
            who(s)
        );
        let client = client(s, self.clients.get(&s.id).map(String::as_str));
        if !client.is_empty() {
            text += &format!(" from {client}");
        }
        let methods: Vec<&str> = s.methods.iter().map(|method| method.as_str()).collect();
        if !methods.is_empty() {
            text += &format!(" by {}", methods.join(" and "));
        }
        (text, Some(s))
    }
}

/// What an edge rests on, and whose session started its logon.
fn edge_basis(trace: &Trace, e: &Edge) -> String {
    match trace.started_by(e).0 {
        by if by.is_empty() => e.basis.clone(),
        by => format!("{}; {by}", e.basis),
    }
}

/// `WS01 -> FS02 as CORP\bob: 3 logons, 1 reconnection, 1 failure, WinRM`.
fn edge_summary(e: &Edge) -> String {
    let to = match &e.to {
        Target::Unknown => "a target that is not recorded".to_owned(),
        to => to.to_string(),
    };
    let state = match e.state {
        EdgeState::LoggedOn => {
            let new = e.logons.saturating_sub(e.reconnects);
            let back = count(e.reconnects, "reconnection");
            match (new, e.reconnects) {
                (_, 0) => count(new, "logon"),
                (0, _) => back,
                _ => format!("{}, {back}", count(new, "logon")),
            }
        }
        EdgeState::TicketRequested => "ticket requested, use not known".to_owned(),
        EdgeState::Attempted => "attempted, outcome not known".to_owned(),
        EdgeState::Failed => "failed".to_owned(),
    };
    let account = if e.account.is_empty() {
        String::new()
    } else {
        format!(" as {}", e.account)
    };
    let mut text = format!("{} -> {to}{account}: {state}", e.from);
    if e.failures > 0 {
        text += &format!(", {}", count(e.failures, "failure"));
    }
    for method in &e.methods {
        text += &format!(", {method}");
    }
    one_line(&text, SUMMARY)
}

const GAP_COLUMNS: &str =
    "id,host,time_utc,kind,summary,account,link,basis,routine,count,items,source_count,sources";

#[derive(Serialize)]
struct GapRow<'a> {
    id: &'a str,
    host: &'a str,
    time_utc: Option<String>,
    kind: &'static str,
    summary: &'a str,
    account: &'a str,
    /// Always `null`, as the next but one: every item has the same keys.
    link: Option<&'static str>,
    basis: &'a str,
    routine: Option<&'static str>,
    count: Option<u64>,
    items: Many<&'a str>,
    source_count: usize,
    sources: Sources<'a>,
}

impl<'a> GapRow<'a> {
    fn of(gap: &'a Gap) -> GapRow<'a> {
        GapRow {
            id: &gap.id,
            host: &gap.host,
            time_utc: gap.time.map(time),
            kind: gap.kind,
            summary: &gap.summary,
            account: &gap.account,
            link: None,
            basis: &gap.basis,
            routine: None,
            count: gap.count,
            items: Many(gap.items.iter().map(String::as_str).collect()),
            source_count: gap.sources.len(),
            sources: Sources(&gap.sources),
        }
    }
}

#[derive(Serialize)]
struct NextRow<'a> {
    name: &'a str,
    inbound: u32,
    /// Apart from `inbound`: no new logons.
    reconnects: u32,
    outbound: u32,
    failed: u32,
    note: &'a str,
}

impl<'a> NextRow<'a> {
    fn of(host: &'a NextHost) -> NextRow<'a> {
        NextRow {
            name: &host.name,
            inbound: host.inbound,
            reconnects: host.reconnects,
            outbound: host.outbound,
            failed: host.failed,
            note: &host.note,
        }
    }
}
