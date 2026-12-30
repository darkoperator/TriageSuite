use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek as _, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use evtx::err::EvtxError;
use evtx::{Budget, EvtxParser, ParserSettings, MAX_CHUNK_COST};
use roxmltree::Document;
use time::OffsetDateTime;

use crate::error::{EvtxTriageError, Result};
use crate::maps::MapIndex;
use crate::record::EventRecord;
use crate::refine::MapWork;
use crate::warn;
use triage_core::text::printable;

// ---------------------------------------------------------------------------
// Timestamp utilities
// ---------------------------------------------------------------------------

// TimeCreated is rendered as ISO 8601 UTC (`yyyy-MM-ddTHH:mm:ss.fffffffZ`) via
// the shared `triage_core::timestamp::format_iso8601`.
use triage_core::timestamp::format_iso8601 as format_time;

/// `TimeCreated/@SystemTime`: as the renderer writes it (EvtxECmd's
/// `yyyy-MM-dd HH:mm:ss.fffffff`, UTC), or RFC 3339.
fn parse_system_time(s: &str) -> Option<OffsetDateTime> {
    let evtxecmd = time::macros::format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:7]"
    );
    time::PrimitiveDateTime::parse(s, &evtxecmd)
        .map(time::PrimitiveDateTime::assume_utc)
        .or_else(|_| OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339))
        .ok()
}

// ---------------------------------------------------------------------------
// ParseOptions and filter logic
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct ParseOptions {
    /// Include only these Event IDs. Empty = include all.
    pub include_ids: HashSet<u32>,
    /// Exclude these Event IDs.
    pub exclude_ids: HashSet<u32>,
    /// Include only channels whose name contains this substring (case-insensitive).
    pub channel_filter: Option<String>,
    /// Skip events before this UTC datetime.
    pub start_date: Option<OffsetDateTime>,
    /// Skip events after this UTC datetime.
    pub end_date: Option<OffsetDateTime>,
    /// Time discrepancy threshold in seconds (default 1).
    pub tdt_threshold_secs: f64,
    /// Whether the text of all records together is limited to what a log of its
    /// size can hold (see `TEXT_PER_BYTE`): for who writes every record out.
    pub limit_text: bool,
}

impl ParseOptions {
    pub fn new() -> Self {
        Self {
            tdt_threshold_secs: 1.0,
            ..Default::default()
        }
    }
}

/// Whether the filters for channel and time let a record through.
fn passes_filters(channel: &str, time: OffsetDateTime, opts: &ParseOptions) -> bool {
    if let Some(ch) = &opts.channel_filter {
        if !channel.to_lowercase().contains(&ch.to_lowercase()) {
            return false;
        }
    }
    if let Some(start) = opts.start_date {
        if time < start {
            return false;
        }
    }
    if let Some(end) = opts.end_date {
        if time > end {
            return false;
        }
    }
    true
}

/// Whether the filters for event IDs let `event_id` through. An unknown one is
/// not among those asked for, nor among those to leave out.
fn passes_id_filters(event_id: Option<u32>, opts: &ParseOptions) -> bool {
    let is_in = |ids: &HashSet<u32>| event_id.is_some_and(|id| ids.contains(&id));
    (opts.include_ids.is_empty() || is_in(&opts.include_ids)) && !is_in(&opts.exclude_ids)
}

/// `System/EventID`. EvtxECmd makes 0 of one that is not a number; 0 is an ID
/// that events have, so here it is `None`.
fn read_event_id(text: &str) -> Option<u32> {
    text.trim().parse().ok()
}

/// The records without an event ID that is a number, of those that the filters
/// for channel and time let through. Shown, it is a sentence that ends at the
/// first one: whoever read the log adds what became of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithoutId {
    pub count: u64,
    /// The number of the first one.
    pub first: u64,
    /// The start of what that one has for an ID, as it is in the log.
    pub id: String,
}

impl WithoutId {
    /// The most characters of an ID that are kept.
    const KEPT: usize = 40;

    /// Counts `record`, which has `id`.
    fn add(to: &mut Option<Self>, record: u64, id: &str) {
        let first = || Self {
            count: 0,
            first: record,
            id: id.trim().chars().take(Self::KEPT).collect(),
        };
        to.get_or_insert_with(first).count += 1;
    }
}

impl std::fmt::Display for WithoutId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.count {
            1 => write!(f, "1 record has no event ID that is a number, record")?,
            n => write!(
                f,
                "{n} records have no event ID that is a number, the first is record"
            )?,
        }
        match &*self.id {
            "" => write!(f, " {} (none)", self.first),
            id => write!(f, " {} (\"{}\")", self.first, printable(id)),
        }
    }
}

/// Warnings of one kind about a log, of which a crafted one can cause any
/// number: the first ones, and then how many more there are. What loses
/// more than another thing is a kind of its own, not one more of the other.
struct FewWarnings {
    /// What one is about, and what more than one are.
    one: &'static str,
    many: &'static str,
    count: u64,
}

impl FewWarnings {
    const SHOWN: u64 = 5;

    fn new(one: &'static str, many: &'static str) -> Self {
        Self {
            one,
            many,
            count: 0,
        }
    }

    fn warn(&mut self, message: &str) {
        self.count += 1;
        if self.count <= Self::SHOWN {
            warn(message);
        }
    }

    /// To be called when the log at `path` was read.
    fn end(&self, path: &Path) {
        if let Some(more @ 1..) = self.count.checked_sub(Self::SHOWN) {
            let what = if more == 1 { self.one } else { self.many };
            warn(&format!("in {}: {more} more {what}", path.display()));
        }
    }
}

// ---------------------------------------------------------------------------
// XML field extraction helpers
// ---------------------------------------------------------------------------

fn xml_text<'a>(doc: &'a Document<'a>, path: &[&str]) -> &'a str {
    let mut node = doc.root_element();
    for &seg in path {
        match node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == seg)
        {
            Some(n) => node = n,
            None => return "",
        }
    }
    node.text().unwrap_or("")
}

fn xml_attr<'a>(doc: &'a Document<'a>, path: &[&str], attr: &str) -> &'a str {
    let mut node = doc.root_element();
    for &seg in path {
        match node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == seg)
        {
            Some(n) => node = n,
            None => return "",
        }
    }
    node.attribute(attr).unwrap_or("")
}

/// The first six `Data` values: there are six columns for them.
fn extract_event_data_raw(doc: &Document<'_>) -> Vec<String> {
    let event = doc.root_element();
    let event_data = match event
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "EventData")
    {
        Some(n) => n,
        None => return vec![],
    };

    event_data
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Data")
        .take(6)
        .map(|n| {
            let name = n.attribute("Name").unwrap_or("");
            let val = n.text().unwrap_or("");
            if name.is_empty() {
                val.to_string()
            } else {
                format!("{name}: {val}")
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Level, Keywords and RenderingInfo, as EvtxECmd names them
// ---------------------------------------------------------------------------

/// `System/Level` as EvtxECmd names it (EventRecord.cs `LevelName`); any
/// other value is kept as it is.
fn level_name(level: &str) -> String {
    match level {
        "0" => "LogAlways",
        "1" => "Critical",
        "2" => "Error",
        "3" => "Warning",
        "4" => "Info",
        "5" => "Verbose",
        "8" => "Success",
        "16" => "Failure",
        other => other,
    }
    .to_string()
}

/// `System/Keywords` as EvtxECmd names it (EventRecord.cs `KeywordsName`):
/// exact matches on the whole value, which EvtxECmd writes as `0x` and
/// upper-case hex; any other value is kept as it is.
fn keywords_name(keywords: &str) -> String {
    match keywords {
        "0x8010000000000000" => "Audit failure",
        "0x8020000000000000" => "Audit success",
        "0x8000000000000010" => "Time",
        "0x8000000000000080" => "State",
        "0x8000000000000040" => "Reboot",
        "0x8000000000000018" => "Installation",
        "0x8000000000000014" => "Download",
        "0x8080000000000000" => "Audit success, classic",
        "0x8000000000000000" => "Classic",
        other => other,
    }
    .to_string()
}

/// The `RenderingInfo` column (EventRecord.cs `RenderingInfoJson`): the
/// element's names and message as JSON, in `RenderingInfoData`'s declaration
/// order with absent ones left out (ServiceStack's `ToJson`); `Keywords` is
/// its `Keyword` children joined with `,`, or its own text when it has none.
/// Empty when the event has no `RenderingInfo`.
fn rendering_info(doc: &Document<'_>) -> String {
    let Some(info) = doc
        .root_element()
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "RenderingInfo")
    else {
        return String::new();
    };
    let text = |n: roxmltree::Node<'_, '_>| -> String {
        n.descendants()
            .filter(|d| d.is_text())
            .filter_map(|d| d.text())
            .collect()
    };
    let mut fields: [(&str, Option<String>); 7] = [
        ("Level", None),
        ("Opcode", None),
        ("Task", None),
        ("Channel", None),
        ("Provider", None),
        ("Keywords", None),
        ("Message", None),
    ];
    for child in info.children().filter(|n| n.is_element()) {
        let name = child.tag_name().name();
        let value = if name == "Keywords" {
            let keywords: Vec<String> = child
                .children()
                .filter(|k| k.is_element() && k.tag_name().name() == "Keyword")
                .map(text)
                .collect();
            if keywords.is_empty() && !text(child).is_empty() {
                text(child)
            } else {
                keywords.join(",")
            }
        } else {
            text(child)
        };
        if let Some(slot) = fields.iter_mut().find(|(n, _)| *n == name) {
            slot.1 = Some(value);
        }
    }
    let mut object = serde_json::Map::new();
    for (name, value) in fields {
        if let Some(value) = value {
            object.insert(name.to_string(), serde_json::Value::String(value));
        }
    }
    serde_json::Value::Object(object).to_string()
}

// ---------------------------------------------------------------------------
// Payload: the event's data as JSON, as EvtxECmd writes it
// ---------------------------------------------------------------------------

/// The `Payload` column (EricZimmerman/evtx `EventRecord.PayloadAsJson` and
/// `BinXml/JsonOutput.cs`, master d1364c1e59): the event's `EventData` or
/// `UserData` element (the last one, as `BuildProperties` picks it), or the
/// first element after `System` when it has neither, written as Json.NET's
/// `SerializeXmlNode` writes it; empty when there is none.
fn build_payload(doc: &Document<'_>) -> String {
    let root = doc.root_element();
    let mut payload = None;
    let mut after_system = false;
    let mut first_after_system = None;
    for e in root.children().filter(|n| n.is_element()) {
        let name = e.tag_name().name();
        if name == "EventData" || name == "UserData" {
            payload = Some(e);
        }
        if after_system && first_after_system.is_none() {
            first_after_system = Some(e);
        }
        if name == "System" {
            after_system = true;
        }
    }
    let Some(payload) = payload.or(first_after_system) else {
        return String::new();
    };
    let mut out = String::with_capacity(256);
    out.push('{');
    json_string(payload.tag_name().name(), &mut out);
    out.push(':');
    json_element(payload, &mut out);
    out.push('}');
    out
}

/// `JsonOutput.AppendElement`: attributes as `"@name"`, text as `"#text"`,
/// same-named children grouped into an array at the first one's place, an
/// element with only text as that text, an empty element as `""`.
///
/// Json.NET writes an empty element that was an empty tag (`<x/>`) as `null`;
/// the `evtx` crate's tree does not keep that difference, so it is `""` here
/// too.
fn json_element(e: roxmltree::Node<'_, '_>, out: &mut String) {
    let children: Vec<roxmltree::Node<'_, '_>> = e
        .children()
        // LoadedChildren: whitespace-only text is dropped.
        .filter(|n| {
            n.is_element()
                || n.text()
                    .is_some_and(|t| !t.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')))
        })
        .collect();
    let has_attributes = e.attributes().len() > 0;
    if !has_attributes {
        match children.as_slice() {
            [] => {
                out.push_str("\"\"");
                return;
            }
            [only] if only.is_text() => {
                json_string(&lf(only.text().unwrap_or_default()), out);
                return;
            }
            _ => {}
        }
    }
    out.push('{');
    let mut first = true;
    let mut comma = |out: &mut String| {
        if !std::mem::take(&mut first) {
            out.push(',');
        }
    };
    for a in e.attributes() {
        comma(out);
        json_string(&format!("@{}", a.name()), out);
        out.push(':');
        json_string(a.value(), out);
    }
    // Nested elements mostly have one child: no groups are needed for that.
    if let [only] = children.as_slice() {
        comma(out);
        json_string(json_name(*only), out);
        out.push(':');
        json_value(*only, out);
        out.push('}');
        return;
    }
    let mut order: Vec<(&str, Vec<roxmltree::Node<'_, '_>>)> = Vec::new();
    let mut places: HashMap<&str, usize> = HashMap::new();
    for c in children {
        let name = json_name(c);
        match places.entry(name) {
            Entry::Occupied(place) => order[*place.get()].1.push(c),
            Entry::Vacant(place) => {
                place.insert(order.len());
                order.push((name, vec![c]));
            }
        }
    }
    for (name, group) in order {
        comma(out);
        json_string(name, out);
        out.push(':');
        if let [only] = group.as_slice() {
            json_value(*only, out);
            continue;
        }
        out.push('[');
        for (i, node) in group.into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            json_value(node, out);
        }
        out.push(']');
    }
    out.push('}');
}

fn json_name<'i>(n: roxmltree::Node<'_, 'i>) -> &'i str {
    if n.is_text() {
        "#text"
    } else {
        n.tag_name().name()
    }
}

fn json_value(n: roxmltree::Node<'_, '_>, out: &mut String) {
    if n.is_text() {
        json_string(&lf(n.text().unwrap_or_default()), out);
    } else {
        json_element(n, out);
    }
}

/// `XmlTextOutput.TextValue`: the payload's line breaks are LF.
fn lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// `JsonOutput.AppendString`: a JSON string as Json.NET escapes it by default.
fn json_string(s: &str, out: &mut String) {
    use std::fmt::Write as _;
    out.push('"');
    let mut plain = 0;
    for (at, b) in s.bytes().enumerate() {
        let (len, escaped) = match b {
            b'"' => (1, "\\\""),
            b'\\' => (1, "\\\\"),
            b'\n' => (1, "\\n"),
            b'\r' => (1, "\\r"),
            b'\t' => (1, "\\t"),
            0x08 => (1, "\\b"),
            0x0C => (1, "\\f"),
            0..b' ' => (1, ""),
            0xC2 if s[at..].starts_with('\u{85}') => (2, "\\u0085"),
            0xE2 if s[at..].starts_with('\u{2028}') => (3, "\\u2028"),
            0xE2 if s[at..].starts_with('\u{2029}') => (3, "\\u2029"),
            _ => continue,
        };
        out.push_str(&s[plain..at]);
        out.push_str(escaped);
        if escaped.is_empty() {
            let _ = write!(out, "\\u{b:04x}");
        }
        plain = at + len;
    }
    out.push_str(&s[plain..]);
    out.push('"');
}

// ---------------------------------------------------------------------------
// Main parse function
// ---------------------------------------------------------------------------

pub fn parse_evtx_file(
    path: &Path,
    opts: &ParseOptions,
    maps: &MapIndex,
    on_record: &mut impl FnMut(EventRecord),
) -> Result<()> {
    match visit_evtx_file(path, opts, maps, &mut |record| {
        on_record(record);
        Ok::<(), std::convert::Infallible>(())
    }) {
        Ok(()) => Ok(()),
        Err(VisitError::Parse(error)) => Err(error),
        Err(VisitError::Visitor(never)) => match never {},
    }
}

#[derive(Debug)]
pub enum VisitError<E> {
    Parse(EvtxTriageError),
    Visitor(E),
}

/// What a read could not turn into rows. A record the [`ParseOptions`]
/// filters reject is not counted here.
///
/// A zero report does not prove a log whole. These cannot be detected:
/// - a file header declaring fewer chunks than the log had (stale in a dirty
///   log, or past the u16 it is held in): chunks cut off at a chunk boundary,
///   or zeroed at or beyond that count, leave no trace;
/// - records dropped from a chunk whose header was rewritten, or zeroed with
///   them, to match what is left.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReadReport {
    /// Chunks that could not be read or parsed, that are all zeros though the
    /// file header counts them, or that a cut-off file no longer holds whole.
    pub chunks_skipped: u64,
    /// Records (hidden ones too) that could not be read, or whose XML or time
    /// could not be parsed, plus one for each chunk whose records end before
    /// the last one its header names. This is a lower bound: after a bad record
    /// header or size there is no way to find the next record, so the chunk's
    /// records end there and those behind it are not counted one by one.
    pub records_skipped: u64,
    /// Set when the log was not read in full, for one or both of:
    /// - Reading stopped before the end of the file, because its records cost
    ///   far more to read than a log of its size does (see
    ///   `FILE_COST_PER_BYTE`): how far it was read. What follows is counted
    ///   neither here nor above.
    /// - Records hold far more text than they can in a log of its size (see
    ///   `ParseOptions::limit_text`): how many are given without it, and the
    ///   first of them.
    pub stopped: Option<String>,
    /// Set when the maps cost far more than those of a log of its size do:
    /// the record from which on values are left as they are logged, where a
    /// map would have shortened them. No record or column is lost.
    pub unrefined: Option<String>,
    /// Those of the records read that have no event ID. The visitor gets them,
    /// but for when `ParseOptions::include_ids` names some. No warning is
    /// printed.
    pub without_id: Option<WithoutId>,
}

/// The charge for each byte of the event data's text in a visited record.
const TEXT_COST: usize = 3;
/// The charge for warning of a record that is skipped. Real logs have none.
const SKIPPED_COST: u64 = 20 << 10;

/// What a file may cost for each of its bytes, in the unit of
/// [`evtx::Budget`]: three times the densest of 941 real logs. See
/// `vendor/evtx/PATCHES.md` for the measurement.
const FILE_COST_PER_BYTE: u64 = 352;
/// What the files read together may cost beside that, so that a small dense
/// one is read.
const COST_ALLOWANCE: u64 = 1 << 30;
/// What the maps may cost for each byte of a file, in the same unit: three
/// times the costliest ordinary event of any bundled map, with values of up to
/// 30,000 characters.
const MAP_COST_PER_BYTE: u64 = 640;

/// The text that a record's columns may hold for each byte the record takes in
/// the log, whatever the others hold. Of 1,381,325 real records the most is
/// 5.7 (a hardware error of 5,752 bytes with 32,563 of text); the longest text
/// is 57,000 bytes. A template can show one value any number of times, so a
/// crafted record can hold hundreds of bytes for each of its own.
const TEXT_PER_BYTE: u64 = 8;
/// What the records of a file may hold beyond that, for each byte of the file.
/// No real record needs any of it. With both, a file's text is at most 16 times
/// its size. The most of 941 real logs is 4.4 (3.2 MB with 14.0 MB of text).
const EXTRA_TEXT_PER_BYTE: u64 = 8;

/// What reading may cost beside what the files' sizes allow. A file always
/// has what its own size allows; files that need more take it from here, and
/// no real one does. Share one between the files of a run: a fixed allowance
/// for each would let a folder of small crafted files cost any amount.
#[derive(Debug)]
pub struct Allowance(AtomicU64);

impl Default for Allowance {
    fn default() -> Self {
        Self(AtomicU64::new(COST_ALLOWANCE))
    }
}

impl Allowance {
    /// For one file by itself: no more than its size allows, so that this at
    /// most doubles what a folder of files can cost.
    fn of_file(size: u64) -> Self {
        let own = size.saturating_mul(FILE_COST_PER_BYTE);
        Self(AtomicU64::new(own.min(COST_ALLOWANCE)))
    }

    fn left(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn take(&self, cost: u64) {
        let pay = |left: u64| Some(left.saturating_sub(cost));
        let _ = self.0.try_update(Ordering::Relaxed, Ordering::Relaxed, pay);
    }
}

/// The file header's size; chunks follow it.
const FILE_HEADER_SIZE: u64 = 0x1000;
const CHUNK_SIZE: u64 = 0x1_0000;
/// Where the file header holds its chunk count (u16 LE).
const CHUNK_COUNT_OFFSET: u64 = 42;

/// How many chunks a log lost that the `evtx` crate says nothing about, read
/// from the file:
/// - whole chunks that are all zeros, which the crate steps over, below the
///   header's chunk count (preallocated ones lie at or beyond it);
/// - a cut-off end, which the crate never reads: a partial last chunk that is
///   not all zeros, or more chunks declared than the file holds whole,
///   whichever is more. A header declaring fewer is a normal dirty log.
fn chunks_lost(path: &Path) -> std::io::Result<u64> {
    let mut file = File::open(path)?;
    let data = file.metadata()?.len().saturating_sub(FILE_HEADER_SIZE);
    let whole = data / CHUNK_SIZE;

    let mut declared = [0u8; 2];
    file.seek(SeekFrom::Start(CHUNK_COUNT_OFFSET))?;
    file.read_exact(&mut declared)?;
    let declared = u64::from(u16::from_le_bytes(declared));

    let mut zeroed = 0;
    for index in 0..declared.min(whole) {
        file.seek(SeekFrom::Start(FILE_HEADER_SIZE + index * CHUNK_SIZE))?;
        // A chunk in use starts with its signature, so most need only this.
        let mut start = [0u8; 8];
        file.read_exact(&mut start)?;
        if start == [0; 8] && all_zeros((&mut file).take(CHUNK_SIZE - 8))? {
            zeroed += 1;
        }
    }

    let mut partial = 0;
    if !data.is_multiple_of(CHUNK_SIZE) {
        file.seek(SeekFrom::Start(FILE_HEADER_SIZE + whole * CHUNK_SIZE))?;
        partial = u64::from(!all_zeros(file.take(CHUNK_SIZE))?);
    }

    Ok(zeroed + declared.saturating_sub(whole).max(partial))
}

fn all_zeros(mut reader: impl Read) -> std::io::Result<bool> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    Ok(bytes.iter().all(|&b| b == 0))
}

/// Stream records to a fallible visitor without collecting the complete log.
/// A log that was not read to its end is an error, after the records before
/// that were visited. What else a [`ReadReport`] says is not told.
pub fn visit_evtx_file<E>(
    path: &Path,
    opts: &ParseOptions,
    maps: &MapIndex,
    on_record: &mut impl FnMut(EventRecord) -> std::result::Result<(), E>,
) -> std::result::Result<(), VisitError<E>> {
    match visit_evtx_file_reported(path, opts, maps, on_record)?.stopped {
        None => Ok(()),
        Some(stopped) => Err(VisitError::Parse(EvtxTriageError::evtx_parse(
            path, stopped,
        ))),
    }
}

/// [`visit_evtx_file`], also returning what had to be skipped.
pub fn visit_evtx_file_reported<E>(
    path: &Path,
    opts: &ParseOptions,
    maps: &MapIndex,
    on_record: &mut impl FnMut(EventRecord) -> std::result::Result<(), E>,
) -> std::result::Result<ReadReport, VisitError<E>> {
    let size = std::fs::metadata(path).map_or(0, |m| m.len());
    visit_evtx_file_sharing(path, (opts, maps), &Allowance::of_file(size), on_record)
}

/// [`visit_evtx_file_reported`] for one of many files, which share
/// `allowance`.
pub fn visit_evtx_file_sharing<E>(
    path: &Path,
    (opts, maps): (&ParseOptions, &MapIndex),
    allowance: &Allowance,
    on_record: &mut impl FnMut(EventRecord) -> std::result::Result<(), E>,
) -> std::result::Result<ReadReport, VisitError<E>> {
    let mut report = ReadReport::default();
    let mut parser = EvtxParser::from_path(path)
        .map_err(|e| VisitError::Parse(EvtxTriageError::evtx_parse(path, e.to_string())))?;
    let settings = Arc::new(ParserSettings::default());
    let size = std::fs::metadata(path).map_or(0, |m| m.len());
    let mut budget = size.saturating_mul(FILE_COST_PER_BYTE);
    let mut file = FileState::new(size, opts);
    let mut skipped_chunks = FewWarnings::new("skipped chunk", "skipped chunks");
    let mut short_chunks = FewWarnings::new(
        "chunk that ends before its last record",
        "chunks that end before their last record",
    );

    // The last record read whole.
    let mut last_read = None;

    // Iterate chunk-by-chunk so each record carries EvtxECmd's ChunkNumber (the
    // 0-based index of the chunk it lives in). `records()` would flatten this away.
    for (chunk_idx, chunk_res) in parser.chunks().enumerate() {
        let mut chunk_data = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                skipped_chunks.warn(&format!("skipping chunk in {}: {e}", path.display()));
                report.chunks_skipped += 1;
                continue;
            }
        };
        let mut chunk = match chunk_data.parse(Arc::clone(&settings)) {
            Ok(c) => c,
            Err(e) => {
                skipped_chunks.warn(&format!("cannot parse chunk in {}: {e}", path.display()));
                report.chunks_skipped += 1;
                continue;
            }
        };
        let last_id = chunk.header.last_event_record_id;
        // The last record the iterator came to, if it is known which one, and
        // whether it stopped on an error. It can also stop without one.
        let mut read_id = None;
        let mut ended_in_error = false;
        let chunk_budget = usize::try_from(budget.saturating_add(allowance.left()))
            .unwrap_or(usize::MAX)
            .min(MAX_CHUNK_COST);
        // Whether the file's budget ran out, and not just the chunk's.
        let out_of_budget = |spent: &Budget| spent.refused() && chunk_budget < MAX_CHUNK_COST;
        let skipped_before = report.records_skipped;
        let mut records = chunk.iter_within(chunk_budget);
        while let Some(rec_res) = records.next() {
            ended_in_error = rec_res.is_err();
            let record = match rec_res {
                Ok(r) => {
                    read_id = Some(r.event_record_id);
                    r
                }
                Err(e) => {
                    if let EvtxError::FailedToParseRecord { record_id, .. } = &e {
                        read_id = Some(*record_id);
                    }
                    file.skipped_records
                        .warn(&format!("skipping record in {}: {e}", path.display()));
                    report.records_skipped += 1;
                    if out_of_budget(records.budget()) {
                        break;
                    }
                    continue;
                }
            };
            let slack = Slack::of(&record);
            // EvtxECmd's ChunkInfo: a record hidden in this one's slack is
            // read after it, flagged as hidden.
            let hidden = slack.hidden_record(record.event_record_id).and_then(|at| {
                records
                    .record_at(at)
                    .map_err(|e| {
                        file.skipped_records.warn(&format!(
                            "a hidden record in {} could not be read: {e}",
                            path.display()
                        ));
                        report.records_skipped += 1;
                    })
                    .ok()
            });
            // Its bytes are in the slack: they count for that record alone.
            let hidden_size = hidden.as_ref().map_or(0, |r| Slack::of(r).size);
            for (record, is_hidden) in
                std::iter::once((record, false)).chain(hidden.map(|r| (r, true)))
            {
                let slack = Slack::of(&record);
                let at = RecordAt {
                    event_record_id: record.event_record_id,
                    chunk_number: chunk_idx as i64,
                    hidden: is_hidden,
                    extra_data_offset: slack.extra_data_offset,
                    stored: match is_hidden {
                        true => slack.size,
                        false => slack.size.saturating_sub(hidden_size),
                    } as u64,
                };
                let xml = match crate::render::render_xml(&record.tree, records.budget()) {
                    Ok(xml) => xml,
                    Err(e) => {
                        file.skipped_records.warn(&format!(
                            "skipping record {} in {}: {e}",
                            at.event_record_id,
                            path.display()
                        ));
                        report.records_skipped += 1;
                        continue;
                    }
                };
                let mut visitor_error = None;
                let parsed = process_record(
                    &xml,
                    &at,
                    path,
                    (opts, maps),
                    (records.budget(), &mut file),
                    &mut |record| {
                        if visitor_error.is_none() {
                            if let Err(error) = on_record(record) {
                                visitor_error = Some(error);
                            }
                        }
                    },
                );
                if file.map_work.incomplete() && report.unrefined.is_none() {
                    let why = format!(
                        "values from record {} on may be shown as logged where a map would \
                         have shortened them: that costs far more than for a log of its size",
                        at.event_record_id
                    );
                    warn(&format!("in {}: {why}", path.display()));
                    report.unrefined = Some(why);
                }
                match parsed {
                    Err(why) => {
                        file.skipped_records.warn(&format!(
                            "skipping record {} in {}: {why}",
                            at.event_record_id,
                            path.display()
                        ));
                        report.records_skipped += 1;
                    }
                    Ok(()) if !is_hidden => last_read = Some(at.event_record_id),
                    Ok(()) => {}
                }
                if let Some(error) = visitor_error {
                    return Err(VisitError::Visitor(error));
                }
            }
            if out_of_budget(records.budget()) {
                break;
            }
        }
        let warned = (report.records_skipped - skipped_before) * SKIPPED_COST;
        let cost = records.budget().spent() as u64 + warned;
        allowance.take(cost.saturating_sub(budget));
        budget = budget.saturating_sub(cost);
        if out_of_budget(records.budget()) {
            let chunks = size.saturating_sub(FILE_HEADER_SIZE) / CHUNK_SIZE;
            let read = last_read.map_or_else(
                || "before the first record".to_owned(),
                |id| format!("after record {id}"),
            );
            report.stopped = Some(format!(
                "reading stopped {read}, in chunk {} of {chunks}: the log costs far more to read \
                 than a log of its size should",
                chunk_idx + 1,
            ));
            break;
        }
        // An empty chunk names no last record (0, or -1).
        let stopped_short = match read_id {
            Some(id) => id < last_id,
            None => last_id != 0 && last_id != u64::MAX,
        };
        if stopped_short {
            short_chunks.warn(&format!(
                "in {}: chunk {} should end with record {last_id}, and ends before it",
                path.display(),
                chunk_idx + 1
            ));
            // An error is counted already.
            if !ended_in_error {
                report.records_skipped += 1;
            }
        }
    }

    file.skipped_records.end(path);
    short_chunks.end(path);
    skipped_chunks.end(path);
    report.without_id = file.without_id;

    if let Some(note) = file.room.note() {
        warn(&format!("in {}: {note}", path.display()));
        add_note(&mut report.stopped, note);
    }

    // None of these reached the loop above. A file that cannot be re-read is
    // not called whole either.
    let lost = chunks_lost(path).unwrap_or(1);
    if lost > 0 {
        warn(&format!(
            "chunks (64 KB blocks) zeroed, cut off or unreadable in {}: {lost}",
            path.display()
        ));
    }
    report.chunks_skipped += lost;

    Ok(report)
}

/// EvtxECmd's ProcessId and ThreadId are `int`s read with `int.TryParse`
/// (`EventRecord.BuildProperties`): a value that is not one, or none, is 0.
fn dotnet_int(s: &str) -> String {
    s.trim().parse::<i32>().unwrap_or(0).to_string()
}

/// The room for the text of a file's records, if that is limited.
struct TextRoom {
    /// What is left for records that hold more than their own size allows.
    extra: Option<u64>,
    /// How many records did not get what they hold, and the first of them.
    refused: u64,
    first: u64,
}

impl TextRoom {
    /// For a file of `size` bytes.
    fn new(size: u64, limited: bool) -> Self {
        Self {
            extra: limited.then(|| size.saturating_mul(EXTRA_TEXT_PER_BYTE)),
            refused: 0,
            first: 0,
        }
    }

    /// Takes room for `text` bytes of a record that takes `stored` in the log.
    /// False, and nothing taken, without enough.
    fn take(&mut self, stored: u64, text: u64) -> bool {
        let Some(extra) = &mut self.extra else {
            return true;
        };
        let own = stored.saturating_mul(TEXT_PER_BYTE);
        let left = extra.checked_sub(text.saturating_sub(own));
        *extra = left.unwrap_or(*extra);
        left.is_some()
    }

    /// `row` as there is room for it: without its text if need be, which it
    /// then says, or `None`.
    fn fit(&mut self, stored: u64, mut row: EventRecord) -> Option<EventRecord> {
        if self.extra.is_none() {
            return Some(row);
        }
        let text = row.text_size();
        if self.take(stored, text) {
            return Some(row);
        }
        self.refused += 1;
        if self.refused == 1 {
            self.first = row.event_record_id;
        }
        row.leave_text_out(&format!(
            "Left out by TriageSuite: {text} bytes of text, far more than a record of {stored} \
             bytes in a log of this size should hold"
        ));
        self.take(stored, row.text_size()).then_some(row)
    }

    /// What to say of the records whose text was left out, if there are any.
    fn note(&self) -> Option<String> {
        let which = match self.refused {
            0 => return None,
            1 => "the text of record".to_owned(),
            n => format!("the text of {n} records is left out, the first is record"),
        };
        let what = match self.refused {
            1 => " is left out: it holds",
            _ => ": they hold",
        };
        Some(format!(
            "{which} {}{what} far more than a log of its size should",
            self.first
        ))
    }
}

/// `note` after what `notes` has.
fn add_note(notes: &mut Option<String>, note: String) {
    *notes = Some(match notes.take() {
        Some(before) => format!("{before}; {note}"),
        None => note,
    });
}

/// What is kept count of over all records of a file.
struct FileState {
    map_work: MapWork,
    room: TextRoom,
    without_id: Option<WithoutId>,
    skipped_records: FewWarnings,
}

impl FileState {
    /// For a file of `size` bytes.
    fn new(size: u64, opts: &ParseOptions) -> Self {
        Self {
            map_work: MapWork::new(size.saturating_mul(MAP_COST_PER_BYTE)),
            room: TextRoom::new(size, opts.limit_text),
            without_id: None,
            skipped_records: FewWarnings::new("skipped record", "skipped records"),
        }
    }
}

/// What a record's header and place in the chunk say about it.
struct RecordAt {
    event_record_id: u64,
    chunk_number: i64,
    hidden: bool,
    extra_data_offset: i64,
    /// The bytes it takes in the log, without those of a record in its slack.
    stored: u64,
}

/// A record's slack: what follows its BinXML, before the copy of its size.
/// EricZimmerman/evtx (master d1364c1e59) `EventRecord.FindHiddenRecord` and
/// `HasHiddenRecord`, and `ChunkInfo.AddHiddenRecord`.
struct Slack<'a> {
    chunk: &'a [u8],
    /// Where the record starts in the chunk.
    position: usize,
    /// The record's size, from its header.
    size: usize,
    /// Where a record signature (`**`) starts in the slack, from `position`;
    /// 0 for none.
    extra_data_offset: i64,
}

impl<'a> Slack<'a> {
    const RECORD_HEADER_SIZE: usize = 0x18;

    fn of(record: &evtx::EvtxRecord<'a>) -> Self {
        let binxml = usize::try_from(record.binxml_offset).unwrap_or(usize::MAX);
        let size = usize::try_from(record.binxml_size)
            .unwrap_or(usize::MAX)
            .saturating_add(Self::RECORD_HEADER_SIZE + 4);
        let read = usize::try_from(record.binxml_read).unwrap_or(usize::MAX);
        Self::new(
            record.chunk.data,
            binxml.saturating_sub(Self::RECORD_HEADER_SIZE),
            size,
            read,
        )
    }

    /// The record of `size` bytes at `position` in `chunk`, whose BinXML
    /// tokens took `read` bytes.
    fn new(chunk: &'a [u8], position: usize, size: usize, read: usize) -> Self {
        let start = position
            .saturating_add(Self::RECORD_HEADER_SIZE)
            .saturating_add(read);
        let end = position
            .saturating_add(size)
            .saturating_sub(4)
            .min(chunk.len());
        // The first 0x2A within 16 bytes of the end of the event data,
        // followed by another.
        let last = start.saturating_add(16).min(end.saturating_sub(1));
        let mut extra_data_offset = 0;
        if let Some(i) = (start..last).find(|&i| chunk[i] == 0x2A) {
            if chunk[i + 1] == 0x2A {
                extra_data_offset = i64::try_from(i - position).unwrap_or(0);
            }
        }
        Slack {
            chunk,
            position,
            size,
            extra_data_offset,
        }
    }

    /// Where a whole record (signature, a size that fits, a number that is
    /// not this one's) starts in the slack, as an offset into the chunk.
    fn hidden_record(&self, record_number: u64) -> Option<u64> {
        let offset = usize::try_from(self.extra_data_offset)
            .ok()
            .filter(|&o| o > 0)?;
        let i = self.position.checked_add(offset)?;
        let end = self.position.checked_add(self.size)?.min(self.chunk.len());
        let read = |at: usize, n: usize| self.chunk.get(at..at.checked_add(n)?);
        if i.checked_add(Self::RECORD_HEADER_SIZE + 4)? > end || read(i, 4)? != [0x2A, 0x2A, 0, 0] {
            return None;
        }
        let size = usize::try_from(u32::from_le_bytes(read(i + 4, 4)?.try_into().ok()?)).ok()?;
        let number = u64::from_le_bytes(read(i + 8, 8)?.try_into().ok()?);
        let fits = size >= Self::RECORD_HEADER_SIZE + 4 && i.checked_add(size)? <= end;
        (fits && number != record_number)
            .then(|| u64::try_from(i).ok())
            .flatten()
    }
}

/// Parse one record's XML into an `EventRecord`, applying filters and maps.
/// Makes no callback on a filter miss, nor for a record that cannot be a row,
/// for which it returns why.
fn process_record(
    xml: &str,
    at: &RecordAt,
    path: &Path,
    (opts, maps): (&ParseOptions, &MapIndex),
    (budget, file): (&mut Budget, &mut FileState),
    on_record: &mut impl FnMut(EventRecord),
) -> std::result::Result<(), &'static str> {
    let doc = match Document::parse(xml) {
        Ok(d) => d,
        Err(_) => return Err("it does not make a whole event"),
    };

    let channel = xml_text(&doc, &["System", "Channel"]).to_owned();
    let event_id_text = xml_text(&doc, &["System", "EventID"]);
    let event_id = read_event_id(event_id_text);

    let system_time_str = xml_attr(&doc, &["System", "TimeCreated"], "SystemTime");
    let system_time = match parse_system_time(system_time_str) {
        Some(t) => t,
        None => return Err("its time cannot be read"),
    };

    if !passes_filters(&channel, system_time, opts) {
        return Ok(());
    }
    if event_id.is_none() {
        WithoutId::add(&mut file.without_id, at.event_record_id, event_id_text);
    }
    if !passes_id_filters(event_id, opts) {
        return Ok(());
    }

    let provider = xml_attr(&doc, &["System", "Provider"], "Name").to_owned();
    let level = level_name(xml_text(&doc, &["System", "Level"]).trim());
    let computer = xml_text(&doc, &["System", "Computer"]).to_owned();
    let process_id = dotnet_int(xml_attr(&doc, &["System", "Execution"], "ProcessID"));
    let thread_id = dotnet_int(xml_attr(&doc, &["System", "Execution"], "ThreadID"));
    // The record's own security principal (a SID). EvtxECmd puts this in UserId,
    // distinct from the map-derived UserName.
    let user_id = xml_attr(&doc, &["System", "Security"], "UserID").to_owned();
    let keywords = keywords_name(xml_text(&doc, &["System", "Keywords"]));
    let rendering_info = rendering_info(&doc);
    let payload = build_payload(&doc);
    // Twice: the columns that no map fills repeat the payload's text.
    if budget.charge(TEXT_COST * 2 * payload.len()).is_err() {
        return Err("chunk costs too much to read");
    }

    // Maps: resolve each entry's template, assign to its named output column.
    let mut map_description = String::new();
    let mut user_name = String::new();
    let mut remote_host = String::new();
    let mut executable_info = String::new();
    let mut payload_slots: [String; 6] = Default::default();

    if let Some(map) = event_id.and_then(|id| maps.lookup(id, &channel, &provider)) {
        let mapped = map.apply(&doc, &mut file.map_work);
        map_description = mapped.description;
        user_name = mapped.user_name.unwrap_or_default();
        remote_host = mapped.remote_host.unwrap_or_default();
        executable_info = mapped.executable_info.unwrap_or_default();
        for (slot, value) in payload_slots.iter_mut().zip(mapped.payload) {
            *slot = value.unwrap_or_default();
        }
    } else {
        let raw = extract_event_data_raw(&doc);
        for (i, v) in raw.into_iter().enumerate() {
            payload_slots[i] = v;
        }
    }

    let [p1, p2, p3, p4, p5, p6] = payload_slots;
    let record = EventRecord {
        // EvtxECmd's RecordNumber equals the EventRecordId.
        record_number: at.event_record_id,
        event_record_id: at.event_record_id,
        time_created: format_time(system_time),
        event_id,
        level,
        provider,
        channel,
        process_id,
        thread_id,
        computer,
        chunk_number: at.chunk_number,
        user_id,
        map_description,
        user_name,
        remote_host,
        payload_data1: p1,
        payload_data2: p2,
        payload_data3: p3,
        payload_data4: p4,
        payload_data5: p5,
        payload_data6: p6,
        executable_info,
        // We only parse live records, never slack/recovered ones.
        hidden_record: if at.hidden { "True" } else { "False" }.to_owned(),
        source_file: path.to_owned(),
        keywords,
        extra_data_offset: at.extra_data_offset,
        payload,
        rendering_info,
    };
    let Some(record) = file.room.fit(at.stored, record) else {
        return Err("it holds far more text than a log of its size should");
    };
    on_record(record);
    Ok(())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("sample_files")
    }

    fn empty_maps() -> MapIndex {
        MapIndex::load(std::path::Path::new("/nonexistent"))
    }

    /// A record of `size` bytes at `position` whose tokens took `read`
    /// bytes, with `slack` written right after them.
    fn chunk_with(position: usize, size: usize, read: usize, slack: &[u8]) -> Vec<u8> {
        let mut chunk = vec![0u8; position + size + 8];
        let start = position + 0x18 + read;
        chunk[start..start + slack.len()].copy_from_slice(slack);
        chunk
    }

    /// A hidden record header: signature, size, record number.
    fn header(size: u32, number: u64) -> Vec<u8> {
        let mut h = vec![0x2A, 0x2A, 0, 0];
        h.extend(size.to_le_bytes());
        h.extend(number.to_le_bytes());
        h.extend([0u8; 8]);
        h
    }

    /// `EventRecord.FindHiddenRecord`: the first 0x2A within 16 bytes after
    /// the event data, when another follows it, at its offset from the
    /// record's start; `HasHiddenRecord`: a whole record there whose number
    /// is not the host's.
    #[test]
    fn a_record_in_the_slack_is_found() {
        let mut slack = vec![0u8; 3];
        slack.extend(header(0x40, 2));
        let chunk = chunk_with(0x200, 0x100, 0x30, &slack);
        let s = Slack::new(&chunk, 0x200, 0x100, 0x30);
        assert_eq!(s.extra_data_offset, 0x18 + 0x30 + 3);
        assert_eq!(s.hidden_record(1), Some(0x200 + 0x18 + 0x30 + 3));
        // The host's own number is not a hidden record.
        assert_eq!(s.hidden_record(2), None);

        // A size that does not fit in the host is not a record.
        let mut slack = vec![0u8; 3];
        slack.extend(header(0x1000, 2));
        let chunk = chunk_with(0x200, 0x100, 0x30, &slack);
        let s = Slack::new(&chunk, 0x200, 0x100, 0x30);
        assert_eq!(s.extra_data_offset, 0x18 + 0x30 + 3);
        assert_eq!(s.hidden_record(1), None);

        // A lone 0x2A ends the search; a pair 16 bytes on is not looked at.
        let chunk = chunk_with(0x200, 0x100, 0x30, &[0, 0x2A, 0, 0x2A, 0x2A]);
        assert_eq!(Slack::new(&chunk, 0x200, 0x100, 0x30).extra_data_offset, 0);
        let mut far = vec![0u8; 16];
        far.extend([0x2A, 0x2A]);
        let chunk = chunk_with(0x200, 0x100, 0x30, &far);
        assert_eq!(Slack::new(&chunk, 0x200, 0x100, 0x30).extra_data_offset, 0);
    }

    /// Any position, size and length read, in or out of the chunk, gives an
    /// offset and an answer without panicking.
    #[test]
    fn slack_reading_is_total() {
        let chunk = vec![0x2Au8; 0x300];
        for position in [0usize, 1, 0x100, 0x2FF, 0x300, 0x1000, usize::MAX] {
            for size in [0usize, 1, 0x1C, 0x40, 0x200, 0x1000, usize::MAX] {
                for read in [0usize, 1, 0x40, 0x2FF, usize::MAX] {
                    let s = Slack::new(&chunk, position, size, read);
                    let _ = s.hidden_record(0);
                    let _ = s.hidden_record(u64::MAX);
                }
            }
        }
    }

    #[test]
    fn taking_room_for_text_is_total() {
        let values = [0, 1, 7, 8, 9, 1 << 32, u64::MAX / 8, u64::MAX - 1, u64::MAX];
        for size in values {
            triage_testkit::boundary::assert_total2("take", &values, &values, |stored, text| {
                let mut room = TextRoom::new(size, true);
                let before = room.extra;
                assert!(room.take(stored, text) || room.extra == before);
                assert!(room.extra <= before);
                assert!(TextRoom::new(size, false).take(stored, text));
            });
        }
    }

    #[test]
    fn reading_an_event_id_is_total() {
        let long = "9".repeat(100_000);
        let texts = [
            "",
            " ",
            "0",
            "-0",
            "-1",
            "+1",
            "65535",
            "4294967295",
            "4294967296",
            "1e3",
            "0x1",
            "\u{661}",
            "\u{202e}1",
            "\0",
            &long,
        ];
        triage_testkit::boundary::assert_total("read_event_id", &texts, |text| {
            let mut without = None;
            if read_event_id(text).is_none() {
                WithoutId::add(&mut without, u64::MAX, text);
            }
            assert!(without.is_none_or(|w| w.to_string().len() < 1000));
        });
        assert_eq!(read_event_id(" 4624\n"), Some(4624));
        assert_eq!(read_event_id("\u{661}"), None);
    }

    #[test]
    fn process_and_thread_ids_are_ints() {
        assert_eq!(dotnet_int("796"), "796");
        assert_eq!(dotnet_int(" 7 "), "7");
        assert_eq!(dotnet_int(""), "0");
        assert_eq!(dotnet_int("4294967295"), "0");
        assert_eq!(dotnet_int("-1"), "-1");
    }

    fn payload_of(xml: &str) -> String {
        build_payload(&Document::parse(xml).unwrap())
    }

    /// `JsonOutput.cs` (EricZimmerman/evtx master d1364c1e59): an element
    /// with only text is that text, an empty one `""`, attributes are
    /// `"@name"`, same-named children an array at the first one's place, and
    /// the payload's line breaks LF.
    #[test]
    fn payload_has_json_nets_shape() {
        assert_eq!(
            payload_of(
                "<Event><System/><EventData><Data>a, b</Data><Binary></Binary></EventData></Event>"
            ),
            r#"{"EventData":{"Data":"a, b","Binary":""}}"#
        );
        assert_eq!(
            payload_of(
                r#"<Event><System/><EventData><Data Name="A">1</Data><Data Name="B"/><X>y</X><Data>3</Data></EventData></Event>"#
            ),
            r##"{"EventData":{"Data":[{"@Name":"A","#text":"1"},{"@Name":"B"},"3"],"X":"y"}}"##
        );
        assert_eq!(
            payload_of(
                r#"<Event><System/><UserData><E xmlns="urn:x"><F>l1&#13;&#10;l2 "q" \ &#9;</F></E></UserData></Event>"#
            ),
            r#"{"UserData":{"E":{"F":"l1\nl2 \"q\" \\ \t"}}}"#
        );
        // No EventData or UserData: the first element after System.
        assert_eq!(
            payload_of("<Event><System/><ProcessingErrorData><ErrorCode>15005</ErrorCode></ProcessingErrorData></Event>"),
            r#"{"ProcessingErrorData":{"ErrorCode":"15005"}}"#
        );
        assert_eq!(payload_of("<Event><System/></Event>"), "");
    }

    /// `JsonOutput.AppendString`: Json.NET's default escaping.
    #[test]
    fn payload_strings_are_escaped_as_json_net() {
        let mut out = String::new();
        json_string("a\u{1}\u{8}\u{c}\u{85}\u{2028}é/", &mut out);
        assert_eq!(out, r#""a\u0001\b\f\u0085\u2028é/""#);
    }

    /// EventRecord.cs `LevelName` (EricZimmerman/evtx master d1364c1e59),
    /// transcribed case by case; anything else is the text itself.
    #[test]
    fn level_names_are_evtxecmds() {
        let table = [
            ("0", "LogAlways"),
            ("1", "Critical"),
            ("2", "Error"),
            ("3", "Warning"),
            ("4", "Info"),
            ("5", "Verbose"),
            ("8", "Success"),
            ("16", "Failure"),
            ("6", "6"),
            ("", ""),
            ("x", "x"),
        ];
        for (level, name) in table {
            assert_eq!(level_name(level), name, "level {level:?}");
        }
    }

    /// EventRecord.cs `KeywordsName`, transcribed case by case; anything
    /// else is the text itself.
    #[test]
    fn keyword_names_are_evtxecmds() {
        let table = [
            ("0x8010000000000000", "Audit failure"),
            ("0x8020000000000000", "Audit success"),
            ("0x8000000000000010", "Time"),
            ("0x8000000000000080", "State"),
            ("0x8000000000000040", "Reboot"),
            ("0x8000000000000018", "Installation"),
            ("0x8000000000000014", "Download"),
            ("0x8080000000000000", "Audit success, classic"),
            ("0x8000000000000000", "Classic"),
            ("0x4000000000000000", "0x4000000000000000"),
            ("", ""),
        ];
        for (kw, name) in table {
            assert_eq!(keywords_name(kw), name, "keywords {kw:?}");
        }
    }

    /// EventRecord.cs `RenderingInfoJson`: the names and message in
    /// declaration order (Level, Opcode, Task, Channel, Provider, Keywords,
    /// Message), absent ones left out (ServiceStack's ToJson), Keyword
    /// elements joined with ","; no RenderingInfo element is empty.
    #[test]
    fn rendering_info_is_evtxecmds_json() {
        let with = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System/>
<RenderingInfo Culture="en-US"><Message>An account was logged on.</Message><Level>Information</Level>
<Task>Logon</Task><Opcode>Info</Opcode><Channel>Security</Channel>
<Provider>Microsoft Windows security auditing.</Provider>
<Keywords><Keyword>Audit Success</Keyword><Keyword>Classic</Keyword></Keywords></RenderingInfo></Event>"#;
        let doc = Document::parse(with).unwrap();
        assert_eq!(
            rendering_info(&doc),
            r#"{"Level":"Information","Opcode":"Info","Task":"Logon","Channel":"Security","Provider":"Microsoft Windows security auditing.","Keywords":"Audit Success,Classic","Message":"An account was logged on."}"#
        );
        let partial =
            r#"<Event><RenderingInfo><Keywords>Classic</Keywords></RenderingInfo></Event>"#;
        let doc = Document::parse(partial).unwrap();
        assert_eq!(rendering_info(&doc), r#"{"Keywords":"Classic"}"#);
        let none = r#"<Event><System/><EventData/></Event>"#;
        assert_eq!(rendering_info(&Document::parse(none).unwrap()), "");
    }

    // vendored from EVTXTriage: the standalone project's `crate::collection`
    // module is not vendored into triage-evtx (discovery lives in the binary
    // crate), so the sample-driven tests do a minimal local `.evtx` discovery.
    fn discover_sample_evtx(dir: &std::path::Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("evtx") {
                    files.push(path);
                }
            }
        }
        files
    }

    #[test]
    fn parses_sample_files_without_error() {
        let files = discover_sample_evtx(&sample_dir());
        if files.is_empty() {
            return;
        }
        let opts = ParseOptions::new();
        let maps = empty_maps();
        let mut count = 0usize;

        for path in &files {
            parse_evtx_file(path, &opts, &maps, &mut |_| count += 1).unwrap();
        }
        assert!(count > 0, "expected at least one parsed event");
    }

    #[test]
    fn id_include_filter_restricts_output() {
        let files = discover_sample_evtx(&sample_dir());
        if files.is_empty() {
            return;
        }
        let mut opts = ParseOptions::new();
        opts.include_ids.insert(99999); // unlikely to exist

        let maps = empty_maps();
        let mut count = 0usize;
        for path in &files {
            parse_evtx_file(path, &opts, &maps, &mut |_| count += 1).unwrap();
        }
        assert_eq!(count, 0);
    }

    #[test]
    fn id_exclude_filter_removes_events() {
        let files = discover_sample_evtx(&sample_dir());
        if files.is_empty() {
            return;
        }
        let opts_all = ParseOptions::new();
        let maps = empty_maps();
        let mut all_records = Vec::new();
        for path in &files {
            parse_evtx_file(path, &opts_all, &maps, &mut |r| all_records.push(r)).unwrap();
        }

        if all_records.is_empty() {
            return;
        }

        let Some(exclude_id) = all_records[0].event_id else {
            return;
        };
        let mut opts_ex = ParseOptions::new();
        opts_ex.exclude_ids.insert(exclude_id);

        let mut filtered = Vec::new();
        for path in &files {
            parse_evtx_file(path, &opts_ex, &maps, &mut |r| filtered.push(r)).unwrap();
        }
        assert!(filtered.iter().all(|r| r.event_id != Some(exclude_id)));
    }

    #[test]
    fn schema_invariants_hold() {
        let files = discover_sample_evtx(&sample_dir());
        if files.is_empty() {
            return;
        }
        let opts = ParseOptions::new();
        let maps = empty_maps();
        let mut records = Vec::new();
        for path in &files {
            parse_evtx_file(path, &opts, &maps, &mut |r| records.push(r)).unwrap();
        }
        for r in &records {
            // EvtxECmd parity: RecordNumber mirrors EventRecordId, ChunkNumber is
            // the 0-based chunk index, and live records are never hidden.
            assert_eq!(r.record_number, r.event_record_id);
            assert!(r.chunk_number >= 0);
            assert_eq!(r.hidden_record, "False");
        }
    }

    const SECURITY_4624_XML: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4624</EventID>
    <Level>0</Level>
    <Channel>Security</Channel>
    <Computer>HOST01.example.test</Computer>
    <Execution ProcessID="796" ThreadID="9456"/>
    <Security/>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2026-02-22T07:41:39.5117297Z"/>
    <EventRecordID>1837248</EventRecordID>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-0-0</Data>
    <Data Name="TargetUserName">HOST01$</Data>
    <Data Name="TargetDomainName">EXAMPLE.TEST</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="IpAddress">fe80::1</Data>
    <Data Name="TargetLogonId">0x17ba98af</Data>
    <Data Name="LogonGuid">A3F72D14-DC88-456C-ED77-AC006BC206A1</Data>
  </EventData>
</Event>"#;

    const SECURITY_4624_MAP: &str = r#"
Author: test
Channel: Security
Provider: Microsoft-Windows-Security-Auditing
EventId: 4624
Description: Successful logon
Maps:
  - Property: PayloadData1
    PropertyValue: "Target: %domain%\\%user%"
    Values:
      - {Name: domain, Value: '/Event/EventData/Data[@Name="TargetDomainName"]'}
      - {Name: user, Value: '/Event/EventData/Data[@Name="TargetUserName"]'}
  - Property: UserName
    PropertyValue: "%u%"
    Values:
      - {Name: u, Value: '/Event/EventData/Data[@Name="TargetUserName"]'}
  - Property: RemoteHost
    PropertyValue: "%ip%"
    Values:
      - {Name: ip, Value: '/Event/EventData/Data[@Name="IpAddress"]'}
  - Property: ExecutableInfo
    PropertyValue: "-"
"#;

    /// End-to-end check of `process_record`: the produced row must match the
    /// EvtxECmd column semantics (Level, RecordNumber, ChunkNumber, ProcessId,
    /// keyword translation, map-derived UserName/RemoteHost, JSON Payload).
    #[test]
    fn process_record_matches_evtxecmd_semantics() {
        let maps = MapIndex::from_contents([("Security_4624.map", SECURITY_4624_MAP)]);
        let opts = ParseOptions::new();
        let mut out = Vec::new();
        let at = RecordAt {
            event_record_id: 1837248,
            chunk_number: 0,
            hidden: false,
            extra_data_offset: 0,
            stored: 0,
        };
        process_record(
            SECURITY_4624_XML,
            &at,
            std::path::Path::new("Security.evtx"),
            (&opts, &maps),
            (
                &mut Budget::new(MAX_CHUNK_COST),
                &mut FileState::new(u64::MAX, &opts),
            ),
            &mut |r| out.push(r),
        )
        .unwrap();
        assert_eq!(out.len(), 1);
        let r = &out[0];
        assert_eq!(r.record_number, 1837248);
        assert_eq!(r.event_record_id, 1837248);
        assert_eq!(r.time_created, "2026-02-22T07:41:39.5117297Z");
        assert_eq!(r.event_id, Some(4624));
        assert_eq!(r.level, "LogAlways");
        assert_eq!(r.process_id, "796");
        assert_eq!(r.thread_id, "9456");
        assert_eq!(r.chunk_number, 0);
        assert_eq!(r.user_id, ""); // Security@UserID absent -> empty, not a fallback
        assert_eq!(r.user_name, "HOST01$"); // map-derived, lives in its own column
        assert_eq!(r.remote_host, "fe80::1");
        // An entry with no values fills nothing (ApplyMap's NOMATCH).
        assert_eq!(r.executable_info, "");
        assert_eq!(r.payload_data1, "Target: EXAMPLE.TEST\\HOST01$");
        assert_eq!(r.keywords, "Audit success");
        assert_eq!(r.hidden_record, "False");
        assert_eq!(r.extra_data_offset, 0);
        assert!(
            r.payload.starts_with(
                r##"{"EventData":{"Data":[{"@Name":"SubjectUserSid","#text":"S-1-0-0"}"##
            ),
            "payload was: {}",
            r.payload
        );
        // Value casing (hex, GUIDs) is the renderer's: render::tests.
    }
}
