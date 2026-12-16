use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use evtx::{EvtxParser, ParserSettings};
use roxmltree::Document;
use time::OffsetDateTime;

use crate::error::{EvtxTriageError, Result};
use crate::maps::MapIndex;
use crate::record::EventRecord;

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
}

impl ParseOptions {
    pub fn new() -> Self {
        Self {
            tdt_threshold_secs: 1.0,
            ..Default::default()
        }
    }
}

fn passes_filters(channel: &str, event_id: u32, time: OffsetDateTime, opts: &ParseOptions) -> bool {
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
    if !opts.include_ids.is_empty() && !opts.include_ids.contains(&event_id) {
        return false;
    }
    if opts.exclude_ids.contains(&event_id) {
        return false;
    }
    true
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
    let name_of = |n: &roxmltree::Node<'_, '_>| -> String {
        if n.is_text() {
            "#text".to_string()
        } else {
            n.tag_name().name().to_string()
        }
    };
    let mut order: Vec<(String, Vec<roxmltree::Node<'_, '_>>)> = Vec::new();
    for c in children {
        let name = name_of(&c);
        match order.iter_mut().find(|(n, _)| *n == name) {
            Some((_, group)) => group.push(c),
            None => order.push((name, vec![c])),
        }
    }
    for (name, group) in order {
        comma(out);
        json_string(&name, out);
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
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\u{85}' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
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

/// Stream records to a fallible visitor without collecting the complete log.
pub fn visit_evtx_file<E>(
    path: &Path,
    opts: &ParseOptions,
    maps: &MapIndex,
    on_record: &mut impl FnMut(EventRecord) -> std::result::Result<(), E>,
) -> std::result::Result<(), VisitError<E>> {
    let mut parser = EvtxParser::from_path(path)
        .map_err(|e| VisitError::Parse(EvtxTriageError::evtx_parse(path, e.to_string())))?;
    let settings = Arc::new(ParserSettings::default());

    // Iterate chunk-by-chunk so each record carries EvtxECmd's ChunkNumber (the
    // 0-based index of the chunk it lives in). `records()` would flatten this away.
    for (chunk_idx, chunk_res) in parser.chunks().enumerate() {
        let mut chunk_data = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                eprintln!("warning: skipping chunk in {}: {e}", path.display());
                continue;
            }
        };
        let mut chunk = match chunk_data.parse(Arc::clone(&settings)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("warning: cannot parse chunk in {}: {e}", path.display());
                continue;
            }
        };
        let mut records = chunk.iter();
        while let Some(rec_res) = records.next() {
            let record = match rec_res {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("warning: skipping record in {}: {e}", path.display());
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
                        eprintln!(
                            "warning: a hidden record in {} could not be read: {e}",
                            path.display()
                        );
                    })
                    .ok()
            });
            for (record, is_hidden) in
                std::iter::once((record, false)).chain(hidden.map(|r| (r, true)))
            {
                let at = RecordAt {
                    event_record_id: record.event_record_id,
                    chunk_number: chunk_idx as i64,
                    hidden: is_hidden,
                    extra_data_offset: Slack::of(&record).extra_data_offset,
                };
                let xml = crate::render::render_xml(&record.tree);
                let mut visitor_error = None;
                process_record(&xml, &at, path, opts, maps, &mut |record| {
                    if visitor_error.is_none() {
                        if let Err(error) = on_record(record) {
                            visitor_error = Some(error);
                        }
                    }
                });
                if let Some(error) = visitor_error {
                    return Err(VisitError::Visitor(error));
                }
            }
        }
    }

    Ok(())
}

/// EvtxECmd's ProcessId and ThreadId are `int`s read with `int.TryParse`
/// (`EventRecord.BuildProperties`): a value that is not one, or none, is 0.
fn dotnet_int(s: &str) -> String {
    s.trim().parse::<i32>().unwrap_or(0).to_string()
}

/// What a record's header and place in the chunk say about it.
struct RecordAt {
    event_record_id: u64,
    chunk_number: i64,
    hidden: bool,
    extra_data_offset: i64,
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
/// Skips the record (no callback) on malformed XML, an unparseable timestamp,
/// or a filter miss.
fn process_record(
    xml: &str,
    at: &RecordAt,
    path: &Path,
    opts: &ParseOptions,
    maps: &MapIndex,
    on_record: &mut impl FnMut(EventRecord),
) {
    let doc = match Document::parse(xml) {
        Ok(d) => d,
        Err(_) => return,
    };

    let channel = xml_text(&doc, &["System", "Channel"]).to_owned();
    let event_id: u32 = xml_text(&doc, &["System", "EventID"])
        .trim()
        .parse()
        .unwrap_or(0);

    let system_time_str = xml_attr(&doc, &["System", "TimeCreated"], "SystemTime");
    let system_time = match parse_system_time(system_time_str) {
        Some(t) => t,
        None => return,
    };

    if !passes_filters(&channel, event_id, system_time, opts) {
        return;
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

    // Maps: resolve each entry's template, assign to its named output column.
    let mut map_description = String::new();
    let mut user_name = String::new();
    let mut remote_host = String::new();
    let mut executable_info = String::new();
    let mut payload_slots: [String; 6] = Default::default();

    if let Some(map) = maps.lookup(event_id, &channel, &provider) {
        let mapped = map.apply(&doc);
        map_description = mapped.description;
        user_name = mapped.user_name.unwrap_or_default();
        remote_host = mapped.remote_host.unwrap_or_default();
        executable_info = mapped.executable_info.unwrap_or_default();
        for (slot, value) in payload_slots.iter_mut().zip(mapped.payload) {
            *slot = value.unwrap_or_default();
        }
    } else {
        let raw = extract_event_data_raw(&doc);
        for (i, v) in raw.into_iter().take(6).enumerate() {
            payload_slots[i] = v;
        }
    }

    let [p1, p2, p3, p4, p5, p6] = payload_slots;
    on_record(EventRecord {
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
    });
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

        let exclude_id = all_records[0].event_id;
        let mut opts_ex = ParseOptions::new();
        opts_ex.exclude_ids.insert(exclude_id);

        let mut filtered = Vec::new();
        for path in &files {
            parse_evtx_file(path, &opts_ex, &maps, &mut |r| filtered.push(r)).unwrap();
        }
        assert!(filtered.iter().all(|r| r.event_id != exclude_id));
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
        };
        process_record(
            SECURITY_4624_XML,
            &at,
            std::path::Path::new("Security.evtx"),
            &opts,
            &maps,
            &mut |r| out.push(r),
        );
        assert_eq!(out.len(), 1);
        let r = &out[0];
        assert_eq!(r.record_number, 1837248);
        assert_eq!(r.event_record_id, 1837248);
        assert_eq!(r.time_created, "2026-02-22T07:41:39.5117297Z");
        assert_eq!(r.event_id, 4624);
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
