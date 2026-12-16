use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use evtx::{EvtxParser, ParserSettings};
use roxmltree::Document;
use time::OffsetDateTime;

use crate::error::{EvtxTriageError, Result};
use crate::maps::{normalize_binxml_value, MapIndex};
use crate::record::EventRecord;

// ---------------------------------------------------------------------------
// Timestamp utilities
// ---------------------------------------------------------------------------

// TimeCreated is rendered as ISO 8601 UTC (`yyyy-MM-ddTHH:mm:ss.fffffffZ`) via
// the shared `triage_core::timestamp::format_iso8601`.
use triage_core::timestamp::format_iso8601 as format_time;

fn parse_system_time(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
}

/// Convert the record's binary header timestamp (`jiff::Timestamp`, re-exported
/// as `evtx::Timestamp`) to a `time::OffsetDateTime`, preserving full 100ns
/// FILETIME precision.
fn jiff_to_offset(ts: evtx::Timestamp) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(ts.as_nanosecond()).ok()
}

/// The event's TimeCreated, at full 100ns precision when recoverable.
///
/// The `evtx` crate's XML `SystemTime` is only microsecond-precise, so the 7th
/// fractional digit is lost (EvtxECmd reads the raw FILETIME and keeps it). The
/// record's binary header timestamp *does* carry the 100ns tick. When the
/// header timestamp denotes the same instant as the XML SystemTime (equal to
/// the microsecond), use it to recover the lost digit; otherwise — e.g.
/// forwarded events whose write-time differs from the event time — keep the
/// authoritative XML SystemTime.
fn time_created(system_time: OffsetDateTime, header_ts: evtx::Timestamp) -> String {
    if let Some(ht) = jiff_to_offset(header_ts) {
        let micros = |t: OffsetDateTime| t.unix_timestamp_nanos() / 1_000;
        if micros(ht) == micros(system_time) {
            return format_time(ht);
        }
    }
    format_time(system_time)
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
// Payload (raw event data as JSON, matching EvtxECmd's Payload column)
// ---------------------------------------------------------------------------

/// Build the `Payload` column: the event's `EventData`/`UserData` rendered as
/// JSON in the same shape EvtxECmd emits, e.g.
/// `{"EventData":{"Data":[{"@Name":"X","#text":"Y"}]}}`.
fn build_payload(doc: &Document<'_>) -> String {
    let root = doc.root_element();
    for container in ["EventData", "UserData"] {
        if let Some(node) = root
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == container)
        {
            let data: Vec<serde_json::Value> = node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "Data")
                .map(|n| {
                    // EvtxECmd omits the "#text" key entirely when a Data
                    // element has no value node (e.g. <Data Name="ProcessName"/>).
                    let name = n.attribute("Name");
                    let text = n.text().map(normalize_binxml_value);
                    match (name, text) {
                        (Some(name), Some(text)) => {
                            serde_json::json!({ "@Name": name, "#text": text })
                        }
                        (Some(name), None) => serde_json::json!({ "@Name": name }),
                        (None, Some(text)) => serde_json::json!({ "#text": text }),
                        (None, None) => serde_json::json!({}),
                    }
                })
                .collect();
            let obj = serde_json::json!({ container: { "Data": data } });
            return obj.to_string();
        }
    }
    String::new()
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
        for rec_res in chunk.iter() {
            let serialized = match rec_res.and_then(|r| r.into_xml()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("warning: skipping record in {}: {e}", path.display());
                    continue;
                }
            };
            let mut visitor_error = None;
            process_record(
                &serialized.data,
                serialized.event_record_id,
                serialized.timestamp,
                chunk_idx as i64,
                path,
                opts,
                maps,
                &mut |record| {
                    if visitor_error.is_none() {
                        if let Err(error) = on_record(record) {
                            visitor_error = Some(error);
                        }
                    }
                },
            );
            if let Some(error) = visitor_error {
                return Err(VisitError::Visitor(error));
            }
        }
    }

    Ok(())
}

/// Parse one record's XML into an `EventRecord`, applying filters and maps.
/// Skips the record (no callback) on malformed XML, an unparseable timestamp,
/// or a filter miss.
#[allow(clippy::too_many_arguments)]
fn process_record(
    xml: &str,
    event_record_id: u64,
    header_ts: evtx::Timestamp,
    chunk_number: i64,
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
    let process_id = xml_attr(&doc, &["System", "Execution"], "ProcessID").to_owned();
    let thread_id = xml_attr(&doc, &["System", "Execution"], "ThreadID").to_owned();
    // The record's own security principal (a SID). EvtxECmd puts this in UserId,
    // distinct from the map-derived UserName.
    let user_id = xml_attr(&doc, &["System", "Security"], "UserID").to_owned();
    let keywords = keywords_name(&normalize_binxml_value(xml_text(
        &doc,
        &["System", "Keywords"],
    )));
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
        record_number: event_record_id,
        event_record_id,
        time_created: time_created(system_time, header_ts),
        event_id,
        level,
        provider,
        channel,
        process_id,
        thread_id,
        computer,
        chunk_number,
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
        hidden_record: "False".to_owned(),
        source_file: path.to_owned(),
        keywords,
        extra_data_offset: 0,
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
        process_record(
            SECURITY_4624_XML,
            1837248,
            // Header timestamp at epoch (≠ the event SystemTime) so TimeCreated
            // falls back to the authoritative XML SystemTime in this unit test.
            evtx::Timestamp::UNIX_EPOCH,
            0,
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
        // EvtxECmd casing convention: hex uppercased, GUID lowercased.
        assert!(
            r.payload.contains(r##""#text":"0x17BA98AF""##),
            "hex not uppercased in payload: {}",
            r.payload
        );
        assert!(
            r.payload
                .contains(r##""#text":"a3f72d14-dc88-456c-ed77-ac006bc206a1""##),
            "GUID not lowercased in payload: {}",
            r.payload
        );
    }

    #[test]
    fn normalize_binxml_value_matches_evtxecmd_casing() {
        use crate::maps::normalize_binxml_value;
        assert_eq!(normalize_binxml_value("0x17ba98af"), "0x17BA98AF");
        assert_eq!(normalize_binxml_value("0x0"), "0x0");
        assert_eq!(
            normalize_binxml_value("A3F72D14-DC88-456C-ED77-AC006BC206A1"),
            "a3f72d14-dc88-456c-ed77-ac006bc206a1"
        );
        // Non-hex / non-GUID values pass through unchanged.
        assert_eq!(normalize_binxml_value("HOST01$"), "HOST01$");
        assert_eq!(normalize_binxml_value("fe80::1"), "fe80::1");
        assert_eq!(normalize_binxml_value("%%1842"), "%%1842");
    }
}
