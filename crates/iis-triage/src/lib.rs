//! IISTriage: parses Microsoft IIS logs in W3C extended format, one row per
//! request.
//!
//! Two artifacts, two datasets:
//!
//! - **Access logs** (`access`): `u_ex*.log` (UTF-8) and `ex*.log` (ANSI) under
//!   `inetpub\logs\LogFiles\W3SVC<n>\` (also `FTPSVC<n>\`, `SMTPSVC<n>\` and any
//!   other site directory the server writes W3C to).
//! - **HTTP.sys error logs** (`httperr`): `httperr*.log` under
//!   `System32\LogFiles\HTTPERR\`. These record requests the kernel driver
//!   rejected before they reached a site, and connection timeouts.
//!
//! The format is self-describing: a `#Fields:` directive names the columns of
//! every data line after it, and IIS writes a new one each time the service
//! starts or the field selection changes, so a single file can change shape
//! halfway. Columns are therefore mapped by name per directive, never by
//! position. A field this parser has no column for is kept in `ExtraFields`
//! (a JSON object, field name to value) rather than dropped; that is where IIS
//! custom fields such as `X-Forwarded-For` land.
//!
//! W3C `date`/`time` are always UTC regardless of the server's zone (the
//! "use local time" setting changes only file naming and rollover), so
//! `Timestamp` is declared UTC.
//!
//! Values are emitted as logged, with two exceptions, both documented in
//! `docs/tools/IISTriage.md`: a lone `-` (W3C's "no value") becomes empty, and
//! control and line/paragraph-separator characters become `<U+XXXX>`. The
//! latter matters: the NemesIIS exploit's request line carries U+2028, which
//! DuckDB's CSV reader treats as a line break, splitting the very rows an
//! analyst is looking for.
//!
//! With a rule set, each request in range is also tested against Sigma rules
//! as its line is read (see [`detect`]), which adds two datasets: one row per
//! rule matched (`detections`) and one row per rule (`detections_summary`).

pub mod detect;
pub mod names;

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use serde::Serialize;
use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::{TimeRange, WinTimestamp};
use triage_core::tool::{Scope, Tool};
use triage_sigma::RuleSet;

use detect::{Columns, Logged, LoggedEvent, Summary};

pub const DATASETS: &[DatasetSpec] = &[
    DatasetSpec {
        id: "access",
        default_basename: "IISTriage_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: None,
    },
    DatasetSpec {
        id: "httperr",
        default_basename: "IISTriage_Output_HttpErr",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_HttpErr"),
    },
    DatasetSpec {
        id: "detections",
        default_basename: "IISTriage_Detections",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Detections"),
    },
    DatasetSpec {
        id: "detections_summary",
        default_basename: "IISTriage_Detections_Summary",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Detections_Summary"),
    },
];

const fn bigint(column: &'static str) -> ColumnType {
    ColumnType {
        column,
        sql_type: SqlType::BigInt,
        time_semantics: None,
    }
}

const fn utc(column: &'static str) -> ColumnType {
    ColumnType {
        column,
        sql_type: SqlType::Timestamp,
        time_semantics: Some(TimeSemantics::Utc),
    }
}

const TIMESTAMP_UTC: ColumnType = utc("Timestamp");

/// Declared SQL types for the DuckDB view layer. Everything else is free text.
pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[
    DatasetColumnTypes {
        dataset_id: "access",
        columns: &[
            TIMESTAMP_UTC,
            bigint("ServerPort"),
            bigint("Status"),
            bigint("SubStatus"),
            bigint("Win32Status"),
            bigint("BytesSent"),
            bigint("BytesReceived"),
            bigint("TimeTakenMs"),
            bigint("LineNumber"),
        ],
    },
    DatasetColumnTypes {
        dataset_id: "httperr",
        columns: &[
            TIMESTAMP_UTC,
            bigint("ClientPort"),
            bigint("ServerPort"),
            bigint("Status"),
            bigint("LineNumber"),
        ],
    },
    DatasetColumnTypes {
        dataset_id: "detections",
        columns: &[
            TIMESTAMP_UTC,
            ColumnType {
                column: "Decoded",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            bigint("Status"),
            bigint("ServerPort"),
            bigint("LineNumber"),
        ],
    },
    DatasetColumnTypes {
        dataset_id: "detections_summary",
        columns: &[
            bigint("Hits"),
            utc("FirstSeen"),
            utc("LastSeen"),
            bigint("DistinctClientIps"),
        ],
    },
];

/// One request from a W3SVC (or other site) access log.
#[derive(Debug, Default, Serialize)]
pub struct AccessRecord {
    /// `date` + `time`, UTC.
    #[serde(rename = "Timestamp")]
    pub timestamp: WinTimestamp,
    /// `s-sitename`, e.g. `W3SVC1`.
    #[serde(rename = "SiteName")]
    pub site_name: String,
    /// `s-computername`.
    #[serde(rename = "ComputerName")]
    pub computer_name: String,
    /// `s-ip`.
    #[serde(rename = "ServerIp")]
    pub server_ip: String,
    /// `s-port`.
    #[serde(rename = "ServerPort")]
    pub server_port: Option<u64>,
    /// `cs-method`.
    #[serde(rename = "Method")]
    pub method: String,
    /// `cs-uri-stem`.
    #[serde(rename = "UriStem")]
    pub uri_stem: String,
    /// `cs-uri-query`.
    #[serde(rename = "UriQuery")]
    pub uri_query: String,
    /// `cs-username`.
    #[serde(rename = "Username")]
    pub username: String,
    /// `c-ip`.
    #[serde(rename = "ClientIp")]
    pub client_ip: String,
    /// `cs-version`, e.g. `HTTP/1.1`.
    #[serde(rename = "ProtocolVersion")]
    pub protocol_version: String,
    /// `cs(User-Agent)`, `+` for space as IIS logs it.
    #[serde(rename = "UserAgent")]
    pub user_agent: String,
    /// `cs(Cookie)`.
    #[serde(rename = "Cookie")]
    pub cookie: String,
    /// `cs(Referer)`.
    #[serde(rename = "Referer")]
    pub referer: String,
    /// `cs-host`.
    #[serde(rename = "Host")]
    pub host: String,
    /// `sc-status`.
    #[serde(rename = "Status")]
    pub status: Option<u64>,
    /// `sc-substatus`.
    #[serde(rename = "SubStatus")]
    pub sub_status: Option<u64>,
    /// `sc-win32-status`.
    #[serde(rename = "Win32Status")]
    pub win32_status: Option<u64>,
    /// `sc-bytes`.
    #[serde(rename = "BytesSent")]
    pub bytes_sent: Option<u64>,
    /// `cs-bytes`.
    #[serde(rename = "BytesReceived")]
    pub bytes_received: Option<u64>,
    /// `time-taken`, milliseconds.
    #[serde(rename = "TimeTakenMs")]
    pub time_taken_ms: Option<u64>,
    /// Fields with no column here, as a JSON object; empty when none.
    #[serde(rename = "ExtraFields")]
    pub extra_fields: String,
    /// Why this line did not parse cleanly; empty when it did.
    #[serde(rename = "Anomaly")]
    pub anomaly: String,
    /// The line as logged, set only when `Anomaly` is.
    #[serde(rename = "RawLine")]
    pub raw_line: String,
    /// The directory holding the log, e.g. `W3SVC1`.
    #[serde(rename = "LogDirectory")]
    pub log_directory: String,
    #[serde(rename = "SourceFile")]
    pub source_file: String,
    #[serde(rename = "LineNumber")]
    pub line_number: u64,
    /// `Timestamp` as an instant, for the run's time range; not an output column.
    #[serde(skip)]
    when: Option<DateTime<Utc>>,
}

/// One entry from an HTTP.sys `httperr*.log`.
#[derive(Debug, Default, Serialize)]
pub struct HttpErrRecord {
    /// `date` + `time`, UTC.
    #[serde(rename = "Timestamp")]
    pub timestamp: WinTimestamp,
    /// `c-ip`.
    #[serde(rename = "ClientIp")]
    pub client_ip: String,
    /// `c-port`.
    #[serde(rename = "ClientPort")]
    pub client_port: Option<u64>,
    /// `s-ip`.
    #[serde(rename = "ServerIp")]
    pub server_ip: String,
    /// `s-port`.
    #[serde(rename = "ServerPort")]
    pub server_port: Option<u64>,
    /// `cs-version`.
    #[serde(rename = "ProtocolVersion")]
    pub protocol_version: String,
    /// `cs-method`.
    #[serde(rename = "Method")]
    pub method: String,
    /// `cs-uri`: the full URI, query included.
    #[serde(rename = "Uri")]
    pub uri: String,
    /// `streamid` (HTTP/2 and HTTP/3).
    #[serde(rename = "StreamId")]
    pub stream_id: String,
    /// `streamid_ex`.
    #[serde(rename = "StreamIdEx")]
    pub stream_id_ex: String,
    /// `sc-status`; empty for a connection-level entry such as `Timer_*`.
    #[serde(rename = "Status")]
    pub status: Option<u64>,
    /// `s-siteid`.
    #[serde(rename = "SiteId")]
    pub site_id: String,
    /// `s-reason`, e.g. `BadRequest`, `Timer_ConnectionIdle`.
    #[serde(rename = "Reason")]
    pub reason: String,
    /// `s-queuename`, the application pool.
    #[serde(rename = "QueueName")]
    pub queue_name: String,
    /// `transport`.
    #[serde(rename = "Transport")]
    pub transport: String,
    #[serde(rename = "ExtraFields")]
    pub extra_fields: String,
    #[serde(rename = "Anomaly")]
    pub anomaly: String,
    #[serde(rename = "RawLine")]
    pub raw_line: String,
    #[serde(rename = "SourceFile")]
    pub source_file: String,
    #[serde(rename = "LineNumber")]
    pub line_number: u64,
    /// `Timestamp` as an instant, for the run's time range; not an output column.
    #[serde(skip)]
    when: Option<DateTime<Utc>>,
}

/// Which dataset a file's lines belong to. Decided by filename: HTTP.sys
/// names its logs `httperr<n>.log`, and nothing else does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Access,
    HttpErr,
}

fn kind_for(path: &Path) -> LogKind {
    let is_httperr = path
        .file_name()
        .map(|n| {
            n.to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("httperr")
        })
        .unwrap_or(false);
    if is_httperr {
        LogKind::HttpErr
    } else {
        LogKind::Access
    }
}

/// A W3C value as it goes into a column: `-` (no value) becomes empty, and
/// any character a line-oriented reader could take as a break, or that a
/// terminal would act on, becomes `<U+XXXX>`.
pub fn clean_value(raw: &str) -> String {
    if raw == "-" {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            out.push_str(&format!("<U+{:04X}>", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// A numeric W3C value. `Ok(None)` for `-`; `Err` for anything else that is
/// not an unsigned decimal, so the caller can record the anomaly.
fn number(raw: &str) -> Result<Option<u64>, ()> {
    if raw == "-" {
        return Ok(None);
    }
    raw.parse::<u64>().map(Some).map_err(|_| ())
}

/// W3C `date` (`yyyy-MM-dd`) and `time` (`HH:mm:ss`, fractional seconds
/// tolerated), both UTC. `None` for anything that does not parse.
pub fn parse_timestamp(date: &str, time: &str) -> Option<WinTimestamp> {
    parse_datetime(date, time).map(|(ts, _)| ts)
}

/// `parse_timestamp`, also returning the instant for range checks.
fn parse_datetime(date: &str, time: &str) -> Option<(WinTimestamp, DateTime<Utc>)> {
    let d = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    let t = NaiveTime::parse_from_str(time, "%H:%M:%S%.f").ok()?;
    let dt = d.and_time(t).and_utc();
    let ts = WinTimestamp::from_unix_nanos(dt.timestamp(), dt.timestamp_subsec_nanos());
    (!ts.is_none()).then_some((ts, dt))
}

/// Per-line state shared by both record kinds: fields with no column, and
/// what went wrong.
#[derive(Default)]
struct LineNotes {
    extra: serde_json::Map<String, serde_json::Value>,
    anomalies: Vec<String>,
}

impl LineNotes {
    fn extra(&mut self, name: &str, value: &str) {
        self.extra.insert(
            name.to_string(),
            serde_json::Value::String(clean_value(value)),
        );
    }

    fn number(&mut self, name: &str, value: &str) -> Option<u64> {
        number(value).unwrap_or_else(|()| {
            self.anomalies
                .push(format!("{name} is not a number: {}", clean_value(value)));
            None
        })
    }

    /// `ExtraFields` and `Anomaly`.
    fn finish(self) -> (String, String) {
        let extra = if self.extra.is_empty() {
            String::new()
        } else {
            serde_json::Value::Object(self.extra).to_string()
        };
        (extra, self.anomalies.join("; "))
    }
}

/// Pairs each `#Fields` name with this line's value, noting a count mismatch.
/// Fields past the end of a short line have no value; values past the last
/// field are kept only in `RawLine`.
fn pair<'a>(
    fields: &'a [String],
    values: &[&'a str],
    notes: &mut LineNotes,
) -> Vec<(&'a str, &'a str)> {
    if fields.len() != values.len() {
        notes.anomalies.push(format!(
            "#Fields names {} fields, line has {}",
            fields.len(),
            values.len()
        ));
    }
    fields
        .iter()
        .map(String::as_str)
        .zip(values.iter().copied())
        .collect()
}

fn timestamp_of(
    pairs: &[(&str, &str)],
    notes: &mut LineNotes,
) -> (WinTimestamp, Option<DateTime<Utc>>) {
    let get = |want: &str| pairs.iter().find(|(n, _)| *n == want).map(|(_, v)| *v);
    match (get("date"), get("time")) {
        (Some(d), Some(t)) => match parse_datetime(d, t) {
            Some((ts, dt)) => (ts, Some(dt)),
            None => {
                notes.anomalies.push(format!(
                    "unparseable date/time: {} {}",
                    clean_value(d),
                    clean_value(t)
                ));
                (WinTimestamp::none(), None)
            }
        },
        _ => {
            notes.anomalies.push("no date/time field".to_string());
            (WinTimestamp::none(), None)
        }
    }
}

fn access_record(fields: &[String], values: &[&str]) -> AccessRecord {
    let mut notes = LineNotes::default();
    let pairs = pair(fields, values, &mut notes);
    let (timestamp, when) = timestamp_of(&pairs, &mut notes);
    let mut r = AccessRecord {
        timestamp,
        when,
        ..AccessRecord::default()
    };
    for &(name, value) in &pairs {
        match name {
            "date" | "time" => {}
            "s-sitename" => r.site_name = clean_value(value),
            "s-computername" => r.computer_name = clean_value(value),
            "s-ip" => r.server_ip = clean_value(value),
            "s-port" => r.server_port = notes.number(name, value),
            "cs-method" => r.method = clean_value(value),
            "cs-uri-stem" => r.uri_stem = clean_value(value),
            "cs-uri-query" => r.uri_query = clean_value(value),
            "cs-username" => r.username = clean_value(value),
            "c-ip" => r.client_ip = clean_value(value),
            "cs-version" => r.protocol_version = clean_value(value),
            "cs(user-agent)" => r.user_agent = clean_value(value),
            "cs(cookie)" => r.cookie = clean_value(value),
            "cs(referer)" => r.referer = clean_value(value),
            "cs-host" => r.host = clean_value(value),
            "sc-status" => r.status = notes.number(name, value),
            "sc-substatus" => r.sub_status = notes.number(name, value),
            "sc-win32-status" => r.win32_status = notes.number(name, value),
            "sc-bytes" => r.bytes_sent = notes.number(name, value),
            "cs-bytes" => r.bytes_received = notes.number(name, value),
            "time-taken" => r.time_taken_ms = notes.number(name, value),
            other => notes.extra(other, value),
        }
    }
    (r.extra_fields, r.anomaly) = notes.finish();
    r
}

fn httperr_record(fields: &[String], values: &[&str]) -> HttpErrRecord {
    let mut notes = LineNotes::default();
    let pairs = pair(fields, values, &mut notes);
    let (timestamp, when) = timestamp_of(&pairs, &mut notes);
    let mut r = HttpErrRecord {
        timestamp,
        when,
        ..HttpErrRecord::default()
    };
    for &(name, value) in &pairs {
        match name {
            "date" | "time" => {}
            "c-ip" => r.client_ip = clean_value(value),
            "c-port" => r.client_port = notes.number(name, value),
            "s-ip" => r.server_ip = clean_value(value),
            "s-port" => r.server_port = notes.number(name, value),
            "cs-version" => r.protocol_version = clean_value(value),
            "cs-method" => r.method = clean_value(value),
            "cs-uri" => r.uri = clean_value(value),
            "streamid" => r.stream_id = clean_value(value),
            "streamid_ex" => r.stream_id_ex = clean_value(value),
            "sc-status" => r.status = notes.number(name, value),
            "s-siteid" => r.site_id = clean_value(value),
            "s-reason" => r.reason = clean_value(value),
            "s-queuename" => r.queue_name = clean_value(value),
            "transport" => r.transport = clean_value(value),
            other => notes.extra(other, value),
        }
    }
    (r.extra_fields, r.anomaly) = notes.finish();
    r
}

/// The field names of a `#Fields:` directive, lower-cased: IIS writes
/// `cs(User-Agent)`, but the names are case-insensitive and custom fields
/// are free-form.
fn field_names(directive: &str) -> Vec<String> {
    directive
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect()
}

/// The IIS parser. `range` limits a run to a time window: access-log files
/// whose names cannot fall in it are skipped, and rows outside it are not
/// written or tested against the rules. The default range is unbounded.
#[derive(Debug, Default)]
pub struct IisTool {
    pub range: TimeRange,
    /// The rules to test each request against; `None` turns detection off.
    pub detect: Option<Arc<RuleSet>>,
    /// Leave out the `access` and `httperr` datasets. With detection off
    /// there is then nothing to write.
    pub detections_only: bool,
    /// What `finish` and the manifest report about the hits so far.
    summary: RefCell<Summary>,
}

impl IisTool {
    /// A tool that only parses, with detection off.
    pub fn with_range(range: TimeRange) -> Self {
        Self::new(range, None, false)
    }

    pub fn new(range: TimeRange, detect: Option<Arc<RuleSet>>, detections_only: bool) -> Self {
        Self {
            range,
            detect,
            detections_only,
            summary: RefCell::default(),
        }
    }

    /// Writes a detection for each rule the request matches; returns how many.
    fn detect(
        &self,
        event: &LoggedEvent,
        logged: Logged,
        out: &mut OutputRouter,
    ) -> Result<u64, TriageError> {
        let Some(rules) = &self.detect else {
            return Ok(0);
        };
        let mut written = 0;
        for (rule, hit) in rules.evaluate(event) {
            out.write("detections", &logged.detection(rule, &hit, event))?;
            self.summary.borrow_mut().add(rule, logged);
            written += 1;
        }
        Ok(written)
    }
}

impl Tool for IisTool {
    fn binary_name(&self) -> &'static str {
        "IISTriage"
    }

    /// `u_ex` is the UTF-8 W3C naming, `ex` the ANSI one; IIS's own `in`/`nc`
    /// formats are not W3C and are not read. `ex*.log` is broad, so
    /// `validate_legacy` is the real gate.
    fn patterns(&self) -> &[&'static str] {
        &["u_ex*.log", "ex*.log", "httperr*.log"]
    }

    /// A W3C log opens with directives: the first line is a `#` directive and
    /// a `#Fields:` line follows within the header.
    fn validate_legacy(&self, path: &Path) -> bool {
        let Ok(f) = std::fs::File::open(path) else {
            return false;
        };
        let mut head = Vec::with_capacity(4096);
        if f.take(4096).read_to_end(&mut head).is_err() {
            return false;
        }
        let text = String::from_utf8_lossy(&head);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        text.starts_with('#') && text.lines().any(|l| l.starts_with("#Fields:"))
    }

    /// The file-name rule, only for a bounded range; content is checked by
    /// the default `validate` afterwards.
    fn outside_time_range(&self, path: &Path) -> Option<String> {
        if self.range.is_unbounded() {
            return None;
        }
        let name = path.file_name()?.to_string_lossy();
        names::name_outside_range(&name, &self.range)
            .then(|| format!("file name {name} cannot hold rows in the time range"))
    }

    fn datasets(&self) -> &'static [DatasetSpec] {
        DATASETS
    }

    fn column_types(&self) -> &'static [DatasetColumnTypes] {
        COLUMN_TYPES
    }

    fn scope(&self) -> Scope {
        Scope::SystemWide
    }

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let artifact_err = |e: std::io::Error| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        };
        let file = std::fs::File::open(path).map_err(artifact_err)?;
        let mut reader = BufReader::new(file);
        let kind = kind_for(path);
        let source_file = path.display().to_string();
        let log_directory = path
            .parent()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        let mut fields: Vec<String> = Vec::new();
        let mut columns = Columns::default();
        let mut buf = Vec::new();
        let mut line_number = 0u64;
        let mut written = 0u64;
        loop {
            buf.clear();
            // Split on LF only: U+2028 and friends inside a request are data,
            // not line ends (see the module doc).
            if reader.read_until(b'\n', &mut buf).map_err(artifact_err)? == 0 {
                break;
            }
            line_number += 1;
            let raw = String::from_utf8_lossy(&buf);
            let mut line = raw.trim_end_matches(['\n', '\r']);
            if line_number == 1 {
                line = line.strip_prefix('\u{feff}').unwrap_or(line);
            }
            if let Some(directive) = line.strip_prefix("#Fields:") {
                fields = field_names(directive);
                if self.detect.is_some() {
                    columns = Columns::new(&fields);
                }
                continue;
            }
            // Only a line *starting* with `#` is a directive; `#` inside a
            // request (the NemesIIS payload's `#If`) is data.
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let values: Vec<&str> = line.split_ascii_whitespace().collect();
            let no_fields = fields.is_empty();
            let event = LoggedEvent::new(&columns, &values, line);
            match kind {
                LogKind::Access => {
                    let mut r = access_record(&fields, &values);
                    if no_fields {
                        r.anomaly = "data line before any #Fields directive".into();
                    }
                    if !r.anomaly.is_empty() {
                        r.raw_line = clean_value(line);
                    }
                    r.log_directory = log_directory.clone();
                    r.source_file = source_file.clone();
                    r.line_number = line_number;
                    if !self.range.keeps(r.when) {
                        continue;
                    }
                    if !self.detections_only {
                        out.write("access", &r)?;
                        written += 1;
                    }
                    written += self.detect(&event, Logged::Access(&r), out)?;
                }
                LogKind::HttpErr => {
                    let mut r = httperr_record(&fields, &values);
                    if no_fields {
                        r.anomaly = "data line before any #Fields directive".into();
                    }
                    if !r.anomaly.is_empty() {
                        r.raw_line = clean_value(line);
                    }
                    r.source_file = source_file.clone();
                    r.line_number = line_number;
                    if !self.range.keeps(r.when) {
                        continue;
                    }
                    if !self.detections_only {
                        out.write("httperr", &r)?;
                        written += 1;
                    }
                    written += self.detect(&event, Logged::HttpErr(&r), out)?;
                }
            }
        }
        Ok(written)
    }

    fn finish(&self, out: &mut OutputRouter) -> Result<(), TriageError> {
        if let Some(rules) = &self.detect {
            for row in self.summary.borrow().rows(rules) {
                out.write("detections_summary", &row)?;
            }
        }
        Ok(())
    }

    fn manifest_extension(&self) -> Option<(&'static str, serde_json::Value)> {
        let rules = self.detect.as_ref()?;
        let summary = self.summary.borrow();
        Some(("detections", summary.manifest(rules, self.detections_only)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS_FIELDS: &str = " date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken";

    fn fields() -> Vec<String> {
        field_names(ACCESS_FIELDS)
    }

    fn split(line: &str) -> Vec<&str> {
        line.split_ascii_whitespace().collect()
    }

    #[test]
    fn maps_access_fields_by_name() {
        let line = "2026-12-09 11:02:34 10.0.0.5 GET /default.aspx a=1 443 - 203.0.113.7 Mozilla/5.0+(X11) - 200 0 0 1234 567 89";
        let r = access_record(&fields(), &split(line));
        assert_eq!(r.timestamp.to_string(), "2026-12-09T11:02:34.0000000Z");
        assert_eq!(r.method, "GET");
        assert_eq!(r.uri_stem, "/default.aspx");
        assert_eq!(r.uri_query, "a=1");
        assert_eq!(r.server_port, Some(443));
        assert_eq!(r.username, "");
        assert_eq!(r.client_ip, "203.0.113.7");
        assert_eq!(r.user_agent, "Mozilla/5.0+(X11)");
        assert_eq!(r.referer, "");
        assert_eq!(r.status, Some(200));
        assert_eq!(r.win32_status, Some(0));
        assert_eq!(r.bytes_sent, Some(1234));
        assert_eq!(r.bytes_received, Some(567));
        assert_eq!(r.time_taken_ms, Some(89));
        assert_eq!(r.anomaly, "");
        assert_eq!(r.extra_fields, "");
    }

    /// The NemesIIS request line: U+2028 and a `#If` inside one field. The
    /// line must stay one record, with the separator made visible.
    #[test]
    fn line_separator_and_hash_inside_a_field_stay_in_one_record() {
        let line = "2026-12-09 11:02:34 10.0.0.5 GET /:\u{201d},1)\u{2028}x a=#If+P=0 443 - 203.0.113.7 - - 200 0 0 1 1 1";
        let r = access_record(&fields(), &split(line));
        assert_eq!(r.uri_stem, "/:\u{201d},1)<U+2028>x");
        assert_eq!(r.uri_query, "a=#If+P=0");
        assert_eq!(r.anomaly, "");
    }

    #[test]
    fn unknown_fields_go_to_extra_fields() {
        let f = field_names(" date time c-ip X-Forwarded-For");
        let r = access_record(&f, &split("2026-12-09 11:02:34 10.0.0.1 198.51.100.9"));
        assert_eq!(r.extra_fields, r#"{"x-forwarded-for":"198.51.100.9"}"#);
    }

    #[test]
    fn short_line_and_bad_number_are_anomalies_not_errors() {
        let r = access_record(&fields(), &split("2026-12-09 11:02:34 10.0.0.5 GET"));
        assert!(r.anomaly.contains("17 fields, line has 4"), "{}", r.anomaly);
        assert_eq!(r.method, "GET");

        let f = field_names(" date time sc-status");
        let r = access_record(&f, &split("2026-12-09 11:02:34 2OO"));
        assert_eq!(r.status, None);
        assert!(
            r.anomaly.contains("sc-status is not a number"),
            "{}",
            r.anomaly
        );

        let r = access_record(&f, &split("2026-13-09 25:02:34 200"));
        assert!(r.timestamp.is_none());
        assert!(r.anomaly.contains("unparseable date/time"), "{}", r.anomaly);
    }

    #[test]
    fn httperr_fields_including_the_newer_columns() {
        let f = field_names(" date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid streamid_ex sc-status s-siteid s-reason s-queuename transport");
        let line = "2026-12-09 12:00:01 203.0.113.7 51234 10.0.0.5 443 - - - - - - - Timer_ConnectionIdle - -";
        let r = httperr_record(&f, &split(line));
        assert_eq!(r.client_port, Some(51234));
        assert_eq!(r.status, None);
        assert_eq!(r.reason, "Timer_ConnectionIdle");
        assert_eq!(r.anomaly, "");
    }

    #[test]
    fn clean_value_escapes_breaks_and_controls_only() {
        assert_eq!(clean_value("-"), "");
        assert_eq!(clean_value("--"), "--");
        assert_eq!(
            clean_value("a\u{2029}b\u{85}c\u{1b}d"),
            "a<U+2029>b<U+0085>c<U+001B>d"
        );
        assert_eq!(clean_value("caf\u{e9}"), "caf\u{e9}");
    }

    #[test]
    fn kind_is_decided_by_filename() {
        assert_eq!(
            kind_for(Path::new("HTTPERR/httperr12.log")),
            LogKind::HttpErr
        );
        assert_eq!(
            kind_for(Path::new("W3SVC1/u_ex261209.log")),
            LogKind::Access
        );
    }

    #[test]
    fn timestamp_parse_is_total_over_odd_input() {
        for (d, t) in [
            ("", ""),
            ("0000-00-00", "00:00:00"),
            ("9999-12-31", "23:59:59.9999999"),
            ("2026-02-30", "12:00:00"),
            ("+262143-01-01", "00:00:00"),
            ("2026-12-09", "24:00:00"),
        ] {
            let _ = parse_timestamp(d, t);
        }
        assert_eq!(
            parse_timestamp("2026-12-09", "11:02:34.5")
                .map(|t| t.to_string())
                .as_deref(),
            Some("2026-12-09T11:02:34.5000000Z")
        );
    }

    mod range {
        use super::super::*;
        use chrono::{DateTime, Utc};
        use triage_core::output::layout::OutputLayoutMode;
        use triage_core::output::router::RouterOptions;
        use triage_core::timestamp::TimeRange;
        use triage_core::tool::Validation;

        const ACCESS_HEAD: &str = "#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Fields: date time c-ip cs-method cs-uri-stem sc-status\n";
        const HTTPERR_HEAD: &str = "#Software: Microsoft HTTP API 2.0\n#Version: 1.0\n#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid streamid_ex sc-status s-siteid s-reason s-queuename transport\n";

        fn at(s: &str) -> DateTime<Utc> {
            DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
        }

        fn range(start: Option<&str>, end: Option<&str>) -> TimeRange {
            TimeRange {
                start: start.map(at),
                end: end.map(at),
            }
        }

        /// Parse `body` as `name` under `range`; returns the written count
        /// and the `LineNumber` and `Anomaly` columns of each written row.
        fn run(name: &str, body: &str, range: TimeRange) -> (u64, Vec<(String, String)>) {
            let tmp = tempfile::tempdir().unwrap();
            let input = tmp.path().join(name);
            std::fs::write(&input, body).unwrap();
            let out = tmp.path().join("out");
            let tool = IisTool::with_range(range);
            let mut router = OutputRouter::new(
                tool.binary_name(),
                tool.datasets(),
                RouterOptions {
                    csv_root: Some(out.clone()),
                    json_root: None,
                    csvf: None,
                    jsonf: None,
                    pretty: false,
                    overwrite: false,
                    run_stamp: None,
                    layout_mode: OutputLayoutMode::Flat,
                },
            )
            .unwrap();
            router.set_identity(triage_core::attribution::Identity::System);
            let count = tool.parse(&input, &mut router).unwrap();
            router.finish().into_outcome().unwrap();
            let mut rows = Vec::new();
            for e in std::fs::read_dir(&out).into_iter().flatten().flatten() {
                let mut rdr = csv::Reader::from_path(e.path()).unwrap();
                let h = rdr.headers().unwrap().clone();
                let col = |r: &csv::StringRecord, n: &str| {
                    r.get(h.iter().position(|x| x == n).unwrap())
                        .unwrap()
                        .to_string()
                };
                for r in rdr.records().map(Result::unwrap) {
                    rows.push((col(&r, "LineNumber"), col(&r, "Anomaly")));
                }
            }
            (count, rows)
        }

        fn validate(name: &str, range: TimeRange) -> Validation {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join(name);
            let head = if name.starts_with("httperr") {
                HTTPERR_HEAD
            } else {
                ACCESS_HEAD
            };
            std::fs::write(&p, head).unwrap();
            IisTool::with_range(range).validate(&p)
        }

        const THREE_ROWS: &str = "2026-12-02 09:00:00 10.0.0.1 GET /a 200\n2026-12-02 10:00:00 10.0.0.1 GET /b 200\n2026-12-02 11:00:00 10.0.0.1 GET /c 200\n";

        #[test]
        fn out_of_range_access_file_is_outside_time_range() {
            let r = range(Some("2026-12-01T00:00:00Z"), None);
            assert!(matches!(
                validate("u_ex250101.log", r),
                Validation::OutsideTimeRange { .. }
            ));
            assert_eq!(validate("httperr1.log", r), Validation::Supported);
            assert_eq!(
                validate("u_ex250101.log", TimeRange::default()),
                Validation::Supported
            );
        }

        #[test]
        fn rows_outside_range_are_not_written() {
            let r = range(Some("2026-12-02T10:00:00Z"), Some("2026-12-02T10:00:00Z"));
            let body = format!("{ACCESS_HEAD}{THREE_ROWS}");
            let (count, rows) = run("u_ex261202.log", &body, r);
            assert_eq!(count, 1);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, "5");
        }

        #[test]
        fn httperr_rows_are_filtered() {
            let r = range(Some("2026-12-02T10:00:00Z"), Some("2026-12-02T10:00:00Z"));
            let row = |t: &str| {
                format!("2026-12-02 {t} 203.0.113.7 51234 10.0.0.5 443 HTTP/1.1 GET /bad - - 400 - BadRequest - -\n")
            };
            let body = format!(
                "{HTTPERR_HEAD}{}{}{}",
                row("09:00:00"),
                row("10:00:00"),
                row("11:00:00")
            );
            let (count, rows) = run("httperr1.log", &body, r);
            assert_eq!(count, 1);
            assert_eq!(rows[0].0, "5");
        }

        #[test]
        fn month_boundary_file_is_not_skipped() {
            let r = range(Some("2026-12-01T00:00:00Z"), None);
            assert_eq!(validate("u_ex261130.log", r), Validation::Supported);
            let body = format!("{ACCESS_HEAD}2026-12-01 00:10:00 10.0.0.1 GET /a 200\n");
            assert_eq!(run("u_ex261130.log", &body, r).0, 1);
        }

        #[test]
        fn undated_row_is_kept() {
            let r = range(Some("2026-12-02T10:00:00Z"), None);
            let body = format!("{ACCESS_HEAD}garbage 10:00:00 10.0.0.1 GET /a 200\n");
            let (count, rows) = run("u_ex261202.log", &body, r);
            assert_eq!(count, 1);
            assert!(rows[0].1.contains("unparseable date/time"), "{rows:?}");
        }

        #[test]
        fn in_range_name_with_bad_content_is_still_unsupported() {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("u_ex261202.log");
            std::fs::write(&p, "not a W3C log\n").unwrap();
            let r = range(Some("2026-12-01T00:00:00Z"), None);
            assert!(matches!(
                IisTool::with_range(r).validate(&p),
                Validation::Unsupported { .. }
            ));
        }

        #[test]
        fn end_only_range_skips_later_files() {
            let r = range(None, Some("2026-11-01T00:00:00Z"));
            assert!(matches!(
                validate("u_ex261202.log", r),
                Validation::OutsideTimeRange { .. }
            ));
            assert_eq!(validate("u_ex261031.log", r), Validation::Supported);
        }
    }
}
