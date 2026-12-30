//! One event record, reduced to what `trace` links on.

use chrono::{DateTime, Utc};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use triage_core::timestamp::parse_rfc3339_utc;
use triage_evtx::EventRecord;

/// A logon session's ID, unique within one boot of one host. Records differ in
/// the case of the hex, so it is compared as a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LogonId(pub u64);

impl LogonId {
    /// The session of `NT AUTHORITY\SYSTEM`.
    pub const SYSTEM: LogonId = LogonId(0x3e7);

    /// `0x` and one to sixteen hex digits, as event records write it.
    pub fn parse(s: &str) -> Option<LogonId> {
        let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
        // from_str_radix alone would take a sign, and any number of zeros.
        if hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok().map(LogonId)
    }
}

/// The named values of an event's `EventData` or `UserData`. Hosts keep
/// millions of these, so all names and values are in one text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fields {
    /// Each name and its value after it, sorted by name.
    text: Box<str>,
    /// Where each of those ends in `text`.
    ends: Box<[u32]>,
}

impl Fields {
    /// The value, or "" when the event has no such field.
    pub fn get(&self, name: &str) -> &str {
        let (mut low, mut high) = (0, self.ends.len() / 2);
        while low < high {
            let middle = low.midpoint(high);
            match self.part(2 * middle).cmp(name) {
                Ordering::Less => low = middle + 1,
                Ordering::Greater => high = middle,
                Ordering::Equal => return self.part(2 * middle + 1),
            }
        }
        ""
    }

    fn part(&self, index: usize) -> &str {
        let end = |index: usize| self.ends.get(index).map_or(0, |&end| end as usize);
        let start = index.checked_sub(1).map_or(0, end);
        self.text.get(start..end(index)).unwrap_or("")
    }

    /// The first value of a name is the one kept.
    fn new(mut pairs: Vec<(&str, &str)>) -> Fields {
        pairs.sort_by_key(|&(name, _)| name);
        pairs.dedup_by_key(|&mut (name, _)| name);
        let mut text = String::with_capacity(pairs.iter().map(|(n, v)| n.len() + v.len()).sum());
        let mut ends = Vec::with_capacity(2 * pairs.len());
        for part in pairs.into_iter().flat_map(|(name, value)| [name, value]) {
            text.push_str(part);
            ends.push(u32::try_from(text.len()).unwrap_or(u32::MAX));
        }
        Fields {
            text: text.into(),
            ends: ends.into(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_pairs(pairs: &[(&str, &str)]) -> Fields {
        Fields::new(pairs.to_vec())
    }

    /// Reads `EventRecord::payload`. `EventData` holds `Data` elements named by
    /// their `Name` attribute; unnamed ones have no name to ask for and are
    /// left out. `UserData` holds one element, of any name, whose children are
    /// the fields.
    fn from_payload(payload: &str) -> Fields {
        let Ok(root) = serde_json::from_str::<Value>(payload) else {
            return Fields::default();
        };
        let mut fields = Vec::new();
        for data in each(&root["EventData"]["Data"]) {
            if let Some(name) = data["@Name"].as_str() {
                fields.push((name, text(data)));
            }
        }
        if let Some(user) = root["UserData"].as_object() {
            let children = user
                .values()
                .flat_map(each)
                .filter_map(Value::as_object)
                .flatten();
            for (name, value) in children {
                // "@..." is an attribute and "#text" the element's own text.
                if !name.starts_with(['@', '#']) {
                    fields.push((name, text(value)));
                }
            }
        }
        Fields::new(fields)
    }
}

/// The payload writes same-named elements as a list and a lone one bare.
fn each(value: &Value) -> &[Value] {
    match value {
        Value::Array(items) => items,
        other => std::slice::from_ref(other),
    }
}

/// An element's text: bare when it has no attributes, else under `#text`.
fn text(value: &Value) -> &str {
    let value = each(value).first().unwrap_or(&Value::Null);
    value.as_str().or(value["#text"].as_str()).unwrap_or("")
}

/// The file an event was read from. A log's events all share one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourcePath(Arc<Path>);

impl Deref for SourcePath {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl From<&Path> for SourcePath {
    fn from(path: &Path) -> Self {
        Self(path.into())
    }
}

impl From<&str> for SourcePath {
    fn from(path: &str) -> Self {
        Path::new(path).into()
    }
}

impl PartialEq<PathBuf> for SourcePath {
    fn eq(&self, other: &PathBuf) -> bool {
        **self == **other
    }
}

#[derive(Debug, Clone)]
pub struct RawEvent {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub record_id: u64,
    pub time: DateTime<Utc>,
    pub computer: String,
    pub user_sid: String,
    /// The process that wrote the event (`System/Execution`). A process the
    /// event is about is in `fields`.
    pub process_id: u32,
    /// Recovered from a record's slack, not a live record.
    pub recovered: bool,
    pub file: SourcePath,
    pub fields: Fields,
}

impl RawEvent {
    /// `None` when the record's time cannot be read, so it cannot be placed, or
    /// when it has no event ID, so it is not known what it says. The reader
    /// counts those (`ReadReport::without_id`), and GAPS shows that.
    pub fn from_record(r: &EventRecord) -> Option<RawEvent> {
        RawEvent::from_record_of(&r.source_file.as_path().into(), r)
    }

    /// As `from_record`, sharing `file` with the log's other events.
    pub(crate) fn from_record_of(file: &SourcePath, r: &EventRecord) -> Option<RawEvent> {
        Some(RawEvent {
            channel: r.channel.clone(),
            provider: r.provider.clone(),
            event_id: r.event_id?,
            record_id: r.event_record_id,
            time: parse_rfc3339_utc(&r.time_created)?,
            computer: r.computer.clone(),
            user_sid: r.user_id.clone(),
            process_id: r.process_id.parse().unwrap_or(0),
            recovered: r.hidden_record == "True",
            file: file.clone(),
            fields: Fields::from_payload(&r.payload),
        })
    }

    /// The memory this event takes: itself, in a list whose sort needs half as
    /// much again; and its texts, each rounded up.
    pub(crate) fn size(&self) -> usize {
        let ends = size_of_val(&*self.fields.ends);
        let texts = [
            &self.channel,
            &self.provider,
            &self.computer,
            &self.user_sid,
        ]
        .map(String::capacity);
        let texts = texts.into_iter().chain([self.fields.text.len(), ends]);
        size_of::<RawEvent>() * 3 / 2 + texts.map(|len| len.next_multiple_of(16)).sum::<usize>()
    }
}

/// The design's "Evidence read" table. An ID means something only in its
/// channel.
pub(crate) const WANTED: &[(&str, &[u32])] = &[
    (
        "Security",
        &[
            1102, 4608, 4624, 4625, 4634, 4647, 4648, 4672, 4688, 4697, 4698, 4702, 4768, 4769,
            4771, 4776, 4778, 4779, 5140, 5145,
        ],
    ),
    ("System", &[12, 104, 6005, 6006, 6008, 7045]),
    ("Microsoft-Windows-Sysmon/Operational", &[1, 3]),
    ("Microsoft-Windows-WinRM/Operational", &[6, 91]),
    (
        "Microsoft-Windows-WMI-Activity/Operational",
        &[5857, 5858, 5860, 5861],
    ),
    (
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        &[21, 22, 23, 24, 25],
    ),
    (
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
        &[1149],
    ),
    (
        "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
        &[131],
    ),
    (
        "Microsoft-Windows-TerminalServices-RDPClient/Operational",
        &[1024, 1102],
    ),
    // SMB: the events that have maps in resources/evtx-maps.
    (
        "Microsoft-Windows-SmbClient/Connectivity",
        &[30805, 30806, 30807],
    ),
    ("Microsoft-Windows-SmbClient/Security", &[31001, 31010]),
    ("Microsoft-Windows-SMBServer/Audit", &[3000]),
    (
        "Microsoft-Windows-SMBServer/Operational",
        &[1016, 1017, 1020],
    ),
    ("Microsoft-Windows-SMBServer/Security", &[551]),
    ("OpenSSH/Operational", &[4]),
    ("Microsoft-Windows-PowerShell/Operational", &[4103, 4104]),
    ("PowerShellCore/Operational", &[4103, 4104]),
];

/// Whether the event is one that `trace` reads. Without an ID it is not.
pub fn is_wanted(channel: &str, event_id: Option<u32>) -> bool {
    let is_in = |ids: &[u32]| event_id.is_some_and(|id| ids.contains(&id));
    WANTED
        .iter()
        .any(|(name, ids)| name.eq_ignore_ascii_case(channel) && is_in(ids))
}

/// Whether any event of `channel` is wanted: the channel picks the log files.
pub(crate) fn is_wanted_channel(channel: &str) -> bool {
    WANTED
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(channel))
}

/// Every wanted ID, whatever its channel. An ID here is wanted only where
/// `is_wanted` says so; `read_hosts` does not filter by ID, because coverage
/// needs every record.
pub fn wanted_ids() -> HashSet<u32> {
    WANTED
        .iter()
        .flat_map(|(_, ids)| ids.iter().copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ev;
    use std::path::PathBuf;
    use triage_evtx::EventRecord;

    fn record(payload: &str) -> EventRecord {
        EventRecord {
            record_number: 7,
            event_record_id: 7,
            time_created: "2026-03-11T14:02:07.1234567Z".into(),
            event_id: Some(4624),
            level: "LogAlways".into(),
            provider: "Microsoft-Windows-Security-Auditing".into(),
            channel: "Security".into(),
            process_id: "796".into(),
            thread_id: "1".into(),
            computer: "WS01.corp.test".into(),
            chunk_number: 0,
            user_id: "S-1-5-18".into(),
            map_description: String::new(),
            user_name: String::new(),
            remote_host: String::new(),
            payload_data1: String::new(),
            payload_data2: String::new(),
            payload_data3: String::new(),
            payload_data4: String::new(),
            payload_data5: String::new(),
            payload_data6: String::new(),
            executable_info: String::new(),
            hidden_record: "False".into(),
            source_file: PathBuf::from("Security.evtx"),
            keywords: String::new(),
            extra_data_offset: 0,
            payload: payload.into(),
            rendering_info: String::new(),
        }
    }

    fn fields(payload: &str) -> Fields {
        RawEvent::from_record(&record(payload)).unwrap().fields
    }

    #[test]
    fn logon_ids_compare_as_numbers() {
        assert_eq!(LogonId::parse("0x3E7"), LogonId::parse("0x3e7"));
        assert_eq!(LogonId::parse("0x3E7"), Some(LogonId::SYSTEM));
        assert_eq!(
            LogonId::parse("0xffffffffffffffff"),
            Some(LogonId(u64::MAX))
        );
    }

    #[test]
    fn what_is_not_a_logon_id_is_none() {
        for text in [
            "",
            "-",
            "0x",
            "0xZZ",
            "0x+1",
            "999",
            "0x12345678901234567890",
        ] {
            assert_eq!(LogonId::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn event_data_is_read_by_name() {
        let f = fields(
            r##"{"EventData":{"Data":[{"@Name":"LogonType","#text":"3"},{"@Name":"X"},"loose"],"Binary":"00"}}"##,
        );
        assert_eq!(f.get("LogonType"), "3");
        assert_eq!(f.get("X"), "");
        assert_eq!(f.get("Absent"), "");
    }

    #[test]
    fn a_name_given_twice_keeps_its_first_value() {
        let f = fields(
            r##"{"EventData":{"Data":[{"@Name":"b","#text":"1"},{"@Name":"a","#text":"2"},{"@Name":"b","#text":"3"}]}}"##,
        );
        assert_eq!((f.get("a"), f.get("b"), f.get("c")), ("2", "1", ""));
        // The same fields in another order are the same.
        assert_eq!(f, Fields::from_pairs(&[("a", "2"), ("b", "1")]));
    }

    #[test]
    fn a_single_data_object_is_read_like_a_list() {
        let f = fields(r##"{"EventData":{"Data":{"@Name":"connection","#text":"fs02/wsman"}}}"##);
        assert_eq!(f.get("connection"), "fs02/wsman");
    }

    #[test]
    fn user_data_is_read_under_its_one_element_whatever_its_name() {
        let f = fields(r#"{"UserData":{"EventXML":{"User":"D\\u","Address":"10.0.0.1"}}}"#);
        assert_eq!(f.get("Address"), "10.0.0.1");
        assert_eq!(f.get("User"), "D\\u");
        // SMBServer names that element EventData; attributes are not fields,
        // and a child with attributes keeps its value in #text.
        let f = fields(
            r##"{"UserData":{"EventData":{"@Name":"n","ClientName":{"@a":"1","#text":"JUMP1"},"Empty":""}}}"##,
        );
        assert_eq!(f.get("ClientName"), "JUMP1");
        assert_eq!(f.get("@Name"), "");
        assert_eq!(f.get("Empty"), "");
    }

    #[test]
    fn payloads_with_no_named_values_give_no_fields() {
        for payload in [
            "",
            "{not json",
            "[]",
            r#"{"EventData":""}"#,
            r#"{"EventData":"text"}"#,
            r#"{"EventData":{"Data":"unnamed"}}"#,
            r#"{"EventData":{"Data":["a","b"]}}"#,
            r#"{"UserData":""}"#,
            r#"{"UserData":{"EventXML":""}}"#,
            r#"{"ProcessingErrorData":{"ErrorCode":"15005"}}"#,
        ] {
            assert_eq!(fields(payload), Fields::default(), "{payload}");
        }
    }

    #[test]
    fn a_record_maps_to_a_raw_event() {
        let e = RawEvent::from_record(&record("")).unwrap();
        assert_eq!(e.channel, "Security");
        assert_eq!(e.provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!((e.event_id, e.record_id, e.process_id), (4624, 7, 796));
        assert_eq!(e.time.to_rfc3339(), "2026-03-11T14:02:07.123456700+00:00");
        assert_eq!(e.computer, "WS01.corp.test");
        assert_eq!(e.user_sid, "S-1-5-18");
        assert_eq!(e.file, PathBuf::from("Security.evtx"));
        assert!(!e.recovered);
    }

    #[test]
    fn a_hidden_record_is_recovered_and_a_bad_time_is_no_event() {
        let mut r = record("");
        r.hidden_record = "True".into();
        assert!(RawEvent::from_record(&r).unwrap().recovered);
        r.time_created = "yesterday".into();
        assert!(RawEvent::from_record(&r).is_none());
    }

    /// It is no event. The page and `gaps.csv` say that, and how many.
    #[test]
    fn a_record_without_an_event_id_is_reported() {
        use crate::report::tests::{on, records};
        for (count, says) in [
            (1, "1 record has no event ID that is a number, record 2"),
            (
                2,
                "2 records have no event ID that is a number, the first is record 2",
            ),
        ] {
            let event = triage_testkit::large::Event {
                kind: ("4624x", "Security", "Microsoft-Windows-Security-Auditing"),
                fields: &[("LogonType", "3")],
            };
            let dir = tempfile::tempdir().unwrap();
            let log = triage_testkit::large::log(&event, count);
            std::fs::write(dir.path().join("Security.evtx"), log).unwrap();
            let root = crate::CaptureRoot {
                label: "WS01".into(),
                root: dir.path().to_path_buf(),
            };
            let trace = crate::trace(&[root], &on("WS01")).unwrap();
            let says = format!(
                "the Security log of WS01 is damaged: {says} (\"4624x\"): not used, look at \
                 them in the log"
            );
            let opts = crate::PageOptions {
                all: false,
                color: false,
                width: 100,
            };
            let page = crate::render(&trace, &opts);
            let words = page.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(words.contains(&says), "{page}");

            let out = dir.path().join("report");
            crate::write(&trace, &out).unwrap();
            let gaps = records(&std::fs::read_to_string(out.join("gaps.csv")).unwrap());
            let gap = gaps.iter().find(|gap| gap["kind"] == "records_skipped");
            let gap = gap.expect("a gap for the log");
            assert_eq!(gap["summary"], says);
            assert_eq!(gap["count"], count.to_string());
        }
    }

    #[test]
    fn channel_and_id_are_matched_together() {
        assert!(!is_wanted("Security", None));
        assert!(is_wanted("OpenSSH/Operational", Some(4)));
        assert!(!is_wanted("Microsoft-Windows-Sysmon/Operational", Some(4)));
        assert!(is_wanted("security", Some(4624)));
        assert!(is_wanted("Security", Some(1102)));
        assert!(is_wanted("System", Some(104)));
        assert!(!is_wanted("System", Some(1102)));
        assert!(!is_wanted("Security", Some(104)));
        assert!(is_wanted(
            "Microsoft-Windows-TerminalServices-RDPClient/Operational",
            Some(1102)
        ));
        assert!(!is_wanted("Sysmon/Operational", Some(1)));
    }

    #[test]
    fn every_source_in_the_design_is_wanted() {
        let ts = "Microsoft-Windows-TerminalServices";
        let ps = "Microsoft-Windows-PowerShell/Operational";
        let smb_server = "Microsoft-Windows-SMBServer";
        let table: &[(&str, &[u32])] = &[
            ("Security", &[4624, 4625, 4634, 4647, 4648, 4672]),
            ("Security", &[4688, 4697, 4698, 4702, 5140, 5145]),
            ("Security", &[4768, 4769, 4771, 4776, 4608, 1102]),
            ("Security", &[4778, 4779]),
            ("System", &[104, 12, 6005, 6006, 6008, 7045]),
            ("Microsoft-Windows-Sysmon/Operational", &[1, 3]),
            ("Microsoft-Windows-WinRM/Operational", &[6, 91]),
            (
                "Microsoft-Windows-WMI-Activity/Operational",
                &[5857, 5858, 5860, 5861],
            ),
            (
                &format!("{ts}-LocalSessionManager/Operational"),
                &[21, 22, 23, 24, 25],
            ),
            (
                &format!("{ts}-RemoteConnectionManager/Operational"),
                &[1149],
            ),
            (
                "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
                &[131],
            ),
            (&format!("{ts}-RDPClient/Operational"), &[1024, 1102]),
            (
                "Microsoft-Windows-SmbClient/Connectivity",
                &[30805, 30806, 30807],
            ),
            ("Microsoft-Windows-SmbClient/Security", &[31001, 31010]),
            (&format!("{smb_server}/Audit"), &[3000]),
            (&format!("{smb_server}/Operational"), &[1016, 1017, 1020]),
            (&format!("{smb_server}/Security"), &[551]),
            ("OpenSSH/Operational", &[4]),
            (ps, &[4103, 4104]),
            ("PowerShellCore/Operational", &[4103, 4104]),
        ];
        let mut all = std::collections::HashSet::new();
        for (channel, ids) in table {
            for &id in *ids {
                assert!(is_wanted(channel, Some(id)), "{channel} {id}");
                all.insert(id);
            }
        }
        assert_eq!(wanted_ids(), all);
    }

    #[test]
    fn synthetic_events_carry_their_fields() {
        let e = ev(
            "Security",
            4624,
            "2026-03-11T10:00:00Z",
            &[("LogonType", "3")],
        );
        assert_eq!(e.fields.get("LogonType"), "3");
    }
}
