use serde::Serialize;
use std::path::PathBuf;

/// One output row. Field order is the column order, and `#[serde(rename)]`
/// supplies the header names — both chosen to match EvtxECmd's CSV exactly
/// (28 columns, same order). JSON output uses the same renamed keys.
#[derive(Debug, Clone, Serialize)]
pub struct EventRecord {
    #[serde(rename = "RecordNumber")]
    pub record_number: u64,
    #[serde(rename = "EventRecordId")]
    pub event_record_id: u64,
    #[serde(rename = "TimeCreated")]
    pub time_created: String,
    #[serde(rename = "EventId")]
    /// `None` when the record's `EventID` is missing or not a number: an empty
    /// cell in CSV. `null` in JSON, or no key where the writer leaves nulls out,
    /// as the output router does.
    pub event_id: Option<u32>,
    #[serde(rename = "Level")]
    pub level: String,
    #[serde(rename = "Provider")]
    pub provider: String,
    #[serde(rename = "Channel")]
    pub channel: String,
    #[serde(rename = "ProcessId")]
    pub process_id: String,
    #[serde(rename = "ThreadId")]
    pub thread_id: String,
    #[serde(rename = "Computer")]
    pub computer: String,
    #[serde(rename = "ChunkNumber")]
    pub chunk_number: i64,
    #[serde(rename = "UserId")]
    pub user_id: String,
    #[serde(rename = "MapDescription")]
    pub map_description: String,
    #[serde(rename = "UserName")]
    pub user_name: String,
    #[serde(rename = "RemoteHost")]
    pub remote_host: String,
    #[serde(rename = "PayloadData1")]
    pub payload_data1: String,
    #[serde(rename = "PayloadData2")]
    pub payload_data2: String,
    #[serde(rename = "PayloadData3")]
    pub payload_data3: String,
    #[serde(rename = "PayloadData4")]
    pub payload_data4: String,
    #[serde(rename = "PayloadData5")]
    pub payload_data5: String,
    #[serde(rename = "PayloadData6")]
    pub payload_data6: String,
    #[serde(rename = "ExecutableInfo")]
    pub executable_info: String,
    #[serde(rename = "HiddenRecord")]
    pub hidden_record: String,
    #[serde(rename = "SourceFile")]
    pub source_file: PathBuf,
    #[serde(rename = "Keywords")]
    pub keywords: String,
    #[serde(rename = "ExtraDataOffset")]
    pub extra_data_offset: i64,
    #[serde(rename = "Payload")]
    pub payload: String,
    #[serde(rename = "RenderingInfo")]
    pub rendering_info: String,
}

impl EventRecord {
    /// The bytes of the columns that hold text out of the log, as CSV or JSON
    /// hold them: both write a quote as two characters.
    pub(crate) fn text_size(&self) -> u64 {
        let of_record = [
            &self.level,
            &self.provider,
            &self.channel,
            &self.process_id,
            &self.thread_id,
            &self.computer,
            &self.user_id,
            &self.keywords,
        ];
        let of_event = [
            &self.map_description,
            &self.user_name,
            &self.remote_host,
            &self.payload_data1,
            &self.payload_data2,
            &self.payload_data3,
            &self.payload_data4,
            &self.payload_data5,
            &self.payload_data6,
            &self.executable_info,
            &self.payload,
            &self.rendering_info,
        ];
        let size = |text: &String| {
            let escaped = text.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
            (text.len() + escaped) as u64
        };
        of_record.into_iter().chain(of_event).map(size).sum()
    }

    /// Leaves out the columns that hold what the event says, and says `why` in
    /// the first of them and in the payload, which stays JSON.
    pub(crate) fn leave_text_out(&mut self, why: &str) {
        for column in [
            &mut self.user_name,
            &mut self.remote_host,
            &mut self.payload_data2,
            &mut self.payload_data3,
            &mut self.payload_data4,
            &mut self.payload_data5,
            &mut self.payload_data6,
            &mut self.executable_info,
            &mut self.rendering_info,
        ] {
            *column = String::new();
        }
        self.payload_data1 = why.to_owned();
        self.payload = serde_json::json!({ "TriageSuite": why }).to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EventRecord {
        EventRecord {
            record_number: 42,
            event_record_id: 42,
            time_created: "2026-01-01T00:00:00.0000000Z".into(),
            event_id: Some(4624),
            level: "LogAlways".into(),
            provider: "Microsoft-Windows-Security-Auditing".into(),
            channel: "Security".into(),
            process_id: "796".into(),
            thread_id: "9456".into(),
            computer: "HOST01".into(),
            chunk_number: 0,
            user_id: String::new(),
            map_description: "An account was successfully logged on".into(),
            user_name: "-\\-".into(),
            remote_host: "- (fe80::1)".into(),
            payload_data1: "SYSTEM".into(),
            payload_data2: String::new(),
            payload_data3: String::new(),
            payload_data4: String::new(),
            payload_data5: String::new(),
            payload_data6: String::new(),
            executable_info: "-".into(),
            hidden_record: "False".into(),
            source_file: std::path::PathBuf::from("Security.evtx"),
            keywords: "Audit success".into(),
            extra_data_offset: 0,
            payload: r#"{"EventData":{"Data":[]}}"#.into(),
            rendering_info: String::new(),
        }
    }

    /// The CSV header must match EvtxECmd 2026.10's 28 columns in this exact
    /// order.
    #[test]
    fn csv_header_matches_evtxecmd_order() {
        let mut buf = Vec::new();
        {
            let mut w = csv::Writer::from_writer(&mut buf);
            w.serialize(sample()).unwrap();
            w.flush().unwrap();
        }
        let csv = String::from_utf8(buf).unwrap();
        let header = csv.lines().next().unwrap();
        assert_eq!(
            header,
            "RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,ChunkNumber,UserId,MapDescription,UserName,RemoteHost,PayloadData1,PayloadData2,PayloadData3,PayloadData4,PayloadData5,PayloadData6,ExecutableInfo,HiddenRecord,SourceFile,Keywords,ExtraDataOffset,Payload,RenderingInfo"
        );
    }

    #[test]
    fn json_uses_renamed_fields() {
        let json = serde_json::to_string(&sample()).unwrap();
        assert!(json.contains("\"EventId\""));
        assert!(json.contains("\"ChunkNumber\""));
        assert!(!json.contains("event_id"));
    }
}
