//! Read each Timeline table into its record vector, as WxTCmd 2026.10
//! (`ActivitiesCache.cs`) does: `SELECT *`, columns found by name in any case,
//! a missing column reads as NULL (the schema changed across Windows
//! versions). Missing tables yield an empty vector (caller skips the dataset).

use std::collections::HashMap;

use triage_sqlite::{Database, SqliteValue};

use crate::appid::{clipboard_text, decode_payload, executable_from_appid, map_guid_prefix};
use crate::decode::{activity_type_name, duration_str, epoch_ts, guid_from_blob};
use crate::record::{ActivityOperationRecord, ActivityRecord, PackageIdRecord, TitleCaseBool};

/// One row with WxTCmd's typed readers (its `Row` class).
struct Row<'a> {
    columns: &'a HashMap<String, usize>,
    cells: &'a [SqliteValue],
}

impl Row<'_> {
    fn value(&self, column: &str) -> &SqliteValue {
        self.columns
            .get(&column.to_ascii_lowercase())
            .and_then(|&i| self.cells.get(i))
            .unwrap_or(&SqliteValue::Null)
    }

    /// Text; a BLOB as UTF-8; a number as invariant text; NULL as `None`.
    fn string(&self, column: &str) -> Option<String> {
        match self.value(column) {
            SqliteValue::Null => None,
            SqliteValue::Text(s) => Some(s.clone()),
            SqliteValue::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
            SqliteValue::Integer(i) => Some(i.to_string()),
            SqliteValue::Real(f) => Some(f.to_string()),
        }
    }

    /// An Int32: an integer in range, or text that parses as one; else 0.
    fn int(&self, column: &str) -> i64 {
        match self.value(column) {
            SqliteValue::Integer(i) => i32::try_from(*i).map_or(0, i64::from),
            SqliteValue::Text(s) => s.trim().parse::<i32>().map_or(0, i64::from),
            _ => 0,
        }
    }

    /// Seconds since 1970, as stored (integer, real or numeric text); 0 when
    /// absent, which `epoch_ts` and `duration_str` read as "no time".
    fn seconds(&self, column: &str) -> i64 {
        match self.value(column) {
            SqliteValue::Integer(i) => *i,
            // An out-of-range real saturates, which epoch_ts then rejects.
            SqliteValue::Real(f) => *f as i64,
            SqliteValue::Text(s) => s.trim().parse::<i64>().unwrap_or(0),
            _ => 0,
        }
    }

    /// 16 bytes as a .NET Guid; other bytes as uppercase hex; else text.
    fn guid(&self, column: &str) -> String {
        match self.value(column) {
            SqliteValue::Blob(b) => {
                guid_from_blob(b).unwrap_or_else(|| b.iter().map(|x| format!("{x:02X}")).collect())
            }
            _ => self.string(column).unwrap_or_default(),
        }
    }
}

/// A table's column map (lowercased name -> index) and its rows.
type Table = (HashMap<String, usize>, Vec<Vec<SqliteValue>>);

/// Every row of `table` with its column map, or `None` when it is missing.
fn read_table(db: &Database, table: &str) -> Result<Option<Table>, rusqlite::Error> {
    if !db.table_exists(table)? {
        return Ok(None);
    }
    let (names, rows) = db.query_with_columns(&format!("SELECT * FROM [{table}]"))?;
    // A repeated name maps to its last column, as WxTCmd's dictionary does.
    let columns = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.to_ascii_lowercase(), i))
        .collect();
    Ok(Some((columns, rows)))
}

pub fn read_activity(db: &Database) -> Result<Vec<ActivityRecord>, rusqlite::Error> {
    let Some((columns, rows)) = read_table(db, "Activity")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(rows.len());
    for cells in &rows {
        let r = Row {
            columns: &columns,
            cells,
        };
        let at = r.int("ActivityType");
        let dp = decode_payload(&r.string("Payload").unwrap_or_default());
        let clipboard_payload = r.string("ClipboardPayload").unwrap_or_default();
        let start = r.seconds("StartTime");
        let end = r.seconds("EndTime");
        out.push(ActivityRecord {
            id: r.guid("Id"),
            activity_type_org: at,
            activity_type: activity_type_name(at),
            executable: executable_from_appid(&r.string("AppId").unwrap_or_default()),
            display_text: dp.display_text,
            content_info: dp.content_info,
            payload: dp.rendered_payload,
            clipboard_text: clipboard_text(&clipboard_payload),
            clipboard_payload,
            start_time: epoch_ts(start),
            end_time: epoch_ts(end),
            duration: duration_str(start, Some(end)),
            last_modified_time: epoch_ts(r.seconds("LastModifiedTime")),
            last_modified_on_client: epoch_ts(r.seconds("LastModifiedOnClient")),
            original_last_modified_on_client: epoch_ts(r.seconds("OriginalLastModifiedOnClient")),
            expiration_time: epoch_ts(r.seconds("ExpirationTime")),
            created_in_cloud: epoch_ts(r.seconds("CreatedInCloud")),
            is_local_only: TitleCaseBool(r.int("IsLocalOnly") == 1),
            etag: r.int("ETag"),
            package_id_hash: r.string("PackageIdHash").unwrap_or_default(),
            platform_device_id: r.string("PlatformDeviceId").unwrap_or_default(),
            device_platform: dp.device_platform,
            time_zone: dp.time_zone,
            app_activity_id: r.string("AppActivityId").unwrap_or_default(),
        });
    }
    Ok(out)
}

pub fn read_activity_operation(
    db: &Database,
) -> Result<Vec<ActivityOperationRecord>, rusqlite::Error> {
    let Some((columns, rows)) = read_table(db, "ActivityOperation")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(rows.len());
    for cells in &rows {
        let r = Row {
            columns: &columns,
            cells,
        };
        let app_id = r.string("AppId").unwrap_or_default();
        let at = r.int("ActivityType");
        let dp = decode_payload(&r.string("Payload").unwrap_or_default());
        let clipboard_payload = r.string("ClipboardPayload").unwrap_or_default();
        let start = r.seconds("StartTime");
        let end = r.seconds("EndTime");
        out.push(ActivityOperationRecord {
            id: r.guid("Id"),
            activity_type_org: at,
            activity_type: activity_type_name(at),
            executable: executable_from_appid(&app_id),
            display_text: dp.display_text,
            content_info: dp.content_info,
            payload: dp.rendered_payload,
            clipboard_text: clipboard_text(&clipboard_payload),
            clipboard_payload,
            start_time: epoch_ts(start),
            end_time: epoch_ts(end),
            duration: duration_str(start, Some(end)),
            last_modified_time: epoch_ts(r.seconds("LastModifiedTime")),
            last_modified_time_on_client: epoch_ts(r.seconds("LastModifiedOnClient")),
            created_time: epoch_ts(r.seconds("CreatedTime")),
            expiration_time: epoch_ts(r.seconds("ExpirationTime")),
            operation_expiration_time: epoch_ts(r.seconds("OperationExpirationTime")),
            operation_order: r.int("OperationOrder"),
            app_id,
            operation_type: r.int("OperationType"),
            description: String::new(),
            platform_device_id: r.string("PlatformDeviceId").unwrap_or_default(),
            device_platform: dp.device_platform,
            time_zone: dp.time_zone,
            app_activity_id: r.string("AppActivityId").unwrap_or_default(),
        });
    }
    Ok(out)
}

pub fn read_package_id(db: &Database) -> Result<Vec<PackageIdRecord>, rusqlite::Error> {
    let Some((columns, rows)) = read_table(db, "Activity_PackageId")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(rows.len());
    for cells in &rows {
        let r = Row {
            columns: &columns,
            cells,
        };
        let package_name = r.string("PackageName").unwrap_or_default();
        out.push(PackageIdRecord {
            id: r.guid("ActivityId"),
            platform: map_platform(&r.string("Platform").unwrap_or_default()),
            additional_information: additional_info(&package_name),
            name: package_name,
            expires: epoch_ts(r.seconds("ExpirationTime")),
        });
    }
    Ok(out)
}

/// WxTCmd's platform renaming for Activity_PackageId.
fn map_platform(p: &str) -> String {
    match p {
        "windows_win32" => "Win32".to_string(),
        "x_exe_path" => "ExecutablePath".to_string(),
        "packageId" => "Package".to_string(),
        other => other.to_string(),
    }
}

/// AdditionalInformation: for a PackageName containing ".exe", the name with
/// a leading known folder GUID replaced; else empty.
fn additional_info(package_name: &str) -> String {
    if !package_name.contains(".exe") {
        return String::new();
    }
    map_guid_prefix(package_name).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::path::Path;

    fn build_timeline(path: &Path) {
        let c = Connection::open(path).unwrap();
        c.execute_batch(
            "CREATE TABLE Activity(
                Id BLOB, AppId TEXT, ActivityType INTEGER, Payload BLOB, ClipboardPayload BLOB,
                StartTime INTEGER, EndTime INTEGER, LastModifiedTime INTEGER,
                LastModifiedOnClient INTEGER, OriginalLastModifiedOnClient INTEGER,
                ExpirationTime INTEGER, CreatedInCloud INTEGER, IsLocalOnly INTEGER, ETag INTEGER,
                PackageIdHash TEXT, PlatformDeviceId TEXT);",
        )
        .unwrap();
        // One row: Id = 16-byte guid blob, win32 exe, ActivityType=6 (InFocus).
        let guid = [
            0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let app = r#"[{"Application":"C:\\app\\foo.exe","Platform":"windows_win32"}]"#;
        let payload = r#"{"displayText":"Hi","devicePlatform":"Windows","userTimezone":"UTC"}"#;
        c.execute(
            "INSERT INTO Activity VALUES (?1, ?2, 6, ?3, NULL, 1681999196, 1681999209, \
             1681999300, 1681999301, 0, 1690000000, 0, 1, 42, 'hash', 'devid')",
            rusqlite::params![guid.to_vec(), app, payload.as_bytes().to_vec()],
        )
        .unwrap();
    }

    #[test]
    fn reads_activity_row_with_all_derivations() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ActivitiesCache.db");
        build_timeline(&p);
        let db = Database::open(&p).unwrap();
        let recs = read_activity(&db).unwrap();
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.id, "33221100-5544-7766-8899-aabbccddeeff");
        assert_eq!(r.activity_type_org, 6);
        assert_eq!(r.activity_type, "InFocus");
        assert_eq!(r.executable, "C:\\app\\foo.exe");
        assert_eq!(r.display_text, "Hi");
        assert_eq!(r.duration, "00:00:13");
        assert_eq!(r.is_local_only, TitleCaseBool(true));
        assert_eq!(r.etag, 42);
        assert_eq!(r.device_platform, "Windows");
        assert_eq!(r.clipboard_payload, "");
    }

    /// The Timeline as Windows 10 wrote it before 1803 (seen on Server
    /// 2016 and 2022 profiles): no StartTime, EndTime, ClipboardPayload,
    /// LastModifiedOnClient, OriginalLastModifiedOnClient, CreatedInCloud or
    /// PackageIdHash.
    fn build_old_timeline(path: &Path) {
        let c = Connection::open(path).unwrap();
        c.execute_batch(
            "CREATE TABLE Activity(
                Id BLOB, AppId TEXT, ActivityType INTEGER, ParentActivityId BLOB, Tag TEXT,
                [Group] TEXT, MatchId TEXT, LastModifiedTime INTEGER, ExpirationTime INTEGER,
                Payload BLOB, Priority INTEGER, OriginatingDevice TEXT, IsLocalOnly INTEGER,
                PlatformDeviceId TEXT, ETag INTEGER);
             CREATE TABLE ActivityOperation(
                OperationOrder INTEGER, Id BLOB, OperationType INTEGER, AppId TEXT,
                ActivityType INTEGER, ParentActivityId BLOB, Tag TEXT, [Group] TEXT,
                MatchId TEXT, LastModifiedTime INTEGER, ExpirationTime INTEGER, Payload BLOB,
                Priority INTEGER, OriginatingDevice TEXT, CreatedTime INTEGER,
                Attachments TEXT, PlatformDeviceId TEXT, ETag INTEGER);",
        )
        .unwrap();
        let guid = [0x10u8; 16];
        let app = r#"[{"Application":"C:\\app\\old.exe","Platform":"windows_win32"}]"#;
        let payload = r#"{"displayText":"Old","devicePlatform":"Windows","userTimezone":"UTC"}"#;
        c.execute(
            "INSERT INTO Activity (Id, AppId, ActivityType, LastModifiedTime, ExpirationTime, \
             Payload, IsLocalOnly, PlatformDeviceId, ETag) \
             VALUES (?1, ?2, 5, 1681999300, 1690000000, ?3, 0, 'devid', 7)",
            rusqlite::params![guid.to_vec(), app, payload.as_bytes().to_vec()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO ActivityOperation (OperationOrder, Id, OperationType, AppId, \
             ActivityType, LastModifiedTime, ExpirationTime, Payload, CreatedTime, \
             PlatformDeviceId) VALUES (3, ?1, 1, ?2, 5, 1681999300, 1690000000, ?3, \
             1681999200, 'devid')",
            rusqlite::params![guid.to_vec(), app, payload.as_bytes().to_vec()],
        )
        .unwrap();
    }

    #[test]
    fn an_old_timeline_without_the_newer_columns_reads() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ActivitiesCache.db");
        build_old_timeline(&p);
        let db = Database::open(&p).unwrap();

        let recs = read_activity(&db).unwrap();
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.activity_type, "ExecuteOpen");
        assert_eq!(r.executable, "C:\\app\\old.exe");
        assert_eq!(r.display_text, "Old");
        assert_eq!(r.etag, 7);
        assert_eq!(r.platform_device_id, "devid");
        assert_eq!(r.last_modified_time, epoch_ts(1_681_999_300));
        // What the old layout lacks is empty.
        assert_eq!(r.start_time, epoch_ts(0));
        assert_eq!(r.end_time, epoch_ts(0));
        assert_eq!(r.duration, "");
        assert_eq!(r.clipboard_payload, "");
        assert_eq!(r.package_id_hash, "");

        let ops = read_activity_operation(&db).unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].operation_order, 3);
        assert_eq!(ops[0].created_time, epoch_ts(1_681_999_200));
        assert_eq!(ops[0].start_time, epoch_ts(0));
        assert_eq!(ops[0].clipboard_payload, "");
    }

    #[test]
    fn missing_tables_yield_empty() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ActivitiesCache.db");
        build_timeline(&p);
        let db = Database::open(&p).unwrap();
        assert!(read_activity_operation(&db).unwrap().is_empty());
        assert!(read_package_id(&db).unwrap().is_empty());
    }

    #[test]
    fn reads_an_older_schema_and_decodes_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ActivitiesCache.db");
        let c = Connection::open(&p).unwrap();
        c.execute_batch(
            "CREATE TABLE Activity(Id BLOB, AppId TEXT, ActivityType, Payload BLOB, ETag INTEGER,
                AppActivityId TEXT, ClipboardPayload TEXT, StartTime INTEGER, EndTime INTEGER);",
        )
        .unwrap();
        c.execute(
            "INSERT INTO Activity VALUES (x'0102', NULL, '6', ?1, 4294967296, 'ECB32AF3', \
             '[{\"content\":\"aGk=\",\"formatName\":\"Text\"}]', 0, 1681999209)",
            rusqlite::params![r#"{"displayText":"café"}"#.as_bytes().to_vec()],
        )
        .unwrap();
        drop(c);
        let db = Database::open(&p).unwrap();
        let recs = read_activity(&db).unwrap();
        let r = &recs[0];
        assert_eq!(r.id, "0102");
        assert_eq!(r.activity_type_org, 6);
        assert_eq!(r.activity_type, "InFocus");
        assert_eq!(r.display_text, "café");
        assert_eq!(r.etag, 0, "an ETag outside Int32 reads as 0");
        assert_eq!(r.app_activity_id, "ECB32AF3");
        assert_eq!(r.clipboard_text, "hi");
        assert_eq!(r.package_id_hash, "");
        assert!(r.start_time.is_none());
        assert_eq!(r.duration, "", "no start time, no duration");
    }

    #[test]
    fn operation_executable_follows_the_activity_rule() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ActivitiesCache.db");
        let c = Connection::open(&p).unwrap();
        c.execute_batch("CREATE TABLE ActivityOperation(Id BLOB, AppId TEXT, Payload BLOB);")
            .unwrap();
        let app = r#"[{"application":"pkg","platform":"packageId"},
                      {"application":"Microsoft.Shell","platform":"windows_universal"}]"#;
        c.execute(
            "INSERT INTO ActivityOperation VALUES (NULL, ?1, NULL)",
            rusqlite::params![app],
        )
        .unwrap();
        drop(c);
        let db = Database::open(&p).unwrap();
        let r = &read_activity_operation(&db).unwrap()[0];
        assert_eq!(r.executable, "Microsoft.Shell");
        assert_eq!(r.app_id, app);
        assert_eq!(r.payload, "");
    }

    #[test]
    fn platform_mapping() {
        assert_eq!(map_platform("windows_win32"), "Win32");
        assert_eq!(map_platform("x_exe_path"), "ExecutablePath");
        assert_eq!(map_platform("packageId"), "Package");
        assert_eq!(map_platform("custom"), "custom");
    }
}
