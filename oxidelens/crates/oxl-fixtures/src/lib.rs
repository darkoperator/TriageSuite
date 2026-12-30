//! Synthetic TriageSuite output for OxideLens tests.
//!
//! Each function writes a small run output root (CSV files plus the
//! `duckdb/datasets.json` the suite would have written) or a loose file, and
//! returns its path. The data is synthetic throughout: hosts `WS01` and
//! `SRV01`, addresses from the documentation ranges. The rows are chosen so
//! that every later test can state its expected counts exactly; changing one
//! changes those counts.
//!
//! Test scaffolding: every function panics on an I/O failure rather than
//! returning it, because a fixture that cannot be written is a broken test
//! environment, not a case a test should handle.

use oxl_engine::{load_run, Actor, Case};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use triage_core::output::duckdb::inventory::{
    Dataset, DatasetFile, DroppedOverride, EffectiveType, FileRole, Inventory, MetadataColumns,
    ReaderOptions, Status, SCHEMA_VERSION,
};
use triage_core::output::duckdb::types::{SqlType, TimeSemantics};

mod temp;
pub use temp::{tempdir, TempDir};

const EVTX_HEADER: &str =
    "TimeCreated,EventId,Channel,Computer,UserName,RemoteHost,MapDescription,PayloadData1,SourceFile";

const EVTX_WS01: &[&str] = &[
    r"2026-01-05T02:13:58.2040000Z,4625,Security,WS01,Administrator,203.0.113.7,Failed logon,LogonType 10,C:\Windows\System32\winevt\Logs\Security.evtx",
    r"2026-01-05T02:14:07.9110000Z,4624,Security,WS01,svc_backup,203.0.113.7,Successful logon,LogonType 10,C:\Windows\System32\winevt\Logs\Security.evtx",
    r"2026-01-05T02:15:44.3800000Z,1,Sysmon,WS01,svc_backup,,Process creation,svch0st.exe,C:\Windows\System32\winevt\Logs\Sysmon.evtx",
    r"2026-01-05T02:15:46.0180000Z,3,Sysmon,WS01,svc_backup,203.0.113.7,Network connection,svch0st.exe:443,C:\Windows\System32\winevt\Logs\Sysmon.evtx",
    r"2026-01-05T02:17:02.6450000Z,1,Sysmon,WS01,svc_backup,,Process creation,rclone.exe,C:\Windows\System32\winevt\Logs\Sysmon.evtx",
    // This row and the next are byte-identical on purpose: two occurrences
    // of one event, which row hashing must tell apart by occurrence.
    r"2026-01-05T02:33:20.4610000Z,1102,Security,WS01,svc_backup,,Audit log cleared,wevtutil.exe,C:\Windows\System32\winevt\Logs\Security.evtx",
    r"2026-01-05T02:33:20.4610000Z,1102,Security,WS01,svc_backup,,Audit log cleared,wevtutil.exe,C:\Windows\System32\winevt\Logs\Security.evtx",
    // A time that does not cast: NULL typed value, text kept.
    r"not-a-time,4688,Security,WS01,SYSTEM,,Process creation,cmd.exe,C:\Windows\System32\winevt\Logs\Security.evtx",
];

const EVTX_SRV01: &[&str] = &[
    r"2026-01-05T02:22:03.1180000Z,4624,Security,SRV01,svc_backup,WS01,Successful logon,LogonType 3,C:\Windows\System32\winevt\Logs\Security.evtx",
    r"2026-01-05T02:22:04.5510000Z,5140,Security,SRV01,svc_backup,10.0.0.5,Network share accessed,\\*\finance$,C:\Windows\System32\winevt\Logs\Security.evtx",
    // A blank time: NULL typed value and NULL text.
    r",4624,Security,SRV01,svc_backup,WS01,Successful logon,LogonType 3,C:\Windows\System32\winevt\Logs\Security.evtx",
];

const PF_HEADER: &str = "RunTime,ExecutableName,RunCount";

const PF_WS01: &[&str] = &[
    "2026-01-05T02:15:44.4120000Z,SVCH0ST.EXE,1",
    "2026-01-05T02:17:02.7010000Z,RCLONE.EXE,3",
    "2026-01-04T09:00:00.0000000Z,CHROME.EXE,412",
    "2026-01-05T02:33:20.0000000Z,WEVTUTIL.EXE,2",
];

const PF_SRV01: &[&str] = &["2026-01-03T08:00:00.0000000Z,CHROME.EXE,9"];

const HAYABUSA_HEADER: &str = "Timestamp,Computer,Channel,EventID,Level,RuleTitle,Details";

const HAYABUSA_WS01: &[&str] = &[
    "2026-01-05T02:13:58.204000Z,WS01,Sec,4625,med,Logon Failure (Wrong Password),User: Administrator ¦ SrcIP: 203.0.113.7",
    "2026-01-05T02:15:44.380000Z,WS01,Sysmon,1,high,Proc Exec,Proc: svch0st.exe ¦ User: svc_backup",
    "2026-01-05T02:17:02.645000Z,WS01,Sysmon,1,crit,Rclone Execution,Proc: rclone.exe ¦ User: svc_backup",
    "2026-01-05T02:33:20.461000Z,WS01,Sec,1102,crit,Security Log Cleared,User: svc_backup",
    // Not the Z form: a column the suite did not type, with one odd value.
    "2026-01-05 02:40:00,WS01,Sec,4624,info,Logon (Network),User: svc_backup",
];

const FW_CSV: &str = "time,src_ip,dst_ip,action,bytes
2026-01-05 02:14:00,203.0.113.7,10.0.0.5,allow,4100
2026-01-04 23:41:00,203.0.113.7,10.0.0.5,deny,0
2026-01-05 02:20:00,198.51.100.9,10.0.0.5,allow,120
";

/// One CSV file of a dataset.
struct FileSpec<'a> {
    host: &'a str,
    /// Relative to the run output root, `/`-separated.
    path: &'a str,
    header: &'a str,
    rows: &'a [&'a str],
}

/// One dataset of a run, as the suite's inventory describes it.
struct DatasetSpec<'a> {
    tool: &'a str,
    dataset_id: &'a str,
    view: &'a str,
    /// `"internal"` or `"external"`.
    source: &'a str,
    evidence_path_column: Option<&'a str>,
    typed: &'a [(&'a str, SqlType, Option<TimeSemantics>)],
    files: Vec<FileSpec<'a>>,
}

fn evtx_events(files: Vec<FileSpec<'_>>) -> DatasetSpec<'_> {
    DatasetSpec {
        tool: "EvtxTriage",
        dataset_id: "events",
        view: "evtxtriage_events",
        source: "internal",
        evidence_path_column: Some("SourceFile"),
        typed: &[
            ("TimeCreated", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("EventId", SqlType::BigInt, None),
        ],
        files,
    }
}

fn petriage_timeline(files: Vec<FileSpec<'_>>) -> DatasetSpec<'_> {
    DatasetSpec {
        tool: "PETriage",
        dataset_id: "timeline",
        view: "petriage_timeline",
        source: "internal",
        evidence_path_column: None,
        typed: &[
            ("RunTime", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("RunCount", SqlType::BigInt, None),
        ],
        files,
    }
}

/// The two-host run: `evtxtriage_events` (11 rows: WS01 8, SRV01 3),
/// `petriage_timeline` (5 rows) and `ext_hayabusa_csv_timeline` (5 rows,
/// WS01 only, untyped). Run id `20260101000000-aaaa`.
///
/// Like a real run it has a Timeline Explorer session per host, in the
/// host's own folder: `Processed-WS01-…/Sessions/Execution_Analysis.tle_sess`
/// naming by absolute path WS01's prefetch and event files as built and one
/// file that is nowhere (`C:\gone\nowhere.csv`), and a same-named session in
/// `Processed-SRV01-…/Sessions/` naming SRV01's prefetch and event files.
pub fn two_hosts(dir: &Path) -> PathBuf {
    let root = two_hosts_tree(dir, EVTX_HEADER, EVTX_WS01, EVTX_SRV01);
    write_two_hosts_sessions(&root);
    root
}

/// WS01's Security logons appended to [`two_hosts`]'s events: a 4624 for
/// `Target: ACME\jdoe` with `LogonType 10` from `203.0.113.7`, a 4625 for
/// the same account with `LogonType 3`, and a 4624 whose `PayloadData1` is
/// `Target: -` (no account to parse). The event files gain a
/// `PayloadData2` column, where EvtxTriage writes the logon type, blank on
/// every other row; `evtxtriage_events` has 14 rows (WS01 11, SRV01 3), and
/// everything else, run id and sessions included, is `two_hosts`'s.
pub fn two_hosts_logons(dir: &Path) -> PathBuf {
    let header = format!("{EVTX_HEADER},PayloadData2");
    let security = r"C:\Windows\System32\winevt\Logs\Security.evtx";
    let blank_last =
        |rows: &[&str]| -> Vec<String> { rows.iter().map(|row| format!("{row},")).collect() };
    let mut ws01 = blank_last(EVTX_WS01);
    ws01.extend([
        format!(
            r"2026-01-05T02:40:00.0000000Z,4624,Security,WS01,jdoe,203.0.113.7,Successful logon,Target: ACME\jdoe,{security},LogonType 10"
        ),
        format!(
            r"2026-01-05T02:41:00.0000000Z,4625,Security,WS01,jdoe,,Failed logon,Target: ACME\jdoe,{security},LogonType 3"
        ),
        format!(
            r"2026-01-05T02:42:00.0000000Z,4624,Security,WS01,,,Successful logon,Target: -,{security},LogonType 3"
        ),
    ]);
    let srv01 = blank_last(EVTX_SRV01);
    let ws01: Vec<&str> = ws01.iter().map(String::as_str).collect();
    let srv01: Vec<&str> = srv01.iter().map(String::as_str).collect();
    let root = two_hosts_tree(dir, &header, &ws01, &srv01);
    write_two_hosts_sessions(&root);
    root
}

/// The sessions of [`two_hosts`], written into its tree at `root`.
fn write_two_hosts_sessions(root: &Path) {
    let ws = "Processed-WS01-20260101000000";
    let srv = "Processed-SRV01-20260101000000";
    let absolute = |relative: &str| -> String {
        let native: PathBuf = relative.split('/').collect();
        std::path::absolute(root.join(native))
            .expect("an absolute path")
            .display()
            .to_string()
    };
    write_session(
        &root.join(ws),
        "Execution_Analysis",
        &[
            &absolute(&format!("{ws}/Execution/pf.csv")),
            &absolute(&format!("{ws}/EventLogs/evtx.csv")),
            r"C:\gone\nowhere.csv",
        ],
    );
    write_session(
        &root.join(srv),
        "Execution_Analysis",
        &[
            &absolute(&format!("{srv}/Execution/pf.csv")),
            &absolute(&format!("{srv}/EventLogs/evtx.csv")),
        ],
    );
}

/// [`two_hosts`] with the `run_manifest.json` the orchestrator writes at the
/// run root, naming every output file of the run under its host's tools:
/// EvtxTriage's and PETriage's for WS01 and SRV01, and Hayabusa's timeline
/// for WS01 as an external tool. Paths are absolute, as the suite publishes
/// them; the manifest records paths and counts, not hashes.
pub fn two_hosts_with_manifest(dir: &Path) -> PathBuf {
    let root = two_hosts(dir);
    let ws = "Processed-WS01-20260101000000";
    let srv = "Processed-SRV01-20260101000000";
    let evtx_ws = format!("{ws}/EventLogs/evtx.csv");
    let pf_ws = format!("{ws}/Execution/pf.csv");
    let hayabusa_ws = format!("{ws}/Hayabusa/timeline.csv");
    let evtx_srv = format!("{srv}/EventLogs/evtx.csv");
    let pf_srv = format!("{srv}/Execution/pf.csv");
    write_run_manifest(
        &root,
        "20260101000000-aaaa",
        &[
            ManifestFile::tool("WS01", "EvtxTriage", &evtx_ws),
            ManifestFile::tool("WS01", "PETriage", &pf_ws),
            ManifestFile::external("WS01", "hayabusa-csv", &hayabusa_ws),
            ManifestFile::tool("SRV01", "EvtxTriage", &evtx_srv),
            ManifestFile::tool("SRV01", "PETriage", &pf_srv),
        ],
    );
    root
}

/// [`two_hosts_with_manifest`] with the run's `final_exit_status` set to
/// `final_exit_status`, and two external tools that failed on WS01:
/// Hayabusa's CSV timeline (`hayabusa-csv`, exit 1) and Takajo
/// (`takajo-automagic`, exit 2), each invoked and with an `error`, as the
/// suite writes a failed invocation. WS01's and SRV01's in-process tools
/// all succeeded. Run id `20260101000000-aaaa`.
pub fn two_hosts_external_failed(dir: &Path, final_exit_status: i64) -> PathBuf {
    let root = two_hosts_with_manifest(dir);
    let path = root.join("run_manifest.json");
    let text = std::fs::read_to_string(&path).expect("read run_manifest.json");
    let mut manifest: serde_json::Value = serde_json::from_str(&text).expect("a run manifest");
    manifest["final_exit_status"] = serde_json::json!(final_exit_status);
    let hosts = manifest["hosts"].as_array_mut().expect("manifest hosts");
    let ws01 = hosts
        .iter_mut()
        .find(|h| h["host"] == "WS01")
        .expect("WS01 in the manifest");
    ws01["external_tools"] = serde_json::json!([
        {
            "tool": "hayabusa-csv",
            "found": true,
            "invoked": true,
            "exit_code": 1,
            "output_paths": [],
            "error": "hayabusa exited 1: rules directory unreadable",
        },
        {
            "tool": "takajo-automagic",
            "found": true,
            "invoked": true,
            "exit_code": 2,
            "output_paths": [],
            "error": "takajo exited 2: no timeline",
        },
    ]);
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&manifest).expect("serialize a run manifest"),
    )
    .expect("write run_manifest.json");
    root
}

/// One output file a run manifest names.
#[derive(Debug, Clone, Copy)]
pub struct ManifestFile<'a> {
    pub host: &'a str,
    /// The tool's binary name (`EvtxTriage`), or an external tool's name
    /// (`hayabusa-csv`).
    pub tool: &'a str,
    /// Listed under the host's `external_tools` rather than its `tools`.
    pub external: bool,
    /// Relative to the run root, `/`-separated.
    pub path: &'a str,
}

impl<'a> ManifestFile<'a> {
    pub fn tool(host: &'a str, tool: &'a str, path: &'a str) -> ManifestFile<'a> {
        ManifestFile {
            host,
            tool,
            external: false,
            path,
        }
    }

    pub fn external(host: &'a str, tool: &'a str, path: &'a str) -> ManifestFile<'a> {
        ManifestFile {
            host,
            tool,
            external: true,
            path,
        }
    }
}

/// Write `root/run_manifest.json` in the shape the orchestrator writes
/// (`triage-orchestrator/src/manifest.rs`, schema version 3): one entry per
/// host in `files`' order, each with its tools' `output_paths` as absolute
/// paths under `root`. The counts are synthetic and say nothing the tests
/// rely on.
pub fn write_run_manifest(root: &Path, run_id: &str, files: &[ManifestFile<'_>]) -> PathBuf {
    let absolute = |relative: &str| -> String {
        let native: PathBuf = relative.split('/').collect();
        std::path::absolute(root.join(native))
            .expect("an absolute path")
            .display()
            .to_string()
    };
    let mut hosts: Vec<&str> = Vec::new();
    for f in files {
        if !hosts.contains(&f.host) {
            hosts.push(f.host);
        }
    }
    let host_entries: Vec<serde_json::Value> = hosts
        .iter()
        .map(|host| {
            let mut tools: Vec<(&str, Vec<String>)> = Vec::new();
            let mut external: Vec<(&str, Vec<String>)> = Vec::new();
            for f in files.iter().filter(|f| f.host == *host) {
                let list = if f.external {
                    &mut external
                } else {
                    &mut tools
                };
                match list.iter_mut().find(|(t, _)| *t == f.tool) {
                    Some((_, paths)) => paths.push(absolute(f.path)),
                    None => list.push((f.tool, vec![absolute(f.path)])),
                }
            }
            let tools: Vec<serde_json::Value> = tools
                .into_iter()
                .map(|(tool, paths)| {
                    serde_json::json!({
                        "tool": tool,
                        "key": tool.to_lowercase(),
                        "time_filter": null,
                        "time_filtered_datasets": [],
                        "files_matched": 1,
                        "discovered_candidates": 1,
                        "supported": 1,
                        "unsupported": 0,
                        "corrupt": 0,
                        "unreadable": 0,
                        "files_outside_range": 0,
                        "parsed": 1,
                        "failed": 0,
                        "deduplicated": 0,
                        "records": 8,
                        "output_paths": paths,
                        "reason_samples": [],
                    })
                })
                .collect();
            let external: Vec<serde_json::Value> = external
                .into_iter()
                .map(|(tool, paths)| {
                    serde_json::json!({
                        "tool": tool,
                        "found": true,
                        "invoked": true,
                        "exit_code": 0,
                        "output_paths": paths,
                    })
                })
                .collect();
            serde_json::json!({
                "host": host,
                "output_id": format!("Processed-{host}-{}", &run_id[..14]),
                "os": "Windows 11",
                "collection": format!("Collection-{host}"),
                "inaccessible_entries": 0,
                "tools": tools,
                "external_tools": external,
            })
        })
        .collect();
    write_manifest_hosts(root, run_id, host_entries)
}

/// Write `root/run_manifest.json`: the orchestrator's envelope (schema
/// version 4) around `hosts`, its host entries as they are.
fn write_manifest_hosts(root: &Path, run_id: &str, hosts: Vec<serde_json::Value>) -> PathBuf {
    let manifest = serde_json::json!({
        "schema_version": 4,
        "run_id": run_id,
        "orchestrator_version": "0.1.0",
        "started_utc": format!("{}-{}-{}T00:00:00.0000000Z", &run_id[..4], &run_id[4..6], &run_id[6..8]),
        "finished_utc": format!("{}-{}-{}T00:05:00.0000000Z", &run_id[..4], &run_id[4..6], &run_id[6..8]),
        "capture_type": "velociraptor",
        "final_exit_status": 0,
        "hosts": hosts,
    });
    let path = root.join("run_manifest.json");
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&manifest).expect("serialize a run manifest"),
    )
    .expect("write run_manifest.json");
    path
}

/// The header EvtxTriage writes for `events`: `EventRecord`'s fields in
/// order, as `triage-evtx/src/record.rs` renames them.
pub const EVTX_REAL_HEADER: &str = "RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,ChunkNumber,UserId,MapDescription,UserName,RemoteHost,PayloadData1,PayloadData2,PayloadData3,PayloadData4,PayloadData5,PayloadData6,ExecutableInfo,HiddenRecord,SourceFile,Keywords,ExtraDataOffset,Payload,RenderingInfo";

/// The header MFTriage writes for `mft`: `MftRecord`'s fields in order, as
/// `triage-mft/src/mft.rs` names them (PascalCase, `SI<FN`, `uSecZeros`).
pub const MFT_REAL_HEADER: &str = "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents,SourceFile";

/// A run of WS01 whose `evtxtriage_events` and `mftriage_mft` carry the
/// headers the suite really writes ([`EVTX_REAL_HEADER`],
/// [`MFT_REAL_HEADER`]), one row each with synthetic values: event record
/// 7351 of the Security log, and MFT entry 41, `rclone.exe`. Run id
/// `20260114000000-mmmm`.
pub fn real_headers_run(dir: &Path) -> PathBuf {
    let ws = "Processed-WS01-20260114000000";
    let evtx = format!("{ws}/EventLogs/evtx.csv");
    let mft = format!("{ws}/FileSystem/mft.csv");
    write_run(
        &dir.join("run-20260114000000-mmmm"),
        "20260114000000-mmmm",
        vec![
            DatasetSpec {
                tool: "EvtxTriage",
                dataset_id: "events",
                view: "evtxtriage_events",
                source: "internal",
                evidence_path_column: Some("SourceFile"),
                typed: &[
                    ("RecordNumber", SqlType::UBigInt, None),
                    ("EventRecordId", SqlType::UBigInt, None),
                    ("TimeCreated", SqlType::Timestamp, Some(TimeSemantics::Utc)),
                    ("EventId", SqlType::BigInt, None),
                    ("ChunkNumber", SqlType::BigInt, None),
                    ("ExtraDataOffset", SqlType::BigInt, None),
                ],
                files: vec![FileSpec {
                    host: "WS01",
                    path: &evtx,
                    header: EVTX_REAL_HEADER,
                    rows: &[
                        r#"7351,7351,2026-01-05T02:13:58.2040000Z,4625,Information,Microsoft-Windows-Security-Auditing,Security,684,1220,WS01.acme.local,3,,Failed logon,Administrator,203.0.113.7,LogonType 10,,,,,,,,C:\Windows\System32\winevt\Logs\Security.evtx,Audit Failure,0,"{""EventData"":{""TargetUserName"":""Administrator""}}","#,
                    ],
                }],
            },
            DatasetSpec {
                tool: "MFTriage",
                dataset_id: "mft",
                view: "mftriage_mft",
                source: "internal",
                evidence_path_column: Some("SourceFile"),
                typed: &[
                    ("EntryNumber", SqlType::UBigInt, None),
                    ("Created0x10", SqlType::Timestamp, Some(TimeSemantics::Utc)),
                ],
                files: vec![FileSpec {
                    host: "WS01",
                    path: &mft,
                    header: MFT_REAL_HEADER,
                    rows: &[MFT_ROW],
                }],
            },
        ],
    )
}

/// MFT entry 41, `rclone.exe`, every time the same.
const MFT_ROW: &str = r"41,3,true,5,5,.\Users\svc_backup\stage,rclone.exe,.exe,1024,1,,false,false,false,false,false,false,Archive,Windows,2026-01-05T02:16:50.0000000Z,2026-01-05T02:16:50.0000000Z,2026-01-05T02:16:50.0000000Z,2026-01-05T02:16:50.0000000Z,2026-01-05T02:16:50.0000000Z,2026-01-05T02:16:50.0000000Z,2026-01-05T02:16:50.0000000Z,2026-01-05T02:16:50.0000000Z,0,0,0,,,,C:\$MFT";

/// The header AmcacheTriage writes for `associated_file_entries` and
/// `unassociated_file_entries`: `FileEntryRecord`'s fields in order
/// (`amc-triage/src/records.rs`).
pub const AMCACHE_FILE_ENTRIES_HEADER: &str = "ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,FileExtension,LinkDate,ProductName,Size,Version,ProductVersion,LongPathHash,BinaryType,IsPeFile,BinFileVersion,BinProductVersion,Usn,Language,Description";

/// The header PETriage writes for `main`: `PrefetchRecord`'s fields in
/// order (`pe-triage/src/lib.rs`).
pub const PETRIAGE_MAIN_HEADER: &str = "Note,SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,Hash,Size,Version,RunCount,LastRun,PreviousRun0,PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,PreviousRun5,PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,Volume1Serial,Volume1Created,Directories,FilesLoaded,ParsingError";

/// The header BrowserTriage writes for `downloads`: `DownloadRecord`'s
/// fields in order (`browser-triage/src/records.rs`).
pub const BROWSER_DOWNLOADS_HEADER: &str = "Browser,Browser Channel,Profile,Record Type,Start Time,End Time,Last Access Time,Target Path,Current Path,Download URL,URL Chain,Referrer,Tab URL,Tab Referrer URL,Site URL,MIME Type,Original MIME Type,Received Bytes,Total Bytes,State,Danger Type,Interrupt Reason,Opened,By Extension,Hash (SHA-256),ETag,Last Modified Header,GUID,Download ID,Notes,Source File";

/// The header BrowserTriage writes for `history`: `HistoryRecord`'s fields
/// in order (`browser-triage/src/records.rs`).
pub const BROWSER_HISTORY_HEADER: &str = "Browser,Browser Channel,Profile,Record Type,Visit Time,URL,Title,Visit Type,Transition Qualifiers,Transition Raw,Visit Source,Visit Duration (s),Visit Count,Typed Count,Last Visit Time,Hidden,From Visit ID,Opener Visit ID,Visit ID,URL ID,Frecency,Notes,Source File";

/// The header RETriage writes for its TypedURLs datasets
/// (`re-triage/src/plugins/typed_urls.rs`, `detail_columns_order_matches_fixture`).
pub const RETRIAGE_TYPEDURLS_HEADER: &str = "Timestamp,BatchKeyPath,Url,BatchValueName,Slack";

/// The header SrumETriage writes for `network_usage`: `NetworkUsageRecord`'s
/// fields in order (`srume-triage/src/datasets.rs`).
pub const SRUM_NETWORK_USAGE_HEADER: &str = "Id,Timestamp,ExeInfo,ExeInfoDescription,ExeTimestamp,SidType,Sid,UserName,UserId,AppId,BytesReceived,BytesSent,InterfaceLuid,InterfaceType,L2ProfileFlags,L2ProfileId,ProfileName";

/// One CSV line of `header` holding `cells` in their named columns and
/// nothing in the rest. Panics on a name the header lacks, or a value with
/// a comma, quote or line break, which this writer does not quote.
fn csv_line(header: &str, cells: &[(&str, &str)]) -> String {
    for (name, value) in cells {
        assert!(
            header.split(',').any(|h| h == *name),
            "{name} is not in the header"
        );
        assert!(
            !value.contains([',', '"', '\n', '\r']),
            "{value:?} needs quoting"
        );
    }
    header
        .split(',')
        .map(|h| {
            cells
                .iter()
                .find(|(name, _)| *name == h)
                .map_or("", |(_, value)| *value)
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// A run of WS01 with one dataset of each relation the promotion
/// candidates read beside the event log, each with the header its tool
/// really writes. Run id `20260116000000-kkkk`. The rows, in each relation:
///
/// - `amcachetriage_unassociated_file_entries`: `rclone.exe`, SHA1
///   `a94a8fe5ccb19ba61c4c0873d391e987982fbbd3`.
/// - `amcachetriage_associated_file_entries`: `svch0st.exe`, SHA1
///   `3c363836cf4e16666669a25da280a1865c2d2874`.
/// - `petriage_main`: `RCLONE.EXE` with the header hash as the tool writes
///   it (`B3A6E9D2`), and `SVCH0ST.EXE` with a 40-digit upper-case `Hash`
///   (`DA39A3EE5E6B4B0D3255BFEF95601890AFD80709`).
/// - `browsertriage_downloads`: `rclone.zip` from
///   `https://files.example.com/rclone.zip` with a SHA-256, and a download
///   whose URL (`javascript:void(0)`) and hash (`not-a-hash`) are neither.
/// - `browsertriage_history`: `https://mega.example.org/folder/abc`, and
///   `chrome://settings`.
/// - `retriage_typedurls_ntuser_dat`: `http://198.51.100.9/stage/`.
/// - `srumetriage_network_usage`: `svc_backup` with SID
///   `S-1-5-21-1004336348-1177238915-682003330-1001`, `jdoe` with SID text
///   `not-a-sid`, and SID `S-1-5-18` with no user name.
pub fn candidate_sources_run(dir: &Path) -> PathBuf {
    let ws = "Processed-WS01-20260116000000";
    let line = |header: &str, cells: &[(&str, &str)]| csv_line(header, cells);
    let unassociated = [line(
        AMCACHE_FILE_ENTRIES_HEADER,
        &[
            ("ApplicationName", "Unassociated"),
            ("FileKeyLastWriteTimestamp", "2026-01-05T02:16:51.0000000Z"),
            ("SHA1", "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"),
            ("IsOsComponent", "False"),
            ("FullPath", r"c:\users\svc_backup\stage\rclone.exe"),
            ("Name", "rclone.exe"),
            ("FileExtension", ".exe"),
            ("Size", "1024"),
        ],
    )];
    let associated = [line(
        AMCACHE_FILE_ENTRIES_HEADER,
        &[
            ("ApplicationName", "Updater"),
            ("ProgramId", "0000f519feec486de87ed73cb92d3cac802400000000"),
            ("FileKeyLastWriteTimestamp", "2026-01-05T02:15:45.0000000Z"),
            ("SHA1", "3c363836cf4e16666669a25da280a1865c2d2874"),
            ("IsOsComponent", "False"),
            ("FullPath", r"c:\windows\temp\svch0st.exe"),
            ("Name", "svch0st.exe"),
            ("FileExtension", ".exe"),
        ],
    )];
    let prefetch = [
        line(
            PETRIAGE_MAIN_HEADER,
            &[
                (
                    "SourceFilename",
                    r"C:\Windows\Prefetch\RCLONE.EXE-B3A6E9D2.pf",
                ),
                ("ExecutableName", "RCLONE.EXE"),
                ("Hash", "B3A6E9D2"),
                ("RunCount", "3"),
                ("LastRun", "2026-01-05T02:17:02.7010000Z"),
            ],
        ),
        line(
            PETRIAGE_MAIN_HEADER,
            &[
                (
                    "SourceFilename",
                    r"C:\Windows\Prefetch\SVCH0ST.EXE-0B1D2C3E.pf",
                ),
                ("ExecutableName", "SVCH0ST.EXE"),
                ("Hash", "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"),
                ("RunCount", "1"),
                ("LastRun", "2026-01-05T02:15:44.4120000Z"),
            ],
        ),
    ];
    let downloads = [
        line(
            BROWSER_DOWNLOADS_HEADER,
            &[
                ("Browser", "Chrome"),
                ("Profile", "Default"),
                ("Record Type", "Download"),
                ("Start Time", "2026-01-05T02:10:00.0000000Z"),
                ("Target Path", r"C:\Users\svc_backup\Downloads\rclone.zip"),
                ("Download URL", "https://files.example.com/rclone.zip"),
                ("State", "Complete"),
                (
                    "Hash (SHA-256)",
                    "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08",
                ),
            ],
        ),
        line(
            BROWSER_DOWNLOADS_HEADER,
            &[
                ("Browser", "Chrome"),
                ("Profile", "Default"),
                ("Record Type", "Download"),
                ("Start Time", "2026-01-05T02:11:00.0000000Z"),
                ("Target Path", r"C:\Users\svc_backup\Downloads\blank.html"),
                ("Download URL", "javascript:void(0)"),
                ("State", "Cancelled"),
                ("Hash (SHA-256)", "not-a-hash"),
            ],
        ),
    ];
    let history = [
        line(
            BROWSER_HISTORY_HEADER,
            &[
                ("Browser", "Chrome"),
                ("Profile", "Default"),
                ("Record Type", "Visit"),
                ("Visit Time", "2026-01-05T02:09:00.0000000Z"),
                ("URL", "https://mega.example.org/folder/abc"),
                ("Title", "folder"),
            ],
        ),
        line(
            BROWSER_HISTORY_HEADER,
            &[
                ("Browser", "Chrome"),
                ("Profile", "Default"),
                ("Record Type", "Visit"),
                ("Visit Time", "2026-01-05T02:08:00.0000000Z"),
                ("URL", "chrome://settings"),
                ("Title", "Settings"),
            ],
        ),
    ];
    let typed = [line(
        RETRIAGE_TYPEDURLS_HEADER,
        &[
            ("Timestamp", "2026-01-05T02:07:00.0000000Z"),
            (
                "BatchKeyPath",
                r"Software\Microsoft\Internet Explorer\TypedURLs",
            ),
            ("Url", "http://198.51.100.9/stage/"),
            ("BatchValueName", "url1"),
        ],
    )];
    let srum = [
        line(
            SRUM_NETWORK_USAGE_HEADER,
            &[
                ("Id", "1"),
                ("Timestamp", "2026-01-05T03:00:00.0000000Z"),
                (
                    "ExeInfo",
                    r"\device\harddiskvolume3\users\svc_backup\stage\rclone.exe",
                ),
                ("SidType", "UnknownOrUserSid"),
                ("Sid", "S-1-5-21-1004336348-1177238915-682003330-1001"),
                ("UserName", "svc_backup"),
                ("BytesSent", "73400320"),
            ],
        ),
        line(
            SRUM_NETWORK_USAGE_HEADER,
            &[
                ("Id", "2"),
                ("Timestamp", "2026-01-05T03:00:00.0000000Z"),
                ("ExeInfo", "chrome.exe"),
                ("Sid", "not-a-sid"),
                ("UserName", "jdoe"),
            ],
        ),
        line(
            SRUM_NETWORK_USAGE_HEADER,
            &[
                ("Id", "3"),
                ("Timestamp", "2026-01-05T03:00:00.0000000Z"),
                ("ExeInfo", "svchost.exe"),
                ("SidType", "LocalSystem"),
                ("Sid", "S-1-5-18"),
            ],
        ),
    ];
    let (unassociated, associated, prefetch) =
        (refs(&unassociated), refs(&associated), refs(&prefetch));
    let (downloads, history, typed, srum) =
        (refs(&downloads), refs(&history), refs(&typed), refs(&srum));
    let paths = [
        format!("{ws}/ProgramExecution/amcache_unassociated.csv"),
        format!("{ws}/ProgramExecution/amcache_associated.csv"),
        format!("{ws}/ProgramExecution/prefetch.csv"),
        format!("{ws}/Browsers/downloads.csv"),
        format!("{ws}/Browsers/history.csv"),
        format!("{ws}/Registry/typedurls.csv"),
        format!("{ws}/SRUM/network_usage.csv"),
    ];
    write_run(
        &dir.join("run-20260116000000-kkkk"),
        "20260116000000-kkkk",
        vec![
            untyped(
                "AmcacheTriage",
                "unassociated_file_entries",
                "amcachetriage_unassociated_file_entries",
                &paths[0],
                AMCACHE_FILE_ENTRIES_HEADER,
                &unassociated,
            ),
            untyped(
                "AmcacheTriage",
                "associated_file_entries",
                "amcachetriage_associated_file_entries",
                &paths[1],
                AMCACHE_FILE_ENTRIES_HEADER,
                &associated,
            ),
            untyped(
                "PETriage",
                "main",
                "petriage_main",
                &paths[2],
                PETRIAGE_MAIN_HEADER,
                &prefetch,
            ),
            untyped(
                "BrowserTriage",
                "downloads",
                "browsertriage_downloads",
                &paths[3],
                BROWSER_DOWNLOADS_HEADER,
                &downloads,
            ),
            untyped(
                "BrowserTriage",
                "history",
                "browsertriage_history",
                &paths[4],
                BROWSER_HISTORY_HEADER,
                &history,
            ),
            untyped(
                "RETriage",
                "typedurls_ntuser_dat",
                "retriage_typedurls_ntuser_dat",
                &paths[5],
                RETRIAGE_TYPEDURLS_HEADER,
                &typed,
            ),
            untyped(
                "SrumETriage",
                "network_usage",
                "srumetriage_network_usage",
                &paths[6],
                SRUM_NETWORK_USAGE_HEADER,
                &srum,
            ),
        ],
    )
}

/// A run of WS01 whose one dataset, `evtxtriage_events` with the header
/// EvtxTriage really writes ([`EVTX_REAL_HEADER`]), holds a Security 4624
/// for each way EvtxECmd writes `RemoteHost`, told apart by `PayloadData1`
/// (`Target: ACME\svc1` … `svc6`): `WS01 (203.0.113.7)`, `WS01 (2001:db8::5)`,
/// `198.51.100.9`, `- (-)`, `WS01 (not-an-ip)` and `WS01`. Run id
/// `20260117000000-rrrr`. Load it into a case of its own: its rows are
/// WS01's events, and a later run of WS01 supersedes earlier ones.
pub fn remote_hosts_run(dir: &Path) -> PathBuf {
    let path = "Processed-WS01-20260117000000/EventLogs/evtx.csv";
    let remotes = [
        "WS01 (203.0.113.7)",
        "WS01 (2001:db8::5)",
        "198.51.100.9",
        "- (-)",
        "WS01 (not-an-ip)",
        "WS01",
    ];
    let targets: Vec<String> = (1..=remotes.len())
        .map(|i| format!(r"Target: ACME\svc{i}"))
        .collect();
    let rows: Vec<String> = remotes
        .iter()
        .zip(&targets)
        .map(|(remote, target)| {
            csv_line(
                EVTX_REAL_HEADER,
                &[
                    ("TimeCreated", "2026-01-05T02:40:00.0000000Z"),
                    ("EventId", "4624"),
                    ("Channel", "Security"),
                    ("Computer", "WS01"),
                    ("MapDescription", "Successful logon"),
                    ("RemoteHost", remote),
                    ("PayloadData1", target),
                    ("PayloadData2", "LogonType 3"),
                ],
            )
        })
        .collect();
    let rows = refs(&rows);
    write_run(
        &dir.join("run-20260117000000-rrrr"),
        "20260117000000-rrrr",
        vec![untyped(
            "EvtxTriage",
            "events",
            "evtxtriage_events",
            path,
            EVTX_REAL_HEADER,
            &rows,
        )],
    )
}

/// A run of WS01 whose one dataset, `evtxtriage_events` with the header
/// EvtxTriage really writes ([`EVTX_REAL_HEADER`]), holds one Security 4624
/// per name of `user_names`, in order: `UserName` the name and
/// `EventRecordId` its place from 1, a second apart from
/// 2026-01-05T00:00:00Z. Run id `20260118000000-uuuu`. For a test that needs
/// more rows than a hand-written fixture holds (an entry with thousands of
/// evidence rows). Panics past a day of seconds (86,400 names) or on a name
/// `csv_line` would have to quote.
pub fn ws01_user_names_run(dir: &Path, user_names: &[&str]) -> PathBuf {
    assert!(user_names.len() <= 86_400, "one day of seconds at most");
    let path = "Processed-WS01-20260118000000/EventLogs/evtx.csv";
    let rows: Vec<String> = user_names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let record = (i + 1).to_string();
            let time = format!(
                "2026-01-05T{:02}:{:02}:{:02}.0000000Z",
                i / 3_600,
                i / 60 % 60,
                i % 60
            );
            csv_line(
                EVTX_REAL_HEADER,
                &[
                    ("EventRecordId", &record),
                    ("TimeCreated", &time),
                    ("EventId", "4624"),
                    ("Channel", "Security"),
                    ("Computer", "WS01"),
                    ("MapDescription", "Successful logon"),
                    ("UserName", name),
                ],
            )
        })
        .collect();
    let rows = refs(&rows);
    write_run(
        &dir.join("run-20260118000000-uuuu"),
        "20260118000000-uuuu",
        vec![untyped(
            "EvtxTriage",
            "events",
            "evtxtriage_events",
            path,
            EVTX_REAL_HEADER,
            &rows,
        )],
    )
}

/// [`csv_line`] for values it refuses: every named cell is written in
/// quotes, a quote in it doubled, so a comma or a line break stays inside
/// its cell. Panics on a name the header lacks.
fn csv_line_quoted(header: &str, cells: &[(&str, &str)]) -> String {
    for (name, _) in cells {
        assert!(
            header.split(',').any(|h| h == *name),
            "{name} is not in the header"
        );
    }
    header
        .split(',')
        .map(|h| {
            cells
                .iter()
                .find(|(name, _)| *name == h)
                .map_or(String::new(), |(_, value)| {
                    format!("\"{}\"", value.replace('"', "\"\""))
                })
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// A run of WS01 whose rows, taken together as one entry's evidence, name
/// accounts and IOCs of six types, some more than once in another
/// spelling, beside values no record takes: what the app's recorder reads
/// an entry's candidates from (`entry_candidates.json`). Each relation has
/// the header its tool really writes. Run id `20260119000000-mmmm`. Load
/// it into a case of its own, as [`remote_hosts_run`].
///
/// - `evtxtriage_events`, with `SourceFile` as its evidence path, eight
///   Security 4624s by `EventRecordId`:
///   1. `Zed`, target `ACME\Zed`, from `WS01 (203.0.113.9)`;
///   2. `bob`, target `acme\zed`, from `198.51.100.2`, its `SourceFile` the
///      first row's in another case;
///   3. `Alice`, target `BOB`, from `198.51.100.10`;
///   4. `ACME\-`, target `-`, from `WS01`, a line break, ` (203.0.113.44)`;
///   5. `-`, from `WS01 (999.999.999.999)`;
///   6. from `Mail.Acme.local`, its `PayloadData1` no target;
///   7. from `198.51.100.07`;
///   8. from `WS01 (198.51.100.1`, the parenthesis never closed.
/// - `browsertriage_history`, by `Visit ID`: `HTTP://Y.acme.local/b`,
///   `http://x.acme.local/a`, `http://y.acme.local/b`, `http://?x` and
///   `ftp://acme.local:65536/x`.
/// - `browsertriage_downloads`, by `Download ID`:
///   `https://files.acme.local/tool.zip` with an upper-case SHA-256 (`CD`
///   32 times), and `http://x.acme.local/a` with 64 `g`s for its hash.
/// - `amcachetriage_unassociated_file_entries`, by `Name`: `a.exe` with an
///   upper-case SHA1 (`AB` 20 times), `b.exe` with the same in lower case,
///   and `c.exe` with 39 digits.
pub fn candidate_pages_run(dir: &Path) -> PathBuf {
    let ws = "Processed-WS01-20260119000000";
    let security = r"C:\Windows\System32\winevt\Logs\Security.evtx";
    let event = |record: u32, cells: &[(&str, &str)]| -> String {
        let record = record.to_string();
        let time = format!("2026-01-05T02:50:{record:0>2}.0000000Z");
        let mut all: Vec<(&str, &str)> = vec![
            ("EventRecordId", &record),
            ("TimeCreated", &time),
            ("EventId", "4624"),
            ("Channel", "Security"),
            ("Computer", "WS01"),
            ("MapDescription", "Successful logon"),
        ];
        all.extend_from_slice(cells);
        csv_line_quoted(EVTX_REAL_HEADER, &all)
    };
    let events = [
        event(
            1,
            &[
                ("UserName", "Zed"),
                ("PayloadData1", r"Target: ACME\Zed"),
                ("RemoteHost", "WS01 (203.0.113.9)"),
                ("SourceFile", security),
            ],
        ),
        event(
            2,
            &[
                ("UserName", "bob"),
                ("PayloadData1", r"Target: acme\zed"),
                ("RemoteHost", "198.51.100.2"),
                (
                    "SourceFile",
                    r"c:\windows\system32\winevt\logs\SECURITY.EVTX",
                ),
            ],
        ),
        event(
            3,
            &[
                ("UserName", "Alice"),
                ("PayloadData1", "Target: BOB"),
                ("RemoteHost", "198.51.100.10"),
            ],
        ),
        event(
            4,
            &[
                ("UserName", r"ACME\-"),
                ("PayloadData1", "Target: -"),
                ("RemoteHost", "WS01\n (203.0.113.44)"),
            ],
        ),
        event(
            5,
            &[("UserName", "-"), ("RemoteHost", "WS01 (999.999.999.999)")],
        ),
        event(
            6,
            &[
                ("PayloadData1", "LogonType 3"),
                ("RemoteHost", "Mail.Acme.local"),
            ],
        ),
        event(7, &[("RemoteHost", "198.51.100.07")]),
        event(8, &[("RemoteHost", "WS01 (198.51.100.1")]),
    ];
    let visit = |id: u32, url: &str| -> String {
        let id = id.to_string();
        csv_line_quoted(
            BROWSER_HISTORY_HEADER,
            &[
                ("Browser", "Chrome"),
                ("Record Type", "Visit"),
                ("Visit Time", "2026-01-05T02:49:00.0000000Z"),
                ("URL", url),
                ("Visit ID", &id),
            ],
        )
    };
    let history = [
        visit(1, "HTTP://Y.acme.local/b"),
        visit(2, "http://x.acme.local/a"),
        visit(3, "http://y.acme.local/b"),
        visit(4, "http://?x"),
        visit(5, "ftp://acme.local:65536/x"),
    ];
    let download = |id: u32, url: &str, sha256: &str| -> String {
        let id = id.to_string();
        csv_line_quoted(
            BROWSER_DOWNLOADS_HEADER,
            &[
                ("Browser", "Chrome"),
                ("Record Type", "Download"),
                ("Start Time", "2026-01-05T02:48:00.0000000Z"),
                ("Download URL", url),
                ("Hash (SHA-256)", sha256),
                ("Download ID", &id),
            ],
        )
    };
    let downloads = [
        download(1, "https://files.acme.local/tool.zip", &"CD".repeat(32)),
        download(2, "http://x.acme.local/a", &"g".repeat(64)),
    ];
    let file = |name: &str, sha1: &str| -> String {
        csv_line_quoted(
            AMCACHE_FILE_ENTRIES_HEADER,
            &[
                ("ApplicationName", "Unassociated"),
                ("FileKeyLastWriteTimestamp", "2026-01-05T02:47:00.0000000Z"),
                ("SHA1", sha1),
                ("Name", name),
            ],
        )
    };
    let amcache = [
        file("a.exe", &"AB".repeat(20)),
        file("b.exe", &"ab".repeat(20)),
        file("c.exe", &format!("{}a", "ab".repeat(19))),
    ];
    let (events, history, downloads, amcache) = (
        refs(&events),
        refs(&history),
        refs(&downloads),
        refs(&amcache),
    );
    let paths = [
        format!("{ws}/EventLogs/evtx.csv"),
        format!("{ws}/Browsers/history.csv"),
        format!("{ws}/Browsers/downloads.csv"),
        format!("{ws}/ProgramExecution/amcache_unassociated.csv"),
    ];
    write_run(
        &dir.join("run-20260119000000-mmmm"),
        "20260119000000-mmmm",
        vec![
            DatasetSpec {
                evidence_path_column: Some("SourceFile"),
                ..untyped(
                    "EvtxTriage",
                    "events",
                    "evtxtriage_events",
                    &paths[0],
                    EVTX_REAL_HEADER,
                    &events,
                )
            },
            untyped(
                "BrowserTriage",
                "history",
                "browsertriage_history",
                &paths[1],
                BROWSER_HISTORY_HEADER,
                &history,
            ),
            untyped(
                "BrowserTriage",
                "downloads",
                "browsertriage_downloads",
                &paths[2],
                BROWSER_DOWNLOADS_HEADER,
                &downloads,
            ),
            untyped(
                "AmcacheTriage",
                "unassociated_file_entries",
                "amcachetriage_unassociated_file_entries",
                &paths[3],
                AMCACHE_FILE_ENTRIES_HEADER,
                &amcache,
            ),
        ],
    )
}

/// Each of `rows`, borrowed.
fn refs(rows: &[String]) -> Vec<&str> {
    rows.iter().map(String::as_str).collect()
}

/// [`two_hosts`] built in `dir/a`, and its run root copied to `dir/b`, which
/// is returned: a run that moved after it was written, so its session file
/// names the files where they were (`dir/a`), not where they are.
pub fn two_hosts_moved(dir: &Path) -> PathBuf {
    let built = two_hosts(&dir.join("a"));
    let moved = dir.join("b");
    copy_tree(&built, &moved);
    moved
}

/// A run with RETriage's time zone dataset, `retriage_timezoneinfo_system`
/// (tool `RETriage`, id `timezoneinfo_system`, columns `ValueName`,
/// `ValueData`, as the real relation has them): WS01 is on Eastern Standard
/// Time with a bias of 300 minutes, SRV01 on UTC. Run id
/// `20260104000000-dddd`.
pub fn host_zones_run(dir: &Path) -> PathBuf {
    let ws = "Processed-WS01-20260104000000/Registry/timezoneinfo.csv";
    let srv = "Processed-SRV01-20260104000000/Registry/timezoneinfo.csv";
    write_run(
        &dir.join("run-20260104000000-dddd"),
        "20260104000000-dddd",
        vec![DatasetSpec {
            tool: "RETriage",
            dataset_id: "timezoneinfo_system",
            view: "retriage_timezoneinfo_system",
            source: "internal",
            evidence_path_column: None,
            typed: &[],
            files: vec![
                FileSpec {
                    host: "WS01",
                    path: ws,
                    header: "ValueName,ValueData",
                    rows: &["TimeZoneKeyName,Eastern Standard Time", "Bias,300"],
                },
                FileSpec {
                    host: "SRV01",
                    path: srv,
                    header: "ValueName,ValueData",
                    rows: &["TimeZoneKeyName,UTC"],
                },
            ],
        }],
    )
}

/// Write `Sessions/<name>.tle_sess` under `root` as the suite writes one:
/// JSON whose `SessionFiles` maps each file's path to an empty list. The
/// suite writes them in each host's `Processed-<HOST>-<stamp>/` folder; pass
/// the run root itself for a session at the root, which a load also reads.
pub fn write_session(root: &Path, name: &str, files: &[&str]) -> PathBuf {
    let files: serde_json::Map<String, serde_json::Value> = files
        .iter()
        .map(|f| ((*f).to_string(), serde_json::json!([])))
        .collect();
    let dir = root.join("Sessions");
    std::fs::create_dir_all(&dir).expect("create Sessions/");
    let path = dir.join(format!("{name}.tle_sess"));
    let json = serde_json::json!({ "SessionFiles": files });
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&json).expect("serialize a session"),
    )
    .expect("write a session file");
    path
}

/// Copy the closed case at `from` to `to`, with its data folder (the
/// Parquet files its runs' rows are read from), as an analyst copies a
/// case: `X.duckdb` beside `X.data`; then open the copy read-write once,
/// as an analyst would, which points its views at its own data folder (a
/// read-only open of a moved case is refused until then).
pub fn copy_case(from: &Path, to: &Path) {
    std::fs::copy(from, to).expect("copy a case file");
    let data = |case: &Path| {
        let name = case
            .file_name()
            .expect("a case file name")
            .to_string_lossy();
        let stem = name.strip_suffix(".duckdb").unwrap_or(&name);
        case.with_file_name(format!("{stem}.data"))
    };
    if data(from).is_dir() {
        copy_tree(&data(from), &data(to));
    }
    drop(Case::open(to).expect("open the copied case"));
}

/// Copy the tree at `from` to `to`.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create a directory of the copy");
    for entry in std::fs::read_dir(from).expect("read a directory to copy") {
        let entry = entry.expect("a directory entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a file type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy a file");
        }
    }
}

/// The two-host run's CSVs and inventory, without its session, with the
/// event files written under `evtx_header` from `evtx_ws01` and
/// `evtx_srv01`.
fn two_hosts_tree(
    dir: &Path,
    evtx_header: &str,
    evtx_ws01: &[&str],
    evtx_srv01: &[&str],
) -> PathBuf {
    let ws = "Processed-WS01-20260101000000";
    let srv = "Processed-SRV01-20260101000000";
    let evtx_ws = format!("{ws}/EventLogs/evtx.csv");
    let evtx_srv = format!("{srv}/EventLogs/evtx.csv");
    let pf_ws = format!("{ws}/Execution/pf.csv");
    let pf_srv = format!("{srv}/Execution/pf.csv");
    let hayabusa_ws = format!("{ws}/Hayabusa/timeline.csv");
    write_run(
        &dir.join("run-20260101000000-aaaa"),
        "20260101000000-aaaa",
        vec![
            evtx_events(vec![
                FileSpec {
                    host: "WS01",
                    path: &evtx_ws,
                    header: evtx_header,
                    rows: evtx_ws01,
                },
                FileSpec {
                    host: "SRV01",
                    path: &evtx_srv,
                    header: evtx_header,
                    rows: evtx_srv01,
                },
            ]),
            petriage_timeline(vec![
                FileSpec {
                    host: "WS01",
                    path: &pf_ws,
                    header: PF_HEADER,
                    rows: PF_WS01,
                },
                FileSpec {
                    host: "SRV01",
                    path: &pf_srv,
                    header: PF_HEADER,
                    rows: PF_SRV01,
                },
            ]),
            DatasetSpec {
                tool: "Hayabusa",
                dataset_id: "csv_timeline",
                view: "ext_hayabusa_csv_timeline",
                source: "external",
                evidence_path_column: None,
                typed: &[],
                files: vec![FileSpec {
                    host: "WS01",
                    path: &hayabusa_ws,
                    header: HAYABUSA_HEADER,
                    rows: HAYABUSA_WS01,
                }],
            },
        ],
    )
}

/// A later run of WS01 holding only `petriage_timeline`: the four WS01 rows
/// of [`two_hosts`] plus one new one. Run id `20260102000000-bbbb`.
pub fn rerun_ws01_prefetch(dir: &Path) -> PathBuf {
    let mut rows = PF_WS01.to_vec();
    rows.push("2026-01-05T03:00:00.0000000Z,PSEXESVC.EXE,1");
    write_run(
        &dir.join("run-20260102000000-bbbb"),
        "20260102000000-bbbb",
        vec![petriage_timeline(vec![FileSpec {
            host: "WS01",
            path: "Processed-WS01-20260102000000/Execution/pf.csv",
            header: PF_HEADER,
            rows: &rows,
        }])],
    )
}

/// A later run of WS01 holding only `evtxtriage_events`: [`two_hosts`]'s
/// eight WS01 rows, byte for byte, except the Sysmon process creation of
/// `rclone.exe`, whose `MapDescription` reads `Process creation (edited)`.
/// So a row attached as evidence from the first run finds its identical
/// row here by hash, and the `rclone.exe` row finds none. Run id
/// `20260108000000-gggg`.
pub fn rerun_ws01_events(dir: &Path) -> PathBuf {
    let rows: Vec<String> = EVTX_WS01
        .iter()
        .map(|row| {
            if row.contains(",Process creation,rclone.exe,") {
                row.replace(",Process creation,", ",Process creation (edited),")
            } else {
                (*row).to_string()
            }
        })
        .collect();
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    write_run(
        &dir.join("run-20260108000000-gggg"),
        "20260108000000-gggg",
        vec![evtx_events(vec![FileSpec {
            host: "WS01",
            path: "Processed-WS01-20260108000000/EventLogs/evtx.csv",
            header: EVTX_HEADER,
            rows: &rows,
        }])],
    )
}

/// A run of WS01 whose `evtxtriage_events` holds two System 104 events,
/// both logged in System: at 02:00 one whose map read the cleared log
/// (`PayloadData1` "The Application log file was cleared"), and at 03:00
/// one with no `PayloadData1`. Run id `20260109000000-iiii`.
pub fn system_104_run(dir: &Path) -> PathBuf {
    write_run(
        &dir.join("run-20260109000000-iiii"),
        "20260109000000-iiii",
        vec![evtx_events(vec![FileSpec {
            host: "WS01",
            path: "Processed-WS01-20260109000000/EventLogs/evtx.csv",
            header: EVTX_HEADER,
            rows: &[
                r"2026-01-05T02:00:00.0000000Z,104,System,WS01,ACME\svc_backup,,Event log cleared,The Application log file was cleared,C:\Windows\System32\winevt\Logs\System.evtx",
                r"2026-01-05T03:00:00.0000000Z,104,System,WS01,ACME\svc_backup,,Event log cleared,,C:\Windows\System32\winevt\Logs\System.evtx",
            ],
        }])],
    )
}

/// An older run of WS01 whose `evtxtriage_events` has none of the columns the
/// relation's summary lists (`Channel`, `EventId`, `MapDescription`,
/// `UserName`): header `TimeCreated,Computer,PayloadData1`, one row. Run id
/// `20251231000000-hhhh`.
pub fn narrow_evtx_run(dir: &Path) -> PathBuf {
    write_run(
        &dir.join("run-20251231000000-hhhh"),
        "20251231000000-hhhh",
        vec![DatasetSpec {
            tool: "EvtxTriage",
            dataset_id: "events",
            view: "evtxtriage_events",
            source: "internal",
            evidence_path_column: None,
            typed: &[("TimeCreated", SqlType::Timestamp, Some(TimeSemantics::Utc))],
            files: vec![FileSpec {
                host: "WS01",
                path: "Processed-WS01-20251231000000/EventLogs/evtx.csv",
                header: "TimeCreated,Computer,PayloadData1",
                rows: &["2026-01-05T02:13:58.2040000Z,WS01,narrow-row-payload"],
            }],
        }],
    )
}

/// EvtxTriage's per-channel copy of some of WS01's events, as the suite
/// writes it beside the aggregate: dataset `Individual/<channel>`, view
/// `evtxtriage_individual_<channel lower-cased>`.
fn evtx_channel<'a>(
    dataset_id: &'a str,
    view: &'a str,
    path: &'a str,
    rows: &'a [&'a str],
) -> DatasetSpec<'a> {
    DatasetSpec {
        tool: "EvtxTriage",
        dataset_id,
        view,
        source: "internal",
        evidence_path_column: Some("SourceFile"),
        typed: &[
            ("TimeCreated", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("EventId", SqlType::BigInt, None),
        ],
        files: vec![FileSpec {
            host: "WS01",
            path,
            header: EVTX_HEADER,
            rows,
        }],
    }
}

/// WS01's event rows of one channel.
fn ws01_channel(channel: &str) -> Vec<&'static str> {
    EVTX_WS01
        .iter()
        .copied()
        .filter(|row| row.split(',').nth(2) == Some(channel))
        .collect()
}

/// A run of WS01 with EvtxTriage's aggregate `evtxtriage_events` (8 rows)
/// and, as the suite writes by default, a per-channel copy of the same
/// events: `evtxtriage_individual_security` (5 rows) and
/// `evtxtriage_individual_sysmon` (3). With `aggregate` false the run has
/// the per-channel datasets alone. Run id `20260106000000-eeee` (with the
/// aggregate) or `20260107000000-ffff` (without).
pub fn with_channels(dir: &Path, aggregate: bool) -> PathBuf {
    let ws = "Processed-WS01-20260106000000/EventLogs";
    let all = format!("{ws}/evtx.csv");
    let security_path = format!("{ws}/Individual/Security.csv");
    let sysmon_path = format!("{ws}/Individual/Sysmon.csv");
    let security = ws01_channel("Security");
    let sysmon = ws01_channel("Sysmon");
    let mut specs = Vec::new();
    if aggregate {
        specs.push(evtx_events(vec![FileSpec {
            host: "WS01",
            path: &all,
            header: EVTX_HEADER,
            rows: EVTX_WS01,
        }]));
    }
    specs.push(evtx_channel(
        "Individual/Security",
        "evtxtriage_individual_security",
        &security_path,
        &security,
    ));
    specs.push(evtx_channel(
        "Individual/Sysmon",
        "evtxtriage_individual_sysmon",
        &sysmon_path,
        &sysmon,
    ));
    let run_id = if aggregate {
        "20260106000000-eeee"
    } else {
        "20260107000000-ffff"
    };
    write_run(&dir.join(format!("run-{run_id}")), run_id, specs)
}

/// A run of WS01 with datasets whose timeline the app chooses:
/// `petriage_main` (2 rows), where the suite types `PreviousRun0` but the
/// run's own time `LastRun` is text; `retriage_userassist_ntuser_dat`
/// (3 rows), whose `LastExecuted` is text, one value without a `Z`; and one
/// row each of `appcompattriage_appcompat`, `retriage_taskcache_software`
/// and `sbetriage_shellbags`, every time as text. Run id
/// `20260110000000-iiii`.
pub fn app_timed(dir: &Path) -> PathBuf {
    let ws = "Processed-WS01-20260110000000";
    let pf = format!("{ws}/Execution/pf_main.csv");
    let ua = format!("{ws}/Registry/userassist.csv");
    let ac = format!("{ws}/Execution/appcompat.csv");
    let tc = format!("{ws}/Registry/taskcache.csv");
    let sb = format!("{ws}/FileFolderAccess/shellbags.csv");
    write_run(
        &dir.join("run-20260110000000-iiii"),
        "20260110000000-iiii",
        vec![
            DatasetSpec {
                tool: "PETriage",
                dataset_id: "main",
                view: "petriage_main",
                source: "internal",
                evidence_path_column: None,
                typed: &[("PreviousRun0", SqlType::Timestamp, Some(TimeSemantics::Utc))],
                files: vec![FileSpec {
                    host: "WS01",
                    path: &pf,
                    header: "ExecutableName,LastRun,PreviousRun0",
                    rows: &[
                        "SVCH0ST.EXE,2026-01-05T02:15:44.4120000Z,2026-01-04T10:00:00.0000000Z",
                        "RCLONE.EXE,2026-01-05T02:17:02.7010000Z,",
                    ],
                }],
            },
            DatasetSpec {
                tool: "RETriage",
                dataset_id: "userassist_ntuser_dat",
                view: "retriage_userassist_ntuser_dat",
                source: "internal",
                evidence_path_column: None,
                typed: &[],
                files: vec![FileSpec {
                    host: "WS01",
                    path: &ua,
                    header: "BatchKeyPath,BatchValueName,ProgramName,RunCounter,LastExecuted",
                    rows: &[
                        "UserAssist\\{CEBFF5CD},rclone.exe,rclone.exe,3,2026-01-05T02:17:02.0000000Z",
                        "UserAssist\\{CEBFF5CD},notepad.exe,notepad.exe,1,2026-01-04 09:00:00",
                        "UserAssist\\{CEBFF5CD},calc.exe,calc.exe,0,",
                    ],
                }],
            },
            untyped(
                "AppCompatTriage",
                "appcompat",
                "appcompattriage_appcompat",
                &ac,
                "ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed",
                &["1,0,C:\\Tools\\rclone.exe,2026-01-05T02:16:00.0000000Z,Yes"],
            ),
            untyped(
                "RETriage",
                "taskcache_software",
                "retriage_taskcache_software",
                &tc,
                "Version,KeyName,Path,CreatedOn,LastStart,LastStop",
                &["1,{0F3A6D5E},\\Updater,2026-01-05T02:18:00.0000000Z,,"],
            ),
            untyped(
                "SBETriage",
                "shellbags",
                "sbetriage_shellbags",
                &sb,
                "BagPath,Slot,AbsolutePath,LastWriteTime,FirstInteracted,LastInteracted",
                &["BagMRU\\1,0,C:\\Users\\svc_backup\\stage,2026-01-05T02:19:00.0000000Z,,"],
            ),
        ],
    )
}

/// A run of WS01 with one row each of datasets the suite types nothing of
/// and whose times are text in the Z form: `browsertriage_history` and
/// `browsertriage_timeline` (column names with spaces, as BrowserTriage
/// writes them), `sumetriage_clients`, `retriage_recent_documents_ntuser_dat`
/// (one MRU slot with a time, one without), `retriage_office_mru_ntuser_dat`
/// (opened, never closed), `retriage_first_folder_ntuser_dat`, and
/// `retriage_taskcache_software_regback`, RETriage's copy of the TaskCache
/// read from the hive's RegBack backup. Run id `20260112000000-kkkk`.
pub fn app_timed_more(dir: &Path) -> PathBuf {
    let ws = "Processed-WS01-20260112000000";
    let history = format!("{ws}/Browser/history.csv");
    let timeline = format!("{ws}/Browser/timeline.csv");
    let clients = format!("{ws}/SUM/clients.csv");
    let recent = format!("{ws}/Registry/recentdocs.csv");
    let regback = format!("{ws}/Registry/taskcache_regback.csv");
    let office = format!("{ws}/Registry/office_mru.csv");
    let first_folder = format!("{ws}/Registry/first_folder.csv");
    write_run(
        &dir.join("run-20260112000000-kkkk"),
        "20260112000000-kkkk",
        vec![
            untyped(
                "BrowserTriage",
                "history",
                "browsertriage_history",
                &history,
                "Browser,Profile,Record Type,Visit Time,URL,Title,Last Visit Time",
                &["Chrome,Default,Visit,2026-01-05T02:16:30.0000000Z,https://files.example.com/rclone.zip,rclone download,2026-01-05T02:16:31.0000000Z"],
            ),
            untyped(
                "BrowserTriage",
                "timeline",
                "browsertriage_timeline",
                &timeline,
                "Timestamp,Timestamp Type,Browser,Profile,Artifact,Value",
                &["2026-01-05T02:16:40.0000000Z,Download Start,Chrome,Default,Download,C:\\Users\\svc_backup\\Downloads\\rclone.zip"],
            ),
            untyped(
                "SumETriage",
                "clients",
                "sumetriage_clients",
                &clients,
                "RoleGuid,RoleDescription,AuthenticatedUserName,TotalAccesses,InsertDate,LastAccess,IpAddress,ClientName",
                &["{10a9226f},File Server,LAB\\svc_backup,4,2026-01-05T02:17:30.0000000Z,2026-01-05T02:18:30.0000000Z,203.0.113.7,"],
            ),
            untyped(
                "RETriage",
                "recent_documents_ntuser_dat",
                "retriage_recent_documents_ntuser_dat",
                &recent,
                "Extension,BatchKeyPath,ValueName,BatchValueName,TargetName,LnkName,MruPosition,OpenedOn",
                &[
                    "RecentDocs,RecentDocs,0,0,stage.zip,stage.lnk,0,2026-01-05T02:18:10.0000000Z",
                    "RecentDocs,RecentDocs,1,1,notes.txt,notes.lnk,1,",
                ],
            ),
            untyped(
                "RETriage",
                "office_mru_ntuser_dat",
                "retriage_office_mru_ntuser_dat",
                &office,
                "ValueName,BatchKeyPath,LastOpened,BatchValueName,LastClosed,FileName",
                &["Item 1,Excel\\User MRU,2026-01-05T02:17:40.0000000Z,Item 1,,C:\\Users\\svc_backup\\stage\\list.xlsx"],
            ),
            untyped(
                "RETriage",
                "first_folder_ntuser_dat",
                "retriage_first_folder_ntuser_dat",
                &first_folder,
                "Executable,BatchKeyPath,FolderName,BatchValueName,MRUPosition,OpenedOn",
                &["C:\\Tools\\rclone.exe,ComDlg32\\FirstFolder,C:\\Users\\svc_backup\\stage\\,0,0,2026-01-05T02:17:50.0000000Z"],
            ),
            untyped(
                "RETriage",
                "taskcache_software_regback",
                "retriage_taskcache_software_regback",
                &regback,
                "Version,KeyName,Path,CreatedOn,LastStart,LastStop",
                &["1,{0F3A6D5E},\\Updater,2026-01-05T02:18:20.0000000Z,,"],
            ),
        ],
    )
}

/// A dataset of WS01 the suite types nothing of.
fn untyped<'a>(
    tool: &'a str,
    dataset_id: &'a str,
    view: &'a str,
    path: &'a str,
    header: &'a str,
    rows: &'a [&'a str],
) -> DatasetSpec<'a> {
    DatasetSpec {
        tool,
        dataset_id,
        view,
        source: "internal",
        evidence_path_column: None,
        typed: &[],
        files: vec![FileSpec {
            host: "WS01",
            path,
            header,
            rows,
        }],
    }
}

/// A loose firewall export, `fw.csv`, with no inventory: three rows whose
/// times are not in the Z form. Returns the file's path.
pub fn loose_fw_csv(dir: &Path) -> PathBuf {
    let path = dir.join("fw.csv");
    std::fs::write(&path, FW_CSV).expect("write fw.csv");
    path
}

/// A loose file, `notes.csv`, whose one time column gives no UTC instant:
/// header `When,What`, a row at `2026-01-05 10:00:00` (no zone, so the
/// column is `?tz`) and a row with a blank time. Returns the file's path.
pub fn untimed_file(dir: &Path) -> PathBuf {
    let path = dir.join("notes.csv");
    std::fs::write(&path, "When,What\n2026-01-05 10:00:00,disk wiped\n,blank\n")
        .expect("write notes.csv");
    path
}

/// The 5,000-character value of [`hostile_record_values`].
static LONG_VALUE: [u8; 5_000] = [b'A'; 5_000];

/// Text that must stay inert wherever a record, an entry or an IOC value is
/// shown or exported: a spreadsheet formula, HTML, a right-to-left override,
/// a 5,000-character value, and Markdown's table and code delimiters.
pub fn hostile_record_values() -> Vec<&'static str> {
    vec![
        "=HYPERLINK(\"http://x\")",
        "<img src=x onerror=1>",
        "invoice\u{202E}fdp.exe",
        std::str::from_utf8(&LONG_VALUE).expect("ASCII is UTF-8"),
        "a | b `c` d",
    ]
}

/// A trace report to write with [`trace_folder`].
#[derive(Debug, Clone, Copy)]
pub struct TraceSpec<'a> {
    /// The folder's name, under `<dir>/trace/`.
    pub name: &'a str,
    /// The traced host, as the report spells it.
    pub lead: &'a str,
    /// Whether `trace.json` gives each source's time. A trace of before
    /// TriageSuite wrote them has no such key.
    pub source_times: bool,
}

/// The header lines of a trace's CSV files, as TriageSuite writes them
/// (`triage_trace::CSV_FILES`; `load_trace.rs` compares the two).
const TRACE_SESSIONS_HEADER: &str = "id,host,time_utc,kind,summary,account,link,basis,routine,end_utc,end_certain,logon,boot,failed,reconnect,known_by,returned_to,windows_session,taken_up,disconnected,signed_out,remote,methods,by_time,from_ip,from_host,from_name,client_name,address_by_time,logon_type,auth,elevated,asked_by,linked_logon,outbound_account,sid,logon_guid,recovered,ambiguous_with,ambiguous_more,source_count,sources";
const TRACE_ACTIONS_HEADER: &str = "id,host,time_utc,kind,summary,account,account_sid,link,basis,routine,session,logon,boot,from_ip,name,run_as,first_file,first_written,written,image,parent_image,client_image,command_line,pid,parent,parent_listed,origin,origin_listed,recovered,collector,source_count,sources";
const TRACE_EDGES_HEADER: &str = "id,host,time_utc,kind,summary,account,link,basis,routine,last_utc,from,to,to_kind,state,methods,auth,connections,logons,reconnects,failures,session,logon,boot,candidates,candidates_more,clock_skew_secs,made_by,source_count,sources";
const TRACE_GAPS_HEADER: &str =
    "id,host,time_utc,kind,summary,account,link,basis,routine,count,items,source_count,sources";

/// How many sources the edge of [`trace_folder`] rests on: more than the 20
/// a CSV row names.
const TRACE_EDGE_SOURCES: u32 = 25;

/// A trace report at `<dir>/trace/<name>`: `trace.json` and its four CSV
/// files, as `TriageSuite trace` writes them. The hosts are `spec.lead` and
/// `FS02`, and there are:
///
/// - two sessions on the lead: an `exact` one of `ACME\jdoe` from
///   `203.0.113.7`, and a `routine` one;
/// - two actions: an `exact` one on the lead whose command line holds an ESC,
///   and a `time_only` one on `FS02` whose account is a spreadsheet formula;
/// - one edge from the lead to `FS02` with 25 sources, of which the CSV
///   names 20;
/// - one gap on `FS02`, `log_missing`, without a time, whose source is a
///   log and no record.
///
/// That is 30 sources in all. The first source of each session, of the first
/// action and of the edge has the channel, event ID and time of a WS01 row of
/// [`two_hosts_logons`] (whose events have no record number);
/// [`trace_events`] has the records themselves.
pub fn trace_folder(dir: &Path, spec: TraceSpec<'_>) -> PathBuf {
    let folder = dir.join("trace").join(spec.name);
    std::fs::create_dir_all(&folder).expect("create a trace folder");
    let lead = spec.lead;
    let source = |host: &str, channel: &str, event: u32, record: u32, time: &str| {
        let mut source = serde_json::json!({
            "host": host,
            "file": format!("{channel}.evtx"),
            "channel": channel,
            "event_id": event,
            "record_id": record,
        });
        if spec.source_times {
            source["time_utc"] = time.into();
        }
        source
    };
    let logon = "2026-01-05T02:40:00.0000000Z";
    let sessions = vec![
        trace_row(
            TRACE_SESSIONS_HEADER,
            serde_json::json!({
                "id": "s1", "host": lead, "time_utc": logon, "kind": "session",
                "summary": r"ACME\jdoe logged on from 203.0.113.7, RDP, logon 0x5a1f2",
                "account": r"ACME\jdoe", "link": "exact", "basis": "Security 4624",
                "end_utc": "2026-01-05T03:10:00.0000000Z", "end_certain": true,
                "logon": "0x5a1f2", "boot": 1, "failed": false, "reconnect": false,
                "remote": true, "methods": ["RDP"], "from_ip": "203.0.113.7",
                "logon_type": 10, "sid": "S-1-5-21-1-2-3-1104", "recovered": false,
                "sources": [source(lead, "Security", 4624, 11, logon)],
            }),
        ),
        trace_row(
            TRACE_SESSIONS_HEADER,
            serde_json::json!({
                "id": "s2", "host": lead, "time_utc": "2026-01-05T02:42:00.0000000Z",
                "kind": "session", "summary": "WS01$ logged on, network",
                "account": r"ACME\WS01$", "link": "exact", "basis": "Security 4624",
                "routine": "machine account", "logon": "0x5b000", "boot": 1,
                "failed": false, "reconnect": false, "remote": false, "methods": ["network"],
                "logon_type": 3, "recovered": false,
                "sources": [source(lead, "Security", 4624, 13, "2026-01-05T02:42:00.0000000Z")],
            }),
        ),
    ];
    let start = "2026-01-05T02:15:44.3800000Z";
    let actions = vec![
        trace_row(
            TRACE_ACTIONS_HEADER,
            serde_json::json!({
                "id": "a1", "host": lead, "time_utc": start, "kind": "process",
                "summary": "svch0st.exe started", "account": r"ACME\jdoe",
                "account_sid": "S-1-5-21-1-2-3-1104", "link": "exact",
                "basis": "Sysmon 1, the logon ID", "session": "s1", "logon": "0x5a1f2",
                "boot": 1, "image": r"C:\Users\Public\svch0st.exe",
                "command_line": "svch0st.exe \u{1b}[31m--connect\u{1b}[0m \"203.0.113.7, 443\"",
                "pid": 4660, "recovered": false, "collector": false,
                "sources": [source(lead, "Sysmon", 1, 3, start)],
            }),
        ),
        trace_row(
            TRACE_ACTIONS_HEADER,
            serde_json::json!({
                "id": "a2", "host": "FS02", "time_utc": "2026-01-05T02:45:00.0000000Z",
                "kind": "service", "summary": "service updsvc installed",
                "account": "=cmd|' /C calc'!A0", "link": "time_only",
                "basis": "System 7045, near in time to the logon", "session": "s1",
                "boot": 1, "name": "updsvc", "recovered": false, "collector": false,
                "sources": [source("FS02", "System", 7045, 900, "2026-01-05T02:45:00.0000000Z")],
            }),
        ),
    ];
    let edge_sources: Vec<serde_json::Value> = (0..TRACE_EDGE_SOURCES)
        .map(|n| {
            let time = format!("2026-01-05T02:41:{n:02}.0000000Z");
            source(lead, "Security", 4625, 12 + n * 10, &time)
        })
        .collect();
    let edges = vec![trace_row(
        TRACE_EDGES_HEADER,
        serde_json::json!({
            "id": "e1", "host": lead, "time_utc": "2026-01-05T02:41:00.0000000Z",
            "kind": "edge", "summary": format!(r"{lead} -> FS02 as ACME\jdoe: 25 failures"),
            "account": r"ACME\jdoe", "link": "exact", "basis": "Security 4625",
            "last_utc": "2026-01-05T02:41:24.0000000Z", "from": lead, "to": "FS02",
            "to_kind": "host", "state": "failed", "methods": ["network"], "connections": 0,
            "logons": 0, "reconnects": 0, "failures": 25, "session": "s1",
            "logon": "0x5a1f2", "boot": 1, "candidates_more": 0,
            "sources": edge_sources,
        }),
    )];
    let mut log = serde_json::json!({
        "host": "FS02", "file": "Security.evtx", "channel": "Security",
        "event_id": null, "record_id": null,
    });
    if spec.source_times {
        log["time_utc"] = serde_json::Value::Null;
    }
    let gaps = vec![trace_row(
        TRACE_GAPS_HEADER,
        serde_json::json!({
            "id": "g1", "host": "FS02", "kind": "log_missing",
            "summary": "the Security log of FS02 is not in the capture",
            "count": 1, "items": ["Security"], "sources": [log],
        }),
    )];
    write_trace(&folder, lead, [sessions, actions, edges, gaps]);
    folder
}

/// A trace report as [`trace_folder`] writes it, of a host nothing was found
/// for: its CSV files have only their header.
pub fn trace_without_findings(dir: &Path, name: &str, lead: &str) -> PathBuf {
    let folder = dir.join("trace").join(name);
    std::fs::create_dir_all(&folder).expect("create a trace folder");
    write_trace(&folder, lead, [const { Vec::new() }; 4]);
    folder
}

/// A trace report at `<dir>/trace/<name>` with the rows given (sessions,
/// actions, edges, gaps), each an object of the columns it fills; the other
/// columns are empty, and a row without `sources` cites none.
pub fn trace_of_rows(
    dir: &Path,
    name: &str,
    lead: &str,
    rows: [Vec<serde_json::Value>; 4],
) -> PathBuf {
    let folder = dir.join("trace").join(name);
    std::fs::create_dir_all(&folder).expect("create a trace folder");
    let [sessions, actions, edges, gaps] = rows;
    let of = |header: &str, rows: Vec<serde_json::Value>| {
        let whole = |mut row: serde_json::Value| {
            if row["sources"].is_null() {
                row["sources"] = serde_json::json!([]);
            }
            trace_row(header, row)
        };
        rows.into_iter().map(whole).collect()
    };
    let rows = [
        of(TRACE_SESSIONS_HEADER, sessions),
        of(TRACE_ACTIONS_HEADER, actions),
        of(TRACE_EDGES_HEADER, edges),
        of(TRACE_GAPS_HEADER, gaps),
    ];
    write_trace(&folder, lead, rows);
    folder
}

/// An event record to write with [`event_records_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    pub host: &'static str,
    pub channel: &'static str,
    pub event_id: u32,
    pub record_id: u64,
    pub time: String,
}

/// The event records behind [`trace_folder`]'s trace of WS01, and some that
/// could be taken for them:
///
/// - WS01 has the records of both sessions, of `a1` and of `e1`;
/// - record 11 (`s1`) is there again at another time, as after a cleared log,
///   and in the System log and with event ID 4634 at the same time;
/// - of `e1`'s sources, the 4th (record 42) is there only at another time, the
///   6th (record 62) twice at its time, as a recovered copy is, and the 8th
///   (record 82) only on SRV01;
/// - SRV01 also has `a2`'s record. FS02, whose record that is, has none.
pub fn trace_events() -> Vec<EventRecord> {
    let record = |host, channel, event_id, record_id, time: &str| EventRecord {
        host,
        channel,
        event_id,
        record_id,
        time: format!("2026-01-05T{time}Z"),
    };
    let mut records = vec![
        record("WS01", "Security", 4624, 11, "01:00:00.0000000"),
        record("WS01", "Security", 4624, 11, "02:40:00.0000000"),
        record("WS01", "System", 4624, 11, "02:40:00.0000000"),
        record("WS01", "Security", 4634, 11, "02:40:00.0000000"),
        record("WS01", "Security", 4624, 13, "02:42:00.0000000"),
        record("WS01", "Sysmon", 1, 3, "02:15:44.3800000"),
        record("SRV01", "System", 7045, 900, "02:45:00.0000000"),
    ];
    for n in 0..TRACE_EDGE_SOURCES {
        let time = format!("02:41:{n:02}.0000000");
        let number = u64::from(12 + n * 10);
        let of = |host, time: &str| record(host, "Security", 4625, number, time);
        match n {
            3 => records.push(of("WS01", "01:41:03.0000000")),
            5 => records.extend([of("WS01", &time), of("WS01", &time)]),
            7 => records.push(of("SRV01", &time)),
            _ => records.push(of("WS01", &time)),
        }
    }
    records
}

/// A run whose `evtxtriage_events` holds `records`, in their order for each
/// host, with the columns a record is known by. When `typed`, they have the
/// types EvtxTriage declares; otherwise all are text.
pub fn event_records_run(
    dir: &Path,
    run_id: &str,
    records: &[EventRecord],
    typed: bool,
) -> PathBuf {
    let mut by_host: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for r in records {
        by_host.entry(r.host).or_default().push(format!(
            r"{},{},{},{},{},C:\Windows\System32\winevt\Logs\{}.evtx",
            r.record_id, r.time, r.event_id, r.channel, r.host, r.channel
        ));
    }
    let hosts: Vec<(&str, String, Vec<&str>)> = by_host
        .iter()
        .map(|(host, rows)| {
            let path = format!("Processed-{host}-{run_id}/EventLogs/evtx.csv");
            (*host, path, refs(rows))
        })
        .collect();
    let files = hosts
        .iter()
        .map(|(host, path, rows)| FileSpec {
            host,
            path,
            header: "EventRecordId,TimeCreated,EventId,Channel,Computer,SourceFile",
            rows,
        })
        .collect();
    let mut events = evtx_events(files);
    events.typed = if typed {
        &[
            ("EventRecordId", SqlType::UBigInt, None),
            ("TimeCreated", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("EventId", SqlType::BigInt, None),
        ]
    } else {
        &[]
    };
    write_run(&dir.join(format!("run-{run_id}")), run_id, vec![events])
}

/// Every key of `header`, with the values of `given`; `source_count` is
/// counted, and what is not given is null.
fn trace_row(header: &str, given: serde_json::Value) -> serde_json::Value {
    let mut row = serde_json::Map::new();
    for name in header.split(',') {
        row.insert(name.to_string(), serde_json::Value::Null);
    }
    let given = given.as_object().expect("a trace row is an object");
    for (name, value) in given {
        assert!(row.contains_key(name), "a trace has no column {name}");
        row.insert(name.clone(), value.clone());
    }
    let sources = row["sources"].as_array().map_or(0, Vec::len);
    row["source_count"] = sources.into();
    row.into()
}

/// Write `rows` (sessions, actions, edges, gaps) as the five files of a
/// trace.
fn write_trace(folder: &Path, lead: &str, rows: [Vec<serde_json::Value>; 4]) {
    let headers = [
        ("sessions", TRACE_SESSIONS_HEADER),
        ("actions", TRACE_ACTIONS_HEADER),
        ("edges", TRACE_EDGES_HEADER),
        ("gaps", TRACE_GAPS_HEADER),
    ];
    let mut document = serde_json::json!({
        "schema_version": 1,
        "lead": lead,
        "user": null,
        "window": {"start_utc": null, "end_utc": null},
        "collected": [lead],
        "unread_logs": 0,
        "unread_sources": 0,
        "next": [],
        "also_seen": [],
    });
    for ((name, header), rows) in headers.into_iter().zip(rows) {
        let mut text = format!("{header}\n");
        for row in &rows {
            let cells: Vec<String> = header
                .split(',')
                .map(|column| trace_cell(column, &row[column]))
                .collect();
            text.push_str(&cells.join(","));
            text.push('\n');
        }
        std::fs::write(folder.join(format!("{name}.csv")), text).expect("write a trace CSV");
        document[name] = rows.into();
    }
    let json = serde_json::to_string(&document).expect("serialize a trace");
    std::fs::write(folder.join("trace.json"), json).expect("write trace.json");
}

/// `value` as a trace's CSV writes it: a list is one cell, and of the sources
/// the first 20 are named.
fn trace_cell(column: &str, value: &serde_json::Value) -> String {
    use serde_json::Value;
    let text = |value: &Value| match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let cell = match value {
        Value::Array(sources) if column == "sources" => {
            let mut cited: Vec<String> = sources
                .iter()
                .take(20)
                .map(|s| match &s["record_id"] {
                    Value::Null => format!("{} {}", text(&s["host"]), text(&s["file"])),
                    record => format!(
                        "{} {} {} #{record}",
                        text(&s["host"]),
                        text(&s["channel"]),
                        s["event_id"]
                    ),
                })
                .collect();
            if sources.len() > cited.len() {
                cited.push(format!(
                    "{} more in trace.json",
                    sources.len() - cited.len()
                ));
            }
            cited.join("; ")
        }
        Value::Array(items) => items.iter().map(text).collect::<Vec<_>>().join("; "),
        other => text(other),
    };
    if cell.contains(['"', ',', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell
    }
}

/// A run whose one dataset, `rbtriage_main`, is a header and no rows. Run
/// id `20260103000000-cccc`.
pub fn empty_dataset(dir: &Path) -> PathBuf {
    write_run(
        &dir.join("run-20260103000000-cccc"),
        "20260103000000-cccc",
        vec![DatasetSpec {
            tool: "RBTriage",
            dataset_id: "main",
            view: "rbtriage_main",
            source: "internal",
            evidence_path_column: None,
            typed: &[("DeletedOn", SqlType::Timestamp, Some(TimeSemantics::Utc))],
            files: vec![FileSpec {
                host: "WS01",
                path: "Processed-WS01-20260103000000/FileSystem/recyclebin.csv",
                header: "DeletedOn,FileName",
                rows: &[],
            }],
        }],
    )
}

/// A run of one host whose name holds path characters, `WS01/..:é`, with
/// its `petriage_timeline` (the four WS01 rows of [`two_hosts`]). A
/// loader that put a host's name into a file name would write outside its
/// folder or fail. Run id `20260110000000-jjjj`.
pub fn path_character_host_run(dir: &Path) -> PathBuf {
    write_run(
        &dir.join("run-20260110000000-jjjj"),
        "20260110000000-jjjj",
        vec![petriage_timeline(vec![FileSpec {
            host: "WS01/..:é",
            path: "Processed-WS01-20260110000000/Execution/pf.csv",
            header: PF_HEADER,
            rows: PF_WS01,
        }])],
    )
}

/// A run of WS01 whose first dataset, `petriage_timeline` (the four WS01
/// rows of [`two_hosts`]), is sound and whose second, `odd_columns`
/// (untyped, two rows), has a column named `column` beside `Name`. Run id
/// `20260111000000-kkkk`.
pub fn second_dataset_with_column(dir: &Path, column: &str) -> PathBuf {
    let header = format!("Name,{column}");
    write_run(
        &dir.join("run-20260111000000-kkkk"),
        "20260111000000-kkkk",
        vec![
            petriage_timeline(vec![FileSpec {
                host: "WS01",
                path: "Processed-WS01-20260111000000/Execution/pf.csv",
                header: PF_HEADER,
                rows: PF_WS01,
            }]),
            untyped(
                "OddTool",
                "odd",
                "odd_columns",
                "Processed-WS01-20260111000000/Odd/odd.csv",
                &header,
                &["alpha,1", "beta,2"],
            ),
        ],
    )
}

/// A run of one host whose one dataset, `probe_cells` (tool `ProbeTool`),
/// has the columns of `header` (comma-separated), typed as `typed` says,
/// and `rows` written as given (a blank field is a NULL cell). Built for
/// tests that need a typed or all-NULL column with chosen text. The run id
/// is `run_id` (`yyyyMMddHHmmss-xxxx`), its root `run-<run_id>`.
pub fn probe_cells_run(
    dir: &Path,
    run_id: &str,
    host: &str,
    header: &str,
    typed: &[(&str, SqlType, Option<TimeSemantics>)],
    rows: &[&str],
) -> PathBuf {
    let path = format!("Processed-{host}-{}/Probe/cells.csv", &run_id[..14]);
    write_run(
        &dir.join(format!("run-{run_id}")),
        run_id,
        vec![DatasetSpec {
            tool: "ProbeTool",
            dataset_id: "cells",
            view: "probe_cells",
            source: "internal",
            evidence_path_column: None,
            typed,
            files: vec![FileSpec {
                host,
                path: &path,
                header,
                rows,
            }],
        }],
    )
}

/// A run for the find's common-term note, untyped, header `Name,Detail`.
/// Run id `20260121000000-cccc`.
///
/// - `common_many` (tool `ManyTool`): 12 WS01 rows each with `alpha` in
///   `Name` only, and 2 WS02 rows with no `alpha` anywhere.
/// - `common_few` (tool `FewTool`): 2 WS03 rows with `alpha` in `Name`
///   only, and nowhere else.
pub fn common_term_run(dir: &Path) -> PathBuf {
    const MANY_WS01: &[&str] = &[
        "alpha 1,one",
        "alpha 2,two",
        "alpha 3,three",
        "alpha 4,four",
        "alpha 5,five",
        "alpha 6,six",
        "alpha 7,seven",
        "alpha 8,eight",
        "alpha 9,nine",
        "alpha 10,ten",
        "alpha 11,eleven",
        "alpha 12,twelve",
    ];
    const MANY_WS02: &[&str] = &["beta,one", "gamma,two"];
    const FEW_WS03: &[&str] = &["alpha x,one", "alphabet,two"];
    let dataset = |tool, dataset_id, view, files| DatasetSpec {
        tool,
        dataset_id,
        view,
        source: "internal",
        evidence_path_column: None,
        typed: &[],
        files,
    };
    let file = |host, path, rows| FileSpec {
        host,
        path,
        header: "Name,Detail",
        rows,
    };
    write_run(
        &dir.join("run-20260121000000-cccc"),
        "20260121000000-cccc",
        vec![
            dataset(
                "ManyTool",
                "many",
                "common_many",
                vec![
                    file(
                        "WS01",
                        "Processed-WS01-20260121000000/Many/many.csv",
                        MANY_WS01,
                    ),
                    file(
                        "WS02",
                        "Processed-WS02-20260121000000/Many/many.csv",
                        MANY_WS02,
                    ),
                ],
            ),
            dataset(
                "FewTool",
                "few",
                "common_few",
                vec![file(
                    "WS03",
                    "Processed-WS03-20260121000000/Few/few.csv",
                    FEW_WS03,
                )],
            ),
        ],
    )
}

/// A run of three relations with `alpha`, untyped, header `Name,Detail`,
/// for a common relation between two others. Run id
/// `20260123000000-bbbb`.
///
/// - `between_a` (tool `ATool`): 2 WS01 rows with `alpha`.
/// - `between_b` (tool `BTool`): 5 WS02 rows with `alpha`.
/// - `between_c` (tool `CTool`): 2 WS03 rows with `alpha`.
pub fn common_between_run(dir: &Path) -> PathBuf {
    const A: &[&str] = &["alpha a1,one", "alpha a2,two"];
    const B: &[&str] = &[
        "alpha b1,one",
        "alpha b2,two",
        "alpha b3,three",
        "alpha b4,four",
        "alpha b5,five",
    ];
    const C: &[&str] = &["alpha c1,one", "alpha c2,two"];
    let dataset = |tool, dataset_id, view, host, path, rows| DatasetSpec {
        tool,
        dataset_id,
        view,
        source: "internal",
        evidence_path_column: None,
        typed: &[],
        files: vec![FileSpec {
            host,
            path,
            header: "Name,Detail",
            rows,
        }],
    };
    write_run(
        &dir.join("run-20260123000000-bbbb"),
        "20260123000000-bbbb",
        vec![
            dataset(
                "ATool",
                "a",
                "between_a",
                "WS01",
                "Processed-WS01-20260123000000/A/a.csv",
                A,
            ),
            dataset(
                "BTool",
                "b",
                "between_b",
                "WS02",
                "Processed-WS02-20260123000000/B/b.csv",
                B,
            ),
            dataset(
                "CTool",
                "c",
                "between_c",
                "WS03",
                "Processed-WS03-20260123000000/C/c.csv",
                C,
            ),
        ],
    )
}

/// The header of [`attention_run`]'s event files: the columns of
/// [`EVTX_REAL_HEADER`] the Needs-attention checks and the notebook's
/// starter queries read, in its order.
pub const ATTENTION_EVTX_HEADER: &str =
    "EventRecordId,TimeCreated,EventId,Provider,Channel,Computer,MapDescription,UserName,SourceFile";

/// The channel EvtxTriage names Sysmon's log by, as a real run has it.
pub const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";

/// WS01's Security events in [`attention_run`]: `(EventRecordId, time,
/// EventId)`, in time order.
const ATTENTION_SECURITY: [(u32, &str, u32); 12] = [
    (1, "2026-01-01T00:00:00", 4624),
    (2, "2026-01-01T12:00:00", 4624),
    (3, "2026-01-02T00:00:00", 4624),
    (4, "2026-01-03T02:00:00", 4624),
    (8, "2026-01-03T02:33:20", 1102),
    (9, "2026-01-03T06:00:00", 4624),
    (10, "2026-01-04T12:00:00", 4624),
    (11, "2026-01-04T15:00:00", 4624),
    (12, "2026-01-04T18:00:00", 4624),
    (13, "2026-01-04T21:00:00", 4624),
    (14, "2026-01-04T22:30:00", 4624),
    (15, "2026-01-05T00:00:00", 4624),
];

/// WS01's System events in [`attention_run`] (EventId 7036), in time order.
const ATTENTION_SYSTEM: [&str; 12] = [
    "2025-12-01T00:00:00",
    "2026-01-01T00:00:00",
    "2026-01-01T18:00:00",
    "2026-01-02T00:00:00",
    "2026-01-03T02:00:00",
    "2026-01-03T18:00:00",
    "2026-01-04T06:00:00",
    "2026-01-04T12:00:00",
    "2026-01-04T16:00:00",
    "2026-01-04T20:00:00",
    "2026-01-04T23:00:00",
    "2026-01-05T00:00:00",
];

/// WS01's Sysmon events in [`attention_run`] (EventId 1), in time order.
const ATTENTION_SYSMON: [&str; 12] = [
    "2025-12-01T00:00:00",
    "2026-01-01T00:00:00",
    "2026-01-01T06:00:00",
    "2026-01-01T20:00:00",
    "2026-01-02T00:00:00",
    "2026-01-03T02:00:00",
    "2026-01-03T12:00:00",
    "2026-01-04T00:00:00",
    "2026-01-04T10:00:00",
    "2026-01-04T14:00:00",
    "2026-01-04T19:00:00",
    "2026-01-04T23:00:00",
];

/// WS01's Application events in [`attention_run`] (EventId 1000), in time
/// order.
const ATTENTION_APPLICATION: [&str; 12] = [
    "2025-10-01T00:00:00",
    "2026-01-01T06:00:00",
    "2026-01-01T12:00:00",
    "2026-01-01T18:00:00",
    "2026-01-02T00:00:00",
    "2026-01-03T02:00:00",
    "2026-01-03T06:00:00",
    "2026-01-03T10:00:00",
    "2026-01-03T14:00:00",
    "2026-01-03T18:00:00",
    "2026-01-03T21:00:00",
    "2026-01-04T00:00:00",
];

/// The run the Needs-attention checks are pinned on. Run id
/// `20260120000000-nnnn`, with a `run_manifest.json`. Every time below is
/// UTC, written `…T…:…:….0000000Z` in the files.
///
/// **WS01 `evtxtriage_events`**, 48 events, typed `EventRecordId`
/// (UBIGINT), `TimeCreated` (TIMESTAMP, UTC) and `EventId` (BIGINT), every
/// value converting. `Provider` names each event's provider and `UserName`
/// is `ACME\svc_backup` on each 4624 and empty otherwise, for the notebook's
/// starter queries that read them; no check reads either. Each channel has
/// its own `SourceFile` under
/// `C:\Windows\System32\winevt\Logs\`, its `EventRecordId`s rising with time:
///
/// - `Security` (`Security.evtx`), 12 events, EventId 4624 except one 1102:
///   record 1 `2026-01-01T00:00`, 2 `01-01T12:00`, 3 `01-02T00:00`,
///   4 `01-03T02:00`, 8 `01-03T02:33:20` (the 1102, "Audit log cleared"),
///   9 `01-03T06:00`, 10 `01-04T12:00`, 11 `01-04T15:00`, 12 `01-04T18:00`,
///   13 `01-04T21:00`, 14 `01-04T22:30`, 15 `2026-01-05T00:00`. Span exactly
///   4 days; records 5–7 are missing (3, after record 4).
/// - `System` (`System.evtx`), 12 events, EventId 7036, records 1–12:
///   `2025-12-01T00:00`, `2026-01-01T00:00`, `01-01T18:00`, `01-02T00:00`,
///   `01-03T02:00`, `01-03T18:00`, `01-04T06:00`, `01-04T12:00`,
///   `01-04T16:00`, `01-04T20:00`, `01-04T23:00`, `2026-01-05T00:00`.
///   Span 35 days.
/// - [`SYSMON_CHANNEL`] (`Microsoft-Windows-Sysmon%4Operational.evtx`), 12
///   events, EventId 1, records 1–12: `2025-12-01T00:00`,
///   `2026-01-01T00:00`, `01-01T06:00`, `01-01T20:00`, `01-02T00:00`,
///   `01-03T02:00`, `01-03T12:00`, `01-04T00:00`, `01-04T10:00`,
///   `01-04T14:00`, `01-04T19:00`, `2026-01-04T23:00`. Span 34 days 23 h.
/// - `Application` (`Application.evtx`), 12 events, EventId 1000, records
///   1–12: `2025-10-01T00:00`, `2026-01-01T06:00`, `01-01T12:00`,
///   `01-01T18:00`, `01-02T00:00`, `01-03T02:00`, `01-03T06:00`,
///   `01-03T10:00`, `01-03T14:00`, `01-03T18:00`, `01-03T21:00`,
///   `2026-01-04T00:00`. Span exactly 95 days, the longest on WS01.
///
/// What that gives each check, on WS01:
///
/// - `log_cleared`: the one 1102 at `2026-01-03T02:33:20Z`. No System event
///   is a 104 or 1100.
/// - `channel_window`: Security only (4 days, under 25 % of Application's
///   95). System (35 days) and Sysmon (34 days 23 h) are over 23.75 days.
/// - `blackout_gap`, aligned: `2026-01-02T00:00Z`..`2026-01-03T02:00Z`
///   (26 h), an event at both ends in each of Security, System and Sysmon
///   and no event of any channel strictly inside it.
/// - `blackout_gap`, single-channel: Security's
///   `2026-01-03T06:00Z`..`2026-01-04T12:00Z` (30 h), with System events at
///   `01-03T18:00` and `01-04T06:00` (and Sysmon's at `01-03T12:00`,
///   `01-04T00:00` and `01-04T10:00`) inside it.
/// - No other gap of 24 h or more in the three, save one that is neither:
///   System and Sysmon share `2025-12-01T00:00Z`..`2026-01-01T00:00Z`
///   (31 days), at the same two instants in both, so no event of either is
///   inside the other's. Security, whose first event is
///   `2026-01-01T00:00Z`, has no gap there, so it is not aligned; no event
///   of the three is strictly inside it, so it is not single-channel.
/// - Application, which the gap checks do not read, has two gaps of 24 h or
///   more: `2025-10-01T00:00Z`..`2026-01-01T06:00Z` and the aligned
///   `2026-01-02T00:00Z`..`2026-01-03T02:00Z`.
/// - `record_gap`: one, records 4 → 8 of WS01's `Security.evtx`, 3 missing,
///   between `2026-01-03T02:00Z` and `2026-01-03T02:33:20Z`.
///
/// **SRV01 `evtxtriage_events`**, 10 Security events (EventId 4624) on
/// `Security.evtx`, records 1–10, hourly from `2026-01-04T00:00Z` to
/// `2026-01-04T09:00Z`: no Sysmon, no System, no gap, no finding. Its
/// `SourceFile` is WS01's path too, as on real hosts, so record gaps are
/// per host and file: by file alone, SRV01's 1–10 would fill WS01's gap.
///
/// **WS01 `mftriage_mft`**, header [`MFT_REAL_HEADER`], typed `EntryNumber`
/// (UBIGINT) and `Created0x10` (TIMESTAMP, UTC), 4 entries: 41 `rclone.exe`
/// created `2026-01-05T02:16:50Z`, and 42, 43, 44 whose `Created0x10` text
/// does not convert (`not-a-time`, `2026-02-30T00:00:00.0000000Z`,
/// `05/01/2026 02:16`). Those 3 are the run's only conversion failures.
///
/// **`run_manifest.json`**: WS01's tools `EvtxTriage` (48 records),
/// `MFTriage` (4), `PETriage` (`error: "exit 5"`, 0 records, 0 parsed, 0
/// failed, reason sample `PETriage exited with status 5`) and
/// `SrumETriage` (0 records, 0 failed, no error); SRV01's `EvtxTriage`
/// (10). Every other tool has `failed: 0`: one `tool_failed` (PETriage) and
/// one `tool_empty` (SrumETriage).
///
/// **Inventory notes**: one warning, `EvtxTriage / events: 1 file was
/// skipped: no header`, and one dropped override, `mftriage_mft` /
/// `mft` column `ObjectIdBirthVolume` declared `TIMESTAMP`.
pub fn attention_run(dir: &Path) -> PathBuf {
    let run_id = "20260120000000-nnnn";
    let root = dir.join(format!("run-{run_id}"));
    let ws = "Processed-WS01-20260120000000";
    let srv = "Processed-SRV01-20260120000000";
    let logs = r"C:\Windows\System32\winevt\Logs";
    let event = |id: u32, time: &str, event_id: u32, channel: &str, host: &str, file: &str| {
        let (provider, description) = match event_id {
            1102 => ("Microsoft-Windows-Eventlog", "Audit log cleared"),
            4624 => ("Microsoft-Windows-Security-Auditing", "Successful logon"),
            7036 => ("Service Control Manager", "Service state changed"),
            1 => ("Microsoft-Windows-Sysmon", "Process creation"),
            _ => ("Application Error", "Application event"),
        };
        let user = if event_id == 4624 {
            r"ACME\svc_backup"
        } else {
            ""
        };
        format!(
            r"{id},{time}.0000000Z,{event_id},{provider},{channel},{host},{description},{user},{logs}\{file}"
        )
    };
    let mut ws01: Vec<String> = ATTENTION_SECURITY
        .iter()
        .map(|&(id, time, event_id)| event(id, time, event_id, "Security", "WS01", "Security.evtx"))
        .collect();
    let channels: [(&[&str; 12], u32, &str, &str); 3] = [
        (&ATTENTION_SYSTEM, 7036, "System", "System.evtx"),
        (
            &ATTENTION_SYSMON,
            1,
            SYSMON_CHANNEL,
            "Microsoft-Windows-Sysmon%4Operational.evtx",
        ),
        (
            &ATTENTION_APPLICATION,
            1000,
            "Application",
            "Application.evtx",
        ),
    ];
    for (times, event_id, channel, file) in channels {
        ws01.extend(
            times
                .iter()
                .zip(1..)
                .map(|(time, id)| event(id, time, event_id, channel, "WS01", file)),
        );
    }
    let srv01: Vec<String> = (0..10u32)
        .map(|hour| {
            event(
                hour + 1,
                &format!("2026-01-04T{hour:02}:00:00"),
                4624,
                "Security",
                "SRV01",
                "Security.evtx",
            )
        })
        .collect();
    let mft_entry = |entry: &str, name: &str, created: &str| {
        csv_line(
            MFT_REAL_HEADER,
            &[
                ("EntryNumber", entry),
                ("SequenceNumber", "3"),
                ("InUse", "true"),
                ("ParentPath", r".\Users\svc_backup\stage"),
                ("FileName", name),
                ("Created0x10", created),
                ("SourceFile", r"C:\$MFT"),
            ],
        )
    };
    let mft = [
        mft_entry("41", "rclone.exe", "2026-01-05T02:16:50.0000000Z"),
        mft_entry("42", "svch0st.exe", "not-a-time"),
        mft_entry("43", "notes.txt", "2026-02-30T00:00:00.0000000Z"),
        mft_entry("44", "stage", "05/01/2026 02:16"),
    ];
    let evtx_ws = format!("{ws}/EventLogs/evtx.csv");
    let evtx_srv = format!("{srv}/EventLogs/evtx.csv");
    let mft_ws = format!("{ws}/FileSystem/mft.csv");
    let evtx_typed: &[(&str, SqlType, Option<TimeSemantics>)] = &[
        ("EventRecordId", SqlType::UBigInt, None),
        ("TimeCreated", SqlType::Timestamp, Some(TimeSemantics::Utc)),
        ("EventId", SqlType::BigInt, None),
    ];
    write_run_with_notes(
        &root,
        run_id,
        vec![
            DatasetSpec {
                tool: "EvtxTriage",
                dataset_id: "events",
                view: "evtxtriage_events",
                source: "internal",
                evidence_path_column: Some("SourceFile"),
                typed: evtx_typed,
                files: vec![
                    FileSpec {
                        host: "WS01",
                        path: &evtx_ws,
                        header: ATTENTION_EVTX_HEADER,
                        rows: &refs(&ws01),
                    },
                    FileSpec {
                        host: "SRV01",
                        path: &evtx_srv,
                        header: ATTENTION_EVTX_HEADER,
                        rows: &refs(&srv01),
                    },
                ],
            },
            DatasetSpec {
                tool: "MFTriage",
                dataset_id: "mft",
                view: "mftriage_mft",
                source: "internal",
                evidence_path_column: Some("SourceFile"),
                typed: &[
                    ("EntryNumber", SqlType::UBigInt, None),
                    ("Created0x10", SqlType::Timestamp, Some(TimeSemantics::Utc)),
                ],
                files: vec![FileSpec {
                    host: "WS01",
                    path: &mft_ws,
                    header: MFT_REAL_HEADER,
                    rows: &refs(&mft),
                }],
            },
        ],
        vec!["EvtxTriage / events: 1 file was skipped: no header".to_string()],
        vec![DroppedOverride {
            view: "mftriage_mft".to_string(),
            dataset_id: "mft".to_string(),
            column: "ObjectIdBirthVolume".to_string(),
            declared_type: "TIMESTAMP".to_string(),
        }],
    );
    let absolute = |relative: &str| -> String {
        let native: PathBuf = relative.split('/').collect();
        std::path::absolute(root.join(native))
            .expect("an absolute path")
            .display()
            .to_string()
    };
    let tool = |name: &str, paths: Vec<String>, records: u64, error: Option<&str>| {
        let mut entry = serde_json::json!({
            "tool": name,
            "key": name.to_lowercase(),
            "time_filter": null,
            "time_filtered_datasets": [],
            "files_matched": u64::from(records > 0),
            "discovered_candidates": u64::from(records > 0),
            "supported": u64::from(records > 0),
            "unsupported": 0,
            "corrupt": 0,
            "unreadable": 0,
            "files_outside_range": 0,
            "parsed": u64::from(records > 0),
            "failed": 0,
            "deduplicated": 0,
            "records": records,
            "output_paths": paths,
            "reason_samples": error.map_or_else(Vec::new, |_| {
                vec![format!("{name} exited with status 5")]
            }),
        });
        if let Some(error) = error {
            entry["error"] = serde_json::json!(error);
        }
        entry
    };
    let host = |name: &str, tools: Vec<serde_json::Value>| {
        serde_json::json!({
            "host": name,
            "output_id": format!("Processed-{name}-{}", &run_id[..14]),
            "os": "Windows 11",
            "collection": format!("Collection-{name}"),
            "inaccessible_entries": 0,
            "tools": tools,
            "external_tools": [],
        })
    };
    write_manifest_hosts(
        &root,
        run_id,
        vec![
            host(
                "WS01",
                vec![
                    tool("EvtxTriage", vec![absolute(&evtx_ws)], 48, None),
                    tool("MFTriage", vec![absolute(&mft_ws)], 4, None),
                    tool("PETriage", Vec::new(), 0, Some("exit 5")),
                    tool("SrumETriage", Vec::new(), 0, None),
                ],
            ),
            host(
                "SRV01",
                vec![tool("EvtxTriage", vec![absolute(&evtx_srv)], 10, None)],
            ),
        ],
    );
    root
}

/// A later run of one host of [`attention_run`], `WS01` or `SRV01`, holding
/// one row of every relation that host has there (WS01: `evtxtriage_events`
/// and `mftriage_mft`; SRV01: `evtxtriage_events`), typed as
/// `attention_run` types them, so loading it after `attention_run`
/// supersedes that host entirely and leaves the other active. Run id
/// `20260125000000-rrrr` for WS01, `20260126000000-ssss` for SRV01; no
/// inventory notes.
///
/// Its `run_manifest.json` gives `host` the tool `PETriage`, with `error:
/// "exit 7"` and 0 records. The WS01 run's manifest also lists SRV01, for
/// which this run has no dataset at all, with one tool, `SrumETriage`, 0
/// records, no error and `failed: 1`: a host a run produced nothing for,
/// and a tool that is both failed and empty under Q3. The SRV01 run's
/// manifest gives SRV01 `SrumETriage` too, which ran cleanly (5 records, no
/// error, none failed), so it replaces the WS01 run's failed SRV01 entry.
/// Neither run lists WS01's `SrumETriage`.
pub fn attention_rerun(dir: &Path, host: &str) -> PathBuf {
    let run_id = match host {
        "WS01" => "20260125000000-rrrr",
        "SRV01" => "20260126000000-ssss",
        other => panic!("attention_rerun covers WS01 and SRV01, not {other}"),
    };
    let root = dir.join(format!("run-{run_id}"));
    let out = format!("Processed-{host}-{}", &run_id[..14]);
    let event = vec![format!(
        r"1,2026-01-25T00:00:00.0000000Z,4624,Microsoft-Windows-Security-Auditing,Security,{host},Successful logon,,C:\Windows\System32\winevt\Logs\Security.evtx"
    )];
    let mft = vec![csv_line(
        MFT_REAL_HEADER,
        &[
            ("EntryNumber", "41"),
            ("FileName", "rclone.exe"),
            ("Created0x10", "2026-01-25T00:00:00.0000000Z"),
            ("SourceFile", r"C:\$MFT"),
        ],
    )];
    let evtx_path = format!("{out}/EventLogs/evtx.csv");
    let mft_path = format!("{out}/FileSystem/mft.csv");
    let (event_rows, mft_rows) = (refs(&event), refs(&mft));
    let mut specs = vec![DatasetSpec {
        tool: "EvtxTriage",
        dataset_id: "events",
        view: "evtxtriage_events",
        source: "internal",
        evidence_path_column: Some("SourceFile"),
        typed: &[
            ("EventRecordId", SqlType::UBigInt, None),
            ("TimeCreated", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("EventId", SqlType::BigInt, None),
        ],
        files: vec![FileSpec {
            host,
            path: &evtx_path,
            header: ATTENTION_EVTX_HEADER,
            rows: &event_rows,
        }],
    }];
    if host == "WS01" {
        specs.push(DatasetSpec {
            tool: "MFTriage",
            dataset_id: "mft",
            view: "mftriage_mft",
            source: "internal",
            evidence_path_column: Some("SourceFile"),
            typed: &[
                ("EntryNumber", SqlType::UBigInt, None),
                ("Created0x10", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ],
            files: vec![FileSpec {
                host,
                path: &mft_path,
                header: MFT_REAL_HEADER,
                rows: &mft_rows,
            }],
        });
    }
    write_run(&root, run_id, specs);
    let tool = |name: &str, error: Option<&str>, failed: u64, records: u64| {
        let mut entry = serde_json::json!({
            "tool": name, "key": name.to_lowercase(), "time_filter": null,
            "time_filtered_datasets": [],
            "files_matched": 1, "discovered_candidates": 1, "supported": 1,
            "unsupported": 0, "corrupt": 0, "unreadable": 0,
            "files_outside_range": 0, "parsed": 0,
            "failed": failed, "deduplicated": 0, "records": records,
            "output_paths": [], "reason_samples": [],
        });
        if let Some(error) = error {
            entry["error"] = serde_json::json!(error);
        }
        entry
    };
    let host_entry = |name: &str, tools: Vec<serde_json::Value>| {
        serde_json::json!({
            "host": name,
            "output_id": format!("Processed-{name}-{}", &run_id[..14]),
            "os": "Windows 11",
            "collection": format!("Collection-{name}"),
            "inaccessible_entries": 0,
            "tools": tools,
            "external_tools": [],
        })
    };
    let mut tools = vec![tool("PETriage", Some("exit 7"), 0, 0)];
    if host == "SRV01" {
        tools.push(tool("SrumETriage", None, 0, 5));
    }
    let mut hosts = vec![host_entry(host, tools)];
    if host == "WS01" {
        hosts.push(host_entry("SRV01", vec![tool("SrumETriage", None, 1, 0)]));
    }
    write_manifest_hosts(&root, run_id, hosts);
    root
}

/// The header IISTriage writes for `access`: `AccessRecord`'s fields, cut to
/// the ones the tests read.
const IIS_ACCESS_HEADER: &str = "Timestamp,SiteName,Method,UriStem,ClientIp,Status,LineNumber";

/// The header IISTriage writes for `detections`: `DetectionRecord`'s fields
/// in order (`iis-triage/src/detect.rs`), cut to the ones the tests read.
const IIS_DETECTIONS_HEADER: &str =
    "Timestamp,RuleId,RuleTitle,Level,RuleSource,Decoded,Dataset,ClientIp,Method,Uri,Status,LineNumber";

/// The header IISTriage writes for `detections_summary`: `SummaryRecord`'s
/// fields in order (`iis-triage/src/detect.rs`).
const IIS_SUMMARY_HEADER: &str = "RuleId,RuleTitle,Level,RuleSource,RuleAuthor,Hits,FirstSeen,LastSeen,DistinctClientIps,TopClientIps";

/// One rule's hits on a host of an [`iis_run`].
#[derive(Debug, Clone, Copy)]
pub struct IisHit<'a> {
    pub rule_id: &'a str,
    pub title: &'a str,
    /// As the suite writes it: `critical`, `high`, `medium`, `low` or
    /// `informational`.
    pub level: &'a str,
    /// Its detection rows, one a second from 2026-01-05T10:00:00Z; under 60.
    pub hits: u32,
}

/// What the rules did on a host of an [`iis_run`].
#[derive(Debug, Clone, Copy)]
pub enum IisRules<'a> {
    /// `--no-detect`: no detection file, no `detections` in the manifest.
    Off,
    /// They were on, and the host had no IIS log to read: no file of any
    /// dataset, and the manifest entry the suite writes all the same, with
    /// nothing parsed and no hit.
    NoLogs,
    /// They ran and matched nothing: no detection file, as the suite writes
    /// none, and a manifest that says so.
    NoHits,
    /// As `NoHits`, with both detection files written as a header alone.
    EmptyFiles,
    Hits(&'a [IisHit<'a>]),
}

/// One host of an [`iis_run`].
#[derive(Debug, Clone, Copy)]
pub struct IisHost<'a> {
    pub host: &'a str,
    /// Its `access` rows, under 60; `None` for a `--detections-only` run,
    /// which writes no access file and says so in the manifest.
    pub access: Option<u32>,
    pub rules: IisRules<'a>,
}

/// One CSV file an [`iis_run`] writes.
struct IisFile<'a> {
    host: &'a str,
    path: String,
    rows: Vec<String>,
}

/// `files` as a dataset's, `rows` being theirs, borrowed.
fn iis_files<'a>(
    files: &'a [IisFile<'a>],
    rows: &'a [Vec<&'a str>],
    header: &'a str,
) -> Vec<FileSpec<'a>> {
    files
        .iter()
        .zip(rows)
        .map(|(file, rows)| FileSpec {
            host: file.host,
            path: &file.path,
            header,
            rows,
        })
        .collect()
}

/// A run of IISTriage alone over `hosts`: `iistriage_access`,
/// `iistriage_detections` and `iistriage_detections_summary`, each only when
/// a host has a file of it, typed as IISTriage types them, with the
/// `run_manifest.json` the orchestrator writes. `records` counts the access
/// and detection rows, as the tool's own count does.
pub fn iis_run(dir: &Path, run_id: &str, hosts: &[IisHost<'_>]) -> PathBuf {
    let root = dir.join(format!("run-{run_id}"));
    let time = |second: u32| format!("2026-01-05T10:00:{second:02}.0000000Z");
    let mut access = Vec::new();
    let mut detections = Vec::new();
    let mut summary = Vec::new();
    let mut entries = Vec::new();
    for h in hosts {
        let base = format!(
            "Processed-{}-{}/WebServer/{run_id}_IISTriage_results",
            h.host,
            &run_id[..14]
        );
        let hits = match h.rules {
            IisRules::Hits(hits) => hits,
            _ => &[],
        };
        let requests: Vec<String> = (0..h.access.unwrap_or(0))
            .map(|n| {
                let at = time(n);
                format!("{at},W3SVC1,GET,/index.htm,192.0.2.10,200,{}", n + 1)
            })
            .collect();
        let matched: Vec<String> = hits
            .iter()
            .flat_map(|r| {
                (0..r.hits).map(move |n| {
                    format!(
                        "{},{},{},{},builtin:suite,False,access,192.0.2.10,GET,/x,200,{}",
                        time(n),
                        r.rule_id,
                        r.title,
                        r.level,
                        n + 1
                    )
                })
            })
            .collect();
        let rules: Vec<String> = hits
            .iter()
            .map(|r| {
                format!(
                    "{},{},{},builtin:suite,,{},{},{},1,192.0.2.10 ({})",
                    r.rule_id,
                    r.title,
                    r.level,
                    r.hits,
                    time(0),
                    time(r.hits.saturating_sub(1)),
                    r.hits
                )
            })
            .collect();
        let logs = u32::from(!matches!(h.rules, IisRules::NoLogs));
        let mut tool = serde_json::json!({
            "tool": "IISTriage", "key": "iis", "time_filter": null,
            "time_filtered_datasets": [],
            "files_matched": logs, "discovered_candidates": logs, "supported": logs,
            "unsupported": 0, "corrupt": 0, "unreadable": 0,
            "files_outside_range": 0, "parsed": logs, "failed": 0,
            "deduplicated": 0, "records": requests.len() + matched.len(),
            "output_paths": [], "reason_samples": [],
        });
        if !matches!(h.rules, IisRules::Off) {
            let by_rule: BTreeMap<&str, u32> = hits.iter().map(|r| (r.rule_id, r.hits)).collect();
            tool["detections"] = serde_json::json!({
                "rules_loaded": [{
                    "id": "rule-loaded", "title": "A loaded rule", "level": "high",
                    "source": "builtin:suite",
                }],
                "rules_skipped": [],
                "replaced": [],
                "min_level": "informational",
                "detections_only": h.access.is_none(),
                "hits": by_rule,
            });
        }
        entries.push(serde_json::json!({
            "host": h.host,
            "output_id": format!("Processed-{}-{}", h.host, &run_id[..14]),
            "os": "Windows Server 2022",
            "collection": format!("Collection-{}", h.host),
            "inaccessible_entries": 0,
            "tools": [tool],
            "external_tools": [],
        }));
        if h.access.is_some() && logs > 0 {
            access.push(IisFile {
                host: h.host,
                path: format!("{base}.csv"),
                rows: requests,
            });
        }
        if matches!(h.rules, IisRules::EmptyFiles | IisRules::Hits(_)) {
            detections.push(IisFile {
                host: h.host,
                path: format!("{base}_Detections.csv"),
                rows: matched,
            });
            summary.push(IisFile {
                host: h.host,
                path: format!("{base}_Detections_Summary.csv"),
                rows: rules,
            });
        }
    }
    const UTC: Option<TimeSemantics> = Some(TimeSemantics::Utc);
    let [access_rows, detection_rows, summary_rows] = [&access, &detections, &summary]
        .map(|files| files.iter().map(|f| refs(&f.rows)).collect::<Vec<_>>());
    let mut specs = vec![
        DatasetSpec {
            tool: "IISTriage",
            dataset_id: "access",
            view: "iistriage_access",
            source: "internal",
            evidence_path_column: None,
            typed: &[
                ("Timestamp", SqlType::Timestamp, UTC),
                ("Status", SqlType::BigInt, None),
                ("LineNumber", SqlType::BigInt, None),
            ],
            files: iis_files(&access, &access_rows, IIS_ACCESS_HEADER),
        },
        DatasetSpec {
            tool: "IISTriage",
            dataset_id: "detections",
            view: "iistriage_detections",
            source: "internal",
            evidence_path_column: None,
            typed: &[
                ("Timestamp", SqlType::Timestamp, UTC),
                ("Decoded", SqlType::Boolean, None),
                ("Status", SqlType::BigInt, None),
                ("LineNumber", SqlType::BigInt, None),
            ],
            files: iis_files(&detections, &detection_rows, IIS_DETECTIONS_HEADER),
        },
        DatasetSpec {
            tool: "IISTriage",
            dataset_id: "detections_summary",
            view: "iistriage_detections_summary",
            source: "internal",
            evidence_path_column: None,
            typed: &[
                ("Hits", SqlType::BigInt, None),
                ("FirstSeen", SqlType::Timestamp, UTC),
                ("LastSeen", SqlType::Timestamp, UTC),
                ("DistinctClientIps", SqlType::BigInt, None),
            ],
            files: iis_files(&summary, &summary_rows, IIS_SUMMARY_HEADER),
        },
    ];
    specs.retain(|s| !s.files.is_empty());
    write_run(&root, run_id, specs);
    write_manifest_hosts(&root, run_id, entries);
    root
}

/// Make `host`'s IISTriage entry in `run` (an [`iis_run`]) one that failed.
pub fn fail_iis_run(run: &Path, host: &str) {
    let path = run.join("run_manifest.json");
    let text = std::fs::read_to_string(&path).expect("read the manifest");
    let mut doc: serde_json::Value = serde_json::from_str(&text).expect("a JSON manifest");
    let entry = doc["hosts"]
        .as_array_mut()
        .expect("hosts")
        .iter_mut()
        .find(|h| h["host"] == host)
        .expect("the host is in the run");
    for tool in entry["tools"].as_array_mut().expect("tools") {
        tool["error"] = "exit 5".into();
    }
    std::fs::write(&path, doc.to_string()).expect("write the manifest");
}

/// Hayabusa's `ext_hayabusa_csv_timeline` on WS01 and SRV01 (header
/// `Timestamp,Computer,Channel,EventID,Level,RuleTitle,Details`, untyped
/// but for the app's `Timestamp`, every one in the Z form), with a row for
/// each of Takajo's stacks: `Details` packs `Key: value` fields separated by
/// ` ¦ `. Run id `20260121000000-pppp`, no manifest. 17 rows, all on
/// 2026-01-05:
///
/// - Processes (Sysmon 1, Security 4688; `Proc:`): WS01
///   `C:\Users\svc_backup\svch0st.exe` ×2, `C:\Users\svc_backup\stage\rclone.exe`
///   ×1, `C:\Windows\System32\cmd.exe` ×1 (the 4688); SRV01
///   `C:\Windows\PSEXESVC.exe` ×1.
/// - Services installed (System 7045; `Svc:`, `Path:`): `PSEXESVC`,
///   `%SystemRoot%\PSEXESVC.exe`, once on each host.
/// - Successful logons (Security 4624; `Type:`, `TgtUser:`, `SrcComp:`,
///   `SrcIP:`): WS01 `svc_backup` type 10 from `203.0.113.7`, `SYSTEM`
///   type 0, and `WS01$` type 3, the last two dropped by Takajo's default
///   filter; SRV01 `svc_backup` type 3 from `WS01` / `198.51.100.20` ×2.
///   Filtered: 2 rows (WS01 1, SRV01 1 with count 2); unfiltered: 4.
/// - Failed logons (Security 4625): WS01 `Administrator` type 10 from
///   `203.0.113.7`; SRV01 `Administrator` type 3 from `198.51.100.20`.
/// - Scheduled tasks (Security 4698; `Name:`): WS01 `\Updater`.
/// - DNS queries (Sysmon 22; `Query:`): WS01 `files.example.com`.
/// - Run keys (Sysmon 13; `TgtObj:`): WS01 `HKU\…\CurrentVersion\Run\Updater`.
pub fn hayabusa_stacks_run(dir: &Path) -> PathBuf {
    const WS01: &[&str] = &[
        r"2026-01-05T02:13:58.204000Z,WS01,Sec,4625,med,Logon Failure (Wrong Password),Type: 10 ¦ TgtUser: Administrator ¦ SrcComp: - ¦ SrcIP: 203.0.113.7",
        r"2026-01-05T02:14:07.911000Z,WS01,Sec,4624,info,Logon (RDP),Type: 10 ¦ TgtUser: svc_backup ¦ SrcComp: - ¦ SrcIP: 203.0.113.7",
        r"2026-01-05T02:14:30.000000Z,WS01,Sec,4624,info,Logon (System),Type: 0 ¦ TgtUser: SYSTEM ¦ SrcComp: - ¦ SrcIP: -",
        r"2026-01-05T02:14:31.000000Z,WS01,Sec,4624,info,Logon (Network),Type: 3 ¦ TgtUser: WS01$ ¦ SrcComp: - ¦ SrcIP: -",
        r"2026-01-05T02:15:44.380000Z,WS01,Sysmon,1,high,Proc Exec,Proc: C:\Users\svc_backup\svch0st.exe ¦ User: ACME\svc_backup",
        r"2026-01-05T02:17:02.645000Z,WS01,Sysmon,1,crit,Rclone Execution,Proc: C:\Users\svc_backup\stage\rclone.exe ¦ User: ACME\svc_backup",
        r"2026-01-05T02:18:00.000000Z,WS01,Sysmon,1,high,Proc Exec,Proc: C:\Users\svc_backup\svch0st.exe ¦ User: ACME\svc_backup",
        r"2026-01-05T02:19:00.000000Z,WS01,Sec,4688,info,Proc Exec,Proc: C:\Windows\System32\cmd.exe ¦ User: ACME\svc_backup",
        r"2026-01-05T02:20:00.000000Z,WS01,Sys,7045,high,Service Installed,Svc: PSEXESVC ¦ Path: %SystemRoot%\PSEXESVC.exe ¦ Acct: LocalSystem",
        r"2026-01-05T02:21:00.000000Z,WS01,Sec,4698,med,Sched Task Created,Name: \Updater ¦ Content: rclone.exe ¦ User: svc_backup",
        r"2026-01-05T02:22:00.000000Z,WS01,Sysmon,22,info,DNS Query,Query: files.example.com ¦ Result: 198.51.100.9 ¦ Proc: C:\Users\svc_backup\stage\rclone.exe",
        r"2026-01-05T02:23:00.000000Z,WS01,Sysmon,13,med,Reg Run Key Set,EventType: SetValue ¦ TgtObj: HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Software\Microsoft\Windows\CurrentVersion\Run\Updater ¦ Details: C:\Users\svc_backup\svch0st.exe ¦ Proc: C:\Windows\regedit.exe",
    ];
    const SRV01: &[&str] = &[
        r"2026-01-05T02:22:03.118000Z,SRV01,Sec,4624,info,Logon (Network),Type: 3 ¦ TgtUser: svc_backup ¦ SrcComp: WS01 ¦ SrcIP: 198.51.100.20",
        r"2026-01-05T02:22:04.551000Z,SRV01,Sec,4624,info,Logon (Network),Type: 3 ¦ TgtUser: svc_backup ¦ SrcComp: WS01 ¦ SrcIP: 198.51.100.20",
        r"2026-01-05T02:24:00.000000Z,SRV01,Sysmon,1,high,Proc Exec,Proc: C:\Windows\PSEXESVC.exe ¦ User: SYSTEM",
        r"2026-01-05T02:24:30.000000Z,SRV01,Sys,7045,high,Service Installed,Svc: PSEXESVC ¦ Path: %SystemRoot%\PSEXESVC.exe ¦ Acct: LocalSystem",
        r"2026-01-05T02:25:00.000000Z,SRV01,Sec,4625,med,Logon Failure (Wrong Password),Type: 3 ¦ TgtUser: Administrator ¦ SrcComp: WS01 ¦ SrcIP: 198.51.100.20",
    ];
    let run_id = "20260121000000-pppp";
    write_run(
        &dir.join(format!("run-{run_id}")),
        run_id,
        vec![DatasetSpec {
            tool: "Hayabusa",
            dataset_id: "csv_timeline",
            view: "ext_hayabusa_csv_timeline",
            source: "external",
            evidence_path_column: None,
            typed: &[],
            files: vec![
                FileSpec {
                    host: "WS01",
                    path: "Processed-WS01-20260121000000/Hayabusa/timeline.csv",
                    header: HAYABUSA_HEADER,
                    rows: WS01,
                },
                FileSpec {
                    host: "SRV01",
                    path: "Processed-SRV01-20260121000000/Hayabusa/timeline.csv",
                    header: HAYABUSA_HEADER,
                    rows: SRV01,
                },
            ],
        }],
    )
}

/// `fw_export.xlsx`, a firewall export as a workbook, written with
/// `rust_xlsxwriter`. Its first sheet, `log`, has the header row
/// `Time,Action,Src` and three rows, each `Time` a date cell (number format
/// `yyyy-mm-dd hh:mm:ss`):
///
/// 1. `2026-01-05 02:14:00`, `allow`, `203.0.113.7`;
/// 2. `2026-01-04 23:41:00`, the formula `=LOWER("DENY")` with its cached
///    value `deny`, `203.0.113.7`;
/// 3. `2026-01-05 02:20:00`, the boolean `TRUE`, `198.51.100.9`.
///
/// Its second sheet, `other`, holds `Note` over `not the first sheet`.
/// Returns the file's path.
pub fn xlsx_file(dir: &Path) -> PathBuf {
    use rust_xlsxwriter::{ExcelDateTime, Format, Formula, Workbook};
    let path = dir.join("fw_export.xlsx");
    let mut book = Workbook::new();
    let date = Format::new().set_num_format("yyyy-mm-dd hh:mm:ss");
    let at = |day: u8, hour: u16, minute: u8| {
        ExcelDateTime::from_ymd(2026, 1, day)
            .and_then(|d| d.and_hms(hour, minute, 0))
            .expect("a valid date")
    };
    let log = book.add_worksheet();
    log.set_name("log").expect("name the first sheet");
    for (col, title) in ["Time", "Action", "Src"].into_iter().enumerate() {
        let col = u16::try_from(col).expect("three columns");
        log.write_string(0, col, title)
            .expect("write a header cell");
    }
    log.write_datetime_with_format(1, 0, at(5, 2, 14), &date)
        .expect("write a date");
    log.write_string(1, 1, "allow").expect("write a cell");
    log.write_string(1, 2, "203.0.113.7").expect("write a cell");
    log.write_datetime_with_format(2, 0, at(4, 23, 41), &date)
        .expect("write a date");
    log.write_formula(2, 1, Formula::new("=LOWER(\"DENY\")").set_result("deny"))
        .expect("write a formula");
    log.write_string(2, 2, "203.0.113.7").expect("write a cell");
    log.write_datetime_with_format(3, 0, at(5, 2, 20), &date)
        .expect("write a date");
    log.write_boolean(3, 1, true).expect("write a boolean");
    log.write_string(3, 2, "198.51.100.9")
        .expect("write a cell");
    let other = book.add_worksheet();
    other.set_name("other").expect("name the second sheet");
    other.write_string(0, 0, "Note").expect("write a cell");
    other
        .write_string(1, 0, "not the first sheet")
        .expect("write a cell");
    book.save(&path).expect("write fw_export.xlsx");
    path
}

/// A new, empty case at `<dir>/t.case.duckdb`, named `T`, created by
/// `analyst:tester`.
pub fn new_case(dir: &Path) -> Case {
    Case::create(
        &dir.join("t.case.duckdb"),
        "T",
        &Actor::Analyst("tester".into()),
    )
    .expect("create the fixture case")
}

/// The reason the agent gives for its entry in [`agent_case`].
pub const AGENT_ENTRY_REASON: &str = "4624 type 10 from 203.0.113.7";
/// The reason the agent gives for its IOC in [`agent_case`].
pub const AGENT_IOC_REASON: &str = "the source address of the type 10 logon";
/// The reason the agent gives for its mark batch in [`agent_case`].
pub const AGENT_BATCH_REASON: &str = "svc_backup started svch0st.exe and connected out";
/// The reason the agent gives for its `entry_edit` proposal in
/// [`agent_case`].
pub const AGENT_EDIT_REASON: &str = "the logon came from 203.0.113.7, not from inside";
/// The reason the agent gives for its `link_add` proposal in [`agent_case`].
pub const AGENT_LINK_REASON: &str = "E-1's logon came from this address";
/// E-1's title in [`agent_case`], as the analyst wrote it.
pub const ANALYST_ENTRY_TITLE: &str = "RDP logon on WS01";
/// The title the agent proposes for E-1 in [`agent_case`].
pub const PROPOSED_ENTRY_TITLE: &str = "RDP logon on WS01 from 203.0.113.7";

/// The analyst's case before any agent works on it, at
/// `<dir>/t.case.duckdb` (`new_case`), the two-host run (`two_hosts`, under
/// `<dir>/run`) loaded by `analyst:tester`, then, as `analyst:tester`,
/// entry `E-1`, titled [`ANALYST_ENTRY_TITLE`], at
/// `2026-01-05T02:14:07.911Z`, reviewed; and host record `H-1` `WS01`
/// (reviewed from the start, as an analyst's record is), so that an agent's
/// evidence links the analyst's host rather than making one of its own for
/// review. The review queue is empty. [`agent_case`] starts from it.
pub fn analyst_case(dir: &Path) -> Case {
    let analyst = Actor::Analyst("tester".into());
    let root = two_hosts(&dir.join("run"));
    let mut case = new_case(dir);
    load_run(&mut case, &root, &analyst).expect("load the two-host run");

    let e1 = oxl_engine::new_entry(
        &mut case,
        &oxl_engine::EntryEdit {
            title: Some(ANALYST_ENTRY_TITLE.to_string()),
            time: Some(Some("2026-01-05T02:14:07.911Z".to_string())),
            ..oxl_engine::EntryEdit::default()
        },
        &analyst,
        None,
    )
    .expect("E-1")
    .id;
    assert_eq!(e1, 1, "the analyst's entry is E-1");
    oxl_engine::set_entry_status(&mut case, e1, oxl_engine::EntryStatus::Reviewed, &analyst)
        .expect("review E-1");
    oxl_engine::upsert_host(
        &mut case,
        &oxl_engine::HostSpec {
            id: None,
            name: "WS01".to_string(),
            role: String::new(),
            note: String::new(),
        },
        &analyst,
        None,
    )
    .and_then(oxl_engine::Outcome::applied)
    .expect("the analyst's host WS01");
    case
}

/// A case with the agent's review items in it: [`analyst_case`], then in
/// this order:
///
/// 1. as `analyst:tester`, entry `E-1`, titled [`ANALYST_ENTRY_TITLE`], at
///    `2026-01-05T02:14:07.911Z`, reviewed; and host record `H-1` `WS01`
///    (both [`analyst_case`]'s);
/// 2. as `agent:claude`, entry `E-2`, promoted from WS01's 4624 row (its one
///    evidence row, dated by it, linking `H-1`), with the reason
///    [`AGENT_ENTRY_REASON`];
/// 3. as `agent:claude`, IOC `I-1` `203.0.113.7` (ip), with
///    [`AGENT_IOC_REASON`];
/// 4. as `agent:claude`, mark batch `1`: WS01's three Sysmon rows marked
///    Suspicious in one call, with [`AGENT_BATCH_REASON`];
/// 5. as `agent:claude`, proposal `1`, an `entry_edit` of E-1's title to
///    [`PROPOSED_ENTRY_TITLE`], with [`AGENT_EDIT_REASON`];
/// 6. as `agent:claude`, proposal `2`, a `link_add` of `I-1` to E-1, with
///    [`AGENT_LINK_REASON`].
///
/// The review queue holds five items, oldest first: 1 entry (`E-2`), 1
/// record (`I-1`), 1 batch and 2 proposals, all open. Every count the
/// review tests pin comes from this list; changing it changes them.
pub fn agent_case(dir: &Path) -> Case {
    let agent = Actor::Agent("claude".into());
    let mut case = analyst_case(dir);
    let e1 = 1;

    let logon = case
        .scalar_i64(
            "SELECT _ox_row FROM evtxtriage_events WHERE _triage_host = 'WS01' \
             AND \"EventId\" = 4624",
        )
        .expect("WS01's 4624 row");
    let promoted = oxl_engine::promote_rows(&mut case, &[logon], &agent, Some(AGENT_ENTRY_REASON))
        .expect("promote the 4624 row");
    assert_eq!(promoted[0].entry_id, Some(2), "the agent's entry is E-2");

    let ioc = oxl_engine::upsert_ioc(
        &mut case,
        &oxl_engine::IocSpec {
            id: None,
            ioc_type: oxl_engine::IocType::Ip,
            value: "203.0.113.7".to_string(),
            tool: None,
            attack_ids: Vec::new(),
            note: String::new(),
        },
        &agent,
        Some(AGENT_IOC_REASON),
    )
    .and_then(oxl_engine::Outcome::applied)
    .expect("the agent's IOC")
    .id;

    let sysmon: Vec<i64> = (0..3)
        .map(|k| {
            case.scalar_i64(&format!(
                "SELECT _ox_row FROM evtxtriage_events WHERE _triage_host = 'WS01' \
                 AND \"Channel\" = 'Sysmon' ORDER BY _ox_row LIMIT 1 OFFSET {k}"
            ))
            .expect("a WS01 Sysmon row")
        })
        .collect();
    let marked =
        oxl_engine::mark_set_with_reason(&mut case, &sysmon, Some(AGENT_BATCH_REASON), &agent)
            .expect("the agent's mark batch");
    assert!(marked.iter().all(|o| o.done), "{marked:?}");

    let proposed = |outcome: oxl_engine::Result<oxl_engine::Outcome<_>>| match outcome {
        Ok(oxl_engine::Outcome::Proposed(_)) => {}
        _ => panic!("the agent's change to E-1 is a proposal"),
    };
    proposed(
        oxl_engine::edit_entry(
            &mut case,
            e1,
            &oxl_engine::EntryEdit {
                title: Some(PROPOSED_ENTRY_TITLE.to_string()),
                ..oxl_engine::EntryEdit::default()
            },
            &agent,
            Some(AGENT_EDIT_REASON),
        )
        .map(|o| o.map(|_| ())),
    );
    proposed(oxl_engine::link(
        &mut case,
        e1,
        oxl_engine::RecordKind::Ioc,
        ioc,
        &agent,
        Some(AGENT_LINK_REASON),
    ));
    case
}

/// Write every dataset's CSVs under `root` and the inventory describing
/// them at `root/duckdb/datasets.json`, with file paths relative to `root`.
fn write_run(root: &Path, run_id: &str, specs: Vec<DatasetSpec<'_>>) -> PathBuf {
    write_run_with_notes(root, run_id, specs, Vec::new(), Vec::new())
}

/// [`write_run`], with the inventory's `warnings` and `dropped_overrides`.
fn write_run_with_notes(
    root: &Path,
    run_id: &str,
    specs: Vec<DatasetSpec<'_>>,
    warnings: Vec<String>,
    dropped_overrides: Vec<DroppedOverride>,
) -> PathBuf {
    let datasets: Vec<Dataset> = specs
        .into_iter()
        .map(|spec| write_dataset(root, spec))
        .collect();
    // As the suite's own `build_inventory` ends.
    let status = if datasets.is_empty() {
        Status::NoCsvOutput
    } else {
        Status::Ok
    };
    let inventory = Inventory {
        schema_version: SCHEMA_VERSION,
        generation: format!("{run_id}-g1"),
        run_id: run_id.to_string(),
        generated_utc: format!(
            "{}-{}-{}T00:00:00.0000000Z",
            &run_id[..4],
            &run_id[4..6],
            &run_id[6..8]
        ),
        out_root: root.to_path_buf(),
        status,
        reader_options: ReaderOptions::default(),
        datasets,
        inventory_only: Vec::new(),
        dropped_overrides,
        warnings,
    };
    let duckdb_dir = root.join("duckdb");
    std::fs::create_dir_all(&duckdb_dir).expect("create duckdb/");
    let json = serde_json::to_string_pretty(&inventory).expect("serialize the inventory");
    std::fs::write(duckdb_dir.join("datasets.json"), json).expect("write datasets.json");
    root.to_path_buf()
}

fn write_dataset(root: &Path, spec: DatasetSpec<'_>) -> Dataset {
    let mut columns: Vec<String> = Vec::new();
    let mut files = Vec::new();
    for file in &spec.files {
        let header: Vec<String> = file.header.split(',').map(str::to_string).collect();
        for name in &header {
            if !columns.contains(name) {
                columns.push(name.clone());
            }
        }
        let mut text = String::new();
        for line in std::iter::once(&file.header).chain(file.rows) {
            text.push_str(line);
            text.push('\n');
        }
        let relative = PathBuf::from(file.path);
        let absolute = root.join(&relative);
        std::fs::create_dir_all(absolute.parent().expect("a file path has a parent"))
            .expect("create a dataset directory");
        std::fs::write(&absolute, text).expect("write a dataset CSV");
        files.push(DatasetFile {
            path: relative,
            host: file.host.to_string(),
            identity: None,
            role: FileRole::Primary,
            included_in_view: true,
            derived_into: None,
            header: Some(header),
            warnings: Vec::new(),
            run_id: None,
        });
    }
    let effective_types: BTreeMap<String, EffectiveType> = spec
        .typed
        .iter()
        .map(|&(column, sql_type, semantics)| {
            (
                column.to_string(),
                EffectiveType::new(sql_type, format!("{column}__text"), semantics),
            )
        })
        .collect();
    Dataset {
        view: spec.view.to_string(),
        raw_view: format!("raw_{}", spec.view),
        tool: spec.tool.to_string(),
        dataset_id: spec.dataset_id.to_string(),
        source: spec.source.to_string(),
        reader: Default::default(),
        metadata_columns: MetadataColumns {
            run_id: "_triage_run_id".into(),
            host: "_triage_host".into(),
            identity: "_triage_identity".into(),
            output_file: "_triage_output_file".into(),
        },
        evidence_path_column: spec.evidence_path_column.map(str::to_string),
        columns,
        effective_types,
        files,
    }
}
