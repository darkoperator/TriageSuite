//! The suite's progress stream (`run --progress-json`, `docs/tools/TriageSuite.md`):
//! reading it as it grows (`LineReader`), decoding one line (`decode_line`)
//! and folding the events into what the Processing tab shows (`fold`).
//!
//! The stream is the suite's contract, read by a consumer that "ignores events
//! and fields it does not know": an unknown event, an unknown field or an
//! unknown status value never fails a line, and a line that is not one of the
//! known events (malformed, cut short, a number out of its type's range)
//! decodes to `None`. Every decoder here is total: no input panics.

use serde::{Deserialize, Serialize};
use std::io::Read;

/// The longest progress line kept. A line longer than this is dropped whole
/// (up to its newline), never split into pieces that might each parse.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// The most bytes one `poll` reads; the rest waits for the next poll.
const MAX_POLL_BYTES: usize = 16 * 1024 * 1024;
/// Hosts one run's progress keeps; events for further hosts are dropped.
pub const MAX_HOSTS: usize = 4096;
/// Tools one host's progress keeps.
pub const MAX_TOOLS: usize = 64;
/// Archives one run's progress keeps.
pub const MAX_ARCHIVES: usize = 4096;

/// A tool's state on one host.
///
/// The suite reports `ok`, `failed`, `skipped`, `not_found` or `cancelled`;
/// `running` is the app's, for a tool started and not yet finished, and
/// `unknown` stands for a status this build does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    /// Never read from the stream: a wire `"running"` is `unknown`.
    #[serde(skip_deserializing)]
    Running,
    Ok,
    Skipped,
    NotFound,
    Cancelled,
    Failed,
    #[serde(other)]
    Unknown,
}

impl ToolStatus {
    /// How bad a finished status is, for folding several invocations of one
    /// tool (Hayabusa runs up to three) into one: the worst wins. Best to
    /// worst: `ok`, `skipped`, `not_found`, `unknown`, `cancelled`, `failed`.
    /// `failed` is worst because the suite counts one failed invocation as
    /// the tool failing; `cancelled` says only that the run was stopped.
    /// `running` is never folded (`ToolProgress::in_flight` says it).
    pub fn severity(self) -> u8 {
        match self {
            ToolStatus::Running | ToolStatus::Ok => 0,
            ToolStatus::Skipped => 1,
            ToolStatus::NotFound => 2,
            ToolStatus::Unknown => 3,
            ToolStatus::Cancelled => 4,
            ToolStatus::Failed => 5,
        }
    }
}

/// A host's state. The suite reports `ok`, `partial`, `failed` or
/// `cancelled`; `running` is the app's, for a host started and not yet
/// finished, and `unknown` a status this build does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    /// Never read from the stream: a wire `"running"` is `unknown`.
    #[serde(skip_deserializing)]
    Running,
    Ok,
    Partial,
    Failed,
    Cancelled,
    #[serde(other)]
    Unknown,
}

/// One line of the progress stream: the events of the suite's contract, with
/// the fields the app uses. `v` and `at` are not kept (the window does no
/// time arithmetic, and a duration comes from `duration_ms`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProgressEvent {
    RunStarted {
        #[serde(default)]
        inputs: Vec<String>,
        #[serde(default)]
        out: Option<String>,
        #[serde(default)]
        layout: Option<String>,
    },
    ExtractStarted {
        archive: String,
    },
    ExtractFinished {
        archive: String,
        /// The manifest's `ArchiveStatus`, kebab-case (`extracted`, `reused`,
        /// `skipped`, ...): kept as text, so a new value is not a bad line.
        status: String,
    },
    HostStarted {
        host: String,
        output_id: String,
        #[serde(default)]
        capture_type: Option<String>,
    },
    ToolStarted {
        host: String,
        output_id: String,
        tool: String,
    },
    ToolFinished {
        host: String,
        output_id: String,
        tool: String,
        status: ToolStatus,
        #[serde(default)]
        rows: Option<u64>,
        #[serde(default)]
        duration_ms: u64,
        #[serde(default)]
        message: Option<String>,
    },
    HostFinished {
        host: String,
        output_id: String,
        status: HostStatus,
        #[serde(default)]
        run_dir: Option<String>,
    },
    RunFinished {
        exit_code: i32,
        #[serde(default)]
        manifest: Option<String>,
    },
}

/// One tool on one host, all its invocations folded together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct ToolProgress {
    /// The suite's `--only`/`--skip` key (`evtx`, `hayabusa`, ...).
    pub tool: String,
    /// `running` while any invocation is in flight, else the worst finished
    /// status (`ToolStatus::severity`).
    pub status: ToolStatus,
    /// Summed over the finished invocations.
    pub duration_ms: u64,
    /// Summed over the finished invocations that counted rows; `null` when
    /// none did (an external tool, or nothing finished yet).
    pub rows: Option<u64>,
    /// The message of the first finished invocation of the worst status
    /// (the first message at all while none worse came with one).
    pub message: Option<String>,
    /// Invocations started and not yet finished.
    #[serde(skip)]
    in_flight: u32,
    /// The worst status a finished invocation gave.
    #[serde(skip)]
    settled: Option<ToolStatus>,
}

/// One collected host. Keyed by `output_id`, unique per collection in a run;
/// `host` is for display, and repeats when one machine is collected twice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct HostProgress {
    pub output_id: String,
    pub host: String,
    pub capture_type: Option<String>,
    pub status: HostStatus,
    /// The host's output directory, once it has finished.
    pub run_dir: Option<String>,
    /// In the order each tool first appeared.
    pub tools: Vec<ToolProgress>,
}

/// One archive the run unpacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct ArchiveProgress {
    pub archive: String,
    /// `null` while it is being extracted; then the suite's status for it.
    pub status: Option<String>,
}

/// What a run's progress stream has said so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct RunProgress {
    /// The archives the run unpacked, in order.
    pub archives: Vec<ArchiveProgress>,
    /// The hosts, in the order they started.
    pub hosts: Vec<HostProgress>,
    /// From `run_finished`; `null` until it arrives (a stream that never
    /// gets one is a process that died).
    pub exit_code: Option<i32>,
    /// The run's manifest, from `run_finished`.
    pub manifest: Option<String>,
}

/// One progress line decoded: `None` for anything that is not one of the
/// events the app knows (an unknown event, malformed JSON, a value out of
/// its type's range, a line over `MAX_LINE_BYTES`).
pub fn decode_line(line: &str) -> Option<ProgressEvent> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    serde_json::from_str(line).ok()
}

/// Fold `event` into `progress`. Hosts are keyed by `output_id` and tools by
/// (`output_id`, `tool`), each in the order first seen; an event for a host
/// or tool not yet started starts it. `run_started` adds nothing the window
/// shows. Past `MAX_HOSTS`, `MAX_TOOLS` or `MAX_ARCHIVES`, an event for a
/// new one is dropped.
pub fn fold(progress: &mut RunProgress, event: ProgressEvent) {
    match event {
        ProgressEvent::RunStarted { .. } => {}
        ProgressEvent::ExtractStarted { archive } => {
            archive_mut(progress, archive);
        }
        ProgressEvent::ExtractFinished { archive, status } => {
            if let Some(a) = archive_mut(progress, archive) {
                a.status = Some(status);
            }
        }
        ProgressEvent::HostStarted {
            host,
            output_id,
            capture_type,
        } => {
            if let Some(h) = host_mut(progress, output_id, host) {
                h.capture_type = capture_type;
            }
        }
        ProgressEvent::ToolStarted {
            host,
            output_id,
            tool,
        } => {
            if let Some(t) = host_mut(progress, output_id, host).and_then(|h| tool_mut(h, tool)) {
                t.in_flight = t.in_flight.saturating_add(1);
                t.status = ToolStatus::Running;
            }
        }
        ProgressEvent::ToolFinished {
            host,
            output_id,
            tool,
            status,
            rows,
            duration_ms,
            message,
        } => {
            if let Some(t) = host_mut(progress, output_id, host).and_then(|h| tool_mut(h, tool)) {
                t.in_flight = t.in_flight.saturating_sub(1);
                // Whether this invocation is worse than every one before it:
                // only then does its message replace the one held, so a
                // killed run's "cancelled: … process killed" is not lost to a
                // later "not started" of the same or a lesser status.
                let worse = t
                    .settled
                    .is_none_or(|seen| status.severity() > seen.severity());
                let worst = match t.settled {
                    Some(seen) if seen.severity() >= status.severity() => seen,
                    _ => status,
                };
                t.settled = Some(worst);
                t.status = if t.in_flight > 0 {
                    ToolStatus::Running
                } else {
                    worst
                };
                t.duration_ms = t.duration_ms.saturating_add(duration_ms);
                t.rows = match (t.rows, rows) {
                    (Some(a), Some(b)) => Some(a.saturating_add(b)),
                    (a, b) => a.or(b),
                };
                if message.is_some() && (worse || t.message.is_none()) {
                    t.message = message;
                }
            }
        }
        ProgressEvent::HostFinished {
            host,
            output_id,
            status,
            run_dir,
        } => {
            if let Some(h) = host_mut(progress, output_id, host) {
                h.status = status;
                h.run_dir = run_dir;
            }
        }
        ProgressEvent::RunFinished {
            exit_code,
            manifest,
        } => {
            progress.exit_code = Some(exit_code);
            progress.manifest = manifest;
        }
    }
}

fn archive_mut(progress: &mut RunProgress, archive: String) -> Option<&mut ArchiveProgress> {
    let at = match progress.archives.iter().position(|a| a.archive == archive) {
        Some(at) => at,
        None if progress.archives.len() < MAX_ARCHIVES => {
            progress.archives.push(ArchiveProgress {
                archive,
                status: None,
            });
            progress.archives.len() - 1
        }
        None => return None,
    };
    progress.archives.get_mut(at)
}

fn host_mut(
    progress: &mut RunProgress,
    output_id: String,
    host: String,
) -> Option<&mut HostProgress> {
    let at = match progress.hosts.iter().position(|h| h.output_id == output_id) {
        Some(at) => at,
        None if progress.hosts.len() < MAX_HOSTS => {
            progress.hosts.push(HostProgress {
                output_id,
                host,
                capture_type: None,
                status: HostStatus::Running,
                run_dir: None,
                tools: Vec::new(),
            });
            progress.hosts.len() - 1
        }
        None => return None,
    };
    progress.hosts.get_mut(at)
}

fn tool_mut(host: &mut HostProgress, tool: String) -> Option<&mut ToolProgress> {
    let at = match host.tools.iter().position(|t| t.tool == tool) {
        Some(at) => at,
        None if host.tools.len() < MAX_TOOLS => {
            host.tools.push(ToolProgress {
                tool,
                status: ToolStatus::Running,
                duration_ms: 0,
                rows: None,
                message: None,
                in_flight: 0,
                settled: None,
            });
            host.tools.len() - 1
        }
        None => return None,
    };
    host.tools.get_mut(at)
}

/// Reads a growing file a whole line at a time: bytes after the last newline
/// wait in the reader until their newline arrives.
///
/// It assumes the file only ever grows: the suite creates the stream new and
/// only appends to it (`run --progress-json`), so a truncated or rewritten
/// file is not handled.
#[derive(Debug, Default)]
pub struct LineReader {
    /// The bytes of the line in progress.
    partial: Vec<u8>,
    /// The line in progress is over `MAX_LINE_BYTES`: drop it up to its
    /// newline.
    discarding: bool,
}

impl LineReader {
    pub fn new() -> LineReader {
        LineReader::default()
    }

    /// Read what `file` has from its current position to its end, and
    /// answer each complete line (newline and a trailing `\r` removed, bytes
    /// that are not UTF-8 replaced). A line not yet ended waits for the next
    /// poll; an over-long one is dropped.
    pub fn poll<R: Read>(&mut self, file: &mut R) -> Vec<String> {
        let mut lines = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut read = 0usize;
        while read < MAX_POLL_BYTES {
            let n = match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                // A read that fails now is tried again at the next poll.
                Err(_) => break,
            };
            read = read.saturating_add(n);
            self.push(&chunk[..n], &mut lines);
        }
        lines
    }

    /// Add `bytes` to the line in progress, answering each line they end.
    fn push(&mut self, bytes: &[u8], lines: &mut Vec<String>) {
        let mut rest = bytes;
        while let Some(at) = rest.iter().position(|b| *b == b'\n') {
            let (head, tail) = (&rest[..at], &rest[at + 1..]);
            if !self.discarding && self.partial.len() + head.len() <= MAX_LINE_BYTES {
                self.partial.extend_from_slice(head);
                let line = self.partial.strip_suffix(b"\r").unwrap_or(&self.partial);
                lines.push(String::from_utf8_lossy(line).into_owned());
            }
            self.partial.clear();
            self.discarding = false;
            rest = tail;
        }
        if self.discarding {
            return;
        }
        if self.partial.len() + rest.len() > MAX_LINE_BYTES {
            self.partial.clear();
            self.discarding = true;
        } else {
            self.partial.extend_from_slice(rest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use triage_testkit::boundary::{assert_total, EXTREME_I64};

    const FINISHED: &str = r#"{"v":1,"event":"tool_finished","at":"2026-12-14T09:30:09.0000000Z","host":"WS01","output_id":"WS01","tool":"evtx","status":"ok","rows":48211,"duration_ms":4980,"message":null}"#;

    fn ev(line: serde_json::Value) -> ProgressEvent {
        decode_line(&line.to_string()).unwrap_or_else(|| panic!("did not decode: {line}"))
    }

    fn started(output_id: &str, host: &str) -> ProgressEvent {
        ev(
            serde_json::json!({"v":1,"event":"host_started","at":"x","host":host,"output_id":output_id,"capture_type":"velociraptor"}),
        )
    }

    fn tool_started(output_id: &str, tool: &str) -> ProgressEvent {
        ev(
            serde_json::json!({"v":1,"event":"tool_started","at":"x","host":"WS01","output_id":output_id,"tool":tool}),
        )
    }

    fn tool_finished(
        output_id: &str,
        tool: &str,
        status: &str,
        rows: Option<u64>,
        ms: u64,
        message: Option<&str>,
    ) -> ProgressEvent {
        ev(
            serde_json::json!({"v":1,"event":"tool_finished","at":"x","host":"WS01","output_id":output_id,
            "tool":tool,"status":status,"rows":rows,"duration_ms":ms,"message":message}),
        )
    }

    #[test]
    fn the_contract_example_decodes() {
        assert_eq!(
            decode_line(FINISHED),
            Some(ProgressEvent::ToolFinished {
                host: "WS01".into(),
                output_id: "WS01".into(),
                tool: "evtx".into(),
                status: ToolStatus::Ok,
                rows: Some(48211),
                duration_ms: 4980,
                message: None,
            })
        );
        let done = r#"{"v":1,"event":"run_finished","at":"x","exit_code":5,"manifest":"out/run_manifest_1.json"}"#;
        assert_eq!(
            decode_line(done),
            Some(ProgressEvent::RunFinished {
                exit_code: 5,
                manifest: Some("out/run_manifest_1.json".into())
            })
        );
    }

    #[test]
    fn unknown_events_fields_and_statuses_are_ignored() {
        // An unknown event is no event.
        assert_eq!(decode_line(r#"{"v":1,"event":"tea_break","at":"x"}"#), None);
        // An unknown field is ignored; an unknown status value is `unknown`.
        let line = r#"{"v":1,"event":"tool_finished","at":"x","host":"WS01","output_id":"WS01","tool":"evtx","status":"exploded","rows":null,"duration_ms":1,"message":null,"colour":"red"}"#;
        match decode_line(line) {
            Some(ProgressEvent::ToolFinished { status, .. }) => {
                assert_eq!(status, ToolStatus::Unknown)
            }
            other => panic!("{other:?}"),
        }
        // `running` is the app's own state, never the suite's: on the wire it
        // is unknown, so a finished tool or host cannot read as running for
        // good.
        let tool = r#"{"event":"tool_finished","host":"WS01","output_id":"WS01","tool":"evtx","status":"running","duration_ms":1}"#;
        let host =
            r#"{"event":"host_finished","host":"WS01","output_id":"WS01","status":"running"}"#;
        let mut p = RunProgress::default();
        for line in [tool, host] {
            fold(&mut p, decode_line(line).unwrap());
        }
        assert_eq!(p.hosts[0].tools[0].status, ToolStatus::Unknown);
        assert_eq!(p.hosts[0].status, HostStatus::Unknown);
        // Malformed lines and lines missing what the fold keys on are `None`.
        for bad in [
            "",
            "not json",
            "[1,2]",
            r#"{"event":"tool_started","host":"WS01","tool":"evtx"}"#,
            r#"{"event":"run_finished","exit_code":"0"}"#,
            r#"{"event":"tool_finished","host":"WS01","output_id":"WS01","tool":"evtx","status":"ok","duration_ms":-1}"#,
        ] {
            assert_eq!(decode_line(bad), None, "{bad}");
        }
        // A line over the cap is refused before it is parsed.
        let long = format!(
            r#"{{"event":"extract_started","archive":"{}"}}"#,
            "a".repeat(MAX_LINE_BYTES)
        );
        assert_eq!(decode_line(&long), None);
    }

    #[test]
    fn decoder_is_total() {
        assert_total("progress exit_code", EXTREME_I64, |n| {
            decode_line(&format!(
                r#"{{"v":1,"event":"run_finished","at":"x","exit_code":{n}}}"#
            ))
        });
        assert_total("progress duration_ms", EXTREME_I64, |n| {
            decode_line(&format!(
                r#"{{"v":1,"event":"tool_finished","at":"x","host":"WS01","output_id":"WS01","tool":"evtx","status":"ok","rows":1,"duration_ms":{n},"message":null}}"#
            ))
        });
        assert_total("progress rows", EXTREME_I64, |n| {
            decode_line(&format!(
                r#"{{"v":1,"event":"tool_finished","at":"x","host":"WS01","output_id":"WS01","tool":"evtx","status":"ok","rows":{n},"duration_ms":1,"message":null}}"#
            ))
        });
        // Every byte prefix of a valid line: `Some` or `None`, never a panic;
        // only the whole line is `Some`.
        let offsets: Vec<usize> = (0..=FINISHED.len()).collect();
        assert_total("progress line prefix", &offsets, |n| {
            let prefix = String::from_utf8_lossy(&FINISHED.as_bytes()[..n]).into_owned();
            decode_line(&prefix)
        });
        assert!((0..FINISHED.len()).all(|n| decode_line(&FINISHED[..n]).is_none()));
        // Folding what decodes is total too.
        let mut progress = RunProgress::default();
        for n in EXTREME_I64 {
            for line in [
                format!(r#"{{"event":"run_finished","exit_code":{n}}}"#),
                format!(
                    r#"{{"event":"tool_finished","host":"WS01","output_id":"WS01","tool":"evtx","status":"ok","rows":{n},"duration_ms":{n}}}"#
                ),
            ] {
                if let Some(e) = decode_line(&line) {
                    fold(&mut progress, e);
                }
            }
        }
        assert_eq!(progress.hosts[0].tools[0].rows, Some(u64::MAX));
        assert_eq!(progress.hosts[0].tools[0].duration_ms, u64::MAX);
    }

    #[test]
    fn fold_builds_hosts_and_tools_in_order() {
        let mut p = RunProgress::default();
        let lines = [
            ev(
                serde_json::json!({"event":"run_started","inputs":["cases"],"out":"out","layout":"velo"}),
            ),
            ev(serde_json::json!({"event":"extract_started","archive":"cases/WS01.zip"})),
            ev(
                serde_json::json!({"event":"extract_finished","archive":"cases/WS01.zip","status":"extracted"}),
            ),
            started("WS01_20260724T045726", "WS01"),
            tool_started("WS01_20260724T045726", "evtx"),
            tool_started("WS01_20260724T045726", "registry"),
            tool_finished("WS01_20260724T045726", "registry", "ok", Some(7), 30, None),
            tool_finished(
                "WS01_20260724T045726",
                "evtx",
                "failed",
                Some(5),
                40,
                Some("bad chunk"),
            ),
            tool_finished(
                "WS01_20260724T045726",
                "hayabusa",
                "not_found",
                None,
                0,
                Some("binary not found: hayabusa"),
            ),
            ev(
                serde_json::json!({"event":"host_finished","host":"WS01","output_id":"WS01_20260724T045726","status":"partial","run_dir":"out/Processed-WS01"}),
            ),
            // The same machine collected again: a second host, by output_id.
            started("WS01_20260728T110213", "WS01"),
            tool_started("WS01_20260728T110213", "evtx"),
        ];
        for e in lines {
            fold(&mut p, e);
        }
        assert_eq!(
            p.archives,
            vec![ArchiveProgress {
                archive: "cases/WS01.zip".into(),
                status: Some("extracted".into())
            }]
        );
        let ids: Vec<&str> = p.hosts.iter().map(|h| h.output_id.as_str()).collect();
        assert_eq!(ids, ["WS01_20260724T045726", "WS01_20260728T110213"]);
        assert!(p.hosts.iter().all(|h| h.host == "WS01"));
        let first = &p.hosts[0];
        assert_eq!(first.status, HostStatus::Partial);
        assert_eq!(first.run_dir.as_deref(), Some("out/Processed-WS01"));
        assert_eq!(first.capture_type.as_deref(), Some("velociraptor"));
        let tools: Vec<(&str, ToolStatus, Option<u64>, u64)> = first
            .tools
            .iter()
            .map(|t| (t.tool.as_str(), t.status, t.rows, t.duration_ms))
            .collect();
        assert_eq!(
            tools,
            [
                ("evtx", ToolStatus::Failed, Some(5), 40),
                ("registry", ToolStatus::Ok, Some(7), 30),
                ("hayabusa", ToolStatus::NotFound, None, 0),
            ]
        );
        assert_eq!(first.tools[0].message.as_deref(), Some("bad chunk"));
        let second = &p.hosts[1];
        assert_eq!(second.status, HostStatus::Running);
        assert_eq!(second.tools.len(), 1);
        assert_eq!(second.tools[0].status, ToolStatus::Running);
        assert_eq!(p.exit_code, None);

        fold(
            &mut p,
            ev(serde_json::json!({"event":"run_finished","exit_code":5,"manifest":"out/m.json"})),
        );
        assert_eq!(p.exit_code, Some(5));
        assert_eq!(p.manifest.as_deref(), Some("out/m.json"));
    }

    #[test]
    fn hayabusa_pairs_fold_to_the_worst_status() {
        let id = "WS01";
        let mut p = RunProgress::default();
        fold(&mut p, started(id, "WS01"));
        fold(&mut p, tool_started(id, "hayabusa"));
        fold(
            &mut p,
            tool_finished(id, "hayabusa", "ok", None, 100, Some("csv")),
        );
        assert_eq!(p.hosts[0].tools[0].status, ToolStatus::Ok);
        // A second invocation in flight: running again.
        fold(&mut p, tool_started(id, "hayabusa"));
        assert_eq!(p.hosts[0].tools[0].status, ToolStatus::Running);
        fold(
            &mut p,
            tool_finished(id, "hayabusa", "failed", None, 20, Some("jsonl failed")),
        );
        fold(&mut p, tool_started(id, "hayabusa"));
        fold(&mut p, tool_finished(id, "hayabusa", "ok", None, 3, None));
        // A later message of a status no worse does not replace the telling one.
        fold(&mut p, tool_started(id, "hayabusa"));
        fold(
            &mut p,
            tool_finished(id, "hayabusa", "failed", None, 0, Some("not started")),
        );
        fold(&mut p, tool_started(id, "hayabusa"));
        fold(
            &mut p,
            tool_finished(id, "hayabusa", "ok", None, 0, Some("ok later")),
        );
        let t = &p.hosts[0].tools;
        assert_eq!(t.len(), 1, "one entry per (output_id, tool)");
        assert_eq!(t[0].status, ToolStatus::Failed, "the worst status stands");
        assert_eq!(t[0].duration_ms, 123, "durations are summed");
        assert_eq!(t[0].rows, None, "null rows stay null");
        assert_eq!(
            t[0].message.as_deref(),
            Some("jsonl failed"),
            "the message of the first invocation of the worst status"
        );

        // The severity order, best to worst; rows sum when either counts.
        let order = [
            ToolStatus::Ok,
            ToolStatus::Skipped,
            ToolStatus::NotFound,
            ToolStatus::Unknown,
            ToolStatus::Cancelled,
            ToolStatus::Failed,
        ];
        assert!(order.windows(2).all(|w| w[0].severity() < w[1].severity()));
        let mut p = RunProgress::default();
        fold(
            &mut p,
            tool_finished(id, "evtx", "cancelled", Some(2), 1, None),
        );
        fold(&mut p, tool_finished(id, "evtx", "skipped", None, 1, None));
        fold(&mut p, tool_finished(id, "evtx", "ok", Some(3), 1, None));
        let t = &p.hosts[0].tools[0];
        assert_eq!(
            (t.status, t.rows, t.duration_ms),
            (ToolStatus::Cancelled, Some(5), 3)
        );
    }

    #[test]
    fn the_fold_is_bounded() {
        let mut p = RunProgress::default();
        for n in 0..MAX_HOSTS + 5 {
            fold(&mut p, started(&format!("H{n}"), "WS01"));
        }
        assert_eq!(p.hosts.len(), MAX_HOSTS);
        for n in 0..MAX_TOOLS + 5 {
            fold(&mut p, tool_started("H0", &format!("t{n}")));
        }
        assert_eq!(p.hosts[0].tools.len(), MAX_TOOLS);
    }

    #[test]
    fn a_partial_last_line_waits_for_its_newline() {
        let d = oxl_fixtures::tempdir().unwrap();
        let path = d.path().join("progress.jsonl");
        let mut writer = std::fs::File::create(&path).unwrap();
        let mut file = std::fs::File::open(&path).unwrap();
        let mut reader = LineReader::new();
        let (head, tail) = FINISHED.split_at(60);

        writer.write_all(head.as_bytes()).unwrap();
        writer.flush().unwrap();
        assert!(
            reader.poll(&mut file).is_empty(),
            "half a line was answered"
        );
        assert!(reader.poll(&mut file).is_empty());

        writer.write_all(tail.as_bytes()).unwrap();
        writer.write_all(b"\r\n{\"event\":").unwrap();
        writer.flush().unwrap();
        assert_eq!(reader.poll(&mut file), vec![FINISHED.to_string()]);
        assert!(decode_line(FINISHED).is_some());

        writer
            .write_all(b"\"extract_started\",\"archive\":\"a\"}\n")
            .unwrap();
        writer.flush().unwrap();
        assert_eq!(
            reader.poll(&mut file),
            vec![r#"{"event":"extract_started","archive":"a"}"#.to_string()]
        );
    }

    #[test]
    fn an_over_long_line_is_dropped_whole() {
        let mut reader = LineReader::new();
        let mut long = vec![b'x'; MAX_LINE_BYTES + 10];
        long.extend_from_slice(b"\nok\n");
        // Fed in small pieces, as a slow writer would.
        let mut answered = Vec::new();
        for piece in long.chunks(4096) {
            answered.extend(reader.poll(&mut &piece[..]));
        }
        assert_eq!(answered, vec!["ok".to_string()]);
        // At exactly the cap the line is kept.
        let mut exact = vec![b'y'; MAX_LINE_BYTES];
        exact.push(b'\n');
        assert_eq!(reader.poll(&mut &exact[..]).len(), 1);
    }
}
