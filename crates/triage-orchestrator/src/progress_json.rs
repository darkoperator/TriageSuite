//! `run --progress-json <path>`: one JSON object per line, flushed per line,
//! for a front end (OxideLens) to tail while a run is in progress.
//!
//! Additive only. Every line carries `"v"` (the protocol revision,
//! `crate::protocol::PROTOCOL`), `"event"` and `"at"` (UTC, the suite's ISO
//! 8601 rendering), then the event's own fields. The stream is append-only; a
//! consumer ignores events and fields it does not know, and a stream without
//! `run_finished` means the process died. The event list is documented in
//! `docs/tools/TriageSuite.md`.
//!
//! The stream is a side channel and never decides the run: after the file is
//! opened, a failed write is dropped rather than reported, so a full disk
//! under the stream cannot fail a run whose evidence and manifest are fine.

use crate::capture::{CaptureType, HostCapture};
use crate::execute::{ExitTally, ToolRunResult};
use crate::manifest::ArchiveStatus;
use serde::Serialize;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use triage_core::error::RunExit;

/// How one tool's run on one host ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Ok,
    Failed,
    /// An external tool whose prerequisite (an earlier tool's output) was
    /// missing, so it was never started.
    Skipped,
    /// An external tool whose binary did not resolve.
    NotFound,
    /// Stopped, or never started, because the run was cancelled.
    Cancelled,
}

impl ToolStatus {
    /// An in-process tool's status: `failed` exactly when the tool adds to
    /// the run's failure count (`ExitTally::absorb`) -- a run-level
    /// error, or any artifact that failed -- so the failed tools of an exit-5
    /// run are the ones reported `failed` here. A tool that found nothing to
    /// parse is `ok` with zero rows, as the exit code treats it. A tool the
    /// run's cancellation kept from starting is `cancelled`.
    pub fn of_result(result: &ToolRunResult) -> Self {
        if result.cancelled {
            ToolStatus::Cancelled
        } else if result.error.is_some() || result.failed > 0 {
            ToolStatus::Failed
        } else {
            ToolStatus::Ok
        }
    }
}

/// How one host's run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Ok,
    Partial,
    Failed,
    Cancelled,
}

impl HostStatus {
    /// The host's in-process results judged the way the run's exit code is
    /// (`execute::aggregate_exit`), restricted to this host: `ok` for exit 0,
    /// `partial` for 5, `failed` for 6, and `failed` for an output failure
    /// (exit 4, `output_failed` in `main.rs`), which no front end may import.
    /// External tools do not enter into it, as they do not enter into the
    /// exit code. A host that was running when the run was cancelled is
    /// `cancelled` instead, whatever its results (`main.rs`).
    pub fn of_results(results: &[ToolRunResult], output_failed: bool) -> Self {
        let mut tally = ExitTally {
            terminal: output_failed.then_some(RunExit::OutputFailure),
            ..ExitTally::default()
        };
        for r in results {
            tally.absorb(r);
        }
        match tally.exit() {
            RunExit::Success => HostStatus::Ok,
            RunExit::Partial => HostStatus::Partial,
            _ => HostStatus::Failed,
        }
    }
}

/// One line of the stream, without the `v`/`event`/`at` header `emit` adds.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Event {
    RunStarted {
        inputs: Vec<String>,
        out: String,
        layout: String,
    },
    ExtractStarted {
        archive: String,
    },
    ExtractFinished {
        archive: String,
        status: ArchiveStatus,
    },
    HostStarted {
        host: String,
        output_id: String,
        capture_type: CaptureType,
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
        rows: Option<u64>,
        duration_ms: u64,
        message: Option<String>,
    },
    HostFinished {
        host: String,
        output_id: String,
        status: HostStatus,
        run_dir: String,
    },
    RunFinished {
        exit_code: i32,
        manifest: Option<String>,
    },
}

impl Event {
    /// The `"event"` value.
    pub fn name(&self) -> &'static str {
        match self {
            Event::RunStarted { .. } => "run_started",
            Event::ExtractStarted { .. } => "extract_started",
            Event::ExtractFinished { .. } => "extract_finished",
            Event::HostStarted { .. } => "host_started",
            Event::ToolStarted { .. } => "tool_started",
            Event::ToolFinished { .. } => "tool_finished",
            Event::HostFinished { .. } => "host_finished",
            Event::RunFinished { .. } => "run_finished",
        }
    }

    /// `tool_finished` for an in-process tool: `tool` is its `--only` key,
    /// `rows` its record count, and `message` the run-level error or, for
    /// artifact failures, the count the console summary prints, or for an `ok`
    /// tool how many of its artifacts were damaged, or for a tool that never
    /// started, `cancel::NOT_STARTED`.
    pub fn in_process_tool_finished(
        host: &HostCapture,
        result: &ToolRunResult,
        took: Duration,
    ) -> Self {
        let message = match (&result.error, result.failed) {
            _ if result.cancelled => Some(crate::cancel::NOT_STARTED.to_string()),
            (Some(error), _) => Some(error.clone()),
            (None, 0) if result.damaged.is_empty() => None,
            (None, 0) => Some(crate::progress_ui::damaged_text(result.damaged.len())),
            (None, failed) => Some(format!("{failed} artifact(s) failed")),
        };
        Event::ToolFinished {
            host: host.host.clone(),
            output_id: host.output_id.clone(),
            tool: result.key.clone(),
            status: ToolStatus::of_result(result),
            rows: Some(result.records),
            duration_ms: millis(took),
            message,
        }
    }
}

/// A duration in whole milliseconds, saturating rather than wrapping.
pub fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// A path as the stream spells it: as given, lossily decoded.
pub fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[derive(Serialize)]
struct Line<'a> {
    v: u32,
    event: &'static str,
    at: String,
    #[serde(flatten)]
    body: &'a Event,
}

/// The open stream. Cloning shares the one file; each `emit` writes and
/// flushes a whole line under the lock, so lines from worker threads never
/// interleave.
#[derive(Debug, Clone)]
pub struct ProgressJson {
    writer: Arc<Mutex<BufWriter<File>>>,
}

impl ProgressJson {
    /// Create the stream file. `create_new`: an existing file is an error,
    /// never truncated or appended to, so a stream always describes one run.
    pub fn create(path: &Path) -> io::Result<ProgressJson> {
        let file = File::options().write(true).create_new(true).open(path)?;
        Ok(ProgressJson {
            writer: Arc::new(Mutex::new(BufWriter::new(file))),
        })
    }

    /// Write one event as one line and flush it. Failures are dropped: see
    /// the module comment.
    pub fn emit(&self, event: Event) {
        let line = Line {
            v: crate::protocol::PROTOCOL,
            event: event.name(),
            at: triage_core::timestamp::now_utc_iso8601(),
            body: &event,
        };
        let Ok(mut text) = serde_json::to_string(&line) else {
            return;
        };
        text.push('\n');
        // A worker that panicked while holding the lock cannot have left a
        // half-written line behind (the write is one call), so a poisoned
        // lock is still safe to write through.
        let mut writer = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        let _ = writer
            .write_all(text.as_bytes())
            .and_then(|()| writer.flush());
    }
}

/// `emit` on an optional stream, for the call sites where `--progress-json`
/// may not have been given.
pub fn emit(progress: Option<&ProgressJson>, event: impl FnOnce() -> Event) {
    if let Some(progress) = progress {
        progress.emit(event());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn lines(path: &Path) -> Vec<serde_json::Value> {
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.ends_with('\n'), "{text:?}");
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn result(error: Option<&str>, parsed: u64, failed: u64) -> ToolRunResult {
        let mut r = ToolRunResult::fatal("evtx", "EvtxTriage", String::new());
        r.error = error.map(str::to_string);
        r.parsed = parsed;
        r.failed = failed;
        r.records = 7;
        r
    }

    #[test]
    fn events_are_one_json_object_per_line() {
        let td = TempDir::new().unwrap();
        let path = td.path().join("progress.jsonl");
        let progress = ProgressJson::create(&path).unwrap();
        progress.emit(Event::ToolStarted {
            host: "WS01".into(),
            output_id: "WS01".into(),
            tool: "evtx".into(),
        });
        progress.clone().emit(Event::RunFinished {
            exit_code: 0,
            manifest: None,
        });

        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2, "{text:?}");
        let got = lines(&path);
        assert_eq!(got[0]["v"], 1);
        assert_eq!(got[0]["event"], "tool_started");
        assert_eq!(got[0]["host"], "WS01");
        assert_eq!(got[0]["tool"], "evtx");
        assert_eq!(got[1]["event"], "run_finished");
        assert_eq!(got[1]["exit_code"], 0);
        assert!(got[1]["manifest"].is_null(), "null, not absent: {text}");
        for line in &got {
            let at = line["at"].as_str().unwrap();
            assert_eq!(at.len(), 28, "{at}");
            assert!(at.ends_with('Z'), "{at}");
        }
        // `v`, `event` and `at` lead every line.
        assert!(text.lines().all(|l| l.starts_with(r#"{"v":1,"event":""#)));
    }

    #[test]
    fn create_refuses_an_existing_file_and_leaves_it_alone() {
        let td = TempDir::new().unwrap();
        let path = td.path().join("progress.jsonl");
        std::fs::write(&path, "earlier\n").unwrap();
        let err = ProgressJson::create(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "earlier\n");
    }

    #[test]
    fn progress_json_is_shareable_across_threads() {
        fn shareable<T: Clone + Send + Sync>() {}
        shareable::<ProgressJson>();
    }

    #[test]
    fn concurrent_emits_never_interleave_lines() {
        let td = TempDir::new().unwrap();
        let path = td.path().join("progress.jsonl");
        let progress = ProgressJson::create(&path).unwrap();
        std::thread::scope(|scope| {
            for t in 0..8 {
                let progress = progress.clone();
                scope.spawn(move || {
                    for i in 0..50 {
                        progress.emit(Event::ToolStarted {
                            host: format!("WS{t:02}"),
                            output_id: format!("WS{t:02}"),
                            tool: format!("tool{i}"),
                        });
                    }
                });
            }
        });
        assert_eq!(lines(&path).len(), 400);
    }

    /// Every field the docs list, with the documented spellings.
    #[test]
    fn field_names_and_status_spellings_are_the_documented_ones() {
        let body = |e: Event| serde_json::to_value(&e).unwrap();
        assert_eq!(
            body(Event::RunStarted {
                inputs: vec!["C:/cases/WS01.zip".into()],
                out: "out".into(),
                layout: "velo".into(),
            }),
            serde_json::json!({"inputs":["C:/cases/WS01.zip"],"out":"out","layout":"velo"})
        );
        assert_eq!(
            body(Event::ExtractFinished {
                archive: "a.zip".into(),
                status: ArchiveStatus::ReExtracted,
            }),
            serde_json::json!({"archive":"a.zip","status":"re-extracted"})
        );
        assert_eq!(
            body(Event::HostStarted {
                host: "WS01".into(),
                output_id: "WS01_2".into(),
                capture_type: CaptureType::Velociraptor,
            }),
            serde_json::json!({"host":"WS01","output_id":"WS01_2","capture_type":"velociraptor"})
        );
        assert_eq!(
            body(Event::ToolFinished {
                host: "WS01".into(),
                output_id: "WS01_2".into(),
                tool: "hayabusa".into(),
                status: ToolStatus::NotFound,
                rows: None,
                duration_ms: 0,
                message: None,
            }),
            serde_json::json!({"host":"WS01","output_id":"WS01_2","tool":"hayabusa","status":"not_found",
                "rows":null,"duration_ms":0,"message":null})
        );
        assert_eq!(
            body(Event::HostFinished {
                host: "WS01".into(),
                output_id: "WS01_2".into(),
                status: HostStatus::Partial,
                run_dir: "out/WS01_2".into(),
            }),
            serde_json::json!({"host":"WS01","output_id":"WS01_2","status":"partial","run_dir":"out/WS01_2"})
        );
        let spell = |s: ToolStatus| serde_json::to_value(s).unwrap();
        assert_eq!(spell(ToolStatus::Ok), "ok");
        assert_eq!(spell(ToolStatus::Failed), "failed");
        assert_eq!(spell(ToolStatus::Skipped), "skipped");
        assert_eq!(spell(ToolStatus::Cancelled), "cancelled");
        assert_eq!(
            serde_json::to_value(HostStatus::Cancelled).unwrap(),
            "cancelled"
        );
    }

    #[test]
    fn a_tool_is_failed_exactly_when_it_counts_against_the_run() {
        assert_eq!(ToolStatus::of_result(&result(None, 3, 0)), ToolStatus::Ok);
        assert_eq!(ToolStatus::of_result(&result(None, 0, 0)), ToolStatus::Ok);
        assert_eq!(
            ToolStatus::of_result(&result(None, 3, 1)),
            ToolStatus::Failed
        );
        assert_eq!(
            ToolStatus::of_result(&result(Some("boom"), 0, 0)),
            ToolStatus::Failed
        );
    }

    #[test]
    fn in_process_tool_finished_carries_rows_and_the_failure() {
        let e = Event::in_process_tool_finished(
            &crate::capture::test_host(Path::new("root")),
            &result(None, 3, 1),
            Duration::from_millis(1500),
        );
        assert_eq!(e.name(), "tool_finished");
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({"host":"H","output_id":"H","tool":"evtx","status":"failed","rows":7,
                "duration_ms":1500,"message":"1 artifact(s) failed"})
        );
    }

    #[test]
    fn host_status_follows_the_exit_code_rules() {
        let ok = || result(None, 2, 0);
        assert_eq!(HostStatus::of_results(&[], false), HostStatus::Ok);
        assert_eq!(HostStatus::of_results(&[ok()], false), HostStatus::Ok);
        assert_eq!(
            HostStatus::of_results(&[ok(), result(None, 2, 1)], false),
            HostStatus::Partial
        );
        assert_eq!(
            HostStatus::of_results(&[result(Some("boom"), 0, 0)], false),
            HostStatus::Failed
        );
        assert_eq!(HostStatus::of_results(&[ok()], true), HostStatus::Failed);
    }

    #[test]
    fn millis_saturates() {
        assert_eq!(millis(Duration::from_millis(42)), 42);
        assert_eq!(millis(Duration::MAX), u64::MAX);
    }
}
