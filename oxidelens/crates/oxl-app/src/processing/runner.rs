//! Running TriageSuite on one capture (`run`, `docs/tools/TriageSuite.md`):
//! the child, its progress stream, its log and its cancel.
//!
//! A run is a separate process started with an argument vector, never
//! through a shell, as the first process of its own job object (Windows) or
//! process group (unix) (`suite::spawn_group`), with no console window on
//! Windows. It writes into the item folder the queue made for it (ruling
//! P5), `<parent>/<capture name>-<stamp>/`:
//! - `run.log`: the child's stdout and stderr, capped (P6, `RunLimits`);
//! - `progress.jsonl`: the suite's `--progress-json` stream, which the
//!   runner tails and folds (`events`) and hands to `on_progress`;
//! - `out/`: the suite's `--out`.
//!
//! Every item and every retry runs into its own fresh folder, so `--overwrite`
//! is never passed and `run.log` is created new.
//!
//! A cancel is graceful, then forced (P7): the child's stdin is closed (the
//! run is started with `--cancel-on-stdin-eof`, so the suite stops, writes its
//! manifest and exits 7), and a run still going after the grace is killed
//! with everything it started. Dropping a `RunHandle` that was not waited on
//! kills the run at once: on unix the runner kills the group itself, since
//! `command-group` does nothing on drop there; on Windows the runner kills
//! the job too, and the job is also kill-on-close, so it goes when its handle
//! closes however the runner ends.
//!
//! A cancel that lands as a scripted or real run is writing its own
//! `run_finished` can leave two in the stream; `fold` keeps the last, and the
//! outcome's `exit_code` is the process's own, not the stream's.

use super::events::{decode_line, fold, LineReader, RunProgress};
use super::suite::{spawn_group, Suite};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Stdio};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How much of a run's stdout and stderr `run.log` keeps (P6).
pub const LOG_CAP: u64 = 50 * 1024 * 1024;
/// How long a cancelled run gets to stop by itself before it is killed (P7).
pub const GRACE: Duration = Duration::from_secs(10);
/// How often a running run is looked at: its exit, its cancel deadline and
/// its progress stream.
const TICK: Duration = Duration::from_millis(50);
/// How long the log may lag the run's exit (a pipe something else still
/// holds open).
const PIPE_GRACE: Duration = Duration::from_secs(2);
/// The most reads of the progress stream after the run has exited.
const FINAL_POLLS: usize = 64;

/// What to run TriageSuite on, and how.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunSpec {
    /// The TriageSuite binary.
    pub binary: PathBuf,
    /// The capture: a collection, a `.zip`, or a folder of either.
    pub capture: PathBuf,
    /// The item folder (P5). It must exist; the queue makes it.
    pub item_dir: PathBuf,
    /// `--config`.
    pub config: Option<PathBuf>,
    /// `--profile`.
    pub profile: Option<String>,
    /// `--start`, ISO 8601 UTC.
    pub start_utc: Option<String>,
    /// `--end`, ISO 8601 UTC.
    pub end_utc: Option<String>,
    /// `--only`, tool keys.
    pub only: Vec<String>,
    /// `--skip`, tool keys.
    pub skip: Vec<String>,
    /// `--skip-hashes`.
    pub skip_hashes: bool,
    /// `--jobs`.
    pub jobs: Option<u32>,
    /// `--heavy-jobs`.
    pub heavy_jobs: Option<u32>,
    /// Variables added to the run's environment. Tests set the fake suite's
    /// script here rather than in the test process, which every test thread
    /// shares.
    pub env: Vec<(OsString, OsString)>,
}

/// The run's limits: the log cap (P6) and the cancel grace (P7). Tests
/// shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLimits {
    pub log_cap: u64,
    pub grace: Duration,
}

impl Default for RunLimits {
    fn default() -> RunLimits {
        RunLimits {
            log_cap: LOG_CAP,
            grace: GRACE,
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// The process's exit code; `None` when the runner killed it (a forced
    /// cancel or a dropped handle) or a signal ended it.
    pub exit_code: Option<i32>,
    /// A cancel was asked for (`RunHandle::cancel`), or the run exited 7,
    /// the suite's cancelled exit.
    pub cancelled: bool,
    /// Everything the progress stream said.
    pub progress: RunProgress,
}

/// The suite's exit code for a cancelled run.
pub const EXIT_CANCELLED: i32 = 7;

/// The arguments of `run` for `spec`: `run --out <item>/out --csv --layout
/// velo --no-progress --progress-json <item>/progress.jsonl
/// --cancel-on-stdin-eof`, then only the options `spec` sets, then `--` and
/// the capture, so a capture that starts with `-` is still the capture.
/// Each path is one element; a text value is joined to its flag
/// (`--profile=<name>`), so one that starts with `-` is not read as a flag.
/// The paths before `--` start with `-` only if `spec`'s do, which `spawn`
/// prevents by making them absolute. Never `--overwrite`.
pub fn argv(spec: &RunSpec) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["run".into(), "--out".into()];
    args.push(spec.item_dir.join("out").into());
    for flag in [
        "--csv",
        "--layout",
        "velo",
        "--no-progress",
        "--progress-json",
    ] {
        args.push(flag.into());
    }
    args.push(progress_path(&spec.item_dir).into());
    args.push("--cancel-on-stdin-eof".into());
    if let Some(config) = &spec.config {
        args.push("--config".into());
        args.push(config.into());
    }
    let joined = [
        ("--profile", spec.profile.clone()),
        ("--start", spec.start_utc.clone()),
        ("--end", spec.end_utc.clone()),
        (
            "--only",
            Some(spec.only.join(",")).filter(|v| !v.is_empty()),
        ),
        (
            "--skip",
            Some(spec.skip.join(",")).filter(|v| !v.is_empty()),
        ),
    ];
    for (flag, value) in joined {
        if let Some(value) = value {
            args.push(format!("{flag}={value}").into());
        }
    }
    if spec.skip_hashes {
        args.push("--skip-hashes".into());
    }
    for (flag, value) in [("--jobs", spec.jobs), ("--heavy-jobs", spec.heavy_jobs)] {
        if let Some(n) = value {
            args.push(flag.into());
            args.push(n.to_string().into());
        }
    }
    args.push("--".into());
    args.push(spec.capture.clone().into());
    args
}

fn progress_path(item_dir: &Path) -> PathBuf {
    item_dir.join("progress.jsonl")
}

/// A cap as the log's closing line gives it: `50 MiB`, `1 KiB`, or bytes.
pub fn cap_text(cap: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    match cap {
        n if n >= MIB && n % MIB == 0 => format!("{} MiB", n / MIB),
        n if n >= KIB && n % KIB == 0 => format!("{} KiB", n / KIB),
        n => format!("{n} bytes"),
    }
}

/// Start the run `spec` describes, with the default limits (P6, P7).
/// `on_progress` is called from the runner's own thread each time the
/// progress stream says something new, and once more when the run has ended.
pub fn spawn(
    spec: RunSpec,
    on_progress: impl Fn(&RunProgress) + Send + 'static,
) -> io::Result<RunHandle> {
    spawn_with_limits(spec, RunLimits::default(), on_progress)
}

/// `spawn` with `limits` in place of the defaults.
pub fn spawn_with_limits(
    mut spec: RunSpec,
    limits: RunLimits,
    on_progress: impl Fn(&RunProgress) + Send + 'static,
) -> io::Result<RunHandle> {
    // Absolute, so no path before `--` can start with `-`, and the run does
    // not depend on the app's working directory.
    spec.item_dir = std::path::absolute(&spec.item_dir)?;
    spec.capture = std::path::absolute(&spec.capture)?;
    if let Some(config) = &spec.config {
        spec.config = Some(std::path::absolute(config)?);
    }
    let log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(spec.item_dir.join("run.log"))?;
    let log = Arc::new(Mutex::new(CappedLog::new(log, limits.log_cap)));

    let suite = spec
        .env
        .iter()
        .fold(Suite::new(&spec.binary), |s, (k, v)| s.env(k, v));
    let mut cmd = suite.command(argv(&spec));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_group(&mut cmd)?;

    let stdin = child.inner().stdin.take();
    let control = Arc::new(Mutex::new(Control {
        stdin,
        kill_at: None,
        cancelled: false,
        finished: false,
    }));
    let (pumped, pumps_done) = mpsc::channel();
    let pipes: [Option<Box<dyn Read + Send>>; 2] = [
        child
            .inner()
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
        child
            .inner()
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    ];
    let mut pumps = 0;
    for pipe in pipes.into_iter().flatten() {
        let log = Arc::clone(&log);
        let pumped = pumped.clone();
        let started = std::thread::Builder::new()
            .name("oxl-run-log".into())
            .spawn(move || {
                pump(pipe, &log);
                let _ = pumped.send(());
            });
        if let Err(e) = started {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        pumps += 1;
    }
    drop(pumped);

    let monitor = Monitor {
        control: Arc::clone(&control),
        progress_path: progress_path(&spec.item_dir),
        pumps,
        pumps_done,
    };
    // The child moves into the thread only once it has started, so a failed
    // start still has it here to kill.
    let (handoff, take) = mpsc::channel();
    let started = std::thread::Builder::new()
        .name("oxl-run".into())
        .spawn(move || match take.recv() {
            Ok(child) => monitor.run(child, on_progress),
            Err(_) => RunOutcome {
                exit_code: None,
                cancelled: false,
                progress: RunProgress::default(),
            },
        });
    match started {
        Ok(thread) => {
            // The receiver lives until the thread has taken the child.
            let _ = handoff.send(child);
            Ok(RunHandle {
                control,
                grace: limits.grace,
                monitor: Some(thread),
            })
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
    }
}

/// What the handle and the runner's thread share.
struct Control {
    /// The child's stdin; `None` once closed.
    stdin: Option<ChildStdin>,
    /// When the runner kills the group, if it has not exited by then.
    kill_at: Option<Instant>,
    /// `cancel` was called before the run was seen to end.
    cancelled: bool,
    /// The runner has seen the run end: a cancel now changes nothing.
    finished: bool,
}

impl Control {
    /// A cancel (`RunCanceller::cancel`): close stdin and set the kill
    /// deadline `grace` from now, keeping an earlier one. Nothing once the
    /// run has been seen to end.
    fn cancel(&mut self, grace: Duration) {
        if self.finished {
            return;
        }
        self.cancelled = true;
        drop(self.stdin.take());
        let deadline = Instant::now() + grace;
        self.kill_at = Some(self.kill_at.map_or(deadline, |at| at.min(deadline)));
    }

    /// The run has ended: close stdin, refuse later cancels, and answer
    /// whether a cancel came first. Read under the same lock as `cancel`, so
    /// a cancel that lands after the exit was seen cannot make a run that
    /// ended by itself read as cancelled.
    fn finish(&mut self) -> bool {
        self.finished = true;
        drop(self.stdin.take());
        self.cancelled
    }
}

fn lock(control: &Mutex<Control>) -> std::sync::MutexGuard<'_, Control> {
    control.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running run. Dropping it without `wait` kills the run and everything
/// it started.
#[derive(Debug)]
pub struct RunHandle {
    control: Arc<Mutex<Control>>,
    grace: Duration,
    monitor: Option<JoinHandle<RunOutcome>>,
}

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control")
            .field("stdin_open", &self.stdin.is_some())
            .field("kill_at", &self.kill_at)
            .field("cancelled", &self.cancelled)
            .field("finished", &self.finished)
            .finish()
    }
}

impl RunHandle {
    /// Cancel the run: close its stdin, so the suite stops by itself and
    /// exits 7, and kill the group if it is still running after the grace
    /// (P7). It returns at once; `wait` answers when the run has ended. A
    /// second cancel changes nothing.
    pub fn cancel(&self) {
        lock(&self.control).cancel(self.grace);
    }

    /// A canceller for this run, for a thread other than the one that will
    /// `wait` on it (the queue's cancel command, the quit confirm).
    pub fn canceller(&self) -> RunCanceller {
        RunCanceller {
            control: Arc::clone(&self.control),
            grace: self.grace,
        }
    }

    /// Wait for the run to end, and say how it did.
    pub fn wait(mut self) -> RunOutcome {
        let Some(monitor) = self.monitor.take() else {
            // Only `wait` and `drop` take the thread, and both consume the
            // handle.
            return RunOutcome {
                exit_code: None,
                cancelled: lock(&self.control).cancelled,
                progress: RunProgress::default(),
            };
        };
        monitor.join().unwrap_or_else(|_| RunOutcome {
            // The runner's thread panicked; on Windows the job went with it.
            exit_code: None,
            cancelled: lock(&self.control).cancelled,
            progress: RunProgress::default(),
        })
    }
}

impl Drop for RunHandle {
    fn drop(&mut self) {
        if self.monitor.is_some() {
            let mut control = lock(&self.control);
            drop(control.stdin.take());
            control.kill_at = Some(Instant::now());
        }
    }
}

/// Cancels a run from any thread, while another blocks in `RunHandle::wait`.
/// Cloned freely; it keeps nothing of the run alive but its stdin's state.
#[derive(Debug, Clone)]
pub struct RunCanceller {
    control: Arc<Mutex<Control>>,
    grace: Duration,
}

impl RunCanceller {
    /// Exactly `RunHandle::cancel`: stdin closed, the group killed after the
    /// grace, an earlier deadline kept, and nothing once the run has ended.
    pub fn cancel(&self) {
        lock(&self.control).cancel(self.grace);
    }
}

/// The runner's thread: it owns the child.
struct Monitor {
    control: Arc<Mutex<Control>>,
    progress_path: PathBuf,
    pumps: usize,
    pumps_done: mpsc::Receiver<()>,
}

impl Monitor {
    fn run(
        self,
        mut child: command_group::GroupChild,
        on_progress: impl Fn(&RunProgress),
    ) -> RunOutcome {
        let mut tail = Tail {
            path: &self.progress_path,
            file: None,
            reader: LineReader::new(),
            progress: RunProgress::default(),
        };
        let mut killed = false;
        // `cancelled` is read the moment the end is seen (`Control::finish`).
        let (status, cancelled) = loop {
            match child.try_wait() {
                Ok(Some(status)) => break (Some(status), lock(&self.control).finish()),
                Ok(None) => {}
                Err(_) => {
                    // It cannot be looked at: stop it rather than lose it.
                    let cancelled = lock(&self.control).finish();
                    let _ = child.kill();
                    killed = true;
                    break (child.wait().ok(), cancelled);
                }
            }
            let kill_at = lock(&self.control).kill_at;
            if kill_at.is_some_and(|at| Instant::now() >= at) {
                let cancelled = lock(&self.control).finish();
                let _ = child.kill();
                killed = true;
                break (child.wait().ok(), cancelled);
            }
            if tail.poll() > 0 {
                on_progress(&tail.progress);
            }
            std::thread::sleep(TICK);
        };
        // On Windows this closes the job, which kills anything the run left
        // behind, and so frees the pipes it may hold.
        drop(child);
        let deadline = Instant::now() + PIPE_GRACE;
        for _ in 0..self.pumps {
            let left = deadline.saturating_duration_since(Instant::now());
            if self.pumps_done.recv_timeout(left).is_err() {
                break;
            }
        }
        for _ in 0..FINAL_POLLS {
            if tail.poll() == 0 {
                break;
            }
        }
        on_progress(&tail.progress);
        let exit_code = match (killed, status) {
            (false, Some(status)) => status.code(),
            _ => None,
        };
        RunOutcome {
            exit_code,
            cancelled: cancelled || exit_code == Some(EXIT_CANCELLED),
            progress: tail.progress,
        }
    }
}

/// The progress stream, read as it grows. The suite creates the file, so it
/// is opened once it exists.
struct Tail<'a> {
    path: &'a Path,
    file: Option<File>,
    reader: LineReader,
    progress: RunProgress,
}

impl Tail<'_> {
    /// Read what the stream has gained and fold it; answer how many lines
    /// were read (decoded or not).
    fn poll(&mut self) -> usize {
        if self.file.is_none() {
            self.file = File::open(self.path).ok();
        }
        let Some(file) = self.file.as_mut() else {
            return 0;
        };
        let lines = self.reader.poll(file);
        for line in &lines {
            if let Some(event) = decode_line(line) {
                fold(&mut self.progress, event);
            }
        }
        lines.len()
    }
}

/// `run.log`: what the run prints, up to `cap` bytes, then one closing line
/// saying so. Past the cap the output is still read, and dropped, so the run
/// never blocks on a full pipe.
struct CappedLog {
    file: File,
    cap: u64,
    written: u64,
    /// The last byte written, to end the kept output with a newline.
    last: Option<u8>,
    /// The cap was reached (or the file could not be written): drop the
    /// rest.
    closed: bool,
}

impl CappedLog {
    fn new(file: File, cap: u64) -> CappedLog {
        CappedLog {
            file,
            cap,
            written: 0,
            last: None,
            closed: false,
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        if self.closed || bytes.is_empty() {
            return;
        }
        let room = self.cap.saturating_sub(self.written);
        let keep = usize::try_from(room).unwrap_or(usize::MAX).min(bytes.len());
        if keep > 0 {
            if self.file.write_all(&bytes[..keep]).is_err() {
                self.closed = true;
                return;
            }
            self.written = self.written.saturating_add(keep as u64);
            self.last = bytes.get(keep - 1).copied();
        }
        if keep < bytes.len() {
            let mut closing = String::new();
            if self.last.is_some_and(|b| b != b'\n') {
                closing.push('\n');
            }
            closing.push_str(&format!("[log truncated at {}]\n", cap_text(self.cap)));
            let _ = self.file.write_all(closing.as_bytes());
            self.closed = true;
        }
    }
}

/// Copy `pipe` into `log` until the pipe ends.
fn pump(mut pipe: Box<dyn Read + Send>, log: &Mutex<CappedLog>) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .write(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_text_names_the_unit() {
        assert_eq!(cap_text(LOG_CAP), "50 MiB");
        assert_eq!(cap_text(1024), "1 KiB");
        assert_eq!(cap_text(1536), "1536 bytes");
        assert_eq!(cap_text(0), "0 bytes");
    }

    #[test]
    fn the_log_cap_is_exact_and_closes_once() {
        let d = oxl_fixtures::tempdir().unwrap();
        let path = d.path().join("run.log");
        let mut log = CappedLog::new(File::create(&path).unwrap(), 8);
        // Exactly the cap: nothing truncated, no closing line.
        log.write(b"1234");
        log.write(b"567\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"1234567\n");
        // One byte more closes it; the kept output already ends a line.
        log.write(b"x");
        log.write(b"more and more");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"1234567\n[log truncated at 8 bytes]\n"
        );
    }

    fn control() -> Control {
        Control {
            stdin: None,
            kill_at: None,
            cancelled: false,
            finished: false,
        }
    }

    #[test]
    fn a_cancel_after_the_end_is_seen_changes_nothing() {
        let mut c = control();
        // The end seen first: a run that ended by itself is not cancelled.
        assert!(!c.finish());
        c.cancel(GRACE);
        assert!(!c.cancelled);
        assert_eq!(c.kill_at, None);

        // A cancel before the end is seen counts.
        let mut c = control();
        c.cancel(GRACE);
        assert!(c.finish());
    }

    #[test]
    fn a_canceller_is_shared_across_threads() {
        fn shareable<T: Send + Sync + Clone + 'static>() {}
        shareable::<RunCanceller>();
    }

    #[test]
    fn a_second_cancel_keeps_the_earlier_deadline() {
        let mut c = control();
        c.cancel(Duration::from_secs(1));
        let first = c.kill_at.unwrap();
        c.cancel(Duration::from_secs(60));
        assert_eq!(c.kill_at, Some(first));
        // A later cancel with a shorter grace brings it forward. (A drop
        // does not come through here: it sets `kill_at` itself.)
        c.cancel(Duration::ZERO);
        assert!(c.kill_at.unwrap() < first);
    }

    #[test]
    fn a_second_run_finished_keeps_the_last() {
        // A cancel landing as the stream writes its own `run_finished`.
        let mut p = RunProgress::default();
        for line in [
            r#"{"event":"run_finished","exit_code":0,"manifest":"m.json"}"#,
            r#"{"event":"run_finished","exit_code":7,"manifest":null}"#,
        ] {
            fold(&mut p, decode_line(line).unwrap());
        }
        assert_eq!((p.exit_code, p.manifest), (Some(7), None));
    }

    /// The job `spawn_group` makes is kill-on-close: dropping the
    /// `GroupChild`, with nothing killed by hand, ends the grandchild.
    #[cfg(windows)]
    #[test]
    fn the_job_is_kill_on_close() {
        use sysinfo::{Pid, ProcessesToUpdate, System};
        let alive = |pid: u32| {
            let mut sys = System::new();
            let pid = Pid::from_u32(pid);
            sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            sys.process(pid).is_some()
        };
        // Cleanup only: a pid Windows may have reused is killed only if it
        // is still the fake.
        let kill = |pid: u32| {
            let mut sys = System::new();
            let pid = Pid::from_u32(pid);
            sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            if let Some(p) = sys.process(pid) {
                if p.name().to_string_lossy().starts_with("oxl-fake-suite") {
                    p.kill();
                }
            }
        };
        let d = oxl_fixtures::tempdir().unwrap();
        let script = d.path().join("script.json");
        std::fs::write(
            &script,
            r#"{"run":{"events":[],"exit":0,"grandchild":true,"hang":true}}"#,
        )
        .unwrap();
        let out = d.path().join("out");
        let progress = d.path().join("progress.jsonl");
        let mut cmd = Suite::new(oxl_fake_suite::path())
            .env("OXL_FAKE_SUITE_SCRIPT", &script)
            .command([
                OsString::from("run"),
                "--out".into(),
                out.into(),
                "--progress-json".into(),
                progress.into(),
            ]);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = spawn_group(&mut cmd).unwrap();
        let leader = child.id();
        let pid_file = d.path().join("grandchild.pid");
        let deadline = Instant::now() + Duration::from_secs(10);
        let grandchild = loop {
            let pid = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|t| t.trim().parse::<u32>().ok());
            if let Some(pid) = pid {
                break pid;
            }
            if Instant::now() >= deadline {
                kill(leader);
                panic!("the fake never started its grandchild");
            }
            std::thread::sleep(Duration::from_millis(20));
        };

        drop(child);
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive(grandchild) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let survived = alive(grandchild);
        if survived {
            kill(grandchild);
        }
        if alive(leader) {
            kill(leader);
        }
        assert!(!survived, "the grandchild outlived its closed job");
    }
}
