//! The processing queue's owner: the open case's items, the one run going,
//! and the threads that validate, preflight, run and import.
//!
//! **One run at a time** (ruling P9). `processing_run_queue` starts one
//! worker thread, which takes the queued items in the order they were added
//! until none is left, items added meanwhile included (it waits for a
//! capture still validating, then runs it if it is valid); then it stops, and
//! the next item waits for the next *Run queue* (or retry). Each item goes
//! through preflight (ruling P10: anything wrong blocks it), its run
//! (`runner`), and, on exit 0 or 5, its import into the case through
//! `AppState::job("load_run", …)`, the window's own load. Every state change
//! goes through `queue::step`.
//!
//! **The queue belongs to the open case** (ruling P13). Closing the case
//! (`AppState::close`, or opening another) discards every item and cancels
//! the run; the work begun for it changes nothing after (each piece of work
//! carries the queue's epoch, which a close raises). An import checks,
//! under the write gate, that the case it writes is still the one the item
//! was queued for.
//!
//! **The window hears `processing-changed`** whenever what
//! `processing_state` answers changes. A state change is announced at once;
//! progress from a running run is folded into its item as it arrives and
//! announced at most every `PROGRESS_EVERY` (four times a second), by a
//! ticker thread that lives as long as the run, so a burst of progress
//! lines is one event and the last of them is never held back longer than
//! that.
//!
//! **Quitting** while the queue works asks the window first
//! (`processing-quit-requested`); `quit_confirmed` discards what is queued,
//! cancels the run, waits for it to end (at most the run's cancel grace and
//! `QUIT_MARGIN`; on unix a process group can outlive the app otherwise),
//! and then calls the quitter `main` gave it.
//!
//! The worker reaches the app's state through `AppAccess`, so it runs on its
//! own thread in the app (through the `AppHandle`) and in tests (through an
//! `Arc<AppState>`) alike.

use super::events::{RunProgress, ToolStatus};
use super::locate::FoundBinary;
use super::queue::{
    done_warning, step, ItemEvent, ItemOptions, ItemState, ItemView, QueueView, EXIT_PARTIAL,
};
use super::runner::{self, RunCanceller, RunLimits, RunOutcome, RunSpec};
use super::suite::{self, ConfigSeverity, Suite};
use crate::error::{CmdError, BUSY};
use crate::events::{
    send, EventSink, ProcessingChanged, QuitRequested, PROCESSING_CHANGED,
    PROCESSING_QUIT_REQUESTED,
};
use crate::settings::{MAX_KEY_CHARS, MAX_PATH_CHARS};
use crate::state::AppState;
use oxl_engine::EngineError;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How often, at most, a run's progress is announced.
pub const PROGRESS_EVERY: Duration = Duration::from_millis(250);
/// How much of `run.log` the tab shows (ruling P6).
pub const LOG_TAIL_BYTES: u64 = 256 * 1024;
/// How long a confirmed quit waits beyond the run's cancel grace.
pub const QUIT_MARGIN: Duration = Duration::from_secs(5);
/// How long a confirmed quit waits for an import under way.
pub const QUIT_IMPORT_WAIT: Duration = Duration::from_secs(60);
/// How often a confirmed quit looks again at what it waits for.
const QUIT_POLL: Duration = Duration::from_millis(100);
/// How often a worker waiting for a capture still validating looks again,
/// besides being woken by every change.
const VALIDATING_POLL: Duration = Duration::from_millis(200);
/// How long an import waits for another write (the analyst's own load) to
/// finish before it gives up.
pub const IMPORT_WAIT: Duration = Duration::from_secs(600);
/// How often a waiting import tries the write gate again.
const IMPORT_POLL: Duration = Duration::from_millis(200);
/// The most items a queue holds, and the most one add takes.
pub const MAX_ITEMS: usize = 256;
/// The most tool keys `only` or `skip` takes.
pub const MAX_KEYS: usize = 64;
/// The longest time text `start` or `end` takes.
pub const MAX_TIME_CHARS: usize = 64;
/// The most parallel jobs an item may ask for.
pub const MAX_JOBS: u32 = 1024;
/// A run may need this many times its capture's size on the output drive.
pub const SPACE_FACTOR: u64 = 3;
/// The most entries counted when a capture folder's size is measured; past
/// it the size is what was counted.
const MAX_SIZE_ENTRIES: u64 = 1_000_000;
/// The longest capture name an item folder starts with.
const MAX_NAME_CHARS: usize = 64;
/// The most `-n` suffixes tried for an item folder.
const MAX_SUFFIX: u32 = 999;
/// The external tools: `--only` refuses their keys (ruling P11).
pub const EXTERNAL_TOOLS: &[&str] = &["hayabusa", "takajo"];
/// The re-processing note (ruling P12), after the host's name.
pub const ALREADY_IN_CASE: &str = "already in this case; processing again creates a new generation";

/// How the queue's threads reach the app's state.
pub trait AppAccess: Clone + Send + Sync + 'static {
    /// `f` on the app's state; `None` when the app has none any more.
    fn with<T>(&self, f: impl FnOnce(&AppState) -> T) -> Option<T>;
}

impl AppAccess for Arc<AppState> {
    fn with<T>(&self, f: impl FnOnce(&AppState) -> T) -> Option<T> {
        Some(f(self))
    }
}

impl<R: tauri::Runtime> AppAccess for tauri::AppHandle<R> {
    fn with<T>(&self, f: impl FnOnce(&AppState) -> T) -> Option<T> {
        use tauri::Manager;
        self.try_state::<AppState>().map(|s| f(s.inner()))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every guarded value is replaced whole; a panic leaves nothing half-done.
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The queue's items and the one run going.
pub struct ProcessingManager {
    shared: Arc<Shared>,
}

/// A function called once a confirmed quit may exit.
pub type Quitter = Box<dyn Fn() + Send + Sync>;

/// Finds the installed TriageSuite, for when the settings name none.
pub type Locator = Arc<dyn Fn() -> Option<FoundBinary> + Send + Sync>;

struct Shared {
    inner: Mutex<Inner>,
    /// Signalled when the worker stops.
    idle: Condvar,
    /// Signalled on every change: a worker waiting for a capture still
    /// validating looks again.
    wake: Condvar,
    events: Arc<dyn EventSink>,
    quitter: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    locator: Mutex<Locator>,
}

struct Inner {
    /// The case the items belong to.
    case_id: Option<String>,
    items: Vec<Item>,
    next_id: u32,
    /// Rises when the case closes: work begun under an earlier epoch
    /// changes nothing.
    epoch: u64,
    /// *Run queue* was asked for in this epoch, and the queue has not
    /// emptied since: the worker takes queued items while it holds.
    started: Option<u64>,
    /// A worker thread is going.
    working: bool,
    /// The epoch the worker was last started for: a worker still ending a
    /// run of a closed case is not the open case's queue running.
    worker_epoch: u64,
    /// The run going now: its item and its canceller.
    run: Option<(u32, RunCanceller)>,
    /// A quit was confirmed: nothing new starts.
    quitting: bool,
    /// A run's progress changed since it was last announced.
    dirty: bool,
    /// `processing-changed` events sent.
    seq: u64,
    /// Added to every suite's environment (tests).
    env: Vec<(OsString, OsString)>,
    limits: RunLimits,
}

struct Item {
    id: u32,
    capture: PathBuf,
    name: String,
    state: ItemState,
    notes: Vec<String>,
    /// From `validate`: what `run` will skip.
    validate_warnings: Vec<String>,
    /// From the latest run: its preflight (config warnings, free space), its
    /// load into the case, and the tools that failed.
    run_warnings: Vec<String>,
    options: ItemOptions,
    progress: RunProgress,
    /// The progress of its latest run that ended without a cancel: what a
    /// *Retry failed tools* reruns (ruling P11), kept across a retry that
    /// was blocked or cancelled.
    last_run: RunProgress,
    item_dir: Option<PathBuf>,
    /// A cancel was asked for while the item was in preflight.
    cancel: bool,
    /// `--only` for the next run in place of the options' (ruling P11).
    retry_only: Option<Vec<String>>,
}

impl Item {
    fn view(&self) -> ItemView {
        ItemView {
            id: self.id,
            capture: self.capture.display().to_string(),
            name: self.name.clone(),
            state: self.state.clone(),
            notes: self.notes.clone(),
            warnings: self
                .validate_warnings
                .iter()
                .chain(&self.run_warnings)
                .cloned()
                .collect(),
            options: self.options.clone(),
            progress: self.progress.clone(),
            item_dir: self.item_dir.as_ref().map(|d| d.display().to_string()),
        }
    }

    /// Whether work on it is under way: it may not be changed or removed.
    fn busy(&self) -> bool {
        matches!(
            self.state,
            ItemState::Preflight | ItemState::Running | ItemState::Importing
        )
    }
}

impl Shared {
    /// Announce that the queue changed. Called with the lock held, so the
    /// events go out in the order the changes were made.
    fn changed(&self, inner: &mut Inner) {
        inner.seq += 1;
        inner.dirty = false;
        self.wake.notify_all();
        send(
            self.events.as_ref(),
            PROCESSING_CHANGED,
            &ProcessingChanged { seq: inner.seq },
        );
    }

    /// Move item `id` of `epoch` by `event`, then `also` on it, and
    /// announce it. False, and nothing changed, when the epoch has passed,
    /// the item is gone or the move is not allowed.
    fn apply(&self, epoch: u64, id: u32, event: ItemEvent, also: impl FnOnce(&mut Item)) -> bool {
        let mut inner = lock(&self.inner);
        if inner.epoch != epoch {
            return false;
        }
        let Some(item) = inner.items.iter_mut().find(|i| i.id == id) else {
            return false;
        };
        let Some(next) = step(&item.state, event) else {
            return false;
        };
        item.state = next;
        also(item);
        self.changed(&mut inner);
        true
    }
}

fn not_found(id: u32) -> CmdError {
    CmdError::new("not_found", format!("no item {id} in the processing queue"))
}

impl ProcessingManager {
    pub fn new(events: Arc<dyn EventSink>) -> ProcessingManager {
        ProcessingManager {
            shared: Arc::new(Shared {
                inner: Mutex::new(Inner {
                    case_id: None,
                    items: Vec::new(),
                    next_id: 1,
                    epoch: 0,
                    started: None,
                    working: false,
                    worker_epoch: 0,
                    run: None,
                    quitting: false,
                    dirty: false,
                    seq: 0,
                    env: Vec::new(),
                    limits: RunLimits::default(),
                }),
                idle: Condvar::new(),
                wake: Condvar::new(),
                events,
                quitter: Mutex::new(None),
                locator: Mutex::new(Arc::new(|| None)),
            }),
        }
    }

    /// Add `env` to the environment of every suite the queue starts: the
    /// tests' seam for the fake suite's script.
    #[doc(hidden)]
    pub fn set_env(&self, env: Vec<(OsString, OsString)>) {
        lock(&self.shared.inner).env = env;
    }

    /// Run with `limits` in place of the defaults (tests shorten the grace).
    #[doc(hidden)]
    pub fn set_limits(&self, limits: RunLimits) {
        lock(&self.shared.inner).limits = limits;
    }

    /// What a confirmed quit calls once the run has ended: in the app, its
    /// exit.
    pub fn on_quit(&self, quitter: Quitter) {
        *lock(&self.shared.quitter) = Some(Arc::from(quitter));
    }

    /// Find the installed TriageSuite with `locator`: in the app,
    /// `locate::installed`. Until this is called none is found, so a test
    /// never runs the one installed on its machine.
    pub fn locate_with(&self, locator: Locator) {
        *lock(&self.shared.locator) = locator;
    }

    /// The installed TriageSuite, whatever the settings name. Looked for
    /// each time, so one installed while the app runs is found; that runs
    /// it, which can take seconds.
    pub fn found_binary(&self) -> Option<FoundBinary> {
        // Called with the lock released: the lookup is slow.
        let locator = Arc::clone(&lock(&self.shared.locator));
        locator()
    }

    /// The binary to run: `saved`, the settings' path, whether or not
    /// anything is there, else the installed one.
    fn effective_binary(&self, saved: Option<String>) -> Option<String> {
        saved.or_else(|| self.found_binary().map(|found| found.path))
    }

    /// Whether a worker is going, for any case: what quitting asks about.
    /// Unlike `QueueView::running`, a worker still ending the cancelled run
    /// of a case just closed counts, so a quit waits for that run too.
    pub fn is_running(&self) -> bool {
        lock(&self.shared.inner).working
    }

    /// Ask the window whether to quit while the queue works (ruling PF5).
    pub fn ask_quit(&self) {
        send(
            self.shared.events.as_ref(),
            PROCESSING_QUIT_REQUESTED,
            &QuitRequested {
                reason: "quit".to_string(),
            },
        );
    }

    /// The queue of case `case_id` (`None`: no case is open), its runs going
    /// under `output_parent`.
    pub(crate) fn view(&self, case_id: Option<&str>, output_parent: Option<String>) -> QueueView {
        let inner = lock(&self.shared.inner);
        let mine = case_id.is_some() && inner.case_id.as_deref() == case_id;
        QueueView {
            output_parent,
            running: inner.working && inner.worker_epoch == inner.epoch,
            items: if mine {
                inner.items.iter().map(Item::view).collect()
            } else {
                Vec::new()
            },
        }
    }

    /// Tell the window the queue changed (its output folder did).
    pub(crate) fn touch(&self) {
        let mut inner = lock(&self.shared.inner);
        self.shared.changed(&mut inner);
    }

    /// The case closed: every item is discarded and the run cancelled; work
    /// begun for them changes nothing.
    pub(crate) fn case_closed(&self) {
        let mut inner = lock(&self.shared.inner);
        inner.epoch += 1;
        inner.started = None;
        inner.case_id = None;
        inner.items.clear();
        if let Some((_, run)) = &inner.run {
            run.cancel();
        }
        self.shared.changed(&mut inner);
    }

    /// Queue `paths` for case `case_id`, each `validating`, with `profile`;
    /// their ids and paths, and the epoch they belong to.
    fn push(
        &self,
        case_id: &str,
        paths: &[PathBuf],
        profile: Option<String>,
    ) -> Result<(u64, Vec<(u32, PathBuf)>), CmdError> {
        let mut inner = lock(&self.shared.inner);
        if inner.case_id.as_deref() != Some(case_id) {
            inner.items.clear();
            inner.case_id = Some(case_id.to_string());
        }
        if inner.items.len() + paths.len() > MAX_ITEMS {
            return Err(CmdError::invalid(format!(
                "the processing queue holds at most {MAX_ITEMS} captures"
            )));
        }
        let mut added = Vec::new();
        for path in paths {
            let id = inner.next_id;
            inner.next_id += 1;
            inner.items.push(Item {
                id,
                capture: path.clone(),
                name: capture_name(path),
                state: ItemState::Validating,
                notes: Vec::new(),
                validate_warnings: Vec::new(),
                run_warnings: Vec::new(),
                options: ItemOptions {
                    profile: profile.clone(),
                    ..ItemOptions::default()
                },
                progress: RunProgress::default(),
                last_run: RunProgress::default(),
                item_dir: None,
                cancel: false,
                retry_only: None,
            });
            added.push((id, path.clone()));
        }
        self.shared.changed(&mut inner);
        Ok((inner.epoch, added))
    }

    fn env(&self) -> Vec<(OsString, OsString)> {
        lock(&self.shared.inner).env.clone()
    }

    /// Set item `id`'s options; not while it is being worked on.
    pub(crate) fn set_options(&self, id: u32, options: ItemOptions) -> Result<(), CmdError> {
        let options = checked_options(options)?;
        let mut inner = lock(&self.shared.inner);
        let item = inner
            .items
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| not_found(id))?;
        if item.busy() {
            return Err(CmdError::invalid(
                "the item is being processed; its options are fixed until it ends",
            ));
        }
        item.options = options;
        self.shared.changed(&mut inner);
        Ok(())
    }

    /// Remove item `id`; not while it is being worked on. Its folder stays
    /// on disk.
    pub(crate) fn remove(&self, id: u32) -> Result<(), CmdError> {
        let mut inner = lock(&self.shared.inner);
        let at = inner
            .items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| not_found(id))?;
        if inner.items[at].busy() {
            return Err(CmdError::invalid(
                "the item is being processed; cancel it first",
            ));
        }
        inner.items.remove(at);
        self.shared.changed(&mut inner);
        Ok(())
    }

    /// Cancel item `id`: a queued item at once; one in preflight once its
    /// checks end; a running one through its run's cancel (graceful, then
    /// forced), which the worker sees end.
    pub(crate) fn cancel(&self, id: u32) -> Result<(), CmdError> {
        let mut inner = lock(&self.shared.inner);
        let running = inner.run.as_ref().filter(|(r, _)| *r == id).cloned();
        let item = inner
            .items
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| not_found(id))?;
        match item.state {
            ItemState::Queued => {
                if let Some(next) = step(&item.state, ItemEvent::Cancel) {
                    item.state = next;
                }
            }
            ItemState::Preflight => item.cancel = true,
            ItemState::Running => {
                if let Some((_, run)) = running {
                    run.cancel();
                }
                // Started, not yet registered: the worker cancels it as it
                // registers.
                item.cancel = true;
            }
            _ => {
                return Err(CmdError::invalid(
                    "only a queued or running item can be cancelled",
                ))
            }
        }
        self.shared.changed(&mut inner);
        Ok(())
    }

    /// Queue item `id` again for a run into a fresh folder: with `failed_only`,
    /// only the tools that failed when every one of them is in-process (ruling
    /// P11). The epoch it belongs to.
    fn requeue(&self, id: u32, failed_only: bool) -> Result<u64, CmdError> {
        let mut inner = lock(&self.shared.inner);
        let item = inner
            .items
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| not_found(id))?;
        let next = step(&item.state, ItemEvent::Retry).ok_or_else(|| {
            CmdError::invalid("only a blocked, failed, partial or cancelled item can be retried")
        })?;
        item.retry_only = if failed_only {
            retry_keys(&item.last_run)
        } else {
            None
        };
        item.state = next;
        item.item_dir = None;
        item.progress = RunProgress::default();
        item.run_warnings.clear();
        item.cancel = false;
        self.shared.changed(&mut inner);
        Ok(inner.epoch)
    }

    /// Start the worker for the queue of `epoch`, unless one is going
    /// (which takes the queued items too). Nothing once a quit is confirmed.
    fn start<A: AppAccess>(&self, app: &A, epoch: u64) -> Result<(), CmdError> {
        let mut inner = lock(&self.shared.inner);
        if inner.quitting || inner.epoch != epoch {
            return Ok(());
        }
        inner.started = Some(epoch);
        inner.worker_epoch = epoch;
        if inner.working {
            return Ok(());
        }
        let shared = Arc::clone(&self.shared);
        let app = app.clone();
        let spawned = std::thread::Builder::new()
            .name("oxl-queue".into())
            .spawn(move || work(app, shared));
        match spawned {
            Ok(_) => {
                inner.working = true;
                self.shared.changed(&mut inner);
                Ok(())
            }
            Err(e) => {
                inner.started = None;
                Err(CmdError::new(
                    "internal",
                    format!("the processing queue could not start: {e}"),
                ))
            }
        }
    }

    /// Item `id`'s folder (`None` before its first run made one);
    /// `not_found` for an item not in the queue.
    pub(crate) fn item_dir(&self, id: u32) -> Result<Option<PathBuf>, CmdError> {
        let inner = lock(&self.shared.inner);
        inner
            .items
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.item_dir.clone())
            .ok_or_else(|| not_found(id))
    }

    /// The last `LOG_TAIL_BYTES` of item `id`'s `run.log`; empty before it
    /// has one.
    pub(crate) fn log_tail(&self, id: u32) -> Result<String, CmdError> {
        let dir = {
            let inner = lock(&self.shared.inner);
            let item = inner
                .items
                .iter()
                .find(|i| i.id == id)
                .ok_or_else(|| not_found(id))?;
            item.item_dir.clone()
        };
        let Some(dir) = dir else {
            return Ok(String::new());
        };
        let mut file = match std::fs::File::open(dir.join("run.log")) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => {
                return Err(CmdError::new(
                    "io",
                    format!("run.log could not be read: {e}"),
                ))
            }
        };
        let read = |file: &mut std::fs::File| -> std::io::Result<(bool, Vec<u8>)> {
            let len = file.metadata()?.len();
            let from = len.saturating_sub(LOG_TAIL_BYTES);
            file.seek(SeekFrom::Start(from))?;
            let mut bytes = Vec::new();
            file.take(LOG_TAIL_BYTES).read_to_end(&mut bytes)?;
            Ok((from > 0, bytes))
        };
        let (cut, bytes) = read(&mut file)
            .map_err(|e| CmdError::new("io", format!("run.log could not be read: {e}")))?;
        Ok(tail_text(&bytes, cut))
    }

    /// A confirmed quit: nothing new starts, what is queued is discarded,
    /// the run is cancelled, and once it has ended (or the grace and
    /// `QUIT_MARGIN` have passed) the quitter is called.
    pub(crate) fn quit_confirmed(&self) {
        let mut inner = lock(&self.shared.inner);
        inner.quitting = true;
        inner.started = None;
        inner
            .items
            .retain(|i| !matches!(i.state, ItemState::Queued | ItemState::Validating));
        for item in &mut inner.items {
            if item.busy() {
                item.cancel = true;
            }
        }
        if let Some((_, run)) = &inner.run {
            run.cancel();
        }
        self.shared.changed(&mut inner);
        // The run gets its grace and a margin. An import under way (the
        // write gate held, the case being written) gets up to
        // `QUIT_IMPORT_WAIT` from the confirm, so the case is not closed
        // under it; past either bound the app exits anyway.
        let asked = Instant::now();
        let run_deadline = asked + inner.limits.grace + QUIT_MARGIN;
        let import_deadline = asked + QUIT_IMPORT_WAIT;
        while inner.working {
            let importing = inner.items.iter().any(|i| i.state == ItemState::Importing);
            let deadline = if importing {
                run_deadline.max(import_deadline)
            } else {
                run_deadline
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            inner = self
                .shared
                .idle
                .wait_timeout(inner, left.min(QUIT_POLL))
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        drop(inner);
        let quitter = lock(&self.shared.quitter).clone();
        if let Some(quit) = quitter {
            quit();
        }
    }
}

/// `path`'s file or folder name, for the tab.
fn capture_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// The name an item folder starts with: the capture's name, a `.zip`
/// dropped, at most `MAX_NAME_CHARS` characters (ruling P5).
pub fn folder_base(capture: &Path) -> String {
    let name = capture
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = match name.len().checked_sub(4) {
        Some(at) if name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case(".zip") => {
            name[..at].to_string()
        }
        _ => name,
    };
    let name: String = name.chars().take(MAX_NAME_CHARS).collect();
    if name.is_empty() {
        "capture".to_string()
    } else {
        name
    }
}

/// `bytes`, the end of a log, as text: when the read was `cut` short of the
/// log's start, the bytes of a character the cut split are dropped rather
/// than shown as a replacement character. Invalid UTF-8 elsewhere is
/// replaced.
pub fn tail_text(bytes: &[u8], cut: bool) -> String {
    let skip = if cut {
        bytes
            .iter()
            .take(3)
            .take_while(|b| (*b & 0xC0) == 0x80)
            .count()
    } else {
        0
    };
    String::from_utf8_lossy(&bytes[skip..]).into_owned()
}

/// Every tool key whose worst status on any host was `failed`, sorted.
pub fn failed_keys(progress: &RunProgress) -> Vec<String> {
    let keys: BTreeSet<&str> = progress
        .hosts
        .iter()
        .flat_map(|h| &h.tools)
        .filter(|t| t.status == ToolStatus::Failed)
        .map(|t| t.tool.as_str())
        .collect();
    keys.into_iter().map(str::to_string).collect()
}

/// The `--only` a *Retry failed tools* passes (ruling P11): the failed
/// keys, when there are some and none is an external tool's; `None` (run
/// the whole item) otherwise.
pub fn retry_keys(progress: &RunProgress) -> Option<Vec<String>> {
    let failed = failed_keys(progress);
    let external = failed
        .iter()
        .any(|k| EXTERNAL_TOOLS.iter().any(|e| k.eq_ignore_ascii_case(e)));
    (!failed.is_empty() && !external).then_some(failed)
}

/// `text`, with surrounding whitespace, as `None` when nothing is left.
fn non_empty(text: Option<String>) -> Option<String> {
    text.map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

/// `options`, checked and with empty text as `None`.
fn checked_options(options: ItemOptions) -> Result<ItemOptions, CmdError> {
    let invalid = |m: String| Err(CmdError::invalid(m));
    let profile = non_empty(options.profile);
    if profile
        .as_deref()
        .is_some_and(|p| p.chars().count() > MAX_KEY_CHARS)
    {
        return invalid(format!("a profile name is 1 to {MAX_KEY_CHARS} characters"));
    }
    let start = non_empty(options.start);
    let end = non_empty(options.end);
    for (what, text) in [("start", &start), ("end", &end)] {
        if text
            .as_deref()
            .is_some_and(|t| t.chars().count() > MAX_TIME_CHARS)
        {
            return invalid(format!(
                "the {what} time is at most {MAX_TIME_CHARS} characters"
            ));
        }
    }
    for (what, keys) in [("--only", &options.only), ("--skip", &options.skip)] {
        if keys.len() > MAX_KEYS {
            return invalid(format!("{what} takes at most {MAX_KEYS} tool keys"));
        }
        let bad = keys.iter().find(|k| {
            k.is_empty()
                || k.len() > 64
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        });
        if let Some(bad) = bad {
            let shown: String = bad.chars().take(64).collect();
            return invalid(format!(
                "{what} takes tool keys of a-z, 0-9, _ and -, not \"{shown}\""
            ));
        }
    }
    for (what, n) in [("jobs", options.jobs), ("heavy jobs", options.heavy_jobs)] {
        if n.is_some_and(|n| n == 0 || n > MAX_JOBS) {
            return invalid(format!("{what} is 1 to {MAX_JOBS}"));
        }
    }
    Ok(ItemOptions {
        profile,
        start,
        end,
        ..options
    })
}

/// The open case's queue, its runs going under the case's output folder.
pub(crate) fn queue_view(state: &AppState) -> QueueView {
    match state.current() {
        Ok(open) => {
            let parent = state
                .settings
                .get()
                .processing
                .output_by_case
                .get(&open.case_id)
                .cloned();
            state.processing().view(Some(&open.case_id), parent)
        }
        Err(_) => state.processing().view(None, None),
    }
}

/// Add `paths`, each a capture, to the open case's queue: each is
/// `validating` until `validate --json` has looked at it, on a thread of
/// its own.
pub(crate) fn add<A: AppAccess>(app: &A, paths: &[String]) -> Result<QueueView, CmdError> {
    if paths.is_empty() || paths.len() > MAX_ITEMS {
        return Err(CmdError::invalid(format!(
            "add 1 to {MAX_ITEMS} captures at a time"
        )));
    }
    let mut captures = Vec::new();
    for path in paths {
        if path.is_empty() || path.chars().count() > MAX_PATH_CHARS {
            return Err(CmdError::invalid(format!(
                "a capture path is 1 to {MAX_PATH_CHARS} characters"
            )));
        }
        let capture = PathBuf::from(path);
        if !capture.is_absolute() {
            return Err(CmdError::invalid("a capture path must be absolute"));
        }
        captures.push(capture);
    }
    let added = app.with(|state| -> Result<_, CmdError> {
        let asked = state.current()?.case_id.clone();
        let settings = state.settings.get().processing;
        let manager = state.processing();
        let binary = manager.effective_binary(settings.binary).ok_or_else(|| {
            CmdError::invalid("choose the TriageSuite binary in Settings before adding a capture")
        })?;
        // Read again: finding the binary can take seconds, and the case may
        // have been closed or changed meanwhile.
        let open = state.current()?;
        if open.case_id != asked {
            return Err(CmdError::invalid(
                "the case this capture was added to is no longer open",
            ));
        }
        let (epoch, added) = manager.push(&open.case_id, &captures, settings.profile)?;
        let suite = manager
            .env()
            .into_iter()
            .fold(Suite::new(binary), |s, (k, v)| s.env(k, v));
        Ok((Arc::clone(&manager.shared), epoch, added, suite))
    });
    let (shared, epoch, added, suite) = added.ok_or_else(CmdError::no_case)??;
    let worker = app.clone();
    let validating = added.clone();
    let spawned = std::thread::Builder::new()
        .name("oxl-validate".into())
        .spawn(move || {
            for (id, path) in validating {
                validate_one(&worker, &shared, &suite, epoch, id, &path);
            }
        });
    if let Err(e) = spawned {
        let reason = format!("the capture could not be checked: {e}");
        app.with(|state| {
            for (id, _) in &added {
                state.processing().shared.apply(
                    epoch,
                    *id,
                    ItemEvent::Rejected {
                        reason: reason.clone(),
                    },
                    |_| {},
                );
            }
        });
    }
    app.with(queue_view).ok_or_else(CmdError::no_case)
}

/// The hosts of the case's live sources (ruling P12).
fn case_hosts(state: &AppState, id: u32) -> Vec<String> {
    let name = format!("processing-hosts-{id}");
    state
        .read(&name, &name, oxl_engine::sources)
        .map(|sources| {
            sources
                .into_iter()
                .filter(|s| !s.removed)
                .flat_map(|s| s.hosts)
                .collect()
        })
        .unwrap_or_default()
}

fn validate_one<A: AppAccess>(
    app: &A,
    shared: &Shared,
    suite: &Suite,
    epoch: u64,
    id: u32,
    path: &Path,
) {
    let report = suite::validate(suite, path);
    let hosts = app.with(|s| case_hosts(s, id)).unwrap_or_default();
    let (event, notes, warnings) = judge_validation(report, &hosts);
    shared.apply(epoch, id, event, |item| {
        item.notes = notes;
        item.validate_warnings = warnings;
    });
}

/// What `validate --json` said about one input, as the queue takes it: no
/// valid capture rejects it; each invalid one beside a valid one is a
/// warning; each valid capture's host already in the case (`case_hosts`,
/// ASCII case ignored) is a note (ruling P12).
pub fn judge_validation(
    report: Result<suite::ValidateReport, String>,
    case_hosts: &[String],
) -> (ItemEvent, Vec<String>, Vec<String>) {
    let report = match report {
        Ok(report) => report,
        Err(reason) => return (ItemEvent::Rejected { reason }, Vec::new(), Vec::new()),
    };
    let reason = |c: &suite::CaptureCheck| {
        format!(
            "{}: {}",
            c.path,
            c.reason
                .as_deref()
                .unwrap_or("not a capture TriageSuite runs")
        )
    };
    let (valid, invalid): (Vec<_>, Vec<_>) = report.captures.iter().partition(|c| c.valid);
    if valid.is_empty() {
        let reason = if invalid.is_empty() {
            "TriageSuite found no capture in it".to_string()
        } else {
            invalid
                .iter()
                .map(|c| reason(c))
                .collect::<Vec<_>>()
                .join("; ")
        };
        return (ItemEvent::Rejected { reason }, Vec::new(), Vec::new());
    }
    let warnings = invalid
        .iter()
        .map(|c| format!("run will skip {}", reason(c)))
        .collect();
    let mut notes: Vec<String> = Vec::new();
    for host in valid.iter().filter_map(|c| c.host.as_deref()) {
        let known = case_hosts.iter().any(|h| h.eq_ignore_ascii_case(host));
        let note = format!("{host}: {ALREADY_IN_CASE}");
        if known && !notes.contains(&note) {
            notes.push(note);
        }
    }
    (ItemEvent::Validated, notes, warnings)
}

/// Start the queue of the open case (ruling P9).
pub(crate) fn run_queue<A: AppAccess>(app: &A) -> Result<(), CmdError> {
    let epoch = app
        .with(|state| -> Result<u64, CmdError> {
            state.current()?;
            Ok(lock(&state.processing().shared.inner).epoch)
        })
        .ok_or_else(CmdError::no_case)??;
    app.with(|state| state.processing().start(app, epoch))
        .ok_or_else(CmdError::no_case)?
}

/// Queue item `id` again and start the queue (ruling P11 for
/// `failed_only`).
pub(crate) fn retry<A: AppAccess>(app: &A, id: u32, failed_only: bool) -> Result<(), CmdError> {
    app.with(|state| -> Result<(), CmdError> {
        state.current()?;
        let manager = state.processing();
        let epoch = manager.requeue(id, failed_only)?;
        manager.start(app, epoch)
    })
    .ok_or_else(CmdError::no_case)?
}

/// What one item needs to run.
struct Job {
    epoch: u64,
    id: u32,
    capture: PathBuf,
    options: ItemOptions,
    retry_only: Option<Vec<String>>,
    env: Vec<(OsString, OsString)>,
    limits: RunLimits,
    case_id: String,
}

/// Clears `working` if the worker panics, so the queue can start again and
/// a confirmed quit is not left waiting: the run it held is cancelled and
/// the item it worked on fails.
struct WorkerGuard(Arc<Shared>);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let mut inner = lock(&self.0.inner);
        inner.working = false;
        inner.started = None;
        if let Some((_, run)) = inner.run.take() {
            run.cancel();
        }
        for item in inner.items.iter_mut().filter(|i| i.busy()) {
            item.state = ItemState::Failed {
                exit_code: None,
                message: "processing stopped unexpectedly".to_string(),
            };
        }
        self.0.changed(&mut inner);
        self.0.idle.notify_all();
    }
}

/// The worker: one item at a time, until none is queued and none of the
/// queue's captures is still validating (it waits for those, so *Run
/// queue* pressed before `validate` has answered still runs them).
fn work<A: AppAccess>(app: A, shared: Arc<Shared>) {
    let _guard = WorkerGuard(Arc::clone(&shared));
    loop {
        let job = {
            let mut inner = lock(&shared.inner);
            loop {
                let epoch = inner.epoch;
                let live = inner.started == Some(epoch) && !inner.quitting;
                let queued = inner
                    .items
                    .iter()
                    .position(|i| i.state == ItemState::Queued);
                let validating = inner.items.iter().any(|i| i.state == ItemState::Validating);
                match (live, queued) {
                    (true, Some(at)) => break take(&shared, &mut inner, at),
                    (true, None) if validating => {
                        inner = shared
                            .wake
                            .wait_timeout(inner, VALIDATING_POLL)
                            .unwrap_or_else(|p| p.into_inner())
                            .0;
                    }
                    _ => {
                        inner.working = false;
                        inner.started = None;
                        shared.changed(&mut inner);
                        shared.idle.notify_all();
                        return;
                    }
                }
            }
        };
        run_item(&app, &shared, job);
    }
}

/// Take the queued item at `at` into preflight: the job for it.
fn take(shared: &Shared, inner: &mut Inner, at: usize) -> Job {
    let (epoch, env, limits) = (inner.epoch, inner.env.clone(), inner.limits);
    let case_id = inner.case_id.clone().unwrap_or_default();
    let item = &mut inner.items[at];
    if let Some(next) = step(&item.state, ItemEvent::Start) {
        item.state = next;
    }
    item.cancel = false;
    let job = Job {
        epoch,
        id: item.id,
        capture: item.capture.clone(),
        options: item.options.clone(),
        retry_only: item.retry_only.clone(),
        env,
        limits,
        case_id,
    };
    shared.changed(inner);
    job
}

/// What preflight reads from the app.
struct Inputs {
    /// The saved binary, or the installed one.
    binary: Option<String>,
    config: Option<String>,
    parent: Option<String>,
    zone: String,
}

fn inputs(state: &AppState, case_id: &str) -> Result<Inputs, String> {
    let open = state.current().map_err(|_| "no case is open".to_string())?;
    if open.case_id != case_id {
        return Err("the case this capture was queued for is no longer open".to_string());
    }
    let settings = state.settings.get().processing;
    Ok(Inputs {
        binary: state.processing().effective_binary(settings.binary),
        config: settings.config,
        parent: settings.output_by_case.get(case_id).cloned(),
        zone: open.zone(),
    })
}

/// What preflight found: the run to start, or why not; and the warnings.
struct Preflight {
    spec: Result<RunSpec, Vec<String>>,
    warnings: Vec<String>,
}

/// Preflight (ruling P10): the settings, the time range, the binary
/// (`capabilities`, every item, so a binary replaced meanwhile is caught),
/// the config (`config check` as the run will see it), the free space, and
/// the item folder with a probe file written in it. Only then is a run
/// possible.
fn preflight(job: &Job, inputs: Result<Inputs, String>) -> Preflight {
    let mut warnings = Vec::new();
    let blocked = |findings: Vec<String>, warnings: Vec<String>| Preflight {
        spec: Err(findings),
        warnings,
    };
    let inputs = match inputs {
        Ok(inputs) => inputs,
        Err(why) => return blocked(vec![why], warnings),
    };
    let options = &job.options;
    let mut findings = Vec::new();
    if inputs.binary.is_none() {
        findings.push("choose the TriageSuite binary in Settings".to_string());
    }
    if inputs.parent.is_none() {
        findings.push("choose an output folder for this case".to_string());
    }
    if options.profile.is_some() && inputs.config.is_none() {
        findings.push("a profile needs a config file; choose one in Settings".to_string());
    }
    let mut utc = [None, None];
    for (n, (text, end)) in [(&options.start, false), (&options.end, true)]
        .into_iter()
        .enumerate()
    {
        if let Some(text) = text {
            match oxl_engine::zone_to_utc(text, &inputs.zone, end) {
                Ok(at) => utc[n] = Some(at),
                Err(e) => findings.push(CmdError::from(e).message),
            }
        }
    }
    let (Some(binary), Some(parent), true) = (&inputs.binary, &inputs.parent, findings.is_empty())
    else {
        return blocked(findings, warnings);
    };

    let suite = job
        .env
        .iter()
        .fold(Suite::new(binary), |s, (k, v)| s.env(k, v));
    let check = suite::check_binary(&suite);
    if !check.ok {
        let message = check
            .message
            .unwrap_or_else(|| suite::too_old(Path::new(binary)));
        return blocked(vec![message], warnings);
    }

    let only = job
        .retry_only
        .clone()
        .unwrap_or_else(|| options.only.clone());
    let config = inputs.config.as_deref().map(PathBuf::from);
    if let Some(config) = &config {
        match suite::check_config(
            &suite,
            Some(config),
            options.profile.as_deref(),
            &only,
            &options.skip,
        ) {
            Err(why) => return blocked(vec![why], warnings),
            Ok(report) => {
                let mut errors = Vec::new();
                for f in report.findings {
                    match f.severity {
                        ConfigSeverity::Error => errors.push(f.message),
                        ConfigSeverity::Warning => warnings.push(f.message),
                        ConfigSeverity::Info | ConfigSeverity::Unknown => {}
                    }
                }
                if !errors.is_empty() {
                    return blocked(errors, warnings);
                }
            }
        }
    }

    let parent = PathBuf::from(parent);
    if inside_capture(&parent, &job.capture) {
        return blocked(
            vec![format!(
                "the output folder {} is inside the capture; choose one outside it",
                parent.display()
            )],
            warnings,
        );
    }
    if let Some(warning) = space_warning(&job.capture, &parent) {
        warnings.push(warning);
    }
    let item_dir = match make_item_dir(&parent, &job.capture) {
        Ok(dir) => dir,
        Err(why) => return blocked(vec![why], warnings),
    };
    let [start_utc, end_utc] = utc;
    Preflight {
        spec: Ok(RunSpec {
            binary: PathBuf::from(binary),
            capture: job.capture.clone(),
            item_dir,
            config,
            profile: options.profile.clone(),
            start_utc,
            end_utc,
            only,
            skip: options.skip.clone(),
            skip_hashes: options.skip_hashes,
            jobs: options.jobs,
            heavy_jobs: options.heavy_jobs,
            env: job.env.clone(),
        }),
        warnings,
    }
}

/// Make the item folder `<parent>/<capture name>-<yyyyMMddTHHmmssZ>[-n]`
/// (ruling P5), new, and write and remove a probe file in it. The stamp is
/// the clock's UTC now; `-n` is added when the name is taken.
fn make_item_dir(parent: &Path, capture: &Path) -> Result<PathBuf, String> {
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let base = format!("{}-{stamp}", folder_base(capture));
    let made = (0..=MAX_SUFFIX).find_map(|n| {
        let name = if n == 0 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        let dir = parent.join(name);
        match std::fs::create_dir(&dir) {
            Ok(()) => Some(Ok(dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
            Err(e) => Some(Err(format!(
                "the item folder could not be made in {}: {e}",
                parent.display()
            ))),
        }
    });
    let dir = match made {
        Some(made) => made?,
        None => {
            return Err(format!(
                "every item folder name for {base} in {} is taken",
                parent.display()
            ))
        }
    };
    let probe = dir.join(".oxl-write-probe");
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"probe"))
        .and_then(|()| std::fs::remove_file(&probe));
    if let Err(e) = written {
        // Best effort: the folder is empty but for the probe.
        let _ = std::fs::remove_file(&probe);
        let _ = std::fs::remove_dir(&dir);
        return Err(format!(
            "the item folder {} could not be written: {e}",
            dir.display()
        ));
    }
    Ok(dir)
}

/// Whether `parent` is `capture` or below it: a run there would write into
/// the evidence. Compared as absolute paths, and as the file system
/// resolves them when both exist (a link to the capture is the capture).
fn inside_capture(parent: &Path, capture: &Path) -> bool {
    let absolute = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    if under(&absolute(parent), &absolute(capture)) {
        return true;
    }
    match (
        std::fs::canonicalize(parent),
        std::fs::canonicalize(capture),
    ) {
        (Ok(parent), Ok(capture)) => under(&parent, &capture),
        _ => false,
    }
}

/// A warning when the output folder's drive has less free space than
/// `SPACE_FACTOR` times the capture's size on disk; `None` when it has
/// enough, or either cannot be measured.
fn space_warning(capture: &Path, parent: &Path) -> Option<String> {
    let need = size_on_disk(capture).saturating_mul(SPACE_FACTOR);
    let free = free_space(parent)?;
    (free < need).then(|| {
        format!(
            "{} free where the output goes; a run can need {SPACE_FACTOR}× the capture's {}",
            bytes_text(free),
            bytes_text(need / SPACE_FACTOR)
        )
    })
}

/// The bytes of the files at `path`, a file or a folder walked without
/// following links, counting at most `MAX_SIZE_ENTRIES` entries.
fn size_on_disk(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut seen = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(at) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&at) else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            let Ok(entries) = std::fs::read_dir(&at) else {
                continue;
            };
            for entry in entries.flatten() {
                seen += 1;
                if seen > MAX_SIZE_ENTRIES {
                    return total;
                }
                stack.push(entry.path());
            }
        }
    }
    total
}

/// The space free to this user on the drive that holds `path`: the mounted
/// disk whose mount point is the longest that `path` is under.
fn free_space(path: &Path) -> Option<u64> {
    let path = std::path::absolute(path).ok()?;
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .filter(|d| under(&path, d.mount_point()))
        .max_by_key(|d| d.mount_point().components().count())
        .map(sysinfo::Disk::available_space)
}

/// Whether `path` is `root` or below it, component by component, ASCII
/// case ignored on Windows (`C:` and `c:` are one drive).
fn under(path: &Path, root: &Path) -> bool {
    let mut path = path.components();
    root.components().all(|r| {
        path.next().is_some_and(|p| {
            if cfg!(windows) {
                p.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&r.as_os_str().to_string_lossy())
            } else {
                p == r
            }
        })
    })
}

/// A byte count as a person reads it.
fn bytes_text(n: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    // Display only: the division is approximate on purpose.
    let tenths = |unit: u64| (n as f64) / (unit as f64);
    if n >= GIB {
        format!("{:.1} GiB", tenths(GIB))
    } else if n >= MIB {
        format!("{:.1} MiB", tenths(MIB))
    } else {
        format!("{n} bytes")
    }
}

/// Announces a run's progress at most every `PROGRESS_EVERY` while it runs.
struct Ticker {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Ticker {
    fn start(shared: &Arc<Shared>) -> Ticker {
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, shared) = (Arc::clone(&stop), Arc::clone(shared));
        let thread = std::thread::Builder::new()
            .name("oxl-queue-progress".into())
            .spawn(move || {
                while !flag.load(Ordering::SeqCst) {
                    std::thread::sleep(PROGRESS_EVERY);
                    let mut inner = lock(&shared.inner);
                    if inner.dirty {
                        shared.changed(&mut inner);
                    }
                }
            })
            .ok();
        Ticker { stop, thread }
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// One item: preflight, its run, and its import.
fn run_item<A: AppAccess>(app: &A, shared: &Arc<Shared>, job: Job) {
    let inputs = app
        .with(|state| inputs(state, &job.case_id))
        .unwrap_or_else(|| Err("the app is closing".to_string()));
    let Preflight { spec, warnings } = preflight(&job, inputs);

    // The analyst may have cancelled, or the case closed, meanwhile.
    let go = {
        let mut inner = lock(&shared.inner);
        if inner.epoch != job.epoch {
            return;
        }
        let quitting = inner.quitting;
        let Some(item) = inner.items.iter_mut().find(|i| i.id == job.id) else {
            return;
        };
        item.run_warnings = warnings;
        let stop = if item.cancel || quitting {
            Some(ItemEvent::Cancel)
        } else if let Err(findings) = &spec {
            Some(ItemEvent::Block {
                findings: findings.clone(),
            })
        } else {
            None
        };
        let go = stop.is_none();
        match stop {
            Some(event) => {
                if let Some(next) = step(&item.state, event) {
                    item.state = next;
                }
            }
            // Still `preflight` until the run has started.
            None => {
                item.item_dir = spec.as_ref().ok().map(|s| s.item_dir.clone());
                item.progress = RunProgress::default();
            }
        }
        shared.changed(&mut inner);
        go
    };
    if let (true, Ok(spec)) = (go, spec) {
        start_run(app, shared, &job, spec);
    }
}

fn start_run<A: AppAccess>(app: &A, shared: &Arc<Shared>, job: &Job, spec: RunSpec) {
    let out = spec.item_dir.join("out");
    let progress_to = Arc::clone(shared);
    let (epoch, id) = (job.epoch, job.id);
    let spawned = runner::spawn_with_limits(spec, job.limits, move |p| {
        let mut inner = lock(&progress_to.inner);
        if inner.epoch != epoch {
            return;
        }
        if let Some(item) = inner.items.iter_mut().find(|i| i.id == id) {
            item.progress = p.clone();
            inner.dirty = true;
        }
    });
    let handle = match spawned {
        Ok(handle) => handle,
        Err(e) => {
            shared.apply(
                epoch,
                id,
                ItemEvent::Fail {
                    exit_code: None,
                    message: format!("TriageSuite could not be started: {e}"),
                },
                |_| {},
            );
            return;
        }
    };
    {
        let mut inner = lock(&shared.inner);
        let stale = inner.epoch != epoch || inner.quitting;
        let item = inner.items.iter_mut().find(|i| i.id == id);
        let cancel = stale || item.as_ref().is_none_or(|i| i.cancel);
        if let Some(item) = item {
            if let Some(next) = step(&item.state, ItemEvent::Spawned) {
                item.state = next;
            }
        }
        if cancel {
            handle.cancel();
        }
        inner.run = Some((id, handle.canceller()));
        shared.changed(&mut inner);
    }
    let ticker = Ticker::start(shared);
    let outcome = handle.wait();
    drop(ticker);

    let importing = {
        let mut inner = lock(&shared.inner);
        inner.run = None;
        if inner.epoch != epoch {
            return;
        }
        let quitting = inner.quitting;
        let Some(item) = inner.items.iter_mut().find(|i| i.id == id) else {
            return;
        };
        item.progress = outcome.progress.clone();
        let exited = ItemEvent::Exited {
            exit_code: outcome.exit_code,
            cancelled: outcome.cancelled || item.cancel,
        };
        if let Some(next) = step(&item.state, exited) {
            item.state = next;
        }
        if item.state != ItemState::Cancelled {
            item.last_run = outcome.progress.clone();
        }
        let importing = item.state == ItemState::Importing;
        if importing && quitting {
            let quit = ItemEvent::Fail {
                exit_code: outcome.exit_code,
                message: "the app quit before the run was added to the case".to_string(),
            };
            if let Some(next) = step(&item.state, quit) {
                item.state = next;
            }
        }
        shared.changed(&mut inner);
        importing && !quitting
    };
    if importing {
        let (event, warnings) = import(app, shared, job, &out, &outcome);
        shared.apply(epoch, id, event, |item| {
            item.run_warnings.extend(warnings);
            if let ItemState::Done { failed } = &item.state {
                item.run_warnings.extend(done_warning(failed));
            }
        });
    }
}

/// Load the run's `out/` into the case the item was queued for, as the
/// window's own load does (`AppState::job("load_run", …)`): announced as a
/// job, then `case-changed` with `sources`. While another write holds the
/// case, it waits (at most `IMPORT_WAIT`). With the event, what the load
/// warned of.
fn import<A: AppAccess>(
    app: &A,
    shared: &Shared,
    job: &Job,
    out: &Path,
    outcome: &RunOutcome,
) -> (ItemEvent, Vec<String>) {
    let (exit_code, progress) = (outcome.exit_code, &outcome.progress);
    let partial = exit_code == Some(EXIT_PARTIAL);
    let label = out
        .parent()
        .and_then(Path::file_name)
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| out.display().to_string());
    let deadline = Instant::now() + IMPORT_WAIT;
    let failed = |message: String| {
        let event = ItemEvent::Fail {
            exit_code,
            message: format!("the run finished; adding it to the case failed: {message}"),
        };
        (event, Vec::new())
    };
    loop {
        let loaded = app.with(|state| {
            let actor = state.actor();
            state.job("load_run", &label, &["sources"], |case| {
                if case.case_id()? != job.case_id {
                    return Err(EngineError::Invalid(
                        "the case this capture was queued for is no longer open".to_string(),
                    ));
                }
                oxl_engine::load_run(case, out, &actor)
            })
        });
        match loaded {
            None => return failed("the app is closing".to_string()),
            Some(Ok(report)) => {
                // Exit 0 can still hold failed external tools (they never
                // change the exit code); Done names them too.
                let event = ItemEvent::Loaded {
                    partial,
                    failed: failed_keys(progress),
                };
                return (event, report.warnings);
            }
            Some(Err(e)) if e.code == BUSY && Instant::now() < deadline => {
                let inner = lock(&shared.inner);
                if inner.epoch != job.epoch || inner.quitting {
                    return failed("the case closed before the run could be added".to_string());
                }
                drop(inner);
                std::thread::sleep(IMPORT_POLL);
            }
            Some(Err(e)) => return failed(e.message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::processing::suite::{CaptureCheck, ValidateReport};

    #[test]
    fn a_cut_log_never_starts_inside_a_character() {
        // "é" is C3 A9; a cut after C3 leaves A9 first.
        let text = "aé\nend";
        let bytes = text.as_bytes();
        assert_eq!(tail_text(&bytes[2..], true), "\nend");
        assert_eq!(tail_text(&bytes[1..], true), "é\nend");
        // A four-byte character cut after its first byte loses its other
        // three, and nothing after them.
        let crab = "🦀x".as_bytes();
        assert_eq!(tail_text(&crab[1..], true), "x");
        // Uncut, a stray continuation byte is replaced, not dropped.
        assert_eq!(tail_text(&[0xA9, b'x'], false), "\u{FFFD}x");
    }

    #[test]
    fn the_folder_base_drops_zip_and_is_bounded() {
        assert_eq!(
            folder_base(Path::new("/in/Collection-WS01.zip")),
            "Collection-WS01"
        );
        assert_eq!(
            folder_base(Path::new("/in/Collection-WS01.ZIP")),
            "Collection-WS01"
        );
        assert_eq!(
            folder_base(Path::new("/in/Collection-WS01")),
            "Collection-WS01"
        );
        assert_eq!(folder_base(Path::new("/in/ü.zip")), "ü");
        assert_eq!(folder_base(Path::new("/")), "capture");
        let long = format!("/in/{}", "x".repeat(300));
        assert_eq!(folder_base(Path::new(&long)).len(), MAX_NAME_CHARS);
    }

    fn progress(tools: &[(&str, ToolStatus)]) -> RunProgress {
        use crate::processing::events::{decode_line, fold};
        let mut p = RunProgress::default();
        for (tool, status) in tools {
            let status = serde_json::to_value(status).unwrap();
            let line = serde_json::json!({"event":"tool_finished","host":"WS01","output_id":"WS01",
                "tool":tool,"status":status,"duration_ms":1});
            fold(&mut p, decode_line(&line.to_string()).unwrap());
        }
        p
    }

    #[test]
    fn retry_keys_are_the_failed_in_process_tools() {
        let p = progress(&[
            ("registry", ToolStatus::Ok),
            ("evtx", ToolStatus::Failed),
            ("mft", ToolStatus::Cancelled),
        ]);
        assert_eq!(failed_keys(&p), ["evtx"]);
        assert_eq!(retry_keys(&p), Some(vec!["evtx".to_string()]));
        // An external tool among them: the whole item.
        let p = progress(&[("evtx", ToolStatus::Failed), ("takajo", ToolStatus::Failed)]);
        assert_eq!(retry_keys(&p), None);
        // Nothing failed: the whole item.
        assert_eq!(retry_keys(&progress(&[("evtx", ToolStatus::Ok)])), None);
        // One failed invocation of several is the tool failing.
        let p = progress(&[
            ("hayabusa", ToolStatus::Ok),
            ("hayabusa", ToolStatus::Failed),
        ]);
        assert_eq!(failed_keys(&p), ["hayabusa"]);
    }

    #[test]
    fn options_are_checked_and_empty_text_is_none() {
        let options = checked_options(ItemOptions {
            profile: Some("  ".into()),
            start: Some("".into()),
            end: Some(" 2026-01-05 00:00:00 ".into()),
            only: vec!["evtx".into()],
            ..ItemOptions::default()
        })
        .unwrap();
        assert_eq!(
            (options.profile, options.start, options.end.as_deref()),
            (None, None, Some("2026-01-05 00:00:00"))
        );
        for bad in [
            ItemOptions {
                only: vec!["evtx,mft".into()],
                ..ItemOptions::default()
            },
            ItemOptions {
                skip: vec!["".into()],
                ..ItemOptions::default()
            },
            ItemOptions {
                jobs: Some(0),
                ..ItemOptions::default()
            },
            ItemOptions {
                start: Some("x".repeat(65)),
                ..ItemOptions::default()
            },
            ItemOptions {
                only: vec!["a".into(); MAX_KEYS + 1],
                ..ItemOptions::default()
            },
        ] {
            assert_eq!(
                checked_options(bad.clone()).unwrap_err().code,
                "invalid",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn validation_is_judged_per_capture() {
        let check = |path: &str, host: Option<&str>, valid: bool| CaptureCheck {
            path: path.into(),
            host: host.map(Into::into),
            valid,
            reason: (!valid).then(|| "no EOCD".to_string()),
        };
        let hosts = vec!["WS01".to_string()];
        let (event, notes, warnings) = judge_validation(
            Ok(ValidateReport {
                captures: vec![
                    check("a", Some("ws01"), true),
                    check("b", Some("WS02"), true),
                    check("c", None, false),
                ],
            }),
            &hosts,
        );
        assert_eq!(event, ItemEvent::Validated);
        assert_eq!(notes, [format!("ws01: {ALREADY_IN_CASE}")]);
        assert_eq!(warnings, ["run will skip c: no EOCD"]);
        let (event, ..) = judge_validation(Ok(ValidateReport::default()), &hosts);
        assert!(matches!(event, ItemEvent::Rejected { .. }));
        let (event, ..) = judge_validation(Err("did not answer".into()), &hosts);
        assert_eq!(
            event,
            ItemEvent::Rejected {
                reason: "did not answer".into()
            }
        );
    }

    #[test]
    fn an_output_folder_inside_the_capture_is_refused() {
        let d = oxl_fixtures::tempdir().unwrap();
        let capture = d.path().join("Collection-WS01");
        std::fs::create_dir(&capture).unwrap();
        assert!(inside_capture(&capture.join("processed"), &capture));
        assert!(inside_capture(&capture, &capture));
        assert!(!inside_capture(&d.path().join("processed"), &capture));
        assert!(!inside_capture(
            &d.path().join("Collection-WS01-out"),
            &capture
        ));
    }

    /// A worker that panics leaves the queue able to start again, and a
    /// quit not waiting: `working` is cleared and the item it held fails.
    #[test]
    fn a_panicking_worker_clears_working() {
        let manager = ProcessingManager::new(Arc::new(crate::events::NoSink));
        let shared = Arc::clone(&manager.shared);
        {
            let mut inner = lock(&shared.inner);
            inner.working = true;
            inner.started = Some(0);
            inner.items.push(Item {
                id: 1,
                capture: PathBuf::from("/in/c.zip"),
                name: "c.zip".into(),
                state: ItemState::Running,
                notes: Vec::new(),
                validate_warnings: Vec::new(),
                run_warnings: Vec::new(),
                options: ItemOptions::default(),
                progress: RunProgress::default(),
                last_run: RunProgress::default(),
                item_dir: None,
                cancel: false,
                retry_only: None,
            });
        }
        let worker = Arc::clone(&shared);
        let joined = std::thread::spawn(move || {
            let _guard = WorkerGuard(worker);
            panic!("a worker bug");
        })
        .join();
        assert!(joined.is_err());
        let inner = lock(&shared.inner);
        assert!(!inner.working && inner.started.is_none());
        assert!(matches!(inner.items[0].state, ItemState::Failed { .. }));
    }

    #[test]
    fn under_compares_whole_components() {
        assert!(under(Path::new("/data/out"), Path::new("/")));
        assert!(under(Path::new("/data/out"), Path::new("/data")));
        assert!(!under(Path::new("/database/out"), Path::new("/data")));
    }
}
