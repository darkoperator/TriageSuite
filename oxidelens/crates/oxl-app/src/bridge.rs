//! The agent bridge, the app's side (rulings S1–S5): while a case is open
//! the app listens on `127.0.0.1` and serves `oxidelens` commands for that
//! case, run exactly as the binary runs them (`oxl_cli::run_with`), on the
//! case the window holds (`CaseAccess::Held`).
//!
//! **Who may ask.** A connection proves itself with the session token of the
//! discovery file (`bridge.json` in the per-user directory, written last
//! when the bridge starts and new for every case open). A wrong token, a
//! token line over its limit, or silence before a whole token line closes
//! the connection with no answer. After this session's token, a request
//! line over its limit, one that is not a request, or one not whole within
//! `HANDSHAKE` is answered `invalid` with its exit code (ruling R7-1).
//! Either way nothing runs and nothing is logged. At most `MAX_WAITING` connections wait (in their
//! handshake or queued); more are closed at once. A request from another
//! build is answered `refused`. Which case a command may touch is
//! `run_with`'s rule: only the held case, named by `--case`.
//!
//! **One at a time.** One worker runs requests in arrival order. A read runs
//! on a connection the bridge cloned when the case opened, never on the
//! window's readers, and is stopped after `OXIDELENS_BRIDGE_TIMEOUT`
//! seconds (the request's own variable). A write waits for the app's write
//! gate at most `write_wait`, runs on the app's writer and tells the window
//! what changed, as its own writes do. An answer is frames on the
//! connection (`oxl_cli::bridge`), always ending with `EXIT` (ruling R7-1);
//! a client that stops reading for `SEND_STALL` is given up on.
//!
//! **Stopping** (before the case closes or switches, ruling S4): the running
//! request is stopped (a read interrupted, a write that waits for the gate
//! given up), every queued one is answered that the case closed and nothing
//! was written, the discovery file is deleted, the listener closes, and the
//! worker ends, dropping the cloned connection, all before `stop` returns.
//!
//! **A second app** that finds the discovery file of a live bridge (its port
//! answers) leaves it alone and serves nothing.

use crate::activity::{shown, ActivityLog, ActivityRow};
use crate::events::AGENT_ACTIVITY;
use crate::queries::Interrupter;
use crate::state::{AppState, OpenCase, WriteStop, Writes};
use duckdb::InterruptHandle;
use oxl_cli::bridge::{
    self as wire, Discovery, FrameWriter, Request, ERR, EXIT, OUT, READ_SECONDS_DEFAULT,
    READ_SECONDS_MAX, VERSION,
};
use oxl_cli::{CaseAccess, HeldCase, RequestCommand};
use oxl_engine::{Actor, Case, EngineError};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The most time from connecting to a whole request (ruling S4).
pub const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a send may stall on a client that stopped reading.
pub const SEND_STALL: Duration = Duration::from_secs(30);
/// The most connections that wait, in their handshake or queued.
pub const MAX_WAITING: usize = 8;
/// How long a stop lets the stopped request finish its answer before its
/// connection is cut.
const STOP_GRACE: Duration = Duration::from_secs(1);
/// How often the listener looks for a connection, and for a stop.
const POLL: Duration = Duration::from_millis(25);

/// The answer to a request the bridge never ran because the case closed.
pub const CLOSED_WAITING: &str =
    "the analyst closed the case while this waited; nothing was written";
/// The answer to a read the bridge stopped because the case closed.
pub const CLOSED_RUNNING: &str =
    "the analyst closed the case while this ran; it was stopped and nothing was written";

/// The variable that sets how long a read may run (ruling S4).
const TIMEOUT_VAR: &str = "OXIDELENS_BRIDGE_TIMEOUT";

/// Where and how the app serves its bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    /// The discovery file's directory (`oxl_cli::bridge::discovery_dir`).
    pub dir: PathBuf,
    /// The most a write waits for the app's write gate (`WRITE_WAIT`).
    pub write_wait: Duration,
    /// The most a connection takes to send its request (`HANDSHAKE`).
    pub handshake: Duration,
}

impl BridgeConfig {
    /// The rulings' limits, with the discovery file in `dir`.
    pub fn new(dir: PathBuf) -> BridgeConfig {
        BridgeConfig {
            dir,
            write_wait: wire::WRITE_WAIT,
            handshake: HANDSHAKE,
        }
    }
}

/// Whether the bridge serves the open case, and what the agent chip shows
/// (ruling S11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct BridgeStatus {
    pub serving: bool,
    /// The port it listens on, on `127.0.0.1`.
    pub port: Option<u16>,
    /// The agent whose request runs, or ran in the last 10 s (the chip's
    /// `working`); its name, without `agent:`.
    pub agent_working: Option<String>,
    /// The last agent that made a request this session.
    pub last_agent: Option<String>,
}

/// The bridge's state as `bridge_status` answers it.
pub fn bridge_status(state: &AppState) -> BridgeStatus {
    state.bridge_status()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every guarded value is replaced whole; a panic leaves nothing half-done.
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A request read whole, waiting for the worker.
struct Job {
    stream: TcpStream,
    req: Request,
    arrived: Instant,
}

/// Why the running request was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// Its read ran past `OXIDELENS_BRIDGE_TIMEOUT`, this many seconds.
    Timeout(u64),
    /// The case is closing.
    Closed,
}

impl Why {
    /// What a stopped request answers: `ran` when its work had started.
    fn error(self, ran: bool) -> EngineError {
        EngineError::Refused(match self {
            Why::Timeout(n) => format!("stopped after {n} s ({TIMEOUT_VAR})"),
            Why::Closed if ran => CLOSED_RUNNING.to_string(),
            Why::Closed => CLOSED_WAITING.to_string(),
        })
    }
}

/// Whether a read is running, and the thread interrupting it once stopped.
#[derive(Default)]
struct Phase {
    reading: bool,
    interrupter: Option<Interrupter>,
}

/// How the running request is stopped, and what it did.
struct Control {
    why: Mutex<Option<Why>>,
    /// Set when the request is stopped: a query on a connection of its own
    /// (`query_sql_on`) looks at it.
    cancel: Arc<AtomicBool>,
    /// The cloned connection's, which a stopped read is interrupted through.
    handle: Arc<InterruptHandle>,
    phase: Mutex<Phase>,
    /// A write that told the window something changed ran.
    wrote: AtomicBool,
}

impl Control {
    fn new(handle: Arc<InterruptHandle>) -> Control {
        Control {
            why: Mutex::new(None),
            cancel: Arc::new(AtomicBool::new(false)),
            handle,
            phase: Mutex::new(Phase::default()),
            wrote: AtomicBool::new(false),
        }
    }

    fn why(&self) -> Option<Why> {
        *lock(&self.why)
    }

    /// Stop the request for `why` (the first reason stands): its flag is
    /// set, and a running read is interrupted, again and again, until it
    /// returns.
    fn trip(&self, why: Why) {
        lock(&self.why).get_or_insert(why);
        self.cancel.store(true, Ordering::SeqCst);
        // `why` is set before the phase is looked at, and a read starts only
        // under the phase's lock after checking `why`: a read either never
        // starts or is interrupted here.
        let mut phase = lock(&self.phase);
        if phase.reading && phase.interrupter.is_none() {
            phase.interrupter = Some(Interrupter::start(self.handle.clone()));
        }
    }

    /// A read may start: `false` once the request was stopped.
    fn begin_read(&self) -> bool {
        let mut phase = lock(&self.phase);
        if self.why().is_some() {
            return false;
        }
        phase.reading = true;
        true
    }

    /// The read returned; nothing interrupts the connection after this.
    fn end_read(&self) {
        let interrupter = {
            let mut phase = lock(&self.phase);
            phase.reading = false;
            phase.interrupter.take()
        };
        if let Some(i) = interrupter {
            i.finish();
        }
    }
}

/// Ends a read's phase when dropped, also by a panic.
struct Reading<'a>(&'a Control);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        self.0.end_read();
    }
}

/// Stops the request for its time limit unless dropped first; dropping it
/// waits for its thread, so it never fires after.
struct Watchdog {
    done: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    fn start(seconds: u64, control: Arc<Control>) -> Watchdog {
        let (done, finished) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            if finished.recv_timeout(Duration::from_secs(seconds)) == Err(RecvTimeoutError::Timeout)
            {
                control.trip(Why::Timeout(seconds));
            }
        });
        Watchdog {
            done: Some(done),
            thread: Some(thread),
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        drop(self.done.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// What the worker serves with: the case and how to reach it.
struct Served {
    /// The held case's file, canonicalised.
    case_path: PathBuf,
    /// The connection reads run on, cloned when the case opened.
    read: Mutex<Case>,
    handle: Arc<InterruptHandle>,
    open: Arc<OpenCase>,
    writes: Writes,
    write_wait: Duration,
}

/// One request's way to the held case (`HeldCase`).
struct HeldRequest {
    served: Arc<Served>,
    control: Arc<Control>,
    /// Its read time limit.
    seconds: u64,
}

impl HeldRequest {
    /// Run `work` as a read: on the cloned connection, stopped after the
    /// time limit or by a close. A read that fails once stopped answers why
    /// it was stopped; one that completed answers its result.
    fn reading(
        &self,
        work: impl FnOnce(&Case) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()> {
        if !self.control.begin_read() {
            return Err(self.control.why().map_or_else(
                || EngineError::Refused(CLOSED_WAITING.to_string()),
                |w| w.error(false),
            ));
        }
        let result = {
            let _reading = Reading(&self.control);
            let _watchdog = Watchdog::start(self.seconds, self.control.clone());
            let case = lock(&self.served.read);
            // As every app reader is handed out (`ReaderPool::checkout`): a
            // capped find stopped by an earlier request may have left it not
            // keeping insertion order.
            oxl_engine::restore_insertion_order(&case).and_then(|()| work(&case))
        };
        match (result, self.control.why()) {
            (Err(_), Some(why)) => Err(why.error(true)),
            (result, _) => result,
        }
    }
}

impl HeldCase for HeldRequest {
    fn case_path(&self) -> &Path {
        &self.served.case_path
    }

    fn read(
        &self,
        work: &mut dyn FnMut(&Case) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()> {
        self.reading(|case| work(case))
    }

    fn write(
        &self,
        kinds: &[&str],
        work: &mut dyn FnMut(&mut Case) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()> {
        let served = &self.served;
        let stopped = || self.control.why().is_some();
        match served
            .writes
            .write_waiting(&served.open, kinds, served.write_wait, &stopped, |c| {
                work(c)
            }) {
            Ok(()) => {
                if !kinds.is_empty() {
                    self.control.wrote.store(true, Ordering::SeqCst);
                }
                Ok(())
            }
            Err(WriteStop::Stopped | WriteStop::Closed) => {
                Err(EngineError::Refused(CLOSED_WAITING.to_string()))
            }
            Err(WriteStop::TimedOut) => Err(EngineError::CaseLocked(served.case_path.clone())),
            Err(WriteStop::Failed(e)) => {
                // A refusal that kept its write told the window so.
                if e.wrote() && !kinds.is_empty() {
                    self.control.wrote.store(true, Ordering::SeqCst);
                }
                Err(e)
            }
        }
    }

    fn sql(
        &self,
        work: &mut dyn FnMut(&Case, &Arc<AtomicBool>) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()> {
        let cancel = self.control.cancel.clone();
        self.reading(|case| work(case, &cancel))
    }
}

/// The sending end of a request's connection. Non-blocking underneath, so a
/// send to a client that stopped reading gives up after `SEND_STALL`, or at
/// once when a stop cuts it (Windows wakes no blocked send when another
/// thread shuts the socket down).
struct Sender {
    stream: TcpStream,
    cut: Arc<AtomicBool>,
}

impl Sender {
    fn new(stream: TcpStream, cut: Arc<AtomicBool>) -> io::Result<Sender> {
        stream.set_nonblocking(true)?;
        Ok(Sender { stream, cut })
    }

    fn try_clone(&self) -> io::Result<Sender> {
        Ok(Sender {
            stream: self.stream.try_clone()?,
            cut: self.cut.clone(),
        })
    }
}

impl Write for Sender {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let started = Instant::now();
        loop {
            match self.stream.write(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if self.cut.load(Ordering::SeqCst) {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    if started.elapsed() >= SEND_STALL {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                done => return done,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Reads no later than `deadline`, however slowly the bytes come.
struct Deadline {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// What the listener, the handshakes, the worker and a stop share.
struct Shared {
    stopping: AtomicBool,
    queue: Mutex<VecDeque<Job>>,
    wake: Condvar,
    /// Connections accepted and not yet taken by the worker.
    waiting: AtomicUsize,
    /// The request the worker runs now.
    running: Mutex<Option<Arc<Control>>>,
    /// Its connection, which a stop cuts when its answer stalls.
    current: Mutex<Option<TcpStream>>,
    /// Set by a stop that gave up on a stalled answer.
    cut: Arc<AtomicBool>,
    log: Arc<ActivityLog>,
    writes: Writes,
    /// The open case's display zone as the app last read it (after its
    /// open and every write, the window's or the bridge's): the log's times
    /// are shown on its clock.
    zone: Arc<Mutex<String>>,
}

impl Shared {
    /// Answer `job`, which never ran because the case is closing.
    fn refuse_closed(&self, job: Job) {
        let Ok(mut sender) = Sender::new(job.stream, self.cut.clone()) else {
            return;
        };
        let args = program_args(&job.req);
        let info = oxl_cli::request_command(&args);
        let command = command_of(info.as_ref());
        let compact = is_compact(&job.req);
        if job.req.version != VERSION {
            answer(&mut sender, &command, compact, &version_refusal(&job.req));
            return;
        }
        answer_logged(
            &mut sender,
            &command,
            compact,
            &EngineError::Refused(CLOSED_WAITING.to_string()),
            |code| self.record(job.arrived, &job.req, info.as_ref(), code, false),
        );
    }

    /// Log a request answered with `exit`, and announce it.
    fn record(
        &self,
        arrived: Instant,
        req: &Request,
        info: Option<&RequestCommand>,
        exit: u8,
        wrote: bool,
    ) {
        let at = oxl_engine::now_iso();
        let at_shown = shown(&at, &lock(&self.zone));
        let actor = info.and_then(|i| i.actor.as_ref());
        let row = ActivityRow {
            at,
            at_shown,
            actor: actor.map_or_else(|| "unknown".to_string(), Actor::label),
            agent: actor.is_some_and(Actor::is_agent),
            command: command_of(info),
            args: args_text(&req.args),
            exit,
            ms: u64::try_from(arrived.elapsed().as_millis()).unwrap_or(u64::MAX),
            wrote,
        };
        self.log.record(row.clone(), agent_name(actor));
        self.writes.emit(AGENT_ACTIVITY, &row);
    }
}

/// The serving bridge of one open case.
pub struct Bridge {
    shared: Arc<Shared>,
    discovery: Discovery,
    dir: PathBuf,
    accept: Option<JoinHandle<()>>,
    worker: Option<JoinHandle<()>>,
}

impl Bridge {
    /// Serve `open`, just opened: `None` when another app's live bridge
    /// owns the discovery file (it is left alone), or the case is closed
    /// already. The threads start first and the discovery file is written
    /// last, so a bridge that fails to start leaves neither behind.
    pub(crate) fn start(
        config: BridgeConfig,
        open: Arc<OpenCase>,
        writes: Writes,
        log: Arc<ActivityLog>,
    ) -> io::Result<Option<Bridge>> {
        if another_owner_lives(&config.dir) {
            return Ok(None);
        }
        let engine = |e: EngineError| io::Error::other(e.to_string());
        let Some(read) = open.clone_connection().map_err(engine)? else {
            return Ok(None);
        };
        let case_path = std::fs::canonicalize(&open.path)?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let discovery = Discovery {
            port: listener.local_addr()?.port(),
            token: wire::new_token()?,
            case: case_path.clone(),
            pid: std::process::id(),
            version: VERSION.to_string(),
            started: oxl_engine::now_iso(),
        };
        let shared = Arc::new(Shared {
            stopping: AtomicBool::new(false),
            queue: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
            waiting: AtomicUsize::new(0),
            running: Mutex::new(None),
            current: Mutex::new(None),
            cut: Arc::new(AtomicBool::new(false)),
            log,
            writes: writes.clone(),
            zone: open.zone_handle(),
        });
        let served = Arc::new(Served {
            case_path,
            handle: read.interrupt_handle(),
            read: Mutex::new(read),
            open,
            writes,
            write_wait: config.write_wait,
        });
        let mut bridge = Bridge {
            shared: shared.clone(),
            discovery,
            dir: config.dir,
            accept: None,
            worker: None,
        };
        let worker = Worker {
            shared: shared.clone(),
            served,
        };
        bridge.worker = Some(
            std::thread::Builder::new()
                .name("oxidelens-bridge".into())
                .spawn(move || worker.run())?,
        );
        let token = bridge.discovery.token.clone();
        let handshake = config.handshake;
        bridge.accept = Some(
            std::thread::Builder::new()
                .name("oxidelens-bridge-accept".into())
                .spawn(move || accept_loop(listener, shared, token, handshake))?,
        );
        // Dropped on failure, `bridge` stops what did start.
        wire::write_discovery(&bridge.dir, &bridge.discovery)?;
        Ok(Some(bridge))
    }

    pub(crate) fn port(&self) -> u16 {
        self.discovery.port
    }

    /// Whether a request runs, and how many connections wait.
    pub(crate) fn load(&self) -> (bool, usize) {
        (
            lock(&self.shared.running).is_some(),
            self.shared.waiting.load(Ordering::SeqCst),
        )
    }

    /// Stop serving (ruling S4); when this returns the discovery file is
    /// gone, nothing listens, every request has its answer and no
    /// connection to the case is left.
    pub(crate) fn stop(self) {
        drop(self);
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let shared = &self.shared;
        shared.stopping.store(true, Ordering::SeqCst);
        let running = lock(&shared.running).clone();
        if let Some(control) = running {
            control.trip(Why::Closed);
        }
        shared.wake.notify_all();
        // A CLI started from now on finds no file and opens the case itself
        // (and meets the close).
        if let Err(e) = wire::remove_discovery(&self.dir, &self.discovery) {
            eprintln!("the agent bridge's discovery file was not removed: {e}");
        }
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
        if let Some(worker) = self.worker.take() {
            // The stopped request answers within milliseconds; one still
            // going after the grace is stuck sending to a client that stopped
            // reading, so its connection is cut.
            let since = Instant::now();
            while !worker.is_finished() && since.elapsed() < STOP_GRACE {
                std::thread::sleep(Duration::from_millis(10));
            }
            if !worker.is_finished() {
                shared.cut.store(true, Ordering::SeqCst);
                if let Some(s) = lock(&shared.current).as_ref() {
                    let _ = s.shutdown(Shutdown::Both);
                }
            }
            let _ = worker.join();
        }
    }
}

/// Whether the discovery file in `dir` names a bridge that answers: another
/// app's, which this one leaves alone. A damaged file, or one whose port
/// refuses, is stale.
fn another_owner_lives(dir: &Path) -> bool {
    match wire::read_discovery(dir) {
        Ok(Some(d)) => TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], d.port)),
            wire::CONNECT_WAIT,
        )
        .is_ok(),
        _ => false,
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>, token: String, handshake: Duration) {
    while !shared.stopping.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if shared.waiting.fetch_add(1, Ordering::SeqCst) >= MAX_WAITING {
                    shared.waiting.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let (shared, token) = (shared.clone(), token.clone());
                let spawned = std::thread::Builder::new()
                    .name("oxidelens-bridge-conn".into())
                    .spawn({
                        let shared = shared.clone();
                        move || receive(stream, &shared, &token, handshake)
                    });
                if spawned.is_err() {
                    shared.waiting.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => std::thread::sleep(POLL),
        }
    }
}

/// What reading a connection's request came to.
enum Received {
    Request(Request),
    /// No valid token: the connection is closed unanswered.
    Stranger,
    /// The token was this session's and the request is not one (too long,
    /// not JSON, not whole within the handshake): it is answered `invalid`
    /// with an exit code, as every caller holding the token is (ruling
    /// R7-1).
    Malformed(wire::WireError),
}

/// Read one connection's token and request within `limit`.
fn read_received(stream: &TcpStream, token: &str, limit: Duration, arrived: Instant) -> Received {
    let Ok(read_half) = stream
        .set_nonblocking(false)
        .and_then(|()| stream.try_clone())
    else {
        return Received::Stranger;
    };
    let mut reader = BufReader::new(Deadline {
        stream: read_half,
        deadline: arrived + limit,
    });
    // The token line is read here first, with the decoder's own limit, so
    // that a failure can be placed: a whole first line puts every later
    // failure after the token, which `read_request` checks again below.
    let mut first = Vec::new();
    if (&mut reader)
        .take(wire::MAX_TOKEN_LINE as u64)
        .read_until(b'\n', &mut first)
        .is_err()
    {
        return Received::Stranger;
    }
    let whole_line = first.last() == Some(&b'\n');
    let mut again = io::Cursor::new(first).chain(reader);
    let mut again = BufReader::new(&mut again);
    match wire::read_request(&mut again, token) {
        Ok(req) => Received::Request(req),
        Err(wire::WireError::Token | wire::WireError::TokenLine) => Received::Stranger,
        Err(_) if !whole_line => Received::Stranger,
        Err(e) => Received::Malformed(e),
    }
}

/// Answer a request that is not one, then take in what the caller still
/// sends (a bounded amount, briefly) before closing, so the close does not
/// reset the connection over the answer.
fn answer_malformed(stream: TcpStream, e: &wire::WireError, cut: Arc<AtomicBool>) {
    let Ok(mut sender) = Sender::new(stream, cut) else {
        return;
    };
    answer(
        &mut sender,
        "usage",
        false,
        &EngineError::Invalid(e.to_string()),
    );
    let stream = sender.stream;
    let _ = stream.shutdown(Shutdown::Write);
    if stream.set_nonblocking(false).is_ok()
        && stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .is_ok()
    {
        let _ = io::copy(&mut (&stream).take(4 << 20), &mut io::sink());
    }
}

/// Read one connection's token and request within `limit`, and queue it.
/// Without this session's token the connection is closed unanswered; with
/// it, a request that is not one is answered `invalid`. Either way no
/// command runs and nothing is logged.
fn receive(stream: TcpStream, shared: &Shared, token: &str, limit: Duration) {
    let arrived = Instant::now();
    let req = match read_received(&stream, token, limit, arrived) {
        Received::Request(req) => req,
        Received::Stranger => {
            shared.waiting.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        Received::Malformed(e) => {
            answer_malformed(stream, &e, shared.cut.clone());
            shared.waiting.fetch_sub(1, Ordering::SeqCst);
            return;
        }
    };
    let job = Job {
        stream,
        req,
        arrived,
    };
    let mut queue = lock(&shared.queue);
    if shared.stopping.load(Ordering::SeqCst) {
        drop(queue);
        shared.waiting.fetch_sub(1, Ordering::SeqCst);
        shared.refuse_closed(job);
        return;
    }
    queue.push_back(job);
    shared.wake.notify_all();
}

struct Worker {
    shared: Arc<Shared>,
    served: Arc<Served>,
}

/// When the worker ends, also by a panic: the bridge is stopping, and every
/// request still queued is answered.
struct WorkerExit(Arc<Shared>);

impl Drop for WorkerExit {
    fn drop(&mut self) {
        self.0.stopping.store(true, Ordering::SeqCst);
        let rest: Vec<Job> = lock(&self.0.queue).drain(..).collect();
        for job in rest {
            self.0.waiting.fetch_sub(1, Ordering::SeqCst);
            self.0.refuse_closed(job);
        }
    }
}

impl Worker {
    fn run(self) {
        let _exit = WorkerExit(self.shared.clone());
        loop {
            let job = {
                let mut queue = lock(&self.shared.queue);
                loop {
                    if self.shared.stopping.load(Ordering::SeqCst) {
                        break None;
                    }
                    if let Some(job) = queue.pop_front() {
                        break Some(job);
                    }
                    queue = self
                        .shared
                        .wake
                        .wait_timeout(queue, Duration::from_millis(200))
                        .map(|(q, _)| q)
                        .unwrap_or_else(|p| p.into_inner().0);
                }
            };
            let Some(job) = job else { break };
            self.shared.waiting.fetch_sub(1, Ordering::SeqCst);
            self.serve(job);
        }
    }

    fn serve(&self, job: Job) {
        let Job {
            stream,
            req,
            arrived,
        } = job;
        let Ok(mut sender) = Sender::new(stream, self.shared.cut.clone()) else {
            return;
        };
        *lock(&self.shared.current) = sender.stream.try_clone().ok();
        let args = program_args(&req);
        let info = oxl_cli::request_command(&args);
        let command = command_of(info.as_ref());
        let compact = is_compact(&req);
        if req.version != VERSION {
            // Another build's request is answered, and not logged: what it
            // asks for is read by this build's grammar, which may not be its.
            answer(&mut sender, &command, compact, &version_refusal(&req));
            *lock(&self.shared.current) = None;
            return;
        }
        let actor = info.as_ref().and_then(|i| i.actor.as_ref());
        self.shared.log.begin(agent_name(actor));
        let control = Arc::new(Control::new(self.served.handle.clone()));
        // Running is set before stopping is looked at, and a stop sets
        // stopping before it looks at what runs: this request either sees
        // the stop or is stopped by it.
        *lock(&self.shared.running) = Some(control.clone());
        // The request is logged before its exit code is sent, so a client
        // that has its answer finds the request in the log.
        let log = |code: u8| {
            let wrote = control.wrote.load(Ordering::SeqCst);
            self.shared
                .record(arrived, &req, info.as_ref(), code, wrote);
        };
        if self.shared.stopping.load(Ordering::SeqCst) {
            answer_logged(
                &mut sender,
                &command,
                compact,
                &EngineError::Refused(CLOSED_WAITING.to_string()),
                log,
            );
        } else {
            self.execute(&req, args, &control, &sender, log);
        }
        *lock(&self.shared.running) = None;
        *lock(&self.shared.current) = None;
    }

    /// Run the request's command line on the held case, its stdout and
    /// stderr sent as frames, then `log` its exit code and end the answer
    /// with it.
    fn execute(
        &self,
        req: &Request,
        args: Vec<OsString>,
        control: &Arc<Control>,
        sender: &Sender,
        log: impl FnOnce(u8),
    ) {
        let (seconds, note) = read_limit(&req.env);
        let held = Arc::new(HeldRequest {
            served: self.served.clone(),
            control: control.clone(),
            seconds,
        });
        let (Ok(out), Ok(err), Ok(mut end)) =
            (sender.try_clone(), sender.try_clone(), sender.try_clone())
        else {
            log(internal_exit());
            return;
        };
        let mut out = BufWriter::new(FrameWriter::new(out, OUT));
        let mut err = BufWriter::new(FrameWriter::new(err, ERR));
        if let Some(note) = note {
            let _ = writeln!(err, "{note}");
        }
        // `run_with` turns a panic in a command into its envelope; one
        // anywhere else still ends the answer with a code.
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            oxl_cli::run_with(args, &mut out, &mut err, CaseAccess::Held(held))
        }))
        .unwrap_or(oxl_cli::envelope::PANIC_EXIT);
        // A client that went away is told nothing more; the code is still
        // logged.
        let _ = out.flush();
        let _ = err.flush();
        let code = u8::try_from(code).unwrap_or_else(|_| internal_exit());
        log(code);
        let _ = wire::write_frame(&mut end, EXIT, &[code]);
        let _ = end.flush();
    }
}

/// The exit code of `internal`.
fn internal_exit() -> u8 {
    let code = oxl_cli::envelope::exit_code(&EngineError::Internal(String::new()));
    u8::try_from(code).unwrap_or(u8::MAX)
}

/// Answer `e` as the CLI would (its envelope on stdout, then its exit
/// code), without running anything; the code.
fn answer(sender: &mut Sender, command: &str, compact: bool, e: &EngineError) -> u8 {
    answer_logged(sender, command, compact, e, |_| {})
}

/// `answer`, calling `log` with the exit code before it is sent.
fn answer_logged(
    sender: &mut Sender,
    command: &str,
    compact: bool,
    e: &EngineError,
    log: impl FnOnce(u8),
) -> u8 {
    let doc = oxl_cli::envelope::err(command, e);
    let text = if compact {
        doc.to_string()
    } else {
        serde_json::to_string_pretty(&doc).unwrap_or_else(|_| doc.to_string())
    };
    let code = u8::try_from(oxl_cli::envelope::exit_code(e)).unwrap_or_else(|_| internal_exit());
    // A client that went away cannot be told.
    let _ = wire::write_frame(sender, OUT, format!("{text}\n").as_bytes());
    log(code);
    let _ = wire::write_frame(sender, EXIT, &[code]);
    let _ = sender.flush();
    code
}

fn version_refusal(req: &Request) -> EngineError {
    EngineError::Refused(format!(
        "this oxidelens is {} and the app is {VERSION}; use the app's own binary",
        req.version
    ))
}

/// The request's command line as `run_with` takes it: the program first.
fn program_args(req: &Request) -> Vec<OsString> {
    std::iter::once(OsString::from("oxidelens"))
        .chain(req.args.iter().map(OsString::from))
        .collect()
}

fn is_compact(req: &Request) -> bool {
    req.args.iter().any(|a| a == "--json")
}

/// The command path an answer and a log row name: `usage` for a line that
/// does not parse.
fn command_of(info: Option<&RequestCommand>) -> String {
    info.map_or_else(|| "usage".to_string(), |i| i.path.clone())
}

fn agent_name(actor: Option<&Actor>) -> Option<&str> {
    match actor {
        Some(Actor::Agent(name)) => Some(name),
        _ => None,
    }
}

/// The arguments as one line: each as sent, quoted when it is empty or
/// holds a space or a quote.
fn args_text(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.is_empty() || a.chars().any(|c| c.is_whitespace() || c == '"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The read time limit `env` sets (`OXIDELENS_BRIDGE_TIMEOUT`), and the
/// note that says a value was ignored.
fn read_limit(env: &BTreeMap<String, String>) -> (u64, Option<String>) {
    let Some(value) = env.get(TIMEOUT_VAR) else {
        return (READ_SECONDS_DEFAULT, None);
    };
    match value.trim().parse::<u64>() {
        Ok(n) if (1..=READ_SECONDS_MAX).contains(&n) => (n, None),
        _ => (
            READ_SECONDS_DEFAULT,
            Some(format!(
                "note: {TIMEOUT_VAR} is not a whole number of seconds from 1 to \
                 {READ_SECONDS_MAX}; it is ignored, and a read stops after \
                 {READ_SECONDS_DEFAULT} s"
            )),
        ),
    }
}

pub mod commands {
    use super::BridgeStatus;
    use crate::state::AppState;
    use tauri::State;

    #[tauri::command(async)]
    pub fn bridge_status(state: State<'_, AppState>) -> BridgeStatus {
        super::bridge_status(&state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_read_limit_is_the_variable_within_its_range() {
        let env = |v: &str| BTreeMap::from([(TIMEOUT_VAR.to_string(), v.to_string())]);
        assert_eq!(read_limit(&BTreeMap::new()), (120, None));
        assert_eq!(read_limit(&env("1")), (1, None));
        assert_eq!(read_limit(&env(" 86400 ")), (86_400, None));
        for bad in ["0", "86401", "-1", "1.5", "", "x", "18446744073709551616"] {
            let (n, note) = read_limit(&env(bad));
            assert_eq!(n, 120, "{bad:?}");
            assert!(note.unwrap().contains(TIMEOUT_VAR), "{bad:?}");
        }
    }

    #[test]
    fn arguments_are_logged_as_one_line() {
        let args: Vec<String> = ["mark", "set", "", "a b", "say \"x\""]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(args_text(&args), r#"mark set "" "a b" "say \"x\"""#);
    }

    #[test]
    fn a_time_is_shown_on_the_zones_clock() {
        assert_eq!(
            shown("2026-12-07T10:22:33.123456Z", "UTC"),
            "2026-12-07 10:22:33"
        );
        assert_eq!(
            shown("2026-12-07T10:22:33.123456Z", "America/New_York"),
            "2026-12-07 05:22:33"
        );
        assert_eq!(
            shown("2026-12-07T10:22:33.123456Z", "Nowhere/x"),
            "2026-12-07 10:22:33"
        );
    }
}
