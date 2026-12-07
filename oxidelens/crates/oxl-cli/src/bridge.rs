//! The agent bridge's wire format, its discovery file and the CLI's
//! forwarding client (rulings S1–S3). The app serves; the CLI asks.
//!
//! While the desktop app holds a case open it listens on `127.0.0.1` and
//! writes `bridge.json` ([`Discovery`]) in the per-user data directory. A
//! request is one connection:
//!
//! 1. the session token as 64 lower-case hex characters on the first line
//!    (at most [`MAX_TOKEN_LINE`] bytes with its line end);
//! 2. the [`Request`] as one JSON line (at most [`MAX_REQUEST_LINE`] bytes).
//!
//! The app answers with frames, each a kind byte, a big-endian `u32` length
//! and the bytes: stdout ([`OUT`]), stderr ([`ERR`]), and last the exit
//! code ([`EXIT`], one byte). A wrong or missing token is closed with no
//! answer.
//!
//! The client sends a request only when the discovery file names the very
//! case `--case` names and its port answers (ruling S3). Before the
//! connection is made, anything that goes wrong sends the command direct;
//! after it, nothing does, since the app may already have run it.

use crate::args::Cli;
use clap::parser::ValueSource;
use clap::{ArgMatches, CommandFactory};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The discovery file's name inside [`discovery_dir`].
pub const DISCOVERY_FILE: &str = "bridge.json";
/// Bytes of a session token; it travels as twice as many hex characters.
pub const TOKEN_BYTES: usize = 32;
/// The longest token line read, its line end (`\r\n`) included.
pub const MAX_TOKEN_LINE: usize = 2 * TOKEN_BYTES + 2;
/// The longest request line read, its `\n` not included.
pub const MAX_REQUEST_LINE: usize = 1 << 20;

/// Frame kinds: stdout, stderr, and the exit code that ends an answer.
pub const OUT: u8 = 1;
pub const ERR: u8 = 2;
pub const EXIT: u8 = 3;

/// The version both sides must share: the CLI and the app of one build.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How long the client waits for the app's port to answer (ruling S3).
pub const CONNECT_WAIT: Duration = Duration::from_secs(2);
/// The most an app may wait for its write gate (ruling S4): part of how
/// long the client waits for an answer.
pub const WRITE_WAIT: Duration = Duration::from_secs(30);
/// The read time limit the app applies when `OXIDELENS_BRIDGE_TIMEOUT` is
/// unset or out of range, and the most it may be (ruling S4).
pub const READ_SECONDS_DEFAULT: u64 = 120;
pub const READ_SECONDS_MAX: u64 = 86_400;

/// The most bytes a `FrameWriter` puts in one frame.
pub const FRAME_CHUNK: usize = 1 << 20;
/// The largest frame the client accepts: far over `FRAME_CHUNK`, and a bound
/// on what a length read from the wire can make it allocate.
pub const MAX_FRAME: u32 = 64 << 20;

/// The largest discovery file read: a few hundred bytes are written.
const MAX_DISCOVERY: u64 = 64 << 10;

/// The note the client prints when it finds the app gone (ruling S3).
pub const STALE_NOTE: &str = "note: the app's bridge file is stale; opening the case directly";

/// What the app writes when it opens a case: where to reach it and the
/// token that proves a caller may.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovery {
    pub port: u16,
    /// [`TOKEN_BYTES`] random bytes as hex, new for every case open.
    pub token: String,
    /// The open case, canonicalised.
    pub case: PathBuf,
    pub pid: u32,
    pub version: String,
    /// When the app started serving, as UTC text (`oxl_engine::now_iso`).
    pub started: String,
}

/// One command line for the app to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: String,
    /// The arguments after the program name. Every path in them, and every
    /// `@file`, is already absolute against `cwd`; `--case` and `--as` are
    /// written out even when the environment gave them.
    pub args: Vec<String>,
    /// The CLI's working directory, absolute.
    pub cwd: PathBuf,
    /// The CLI's `OXIDELENS_*` variables and nothing else.
    pub env: BTreeMap<String, String>,
}

/// Why a request was not read. The server closes the connection on any of
/// them, answering nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The stream ended before a whole request.
    Closed,
    /// The token line is longer than [`MAX_TOKEN_LINE`] or never ends.
    TokenLine,
    /// The token is not this session's.
    Token,
    /// The request line is longer than [`MAX_REQUEST_LINE`] or never ends.
    RequestLine,
    /// The request line is not a `Request`.
    Json(String),
    /// The request is well-formed JSON with a value no request may hold.
    Invalid(&'static str),
    /// Reading failed.
    Io(io::ErrorKind),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::Closed => write!(f, "the connection ended before a request"),
            WireError::TokenLine => write!(f, "the token line is too long"),
            WireError::Token => write!(f, "the token is wrong"),
            WireError::RequestLine => write!(f, "the request line is too long"),
            WireError::Json(e) => write!(f, "the request is not valid: {e}"),
            WireError::Invalid(why) => write!(f, "the request is not valid: {why}"),
            WireError::Io(kind) => write!(f, "reading the request failed: {kind}"),
        }
    }
}

impl std::error::Error for WireError {}

/// A fresh session token: [`TOKEN_BYTES`] bytes from the operating system's
/// random source, as lower-case hex.
pub fn new_token() -> io::Result<String> {
    let mut bytes = [0u8; TOKEN_BYTES];
    fill_random(&mut bytes)?;
    Ok(hex(&bytes))
}

/// `bytes` filled from the operating system's random source.
fn fill_random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|e| io::Error::other(e.to_string()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_token(text: &[u8]) -> bool {
    text.len() == 2 * TOKEN_BYTES && text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Equal in time that does not depend on where `a` and `b` differ.
fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One line of at most `max` bytes, its `\n` included, without the line
/// end; `None` when no `\n` comes within `max` bytes. Reads no further than
/// `max` bytes either way.
fn read_line(r: &mut impl BufRead, max: usize) -> Result<Option<Vec<u8>>, WireError> {
    let mut line = Vec::new();
    r.by_ref()
        .take(max as u64)
        .read_until(b'\n', &mut line)
        .map_err(|e| WireError::Io(e.kind()))?;
    if line.is_empty() {
        return Err(WireError::Closed);
    }
    if line.pop() != Some(b'\n') {
        return Ok(None);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(line))
}

/// Read one request from `r`, the server's side of a connection, for the
/// session whose token is `token`. Total: any input gives a request or a
/// `WireError`, and never more than [`MAX_TOKEN_LINE`] bytes are read before
/// the token is checked, so the request of a caller without it is never
/// read at all.
pub fn read_request(r: &mut impl BufRead, token: &str) -> Result<Request, WireError> {
    let given = read_line(r, MAX_TOKEN_LINE)?.ok_or(WireError::TokenLine)?;
    if !is_token(token.as_bytes()) || !is_token(&given) || !same_bytes(&given, token.as_bytes()) {
        return Err(WireError::Token);
    }
    let line = read_line(r, MAX_REQUEST_LINE + 1)?.ok_or(WireError::RequestLine)?;
    let request: Request =
        serde_json::from_slice(&line).map_err(|e| WireError::Json(e.to_string()))?;
    check_request(&request)?;
    Ok(request)
}

fn check_request(req: &Request) -> Result<(), WireError> {
    let nul = |s: &str| s.contains('\0');
    if req.args.iter().any(|a| nul(a)) {
        return Err(WireError::Invalid("an argument holds NUL"));
    }
    let cwd = req.cwd.to_string_lossy();
    if nul(&cwd) || !req.cwd.is_absolute() {
        return Err(WireError::Invalid(
            "the working directory is not an absolute path",
        ));
    }
    for (name, value) in &req.env {
        if !name.starts_with("OXIDELENS_") {
            return Err(WireError::Invalid("a variable is not OXIDELENS_*"));
        }
        if nul(name) || nul(value) {
            return Err(WireError::Invalid("a variable holds NUL"));
        }
    }
    Ok(())
}

/// Write the token line and `req`'s line, as the client does.
pub fn write_request(w: &mut dyn Write, token: &str, req: &Request) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(token.len() + 256);
    bytes.extend_from_slice(token.as_bytes());
    bytes.push(b'\n');
    serde_json::to_writer(&mut bytes, req).map_err(io::Error::other)?;
    bytes.push(b'\n');
    w.write_all(&bytes)?;
    w.flush()
}

/// Write one frame of `kind`.
pub fn write_frame(w: &mut dyn Write, kind: u8, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&len.to_be_bytes());
    w.write_all(&head)?;
    w.write_all(bytes)
}

/// Read one frame; `None` when the stream ends cleanly between frames. A
/// frame cut short, or longer than [`MAX_FRAME`], is an error.
pub fn read_frame(r: &mut dyn Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut kind = [0u8; 1];
    loop {
        match r.read(&mut kind) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the app's answer holds a frame too large",
        ));
    }
    let mut bytes = Vec::new();
    r.take(u64::from(len)).read_to_end(&mut bytes)?;
    if bytes.len() != len as usize {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some((kind[0], bytes)))
}

/// A `Write` that sends what is written to it as frames of one kind, at
/// most [`FRAME_CHUNK`] bytes each. After one failed send every later write
/// fails at once: a client that went away is not waited for again.
pub struct FrameWriter<W: Write> {
    inner: W,
    kind: u8,
    failed: bool,
}

impl<W: Write> FrameWriter<W> {
    pub fn new(inner: W, kind: u8) -> FrameWriter<W> {
        FrameWriter {
            inner,
            kind,
            failed: false,
        }
    }

    /// The stream the frames go to.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let chunk = &buf[..buf.len().min(FRAME_CHUNK)];
        if !chunk.is_empty() {
            if let Err(e) = write_frame(&mut self.inner, self.kind, chunk) {
                self.failed = true;
                return Err(e);
            }
        }
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.inner.flush()
    }
}

// ---- discovery ----

/// The directory of the discovery file (ruling S2): `OxideLens` in
/// `%LOCALAPPDATA%` on Windows; `~/Library/Application Support/OxideLens`
/// on macOS; `oxidelens` in `$XDG_DATA_HOME` or `~/.local/share` elsewhere.
/// On Unix only, `OXIDELENS_BRIDGE_DIR` overrides it. `None` when the
/// variable it comes from is unset or not absolute.
pub fn discovery_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(dir) = std::env::var_os("OXIDELENS_BRIDGE_DIR").filter(|d| !d.is_empty()) {
        let dir = PathBuf::from(dir);
        return dir.is_absolute().then_some(dir);
    }
    platform_dir()
}

fn absolute_var(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

#[cfg(windows)]
fn platform_dir() -> Option<PathBuf> {
    absolute_var("LOCALAPPDATA").map(|d| d.join("OxideLens"))
}

#[cfg(target_os = "macos")]
fn platform_dir() -> Option<PathBuf> {
    absolute_var("HOME").map(|h| h.join("Library/Application Support/OxideLens"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_dir() -> Option<PathBuf> {
    absolute_var("XDG_DATA_HOME")
        .or_else(|| absolute_var("HOME").map(|h| h.join(".local/share")))
        .map(|d| d.join("oxidelens"))
}

#[cfg(not(any(unix, windows)))]
fn platform_dir() -> Option<PathBuf> {
    None
}

/// Write `d` as `dir/bridge.json`, replacing any earlier file in one
/// rename, so a reader sees the old file or the new one and never part of
/// either. On Unix the file is 0600 and a directory made here 0700; on
/// Windows the per-user profile directory already keeps it to this user.
pub fn write_discovery(dir: &Path, d: &Discovery) -> io::Result<()> {
    create_private_dir(dir)?;
    let mut suffix = [0u8; 8];
    fill_random(&mut suffix)?;
    let tmp = dir.join(format!(
        ".{DISCOVERY_FILE}.{}.{}",
        std::process::id(),
        hex(&suffix)
    ));
    let written = (|| {
        let mut f = private_file(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(d).map_err(io::Error::other)?)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join(DISCOVERY_FILE))
    })();
    if written.is_err() {
        // The write failed; a leftover temporary file is all there is to
        // tidy, and failing to tidy it changes nothing for the caller.
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// The discovery file in `dir`: `None` when there is none, an error when
/// it cannot be read or is not a discovery.
pub fn read_discovery(dir: &Path) -> io::Result<Option<Discovery>> {
    read_discovery_file(&dir.join(DISCOVERY_FILE))
}

fn read_discovery_file(path: &Path) -> io::Result<Option<Discovery>> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_DISCOVERY + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_DISCOVERY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the bridge file is too large",
        ));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Delete `dir/bridge.json` when it still holds `d`'s token: another app
/// may have replaced it since, and its file is not this one's to remove.
///
/// The file is first renamed to a name of this call's own, so that the
/// file whose token is checked is the very file deleted: a replacement
/// written meanwhile lands at `bridge.json` and is never touched. A file
/// that is not this one's is put back, unless a newer one has taken its
/// place since, which then stands and the old one is dropped.
pub fn remove_discovery(dir: &Path, d: &Discovery) -> io::Result<()> {
    remove_discovery_between(
        dir,
        d,
        &mut || {},
        |from, to| std::fs::hard_link(from, to),
        copy_new,
    )
}

/// `remove_discovery`, calling `between` once the file is set aside (for a
/// test to write a newer file there), and putting another owner's file back
/// with `link`, else `copy`: neither may ever replace an existing file.
fn remove_discovery_between(
    dir: &Path,
    d: &Discovery,
    between: &mut dyn FnMut(),
    link: fn(&Path, &Path) -> io::Result<()>,
    copy: fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let live = dir.join(DISCOVERY_FILE);
    let mut suffix = [0u8; 8];
    fill_random(&mut suffix)?;
    let aside = dir.join(format!(
        ".{DISCOVERY_FILE}.removing.{}.{}",
        std::process::id(),
        hex(&suffix)
    ));
    match std::fs::rename(&live, &aside) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    }
    between();
    let ours = read_discovery_file(&aside)
        .ok()
        .flatten()
        .is_some_and(|found| same_bytes(found.token.as_bytes(), d.token.as_bytes()));
    if ours {
        return std::fs::remove_file(&aside);
    }
    // Another owner's file (or a damaged one, which is nobody's to remove)
    // goes back only where nothing is: never over a newer file published
    // meanwhile, which then stands. Both ways of putting it back refuse an
    // existing target in the same step that creates it.
    let restored = match link(&aside, &live) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => copy(&aside, &live),
        other => other,
    };
    match restored {
        Ok(()) => std::fs::remove_file(&aside),
        // A newer file stands; the old one it replaced is dropped.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => std::fs::remove_file(&aside),
        // Neither way could put it back: it is left set aside, whole, and
        // the caller hears why. Nothing at `bridge.json` is touched.
        Err(e) => Err(e),
    }
}

/// `from`'s bytes to `to`, which is created here and must not exist.
fn copy_new(from: &Path, to: &Path) -> io::Result<()> {
    let bytes = std::fs::read(from)?;
    let mut f = private_file(to)?;
    let written = f.write_all(&bytes).and_then(|()| f.sync_all());
    if written.is_err() {
        drop(f);
        // The file made here is only part of the copy: nobody else's.
        let _ = std::fs::remove_file(to);
    }
    written
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if dir.is_dir() {
        // A directory made earlier, by anyone, with wider permissions is
        // narrowed: the token file must sit where only this user can list it.
        let mode = std::fs::metadata(dir)?.permissions().mode() & 0o777;
        if mode != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn private_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_file(path: &Path) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

// ---- the client ----

/// How long the client waits for an answer: the read time limit the app
/// applies (`OXIDELENS_BRIDGE_TIMEOUT` as the app reads it), the most a
/// write waits for the gate, and 30 s more. An app silent past that is
/// given up on, so the CLI never hangs.
pub fn answer_timeout(env: &BTreeMap<String, String>) -> Duration {
    let read = env
        .get("OXIDELENS_BRIDGE_TIMEOUT")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|s| (1..=READ_SECONDS_MAX).contains(s))
        .unwrap_or(READ_SECONDS_DEFAULT);
    Duration::from_secs(read) + WRITE_WAIT + Duration::from_secs(30)
}

/// Why a forwarded command has no exit code from the app. Only
/// `NotConnected` lets the command run direct: it is decided by the connect
/// alone, before anything was sent, never by an error kind a later step
/// could also produce.
#[derive(Debug)]
pub enum ForwardError {
    /// No connection within [`CONNECT_WAIT`]: the app is gone, and nothing
    /// was sent.
    NotConnected(io::Error),
    /// After the connection was made, the bridge failed: no whole answer.
    /// The app may have run the command.
    Bridge(io::Error),
    /// The answer could not be written to this process's stdout or stderr.
    /// The app ran the command.
    LocalWrite(io::Error),
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForwardError::NotConnected(e) => write!(f, "the app's bridge is not reachable: {e}"),
            ForwardError::Bridge(e) => write!(f, "{e}"),
            ForwardError::LocalWrite(e) => {
                write!(f, "the app's answer could not be written here: {e}")
            }
        }
    }
}

impl std::error::Error for ForwardError {}

/// Send `req` to the bridge `d` names and copy its answer into `out` and
/// `err`; the exit code it ends with, or why there is none
/// ([`ForwardError`]). A failure to write the answer to `out` or `err` is
/// an error, never the app's code.
pub fn forward(
    d: &Discovery,
    req: &Request,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<u8, ForwardError> {
    let stream = connect(d).map_err(ForwardError::NotConnected)?;
    exchange(stream, &d.token, req, out, err)
}

/// A connection to the app's port on this machine, within [`CONNECT_WAIT`].
fn connect(d: &Discovery) -> io::Result<TcpStream> {
    let addr = SocketAddr::from(([127, 0, 0, 1], d.port));
    TcpStream::connect_timeout(&addr, CONNECT_WAIT)
}

fn exchange(
    stream: TcpStream,
    token: &str,
    req: &Request,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<u8, ForwardError> {
    let bridge = ForwardError::Bridge;
    // Small writes either way; a failure to set it changes only latency.
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(answer_timeout(&req.env)))
        .map_err(bridge)?;
    stream.set_write_timeout(Some(WRITE_WAIT)).map_err(bridge)?;
    let mut w = &stream;
    write_request(&mut w, token, req).map_err(bridge)?;
    let mut r = io::BufReader::new(&stream);
    loop {
        match read_frame(&mut r).map_err(bridge)? {
            // An answer that could not be passed on is not delivered, whatever
            // code the app ends it with.
            Some((OUT, bytes)) => out
                .write_all(&bytes)
                .and_then(|()| out.flush())
                .map_err(ForwardError::LocalWrite)?,
            Some((ERR, bytes)) => err
                .write_all(&bytes)
                .and_then(|()| err.flush())
                .map_err(ForwardError::LocalWrite)?,
            Some((EXIT, bytes)) if bytes.len() == 1 => return Ok(bytes[0]),
            Some(_) => {
                return Err(bridge(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the app's answer holds a frame this client does not know",
                )))
            }
            None => {
                return Err(bridge(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "the app closed the connection without an answer",
                )))
            }
        }
    }
}

/// Where a command line goes.
pub(crate) enum Route {
    /// Run in this process; `stale` when a discovery file was found but its
    /// app is gone, which the user is told.
    Direct { stale: bool },
    /// Send to the app `discovery` names. `request` is the error that stops
    /// it from being sent when the command line cannot travel as it is.
    Forward {
        command: String,
        discovery: Box<Discovery>,
        request: Box<Result<Request, String>>,
    },
}

/// Decide where `args` (the first is the program name) runs: forwarded
/// only when it parses, is not a command that never is, names a case,
/// and that case is the one the discovery file names (ruling S3).
pub(crate) fn route(args: &[OsString]) -> Route {
    let direct = Route::Direct { stale: false };
    let Ok(parsed) = crate::parse(args, true) else {
        return direct;
    };
    if crate::NEVER_FORWARDED.contains(&parsed.path.as_str()) {
        return direct;
    }
    let Some(case) = parsed.cli.case.as_deref() else {
        return direct;
    };
    let Some(dir) = discovery_dir() else {
        return direct;
    };
    let discovery = match read_discovery(&dir) {
        Ok(Some(d)) => d,
        Ok(None) => return direct,
        // A file there that is no discovery: no app can be reached by it.
        Err(_) => return Route::Direct { stale: true },
    };
    let Ok(cwd) = std::env::current_dir() else {
        return direct;
    };
    let Ok(canonical) = std::fs::canonicalize(cwd.join(case)) else {
        return direct;
    };
    if discovery.case != canonical {
        return direct;
    }
    Route::Forward {
        request: Box::new(request(args, &parsed.matches, &cwd, &canonical)),
        command: parsed.path,
        discovery: Box::new(discovery),
    }
}

/// Whether the app `d` names answers on its port. Used only when a command
/// cannot be sent, to tell a stale file from a live app.
pub(crate) fn answers(d: &Discovery) -> bool {
    connect(d).is_ok()
}

/// The request for `args`: the arguments after the program name, made
/// absolute against `cwd`, with `--case` (as `case`, canonical) and `--as`
/// written out when the environment gave them; the `OXIDELENS_*`
/// variables. An error when the command line cannot travel as it is.
fn request(
    args: &[OsString],
    matches: &ArgMatches,
    cwd: &Path,
    case: &Path,
) -> std::result::Result<Request, String> {
    let mut given = Vec::with_capacity(args.len() + 2);
    for a in args.iter().skip(1) {
        given.push(
            a.to_str()
                .ok_or("an argument is not valid UTF-8")?
                .to_string(),
        );
    }
    // From the environment: written out, so the app reads none.
    let mut front = Vec::new();
    if matches.value_source("case") == Some(ValueSource::EnvVariable) {
        let case = case.to_str().ok_or("the case path is not valid UTF-8")?;
        front.push(format!("--case={case}"));
    }
    if matches.value_source("actor") == Some(ValueSource::EnvVariable) {
        if let Some(actor) = matches.get_one::<String>("actor") {
            front.push(format!("--as={actor}"));
        }
    }
    front.extend(given);
    let sent = absolute_args(&front, cwd);
    check_rewrite(&front, &sent, cwd)?;
    let mut env = BTreeMap::new();
    for (name, value) in std::env::vars_os() {
        let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
            continue;
        };
        if !name.starts_with("OXIDELENS_") {
            continue;
        }
        let value = if name == "OXIDELENS_CASE" {
            absolute(value, cwd)
        } else {
            value.to_string()
        };
        env.insert(name.to_string(), value);
    }
    Ok(Request {
        version: VERSION.to_string(),
        args: sent,
        cwd: cwd.to_path_buf(),
        env,
    })
}

/// `value` made absolute against `cwd`; an empty or absolute one as it is.
fn absolute(value: &str, cwd: &Path) -> String {
    let p = Path::new(value);
    if value.is_empty() || p.is_absolute() {
        value.to_string()
    } else {
        cwd.join(p).to_string_lossy().into_owned()
    }
}

/// Whether `arg` names a file: a path, or text that may be `@file`. An
/// argument reads `@file` when its help says so (the convention of
/// `args.rs`, pinned by `at_file_arguments_are_the_ones_that_read_files`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FileArg {
    No,
    Path,
    AtFile,
}

fn file_arg(arg: &clap::Arg) -> FileArg {
    if !arg.get_action().takes_values() {
        return FileArg::No;
    }
    if arg.get_value_parser().type_id() == std::any::TypeId::of::<PathBuf>() {
        return FileArg::Path;
    }
    let help = arg.get_help().map(|h| h.to_string()).unwrap_or_default();
    if help.contains("@file") {
        FileArg::AtFile
    } else {
        FileArg::No
    }
}

fn fix(kind: FileArg, value: &str, cwd: &Path) -> String {
    match kind {
        FileArg::No => value.to_string(),
        FileArg::Path => absolute(value, cwd),
        FileArg::AtFile => match value.strip_prefix('@') {
            Some(path) if !path.is_empty() => format!("@{}", absolute(path, cwd)),
            _ => value.to_string(),
        },
    }
}

/// The built command tree: global options copied into every subcommand.
fn built_command() -> clap::Command {
    let mut cmd = Cli::command();
    cmd.build();
    cmd
}

/// `args` (after the program name) with every file argument made absolute
/// against `cwd`, walked as clap reads this CLI's grammar: long options
/// (`--name value`, `--name=value`), `--`, subcommand names and positional
/// values. The CLI has no short option but `-h` and `-V`, which end
/// parsing and are never forwarded.
fn absolute_args(args: &[String], cwd: &Path) -> Vec<String> {
    let root = built_command();
    let mut cmd = &root;
    let mut out = Vec::with_capacity(args.len());
    let mut positional = 0usize;
    let mut only_positional = false;
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        i += 1;
        if !only_positional && token == "--" {
            only_positional = true;
            out.push(token.clone());
            continue;
        }
        if !only_positional && token.starts_with("--") {
            let (name, inline) = match token[2..].split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (&token[2..], None),
            };
            let arg = cmd.get_arguments().find(|a| a.get_long() == Some(name));
            let kind = arg.map_or(FileArg::No, file_arg);
            let takes = arg.is_some_and(|a| a.get_action().takes_values());
            match inline {
                Some(value) => out.push(format!("--{name}={}", fix(kind, value, cwd))),
                None => {
                    out.push(token.clone());
                    if takes && i < args.len() {
                        out.push(fix(kind, &args[i], cwd));
                        i += 1;
                    }
                }
            }
            continue;
        }
        if !only_positional && positional == 0 {
            if let Some(sub) = cmd.find_subcommand(token) {
                cmd = sub;
                out.push(token.clone());
                continue;
            }
        }
        let positionals: Vec<&clap::Arg> = cmd.get_positionals().collect();
        let arg = positionals
            .get(positional)
            .or_else(|| positionals.last().filter(|a| is_multiple(a)));
        out.push(fix(arg.map_or(FileArg::No, |a| file_arg(a)), token, cwd));
        positional += 1;
    }
    out
}

fn is_multiple(arg: &clap::Arg) -> bool {
    arg.get_num_args().is_some_and(|n| n.max_values() > 1)
}

/// Prove the rewrite changed nothing but file arguments: both command
/// lines parse (without the environment, as the app parses them) to the
/// same command, and every value is the same, a file argument's made
/// absolute. A disagreement means the walk misread the grammar, and the
/// command is not sent rather than sent changed.
fn check_rewrite(given: &[String], sent: &[String], cwd: &Path) -> std::result::Result<(), String> {
    let argv = |list: &[String]| -> Vec<OsString> {
        std::iter::once(OsString::from("oxidelens"))
            .chain(list.iter().map(OsString::from))
            .collect()
    };
    let a = crate::parse(&argv(given), false).map_err(|_| "the command line does not parse")?;
    let b = crate::parse(&argv(sent), false)
        .map_err(|_| "the command line with absolute paths does not parse")?;
    if a.path != b.path {
        return Err("the command line with absolute paths names another command".into());
    }
    same_values(&built_command(), &a.matches, &b.matches, cwd)
        .then_some(())
        .ok_or_else(|| "the command line with absolute paths says something else".into())
}

fn same_values(cmd: &clap::Command, a: &ArgMatches, b: &ArgMatches, cwd: &Path) -> bool {
    for arg in cmd.get_arguments() {
        let id = arg.get_id().as_str();
        let raw = |m: &ArgMatches| -> Option<Vec<String>> {
            m.try_get_raw(id)
                .ok()
                .flatten()
                .map(|v| v.map(|s| s.to_string_lossy().into_owned()).collect())
        };
        let (va, vb) = (raw(a), raw(b));
        let expected = match a.value_source(id) {
            Some(ValueSource::CommandLine) => {
                va.map(|v| v.iter().map(|s| fix(file_arg(arg), s, cwd)).collect())
            }
            _ => va,
        };
        if expected != vb || a.value_source(id) != b.value_source(id) {
            return false;
        }
    }
    match (a.subcommand(), b.subcommand()) {
        (None, None) => true,
        (Some((na, ma)), Some((nb, mb))) if na == nb => cmd
            .find_subcommand(na)
            .is_some_and(|sub| same_values(sub, ma, mb, cwd)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(args: &[&str]) -> Vec<String> {
        let cwd = std::env::temp_dir();
        let given: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let sent = absolute_args(&given, &cwd);
        check_rewrite(&given, &sent, &cwd).unwrap();
        sent
    }

    fn under_cwd(rel: &str) -> String {
        std::env::temp_dir()
            .join(rel)
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn paths_and_at_files_are_made_absolute_and_nothing_else() {
        let sent = abs(&[
            "--case",
            "c.duckdb",
            "entry",
            "add",
            "--title",
            "rel.txt",
            "--description",
            "@d.txt",
        ]);
        assert_eq!(sent[1], under_cwd("c.duckdb"));
        assert_eq!(sent[5], "rel.txt", "a title is text, never a path");
        assert_eq!(sent[7], format!("@{}", under_cwd("d.txt")));

        let sent = abs(&["query", "@q.sql", "--case=c.duckdb", "--limit", "5"]);
        assert_eq!(sent[1], format!("@{}", under_cwd("q.sql")));
        assert_eq!(sent[2], format!("--case={}", under_cwd("c.duckdb")));
        assert_eq!(sent[4], "5");

        // Text that only looks like a file stays as written.
        let sent = abs(&["rows", "evtx", "--search", "@x", "--sort", "a.csv"]);
        assert_eq!(sent, ["rows", "evtx", "--search", "@x", "--sort", "a.csv"]);

        // A positional that is a path, after `--` too.
        let sent = abs(&["notebook", "export", "--", "nb.json"]);
        assert_eq!(sent[3], under_cwd("nb.json"));

        // Absolute paths and the bare `@` stay as they are.
        let a = under_cwd("x.duckdb");
        assert_eq!(abs(&["--case", &a, "mark", "set", "--rows", "@"])[1], a);
    }

    /// The `@file` arguments, by the help-text rule, are exactly those the
    /// commands pass to `text_arg` or `parse_rows`.
    #[test]
    fn at_file_arguments_are_the_ones_that_read_files() {
        fn walk(cmd: &clap::Command, prefix: &str, out: &mut Vec<String>) {
            for arg in cmd.get_arguments() {
                if file_arg(arg) == FileArg::AtFile && !arg.is_global_set() {
                    out.push(format!("{prefix}{}", arg.get_id()));
                }
            }
            for sub in cmd.get_subcommands() {
                walk(sub, &format!("{prefix}{} ", sub.get_name()), out);
            }
        }
        let mut found = Vec::new();
        walk(&Cli::command(), "", &mut found);
        found.sort();
        let mut expected: Vec<String> = [
            "account add description",
            "account add note",
            "account edit description",
            "account edit note",
            "count filter",
            "entry add description",
            "entry attach rows",
            "entry edit description",
            "entry promote rows",
            "groups filter",
            "histogram filter",
            "host add note",
            "host edit note",
            "ioc add note",
            "ioc edit note",
            "mark clear rows",
            "mark set rows",
            "note add text",
            "notebook add description",
            "notebook add sql",
            "notebook edit description",
            "notebook edit sql",
            "query sql",
            "rows filter",
            "stack filter",
            "tag add rows",
            "tag remove rows",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn the_answer_wait_follows_the_app_read_limit() {
        let env =
            |v: &str| BTreeMap::from([("OXIDELENS_BRIDGE_TIMEOUT".to_string(), v.to_string())]);
        let extra = WRITE_WAIT + Duration::from_secs(30);
        assert_eq!(
            answer_timeout(&BTreeMap::new()),
            Duration::from_secs(120) + extra
        );
        assert_eq!(answer_timeout(&env("5")), Duration::from_secs(5) + extra);
        assert_eq!(answer_timeout(&env("0")), Duration::from_secs(120) + extra);
        assert_eq!(
            answer_timeout(&env("junk")),
            Duration::from_secs(120) + extra
        );
        assert_eq!(
            answer_timeout(&env("86401")),
            Duration::from_secs(120) + extra
        );
        assert_eq!(
            answer_timeout(&env("86400")),
            Duration::from_secs(86_400) + extra
        );
    }

    fn sample(token: &str, port: u16) -> Discovery {
        Discovery {
            port,
            token: token.to_string(),
            case: std::env::temp_dir(),
            pid: 1,
            version: VERSION.into(),
            started: String::new(),
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    }

    fn hard_link(from: &Path, to: &Path) -> io::Result<()> {
        std::fs::hard_link(from, to)
    }

    /// A filesystem without hard links: the restore falls back to a copy.
    fn no_link(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no hard links here",
        ))
    }

    /// Another owner's file, set aside, and a newer file written meanwhile:
    /// the newer file stands and the old one is dropped, never put over it.
    /// Run with the hard link and with the copy that stands in for it.
    #[test]
    fn a_newer_file_written_during_a_removal_stands() {
        for link in [hard_link as fn(&Path, &Path) -> io::Result<()>, no_link] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path();
            let (old, newer, mine) = (
                sample(&"a".repeat(64), 1),
                sample(&"b".repeat(64), 2),
                sample(&"c".repeat(64), 3),
            );
            write_discovery(dir, &old).unwrap();
            let mut publish = || write_discovery(dir, &newer).unwrap();
            remove_discovery_between(dir, &mine, &mut publish, link, copy_new).unwrap();
            assert_eq!(read_discovery(dir).unwrap(), Some(newer.clone()));
            assert_eq!(names(dir), vec![DISCOVERY_FILE.to_string()]);

            // This owner's own file, with a newer one written meanwhile: its
            // own file is removed, the newer one is untouched.
            let mut publish = || write_discovery(dir, &old).unwrap();
            remove_discovery_between(dir, &newer, &mut publish, link, copy_new).unwrap();
            assert_eq!(read_discovery(dir).unwrap(), Some(old.clone()));
            assert_eq!(names(dir), vec![DISCOVERY_FILE.to_string()]);

            // Nothing written meanwhile: another owner's file is put back,
            // byte for byte.
            let before = std::fs::read(dir.join(DISCOVERY_FILE)).unwrap();
            remove_discovery_between(dir, &mine, &mut || {}, link, copy_new).unwrap();
            assert_eq!(std::fs::read(dir.join(DISCOVERY_FILE)).unwrap(), before);
            assert_eq!(names(dir), vec![DISCOVERY_FILE.to_string()]);
        }
    }

    /// When neither way can put another owner's file back, nothing is
    /// replaced and nothing is lost: the file stays set aside, whole, no
    /// `bridge.json` is made, and the error is returned.
    #[test]
    fn a_file_that_cannot_be_put_back_is_left_aside_and_reported() {
        fn no_copy(_: &Path, _: &Path) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no copy here",
            ))
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        write_discovery(dir, &sample(&"a".repeat(64), 1)).unwrap();
        let before = std::fs::read(dir.join(DISCOVERY_FILE)).unwrap();
        let mine = sample(&"c".repeat(64), 3);
        let e = remove_discovery_between(dir, &mine, &mut || {}, no_link, no_copy).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(!dir.join(DISCOVERY_FILE).exists());
        let aside = names(dir);
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert!(aside[0].starts_with(".bridge.json.removing."), "{aside:?}");
        assert_eq!(std::fs::read(dir.join(&aside[0])).unwrap(), before);
    }

    /// A writer that fails with `kind`.
    struct Failing(io::ErrorKind);
    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// An app that answers `frames` to one request.
    fn answering(frames: Vec<(u8, Vec<u8>)>) -> Discovery {
        let token = "d".repeat(64);
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = token.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut r = io::BufReader::new(stream.try_clone().unwrap());
            read_request(&mut r, &t).unwrap();
            let mut w = stream;
            for (kind, bytes) in frames {
                let _ = write_frame(&mut w, kind, &bytes);
            }
        });
        sample(&token, port)
    }

    /// An answer this process could not pass on is not a success, whatever
    /// code the app gave it, and never the connect's failure, whatever
    /// error kind the local writer gave (review F5).
    #[test]
    fn a_failed_local_write_is_an_error_not_the_apps_code() {
        let req = Request {
            version: VERSION.into(),
            args: vec![],
            cwd: std::env::temp_dir(),
            env: BTreeMap::new(),
        };
        for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::NotConnected] {
            let d = answering(vec![(OUT, b"answer\n".to_vec()), (EXIT, vec![0])]);
            let e = forward(&d, &req, &mut Failing(kind), &mut Vec::new()).unwrap_err();
            assert!(matches!(e, ForwardError::LocalWrite(_)), "{kind:?}: {e:?}");

            let d = answering(vec![(ERR, b"note\n".to_vec()), (EXIT, vec![0])]);
            let e = forward(&d, &req, &mut Vec::new(), &mut Failing(kind)).unwrap_err();
            assert!(matches!(e, ForwardError::LocalWrite(_)), "{kind:?}: {e:?}");
        }

        // The same answer to writers that work is the app's code.
        let d = answering(vec![(OUT, b"answer\n".to_vec()), (EXIT, vec![3])]);
        let mut out = Vec::new();
        assert_eq!(forward(&d, &req, &mut out, &mut Vec::new()).unwrap(), 3);
        assert_eq!(out, b"answer\n");
    }

    #[test]
    fn only_the_connect_is_not_connected() {
        // Nothing listens on a port just freed: the connect fails, and says
        // so with the one kind that lets the command run direct.
        let port = {
            let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let d = Discovery {
            port,
            token: "0".repeat(64),
            case: std::env::temp_dir(),
            pid: 1,
            version: VERSION.into(),
            started: String::new(),
        };
        let req = Request {
            version: VERSION.into(),
            args: vec![],
            cwd: std::env::temp_dir(),
            env: BTreeMap::new(),
        };
        let e = forward(&d, &req, &mut Vec::new(), &mut Vec::new()).unwrap_err();
        assert!(matches!(e, ForwardError::NotConnected(_)), "{e:?}");
    }
}
