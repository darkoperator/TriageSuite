//! The `oxidelens` command line: parse arguments, call the engine, print one
//! JSON envelope. Every rule lives in the engine; nothing is re-implemented
//! here.

mod args;
pub mod bridge;
mod cmd;
pub mod envelope;

use args::Cli;
use bridge::{ForwardError, Route};
use clap::error::ErrorKind;
use clap::{ArgMatches, CommandFactory, FromArgMatches};
use cmd::Reply;
use oxl_engine::EngineError;
use serde_json::Value;
use std::ffi::OsString;
use std::io::{self, Write};

pub use cmd::review::MAX_EDITED_BYTES;
pub use cmd::{CaseAccess, HeldCase};

/// The `case-changed` kinds write command `command` tells the window it
/// touched (`cmd/kinds.rs`); `None` for a command that is not a write. The
/// app's own write of the same change names the same kinds, which its tests
/// hold to this.
pub fn write_kinds(command: &str) -> Option<&'static [&'static str]> {
    cmd::kinds::of_write(command)
}

/// The commands the app refuses over the bridge (ruling S3, exit 4,
/// `refused`): each needs the case to itself, or makes another.
pub const BRIDGE_REFUSED: &[&str] = &[
    "case new",
    "case compact",
    "load run",
    "load file",
    "load trace",
    "source remove",
];

/// The commands the CLI always runs itself, even while the app holds the
/// case (ruling S3): none reads the case. `--help`, `--version` and usage
/// errors stop at parsing and are never forwarded either.
pub const NEVER_FORWARDED: &[&str] = &["capabilities", "skill install", "skill show"];

/// Every command path clap knows, nested ones as `parent child`, a command
/// with subcommands excluded (only the leaves run). The contract tests hold
/// this to `capabilities`, so a command cannot be added and left undescribed.
pub fn command_paths() -> Vec<String> {
    fn walk(cmd: &clap::Command, prefix: &str, out: &mut Vec<String>) {
        for sub in cmd.get_subcommands() {
            let path = if prefix.is_empty() {
                sub.get_name().to_string()
            } else {
                format!("{prefix} {}", sub.get_name())
            };
            if sub.has_subcommands() {
                walk(sub, &path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(&Cli::command(), "", &mut out);
    out
}

/// A parsed command line: the options, the command's path (`mark set`)
/// and clap's matches, which say where each value came from.
pub(crate) struct Parsed {
    pub cli: Cli,
    pub path: String,
    pub matches: ArgMatches,
}

/// Parse `args` (the first is the program name). Without `use_env`,
/// `OXIDELENS_CASE` and `OXIDELENS_ACTOR` are not read: a command the app
/// runs for the bridge is told everything by its arguments, and the app's
/// own environment names no case or actor for it.
pub(crate) fn parse(args: &[OsString], use_env: bool) -> Result<Parsed, clap::Error> {
    let mut command = Cli::command();
    if !use_env {
        command = command.mut_args(|a| a.env(None::<&'static str>));
    }
    let matches = command.try_get_matches_from_mut(args)?;
    let cli = Cli::from_arg_matches(&matches).map_err(|e| e.format(&mut command))?;
    Ok(Parsed {
        path: cli.command.name().to_string(),
        cli,
        matches,
    })
}

/// What a command line held by the app asks for, as its activity log names
/// it (ruling S10): the command's path (`mark set`) and who runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestCommand {
    pub path: String,
    /// `--as`, else the OS user as an analyst, exactly as `run_with` resolves
    /// it for a held case; `None` when `--as` is not an actor.
    pub actor: Option<oxl_engine::Actor>,
}

/// The command `args` (the first is the program name) runs, read as
/// `run_with` reads it for a held case (no environment); `None` for a line
/// that does not parse (help, version and usage errors among them).
pub fn request_command(args: &[OsString]) -> Option<RequestCommand> {
    let parsed = parse(args, false).ok()?;
    Some(RequestCommand {
        actor: cmd::resolve_actor(parsed.cli.actor.as_deref()).ok(),
        path: parsed.path,
    })
}

/// Run the CLI over `args` (the first is the program name) on the case
/// file directly, writing the envelope to `out`. Returns the process exit
/// code.
pub fn run(args: impl IntoIterator<Item = OsString>, out: &mut dyn Write) -> i32 {
    run_with(args, out, &mut io::stderr(), CaseAccess::Path(None))
}

/// What the `oxidelens` binary does: send the command to the app when the
/// app holds the case `--case` names (ruling S3), else run it here. A
/// discovery file whose app is gone sends it direct with a note on `err`;
/// once the app has the request, a failure is reported and never retried
/// direct, since the app may have run it.
pub fn run_or_forward(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let args: Vec<OsString> = args.into_iter().collect();
    let (command, discovery, request) = match bridge::route(&args) {
        Route::Direct { stale } => return direct(args, out, err, stale),
        Route::Forward {
            command,
            discovery,
            request,
        } => (command, *discovery, *request),
    };
    let compact = args.iter().any(|a| a == "--json");
    let request = match request {
        Ok(request) => request,
        Err(why) => {
            if !bridge::answers(&discovery) {
                return direct(args, out, err, true);
            }
            let e = EngineError::Invalid(format!(
                "this command cannot be sent to the app that holds the case: {why}"
            ));
            emit(out, &envelope::err(&command, &e), compact);
            return envelope::exit_code(&e);
        }
    };
    let mut counted = Counting {
        inner: &mut *out,
        written: false,
    };
    let sent = bridge::forward(&discovery, &request, &mut counted, err);
    let answered = counted.written;
    match sent {
        Ok(code) => i32::from(code),
        // Nothing was sent: the app is gone, and the command runs here.
        Err(ForwardError::NotConnected(_)) => direct(args, out, err, true),
        // The answer reached this process and could not be written out: the
        // app ran the command, and its stdout or stderr is what failed, so
        // there is nowhere better to say so than stderr.
        Err(e @ ForwardError::LocalWrite(_)) => {
            let _ = writeln!(err, "error: {e}");
            envelope::exit_code(&EngineError::Io(io::Error::other(e.to_string())))
        }
        // The port took the connection and gave no whole answer: the app
        // failed mid-request, or another program holds the port now. The
        // app may have run the command, so it is never run again here
        // (ruling R7-1). Exit 10, the code of `io`.
        Err(ForwardError::Bridge(e)) => {
            let file = bridge::discovery_dir()
                .map(|d| d.join(bridge::DISCOVERY_FILE).display().to_string())
                .unwrap_or_else(|| bridge::DISCOVERY_FILE.to_string());
            let e = EngineError::Io(io::Error::new(
                e.kind(),
                format!(
                    "the app's bridge at 127.0.0.1:{port} did not answer; if the app is closed, \
                     delete {file} ({e})",
                    port = discovery.port
                ),
            ));
            let _ = writeln!(err, "error: {e}");
            if !answered {
                // After part of an answer, a second document on stdout would
                // leave the reader one it cannot parse.
                emit(out, &envelope::err(&command, &e), compact);
            }
            envelope::exit_code(&e)
        }
    }
}

/// Run `args` here, after the stale-file note when `stale`.
fn direct(args: Vec<OsString>, out: &mut dyn Write, err: &mut dyn Write, stale: bool) -> i32 {
    if stale {
        // Nobody is left to tell when stderr itself is closed.
        let _ = writeln!(err, "{}", bridge::STALE_NOTE);
    }
    run_with(args, out, err, CaseAccess::Path(None))
}

/// `out`, noting whether anything was written to it.
struct Counting<'a> {
    inner: &'a mut dyn Write,
    written: bool,
}

impl Write for Counting<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written |= n > 0;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Run the CLI over `args` (the first is the program name) on the case
/// `access` gives, writing the envelope to `out`; returns the exit code.
///
/// With `CaseAccess::Path`, the case file is opened here, as the binary
/// does. With `CaseAccess::Held`, the app's open case serves the command
/// (ruling S1): the environment is not read, the command must name the held
/// case with `--case`, and the `BRIDGE_REFUSED` commands are refused. `err`
/// is the command's stderr; no command writes to it today.
pub fn run_with(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    _err: &mut dyn Write,
    access: CaseAccess,
) -> i32 {
    let args: Vec<OsString> = args.into_iter().collect();
    // Help and usage errors end parsing before `--json` is known, so the
    // output format is read from the raw arguments for them.
    let compact = args.iter().any(|a| a == "--json");
    let use_env = matches!(access, CaseAccess::Path(_));
    let Parsed { cli, path, .. } = match parse(&args, use_env) {
        Ok(parsed) => parsed,
        Err(e) => {
            let help_text = e.to_string();
            match e.kind() {
                ErrorKind::DisplayHelp => {
                    // Tool-generated, but it echoes argv[0] and argument
                    // names, so it travels inside the wrapper like the rest.
                    let data = serde_json::json!({
                        "untrusted": envelope::wrap(&serde_json::json!({"help": help_text})),
                    });
                    emit(out, &envelope::ok("help", data, false), compact);
                    return 0;
                }
                ErrorKind::DisplayVersion => {
                    let data = serde_json::json!({"version": env!("CARGO_PKG_VERSION")});
                    emit(out, &envelope::ok("version", data, false), compact);
                    return 0;
                }
                _ => {}
            }
            // clap's text opens with its own `error: `; the envelope says
            // `invalid:` already, so one prefix is enough.
            let text = help_text.trim_end();
            let err =
                EngineError::Invalid(text.strip_prefix("error: ").unwrap_or(text).to_string());
            // The flag choosing the format may not have parsed, so it is read
            // from the raw arguments, as for help.
            emit(out, &envelope::err("usage", &err), compact);
            return envelope::exit_code(&err);
        }
    };
    let name = cli.command.name();
    // A panic anywhere below still ends in one envelope and a code, never a
    // bare crash that leaves stdout empty for the reader.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        #[cfg(debug_assertions)]
        if std::env::var_os("OXIDELENS_TEST_PANIC").is_some() {
            panic!("OXIDELENS_TEST_PANIC is set");
        }
        cmd::execute(&cli, &path, access)
    }));
    let result = match result {
        Ok(result) => result,
        Err(payload) => {
            let what = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "no message".to_string());
            emit(out, &envelope::panicked(name, &what), cli.json);
            return envelope::PANIC_EXIT;
        }
    };
    match result {
        Ok(Reply {
            data,
            truncated,
            failed,
        }) => {
            let doc = envelope::ok(name, data, truncated);
            match failed {
                None => {
                    emit(out, &doc, cli.json);
                    0
                }
                Some(e) => {
                    emit(out, &envelope::partial(doc, &e), cli.json);
                    envelope::exit_code(&e)
                }
            }
        }
        Err(e) => {
            emit(out, &envelope::err(name, &e), cli.json);
            envelope::exit_code(&e)
        }
    }
}

fn emit(out: &mut dyn Write, doc: &Value, compact: bool) {
    let text = if compact {
        doc.to_string()
    } else {
        serde_json::to_string_pretty(doc).unwrap_or_else(|_| doc.to_string())
    };
    // A closed pipe is the reader's choice; there is nobody left to tell.
    let _ = writeln!(out, "{text}");
}
