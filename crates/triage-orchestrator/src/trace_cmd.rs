//! `TriageSuite trace`: who came in to one host, what they ran, and where they
//! went next. Reads the event logs of the captures directly; `triage-trace`
//! does the reading, linking and reporting.
//!
//! Exit codes are `run`'s: 0 done (also when nothing was found), 2 usage, 3
//! input or host missing, 4 output failure, 5 done, but not all could be read.

mod beside;

use self::beside::Beside;
use crate::archive::{self, ArchiveSkip, ExtractReport};
use crate::capture::{self, HostCapture};
use crate::input::{self, PrepareOptions, SkippedArchive, EXTRACTED_DIR};
use crate::progress_ui::ProgressUi;
use crate::{file_name_lossy, printable, shell_argument};
use clap::Args;
use std::collections::HashSet;
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use triage_core::discovery::{is_appledouble, walk_files};
use triage_core::error::RunExit;
use triage_core::output::router::run_stamp;
use triage_trace::{
    render, write, write_json, CaptureRoot, Options, PageOptions, Trace, TraceError,
};

/// The folder under `--out` that the reports are in.
const REPORTS: &str = "trace";
/// The width of a page that is not for a terminal.
const WIDTH: usize = 100;
/// The most characters of a host's name in the name of its folder.
const NAME: usize = 100;
/// How many lost files of an archive are named.
const LOST: usize = 10;
/// The gaps that say whose report this is. They come first on stderr.
const ON_THE_HOST: [&str; 4] = [
    "other_name_asked",
    "several_computers",
    "hive_names_another",
    "one_host_assumed",
];

#[derive(Args)]
pub struct TraceArgs {
    /// What `run` accepts: a Velociraptor collection, a folder of them, a .zip
    /// collection, or a folder of .zip captures. Give each folder with raw
    /// files of one host as an argument of its own
    #[arg(value_name = "CAPTURE", required = true)]
    captures: Vec<PathBuf>,
    /// The host to trace, by its name, FQDN or address. It need not be
    /// collected: what other hosts recorded of it is reported
    #[arg(long, value_name = "NAME|IP")]
    host: String,
    /// Output root. The report goes to a new folder, trace/<HOST>-<STAMP>
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
    /// Report from this time on, ISO 8601 UTC with the time of day, as in
    /// 2026-03-11T00:00:00Z. A session that began before and
    /// was still open is reported, too
    #[arg(long, value_name = "ISO8601")]
    start: Option<String>,
    /// Report up to this time, ISO 8601 UTC, as in 2026-03-11T23:59:59Z
    #[arg(long, value_name = "ISO8601")]
    end: Option<String>,
    /// Report on this account alone, given with or without its domain
    #[arg(long, value_name = "NAME")]
    user: Option<String>,
    /// Show routine activity on the page, too. The files always have it
    #[arg(long)]
    all: bool,
    /// Print the JSON document on stdout instead of the page
    #[arg(long)]
    json: bool,
}

/// Why there is no report.
struct Failure {
    exit: RunExit,
    message: String,
}

impl Failure {
    fn new(exit: RunExit, message: impl Into<String>) -> Failure {
        Failure {
            exit,
            message: message.into(),
        }
    }
}

pub fn run(args: TraceArgs) -> RunExit {
    trace(&args).unwrap_or_else(|failure| {
        eprintln!("Error: {}", failure.message);
        failure.exit
    })
}

fn trace(args: &TraceArgs) -> Result<RunExit, Failure> {
    let usage = |message: String| Failure::new(RunExit::Usage, message);
    // All that is cheap to find wrong comes before an archive is extracted.
    let window = crate::parse_time_range(args.start.as_deref(), args.end.as_deref());
    let window = window.map_err(usage)?;
    if args.host.trim().is_empty() {
        return Err(usage("--host is empty".to_owned()));
    }
    if args
        .user
        .as_ref()
        .is_some_and(|user| user.trim().is_empty())
    {
        return Err(usage("--user is empty".to_owned()));
    }
    let out = std::path::absolute(&args.out)
        .map_err(|e| usage(format!("cannot resolve --out {}: {e}", args.out.display())))?;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let beside = Beside::find(&args.captures, &out);
    check_captures(&args.captures, &out, &beside)?;
    let assumed = check_computers(&args.captures, &out, threads)?;

    let input = prepare(&args.captures, &out, &beside)?;
    if console::Term::stderr().is_term() {
        let captures = counted(input.roots.len(), "capture");
        eprintln!("Reading the event logs of {captures}");
    }
    let opts = Options {
        host: args.host.clone(),
        window,
        user: args.user.clone(),
        threads,
    };
    let mut trace = triage_trace::trace(&input.roots, &opts).map_err(|e| {
        let exit = match e {
            TraceError::HostNotFound { .. } => RunExit::InputMissing,
            TraceError::AddressRefused { .. } | TraceError::AmbiguousHost { .. } => RunExit::Usage,
        };
        // What was not read can be what names it.
        for problem in &input.unread {
            eprintln!("Warning: {problem}");
        }
        Failure::new(exit, format!("--host {}: {e}", args.host))
    })?;
    for (capture, folders) in &assumed {
        trace.add_assumed(capture, folders);
    }
    for warning in on_the_host(&trace) {
        eprintln!("Warning: {warning}");
    }
    for host in &input.without_logs {
        eprintln!("Warning: no event log in the capture of {host}");
    }

    let mut warnings = Vec::new();
    let unread = trace.unread_logs.saturating_add(trace.unread_sources);
    if unread > 0 {
        let files = counted(unread as usize, "file");
        warnings.push(format!("{files} could not be read in full: see GAPS"));
    }
    if !input.unread.is_empty() {
        warnings.push(trace.add_unread(&input.unread).to_owned());
    }

    let folder = new_folder(&out, &trace.lead)?;
    write(&trace, &folder).map_err(|e| {
        // Empty again, unless somebody else put something there.
        let _ = std::fs::remove_dir(&folder);
        Failure::new(RunExit::OutputFailure, format!("cannot write {e}"))
    })?;
    let files = format!(
        "Files: {}\n  trace.json, sessions.csv, actions.csv, edges.csv, gaps.csv",
        folder.display()
    );
    let printed = if args.json {
        eprintln!("{files}");
        write_json(&trace, io::BufWriter::new(io::stdout().lock()))
    } else {
        let page = render(&trace, &page_options(args.all));
        print(&format!("{page}\n{files}\n"))
    };
    let printed = match printed {
        // `| head` has seen enough, and the files are written.
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        printed => printed,
    };
    for warning in &warnings {
        eprintln!("Warning: {warning}");
    }
    printed.map_err(|e| Failure::new(RunExit::OutputFailure, format!("cannot print: {e}")))?;
    Ok(if warnings.is_empty() {
        RunExit::Success
    } else {
        RunExit::Partial
    })
}

/// The warnings that say whose report this is, each once: why it is on
/// another name can say that the logs hold both.
fn on_the_host(trace: &Trace) -> Vec<&str> {
    let of = |kind| trace.gaps.iter().filter(move |gap| gap.kind == kind);
    let mut warnings: Vec<&str> = Vec::new();
    for gap in ON_THE_HOST.into_iter().flat_map(of) {
        let is_said = |warning: &&str| {
            let warning = warning.to_lowercase();
            let mut names = gap.items.iter().map(|name| name.to_lowercase());
            names.all(|name| warning.contains(&name))
        };
        let is_said = gap.host == trace.lead && warnings.iter().any(is_said);
        let on_names = ["several_computers", "hive_names_another"].contains(&gap.kind);
        if !(on_names && is_said) {
            warnings.push(&gap.summary);
        }
    }
    warnings
}

/// `1 file`, `2 files`.
fn counted(number: usize, of: &str) -> String {
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {of}{plural}")
}

fn print(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

fn page_options(all: bool) -> PageOptions {
    let terminal = console::Term::stdout();
    let size = terminal
        .is_term()
        .then(|| terminal.size_checked())
        .flatten();
    let has_colors = terminal.features().colors_supported();
    PageOptions {
        all,
        ..page_for(size, has_colors, std::env::var_os("NO_COLOR").is_some())
    }
}

/// The page for a terminal of `size`, rows and columns, or for one that is
/// none or does not tell.
fn page_for(size: Option<(u16, u16)>, has_colors: bool, no_color: bool) -> PageOptions {
    PageOptions {
        all: false,
        color: has_colors && !no_color,
        width: size.map_or(WIDTH, |(_, columns)| usize::from(columns)),
    }
}

/// Whether the captures are there, and extracting them and writing the report
/// would change none of them.
fn check_captures(captures: &[PathBuf], out: &Path, beside: &Beside) -> Result<(), Failure> {
    for capture in captures {
        let problem = if !capture.exists() {
            "not found"
        } else if !capture.is_dir() && !archive::is_zip_path(capture) {
            "neither a folder nor a .zip"
        } else {
            continue;
        };
        let message = format!("{problem}: {}", capture.display());
        return Err(Failure::new(RunExit::InputMissing, message));
    }
    if let Some(capture) = capture_around(captures, out, beside) {
        let message = format!(
            "--out {} is inside a capture ({}): writing there would change the evidence. Give a \
             folder outside of it",
            out.display(),
            capture.display()
        );
        let message = printable(&message);
        return Err(Failure::new(RunExit::Usage, message));
    }
    if let Some((one, other)) = input::shared_extraction(captures, out) {
        let message = format!(
            "{} and {} would be extracted to one folder: give a link to one of them, or a \
             copy, with another name",
            one.display(),
            other.display()
        );
        let message = printable(&message);
        return Err(Failure::new(RunExit::Usage, message));
    }
    Ok(())
}

/// The capture that a folder this writes to is in, or is.
fn capture_around(captures: &[PathBuf], out: &Path, beside: &Beside) -> Option<PathBuf> {
    let raw: Vec<PathBuf> = captures
        .iter()
        .filter(|capture| is_raw(capture, out))
        .chain(&beside.folders)
        .map(|folder| real_path(folder))
        .collect();
    // Each can be a link of its own.
    let written = [
        out.to_path_buf(),
        out.join(EXTRACTED_DIR),
        out.join(REPORTS),
    ];
    written.iter().find_map(|folder| {
        let folder = real_path(folder);
        let collection = folder.ancestors().find(|dir| capture::is_collection(dir));
        let raw = || raw.iter().find(|raw| folder.starts_with(raw));
        collection
            .or_else(|| raw().map(PathBuf::as_path))
            .map(Path::to_owned)
    })
}

/// Whether `capture` is a folder that `prepare` takes for one raw tree. One
/// that holds collections or archives is not.
fn is_raw(capture: &Path, out: &Path) -> bool {
    capture.is_dir()
        && capture::collect_collections(capture).is_empty()
        && archive::find_archives(capture, &[out.join(EXTRACTED_DIR)]).is_empty()
}

/// A raw tree is one host. A folder above the trees of several would be taken
/// for one, too, and the report be on whichever has the newest record. Returns
/// the name of each that is only taken to be of one, with the folders in it
/// whose files do not say so.
fn check_computers(
    captures: &[PathBuf],
    out: &Path,
    threads: usize,
) -> Result<Vec<(String, Vec<String>)>, Failure> {
    let mut assumed = Vec::new();
    for capture in captures.iter().filter(|capture| is_raw(capture, out)) {
        let root = CaptureRoot {
            label: String::new(),
            root: capture.clone(),
        };
        let found = root.computers(threads);
        if !found.several.is_empty() {
            let message = several_computers(capture, &found.several);
            return Err(Failure::new(RunExit::Usage, message));
        }
        if !found.assumed.is_empty() {
            let folders = found.assumed.iter().map(|folder| match folder.to_str() {
                Some("") => "what is directly in it".to_owned(),
                _ => folder.display().to_string(),
            });
            let name = file_name_lossy(&real_path(capture));
            assumed.push((name, folders.collect()));
        }
    }
    Ok(assumed)
}

/// Why `capture` is no one host, and what to give instead.
fn several_computers(capture: &Path, folders: &[(PathBuf, Option<String>)]) -> String {
    let mut message = printable(&format!(
        "{} holds the files of several computers, and can only be read as one:",
        capture.display()
    ));
    let (mut arguments, mut mixed, mut unsafe_ones) = (Vec::new(), Vec::new(), 0);
    for (folder, computer) in folders {
        // Without the `/` that joining nothing adds.
        let path: PathBuf = capture.join(folder).components().collect();
        let path = path.display().to_string();
        let argument = shell_argument(&path);
        let shown = argument.clone().unwrap_or_else(|| printable(&path));
        let computer = computer.as_deref().unwrap_or("no name in its files");
        message += &format!("\n  {}: {shown}", printable(computer));
        let mut others = folders.iter().filter(|(other, _)| other != folder);
        if others.any(|(other, _)| other.starts_with(folder)) {
            mixed.push(shown);
        } else if let Some(argument) = argument {
            arguments.push(argument);
        } else {
            unsafe_ones += 1;
        }
    }
    if !arguments.is_empty() {
        let arguments = arguments.join(" ");
        message += &format!("\nGive each as a capture of its own: {arguments}");
    }
    if unsafe_ones > 0 {
        message += &format!(
            "\n{} above cannot be printed as an argument that is safe to paste. Give it as a \
             capture of its own by a name without special characters: that of a link, or of a copy",
            counted(unsafe_ones, "folder")
        );
    }
    if !mixed.is_empty() {
        message += &format!(
            "\nCopy the files directly in {} to a folder of their own first",
            mixed.join(" and ")
        );
    }
    message
}

fn is_log(path: &Path) -> bool {
    let is_evtx = |extension: &std::ffi::OsStr| extension.eq_ignore_ascii_case("evtx");
    path.extension().is_some_and(is_evtx) && !path.file_name().is_some_and(is_appledouble)
}

/// Whether `run` or `trace` extracted archives to `dir`.
fn is_extraction(dir: &Path) -> bool {
    let is_marker = |entry: std::fs::DirEntry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        name.ends_with(".source.json") || name.ends_with(".source.limited.json")
    };
    dir.file_name().is_some_and(|name| name == EXTRACTED_DIR)
        && std::fs::read_dir(dir).is_ok_and(|entries| entries.flatten().any(is_marker))
}

/// `path` with its links resolved, as far as it is there.
fn real_path(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut real = PathBuf::new();
    for part in path.components() {
        match part {
            // `real` has no links, so what is above it is its parent.
            Component::ParentDir => {
                real.pop();
            }
            part => {
                real.push(part);
                real = real.canonicalize().unwrap_or(real);
            }
        }
    }
    real
}

struct Input {
    roots: Vec<CaptureRoot>,
    /// What could not be used or extracted, and why.
    unread: Vec<String>,
    /// The captures that hold none.
    without_logs: Vec<String>,
}

fn prepare(captures: &[PathBuf], out: &Path, beside: &Beside) -> Result<Input, Failure> {
    std::fs::create_dir_all(out).map_err(|e| {
        let message = format!("cannot create {}: {e}", out.display());
        Failure::new(RunExit::OutputFailure, message)
    })?;
    // The window is no limit for the extraction, so that `run` can use it.
    let opts = PrepareOptions {
        keep_existing: true,
        ..PrepareOptions::default()
    };
    let ui = ProgressUi::new(false);
    let mut input = Input {
        roots: Vec::new(),
        unread: Vec::new(),
        without_logs: Vec::new(),
    };
    let (mut given, mut seen) = (HashSet::new(), HashSet::new());
    let mut known = HashSet::new();
    for capture in captures {
        if !given.insert(real_path(capture)) {
            continue;
        }
        let prepared = input::prepare(capture, out, &opts, &ui);
        let extractions = match &prepared {
            Ok(prepared) => &prepared.extractions,
            Err(rejection) => &rejection.extractions,
        };
        if let Some(failed) = extractions.iter().find(|report| report.output_failed) {
            return Err(output_full(failed));
        }
        let prepared = prepared.map_err(|rejection| {
            let mut message = printable(&rejection.reason);
            for (_, problem) in problems(&rejection.extractions, &rejection.skipped) {
                message += &format!("; {problem}");
            }
            for (at, problem) in beside.problems() {
                if at.starts_with(capture) {
                    message += &format!("; {problem}");
                }
            }
            Failure::new(RunExit::InputMissing, message)
        })?;
        for (archive, problem) in problems(&prepared.extractions, &prepared.skipped) {
            if known.insert(archive) {
                input.unread.push(problem);
            }
        }
        for host in prepared.hosts {
            let HostCapture {
                host: label,
                artifact_root: root,
                ..
            } = host;
            if seen.insert(real_path(&root)) {
                let mut logs = 0;
                walk_files(&root, &[], &mut |_| {}, &mut |file| {
                    logs += usize::from(is_log(file));
                });
                if logs == 0 {
                    input.without_logs.push(printable(&label));
                }
                input.roots.push(CaptureRoot { label, root });
            }
        }
    }
    let passed_over = beside.problems().map(|(_, problem)| problem.to_owned());
    input.unread.extend(passed_over);
    Ok(input)
}

/// The failure of an extraction that `--out` had no room or no rights for.
fn output_full(report: &ExtractReport) -> Failure {
    let mut reasons = report.error.iter().chain(&report.skipped_reasons);
    let name = file_name_lossy(&report.archive);
    let mut message = format!("cannot extract {name} to {}", report.dest.display());
    if let Some(reason) = reasons.next() {
        message += &format!(": {reason}");
    }
    if report.dest.exists() {
        let stem = file_name_lossy(&report.dest);
        message += &format!("; then {}", input::extract_again(&stem));
    }
    Failure::new(RunExit::OutputFailure, printable(&message))
}

/// Each archive that could not be used, or that lacks files the report would
/// use, and why. One that is no capture is none of them: [`Beside`] names it
/// if it holds event logs.
fn problems(extractions: &[ExtractReport], skipped: &[SkippedArchive]) -> Vec<(PathBuf, String)> {
    let failed = extractions.iter().filter_map(|report| {
        let name = file_name_lossy(&report.archive);
        let text = match &report.error {
            Some(error) => format!("{name} was not extracted: {error}"),
            None => format!("{name}: {}", lost(report)?),
        };
        Some((report.archive.clone(), text))
    });
    let no_capture = ArchiveSkip::NotACollection.to_string();
    let skipped = skipped
        .iter()
        .filter(|skipped| skipped.reason != no_capture)
        .map(|skipped| {
            let name = file_name_lossy(&skipped.archive);
            let text = format!("{name} was skipped: {}", skipped.reason);
            (skipped.archive.clone(), text)
        });
    let problems = failed.chain(skipped);
    problems
        .map(|(archive, text)| (real_path(&archive), printable(&text)))
        .collect()
}

/// The files of an archive that the report would use and that are not where it
/// was extracted to. Looked up, as an earlier version did not write it down.
fn lost(report: &ExtractReport) -> Option<String> {
    let lacks_hive = std::cell::OnceCell::new();
    let is_used = |path: &Path| {
        // The collection is at the root of the archive, or one folder down.
        let mut above = path.components().take(2);
        above.any(|part| part.as_os_str().eq_ignore_ascii_case("uploads"))
            && (CaptureRoot::reads(path)
                || (CaptureRoot::reads_spare(path)
                    && *lacks_hive.get_or_init(|| !CaptureRoot::has_live_hive(&report.dest))))
    };
    let missing = match archive::missing(&report.archive, &report.dest, is_used) {
        Ok(missing) if missing.is_empty() => return None,
        Ok(missing) => missing,
        Err(e) => return Some(format!("its list of files could not be read: {e}")),
    };
    let named = missing.iter().take(LOST).map(|file| {
        let name = file.rsplit('/').next().unwrap_or(file);
        let mut reasons = report.skipped_reasons.iter();
        match reasons.find_map(|reason| reason.strip_prefix(&**file)) {
            Some(reason) => format!("{name}{reason}"),
            None => name.to_owned(),
        }
    });
    let mut named = named.collect::<Vec<_>>().join(", ");
    if missing.len() > LOST {
        named += &format!(" and {} more", missing.len() - LOST);
    }
    let again = input::extract_again(&file_name_lossy(&report.dest));
    Some(format!(
        "{} not extracted, or not whole: {named}. If the archive is not damaged, {again}",
        counted(missing.len(), "file")
    ))
}

/// Makes the folder for a report. One that is there is another report's.
fn new_folder(out: &Path, lead: &str) -> Result<PathBuf, Failure> {
    let folder = out
        .join(REPORTS)
        .join(format!("{}-{}", folder_name(lead), run_stamp()));
    let failed = |e: io::Error| {
        let message = format!("cannot create {}: {e}", folder.display());
        Failure::new(RunExit::OutputFailure, message)
    };
    std::fs::create_dir_all(out.join(REPORTS)).map_err(failed)?;
    std::fs::create_dir(&folder).map_err(failed)?;
    Ok(folder)
}

/// The name of a host as part of a file name: ASCII letters, digits, `-`, `_`
/// and `.`, which it does not begin with. The name comes from the evidence.
fn folder_name(host: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    let plain = host.chars().map(|c| if is_plain(c) { c } else { '_' });
    let plain: String = plain.skip_while(|c| *c == '.').take(NAME).collect();
    if plain.is_empty() {
        "host".to_owned()
    } else {
        plain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_name_is_one_plain_part_of_a_path() {
        for (host, name) in [
            ("WS01", "WS01"),
            ("ws-01_a.corp.test", "ws-01_a.corp.test"),
            ("2001:db8::1", "2001_db8__1"),
            ("WS01 (2)", "WS01__2_"),
            ("", "host"),
            (".", "host"),
            ("..", "host"),
            ("../../x", "_.._x"),
            (r"..\x", "_x"),
            ("C:\\x\0\n", "C__x__"),
            ("b\u{fc}ro\u{202e}", "b_ro_"),
        ] {
            assert_eq!(folder_name(host), name, "{host:?}");
        }
        assert_eq!(folder_name(&"x".repeat(5000)).len(), NAME);
    }

    /// The end-to-end tests have a terminal on macOS only.
    #[test]
    fn a_page_is_as_wide_as_its_terminal_and_colored_there_alone() {
        for (size, has_colors, no_color, (color, width)) in [
            (Some((40, 72)), true, false, (true, 72)),
            (Some((40, 72)), true, true, (false, 72)),
            (Some((40, 72)), false, false, (false, 72)),
            // One that does not tell its size.
            (None, true, false, (true, 100)),
            (None, false, false, (false, 100)),
        ] {
            let page = page_for(size, has_colors, no_color);
            assert_eq!((page.color, page.width), (color, width));
        }
    }

    #[test]
    fn a_path_is_resolved_as_far_as_it_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        std::fs::create_dir(real.join("a")).unwrap();
        for (path, expected) in [
            ("a", "a"),
            ("a/new/deep", "a/new/deep"),
            ("new/../a/x", "a/x"),
            ("a/../new", "new"),
        ] {
            assert_eq!(real_path(&dir.path().join(path)), real.join(expected));
        }
    }
}
