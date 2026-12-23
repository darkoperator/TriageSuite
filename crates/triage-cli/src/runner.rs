use crate::args::{self, CommonArgs};
use crate::banner::banner;
use crate::progress;
use std::path::{Path, PathBuf};
use triage_core::attribution::Attributor;
use triage_core::discovery;
use triage_core::error::{RunExit, TriageError};
use triage_core::output::layout::OutputLayoutMode;
use triage_core::output::router::{OutputRouter, RouterOptions};
use triage_core::summary::RunSummary;
use triage_core::tool::{Tool, Validation};

/// Tool-specific runner options (CommonArgs stays spec-common).
#[derive(Default)]
pub struct RunOptions {
    /// SHA-1 content dedupe between validation and parsing
    /// (tools expose this as --dedupe; first discovered file wins).
    pub dedupe: bool,
}

/// Drive a tool through the full pipeline. Returns the process exit code.
/// All console output goes to stderr; stdout is never written (spec 3.3).
pub fn run(tool: &dyn Tool, args: &CommonArgs, version: &str) -> i32 {
    run_with_options(tool, args, version, RunOptions::default())
}

/// Drive a tool through the full pipeline with tool-specific options.
/// Returns the process exit code.
pub fn run_with_options(
    tool: &dyn Tool,
    args: &CommonArgs,
    version: &str,
    opts: RunOptions,
) -> i32 {
    crate::logging::init(args.debug, args.trace);
    eprintln!("{}", banner(tool.binary_name(), version));

    match run_inner(tool, args, &opts) {
        Ok(code) => code.code(),
        Err(e) => {
            eprintln!("Error: {e}");
            e.run_exit().code()
        }
    }
}

/// Resolve the output identity for an artifact given the tool's scope.
/// SystemWide -> always system; UserSpecific -> derive (unattributable ->
/// unknown); UserElseSystem -> derive, but non-user (special profile OR
/// unattributable) -> system.
pub fn resolve_identity(
    scope: triage_core::tool::Scope,
    attributor: &mut triage_core::attribution::Attributor,
    path: &std::path::Path,
) -> triage_core::attribution::Identity {
    use triage_core::attribution::Identity;
    use triage_core::tool::Scope;
    match scope {
        Scope::SystemWide => Identity::System,
        Scope::UserSpecific => attributor.identity_for(path),
        Scope::UserElseSystem => match attributor.identity_for(path) {
            Identity::User(u) => Identity::User(u),
            _ => Identity::System,
        },
    }
}

/// One artifact that parsing rejected without aborting the run, kept so a
/// caller can record *which* file failed and *why*. The standalone runner
/// only prints these to stderr, which nothing persists; the orchestrator
/// writes them into the tool's `process_logs/<Tool>.log`, the persistent
/// per-file record.
#[derive(Debug)]
pub struct ParseFailure {
    pub path: PathBuf,
    /// The failure text on its own, for a caller that pairs it with `path`.
    /// A `TriageError::Artifact` names its path in its own `Display`, so
    /// only its `message` is kept and the caller's line does not repeat the
    /// path; every other variant is kept whole, because its context (an
    /// output path, say) is not this artifact's path and trimming would
    /// lose it.
    pub reason: String,
}

/// Outcome of parsing a validated file set (records are computed by the
/// caller via `router.finish()`, since sinks close there).
pub struct ParseOutcome {
    pub parsed: u64,
    pub failed: u64,
    pub emitted: u64,
    pub abort: Option<TriageError>,
    /// The artifact in flight when `abort` was raised. `abort` carries the
    /// *output* path that failed, not the artifact being read at the time,
    /// so without this a caller cannot say where parsing stopped.
    pub aborted_on: Option<PathBuf>,
    /// Every recoverable failure, in the order encountered -- one per unit
    /// of `failed`. Not capped: this is the per-file record, and it is
    /// bounded by the validated file set the caller already holds in memory.
    pub failures: Vec<ParseFailure>,
}

/// Parse an already-validated, already-deduped file set through `router`.
/// Attribution and identity routing match the standalone runner exactly.
/// `capture_root` is the capture the files were found in, when there is one
/// (`Attributor::within`); explicit files have none.
pub fn parse_validated(
    tool: &dyn Tool,
    capture_root: Option<&Path>,
    valid: &[PathBuf],
    router: &mut OutputRouter,
    quiet: bool,
    progress: &mut dyn crate::progress::Progress,
) -> ParseOutcome {
    let mut attributor = capture_root.map_or_else(Attributor::new, Attributor::within);
    let scope = tool.scope();
    let mut out = ParseOutcome {
        parsed: 0,
        failed: 0,
        emitted: 0,
        abort: None,
        aborted_on: None,
        failures: Vec::new(),
    };
    for path in valid {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        progress.file_start(&name);
        if !quiet {
            progress.info(&format!("Processing: {name}"));
        }
        // Attribution uses the artifact's path inside the capture, so a host
        // filesystem prefix (a capture stored under /Users/analyst/cases/...)
        // is ignored and the owning user is taken from inside the capture.
        // An explicit file has no capture root; `derive_user` then anchors on
        // the capture's drive-root segment, if the path has one.
        let identity = resolve_identity(scope, &mut attributor, path);
        router.set_identity(identity);
        match tool.parse(path, router) {
            Ok(n) => {
                out.parsed += 1;
                out.emitted += n;
            }
            Err(e @ TriageError::Output { .. }) => {
                out.abort = Some(e);
                out.aborted_on = Some(path.clone());
                progress.file_done();
                break;
            }
            Err(e) => {
                out.failed += 1;
                // Recorded as well as printed, not instead of: the stderr
                // warning is the standalone tools' only channel, and this
                // list is what lets the orchestrator name the file and the
                // reason in its process log.
                out.failures.push(ParseFailure {
                    path: path.clone(),
                    reason: match &e {
                        TriageError::Artifact { message, .. } => message.clone(),
                        other => other.to_string(),
                    },
                });
                eprintln!("Warning: {e}");
            }
        }
        progress.file_done();
    }
    out
}

/// Run `Tool::finish` once parsing is over, before `router.finish()`. Shared
/// by the standalone runner and the orchestrator so both route run-level rows
/// to the system identity and both see a failure as an output failure.
pub fn finish_tool(tool: &dyn Tool, router: &mut OutputRouter) -> Result<(), TriageError> {
    // Otherwise these rows would land under whoever owned the last file
    // parsed, or under "unknown" when there was none.
    router.set_identity(triage_core::attribution::Identity::System);
    tool.finish(router).map_err(|e| match e {
        TriageError::Output { .. } => e,
        other => TriageError::Output {
            path: PathBuf::from(format!("<{} finish>", tool.binary_name())),
            message: other.to_string(),
        },
    })
}

fn run_inner(
    tool: &dyn Tool,
    args: &CommonArgs,
    opts: &RunOptions,
) -> Result<RunExit, TriageError> {
    args::validate(args)?;

    let mut router = OutputRouter::new(
        tool.binary_name(),
        tool.datasets(),
        RouterOptions {
            csv_root: args.csv.clone(),
            json_root: args.json.clone(),
            csvf: args.csvf.clone(),
            jsonf: args.jsonf.clone(),
            pretty: args.pretty,
            overwrite: args.overwrite,
            run_stamp: Some(triage_core::output::router::run_stamp()),
            layout_mode: if args.nested_output {
                OutputLayoutMode::Nested
            } else {
                OutputLayoutMode::Flat
            },
        },
    )?;

    let mut progress = progress::auto();
    let mut summary = RunSummary::default();

    // --- Discover or take explicit files ---
    let candidates: Vec<PathBuf> = if let Some(dir) = &args.directory {
        if !dir.is_dir() {
            return Err(TriageError::InputMissing { path: dir.clone() });
        }
        let exclude = router.roots();
        // Scope the closure so the mutable borrow of `progress` ends before
        // progress is used again below (borrow checker requires this).
        let report = {
            discovery::discover(dir, tool.patterns(), &exclude, &mut |p| {
                progress.discovery_tick(p)
            })
        };
        summary.inaccessible = report.inaccessible;
        report.files
    } else {
        for f in &args.files {
            if !f.is_file() {
                return Err(TriageError::InputMissing { path: f.clone() });
            }
        }
        args.files.clone()
    };
    summary.discovered = candidates.len() as u64;

    // --- Content validation (spec 3.2: never extension-only) ---
    let mut valid: Vec<PathBuf> = Vec::new();
    for path in candidates {
        match tool.validate(&path) {
            Validation::Supported => {
                summary.supported += 1;
                valid.push(path);
            }
            Validation::Unsupported { reason } => {
                summary.unsupported += 1;
                summary.skipped += 1;
                tracing::warn!("skipping {}: {reason}", path.display());
            }
            Validation::Corrupt { reason } => {
                summary.corrupt += 1;
                summary.failed += 1;
                tracing::warn!("corrupt {}: {reason}", path.display());
            }
            Validation::Unreadable { error } => {
                summary.unreadable += 1;
                summary.failed += 1;
                tracing::warn!("unreadable {}: {error}", path.display());
            }
            Validation::OutsideTimeRange { reason } => {
                summary.outside_range += 1;
                tracing::info!("outside time range {}: {reason}", path.display());
            }
        }
    }
    summary.validated = valid.len() as u64;

    // --- SHA-1 content dedupe (first discovered wins) ---
    if opts.dedupe {
        let mut set = triage_core::dedupe::DedupeSet::new();
        let mut unique = Vec::with_capacity(valid.len());
        for path in valid {
            match set.insert(&path) {
                Ok(true) => unique.push(path),
                Ok(false) => {
                    summary.deduped += 1;
                    tracing::debug!("dedupe: skipping {}", path.display());
                }
                Err(e) => {
                    summary.failed += 1;
                    eprintln!("Warning: cannot hash {}: {e}", path.display());
                }
            }
        }
        valid = unique;
    }

    // --- Parse ---
    // An empty set goes through the same steps, so `Tool::finish` runs and
    // its rows are published. Exit 0 per spec 3.6 when nothing was found; if
    // files validated but then failed hashing during dedupe, summary.failed
    // > 0 and exit() reports those as artifact failures instead.
    let nothing_to_parse = valid.is_empty();
    progress.begin(valid.len() as u64);
    let outcome = parse_validated(
        tool,
        args.directory.as_deref(),
        &valid,
        &mut router,
        args.quiet,
        progress.as_mut(),
    );
    summary.parsed += outcome.parsed;
    summary.failed += outcome.failed;
    let mut abort = outcome.abort;
    if let Err(e) = finish_tool(tool, &mut router) {
        let _ = abort.get_or_insert(e);
    }

    // --- Epilogue: always close sinks, finish progress, print summary ---
    // Only the record count matters here: this runner has no merge post-pass,
    // so nothing downstream asks which destinations were published.
    match router.finish().into_outcome() {
        Ok(records) => summary.records = records,
        Err(e) => {
            let _ = abort.get_or_insert(e);
        }
    };
    let exit = match &abort {
        Some(_) => RunExit::OutputFailure,
        None => summary.exit(),
    };
    progress.finish(match exit {
        _ if nothing_to_parse && abort.is_none() => "Completed",
        RunExit::Success => "Completed",
        RunExit::Partial => "Partial",
        _ => "Failed",
    });
    if nothing_to_parse {
        eprintln!("Warning: no supported artifacts found");
    }
    eprintln!("{summary}");
    match abort {
        Some(e) => Err(e),
        None => Ok(exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::NullProgress;
    use std::path::Path;
    use triage_core::attribution::{Attributor, Identity};
    use triage_core::output::dataset::DatasetSpec;
    use triage_core::tool::Scope;

    /// Minimal `Tool` fixture: fails for any path whose filename contains
    /// "fail", succeeds (emitting 1 record) for everything else. Used to
    /// exercise `parse_validated` without any real forensic-format parsing.
    struct FakeTool;

    impl Tool for FakeTool {
        fn binary_name(&self) -> &'static str {
            "FakeTool"
        }
        fn patterns(&self) -> &[&'static str] {
            &[]
        }
        fn validate_legacy(&self, _path: &Path) -> bool {
            true
        }
        fn datasets(&self) -> &'static [DatasetSpec] {
            &[]
        }
        fn scope(&self) -> Scope {
            Scope::SystemWide
        }
        fn parse(&self, path: &Path, _out: &mut OutputRouter) -> Result<u64, TriageError> {
            let is_fail = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.contains("fail"))
                .unwrap_or(false);
            if is_fail {
                Err(TriageError::Artifact {
                    path: path.to_path_buf(),
                    message: "boom".into(),
                })
            } else {
                Ok(1)
            }
        }
    }

    fn empty_router() -> OutputRouter {
        OutputRouter::new(
            "FakeTool",
            &[],
            RouterOptions {
                csv_root: None,
                json_root: None,
                csvf: None,
                jsonf: None,
                pretty: false,
                overwrite: false,
                run_stamp: None,
                layout_mode: OutputLayoutMode::Flat,
            },
        )
        .unwrap()
    }

    /// Records how many parses had run at each `finish` call.
    #[derive(Default)]
    struct FinishTool {
        parses: std::cell::Cell<u32>,
        finishes: std::cell::RefCell<Vec<u32>>,
        fail: bool,
    }

    impl Tool for FinishTool {
        fn binary_name(&self) -> &'static str {
            "FinishTool"
        }
        fn patterns(&self) -> &[&'static str] {
            &["*.fin"]
        }
        fn validate_legacy(&self, _path: &Path) -> bool {
            true
        }
        fn datasets(&self) -> &'static [DatasetSpec] {
            &[]
        }
        fn scope(&self) -> Scope {
            Scope::SystemWide
        }
        fn parse(&self, _path: &Path, _out: &mut OutputRouter) -> Result<u64, TriageError> {
            self.parses.set(self.parses.get() + 1);
            Ok(0)
        }
        fn finish(&self, out: &mut OutputRouter) -> Result<(), TriageError> {
            self.finishes.borrow_mut().push(self.parses.get());
            assert_eq!(out.current_identity(), &Identity::System);
            out.write_dynamic_csv_row("Summary", &["n".into()], &["1".into()])?;
            if self.fail {
                // Not an `Output` variant, to prove the runner maps it.
                return Err(TriageError::Fatal("summary failed".into()));
            }
            Ok(())
        }
    }

    /// Run `tool` over a directory holding `files`; the exit code, and
    /// whether the row `finish` wrote was published.
    fn run_over(tool: &FinishTool, files: &[&str]) -> (i32, bool) {
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("in");
        std::fs::create_dir_all(&input).unwrap();
        for name in files {
            std::fs::write(input.join(name), b"x").unwrap();
        }
        let out = tmp.path().join("out");
        let args = CommonArgs {
            directory: Some(input),
            files: Vec::new(),
            csv: Some(out.clone()),
            json: None,
            csvf: None,
            jsonf: None,
            pretty: false,
            overwrite: false,
            nested_output: false,
            debug: false,
            trace: false,
            quiet: true,
        };
        let code = run(tool, &args, "0");
        let written = discovery::discover(&out, &["*summary*"], &[], &mut |_| {});
        (code, !written.files.is_empty())
    }

    #[test]
    fn finish_runs_once_after_parse_even_with_no_files() {
        for (files, parses) in [(&["a.fin", "b.fin"][..], 2), (&[], 0)] {
            let tool = FinishTool::default();
            assert_eq!(run_over(&tool, files), (0, true), "{files:?}");
            assert_eq!(*tool.finishes.borrow(), [parses], "{files:?}");
        }
    }

    #[test]
    fn finish_error_is_an_output_failure() {
        for files in [&["a.fin"][..], &[]] {
            let tool = FinishTool {
                fail: true,
                ..Default::default()
            };
            assert_eq!(run_over(&tool, files), (4, true), "{files:?}");
        }
    }

    #[test]
    fn parse_validated_counts_parsed_and_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let ok_path = tmp.path().join("ok.txt");
        let fail_path = tmp.path().join("fail.txt");
        std::fs::write(&ok_path, b"x").unwrap();
        std::fs::write(&fail_path, b"x").unwrap();
        let valid = vec![ok_path, fail_path];

        let mut router = empty_router();
        let mut progress = NullProgress;
        let outcome = parse_validated(&FakeTool, None, &valid, &mut router, true, &mut progress);

        assert_eq!(outcome.parsed, 1);
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.emitted, 1);
        assert!(outcome.abort.is_none());
    }

    /// A count alone cannot tell a caller which artifact failed, so every
    /// recoverable failure is also returned with its path and the parser's
    /// own message -- one entry per unit of `failed`. The message is the
    /// `Artifact` variant's `message` rather than its whole `Display`,
    /// because the caller pairs it with `path` itself.
    #[test]
    fn parse_validated_returns_the_path_and_reason_of_each_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let ok_path = tmp.path().join("ok.txt");
        let fail_path = tmp.path().join("fail.txt");
        std::fs::write(&ok_path, b"x").unwrap();
        std::fs::write(&fail_path, b"x").unwrap();
        let valid = vec![ok_path, fail_path.clone()];

        let mut router = empty_router();
        let mut progress = NullProgress;
        let outcome = parse_validated(&FakeTool, None, &valid, &mut router, true, &mut progress);

        assert_eq!(outcome.failures.len(), outcome.failed as usize);
        let failure = &outcome.failures[0];
        assert_eq!(failure.path, fail_path);
        assert_eq!(failure.reason, "boom");
        assert!(outcome.aborted_on.is_none());
    }

    #[test]
    fn user_else_system_routes_nonuser_to_system() {
        let mut a = Attributor::new();
        // a capture path with no derivable user -> System (not Unknown)
        assert_eq!(
            resolve_identity(
                Scope::UserElseSystem,
                &mut a,
                Path::new("C%3A/ProgramData/Microsoft/x.lnk")
            ),
            Identity::System
        );
        // an in-capture user path -> that user
        assert_eq!(
            resolve_identity(
                Scope::UserElseSystem,
                &mut a,
                Path::new("C%3A/Users/alice/Recent/x.lnk")
            ),
            Identity::User("alice".into())
        );
        // a special profile under UserElseSystem -> System
        assert_eq!(
            resolve_identity(
                Scope::UserElseSystem,
                &mut a,
                Path::new("C%3A/Windows/ServiceProfiles/LocalService/x.lnk")
            ),
            Identity::System
        );
    }

    #[test]
    fn user_specific_routes_nonuser_to_unknown() {
        let mut a = Attributor::new();
        assert_eq!(
            resolve_identity(
                Scope::UserSpecific,
                &mut a,
                Path::new("C%3A/ProgramData/x.lnk")
            ),
            Identity::Unknown
        );
    }

    #[test]
    fn system_wide_is_always_system() {
        let mut a = Attributor::new();
        assert_eq!(
            resolve_identity(
                Scope::SystemWide,
                &mut a,
                Path::new("C%3A/Users/alice/x.pf")
            ),
            Identity::System
        );
    }
}
