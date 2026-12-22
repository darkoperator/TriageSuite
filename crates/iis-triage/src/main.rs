use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use iis_triage::IisTool;
use triage_cli::args::CommonArgs;
use triage_core::timestamp::TimeRange;
use triage_sigma::{CompiledRule, Level, LoadError, ReplacedRule, RuleSet, RuleSetOptions};

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\n\nAuthor: Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>"
);

#[derive(Parser)]
#[command(
    name = "IISTriage",
    version,
    long_version = LONG_VERSION,
    about = "Parses IIS W3C access logs (u_ex*.log/ex*.log) and HTTP.sys HTTPERR logs into one row per request",
    before_help = concat!(
        "IISTriage version ",
        env!("CARGO_PKG_VERSION"),
        "\n\nAuthor: Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>"
    )
)]
struct Cli {
    #[command(flatten)]
    common: CommonArgs,
    /// Start datetime UTC ISO 8601: skip files and rows before this
    #[arg(long)]
    sd: Option<String>,
    /// End datetime UTC ISO 8601: skip files and rows after this
    #[arg(long)]
    ed: Option<String>,
    /// Sigma rule file or directory (recursive, *.yml/*.yaml); repeatable
    #[arg(long, value_name = "PATH")]
    rules: Vec<PathBuf>,
    /// Run only the rules given by --rules
    #[arg(long)]
    no_builtin_rules: bool,
    /// Skip detection entirely
    #[arg(
        long,
        conflicts_with_all = ["rules", "no_builtin_rules", "min_level", "detections_only"]
    )]
    no_detect: bool,
    /// Leave out hits below this level: informational, low, medium, high or critical
    #[arg(long, value_name = "LEVEL", default_value_t = Level::Informational)]
    min_level: Level,
    /// Write only the detections and their summary, not the access/httperr datasets
    #[arg(long)]
    detections_only: bool,
    /// Load and validate the rules, list them and exit; no input needed
    #[arg(long)]
    check_rules: bool,
}

impl Cli {
    fn rule_options(&self) -> RuleSetOptions {
        RuleSetOptions {
            builtin: !self.no_builtin_rules,
            paths: self.rules.clone(),
            min_level: self.min_level,
        }
    }

    /// Loads the rules asked for, or prints everything that is wrong with them
    /// and returns `None`.
    fn load_rules(&self) -> Option<RuleSet> {
        triage_sigma::load(&self.rule_options())
            .map_err(|errors| report_errors(&errors))
            .ok()
    }
}

fn report_errors(errors: &[LoadError]) {
    for e in errors {
        eprintln!("IISTriage: {e}");
    }
}

const NO_RULES: &str = "IISTriage: no detection rules to run";

/// The rules left out or replaced, which would otherwise go unnoticed.
fn report_rule_changes(skipped: &[String], replaced: &[ReplacedRule]) {
    for line in skipped {
        eprintln!("IISTriage: skipped {line}");
    }
    for r in replaced {
        eprintln!(
            "IISTriage: {} replaces built-in rule {} ({})",
            r.by.display(),
            r.id,
            r.builtin_title
        );
    }
}

/// Writes one line per rule.
fn list_rules(rules: &[CompiledRule], out: &mut impl Write) -> std::io::Result<()> {
    for rule in rules {
        let written = writeln!(
            out,
            "{}  {:13}  {}  [{}]",
            rule.meta.id, rule.meta.level, rule.meta.title, rule.origin
        );
        match written {
            // A reader that stops early (`| head`) is not a failure.
            Err(e) if e.kind() == ErrorKind::BrokenPipe => break,
            other => other?,
        }
    }
    Ok(())
}

/// `--check-rules`: lists every rule that loads and everything wrong with the
/// rest. Returns the exit code.
fn check_rules(cli: &Cli) -> i32 {
    let report = triage_sigma::check(&cli.rule_options());
    report_rule_changes(&report.skipped, &report.replaced);
    let listed = list_rules(&report.rules, &mut std::io::stdout().lock());
    report_errors(&report.errors);
    if report.rules.is_empty() {
        eprintln!("{NO_RULES}");
    }
    if let Err(e) = listed {
        eprintln!("IISTriage: cannot list the rules: {e}");
        return 1;
    }
    i32::from(!report.errors.is_empty())
}

fn main() {
    let cli = Cli::parse();
    // Ahead of the runner, which requires an input and an output.
    if cli.check_rules {
        std::process::exit(check_rules(&cli));
    }
    let range = match TimeRange::from_flags(cli.sd.as_deref(), cli.ed.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("IISTriage: {e}");
            std::process::exit(2);
        }
    };
    // Rules load before any log is read, so a bad one costs no parsing.
    let detect = if cli.no_detect {
        None
    } else {
        let Some(rules) = cli.load_rules() else {
            std::process::exit(2);
        };
        if !cli.common.quiet {
            report_rule_changes(&rules.skipped, &rules.replaced);
        }
        // A run that could detect nothing would pass for one that found nothing.
        if rules.rules.is_empty() {
            eprintln!("{NO_RULES}");
            std::process::exit(2);
        }
        Some(Arc::new(rules))
    };
    let code = triage_cli::runner::run(
        &IisTool::new(range, detect, cli.detections_only),
        &cli.common,
        env!("CARGO_PKG_VERSION"),
    );
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use std::io::Error;

    use super::*;

    struct Failing(ErrorKind);

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(Error::from(self.0))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_a_closed_pipe_ends_the_listing_quietly() {
        let rules = triage_sigma::load(&RuleSetOptions::default())
            .unwrap()
            .rules;
        assert!(list_rules(&rules, &mut Failing(ErrorKind::BrokenPipe)).is_ok());
        assert!(list_rules(&rules, &mut Failing(ErrorKind::StorageFull)).is_err());
    }
}
