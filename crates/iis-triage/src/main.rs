use clap::Parser;
use iis_triage::IisTool;
use triage_cli::args::CommonArgs;
use triage_core::timestamp::TimeRange;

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
}

fn main() {
    let cli = Cli::parse();
    let range = match TimeRange::from_flags(cli.sd.as_deref(), cli.ed.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("IISTriage: {e}");
            std::process::exit(2);
        }
    };
    let code = triage_cli::runner::run(
        &IisTool::with_range(range),
        &cli.common,
        env!("CARGO_PKG_VERSION"),
    );
    std::process::exit(code);
}
