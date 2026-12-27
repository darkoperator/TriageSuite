use clap::Parser;
use rfc_triage::RfcTool;
use triage_cli::args::CommonArgs;

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\n\nAuthor: Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>"
);

#[derive(Parser)]
#[command(
    name = "RecentFileCacheTriage",
    version,
    long_version = LONG_VERSION,
    about = "Windows 7 RecentFileCache.bcf parser producing CSV and JSON",
    before_help = concat!(
        "RecentFileCacheTriage version ",
        env!("CARGO_PKG_VERSION"),
        "\n\nAuthor: Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>"
    )
)]
struct Cli {
    #[command(flatten)]
    common: CommonArgs,
}

fn main() {
    let cli = Cli::parse();
    let code = triage_cli::runner::run(&RfcTool, &cli.common, env!("CARGO_PKG_VERSION"));
    std::process::exit(code);
}
