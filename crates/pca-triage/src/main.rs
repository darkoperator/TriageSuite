use clap::Parser;
use pca_triage::PcaTool;
use triage_cli::args::CommonArgs;

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\n\nAuthor: Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>"
);

#[derive(Parser)]
#[command(
    name = "PcaTriage",
    version,
    long_version = LONG_VERSION,
    about = "Windows 11 Program Compatibility Assistant (PcaAppLaunchDic / PcaGeneralDb) parser producing CSV and JSON",
    before_help = concat!(
        "PcaTriage version ",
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
    let code = triage_cli::runner::run(&PcaTool, &cli.common, env!("CARGO_PKG_VERSION"));
    std::process::exit(code);
}
