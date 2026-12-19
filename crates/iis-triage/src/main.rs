use clap::Parser;
use iis_triage::IisTool;
use triage_cli::args::CommonArgs;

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
}

fn main() {
    let cli = Cli::parse();
    let code = triage_cli::runner::run(&IisTool, &cli.common, env!("CARGO_PKG_VERSION"));
    std::process::exit(code);
}
