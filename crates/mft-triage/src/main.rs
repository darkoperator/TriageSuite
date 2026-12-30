use clap::Parser;
use mft_triage::cli::MftArgs;
use mft_triage::inspect::InspectArgs;
use mft_triage::MftTool;
use triage_cli::args::CommonArgs;

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\n\nAuthor: Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>"
);

#[derive(Parser)]
#[command(
    name = "MFTriage",
    version,
    long_version = LONG_VERSION,
    about = "NTFS $MFT / $J / $Boot / $SDS / $I30 / $LogFile parser producing MFTECmd-compatible CSV and JSON",
    before_help = concat!(
        "MFTriage version ",
        env!("CARGO_PKG_VERSION"),
        "\n\nAuthor: Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>"
    )
)]
struct Cli {
    #[command(flatten)]
    common: CommonArgs,

    #[command(flatten)]
    mft: MftArgs,
}

fn main() {
    let cli = Cli::parse();
    let range = match cli.mft.time_range() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("MFTriage: {e}");
            std::process::exit(2);
        }
    };
    let inspect = InspectArgs {
        dd: cli.mft.dd,
        do_offset: cli.mft.do_offset,
        de: cli.mft.de,
        ds: cli.mft.ds,
    };
    if let Err(e) = mft_triage::validate_dump_options(&cli.common, cli.mft.dr, &inspect) {
        eprintln!("Error: {e}");
        std::process::exit(e.run_exit().code());
    }
    let tool = MftTool {
        sn: cli.mft.sn,
        at: cli.mft.at,
        fl: cli.mft.fl,
        mft: cli.mft.mft,
        range,
        dr: cli
            .mft
            .dr
            .then(|| mft_triage::resident_dump_dir(&cli.common))
            .flatten(),
    };
    let version = env!("CARGO_PKG_VERSION");
    // Inspect mode alone needs no --csv/--json (T22 Ruling R11); with one,
    // the inspection runs after the export, as upstream's does.
    let export = !inspect.requested() || cli.common.csv.is_some() || cli.common.json.is_some();
    let mut code = 0;
    if export {
        code = triage_cli::runner::run(&tool, &cli.common, version);
    } else {
        triage_cli::logging::init(cli.common.debug, cli.common.trace);
        eprintln!("{}", triage_cli::banner::banner("MFTriage", version));
    }
    if let (true, [file]) = (inspect.requested(), cli.common.files.as_slice()) {
        let inspected = mft_triage::inspect::run(&inspect, file, &mut std::io::stderr())
            .unwrap_or_else(|e| {
                eprintln!("Error: {e}");
                e.run_exit().code()
            });
        if code == 0 {
            code = inspected;
        }
    }
    std::process::exit(code);
}
