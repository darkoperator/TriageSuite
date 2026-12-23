//! Stands in for the Hayabusa and Takajo binaries in tests. Copied under a
//! release name (`hayabusa-4.5.2-win-x64.exe`), it takes the tool and the
//! version to answer with from that name.
//!
//! Like the real ones (checked with 4.5.2 and 2.17.0), Hayabusa refuses
//! `--version` and names its version in `help`, while Takajo prints the bare
//! number for `--version`. A file named `hang` beside the binary keeps it from
//! ever answering.

use std::process::ExitCode;

fn main() -> ExitCode {
    let exe = std::env::current_exe().expect("the path of this program");
    let file = exe.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let mut name = file.split('-');
    let (tool, version) = match (name.next(), name.next()) {
        (Some("hayabusa"), Some(version)) => ("Hayabusa", version),
        (Some("takajo"), Some(version)) => ("Takajo", version),
        _ => {
            eprintln!("{file} is not named like a release binary");
            return ExitCode::FAILURE;
        }
    };
    if exe.with_file_name("hang").exists() {
        std::thread::sleep(std::time::Duration::from_secs(600));
    }
    match (tool, std::env::args().nth(1).as_deref()) {
        ("Hayabusa", Some("--version")) => {
            eprintln!("error: unexpected argument '--version' found");
            ExitCode::from(2)
        }
        ("Hayabusa", Some("help")) => {
            println!("Hayabusa v{version} - Test Release");
            println!("Usage:");
            ExitCode::SUCCESS
        }
        ("Takajo", Some("--version")) => {
            println!("{version}");
            ExitCode::SUCCESS
        }
        ("Hayabusa", Some("update-rules")) => match std::fs::write("rules/.updated", "") {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rules/.updated: {e}");
                ExitCode::FAILURE
            }
        },
        (_, other) => {
            eprintln!("fake {tool} does not know {other:?}");
            ExitCode::FAILURE
        }
    }
}
