//! Stands in for the Hayabusa and Takajo binaries in tests. Copied under a
//! release name (`hayabusa-4.5.2-win-x64.exe`), it takes the tool and the
//! version to answer with from that name.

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
    match (tool, std::env::args().nth(1).as_deref()) {
        (_, Some("--version")) => {
            println!("{tool} v{version}");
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
