//! Stands in for the Hayabusa and Takajo binaries in tests. Copied under a
//! release name (`hayabusa-4.5.2-win-x64.exe`), it takes the tool and the
//! version to answer with from that name.
//!
//! Like the real ones (checked with 4.5.2 and 2.17.0), Hayabusa refuses
//! `--version` and names its version in `help`, while Takajo prints the bare
//! number for `--version`. A file named `hang` beside the binary keeps it from
//! ever answering. With one named `no-network`, `update-rules` fails like the
//! real one: an error on stderr, and exit code 0 all the same. With one named
//! `break-rules`, it fails after changing the rules, or never ends if that file
//! says `hang`.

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
        ("Hayabusa", Some("update-rules")) if exe.with_file_name("no-network").exists() => {
            eprintln!("\x1b[0m[ERROR] Failed git fetch to rules folder. no network");
            eprintln!("\x1b[0m[ERROR] Failed to update rules.");
            ExitCode::SUCCESS
        }
        ("Hayabusa", Some("update-rules")) if exe.with_file_name("break-rules").exists() => {
            std::fs::write("rules/hayabusa/example.yml", "half").expect("an existing rule");
            std::fs::write("rules/.git/HEAD", "").expect("the repository");
            std::fs::write("rules/added.yml", "").expect("a new rule");
            let mode = std::fs::read_to_string(exe.with_file_name("break-rules"));
            if mode.is_ok_and(|mode| mode == "hang") {
                std::thread::sleep(std::time::Duration::from_secs(600));
            }
            eprintln!("\x1b[0m[ERROR] Failed to update rules.");
            ExitCode::FAILURE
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
