//! Stands in for the Hayabusa and Takajo binaries in tests. Copied under a
//! release name (`hayabusa-4.5.2-win-x64.exe`), it takes the tool and the
//! version to answer with from that name; just `hayabusa` is version 1.0.0.
//!
//! Like the real ones (checked with 4.5.2 and 2.17.0), Hayabusa refuses
//! `--version` and names its version in `help`, while Takajo prints the bare
//! number for `--version`. A file named `hang` beside the binary keeps it from
//! ever answering. With one named `no-network`, `update-rules` fails like the
//! real one: an error on stderr, and exit code 0 all the same. With one named
//! `break-rules`, it fails after changing the rules, or never ends if that file
//! says `hang`. With one named `hold-pipes`, it leaves a process behind that
//! keeps its stdout and stderr open for a minute, or until that file is gone.
//! With one named `exit-code`, it does nothing but exit with the code in it,
//! which on Windows can be a status such as 3221225781 (0xc0000135).
//!
//! `dfir-timeline`, `logon-summary` and `automagic` write a small output where
//! the real ones do. The JSONL timeline and Takajo's `report.txt` hold the
//! arguments and the working directory, as `{"args": [...], "cwd": "..."}`.
//! Like the real one, Takajo only runs in its own folder, and only into a new
//! one. A file named `calls.log` beside the binary gets a line, the first
//! argument, for each time it is started.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let exe = std::env::current_exe().expect("the path of this program");
    let file = exe.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let mut name = file.strip_suffix(".exe").unwrap_or(file).split('-');
    let (tool, version) = match (name.next(), name.next()) {
        (Some("hayabusa"), Some(version)) => ("Hayabusa", version),
        (Some("takajo"), Some(version)) => ("Takajo", version),
        (Some("hayabusa"), None) => ("Hayabusa", "1.0.0"),
        (Some("takajo"), None) => ("Takajo", "1.0.0"),
        _ => {
            eprintln!("{file} is not named like a release binary");
            return ExitCode::FAILURE;
        }
    };
    if let Ok(mut log) = std::fs::File::options()
        .append(true)
        .open(exe.with_file_name("calls.log"))
    {
        let first = std::env::args().nth(1).unwrap_or_default();
        writeln!(log, "{first}").expect("write calls.log");
    }
    let hold_pipes = exe.with_file_name("hold-pipes");
    if std::env::var_os("FAKE_TOOL_HOLDS_PIPES").is_some() {
        let started = std::time::Instant::now();
        while hold_pipes.exists() && started.elapsed().as_secs() < 60 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        return ExitCode::SUCCESS;
    }
    if hold_pipes.exists() {
        leave_a_process_behind(&exe);
    }
    if exe.with_file_name("hang").exists() {
        std::thread::sleep(std::time::Duration::from_secs(600));
    }
    if let Ok(code) = std::fs::read_to_string(exe.with_file_name("exit-code")) {
        let code: u32 = code.trim().parse().expect("an exit code");
        std::process::exit(code.cast_signed());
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
        ("Hayabusa", Some("dfir-timeline")) => {
            let contents = match value_of("--output-type").as_deref() {
                Some("csv") => "Timestamp,Computer\n".to_string(),
                _ => call(),
            };
            written(std::fs::write(path_of("--output"), contents))
        }
        ("Hayabusa", Some("logon-summary")) => {
            let mut path = path_of("--output").into_os_string();
            path.push("-successful.csv");
            written(std::fs::write(path, "Event\n"))
        }
        ("Takajo", Some("automagic")) => {
            if !std::path::Path::new(file).is_file() {
                eprintln!("takajo must be run from its own folder");
                return ExitCode::FAILURE;
            }
            let dir = path_of("-o");
            written(
                std::fs::create_dir(&dir)
                    .and_then(|()| std::fs::write(dir.join("report.txt"), call())),
            )
        }
        (_, other) => {
            eprintln!("fake {tool} does not know {other:?}");
            ExitCode::FAILURE
        }
    }
}

// Not waited for: it has to outlive this program.
#[allow(clippy::zombie_processes)]
fn leave_a_process_behind(exe: &std::path::Path) {
    std::process::Command::new(exe)
        .env("FAKE_TOOL_HOLDS_PIPES", "1")
        .spawn()
        .expect("start the process that holds the pipes");
}

/// The argument after `flag`.
fn value_of(flag: &str) -> Option<String> {
    std::env::args().skip_while(|arg| arg != flag).nth(1)
}

fn path_of(flag: &str) -> PathBuf {
    value_of(flag)
        .unwrap_or_else(|| panic!("{flag} is missing"))
        .into()
}

/// How this program was started, as one line of JSON.
fn call() -> String {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cwd = std::env::current_dir().expect("the working directory");
    format!("{}\n", serde_json::json!({ "args": args, "cwd": cwd }))
}

fn written(result: std::io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
