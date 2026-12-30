//! Helpers shared by the engine's integration tests.

// Each test file compiles this module on its own and uses only some of it.
#![allow(dead_code)]

use oxl_engine::{load_run, Actor, Case};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

pub fn analyst() -> Actor {
    Actor::Analyst("tester".into())
}

pub fn agent() -> Actor {
    Actor::Agent("claude".into())
}

/// A new case with the two-host run loaded. Keep the directory alive for as
/// long as the case: it holds both the case file and the run.
pub fn loaded() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::two_hosts(d.path());
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    (d, case)
}

/// `loaded`, the run's rows copied into tables as cases before format 7
/// held them, for a test that writes a source's rows behind the engine's
/// back (a Parquet source's view cannot be updated).
pub fn loaded_as_tables() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::two_hosts(d.path());
    let mut case = oxl_fixtures::new_case(d.path());
    oxl_engine::load::load_run_as_tables(&mut case, &root, &analyst()).unwrap();
    (d, case)
}

/// Copy a run tree, so a test can alter the copy and never the run the
/// fixture built.
pub fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A directory under `base`, created, whose own path is already past the 260
/// characters the classic Windows file API accepts, so that every file
/// written below it is too.
pub fn long_dir(base: &Path) -> std::path::PathBuf {
    let mut dir = base.to_path_buf();
    while dir.as_os_str().len() <= 260 {
        dir.push("d".repeat(40));
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The first column of the first row of `sql`, as an integer.
pub fn n(case: &Case, sql: &str) -> i64 {
    case.scalar_i64(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// The suite's binary. The suite is a workspace of its own, so cargo does
/// not build it for this one's tests; it needs no DuckDB, and once built this
/// costs a second.
pub fn suite() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../Cargo.toml");
        let output = Command::new(env!("CARGO"))
            .args(["build", "--locked", "-p", "triage-orchestrator"])
            .args(["--bin", "TriageSuite", "--message-format", "json"])
            .arg("--manifest-path")
            .arg(manifest)
            .output()
            .expect("start cargo");
        assert!(
            output.status.success(),
            "TriageSuite did not build: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|m| m["target"]["name"] == "TriageSuite")
            .find_map(|m| m["executable"].as_str().map(PathBuf::from))
            .expect("cargo names the binary it built")
    })
}

/// Another process holding the case file at `path` open, which is the only
/// portable way to hold DuckDB's file lock against this one.
pub struct Holder(Child);

impl Holder {
    /// Start `hold_case` on `path`, open read-write as a command that
    /// changes the case holds it, and wait until it holds the file.
    pub fn start(path: &Path) -> Holder {
        Holder::spawn(path, &[])
    }

    /// The same, open for reading only, as a command that only reads holds it.
    pub fn start_reading(path: &Path) -> Holder {
        Holder::spawn(path, &["read"])
    }

    fn spawn(path: &Path, mode: &[&str]) -> Holder {
        let mut holder = Command::new(env!("CARGO"));
        holder
            .args([
                "run",
                "-q",
                "-p",
                "oxl-fixtures",
                "--example",
                "hold_case",
                "--",
            ])
            .arg(path)
            .args(mode);
        // Cargo gives this test process its per-package variables, and a
        // nested cargo would pass them on to build scripts. ring's tracks
        // CARGO_MANIFEST_DIR, so inheriting it rebuilds ring and, through it,
        // DuckDB on every run -- and then again for the next ordinary build.
        for (key, _) in std::env::vars_os() {
            let key = key.to_string_lossy();
            let per_package = [
                "CARGO_MANIFEST_",
                "CARGO_PKG_",
                "CARGO_CRATE_",
                "CARGO_BIN_",
            ]
            .iter()
            .any(|prefix| key.starts_with(prefix))
                || key == "CARGO_PRIMARY_PACKAGE"
                || key == "CARGO_TARGET_TMPDIR";
            if per_package {
                holder.env_remove(key.as_ref());
            }
        }
        let mut child = holder
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(
            line.trim(),
            "held",
            "hold_case did not report holding the case"
        );
        Holder(child)
    }

    /// Let the holder close the file and exit, and check it exited cleanly.
    pub fn release(mut self) {
        // Closing stdin is what lets the holder exit.
        drop(self.0.stdin.take());
        let status = self.0.wait().unwrap();
        assert!(status.success(), "hold_case exited with {status}");
    }
}

/// The storage version number of the DuckDB 1.5 case fixture, as
/// `storage_header` reads it from the file: what DuckDB 1.5.5 wrote.
pub const DUCKDB15_STORAGE: u64 = 64;

/// The DuckDB 1.5 case fixture, `ws01.case.duckdb`, beside its data folder.
pub fn duckdb15_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/duckdb15/ws01.case.duckdb")
}

/// The DuckDB 1.5 format-6 case fixture, `ws01-f6.case.duckdb`: a case of
/// the format before Parquet storage, which a read-write open upgrades.
pub fn duckdb15_format6_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/duckdb15/ws01-f6.case.duckdb")
}

/// The storage version number of the database file at `path`, read from its
/// bytes without opening it in DuckDB.
///
/// DuckDB's main header (`MainHeader::Write`,
/// `storage/single_file_block_manager.cpp`; layout in
/// `storage/storage_info.hpp`) is the file's first block: an 8-byte block
/// checksum (`Storage::DEFAULT_BLOCK_HEADER_SIZE`), the magic `DUCK`
/// (`MAGIC_BYTE_OFFSET` 8), then `version_number` as a little-endian u64 at
/// offset 12. A file in a format before DuckDB 2.0 holds its storage version
/// there (64 for the 1.5 fixture).
///
/// From 2.0 (libduckdb-sys 1.20001.0) a file in the 2.0 format holds 999
/// there instead (`StorageVersion::DEPRECATED`: "from v2.0.0 we write 999,
/// to indicate that the version number is deprecated"), and the version
/// moves to the database headers (`DatabaseHeader::Write`): two blocks at
/// `Storage::FILE_HEADER_SIZE` (4096) and twice that, each an 8-byte
/// checksum, then `iteration`, `meta_block`, `free_list`, `block_count`,
/// `block_alloc_size`, `vector_size` and the storage version, little-endian
/// u64s. The one with the higher iteration is the live one
/// (`SingleFileBlockManager::LoadExistingDatabase`); its storage version is
/// returned.
pub fn storage_header(path: &Path) -> u64 {
    const DEPRECATED: u64 = 999;
    const FILE_HEADER_SIZE: usize = 4096;
    const CHECKSUM: usize = 8;
    let bytes = std::fs::read(path).unwrap();
    let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    assert_eq!(
        &bytes[8..12],
        b"DUCK",
        "{} is not a DuckDB file",
        path.display()
    );
    let main = u64_at(12);
    if main != DEPRECATED {
        return main;
    }
    let (first, second) = (FILE_HEADER_SIZE + CHECKSUM, 2 * FILE_HEADER_SIZE + CHECKSUM);
    let live = if u64_at(first) > u64_at(second) {
        first
    } else {
        second
    };
    // The seventh field: six u64s before it.
    u64_at(live + 6 * 8)
}

/// A copy of the DuckDB 1.5 fixture in `dir`, with its data folder, opened
/// read-write once as `oxl_fixtures::copy_case` does: the case records the
/// absolute path of its data folder, so a copy elsewhere is a moved case,
/// which a read-only open refuses until a read-write open re-points its
/// views. Returns the copy's case file.
pub fn duckdb15_copy(dir: &Path) -> PathBuf {
    let to = dir.join("ws01.case.duckdb");
    oxl_fixtures::copy_case(&duckdb15_fixture(), &to);
    to
}
