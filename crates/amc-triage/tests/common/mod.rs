//! Shared helpers for the amc-triage integration tests.

use std::io::Read;
use std::path::{Path, PathBuf};

/// `private/fixtures/amcacheparser/museum-win2012r2/input`: the DFIRArtifactMuseum
/// Win2012R2/StolenSzechuan old-format hive and its logs, gzipped (MIT; see the
/// README there).
pub fn museum_inputs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../private/fixtures/amcacheparser/museum-win2012r2/input")
}

/// True (after saying so) when the committed museum inputs are not checked
/// out and skipping is allowed; panics when they are absent otherwise
/// (`skip_if_missing`). A checkout without `private/` has none, so every test
/// that calls [`museum_hive`] checks this first.
pub fn museum_missing() -> bool {
    triage_testkit::skip_if_missing(&museum_inputs(), "AmcacheParser museum fixture")
}

/// Gunzips the museum `Amcache.hve`, `Amcache.hve.LOG1` and `Amcache.hve.LOG2`
/// into `dir` and returns the hive's path.
pub fn museum_hive(dir: &Path) -> PathBuf {
    for name in ["Amcache.hve", "Amcache.hve.LOG1", "Amcache.hve.LOG2"] {
        std::fs::write(
            dir.join(name),
            gunzip(&museum_inputs().join(format!("{name}.gz"))),
        )
        .expect("write museum input");
    }
    dir.join("Amcache.hve")
}

/// The decompressed bytes of the gzip file at `path`.
pub fn gunzip(path: &Path) -> Vec<u8> {
    let file = std::fs::File::open(path).expect("open gzipped museum input");
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(file)
        .read_to_end(&mut out)
        .expect("gunzip museum input");
    out
}
