//! Turn whatever the user pointed `run` at — a directory, a `.zip`, or a
//! folder of `.zip`s — into the host list the rest of the orchestrator expects.
//!
//! Keeping this out of `main.rs` matters because the archive path has real
//! decisions in it (reuse vs re-extract, skip vs fail) that deserve tests.

use std::path::{Path, PathBuf};

use crate::archive::{self, ArchiveSkip, ExtractOptions, ExtractReport, Probe};
use crate::cancel::CancelToken;
use crate::capture::{self, CaptureType, HostCapture};
use crate::manifest::ArchiveStatus;
use crate::progress_json::{self, Event, ProgressJson};
use crate::progress_ui::ProgressUi;
use triage_core::timestamp::TimeRange;

/// Directory under `--out` holding extracted archives. Kept after the run so a
/// re-run doesn't pay extraction again.
pub const EXTRACTED_DIR: &str = "_extracted";

/// Name of the completion marker written beside each extraction. Written last,
/// so an interrupted extraction leaves no marker and is redone next time
/// rather than being parsed as if it were complete.
fn marker_path(extracted_root: &Path, stem: &str) -> PathBuf {
    extracted_root.join(format!("{stem}.source.json"))
}

/// Marker for an extraction that left entries packed because of a time range.
/// It has a different name on purpose: a binary that predates the range looks
/// only for `<stem>.source.json`, finds none, and treats the extraction as
/// incomplete instead of reusing a tree that lacks files it would need.
fn limited_marker_path(extracted_root: &Path, stem: &str) -> PathBuf {
    extracted_root.join(format!("{stem}.source.limited.json"))
}

/// Highest marker `schema_version` this build understands. A newer marker is
/// unknown, so the extraction it describes counts as incomplete.
const MARKER_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone)]
pub struct SkippedArchive {
    pub archive: PathBuf,
    pub reason: String,
}

pub struct PrepareOptions {
    /// False when `--overwrite` was given: forces re-extraction.
    pub reuse_existing: bool,
    /// Set by `trace`, which has no `--overwrite`: nothing extracted is ever
    /// deleted or written again. An extraction limited to a time range is
    /// used, since it lacks only IIS logs, and `trace` reads none.
    pub keep_existing: bool,
    pub extract: ExtractOptions,
    /// The `--progress-json` stream: `extract_started` before an archive is
    /// unpacked, and `extract_finished` for every archive with the status its
    /// manifest entry starts from (`reused` and `skipped` ones get only the
    /// finish).
    pub progress: Option<ProgressJson>,
    /// Checked before each archive: once the run is cancelled no further
    /// archive is probed or extracted, and those already handled are all the
    /// result holds. An extraction in progress finishes.
    pub cancel: CancelToken,
}

impl Default for PrepareOptions {
    fn default() -> Self {
        Self {
            reuse_existing: true,
            keep_existing: false,
            extract: ExtractOptions::default(),
            progress: None,
            cancel: CancelToken::new(),
        }
    }
}

/// Why `prepare` produced no host at all, together with the records it had
/// already accumulated when it gave up.
///
/// The records travel with the error on purpose: a rejected input still has
/// to leave an audit manifest, and `archives[]` is where that manifest says
/// which inputs were refused and why. Returning a bare message would leave
/// the caller with nothing to write, and a reused `--out` would then keep the
/// *previous* run's successful `run_manifest.json` on disk.
#[derive(Debug)]
pub struct PrepareRejection {
    /// The one-line reason, printed to stderr exactly as before.
    pub reason: String,
    pub extractions: Vec<ExtractReport>,
    pub skipped: Vec<SkippedArchive>,
}

impl PrepareRejection {
    /// A rejection with no per-archive records: the input was refused before
    /// any archive was looked at.
    fn bare(reason: String) -> Self {
        PrepareRejection {
            reason,
            extractions: Vec::new(),
            skipped: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct PreparedInput {
    pub capture_type: CaptureType,
    pub hosts: Vec<HostCapture>,
    pub extractions: Vec<ExtractReport>,
    pub skipped: Vec<SkippedArchive>,
}

/// What a previous run recorded about an extraction.
#[derive(serde::Serialize, serde::Deserialize)]
struct SourceMarker {
    schema_version: u32,
    archive_name: String,
    archive_size: u64,
    archive_mtime_secs: i64,
    files_written: u64,
    bytes_written: u64,
    /// The time range this extraction was limited to, when it left entries
    /// packed because of it. `None` means a complete extraction (and is what
    /// a schema-1 marker, which never limited anything, reads as).
    #[serde(default)]
    range: Option<TimeRange>,
    /// Entries left packed by `range`, so a reused extraction reports them.
    #[serde(default)]
    entries_outside_range: u64,
    /// Entries that could not be extracted, and why (the first of them), so
    /// that a later run says so, too. A marker of an earlier version lacks
    /// both: what it does not say is not known.
    #[serde(default)]
    skipped_entries: Option<u64>,
    #[serde(default)]
    skipped_reasons: Vec<String>,
}

fn archive_identity(path: &Path) -> Option<(String, u64, i64)> {
    let md = std::fs::metadata(path).ok()?;
    let name = path.file_name()?.to_string_lossy().into_owned();
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Some((name, md.len(), mtime))
}

/// The marker describing the extraction at `stem`: the complete one when both
/// exist, else the range-limited one. A marker from a newer schema is unknown
/// and reads as absent.
fn read_marker(extracted_root: &Path, stem: &str) -> Option<SourceMarker> {
    [
        marker_path(extracted_root, stem),
        limited_marker_path(extracted_root, stem),
    ]
    .iter()
    .find(|p| p.is_file())
    .and_then(|p| {
        let text = std::fs::read_to_string(p).ok()?;
        let marker: SourceMarker = serde_json::from_str(&text).ok()?;
        (marker.schema_version <= MARKER_SCHEMA_VERSION).then_some(marker)
    })
}

fn remove_markers(extracted_root: &Path, stem: &str) {
    let _ = std::fs::remove_file(marker_path(extracted_root, stem));
    let _ = std::fs::remove_file(limited_marker_path(extracted_root, stem));
}

fn write_marker(
    extracted_root: &Path,
    stem: &str,
    archive: &Path,
    report: &ExtractReport,
    range: &TimeRange,
) {
    let path = if report.range_limited {
        limited_marker_path(extracted_root, stem)
    } else {
        marker_path(extracted_root, stem)
    };
    let Some((archive_name, archive_size, archive_mtime_secs)) = archive_identity(archive) else {
        return;
    };
    let marker = SourceMarker {
        schema_version: MARKER_SCHEMA_VERSION,
        archive_name,
        archive_size,
        archive_mtime_secs,
        files_written: report.files_written,
        bytes_written: report.bytes_written,
        range: report.range_limited.then_some(*range),
        entries_outside_range: report.entries_outside_range,
        skipped_entries: Some(report.skipped_entries),
        skipped_reasons: report.skipped_reasons.clone(),
    };
    if let Ok(text) = serde_json::to_string_pretty(&marker) {
        let _ = std::fs::write(path, text);
    }
}

/// Is an existing extraction still a faithful copy of this archive?
fn marker_matches(marker: &SourceMarker, archive: &Path) -> bool {
    match archive_identity(archive) {
        Some((name, size, mtime)) => {
            marker.archive_name == name
                && marker.archive_size == size
                && marker.archive_mtime_secs == mtime
        }
        None => false,
    }
}

/// The archives at `capture`, each with the name of the folder it is
/// extracted to: the file itself, or those directly in the folder.
fn archives_at(capture: &Path, extracted_root: &Path) -> Vec<(PathBuf, String)> {
    let archives = if capture.is_dir() {
        archive::find_archives(capture, &[extracted_root.to_path_buf()])
    } else if archive::is_zip_path(capture) {
        vec![capture.to_path_buf()]
    } else {
        Vec::new()
    };
    // Two archives in different folders can share a stem, and they must not
    // extract over each other.
    let mut stems = triage_core::attribution::ComponentAllocator::default();
    let named = archives.into_iter().map(|path| {
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".to_string());
        let stem = stems.allocate(&stem);
        (path, stem)
    });
    named.collect()
}

/// What to do about an extraction that `trace`, which never deletes one,
/// cannot use as it is.
pub fn extract_again(stem: &str) -> String {
    let folder = format!("{EXTRACTED_DIR}/{stem}");
    let folder = match crate::shell_argument(&folder) {
        Some(folder) => folder,
        None => crate::printable(&folder),
    };
    format!("remove {folder} from the output folder and run again")
}

/// Two archives of different inputs that [`prepare`], which sees one input at
/// a time, would extract to one folder. Names that differ only in case count
/// as one, as on Windows and macOS.
pub fn shared_extraction(captures: &[PathBuf], out: &Path) -> Option<(PathBuf, PathBuf)> {
    let extracted_root = out.join(EXTRACTED_DIR);
    let is_usable = |path: &Path| matches!(archive::probe(path), Probe::Usable(_));
    let mut taken: std::collections::HashMap<String, PathBuf> = std::collections::HashMap::new();
    for (path, stem) in captures
        .iter()
        .flat_map(|capture| archives_at(capture, &extracted_root))
    {
        let same_file = |other: &Path| match (path.canonicalize(), other.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => path == other,
        };
        match taken.get(&stem.to_lowercase()) {
            Some(other) if same_file(other) || !is_usable(&path) => {}
            Some(other) if is_usable(other) => return Some((other.clone(), path)),
            _ => {
                taken.insert(stem.to_lowercase(), path);
            }
        }
    }
    None
}

/// Resolve the capture input, extracting any archives found.
///
/// Returns `Err` only when there is nothing to work on at all — a missing path,
/// or archives that all turned out to be unusable with no other collection
/// present. Individual bad archives are skipped, never fatal. The error
/// carries the archive records gathered so far, so the caller can still write
/// the run's audit manifest before exiting.
pub fn prepare(
    capture: &Path,
    out: &Path,
    opts: &PrepareOptions,
    ui: &ProgressUi,
) -> Result<PreparedInput, PrepareRejection> {
    let extracted_root = out.join(EXTRACTED_DIR);

    // Which archives are we dealing with, if any?
    let scan_root = capture.is_dir().then(|| capture.to_path_buf());
    if scan_root.is_none() && !capture.is_file() {
        return Err(PrepareRejection::bare(format!(
            "not found: {}",
            capture.display()
        )));
    }
    if scan_root.is_none() && !archive::is_zip_path(capture) {
        // Preserve the historical message for a plain non-directory input.
        return Err(PrepareRejection::bare(format!(
            "not a directory: {}",
            capture.display()
        )));
    }
    let archives = archives_at(capture, &extracted_root);

    // Fast path: an ordinary directory with no archives behaves exactly as it
    // always has, and `<out>/_extracted` is never even created.
    if archives.is_empty() {
        if let Some(root) = &scan_root {
            let (ty, hosts) = capture::enumerate(root).map_err(PrepareRejection::bare)?;
            return Ok(PreparedInput {
                capture_type: ty,
                hosts,
                extractions: Vec::new(),
                skipped: Vec::new(),
            });
        }
    }

    let mut extractions: Vec<ExtractReport> = Vec::new();
    let mut skipped: Vec<SkippedArchive> = Vec::new();
    let progress = opts.progress.as_ref();
    let extract_finished = |archive: &Path, status: ArchiveStatus| {
        progress_json::emit(progress, || Event::ExtractFinished {
            archive: progress_json::path_text(archive),
            status,
        });
    };

    let mut skip = |path: &PathBuf, reason: ArchiveSkip| {
        let reason = reason.to_string();
        ui.archive_skipped(path, &reason);
        extract_finished(path, ArchiveStatus::Skipped);
        skipped.push(SkippedArchive {
            archive: path.clone(),
            reason,
        });
    };

    for (path, stem) in &archives {
        if opts.cancel.is_cancelled() {
            break;
        }
        let dest = extracted_root.join(stem);

        let inspection = match archive::probe(path) {
            Probe::Usable(i) => i,
            Probe::Skip(reason) => {
                skip(path, reason);
                continue;
            }
        };

        // Reuse decision. An existing extraction is only trusted when its
        // marker still matches the archive on disk, so swapping an archive for
        // a different one of the same name can never be parsed as stale
        // evidence.
        //
        // The exception is an extraction that left entries packed for a
        // narrower time range than this run's: it lacks files this run needs,
        // so it is rebuilt (the same delete-and-extract as `--overwrite`)
        // rather than reused or refused as stale.
        if dest.exists() && opts.reuse_existing {
            let stale = match read_marker(&extracted_root, stem) {
                Some(m) if marker_matches(&m, path) => match m.range {
                    Some(limited)
                        if !opts.keep_existing && !limited.covers(&opts.extract.range) =>
                    {
                        ui.archive_re_extracting(path, &limited);
                        None
                    }
                    _ => {
                        let mut report =
                            ExtractReport::reused(path, &dest, m.files_written, m.bytes_written);
                        report.entries_outside_range = m.entries_outside_range;
                        report.skipped_entries = m.skipped_entries.unwrap_or(0);
                        report.skipped_reasons = m.skipped_reasons;
                        ui.archive_finished(&report);
                        extract_finished(path, ArchiveStatus::from(&report));
                        extractions.push(report);
                        continue;
                    }
                },
                Some(_) => Some("existing extraction is from a different archive"),
                None if opts.keep_existing => Some(
                    "existing extraction is incomplete, unless another run is extracting it now",
                ),
                None => Some("existing extraction is incomplete"),
            };
            if let Some(stale) = stale {
                let remedy = if opts.keep_existing {
                    extract_again(stem)
                } else {
                    "rerun with --overwrite".to_owned()
                };
                skip(path, ArchiveSkip::Stale(format!("{stale}; {remedy}")));
                continue;
            }
        }

        let re_extracting = dest.exists();
        if re_extracting {
            let _ = std::fs::remove_dir_all(&dest);
        }
        // Both markers go whenever this run extracts, even with no destination
        // left: a stale complete marker would outrank the new limited one.
        remove_markers(&extracted_root, stem);

        ui.archive_started(path, inspection.entries, inspection.declared_uncompressed);
        progress_json::emit(progress, || Event::ExtractStarted {
            archive: progress_json::path_text(path),
        });
        let mut report = archive::extract(&inspection, &dest, &opts.extract, |done, total| {
            ui.archive_progress(done, total);
        });
        report.re_extracted = re_extracting;
        if report.error.is_none() {
            write_marker(&extracted_root, stem, path, &report, &opts.extract.range);
        }
        ui.archive_finished(&report);
        extract_finished(path, ArchiveStatus::from(&report));
        extractions.push(report);
    }

    // Each extraction destination is its own root: `collect_collections`
    // inspects the directory itself and its immediate children, which covers
    // both a collection at the archive root and one under a wrapper directory.
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(root) = &scan_root {
        roots.push(root.clone());
    }
    for report in &extractions {
        if report.error.is_none() {
            roots.push(report.dest.clone());
        }
    }

    // No Raw fallback once archives are in play: a folder holding only ZIPs
    // must never be mistaken for a raw capture named after the folder. (The
    // archive-free directory case already returned above.)
    let enumerated = capture::enumerate_multi(&roots, None).map_err(|_| {
        let detail = if skipped.is_empty() {
            String::new()
        } else {
            format!(" ({} archive(s) skipped)", skipped.len())
        };
        format!("no usable capture found in {}{detail}", capture.display())
    });
    let (capture_type, mut hosts) = match enumerated {
        Ok(found) => found,
        // Hand the caller everything this call learned about the input --
        // which archives were skipped and why, and what did extract -- so the
        // rejection reaches `run_manifest.json` instead of dying with the
        // error message.
        Err(reason) => {
            return Err(PrepareRejection {
                reason,
                extractions,
                skipped,
            })
        }
    };

    // Stamp provenance so the manifest can record which archive a host came from.
    for host in hosts.iter_mut() {
        if let Some(report) = extractions
            .iter()
            .find(|r| host.collection_dir.starts_with(&r.dest))
        {
            host.source_archive = Some(report.archive.clone());
        }
    }

    Ok(PreparedInput {
        capture_type,
        hosts,
        extractions,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    use triage_testkit::synthetic::{write_collection, write_collection_zip};

    fn ui() -> ProgressUi {
        ProgressUi::new(true)
    }

    #[test]
    fn single_zip_is_extracted_and_becomes_a_host() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("Collection-H1.zip");
        write_collection_zip(&z, "", "H1");
        let out = td.path().join("out");
        let p = prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        assert_eq!(p.hosts.len(), 1);
        assert_eq!(p.hosts[0].host, "H1");
        assert!(p.hosts[0].source_archive.is_some());
        assert!(out.join("_extracted/Collection-H1").is_dir());
    }

    #[test]
    fn wrapper_directory_layout_is_handled() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("Collection-H2.zip");
        write_collection_zip(&z, "Collection-H2-2026/", "H2");
        let out = td.path().join("out");
        let p = prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        assert_eq!(p.hosts.len(), 1);
        assert_eq!(p.hosts[0].host, "H2");
    }

    #[test]
    fn folder_of_zips_yields_every_host() {
        let td = TempDir::new().unwrap();
        let dir = td.path().join("zips");
        fs::create_dir_all(&dir).unwrap();
        write_collection_zip(&dir.join("A.zip"), "", "HOSTA");
        write_collection_zip(&dir.join("B.zip"), "", "HOSTB");
        let out = td.path().join("out");
        let p = prepare(&dir, &out, &PrepareOptions::default(), &ui()).unwrap();
        let mut names: Vec<_> = p.hosts.iter().map(|h| h.host.clone()).collect();
        names.sort();
        assert_eq!(names, vec!["HOSTA", "HOSTB"]);
    }

    /// A cancelled run extracts no further archive: with the token already
    /// set, a folder of zips yields nothing and `_extracted/` stays empty.
    #[test]
    fn a_cancelled_run_extracts_no_archive() {
        let td = TempDir::new().unwrap();
        let dir = td.path().join("zips");
        fs::create_dir_all(&dir).unwrap();
        write_collection_zip(&dir.join("A.zip"), "", "HOSTA");
        write_collection_zip(&dir.join("B.zip"), "", "HOSTB");
        let out = td.path().join("out");
        let opts = PrepareOptions::default();
        opts.cancel.cancel();
        let rejection = prepare(&dir, &out, &opts, &ui()).unwrap_err();
        assert!(rejection.extractions.is_empty());
        assert!(!out.join("_extracted/A").exists());
        assert!(!out.join("_extracted/B").exists());
    }

    #[test]
    fn mixed_folder_of_zip_and_unzipped_collection() {
        let td = TempDir::new().unwrap();
        let dir = td.path().join("mixed");
        fs::create_dir_all(&dir).unwrap();
        write_collection_zip(&dir.join("A.zip"), "", "ZIPPED");
        write_collection(&dir.join("Collection-PLAIN"), "PLAIN");
        let out = td.path().join("out");
        let p = prepare(&dir, &out, &PrepareOptions::default(), &ui()).unwrap();
        let mut names: Vec<_> = p.hosts.iter().map(|h| h.host.clone()).collect();
        names.sort();
        assert_eq!(names, vec!["PLAIN", "ZIPPED"]);
    }

    #[test]
    fn invalid_archive_is_skipped_but_good_ones_still_run() {
        let td = TempDir::new().unwrap();
        let dir = td.path().join("zips");
        fs::create_dir_all(&dir).unwrap();
        write_collection_zip(&dir.join("good.zip"), "", "GOOD");
        fs::write(dir.join("garbage.zip"), b"definitely not a zip").unwrap();
        let out = td.path().join("out");
        let p = prepare(&dir, &out, &PrepareOptions::default(), &ui()).unwrap();
        assert_eq!(p.hosts.len(), 1);
        assert_eq!(p.hosts[0].host, "GOOD");
        assert_eq!(p.skipped.len(), 1);
    }

    #[test]
    fn all_archives_unusable_is_an_error_not_an_empty_success() {
        let td = TempDir::new().unwrap();
        let dir = td.path().join("zips");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.zip"), b"nope").unwrap();
        fs::write(dir.join("b.zip"), b"also nope").unwrap();
        let out = td.path().join("out");
        let rejection = prepare(&dir, &out, &PrepareOptions::default(), &ui()).unwrap_err();
        let err = &rejection.reason;
        assert!(err.contains("no usable capture"), "got: {err}");
        assert!(err.contains("2 archive(s) skipped"), "got: {err}");
        // The skips travel with the rejection: they are what the run's
        // manifest records about an input that produced no host.
        assert_eq!(rejection.skipped.len(), 2);
    }

    #[test]
    fn plain_directory_is_unchanged_and_creates_no_extracted_dir() {
        let td = TempDir::new().unwrap();
        let dir = td.path().join("plain");
        write_collection(&dir.join("Collection-P"), "P");
        let out = td.path().join("out");
        let p = prepare(&dir, &out, &PrepareOptions::default(), &ui()).unwrap();
        assert_eq!(p.hosts.len(), 1);
        assert!(p.extractions.is_empty());
        assert!(!out.join(EXTRACTED_DIR).exists());
    }

    #[test]
    fn second_run_reuses_the_existing_extraction() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        write_collection_zip(&z, "", "H1");
        let out = td.path().join("out");
        let first = prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        assert!(!first.extractions[0].reused);
        let second = prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        assert!(second.extractions[0].reused, "should have reused");
        assert_eq!(second.hosts.len(), 1);
    }

    fn iis_collection_zip(path: &Path) {
        let f = fs::File::create(path).unwrap();
        let mut w = zip::ZipWriter::new(f);
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        use std::io::Write;
        for (name, body) in [
            ("uploads.json", "{}"),
            ("client_info.json", r#"{"Hostname":"H1"}"#),
            ("inetpub/logs/LogFiles/W3SVC1/u_ex250101.log", "a"),
            ("inetpub/logs/LogFiles/W3SVC1/u_ex261202.log", "b"),
        ] {
            w.start_file(name, o).unwrap();
            w.write_all(body.as_bytes()).unwrap();
        }
        w.finish().unwrap();
    }

    fn december() -> TimeRange {
        use chrono::TimeZone;
        TimeRange {
            start: Some(chrono::Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap()),
            end: Some(chrono::Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap()),
        }
    }

    fn with_range(range: TimeRange) -> PrepareOptions {
        PrepareOptions {
            extract: ExtractOptions {
                range,
                ..ExtractOptions::default()
            },
            ..PrepareOptions::default()
        }
    }

    const OLD_LOG: &str = "_extracted/C/inetpub/logs/LogFiles/W3SVC1/u_ex250101.log";

    #[test]
    fn narrow_marker_forces_re_extract_for_wider_run() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        iis_collection_zip(&z);
        let out = td.path().join("out");
        let first = prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        assert!(!first.extractions[0].reused);
        assert!(!out.join(OLD_LOG).exists());

        let second = prepare(&z, &out, &with_range(TimeRange::default()), &ui()).unwrap();
        assert!(second.skipped.is_empty(), "got {:?}", second.skipped);
        assert!(second.extractions[0].re_extracted);
        assert!(!second.extractions[0].reused);
        assert!(out.join(OLD_LOG).is_file());
    }

    #[test]
    fn covering_marker_is_reused() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        iis_collection_zip(&z);
        let out = td.path().join("out");
        prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        let second = prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        assert!(second.extractions[0].reused);
    }

    #[test]
    fn a_limited_extraction_is_reused_for_a_range_inside_it() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        iis_collection_zip(&z);
        let out = td.path().join("out");
        prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        let second = prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        assert!(second.extractions[0].reused);
    }

    #[test]
    fn a_limited_extraction_writes_only_the_limited_marker() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        iis_collection_zip(&z);
        let out = td.path().join("out");
        prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        assert!(out.join("_extracted/C.source.limited.json").is_file());
        assert!(!out.join("_extracted/C.source.json").exists());

        // An unbounded run re-extracts and swaps it for the complete marker.
        let second = prepare(&z, &out, &with_range(TimeRange::default()), &ui()).unwrap();
        assert!(second.extractions[0].re_extracted);
        assert!(out.join("_extracted/C.source.json").is_file());
        assert!(!out.join("_extracted/C.source.limited.json").exists());
    }

    #[test]
    fn a_reused_limited_extraction_reports_what_it_left_packed() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        iis_collection_zip(&z);
        let out = td.path().join("out");
        let first = prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        assert_eq!(first.extractions[0].entries_outside_range, 1);
        let second = prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        assert!(second.extractions[0].reused);
        assert_eq!(second.extractions[0].entries_outside_range, 1);
    }

    #[test]
    fn a_marker_from_a_newer_schema_is_not_reused() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        iis_collection_zip(&z);
        let out = td.path().join("out");
        prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        let marker = out.join("_extracted/C.source.json");
        let mut v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&marker).unwrap()).unwrap();
        v["schema_version"] = 3.into();
        fs::write(&marker, serde_json::to_string(&v).unwrap()).unwrap();
        let second = prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap_err();
        assert!(
            second.reason.contains("no usable capture"),
            "got {}",
            second.reason
        );
    }

    #[test]
    fn old_marker_without_range_counts_as_complete() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        iis_collection_zip(&z);
        let out = td.path().join("out");
        prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        // Rewrite the marker the way schema 1 wrote it: no `range` key.
        let marker = out.join("_extracted/C.source.json");
        let mut v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&marker).unwrap()).unwrap();
        let obj = v.as_object_mut().unwrap();
        obj.remove("range");
        obj.insert("schema_version".into(), 1.into());
        fs::write(&marker, serde_json::to_string(&v).unwrap()).unwrap();
        let second = prepare(&z, &out, &with_range(december()), &ui()).unwrap();
        assert!(second.extractions[0].reused);
    }

    #[test]
    fn a_swapped_archive_is_not_reused_as_stale_evidence() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        write_collection_zip(&z, "", "ORIGINAL");
        let out = td.path().join("out");
        let first = prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();
        assert_eq!(first.hosts[0].host, "ORIGINAL");

        // Replace the archive with different content under the same name, and
        // give it a distinct mtime without waiting a second for the clock.
        write_collection_zip(&z, "", "REPLACED");
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
        fs::File::options()
            .write(true)
            .open(&z)
            .unwrap()
            .set_modified(later)
            .unwrap();

        // The archive changed, so the existing extraction is refused rather
        // than silently reused. It was the only archive, so there is nothing
        // left to run — an error, not an empty "success".
        let err = prepare(&z, &out, &PrepareOptions::default(), &ui())
            .unwrap_err()
            .reason;
        assert!(err.contains("no usable capture"), "got: {err}");

        // Crucially, the stale tree was NOT parsed as if it were the new one.
        let marker = out.join("_extracted/C.source.json");
        assert!(
            marker.is_file(),
            "marker should still describe the old copy"
        );
    }

    #[test]
    fn overwrite_forces_re_extraction() {
        let td = TempDir::new().unwrap();
        let z = td.path().join("C.zip");
        write_collection_zip(&z, "", "ORIGINAL");
        let out = td.path().join("out");
        prepare(&z, &out, &PrepareOptions::default(), &ui()).unwrap();

        write_collection_zip(&z, "", "REPLACED");
        let opts = PrepareOptions {
            reuse_existing: false,
            ..PrepareOptions::default()
        };
        let second = prepare(&z, &out, &opts, &ui()).unwrap();
        assert_eq!(second.hosts.len(), 1);
        assert_eq!(second.hosts[0].host, "REPLACED");
        assert!(second.extractions[0].re_extracted);
    }

    #[test]
    fn a_plain_file_that_is_not_a_zip_keeps_the_old_message() {
        let td = TempDir::new().unwrap();
        let f = td.path().join("notes.txt");
        fs::write(&f, b"x").unwrap();
        let err = prepare(
            &f,
            &td.path().join("out"),
            &PrepareOptions::default(),
            &ui(),
        )
        .unwrap_err()
        .reason;
        assert!(err.starts_with("not a directory:"), "got: {err}");
    }
}
