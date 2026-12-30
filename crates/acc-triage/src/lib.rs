//! AppCompatTriage: AppCompatCacheParser-compatible AppCompatCache/ShimCache parser.
//! Reads the cache of every `ControlSetNNN` in a SYSTEM hive, in any format
//! AppCompatCacheParser 2026.10 reads (Windows XP to 11), with the entries
//! recovered from each value's data slack, and marks duplicates across sets
//! in order.

pub mod cli;
pub mod record;

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use triage_appcompat::{parse_cache, slack_entries, CacheError, ShimEntry};
use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::WinTimestamp;
use triage_core::tool::{Scope, Tool};
use triage_registry::value::{plugin_raw_bytes, render_value_data, value_content};
use triage_registry::{log_siblings, DirtyRule, Hive, OpenOptions};

use record::AppCompatRecord;

const REGF_MAGIC: [u8; 4] = [0x72, 0x65, 0x67, 0x66];

pub const DATASETS: &[DatasetSpec] = &[DatasetSpec {
    id: "appcompat",
    default_basename: "AppCompatTriage_AppCompatCache_Output",
    framing: JsonFraming::Ndjson,
    csv_only: false,
    override_suffix: None,
}];

#[derive(Default)]
pub struct AppCompatTool {
    pub no_logs: bool,
}

/// One control set's `AppCompatCache` value: its data and the slack of its
/// data cell (Registry's `ValueDataRaw` and `ValueSlackRaw`).
pub struct ControlSetBlob {
    pub control_set: u32,
    pub data: Vec<u8>,
    pub slack: Vec<u8>,
}

/// Render a UTC datetime as the suite ISO-8601 timestamp.
fn ts_string(dt: DateTime<Utc>) -> String {
    WinTimestamp::from_unix_nanos(dt.timestamp(), dt.timestamp_subsec_nanos()).to_string()
}

/// The id of a `ControlSetNNN` root key: exactly three ASCII digits after a
/// case-insensitive `ControlSet` (AppCompatCacheParser's `^ControlSet(\d{3})$`).
fn control_set_id(name: &str) -> Option<u32> {
    let digits = name
        .get(..10)
        .filter(|p| p.eq_ignore_ascii_case("ControlSet"))
        .and_then(|_| name.get(10..))?;
    if digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()) {
        digits.parse().ok()
    } else {
        None
    }
}

/// `{id:000}` as .NET formats it: at least three digits, a minus sign in
/// front of them.
fn three_digits(id: i64) -> String {
    if id < 0 {
        format!("-{:03}", id.unsigned_abs())
    } else {
        format!("{id:03}")
    }
}

/// The AppCompatCache key of `ControlSet{id:000}`, then the Windows XP
/// `AppCompatibility` key it falls back to (`AppCompatCache.CacheKeyFor`).
fn cache_key_paths(id: u32) -> [String; 2] {
    let cs = three_digits(i64::from(id));
    [
        format!(r"ControlSet{cs}\Control\Session Manager\AppCompatCache"),
        format!(r"ControlSet{cs}\Control\Session Manager\AppCompatibility"),
    ]
}

/// The first value of `key_path` named exactly `name`, as Registry renders
/// its `ValueData`.
fn value_text(hive: &mut Hive, key_path: &str, name: &str) -> Option<String> {
    let key = hive.get_key(key_path)?;
    key.value_iter()
        .find(|v| v.get_pretty_name() == name)
        .map(|v| render_value_data(&value_content(&v)))
}

/// Whether the system was 32-bit (`AppCompatCache.Is32Bit`): the current
/// control set's `PROCESSOR_ARCHITECTURE` is exactly `x86`. A hive that does
/// not say is taken as 64-bit, with upstream's warning; the Vista and
/// Windows 7 layouts are checked against the data anyway.
fn is_32bit(hive: &mut Hive) -> bool {
    let current = value_text(hive, "Select", "Current").and_then(|s| s.trim().parse::<i32>().ok());
    if let Some(current) = current {
        let env = format!(
            r"ControlSet{}\Control\Session Manager\Environment",
            three_digits(i64::from(current))
        );
        if let Some(arch) = value_text(hive, &env, "PROCESSOR_ARCHITECTURE") {
            return arch == "x86";
        }
    }
    eprintln!(
        "warning: Unable to determine the CPU architecture of '{}' (no Select\\Current or \
         PROCESSOR_ARCHITECTURE). Assuming 64 bit",
        hive.hive_name()
    );
    false
}

/// Mark duplicates over rows in emission order: for each key in order, a row is a
/// duplicate iff its key was already seen earlier. First occurrence => false.
/// Mirrors AppCompatCacheParser's shared cacheKeys HashSet across control sets.
fn assign_duplicates(keys: &[String]) -> Vec<bool> {
    let mut seen = std::collections::HashSet::new();
    keys.iter()
        .map(|k| {
            let dup = seen.contains(k);
            seen.insert(k.clone());
            dup
        })
        .collect()
}

fn true_false(b: bool) -> String {
    if b { "True" } else { "False" }.into()
}

/// The rows of every control set's cache. Every control set is parsed before
/// any row exists, so a value of no known format fails the hive (ruling 6).
/// Per control set: the cache's entries, then [`slack_entries`]; `Duplicate`
/// over all rows in that order (Program.cs:327-339). Damaged entries and
/// layout warnings go to stderr as `warning:` lines (ruling 7).
pub fn build_rows(
    blobs: &[ControlSetBlob],
    is_32bit: bool,
    source_file: &str,
) -> Result<Vec<AppCompatRecord>, CacheError> {
    let mut caches = Vec::with_capacity(blobs.len());
    for blob in blobs {
        caches.push((blob, parse_cache(&blob.data, is_32bit)?));
    }
    let mut entries: Vec<(u32, ShimEntry)> = Vec::new();
    for (blob, cache) in caches {
        let cs = blob.control_set;
        for message in cache.warnings.iter().chain(&cache.errors) {
            eprintln!(
                "warning: ControlSet{}: {message}",
                three_digits(i64::from(cs))
            );
        }
        let slack = slack_entries(&cache, &blob.slack);
        entries.extend(cache.entries.into_iter().chain(slack).map(|e| (cs, e)));
    }
    let keys: Vec<String> = entries.iter().map(|(_, e)| e.key()).collect();
    let flags = assign_duplicates(&keys);
    Ok(entries
        .into_iter()
        .zip(flags)
        .map(|((cs, e), duplicate)| AppCompatRecord {
            control_set: cs.to_string(),
            cache_entry_position: e.position.to_string(),
            path: e.path,
            last_modified: e.modified_time.map(ts_string).unwrap_or_default(),
            executed: e.executed.as_str().into(),
            duplicate: true_false(duplicate),
            source_file: source_file.to_string(),
            from_slack: true_false(e.from_slack),
        })
        .collect())
}

impl Tool for AppCompatTool {
    fn binary_name(&self) -> &'static str {
        "AppCompatTriage"
    }
    fn patterns(&self) -> &[&'static str] {
        &["SYSTEM"]
    }
    fn validate_legacy(&self, path: &Path) -> bool {
        let name_upper = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_uppercase())
            .unwrap_or_default();
        if name_upper.ends_with(".LOG")
            || name_upper.ends_with(".LOG1")
            || name_upper.ends_with(".LOG2")
        {
            return false;
        }
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        use std::io::Read;
        let mut buf = [0u8; 4];
        matches!(f.read_exact(&mut buf), Ok(())) && buf == REGF_MAGIC
    }
    fn invalid_content_is_corrupt(&self) -> bool {
        true
    }

    fn datasets(&self) -> &'static [DatasetSpec] {
        DATASETS
    }
    fn scope(&self) -> Scope {
        Scope::SystemWide
    }

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let logs: Vec<PathBuf> = if self.no_logs {
            Vec::new()
        } else {
            log_siblings(path)
        };
        // AppCompatCacheParser 2026.10 replays only when the sequence numbers differ (AppCompatCache.cs:178)
        // ShimCache reads the current value and its slack: no deleted-record recovery.
        let options = OpenOptions {
            recover_deleted: false,
            dirty_rule: DirtyRule::SequenceOnly,
            read_as_is: false,
        };
        let mut hive =
            Hive::open_with(path, &logs, options).map_err(|e| TriageError::Artifact {
                path: path.to_path_buf(),
                message: e.to_string(),
            })?;

        let source_file = path.to_string_lossy().into_owned();

        // Control sets come from the root's own ControlSetNNN keys, ascending
        // (AppCompatCache.LoadCaches).
        let mut ids: Vec<u32> = match hive.root() {
            Some(mut root) => hive
                .sub_keys(&mut root)
                .iter()
                .filter_map(|k| control_set_id(&k.key_name))
                .collect(),
            None => Vec::new(),
        };
        ids.sort_unstable();
        ids.dedup();

        let mut blobs: Vec<ControlSetBlob> = Vec::new();
        for id in ids {
            let Some(key) = cache_key_paths(id)
                .iter()
                .find_map(|key_path| hive.get_key(key_path))
            else {
                continue;
            };
            // Matched exactly, as upstream does (ruling 9).
            let Some(value) = key
                .value_iter()
                .find(|v| v.get_pretty_name() == "AppCompatCache")
            else {
                continue;
            };
            let data = plugin_raw_bytes(&value_content(&value));
            if data.is_empty() {
                continue;
            }
            let slack = hive.value_data_slack(&value);
            blobs.push(ControlSetBlob {
                control_set: id,
                data,
                slack,
            });
        }
        if blobs.is_empty() {
            return Ok(0);
        }

        let is_32bit = is_32bit(&mut hive);
        let rows =
            build_rows(&blobs, is_32bit, &source_file).map_err(|e| TriageError::Artifact {
                path: path.to_path_buf(),
                message: e.message,
            })?;
        let mut count = 0u64;
        for rec in &rows {
            out.write("appcompat", rec)?;
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AppCompatCacheParser 2026.10 takes control sets from the hive's own
    /// root keys matching `^ControlSet(\d{3})$`, case-insensitively, so
    /// ControlSet010 and above count and look-alikes do not.
    #[test]
    fn control_set_ids_come_from_three_digit_key_names() {
        assert_eq!(control_set_id("ControlSet001"), Some(1));
        assert_eq!(control_set_id("controlset012"), Some(12));
        assert_eq!(control_set_id("CONTROLSET999"), Some(999));
        assert_eq!(control_set_id("CurrentControlSet"), None);
        assert_eq!(control_set_id("ControlSet01"), None);
        assert_eq!(control_set_id("ControlSet0001"), None);
        assert_eq!(control_set_id("ControlSet00a"), None);
        assert_eq!(control_set_id("ControlSet٠٠١"), None);
    }

    #[test]
    fn datasets_single_primary() {
        assert_eq!(DATASETS.len(), 1);
        assert!(DATASETS[0].override_suffix.is_none());
    }

    #[test]
    fn validate_rejects_logs() {
        let t = AppCompatTool::default();
        assert!(!t.validate_legacy(Path::new("/x/SYSTEM.LOG1")));
    }

    #[test]
    fn assign_duplicates_marks_repeats_in_order() {
        let keys: Vec<String> = ["a", "b", "a", "c", "b"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            assign_duplicates(&keys),
            vec![false, false, true, false, true]
        );
    }

    #[test]
    fn assign_duplicates_empty_input_is_empty() {
        let keys: Vec<String> = Vec::new();
        assert_eq!(assign_duplicates(&keys), Vec::<bool>::new());
    }

    /// 2024-05-06 07:08:09 UTC as a FILETIME.
    const WHEN: i64 = 133_594_528_890_000_000;

    /// One Windows 10/11 `"10ts"` entry.
    fn win10_entry(path: &str, ft: i64, data: &[u8]) -> Vec<u8> {
        let p: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut body = (p.len() as u16).to_le_bytes().to_vec();
        body.extend_from_slice(&p);
        body.extend_from_slice(&ft.to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(data);
        let mut e = b"10ts".to_vec();
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&(body.len() as u32).to_le_bytes());
        e.extend(body);
        e
    }

    /// A Windows 10 Creators (0x34 header) value of `(path, ft, data)` entries.
    fn win10_value(entries: &[(&str, i64, &[u8])]) -> Vec<u8> {
        let mut v = vec![0u8; 0x34];
        v[0..4].copy_from_slice(&0x34u32.to_le_bytes());
        v[0x28..0x2C].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        for (path, ft, data) in entries {
            v.extend(win10_entry(path, *ft, data));
        }
        v
    }

    fn blob(control_set: u32, data: Vec<u8>, slack: Vec<u8>) -> ControlSetBlob {
        ControlSetBlob {
            control_set,
            data,
            slack,
        }
    }

    /// AppCompatCacheParseException aborts the whole run before the CSV is
    /// opened (ruling 6): one bad control set fails the hive.
    #[test]
    fn unknown_format_in_any_control_set_fails_the_hive() {
        let good = win10_value(&[(r"C:\a.exe", WHEN, &[])]);
        let err = build_rows(
            &[
                blob(1, good, Vec::new()),
                blob(2, vec![0x20; 64], Vec::new()),
            ],
            false,
            "SYSTEM",
        )
        .unwrap_err();
        assert!(
            err.message.contains("Unable to determine operating system"),
            "{err}"
        );
    }

    /// Program.cs:327-339: per control set the live entries, then the slack
    /// ones numbered on; Duplicate over every row in that order.
    #[test]
    fn slack_rows_follow_live_rows_and_count_as_duplicates() {
        let a = r"C:\a.exe";
        let z = r"C:\z.exe";
        let older = WHEN - 864_000_000_000;
        let mut slack = win10_entry(a, older, &[]);
        slack.extend(win10_entry(z, WHEN, &[]));
        let rows = build_rows(
            &[
                blob(1, win10_value(&[(a, WHEN, &[])]), slack),
                blob(2, win10_value(&[(z, WHEN, &[])]), Vec::new()),
            ],
            false,
            "SYSTEM",
        )
        .unwrap();
        let got: Vec<(&str, &str, &str, &str, &str)> = rows
            .iter()
            .map(|r| {
                (
                    r.control_set.as_str(),
                    r.cache_entry_position.as_str(),
                    r.path.as_str(),
                    r.from_slack.as_str(),
                    r.duplicate.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("1", "0", a, "False", "False"),
                ("1", "1", a, "True", "False"),
                ("1", "2", z, "True", "False"),
                ("2", "0", z, "False", "True"),
            ]
        );
        assert_ne!(rows[0].last_modified, rows[1].last_modified);
        assert!(rows.iter().all(|r| r.source_file == "SYSTEM"));
    }

    #[test]
    fn legacy_executed_renders_na() {
        let xp = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../triage-appcompat/tests/fixtures/samples/WinXPx86.bin"),
        )
        .unwrap();
        let rows = build_rows(&[blob(1, xp, Vec::new())], true, "SYSTEM").unwrap();
        assert_eq!(rows.len(), 17);
        assert!(rows.iter().all(|r| r.executed == "NA"));
    }

    #[test]
    fn cache_key_paths_fall_back_to_xp_key() {
        assert_eq!(
            cache_key_paths(1),
            [
                r"ControlSet001\Control\Session Manager\AppCompatCache".to_string(),
                r"ControlSet001\Control\Session Manager\AppCompatibility".to_string(),
            ]
        );
    }

    #[test]
    fn is_32bit_defaults_to_64_without_select() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("SYSTEM");
        std::fs::write(&path, triage_testkit::regf::RegfBuilder::new().build()).unwrap();
        let mut hive = Hive::open(&path, &[], false).unwrap();
        assert!(!is_32bit(&mut hive));
    }
}
