//! `Hive`: a registry hive recovered from its transaction logs as Registry
//! 2026.10 recovers it, then read by notatin (with deleted-record recovery).
//!
//! Replay is ours ([`crate::replay`]): [`Hive::open_with`] decides whether
//! the hive is dirty by the EZ tools' rule, applies its logs over a copy of
//! the primary, and hands notatin the recovered image. notatin never sees a
//! transaction log, so its own replay (which differs from Registry's) never
//! runs.

use crate::hivetype::HiveType;
use crate::image::{self, hbin_cells, HbinCells};
use crate::replay::{is_dirty, replay, DirtyRule, LogFile};
use chrono::{DateTime, TimeZone, Utc};
use notatin::cell_key_node::CellKeyNode;
use notatin::cell_key_value::CellKeyValue;
use notatin::parser::Parser;
use notatin::parser_builder::ParserBuilder;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use triage_core::timestamp::filetime_to_datetime;

/// An opened registry hive plus its detected type.
pub struct Hive {
    parser: Parser,
    hive_type: HiveType,
    hive_name: String,
    stale_logs: Vec<PathBuf>,
    logs_applied: Vec<PathBuf>,
    /// Shared, so deleted-record recovery can read value data on demand
    /// without a copy per value ([`Hive::shared_image`]).
    image: Arc<[u8]>,
    /// The recovery overlay, once attached ([`Hive::attach_recovery`]).
    recovery: Option<Arc<crate::deleted::Recovery>>,
    /// The hive was dirty and no log could be applied, so it was read as it
    /// is (and `open_with` said so on stderr).
    read_dirty: bool,
    /// A log was there and could not be read.
    unread_log: bool,
}

/// How [`Hive::open_with`] opens a hive.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenOptions {
    /// Have notatin recover deleted keys and values.
    pub recover_deleted: bool,
    /// Which hives count as dirty, and so are replayed.
    pub dirty_rule: DirtyRule,
    /// Read the primary exactly as it is: no log is examined or replayed,
    /// no dirty decision is taken, and nothing is said about a dirty hive.
    /// For tools whose EZ counterpart never replays (SrumECmd opens SOFTWARE
    /// and SYSTEM with `RegistryHiveOnDemand`, Srum.cs:1358), so a dirty hive
    /// is normal there and the warning would be noise. `dirty_rule` and any
    /// `logs` passed are ignored.
    pub read_as_is: bool,
}

/// Error opening or reading a hive.
#[derive(Debug)]
pub enum HiveError {
    Open(String),
}

impl std::fmt::Display for HiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HiveError::Open(m) => write!(f, "hive open error: {m}"),
        }
    }
}

impl std::error::Error for HiveError {}

impl Hive {
    /// [`Hive::open_with`] under the RECmd/AmcacheParser dirty rule.
    pub fn open(
        primary: &Path,
        logs: &[PathBuf],
        recover_deleted: bool,
    ) -> Result<Hive, HiveError> {
        Hive::open_with(
            primary,
            logs,
            OpenOptions {
                recover_deleted,
                ..OpenOptions::default()
            },
        )
    }

    /// Open `primary`, replaying the transaction logs in `logs` when the
    /// hive is dirty by `options.dirty_rule`, as Registry 2026.10 does.
    /// `logs` is usually what [`log_siblings`] finds, but replay tells
    /// `.LOG`, `.LOG1` and `.LOG2` apart by name whatever order they come
    /// in. Logs written before the hive was last reorganized are left out
    /// ([`log_predates_hive`]), and so are empty ones. A dirty hive that no
    /// log could be applied to is read as it is, with a `warning:` line on
    /// stderr, unless `options.read_as_is` skips the logs and the dirty
    /// decision altogether. Hive type is detected from the file name.
    pub fn open_with(
        primary: &Path,
        logs: &[PathBuf],
        options: OpenOptions,
    ) -> Result<Hive, HiveError> {
        let bytes = std::fs::read(primary)
            .map_err(|e| HiveError::Open(format!("{}: {e}", primary.display())))?;
        let logs: &[PathBuf] = if options.read_as_is { &[] } else { logs };
        let mut stale_logs = Vec::new();
        let mut unread_log = false;
        let mut usable: Vec<(&PathBuf, Vec<u8>)> = Vec::new();
        for log in logs {
            let log_block = read_base_block(log).unwrap_or_default();
            if log_predates_hive(&bytes, &log_block) {
                eprintln!("{}", stale_log_note(log, primary));
                stale_logs.push(log.clone());
                continue;
            }
            match std::fs::read(log) {
                Ok(b) if !b.is_empty() => usable.push((log, b)),
                Ok(_) => {}
                Err(e) => {
                    unread_log = true;
                    eprintln!("warning: cannot read {}: {e}", log.display());
                }
            }
        }

        // Empty logs are not logs (AmcacheParser 2026.10 `Helper.LogFiles`); stale
        // ones are, to the EZ tools, which would replay them.
        let have_logs = !usable.is_empty() || !stale_logs.is_empty();
        let dirty = !options.read_as_is && is_dirty(&bytes, options.dirty_rule, have_logs);
        let mut logs_applied = Vec::new();
        let image = if dirty && !usable.is_empty() {
            let names: Vec<String> = usable
                .iter()
                .map(|(p, _)| {
                    p.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                })
                .collect();
            let files: Vec<LogFile<'_>> = usable
                .iter()
                .zip(&names)
                .map(|((_, b), name)| LogFile { name, bytes: b })
                .collect();
            let replayed = replay(&bytes, &files);
            if replayed.recovered {
                logs_applied = replayed
                    .applied
                    .iter()
                    .filter_map(|&i| usable.get(i).map(|(p, _)| (*p).clone()))
                    .collect();
                replayed.image
            } else {
                bytes
            }
        } else {
            bytes
        };
        let read_dirty = dirty && logs_applied.is_empty();
        if read_dirty {
            eprintln!(
                "warning: {} is dirty and no transaction log could be applied; it is read as it is",
                primary.display()
            );
        }

        // One copy, as before: the shared image, while notatin takes the Vec.
        let shared: Arc<[u8]> = Arc::from(&image[..]);
        let mut builder = ParserBuilder::from_file(std::io::Cursor::new(image));
        builder.recover_deleted(options.recover_deleted);
        let parser = builder
            .build()
            .map_err(|e| HiveError::Open(format!("{e}")))?;
        let hive_name = primary
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let hive_type = HiveType::from_filename(&hive_name);
        Ok(Hive {
            parser,
            hive_type,
            hive_name,
            stale_logs,
            logs_applied,
            image: shared,
            recovery: None,
            read_dirty,
            unread_log,
        })
    }

    /// Attach the recovery overlay built for this hive
    /// ([`crate::deleted::Recovery::build`]), so that code holding only
    /// the hive (a plugin's snapshot) can see Registry's recovered tree.
    pub fn attach_recovery(&mut self, recovery: Arc<crate::deleted::Recovery>) {
        self.recovery = Some(recovery);
    }

    /// The attached recovery overlay; `None` until [`Hive::attach_recovery`]
    /// (always so under `--recover false`). A shared handle, so a caller can
    /// keep it while borrowing the hive mutably.
    pub fn recovery(&self) -> Option<Arc<crate::deleted::Recovery>> {
        self.recovery.clone()
    }

    /// The logs replayed onto the hive, in the order they were applied. A
    /// log that was applied but held no entry to apply still counts, as in
    /// Registry 2026.10.1 (`LogReplay`), which counts it as applied too.
    pub fn logs_applied(&self) -> &[PathBuf] {
        &self.logs_applied
    }

    /// Whether what the hive holds may be out of date: it was dirty and no
    /// log could be applied, or a log could not be read.
    pub fn may_be_out_of_date(&self) -> bool {
        self.read_dirty || self.unread_log
    }

    /// The base block's last-written time; see [`base_block_last_written`].
    pub fn last_written(&self) -> DateTime<Utc> {
        base_block_last_written(&self.image)
    }

    /// The bytes notatin parsed: the recovered image when logs were applied,
    /// the primary as read otherwise.
    pub fn image(&self) -> &[u8] {
        &self.image
    }

    /// [`Hive::image`], shared rather than borrowed.
    pub(crate) fn shared_image(&self) -> Arc<[u8]> {
        Arc::clone(&self.image)
    }

    /// The hive format's minor version (base block offset 0x18); 0 when the
    /// image is too short to hold it.
    pub fn minor_version(&self) -> u32 {
        self.image
            .get(0x18..0x1c)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, u32::from_le_bytes)
    }

    /// Every cell of the image, free or allocated, in the order Registry's
    /// hbin walk visits them: [`hbin_cells`] over [`Hive::image`].
    pub fn cells(&self) -> HbinCells<'_> {
        hbin_cells(self.image())
    }

    /// The bytes of `value`'s data cell after its data (Registry 2026.10
    /// `VkCellRecord.ValueDataSlack`): see [`image::value_data_slack`].
    pub fn value_data_slack(&self, value: &CellKeyValue) -> Vec<u8> {
        image::value_data_slack(
            self.image(),
            self.minor_version(),
            value.detail.data_size_raw(),
            value.detail.data_offset_relative(),
        )
    }

    pub fn hive_type(&self) -> HiveType {
        self.hive_type
    }

    pub fn hive_name(&self) -> &str {
        &self.hive_name
    }

    /// The logs passed to `open` that were left out because they do not
    /// belong to this copy of the hive (see [`log_predates_hive`]).
    pub fn stale_logs(&self) -> &[PathBuf] {
        &self.stale_logs
    }

    /// The root key, if present.
    pub fn root(&mut self) -> Option<CellKeyNode> {
        self.parser.get_root_key().ok().flatten()
    }

    /// Resolve a key by path **without** the root key name (RECmd `KeyPath`
    /// form, e.g. `Microsoft\Windows\CurrentVersion\Run`).
    pub fn get_key(&mut self, key_path: &str) -> Option<CellKeyNode> {
        self.parser.get_key(key_path, false).ok().flatten()
    }

    /// Direct subkeys of `key`.
    pub fn sub_keys(&mut self, key: &mut CellKeyNode) -> Vec<CellKeyNode> {
        key.read_sub_keys(&mut self.parser)
    }
}

/// The directory to scan for `primary`'s logs. A bare relative name
/// (`Amcache.hve`) has an empty parent, which `read_dir` rejects; it means the
/// current directory, as `Helper.LogFiles` reads an empty directory as `"."`.
fn sibling_dir(primary: &Path) -> Option<&Path> {
    primary.parent().map(|dir| {
        if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        }
    })
}

/// `.LOG1` then `.LOG2` beside `primary`, names matched ASCII-case-insensitively, zero-length
/// files left out: the pairing RETriage, SBETriage and AppCompatTriage use. Bare `.LOG` is not
/// paired; AmcacheTriage pairs it through [`amcache_log_files`].
///
/// Evidence collected from Windows can name the primary `NTUSER.DAT` and its
/// logs `ntuser.dat.LOG1`, and the filesystem it is examined on may be case
/// sensitive, so the directory is scanned rather than joined.
pub fn log_siblings(primary: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (sibling_dir(primary), primary.file_name()) else {
        return Vec::new();
    };
    let Some(name) = name.to_str() else {
        return Vec::new();
    };
    let entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    [".LOG1", ".LOG2"]
        .iter()
        .filter_map(|ext| {
            let target = format!("{name}{ext}");
            entries
                .iter()
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case(&target))
                        && std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() > 0)
                })
                .cloned()
        })
        .collect()
}

/// The transaction logs AmcacheParser 2026.10 pairs with `primary`
/// (`Amcache/Helper.cs` `LogFiles`): every file beside it named
/// `<hive>.LOG`, `<hive>.LOG1` or `<hive>.LOG2`, the prefix matched
/// ASCII-case-insensitively, that is not empty, sorted by the upper-cased
/// name (`StringComparer.OrdinalIgnoreCase`). Case variants that tie are
/// ordered by the name itself so the result is deterministic; .NET leaves
/// them in directory order.
///
/// Unlike [`log_siblings`] this pairs the bare `.LOG` of Windows 8 and
/// earlier. Only AmcacheTriage uses it. Replay tells the three apart by
/// name, and does not apply a pre-8.1 (`DIRT`) `.LOG`, so pairing one is a
/// no-op there.
pub fn amcache_log_files(primary: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(hive)) = (sibling_dir(primary), primary.file_name()) else {
        return Vec::new();
    };
    let Some(hive) = hive.to_str() else {
        return Vec::new();
    };
    let mut logs: Vec<(String, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?.to_owned();
            (is_amcache_log_name(hive, &name)
                && std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() > 0))
            .then_some((name, path))
        })
        .collect();
    sort_amcache_logs(&mut logs);
    logs.into_iter().map(|(_, path)| path).collect()
}

/// `Helper.LogFiles`' name test: at most five UTF-16 units longer than
/// `hive`, starting `<hive>.LOG` in any ASCII case, with `""`, `"1"` or `"2"`
/// after it.
fn is_amcache_log_name(hive: &str, name: &str) -> bool {
    let prefix = format!("{hive}.LOG");
    if name.encode_utf16().count() > hive.encode_utf16().count().saturating_add(5) {
        return false;
    }
    // An ASCII-case-insensitive match keeps the byte length, so the suffix
    // starts right after the prefix.
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
        && matches!(name.get(prefix.len()..), Some("" | "1" | "2"))
}

/// `OrderBy(name, StringComparer.OrdinalIgnoreCase)`, with ties between case
/// variants broken by the name itself.
fn sort_amcache_logs(logs: &mut [(String, PathBuf)]) {
    logs.sort_by(|(a, _), (b, _)| {
        a.to_ascii_uppercase()
            .cmp(&b.to_ascii_uppercase())
            .then_with(|| a.cmp(b))
    });
}

/// The primary sequence number of a `regf` base block, or `None` when the
/// bytes are not one.
pub fn base_block_sequence(block: &[u8]) -> Option<u32> {
    if block.get(..4)? != b"regf" {
        return None;
    }
    let seq: [u8; 4] = block.get(4..8)?.try_into().ok()?;
    Some(u32::from_le_bytes(seq))
}

/// The last-written time of a `regf` base block: the i64 FILETIME at 0x0C.
///
/// Registry 2026.10's `Helpers.FileTime`: a negative value, one past the
/// FILETIME maximum, or a block too short to hold the field reads as
/// 1601-01-01T00:00:00Z, and so does tick 0.
pub fn base_block_last_written(block: &[u8]) -> DateTime<Utc> {
    let epoch = || {
        Utc.with_ymd_and_hms(1601, 1, 1, 0, 0, 0)
            .single()
            .unwrap_or(DateTime::<Utc>::MIN_UTC)
    };
    let Some(raw) = block
        .get(0x0c..0x14)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
    else {
        return epoch();
    };
    filetime_to_datetime(i64::from_le_bytes(raw).into()).unwrap_or_else(epoch)
}

/// The stderr line for a transaction log left out by `log_predates_hive`.
/// Informational, not a warning: skipping it is the right outcome (replaying
/// it emptied WS-Laptop02's `InventoryApplicationFile`), so it names the
/// files, not their extracted paths, and says why the hive is complete.
pub(crate) fn stale_log_note(log: &Path, primary: &Path) -> String {
    let name = |p: &Path| {
        p.file_name()
            .unwrap_or(p.as_os_str())
            .to_string_lossy()
            .into_owned()
    };
    format!(
        "note: skipped {}: it predates {}'s last reorganization, whose changes are already in the hive",
        name(log),
        name(primary)
    )
}

/// The Windows 10 "last reorganized" FILETIME of a `regf` base block: the
/// eight bytes at 0xA8, present when 0xA4 holds the `rmtm` signature.
pub fn last_reorganized(block: &[u8]) -> Option<u64> {
    if block.get(..4)? != b"regf" || block.get(0xa4..0xa8)? != b"rmtm" {
        return None;
    }
    let raw: [u8; 8] = block.get(0xa8..0xb0)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw)).filter(|t| *t != 0)
}

/// Whether the transaction log with base block `log` was written before the
/// hive with base block `primary` was last reorganized, and would still be
/// replayed onto it.
///
/// Windows 10 rewrites a hive from time to time, stamps the new base block
/// with the time, and may restart its sequence numbers; the `.LOG1`/`.LOG2`
/// beside it can still hold the old copy's entries. A log written since
/// carries the same stamp in its own base block. Replay (Registry's, and
/// [`crate::replay`]) takes any log whose entries are not older than the
/// primary's secondary sequence number, so an old log numbered higher than
/// the restarted hive lays the old copy's pages over the new one:
/// WS-Laptop02's Amcache, reorganized at 735 with logs at 36930, came back
/// with no `InventoryApplicationFile` at all. Leaving it out is our
/// divergence from Registry 2026.10.
///
/// Sequence gaps alone prove nothing: a log from the same reorganization
/// routinely starts dozens of numbers past the primary, and RECmd replays
/// it. An old log numbered below the hive is refused by replay already, and
/// a primary with no reorganization stamp gives nothing to compare, so both
/// are left alone.
pub fn log_predates_hive(primary: &[u8], log: &[u8]) -> bool {
    let (Some(reorganized), Some(log_seq)) = (last_reorganized(primary), base_block_sequence(log))
    else {
        return false;
    };
    let Some(secondary) = primary
        .get(8..12)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
    else {
        return false;
    };
    log_seq >= secondary && last_reorganized(log) != Some(reorganized)
}

/// The first 512 bytes of `path`: a hive or log base block.
fn read_base_block(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut block = Vec::with_capacity(512);
    std::fs::File::open(path)
        .ok()?
        .take(512)
        .read_to_end(&mut block)
        .ok()?;
    Some(block)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_stale_log_note_names_files_and_is_not_a_warning() {
        let note = super::stale_log_note(
            std::path::Path::new(
                "/tmp/run/_extracted/C%3A/Windows/appcompat/Programs/Amcache.hve.LOG1",
            ),
            std::path::Path::new("/tmp/run/_extracted/C%3A/Windows/appcompat/Programs/Amcache.hve"),
        );
        assert_eq!(
            note,
            "note: skipped Amcache.hve.LOG1: it predates Amcache.hve's last reorganization, \
             whose changes are already in the hive"
        );
        assert!(!note.contains("warning"));
        assert!(!note.contains("/tmp/run"));
    }

    use super::*;

    /// A base block at `seq` (primary and secondary) whose Windows 10
    /// "last reorganized" field holds `reorg`, or no `rmtm` signature at all.
    fn block(seq: u32, reorg: Option<u64>) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[..4].copy_from_slice(b"regf");
        b[4..8].copy_from_slice(&seq.to_le_bytes());
        b[8..12].copy_from_slice(&seq.to_le_bytes());
        if let Some(t) = reorg {
            b[0xa4..0xa8].copy_from_slice(b"rmtm");
            b[0xa8..0xb0].copy_from_slice(&t.to_le_bytes());
        }
        b
    }

    /// WS-Laptop02's Amcache: reorganized at sequence 735, its logs from
    /// the copy before (LOG1 never reorganized, LOG2 a week older).
    #[test]
    fn a_log_from_before_the_hives_reorganization_predates_it() {
        let mut hive = block(735, Some(0x01dd_24c5_0000_0000));
        hive[8..12].copy_from_slice(&734u32.to_le_bytes());
        assert!(log_predates_hive(&hive, &block(36930, None)));
        assert!(log_predates_hive(
            &hive,
            &block(36931, Some(0x01dd_1f00_0000_0000))
        ));
    }

    /// DESKTOP-OA8SHHC's SYSTEM is at 6983 and its logs start at 6992, a gap
    /// Windows leaves routinely; RECmd replays them, and so must we.
    #[test]
    fn a_log_with_the_hives_reorganization_time_is_kept_across_a_gap() {
        let reorg = Some(0x01dc_b26f_0000_0000);
        let hive = block(6983, reorg);
        assert!(!log_predates_hive(&hive, &block(6992, reorg)));
        assert!(!log_predates_hive(&hive, &block(7009, reorg)));
    }

    /// A pre-reorganization log numbered below the hive is refused by replay
    /// anyway, so it is not worth a warning; and without a reorganization
    /// time on the primary there is nothing to compare.
    #[test]
    fn older_logs_and_unstamped_hives_are_left_to_replay() {
        let hive = block(363, Some(0x01dc_b100_0000_0000));
        assert!(!log_predates_hive(
            &hive,
            &block(328, Some(0x01db_6700_0000_0000))
        ));
        assert!(!log_predates_hive(&block(735, None), &block(36930, None)));
        assert!(!log_predates_hive(&hive, b"not a base block"));
        assert!(!log_predates_hive(b"", &block(36930, None)));
    }

    #[test]
    fn base_block_sequence_reads_the_primary_sequence_number() {
        let mut block = vec![0u8; 512];
        block[..4].copy_from_slice(b"regf");
        block[4..8].copy_from_slice(&0x9042u32.to_le_bytes());
        assert_eq!(base_block_sequence(&block), Some(0x9042));
        assert_eq!(base_block_sequence(&block[..7]), None);
        block[0] = b'x';
        assert_eq!(base_block_sequence(&block), None);
    }

    /// Writes each `(name, bytes)` into a fresh tempdir.
    fn dir_with(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, bytes) in files {
            std::fs::write(dir.path().join(name), bytes).expect("write");
        }
        dir
    }

    fn names(paths: &[PathBuf]) -> Vec<String> {
        paths
            .iter()
            .map(|p| p.file_name().expect("name").to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn log_siblings_matches_case_insensitively() {
        let dir = dir_with(&[
            ("NTUSER.DAT", b"regf"),
            ("ntuser.dat.log1", b"x"),
            ("NTUSER.DAT.Log2", b"x"),
        ]);
        let logs = log_siblings(&dir.path().join("NTUSER.DAT"));
        assert_eq!(names(&logs), ["ntuser.dat.log1", "NTUSER.DAT.Log2"]);
        assert!(logs.iter().all(|p| p.parent() == Some(dir.path())));
    }

    #[test]
    fn log_siblings_orders_log1_then_log2() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["X.LOG2", "X.LOG1", "X"] {
            std::fs::write(dir.path().join(name), b"x").expect("write");
        }
        assert_eq!(
            log_siblings(&dir.path().join("X")),
            [dir.path().join("X.LOG1"), dir.path().join("X.LOG2")]
        );
    }

    /// A zero-byte log is common in a collection of a clean hive; AmcacheParser
    /// 2026.10 (`Helper.LogFiles`) leaves it out.
    #[test]
    fn log_siblings_skips_zero_length_files() {
        let dir = dir_with(&[
            ("Amcache.hve", b"regf"),
            ("amcache.hve.LOG1", b""),
            ("Amcache.hve.LOG2", b"x"),
        ]);
        let logs = log_siblings(&dir.path().join("Amcache.hve"));
        assert_eq!(names(&logs), ["Amcache.hve.LOG2"]);
    }

    /// A bare `.LOG` (the old single-log scheme) is not paired (Task 24).
    #[test]
    fn log_siblings_ignores_bare_log_and_other_names() {
        let dir = dir_with(&[
            ("X", b"regf"),
            ("X.LOG", b"x"),
            ("X.LOG3", b"x"),
            ("X.LOG1.bak", b"x"),
            ("Y.LOG1", b"x"),
        ]);
        assert!(log_siblings(&dir.path().join("X")).is_empty());
        assert!(log_siblings(Path::new("")).is_empty());
    }

    #[test]
    fn amcache_log_files_pairs_win8_dot_log_first_like_helper_logfiles() {
        let dir = dir_with(&[
            ("Amcache.hve", b"regf"),
            ("Amcache.hve.LOG", b"x"),
            ("amcache.hve.log2", b"x"),
            ("Amcache.hve.LOG1", b"x"),
            ("Amcache.hve.LOG3", b"x"),
            ("Amcache.hve.LOGX", b"x"),
            ("Amcache.hve.LOG12", b"x"),
        ]);
        let logs = amcache_log_files(&dir.path().join("Amcache.hve"));
        assert_eq!(
            names(&logs),
            ["Amcache.hve.LOG", "Amcache.hve.LOG1", "amcache.hve.log2"]
        );
        assert!(logs.iter().all(|p| p.parent() == Some(dir.path())));
        // The other tools' pairing is unchanged: no bare `.LOG`.
        let logs = log_siblings(&dir.path().join("Amcache.hve"));
        assert_eq!(names(&logs), ["Amcache.hve.LOG1", "amcache.hve.log2"]);
    }

    #[test]
    fn amcache_log_files_skips_empty_logs_including_dot_log() {
        let dir = dir_with(&[
            ("Amcache.hve", b"regf"),
            ("Amcache.hve.LOG", b""),
            ("amcache.hve.LOG1", b""),
            ("Amcache.hve.LOG2", b"x"),
        ]);
        assert_eq!(
            names(&amcache_log_files(&dir.path().join("Amcache.hve"))),
            ["Amcache.hve.LOG2"]
        );
        assert!(amcache_log_files(Path::new("")).is_empty());
    }

    /// `Helper.LogFiles` matches the hive's own name as a prefix, so another
    /// hive's logs, a longer name and a directory are not paired.
    #[test]
    fn amcache_log_files_ignores_other_hives_and_directories() {
        let dir = dir_with(&[
            ("Amcache.hve", b"regf"),
            ("Other.hve.LOG1", b"x"),
            ("Amcache.hve.LOG1.bak", b"x"),
            ("XAmcache.hve.LOG1", b"x"),
        ]);
        std::fs::create_dir(dir.path().join("Amcache.hve.LOG2")).expect("mkdir");
        assert!(amcache_log_files(&dir.path().join("Amcache.hve")).is_empty());
    }

    /// The name rule and the ordering, free of the file system, so case
    /// variants are covered on a case-insensitive volume too.
    #[test]
    fn amcache_log_name_rule_and_order_match_helper_logfiles() {
        let hive = "Amcache.hve";
        for ok in [
            "Amcache.hve.LOG",
            "amcache.HVE.log",
            "Amcache.hve.Log1",
            "AMCACHE.HVE.LOG2",
        ] {
            assert!(is_amcache_log_name(hive, ok), "{ok}");
        }
        for bad in [
            "Amcache.hve",
            "Amcache.hve.LO",
            "Amcache.hve.LOG3",
            "Amcache.hve.LOG12",
            "Amcache.hve.LOGX",
            "Amcache.hve.LOG1.bak",
            "Amcache.hv.LOG1",
            "Other.hve.LOG1",
            "",
        ] {
            assert!(!is_amcache_log_name(hive, bad), "{bad}");
        }
        // Non-ASCII never splits a char, and differs only by exact match.
        assert!(!is_amcache_log_name(hive, "Amcache.hv\u{e9}.LOG"));
        assert!(!is_amcache_log_name("\u{e9}", "\u{c9}.LOG"));
        assert!(is_amcache_log_name("\u{e9}", "\u{e9}.log1"));

        let mut logs: Vec<(String, PathBuf)> = [
            "amcache.hve.log1",
            "Amcache.hve.LOG2",
            "Amcache.hve.LOG1",
            "AMCACHE.HVE.LOG",
        ]
        .iter()
        .map(|n| (n.to_string(), PathBuf::from(n)))
        .collect();
        sort_amcache_logs(&mut logs);
        let order: Vec<&str> = logs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            order,
            [
                "AMCACHE.HVE.LOG",
                "Amcache.hve.LOG1",
                "amcache.hve.log1",
                "Amcache.hve.LOG2"
            ]
        );
    }

    /// A case-sensitive file system can hold both spellings; `Helper.LogFiles`
    /// returns both. Skipped where the second write lands on the first file.
    #[test]
    fn amcache_log_files_keeps_both_case_variants() {
        let dir = dir_with(&[
            ("Amcache.hve", b"regf"),
            ("Amcache.hve.LOG1", b"x"),
            ("amcache.hve.log1", b"y"),
        ]);
        if std::fs::read_dir(dir.path()).expect("read_dir").count() < 3 {
            eprintln!("SKIP: case-insensitive file system");
            return;
        }
        assert_eq!(
            names(&amcache_log_files(&dir.path().join("Amcache.hve"))),
            ["Amcache.hve.LOG1", "amcache.hve.log1"]
        );
    }

    /// A builder hive with sequence numbers `primary`/`secondary`, stamped as
    /// reorganized (so a log without the stamp predates it).
    fn reorganized_hive(primary: u32, secondary: u32) -> Vec<u8> {
        let mut hive = triage_testkit::regf::RegfBuilder::new()
            .sequence(primary, secondary)
            .build();
        hive[0xa4..0xa8].copy_from_slice(b"rmtm");
        hive[0xa8..0xb0].copy_from_slice(&0x01dc_b26f_0000_0000u64.to_le_bytes());
        triage_testkit::regf::fix_checksum(&mut hive);
        hive
    }

    /// Opens `hive` written as `X` with `logs` (name, bytes) beside it.
    fn open_dir(hive: &[u8], logs: &[(&str, &[u8])], rule: DirtyRule) -> (tempfile::TempDir, Hive) {
        let mut files = vec![("X", hive)];
        files.extend_from_slice(logs);
        let dir = dir_with(&files);
        let paths: Vec<PathBuf> = logs.iter().map(|(n, _)| dir.path().join(n)).collect();
        let options = OpenOptions {
            recover_deleted: false,
            dirty_rule: rule,
            read_as_is: false,
        };
        let opened = Hive::open_with(&dir.path().join("X"), &paths, options).expect("open");
        (dir, opened)
    }

    /// A dirty hive with no usable log still opens, read as it is, with the
    /// "no transaction log could be applied" warning: whether no log was
    /// given, or every one dropped out (empty, or from before the hive's
    /// reorganization) before replay.
    #[test]
    fn dirty_hive_without_a_usable_log_is_read_as_is_with_a_warning() {
        let hive = reorganized_hive(10, 9);
        let stale = block(20, None);
        let cases: [&[(&str, &[u8])]; 3] = [
            &[],
            &[("X.LOG1", b""), ("X.LOG2", b"")],
            &[("X.LOG1", &stale), ("X.LOG2", b"")],
        ];
        for (i, logs) in cases.into_iter().enumerate() {
            for rule in [DirtyRule::SequenceOrChecksum, DirtyRule::SequenceOnly] {
                let (_dir, opened) = open_dir(&hive, logs, rule);
                assert!(opened.logs_applied().is_empty(), "case {i} {rule:?}");
                assert_eq!(opened.image(), &hive[..], "case {i} {rule:?}");
                assert!(opened.read_dirty, "case {i} {rule:?}: no warning");
            }
        }
        let (_dir, opened) = open_dir(&hive, cases[2], DirtyRule::default());
        assert_eq!(opened.stale_logs().len(), 1);
    }

    /// `read_as_is` (srume-triage, srum-net-triage) takes no dirty decision:
    /// a dirty hive with logs beside it is read untouched, the logs are not
    /// looked at, and no warning is printed.
    #[test]
    fn read_as_is_skips_replay_and_the_dirty_warning() {
        let hive = reorganized_hive(10, 9);
        let stale = block(20, None);
        let logs: &[(&str, &[u8])] = &[("X.LOG1", &stale), ("X.LOG2", b"")];
        let dir = dir_with(&[("X", &hive[..]), logs[0], logs[1]]);
        let paths: Vec<PathBuf> = logs.iter().map(|(n, _)| dir.path().join(n)).collect();
        for paths in [&paths[..], &[]] {
            let options = OpenOptions {
                read_as_is: true,
                ..OpenOptions::default()
            };
            let opened = Hive::open_with(&dir.path().join("X"), paths, options).expect("open");
            assert!(!opened.read_dirty, "{} logs: warned", paths.len());
            assert!(opened.logs_applied().is_empty());
            assert!(opened.stale_logs().is_empty());
            assert_eq!(opened.image(), &hive[..]);
        }
    }

    /// No warning for a clean hive, or for one whose only fault is its
    /// checksum when there is no log (not dirty by the EZ rule).
    #[test]
    fn clean_hive_without_logs_opens_without_a_warning() {
        let clean = reorganized_hive(10, 10);
        let (_dir, opened) = open_dir(&clean, &[], DirtyRule::default());
        assert!(!opened.read_dirty);

        let mut bad_sum = clean.clone();
        bad_sum[0x30] ^= 0xFF;
        let (_dir, opened) = open_dir(&bad_sum, &[("X.LOG1", b"")], DirtyRule::default());
        assert!(!opened.read_dirty);
        assert_eq!(opened.image(), &bad_sum[..]);
    }

    /// A caller can ask whether what it reads may be out of date: a dirty
    /// hive nothing was applied to, or a log that could not be read.
    #[test]
    fn a_hive_says_when_it_may_be_out_of_date() {
        let dirty = reorganized_hive(10, 9);
        let (_dir, opened) = open_dir(&dirty, &[], DirtyRule::default());
        assert!(opened.may_be_out_of_date());

        let clean = reorganized_hive(10, 10);
        let (dir, opened) = open_dir(&clean, &[], DirtyRule::default());
        assert!(!opened.may_be_out_of_date());

        // A directory where a log should be cannot be read.
        let log = dir.path().join("X.LOG1");
        std::fs::create_dir(&log).unwrap();
        let opened = Hive::open(&dir.path().join("X"), &[log], false).expect("open");
        assert!(opened.may_be_out_of_date());
    }

    /// Locate a SOFTWARE hive in the read-only captures, if present.
    fn find_software_hive() -> Option<(PathBuf, Vec<PathBuf>)> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test captures");
        if !root.exists() {
            return None;
        }
        for entry in walkdir_min(&root) {
            if entry.file_name().and_then(|s| s.to_str()) == Some("SOFTWARE") {
                let dir = entry.parent().unwrap();
                let mut logs = Vec::new();
                for ext in ["SOFTWARE.LOG1", "SOFTWARE.LOG2"] {
                    let p = dir.join(ext);
                    if p.exists() {
                        logs.push(p);
                    }
                }
                return Some((entry, logs));
            }
        }
        None
    }

    // Tiny recursive file walk to avoid pulling walkdir into this crate's deps.
    fn walkdir_min(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
        out
    }

    #[test]
    fn opens_software_hive_and_reads_root() {
        let Some((primary, logs)) = find_software_hive() else {
            eprintln!("SKIP: no SOFTWARE hive in test captures");
            return;
        };
        let mut hive = Hive::open(&primary, &logs, true).expect("open");
        assert_eq!(hive.hive_type(), HiveType::Software);
        let root = hive.root().expect("root key");
        let mut root = root;
        let subs = hive.sub_keys(&mut root);
        assert!(!subs.is_empty(), "SOFTWARE root should have subkeys");
        assert!(subs
            .iter()
            .any(|k| k.key_name.eq_ignore_ascii_case("Microsoft")));
    }
}
