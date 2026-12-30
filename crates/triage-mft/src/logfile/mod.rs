//! NTFS `$LogFile`, as MFT 2026.10.4 reads it (`LogFile/*.cs`).
//!
//! - [`lfs`] is the LFS container: restart pages, fixups, fast/tail page
//!   copies, LSN-to-offset mapping and the record walk.
//! - [`ntfs`] decodes the NTFS client data of each client record
//!   (`NtfsLogRecord.cs`), and [`checkpoint`] the checkpoint records and the
//!   open attribute table (`Checkpoint.cs`).
//! - [`parse_logfile`] puts them together as `LogFile`'s constructor does
//!   (decode every record, `ResolveOpenAttributes`, `GroupTransactions`),
//!   with MFTECmd's `LoadLogFile` cluster size inference on top.
//!
//! - [`rows`] turns the records into MFTECmd's 39-column rows
//!   (`LogFileRows.cs`), with paths from [`targets`] when the volume's `$MFT`
//!   is there.

pub mod checkpoint;
pub mod lfs;
pub mod ntfs;
pub mod rows;
pub mod targets;
#[cfg(test)]
pub(crate) mod testutil;

use std::collections::HashMap;

pub use checkpoint::{
    open_attribute_from_record, parse_attribute_names, parse_open_attribute_table,
    parse_restart_area, NtfsRestartArea, OpenAttribute,
};
pub use lfs::{check_log_start, parse_lfs, LfsLog, LfsRecord, LogFileError, PageInfo};
pub use ntfs::{decode_ntfs, FileNameUpdate, LoggedIndexEntry, NtfsRecord};
pub use rows::{log_rows, LogFileRecord, LogRows};
pub use targets::{LogTargetIndex, TargetRecord};

pub use crate::dotnet::{ENTRY_FLAGS, NTFS_OPERATIONS};

use ntfs::op;

/// `LogRecordType.ClientRecord`.
const CLIENT_RECORD: u32 = 1;
/// `LogRecordType.ClientRestart`.
const CLIENT_RESTART: u32 = 2;
/// `LoadLogFile`'s `defaultClusterSize`, the NTFS default.
const DEFAULT_CLUSTER_SIZE: i64 = 4096;
/// `LoadLogFile`: how many logged FILE records the inference looks at.
const CLUSTER_SAMPLES: usize = 5000;
/// `GapPages`: records further apart than this many pages / 8 start a new
/// stretch for open attribute resolution.
const GAP_PAGES: u64 = 64;

/// `NoTargetAttribute`: operations whose `TargetAttribute` is not an open
/// attribute.
const NO_TARGET_ATTRIBUTE: [u16; 10] = [
    op::NOOP,
    op::COMPENSATION_LOG_RECORD,
    op::END_TOP_LEVEL_ACTION,
    op::PREPARE_TRANSACTION,
    op::COMMIT_TRANSACTION,
    op::FORGET_TRANSACTION,
    op::OPEN_ATTRIBUTE_TABLE_DUMP,
    op::ATTRIBUTE_NAMES_DUMP,
    op::DIRTY_PAGE_TABLE_DUMP,
    op::TRANSACTION_TABLE_DUMP,
];

/// `LogRecord` with its NTFS half.
#[derive(Clone, Debug)]
pub struct LogRecord {
    pub lfs: LfsRecord,
    /// Client records of at least 0x20 bytes: the NTFS operation.
    pub ntfs: Option<NtfsRecord>,
    /// Client restart records of at least 0x40 bytes: the checkpoint.
    pub restart: Option<NtfsRestartArea>,
    /// The first record of this record's transaction, from the previous LSN
    /// chain; for a transaction that began before the oldest record in the
    /// log, the LSN its chain leaves the log at.
    pub transaction_first_lsn: u64,
}

/// `LogFile`: the parsed log.
#[derive(Clone, Debug)]
pub struct LogFile {
    pub page_size: u32,
    pub major_version: i16,
    pub minor_version: i16,
    /// The cluster size the target `$MFT` entries were worked out with.
    pub cluster_size: i64,
    pub current_lsn: u64,
    pub clean_dismount: bool,
    /// In LSN order.
    pub records: Vec<LogRecord>,
    /// The container's problems, then the NTFS decode's, in LSN order.
    pub parse_errors: Vec<String>,
}

/// MFTECmd's `LoadLogFile`: parse at 4096-byte clusters, infer the cluster
/// size from the logged FILE records (their entry numbers say where they
/// are), and decode again when it differs.
///
/// Upstream re-reads the whole file for the second pass; the LFS container
/// does not depend on the cluster size, so only the NTFS half is redone here,
/// with the same records and messages as a full reparse.
pub fn parse_logfile(bytes: &[u8]) -> Result<LogFile, LogFileError> {
    let lfs = parse_lfs(bytes)?;
    let mut log = LogFile {
        page_size: lfs.page_size,
        major_version: lfs.major_version,
        minor_version: lfs.minor_version,
        cluster_size: DEFAULT_CLUSTER_SIZE,
        current_lsn: lfs.current_lsn,
        clean_dismount: lfs.clean_dismount,
        records: lfs
            .records
            .into_iter()
            .map(|r| LogRecord {
                lfs: r,
                ntfs: None,
                restart: None,
                transaction_first_lsn: 0,
            })
            .collect(),
        parse_errors: Vec::new(),
    };
    decode_records(&mut log, &lfs.parse_errors, DEFAULT_CLUSTER_SIZE);
    let best = infer_cluster_size(&log.records);
    if best != DEFAULT_CLUSTER_SIZE {
        decode_records(&mut log, &lfs.parse_errors, best);
    }
    Ok(log)
}

/// `LogFile`'s constructor from the record list on, at `cluster_size`:
/// decode every record (afresh, replacing any earlier decode and its
/// messages), then resolve open attributes and group transactions.
fn decode_records(log: &mut LogFile, lfs_errors: &[String], cluster_size: i64) {
    let mut parse_errors = lfs_errors.to_vec();
    for record in &mut log.records {
        record.ntfs = (record.lfs.record_type == CLIENT_RECORD
            && record.lfs.client_data.len() >= ntfs::HEADER_SIZE)
            .then(|| {
                decode_ntfs(
                    &record.lfs.client_data,
                    cluster_size,
                    record.lfs.lsn,
                    &mut parse_errors,
                )
            });
    }
    for record in &mut log.records {
        record.restart = if record.lfs.record_type == CLIENT_RESTART {
            parse_restart_area(&record.lfs.client_data)
        } else {
            None
        };
    }
    resolve_open_attributes(&mut log.records, u64::from(log.page_size));
    group_transactions(&mut log.records);
    log.cluster_size = cluster_size;
    log.parse_errors = parse_errors;
}

/// `LoadLogFile`'s inference: of the first 5000 records with a logged FILE
/// record whose entry is above 0, count those whose target works out to that
/// entry, for 4096 first and then 512 B to 2 MiB; a strictly higher count
/// wins.
fn infer_cluster_size(records: &[LogRecord]) -> i64 {
    let samples: Vec<&NtfsRecord> = records
        .iter()
        .filter_map(|r| r.ntfs.as_ref())
        .filter(|n| n.file_record.as_ref().is_some_and(|f| f.entry_number > 0))
        .take(CLUSTER_SAMPLES)
        .collect();
    if samples.is_empty() {
        return DEFAULT_CLUSTER_SIZE;
    }
    let matches = |cluster_size: i64| {
        samples
            .iter()
            .filter(|n| {
                let record_size = if n.target_block_size > 0 {
                    i64::from(n.target_block_size) * 512
                } else {
                    ntfs::DEFAULT_FILE_RECORD_SIZE
                };
                let entry = n.file_record.as_ref().map_or(0, |f| f.entry_number);
                n.target_vcn
                    .wrapping_mul(cluster_size)
                    .wrapping_add(i64::from(n.cluster_block_offset) * 512)
                    / record_size
                    == i64::from(entry)
            })
            .count()
    };
    let mut best = DEFAULT_CLUSTER_SIZE;
    let mut best_matches = matches(DEFAULT_CLUSTER_SIZE);
    let mut cluster_size = 512;
    while cluster_size <= 2 * 1024 * 1024 {
        let m = matches(cluster_size);
        if m > best_matches {
            best = cluster_size;
            best_matches = m;
        }
        cluster_size *= 2;
    }
    best
}

/// Where a definition of an open attribute came from, to write its final
/// name back.
#[derive(Clone, Copy)]
enum Source {
    /// `records[record].ntfs.open_attribute_table[entry]`.
    Table { record: usize, entry: usize },
    /// `records[record].ntfs.opened_attribute`.
    Opened { record: usize },
}

/// `LogFile.ResolveOpenAttributes`: sets each record's
/// `target_open_attribute`.
///
/// Each checkpoint dumps the open attribute table (and the names, linked by
/// its restart area or else the next names dump), and
/// `OpenNonresidentAttribute` records add entries between checkpoints. A
/// record uses the newest definition of its table offset at or before its
/// LSN; before the first one, the oldest (an attribute that was open before
/// the log starts). Both only within a stretch of the log: a restart area
/// without a table (a mount or a clean dismount) starts a new table, and
/// where records are missing the table may have changed. With nothing in its
/// stretch, a record takes the nearest definition from anywhere, marked
/// inferred.
///
/// Upstream shares one `OpenAttribute` object between the record that
/// defines it and every record that targets it; here the definitions live in
/// one list, get their names there, and are then written back to their
/// records and cloned into the targets.
fn resolve_open_attributes(records: &mut [LogRecord], page_size: u64) {
    let names_by_lsn: HashMap<u64, usize> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.ntfs.as_ref().is_some_and(|n| n.attribute_names.is_some()))
        .map(|(i, r)| (r.lfs.lsn, i))
        .collect();
    // The first restart area naming a table gives its names dump.
    let mut names_for: HashMap<u64, u64> = HashMap::new();
    for restart in records.iter().filter_map(|r| r.restart.as_ref()) {
        if restart.open_attribute_table_lsn != 0 {
            names_for
                .entry(restart.open_attribute_table_lsn)
                .or_insert(restart.attribute_names_lsn);
        }
    }
    // Records are in LSN order, so this is sorted.
    let name_dumps: Vec<u64> = records
        .iter()
        .filter(|r| names_by_lsn.contains_key(&r.lfs.lsn))
        .map(|r| r.lfs.lsn)
        .collect();

    let mut boundaries: Vec<u64> = records
        .iter()
        .filter(|r| {
            r.lfs.record_type == CLIENT_RESTART
                && r.restart
                    .as_ref()
                    .is_none_or(|a| a.open_attribute_table_lsn == 0)
        })
        .map(|r| r.lfs.lsn)
        .collect();
    // Where many records are missing (left from an older pass, or lost
    // pages), the table may have changed unseen.
    let gap = page_size.saturating_mul(GAP_PAGES) / 8;
    boundaries.extend(
        records
            .windows(2)
            .filter(|w| w[1].lfs.lsn.saturating_sub(w[0].lfs.lsn) > gap)
            .map(|w| w[1].lfs.lsn),
    );
    boundaries.sort_unstable();
    // The stretch an LSN is in: the number of boundaries at or before it
    // (upstream's `BinarySearch`, `at + 1` on a hit and `~at` on a miss).
    let mount = |lsn: u64| boundaries.partition_point(|&b| b <= lsn);

    let names_of = |index: usize| {
        records
            .get(index)
            .and_then(|r| r.ntfs.as_ref())
            .and_then(|n| n.attribute_names.as_ref())
    };

    let mut defs: Vec<(OpenAttribute, Source)> = Vec::new();
    for (i, record) in records.iter().enumerate() {
        let Some(ntfs) = &record.ntfs else { continue };
        let lsn = record.lfs.lsn;
        if let Some(table) = &ntfs.open_attribute_table {
            // The names dump of the same checkpoint.
            let names = match names_for.get(&lsn) {
                Some(&names_lsn) if names_lsn != 0 => {
                    names_by_lsn.get(&names_lsn).and_then(|&n| names_of(n))
                }
                _ => {
                    let next = name_dumps.get(name_dumps.partition_point(|&t| t <= lsn));
                    next.filter(|&&n| n != 0 && mount(n) == mount(lsn))
                        .and_then(|n| names_by_lsn.get(n))
                        .and_then(|&n| names_of(n))
                }
            };
            for (e, entry) in table.iter().enumerate() {
                let mut entry = entry.clone();
                // The names dump has the named attributes; without one, the
                // names are not known.
                entry.name = names.map(|n| n.get(&entry.index).cloned().unwrap_or_default());
                defs.push((
                    entry,
                    Source::Table {
                        record: i,
                        entry: e,
                    },
                ));
            }
        }
        if let Some(opened) = &ntfs.opened_attribute {
            defs.push((opened.clone(), Source::Opened { record: i }));
        }
    }

    // Definitions by (stretch, offset) and by offset, each in LSN order.
    let mut definitions: HashMap<(usize, u16), Vec<usize>> = HashMap::new();
    let mut by_index: HashMap<u16, Vec<usize>> = HashMap::new();
    for (d, (entry, _)) in defs.iter().enumerate() {
        definitions
            .entry((mount(entry.defined_at_lsn), entry.index))
            .or_default()
            .push(d);
        by_index.entry(entry.index).or_default().push(d);
    }

    // Windows 7 open records have no name: take it from a later dump of the
    // same attribute in the same list. Each list is walked in order, and a
    // name set here is only seen by entries earlier in the list, which were
    // already done, as in upstream's loop.
    for list in definitions.values() {
        for (k, &d) in list.iter().enumerate() {
            if defs[d].0.name.is_some() {
                continue;
            }
            let (entry, sequence, attribute_type) = (
                defs[d].0.entry,
                defs[d].0.sequence,
                defs[d].0.attribute_type,
            );
            let same = list.iter().skip(k + 1).map(|&t| &defs[t].0).find(|t| {
                t.from_checkpoint
                    && t.name.is_some()
                    && t.entry == entry
                    && t.sequence == sequence
                    && t.attribute_type == attribute_type
            });
            defs[d].0.name = same.and_then(|t| t.name.clone());
        }
    }

    // The names as they ended up, on the records that define them.
    for (entry, source) in &defs {
        match *source {
            Source::Table { record, entry: e } => {
                if let Some(slot) = records
                    .get_mut(record)
                    .and_then(|r| r.ntfs.as_mut())
                    .and_then(|n| n.open_attribute_table.as_mut())
                    .and_then(|t| t.get_mut(e))
                {
                    slot.name.clone_from(&entry.name);
                }
            }
            Source::Opened { record } => {
                if let Some(slot) = records
                    .get_mut(record)
                    .and_then(|r| r.ntfs.as_mut())
                    .and_then(|n| n.opened_attribute.as_mut())
                {
                    slot.name.clone_from(&entry.name);
                }
            }
        }
    }

    // Lists are in LSN order (definitions are collected in record order, and
    // each is defined at its record's LSN): the last at or before `lsn`,
    // else the first. A binary search, so a log with many checkpoints stays
    // linear-logarithmic.
    let at_or_before = |list: &[usize], lsn: u64| {
        let p = list.partition_point(|&d| defs[d].0.defined_at_lsn <= lsn);
        list.get(p.saturating_sub(1)).copied()
    };
    for record in records.iter_mut() {
        let lsn = record.lfs.lsn;
        let Some(ntfs) = record.ntfs.as_mut() else {
            continue;
        };
        if ntfs.target_attribute == 0 || NO_TARGET_ATTRIBUTE.contains(&ntfs.redo_op) {
            continue;
        }
        let Some(list) = definitions.get(&(mount(lsn), ntfs.target_attribute)) else {
            // Nothing in this stretch defines it (typically records left from
            // an older pass): the nearest definition elsewhere, inferred.
            if let Some(d) = by_index
                .get(&ntfs.target_attribute)
                .and_then(|all| at_or_before(all, lsn))
            {
                ntfs.target_open_attribute = Some(defs[d].0.clone());
                ntfs.target_inferred = true;
            }
            continue;
        };
        if let Some(d) = at_or_before(list, lsn) {
            ntfs.target_open_attribute = Some(defs[d].0.clone());
        }
    }
}

/// `LogFile.GroupTransactions`: each record's first record of its
/// transaction, by following its previous LSN.
fn group_transactions(records: &mut [LogRecord]) {
    let mut first: HashMap<u64, u64> = HashMap::with_capacity(records.len());
    for record in records.iter_mut() {
        let (lsn, previous) = (record.lfs.lsn, record.lfs.previous_lsn);
        let start = if previous == 0 || previous >= lsn {
            lsn
        } else {
            // A previous LSN that is not in the log: the transaction began
            // before the oldest record still there.
            first.get(&previous).copied().unwrap_or(previous)
        };
        first.insert(lsn, start);
        record.transaction_first_lsn = start;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dotnet::{flags_to_string, ntfs_operation_name};
    use crate::logfile::testutil::{
        logged_file_record, museum, names_dump, open_entry, open_entry_v0, open_table, utf16,
        LogFileBuilder, NtfsRecord as Built, Rec, DATA_OFFSET, LOG_START, PAGE_SIZE,
    };
    use crate::record::{testutil as rt, AttributeBody, DataBody};
    use std::sync::OnceLock;

    /// The parsed museum `$LogFile`, or `None` where the fixture is not
    /// checked out and skipping is allowed.
    fn sample() -> Option<&'static LogFile> {
        static SAMPLE: OnceLock<LogFile> = OnceLock::new();
        if let Some(lf) = SAMPLE.get() {
            return Some(lf);
        }
        let bytes = museum()?;
        Some(SAMPLE.get_or_init(|| parse_logfile(&bytes).expect("the museum $LogFile")))
    }

    fn lsn(offset: usize) -> u64 {
        crate::logfile::testutil::lsn(offset, 1)
    }

    fn record(lf: &LogFile, lsn: u64) -> &LogRecord {
        lf.records
            .iter()
            .find(|r| r.lfs.lsn == lsn)
            .unwrap_or_else(|| panic!("no record at LSN {lsn}"))
    }

    fn ntfs(lf: &LogFile, lsn: u64) -> &NtfsRecord {
        record(lf, lsn).ntfs.as_ref().expect("an NTFS record")
    }

    fn target(lf: &LogFile, lsn: u64) -> (u64, u16, u32, Option<String>) {
        let t = ntfs(lf, lsn)
            .target_open_attribute
            .as_ref()
            .unwrap_or_else(|| panic!("no target at LSN {lsn}"));
        (t.entry, t.sequence, t.attribute_type, t.name.clone())
    }

    fn some(name: &str) -> Option<String> {
        Some(name.to_string())
    }

    fn parse(b: &LogFileBuilder) -> LogFile {
        parse_logfile(&b.build(None)).expect("a $LogFile")
    }

    #[test]
    fn server_sample_ntfs_values() {
        let Some(lf) = sample() else {
            return;
        };
        assert_eq!(lf.cluster_size, 4096);
        let first = lf.records[0].ntfs.as_ref().expect("an NTFS record");
        assert_eq!(first.redo_op, op::UPDATE_RESIDENT_VALUE);
        assert_eq!(first.target_mft_entry, Some(84_870));

        let update = lf
            .records
            .iter()
            .find(|r| {
                r.ntfs.as_ref().is_some_and(|n| {
                    n.redo_op == op::UPDATE_FILE_NAME_ALLOCATION && !n.redo.is_empty()
                })
            })
            .expect("an UpdateFileNameAllocation");
        assert_eq!(update.lfs.lsn, 8_527_384);
        let fnu = update
            .ntfs
            .as_ref()
            .and_then(|n| n.redo_fn_update)
            .expect("its update");
        assert_eq!(fnu.created, 0x01cf_4533_8acf_2329);
        assert_eq!(fnu.accessed, 0x01d8_c558_a719_4d78);

        assert_eq!(
            lf.parse_errors,
            ["LSN 9036281: 2 LCNs do not fit in 0x28 bytes of client data"]
        );
    }

    #[test]
    fn checkpoints_and_open_attributes_of_the_server_sample() {
        let Some(lf) = sample() else {
            return;
        };
        let restart = lf
            .records
            .iter()
            .find(|r| r.restart.is_some())
            .expect("a restart area");
        assert_eq!(restart.lfs.lsn, 9_570_436);
        let area = restart.restart.as_ref().expect("the area");
        assert_eq!(area.major_version, 1);
        assert_eq!(area.open_attribute_table_lsn, 9_565_025);
        assert_eq!(area.attribute_names_lsn, 9_566_135);
        assert_eq!(
            lf.records.iter().filter(|r| r.restart.is_some()).count(),
            12
        );

        let dump = ntfs(lf, 9_565_025)
            .open_attribute_table
            .as_ref()
            .expect("the table");
        assert_eq!(dump.len(), 211);
        assert_eq!(
            (dump[0].index, dump[0].entry, dump[0].attribute_type),
            (0x18, 0, 0x80)
        );
        assert_eq!(dump[1].entry, 5);
        assert_eq!(dump[1].name.as_deref(), Some("$I30"));
        assert_eq!(dump[1].bytes_per_index_buffer, 4096);

        // an $O index entry ($ObjId), and a write to $UsnJrnl:$J
        assert_eq!(target(lf, 10_078_455), (0x19, 1, 0xA0, some("$O")));
        assert_eq!(target(lf, 10_078_529), (0x14AB0, 2, 0x80, some("$J")));
        // before the first checkpoint: from it (open before the log starts)
        assert_eq!(target(lf, 8_527_384), (0x37F, 1, 0xA0, some("$I30")));
        // file record operations change $MFT:$DATA
        assert_eq!(target(lf, 8_527_269), (0, 1, 0x80, some("")));

        let transaction: Vec<&LogRecord> = lf
            .records
            .iter()
            .filter(|r| r.transaction_first_lsn == 8_527_697)
            .collect();
        assert_eq!(
            transaction.iter().map(|r| r.lfs.lsn).collect::<Vec<_>>(),
            [8_527_697, 8_527_720, 8_527_745, 8_527_770]
        );
        assert!(transaction.iter().all(|r| r.lfs.transaction_id == 24));
        let distinct: std::collections::HashSet<u64> =
            lf.records.iter().map(|r| r.transaction_first_lsn).collect();
        assert_eq!(distinct.len(), 38_552);

        // MFTECmd's TargetInferred=True rows (plan-context: 15)
        let inferred = lf
            .records
            .iter()
            .filter_map(|r| r.ntfs.as_ref())
            .filter(|n| n.target_mft_entry.is_none() && n.target_inferred)
            .count();
        assert_eq!(inferred, 15);
    }

    #[test]
    fn index_entries_and_file_records_are_decoded() {
        // AddIndexEntryAllocation redo: an $I30 entry (MFT reference, sizes,
        // flags, $FILE_NAME key) created 2024-01-02T03:04:05Z, 4321 bytes
        let mut key = rt::file_name_content(5, 5, 1, "secret.docx");
        key[0x08..0x10].copy_from_slice(&133_486_382_450_000_000_i64.to_le_bytes());
        key[0x30..0x38].copy_from_slice(&4321_u64.to_le_bytes());
        let mut entry = vec![0u8; 0x10 + key.len()];
        entry[0..8].copy_from_slice(&(77_u64 | (3_u64 << 48)).to_le_bytes());
        let len = entry.len() as u16;
        entry[8..10].copy_from_slice(&len.to_le_bytes());
        entry[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
        entry[0x10..].copy_from_slice(&key);

        let mut b = LogFileBuilder::default();
        let next = b.record(
            LOG_START + DATA_OFFSET,
            &Built {
                redo: entry,
                target_attribute: 0x30,
                ..Built::ops(
                    op::ADD_INDEX_ENTRY_ALLOCATION,
                    op::DELETE_INDEX_ENTRY_ALLOCATION,
                )
            }
            .bytes(),
            Rec::default(),
        );
        // MFT entry 77 with 4 KB clusters and 1 KB records: VCN 19, cluster
        // block offset 2 (x 512 bytes)
        b.record(
            next,
            &Built {
                redo: logged_file_record(&[]),
                vcn: 19,
                cluster_block_offset: 2,
                ..Built::ops(op::INITIALIZE_FILE_RECORD_SEGMENT, 0)
            }
            .bytes(),
            Rec::default(),
        );
        let lf = parse(&b);
        assert!(lf.parse_errors.is_empty(), "{:?}", lf.parse_errors);

        let index = lf.records[0]
            .ntfs
            .as_ref()
            .and_then(|n| n.redo_index_entry.as_ref())
            .expect("the index entry");
        assert_eq!((index.entry, index.sequence), (77, 3));
        let key = index.file_name.as_ref().expect("its key");
        assert_eq!(key.name, "secret.docx");
        assert_eq!(key.parent_entry, 5);
        assert_eq!(key.logical_size, 4321);
        assert_eq!(key.created, 133_486_382_450_000_000);

        let init = lf.records[1].ntfs.as_ref().expect("an NTFS record");
        assert_eq!(init.target_mft_entry, Some(77));
        let fr = init.file_record.as_ref().expect("the file record");
        assert_eq!((fr.entry_number, fr.sequence_number), (77, 3));
        assert!(fr.parse_errors.is_empty(), "{:?}", fr.parse_errors);
        let names: Vec<&str> = fr
            .attributes
            .iter()
            .filter_map(|a| match &a.body {
                AttributeBody::FileName(f) => Some(f.name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(names, ["secret.docx"]);
    }

    #[test]
    fn attributes_are_decoded() {
        let created =
            rt::resident_attribute(0x30, "", &rt::file_name_content(5, 5, 1, "new name.txt"));
        let deleted = rt::resident_attribute(0x80, "ads", b"gone");
        let mut b = LogFileBuilder::default();
        let next = b.record(
            LOG_START + DATA_OFFSET,
            &Built {
                redo: created,
                ..Built::ops(op::CREATE_ATTRIBUTE, op::DELETE_ATTRIBUTE)
            }
            .bytes(),
            Rec::default(),
        );
        b.record(
            next,
            &Built {
                undo: deleted,
                ..Built::ops(op::DELETE_ATTRIBUTE, op::CREATE_ATTRIBUTE)
            }
            .bytes(),
            Rec::default(),
        );
        let lf = parse(&b);
        let created = lf.records[0]
            .ntfs
            .as_ref()
            .and_then(|n| n.redo_attribute.as_ref())
            .expect("the created attribute");
        assert!(matches!(&created.body, AttributeBody::FileName(f) if f.name == "new name.txt"));
        let deleted = lf.records[1]
            .ntfs
            .as_ref()
            .and_then(|n| n.undo_attribute.as_ref())
            .expect("the deleted attribute");
        assert_eq!(deleted.name, "ads");
        assert_eq!(
            deleted.body,
            AttributeBody::Data(DataBody::Resident(b"gone".to_vec()))
        );
    }

    fn restart_area(table_lsn: u64, names_lsn: u64) -> Vec<u8> {
        let mut restart = vec![0u8; 0x70];
        restart[0..4].copy_from_slice(&1_u32.to_le_bytes());
        restart[0x10..0x18].copy_from_slice(&table_lsn.to_le_bytes());
        restart[0x18..0x20].copy_from_slice(&names_lsn.to_le_bytes());
        restart
    }

    const RESTART: Rec = Rec {
        transaction: 1,
        sequence: 1,
        record_type: 2,
        previous: 0,
    };

    fn update_at(target_attribute: u16) -> Vec<u8> {
        Built {
            redo: vec![0u8; 8],
            target_attribute,
            ..Built::ops(op::UPDATE_NONRESIDENT_VALUE, 0)
        }
        .bytes()
    }

    fn dump(redo_op: u16, redo: Vec<u8>) -> Vec<u8> {
        Built {
            redo,
            ..Built::ops(redo_op, 0)
        }
        .bytes()
    }

    #[test]
    fn target_attributes_are_resolved() {
        let mut b = LogFileBuilder::default();
        // an attribute opened at offset 0x40, then used
        let mut at = LOG_START + DATA_OFFSET;
        at = b.record(
            at,
            &Built {
                redo: open_entry(0x100, 2, 0xA0, 4096),
                undo: utf16("$I30"),
                target_attribute: 0x40,
                ..Built::ops(op::OPEN_NONRESIDENT_ATTRIBUTE, 0)
            }
            .bytes(),
            Rec::default(),
        );
        let used = at;
        let seven = Rec {
            transaction: 7,
            ..Rec::default()
        };
        at = b.record(at, &update_at(0x40), seven);
        at = b.record(
            at,
            &Built {
                redo: vec![0u8; 8],
                target_attribute: 0x40,
                ..Built::ops(op::SET_BITS_IN_NONRESIDENT_BIT_MAP, 0)
            }
            .bytes(),
            Rec {
                previous: lsn(used),
                ..seven
            },
        );

        // a mount: a restart area without tables, so 0x40 is something else
        // from here
        at = b.record(at, &[0u8; 0x70], RESTART);

        // used before this stretch's checkpoint, which defines it
        let early = at;
        at = b.record(at, &update_at(0x40), Rec::default());

        let table = open_table(
            0x28,
            &[open_entry(0, 1, 0x80, 0), open_entry(0x200, 1, 0x80, 0)],
        );
        let table_lsn = lsn(at);
        at = b.record(
            at,
            &dump(op::OPEN_ATTRIBUTE_TABLE_DUMP, table),
            Rec::default(),
        );
        let names_lsn = lsn(at);
        at = b.record(
            at,
            &dump(op::ATTRIBUTE_NAMES_DUMP, names_dump(&[(0x40, "$J")])),
            Rec::default(),
        );
        at = b.record(at, &restart_area(table_lsn, names_lsn), RESTART);

        let later = at;
        b.record(at, &update_at(0x40), Rec::default());

        let lf = parse(&b);
        assert!(lf.parse_errors.is_empty(), "{:?}", lf.parse_errors);

        assert_eq!(target(&lf, lsn(used)), (0x100, 2, 0xA0, some("$I30")));
        assert_eq!(target(&lf, lsn(early)), (0x200, 1, 0x80, some("$J")));
        assert_eq!(target(&lf, lsn(later)), (0x200, 1, 0x80, some("$J")));
        assert!(!ntfs(&lf, lsn(later)).target_inferred);
        assert!(!ntfs(&lf, lsn(early)).target_inferred);

        let table = ntfs(&lf, table_lsn)
            .open_attribute_table
            .as_ref()
            .expect("the table");
        assert_eq!(
            table.iter().map(|e| e.index).collect::<Vec<_>>(),
            [0x18, 0x40]
        );
        // the names were written back to the table
        assert_eq!(table[1].name.as_deref(), Some("$J"));
        assert_eq!(table[0].name.as_deref(), Some(""));
        let area = lf
            .records
            .iter()
            .filter_map(|r| r.restart.as_ref())
            .find(|a| a.open_attribute_table_lsn == table_lsn)
            .expect("the checkpoint");
        assert_eq!(area.attribute_names_lsn, names_lsn);

        // the two records of transaction 7
        let firsts: std::collections::BTreeSet<u64> = lf
            .records
            .iter()
            .filter(|r| r.lfs.transaction_id == 7)
            .map(|r| r.transaction_first_lsn)
            .collect();
        assert_eq!(firsts.into_iter().collect::<Vec<_>>(), [lsn(used)]);
    }

    #[test]
    fn table_without_restart_area_takes_the_next_names_dump_of_its_stretch() {
        let table = || {
            dump(
                op::OPEN_ATTRIBUTE_TABLE_DUMP,
                open_table(0x28, &[open_entry(9, 1, 0x80, 0)]),
            )
        };
        let names = || dump(op::ATTRIBUTE_NAMES_DUMP, names_dump(&[(0x18, "$Max")]));

        let mut b = LogFileBuilder::default();
        let mut at = LOG_START + DATA_OFFSET;
        let table_lsn = lsn(at);
        at = b.record(at, &table(), Rec::default());
        let use_lsn = lsn(at);
        at = b.record(at, &update_at(0x18), Rec::default());
        b.record(at, &names(), Rec::default());
        let lf = parse(&b);
        assert_eq!(target(&lf, use_lsn), (9, 1, 0x80, some("$Max")));
        let t = ntfs(&lf, table_lsn)
            .open_attribute_table
            .as_ref()
            .expect("the table");
        assert_eq!(t[0].name.as_deref(), Some("$Max"));

        // across a mount the names dump is another table's: names unknown
        let mut b = LogFileBuilder::default();
        let mut at = LOG_START + DATA_OFFSET;
        at = b.record(at, &table(), Rec::default());
        let use_lsn = lsn(at);
        at = b.record(at, &update_at(0x18), Rec::default());
        at = b.record(at, &[0u8; 0x10], RESTART);
        b.record(at, &names(), Rec::default());
        let lf = parse(&b);
        assert_eq!(target(&lf, use_lsn), (9, 1, 0x80, None));
    }

    #[test]
    fn windows_7_open_record_takes_its_name_from_a_later_checkpoint() {
        // R6: there is no real Windows 7 log; the 0x2C layout is synthetic
        let mut b = LogFileBuilder::default();
        let mut at = LOG_START + DATA_OFFSET;
        let open_lsn = lsn(at);
        at = b.record(
            at,
            &Built {
                redo: open_entry_v0(0x1234, 4, 0xA0),
                target_attribute: 0x44,
                ..Built::ops(op::OPEN_NONRESIDENT_ATTRIBUTE, 0)
            }
            .bytes(),
            Rec::default(),
        );
        let use_lsn = lsn(at);
        at = b.record(at, &update_at(0x44), Rec::default());
        let table_lsn = lsn(at);
        // the checkpoint has it at the same offset 0x44 (0x18 + 0x2C)
        let table = open_table(
            0x2C,
            &[open_entry_v0(0, 1, 0x80), open_entry_v0(0x1234, 4, 0xA0)],
        );
        at = b.record(
            at,
            &dump(op::OPEN_ATTRIBUTE_TABLE_DUMP, table),
            Rec::default(),
        );
        let names_lsn = lsn(at);
        at = b.record(
            at,
            &dump(op::ATTRIBUTE_NAMES_DUMP, names_dump(&[(0x44, "$I30")])),
            Rec::default(),
        );
        b.record(at, &restart_area(table_lsn, names_lsn), RESTART);

        let lf = parse(&b);
        assert!(lf.parse_errors.is_empty(), "{:?}", lf.parse_errors);
        // the record uses the open record's entry, named from the checkpoint
        let t = ntfs(&lf, use_lsn)
            .target_open_attribute
            .as_ref()
            .expect("a target");
        assert_eq!((t.entry, t.sequence, t.attribute_type), (0x1234, 4, 0xA0));
        assert_eq!((t.defined_at_lsn, t.from_checkpoint), (open_lsn, false));
        assert_eq!(t.name.as_deref(), Some("$I30"));
        let opened = ntfs(&lf, open_lsn)
            .opened_attribute
            .as_ref()
            .expect("opened");
        assert_eq!(opened.name.as_deref(), Some("$I30"));
    }

    #[test]
    fn a_gap_in_the_log_makes_the_target_inferred() {
        let mut b = LogFileBuilder::new(0x42);
        let at = LOG_START + DATA_OFFSET;
        let table_lsn = lsn(at);
        let table = open_table(0x28, &[open_entry(0x200, 1, 0x80, 0)]);
        b.record(
            at,
            &dump(op::OPEN_ATTRIBUTE_TABLE_DUMP, table),
            Rec::default(),
        );
        // more than page * 64 / 8 = 0x8000 LSN units (0x40000 bytes) later
        let far = LOG_START + 0x41 * PAGE_SIZE + DATA_OFFSET;
        b.record(far, &update_at(0x18), Rec::default());
        let lf = parse(&b);
        let n = ntfs(&lf, lsn(far));
        assert!(n.target_inferred);
        let t = n.target_open_attribute.as_ref().expect("a target");
        assert_eq!((t.entry, t.defined_at_lsn), (0x200, table_lsn));
    }

    #[test]
    fn transaction_whose_start_left_the_log_begins_at_its_previous_lsn() {
        let mut b = LogFileBuilder::default();
        let at = LOG_START + DATA_OFFSET;
        let rec = |previous| Rec {
            previous,
            ..Rec::default()
        };
        let next = b.record(at, &update_at(0x18), rec(3));
        let next2 = b.record(next, &update_at(0x18), rec(lsn(at)));
        b.record(next2, &update_at(0x18), rec(u64::MAX));
        let lf = parse(&b);
        let firsts: Vec<u64> = lf.records.iter().map(|r| r.transaction_first_lsn).collect();
        assert_eq!(firsts, [3, 3, lsn(next2)]);
    }

    #[test]
    fn cluster_size_is_inferred_from_logged_file_records() {
        // entry 77 with 64 KB clusters and 1 KB records: VCN 1, cluster
        // block offset 26 (65536 + 26 * 512 = 77 * 1024)
        let mut b = LogFileBuilder::default();
        let at = LOG_START + DATA_OFFSET;
        let next = b.record(
            at,
            &Built {
                redo: logged_file_record(&[]),
                vcn: 1,
                cluster_block_offset: 26,
                ..Built::ops(op::INITIALIZE_FILE_RECORD_SEGMENT, 0)
            }
            .bytes(),
            Rec::default(),
        );
        b.record(
            next,
            &Built {
                redo: vec![0u8; 8],
                vcn: 1,
                cluster_block_offset: 26,
                ..Built::ops(op::UPDATE_RESIDENT_VALUE, op::UPDATE_RESIDENT_VALUE)
            }
            .bytes(),
            Rec::default(),
        );
        let lf = parse(&b);
        assert_eq!(lf.cluster_size, 65536);
        let targets: Vec<Option<i64>> = lf
            .records
            .iter()
            .map(|r| r.ntfs.as_ref().and_then(|n| n.target_mft_entry))
            .collect();
        assert_eq!(targets, [Some(77), Some(77)]);

        // with no logged FILE record the default stays
        let mut b = LogFileBuilder::default();
        b.record(at, &update_at(0x18), Rec::default());
        assert_eq!(parse(&b).cluster_size, 4096);
    }

    #[test]
    fn unlogged_data_is_not_an_error() {
        let mut d = Built::ops(op::ZERO_END_OF_FILE_RECORD, 0).bytes();
        d[6..8].copy_from_slice(&0x2F0_u16.to_le_bytes());
        let mut b = LogFileBuilder::default();
        b.record(LOG_START + DATA_OFFSET, &d, Rec::default());
        let lf = parse(&b);
        assert!(lf.parse_errors.is_empty(), "{:?}", lf.parse_errors);
        let n = lf.records[0].ntfs.as_ref().expect("an NTFS record");
        assert_eq!(n.redo_length, 0x2F0);
        assert!(n.redo.is_empty());
    }

    #[test]
    fn operation_names_and_undefined_values() {
        assert_eq!(ntfs_operation_name(0x1C), "OpenNonresidentAttribute");
        assert_eq!(ntfs_operation_name(0x25), "ZeroEndOfFileRecord");
        assert_eq!(ntfs_operation_name(0x26), "38");
        assert_eq!(NTFS_OPERATIONS.len(), 0x26);
        let entry_flags = |v| flags_to_string(v, ENTRY_FLAGS, Some("IsFree"), true);
        assert_eq!(entry_flags(0), "IsFree");
        assert_eq!(entry_flags(3), "InUse|IsDirectory");
        assert_eq!(entry_flags(0xC), "IsMetaDataRecord|IsIndexView");
    }
}
