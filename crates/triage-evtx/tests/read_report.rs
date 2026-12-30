//! `visit_evtx_file_reported` counts what it could not read, so a caller can
//! tell a damaged log from a clean one.

use std::convert::Infallible;

use triage_evtx::{visit_evtx_file_reported, MapIndex, ParseOptions, ReadReport};
use triage_testkit::evtx::{simple_event, ChunkBuilder, EvtxBuilder};

/// 2026-01-01T00:00:00Z as a FILETIME.
const FILETIME: u64 = 134_116_992_000_000_000;
const TIME: &str = "2026-01-01T00:00:00.0000000Z";
/// The file header's size: where the first chunk starts.
const FIRST_CHUNK: usize = 0x1000;
/// A chunk's size.
const CHUNK: usize = 0x1_0000;
/// Where the file header declares its chunk count (u16).
const CHUNK_COUNT: usize = 42;
/// Where a chunk header holds its free-space offset (u32).
const FREE_SPACE_OFFSET: usize = 0x30;
/// Where a chunk's first record starts.
const FIRST_RECORD: usize = 0x200;

/// One chunk holding a 4624 record for each `(record id, SystemTime)`.
fn add_chunk(builder: &mut EvtxBuilder, records: &[(u64, &str)]) {
    let chunk = builder.chunk();
    for &(id, time) in records {
        chunk.record(
            id,
            FILETIME,
            |r| simple_event(r, 4624, id, time, "Security"),
            None,
        );
    }
}

/// Read `bytes` as a log: the report and the record ids handed to the visitor.
fn read(bytes: &[u8], opts: &ParseOptions) -> (ReadReport, Vec<u64>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    std::fs::write(&path, bytes).unwrap();
    let mut ids = Vec::new();
    let report = visit_evtx_file_reported(&path, opts, &MapIndex::default(), &mut |record| {
        ids.push(record.event_record_id);
        Ok::<(), Infallible>(())
    })
    .unwrap();
    (report, ids)
}

#[test]
fn clean_log_reports_nothing_skipped() {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, TIME), (2, TIME)]);
    let (report, ids) = read(&b.build(), &ParseOptions::default());
    assert_eq!(report, ReadReport::default());
    assert_eq!(ids, [1, 2]);
}

#[test]
fn damaged_chunk_is_counted() {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, TIME)]);
    add_chunk(&mut b, &[(2, TIME)]);
    let mut bytes = b.build();
    bytes[FIRST_CHUNK..FIRST_CHUNK + 8].copy_from_slice(b"Damaged!");
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.chunks_skipped, 1);
    assert_eq!(report.records_skipped, 0);
    assert_eq!(ids, [2]);
}

#[test]
fn damaged_record_is_counted() {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, TIME)]);
    add_chunk(&mut b, &[(2, TIME)]);
    let mut bytes = b.build();
    let record = FIRST_CHUNK + FIRST_RECORD;
    bytes[record..record + 4].copy_from_slice(b"Bad!");
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.records_skipped, 1);
    assert_eq!(report.chunks_skipped, 0);
    assert_eq!(ids, [2]);
}

#[test]
fn record_with_unreadable_time_is_counted() {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, "not a time")]);
    let (report, ids) = read(&b.build(), &ParseOptions::default());
    assert_eq!(report.records_skipped, 1);
    assert_eq!(report.chunks_skipped, 0);
    assert!(ids.is_empty());
}

#[test]
fn filtered_record_is_not_counted() {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, TIME)]);
    let opts = ParseOptions {
        exclude_ids: [4624].into(),
        ..ParseOptions::default()
    };
    let (report, ids) = read(&b.build(), &opts);
    assert_eq!(report, ReadReport::default());
    assert!(ids.is_empty());
}

/// Two chunks, one record each (ids 1 and 2).
fn two_chunks() -> Vec<u8> {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, TIME)]);
    add_chunk(&mut b, &[(2, TIME)]);
    b.build()
}

#[test]
fn log_cut_mid_chunk_is_counted() {
    let mut bytes = two_chunks();
    bytes.truncate(FIRST_CHUNK + CHUNK + CHUNK / 2);
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.chunks_skipped, 1);
    assert_eq!(report.records_skipped, 0);
    assert_eq!(ids, [1]);
}

#[test]
fn log_cut_at_a_chunk_boundary_is_counted() {
    let mut bytes = two_chunks();
    bytes.truncate(FIRST_CHUNK + CHUNK);
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.chunks_skipped, 1);
    assert_eq!(ids, [1]);
}

#[test]
fn zero_padding_after_the_last_chunk_is_not_damage() {
    let mut bytes = two_chunks();
    bytes.resize(bytes.len() + 100, 0);
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report, ReadReport::default());
    assert_eq!(ids, [1, 2]);
}

#[test]
fn header_declaring_fewer_chunks_is_not_damage() {
    let mut bytes = two_chunks();
    bytes[CHUNK_COUNT..CHUNK_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report, ReadReport::default());
    assert_eq!(ids, [1, 2]);
}

#[test]
fn a_short_or_odd_file_never_panics() {
    let bytes = two_chunks();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    for len in [0, 1, 42, 43, 44, 128, 4095, 4096, 4097, FIRST_CHUNK + 1] {
        std::fs::write(&path, &bytes[..len]).unwrap();
        // Too short for a file header is an error; anything else reports.
        let _ = visit_evtx_file_reported(
            &path,
            &ParseOptions::default(),
            &MapIndex::default(),
            &mut |_| Ok::<(), Infallible>(()),
        );
    }
}

#[test]
fn zeroed_chunk_is_counted() {
    let mut bytes = two_chunks();
    bytes[FIRST_CHUNK..FIRST_CHUNK + CHUNK].fill(0);
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.chunks_skipped, 1);
    assert_eq!(report.records_skipped, 0);
    assert_eq!(ids, [2]);
}

#[test]
fn log_with_every_chunk_zeroed_is_not_clean() {
    let mut bytes = two_chunks();
    bytes[FIRST_CHUNK..].fill(0);
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.chunks_skipped, 2);
    assert!(ids.is_empty());
}

#[test]
fn zero_chunk_beyond_the_declared_count_is_not_damage() {
    let mut bytes = two_chunks();
    bytes.resize(bytes.len() + CHUNK, 0);
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report, ReadReport::default());
    assert_eq!(ids, [1, 2]);
}

/// Three records in one chunk, and where the second starts in the file.
fn three_records() -> (Vec<u8>, usize) {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, TIME), (2, TIME), (3, TIME)]);
    let bytes = b.build();
    let first = FIRST_CHUNK + FIRST_RECORD;
    let size = u32::from_le_bytes(bytes[first + 4..first + 8].try_into().unwrap());
    (bytes, first + size as usize)
}

#[test]
fn record_with_zeroed_magic_is_counted() {
    let (mut bytes, second) = three_records();
    bytes[second..second + 4].fill(0);
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.records_skipped, 1);
    assert_eq!(report.chunks_skipped, 0);
    assert_eq!(ids, [1]);
}

#[test]
fn free_space_offset_before_the_last_record_is_counted() {
    let (mut bytes, second) = three_records();
    let offset = (second - FIRST_CHUNK) as u32;
    let at = FIRST_CHUNK + FREE_SPACE_OFFSET;
    bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
    let (report, ids) = read(&bytes, &ParseOptions::default());
    assert_eq!(report.records_skipped, 1);
    assert_eq!(ids, [1]);
}

#[test]
fn chunk_with_no_records_is_not_damage() {
    let mut b = EvtxBuilder::new();
    add_chunk(&mut b, &[(1, TIME)]);
    add_chunk(&mut b, &[]);
    let (report, ids) = read(&b.build(), &ParseOptions::default());
    assert_eq!(report, ReadReport::default());
    assert_eq!(ids, [1]);
}

#[test]
fn a_hidden_record_is_not_damage() {
    let mut b = EvtxBuilder::new();
    let hidden = |c: &mut ChunkBuilder| {
        c.hidden_record(9, FILETIME, |r| simple_event(r, 4624, 9, TIME, "Security"));
    };
    b.chunk().record(
        1,
        FILETIME,
        |r| simple_event(r, 4624, 1, TIME, "Security"),
        Some(&hidden),
    );
    let (report, ids) = read(&b.build(), &ParseOptions::default());
    assert_eq!(report, ReadReport::default());
    assert_eq!(ids, [1, 9]);
}
