//! What a read prints. In child processes of the test binary, whose stderr
//! the parent reads.

use std::convert::Infallible;
use std::process::Command;

use triage_evtx::{visit_evtx_file_reported, EvtxTriageError, MapIndex, ParseOptions};
use triage_testkit::evtx::{simple_event, ChunkBuilder, EvtxBuilder};
use triage_testkit::hostile;

const VARIABLE: &str = "TRIAGE_WARNINGS_TEST";
const TIME: &str = "2026-01-01T00:00:00.0000000Z";

/// Windows allows no control characters in a file name.
const NAME: &str = if cfg!(windows) {
    "Sec\u{202e}urity.evtx"
} else {
    "Sec\u{1b}[2J\n\u{202e}urity.evtx"
};
const ESCAPED: &str = if cfg!(windows) {
    r"Sec\u{202e}urity.evtx"
} else {
    r"Sec\u{1b}[2J\n\u{202e}urity.evtx"
};

/// What reading `bytes`, as a file called `NAME`, prints. `test` is the
/// calling test's name; in the child this does not return.
fn stderr_of(test: &str, bytes: impl FnOnce() -> Vec<u8>) -> String {
    if std::env::var_os(VARIABLE).is_some() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(NAME);
        std::fs::write(&path, bytes()).unwrap();
        let maps = MapIndex::from_contents([("hostile.map", hostile::FIELD_MAP)]);
        visit_evtx_file_reported(&path, &ParseOptions::default(), &maps, &mut |_| {
            Ok::<(), Infallible>(())
        })
        .unwrap();
        drop(dir);
        std::process::exit(0);
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .env(VARIABLE, "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stderr).unwrap()
}

/// Every line is a warning, and names the file with its name escaped.
fn assert_escaped(stderr: &str, says: &str) {
    assert!(stderr.contains(says), "{stderr:?}");
    for line in stderr.lines() {
        assert!(line.starts_with("warning: "), "{stderr:?}");
        assert!(line.contains(ESCAPED), "{stderr:?}");
        assert!(
            !line.contains(|c: char| c.is_control() || c == '\u{202e}'),
            "{stderr:?}"
        );
    }
}

/// Two good records, with the bytes at `at` overwritten.
fn damaged(at: usize) -> Vec<u8> {
    let mut b = EvtxBuilder::new();
    let chunk = b.chunk();
    for id in 1..=2 {
        chunk.record(id, 0, |r| simple_event(r, 4624, id, TIME, "Security"), None);
    }
    let mut bytes = b.build();
    bytes[at..at + 4].copy_from_slice(b"Bad!");
    bytes
}

#[test]
fn a_skipped_chunk() {
    let stderr = stderr_of("a_skipped_chunk", || damaged(0x1000));
    assert_escaped(&stderr, "chunk in ");
}

#[test]
fn a_skipped_record() {
    let stderr = stderr_of("a_skipped_record", || damaged(0x1200));
    assert_escaped(&stderr, "skipping record in ");
}

#[test]
fn a_record_that_is_not_rendered() {
    let stderr = stderr_of("a_record_that_is_not_rendered", hostile::nested_namespaces);
    assert_escaped(&stderr, "skipping record ");
}

#[test]
fn a_hidden_record_that_cannot_be_read() {
    let stderr = stderr_of("a_hidden_record_that_cannot_be_read", || {
        let hidden = |c: &mut ChunkBuilder| {
            c.hidden_record(9, 0, |r| {
                r.bytes(&[0xFF; 8]);
            });
        };
        let mut b = EvtxBuilder::new();
        b.chunk().record(
            1,
            0,
            |r| simple_event(r, 4624, 1, TIME, "Security"),
            Some(&hidden),
        );
        b.build()
    });
    assert_escaped(&stderr, "a hidden record in ");
}

#[test]
fn a_record_without_a_readable_time() {
    let stderr = stderr_of("a_record_without_a_readable_time", || {
        let mut b = EvtxBuilder::new();
        b.chunk()
            .record(7, 0, |r| simple_event(r, 4624, 7, "x", "Security"), None);
        b.build()
    });
    assert_escaped(&stderr, "skipping record 7 in ");
}

/// Five are named, and how many more there are.
#[test]
fn many_skipped_records() {
    let stderr = stderr_of("many_skipped_records", || {
        let mut b = EvtxBuilder::new();
        let chunk = b.chunk();
        for id in 1..=9 {
            chunk.record(id, 0, |r| simple_event(r, 4624, id, "x", "Security"), None);
        }
        b.build()
    });
    assert_escaped(&stderr, "skipping record 5 in ");
    assert!(!stderr.contains("record 6"), "{stderr}");
    assert!(stderr.contains(": 4 more skipped records\n"), "{stderr}");
    assert_eq!(stderr.lines().count(), 6, "{stderr}");
}

/// A chunk of `bad` records with unreadable times, then `short` chunks of 40
/// records each, with `end` in place of the start of each one's second record.
fn chunks_that_end_early(bad: u64, short: usize, end: &[u8; 4]) -> Vec<u8> {
    let mut b = EvtxBuilder::new();
    let mut number = 0;
    let mut chunk_of = |count, time| {
        let chunk = b.chunk();
        for id in number + 1..=number + count {
            chunk.record(id, 0, |r| simple_event(r, 4624, id, time, "S"), None);
        }
        number += count;
    };
    chunk_of(bad, "x");
    (0..short).for_each(|_| chunk_of(40, TIME));
    let mut bytes = b.build();
    for chunk in 1..=short {
        let first = 0x1000 + chunk * 0x1_0000 + 0x200;
        let size = u32::from_le_bytes(bytes[first + 4..first + 8].try_into().unwrap());
        let second = first + size as usize;
        bytes[second..second + 4].copy_from_slice(end);
    }
    bytes
}

/// What such a chunk lost is not one more record: it is named, whether it
/// ends in zeros or in an error.
#[test]
fn a_chunk_that_ends_early_after_many_skipped_records() {
    let test = "a_chunk_that_ends_early_after_many_skipped_records";
    let stderr = stderr_of(test, || chunks_that_end_early(5, 1, &[0; 4]));
    assert_escaped(&stderr, ": chunk 2 should end with record 45, ");
    assert_eq!(stderr.lines().count(), 6, "{stderr}");
}

#[test]
fn a_chunk_that_ends_in_an_error_after_many_skipped_records() {
    let test = "a_chunk_that_ends_in_an_error_after_many_skipped_records";
    let stderr = stderr_of(test, || chunks_that_end_early(5, 1, b"Bad!"));
    assert_escaped(&stderr, ": chunk 2 should end with record 45, ");
    assert!(stderr.contains(": 1 more skipped record\n"), "{stderr}");
    assert_eq!(stderr.lines().count(), 7, "{stderr}");
}

#[test]
fn many_chunks_that_end_early() {
    let stderr = stderr_of("many_chunks_that_end_early", || {
        chunks_that_end_early(7, 8, &[0; 4])
    });
    assert_escaped(&stderr, ": chunk 6 should end with record 207, ");
    assert!(!stderr.contains("chunk 7 "), "{stderr}");
    assert!(stderr.contains(": 2 more skipped records\n"), "{stderr}");
    let more = ": 3 more chunks that end before their last record\n";
    assert!(stderr.contains(more), "{stderr}");
    assert_eq!(stderr.lines().count(), 12, "{stderr}");
}

#[test]
fn one_more_chunk_that_ends_early() {
    let stderr = stderr_of("one_more_chunk_that_ends_early", || {
        chunks_that_end_early(1, 6, &[0; 4])
    });
    let more = ": 1 more chunk that ends before its last record\n";
    assert!(stderr.contains(more), "{stderr}");
}

/// The last record is the one that the error is about: no other is lost.
#[test]
fn an_error_in_the_last_record_of_a_chunk() {
    let stderr = stderr_of("an_error_in_the_last_record_of_a_chunk", || {
        let mut b = EvtxBuilder::new();
        let chunk = b.chunk();
        chunk.record(1, 0, |r| simple_event(r, 4624, 1, TIME, "S"), None);
        let bad = |r: &mut ChunkBuilder| {
            r.bytes(&[0xFF; 8]);
        };
        chunk.record(2, 0, bad, None);
        b.build()
    });
    assert_escaped(&stderr, "skipping record in ");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
}

/// Neither gives an error where it is read.
#[test]
fn a_chunk_of_zeros() {
    let stderr = stderr_of("a_chunk_of_zeros", || {
        let mut bytes = damaged(0x1000);
        bytes[0x1000..].fill(0);
        bytes
    });
    assert_escaped(&stderr, "zeroed, cut off or unreadable in ");
}

#[test]
fn records_missing_at_the_end_of_a_chunk() {
    let stderr = stderr_of("records_missing_at_the_end_of_a_chunk", || {
        let mut bytes = damaged(0x1000);
        bytes[0x1000..0x1004].copy_from_slice(b"ElfC");
        // The second record follows the first.
        let size = u32::from_le_bytes(bytes[0x1204..0x1208].try_into().unwrap());
        let second = 0x1200 + size as usize;
        bytes[second..second + 4].fill(0);
        bytes
    });
    assert_escaped(&stderr, "should end with record 2, ");
}

#[test]
fn values_left_as_logged() {
    let stderr = stderr_of("values_left_as_logged", hostile::slow_pattern);
    assert_escaped(&stderr, "as logged");
}

#[test]
fn an_error_escapes_the_path() {
    let error = EvtxTriageError::evtx_parse(NAME, "no");
    assert_eq!(
        error.to_string(),
        format!("EVTX parse error in {ESCAPED}: no")
    );
    let error = EvtxTriageError::io(NAME, std::io::Error::other("no"));
    assert_eq!(error.to_string(), format!("I/O error for {ESCAPED}: no"));
}
