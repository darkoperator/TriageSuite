//! The FILE record decoder over each capture host's real C: `$MFT`.
//!
//! MFTECmd 2026.10.4's `ParseErrors` column is empty on every row of every
//! capture host (measured 2026-10-24, plan-context). The decoder reproduces
//! upstream's `ParseErrors`, so every in-use record must decode with none,
//! and with its fixups intact. Decoding is one sequential pass over the file.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::PathBuf;

use triage_mft::record::{parse_file_record, RecordKind};
use triage_testkit::captures;

const SWEEP: &[&str] = &["DESKTOP", "STCL1", "STDC1"];
const NTFS_ROOT: &str = "uploads/ntfs/%5C%5C.%5CC%3A";
const RECORD_SIZE: usize = 1024;

fn mft_path(host: &str) -> PathBuf {
    captures::find(host)
        .map(|c| c.path.join(NTFS_ROOT).join("$MFT"))
        .unwrap_or_else(|| captures::root().join(format!("Collection-{host}*")))
}

fn in_use_records_decode_without_errors(host: &str) {
    if !captures::in_sweep(host, SWEEP) {
        return;
    }
    let path = mft_path(host);
    if triage_testkit::skip_if_missing(&path, &format!("{host} $MFT")) {
        return;
    }
    let mut reader = BufReader::with_capacity(1 << 20, File::open(&path).expect("open $MFT"));
    let mut raw = vec![0u8; RECORD_SIZE];
    let (mut offset, mut in_use) = (0u64, 0usize);
    let mut failures = Vec::new();
    while reader.read_exact(&mut raw).is_ok() {
        let record = parse_file_record(&mut raw, offset);
        if record.kind == RecordKind::File && record.in_use() {
            in_use += 1;
            if (!record.parse_errors.is_empty() || !record.fixup_ok) && failures.len() < 10 {
                failures.push(format!(
                    "entry {} at 0x{offset:X}: fixup_ok {} {:?}",
                    record.entry_number, record.fixup_ok, record.parse_errors
                ));
            }
        }
        offset += RECORD_SIZE as u64;
    }
    assert!(
        in_use > 100_000,
        "{host}: only {in_use} in-use records decoded"
    );
    assert!(failures.is_empty(), "{host}: {}", failures.join("\n"));
}

#[test]
fn desktop_in_use_records_decode_without_parse_errors() {
    in_use_records_decode_without_errors("DESKTOP");
}

#[test]
fn stcl1_in_use_records_decode_without_parse_errors() {
    in_use_records_decode_without_errors("STCL1");
}

#[test]
fn stdc1_in_use_records_decode_without_parse_errors() {
    in_use_records_decode_without_errors("STDC1");
}
