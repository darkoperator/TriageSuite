//! The RecentFileCache decoders are total over hostile bytes: no input panics.
use rfc_triage::{crc32_skipping, parse, SIGNATURE};
use std::path::Path;
use triage_testkit::boundary::{assert_total, EXTREME_I32};

/// The committed sample, or `None` where the fixtures are not checked out
/// and skipping is allowed (a checkout without `private/` has none).
fn sample() -> Option<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../private/fixtures/recentfilecacheparser/RecentFileCache.bcf");
    if triage_testkit::skip_if_missing(&path, "RecentFileCacheParser sample") {
        return None;
    }
    Some(std::fs::read(&path).unwrap())
}

/// A valid header followed by one entry whose 32-bit length is `len`
/// regardless of the name after it (`a.exe` plus its NUL).
fn build_with_raw_length(len: i32) -> Vec<u8> {
    let mut data = Vec::new();
    for word in [SIGNATURE, 0x2211, 3, 1, 0] {
        data.extend_from_slice(&word.to_le_bytes());
    }
    data.extend_from_slice(&len.to_le_bytes());
    data.extend("a.exe\0".encode_utf16().flat_map(u16::to_le_bytes));
    data
}

#[test]
fn rfc_decoders_are_total() {
    assert_total("rfc::parse(entry length)", EXTREME_I32, |len| {
        parse(&build_with_raw_length(len)).map(|r| r.file_names.len())
    });
    let Some(sample) = sample() else {
        return;
    };
    assert_total(
        "rfc::parse(prefix)",
        &[0usize, 1, 4, 19, 20, 21, 23, 24, 25],
        |n| parse(&sample[..n.min(sample.len())]).is_ok(),
    );
    assert_total(
        "rfc::crc32_skipping(skip)",
        &[0usize, 1, 0x10, usize::MAX],
        |s| crc32_skipping(&sample, s),
    );
}
