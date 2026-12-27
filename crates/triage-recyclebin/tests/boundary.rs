//! The Recycle Bin decoders are total over hostile bytes: no input panics.

use triage_recyclebin::{dollar_i, info2};
use triage_testkit::boundary::{assert_total, assert_total2, EXTREME_I32, EXTREME_I64};

/// An INFO2 header claiming `size`-byte records, followed by `body` bytes of
/// records (each byte 0x41, so names and fields are non-zero).
fn info2_with_record_size(size: i32, body: usize) -> Vec<u8> {
    let mut data = vec![0u8; 20];
    data[0..4].copy_from_slice(&5i32.to_le_bytes());
    data[12..16].copy_from_slice(&size.to_le_bytes());
    data.extend(std::iter::repeat_n(0x41u8, body));
    data
}

/// The evidence-controlled record size (offset 12): negative, zero, below
/// the 280-byte minimum, between the two layouts, the two layouts, and
/// past the data, each over bodies that end mid-record and on a boundary.
#[test]
fn info2_record_size_is_total() {
    let bodies: &[usize] = &[0, 1, 279, 280, 281, 799, 800, 801, 1600, 4096];
    assert_total2(
        "info2::parse(record size)",
        EXTREME_I32,
        bodies,
        |size, body| info2::parse(&info2_with_record_size(size, body)).map(|e| e.len()),
    );
    let sizes: &[i32] = &[279, 280, 281, 799, 800, 801, 4096];
    assert_total2("info2::parse(layout sizes)", sizes, bodies, |size, body| {
        info2::parse(&info2_with_record_size(size, body)).map(|e| e.len())
    });
    // A header shorter than 20 bytes.
    assert_total(
        "info2::parse(short header)",
        &[0usize, 1, 12, 16, 19],
        |n| info2::parse(&info2_with_record_size(800, 0)[..n]).map(|e| e.len()),
    );
}

/// `$I` files: the version field and the name-length field.
#[test]
fn dollar_i_is_total() {
    assert_total("dollar_i::parse(version)", EXTREME_I64, |version| {
        let mut data = vec![0u8; 0x220];
        data[0..8].copy_from_slice(&version.to_le_bytes());
        dollar_i::parse(&data).map(|e| e.file_name.len())
    });
    assert_total("dollar_i::parse(v2 name length)", EXTREME_I32, |len| {
        let mut data = vec![0u8; 0x40];
        data[0..8].copy_from_slice(&2i64.to_le_bytes());
        data[24..28].copy_from_slice(&len.to_le_bytes());
        dollar_i::parse(&data).map(|e| e.file_name.len())
    });
}
