//! `build_rows` is AppCompatTriage's decode entry point: it parses every
//! control set's value and recovers its slack. Both read sizes out of the
//! bytes, so each is swept over the integers that break arithmetic.

use acc_triage::{build_rows, ControlSetBlob};
use triage_testkit::boundary::{assert_total, EXTREME_U32};

/// One Windows 10/11 `"10ts"` entry.
fn entry(path: &str) -> Vec<u8> {
    let p: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut body = (p.len() as u16).to_le_bytes().to_vec();
    body.extend_from_slice(&p);
    body.extend_from_slice(&133_594_528_890_000_000i64.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    let mut e = b"10ts".to_vec();
    e.extend_from_slice(&0u32.to_le_bytes());
    e.extend_from_slice(&(body.len() as u32).to_le_bytes());
    e.extend(body);
    e
}

/// A Windows 10 Creators value holding one entry.
fn value() -> Vec<u8> {
    let mut v = vec![0u8; 0x34];
    v[0..4].copy_from_slice(&0x34u32.to_le_bytes());
    v[0x28..0x2C].copy_from_slice(&1u32.to_le_bytes());
    v.extend(entry(r"C:\a.exe"));
    v
}

fn rows(data: Vec<u8>, slack: Vec<u8>) -> Option<usize> {
    build_rows(
        &[ControlSetBlob {
            control_set: 1,
            data,
            slack,
        }],
        false,
        "SYSTEM",
    )
    .ok()
    .map(|r| r.len())
}

#[test]
fn build_rows_is_total_over_header_size() {
    assert_total("build_rows header size", EXTREME_U32, |size: u32| {
        let mut data = value();
        data[0..4].copy_from_slice(&size.to_le_bytes());
        rows(data, Vec::new())
    });
}

#[test]
fn build_rows_is_total_over_slack_entry_size() {
    assert_total("build_rows slack entry size", EXTREME_U32, |size: u32| {
        let mut slack = entry(r"C:\gone.exe");
        slack[8..12].copy_from_slice(&size.to_le_bytes());
        rows(value(), slack)
    });
}
