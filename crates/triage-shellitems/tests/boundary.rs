//! Shell items come out of registry values and LNK files byte for byte, so
//! every parser here takes a slice whose length and contents are
//! attacker-controlled. The sweep is over slice shapes rather than integers:
//! truncated, empty and all-ones are what a crafted item looks like, and a
//! parser that indexes past the end of one panics instead of reporting it as
//! undecodable -- turning a single malformed item into a failed parse of the
//! whole artifact.
//!
//! `extension.rs` keeps its own copy of the FILETIME arithmetic rather than
//! depending on `triage-core`, because this crate is deliberately a leaf with
//! three dependencies; that copy is covered here instead.

use triage_shellitems::extension::{
    has_beef0004, has_beef001d, has_beef001e, has_beef0026, parse_beef0004,
    parse_beef001d_executable, parse_beef001e_pintype, parse_beef0026,
};
use triage_shellitems::items::parse_item;
use triage_shellitems::ParseOptions;

/// Item bodies for every class byte: each length up to past the zip-contents
/// names (body 90) and the lengths around the document-drive checks (0xD2),
/// with fills that make every length field maximal, and byte 1 set to the
/// values the layout checks key on (0x55 document drive, 0x80 GUID item).
/// Plus crafted bodies whose length fields and FILETIMEs are the extremes.
fn hostile_items() -> Vec<Vec<u8>> {
    let mut lengths: Vec<usize> = (0..100).collect();
    lengths.extend([0xCF, 0xD0, 0xD2, 0xD3, 0xD4, 0x100]);
    let mut bodies = Vec::new();
    for class in 0..=255u8 {
        for &len in &lengths {
            for fill in [0x00u8, 0xff, 0x2f] {
                for second in [fill, 0x55, 0x80] {
                    let mut b = vec![fill; len];
                    if let Some(c) = b.first_mut() {
                        *c = class;
                    }
                    if let Some(s) = b.get_mut(1) {
                        *s = second;
                    }
                    bodies.push(b);
                }
            }
        }
    }
    // Archive contents with maximal name/path lengths and extreme FILETIMEs.
    for ticks in [i64::MIN, -1, 0, 1, i64::MAX] {
        let mut b = vec![0u8; 0x40];
        b[2] = 0x10;
        b[0x0E..0x16].copy_from_slice(&ticks.to_le_bytes());
        b[0x1A..0x1C].copy_from_slice(&u16::MAX.to_le_bytes());
        b[0x1C..0x1E].copy_from_slice(&u16::MAX.to_le_bytes());
        bodies.push(b.clone());
        b[0x1A..0x1E].copy_from_slice(&[1, 0, 0, 0]);
        b[0x1E..0x20].copy_from_slice(b"a\0");
        bodies.push(b);
        // Document drive file and folder with the same FILETIMEs.
        let mut f = vec![0u8; 0x30];
        f[0] = 0xFC;
        f[1] = 0x55;
        f[0x0F..0x17].copy_from_slice(&ticks.to_le_bytes());
        bodies.push(f);
        let mut d = vec![0x41u8; 0xD4];
        d[0] = 0xFF;
        d[1] = 0x55;
        d[0xCF] = 0x05;
        d[0x19..0x21].copy_from_slice(&ticks.to_le_bytes());
        bodies.push(d);
    }
    bodies
}

#[test]
fn item_parsers_are_total_over_hostile_items() {
    for body in hostile_items() {
        let _ = parse_item(&body, &ParseOptions::legacy(1252));
        let _ = parse_item(&body, &ParseOptions::ez2026_10(1252));
    }
}

/// Every length from empty to past the largest fixed offset any of these
/// parsers reads, against fill bytes that make every length field maximal.
fn hostile_bodies() -> Vec<Vec<u8>> {
    let mut bodies = Vec::new();
    for len in 0..96usize {
        for fill in [0x00u8, 0xff, 0x41] {
            bodies.push(vec![fill; len]);
        }
    }
    // A body whose embedded FILETIMEs are the extremes, past a plausible
    // signature position.
    let mut extremes = vec![0u8; 96];
    extremes[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    extremes[16..24].copy_from_slice(&(1u64 << 63).to_le_bytes());
    bodies.push(extremes);
    bodies
}

#[test]
fn every_extension_block_parser_is_total_over_hostile_bodies() {
    for body in hostile_bodies() {
        let _ = has_beef0004(&body);
        let _ = parse_beef0004(&body);
        let _ = has_beef001d(&body);
        let _ = has_beef001e(&body);
        let _ = parse_beef001d_executable(&body);
        let _ = parse_beef001e_pintype(&body);
        let _ = has_beef0026(&body);
        let _ = parse_beef0026(&body);
    }
}
