//! A .lnk is attacker-controlled bytes: every size and offset in it is read
//! from the file. The parser must turn any of them into a value or an error,
//! never a panic. The sweep builds one well-formed link (header, LinkInfo with
//! a VolumeID and a CommonNetworkRelativeLink, an EnvironmentVariableDataBlock
//! and a TrackerDataBlock), then sets each size/offset field to the values that
//! break arithmetic, and also parses every truncation of it.

use triage_shellitems::{Flavor, ParseOptions};
use triage_testkit::boundary::{assert_total, EXTREME_I32, EXTREME_U32};

const CLASS_ID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// Offset of the LinkInfo in [`sample`] (right after the 0x4C header).
const LI: usize = 0x4C;

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn sample() -> Vec<u8> {
    let mut b = vec![0u8; LI];
    put_u32(&mut b, 0, 0x4C);
    b[4..20].copy_from_slice(&CLASS_ID);
    // HasLinkInfo | IsUnicode
    put_u32(&mut b, 0x14, 0x02 | 0x80);
    // LinkInfo: 0x24 header, VolumeID at 0x24, local path at 0x50, network
    // at 0x60, suffix at 0x90, Unicode local/suffix offsets.
    let mut li = vec![0u8; 0xA0];
    for (off, v) in [
        (0, 0xA0),
        (4, 0x24),
        (8, 3),
        (12, 0x24),
        (16, 0x50),
        (20, 0x60),
        (24, 0x90),
        (28, 0x58),
        (32, 0x94),
    ] {
        put_u32(&mut li, off, v);
    }
    for (off, v) in [
        (0x24, 0x2C),
        (0x28, 3),
        (0x2C, 1),
        (0x30, 0x14),
        (0x34, 0x18),
    ] {
        put_u32(&mut li, off, v);
    }
    for (off, v) in [
        (0x60, 0x30),
        (0x64, 3),
        (0x68, 0x1C),
        (0x6C, 0x20),
        (0x74, 0x24),
    ] {
        put_u32(&mut li, off, v);
    }
    b.extend(li);
    // No StringData (no flags). ExtraData: environment, tracker, terminal.
    let mut env = vec![0u8; 0x314];
    put_u32(&mut env, 0, 0x314);
    put_u32(&mut env, 4, 0xA000_0001);
    env[8..12].copy_from_slice(b"%x%\0");
    b.extend(env);
    let mut tracker = vec![0u8; 0x60];
    put_u32(&mut tracker, 0, 0x60);
    put_u32(&mut tracker, 4, 0xA000_0003);
    b.extend(tracker);
    b.extend_from_slice(&0u32.to_le_bytes());
    b
}

fn parse(b: &[u8]) {
    for opts in [ParseOptions::legacy(1252), ParseOptions::ez2026_10(1252)] {
        if let Ok(lnk) = triage_lnk::parse_with_options(b, &opts) {
            let _ = lnk.header.show_window_string();
        }
    }
}

#[test]
fn the_sample_parses() {
    let lnk = triage_lnk::parse(&sample()).unwrap();
    assert!(lnk.link_info.is_some());
    assert!(lnk.extra_data.environment.is_some());
    assert!(lnk.extra_data.tracker.is_some());
}

#[test]
fn every_truncation_is_total() {
    let s = sample();
    let lens: Vec<usize> = (0..=s.len()).collect();
    assert_total("lnk truncation", &lens, |n| parse(&s[..n]));
}

#[test]
fn every_size_and_offset_field_is_total() {
    let s = sample();
    // LinkInfo fields, VolumeID fields, network fields, extra-block sizes.
    let mut fields: Vec<usize> = (0..36).step_by(4).map(|o| LI + o).collect();
    fields.extend([
        LI + 0x24,
        LI + 0x30,
        LI + 0x34,
        LI + 0x60,
        LI + 0x68,
        LI + 0x74,
    ]);
    fields.extend([LI + 0xA0, LI + 0xA0 + 0x314]);
    fields.push(0x3C); // ShowCommand
    for field in fields {
        assert_total(&format!("lnk field {field:#x}"), EXTREME_U32, |v| {
            let mut b = s.clone();
            put_u32(&mut b, field, v);
            parse(&b);
        });
    }
}

// ---- ExtraData chain walk and block validity (Lnk 2026.10) -----------------

const SIGNATURES: [u32; 11] = [
    0xA000_0001,
    0xA000_0002,
    0xA000_0003,
    0xA000_0004,
    0xA000_0005,
    0xA000_0006,
    0xA000_0007,
    0xA000_0008,
    0xA000_0009,
    0xA000_000B,
    0xA000_000C,
];

/// Walk `chain` under both PropertyStore flavors and a single-byte and a
/// multi-byte code page.
fn walk(chain: &[u8]) {
    for flavor in [Flavor::Ez2026_10, Flavor::Legacy] {
        for codepage in [1252, 932] {
            let _ = triage_lnk::extradata::parse(chain, 0, codepage, flavor);
        }
    }
}

#[test]
fn extradata_walk_is_total() {
    for sig in SIGNATURES {
        let mut chain = vec![0u8; 0x320];
        put_u32(&mut chain, 0, 0x320);
        put_u32(&mut chain, 4, sig);
        chain.extend_from_slice(&0u32.to_le_bytes());
        assert_total(&format!("block {sig:#x} size"), EXTREME_U32, |v| {
            let mut b = chain.clone();
            put_u32(&mut b, 0, v);
            walk(&b);
        });
        let lens: Vec<usize> = (0..=chain.len()).collect();
        assert_total(&format!("block {sig:#x} truncation"), &lens, |n| {
            walk(&chain[..n])
        });
    }
}

/// A PropertyStore block holding one named sheet (one VT_LPWSTR value) and
/// one numeric sheet, with the offsets of each framing field.
struct Store {
    chain: Vec<u8>,
    named_sheet: usize,
    named_value: usize,
    numeric_sheet: usize,
    numeric_value: usize,
}

fn property_store() -> Store {
    fn lpwstr(text: &str) -> Vec<u8> {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        units.push(0);
        let mut v = (units.len() as i32).to_le_bytes().to_vec();
        v.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        v
    }
    fn sheet(fmtid: [u8; 16], value: Vec<u8>) -> Vec<u8> {
        let mut body = 0x5350_5331u32.to_le_bytes().to_vec();
        body.extend(fmtid);
        body.extend(value);
        body.extend([0; 4]);
        let mut s = ((body.len() + 4) as i32).to_le_bytes().to_vec();
        s.extend(body);
        s
    }
    let named_fmtid = [
        0x05, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9,
        0xAE,
    ];
    let numeric_fmtid = [0x11; 16];
    let name: Vec<u8> = "Name\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut named = (name.len() as i32).to_le_bytes().to_vec();
    named.push(0);
    named.extend(&name);
    named.extend([0x1F, 0, 0, 0]);
    named.extend(lpwstr("value"));
    let mut nv = ((named.len() + 4) as i32).to_le_bytes().to_vec();
    nv.extend(named);
    let mut numeric = 10i32.to_le_bytes().to_vec();
    numeric.extend([0, 0x1F, 0, 0, 0]);
    numeric.extend(lpwstr("x"));
    let mut mv = ((numeric.len() + 4) as i32).to_le_bytes().to_vec();
    mv.extend(numeric);
    let named = sheet(named_fmtid, nv);
    let numeric = sheet(numeric_fmtid, mv);
    let mut payload = named.clone();
    payload.extend(&numeric);
    payload.extend([0; 4]);
    let mut chain = ((payload.len() + 8) as u32).to_le_bytes().to_vec();
    chain.extend(0xA000_0009u32.to_le_bytes());
    chain.extend(payload);
    chain.extend([0; 4]);
    Store {
        chain,
        named_sheet: 8,
        named_value: 8 + 24,
        numeric_sheet: 8 + named.len(),
        numeric_value: 8 + named.len() + 24,
    }
}

#[test]
fn propertystore_framing_is_total() {
    let s = property_store();
    for flavor in [Flavor::Ez2026_10, Flavor::Legacy] {
        let names = triage_lnk::extradata::parse(&s.chain, 0, 1252, flavor).blocks_present;
        assert_eq!(names, ["PropertyStoreDataBlock"], "the sample is valid");
    }
    let fields = [
        ("store size", 0),
        ("named sheet size", s.named_sheet),
        ("named value size", s.named_value),
        ("named value name size", s.named_value + 4),
        ("numeric sheet size", s.numeric_sheet),
        ("numeric value size", s.numeric_value),
    ];
    for (what, off) in fields {
        assert_total(&format!("propertystore {what}"), EXTREME_I32, |v| {
            let mut b = s.chain.clone();
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
            walk(&b);
        });
    }
    let lens: Vec<usize> = (0..=s.chain.len()).collect();
    assert_total("propertystore truncation", &lens, |n| {
        // Cut the block itself short, keeping its size field consistent.
        let mut b = s.chain[..n].to_vec();
        if n >= 4 {
            put_u32(&mut b, 0, n as u32);
        }
        walk(&b);
    });
}

#[test]
fn darwin_descriptor_is_total() {
    fn darwin(ansi: &[u8], unicode: &[u16]) -> Vec<u8> {
        let mut b = vec![0u8; 0x314];
        put_u32(&mut b, 0, 0x314);
        put_u32(&mut b, 4, 0xA000_0006);
        let a = &ansi[..ansi.len().min(260)];
        b[8..8 + a.len()].copy_from_slice(a);
        for (i, u) in unicode.iter().take(260).enumerate() {
            b[268 + 2 * i..270 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        b.extend([0; 4]);
        b
    }
    let utf16 = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };
    let units = |n: usize| -> String { "!".repeat(n) };
    let mut cases: Vec<(Vec<u8>, Vec<u16>)> = Vec::new();
    for d in [
        String::new(),
        units(19),
        units(20),
        units(21),
        "<".into(),
        ">>>".into(),
        format!("{}<{}", units(20), units(21)),
        format!("{}>", units(25)),
    ] {
        cases.push((d.clone().into_bytes(), Vec::new()));
        cases.push((Vec::new(), utf16(&d)));
    }
    // A lone surrogate in the Unicode copy, first and at unit 19.
    cases.push((Vec::new(), [vec![0xD800u16], utf16(&units(25))].concat()));
    cases.push((
        Vec::new(),
        [utf16(&units(19)), vec![0xDC00], utf16(&units(5))].concat(),
    ));
    // 260 bytes of 0xFF in the ANSI copy (no NUL; 932 and 1252 both walk it),
    // and a Unicode copy with no NUL either.
    cases.push((vec![0xFF; 260], vec![0xFFFF; 260]));
    let indices: Vec<usize> = (0..cases.len()).collect();
    assert_total("darwin descriptor", &indices, |i| {
        let (a, u) = &cases[i];
        walk(&darwin(a, u));
    });
}
