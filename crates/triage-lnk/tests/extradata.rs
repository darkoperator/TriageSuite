#[test]
fn extracts_tracker_and_block_list_from_real_lnks() {
    let root = std::path::Path::new("../../test captures");
    if !root.exists() {
        return;
    }
    let mut with_tracker = 0u32;
    let mut with_mac = 0u32;
    let mut with_machine_id = 0u32;
    let mut with_blocks = 0u32;
    let mut total = 0u32;
    for p in walk_lnks(root) {
        let raw = std::fs::read(&p).unwrap();
        let Ok(lnk) = triage_lnk::parse(&raw) else {
            continue;
        };
        total += 1;
        if !lnk.extra_data.blocks_present.is_empty() {
            with_blocks += 1;
        }
        if let Some(t) = &lnk.extra_data.tracker {
            with_tracker += 1;
            // A tracker block always yields a MAC; the machine id is OPTIONAL —
            // a genuinely all-NUL name field decodes to empty, which (matching
            // LECmd's null-nuked JSON) we represent as None. Assert a non-empty
            // name whenever one is present, rather than requiring one.
            if let Some(id) = t.machine_id.as_deref() {
                assert!(
                    !id.is_empty(),
                    "empty machine id should be None in {}",
                    p.display()
                );
                with_machine_id += 1;
            }
            if t.mac_address.is_some() {
                with_mac += 1;
            }
        }
    }
    assert!(total > 300, "parsed {total}");
    assert!(
        with_blocks > 100,
        "expected most LNKs to have >=1 extra block, got {with_blocks}"
    );
    assert!(with_tracker > 0, "no LNK had a tracker block");
    assert!(with_mac > 0, "no LNK tracker yielded a MAC address");
    assert!(with_machine_id > 0, "no LNK tracker yielded a machine id");
}

fn walk_lnks(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk")) {
                    out.push(p);
                }
            }
        }
    }
    out
}

// ---- Lnk 2026.10 ExtraData block validity and chain walk -------------------
//
// `ExtraBlocksPresent` names each block's C# class, or `DamagedDataBlock` when
// Lnk 2026.10's `ParseExtraBlock` caught an exception for it (`RequireSize`, an
// unknown signature, a bad Darwin descriptor, a PropertyStore with no good
// sheet). Values below are from Lnk 2026.10 `ExtraData/*.cs` and ExtensionBlocks
// 2026.10.8 (LECmd) / 2026.10.0 (JLECmd) `PropertyStore.cs`/`PropertySheet.cs`.

use triage_shellitems::Flavor;

const TERMINAL: [u8; 4] = [0, 0, 0, 0];

/// `size` bytes (at least 8): u32 size, u32 signature, `body` zero-padded or
/// cut to fit.
fn block(sig: u32, size: usize, body: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; size.max(8)];
    b[0..4].copy_from_slice(&(size as u32).to_le_bytes());
    b[4..8].copy_from_slice(&sig.to_le_bytes());
    let n = body.len().min(b.len() - 8);
    b[8..8 + n].copy_from_slice(&body[..n]);
    b
}

fn present(chain: &[u8]) -> Vec<String> {
    present_with(chain, Flavor::Ez2026_10)
}

fn present_with(chain: &[u8], flavor: Flavor) -> Vec<String> {
    triage_lnk::extradata::parse(chain, 0, 1252, flavor).blocks_present
}

fn terminated(mut b: Vec<u8>) -> Vec<u8> {
    b.extend_from_slice(&TERMINAL);
    b
}

/// (signature, class name, `RequireSize` minimum) for every Lnk 2026.10 block.
const MINIMUMS: &[(u32, &str, usize)] = &[
    (0xA000_000B, "KnownFolderDataBlock", 0x1C),
    (0xA000_0005, "SpecialFolderDataBlock", 0x10),
    (0xA000_0002, "ConsoleDataBlock", 0xCC),
    (0xA000_0004, "ConsoleFeDataBlock", 0x0C),
    (0xA000_0006, "DarwinDataBlock", 0x314),
    (0xA000_0003, "TrackerDataBaseBlock", 0x60),
    (0xA000_0001, "EnvironmentVariableDataBlock", 0x314),
    (0xA000_0007, "IconEnvironmentDataBlock", 0x314),
    (0xA000_0008, "ShimDataBlock", 0x88),
    (0xA000_0009, "PropertyStoreDataBlock", 0x0C),
    (0xA000_000C, "VistaAndAboveIdListDataBlock", 0x0A),
];

#[test]
fn short_blocks_are_damaged() {
    for &(sig, name, min) in MINIMUMS {
        let short = terminated(block(sig, min - 1, &[]));
        assert_eq!(
            present(&short),
            ["DamagedDataBlock"],
            "{name} at {:#x}",
            min - 1
        );
        let exact = terminated(block(sig, min, &[]));
        assert_eq!(present(&exact), [name], "{name} at {min:#x}");
    }
}

#[test]
fn unknown_signature_is_damaged() {
    let chain = terminated(block(0xA000_000A, 0x10, &[]));
    assert_eq!(present(&chain), ["DamagedDataBlock"]);
}

#[test]
fn truncated_last_block_is_parsed_from_what_remains_then_stops() {
    // A SpecialFolder declaring 0x40 with 0x10 bytes left: parsed from the 0x10.
    let mut b = block(0xA000_0005, 0x10, &[]);
    b[0..4].copy_from_slice(&0x40u32.to_le_bytes());
    assert_eq!(present(&b), ["SpecialFolderDataBlock"]);
    // A KnownFolder declaring 0x40 with 0x14 left is short of its 0x1C.
    let mut b = block(0xA000_000B, 0x14, &[]);
    b[0..4].copy_from_slice(&0x40u32.to_le_bytes());
    assert_eq!(present(&b), ["DamagedDataBlock"]);
    // The overrunning block takes everything, so nothing after it is a block.
    let mut b = block(0xA000_0005, 0x10, &[]);
    b[0..4].copy_from_slice(&0x24u32.to_le_bytes());
    b.extend(terminated(block(0xA000_0005, 0x10, &[])));
    assert_eq!(present(&b), ["SpecialFolderDataBlock"]);
}

#[test]
fn size_between_4_and_7_takes_the_rest_of_the_data() {
    // [size=5][sig=SpecialFolder][8 more bytes] -> the 16 bytes are the block.
    let mut b = block(0xA000_0005, 0x10, &[]);
    b[0..4].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(present(&b), ["SpecialFolderDataBlock"]);
    // ...and the walk ends there, though more blocks follow.
    let mut b = block(0xA000_000B, 0x1C, &[]);
    b[0..4].copy_from_slice(&7u32.to_le_bytes());
    b.extend(terminated(block(0xA000_0005, 0x10, &[])));
    assert_eq!(present(&b), ["KnownFolderDataBlock"]);
    // Size < 4 is the terminal block; nothing is pushed.
    let mut b = block(0xA000_0005, 0x10, &[]);
    b[0..4].copy_from_slice(&3u32.to_le_bytes());
    assert!(present(&b).is_empty());
}

const DARWIN: &str = "w_1^VX!!!!!!!!!MKKSkEXCELFiles>tW{~$4Q]c@II=l2xaTO5Z";

/// A 0x314 Darwin block: ANSI descriptor at 8 (260 bytes), UTF-16 at 268.
fn darwin(ansi: &str, unicode: &str) -> Vec<u8> {
    let mut body = vec![0u8; 0x314 - 8];
    body[..ansi.len()].copy_from_slice(ansi.as_bytes());
    let u: Vec<u8> = unicode.encode_utf16().flat_map(u16::to_le_bytes).collect();
    body[260..260 + u.len()].copy_from_slice(&u);
    terminated(block(0xA000_0006, 0x314, &body))
}

#[test]
fn darwin_descriptor_outside_base85_is_damaged() {
    assert_eq!(present(&darwin(DARWIN, DARWIN)), ["DarwinDataBlock"]);
    let bad_product = format!("#{}", &DARWIN[1..]);
    assert_eq!(
        present(&darwin(&bad_product, &bad_product)),
        ["DamagedDataBlock"]
    );
    // '#' inside the 20-unit component id after the '>' separator.
    let bad_component = DARWIN.replace(">tW{~", ">t#{~");
    assert_eq!(present(&darwin(&bad_component, "")), ["DamagedDataBlock"]);
    // The feature name (units 20.. of the first segment) is not decoded.
    let odd_feature = DARWIN.replace("EXCELFiles", "EXCEL#iles");
    assert_eq!(present(&darwin(&odd_feature, "")), ["DarwinDataBlock"]);
    // ANSI empty: the Unicode copy is the descriptor.
    assert_eq!(present(&darwin("", DARWIN)), ["DarwinDataBlock"]);
    assert_eq!(present(&darwin("", &bad_product)), ["DamagedDataBlock"]);
    // A descriptor shorter than 20 units decodes nothing.
    assert_eq!(present(&darwin("#short#", "")), ["DarwinDataBlock"]);
    // '<' is the separator when present.
    let lt = DARWIN.replace('>', "<");
    assert_eq!(present(&darwin(&lt, "")), ["DarwinDataBlock"]);
    let lt_bad = bad_component.replace('>', "<");
    assert_eq!(present(&darwin(&lt_bad, "")), ["DamagedDataBlock"]);
}

const NAMED_FMTID: [u8; 16] = [
    0x05, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE,
];
const NUMERIC_FMTID: [u8; 16] = [
    0x30, 0xF1, 0x25, 0xB7, 0xEF, 0x47, 0x1A, 0x10, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC,
];

fn lpwstr(text: &str) -> Vec<u8> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    let mut v = (units.len() as i32).to_le_bytes().to_vec();
    v.extend(units.iter().flat_map(|u| u.to_le_bytes()));
    v
}

fn numeric_value(pid: i32, vtype: u16, body: &[u8]) -> Vec<u8> {
    let mut rest = pid.to_le_bytes().to_vec();
    rest.push(0);
    rest.extend(vtype.to_le_bytes());
    rest.extend([0, 0]);
    rest.extend(body);
    let mut v = ((rest.len() + 4) as i32).to_le_bytes().to_vec();
    v.extend(rest);
    v
}

fn named_value(name: &str, vtype: u16, body: &[u8]) -> Vec<u8> {
    let mut nm: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    nm.extend([0, 0]);
    let mut rest = (nm.len() as i32).to_le_bytes().to_vec();
    rest.push(0);
    rest.extend(&nm);
    rest.extend(vtype.to_le_bytes());
    rest.extend([0, 0]);
    rest.extend(body);
    let mut v = ((rest.len() + 4) as i32).to_le_bytes().to_vec();
    v.extend(rest);
    v
}

fn sheet(version: u32, fmtid: &[u8; 16], values: &[Vec<u8>], terminator: bool) -> Vec<u8> {
    let mut body = version.to_le_bytes().to_vec();
    body.extend(fmtid);
    for v in values {
        body.extend(v);
    }
    if terminator {
        body.extend(TERMINAL);
    }
    let mut s = ((body.len() + 4) as i32).to_le_bytes().to_vec();
    s.extend(body);
    s
}

const SPS1: u32 = 0x5350_5331;

fn good_numeric() -> Vec<u8> {
    let v = numeric_value(10, 0x1F, &lpwstr("synthetic.txt"));
    sheet(SPS1, &NUMERIC_FMTID, &[v], true)
}

fn good_named() -> Vec<u8> {
    let v = named_value("SyntheticName", 0x1F, &lpwstr("value"));
    sheet(SPS1, &NAMED_FMTID, &[v], true)
}

fn bad_version() -> Vec<u8> {
    let v = numeric_value(10, 0x1F, &lpwstr("x"));
    sheet(0x1234_5678, &NUMERIC_FMTID, &[v], true)
}

/// A terminated chain of one PropertyStore block over `sheets` plus the
/// store's own terminating u32 0.
fn store(sheets: &[Vec<u8>]) -> Vec<u8> {
    let mut payload: Vec<u8> = sheets.concat();
    payload.extend(TERMINAL);
    terminated(block(0xA000_0009, 8 + payload.len(), &payload))
}

/// Type ids of the top-level `switch (namedType)` (PropertySheet.cs 104-733).
const NAMED_TYPES: [u16; 19] = [
    0x0B, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x0A, 0x14, 0x15, 0x16, 0x13, 0x17, 0x1F, 0x40,
    0x41, 0x42, 0x48,
];
/// Type ids of the top-level `switch (numericType)` (PropertySheet.cs 807-1108).
const NUMERIC_TYPES: [u16; 15] = [
    0x1048, 0x1E, 0x02, 0x1F, 0x0B, 0x03, 0x15, 0x42, 0x13, 0x01, 0x101F, 0x48, 0x1011, 0x40, 0x08,
];

#[test]
fn propertystore_named_and_numeric_sheets_are_valid() {
    for flavor in [Flavor::Ez2026_10, Flavor::Legacy] {
        for s in [good_numeric(), good_named()] {
            assert_eq!(
                present_with(&store(&[s]), flavor),
                ["PropertyStoreDataBlock"]
            );
        }
        assert_eq!(
            present_with(&store(&[good_named(), good_numeric()]), flavor),
            ["PropertyStoreDataBlock"]
        );
        // Every listed type id is valid framing, however its content decodes.
        for t in NAMED_TYPES {
            let s = sheet(SPS1, &NAMED_FMTID, &[named_value("n", t, &[0; 16])], true);
            assert_eq!(
                present_with(&store(&[s]), flavor),
                ["PropertyStoreDataBlock"],
                "named {t:#x}"
            );
        }
        for t in NUMERIC_TYPES {
            let s = sheet(SPS1, &NUMERIC_FMTID, &[numeric_value(4, t, &[0; 16])], true);
            assert_eq!(
                present_with(&store(&[s]), flavor),
                ["PropertyStoreDataBlock"],
                "numeric {t:#x}"
            );
        }
        // An empty store (just its terminator) is valid.
        assert_eq!(
            present_with(&store(&[]), flavor),
            ["PropertyStoreDataBlock"]
        );
    }
}

#[test]
fn propertystore_with_no_good_sheet_is_damaged() {
    for flavor in [Flavor::Ez2026_10, Flavor::Legacy] {
        assert_eq!(
            present_with(&store(&[bad_version()]), flavor),
            ["DamagedDataBlock"]
        );
        // A sheet too short for its version and format id.
        let short = vec![
            0x10, 0, 0, 0, 0x31, 0x53, 0x50, 0x53, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(present_with(&store(&[short]), flavor), ["DamagedDataBlock"]);
    }
    // A sheet size past the end of the store, with nothing good before it.
    let mut s = good_numeric();
    s[0..4].copy_from_slice(&0x7000i32.to_le_bytes());
    assert_eq!(present(&store(&[s])), ["DamagedDataBlock"]);
}

#[test]
fn propertystore_with_one_good_sheet_is_valid() {
    assert_eq!(
        present(&store(&[bad_version(), good_numeric()])),
        ["PropertyStoreDataBlock"]
    );
    assert_eq!(
        present(&store(&[good_named(), bad_version()])),
        ["PropertyStoreDataBlock"]
    );
    // A damaged sheet size after a good sheet keeps the good one.
    let mut tail = good_numeric();
    tail[0..4].copy_from_slice(&(-1i32).to_le_bytes());
    assert_eq!(
        present(&store(&[good_named(), tail])),
        ["PropertyStoreDataBlock"]
    );
}

#[test]
fn propertystore_unknown_type_id_is_damaged() {
    let s = sheet(
        SPS1,
        &NUMERIC_FMTID,
        &[numeric_value(10, 0x7777, &[0; 4])],
        true,
    );
    assert_eq!(present(&store(&[s])), ["DamagedDataBlock"]);
    let s = sheet(
        SPS1,
        &NAMED_FMTID,
        &[named_value("n", 0x7777, &[0; 4])],
        true,
    );
    assert_eq!(present(&store(&[s])), ["DamagedDataBlock"]);
}

#[test]
fn propertystore_missing_terminator_is_damaged() {
    for flavor in [Flavor::Ez2026_10, Flavor::Legacy] {
        let v = numeric_value(10, 0x1F, &lpwstr("x"));
        let s = sheet(SPS1, &NUMERIC_FMTID, &[v], false);
        assert_eq!(present_with(&store(&[s]), flavor), ["DamagedDataBlock"]);
        let v = named_value("n", 0x1F, &lpwstr("x"));
        let s = sheet(SPS1, &NAMED_FMTID, &[v], false);
        assert_eq!(present_with(&store(&[s]), flavor), ["DamagedDataBlock"]);
    }
}

#[test]
fn propertystore_value_framing_is_checked() {
    for flavor in [Flavor::Ez2026_10, Flavor::Legacy] {
        let damaged = |s: Vec<u8>| {
            assert_eq!(present_with(&store(&[s]), flavor), ["DamagedDataBlock"]);
        };
        // A value size past the end of its sheet.
        let mut v = numeric_value(10, 0x1F, &lpwstr("x"));
        v[0..4].copy_from_slice(&0x400i32.to_le_bytes());
        damaged(sheet(SPS1, &NUMERIC_FMTID, &[v], true));
        // A negative value size.
        let mut v = named_value("n", 0x1F, &lpwstr("x"));
        v[0..4].copy_from_slice(&(-8i32).to_le_bytes());
        damaged(sheet(SPS1, &NAMED_FMTID, &[v], true));
        // A numeric value too short to hold its type id (needs 11 bytes).
        let v = vec![10, 0, 0, 0, 1, 0, 0, 0, 0, 0x1F];
        damaged(sheet(SPS1, &NUMERIC_FMTID, &[v], true));
        // A named value whose name size runs past the value.
        let mut v = named_value("n", 0x1F, &lpwstr("x"));
        v[4..8].copy_from_slice(&0x100i32.to_le_bytes());
        damaged(sheet(SPS1, &NAMED_FMTID, &[v], true));
        // A named value whose name size is below the UTF-16 NUL.
        let mut v = named_value("n", 0x1F, &lpwstr("x"));
        v[4..8].copy_from_slice(&1i32.to_le_bytes());
        damaged(sheet(SPS1, &NAMED_FMTID, &[v], true));
    }
}

// ---- JLECmd 2026.10.1 (ExtensionBlocks 2026.10.0): measured, ruling R3 -----

/// EB 2026.10.0 has no per-sheet catch: one bad sheet damages the block, where
/// LECmd's 2026.10.8 keeps the good sheet (`propstore_one_good_one_bad`).
#[test]
fn legacy_propertystore_one_bad_sheet_is_damaged() {
    let chain = store(&[bad_version(), good_numeric()]);
    assert_eq!(present_with(&chain, Flavor::Legacy), ["DamagedDataBlock"]);
    let chain = store(&[good_named(), bad_version()]);
    assert_eq!(present_with(&chain, Flavor::Legacy), ["DamagedDataBlock"]);
}

/// EB 2026.10.0 records an unknown type id instead of throwing
/// (`propstore_unknown_type`).
#[test]
fn legacy_propertystore_unknown_type_id_is_valid() {
    let s = sheet(
        SPS1,
        &NUMERIC_FMTID,
        &[numeric_value(10, 0x7777, &[0; 4])],
        true,
    );
    assert_eq!(
        present_with(&store(&[s]), Flavor::Legacy),
        ["PropertyStoreDataBlock"]
    );
    let s = sheet(
        SPS1,
        &NAMED_FMTID,
        &[named_value("n", 0x7777, &[0; 4])],
        true,
    );
    assert_eq!(
        present_with(&store(&[s]), Flavor::Legacy),
        ["PropertyStoreDataBlock"]
    );
}

/// EB 2026.10.0's `default:` still formats the bytes after the type and its
/// padding, `BitConverter.ToString(value, typeOffset + 4)` (PropertySheet.cs
/// 275 and 532), which throws when that index is not inside the value. So an
/// unknown type id is only harmless with at least one byte after the padding.
/// Named 0x48 has no `case` in 2026.10.0, so it takes the same path there.
#[test]
fn legacy_propertystore_unknown_type_short_value_is_damaged() {
    let legacy = |s: Vec<u8>| present_with(&store(&[s]), Flavor::Legacy);
    let numeric = |v: Vec<u8>| sheet(SPS1, &NUMERIC_FMTID, &[v], true);
    let named = |v: Vec<u8>| sheet(SPS1, &NAMED_FMTID, &[v], true);
    // Nothing after the padding: index == length.
    assert_eq!(
        legacy(numeric(numeric_value(10, 0x7777, &[]))),
        ["DamagedDataBlock"]
    );
    assert_eq!(
        legacy(named(named_value("n", 0x7777, &[]))),
        ["DamagedDataBlock"]
    );
    assert_eq!(
        legacy(named(named_value("n", 0x48, &[]))),
        ["DamagedDataBlock"]
    );
    // The padding itself cut short: index past the length.
    let mut v = numeric_value(10, 0x7777, &[]);
    v.pop();
    let len = v.len() as i32;
    v[0..4].copy_from_slice(&len.to_le_bytes());
    assert_eq!(legacy(numeric(v)), ["DamagedDataBlock"]);
    // One byte after the padding is enough.
    assert_eq!(
        legacy(numeric(numeric_value(10, 0x7777, &[0]))),
        ["PropertyStoreDataBlock"]
    );
    assert_eq!(
        legacy(named(named_value("n", 0x7777, &[0]))),
        ["PropertyStoreDataBlock"]
    );
    assert_eq!(
        legacy(named(named_value("n", 0x48, &[0]))),
        ["PropertyStoreDataBlock"]
    );
    // A known type with no body is content, not framing (R2): still valid.
    assert_eq!(
        legacy(numeric(numeric_value(10, 0x1F, &[]))),
        ["PropertyStoreDataBlock"]
    );
}

/// EB 2026.10.0's store loop stops quietly on a sheet size that is negative or
/// not below the payload length, but throws on one that merely overruns what
/// is left, and on 1-3 trailing bytes.
#[test]
fn legacy_propertystore_store_framing() {
    let legacy = |chain: &[u8]| present_with(chain, Flavor::Legacy);
    // Size >= payload length: the loop stops, nothing failed.
    let mut s = good_numeric();
    s[0..4].copy_from_slice(&0x7000i32.to_le_bytes());
    assert_eq!(legacy(&store(&[s.clone()])), ["PropertyStoreDataBlock"]);
    // Negative: as a uint it is huge, so the loop stops too.
    s[0..4].copy_from_slice(&(-1i32).to_le_bytes());
    assert_eq!(legacy(&store(&[s])), ["PropertyStoreDataBlock"]);
    // Below the payload length but past what remains after a good sheet.
    let g = good_numeric();
    let mut s = good_numeric();
    s[0..4].copy_from_slice(&((g.len() + 8) as i32).to_le_bytes());
    assert_eq!(legacy(&store(&[g.clone(), s])), ["DamagedDataBlock"]);
    // Two bytes after the good sheet and no store terminator: ToInt32 throws.
    let mut payload = g.clone();
    payload.extend([0, 0]);
    let chain = terminated(block(0xA000_0009, 8 + payload.len(), &payload));
    assert_eq!(legacy(&chain), ["DamagedDataBlock"]);
    // EB 2026.10.8 reads sizes only while 4 bytes remain.
    assert_eq!(present(&chain), ["PropertyStoreDataBlock"]);
}
