//! Where notatin 1.0.1 and EZ's Registry library 2026.10.1 read the same
//! bytes differently (decision D6 of the EZ 2026.10 parity spec).
//!
//! Each test states what Registry 2026.10.1 makes of a synthetic hive built
//! by `triage_testkit::regf`. A test notatin fails today is committed
//! `#[ignore]`d with the task that removes the difference, so the evidence
//! lives in the tree and the suite stays green.

mod support;

use chrono::{TimeZone, Utc};
use notatin::cell_key_value::CellKeyValue;
use triage_core::timestamp::filetime_to_datetime;
use triage_registry::image::{hbin_cells, value_data_slack};
use triage_registry::{log_siblings, value, DirtyRule, Hive, OpenOptions};
use triage_testkit::regf::{RegfBuilder, Vk, VkData, VkName};
use triage_testkit::skip_if_missing;

const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_QWORD: u32 = 11;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn dword(name: VkName, v: u32) -> Vk {
    Vk {
        name,
        data_type: REG_DWORD,
        data: VkData::Resident {
            len: 4,
            field: v.to_le_bytes(),
        },
        cell_slack: Vec::new(),
    }
}

/// Writes `hive` to a tempdir and opens it with no logs.
fn open(hive: &[u8]) -> (tempfile::TempDir, Hive) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("SYNTHETIC");
    std::fs::write(&path, hive).expect("write hive");
    let opened = Hive::open(&path, &[], false).expect("open synthetic hive");
    (dir, opened)
}

/// There was no synthetic hive builder before this one (Task 16 ruling), so
/// the first thing to prove is that notatin reads what it writes.
#[test]
fn builder_hive_opens_in_notatin() {
    let bytes = RegfBuilder::new()
        .value(dword(VkName::Utf16(utf16("v")), 1))
        .build();
    let (_dir, mut hive) = open(&bytes);
    let root = hive.root().expect("root key");
    assert_eq!(root.key_name, "ROOT");
    let values: Vec<_> = root.value_iter().collect();
    let names: Vec<String> = values.iter().map(|v| v.detail.value_name()).collect();
    assert_eq!(names, ["v"]);
    assert_eq!(value::render(&values[0]).value_data, "1");
}

fn latin1_dword(name: &str, v: u32) -> Vk {
    dword(VkName::Latin1(name.as_bytes().to_vec()), v)
}

/// The value under the root named `name`.
fn root_vk(hive: &mut Hive, name: &str) -> CellKeyValue {
    let root = hive.root().expect("root key");
    root.value_iter()
        .find(|v| v.detail.value_name() == name)
        .unwrap_or_else(|| panic!("no value {name:?} under the root"))
}

const UNICODE_NAMES: [&str; 4] = ["値の名前", "中文名称", "Полиморфизм", "Abc値"];

/// A vk without `VALUE_COMP_NAME` holds UTF-16LE, whatever its bytes look
/// like: the first three names have no 0x00 byte, which a heuristic decoder
/// takes for single-byte text (Registry `DecodeValueName`, upstream test
/// `ShouldReadUnicodeValueNamesWithoutLatinCharacters`).
#[test]
fn allocated_vk_non_ascii_flag_is_authoritative() {
    let mut builder = RegfBuilder::new();
    for (i, name) in (0u32..).zip(UNICODE_NAMES) {
        builder = builder.value(dword(VkName::Utf16(utf16(name)), i));
    }
    let (_dir, mut hive) = open(&builder.build());
    for name in UNICODE_NAMES {
        let v = root_vk(&mut hive, name);
        assert_eq!(v.detail.value_name(), name);
        assert_ne!(v.detail.value_name(), "(Unable to determine name)");
    }

    // The same names as reg.exe saved them (Registry.Test/Hives/UnicodeValueNames, MIT).
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/UnicodeValueNames");
    let mut hive = Hive::open(&fixture, &[], false).expect("open UnicodeValueNames");
    let mut root = hive.root().expect("root key");
    let key = hive
        .sub_keys(&mut root)
        .into_iter()
        .find(|k| k.key_name == "日本語キー")
        .expect("subkey 日本語キー");
    let names: Vec<String> = key.value_iter().map(|v| v.detail.value_name()).collect();
    for name in UNICODE_NAMES {
        assert!(names.iter().any(|n| n == name), "{name:?} not in {names:?}");
    }
    assert!(!names.iter().any(|n| n == "(Unable to determine name)"));
    let v = key.get_value("値の名前").expect("値の名前");
    assert_eq!(value::render(&v).value_data, "データ");
}

/// A compressed name is Latin-1, one byte per character, not ASCII.
#[test]
fn single_byte_names_are_latin1() {
    let bytes = RegfBuilder::new()
        .root_name(&[0x43, 0x61, 0x66, 0xE9])
        .value(dword(VkName::Latin1(vec![0xE9, 0x74, 0xE9]), 1))
        .build();
    let (_dir, mut hive) = open(&bytes);
    assert_eq!(hive.root().expect("root key").key_name, "Café");
    assert_eq!(root_vk(&mut hive, "été").detail.value_name(), "été");
}

fn resident(name: &str, data_type: u32, len: u32, field: [u8; 4]) -> Vk {
    Vk {
        name: VkName::Latin1(name.as_bytes().to_vec()),
        data_type,
        data: VkData::Resident { len, field },
        cell_slack: Vec::new(),
    }
}

fn in_cell(name: &str, data_type: u32, data: Vec<u8>) -> Vk {
    Vk {
        name: VkName::Latin1(name.as_bytes().to_vec()),
        data_type,
        data: VkData::Cell {
            data,
            slack: Vec::new(),
        },
        cell_slack: Vec::new(),
    }
}

/// Resident data is the first `len` bytes of the data-offset field.
#[test]
fn resident_data_is_cut_to_data_length() {
    let bytes = RegfBuilder::new()
        .value(resident("short", 0xFFFF_0005, 2, [0x00, 0x05, 0xAA, 0xBB]))
        .value(resident("empty", 0x1F4, 0, [1, 2, 3, 4]))
        .value(resident("bin", REG_BINARY, 3, [9, 8, 7, 6]))
        .build();
    let (_dir, mut hive) = open(&bytes);
    assert_eq!(value::raw_bytes(&root_vk(&mut hive, "short")), [0x00, 0x05]);
    assert_eq!(value::raw_bytes(&root_vk(&mut hive, "empty")), [0u8; 0]);
    assert_eq!(value::raw_bytes(&root_vk(&mut hive, "bin")), [9, 8, 7]);
}

/// Registry 2026.10 reads a DWORD or QWORD of the wrong length as 0, and a
/// two-byte integer of an unknown type as its number.
#[test]
fn short_and_long_integers_render_as_registry_2026_10() {
    let bytes = RegfBuilder::new()
        .value(resident("short", 0xFFFF_0005, 2, [0x00, 0x05, 0xAA, 0xBB]))
        .value(resident("dword0", REG_DWORD, 0, [1, 2, 3, 4]))
        .value(in_cell("dword8", REG_DWORD, vec![1, 0, 0, 0, 2, 0, 0, 0]))
        .value(in_cell("qword4", REG_QWORD, vec![1, 2, 3, 4]))
        .build();
    let (_dir, mut hive) = open(&bytes);
    let mut render =
        |name| value::render_value_data(&value::value_content(&root_vk(&mut hive, name)));
    assert_eq!(render("short"), "5");
    assert_eq!(render("dword0"), "0");
    assert_eq!(render("dword8"), "0");
    assert_eq!(render("qword4"), "0");
}

/// Resident data never reaches past the four-byte data-offset field, whatever
/// length the vk claims (`ReadDataBlock`, `Math.Min(_dataLengthInternal, 4)`).
/// Decoding more than those four bytes throws inside `ValueData`
/// (`Slice`, `Encoding.Unicode.GetString`, `BitConverter.ToUInt64`) and the
/// catch returns the block itself, which renders as dashed hex. A DWORD of
/// length 7 is 0 and a big-endian DWORD folds the four bytes it has.
#[test]
fn resident_length_over_four_keeps_four_bytes() {
    const FIELD: [u8; 4] = [0x41, 0x00, 0x42, 0x00];
    let rows: [(&str, u32, &str); 9] = [
        ("bin", REG_BINARY, "41-00-42-00"),
        ("sz", 1, "41-00-42-00"),
        ("expand_sz", 2, "41-00-42-00"),
        ("link", 6, "41-00-42-00"),
        ("multi_sz", 7, "41-00-42-00"),
        ("qword", REG_QWORD, "41-00-42-00"),
        ("filetime", 0x10, "41-00-42-00"),
        ("dword", REG_DWORD, "0"),
        ("be", 5, "1090535936"),
    ];
    let mut builder = RegfBuilder::new();
    for (name, ty, _) in rows {
        builder = builder.value(resident(name, ty, 7, FIELD));
    }
    let (_dir, mut hive) = open(&builder.build());
    for (name, _, expected) in rows {
        let v = root_vk(&mut hive, name);
        assert_eq!(value::value_bytes(&v), FIELD, "{name}");
        assert_eq!(
            value::render_value_data(&value::value_content(&v)),
            expected,
            "{name}"
        );
    }
}

/// A big-endian DWORD folds as many bytes as it has, up to four (device
/// property INT16 values, type `0xFFFF0005`, have two).
#[test]
fn big_endian_folds_the_bytes_present() {
    let bytes = RegfBuilder::new()
        .value(resident("be3", 5, 3, [0x01, 0x02, 0x03, 0xEE]))
        .build();
    let (_dir, mut hive) = open(&bytes);
    let v = root_vk(&mut hive, "be3");
    assert_eq!(value::render_value_data(&value::value_content(&v)), "66051");
}

/// The hive-bins page of a builder hive whose `v` is `n`.
fn page_with_v(n: u32) -> Vec<u8> {
    RegfBuilder::new().value(latin1_dword("v", n)).build()[4096..8192].to_vec()
}

fn entry(seq: u32, v: u32) -> support::Entry {
    support::Entry {
        seq,
        hive_bins_data_size: 4096,
        pages: vec![(0, page_with_v(v))],
        bad_hash: false,
    }
}

/// Entries apply in sequence from the log's base block on, and replay stops
/// at the first one out of sequence (`LogReplay.ApplyEntries`).
#[test]
fn log_replay_stops_at_sequence_gap() {
    let primary = RegfBuilder::new()
        .sequence(10, 9)
        .value(latin1_dword("v", 1))
        .build();
    let log = support::new_format_log(&primary, 10, &[entry(10, 2), entry(11, 3), entry(13, 4)]);
    let (_dir, mut hive) = support::open_in_tempdir(&primary, &[log]);
    assert_eq!(support::root_value(&mut hive, "v"), "3");
}

/// A primary whose base block checksum is wrong is recovered from the log
/// with the latest entries, even when its sequence numbers agree
/// (`LogReplay.ApplyNewLogs`, `state.Primary.Valid == false`).
#[test]
fn checksum_invalid_hive_replays_its_newest_log() {
    let clean = RegfBuilder::new()
        .sequence(10, 10)
        .value(latin1_dword("v", 1))
        .build();
    let mut primary = clean.clone();
    primary[0x30] ^= 0xFF;
    let log = support::new_format_log(&clean, 10, &[entry(10, 2)]);
    let (_dir, mut hive) = support::open_in_tempdir(&primary, &[log]);
    assert_eq!(support::root_value(&mut hive, "v"), "2");
}

/// A base block timestamp outside the FILETIME range does not stop the hive
/// loading (Registry `Helpers.FileTimeEpoch`); it reads as 1601.
#[test]
fn invalid_base_block_timestamp_loads_as_1601() {
    for raw in [-1i64, i64::MAX] {
        let bytes = RegfBuilder::new()
            .last_written_raw(raw)
            .value(latin1_dword("v", 1))
            .build();
        let (_dir, mut hive) = open(&bytes);
        assert_eq!(hive.root().expect("root key").key_name, "ROOT", "{raw}");
        assert_eq!(
            value::render(&root_vk(&mut hive, "v")).value_data,
            "1",
            "{raw}"
        );
        assert_eq!(
            hive.last_written(),
            Utc.with_ymd_and_hms(1601, 1, 1, 0, 0, 0).unwrap(),
            "{raw}"
        );
    }
}

#[test]
fn valid_base_block_timestamp_reads_back() {
    let raw = 0x01DC_B26F_0000_0000i64;
    let (_dir, hive) = open(&RegfBuilder::new().last_written_raw(raw).build());
    assert_eq!(
        hive.last_written(),
        filetime_to_datetime(raw.into()).unwrap()
    );
}

/// The bytes after a vk's name, after a value's data in its data cell (the
/// last segment's, for big data), and in a free cell are all reachable:
/// `CellKeyValue::slack`, [`Hive::value_data_slack`] and [`Hive::cells`].
#[test]
fn cell_slack_bytes_are_reachable() {
    let mut vk = latin1_dword("v", 1);
    vk.cell_slack = vec![0xC5; 8];
    let cell = Vk {
        name: VkName::Latin1(b"c".to_vec()),
        data_type: REG_BINARY,
        data: VkData::Cell {
            data: vec![1, 2, 3, 4],
            slack: vec![0xD7; 12],
        },
        cell_slack: Vec::new(),
    };
    let bytes = RegfBuilder::new()
        .value(vk)
        .value(cell)
        .value(big_value(vec![0xB1; 16]))
        .free_cell(&[0x46; 24])
        .build();
    let (_dir, mut hive) = open(&bytes);

    let slack = root_vk(&mut hive, "v").detail.slack();
    assert!(slack.len() >= 8, "{slack:?}");
    assert_eq!(slack[..8], [0xC5; 8]);

    let c = root_vk(&mut hive, "c");
    let data_slack = hive.value_data_slack(&c);
    let cell_at = 4096 + c.detail.data_offset_relative() as usize;
    let cell_size = i32::from_le_bytes(bytes[cell_at..cell_at + 4].try_into().unwrap());
    assert!(data_slack.len() >= 12, "{data_slack:?}");
    assert_eq!(data_slack[..12], [0xD7; 12]);
    assert_eq!(data_slack.len(), cell_size.unsigned_abs() as usize - 4 - 4);

    let b = root_vk(&mut hive, "b");
    let big_slack = hive.value_data_slack(&b);
    assert!(big_slack.len() >= 16, "{big_slack:?}");
    assert_eq!(big_slack[..16], [0xB1; 16]);

    let free: Vec<_> = hive
        .cells()
        .filter(|c| c.free && c.bytes.get(4..28) == Some(&[0x46; 24][..]))
        .collect();
    assert_eq!(free.len(), 1, "{free:?}");
    let allocated = hive.cells().filter(|c| !c.free).count();
    assert!(
        allocated >= 7,
        "nk, list, three vks, data cell, db: {allocated}"
    );
}

/// A 20 000-byte big-data value `b` whose last segment is followed by `slack`.
fn big_value(slack: Vec<u8>) -> Vk {
    Vk {
        name: VkName::Latin1(b"b".to_vec()),
        data_type: REG_BINARY,
        data: VkData::Big {
            data: vec![0xAB; 20_000],
            last_segment_slack: slack,
        },
        cell_slack: Vec::new(),
    }
}

#[test]
fn resident_value_has_no_data_slack() {
    let bytes = RegfBuilder::new()
        .value(resident("r", REG_BINARY, 2, [1, 2, 0xEE, 0xEE]))
        .build();
    let (_dir, mut hive) = open(&bytes);
    let v = root_vk(&mut hive, "r");
    assert!(hive.value_data_slack(&v).is_empty());
}

/// A data cell past the image, or a big-data list that is not there, gives
/// no slack, as Registry's `catch` paths give none (Task 18 Review Focus).
#[test]
fn value_data_slack_of_a_damaged_value_is_empty() {
    let image = RegfBuilder::new().value(latin1_dword("v", 1)).build();
    assert!(value_data_slack(&image, 5, 8, 0xFFFF_FF00).is_empty());

    let mut image = RegfBuilder::new().value(big_value(vec![0xB1; 16])).build();
    let (_dir, mut hive) = open(&image);
    let b = root_vk(&mut hive, "b");
    let (size, off) = (b.detail.data_size_raw(), b.detail.data_offset_relative());
    assert!(!value_data_slack(&image, 5, size, off).is_empty());

    // The db cell's segment-list offset, pointed past the image.
    let list_field = 4096 + off as usize + 8;
    let list = u32::from_le_bytes(image[list_field..list_field + 4].try_into().unwrap());
    let past_end = u32::try_from(image.len()).unwrap();
    for past in [0xFFFF_0000u32, u32::MAX, past_end, past_end - 4096 - 2] {
        image[list_field..list_field + 4].copy_from_slice(&past.to_le_bytes());
        assert!(
            value_data_slack(&image, 5, size, off).is_empty(),
            "{past:#x}"
        );
    }

    // The image cut inside the segment list, then inside the last segment's data.
    image[list_field..list_field + 4].copy_from_slice(&list.to_le_bytes());
    let list_at = 4096 + list as usize;
    assert!(value_data_slack(&image[..list_at + 6], 5, size, off).is_empty());
    let last_segment = u32::from_le_bytes(image[list_at + 8..list_at + 12].try_into().unwrap());
    let cut = 4096 + last_segment as usize + 100;
    assert!(value_data_slack(&image[..cut], 5, size, off).is_empty());
}

/// A hand-built image: a base block whose hive bins size covers `bins`,
/// then each bin as given.
fn image_of(bins: &[Vec<u8>]) -> Vec<u8> {
    let mut image = RegfBuilder::new().build()[..4096].to_vec();
    let total: usize = bins.iter().map(Vec::len).sum();
    image[0x28..0x2C].copy_from_slice(&u32::try_from(total).unwrap().to_le_bytes());
    for bin in bins {
        image.extend_from_slice(bin);
    }
    image
}

/// A 4096-byte hbin with the signature `sig` and size field `size`, holding
/// cells of the sizes `cells` (each zero-filled) from 0x20 on.
fn bin(sig: &[u8; 4], size: u32, cells: &[i32]) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[..4].copy_from_slice(sig);
    b[8..12].copy_from_slice(&size.to_le_bytes());
    let mut at = 0x20;
    for &c in cells {
        if at + 4 > b.len() {
            break;
        }
        b[at..at + 4].copy_from_slice(&c.to_le_bytes());
        at += c.unsigned_abs().max(4) as usize;
    }
    b
}

fn walk(image: &[u8]) -> Vec<(u32, bool, usize)> {
    hbin_cells(image)
        .map(|c| (c.offset, c.free, c.bytes.len()))
        .collect()
}

/// `RegistryHive` (hbins) and `HBinRecord.Process` (cells) as Registry
/// 2026.10.1 walks them.
#[test]
fn hbin_walk_stops_like_registry() {
    const WHOLE: i32 = 4096 - 0x20;

    // A size-4 cell ends its hbin's cells; the next hbin is still walked.
    let image = image_of(&[
        bin(b"hbin", 4096, &[-8, 4, -16]),
        bin(b"hbin", 4096, &[-16, WHOLE - 16]),
    ]);
    assert_eq!(
        walk(&image),
        [
            (0x20, false, 8),
            (0x1020, false, 16),
            (0x1030, true, 4096 - 0x30)
        ]
    );

    // An hbin whose size field is 0 is skipped, 4096 bytes on.
    let image = image_of(&[bin(b"hbin", 0, &[-8]), bin(b"hbin", 4096, &[-WHOLE])]);
    assert_eq!(walk(&image), [(0x1020, false, 4096 - 0x20)]);

    // A missing `hbin` signature ends the walk.
    let image = image_of(&[
        bin(b"hbin", 4096, &[-WHOLE]),
        bin(b"xbin", 4096, &[-WHOLE]),
        bin(b"hbin", 4096, &[-WHOLE]),
    ]);
    assert_eq!(walk(&image), [(0x20, false, 4096 - 0x20)]);

    // A cell running past its hbin ends that hbin's cells.
    let image = image_of(&[
        bin(b"hbin", 4096, &[-8, -4096]),
        bin(b"hbin", 4096, &[-WHOLE]),
    ]);
    assert_eq!(
        walk(&image),
        [(0x20, false, 8), (0x1020, false, 4096 - 0x20)]
    );

    // A cell's bytes are its abs(size) bytes, size field included.
    let image = image_of(&[bin(b"hbin", 4096, &[-WHOLE])]);
    let cell = hbin_cells(&image).next().expect("one cell");
    assert_eq!(cell.bytes, &image[4096 + 0x20..8192]);
}

/// A last hbin that runs past the end of the file (T18 deferred minor,
/// matched in Task 23's catalogue work): Registry reads it cut to the file
/// but walks to its declared size, so a size read the cut crosses throws out
/// of `HBinRecord.Process` and every record of that hbin is lost. A cell
/// that runs past the cut stops the walk first, and the cells before it stay.
#[test]
fn truncated_last_hbin_is_lost_when_a_size_read_crosses_the_cut() {
    const WHOLE: i32 = 4096 - 0x20;
    let first = (0x20, false, 4096 - 0x20);

    // Declared 8192 bytes, 4096 there, cells filling them: the next size
    // field (at 4096 into the hbin) is past the file.
    let image = image_of(&[
        bin(b"hbin", 4096, &[-WHOLE]),
        bin(b"hbin", 8192, &[-16, -(WHOLE - 16)]),
    ]);
    assert_eq!(walk(&image), [first]);

    // The same hbin cut 2 bytes into its second cell's size field.
    let image = image_of(&[
        bin(b"hbin", 4096, &[-WHOLE]),
        bin(b"hbin", 4096, &[-16, -(WHOLE - 16)]),
    ]);
    let cut = &image[..4096 + 4096 + 0x20 + 16 + 2];
    assert_eq!(walk(cut), [first]);

    // A cell running past the cut stops the walk with the cells before it.
    let image = image_of(&[
        bin(b"hbin", 4096, &[-WHOLE]),
        bin(b"hbin", 8192, &[-16, -WHOLE]),
    ]);
    assert_eq!(walk(&image), [first, (0x1020, false, 16)]);

    // So does a cell too small to be one.
    let image = image_of(&[bin(b"hbin", 4096, &[-WHOLE]), bin(b"hbin", 8192, &[-16, 4])]);
    assert_eq!(walk(&image), [first, (0x1020, false, 16)]);
}

/// DESKTOP-OA8SHHC's ShimCache has data slack, which Task 21 reads. Every
/// capture's is zeros (Task 21 planner), so only its reachability is pinned.
#[test]
fn appcompatcache_value_has_slack_on_a_capture() {
    let config = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test captures")
        .join("Collection-DESKTOP-OA8SHHC-2026-03-12T22_54_56Z")
        .join("uploads/auto/C%3A/Windows/System32/config");
    if skip_if_missing(&config.join("SYSTEM"), "DESKTOP-OA8SHHC SYSTEM") {
        return;
    }
    let logs = log_siblings(&config.join("SYSTEM"));
    let options = OpenOptions {
        recover_deleted: false,
        dirty_rule: DirtyRule::SequenceOnly,
        read_as_is: false,
    };
    let mut hive = Hive::open_with(&config.join("SYSTEM"), &logs, options).expect("open SYSTEM");
    let key = hive
        .get_key(r"ControlSet001\Control\Session Manager\AppCompatCache")
        .expect("AppCompatCache key");
    let v = key
        .get_value("AppCompatCache")
        .expect("AppCompatCache value");
    let slack = hive.value_data_slack(&v);
    eprintln!(
        "DESKTOP-OA8SHHC AppCompatCache: {} logs applied, data size {:#x}, slack {} bytes, {} non-zero",
        hive.logs_applied().len(),
        v.detail.data_size_raw(),
        slack.len(),
        slack.iter().filter(|b| **b != 0).count()
    );
    assert!(!slack.is_empty());
}

/// A `db` declaring 0xFFFF segments that all name the same 16 KB segment:
/// Registry would put about 1 GB together. We stop after the segment that
/// carries the data past its length, so the slack is at most one window
/// and the call is quick (Task 6 review, hostile-input bound).
#[test]
fn big_data_with_surplus_segments_is_bounded() {
    let mut image = RegfBuilder::new().value(big_value(Vec::new())).build();
    let (_dir, mut hive) = open(&image);
    let b = root_vk(&mut hive, "b");
    let off = b.detail.data_offset_relative();
    let db = 4096 + off as usize;
    let list = 4096 + u32::from_le_bytes(image[db + 8..db + 12].try_into().unwrap()) as usize;
    let first_segment = image[list + 4..list + 8].to_vec();

    // A list cell of 0xFFFF entries, all the first segment, after the bins.
    let list_at = u32::try_from(image.len() - 4096).unwrap();
    let size = (4 + 4 * 0xFFFF_usize).next_multiple_of(8);
    image.extend_from_slice(&(-i32::try_from(size).unwrap()).to_le_bytes());
    for _ in 0..0xFFFF {
        image.extend_from_slice(&first_segment);
    }
    image.resize(4096 + list_at as usize + size, 0);
    image[db + 6..db + 8].copy_from_slice(&0xFFFFu16.to_le_bytes());
    image[db + 8..db + 12].copy_from_slice(&list_at.to_le_bytes());

    let slack = value_data_slack(&image, 5, 20_000, off);
    assert_eq!(slack.len(), 2 * 16344 - 20_000);
    assert!(slack.len() <= 16344);
    assert!(value_data_slack(&image, 5, 0x7FFF_FFFF, off).is_empty());
}
