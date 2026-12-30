//! The cell catalogue deleted-record recovery reads (parent Task 23, Task 1):
//! Registry 2026.10.1's `HBinRecord.Process` with `recoverDeleted` and its
//! `ExtractRecordsFromSlack`, over synthetic hives. Then the recovery built
//! over it (Task 2): Registry's extra-value-list scan, `BuildDeletedRegistryKeys`
//! and `UpdateChildPaths`.

use notatin::cell_value::CellValue;
use triage_core::timestamp::{dt_to_recmd_literal, filetime_to_datetime};
use triage_registry::deleted::{
    catalogue, Catalogue, NkRecord, Record, RecoveredContent, RecoveredKey, Recovery, VkRecord,
    MAX_RECOVERED_DEPTH,
};
use triage_registry::value::value_content;
use triage_registry::{bytes_to_hex_dashed, hbin_cells, log_siblings, Hive, RawCell};
use triage_testkit::regf::{DeletedKey, Parent, RegfBuilder, Vk, VkData, VkName, ROOT_OFFSET};
use triage_testkit::skip_if_missing;

const UNABLE: &str = "(Unable to determine name)";
/// A FILETIME in 2025.
const RECENT: i64 = 0x01DC_0000_0000_0000;
/// 1901-01-01 00:00:00 UTC as a FILETIME: the first instant carving keeps.
const YEAR_1901: i64 = 94_670_208_000_000_000;

/// `hive` written to a tempdir and opened with notatin's recovery off.
fn open(hive: &[u8]) -> (tempfile::TempDir, Hive) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("NAME");
    std::fs::write(&path, hive).expect("write hive");
    let opened = Hive::open(&path, &[], false).expect("open synthetic hive");
    (dir, opened)
}

fn nks<'a>(c: &Catalogue<'a>) -> Vec<NkRecord<'a>> {
    c.records()
        .filter_map(|r| match r {
            Record::Nk(nk) => Some(*nk),
            Record::Vk(_) => None,
        })
        .collect()
}

fn vks<'a>(c: &Catalogue<'a>) -> Vec<VkRecord<'a>> {
    c.records()
        .filter_map(|r| match r {
            Record::Vk(vk) => Some(*vk),
            Record::Nk(_) => None,
        })
        .collect()
}

fn free_nks<'a>(c: &Catalogue<'a>) -> Vec<NkRecord<'a>> {
    nks(c).into_iter().filter(NkRecord::free).collect()
}

fn gone(last_written: i64) -> DeletedKey {
    DeletedKey::new(b"Gone", Parent::Root, last_written)
}

fn dword(name: &str, v: u32) -> Vk {
    Vk {
        name: VkName::Latin1(name.as_bytes().to_vec()),
        data_type: 4,
        data: VkData::Resident {
            len: 4,
            field: v.to_le_bytes(),
        },
        cell_slack: Vec::new(),
    }
}

#[test]
fn free_nk_cell_is_catalogued_through_carving() {
    let (_dir, hive) = open(&RegfBuilder::new().deleted_key(gone(RECENT)).build());
    let c = catalogue(hive.image(), hive.cells());
    let free = free_nks(&c);
    assert_eq!(free.len(), 1, "{free:?}");
    assert_eq!(free[0].name(), "Gone");
    assert_eq!(free[0].parent(), ROOT_OFFSET);
    assert_eq!(free[0].last_write_raw(), RECENT);
    assert_eq!(free[0].value_list(), 0, "0xFFFF_FFFF reads as 0");
}

#[test]
fn carved_nk_needs_a_year_after_1900() {
    for (last_written, kept) in [
        (0, false),
        (-1, false),
        (YEAR_1901 - 1, false),
        (YEAR_1901, true),
    ] {
        let (_dir, hive) = open(&RegfBuilder::new().deleted_key(gone(last_written)).build());
        let c = catalogue(hive.image(), hive.cells());
        assert_eq!(free_nks(&c).len(), usize::from(kept), "{last_written:#x}");
    }
}

#[test]
fn remnant_in_allocated_data_cell_is_carved() {
    let image = RegfBuilder::new()
        .remnant_in_data_cell(gone(RECENT))
        .build();
    let (_dir, hive) = open(&image);
    let c = catalogue(hive.image(), hive.cells());
    let free = free_nks(&c);
    assert_eq!(free.len(), 1, "{free:?}");
    let nk = free[0];
    assert_eq!(nk.name(), "Gone");
    let holder = hive
        .cells()
        .find(|cell| cell.offset < nk.offset && nk.offset < cell.offset + cell.bytes.len() as u32)
        .expect("a cell holds the remnant");
    assert!(!holder.free, "the holding data cell is allocated");
    assert_eq!(nk.offset, holder.offset + 12);
    assert_eq!(&holder.bytes[4..6], &[0, 0], "a data cell, not a record");
}

#[test]
fn remnant_past_its_cell_is_read_from_the_image() {
    let image = RegfBuilder::new().remnant_past_cell(gone(RECENT)).build();
    let (_dir, hive) = open(&image);
    let c = catalogue(hive.image(), hive.cells());
    let free = free_nks(&c);
    assert_eq!(free.len(), 1, "{free:?}");
    let nk = free[0];
    assert_eq!(nk.name(), "Gone");
    assert_eq!(nk.parent(), ROOT_OFFSET);
    assert_eq!(nk.bytes.len(), nk.size() as usize);
    let holder = hive
        .cells()
        .find(|cell| cell.offset < nk.offset && nk.offset < cell.offset + cell.bytes.len() as u32)
        .expect("a cell holds the remnant's head");
    assert_eq!(&holder.bytes[4..6], b"lf");
    assert!(
        holder.offset + (holder.bytes.len() as u32) < nk.offset + nk.size(),
        "the remnant runs past its cell"
    );
}

#[test]
fn remnant_past_cell_without_its_whole_name_is_skipped() {
    let whole = RegfBuilder::new().remnant_past_cell(gone(RECENT)).build();
    let c = catalogue(&whole, hbin_cells(&whole));
    let nk = free_nks(&c)[0];
    let name_end = 4096 + nk.offset as usize + 0x50 + 4;
    let cut = &whole[..name_end - 2];
    let c = catalogue(cut, hbin_cells(cut));
    assert!(free_nks(&c).is_empty(), "{:?}", free_nks(&c));
    assert!(
        c.get(ROOT_OFFSET).is_some(),
        "the cells before the cut are kept"
    );
}

#[test]
fn allocated_records_are_catalogued_and_first_offset_wins() {
    let image = RegfBuilder::new()
        .value(dword("a", 1))
        .value(dword("b", 2))
        .build();
    let (_dir, hive) = open(&image);
    let c = catalogue(hive.image(), hive.cells());
    let Some(Record::Nk(root)) = c.get(ROOT_OFFSET) else {
        panic!("the root key at {ROOT_OFFSET:#x}");
    };
    assert!(!root.free());
    assert_eq!(root.name(), "ROOT");
    assert_eq!(root.value_count(), 2);
    let names: Vec<String> = vks(&c).iter().map(VkRecord::name).collect();
    assert_eq!(names, ["a", "b"]);
    assert!(vks(&c).iter().all(|v| !v.free()));

    // Two different cells at one offset: the first is kept, in its place.
    let first = nk_bytes(false, 0x20, b"First", 5);
    let second = nk_bytes(false, 0x20, b"Second", 6);
    let other = nk_bytes(false, 0x20, b"Other", 5);
    let cells = [
        RawCell {
            offset: 0x100,
            free: false,
            bytes: &first,
        },
        RawCell {
            offset: 0x200,
            free: false,
            bytes: &other,
        },
        RawCell {
            offset: 0x100,
            free: false,
            bytes: &second,
        },
    ];
    let c = catalogue(&image, cells.into_iter());
    let names: Vec<(u32, String)> = nks(&c).iter().map(|n| (n.offset, n.name())).collect();
    assert_eq!(
        names,
        [(0x100, "First".to_string()), (0x200, "Other".to_string())]
    );
    let Some(Record::Nk(kept)) = c.get(0x100) else {
        panic!("a record at 0x100");
    };
    assert_eq!(kept.name(), "First");
}

/// A vk record's bytes: size field (positive when `free`), `vk`, the name
/// length `name_len`, zeroed data fields, the name flags, then `name`.
fn vk_bytes(free: bool, flags: u16, name: &[u8], name_len: u16) -> Vec<u8> {
    let size = (0x18 + name.len()).next_multiple_of(8);
    let size = i32::try_from(size).unwrap();
    let mut b = Vec::new();
    b.extend_from_slice(&(if free { size } else { -size }).to_le_bytes());
    b.extend_from_slice(b"vk");
    b.extend_from_slice(&name_len.to_le_bytes());
    b.extend_from_slice(&[0u8; 12]); // data size, data offset, type
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&[0u8; 2]);
    b.extend_from_slice(name);
    b
}

fn vk_name(free: bool, flags: u16, name: &[u8]) -> String {
    let len = u16::try_from(name.len()).unwrap();
    let bytes = vk_bytes(free, flags, name, len);
    VkRecord {
        offset: 0x20,
        bytes: &bytes,
    }
    .name()
}

#[test]
fn vk_names_follow_registry_rules() {
    assert_eq!(vk_name(false, 1, b"ab"), "ab");
    assert_eq!(vk_name(true, 1, b"ab"), "ab");
    assert_eq!(vk_name(true, 0, &[b'a', 0, b'b', 0]), "ab", "the XX-00 hit");
    assert_eq!(vk_name(true, 0, &[0xE9, 0xE8]), UNABLE);
    assert_eq!(vk_name(false, 0, &[0xE9, 0x00, 0xE8, 0x00]), "éè");
    assert_eq!(vk_name(true, 0, &[]), "(default)");
    assert_eq!(vk_name(false, 1, &[]), "(default)");
    assert_eq!(
        vk_name(true, 2, b"x"),
        "x",
        "a tombstone's NamePresentFlag > 0"
    );

    // A free record whose name runs past its bytes.
    let short = vk_bytes(true, 1, b"ab", 9);
    let vk = VkRecord {
        offset: 0x20,
        bytes: &short,
    };
    assert_eq!(vk.name(), UNABLE);
    let short = vk_bytes(true, 0, &[b'a', 0], 9);
    let vk = VkRecord {
        offset: 0x20,
        bytes: &short,
    };
    assert_eq!(vk.name(), UNABLE, "Registry would throw here (ruling)");
}

/// A key node's bytes: size field (positive when `free`), `nk`, the flags,
/// zeroed fields, the name length `name_len` at 0x4C, then `name`.
fn nk_bytes(free: bool, flags: u16, name: &[u8], name_len: u16) -> Vec<u8> {
    let size = i32::try_from((0x50 + name.len()).next_multiple_of(8)).unwrap();
    let mut b = vec![0u8; 0x50];
    b[..4].copy_from_slice(&(if free { size } else { -size }).to_le_bytes());
    b[4..6].copy_from_slice(b"nk");
    b[6..8].copy_from_slice(&flags.to_le_bytes());
    b[0x4C..0x4E].copy_from_slice(&name_len.to_le_bytes());
    b.extend_from_slice(name);
    b
}

#[test]
fn nk_free_name_too_short_is_unable_to_determine() {
    let free = nk_bytes(true, 0x20, b"Gone", 10);
    let nk = NkRecord {
        offset: 0x20,
        bytes: &free,
    };
    assert_eq!(nk.name(), UNABLE);
    let free = nk_bytes(true, 0, &[b'G', 0], 4);
    let nk = NkRecord {
        offset: 0x20,
        bytes: &free,
    };
    assert_eq!(nk.name(), UNABLE);

    // Allocated, the name is cut to the bytes there are.
    let allocated = nk_bytes(false, 0x20, b"Gone", 10);
    let nk = NkRecord {
        offset: 0x20,
        bytes: &allocated,
    };
    assert_eq!(nk.name(), "Gone");
    let allocated = nk_bytes(false, 0, &[b'G', 0, b'o'], 10);
    let nk = NkRecord {
        offset: 0x20,
        bytes: &allocated,
    };
    assert_eq!(nk.name(), "G", "UTF-16 cut to an even length");

    // Free and whole: Latin-1, and UTF-16 with a dangling odd byte.
    let whole = nk_bytes(true, 0x20, &[b'G', 0xE9], 2);
    let nk = NkRecord {
        offset: 0x20,
        bytes: &whole,
    };
    assert_eq!(nk.name(), "Gé");
    let odd = nk_bytes(true, 0, &[b'G', 0, b'o'], 3);
    let nk = NkRecord {
        offset: 0x20,
        bytes: &odd,
    };
    assert_eq!(nk.name(), "G\u{FFFD}");
}

/// Fields past a record's bytes read as 0; a field cut short keeps the
/// bytes that are there (`NkCellRecord.Fallback`).
#[test]
fn fields_past_the_bytes_read_as_zero() {
    let bytes = nk_bytes(true, 0x20, b"", 0);
    let nk = NkRecord {
        offset: 0x20,
        bytes: &bytes[..0x2E],
    };
    assert_eq!(nk.value_list(), 0);
    assert_eq!(nk.name_len(), 0);
    let mut bytes = bytes;
    bytes[0x2C..0x30].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    let nk = NkRecord {
        offset: 0x20,
        bytes: &bytes[..0x2E],
    };
    assert_eq!(nk.value_list(), 0x5678);
    assert_eq!(nk.size(), 0x50);
    assert!(nk.free());
}

/// STCL1 `localadmin` `NTUSER.DAT` holds three of the records RECmd 2026.10.1
/// prints only with `--recover true` (plan Measured facts): the free value
/// `OneDriveConsumer` and the deleted keys
/// `com.microsoft.onedrive.nucleus.auth.provider` and `OneDriveSetup.exe`.
/// Their evidence exists on no other host.
#[test]
fn stcl1_catalogue_holds_the_records_recmd_recovers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test captures")
        .join("Collection-STCL1_umbralabs_dev-2026-03-11T21_20_14Z")
        .join("uploads/auto/C%3A/Users/localadmin/NTUSER.DAT");
    if skip_if_missing(&path, "STCL1 localadmin NTUSER.DAT") {
        return;
    }
    let hive = Hive::open(&path, &log_siblings(&path), false).expect("open NTUSER.DAT");
    let c = catalogue(hive.image(), hive.cells());
    let keys: Vec<String> = free_nks(&c).iter().map(NkRecord::name).collect();
    for name in [
        "com.microsoft.onedrive.nucleus.auth.provider",
        "OneDriveSetup.exe",
    ] {
        assert!(keys.iter().any(|k| k == name), "{name} not in {keys:?}");
    }
    // RECmd prints the deleted key's LastWriteTimestamp as this.
    let provider = free_nks(&c)
        .into_iter()
        .find(|n| n.name() == "com.microsoft.onedrive.nucleus.auth.provider")
        .expect("the provider key");
    let written =
        filetime_to_datetime(i128::from(provider.last_write_raw())).expect("a valid FILETIME");
    assert_eq!(dt_to_recmd_literal(written), "2023-03-15 15:41:19.9447154");
    let values: Vec<String> = vks(&c)
        .iter()
        .filter(|v| v.free())
        .map(VkRecord::name)
        .collect();
    assert!(values.iter().any(|v| v == "OneDriveConsumer"), "{values:?}");
}

// ---------------------------------------------------------------------------
// Recovery (Task 2): extra values, the deleted tree, attachment.
// ---------------------------------------------------------------------------

/// `hive` opened from a tempdir, then recovered.
fn recover(hive: &[u8]) -> (tempfile::TempDir, Hive, Recovery) {
    let (dir, mut opened) = open(hive);
    let recovery = Recovery::build(&mut opened);
    (dir, opened, recovery)
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A REG_SZ value in a data cell.
fn sz(name: &str, s: &str) -> Vk {
    in_cell(name, 1, &utf16z(s))
}

/// A value of `data_type` whose data is in a data cell.
fn in_cell(name: &str, data_type: u32, data: &[u8]) -> Vk {
    Vk {
        name: VkName::Latin1(name.as_bytes().to_vec()),
        data_type,
        data: VkData::Cell {
            data: data.to_vec(),
            slack: Vec::new(),
        },
        cell_slack: Vec::new(),
    }
}

fn key_names(keys: &[RecoveredKey]) -> Vec<&str> {
    keys.iter().map(|k| k.name.as_str()).collect()
}

fn named(name: &str, parent: Parent) -> DeletedKey {
    DeletedKey::new(name.as_bytes(), parent, RECENT)
}

#[test]
fn free_value_past_the_count_is_an_extra_value_of_its_live_key() {
    let image = RegfBuilder::new()
        .value(dword("v", 1))
        .free_value(sz("Gone", "x"))
        .build();
    let (_dir, mut hive, r) = recover(&image);
    let extra = r.extra_values(ROOT_OFFSET);
    let names: Vec<&str> = extra.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, ["Gone"]);
    assert!(extra[0].free);
    assert_eq!(extra[0].value_type(), "RegSz");
    assert_eq!(
        extra[0].content(),
        RecoveredContent::Value(CellValue::String("x".into()))
    );
    assert_eq!(extra[0].raw(), utf16z("x"));
    assert!(!r.is_empty());
    // The root's live values are notatin's, untouched.
    let root = hive.root().expect("root");
    let live: Vec<String> = root.value_iter().map(|v| v.get_pretty_name()).collect();
    assert_eq!(live, ["v"]);
    assert!(r.deleted_sub_keys(ROOT_OFFSET).is_empty());
}

#[test]
fn allocated_vk_past_the_count_is_not_an_extra_value() {
    let image = RegfBuilder::new()
        .value(dword("v", 1))
        .allocated_value_past_count(sz("Kept", "x"))
        .build();
    let (_dir, _hive, r) = recover(&image);
    assert!(r.extra_values(ROOT_OFFSET).is_empty());
    assert!(r.is_empty());
}

#[test]
fn deleted_key_under_the_root_attaches_with_its_path() {
    let mut key = gone(RECENT);
    key.values = vec![dword("a", 7)];
    let (_dir, _hive, r) = recover(&RegfBuilder::new().deleted_key(key).build());
    let top = r.deleted_sub_keys(ROOT_OFFSET);
    assert_eq!(key_names(top), ["Gone"]);
    let gone = &top[0];
    assert_eq!(gone.path, r"\ROOT\Gone");
    assert_eq!(gone.last_write_raw, RECENT);
    assert_eq!(gone.last_write(), filetime_to_datetime(i128::from(RECENT)));
    let values: Vec<&str> = gone.values.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(values, ["a"]);
    assert_eq!(
        gone.values[0].content(),
        RecoveredContent::Value(CellValue::U32(7))
    );
    assert_eq!(gone.values[0].value_type(), "RegDword");
    let found = r.by_path(r"\root\gone").expect("found case-insensitively");
    assert_eq!(found.offset, gone.offset);
    assert_eq!(r.paths().collect::<Vec<_>>(), [r"\ROOT\Gone"]);
    assert!(r.extra_values(ROOT_OFFSET).is_empty());
}

#[test]
fn deleted_subtree_hangs_under_its_deleted_parent() {
    let image = RegfBuilder::new()
        .deleted_key(named("Gone", Parent::Root))
        .deleted_key(named("Child", Parent::Deleted(0)))
        .build();
    let (_dir, _hive, r) = recover(&image);
    let top = r.deleted_sub_keys(ROOT_OFFSET);
    assert_eq!(key_names(top), ["Gone"]);
    assert_eq!(key_names(&top[0].sub_keys), ["Child"]);
    let child = &top[0].sub_keys[0];
    assert_eq!(child.path, r"\ROOT\Gone\Child");
    assert_eq!(
        r.by_path(r"\ROOT\GONE\CHILD").map(|k| k.offset),
        Some(child.offset)
    );
    // UpdateChildPaths adds the descendants to `_keyPathKeyMap` before the
    // key that was attached.
    assert_eq!(
        r.paths().collect::<Vec<_>>(),
        [r"\ROOT\Gone\Child", r"\ROOT\Gone"]
    );
}

#[test]
fn deleted_key_whose_parent_is_unknown_is_not_emitted() {
    let image = RegfBuilder::new()
        .deleted_key(named("Gone", Parent::Raw(0x7FF8)))
        .build();
    let (_dir, _hive, r) = recover(&image);
    assert!(r.deleted_sub_keys(ROOT_OFFSET).is_empty());
    assert!(r.by_path(r"\ROOT\Gone").is_none());
    assert_eq!(r.paths().count(), 0);
    assert!(r.is_empty());
}

/// Review Focus 2: parent offsets that loop, or point at the key itself.
#[test]
fn cyclic_deleted_parents_terminate_and_stay_unattached() {
    let image = RegfBuilder::new()
        .deleted_key(named("A", Parent::Deleted(1)))
        .deleted_key(named("B", Parent::Deleted(0)))
        .deleted_key(named("S", Parent::SelfRef))
        .deleted_key(named("Gone", Parent::Root))
        .build();
    let (_dir, _hive, r) = recover(&image);
    let top = r.deleted_sub_keys(ROOT_OFFSET);
    assert_eq!(key_names(top), ["Gone"]);
    assert!(top[0].sub_keys.is_empty());
    assert_eq!(r.paths().collect::<Vec<_>>(), [r"\ROOT\Gone"]);
    for name in ["A", "B", "S"] {
        assert!(r.by_path(&format!(r"\ROOT\{name}")).is_none(), "{name}");
    }
}

#[test]
fn implausible_value_count_skips_the_key() {
    for (count, kept) in [(10_000, true), (10_001, false)] {
        let mut key = gone(RECENT);
        key.value_count = Some(count);
        let (_dir, _hive, r) = recover(&RegfBuilder::new().deleted_key(key).build());
        assert_eq!(
            r.deleted_sub_keys(ROOT_OFFSET).len(),
            usize::from(kept),
            "{count}"
        );
    }
}

#[test]
fn value_list_cut_mid_entry_drops_the_deleted_key() {
    let mut key = gone(RECENT);
    key.value_count = Some(4);
    key.raw_value_list = Some((15, vec![0; 12]));
    let (_dir, _hive, r) = recover(&RegfBuilder::new().deleted_key(key).build());
    assert!(r.deleted_sub_keys(ROOT_OFFSET).is_empty());
    assert!(r.is_empty());
}

#[test]
fn value_list_shorter_than_its_count_keeps_the_key() {
    let mut key = gone(RECENT);
    key.value_count = Some(4);
    key.raw_value_list = Some((16, vec![0; 12]));
    let (_dir, _hive, r) = recover(&RegfBuilder::new().deleted_key(key).build());
    let top = r.deleted_sub_keys(ROOT_OFFSET);
    assert_eq!(key_names(top), ["Gone"]);
    assert!(top[0].values.is_empty());
}

#[test]
fn free_value_with_short_data_renders_as_hex() {
    let short = Vk {
        name: VkName::Latin1(b"Short".to_vec()),
        data_type: 3,
        data: VkData::Short {
            declared_len: 24,
            data: vec![0xAA; 8],
        },
        cell_slack: Vec::new(),
    };
    let image = RegfBuilder::new()
        .value(dword("v", 1))
        .free_value(short)
        .build();
    let (_dir, _hive, r) = recover(&image);
    let extra = r.extra_values(ROOT_OFFSET);
    assert_eq!(extra.len(), 1);
    // The whole free data cell: its size field (16, free), the 8 bytes, the
    // padding.
    let block: Vec<u8> = [&16i32.to_le_bytes()[..], &[0xAA; 8], &[0; 4]].concat();
    assert_eq!(extra[0].block().bytes, block);
    assert_eq!(
        extra[0].content(),
        RecoveredContent::Hex(bytes_to_hex_dashed(&block))
    );
}

/// Ruling B: Registry's `ValueData` reads a non-resident REG_DWORD of length
/// 4, and a non-resident big-endian DWORD, from the start of the data block,
/// which is the data cell's size field. A recovered value has that block.
/// A live value keeps decoding its data.
#[test]
fn recovered_non_resident_dword_reads_the_cell_size_as_registry_does() {
    let image = RegfBuilder::new()
        .value(in_cell("Live", 4, &7u32.to_le_bytes()))
        .free_value(in_cell("Le", 4, &7u32.to_le_bytes()))
        .free_value(in_cell("Be", 5, &[0, 0, 0, 7]))
        .free_value(in_cell("Odd", 4, &[7, 0, 0]))
        .build();
    let (_dir, mut hive, r) = recover(&image);
    let extra = r.extra_values(ROOT_OFFSET);
    let content: Vec<(&str, RecoveredContent)> = extra
        .iter()
        .map(|v| (v.name.as_str(), v.content()))
        .collect();
    // Each data cell is 8 bytes and free: its size field reads 8.
    assert_eq!(
        content,
        [
            ("Le", RecoveredContent::Value(CellValue::U32(8))),
            ("Be", RecoveredContent::Value(CellValue::U32(0x0800_0000))),
            ("Odd", RecoveredContent::Value(CellValue::U32(0))),
        ]
    );
    assert_eq!(extra[0].raw(), 7u32.to_le_bytes());
    let root = hive.root().expect("root");
    let live = root.value_iter().next().expect("the live value");
    assert_eq!(value_content(&live), CellValue::U32(7));
}

/// Ruling C: the live label rule (numbers for the types Registry's enum
/// does not name).
#[test]
fn recovered_value_type_uses_the_live_label_rule() {
    let image = RegfBuilder::new()
        .value(dword("v", 1))
        .free_value(in_cell("Count", 14, &[1, 2]))
        .free_value(in_cell("Masked", 0x0FFF, &[1, 2]))
        .free_value(in_cell("Expand", 2, &utf16z("%x%")))
        .build();
    let (_dir, _hive, r) = recover(&image);
    let types: Vec<String> = r
        .extra_values(ROOT_OFFSET)
        .iter()
        .map(|v| v.value_type())
        .collect();
    assert_eq!(types, ["14", "RegUnknown", "RegExpandSz"]);
    // Registry's `ValueData` returns the whole data block for a type its
    // enum does not name.
    let count = &r.extra_values(ROOT_OFFSET)[0];
    assert_eq!(
        count.content(),
        RecoveredContent::Hex(bytes_to_hex_dashed(&count.block().bytes))
    );
}

/// The Task 1 carry: a big-data block can be as long as the image, and a
/// hive whose values all point at one `db` that repeats one segment would
/// hold that much per value if each value kept its block. Recovered values
/// read their block on demand from one shared image instead.
#[test]
fn recovered_values_share_one_image_rather_than_one_block_each() {
    const VALUES: usize = 50;
    const ENTRIES: usize = 0xFFFF;
    let build = |db_at: u32, list_at: u32, segment_at: u32| {
        let mut b = RegfBuilder::new().value(dword("live", 1));
        for i in 0..VALUES {
            b = b.free_value(Vk {
                name: VkName::Latin1(format!("v{i}").into_bytes()),
                data_type: 3,
                data: VkData::Raw {
                    data_size: 16_345,
                    data_offset: db_at,
                },
                cell_slack: Vec::new(),
            });
        }
        let mut db = b"db".to_vec();
        db.extend_from_slice(&u16::try_from(ENTRIES).unwrap().to_le_bytes());
        db.extend_from_slice(&list_at.to_le_bytes());
        let list: Vec<u8> = (0..ENTRIES)
            .flat_map(|_| segment_at.to_le_bytes())
            .collect();
        let segment = vec![0xCC; 16_344];
        b.free_cell(&db)
            .free_cell(&list)
            .free_cell(&segment)
            .build()
    };
    let locate = |image: &[u8]| {
        let free: Vec<RawCell> = hbin_cells(image).filter(|c| c.free).collect();
        let db = free
            .iter()
            .find(|c| c.bytes.get(4..6) == Some(&b"db"[..]))
            .expect("db");
        let list = free
            .iter()
            .find(|c| c.bytes.len() == 4 + 4 * ENTRIES)
            .expect("list");
        let segment = free
            .iter()
            .find(|c| c.bytes.len() == (16_344usize + 4).next_multiple_of(8))
            .expect("segment");
        (db.offset, list.offset, segment.offset)
    };
    let (db_at, list_at, segment_at) = locate(&build(0, 0, 0));
    let image = build(db_at, list_at, segment_at);
    assert_eq!(locate(&image), (db_at, list_at, segment_at));

    let (_dir, hive, r) = recover(&image);
    let extra = r.extra_values(ROOT_OFFSET);
    assert_eq!(extra.len(), VALUES);
    // Each block really is the whole image (the cap of `vk_data_block`)...
    assert_eq!(extra[0].block().bytes.len(), hive.image().len());
    assert_eq!(extra[VALUES - 1].raw().len(), 16_345);
    // ...but every value reads it from the hive's own image, not a copy...
    for v in extra {
        assert_eq!(v.image_addr(), hive.image().as_ptr(), "{}", v.name);
    }
    // ...and keeps no block: a `DataBlock` field (40 bytes) would take the
    // value past 80.
    assert!(std::mem::size_of::<triage_registry::deleted::RecoveredValue>() <= 80);
}

/// Review fix: many deleted siblings under one deleted parent attach in
/// time linear in their number (an attacker controls the hive).
#[test]
fn many_deleted_siblings_attach_promptly() {
    const SIBLINGS: usize = 200_000;
    let mut b = RegfBuilder::new().deleted_key(named("Parent", Parent::Root));
    for i in 0..SIBLINGS {
        b = b.deleted_key(named(&format!("s{i}"), Parent::Deleted(0)));
    }
    let image = b.build();
    let (_dir, mut hive) = open(&image);
    let started = std::time::Instant::now();
    let r = Recovery::build(&mut hive);
    let took = started.elapsed();
    let top = r.deleted_sub_keys(ROOT_OFFSET);
    assert_eq!(key_names(top), ["Parent"]);
    assert_eq!(top[0].sub_keys.len(), SIBLINGS);
    let last = format!(r"\ROOT\Parent\s{}", SIBLINGS - 1);
    assert_eq!(
        r.by_path(&last).map(|k| k.name.as_str()),
        Some(format!("s{}", SIBLINGS - 1).as_str())
    );
    // About 3 s in a debug build; pairwise it would be 20 billion steps.
    assert!(took.as_secs() < 10, "Recovery::build took {took:?}");
}

/// Deviation 3: `ValueData` returns the block for a free record only when
/// the block is shorter than the data length itself. A free REG_DWORD of
/// length 4 whose block holds 6 bytes (fewer than its data start + length)
/// still reads the block's first four, the size field.
#[test]
fn free_dword_with_a_short_block_still_reads_the_size_field() {
    let cell = [6u8, 0, 0, 0, 0x11, 0x22, 0, 0];
    let build = |data_offset: u32| {
        RegfBuilder::new()
            .value(dword("v", 1))
            .free_value(Vk {
                name: VkName::Latin1(b"D".to_vec()),
                data_type: 4,
                data: VkData::Raw {
                    data_size: 4,
                    data_offset,
                },
                cell_slack: Vec::new(),
            })
            .free_cell(&cell)
            .build()
    };
    let at = |image: &[u8]| {
        hbin_cells(image)
            .find(|c| c.free && c.bytes.get(4..12) == Some(&cell[..]))
            .map(|c| c.offset + 4)
            .expect("the crafted cell")
    };
    let offset = at(&build(0));
    let image = build(offset);
    assert_eq!(at(&image), offset);
    let (_dir, _hive, r) = recover(&image);
    let v = &r.extra_values(ROOT_OFFSET)[0];
    assert_eq!(v.block().bytes, [6, 0, 0, 0, 0x11, 0x22]);
    assert_eq!(v.content(), RecoveredContent::Value(CellValue::U32(6)));
}

/// `content_of`/`raw_of` over one `block()` are `content()`/`raw()`.
#[test]
fn one_block_serves_content_and_raw() {
    let image = RegfBuilder::new()
        .value(dword("v", 1))
        .free_value(sz("S", "abc"))
        .free_value(in_cell("Le", 4, &7u32.to_le_bytes()))
        .build();
    let (_dir, _hive, r) = recover(&image);
    for v in r.extra_values(ROOT_OFFSET) {
        let block = v.block();
        assert_eq!(v.content_of(&block), v.content(), "{}", v.name);
        assert_eq!(v.raw_of(&block), v.raw(), "{}", v.name);
    }
}

/// `GetSubKeysAndValues` starts its scan at the entry after the last one
/// the count gave, and at entry 1 when the count gave none: a key with no
/// values never recovers the first value listed past its count.
#[test]
fn with_no_live_values_the_scan_starts_at_the_second_entry() {
    let image = RegfBuilder::new()
        .free_value(sz("First", "a"))
        .free_value(sz("Second", "b"))
        .build();
    let (_dir, _hive, r) = recover(&image);
    let names: Vec<&str> = r
        .extra_values(ROOT_OFFSET)
        .iter()
        .map(|v| v.name.as_str())
        .collect();
    assert_eq!(names, ["Second"]);
}

/// A chain of deleted keys deeper than Windows allows is cut at
/// [`MAX_RECOVERED_DEPTH`] below its live parent; building, walking and
/// dropping the tree stays total.
#[test]
fn deep_deleted_chain_is_cut_at_the_depth_limit() {
    let mut b = RegfBuilder::new().deleted_key(named("k0", Parent::Root));
    // 600 keys, a fixed number past the limit (512).
    for i in 1..600 {
        b = b.deleted_key(named(&format!("k{i}"), Parent::Deleted(i - 1)));
    }
    let (_dir, _hive, r) = recover(&b.build());
    let mut depth = 0;
    let mut level = r.deleted_sub_keys(ROOT_OFFSET);
    while let Some(key) = level.first() {
        depth += 1;
        level = &key.sub_keys;
    }
    assert_eq!(depth, MAX_RECOVERED_DEPTH);
    assert_eq!(r.paths().count(), MAX_RECOVERED_DEPTH);
    let deepest = format!(
        r"\ROOT\{}",
        (0..MAX_RECOVERED_DEPTH)
            .map(|i| format!("k{i}"))
            .collect::<Vec<_>>()
            .join(r"\")
    );
    assert!(r.by_path(&deepest).is_some());
}
