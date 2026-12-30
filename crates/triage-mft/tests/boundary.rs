//! Every `triage_mft` decode entry point swept over the extremes of its input.
//!
//! A FILE record is attacker-controlled: every offset, size and count in it is
//! a signed field that a damaged or crafted `$MFT` can set to anything. The
//! decoder must answer for each of them -- upstream answers with a
//! `ParseErrors` entry or an exception, ours with a `parse_errors` entry --
//! and never panic.

use std::path::Path;
use triage_mft::dotnet::{
    decode_cp1252, flags_to_string, get_extension, guid_to_string, SI_FLAGS, USN_FILE_ATTRIBUTES,
    USN_REASONS,
};
use triage_mft::mft::{first_record_size, rows_for_record, MftParseOptions, MftPathIndex};
use triage_mft::record::{attribute_type_name, check_filetime, parse_file_record};
use triage_mft::usn::{
    find_starting_offset, format_update_timestamp, visit_usn_stream, UsnEntry, UsnVisitError,
};
use triage_testkit::boundary::{
    assert_total, assert_total2, EXTREME_I16, EXTREME_I32, EXTREME_I64, EXTREME_U16, EXTREME_U32,
    EXTREME_U64,
};

const RECORD_SIZE: usize = 0x400;
/// Where the swept record's first (and only) attribute starts.
const ATTR: usize = 0x38;

fn put(raw: &mut [u8], at: usize, bytes: &[u8]) {
    raw[at..at + bytes.len()].copy_from_slice(bytes);
}

/// A resident attribute with a one-character name at 0x18 and `content` at
/// 0x20.
fn resident(attr_type: u32, content: &[u8]) -> Vec<u8> {
    let size = (0x20 + content.len()).div_ceil(8) * 8;
    let mut a = vec![0u8; size];
    put(&mut a, 0, &attr_type.to_le_bytes());
    put(&mut a, 4, &(size as u32).to_le_bytes());
    a[0x09] = 1;
    put(&mut a, 0x0A, &0x18_u16.to_le_bytes());
    put(&mut a, 0x10, &(content.len() as u32).to_le_bytes());
    put(&mut a, 0x14, &0x20_u16.to_le_bytes());
    put(&mut a, 0x18, b"N\0");
    put(&mut a, 0x20, content);
    a
}

/// A non-resident `$DATA` header with an empty run list.
fn non_resident_data() -> Vec<u8> {
    let mut a = vec![0u8; 0x48];
    put(&mut a, 0, &0x80_u32.to_le_bytes());
    put(&mut a, 4, &0x48_u32.to_le_bytes());
    a[0x08] = 1;
    put(&mut a, 0x20, &0x40_u16.to_le_bytes());
    a
}

fn file_name_content() -> Vec<u8> {
    let mut c = vec![0u8; 0x4A];
    put(&mut c, 0, &((5_u64 << 48) | 5).to_le_bytes());
    c[0x40] = 4;
    c[0x41] = 1;
    put(&mut c, 0x42, b"a\0b\0c\0d\0");
    c
}

fn reparse_content() -> Vec<u8> {
    let mut c = vec![0u8; 0x40];
    put(&mut c, 0, &0xA000_000C_u32.to_le_bytes());
    put(&mut c, 10, &0x10_u16.to_le_bytes());
    put(&mut c, 12, &0x10_u16.to_le_bytes());
    put(&mut c, 14, &0x10_u16.to_le_bytes());
    c
}

/// `$INDEX_ROOT` content whose first index entry declares `entry_size`
/// (upstream's IndexRoot hangs on 0; Ruling R7 means we never walk it).
fn index_root_content(entry_size: u32) -> Vec<u8> {
    let mut c = vec![0u8; 0x40];
    put(&mut c, 0, &0x30_u32.to_le_bytes());
    put(&mut c, 0x08, &0x1000_u32.to_le_bytes());
    put(&mut c, 0x10, &0x10_u32.to_le_bytes()); // entries offset
    put(&mut c, 0x14, &0x30_u32.to_le_bytes()); // index size
    put(&mut c, 0x18, &0x30_u32.to_le_bytes()); // allocated size
    put(&mut c, 0x28, &(entry_size as u16).to_le_bytes());
    put(&mut c, 0x2A, &(entry_size as u16).to_le_bytes());
    c
}

/// `$EA` content whose first entry declares `entry_size` as its next-entry
/// offset (upstream's ExtendedAttribute hangs on 0).
fn ea_content(entry_size: u32) -> Vec<u8> {
    let mut c = vec![0u8; 0x20];
    put(&mut c, 0, &entry_size.to_le_bytes());
    c[5] = 4;
    put(&mut c, 6, &4_u16.to_le_bytes());
    put(&mut c, 8, b"NAME\0DATA");
    c
}

/// One attribute of every kind the decoder reads, plus undecoded ones.
fn attributes() -> Vec<Vec<u8>> {
    vec![
        resident(0x10, &[0u8; 0x48]),
        resident(0x30, &file_name_content()),
        resident(0x80, b"[ZoneTransfer]"),
        non_resident_data(),
        resident(0x40, &[0u8; 0x40]),
        resident(0xC0, &reparse_content()),
        resident(0x100, &[0u8; 0x10]),
        resident(0x20, &[0u8; 0x20]),
        resident(0x90, &index_root_content(0x18)),
        resident(0xE0, &ea_content(0x18)),
    ]
}

/// An in-use record holding `attribute` at 0x38, then an end marker. The
/// fixup array and the sector ends are all zero, so the fixups check out.
fn record_with(attribute: &[u8]) -> Vec<u8> {
    let mut raw = vec![0u8; RECORD_SIZE];
    put(&mut raw, 0, b"FILE");
    put(&mut raw, 0x04, &0x30_u16.to_le_bytes());
    put(&mut raw, 0x06, &3_u16.to_le_bytes());
    put(&mut raw, 0x14, &(ATTR as u16).to_le_bytes());
    put(&mut raw, 0x16, &1_u16.to_le_bytes());
    put(&mut raw, 0x1C, &(RECORD_SIZE as u32).to_le_bytes());
    put(&mut raw, ATTR, attribute);
    let end = ATTR + attribute.len();
    put(&mut raw, end, &u32::MAX.to_le_bytes());
    put(&mut raw, 0x18, &(end as u32 + 8).to_le_bytes());
    raw
}

#[test]
fn check_filetime_is_total() {
    assert_total("record::check_filetime", EXTREME_I64, check_filetime);
}

#[test]
fn string_renderers_are_total() {
    // Every byte, alone, and a long buffer of all of them.
    let bytes: Vec<u8> = (0..=255).collect();
    assert_total("dotnet::decode_cp1252 byte", &bytes, |b| {
        decode_cp1252(&[b])
    });
    let long: Vec<u8> = bytes.iter().copied().cycle().take(1 << 16).collect();
    assert_total(
        "dotnet::decode_cp1252 long",
        &[0usize, 1, 255, 1 << 16],
        |n| decode_cp1252(&long[..n]),
    );

    // Names with dots and separators at every edge, multi-byte characters
    // next to the dot, and a long name.
    let long_name = format!("{}.{}", "a".repeat(4096), "\u{1F600}".repeat(512));
    let names: [&str; 16] = [
        "",
        ".",
        "..",
        "/",
        "\\",
        "./",
        "/.",
        ".\\",
        "a.",
        ".a",
        "\u{FFFD}.\u{FFFD}",
        "\u{1F600}.",
        ".\u{1F600}",
        "a.b/c.d\\e.",
        "\0.\0",
        &long_name,
    ];
    assert_total("dotnet::get_extension", &names, get_extension);

    // The GUID renderer takes exactly 16 bytes; slices of other lengths do
    // not convert, so the sweep covers the conversion a caller makes too.
    let pool = [0xFFu8; 64];
    assert_total(
        "dotnet::guid_to_string",
        &[0usize, 1, 15, 16, 17, 64],
        |n| <&[u8; 16]>::try_from(&pool[..n]).ok().map(guid_to_string),
    );
    assert_total(
        "dotnet::guid_to_string values",
        &[0x00u8, 0x7F, 0x80, 0xFF],
        |b| guid_to_string(&[b; 16]),
    );
}

#[test]
fn renderers_are_total() {
    assert_total("dotnet::flags_to_string SI", EXTREME_U32, |v| {
        flags_to_string(v, SI_FLAGS, Some("None"), true)
    });
    assert_total("dotnet::flags_to_string USN reasons", EXTREME_U32, |v| {
        flags_to_string(v, USN_REASONS, None, false)
    });
    assert_total("dotnet::flags_to_string USN attributes", EXTREME_U32, |v| {
        flags_to_string(v, USN_FILE_ATTRIBUTES, None, true)
    });
    assert_total(
        "record::attribute_type_name",
        EXTREME_U32,
        attribute_type_name,
    );
}

#[test]
fn parse_file_record_header_is_total() {
    // `a` into the fixup offset, fixup count and first-attribute offset (all
    // 16-bit fields: truncated), `b` into the used and allocated sizes.
    for attribute in attributes() {
        assert_total2(
            "record::parse_file_record header",
            EXTREME_I32,
            EXTREME_I32,
            |a, b| {
                let mut raw = record_with(&attribute);
                put(&mut raw, 0x04, &(a as i16).to_le_bytes());
                put(&mut raw, 0x06, &(a as i16).to_le_bytes());
                put(&mut raw, 0x14, &(a as i16).to_le_bytes());
                put(&mut raw, 0x18, &b.to_le_bytes());
                put(&mut raw, 0x1C, &b.to_le_bytes());
                parse_file_record(&mut raw, 0x2800)
            },
        );
    }
}

#[test]
fn parse_file_record_attribute_is_total() {
    // `a` into the attribute size, `b` into its name offset, content offset
    // and content length.
    for attribute in attributes() {
        assert_total2(
            "record::parse_file_record attribute",
            EXTREME_I32,
            EXTREME_I32,
            |a, b| {
                let mut raw = record_with(&attribute);
                put(&mut raw, ATTR + 4, &a.to_le_bytes());
                put(&mut raw, ATTR + 0x0A, &(b as i16).to_le_bytes());
                put(&mut raw, ATTR + 0x10, &b.to_le_bytes());
                put(&mut raw, ATTR + 0x14, &(b as i16).to_le_bytes());
                parse_file_record(&mut raw, 0)
            },
        );
        // The name size too, which multiplies into a length.
        assert_total(
            "record::parse_file_record name size",
            &[0u8, 1, 0x7F, 0x80, 0xFF],
            |n| {
                let mut raw = record_with(&attribute);
                raw[ATTR + 9] = n;
                parse_file_record(&mut raw, 0)
            },
        );
    }
}

#[test]
fn parse_attribute_and_unfixed_record_are_total() {
    use triage_mft::record::{parse_attribute, parse_file_record_with, FileRecordOptions};

    // The single-attribute decode on its own: the attribute is the whole
    // buffer, so its size field is not checked against anything first.
    for attribute in attributes() {
        assert_total2(
            "record::parse_attribute",
            EXTREME_I32,
            EXTREME_I32,
            |a, b| {
                let mut raw = attribute.clone();
                put(&mut raw, 4, &a.to_le_bytes());
                put(&mut raw, 0x0A, &(b as i16).to_le_bytes());
                put(&mut raw, 0x10, &b.to_le_bytes());
                put(&mut raw, 0x14, &(b as i16).to_le_bytes());
                parse_attribute(&raw)
            },
        );
    }
    let lengths: Vec<usize> = (0..0x20).collect();
    assert_total("record::parse_attribute length", &lengths, |len| {
        parse_attribute(&resident(0x30, &file_name_content())[..len])
    });
    // A $LogFile copy of a record: no fixups.
    let unfixed = FileRecordOptions {
        apply_fixups: false,
    };
    assert_total2(
        "record::parse_file_record_with header",
        EXTREME_I32,
        EXTREME_U64,
        |a, offset| {
            let mut raw = record_with(&resident(0x30, &file_name_content()));
            put(&mut raw, 0x04, &(a as i16).to_le_bytes());
            put(&mut raw, 0x06, &(a as i16).to_le_bytes());
            put(&mut raw, 0x14, &(a as i16).to_le_bytes());
            put(&mut raw, 0x18, &a.to_le_bytes());
            parse_file_record_with(&mut raw, offset, unfixed)
        },
    );
}

#[test]
fn parse_file_record_inner_fields_are_total() {
    // The $FILE_NAME name length and the reparse point's name offsets and
    // sizes, each a length or offset upstream reads unchecked.
    let content_at = ATTR + 0x20;
    assert_total(
        "record::parse_file_record FN name length",
        &[0u8, 1, 4, 5, 0x7F, 0xFF],
        |n| {
            let mut raw = record_with(&resident(0x30, &file_name_content()));
            raw[content_at + 0x40] = n;
            parse_file_record(&mut raw, 0)
        },
    );
    for tag in [0xA000_000C_u32, 0xA000_0003, 0x8000_0017] {
        assert_total2(
            "record::parse_file_record reparse names",
            EXTREME_I32,
            EXTREME_I32,
            |a, b| {
                let mut raw = record_with(&resident(0xC0, &reparse_content()));
                put(&mut raw, content_at, &tag.to_le_bytes());
                put(&mut raw, content_at + 8, &(a as i16).to_le_bytes());
                put(&mut raw, content_at + 10, &(b as i16).to_le_bytes());
                put(&mut raw, content_at + 12, &(b as i16).to_le_bytes());
                put(&mut raw, content_at + 14, &(a as i16).to_le_bytes());
                parse_file_record(&mut raw, 0)
            },
        );
    }
}

#[test]
fn index_root_and_ea_with_zero_entry_size_parse() {
    // Ruling R7: upstream's IndexRoot/EA loops hang on an entry size of 0; we
    // do not decode either, so a record carrying them still parses.
    assert_total(
        "index root and EA with zero entry size",
        &[0u32, 1, 0xFFFF_FFFF],
        |v| {
            let mut raw = record_with(&resident(0x90, &index_root_content(v)));
            let index_root = parse_file_record(&mut raw, 0);
            assert!(
                index_root.parse_errors.is_empty(),
                "{:?}",
                index_root.parse_errors
            );
            assert_eq!(index_root.attributes.len(), 1);
            let mut raw = record_with(&resident(0xE0, &ea_content(v)));
            let ea = parse_file_record(&mut raw, 0);
            assert!(ea.parse_errors.is_empty(), "{:?}", ea.parse_errors);
            assert_eq!(ea.attributes.len(), 1);
        },
    );
}

#[test]
fn parse_file_record_is_total_over_truncated_buffers() {
    let full = record_with(&resident(0x30, &file_name_content()));
    assert_total(
        "record::parse_file_record truncated",
        &[
            0usize, 1, 4, 0x2F, 0x30, 0x31, 0x38, 0x40, 0x1FF, 0x200, 0x201, 0x3FF,
        ],
        |len| {
            let mut raw = full[..len].to_vec();
            parse_file_record(&mut raw, 0x2800)
        },
    );
    // A buffer longer than the record's declared sizes, e.g. a 4 KiB record.
    let mut long = full.clone();
    long.resize(0x1000, 0);
    assert_total("record::parse_file_record 4K", &[0x1000usize], |_| {
        let mut raw = long.clone();
        parse_file_record(&mut raw, 0)
    });
}

/// The first 0x20 bytes of a `$MFT` whose first record declares `size` at
/// 0x1C.
fn header_with_size(size: i32) -> Vec<u8> {
    let mut head = vec![0u8; 0x20];
    put(&mut head, 0, b"FILE");
    put(&mut head, 0x1C, &size.to_le_bytes());
    head
}

/// The record size comes straight off the evidence and sizes every later
/// read: any value is a size or a clean error, and only a power of two in
/// 0x100..=0x10000 is a size.
#[test]
fn first_record_size_is_total() {
    assert_total("mft::first_record_size", EXTREME_I32, |v| {
        let size = first_record_size(&header_with_size(v), 0x10000);
        let valid = (0x100..=0x10000).contains(&v) && v.count_ones() == 1;
        assert_eq!(size.is_ok(), valid, "size 0x{v:X}");
        size
    });
    for v in [0x100, 0x300, 0x400, 0x1000, 0x10000, 0x20000] {
        let size = first_record_size(&header_with_size(v), 0x10000);
        assert_eq!(size.is_ok(), v != 0x300 && v != 0x20000, "size 0x{v:X}");
    }
    assert_total(
        "mft::first_record_size short",
        &[0usize, 3, 4, 0x1F, 0x20],
        |len| first_record_size(&header_with_size(0x400)[..len], 0x10000),
    );
}

/// A parent reference is evidence too: every entry and sequence gives a
/// path, a PathUnknown marker at worst.
#[test]
fn full_parent_path_is_total_over_parent_references() {
    let index = MftPathIndex::default();
    assert_total2(
        "mft::MftPathIndex::full_parent_path",
        EXTREME_U64,
        &[0u16, 1, 5, u16::MAX],
        |entry, sequence| index.full_parent_path(entry, sequence),
    );
}

/// The row builder reads times, sizes and flags straight off the record:
/// every value gives rows, never a panic. `a` goes into the `$SI` created and
/// modified times and the `$FN` created time, `b` into the content length of
/// a named resident `$DATA` (its stream size) and the `$SI` flags.
#[test]
fn rows_for_record_is_total() {
    let index = MftPathIndex::default();
    let all: Vec<u8> = attributes().concat();
    let si_at = ATTR + 0x20;
    let fn_at = ATTR + resident(0x10, &[0u8; 0x48]).len();
    let data_at = fn_at + resident(0x30, &file_name_content()).len();
    for record_flags in [1_u16, 3] {
        assert_total2("mft::rows_for_record", EXTREME_I64, EXTREME_I32, |a, b| {
            let mut raw = record_with(&all);
            put(&mut raw, 0x16, &record_flags.to_le_bytes());
            put(&mut raw, si_at, &a.to_le_bytes());
            put(&mut raw, si_at + 8, &a.wrapping_add(1).to_le_bytes());
            put(&mut raw, si_at + 0x20, &b.to_le_bytes());
            put(&mut raw, fn_at + 0x20 + 8, &a.wrapping_sub(1).to_le_bytes());
            put(&mut raw, data_at + 0x10, &b.to_le_bytes());
            let record = parse_file_record(&mut raw, 0);
            let options = MftParseOptions {
                include_dos_names: true,
                include_all_file_name_timestamps: b % 2 == 0,
            };
            let rows = rows_for_record(&index, &record, options, Path::new("$MFT"));
            // A content length past the record makes that $DATA unparseable
            // (a ParseErrors entry), but the $FILE_NAME row always comes out.
            assert!(!rows.is_empty(), "no rows for a record with a $FILE_NAME");
            rows
        });
    }
}

/// A V2 USN record of `size` bytes (at least 0x48) named "ab", padded to 8.
fn usn_record(version: u16) -> Vec<u8> {
    let mut r = vec![0u8; 0x48];
    put(&mut r, 0, &0x48_u32.to_le_bytes());
    put(&mut r, 4, &version.to_le_bytes());
    put(&mut r, 56, &4_u16.to_le_bytes());
    put(&mut r, 58, &0x3C_u16.to_le_bytes());
    put(&mut r, 0x3C, b"a\0b\0");
    r
}

/// Every entry the `$J` scanner yields over `bytes`.
fn scan(bytes: Vec<u8>) -> Vec<UsnEntry> {
    let len = bytes.len() as u64;
    let mut entries = Vec::new();
    let result = visit_usn_stream(std::io::Cursor::new(bytes), len, |entry| {
        entries.push(entry);
        Ok::<(), std::convert::Infallible>(())
    });
    match result {
        Ok(()) => entries,
        Err(UsnVisitError::Parse(e)) => panic!("in-memory scan failed: {e}"),
        Err(UsnVisitError::Visitor(never)) => match never {},
    }
}

/// The record length decides how far the scanner moves: every value either
/// reads a record, skips 8 bytes, or skips to the next page, and the record
/// after it is still found. Swept with each major version, V4 included.
#[test]
fn usn_size_field_is_total() {
    for version in [2_u16, 3, 4, 0xFFFF] {
        assert_total("usn::visit_usn_stream size field", EXTREME_U32, |size| {
            let mut bytes = usn_record(version);
            put(&mut bytes, 0, &size.to_le_bytes());
            bytes.resize(0x1000, 0);
            bytes.extend(usn_record(2));
            let entries = scan(bytes);
            assert!(
                entries.iter().any(|e| e.offset == 0x1000),
                "the record on the next page was lost"
            );
            entries
        });
    }
}

/// The name size and offset are signed 16-bit fields that may point anywhere,
/// in a V2 and a V3 record.
#[test]
fn usn_name_size_and_offset_are_total() {
    for (version, at) in [(2_u16, 56), (3, 72)] {
        assert_total2(
            "usn::UsnEntry::decode name size/offset",
            EXTREME_I32,
            EXTREME_I32,
            |size, offset| {
                let mut raw = vec![0x41u8; 0x60];
                put(&mut raw, 0, &0x60_u32.to_le_bytes());
                put(&mut raw, 4, &version.to_le_bytes());
                put(&mut raw, at, &(size as i16).to_le_bytes());
                put(&mut raw, at + 2, &(offset as i16).to_le_bytes());
                let entry = UsnEntry::decode(&raw, 0).expect("a whole record decodes");
                (entry.to_record(String::new(), Path::new("$J")), scan(raw))
            },
        );
    }
}

/// `UsnEntry::decode` over every length up to past the V3 fixed part.
#[test]
fn usn_entry_decode_is_total_over_lengths() {
    let raw = vec![0xFFu8; 0x60];
    for version in [2_u16, 3] {
        let mut raw = raw.clone();
        put(&mut raw, 4, &version.to_le_bytes());
        for len in 0..=raw.len() {
            let _ = UsnEntry::decode(&raw[..len], 0);
        }
    }
}

#[test]
fn format_update_timestamp_is_total() {
    assert_total(
        "usn::format_update_timestamp",
        EXTREME_I64,
        format_update_timestamp,
    );
}

/// The starting-offset search over journals of every small length and a few
/// layouts: it ends, with or without a start.
#[test]
fn find_starting_offset_is_total() {
    assert_total(
        "usn::find_starting_offset",
        &[
            0_usize, 1, 2, 7, 8, 0x8F, 0x90, 0x91, 299, 300, 301, 0x1000, 0x10_0001,
        ],
        |len| {
            let mut found = Vec::new();
            for layout in 0..3 {
                let mut bytes = vec![0u8; len];
                match layout {
                    0 => {}
                    1 => {
                        if let Some(last) = bytes.last_mut() {
                            *last = 1;
                        }
                    }
                    _ => {
                        let mid = len / 2;
                        bytes.iter_mut().skip(mid).for_each(|b| *b = 0x48);
                    }
                }
                let mut cursor = std::io::Cursor::new(&bytes);
                found.push(find_starting_offset(&mut cursor, len as u64).unwrap());
            }
            found
        },
    );
}

/// The rewind shifts entry numbers into keys and back: every entry number,
/// as an entry and as its parent, gives a path.
#[test]
fn rewind_parent_paths_is_total() {
    use triage_mft::rewind::{parent_paths, RewindEntry};
    let index = MftPathIndex::default();
    assert_total2(
        "rewind::parent_paths",
        EXTREME_U64,
        &[0u16, 1, 5, u16::MAX],
        |entry, sequence| {
            let entries = [
                RewindEntry {
                    entry,
                    sequence,
                    parent_entry: entry,
                    parent_sequence: sequence,
                    rename_old: true,
                    name: "a".to_string(),
                },
                RewindEntry {
                    entry: entry.wrapping_add(1),
                    sequence,
                    parent_entry: entry,
                    parent_sequence: sequence,
                    rename_old: false,
                    name: "b".to_string(),
                },
            ];
            parent_paths(&index, &entries)
        },
    );
}

/// Every `$Boot` size byte (sectors per cluster, FILE and index record size)
/// against the signed bytes-per-sector extremes: the shifts, the multiplies
/// and the power-of-two path are all reached, and every input is a row.
#[test]
fn parse_boot_bytes_is_total() {
    use triage_mft::boot::parse_boot_bytes;
    let bytes_per_sector = [0i16, 1, -1, 512, 4096, i16::MIN, i16::MAX];
    assert_total2(
        "boot size bytes",
        &(0u8..=255).collect::<Vec<_>>(),
        &bytes_per_sector,
        |b, bps| {
            let mut raw = [b; 512];
            raw[11..13].copy_from_slice(&bps.to_le_bytes());
            parse_boot_bytes(&raw, Path::new("$Boot")).map(|r| r.index_entry_size)
        },
    );
    assert_total("boot short input", &[0usize, 1, 511, 512, 513], |len| {
        parse_boot_bytes(&vec![0x80; len], Path::new("$Boot")).is_ok()
    });
}

// ---- $Secure:$SDS and the security descriptor (T22 Task 2) ----

/// A SID with the subauthority count byte `count` and room for one
/// subauthority.
fn sid_with_count(count: u8) -> Vec<u8> {
    vec![1, count, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0]
}

/// One `$SDS` block whose first entry header has `id` and `size` (offset 0),
/// followed by a 0x30-byte descriptor whose offsets all point inside it.
fn block_with(id: u32, size: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x100];
    put(&mut b, 0, &1_u32.to_le_bytes());
    put(&mut b, 4, &id.to_le_bytes());
    put(&mut b, 16, &size.to_le_bytes());
    b[0x14..0x44].copy_from_slice(&sd_with(0x14, 0x20)[..0x30]);
    b
}

/// A 0x40-byte descriptor with every part present (`SeDaclPresent`,
/// `SeSaclPresent`), the owner at `owner` and the DACL at `dacl`, and SID
/// count / ACL size bytes of 0xFF wherever an offset lands.
fn sd_with(owner: u32, dacl: u32) -> Vec<u8> {
    let mut d = vec![0xFFu8; 0x40];
    d[0] = 1;
    d[1] = 0;
    put(&mut d, 2, &0x8014_u16.to_le_bytes());
    put(&mut d, 4, &owner.to_le_bytes());
    put(&mut d, 8, &0x14_u32.to_le_bytes());
    put(&mut d, 0x0C, &0x20_u32.to_le_bytes());
    put(&mut d, 0x10, &dacl.to_le_bytes());
    d
}

/// An ACL of two ACEs whose first claims size `size`.
fn acl_with_ace_size(size: u16) -> triage_mft::security::Acl {
    let mut raw = vec![2, 0, 0x30, 0, 2, 0, 0, 0];
    let mut ace = vec![0u8, 0];
    ace.extend_from_slice(&size.to_le_bytes());
    ace.extend_from_slice(&[0xFF; 4]);
    ace.extend_from_slice(&sid_with_count(0xFF));
    raw.extend_from_slice(&ace);
    raw.extend_from_slice(&ace);
    triage_mft::security::Acl {
        raw,
        kind: triage_mft::security::AclKind::Discretionary,
    }
}

#[test]
fn sid_to_string_is_total() {
    use triage_mft::security::{sid_to_string, sid_type_description, sid_type_name};
    assert_total(
        "security::sid_to_string count",
        &(0u8..=255).collect::<Vec<_>>(),
        |n| {
            let s = sid_to_string(&sid_with_count(n));
            (sid_type_name(&s), sid_type_description(&s))
        },
    );
    assert_total(
        "security::sid_to_string length",
        &(0usize..40).collect::<Vec<_>>(),
        |l| sid_to_string(&vec![0xFF; l]),
    );
}

#[test]
fn parse_sds_is_total() {
    use triage_mft::sds::parse_sds;
    assert_total2("sds entry header", EXTREME_U32, EXTREME_U32, |id, size| {
        let file = parse_sds(&block_with(id, size));
        file.entries
            .iter()
            .map(|e| e.to_record(Path::new("$SDS")))
            .collect::<Vec<_>>()
    });
    // The entry's offset field against its size.
    assert_total2(
        "sds entry offset",
        EXTREME_U64,
        EXTREME_U32,
        |offset, size| {
            let mut b = block_with(0x100, size);
            put(&mut b, 8, &offset.to_le_bytes());
            parse_sds(&b).entries.len()
        },
    );
    // A differing mirror copy whose own size is anything.
    assert_total("sds mirror size", EXTREME_U32, |mirror_size| {
        let mut b = block_with(0x100, 0x44);
        b.resize(0x40000 + 0x100, 0);
        let primary = b[..0x44].to_vec();
        b[0x40000..0x40044].copy_from_slice(&primary);
        b[0x40000 + 0x30] ^= 1;
        put(&mut b, 0x40000 + 16, &mirror_size.to_le_bytes());
        parse_sds(&b).entries.len()
    });
    // Truncated streams, the entry cut anywhere.
    assert_total("sds length", &(0usize..0x60).collect::<Vec<_>>(), |l| {
        let mut b = block_with(0x100, 0x44);
        b.truncate(l);
        parse_sds(&b).entries.len()
    });
}

#[test]
fn security_descriptor_is_total() {
    use triage_mft::dotnet::{flags_to_string, ACE_FLAGS, ACE_MASKS, SD_CONTROL};
    use triage_mft::security::{Ace, SecurityDescriptor};
    assert_total2(
        "descriptor offsets",
        EXTREME_U32,
        EXTREME_U32,
        |owner, dacl| {
            SecurityDescriptor::parse(&sd_with(owner, dacl))
                .map(|d| (d.owner_sid(), d.dacl().map(|a| a.aces().len())))
        },
    );
    assert_total2(
        "descriptor group/sacl offsets",
        EXTREME_U32,
        EXTREME_U32,
        |group, sacl| {
            let mut raw = sd_with(0x14, 0x20);
            put(&mut raw, 8, &group.to_le_bytes());
            put(&mut raw, 0x0C, &sacl.to_le_bytes());
            SecurityDescriptor::parse(&raw).map(|d| {
                (
                    d.group_sid(),
                    d.sacl()
                        .map(|a| (a.ace_count(), a.aces().len(), a.size(), a.sbz2())),
                )
            })
        },
    );
    assert_total(
        "descriptor length",
        &(0usize..0x48).collect::<Vec<_>>(),
        |l| {
            let mut raw = sd_with(0x14, 0x20);
            raw.truncate(l);
            SecurityDescriptor::parse(&raw)
                .map(|d| (d.owner_sid(), d.group_sid(), d.dacl(), d.sacl()))
        },
    );
    assert_total("ace size", EXTREME_U16, |s| {
        let acl = acl_with_ace_size(s);
        acl.aces()
            .iter()
            .map(|a| (a.ace_type(), a.sid(), a.mask(), a.flags()))
            .collect::<Vec<_>>()
    });
    // Object ACEs: the object flags choose how many GUIDs precede the SID.
    assert_total2(
        "object ace flags",
        EXTREME_U32,
        &[5u8, 6, 7, 8, 0xB, 0xC, 0xF, 0x10, 0x99],
        |flags, ace_type| {
            let mut raw = vec![ace_type, 0, 0x20, 0, 0, 0, 0, 0];
            raw.extend_from_slice(&flags.to_le_bytes());
            raw.resize(0x20, 0xFF);
            Ace { raw }.sid()
        },
    );
    assert_total("ace length", &(0usize..0x20).collect::<Vec<_>>(), |l| {
        let mut raw = vec![5u8, 0, 0x20, 0, 0, 0, 0, 0, 3, 0, 0, 0];
        raw.resize(0x20, 0xFF);
        raw.truncate(l);
        let ace = Ace { raw };
        (ace.sid(), ace.ace_type(), ace.mask(), ace.size())
    });
    assert_total("dotnet::flags_to_string SD/ACE", EXTREME_U32, |v| {
        (
            flags_to_string(v, SD_CONTROL, None, false),
            flags_to_string(v, ACE_FLAGS, Some("None"), true),
            flags_to_string(v, ACE_MASKS, None, true),
        )
    });
}

#[test]
fn detect_by_signature_is_total() {
    use triage_mft::detect::detect_by_signature;
    assert_total2(
        "detect::detect_by_signature",
        EXTREME_U32,
        &(0usize..60).collect::<Vec<_>>(),
        |sig, len| {
            let mut head = vec![0u8; 60];
            put(&mut head, 0, &sig.to_le_bytes());
            head.truncate(len);
            detect_by_signature(&head)
        },
    );
}

// ---- $I30 (T22 Task 3) ----

/// One `INDX` page with the node header's entries offset `start` and size
/// `size` (both relative to 0x18), a fixup array at 0x28 and one entry at
/// 0x40 whose `$FILE_NAME` claims a 0xFF-character name.
fn page_with(start: i32, size: i32) -> Vec<u8> {
    let mut p = vec![0x41u8; 0x1000];
    put(&mut p, 0, b"INDX");
    put(&mut p, 4, &0x28_i16.to_le_bytes());
    put(&mut p, 6, &9_i16.to_le_bytes());
    put(&mut p, 0x18, &start.to_le_bytes());
    put(&mut p, 0x1C, &size.to_le_bytes());
    put(&mut p, 0x40, &((1_u64 << 48) | 64).to_le_bytes());
    put(&mut p, 0x48, &0x68_i16.to_le_bytes());
    p[0x40 + 0x10 + 0x40] = 0xFF;
    p
}

/// Slack holding one candidate run whose length byte is `n`.
fn slack_with_len(n: u8) -> Vec<u8> {
    let mut s = vec![0u8; 0x42];
    s[0x40] = n;
    s.extend("Folder".encode_utf16().flat_map(u16::to_le_bytes));
    s
}

#[test]
fn parse_i30_is_total() {
    use triage_mft::i30::{parse_i30, slack_index_entries};
    let source = Path::new("$I30");
    assert_total2("i30 node header", EXTREME_I32, EXTREME_I32, |a, b| {
        parse_i30(&page_with(a, b), source).map(|f| {
            f.entries
                .iter()
                .map(|e| e.to_record(source))
                .collect::<Vec<_>>()
        })
    });
    assert_total("i30 entry size", EXTREME_I16, |size| {
        let mut p = page_with(0x28, 0x400);
        put(&mut p, 0x48, &size.to_le_bytes());
        parse_i30(&p, source).map(|f| f.entries.len())
    });
    assert_total2(
        "i30 fixup array",
        EXTREME_I16,
        EXTREME_I16,
        |offset, count| {
            let mut p = page_with(0x28, 0x400);
            put(&mut p, 4, &offset.to_le_bytes());
            put(&mut p, 6, &count.to_le_bytes());
            parse_i30(&p, source).map(|f| f.parse_errors.len())
        },
    );
    assert_total(
        "i30 length",
        &(0usize..0x1100).step_by(7).collect::<Vec<_>>(),
        |l| {
            let mut p = page_with(0x28, 0x400);
            p.extend(page_with(0x28, 0x400));
            p.truncate(l);
            parse_i30(&p, source).map(|f| f.entries.len())
        },
    );
    assert_total("slack name length", &(0u8..=255).collect::<Vec<_>>(), |n| {
        slack_index_entries(&slack_with_len(n), 0).len()
    });
    assert_total("slack start offset", EXTREME_I64, |start| {
        slack_index_entries(&slack_with_len(6), start).len()
    });
    assert_total("slack length", &(0usize..0x50).collect::<Vec<_>>(), |l| {
        let mut s = slack_with_len(6);
        s.truncate(l);
        slack_index_entries(&s, 0).len()
    });
}

#[test]
fn decode_file_name_content_is_total() {
    use triage_mft::record::decode_file_name_content;
    assert_total(
        "decode_file_name_content length",
        &(0usize..0x60).collect::<Vec<_>>(),
        |l| decode_file_name_content(&vec![0x41; l]),
    );
    assert_total(
        "decode_file_name_content name length",
        &(0u8..=255).collect::<Vec<_>>(),
        |n| {
            let mut c = vec![0xFF; 0x42 + 40];
            c[0x40] = n;
            decode_file_name_content(&c)
        },
    );
}

// ---- $LogFile LFS container (triage_mft::logfile::lfs::parse_lfs) ----

const LFS_PAGE: usize = 0x1000;
const LFS_LOG_START: usize = 34 * LFS_PAGE;

/// Fixups as Windows writes them (`LogFileBuilder.Protect`).
fn lfs_protect(page: &mut [u8], usa_offset: usize) {
    put(page, usa_offset, &0x0042_u16.to_le_bytes());
    for i in 1..=LFS_PAGE / 512 {
        let end = i * 512 - 2;
        page[usa_offset + i * 2] = page[end];
        page[usa_offset + i * 2 + 1] = page[end + 1];
        put(page, end, &0x0042_u16.to_le_bytes());
    }
}

/// The swept fields of [`lfs_image`].
#[derive(Clone, Copy)]
struct LfsFields {
    seqbits: i32,
    file_size: i64,
    /// The log page's update sequence array offset and count, written after
    /// its fixups are applied.
    usa: Option<(u16, u16)>,
    client_len: u32,
    /// The restart pages' major version: 2 (fast pages) or 1 (tail pages).
    major: i16,
}

const LFS_DEFAULT: LfsFields = LfsFields {
    seqbits: 40,
    file_size: (LFS_LOG_START + 4 * LFS_PAGE) as i64,
    usa: None,
    client_len: 0x28,
    major: 2,
};

/// An LFS 2.0 log: two restart pages, fast page 0 a copy of the first log
/// page, and four log pages, the first holding one record at 0x40.
fn lfs_image(f: LfsFields) -> Vec<u8> {
    let mut image = vec![0u8; LFS_LOG_START + 4 * LFS_PAGE];
    for restart in [0, LFS_PAGE] {
        let mut page = vec![0u8; LFS_PAGE];
        put(&mut page, 0, b"RSTR");
        put(&mut page, 4, &0x1E_u16.to_le_bytes());
        put(&mut page, 6, &9_u16.to_le_bytes());
        put(&mut page, 16, &(LFS_PAGE as i32).to_le_bytes());
        put(&mut page, 20, &(LFS_PAGE as i32).to_le_bytes());
        put(&mut page, 24, &0x30_u16.to_le_bytes());
        put(&mut page, 28, &f.major.to_le_bytes());
        put(&mut page, 0x30, &u64::MAX.to_le_bytes());
        put(&mut page, 0x30 + 16, &f.seqbits.to_le_bytes());
        put(&mut page, 0x30 + 24, &f.file_size.to_le_bytes());
        put(&mut page, 0x30 + 38, &0x40_u16.to_le_bytes());
        lfs_protect(&mut page, 0x1E);
        put(&mut image, restart, &page);
    }

    let at = LFS_LOG_START + 0x40;
    let lsn = (1u64 << 24) | (at as u64 >> 3);
    let mut page = vec![0u8; LFS_PAGE];
    put(&mut page, 0, b"RCRD");
    put(&mut page, 4, &0x28_u16.to_le_bytes());
    put(&mut page, 6, &9_u16.to_le_bytes());
    put(&mut page, 8, &lsn.to_le_bytes());
    put(&mut page, 32, &lsn.to_le_bytes());
    put(&mut page, 0x40, &lsn.to_le_bytes());
    put(&mut page, 0x40 + 24, &f.client_len.to_le_bytes());
    put(&mut page, 0x40 + 32, &1_u32.to_le_bytes());
    lfs_protect(&mut page, 0x28);
    if let Some((off, cnt)) = f.usa {
        put(&mut page, 4, &off.to_le_bytes());
        put(&mut page, 6, &cnt.to_le_bytes());
    }
    put(&mut image, LFS_LOG_START, &page);
    put(&mut image, 2 * LFS_PAGE, &page);
    image
}

/// The first 0x40000 bytes and 64 log pages of the museum log
/// (`RandomCorruptionNeverThrows`'s sample), or `None` where the committed
/// fixture is not checked out and skipping is allowed (a checkout without
/// `private/` has none); the synthetic sweeps run either way.
fn museum_head() -> Option<&'static [u8]> {
    use std::io::Read;
    static HEAD: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../private/fixtures/mftecmd/museum/$LogFile.gz");
    if HEAD.get().is_none() && triage_testkit::skip_if_missing(&path, "museum $LogFile fixture") {
        return None;
    }
    Some(HEAD.get_or_init(|| {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).expect("museum $LogFile.gz"))
            .read_to_end(&mut out)
            .expect("gunzip");
        out.truncate(0x40000 + 64 * LFS_PAGE);
        out
    }))
}

/// 400 random bytes at random offsets from 0x2000 on (splitmix64).
fn corrupt(sample: &[u8], seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 3;
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut bytes = sample.to_vec();
    let span = (bytes.len() - 0x2000) as u64;
    for _ in 0..400 {
        let at = 0x2000 + (next() % span) as usize;
        bytes[at] = next() as u8;
    }
    bytes
}

#[test]
fn parse_lfs_is_total() {
    use triage_mft::logfile::parse_lfs;

    // the image itself parses, so the sweeps below reach the walk
    let base = parse_lfs(&lfs_image(LFS_DEFAULT)).expect("the swept image is a $LogFile");
    assert_eq!(base.records.len(), 1);
    if let Some(museum) = museum_head() {
        let head = parse_lfs(museum).expect("the museum head is a $LogFile");
        assert!(head.records.len() > 1000, "{}", head.records.len());
    }

    assert_total2(
        "lfs restart area",
        EXTREME_I32,
        EXTREME_I64,
        |seqbits, file_size| {
            parse_lfs(&lfs_image(LfsFields {
                seqbits,
                file_size,
                ..LFS_DEFAULT
            }))
        },
    );
    // every sequence number width, and the edges of the accepted 4..=63
    assert_total2(
        "lfs sequence number bits",
        &(-1i32..=66).collect::<Vec<_>>(),
        &[
            0i64,
            (LFS_LOG_START + LFS_PAGE) as i64,
            LFS_DEFAULT.file_size,
            i64::MAX,
        ],
        |seqbits, file_size| {
            parse_lfs(&lfs_image(LfsFields {
                seqbits,
                file_size,
                ..LFS_DEFAULT
            }))
        },
    );
    assert_total2(
        "lfs page header",
        EXTREME_U16,
        EXTREME_U16,
        |usa_off, usa_cnt| {
            parse_lfs(&lfs_image(LfsFields {
                usa: Some((usa_off, usa_cnt)),
                ..LFS_DEFAULT
            }))
        },
    );
    assert_total("lfs client data length", EXTREME_U32, |client_len| {
        parse_lfs(&lfs_image(LfsFields {
            client_len,
            ..LFS_DEFAULT
        }))
    });
    assert_total(
        "lfs file length",
        &(0usize..=0x40).map(|k| k * 0x1000 + k).collect::<Vec<_>>(),
        |len| {
            let mut image = lfs_image(LFS_DEFAULT);
            image.truncate(len);
            parse_lfs(&image)
        },
    );
    // LFS 1.1: two tail pages (fast page 0 above is tail page 0), the log
    // area from page 4, copies compared by last end LSN
    let v1 = LfsFields {
        major: 1,
        ..LFS_DEFAULT
    };
    assert_eq!(
        parse_lfs(&lfs_image(v1)).map(|l| (l.major_version, l.records.len())),
        Ok((1, 1))
    );
    assert_total2(
        "lfs 1.1 restart area",
        EXTREME_I32,
        EXTREME_I64,
        |seqbits, file_size| {
            parse_lfs(&lfs_image(LfsFields {
                seqbits,
                file_size,
                ..v1
            }))
        },
    );
    assert_total2(
        "lfs 1.1 page header",
        EXTREME_U16,
        EXTREME_U16,
        |usa_off, usa_cnt| {
            parse_lfs(&lfs_image(LfsFields {
                usa: Some((usa_off, usa_cnt)),
                ..v1
            }))
        },
    );
    assert_total("lfs 1.1 client data length", EXTREME_U32, |client_len| {
        parse_lfs(&lfs_image(LfsFields { client_len, ..v1 }))
    });
    assert_total("lfs major version", EXTREME_I16, |major| {
        parse_lfs(&lfs_image(LfsFields {
            major,
            ..LFS_DEFAULT
        }))
    });
    if let Some(museum) = museum_head() {
        assert_total(
            "lfs random corruption",
            &(0u64..40).collect::<Vec<_>>(),
            |seed| parse_lfs(&corrupt(museum, seed)),
        );
    }
}

// ---- $LogFile NTFS records and checkpoints (triage_mft::logfile::{ntfs, checkpoint}) ----

const NTFS_CLIENT_LEN: usize = 0x500;

/// The operations whose data `decode_ntfs` decodes further, each as redo
/// and undo operation.
const NTFS_OPS: &[(u16, u16)] = &[
    (0x02, 0x00), // InitializeFileRecordSegment
    (0x05, 0x05), // CreateAttribute (redo and undo)
    (0x0C, 0x0E), // AddIndexEntryRoot / Allocation
    (0x13, 0x14), // UpdateFileNameRoot / Allocation
    (0x1C, 0x00), // OpenNonresidentAttribute
    (0x1D, 0x00), // OpenAttributeTableDump
    (0x1E, 0x00), // AttributeNamesDump
    (0x07, 0x07), // UpdateResidentValue: a target $MFT entry
];

/// NTFS client data with one LCN and redo = undo = `(offset, len)`, over
/// bytes each decode can go deep into: a FILE record, a `$FILE_NAME`
/// attribute and an index entry key, open attribute entries.
fn ntfs_client(redo_op: u16, undo_op: u16, offset: u16, len: u16) -> Vec<u8> {
    let mut c = vec![0u8; NTFS_CLIENT_LEN];
    put(&mut c, 0, &redo_op.to_le_bytes());
    put(&mut c, 2, &undo_op.to_le_bytes());
    put(&mut c, 4, &offset.to_le_bytes());
    put(&mut c, 6, &len.to_le_bytes());
    put(&mut c, 8, &offset.to_le_bytes());
    put(&mut c, 10, &len.to_le_bytes());
    put(&mut c, 12, &0x18_u16.to_le_bytes());
    put(&mut c, 14, &1_u16.to_le_bytes());
    put(&mut c, 22, &2_u16.to_le_bytes());
    put(&mut c, 24, &19_i64.to_le_bytes());
    put(&mut c, 0x20, &1234_i64.to_le_bytes());
    // a FILE record from 0x28 (no fixups), its first attribute a $FILE_NAME
    let record = record_with(&resident(0x30, &file_name_content()));
    put(&mut c, 0x28, &record[..0x200]);
    // an index entry key / a restart table / names further on
    put(&mut c, 0x300, &0x28_u16.to_le_bytes());
    put(&mut c, 0x302, &0x4_u16.to_le_bytes());
    put(&mut c, 0x30A, &0x60_u16.to_le_bytes());
    put(&mut c, 0x318, &[0xFF; 0x50]);
    put(&mut c, 0x400, &file_name_content());
    c
}

#[test]
fn decode_ntfs_is_total() {
    use triage_mft::logfile::decode_ntfs;

    for &(redo_op, undo_op) in NTFS_OPS {
        assert_total2(
            "ntfs header offsets",
            EXTREME_U16,
            EXTREME_U16,
            |offset, len| {
                decode_ntfs(
                    &ntfs_client(redo_op, undo_op, offset, len),
                    4096,
                    1,
                    &mut vec![],
                )
            },
        );
    }
    let client_vcn = |vcn: i64, block: u16| {
        let mut c = ntfs_client(0x07, 0x07, 0x28, 0x10);
        put(&mut c, 22, &block.to_le_bytes());
        put(&mut c, 24, &vcn.to_le_bytes());
        c
    };
    assert_total2(
        "ntfs target vcn",
        EXTREME_I64,
        EXTREME_I64,
        |vcn, cluster| decode_ntfs(&client_vcn(vcn, 2), cluster, 1, &mut vec![]).target_mft_entry,
    );
    assert_total2(
        "ntfs target block size",
        EXTREME_I64,
        EXTREME_U16,
        |vcn, block| decode_ntfs(&client_vcn(vcn, block), 4096, 1, &mut vec![]).target_mft_entry,
    );
    assert_total("ntfs lcn count", EXTREME_U16, |count| {
        let mut c = ntfs_client(0x07, 0x07, 0x28, 0x10);
        put(&mut c, 14, &count.to_le_bytes());
        decode_ntfs(&c, 4096, 1, &mut vec![]).lcns.len()
    });
    // upstream needs 0x20 bytes; shorter client data must not panic either
    let lengths: Vec<usize> = (0..0x40).collect();
    assert_total("ntfs client data length", &lengths, |len| {
        decode_ntfs(
            &ntfs_client(0x02, 0x05, 0x28, 0x200)[..len],
            4096,
            1,
            &mut vec![],
        )
    });
    assert_total("index entry key length", EXTREME_U16, |key_len| {
        for (redo_op, undo_op) in [(0x0C, 0x00), (0x00, 0x0E)] {
            let mut c = ntfs_client(redo_op, undo_op, 0x3F0, 0x100);
            put(&mut c, 0x3FA, &key_len.to_le_bytes());
            decode_ntfs(&c, 4096, 1, &mut vec![]);
        }
    });
    assert_total("logged attribute size", EXTREME_I32, |size| {
        // the $FILE_NAME attribute of the logged record (0x28 + 0x38)
        let mut c = ntfs_client(0x05, 0x05, 0x60, 0x100);
        put(&mut c, 0x64, &size.to_le_bytes());
        decode_ntfs(&c, 4096, 1, &mut vec![])
    });
}

#[test]
fn checkpoint_decoders_are_total() {
    use triage_mft::logfile::{
        open_attribute_from_record, parse_attribute_names, parse_open_attribute_table,
        parse_restart_area,
    };

    let table_with = |size: u16, count: u16| {
        let mut t = vec![0xFF_u8; 0x18 + 3 * 0x2C];
        put(&mut t, 0, &size.to_le_bytes());
        put(&mut t, 2, &count.to_le_bytes());
        t
    };
    assert_total2(
        "open attribute table",
        EXTREME_U16,
        EXTREME_U16,
        |size, count| parse_open_attribute_table(&table_with(size, count), 1, &mut vec![]).len(),
    );
    // a table as long as 0xFFFF entries can claim
    assert_total("open attribute table count", EXTREME_U16, |count| {
        let mut t = vec![0xFF_u8; 0x18 + 0xFFFF * 0x2C];
        put(&mut t, 0, &0x2C_u16.to_le_bytes());
        put(&mut t, 2, &count.to_le_bytes());
        parse_open_attribute_table(&t, 1, &mut vec![]).len()
    });

    let names_with = |index: u16, len: u16| {
        let mut d = vec![0x41_u8; 0x40];
        put(&mut d, 0, &index.to_le_bytes());
        put(&mut d, 2, &len.to_le_bytes());
        put(&mut d, 0x10, &index.to_le_bytes());
        put(&mut d, 0x12, &len.to_le_bytes());
        d
    };
    assert_total2(
        "attribute names length",
        EXTREME_U16,
        EXTREME_U16,
        |index, len| parse_attribute_names(&names_with(index, len)).len(),
    );

    let lengths: Vec<usize> = (0..0x60).collect();
    let bytes = [0xFF_u8; 0x60];
    assert_total("open record lengths", &lengths, |len| {
        for undo in [0, 1, 2, 7, len] {
            open_attribute_from_record(0x40, &bytes[..len], &bytes[..undo], 1);
        }
    });
    assert_total("restart area length", &lengths, |len| {
        parse_restart_area(&bytes[..len])
    });
}

/// The checks content validation shares with `parse_lfs`, over any length
/// and a head of any size.
#[test]
fn check_log_start_is_total() {
    use triage_mft::logfile::check_log_start;
    let ff = [0xFF_u8; 0x1001];
    assert_total2(
        "check_log_start",
        EXTREME_U64,
        &[0usize, 1, 4, 0xFFF, 0x1000, 0x1001],
        |len, head| check_log_start(len, &ff[..head]),
    );
}

#[test]
fn parse_logfile_is_total() {
    use triage_mft::logfile::parse_logfile;

    assert_total("logfile client data length", EXTREME_U32, |client_len| {
        parse_logfile(&lfs_image(LfsFields {
            client_len,
            ..LFS_DEFAULT
        }))
    });
    // upstream's RandomCorruptionNeverThrows, through the NTFS half too
    if let Some(museum) = museum_head() {
        assert_total(
            "logfile random corruption",
            &(0u64..40).collect::<Vec<_>>(),
            |seed| parse_logfile(&corrupt(museum, seed)),
        );
    }
}

// ---- $LogFile rows (triage_mft::logfile::rows) ----

/// One log of one client record over `client`, decoded as `parse_logfile`
/// would, and its rows without an `$MFT`.
fn rows_of(client: Vec<u8>, record_offset: u16, attribute_offset: u16) -> usize {
    rows_with(client, record_offset, attribute_offset, None)
}

/// [`rows_of`], with the paths and first-attribute offsets of `targets`.
fn rows_with(
    client: Vec<u8>,
    record_offset: u16,
    attribute_offset: u16,
    targets: Option<&triage_mft::logfile::LogTargetIndex>,
) -> usize {
    use triage_mft::logfile::{decode_ntfs, log_rows, LfsRecord, LogFile, LogRecord};
    let mut ntfs = decode_ntfs(&client, 4096, 1, &mut vec![]);
    ntfs.record_offset = record_offset;
    ntfs.attribute_offset = attribute_offset;
    let log = LogFile {
        page_size: 0x1000,
        major_version: 2,
        minor_version: 0,
        cluster_size: 4096,
        current_lsn: 1,
        clean_dismount: false,
        records: vec![LogRecord {
            lfs: LfsRecord {
                lsn: 1,
                previous_lsn: 0,
                undo_next_lsn: 0,
                client_data_length: client.len() as u32,
                record_type: 1,
                transaction_id: 1,
                flags: 0,
                sequence_number: 1,
                file_offset: 0,
                truncated: false,
                client_data: client,
            },
            ntfs: Some(ntfs),
            restart: None,
            transaction_first_lsn: 1,
        }],
        parse_errors: Vec::new(),
    };
    log_rows(&log, targets, Path::new("$LogFile"))
        .map(|r| r.details.len() + r.target_path.len() + r.parent_path.len())
        .sum()
}

/// The targets of a six-record `$MFT`: entries 0 to 4 named `abcd` under the
/// root, and the root 5-5 itself.
fn small_targets() -> triage_mft::logfile::LogTargetIndex {
    use triage_mft::logfile::LogTargetIndex;
    use triage_mft::mft::MftTable;
    let mut records = Vec::new();
    for entry in 0u32..6 {
        let attrs = [
            resident(0x10, &[0u8; 0x48]),
            resident(0x30, &file_name_content()),
        ]
        .concat();
        let mut raw = record_with(&attrs);
        put(&mut raw, 0x10, &(entry as u16).to_le_bytes());
        put(&mut raw, 0x2C, &entry.to_le_bytes());
        records.extend_from_slice(&raw);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("$MFT");
    std::fs::write(&path, records).unwrap();
    let table = MftTable::build(&path).unwrap();
    LogTargetIndex::build(table, &path).unwrap()
}

/// With an `$MFT`, a target entry anywhere in i64 (from `TargetVcn` and
/// `ClusterBlockOffset`) and any parent reference in the decoded data look
/// up a small index without a panic.
#[test]
fn log_rows_with_targets_are_total() {
    let targets = small_targets();
    let rows = |c: Vec<u8>| rows_with(c, 0x38, 0x18, Some(&targets));
    // the index is live: entry 1 (block 2 at vcn 0) gets a path
    let mut c = ntfs_client(0x07, 0x07, 0x28, 0x20);
    put(&mut c, 20, &2_u16.to_le_bytes());
    put(&mut c, 24, &0_i64.to_le_bytes());
    assert!(
        rows(c.clone()) > rows_of(c, 0x38, 0x18),
        "entry 1 has no path"
    );
    assert_total("log rows with $MFT target vcn", EXTREME_I64, |vcn| {
        let mut c = ntfs_client(0x07, 0x07, 0x28, 0x20);
        put(&mut c, 24, &vcn.to_le_bytes());
        rows(c)
    });
    assert_total2(
        "log rows with $MFT cluster block offset",
        EXTREME_U16,
        EXTREME_I64,
        |block, vcn| {
            let mut c = ntfs_client(0x02, 0x00, 0x28, 0x200);
            put(&mut c, 20, &block.to_le_bytes());
            put(&mut c, 24, &vcn.to_le_bytes());
            rows(c)
        },
    );
    // the decoded $FILE_NAME's parent reference, at 0x28 + 0x38 + 0x20
    assert_total(
        "log rows with $MFT parent reference",
        EXTREME_U64,
        |parent| {
            let mut c = ntfs_client(0x02, 0x00, 0x28, 0x200);
            put(&mut c, 0x28 + ATTR + 0x20, &parent.to_le_bytes());
            rows(c)
        },
    );
    for &(redo_op, undo_op) in NTFS_OPS {
        assert_total2(
            "log rows with $MFT data offset and length",
            EXTREME_U16,
            EXTREME_U16,
            |offset, len| rows(ntfs_client(redo_op, undo_op, offset, len)),
        );
    }
}

#[test]
fn log_rows_are_total() {
    for &(redo_op, undo_op) in NTFS_OPS {
        assert_total2(
            "log rows data offset and length",
            EXTREME_U16,
            EXTREME_U16,
            |offset, len| rows_of(ntfs_client(redo_op, undo_op, offset, len), 0x38, 0x18),
        );
    }
    // UpdateResidentValue: the $STANDARD_INFORMATION timestamp offsets
    assert_total2(
        "log rows resident value offsets",
        EXTREME_U16,
        EXTREME_U16,
        |record_offset, attribute_offset| {
            rows_of(
                ntfs_client(0x07, 0x07, 0x28, 0x20),
                record_offset,
                attribute_offset,
            )
        },
    );
    // a target entry anywhere in i64 (it wraps into the u64 columns)
    assert_total("log rows target vcn", EXTREME_I64, |vcn| {
        let mut c = ntfs_client(0x07, 0x07, 0x28, 0x20);
        put(&mut c, 24, &vcn.to_le_bytes());
        rows_of(c, 0x38, 0x18)
    });
    if let Some(museum) = museum_head() {
        assert_total(
            "log rows random corruption",
            &(0u64..40).collect::<Vec<_>>(),
            |seed| {
                triage_mft::logfile::parse_logfile(&corrupt(museum, seed)).map(|log| {
                    triage_mft::logfile::log_rows(&log, None, Path::new("$LogFile")).count()
                })
            },
        );
    }
}

/// The `--dr` and `--dd` entry points: the offset text, the dump name over
/// extreme fields and hostile names, and the dumps of a record whose
/// resident `$DATA` claims any attribute number or content length.
#[test]
fn dump_entry_points_are_total() {
    use triage_mft::dump::{parse_dump_offset, resident_dump_name, resident_dumps};
    assert_total(
        "parse_dump_offset",
        &[
            "",
            "0x",
            "0x0x",
            "-1",
            "99999999999999999999",
            "0xFFFFFFFFFFFFFFFFF",
            "-9223372036854775808",
            "0x8000000000000000",
            " ",
            "0x\u{0}",
            "\u{FEFF}1",
        ],
        parse_dump_offset,
    );
    assert_total2(
        "resident_dump_name",
        EXTREME_U32,
        EXTREME_U16,
        |entry, seq| resident_dump_name(entry, seq, -1, "../\0:*?\"<>|\\x"),
    );
    assert_total("resident_dump_name number", EXTREME_I16, |number| {
        resident_dump_name(0, 0, number, "\u{FFFD}")
    });
    let fname = resident(0x30, &file_name_content());
    assert_total2(
        "resident_dumps",
        EXTREME_I16,
        EXTREME_I32,
        |number, length| {
            let mut data = resident(0x80, b"payload!");
            put(&mut data, 0x0E, &number.to_le_bytes());
            put(&mut data, 0x10, &length.to_le_bytes());
            let mut raw = record_with(&[fname.clone(), data].concat());
            resident_dumps(&parse_file_record(&mut raw, 0), true).len()
        },
    );
}

/// Every attribute type `--de` renders.
const DETAIL_TYPES: &[u32] = &[
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0x100,
];

/// The `--de` attribute a sweep renders: `attr_type` at `ATTR`, claiming
/// the rest of the record.
fn detail_attribute(attr_type: u32) -> triage_mft::record::Attribute {
    triage_mft::record::Attribute {
        attr_type,
        number: 0,
        name: String::new(),
        resident: true,
        content_length: 0,
        body: triage_mft::record::AttributeBody::Other,
        raw_offset: ATTR as u32,
        raw_size: (RECORD_SIZE - ATTR) as u32,
    }
}

/// The `--de` entry points: the run list decoder over every header byte, the
/// record header over any fixup array, and each attribute section over
/// extreme sizes, lengths, offsets and buffer positions.
#[test]
fn detail_entry_points_are_total() {
    use triage_mft::detail::runs::decode_data_runs;
    use triage_mft::detail::{attribute_lines, record_header_lines};

    let header_bytes: Vec<u8> = (0u8..=255).collect();
    assert_total("decode_data_runs header byte", &header_bytes, |b| {
        decode_data_runs(&[b, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).len()
    });
    let numbers = [
        "",
        " ",
        "-",
        "+",
        "2147483648",
        "-2147483649",
        "FFFFFFFFF",
        "00000000000000000000FFFFFFFF",
        "\u{0}",
        "\u{FEFF}1",
        "1 2",
    ];
    for hex in [false, true] {
        assert_total("parse_dotnet_int", &numbers, |text| {
            triage_mft::dump::parse_dotnet_int(text, hex)
        });
    }

    assert_total2(
        "record_header_lines fixups",
        EXTREME_I16,
        EXTREME_I16,
        |offset, count| {
            let mut original = record_with(&resident(0x80, b"x"));
            put(&mut original, 0x04, &offset.to_le_bytes());
            put(&mut original, 0x06, &count.to_le_bytes());
            let mut raw = original.clone();
            let record = parse_file_record(&mut raw, 0);
            record_header_lines(&original, &record)
        },
    );

    // The attribute's own size and content length (upstream's `int`s).
    let rec_with = |attr_type: u32, size: i32, content_len: i32| {
        let mut raw = record_with(&resident(attr_type, &[0xFF; 0x60]));
        put(&mut raw, ATTR + 4, &size.to_le_bytes());
        put(&mut raw, ATTR + 0x10, &content_len.to_le_bytes());
        raw
    };
    for &attr_type in DETAIL_TYPES {
        let attr = || detail_attribute(attr_type);
        assert_total2(
            "attribute_lines sizes",
            EXTREME_I32,
            EXTREME_I32,
            |size, content_len| attribute_lines(&rec_with(attr_type, size, content_len), &attr()),
        );
        // Every 16-bit field the classes read (content and name offsets, the
        // run list offset, index entry sizes, reparse name offsets), at each
        // even offset of the attribute, set to each extreme.
        let at: Vec<usize> = (0..0x80).step_by(2).collect();
        for content in [vec![0u8; 0x60], vec![0xFF; 0x60]] {
            let base = record_with(&resident(attr_type, &content));
            assert_total2(
                "attribute_lines i16 fields",
                &at,
                EXTREME_I16,
                |at, value| {
                    let mut raw = base.clone();
                    put(&mut raw, ATTR + at, &value.to_le_bytes());
                    attribute_lines(&raw, &attr())
                },
            );
        }
        // Non-resident: the run list from any offset.
        let mut non_resident = vec![0xFFu8; 0x60];
        put(&mut non_resident, 0, &attr_type.to_le_bytes());
        put(&mut non_resident, 4, &0x60u32.to_le_bytes());
        non_resident[0x08] = 1;
        non_resident[0x09] = 0;
        let base = record_with(&non_resident);
        assert_total("attribute_lines run offset", EXTREME_U16, |offset| {
            let mut raw = base.clone();
            put(&mut raw, ATTR + 0x20, &offset.to_le_bytes());
            attribute_lines(&raw, &attr())
        });
    }
    // Where the attribute claims to be in its buffer.
    let raw = record_with(&resident(0x80, b"x"));
    assert_total2(
        "attribute_lines position",
        EXTREME_U32,
        EXTREME_U32,
        |offset, size| {
            let mut attribute = detail_attribute(0x80);
            attribute.raw_offset = offset;
            attribute.raw_size = size;
            attribute_lines(&raw, &attribute)
        },
    );
}

/// One `$EA` entry for the sweeps: its size field (`value_len`, which the
/// chunking trusts), name length and value length (`name_len`), then the
/// name and 0x40 bytes of `fill`.
fn ea_with(name: &str, name_len: u16, value_len: u32, fill: u8) -> Vec<u8> {
    let mut e = vec![fill; 8 + name.len() + 1 + 0x40];
    put(&mut e, 0, &value_len.to_le_bytes());
    e[4] = 0;
    e[5] = name_len as u8;
    put(&mut e, 6, &name_len.to_le_bytes());
    put(&mut e, 8, name.as_bytes());
    e[8 + name.len()] = 0;
    e
}

/// The `$EA` sub-item names `ea_lines` decodes, and one it does not.
const EA_NAMES: &[&str] = &[
    "$LXUID",
    ".LONGNAME",
    "LXATTRB",
    "LXXATTR",
    "$KERNEL.PURGE.ESBCACHE",
    "$CI.CATALOGHINT",
    "$KERNEL.PURGE.APPFIXCACHE",
    ".CLASSINFO",
    "OTHER",
];

/// The `--de` extended attribute and security descriptor renderers and the
/// `--ds` text, over extreme entry fields and descriptor offsets.
#[test]
fn security_and_ea_detail_are_total() {
    use triage_mft::detail::ea_lines;
    use triage_mft::sds::SdsEntry;
    use triage_mft::security::{de_acl_lines, ds_lines, SecurityDescriptor};

    for name in EA_NAMES {
        for fill in [0x00, 0xFF, 0x7F] {
            assert_total2(
                "ea entry",
                EXTREME_U16,
                EXTREME_U32,
                |name_len, value_len| ea_lines(&ea_with(name, name_len, value_len, fill)).len(),
            );
            // Every 16- and 64-bit field of the value (sizes, offsets, times).
            let base = ea_with(
                name,
                name.len() as u16,
                (8 + name.len() + 1 + 0x40) as u32,
                fill,
            );
            let value_at = 8 + name.len() + 1;
            let at: Vec<usize> = (value_at..base.len() - 8).collect();
            assert_total2("ea value i16", &at, EXTREME_I16, |at, v| {
                let mut e = base.clone();
                put(&mut e, at, &v.to_le_bytes());
                ea_lines(&e).len()
            });
            assert_total2("ea value i64", &at, EXTREME_I64, |at, v| {
                let mut e = base.clone();
                put(&mut e, at, &v.to_le_bytes());
                ea_lines(&e).len()
            });
        }
    }

    // A descriptor whose owner, group, SACL and DACL offsets point anywhere,
    // with both ACLs flagged present.
    let mut d = vec![0xFFu8; 0x60];
    d[0] = 1;
    put(&mut d, 2, &0x8014u16.to_le_bytes());
    for field in [4usize, 8, 0x0C, 0x10] {
        assert_total2(
            "descriptor offsets",
            &[field],
            EXTREME_U32,
            |field, offset| {
                let mut raw = d.clone();
                put(&mut raw, field, &offset.to_le_bytes());
                let sd = SecurityDescriptor::parse(&raw).unwrap();
                let entry = SdsEntry {
                    hash: 0,
                    id: 1,
                    offset: 0,
                    size: 0,
                    file_offset: 0,
                    from_mirror: false,
                    descriptor: sd.clone(),
                };
                let acl_lines: usize = sd
                    .dacl()
                    .into_iter()
                    .chain(sd.sacl())
                    .map(|acl| de_acl_lines(&acl).len())
                    .sum();
                ds_lines(&entry, "s").len() + acl_lines
            },
        );
    }
    // ACL sizes and ACE counts at their extremes.
    assert_total2("acl fields", EXTREME_U16, EXTREME_U16, |size, count| {
        let mut raw = d.clone();
        put(&mut raw, 0x10, &0x14u32.to_le_bytes());
        put(&mut raw, 0x16, &size.to_le_bytes());
        put(&mut raw, 0x18, &count.to_le_bytes());
        let sd = SecurityDescriptor::parse(&raw).unwrap();
        sd.dacl().map(|acl| de_acl_lines(&acl).len())
    });
}
