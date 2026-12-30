//! The hive-engine decoders swept over the extremes of their input type.
//!
//! Sequence numbers and timestamps come straight out of a base block a
//! subject can write, so `u32::MAX` is as likely as any other value.

mod support;

use support::{new_format_log, set_entry_u32, Entry};
use triage_registry::deleted::{
    carve, catalogue, vk_data_block, NkRecord, Record, RecoveredKey, RecoveredValue, Recovery,
    VkRecord,
};
use triage_registry::hive::{
    base_block_last_written, base_block_sequence, last_reorganized, log_predates_hive,
};
use triage_registry::image::{hbin_cells, value_data_slack};
use triage_registry::replay::{
    checksum, is_dirty, marvin32, replay, DirtyRule, LogFile, MARVIN_SEED,
};
use triage_registry::value::{
    content_from_raw, data_type_from_raw, raw_bytes, render_value_data, value_bytes, value_content,
    value_type_label,
};
use triage_registry::Hive;
use triage_testkit::boundary::{
    assert_total, assert_total2, EXTREME_I32, EXTREME_I64, EXTREME_U32, EXTREME_U64,
};
use triage_testkit::regf::{DeletedKey, Parent, RegfBuilder, Vk, VkData, VkName, ROOT_OFFSET};

fn block(seq: u32, reorg: u64) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[..4].copy_from_slice(b"regf");
    b[4..8].copy_from_slice(&seq.to_le_bytes());
    b[8..12].copy_from_slice(&seq.to_le_bytes());
    b[0xa4..0xa8].copy_from_slice(b"rmtm");
    b[0xa8..0xb0].copy_from_slice(&reorg.to_le_bytes());
    b
}

#[test]
fn every_hive_decoder_is_total() {
    assert_total2(
        "hive::log_predates_hive",
        EXTREME_U32,
        EXTREME_U64,
        |seq, reorg| log_predates_hive(&block(seq, reorg), &block(seq, !reorg)),
    );
    assert_total("hive::last_reorganized", EXTREME_U64, |reorg| {
        last_reorganized(&block(0, reorg))
    });
    let lengths: &[usize] = &[0, 1, 7, 8, 10, 11, 12, 0xa8, 0xaf, 0xb0, 512];
    assert_total("hive::base_block_sequence", lengths, |n| {
        base_block_sequence(&vec![0xffu8; n])
    });
    assert_total("hive::last_reorganized(short)", lengths, |n| {
        let mut b = block(1, 1);
        b.truncate(n);
        last_reorganized(&b)
    });
    assert_total("hive::base_block_last_written", EXTREME_I64, |t| {
        let mut b = block(0, 0);
        b[0x0c..0x14].copy_from_slice(&t.to_le_bytes());
        base_block_last_written(&b)
    });
    assert_total("hive::base_block_last_written(short)", lengths, |n| {
        base_block_last_written(&vec![0xffu8; n])
    });
    assert_total("replay::marvin32", lengths, |n| {
        marvin32(MARVIN_SEED, &vec![0xff; n])
    });
    assert_total("replay::checksum", lengths, |n| checksum(&vec![0xff; n]));
}

/// The first log entry, right after the log's 512-byte base block.
const FIRST_ENTRY: usize = 512;

/// A dirty primary (sequence numbers 10/9) of one hive bin.
fn dirty_primary() -> Vec<u8> {
    RegfBuilder::new().sequence(10, 9).build()
}

/// A log whose base block says `log_seq` and whose one entry says
/// `entry_seq`, rewriting the primary's only hive bin.
fn one_entry_log(primary: &[u8], log_seq: u32, entry_seq: u32) -> Vec<u8> {
    let entry = Entry {
        seq: entry_seq,
        hive_bins_data_size: 4096,
        pages: vec![(0, primary[4096..8192].to_vec())],
        bad_hash: false,
    };
    new_format_log(primary, log_seq, &[entry])
}

fn replay_one(primary: &[u8], log: &[u8]) -> usize {
    let r = replay(
        primary,
        &[LogFile {
            name: "x.LOG1",
            bytes: log,
        }],
    );
    r.image.len()
}

/// Sequence numbers, sizes, counts and offsets in a log are whatever its
/// writer left, so `replay` is swept over each field's extremes, with the
/// entry's hashes recomputed (so the field reaches the checks after them)
/// and left stale.
#[test]
fn replay_is_total() {
    let primary = dirty_primary();
    assert_total2(
        "replay::replay",
        EXTREME_U32,
        EXTREME_U32,
        |log_seq, entry_seq| replay_one(&primary, &one_entry_log(&primary, log_seq, entry_seq)),
    );

    let fields = [
        ("size", 4),
        ("hive_bins_data_size", 16),
        ("count", 20),
        ("page offset", 40),
        ("page size", 44),
    ];
    for (field, at) in fields {
        for rehash in [true, false] {
            let name = format!("replay::replay({field}, rehash={rehash})");
            assert_total(&name, EXTREME_U32, |v| {
                let mut log = one_entry_log(&primary, 10, 10);
                set_entry_u32(&mut log, FIRST_ENTRY, at, v, rehash);
                replay_one(&primary, &log)
            });
        }
    }

    let log = one_entry_log(&primary, 10, 10);
    let cuts: &[usize] = &[0, 1, 511, 512, 551, 552, 4096];
    assert_total("replay::replay(truncated)", cuts, |n| {
        replay_one(&primary[..n.min(primary.len())], &log)
    });
    assert_total("replay::replay(truncated log)", cuts, |n| {
        replay_one(&primary, &log[..n.min(log.len())])
    });

    let lengths: &[usize] = &[0, 1, 7, 8, 11, 12, 507, 508, 511, 512];
    for rule in [DirtyRule::SequenceOrChecksum, DirtyRule::SequenceOnly] {
        assert_total("replay::is_dirty", lengths, |n| {
            is_dirty(&primary[..n], rule, true)
        });
    }
}

/// A vk's data size and type are whatever its writer left, so the value
/// decoders are swept over every data size against the types they branch on.
#[test]
fn value_decoders_are_total() {
    let types: &[u32] = &[0, 1, 3, 4, 5, 7, 11, 0x1F4, 0xFFFF_0005];
    assert_total2(
        "value::value_content",
        EXTREME_U32,
        types,
        |data_size, ty| {
            let vk = Vk {
                name: VkName::Latin1(b"v".to_vec()),
                data_type: ty,
                data: VkData::Raw {
                    data_size,
                    data_offset: 0x20,
                },
                cell_slack: Vec::new(),
            };
            let bytes = RegfBuilder::new().value(vk).build();
            let (_dir, mut hive) = support::open_in_tempdir(&bytes, &[]);
            let root = hive.root().expect("root key");
            let v = root.value_iter().next().expect("one value");
            (value_content(&v), value_bytes(&v), raw_bytes(&v))
        },
    );
}

/// A data size and offset, and an hbin's size, are whatever the hive's
/// writer left, so the image readers are swept over their extremes, over a
/// builder image holding a data cell and a big-data value.
#[test]
fn image_readers_are_total() {
    let cell = Vk {
        name: VkName::Latin1(b"c".to_vec()),
        data_type: 3,
        data: VkData::Cell {
            data: vec![1, 2, 3, 4],
            slack: vec![0xD7; 12],
        },
        cell_slack: Vec::new(),
    };
    let big = Vk {
        name: VkName::Latin1(b"b".to_vec()),
        data_type: 3,
        data: VkData::Big {
            data: vec![0xAB; 20_000],
            last_segment_slack: vec![0xB1; 16],
        },
        cell_slack: Vec::new(),
    };
    let image = RegfBuilder::new()
        .value(cell)
        .value(big)
        .free_cell(&[0x46; 24])
        .build();
    for minor in [0, 3, 5, u32::MAX] {
        assert_total2(
            "image::value_data_slack",
            EXTREME_U32,
            EXTREME_U32,
            |size, off| value_data_slack(&image, minor, size, off),
        );
    }
    // The db cell's segment count, over a u16's extremes: never more than
    // one 16344-byte window of slack.
    let (_dir, mut hive) = support::open_in_tempdir(&image, &[]);
    let root = hive.root().expect("root key");
    let b = root.get_value("b").expect("value b");
    let (size, off) = (b.detail.data_size_raw(), b.detail.data_offset_relative());
    let db = 4096 + off as usize;
    let counts: &[u16] = &[0, 1, 2, 3, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];
    assert_total("image::value_data_slack(db count)", counts, |count| {
        let mut img = image.clone();
        img[db + 6..db + 8].copy_from_slice(&count.to_le_bytes());
        let slack = value_data_slack(&img, 5, size, off);
        assert!(slack.len() <= 16344, "{count}: {}", slack.len());
        slack
    });
    let cuts: &[usize] = &[0, 1, 4095, 4096, 4127, 4128, 8192];
    assert_total("image::hbin_cells", cuts, |n| {
        hbin_cells(&image[..n.min(image.len())]).count()
    });
    assert_total("image::hbin_cells(hbin size)", EXTREME_U32, |size| {
        let mut img = image.clone();
        img[4096 + 8..4096 + 12].copy_from_slice(&size.to_le_bytes());
        hbin_cells(&img).count()
    });
    assert_total("image::hbin_cells(first cell size)", EXTREME_U32, |size| {
        let mut img = image.clone();
        img[4096 + 0x20..4096 + 0x24].copy_from_slice(&size.to_le_bytes());
        hbin_cells(&img).map(|c| c.bytes.len()).sum::<usize>()
    });
}

/// `ValueType` from a vk type field a subject can write: every u32 gives a
/// label, for a type notatin names and for one it does not.
#[test]
fn value_type_label_is_total() {
    use notatin::cell_key_value::CellKeyValueDataTypes as T;
    for dt in [T::REG_UNKNOWN, T::REG_DWORD] {
        assert_total("value::value_type_label", EXTREME_U32, |raw| {
            value_type_label(dt, raw)
        });
    }
}

/// The bytes of the cell that holds hive offset `offset` in `image`, and
/// that cell's offset.
fn holder(image: &[u8], offset: u32) -> (u32, &[u8]) {
    let cell = hbin_cells(image)
        .find(|c| c.offset <= offset && offset < c.offset + c.bytes.len() as u32)
        .expect("a cell holds the offset");
    (cell.offset, cell.bytes)
}

/// The free key node `catalogue` carves out of `image`.
fn carved_nk(image: &[u8]) -> u32 {
    catalogue(image, hbin_cells(image))
        .records()
        .find_map(|r| match r {
            Record::Nk(nk) if nk.free() => Some(nk.offset),
            _ => None,
        })
        .expect("a carved key node")
}

/// Slack carving and the record readers of `triage_registry::deleted`, over
/// a candidate's size and name length, a cell cut short, and a vk's data
/// fields: a subject writes all of them.
#[test]
fn deleted_record_decoders_are_total() {
    let remnant = DeletedKey::new(b"Gone", Parent::Root, 0x01DC_0000_0000_0000);
    let in_cell = RegfBuilder::new()
        .remnant_in_data_cell(remnant.clone())
        .build();
    let (cell_offset, cell) = holder(&in_cell, carved_nk(&in_cell));
    let lengths: &[usize] = &[0, 1, 5, 6, 0x30, 0x31, 0x50, 0x51, 4096];
    assert_total("deleted::carve(len)", lengths, |n| {
        carve(&in_cell, &cell[..n.min(cell.len())], 0x20).len()
    });
    assert_total("deleted::carve(len, own offset)", lengths, |n| {
        carve(&in_cell, &cell[..n.min(cell.len())], cell_offset).len()
    });

    let past_cell = RegfBuilder::new().remnant_past_cell(remnant).build();
    let name_lens: &[u16] = &[0, 1, 0x7FFF, 0xFFFF];
    for image in [&in_cell, &past_cell] {
        let nk = carved_nk(image);
        let at = 4096 + nk as usize;
        assert_total2(
            "deleted::carve(declared,name_len)",
            EXTREME_I32,
            name_lens,
            |declared, name_len| {
                let mut img = image.clone();
                img[at..at + 4].copy_from_slice(&declared.to_le_bytes());
                img[at + 0x4C..at + 0x4E].copy_from_slice(&name_len.to_le_bytes());
                let (offset, cell) = holder(&img, nk);
                let carved = carve(&img, cell, offset);
                let names: Vec<String> = carved
                    .iter()
                    .map(|r| match r {
                        Record::Nk(n) => n.name(),
                        Record::Vk(v) => v.name(),
                    })
                    .collect();
                (
                    carved.len(),
                    names,
                    catalogue(&img, hbin_cells(&img)).records().count(),
                )
            },
        );
    }

    let big = Vk {
        name: VkName::Latin1(b"b".to_vec()),
        data_type: 3,
        data: VkData::Big {
            data: vec![0xAB; 20_000],
            last_segment_slack: vec![0xB1; 16],
        },
        cell_slack: Vec::new(),
    };
    let image = RegfBuilder::new().value(big).free_cell(&[0x46; 24]).build();
    let vk_with = |free: bool, size: u32, off: u32| {
        let mut b = vec![0u8; 0x18];
        b[..4].copy_from_slice(&(if free { 0x18i32 } else { -0x18 }).to_le_bytes());
        b[4..6].copy_from_slice(b"vk");
        b[8..12].copy_from_slice(&size.to_le_bytes());
        b[12..16].copy_from_slice(&off.to_le_bytes());
        b
    };
    for free in [false, true] {
        for minor in [3, 5] {
            assert_total2(
                "deleted::vk_data_block",
                EXTREME_U32,
                EXTREME_U32,
                |size, off| {
                    let bytes = vk_with(free, size, off);
                    vk_data_block(
                        &image,
                        minor,
                        &VkRecord {
                            offset: 0x20,
                            bytes: &bytes,
                        },
                    )
                },
            );
        }
    }
    // The real big value's db, over a u16's extremes of segment count.
    let (_dir, mut hive) = support::open_in_tempdir(&image, &[]);
    let root = hive.root().expect("root key");
    let b = root.get_value("b").expect("value b");
    let (size, off) = (b.detail.data_size_raw(), b.detail.data_offset_relative());
    let db = 4096 + off as usize;
    let counts: &[u16] = &[0, 1, 2, 3, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];
    for free in [false, true] {
        assert_total("deleted::vk_data_block(db count)", counts, |count| {
            let mut img = image.clone();
            img[db + 6..db + 8].copy_from_slice(&count.to_le_bytes());
            let bytes = vk_with(free, size, off);
            let block = vk_data_block(
                &img,
                5,
                &VkRecord {
                    offset: 0x20,
                    bytes: &bytes,
                },
            );
            assert!(
                block.bytes.len() <= img.len(),
                "{count}: {}",
                block.bytes.len()
            );
            block
        });
    }

    // A db whose list names one segment 65535 times: the block is cut at
    // the image's size, whatever the count.
    let mut repeated = vec![0u8; 4096 + 0x5_0000];
    let put = |img: &mut Vec<u8>, at: usize, bytes: &[u8]| {
        img[4096 + at..4096 + at + bytes.len()].copy_from_slice(bytes);
    };
    put(&mut repeated, 0x20, &(-16i32).to_le_bytes());
    put(&mut repeated, 0x24, b"db");
    put(&mut repeated, 0x28, &0x8000u32.to_le_bytes());
    put(&mut repeated, 0x40, &(-0x4000i32).to_le_bytes());
    put(
        &mut repeated,
        0x8000,
        &(-(4 + 4 * 0xFFFF_i32)).to_le_bytes(),
    );
    for i in 1..=0xFFFF_usize {
        put(&mut repeated, 0x8000 + 4 * i, &0x40u32.to_le_bytes());
    }
    for free in [false, true] {
        assert_total(
            "deleted::vk_data_block(repeated segment)",
            counts,
            |count| {
                let mut img = repeated.clone();
                put(&mut img, 0x26, &count.to_le_bytes());
                let bytes = vk_with(free, 0x7FFF_0000, 0x20);
                let block = vk_data_block(
                    &img,
                    5,
                    &VkRecord {
                        offset: 0x20,
                        bytes: &bytes,
                    },
                );
                assert!(
                    block.bytes.len() <= img.len(),
                    "{count}: {}",
                    block.bytes.len()
                );
                block.bytes.len()
            },
        );
    }

    let name_lens: &[u16] = &[0, 1, 0x4F, 0x50, 0xFFFF];
    for (size, flags) in [(0x58i32, 0x20u16), (0x58, 0), (-0x58, 0x20), (-0x58, 0)] {
        assert_total("deleted::NkRecord::name", name_lens, |name_len| {
            let mut b = vec![0u8; 0x58];
            b[..4].copy_from_slice(&size.to_le_bytes());
            b[4..6].copy_from_slice(b"nk");
            b[6..8].copy_from_slice(&flags.to_le_bytes());
            b[0x4C..0x4E].copy_from_slice(&name_len.to_le_bytes());
            let nk = NkRecord {
                offset: 0x20,
                bytes: &b,
            };
            let short = NkRecord {
                offset: 0x20,
                bytes: &b[..0x20],
            };
            (nk.name(), short.name(), short.value_list(), short.size())
        });
    }
    for (size, flags) in [
        (0x20i32, 1u16),
        (0x20, 0),
        (-0x20, 1),
        (-0x20, 0),
        (0x20, 2),
    ] {
        assert_total("deleted::VkRecord::name", name_lens, |name_len| {
            let mut b = vec![0u8; 0x20];
            b[..4].copy_from_slice(&size.to_le_bytes());
            b[4..6].copy_from_slice(b"vk");
            b[6..8].copy_from_slice(&name_len.to_le_bytes());
            b[0x14..0x16].copy_from_slice(&flags.to_le_bytes());
            b[0x18..0x1A].copy_from_slice(&[b'a', 0]);
            let vk = VkRecord {
                offset: 0x20,
                bytes: &b,
            };
            let short = VkRecord {
                offset: 0x20,
                bytes: &b[..0x10],
            };
            (vk.name(), short.name(), short.data_type_raw())
        });
    }
}

/// `hive` opened from a tempdir (`None` when notatin refuses it) and
/// recovered, with every recovered key and value rendered.
fn recover_and_render(hive: &[u8]) -> usize {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("NAME");
    std::fs::write(&path, hive).expect("write hive");
    let Ok(mut opened) = Hive::open(&path, &[], false) else {
        return 0;
    };
    let r = Recovery::build(&mut opened);
    let mut rendered = 0usize;
    let render = |v: &RecoveredValue| {
        v.value_type().len()
            + format!("{:?}", v.content()).len()
            + v.raw().len()
            + v.block().bytes.len()
    };
    rendered += r
        .extra_values(ROOT_OFFSET)
        .iter()
        .map(render)
        .sum::<usize>();
    let mut stack: Vec<&RecoveredKey> = r.deleted_sub_keys(ROOT_OFFSET).iter().collect();
    while let Some(key) = stack.pop() {
        rendered += key.values.iter().map(render).sum::<usize>();
        let _ = key.last_write();
        stack.extend(&key.sub_keys);
    }
    for p in r.paths() {
        assert!(r.by_path(p).is_some(), "{p}");
    }
    rendered + r.paths().count()
}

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

/// The synthetic hives of `tests/deleted.rs`' recovery tests.
fn recovery_images() -> Vec<Vec<u8>> {
    const RECENT: i64 = 0x01DC_0000_0000_0000;
    let named = |n: &str, p: Parent| DeletedKey::new(n.as_bytes(), p, RECENT);
    let live = in_cell("v", 4, &1u32.to_le_bytes());
    let mut with_values = named("Gone", Parent::Root);
    with_values.values = vec![
        in_cell("a", 4, &7u32.to_le_bytes()),
        in_cell("s", 1, b"x\0\0\0"),
    ];
    let mut cut = named("Cut", Parent::Root);
    cut.value_count = Some(4);
    cut.raw_value_list = Some((15, vec![0; 12]));
    let short = Vk {
        name: VkName::Latin1(b"Short".to_vec()),
        data_type: 3,
        data: VkData::Short {
            declared_len: 24,
            data: vec![0xAA; 8],
        },
        cell_slack: Vec::new(),
    };
    let big = Vk {
        name: VkName::Latin1(b"Big".to_vec()),
        data_type: 3,
        data: VkData::Big {
            data: vec![0x5A; 20_000],
            last_segment_slack: Vec::new(),
        },
        cell_slack: Vec::new(),
    };
    vec![
        RegfBuilder::new()
            .value(live.clone())
            .free_value(in_cell("Gone", 1, b"x\0\0\0"))
            .free_value(in_cell("Be", 5, &[0, 0, 0, 7]))
            .free_value(in_cell("Count", 14, &[1, 2]))
            .free_value(short)
            .free_value(big)
            .build(),
        RegfBuilder::new()
            .deleted_key(with_values)
            .deleted_key(named("Child", Parent::Deleted(0)))
            .deleted_key(named("A", Parent::Deleted(3)))
            .deleted_key(named("B", Parent::Deleted(2)))
            .deleted_key(named("S", Parent::SelfRef))
            .deleted_key(cut)
            .build(),
    ]
}

#[test]
fn recovery_decoders_are_total() {
    let types: &[u32] = &[0, 1, 2, 3, 4, 5, 7, 11, 16, 0xFFF];
    assert_total2("value::content_from_raw", types, EXTREME_U32, |t, size| {
        content_from_raw(t, size, &[0xAB; 9])
    });
    assert_total("value::data_type_from_raw", EXTREME_U32, data_type_from_raw);
    // The string types over data that breaks Registry's `ValueData` rule
    // (final review I4): empty, odd lengths, NULs at either end, double NULs,
    // lone and reversed surrogates.
    let strings: &[&[u8]] = &[
        &[],
        &[0],
        &[0, 0],
        &[0, 0, 0],
        &[0, 0, 0, 0],
        &[0xFF],
        &[0x00, 0xD8],
        &[0x00, 0xDC, 0x00, 0xD8],
        &[0x00, 0xD8, 0x00, 0x00, 0x00, 0x00, 0x41],
        &[0x41, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00],
        &[0x20, 0x00, 0x00, 0x00, 0x20, 0x00],
    ];
    let string_types: &[u32] = &[1, 2, 6, 7];
    assert_total2(
        "value::content_from_raw(strings)",
        string_types,
        strings,
        |t, bytes| render_value_data(&content_from_raw(t, bytes.len() as u32, bytes)),
    );

    for image in recovery_images() {
        let cuts = [4096, 4127, 4128, image.len() - 1, image.len()];
        assert_total("deleted::Recovery::build", &cuts, |n| {
            recover_and_render(&image[..n.min(image.len())])
        });
    }

    // A free value's type and data-size fields, verbatim, its data offset
    // at the root key's cell: `RecoveredValue::content` over every reading.
    let types: &[u32] = &[0, 1, 3, 4, 5, 6, 7, 11, 14, 16, 257, 293, 0xFFF];
    assert_total2(
        "deleted::RecoveredValue::content",
        types,
        EXTREME_U32,
        |t, size| {
            let image = RegfBuilder::new()
                .value(in_cell("v", 4, &1u32.to_le_bytes()))
                .free_value(Vk {
                    name: VkName::Latin1(b"x".to_vec()),
                    data_type: t,
                    data: VkData::Raw {
                        data_size: size,
                        data_offset: 0x20,
                    },
                    cell_slack: Vec::new(),
                })
                .build();
            recover_and_render(&image)
        },
    );
}
