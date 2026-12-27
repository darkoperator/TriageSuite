//! Every re-triage decode entry point swept over hostile input.
//!
//! Registry values are subject-controlled: a string a plugin hands to a .NET
//! parse helper, or the raw bytes it decodes as UTF-16LE, can hold anything.

use re_triage::plugins::app_compat_flags::executables_from_value;
use re_triage::plugins::bluetooth_bth_port::last_seen;
use re_triage::plugins::device_props::{prop_time, DeviceProps};
use re_triage::plugins::dotnet::{
    bitconverter_i32, parse_i32, parse_i64, unicode_get_string, utf16le_lossy,
};
use re_triage::plugins::lznt1::decompress;
use re_triage::plugins::mounted_devices::device_data;
use re_triage::plugins::recent_apps::filetime_text;
use re_triage::plugins::sam_builtin::parse_builtin_c;
use re_triage::plugins::seven_zip::history_entries;
use re_triage::plugins::swd::{swd_row, SwdInstance};
use re_triage::plugins::usbstor::{usbstor_rows, UsbStorSerial, UsbStorVendor};
use re_triage::plugins::user_accounts::{
    account_flag_bools, account_flags_text, computer_sid, parse_f, parse_hex_i32,
    parse_member_group, parse_v, sid_string,
};
use re_triage::plugins::windows_portable_devices::parse_wpd_key_name;
use triage_testkit::boundary::{
    assert_total, assert_total2, EXTREME_I32, EXTREME_I64, EXTREME_U64,
};
use triage_testkit::cit::{cit_frame, BASIC_STREAM_HEX, BASIC_TEXT_LEN};
use triage_testkit::hex::hex_to_bytes;

#[test]
fn dotnet_parse_is_total() {
    let mut texts: Vec<String> = EXTREME_I64.iter().map(|n| n.to_string()).collect();
    texts.extend(EXTREME_I64.iter().map(|n| format!("{n}9")));
    let inputs: Vec<&str> = texts.iter().map(String::as_str).collect();
    assert_total("plugins::dotnet::parse_i32", &inputs, parse_i32);
    assert_total("plugins::dotnet::parse_i64", &inputs, parse_i64);
}

/// RecentApps' `long.Parse` + `FromFileTime`: every i64, negative and past
/// `DateTime.MaxValue` included, gives a time or `None`.
#[test]
fn recent_apps_filetime_text_is_total() {
    assert_total("plugins::recent_apps::filetime_text", EXTREME_I64, |n| {
        filetime_text(&n.to_string())
    });
}

/// Bluetooth's `BitConverter.ToUInt64` + `(long)` cast + `FromFileTime`:
/// every u64 (above `i64::MAX` the cast goes negative) and every short read
/// gives a time, `None` or `Err`.
#[test]
fn bluetooth_last_seen_is_total() {
    let mut raws: Vec<Vec<u8>> = EXTREME_U64
        .iter()
        .map(|n| n.to_le_bytes().to_vec())
        .collect();
    raws.extend((0..=8).map(|n| vec![0xFF; n]));
    let inputs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
    assert_total("plugins::bluetooth_bth_port::last_seen", &inputs, last_seen);
}

/// The device-property store's `GetUTC` (`BitConverter.ToInt64` +
/// `FromFileTime`): every i64, negative and past `DateTime.MaxValue`
/// included, and every short or long read gives a time, `None` or `Err`.
#[test]
fn device_props_prop_time_is_total() {
    let mut raws: Vec<Vec<u8>> = EXTREME_I64
        .iter()
        .map(|n| n.to_le_bytes().to_vec())
        .collect();
    raws.extend((0..=9).map(|n| vec![0xFF; n]));
    let inputs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
    assert_total("plugins::device_props::prop_time", &inputs, |r| {
        prop_time(Some(r))
    });
}

/// 7-Zip's `Encoding.Unicode.GetString` + split on NUL: every truncation of a
/// list holding unpaired surrogates, a blank entry, NUL runs and an odd
/// trailing byte gives a (possibly empty) list.
#[test]
fn seven_zip_history_entries_is_total() {
    let raw: &[u8] = b"\x00\xD8A\x00\x00\x00 \x00\x00\x00\x00\x00\x00\xDCB";
    let cuts: Vec<&[u8]> = (0..=raw.len()).map(|n| &raw[..n]).collect();
    assert_total(
        "plugins::seven_zip::history_entries",
        &cuts,
        history_entries,
    );
}

/// MountedDevices' `DeviceData`: any value bytes, short or long, in each
/// decoding branch (cp1252, the `DMIO:ID` prefix with too few or enough
/// bytes, UTF-16LE after a `\`) and a single byte, give a string or `None`.
#[test]
fn mounted_devices_device_data_is_total() {
    let inputs: Vec<Vec<u8>> = EXTREME_U64
        .iter()
        .flat_map(|v| {
            let le = v.to_le_bytes();
            let mut dmio = b"DMIO:ID".to_vec();
            dmio.extend(le);
            let mut backslash = vec![0x5c];
            backslash.extend(le);
            [le.to_vec(), dmio, backslash, le[..1].to_vec()]
        })
        .chain([Vec::new()])
        .collect();
    let slices: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    assert_total(
        "plugins::mounted_devices::device_data",
        &slices,
        device_data,
    );
}

#[test]
fn utf16le_lossy_is_total() {
    // Unpaired surrogates: a high one before 'A', a low one before 'B'.
    let raw: &[u8] = b"\x00\xD8A\x00\x00\xDCB";
    let cuts: Vec<&[u8]> = (0..=7).map(|n| &raw[..n]).collect();
    assert_total("plugins::dotnet::utf16le_lossy", &cuts, utf16le_lossy);
}

/// Decompress all of `data` into a 5000-byte buffer (the largest vector's
/// output), as the unit tests do.
fn lznt1_all(data: &[u8]) -> usize {
    let mut out = vec![0u8; 5000];
    decompress(
        data,
        0,
        i32::try_from(data.len()).unwrap_or(i32::MAX),
        &mut out,
    )
}

/// LZNT1 over a stream the subject controls: cut short anywhere, a hostile
/// chunk header or token, any `(offset, count)` (the plugin passes the
/// value's own `compSize` as `count`), and no room to write.
#[test]
fn lznt1_decompress_is_total() {
    const BACKREF: &str = "05b0086162630c20";
    let vectors: Vec<Vec<u8>> = [
        BACKREF,
        "08b0006162636465666768",
        "03b00261fc0f03b002618403",
        "03307778797a",
        "02b0010000",
    ]
    .iter()
    .map(|h| hex_to_bytes(h))
    .collect();

    let cuts: Vec<&[u8]> = vectors
        .iter()
        .flat_map(|v| (0..=v.len()).map(move |n| &v[..n]))
        .collect();
    assert_total("plugins::lznt1::decompress (truncations)", &cuts, lznt1_all);

    let headers = [0u16, 1, 0x0FFF, 0x3000, 0x7FFF, 0x8000, 0xB000, 0xFFFF];
    assert_total("plugins::lznt1::decompress (headers)", &headers, |h| {
        let mut data = hex_to_bytes(BACKREF);
        data[..2].copy_from_slice(&h.to_le_bytes());
        lznt1_all(&data)
    });

    // The first token sits at bytes 6..8 (header, flags, three literals).
    let tokens: Vec<u16> = (0..=u16::MAX).collect();
    assert_total("plugins::lznt1::decompress (tokens)", &tokens, |t| {
        let mut data = hex_to_bytes(BACKREF);
        data[6..8].copy_from_slice(&t.to_le_bytes());
        lznt1_all(&data)
    });

    let framed = hex_to_bytes("000000000000000005b0086162630c20");
    assert_total2(
        "plugins::lznt1::decompress (offset, count)",
        EXTREME_I32,
        EXTREME_I32,
        |offset, count| {
            let mut out = vec![0u8; 18];
            decompress(&framed, offset, count, &mut out)
        },
    );

    assert_total("plugins::lznt1::decompress (empty output)", &cuts, |d| {
        decompress(d, 0, i32::try_from(d.len()).unwrap_or(i32::MAX), &mut [])
    });
}

/// A CIT\System value is `<compSize:i32><decompSize:i32><LZNT1>`, all of it
/// subject-controlled: any pair of sizes in front of the `basic` stream, and
/// the `basic` value cut short anywhere. The guard caps `decompSize` at
/// `0x1000000`, so an input allocates at most 16 MiB; the cap and one past
/// it join the sweep's sizes.
#[test]
fn cit_value_is_total() {
    let stream = hex_to_bytes(BASIC_STREAM_HEX);
    let framed = |comp: i32, decomp: i32| cit_frame(comp, decomp, &stream);

    let mut decomp_sizes = EXTREME_I32.to_vec();
    decomp_sizes.extend([0x100_0000, 0x100_0001]);
    assert_total2(
        "plugins::app_compat_flags::executables_from_value (sizes)",
        EXTREME_I32,
        &decomp_sizes,
        |comp, decomp| executables_from_value(&framed(comp, decomp)),
    );

    let basic = framed(i32::try_from(stream.len()).unwrap(), BASIC_TEXT_LEN);
    let cuts: Vec<&[u8]> = (0..=basic.len()).map(|n| &basic[..n]).collect();
    assert_total(
        "plugins::app_compat_flags::executables_from_value (truncations)",
        &cuts,
        executables_from_value,
    );
}

/// The four PnP property FILETIMEs, one slot at a time.
fn device_props_with(slot: usize, n: i64) -> DeviceProps {
    let raw = Some(n.to_le_bytes().to_vec());
    let mut p = DeviceProps::default();
    match slot {
        0 => p.installed = raw,
        1 => p.first_installed = raw,
        2 => p.last_connected = raw,
        _ => p.last_removed = raw,
    }
    p
}

/// SWD's row: every i64 in every time slot gives a row or `Err`.
#[test]
fn swd_row_is_total() {
    assert_total2(
        "plugins::swd::swd_row",
        &[0, 1, 2, 3],
        EXTREME_I64,
        |s, n| {
            swd_row(&SwdInstance {
                props: device_props_with(s, n),
                ..SwdInstance::default()
            })
        },
    );
}

/// USBSTOR's vendor rows: every `&`-part count (with empty parts and
/// non-ASCII) against every i64 in every time slot gives rows, never a panic.
#[test]
fn usbstor_rows_is_total() {
    let names = [
        "",
        "&",
        "&&&",
        "a&b&c&d",
        "&&&&",
        "Disk&Ven_é&Prod_\u{fffd}&Rev_1",
        "a&b&c",
    ];
    for slot in 0..4 {
        assert_total2(
            "plugins::usbstor::usbstor_rows",
            &names,
            EXTREME_I64,
            |name, n| {
                usbstor_rows(&UsbStorVendor {
                    key_name: name.to_owned(),
                    key_path: String::new(),
                    last_write: chrono::DateTime::<chrono::Utc>::MIN_UTC,
                    first_serial_disk_id: String::new(),
                    serials: vec![UsbStorSerial {
                        serial: String::new(),
                        props: device_props_with(slot, n),
                    }],
                })
            },
        );
    }
}

/// WPD's key-name parse: every truncation of a name with both separators,
/// a GUID and non-ASCII, plus degenerate separator runs, gives a name or
/// `None` (a dropped row), never a panic.
#[test]
fn wpd_parse_key_name_is_total() {
    let full = "é##_A#d#s##x??_B#dé#s??{0a1b2c3d-0000-1111-2222-333344445555}é";
    let mut names: Vec<&str> = full.char_indices().map(|(i, _)| &full[..i]).collect();
    names.push(full);
    names.extend([
        "", "#", "##", "???", "?????", "{", "}", "{{}}", "##??##??", "{-}",
    ]);
    assert_total(
        "plugins::windows_portable_devices::parse_wpd_key_name",
        &names,
        parse_wpd_key_name,
    );
}

/// A 0x80-byte `C` value that parses: name `Admins`, comment `c`, a 28-byte
/// and a 12-byte member SID, zero padding after.
fn valid_builtin_c() -> Vec<u8> {
    let mut c = vec![0u8; 0x80];
    for (at, n) in [
        (0x10, 0i32),
        (0x14, 12),
        (0x1C, 12),
        (0x20, 2),
        (0x28, 14),
        (0x30, 2),
    ] {
        c[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    let mut body: Vec<u8> = "Adminsc"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    body.extend([1, 5, 0, 0, 0, 0, 0, 5]);
    for sub in [21u32, 1, 2, 3, 500] {
        body.extend(sub.to_le_bytes());
    }
    body.extend([1, 1, 0, 0, 0, 0, 0, 5]);
    body.extend(4u32.to_le_bytes());
    c[0x34..0x34 + body.len()].copy_from_slice(&body);
    c
}

/// SAMBuiltin's `C` parse: every extreme i32 in each header field of an
/// otherwise-valid value gives a group or `None`, never a panic (and the
/// member loop ends however large the count), as does every truncation.
#[test]
fn sam_builtin_parse_c_is_total() {
    assert!(parse_builtin_c(&valid_builtin_c()).is_some());
    assert_total2(
        "plugins::sam_builtin::parse_builtin_c",
        &[0x10usize, 0x14, 0x1C, 0x20, 0x28, 0x30],
        EXTREME_I32,
        |at, n| {
            let mut c = valid_builtin_c();
            c[at..at + 4].copy_from_slice(&n.to_le_bytes());
            parse_builtin_c(&c)
        },
    );
    let c = valid_builtin_c();
    let cuts: Vec<&[u8]> = (0..=c.len()).map(|n| &c[..n]).collect();
    assert_total(
        "plugins::sam_builtin::parse_builtin_c (truncations)",
        &cuts,
        parse_builtin_c,
    );
}

/// A 0x50-byte `F` that parses (RID 500, every time 0).
fn valid_f() -> Vec<u8> {
    let mut f = vec![0u8; 0x50];
    f[0x30..0x34].copy_from_slice(&500i32.to_le_bytes());
    f
}

/// UserAccounts' `F` parse: every extreme i64 at each FILETIME offset and
/// every extreme i32 as the RID gives fields or `None` (a dropped user),
/// never a panic; so does every truncation.
#[test]
fn user_accounts_parse_f_is_total() {
    assert!(parse_f(&valid_f()).is_some());
    assert_total2(
        "plugins::user_accounts::parse_f (FILETIMEs)",
        &[0x08usize, 0x18, 0x20, 0x28],
        EXTREME_I64,
        |at, n| {
            let mut f = valid_f();
            f[at..at + 8].copy_from_slice(&n.to_le_bytes());
            parse_f(&f)
        },
    );
    assert_total("plugins::user_accounts::parse_f (RID)", EXTREME_I32, |n| {
        let mut f = valid_f();
        f[0x30..0x34].copy_from_slice(&n.to_le_bytes());
        parse_f(&f)
    });
    let f = valid_f();
    let cuts: Vec<&[u8]> = (0..=f.len()).map(|n| &f[..n]).collect();
    assert_total(
        "plugins::user_accounts::parse_f (truncations)",
        &cuts,
        parse_f,
    );
}

/// A `V` that parses: five one-character strings after the 0xCC header.
fn valid_v() -> Vec<u8> {
    let mut v = vec![0u8; 0xCC + 10];
    for (i, off) in [0x0Cusize, 0x18, 0x24, 0x30, 0x48].into_iter().enumerate() {
        let start = i32::try_from(i * 2).unwrap();
        v[off..off + 4].copy_from_slice(&start.to_le_bytes());
        v[off + 4..off + 8].copy_from_slice(&2i32.to_le_bytes());
        v[0xCC + i * 2] = b'a';
    }
    v
}

/// UserAccounts' `V` parse: every extreme i32 in each offset and length
/// field gives strings or `None`, never a panic; so does every truncation.
#[test]
fn user_accounts_parse_v_is_total() {
    assert!(parse_v(&valid_v()).is_some());
    assert_total2(
        "plugins::user_accounts::parse_v",
        &[
            0x0Cusize, 0x10, 0x18, 0x1C, 0x24, 0x28, 0x30, 0x34, 0x48, 0x4C,
        ],
        EXTREME_I32,
        |at, n| {
            let mut v = valid_v();
            v[at..at + 4].copy_from_slice(&n.to_le_bytes());
            parse_v(&v)
        },
    );
    let v = valid_v();
    let cuts: Vec<&[u8]> = (0..=v.len()).map(|n| &v[..n]).collect();
    assert_total(
        "plugins::user_accounts::parse_v (truncations)",
        &cuts,
        parse_v,
    );
}

/// UserAccounts' group `C` parse (`GetGroup`), over the same valid value as
/// SAMBuiltin's: every extreme i32 in each header field, and every
/// truncation, gives a group or `None`, never a panic or a spin.
#[test]
fn user_accounts_member_group_is_total() {
    assert!(parse_member_group(&valid_builtin_c()).is_some());
    assert_total2(
        "plugins::user_accounts::parse_member_group",
        &[0x10usize, 0x14, 0x1C, 0x20, 0x28, 0x2C, 0x30],
        EXTREME_I32,
        |at, n| {
            let mut c = valid_builtin_c();
            c[at..at + 4].copy_from_slice(&n.to_le_bytes());
            parse_member_group(&c)
        },
    );
    let c = valid_builtin_c();
    let cuts: Vec<&[u8]> = (0..=c.len()).map(|n| &c[..n]).collect();
    assert_total(
        "plugins::user_accounts::parse_member_group (truncations)",
        &cuts,
        parse_member_group,
    );
}

/// The SID helpers and the key-name parse: every length of a SID-shaped
/// buffer, and hostile key names, give a value, never a panic.
#[test]
fn user_accounts_sid_and_key_name_are_total() {
    let mut v = vec![0xFFu8; 8];
    v.extend([1, 4, 0, 0, 0, 0, 0, 5]);
    for sub in [21u32, u32::MAX, 0, 1] {
        v.extend(sub.to_le_bytes());
    }
    let cuts: Vec<&[u8]> = (0..=v.len()).map(|n| &v[..n]).collect();
    assert_total("plugins::user_accounts::sid_string", &cuts, sid_string);
    assert_total("plugins::user_accounts::computer_sid", &cuts, computer_sid);
    let mut names: Vec<String> = EXTREME_I64.iter().map(|n| format!("{n:X}")).collect();
    names.extend(EXTREME_I64.iter().map(|n| n.to_string()));
    names.extend(
        [
            "",
            " ",
            "0",
            "FFFFFFFFF",
            "000000000000000000001",
            "\u{e9}",
            "1F4\u{0}",
            "-1",
        ]
        .map(str::to_owned),
    );
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_total(
        "plugins::user_accounts::parse_hex_i32",
        &names,
        parse_hex_i32,
    );
}

/// The shared `BitConverter.ToInt32` and `Encoding.Unicode.GetString(b, i, n)`
/// ports: every extreme offset, index and count over every length of a small
/// buffer gives a value or `None`, never a panic.
#[test]
fn dotnet_bitconverter_and_get_string_are_total() {
    let buf = [0x41u8, 0, 0x00, 0xD8, 0x42, 0, 0xFF];
    for len in 0..=buf.len() {
        let b = &buf[..len];
        assert_total("plugins::dotnet::bitconverter_i32", EXTREME_I32, |off| {
            bitconverter_i32(b, off)
        });
        assert_total2(
            "plugins::dotnet::unicode_get_string",
            EXTREME_I32,
            EXTREME_I32,
            |index, count| unicode_get_string(b, index, count),
        );
    }
}

/// The account-flag renderings: every i16, including the sign bit and the
/// first bit past the named members, gives text and bools, never a panic.
#[test]
fn user_accounts_account_flags_are_total() {
    let flags = [i16::MIN, -1, 0, 0x7FF, 0x800, i16::MAX];
    assert_total(
        "plugins::user_accounts::account_flags_text",
        &flags,
        account_flags_text,
    );
    assert_total(
        "plugins::user_accounts::account_flag_bools",
        &flags,
        account_flag_bools,
    );
}
