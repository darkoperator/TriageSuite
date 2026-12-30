//! The prefetch hash folds every UTF-16 unit of a path read out of the file
//! into u32 arithmetic, and the resolver slices file names by the executable
//! name's length. Both see attacker-controlled strings: empty, huge, non-ASCII
//! (multi-byte, surrogate pairs, characters whose upper case expands), and
//! names whose 29-character prefix lands inside a multi-byte character.

use triage_prefetch::format::PrefetchFile;
use triage_prefetch::hash::{prefetch_hash, resolve_executable_path, HashVariant};
use triage_testkit::boundary::assert_total;

const PATHS: &[&str] = &[
    "",
    "\\",
    "\\VOLUME{",
    "\\VOLUME{}",
    "\\VOLUME{x}",
    "\\VOLUME{x}\\A.EXE",
    "ß",
    "ﬁ",
    "İ",
    "😀😀😀",
    "\u{ffff}",
    "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\CMD.EXE",
];

#[test]
fn prefetch_hash_is_total() {
    let long = "A".repeat(100_000);
    let mut paths = PATHS.to_vec();
    paths.push(&long);
    for variant in [HashVariant::Xp, HashVariant::Vista] {
        assert_total("prefetch_hash", &paths, |p| prefetch_hash(p, variant));
    }
}

#[test]
fn resolve_executable_path_is_total() {
    // 28 ASCII characters then a multi-byte one: a 29-unit name whose byte
    // length differs from its character count.
    let names = [
        "",
        " ",
        "A.EXE",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAé",
        "AAAAAAAAAAAAAAAAAAAAAAAAA.EXE",
        "😀😀😀😀😀😀😀😀😀😀😀😀😀😀.E",
    ];
    for name in names {
        assert_total("resolve_executable_path", PATHS, |file| {
            let pf = PrefetchFile {
                version: 30,
                executable_name: name.to_string(),
                hash: 0,
                file_size: 0,
                run_count: 0,
                run_times: vec![],
                volumes: vec![],
                files_loaded: vec![
                    file.to_string(),
                    format!("\\VOLUME{{v}}\\{name}"),
                    format!("\\VOLUME{{v}}\\{name}.EXE"),
                ],
            };
            resolve_executable_path(&pf)
        });
    }
}

#[test]
fn mam_header_is_total() {
    use triage_prefetch::decompress::{decompress_mam, mam_header};
    use triage_testkit::boundary::{assert_total2, EXTREME_U32};
    let byte3: Vec<u8> = (0x00..=0xFF).collect();
    // 16 bytes holds the CRC header; 10 bytes is short of it.
    for len in [16usize, 10] {
        assert_total2("mam_header", EXTREME_U32, &byte3, |size: u32, b3: u8| {
            let mut d = vec![0u8; len];
            d[..3].copy_from_slice(b"MAM");
            d[3] = b3;
            d[4..8].copy_from_slice(&size.to_le_bytes());
            let h = mam_header(&d).map_err(|e| e.to_string());
            // A header that decodes was never masked and fits the buffer.
            if let Ok(h) = &h {
                assert_eq!(h.declared, size);
                assert!(h.data_offset <= len);
            }
            let out = decompress_mam(&d)
                .map(|v| v.len())
                .map_err(|e| e.to_string());
            (h, out)
        });
    }
}
