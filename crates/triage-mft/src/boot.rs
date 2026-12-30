//! `$Boot` as MFTECmd 2026.10.4 reads it: `Boot/Boot.cs` (MFT `3eecafae`)
//! and the `BootOut` row built in `MFTECmd/Program.cs` `:960-978`.
//!
//! Upstream only warns about a bad `0xAA55` sector signature and never checks
//! the OEM ID, so neither is an error here (plan Ruling R12): the
//! `SectorSignature` column reports what is there. Discovery still requires
//! `NTFS` at offset 3 (`MftTool::validate_legacy`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{MftriageError, Result};

/// The boot sector's size; upstream reads exactly this many bytes.
const BOOT_SECTOR_LEN: usize = 512;

/// One `BootOut` row. Field types follow `Boot.cs`: the 16-bit fields are
/// read signed (`BitConverter.ToInt16`) and widened, the 64-bit ones signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct BootRecord {
    pub entry_point: String,
    pub signature: String,
    pub bytes_per_sector: i32,
    pub sectors_per_cluster: i32,
    pub cluster_size: i32,
    pub reserved_sectors: i64,
    pub total_sectors: i64,
    pub mft_cluster_block_number: i64,
    pub mft_mirr_cluster_block_number: i64,
    pub mft_entry_size: i32,
    pub index_entry_size: i32,
    pub volume_serial_number_raw: String,
    pub volume_serial_number: String,
    pub volume_serial_number32: String,
    pub volume_serial_number32_reverse: String,
    pub sector_signature: String,
    pub source_file: PathBuf,
}

/// Read `path` and decode its boot sector ([`parse_boot_bytes`]).
pub fn parse_boot(path: impl AsRef<Path>) -> Result<BootRecord> {
    let path = path.as_ref();
    let bytes = fs::read(path)?;
    parse_boot_bytes(&bytes, path)
}

/// Decode the first 512 bytes of `bytes` as `Boot.cs` does. Fewer than 512
/// bytes is the only error; every other input yields a row.
pub fn parse_boot_bytes(bytes: &[u8], source: &Path) -> Result<BootRecord> {
    let Some(b) = bytes.first_chunk::<BOOT_SECTOR_LEN>() else {
        return Err(MftriageError::MalformedArtifact {
            path: source.to_path_buf(),
            message: "boot sector is shorter than 512 bytes".to_string(),
        });
    };

    let bytes_per_sector = i32::from(i16::from_le_bytes([b[11], b[12]]));
    let sectors_per_cluster = sectors_per_cluster(b[13]);
    // C# `int * int` is unchecked: it wraps.
    let cluster_size = bytes_per_sector.wrapping_mul(sectors_per_cluster);
    let serial_raw: [u8; 8] = [b[72], b[73], b[74], b[75], b[76], b[77], b[78], b[79]];

    Ok(BootRecord {
        entry_point: format!("0x{:02X} 0x{:02X} 0x{:02X}", b[0], b[1], b[2]),
        signature: ascii_string(&b[3..11]),
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        reserved_sectors: i64::from(i16::from_le_bytes([b[14], b[15]])),
        total_sectors: read_i64(b, 40),
        mft_cluster_block_number: read_i64(b, 48),
        mft_mirr_cluster_block_number: read_i64(b, 56),
        mft_entry_size: size_as_bytes(b[64], cluster_size),
        index_entry_size: size_as_bytes(b[68], cluster_size),
        volume_serial_number_raw: format!("0x{:X}", u64::from_le_bytes(serial_raw)),
        volume_serial_number: spaced_hex(serial_raw.iter()),
        volume_serial_number32: spaced_hex(serial_raw[..4].iter()),
        volume_serial_number32_reverse: spaced_hex(serial_raw[..4].iter().rev()),
        sector_signature: spaced_hex([b[510], b[511]].iter()),
        source_file: source.to_path_buf(),
    })
}

fn read_i64(b: &[u8; BOOT_SECTOR_LEN], offset: usize) -> i64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&b[offset..offset + 8]);
    i64::from_le_bytes(raw)
}

/// `Encoding.ASCII.GetString`: a byte above 0x7F decodes to `?`.
fn ascii_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&c| if c.is_ascii() { char::from(c) } else { '?' })
        .collect()
}

/// Bytes as `"{:02X}"` joined by spaces (`GetVolumeSerialNumber`,
/// `GetSectorSignature`).
fn spaced_hex<'a>(bytes: impl Iterator<Item = &'a u8>) -> String {
    bytes
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `rawBytes[13] > 0x80 ? 1 << (256 - rawBytes[13]) : rawBytes[13]`. C#
/// masks an `int` shift count to its low five bits, so 0x81 (count 127)
/// shifts by 31 and gives `i32::MIN`.
fn sectors_per_cluster(raw: u8) -> i32 {
    if raw > 0x80 {
        1_i32 << ((256 - u32::from(raw)) & 31)
    } else {
        i32::from(raw)
    }
}

/// `GetSizeAsBytes`: up to 127 a count of clusters (`size * clusterSize`,
/// unchecked so it wraps); above, `(int)Math.Pow(2, 256 - size)`. .NET 9+
/// saturates a double-to-int conversion, and the oracle ran on .NET 10, so
/// 2^31 and above give `i32::MAX`.
fn size_as_bytes(raw: u8, cluster_size: i32) -> i32 {
    if raw <= 127 {
        i32::from(raw).wrapping_mul(cluster_size)
    } else {
        let exponent = 256 - u32::from(raw);
        1_i32
            .checked_shl(exponent)
            .filter(|v| *v > 0)
            .unwrap_or(i32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zeroed boot sector with the fields the tests set.
    fn sector() -> [u8; 512] {
        let mut b = [0u8; 512];
        b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&512_i16.to_le_bytes());
        b[13] = 8;
        b[64] = 0xF6;
        b[68] = 1;
        b[510] = 0x55;
        b[511] = 0xAA;
        b
    }

    fn parse(b: &[u8]) -> BootRecord {
        parse_boot_bytes(b, Path::new("$Boot")).unwrap()
    }

    #[test]
    fn sectors_per_cluster_over_0x80_is_power_of_two() {
        let mut b = sector();
        b[13] = 0xF4;
        let r = parse(&b);
        assert_eq!(r.sectors_per_cluster, 4096);
        assert_eq!(r.cluster_size, 512 * 4096);
        b[13] = 0x80;
        assert_eq!(parse(&b).sectors_per_cluster, 128);
        b[13] = 0x81;
        let r = parse(&b);
        assert_eq!(r.sectors_per_cluster, i32::MIN);
        // 512 * i32::MIN wraps to 0, as C#'s unchecked multiply does.
        assert_eq!(r.cluster_size, 0);
    }

    #[test]
    fn record_size_byte_over_127_is_saturating_power_of_two() {
        let mut b = sector();
        b[13] = 8; // cluster 4096
        b[64] = 0xF6;
        b[68] = 0xE1;
        let r = parse(&b);
        assert_eq!(r.mft_entry_size, 1024);
        assert_eq!(r.index_entry_size, 2147483647);
        b[64] = 0x01;
        b[68] = 0x80; // 2^128 saturates too
        let r = parse(&b);
        assert_eq!(r.mft_entry_size, 4096);
        assert_eq!(r.index_entry_size, i32::MAX);
    }

    #[test]
    fn serial_numbers_render_as_spaced_bytes() {
        let mut b = sector();
        b[72..80].copy_from_slice(&0xEAD48E52D48E20C5_u64.to_le_bytes());
        let r = parse(&b);
        assert_eq!(r.volume_serial_number_raw, "0xEAD48E52D48E20C5");
        assert_eq!(r.volume_serial_number, "C5 20 8E D4 52 8E D4 EA");
        assert_eq!(r.volume_serial_number32, "C5 20 8E D4");
        assert_eq!(r.volume_serial_number32_reverse, "D4 8E 20 C5");
        // `{:X}` of a long drops leading zeros (STDC1's 0xE08D54808D53007).
        b[72..80].copy_from_slice(&0x0E08D54808D53007_u64.to_le_bytes());
        assert_eq!(parse(&b).volume_serial_number_raw, "0xE08D54808D53007");
    }

    #[test]
    fn sector_signature_renders_bytes_and_mismatch_is_not_an_error() {
        assert_eq!(parse(&sector()).sector_signature, "55 AA");
        let mut b = sector();
        b[510] = 0;
        b[511] = 0;
        assert_eq!(parse(&b).sector_signature, "00 00");
        // Nor is the OEM ID checked: an all-zero sector is a row (Ruling R12).
        let r = parse(&[0u8; 512]);
        assert_eq!(r.signature, "\0\0\0\0\0\0\0\0");
        assert_eq!(r.sector_signature, "00 00");
    }

    #[test]
    fn signature_decodes_as_dotnet_ascii() {
        let mut b = sector();
        b[3..11].copy_from_slice(b"NT\xC9S  \x7F ");
        assert_eq!(parse(&b).signature, "NT?S  \x7F ");
    }

    #[test]
    fn sixteen_bit_fields_are_signed() {
        let mut b = sector();
        b[11..13].copy_from_slice(&(-512_i16).to_le_bytes());
        b[14..16].copy_from_slice(&0xFFFF_u16.to_le_bytes());
        b[40..48].copy_from_slice(&(-1_i64).to_le_bytes());
        let r = parse(&b);
        assert_eq!(r.bytes_per_sector, -512);
        assert_eq!(r.cluster_size, -4096);
        assert_eq!(r.reserved_sectors, -1);
        assert_eq!(r.total_sectors, -1);
    }

    #[test]
    fn rejects_short_boot_sector_and_reads_only_512_bytes() {
        let err = parse_boot_bytes(&[0u8; 511], Path::new("$Boot")).unwrap_err();
        match err {
            MftriageError::MalformedArtifact { path, message } => {
                assert_eq!(path, Path::new("$Boot"));
                assert_eq!(message, "boot sector is shorter than 512 bytes");
            }
            other => panic!("expected malformed artifact error, got {other:?}"),
        }
        let mut long = sector().to_vec();
        long.extend_from_slice(&[0xFF; 100]);
        assert_eq!(parse(&long).sector_signature, "55 AA");
    }

    #[test]
    fn parse_boot_reads_the_file_and_names_it() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("$Boot");
        fs::write(&path, sector()).unwrap();
        let r = parse_boot(&path).unwrap();
        assert_eq!(r.source_file, path);
        assert_eq!(r.mft_entry_size, 1024);
    }

    #[test]
    fn desktop_boot_row_matches_mftecmd() {
        let path = triage_testkit::captures::find("DESKTOP")
            .map(|c| c.path.join("uploads/ntfs/%5C%5C.%5CC%3A/$Boot"))
            .unwrap_or_else(|| triage_testkit::captures::root().join("Collection-DESKTOP*"));
        if triage_testkit::skip_if_missing(&path, "DESKTOP $Boot") {
            return;
        }
        let r = parse_boot(&path).unwrap();
        assert_eq!(
            r,
            BootRecord {
                entry_point: "0xEB 0x52 0x90".into(),
                signature: "NTFS    ".into(),
                bytes_per_sector: 512,
                sectors_per_cluster: 8,
                cluster_size: 4096,
                reserved_sectors: 0,
                total_sectors: 264425471,
                mft_cluster_block_number: 786432,
                mft_mirr_cluster_block_number: 2,
                mft_entry_size: 1024,
                index_entry_size: 4096,
                volume_serial_number_raw: "0xEAD48E52D48E20C5".into(),
                volume_serial_number: "C5 20 8E D4 52 8E D4 EA".into(),
                volume_serial_number32: "C5 20 8E D4".into(),
                volume_serial_number32_reverse: "D4 8E 20 C5".into(),
                sector_signature: "55 AA".into(),
                source_file: path.clone(),
            }
        );
    }
}
