//! LinkInfo structure: volume (local) and network share information.
//!
//! Ported from LECmd's `LnkFile.cs` LinkInfo block plus `VolumeInfo.cs` and
//! `NetworkShareInfo.cs`. All reads are bounds-checked; the caller treats a
//! parse error here as a non-fatal, partial section (see `lib.rs`).

use crate::{read_u32, ParseError};

/// LinkInfoFlags bit0: VolumeID and LocalBasePath are present.
const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x0000_0001;
/// LinkInfoFlags bit1: CommonNetworkRelativeLink and CommonPathSuffix present.
const COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX: u32 = 0x0000_0002;

/// Parsed LinkInfo: drive/volume details, the local base path, and the
/// network share path when the link points at a UNC location.
#[derive(Debug, Clone, Default)]
pub struct LinkInfo {
    /// Human-readable drive type description (`VolumeInfo.DriveTypes`).
    pub drive_type: Option<String>,
    /// Raw drive-type enum value, exposed so callers (e.g. LETriage's
    /// `--removable-only`) can test for `DriveRemovable` (2) directly.
    pub drive_type_raw: Option<u32>,
    /// Volume serial number as uppercase 8-digit hex (matches LECmd's `X8`).
    pub volume_serial_number: Option<String>,
    pub volume_label: Option<String>,
    pub local_path: Option<String>,
    pub network_path: Option<String>,
    pub common_path: Option<String>,
}

/// Map a `VolumeInfo.DriveTypes` enum value to LECmd's exact `[Description]`
/// string. Unknown values fall through to the numeric debug form C# would
/// render for an undescribed enum value.
fn drive_type_description(value: u32) -> String {
    match value {
        0 => "Unknown".to_string(),
        1 => "No root directory".to_string(),
        2 => "Removable storage media (Floppy, USB)".to_string(),
        3 => "Fixed storage media (Hard drive)".to_string(),
        4 => "Remote storage".to_string(),
        5 => "Optical disc (CD-ROM, DVD, BD)".to_string(),
        6 => "RAM drive".to_string(),
        other => other.to_string(),
    }
}

/// Decode `bytes` using the given Windows codepage, truncating at the first
/// NUL (C# does `.Split('\0').First()`).
fn decode_codepage_cstr(bytes: &[u8], codepage: u16) -> String {
    let enc = crate::stringdata::encoding_for(codepage);
    let s = enc.decode(bytes).0.into_owned();
    s.split('\0').next().unwrap_or("").to_string()
}

/// Decode a NUL-terminated UTF-16LE string starting at `off` within `data`.
fn decode_utf16_cstr(data: &[u8], off: usize) -> String {
    let mut units = Vec::new();
    let mut i = off;
    while i + 1 < data.len() {
        let u = u16::from_le_bytes([data[i], data[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    String::from_utf16_lossy(&units)
}

/// Parse a VolumeID structure (located at `vol[..]`).
fn parse_volume(vol: &[u8], codepage: u16, info: &mut LinkInfo) -> Result<(), ParseError> {
    let drive_type = read_u32(vol, 4)?;
    let serial = read_u32(vol, 8)?;
    let label_offset = read_u32(vol, 12)? as usize;

    info.drive_type_raw = Some(drive_type);
    info.drive_type = Some(drive_type_description(drive_type));
    // LECmd formats the serial with "X8": uppercase, zero-padded to 8 digits.
    info.volume_serial_number = Some(format!("{serial:08X}"));

    // VolumeLabelOffset == 0x14 means the ANSI offset is ignored and the
    // Unicode label's offset follows at 0x10 (MS-SHLLINK; Lnk 2026.10).
    // Any other offset holds a code-page label.
    let label = if label_offset == 0x14 {
        let uni = read_u32(vol, 0x10)? as usize;
        decode_utf16_cstr(vol, uni)
    } else {
        let slice = vol.get(label_offset..).unwrap_or(&[]);
        decode_codepage_cstr(slice, codepage)
    };
    if !label.is_empty() {
        info.volume_label = Some(label);
    }
    Ok(())
}

/// Parse the LinkInfo at `data[off..]`. Returns the parsed [`LinkInfo`] and the
/// total LinkInfo byte length so the caller can advance past it. Never panics;
/// all indexing is bounds-checked.
pub fn parse(data: &[u8], off: usize, codepage: u16) -> Result<(LinkInfo, usize), ParseError> {
    let total_size = read_u32(data, off)? as usize;
    if total_size == 0 {
        return Err(ParseError::Corrupt("linkinfo size"));
    }
    let end = off
        .checked_add(total_size)
        .ok_or(ParseError::Corrupt("linkinfo range"))?;
    let block = data
        .get(off..end)
        .ok_or(ParseError::Corrupt("linkinfo truncated"))?;

    let mut info = LinkInfo::default();

    // The LinkInfo body requires at least the fixed header (20 bytes) plus the
    // CommonPathSuffix offset at 24; LECmd guards `locationBytes.Length > 20`.
    if block.len() <= 20 {
        return Ok((info, total_size));
    }

    let header_size = read_u32(block, 4)? as usize;
    let flags = read_u32(block, 8)?;
    let vol_offset = read_u32(block, 12)? as usize;
    let local_path_offset = read_u32(block, 16)? as usize;
    let network_offset = read_u32(block, 20)? as usize;

    // LocalBasePathOffsetUnicode / CommonPathSuffixOffsetUnicode exist only
    // when the header is at least 0x24 bytes; 0 means "no Unicode form".
    let (uni_local_offset, uni_common_offset) = if header_size >= 0x24 {
        (
            read_u32(block, 28).unwrap_or(0) as usize,
            read_u32(block, 32).unwrap_or(0) as usize,
        )
    } else {
        (0, 0)
    };

    // VolumeID + LocalBasePath, under their flag only.
    if flags & VOLUME_ID_AND_LOCAL_BASE_PATH == VOLUME_ID_AND_LOCAL_BASE_PATH {
        if vol_offset > 0 {
            if let Some(vol_slice) = block.get(vol_offset..) {
                let vsize = read_u32(block, vol_offset)? as usize;
                // VolumeIDSize MUST be greater than 0x10.
                if vsize > 0x10 {
                    if let Some(vol) = vol_slice.get(..vsize) {
                        let _ = parse_volume(vol, codepage, &mut info);
                    }
                }
            }
        }
        let mut lp = String::new();
        if local_path_offset > 0 {
            let slice = block.get(local_path_offset..).unwrap_or(&[]);
            lp = decode_codepage_cstr(slice, codepage);
        }
        if uni_local_offset > 0 {
            lp = decode_utf16_cstr(block, uni_local_offset);
        }
        info.local_path = if lp.is_empty() { None } else { Some(lp) };
    }

    // CommonNetworkRelativeLink
    if flags & COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX
        == COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX
    {
        if let Some(net_slice) = block.get(network_offset..) {
            let nsize = read_u32(block, network_offset)? as usize;
            // CommonNetworkRelativeLinkSize MUST be at least 0x14.
            if network_offset > 0 && nsize >= 0x14 {
                if let Some(net) = net_slice.get(..nsize) {
                    let _ = parse_network(net, codepage, &mut info);
                }
            }
        }
    }

    // CommonPathSuffix (code page), replaced by its Unicode form when that
    // offset is non-zero. Requires the offset field at 24.
    if block.len() >= 28 {
        let common_offset = read_u32(block, 24)? as usize;
        let mut cp = String::new();
        if common_offset > 0 {
            let slice = block.get(common_offset..).unwrap_or(&[]);
            cp = decode_codepage_cstr(slice, codepage);
        }
        if uni_common_offset > 0 {
            cp = decode_utf16_cstr(block, uni_common_offset);
        }
        info.common_path = if cp.is_empty() { None } else { Some(cp) };
    }

    Ok((info, total_size))
}

/// Parse a CommonNetworkRelativeLink structure (located at `net[..]`).
fn parse_network(net: &[u8], codepage: u16, info: &mut LinkInfo) -> Result<(), ParseError> {
    let net_name_offset = read_u32(net, 8)? as usize;

    // The code-page name always; NetNameOffsetUnicode (at 0x14) exists only
    // when NetNameOffset > 0x14, and replaces it when non-zero (Lnk 2026.10).
    let slice = net.get(net_name_offset..).unwrap_or(&[]);
    let mut np = decode_codepage_cstr(slice, codepage);
    if net_name_offset > 0x14 {
        let uni_name_offset = read_u32(net, 0x14)? as usize;
        if uni_name_offset > 0 {
            np = decode_utf16_cstr(net, uni_name_offset);
        }
    }
    info.network_path = if np.is_empty() { None } else { Some(np) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 0x100-byte LinkInfo with a 0x24-byte header. Callers fill the
    /// sections at the offsets they name.
    fn link_info(
        flags: u32,
        vol: u32,
        local: u32,
        net: u32,
        common: u32,
        uni: (u32, u32),
    ) -> Vec<u8> {
        let mut b = vec![0u8; 0x100];
        for (off, v) in [
            (0, 0x100),
            (4, 0x24),
            (8, flags),
            (12, vol),
            (16, local),
            (20, net),
            (24, common),
            (28, uni.0),
            (32, uni.1),
        ] {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put(b: &mut [u8], off: usize, bytes: &[u8]) {
        b[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }

    /// A VolumeID at 0x40: size 0x30, fixed drive, serial, label offset.
    fn volume(b: &mut [u8], label_offset: u32) {
        put_u32(b, 0x40, 0x30);
        put_u32(b, 0x44, 3);
        put_u32(b, 0x48, 0xDEAD_BEEF);
        put_u32(b, 0x4C, label_offset);
    }

    /// Lnk df991488: VolumeLabelOffset == 0x14 means the ANSI offset is
    /// ignored and a Unicode label offset follows at 0x10. Any other offset
    /// is an ANSI label, even past 0x10.
    #[test]
    fn volume_label_is_unicode_only_at_offset_0x14() {
        let mut b = link_info(1, 0x40, 0x80, 0, 0, (0, 0));
        volume(&mut b, 0x14);
        put_u32(&mut b, 0x50, 0x18);
        put(&mut b, 0x58, &utf16z("Données"));
        let (info, _) = parse(&b, 0, 1252).unwrap();
        assert_eq!(info.volume_label.as_deref(), Some("Données"));

        let mut b = link_info(1, 0x40, 0x80, 0, 0, (0, 0));
        volume(&mut b, 0x18);
        put(&mut b, 0x58, b"DATA\0");
        let (info, _) = parse(&b, 0, 1252).unwrap();
        assert_eq!(info.volume_label.as_deref(), Some("DATA"));
    }

    /// The VolumeID is read only under VolumeIDAndLocalBasePath, and only
    /// when its size is over 0x10.
    #[test]
    fn volume_id_needs_its_flag_and_size() {
        let mut b = link_info(0, 0x40, 0, 0, 0, (0, 0));
        volume(&mut b, 0x10);
        assert!(parse(&b, 0, 1252).unwrap().0.drive_type.is_none());
        let mut b = link_info(1, 0x40, 0x80, 0, 0, (0, 0));
        volume(&mut b, 0x10);
        put_u32(&mut b, 0x40, 0x10);
        assert!(parse(&b, 0, 1252).unwrap().0.drive_type.is_none());
    }

    /// A zero Unicode offset means "no Unicode form": the ANSI local path and
    /// suffix stand (the old code decoded UTF-16 at the block start).
    #[test]
    fn zero_unicode_offsets_keep_ansi_paths() {
        let mut b = link_info(1, 0x40, 0x80, 0, 0x90, (0, 0));
        volume(&mut b, 0x10);
        put(&mut b, 0x80, b"C:\\Tools\0");
        put(&mut b, 0x90, b"x.exe\0");
        let (info, _) = parse(&b, 0, 1252).unwrap();
        assert_eq!(info.local_path.as_deref(), Some("C:\\Tools"));
        assert_eq!(info.common_path.as_deref(), Some("x.exe"));

        let mut b = link_info(1, 0x40, 0x80, 0, 0x90, (0xA0, 0xC0));
        volume(&mut b, 0x10);
        put(&mut b, 0x80, b"C:\\Tools\0");
        put(&mut b, 0xA0, &utf16z("C:\\Outils"));
        put(&mut b, 0xC0, &utf16z("été.exe"));
        let (info, _) = parse(&b, 0, 1252).unwrap();
        assert_eq!(info.local_path.as_deref(), Some("C:\\Outils"));
        assert_eq!(info.common_path.as_deref(), Some("été.exe"));
    }

    /// CommonNetworkRelativeLink: the ANSI name always; the Unicode one only
    /// when NetNameOffset > 0x14 and its own offset is non-zero.
    #[test]
    fn network_name_unicode_needs_nonzero_offset() {
        let mut b = link_info(2, 0, 0, 0x40, 0, (0, 0));
        put_u32(&mut b, 0x40, 0x60); // size
        put_u32(&mut b, 0x48, 0x1C); // NetNameOffset > 0x14
        put(&mut b, 0x40 + 0x1C, b"\\\\SRV\\share\0");
        let (info, _) = parse(&b, 0, 1252).unwrap();
        assert_eq!(info.network_path.as_deref(), Some("\\\\SRV\\share"));

        put_u32(&mut b, 0x40 + 0x14, 0x2C);
        put(&mut b, 0x40 + 0x2C, &utf16z("\\\\SRV\\partagé"));
        let (info, _) = parse(&b, 0, 1252).unwrap();
        assert_eq!(info.network_path.as_deref(), Some("\\\\SRV\\partagé"));
    }
}
