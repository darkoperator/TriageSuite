//! [`Flavor::Ez2026_10`](crate::Flavor::Ez2026_10): shell items as
//! ExtensionBlocks 2026.10.8 parses them (`ShellItemFactory.CreateItem`).
//!
//! Items recognized by layout come first, in upstream's order: document drive,
//! archive contents, zip contents. Their class byte is arbitrary, so they must
//! be tried before dispatching on it (a 0xC3 archive item or a 0xFF document
//! drive folder would otherwise land in the network-share arm). Then the
//! class byte, with the aliases upstream applies (0x22 -> 0x23, 0x77 -> 0x74,
//! 0xAA/0xAE -> zip contents). Classes this flavor does not change fall back to
//! the [`Flavor::Legacy`](crate::Flavor::Legacy) renderers in `items.rs`.
//!
//! Offsets are body offsets: C# `rawBytes[N]` is `body[N-2]`.

use crate::extension::{self, Beef0004};
use crate::items::{
    decode_codepage, drive_letter_value, render_value, users_files_folder_value, utf16_nul,
};
use crate::{guids, Layout, ShellItem};

pub(crate) fn parse(body: &[u8], codepage: u16) -> ShellItem {
    if let Some(item) = document_drive(body) {
        return item;
    }
    if let Some(item) = archive_contents(body) {
        return item;
    }
    if is_zip_contents(body) {
        if let Some(item) = zip_contents(body) {
            return item;
        }
    }
    let class_type = body.first().copied().unwrap_or(0);
    match class_type {
        0x31 | 0x32 | 0x35 | 0x36 | 0x39 | 0x3d | 0xb1 | 0xb5 => file_entry(body, codepage),
        // 0x3A: a file entry like 0x31 when it carries a Beef0004 block
        // anywhere (LNK, OpenSavePidlMRU); otherwise ShellBags' own variant.
        0x3a if extension::find_beef0004(body, 0).is_some() => file_entry(body, codepage),
        0x3a => item(body, shellbag_0x3a_value(body, codepage)),
        0x00 if property_view_guid(body).is_some() => {
            item(body, property_view_guid(body).unwrap_or_default())
        }
        0x1f => item(body, root_folder_value(body, codepage)),
        0x2e => item(body, root_guid_value(body)),
        0x41 | 0x42 | 0x43 | 0x46 | 0x47 => item(body, network_location_value(body, codepage)),
        0x22 if body.get(1).is_some_and(u8::is_ascii_alphabetic) && body.get(2) == Some(&b':') => {
            item(body, drive_letter_value(body, codepage))
        }
        // Users Files Folder (0x77 is read as 0x74): the value is the
        // Beef0004 long name, and the block stays on the item, since LECmd
        // takes the target's MFT reference from it.
        0x74 | 0x77 => {
            let ext = extension::has_beef0004(body).then(|| extension::parse_beef0004(body));
            // ShellBagCFSF: Value = Beef0004.LongName, its first string.
            let value = ext
                .as_ref()
                .map(long_name)
                .filter(|n| !n.trim_matches('\0').is_empty())
                .unwrap_or_else(|| users_files_folder_value(body));
            ShellItem {
                extension: ext,
                ..item(body, value)
            }
        }
        0xaa | 0xae => match zip_contents(body) {
            Some(zip) if zip.value != UNDETERMINED => zip,
            _ => item(body, format!("Unknown-0x{class_type:02x}")),
        },
        _ => item(body, render_value(class_type, body, None, codepage)),
    }
}

/// ShellBag0x00 `ProcessPropertyViewGUID`: a users property view whose data
/// signature (C# `rawBytes[6]`) is 0x23FEBBEE carries, after its property
/// store and identifier sizes, a 16-byte identifier GUID, named by GuidMapping
/// (e.g. "Local Downloads"). `None` for any other 0x00 item, one of the
/// special signatures upstream checks first (C# `rawBytes[4]`), or a GUID-less
/// one.
fn property_view_guid(body: &[u8]) -> Option<String> {
    let u32_at = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(body.get(o..o + 4)?.try_into().ok()?))
    };
    let special = u32_at(2)?;
    if matches!(
        special,
        0x94606aeb | 0xc001b000 | 0x49534647 | 0x10 | 0xffffff38
    ) {
        return None;
    }
    if u32_at(4)? != 0x23febbee {
        return None;
    }
    let identifier_size = u16::from_le_bytes(body.get(10..12)?.try_into().ok()?);
    if identifier_size == 0 {
        return None;
    }
    let guid = guids::format_guid(body.get(12..28)?)?;
    Some(
        triage_guidmap::description_for(&guid)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Unmapped GUID: {guid}")),
    )
}

/// An item with only a value (no extension block, time or layout).
fn item(body: &[u8], value: String) -> ShellItem {
    ShellItem {
        class_type: body.first().copied().unwrap_or(0),
        value,
        extension: None,
        raw: body.to_vec(),
        modified: None,
        parent_folder: None,
        layout: None,
    }
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off.checked_add(2)?)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off.checked_add(4)?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i64(b: &[u8], off: usize) -> Option<i64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(i64::from_le_bytes(s.try_into().ok()?))
}

fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// UTF-16 string at `off` up to the first `00 00` pair (stepping 2 bytes from
/// `off`) or the end of the body.
fn utf16z_at(b: &[u8], off: usize) -> String {
    let region = b.get(off..).unwrap_or(&[]);
    utf16(&region[..utf16_nul(region)])
}

// ─── 0x31 family ──────────────────────────────────────────────────────────────

/// `ShellBag0X31`/`0X32` and their clones (0x35, 0x36, 0x39, 0x3A with a
/// Beef0004 block, 0x3D, 0xB1, 0xB5). The value is the Beef0004 long name
/// (its first string, even when a localized name follows), else the short
/// name; a 0x32 takes the long name even when it is empty.
fn file_entry(body: &[u8], codepage: u16) -> ShellItem {
    let class_type = body.first().copied().unwrap_or(0);
    let is_0x32 = class_type == 0x32;
    let min_sig = if is_0x32 { 12 } else { 16 };
    let ext = extension::find_beef0004(body, min_sig)
        .map(|_| extension::parse_beef0004_from(body, min_sig));
    let modified = body.get(0x06..0x0A).and_then(extension::fat_datetime);
    let value = match ext.as_ref().map(long_name) {
        Some(name) if is_0x32 || !name.is_empty() => name,
        _ => short_name(body, ext.is_some(), min_sig, codepage),
    };
    ShellItem {
        extension: ext,
        modified,
        ..item(body, value)
    }
}

fn long_name(b: &Beef0004) -> String {
    b.primary_name.clone().unwrap_or_default()
}

/// The short name at body[12]. With a Beef0004 block it ends at the block
/// (code page up to the first NUL; UTF-16 for 0x35/0x36). Without one,
/// upstream joins every non-empty NUL-separated piece of the tail with `|`;
/// for 0x35/0x36 we keep decoding UTF-16 to the first NUL, since upstream's
/// code-page decode of UTF-16 bytes is mojibake.
fn short_name(body: &[u8], has_beef: bool, min_sig: usize, codepage: u16) -> String {
    const NAME_OFF: usize = 12;
    let class_type = body.first().copied().unwrap_or(0);
    let unicode = matches!(class_type, 0x35 | 0x36);
    let end = if has_beef {
        extension::find_beef0004(body, min_sig)
            .map(|sig| sig.saturating_sub(4))
            .unwrap_or(body.len())
    } else {
        body.len()
    };
    let region = body.get(NAME_OFF..end.max(NAME_OFF)).unwrap_or(&[]);
    if unicode {
        return utf16(&region[..utf16_nul(region)]);
    }
    if has_beef {
        let nul = region.iter().position(|&c| c == 0).unwrap_or(region.len());
        return decode_codepage(&region[..nul], codepage);
    }
    decode_codepage(region, codepage)
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("|")
}

/// ShellBags' 0x3A without Beef0004: a one-byte length at body[8], the string
/// at body[9] (body[10] when body[9] is 0x01); the value is its last
/// `|`-separated piece.
fn shellbag_0x3a_value(body: &[u8], codepage: u16) -> String {
    let size = body.get(8).copied().unwrap_or(0) as usize;
    let start: usize = if body.get(9) == Some(&0x01) { 10 } else { 9 };
    let end = start.saturating_add(size).min(body.len());
    let s = decode_codepage(body.get(start..end).unwrap_or(&[]), codepage);
    s.rsplit('|').next().unwrap_or_default().to_string()
}

// ─── 0x1F ─────────────────────────────────────────────────────────────────────

/// `ShellBag0X1F`. A GUID-only item, the 0x40/0x70 sort-bit forms and the
/// items sized 50 or 58 name their GUID at body[2], as the legacy renderer
/// does. A drive-letter view holds the letter at body[11..14]. Otherwise it is
/// a "Users property view": after the identifier, the property store and its
/// end marker comes a GUID to skip and the GUID that names the item (or, when
/// the item ends right after the store, the GUID at body[2]). The property-view
/// default (`0xBEEBEE00`) and Windows backup (`0x4C644970`) forms are not
/// ported and keep the legacy rendering.
fn root_folder_value(body: &[u8], codepage: u16) -> String {
    let legacy = || render_value(0x1f, body, None, codepage);
    let guid_at = |off: usize| {
        body.get(off..off + 16)
            .map(guids::name_from_guid_bytes)
            .unwrap_or_else(legacy)
    };
    if body.len() == 18 {
        return guid_at(2);
    }
    if body.get(2) == Some(&0x2f) {
        return decode_codepage(body.get(11..14).unwrap_or(&[]), codepage);
    }
    match body.get(1).map(|b| b & 0x70) {
        Some(0x40 | 0x70) => return guid_at(2),
        Some(0x00 | 0x60) => {}
        _ => return legacy(),
    }
    if matches!(read_u32(body, 4), Some(0xbeeb_ee00 | 0x4c64_4970)) {
        return legacy();
    }
    // `rawBytes[0]`: the low byte of the item size, which counts its 2 bytes.
    if matches!((body.len() + 2) & 0xff, 50 | 58) {
        return guid_at(2);
    }
    let (Some(store), Some(ident)) = (read_u16(body, 8), read_u16(body, 10)) else {
        return legacy();
    };
    let after_store = 12 + ident as usize + store as usize + 2;
    if after_store == body.len() {
        guid_at(2)
    } else {
        guid_at(after_store + 16)
    }
}

// ─── 0x2E ─────────────────────────────────────────────────────────────────────

/// `ShellBag0X2E`: a root-folder GUID item (GUID at body[2..18]) when byte 1
/// is 0x80, when the item is just the GUID (18 bytes) or the GUID plus an
/// empty block list (20), or when an extension block starts right after the
/// GUID (`EF BE` of its signature at body[0x18..0x1A]). Other 0x2E variants
/// (user profile, control-panel category, property view) are not ported.
fn root_guid_value(body: &[u8]) -> String {
    let guid_item = body.get(1) == Some(&0x80)
        || matches!(body.len(), 18 | 20)
        || body.get(0x18..0x1A) == Some(&[0xEF, 0xBE][..]);
    match body.get(2..18) {
        Some(guid) if guid_item => guids::name_from_guid_bytes(guid),
        _ => "Unknown-0x2e".to_string(),
    }
}

// ─── Network locations 0x41/0x42/0x43/0x46/0x47 ───────────────────────────────

/// `Utils.GetNetworkLocation`: the value is the first code-page string from
/// body[3]. The provider description that may follow (read only when flag
/// 0x80 is set in body[2]) is not part of the value.
fn network_location_value(body: &[u8], codepage: u16) -> String {
    match body.get(3..) {
        Some(tail) if !tail.is_empty() => decode_codepage(tail, codepage)
            .split('\0')
            .next()
            .unwrap_or_default()
            .to_string(),
        _ => "(None)".to_string(),
    }
}

// ─── Document drive (0xFF folder / 0xFC file) ─────────────────────────────────

fn document_drive(body: &[u8]) -> Option<ShellItem> {
    if body.len() < 0x2A || body.get(1) != Some(&0x55) {
        return None;
    }
    let (layout, modified_off, name_off) = match body[0] {
        0xFC => (Layout::DocumentDriveFile, 0x0F, 0x27),
        0xFF if body.len() > 0xD2 && body[0xCF] == 0x05 => {
            (Layout::DocumentDriveFolder, 0x19, 0xD0)
        }
        _ => return None,
    };
    Some(ShellItem {
        modified: read_i64(body, modified_off).and_then(extension::filetime),
        layout: Some(layout),
        ..item(body, utf16z_at(body, name_off))
    })
}

// ─── Archive contents (Windows 11 archive folders) ────────────────────────────

/// Upper bound `DateTime.FromFileTime` accepts (9999-12-31).
const MAX_FILETIME: i64 = 2_650_467_743_999_999_999;

/// `IsArchiveContents`: attributes with the directory bit and no high word,
/// a name and a parent path (ending in `\`) that fit exactly before a NUL
/// terminator with no NUL inside, and a plausible FILETIME.
fn archive_contents(body: &[u8]) -> Option<ShellItem> {
    if body.len() < 0x22 {
        return None;
    }
    let attrs = read_u32(body, 0x02)?;
    if attrs & 0x10 == 0 || attrs > 0xFFFF {
        return None;
    }
    let n = read_u16(body, 0x1A)? as usize;
    let p = read_u16(body, 0x1C)? as usize;
    let end = 0x1E + 2 * (n + p);
    if n == 0 || read_u16(body, end)? != 0 {
        return None;
    }
    let path = body.get(0x1E..end)?;
    if path.chunks_exact(2).any(|c| c == [0, 0]) {
        return None;
    }
    if p > 0 && read_u16(body, 0x1E + 2 * (p - 1))? != u16::from(b'\\') {
        return None;
    }
    let modified = read_i64(body, 0x0E)?;
    if !(0..=MAX_FILETIME).contains(&modified) {
        return None;
    }
    Some(ShellItem {
        modified: extension::filetime(modified),
        layout: Some(Layout::ArchiveContents),
        ..item(body, utf16(&path[2 * p..]))
    })
}

// ─── Zip contents ─────────────────────────────────────────────────────────────

const UNDETERMINED: &str = "!!!Unable to determine value!!!";

/// Zip contents are recognized by layout: a long enough item whose byte 6 is
/// zero or that carries an access-time string at body[0x22], with a `/` at one
/// of the places that time string puts one.
fn is_zip_contents(body: &[u8]) -> bool {
    body.len() > 0x26
        && (body[6] == 0 || has_zip_date(body, 0x22))
        && [0x26, 0x24, 0x18, 0x1A].iter().any(|&o| body[o] == b'/')
}

/// The 20 UTF-16 units at `off` read `00/00/0000  00:00:00` (any digits).
fn has_zip_date(body: &[u8], off: usize) -> bool {
    const PATTERN: &[u8; 20] = b"00/00/0000  00:00:00";
    let Some(region) = body.get(off..off + 40) else {
        return false;
    };
    region.chunks_exact(2).zip(PATTERN).all(|(c, &p)| {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if p == b'0' {
            (u16::from(b'0')..=u16::from(b'9')).contains(&u)
        } else {
            u == u16::from(p)
        }
    })
}

/// `ShellBagZipContents`: two length-prefixed names at body[82] (body[58] in
/// the XP layout, flagged by 0x10 at body[0x12]). The first is the value, the
/// second the parent folder. If a read runs out of the item, upstream retries
/// at body[58] for the value alone; if that runs out too it is not zip contents.
fn zip_contents(body: &[u8]) -> Option<ShellItem> {
    let index = if body.get(0x12) == Some(&0x10) {
        58
    } else {
        82
    };
    let (value, parent_folder) =
        zip_names(body, index, true).or_else(|| zip_names(body, 58, false))?;
    Some(ShellItem {
        parent_folder,
        layout: Some(Layout::ZipContents),
        ..item(body, value)
    })
}

fn zip_names(body: &[u8], index: usize, with_parent: bool) -> Option<(String, Option<String>)> {
    let n1 = read_u16(body, index)? as usize;
    let n2 = read_u16(body, index + 4)? as usize;
    let mut s = index + 8;
    let mut value = UNDETERMINED.to_string();
    if n1 > 0 {
        value = utf16(body.get(s..s + 2 * n1)?);
        s += 2 * n1 + 2;
    }
    let mut parent = None;
    if with_parent && n2 > 0 {
        parent = Some(utf16(body.get(s..s + 2 * n2)?));
    }
    Some((value, parent))
}
