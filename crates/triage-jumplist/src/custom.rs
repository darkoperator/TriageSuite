//! Custom Destinations (`*.customDestinations-ms`) parser.
//!
//! Unlike Automatic Destinations, this is NOT a compound (CFB) file. It is a
//! flat binary: a sequence of *category* chunks, each terminated by the footer
//! signature `0xBABFFBAB` (little-endian bytes `AB FB BF BA`). A category chunk
//! begins with a small fixed header (an optional UTF-16 display name) followed
//! by one or more embedded Shell Link (LNK) structures.
//!
//! Framing is signature-driven, mirroring Eric Zimmerman's `JumpList` library
//! (`Custom/CustomDestination.cs`, `Custom/Entry.cs`):
//!
//! 1. Locate every footer signature; the bytes between consecutive footers
//!    (inclusive of the 4-byte footer) form one category chunk.
//! 2. Within a chunk, locate every embedded LNK by its 20-byte header signature
//!    (`4C 00 00 00` + the LNK class id). Each LNK runs from its own offset to
//!    the next LNK offset, or to the footer position for the final LNK. No LNK
//!    self-length is needed — the next signature / footer bounds it.
//!
//! Leniency: a truncated or garbage tail yields whatever entries parsed so far;
//! only a missing footer or an empty/too-small file errors. Never panics.

use crate::ParseError;

/// Size of the file header that opens the first chunk only.
const FILE_HEADER_SIZE: usize = 12;

/// The footer signature `0xBABFFBAB` as little-endian bytes.
const FOOTER: [u8; 4] = [0xAB, 0xFB, 0xBF, 0xBA];

/// The 20-byte signature that opens every embedded LNK: the 4-byte header size
/// `4C 00 00 00` followed by the 16-byte LNK class id.
const LNK_HEADER: [u8; 20] = [
    0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x46,
];

/// A single embedded Shell Link inside a Custom Destinations file, tagged with
/// the display name of the category (`entry_name`) it was found in. One
/// category may contribute several entries (one per embedded LNK); each is
/// flattened to its own [`CustomEntry`], matching JLECmd's per-LNK CSV rows
/// where `EntryName = entry.Name`.
pub struct CustomEntry {
    /// The category display name (empty when the category header type is not 0).
    pub entry_name: String,
    /// The parsed embedded Shell Link.
    pub lnk: triage_lnk::LnkFile,
}

/// A parsed Custom Destinations file: the flattened list of embedded LNKs.
pub struct CustomDestination {
    pub entries: Vec<CustomEntry>,
}

/// Parse a `customDestinations-ms` file: walk the footer-delimited category
/// chunks, extract each embedded LNK via [`triage_lnk::parse_with_codepage`],
/// and tag it with its category name.
///
/// Errors only when the file is empty, too small (<= 24 bytes), or missing the
/// terminal footer signature. A malformed tail stops cleanly, returning the
/// entries parsed so far (JLECmd leniency). Bounds-checked throughout; never
/// panics.
pub fn parse(data: &[u8], codepage: u16) -> Result<CustomDestination, ParseError> {
    // An empty or footer-less stub carries no extractable categories. The
    // on-disk format routinely produces 24-byte "header + footer, zero
    // categories" files (a valid-but-empty jump list) and occasional tiny
    // header-only fragments. Neither is a parse failure of our extraction:
    // return an empty result rather than erroring, matching JLECmd leniency
    // (it would simply emit no rows for these). Only a file large enough to
    // plausibly hold categories yet *missing* the terminal footer is treated
    // as malformed.
    if data.len() <= 24 {
        return Ok(CustomDestination { entries: vec![] });
    }
    // The file must end with the footer signature.
    if data.get(data.len() - 4..) != Some(&FOOTER[..]) {
        return Err(ParseError::BadFormat("invalid signature (footer missing)"));
    }

    // 1. Find every footer offset.
    let mut footer_offsets = Vec::new();
    let mut index = 0usize;
    while index < data.len() {
        match byte_search(data, &FOOTER, index) {
            Some(lo) => {
                footer_offsets.push(lo);
                index = lo + FOOTER.len();
            }
            None => break,
        }
    }

    // 2. Split into chunks: [chunk_start, footer_offset + 4). Track each chunk's
    //    absolute offset (unused for parsing, but mirrors the reference).
    let mut entries = Vec::new();
    let mut chunk_start = 0usize;
    for &footer_offset in &footer_offsets {
        // chunk_size = footer_offset - chunk_start + 4 (include the footer)
        let chunk_end = footer_offset.saturating_add(4).min(data.len());
        if chunk_end <= chunk_start {
            break;
        }
        let chunk = &data[chunk_start..chunk_end];
        // The first chunk starts with the 12-byte file header (version,
        // number of categories, unknown); later chunks start with their
        // category (JumpList 2026.10).
        let category_offset = if chunk_start == 0 {
            FILE_HEADER_SIZE
        } else {
            0
        };
        // The reference skips chunks <= 30 bytes (no real category payload).
        if chunk.len() > 30 {
            parse_category(chunk, codepage, category_offset, &mut entries);
        }
        chunk_start = chunk_end;
    }

    Ok(CustomDestination { entries })
}

/// Parse one footer-delimited category chunk, appending one [`CustomEntry`] per
/// embedded LNK. A malformed LNK is skipped; parsing continues with the rest.
fn parse_category(chunk: &[u8], codepage: u16, category_offset: usize, out: &mut Vec<CustomEntry>) {
    // Category: CategoryType (u32 at `category_offset`). Type 0 carries a
    // UTF-16 display name: nameLen (i16) characters right after the type,
    // clamped to what the chunk holds. Types 1 (known category) and 2 have
    // no name.
    let category_type = read_u32(chunk, category_offset).unwrap_or(u32::MAX);
    let name_offset = category_offset + 4;
    let mut name = String::new();
    if category_type == 0 {
        if let Some(name_len) = read_u16(chunk, name_offset) {
            let available = chunk.len().saturating_sub(name_offset + 2) / 2;
            let char_count = (name_len as i16).max(0) as usize;
            let start = name_offset + 2;
            if let Some(name_bytes) = chunk.get(start..start + 2 * char_count.min(available)) {
                name = utf16le_until_nul(name_bytes);
            }
        }
    }

    // The footer position bounds the final LNK; LNK signatures past it are
    // not entries.
    let footer_pos = byte_search(chunk, &FOOTER, 0).unwrap_or(chunk.len());

    // Locate every embedded LNK header signature before the footer.
    let mut lnk_offsets = Vec::new();
    let mut index = 0usize;
    while index < chunk.len() {
        match byte_search(chunk, &LNK_HEADER, index) {
            Some(lo) if lo < footer_pos => {
                lnk_offsets.push(lo);
                index = lo + 1; // advance by 1 so we don't re-hit the same offset
            }
            _ => break,
        }
    }

    let last = lnk_offsets.len().saturating_sub(1);
    for (i, &start) in lnk_offsets.iter().enumerate() {
        let end = if i == last {
            footer_pos
        } else {
            // The next shell object starts with its 16-byte class id, which is
            // not part of this LNK (JumpList 2026.10).
            let next = lnk_offsets[i + 1];
            let class_id = &LNK_HEADER[4..];
            match next.checked_sub(class_id.len()) {
                Some(cut) if cut > start && chunk.get(cut..next) == Some(class_id) => cut,
                _ => next,
            }
        };
        if end <= start {
            continue;
        }
        let Some(lnk_bytes) = chunk.get(start..end) else {
            continue;
        };
        if let Ok(lnk) = triage_lnk::parse_with_codepage(lnk_bytes, codepage) {
            out.push(CustomEntry {
                entry_name: name.clone(),
                lnk,
            });
        }
    }
}

/// Decode a UTF-16LE byte slice up to the first NUL terminator, lossily.
fn utf16le_until_nul(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

/// Find the first offset >= `start` where `needle` occurs in `haystack`.
fn byte_search(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || start > haystack.len() - needle.len() {
        return None;
    }
    (start..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Read a little-endian u32 at `off`, bounds-checked.
fn read_u32(d: &[u8], off: usize) -> Option<u32> {
    d.get(off..off.checked_add(4)?)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

/// Read a little-endian u16 at `off`, bounds-checked.
fn read_u16(d: &[u8], off: usize) -> Option<u16> {
    d.get(off..off.checked_add(2)?)
        .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal LNK (header only, no flags) plus its ExtraData terminal.
    fn lnk() -> Vec<u8> {
        let mut b = LNK_HEADER.to_vec();
        b.resize(0x4C, 0);
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    }

    /// A category of type 0 named `name`, holding `n` entries, each one the
    /// 16-byte LNK class id followed by an LNK, then the footer.
    fn category(name: &str, n: u32) -> Vec<u8> {
        let mut b = 0u32.to_le_bytes().to_vec();
        let units: Vec<u16> = name.encode_utf16().collect();
        b.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b.extend_from_slice(&n.to_le_bytes());
        for _ in 0..n {
            b.extend_from_slice(&LNK_HEADER[4..]);
            b.extend(lnk());
        }
        b.extend_from_slice(&FOOTER);
        b
    }

    /// JumpList 2026.10 (c3eeea6d): only the first chunk starts with the
    /// 12-byte file header; later chunks start with their category, so the
    /// second category keeps its name.
    #[test]
    fn categories_after_the_first_keep_their_name() {
        let mut file = vec![2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]; // version, categories, unknown
        file.extend(category("Tasks", 2));
        file.extend(category("Frequent", 1));
        let cd = parse(&file, 1252).unwrap();
        let names: Vec<&str> = cd.entries.iter().map(|e| e.entry_name.as_str()).collect();
        assert_eq!(names, ["Tasks", "Tasks", "Frequent"]);
    }

    /// Category offsets, name lengths and LNK boundaries come from the file:
    /// every truncation and every name length must parse or error, never panic.
    #[test]
    fn custom_parse_is_total() {
        use triage_testkit::boundary::{assert_total, EXTREME_U32};
        let mut file = vec![2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0];
        file.extend(category("Tasks", 2));
        file.extend(category("Frequent", 1));
        let lens: Vec<usize> = (0..=file.len()).collect();
        assert_total("custom truncation", &lens, |n| {
            parse(&file[..n], 1252).is_ok()
        });
        for at in [12usize, 16] {
            assert_total("custom category field", EXTREME_U32, |v| {
                let mut f = file.clone();
                f[at..at + 4].copy_from_slice(&v.to_le_bytes());
                parse(&f, 1252).is_ok()
            });
        }
    }

    /// A name length past the end of the chunk is clamped, not trusted.
    #[test]
    fn oversized_category_name_length_is_clamped() {
        let mut file = vec![2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        let mut cat = category("Tasks", 1);
        cat[4..6].copy_from_slice(&0x7FFFu16.to_le_bytes());
        file.extend(cat);
        let _ = parse(&file, 1252).unwrap();
    }
}
