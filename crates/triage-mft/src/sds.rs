//! `$Secure:$SDS`, as MFT 2026.10.4 reads it (`SDS/Sds.cs`, `SDS/SdsEntry.cs`)
//! and MFTECmd 2026.10.4 writes it (`ProcessSds`, `SdsOut`).
//!
//! The stream is 256 KB data blocks, each followed by a 256 KB mirror of it.
//! An entry is a 0x14-byte header (hash, id, its own offset in the stream,
//! its size including the header) and a self-relative security descriptor;
//! entries are 16-byte aligned and do not cross a block. One row per entry of
//! the data blocks, plus the mirror copy when it differs.

use std::path::Path;

use serde::Serialize;
use triage_core::output::dataset::DotNetBool;

use crate::dotnet::{flags_to_string, SD_CONTROL};
use crate::security::{Acl, SecurityDescriptor};

const BLOCK_SIZE: usize = 0x40000;
const HEADER_SIZE: usize = 0x14;

/// `SdsEntry`: one security descriptor and where it was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdsEntry {
    pub hash: u32,
    pub id: u32,
    /// The entry's own offset field.
    pub offset: u64,
    pub size: u32,
    /// Where the entry was read.
    pub file_offset: u64,
    /// A mirror copy that differs from the primary one.
    pub from_mirror: bool,
    pub descriptor: SecurityDescriptor,
}

/// The entries of a `$SDS`, and the problems skipped on the way.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SdsFile {
    pub entries: Vec<SdsEntry>,
    pub parse_errors: Vec<String>,
}

/// One entry header.
struct Header {
    hash: u32,
    id: u32,
    offset: u64,
    size: u32,
}

fn header_at(bytes: &[u8], at: usize) -> Option<Header> {
    Some(Header {
        hash: read_u32(bytes, at)?,
        id: read_u32(bytes, at.checked_add(4)?)?,
        offset: read_u64(bytes, at.checked_add(8)?)?,
        size: read_u32(bytes, at.checked_add(16)?)?,
    })
}

/// `Sds` ctor: walk each data block (`0, 0x80000, 0x100000, …`) entry by
/// entry, resyncing after a header that is not an entry, and keep a mirror
/// copy that differs.
pub fn parse_sds(bytes: &[u8]) -> SdsFile {
    let mut file = SdsFile::default();
    let len = bytes.len();
    for block in (0..len).step_by(2 * BLOCK_SIZE) {
        let end = block.saturating_add(BLOCK_SIZE).min(len);
        let mut index = block;
        while end.saturating_sub(index) >= HEADER_SIZE {
            let Some(h) = header_at(bytes, index) else {
                break;
            };
            if h.hash == 0 && h.id == 0 && h.offset == 0 && h.size == 0 {
                // The rest of this block is unused.
                break;
            }
            let size = h.size as usize;
            if size < HEADER_SIZE || size > end - index || (h.id > 0 && h.offset != index as u64) {
                file.parse_errors.push(format!(
                    "Bad entry at 0x{index:X} (id 0x{:X}, offset 0x{:X}, size 0x{:X}); looking for the next entry",
                    h.id, h.offset, h.size
                ));
                index = resync(bytes, index + 16, end);
                continue;
            }
            if h.id > 0 {
                add_entry(&mut file, bytes, index, &h, false);
                let mirror = index + BLOCK_SIZE;
                if mirror + size <= len
                    && bytes.get(index..index + size) != bytes.get(mirror..mirror + size)
                {
                    if let Some(m) = header_at(bytes, mirror) {
                        let mirror_size = m.size as usize;
                        if mirror_size >= HEADER_SIZE && mirror + mirror_size <= len {
                            add_entry(&mut file, bytes, mirror, &m, true);
                        }
                    }
                }
            }
            // An id of 0 with a size is a freed entry: skipped this way.
            index += (size + 15) & !15;
        }
    }
    file
}

/// `Sds.AddEntry`: the descriptor after the header, or a parse error when it
/// is too short to be one (T22 Ruling R8 for the exception text).
fn add_entry(file: &mut SdsFile, bytes: &[u8], index: usize, h: &Header, from_mirror: bool) {
    let descriptor = bytes
        .get(index + HEADER_SIZE..index + h.size as usize)
        .and_then(SecurityDescriptor::parse);
    match descriptor {
        Some(descriptor) => file.entries.push(SdsEntry {
            hash: h.hash,
            id: h.id,
            offset: h.offset,
            size: h.size,
            file_offset: index as u64,
            from_mirror,
            descriptor,
        }),
        None => file.parse_errors.push(format!(
            "Security descriptor of entry 0x{:X} at 0x{index:X} could not be parsed: data out of range",
            h.id
        )),
    }
}

/// `Sds.Resync`: the next 16-byte step whose header is self-consistent (an
/// id, its own position as offset, a size that fits the block), else `end`.
fn resync(bytes: &[u8], mut index: usize, end: usize) -> usize {
    while end.saturating_sub(index) >= HEADER_SIZE {
        if let Some(h) = header_at(bytes, index) {
            let size = h.size as usize;
            if h.id > 0 && h.offset == index as u64 && size >= HEADER_SIZE && size <= end - index {
                return index;
            }
        }
        index += 16;
    }
    end
}

/// One `$SDS` CSV row (MFTECmd `SdsOut`, 13 columns).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SdsRecord {
    pub hash: String,
    pub id: u32,
    pub offset: u64,
    pub owner_sid: String,
    pub group_sid: String,
    pub control: String,
    pub sacl_ace_count: i32,
    pub unique_sacl_ace_types: String,
    pub dacl_ace_count: i32,
    pub unique_dacl_ace_types: String,
    pub file_offset: u64,
    pub source_file: String,
    pub from_mirror: DotNetBool,
}

impl SdsEntry {
    /// `SdsEntry.Hash`: the hash's bytes in file order, as hex.
    pub fn hash_text(&self) -> String {
        let b = self.hash.to_le_bytes();
        format!("{:02X}{:02X}{:02X}{:02X}", b[0], b[1], b[2], b[3])
    }

    /// `ProcessSds`: the ACE counts and distinct ACE type names (first-seen
    /// order, joined with `|`) of the SACL when it has bytes and of the DACL
    /// when present; 0 and `""` otherwise.
    pub fn to_record(&self, source: &Path) -> SdsRecord {
        let d = &self.descriptor;
        let (sacl_ace_count, unique_sacl_ace_types) = d
            .sacl()
            .filter(|acl| !acl.raw.is_empty())
            .map_or((0, String::new()), |acl| ace_summary(&acl));
        let (dacl_ace_count, unique_dacl_ace_types) =
            d.dacl().map_or((0, String::new()), |acl| ace_summary(&acl));
        SdsRecord {
            hash: self.hash_text(),
            id: self.id,
            offset: self.offset,
            owner_sid: d.owner_sid(),
            group_sid: d.group_sid(),
            control: flags_to_string(u32::from(d.control()), SD_CONTROL, None, false),
            sacl_ace_count,
            unique_sacl_ace_types,
            dacl_ace_count,
            unique_dacl_ace_types,
            file_offset: self.file_offset,
            source_file: source.to_string_lossy().into_owned(),
            from_mirror: DotNetBool(self.from_mirror),
        }
    }
}

fn ace_summary(acl: &Acl) -> (i32, String) {
    let mut names: Vec<&str> = Vec::new();
    for ace in acl.aces() {
        let name = ace.ace_type();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    (i32::from(acl.ace_count()), names.join("|"))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let b = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let b = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::testutil::{descriptor, sid};

    /// An owner-only descriptor (0x20 bytes): with its header an entry of
    /// 0x34 bytes, so entries sit 0x40 apart.
    fn small_descriptor() -> Vec<u8> {
        let mut d = vec![1, 0];
        d.extend_from_slice(&0x8000_u16.to_le_bytes());
        d.extend_from_slice(&0x14_u32.to_le_bytes());
        d.extend_from_slice(&[0; 12]);
        d.extend_from_slice(&sid(5, &[18]));
        d
    }

    /// Write an entry header plus `sd` at `at`.
    fn put_entry(bytes: &mut Vec<u8>, at: usize, hash: u32, id: u32, sd: &[u8]) {
        let size = 0x14 + sd.len();
        if bytes.len() < at + size {
            bytes.resize(at + size, 0);
        }
        bytes[at..at + 4].copy_from_slice(&hash.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&id.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&(at as u64).to_le_bytes());
        bytes[at + 16..at + 20].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[at + 20..at + size].copy_from_slice(sd);
    }

    fn ids(file: &SdsFile) -> Vec<u32> {
        file.entries.iter().map(|e| e.id).collect()
    }

    #[test]
    fn bad_entry_resyncs_to_next_self_consistent_header() {
        let mut bytes = Vec::new();
        put_entry(&mut bytes, 0, 1, 0x100, &small_descriptor());
        put_entry(&mut bytes, 0x40, 2, 0x101, &small_descriptor());
        put_entry(&mut bytes, 0x80, 3, 0x102, &small_descriptor());
        bytes[0x40..0x54].fill(0xFF);
        bytes.resize(0x100, 0);
        let file = parse_sds(&bytes);
        assert_eq!(ids(&file), [0x100, 0x102]);
        assert_eq!(file.parse_errors.len(), 1, "{:?}", file.parse_errors);
        assert!(
            file.parse_errors[0].starts_with("Bad entry at 0x40 "),
            "{}",
            file.parse_errors[0]
        );
        assert_eq!(file.entries[1].file_offset, 0x80);
    }

    #[test]
    fn differing_mirror_is_kept_from_mirror_true() {
        let mut bytes = Vec::new();
        let mut sd = descriptor();
        sd.resize(0x50, 0);
        put_entry(&mut bytes, 0, 0x32FE_C6CB, 256, &sd);
        let size = 0x14 + sd.len();
        bytes.resize(0x40000 + 0x80, 0);
        let primary = bytes[..size].to_vec();
        bytes[0x40000..0x40000 + size].copy_from_slice(&primary);

        let same = parse_sds(&bytes);
        assert_eq!(ids(&same), [256]);
        assert!(same.parse_errors.is_empty());

        bytes[0x40000 + 0x14 + 0x40] ^= 0xFF;
        let file = parse_sds(&bytes);
        assert_eq!(ids(&file), [256, 256]);
        assert!(!file.entries[0].from_mirror);
        assert!(file.entries[1].from_mirror);
        assert_eq!(file.entries[1].file_offset, 0x40000);
        // The mirror's own header: its offset field names the primary.
        assert_eq!(file.entries[1].offset, 0);
    }

    #[test]
    fn freed_entry_with_id_zero_is_skipped() {
        let mut bytes = Vec::new();
        put_entry(&mut bytes, 0, 7, 0, &small_descriptor());
        put_entry(&mut bytes, 0x40, 8, 0x105, &small_descriptor());
        let file = parse_sds(&bytes);
        assert_eq!(ids(&file), [0x105]);
        assert!(file.parse_errors.is_empty());
    }

    /// The second block (0x80000) is walked too, and the zeros after the
    /// last entry of a block end it.
    #[test]
    fn every_data_block_is_walked() {
        let mut bytes = Vec::new();
        put_entry(&mut bytes, 0, 1, 0x100, &small_descriptor());
        put_entry(&mut bytes, 0x80000, 2, 0x200, &small_descriptor());
        let file = parse_sds(&bytes);
        assert_eq!(ids(&file), [0x100, 0x200]);
        assert_eq!(file.entries[1].file_offset, 0x80000);
    }

    #[test]
    fn short_descriptor_is_a_parse_error() {
        let mut bytes = Vec::new();
        put_entry(&mut bytes, 0, 1, 0x100, &[1, 0, 0, 0x80]);
        bytes.resize(0x40, 0);
        let file = parse_sds(&bytes);
        assert!(file.entries.is_empty());
        assert_eq!(
            file.parse_errors,
            ["Security descriptor of entry 0x100 at 0x0 could not be parsed: data out of range"]
        );
    }

    #[test]
    fn record_renders_hash_control_and_ace_types() {
        let mut bytes = Vec::new();
        put_entry(&mut bytes, 0, 0x32FE_C6CB, 256, &descriptor());
        let file = parse_sds(&bytes);
        let r = file.entries[0].to_record(Path::new("/x/$SDS"));
        assert_eq!(r.hash, "CBC6FE32");
        assert_eq!(r.id, 256);
        assert_eq!(r.owner_sid, "S-1-5-18");
        assert_eq!(r.group_sid, "S-1-5-32-544");
        assert_eq!(r.control, "SeDaclPresent|SeSelfRelative");
        assert_eq!(
            (r.sacl_ace_count, r.unique_sacl_ace_types.as_str()),
            (0, "")
        );
        assert_eq!(
            (r.dacl_ace_count, r.unique_dacl_ace_types.as_str()),
            (1, "AccessAllowed")
        );
        assert_eq!(r.source_file, "/x/$SDS");
        assert_eq!(r.from_mirror, DotNetBool(false));
    }

    #[test]
    fn unique_ace_types_keep_first_seen_order() {
        use crate::security::testutil::{ace, acl};
        let mut sd = descriptor();
        let dacl_at = u32::from_le_bytes(sd[0x10..0x14].try_into().unwrap()) as usize;
        sd.truncate(dacl_at);
        let system = sid(5, &[18]);
        sd.extend_from_slice(&acl(&[
            ace(1, &system),
            ace(0, &system),
            ace(1, &system),
            ace(0x99, &system),
        ]));
        let mut bytes = Vec::new();
        put_entry(&mut bytes, 0, 1, 256, &sd);
        let r = parse_sds(&bytes).entries[0].to_record(Path::new("s"));
        assert_eq!(r.dacl_ace_count, 4);
        assert_eq!(
            r.unique_dacl_ace_types,
            "AccessDenied|AccessAllowed|Unknown"
        );
    }

    /// Row 0 of the DESKTOP capture's `$Secure:$SDS`, as MFTECmd 2026.10.4
    /// writes it, and its row count (that host's evidence only).
    #[test]
    fn desktop_sds_first_row_matches_mftecmd() {
        let path = triage_testkit::captures::find("DESKTOP")
            .map(|c| c.path.join("uploads/ntfs/%5C%5C.%5CC%3A/$Secure%3A$SDS"))
            .unwrap_or_else(|| triage_testkit::captures::root().join("Collection-DESKTOP*"));
        if triage_testkit::skip_if_missing(&path, "DESKTOP $Secure:$SDS") {
            return;
        }
        let file = parse_sds(&std::fs::read(&path).unwrap());
        assert_eq!(file.entries.len(), 2776);
        assert!(file.parse_errors.is_empty(), "{:?}", file.parse_errors);
        let mut w = csv::WriterBuilder::new()
            .has_headers(false)
            .from_writer(Vec::new());
        w.serialize(file.entries[0].to_record(&path)).unwrap();
        let line = String::from_utf8(w.into_inner().unwrap()).unwrap();
        assert_eq!(
            line.trim_end(),
            format!(
                "CBC6FE32,256,0,S-1-5-18,S-1-5-32-544,SeDaclPresent|SeSelfRelative,0,,2,AccessAllowed,0,{},False",
                path.display()
            )
        );
    }
}
