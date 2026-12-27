//! One `**** X ****` section of the `--de` dump per attribute
//! (`Program.cs:2559-3028`), each read from the attribute's own bytes the way
//! its MFT 2026.10.4 class (`Attributes/*.cs`) reads them.
//!
//! Every read that would throw in the upstream class returns `None`, and the
//! attribute then has no section: upstream's record walk catches the throw
//! and leaves the attribute out of `FileRecord.Attributes`, so `--de` never
//! sees it.

use super::ea::ea_lines;
use super::runs::decode_data_runs;
use super::{dotnet_ascii, dotnet_bool, dotnet_flags, dotnet_hex, dotnet_time, dotnet_unicode};
use crate::dotnet::{guid_to_string, NAME_TYPES, SI_FLAGS};
use crate::record::{attribute_type_name, decode_file_name_content, Attribute};
use crate::security::{control_text, de_acl_lines, sid_type_name, SecurityDescriptor};
use triage_core::timestamp::dotnet_ticks_to_recmd_literal;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_OBJECT_ID: u32 = 0x40;
const ATTR_SECURITY_DESCRIPTOR: u32 = 0x50;
const ATTR_VOLUME_NAME: u32 = 0x60;
const ATTR_VOLUME_INFORMATION: u32 = 0x70;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_BITMAP: u32 = 0xB0;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_EA_INFORMATION: u32 = 0xD0;
const ATTR_EA: u32 = 0xE0;
const ATTR_LOGGED_UTILITY_STREAM: u32 = 0x100;

/// `AttributeDataFlag`: no zero member.
const ATTRIBUTE_DATA_FLAGS: &[(u32, &str)] = &[
    (0x0001, "Compressed"),
    (0x4000, "Encrypted"),
    (0x8000, "Sparse"),
];

/// `StandardInfo.Flag2` without its `None` member.
const SI_FLAGS2: &[(u32, &str)] = &[(0x01, "IsCaseSensitive")];

/// `VolumeInformation.VolumeFlag` without its `None` member.
const VOLUME_FLAGS: &[(u32, &str)] = &[
    (0x0001, "IsDirty"),
    (0x0002, "ResizeJournalLogFile"),
    (0x0004, "UpgradeOnNextMount"),
    (0x0008, "MountedOnNt4"),
    (0x0010, "DeleteUsnUnderway"),
    (0x0020, "RepairObjectIDs"),
    (0x8000, "ModifiedByChkDsk"),
];

/// `IndexRoot.IndexFlag.IsLast`.
const INDEX_FLAG_IS_LAST: i32 = 0x2;

/// 1582-10-15 in .NET ticks: where version-1 GUID times count from.
const GREGORIAN_START_TICKS: i64 = 499_163_040_000_000_000;

const REPARSE_TAG_MOUNT_POINT: &str = "MountPoint";
const REPARSE_TAG_SYMBOLIC_LINK: &str = "SymbolicLink";

/// The section `attribute` prints in upstream's `--de`, read from
/// `record_raw[attribute.raw_offset..][..attribute.raw_size]` (the buffer the
/// attribute was decoded from, after fixups).
///
/// Empty for an `$ATTRIBUTE_LIST` (upstream prints nothing for it) and for
/// an attribute whose class constructor would throw: upstream drops such an
/// attribute from the record, so it has no section.
pub fn attribute_lines(record_raw: &[u8], attribute: &Attribute) -> Vec<String> {
    let start = attribute.raw_offset as usize;
    let Some(raw) = start
        .checked_add(attribute.raw_size as usize)
        .and_then(|end| record_raw.get(start..end))
    else {
        return Vec::new();
    };
    section(raw).unwrap_or_default()
}

fn section(raw: &[u8]) -> Option<Vec<String>> {
    let header = Header::read(raw)?;
    let lines = match header.attr_type {
        ATTR_STANDARD_INFORMATION => standard_info(&header)?,
        ATTR_FILE_NAME => file_name(&header)?,
        ATTR_DATA => data_like(&header, "DATA")?,
        ATTR_SECURITY_DESCRIPTOR => security_descriptor(&header)?,
        ATTR_INDEX_ROOT => index_root(&header)?,
        ATTR_INDEX_ALLOCATION => {
            let mut lines = header.info("INDEX ALLOCATION");
            lines.push(String::new());
            lines.extend(non_resident(raw)?);
            lines.push(String::new());
            lines
        }
        ATTR_BITMAP => data_like(&header, "BITMAP")?,
        ATTR_LOGGED_UTILITY_STREAM => {
            let mut lines = header.info("LOGGED UTILITY STREAM");
            lines.push(String::new());
            lines.extend(resident(header.content()?));
            lines.push(String::new());
            lines
        }
        ATTR_OBJECT_ID => object_id(&header)?,
        ATTR_EA => extended_attribute(&header)?,
        ATTR_EA_INFORMATION => ea_information(&header)?,
        ATTR_REPARSE_POINT => reparse_point(&header)?,
        ATTR_VOLUME_INFORMATION => volume_information(&header)?,
        ATTR_VOLUME_NAME => volume_name(&header)?,
        // `AttributeList` prints nothing ("BOOOOOORING"). No other type is
        // ever in a record's attribute list.
        ATTR_ATTRIBUTE_LIST => Vec::new(),
        _ => Vec::new(),
    };
    Some(lines)
}

/// The `Attribute` base constructor's fields.
struct Header<'a> {
    raw: &'a [u8],
    attr_type: u32,
    /// A short, read into an `int`.
    number: i32,
    size: i32,
    resident: bool,
    name_size: u8,
    /// A short cast to the `int` enum: sign-extended.
    data_flag: i32,
    content_length: i32,
    content_offset: i16,
    name: String,
}

impl<'a> Header<'a> {
    fn read(raw: &'a [u8]) -> Option<Self> {
        let name_size = *raw.get(0x09)?;
        let name_offset = read_i16(raw, 0x0A)?;
        let name = if name_size > 0 {
            dotnet_unicode(slice_at(
                raw,
                i64::from(name_offset),
                i64::from(name_size) * 2,
            )?)
        } else {
            String::new()
        };
        Some(Header {
            raw,
            attr_type: read_u32(raw, 0)?,
            number: i32::from(read_i16(raw, 0x0E)?),
            size: read_i32(raw, 0x04)?,
            resident: *raw.get(0x08)? == 0,
            name_size,
            data_flag: i32::from(read_i16(raw, 0x0C)?),
            content_length: read_i32(raw, 0x10)?,
            content_offset: read_i16(raw, 0x14)?,
            name,
        })
    }

    /// `ContentOffset` and `AttributeContentLength` as `Buffer.BlockCopy`
    /// takes them: both in range, or the class throws.
    fn content(&self) -> Option<&'a [u8]> {
        slice_at(
            self.raw,
            i64::from(self.content_offset),
            i64::from(self.content_length),
        )
    }

    /// `DumpAttributeInfo`.
    fn info(&self, description: &str) -> Vec<String> {
        let mut lines = vec![
            format!("**** {description} ****"),
            format!(
                "  Attribute #: 0x{:X}, Size: 0x{:X}, Content size: 0x{:X}, Name size: 0x{:X}, \
                 ContentOffset 0x{:X}. Resident: {}",
                self.number,
                self.size,
                self.content_length,
                self.name_size,
                self.content_offset,
                dotnet_bool(self.resident),
            ),
        ];
        if self.data_flag > 0 {
            lines.push(format!(
                "  Attribute flags: {}",
                dotnet_flags(self.data_flag as u32, ATTRIBUTE_DATA_FLAGS, None)
            ));
        }
        if !self.name.is_empty() {
            lines.push(format!("  Name: {}", self.name));
        }
        lines
    }
}

/// The four time lines of a `$STANDARD_INFORMATION`, `$FILE_NAME` or index
/// entry, from raw FILETIMEs.
fn time_lines(times: [i64; 4]) -> Vec<String> {
    let [created, modified, record, accessed] = times.map(dotnet_time);
    vec![
        format!("  Created On:         {created}"),
        format!("  Modified On:        {modified}"),
        format!("  Record Modified On: {record}"),
        format!("  Last Accessed On:   {accessed}"),
    ]
}

/// `StandardInfo.Flag` (also a `$FILE_NAME`'s and an index entry's flags).
fn si_flags(flags: i32) -> String {
    dotnet_flags(flags as u32, SI_FLAGS, Some("None"))
}

/// `NameTypes`, a `[Flags]` enum whose zero member is `Posix`.
fn name_type(name_type: u8) -> String {
    dotnet_flags(u32::from(name_type), NAME_TYPES, Some("Posix"))
}

/// `StandardInfo` ctor, then `:2664-2678`.
fn standard_info(header: &Header) -> Option<Vec<String>> {
    let raw = header.raw;
    let times = [
        read_i64(raw, 0x18)?,
        read_i64(raw, 0x20)?,
        read_i64(raw, 0x28)?,
        read_i64(raw, 0x30)?,
    ];
    let flags = read_i32(raw, 0x38)?;
    let max_version = read_i32(raw, 0x3C)?;
    let flags2 = read_i32(raw, 0x40)?;
    let class_id = read_i32(raw, 0x44)?;
    let (owner_id, security_id, quota, usn) = if raw.len() <= 0x48 {
        (0, 0, 0, 0)
    } else {
        (
            read_i32(raw, 0x48)?,
            read_i32(raw, 0x4C)?,
            read_i32(raw, 0x50)?,
            read_i64(raw, 0x58)?,
        )
    };
    let mut lines = header.info("STANDARD INFO");
    lines.push(format!(
        "  Flags: {}, Max Version: 0x{max_version:X}, Flags 2: {}, Class Id: 0x{class_id:X}, \
         Owner Id: 0x{owner_id:X}, Security Id: 0x{security_id:X}, Quota charged: 0x{quota:X}, \
         Update sequence #: 0x{usn:X}",
        si_flags(flags),
        dotnet_flags(flags2 as u32, SI_FLAGS2, Some("None")),
    ));
    lines.push(String::new());
    lines.extend(time_lines(times));
    lines.push(String::new());
    Some(lines)
}

/// `FileName` ctor (the content runs from the content offset to the end of
/// the attribute), then `:2680-2699`.
fn file_name(header: &Header) -> Option<Vec<String>> {
    let start = usize::try_from(header.content_offset).ok()?;
    let info = decode_file_name_content(header.raw.get(start..)?)?;
    let mut lines = header.info("FILE NAME");
    lines.push(String::new());
    lines.push(format!("  File name: {}", info.name));
    lines.push(format!(
        "  Flags: {}, Name Type: {}, Reparse Value: 0x{:X}, Physical Size: 0x{:X}, \
         Logical Size: 0x{:X}",
        si_flags(info.flags),
        name_type(info.name_type),
        info.reparse_value,
        info.physical_size,
        info.logical_size,
    ));
    lines.push(format!(
        "  Parent Entry-seq #: 0x{:X}-0x{:X}",
        info.parent_entry, info.parent_sequence
    ));
    lines.push(String::new());
    lines.extend(time_lines([
        info.created,
        info.modified,
        info.record_changed,
        info.accessed,
    ]));
    lines.push(String::new());
    Some(lines)
}

/// `Data` and `Bitmap`: resident content, or the non-resident header.
fn data_like(header: &Header, description: &str) -> Option<Vec<String>> {
    let body = if header.resident {
        resident(header.content()?)
    } else {
        non_resident(header.raw)?
    };
    let mut lines = header.info(description);
    lines.push(String::new());
    lines.extend(body);
    lines.push(String::new());
    Some(lines)
}

/// `DumpResidentData`.
fn resident(data: &[u8]) -> Vec<String> {
    vec![
        "  Resident Data".to_string(),
        String::new(),
        format!("  Data: {}", dotnet_hex(data)),
        String::new(),
        format!("    ASCII:   {}", dotnet_ascii(data)),
        format!("    UNICODE: {}", dotnet_unicode(data)),
    ]
}

/// `NonResidentData` ctor over the whole attribute, then
/// `DumpNonResidentData`.
fn non_resident(raw: &[u8]) -> Option<Vec<String>> {
    let starting_vcn = read_u64(raw, 0x10)?;
    let ending_vcn = read_u64(raw, 0x18)?;
    let runs_offset = usize::from(read_u16(raw, 0x20)?);
    let allocated = read_u64(raw, 0x28)?;
    let actual = read_u64(raw, 0x30)?;
    let initialized = read_u64(raw, 0x38)?;
    let mut lines = vec![
        "  Non-Resident Data".to_string(),
        format!(
            "  Starting Virtual Cluster #: 0x{starting_vcn:X}, Ending Virtual Cluster #: \
             0x{ending_vcn:X}, Allocated Size: 0x{allocated:X}, Actual Size: 0x{actual:X}, \
             Initialized Size: 0x{initialized:X} "
        ),
        String::new(),
        "  DataRuns Entries (Cluster offset -> # of clusters)".to_string(),
    ];
    for run in decode_data_runs(raw.get(runs_offset..).unwrap_or_default()) {
        lines.push(format!(
            "  {:<32} ->      0x{:X}",
            format!("0x{:X}", run.cluster_offset),
            run.clusters as u64
        ));
    }
    Some(lines)
}

/// One `IndexEntry`, from a whole index entry (`IndexEntry.FromEntry`).
struct IndexEntry {
    reference: (u64, u16),
    parent: Option<(u64, u16)>,
    times: [i64; 4],
    physical_size: u64,
    logical_size: u64,
    flags: i32,
    reparse_value: i32,
    name_type: u8,
    name: Option<String>,
}

/// `IndexEntry.FromEntry`: the file reference, then the private constructor
/// over the rest. An entry flagged last, or whose key is 0x10 or at most
/// 0x40 bytes, keeps only its reference.
fn index_entry(entry: &[u8]) -> Option<IndexEntry> {
    let reference = read_reference(entry, 0)?;
    let rest = entry.get(8..)?;
    let key_size = read_i16(rest, 2)?;
    let flags = read_i32(rest, 4)?;
    let mut decoded = IndexEntry {
        reference,
        parent: None,
        times: [0; 4],
        physical_size: 0,
        logical_size: 0,
        flags: 0,
        reparse_value: 0,
        name_type: 0,
        name: None,
    };
    if flags & INDEX_FLAG_IS_LAST == INDEX_FLAG_IS_LAST || key_size <= 0x40 {
        // `key_size <= 0x40` covers upstream's separate 0x10 check.
        return Some(decoded);
    }
    decoded.parent = Some(read_reference(rest, 8)?);
    decoded.times = [
        read_i64(rest, 16)?,
        read_i64(rest, 24)?,
        read_i64(rest, 32)?,
        read_i64(rest, 40)?,
    ];
    decoded.physical_size = read_u64(rest, 48)?;
    decoded.logical_size = read_u64(rest, 56)?;
    decoded.flags = read_i32(rest, 64)?;
    decoded.reparse_value = read_i32(rest, 68)?;
    let name_length = *rest.get(72)?;
    decoded.name_type = *rest.get(73)?;
    decoded.name = Some(dotnet_unicode(slice_at(
        rest,
        74,
        i64::from(name_length) * 2,
    )?));
    Some(decoded)
}

/// `IndexRoot.CollationTypes.ToString()`.
fn collation_name(value: i32) -> String {
    let name = match value {
        0x00 => "Binary",
        0x01 => "Filename",
        0x02 => "Unicode",
        0x10 => "NtOfsUlong",
        0x11 => "NtOfsSid",
        0x12 => "NtOfsSecurityHash",
        0x13 => "NtOfsUlongs",
        _ => return value.to_string(),
    };
    name.to_string()
}

/// `IndexRoot` ctor over the whole attribute, then `:2768-2804`.
fn index_root(header: &Header) -> Option<Vec<String>> {
    let raw = header.raw;
    let start = usize::try_from(header.content_offset).ok()?;
    let indexed_type = read_i32(raw, start)?;
    let collation = read_i32(raw, start + 4)?;
    let entry_size = read_i32(raw, start + 8)?;
    let cluster_blocks = read_i32(raw, start + 12)?;
    // OffsetToFirstIndexEntry, TotalSizeOfIndexEntries and
    // AllocatedSizeOfEntries, then the flags byte and 3 bytes of padding.
    read_i32(raw, start + 24)?;
    raw.get(start + 28)?;
    let mut index = start + 32;
    let mut entries = Vec::new();
    while index <= raw.len() && raw.len() - index >= 10 {
        let size = read_i16(raw, index + 8)?;
        if size <= 0x10 {
            // 0x10 is the last entry; anything smaller is damage.
            break;
        }
        let left = raw.len() - index;
        // `(short)(rawBytes.Length - index)`: past 32 KB it goes negative
        // and upstream throws.
        let size = if size as usize > left {
            i16::try_from(left).ok()?
        } else {
            size
        };
        let size = usize::try_from(size).ok()?;
        entries.push(index_entry(raw.get(index..index + size)?)?);
        index += size;
    }

    let mut lines = header.info("INDEX ROOT");
    lines.push(String::new());
    lines.push(format!(
        "  Indexed Attribute Type: {} Entry Size: 0x{entry_size:X} Number Cluster Blocks: \
         0x{cluster_blocks:X} Collation Type: {} Index entries count: 0x{:X}",
        attribute_type_name(indexed_type as u32),
        collation_name(collation),
        entries.len(),
    ));
    lines.push("  FileInfo Records Entries".to_string());
    for entry in &entries {
        lines.push(format!(
            "  File name: {}",
            entry.name.as_deref().unwrap_or("null")
        ));
        lines.push(format!(
            "  Flags: {}, Name Type: {}, Reparse Value: 0x{:X}, Physical Size: 0x{:X}, \
             Logical Size: 0x{:X}",
            si_flags(entry.flags),
            name_type(entry.name_type),
            entry.reparse_value,
            entry.physical_size,
            entry.logical_size,
        ));
        let (entry_number, sequence) = entry.reference;
        lines.push(format!("  Entry-seq #: 0x{entry_number:X}-0x{sequence:X}"));
        if let Some((parent, parent_sequence)) = entry.parent {
            lines.push(format!(
                "  Parent Entry-seq #: 0x{parent:X}-0x{parent_sequence:X}"
            ));
        }
        lines.push(String::new());
        lines.extend(time_lines(entry.times));
        lines.push(String::new());
    }
    lines.push(String::new());
    Some(lines)
}

/// `GetDateTimeOffsetFromGuid`: the GUID's first 8 bytes with the version
/// nibble cleared, as 100ns ticks since 1582-10-15. The mask keeps the sum
/// within .NET's range, so a time always exists.
fn guid_time(guid: &[u8; 16]) -> Option<String> {
    let mut timestamp = [0u8; 8];
    timestamp.copy_from_slice(guid.get(..8)?);
    timestamp[7] &= 0x0F;
    let ticks = i64::from_le_bytes(timestamp).checked_add(GREGORIAN_START_TICKS)?;
    dotnet_ticks_to_recmd_literal(i128::from(ticks))
}

/// The last group of a GUID's text, as `aa:bb:cc:dd:ee:ff`.
fn guid_mac(guid: &str) -> String {
    let last = guid.rsplit('-').next().unwrap_or_default();
    last.as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect::<Vec<_>>()
        .join(":")
}

fn guid_at(content: &[u8], offset: usize) -> Option<[u8; 16]> {
    content
        .get(offset..offset.checked_add(16)?)?
        .try_into()
        .ok()
}

/// `ObjectId_` ctor, then `:2826-2890`. Upstream reads the birth volume id at
/// 0x0A (not 0x10) and takes the birth volume id's MAC and time from the
/// birth object id; both are kept.
fn object_id(header: &Header) -> Option<Vec<String>> {
    let content = header.content()?;
    let object = guid_at(content, 0)?;
    let (birth_volume, birth_object, domain) = if content.len() == 16 {
        ([0u8; 16], [0u8; 16], [0u8; 16])
    } else {
        (
            guid_at(content, 0x0A)?,
            guid_at(content, 0x20)?,
            guid_at(content, 0x30)?,
        )
    };
    let object_text = guid_to_string(&object);
    let birth_object_text = guid_to_string(&birth_object);
    let mut lines = header.info("OBJECT ID");
    lines.push(String::new());
    lines.push(format!("  Object Id:            {object_text}"));
    lines.push(format!(
        "    Object Id MAC:        {}",
        guid_mac(&object_text)
    ));
    // `objectIdCreatedOn.Year < 3000`; the literal starts with the year.
    if let Some(created) = guid_time(&object).filter(|t| t.as_str() < "3000") {
        lines.push(format!("    Object Id Created On: {created}"));
    }
    lines.push(String::new());
    lines.push(format!(
        "  Birth Volume Id:      {}",
        guid_to_string(&birth_volume)
    ));
    if birth_object != [0u8; 16] {
        lines.push(format!(
            "    Birth Volume Id MAC:      {}",
            guid_mac(&birth_object_text)
        ));
        lines.push(format!(
            "  Birth Volume Id Created On: {}",
            guid_time(&birth_object).unwrap_or_else(|| "null".into())
        ));
    }
    lines.push(String::new());
    lines.push(format!("  Birth Object Id:      {birth_object_text}"));
    lines.push(format!(
        "  Domain Id:            {}",
        guid_to_string(&domain)
    ));
    lines.push(String::new());
    Some(lines)
}

/// `SecurityDescriptor` ctor, then `:2717-2766`. A non-resident descriptor
/// has no `SecurityInfo`, and upstream's loop `continue`s after the header
/// and a blank line.
fn security_descriptor(header: &Header) -> Option<Vec<String>> {
    let mut lines = header.info("SECURITY DESCRIPTOR");
    lines.push(String::new());
    if !header.resident {
        non_resident(header.raw)?;
        return Some(lines);
    }
    let content = header.content()?;
    let sd = SecurityDescriptor::parse(content)?;
    let owner = sd.owner_sid();
    let group = sd.group_sid();
    lines.extend([
        "  Security Information".to_string(),
        format!("    Revision: 0x{:X}", sd.revision()),
        format!("    Control:  {}", control_text(sd.control(), ", ")),
        String::new(),
        format!("    Owner Offset:   0x{:X}", sd.owner_offset()),
        format!("    Owner SID:      {owner}"),
        format!("    Owner SID Type: {}", sid_type_name(&owner)),
        String::new(),
        format!("    Group Offset:   0x{:X}", sd.group_offset()),
        format!("    Group SID:      {group}"),
        format!("    Group SID Type: {}", sid_type_name(&group)),
    ]);
    if let Some(dacl) = sd.dacl() {
        lines.push(String::new());
        lines.push(format!("    Dacl Offset:    0x{:X}", sd.dacl_offset()));
        lines.extend(de_acl_lines(&dacl));
    }
    if let Some(sacl) = sd.sacl() {
        lines.push(String::new());
        lines.push(format!("    Sacl Offset:    0x{:X}", sd.sacl_offset()));
        lines.extend(de_acl_lines(&sacl));
    }
    lines.push(String::new());
    lines.extend(resident(content));
    lines.push(String::new());
    Some(lines)
}

/// `ExtendedAttribute` ctor and `:2892-2987`.
fn extended_attribute(header: &Header) -> Option<Vec<String>> {
    let body = ea_lines(header.content()?);
    if body.is_empty() {
        // Upstream's constructor threw: no section.
        return None;
    }
    let mut lines = header.info("EXTENDED ATTRIBUTE");
    lines.push(String::new());
    lines.extend(body);
    lines.push(String::new());
    Some(lines)
}

/// `ExtendedAttributeInformation` ctor and `:2989-2996`.
fn ea_information(header: &Header) -> Option<Vec<String>> {
    let content = header.content()?;
    let ea_size = read_i16(content, 0)?;
    let need_ea = read_i16(content, 2)?;
    let ea_data = read_i32(content, 4)?;
    let mut lines = header.info("EXTENDED ATTRIBUTE INFORMATION");
    lines.push(String::new());
    lines.push(format!(
        "  Ea Size: 0x{ea_size:X}, Number Of Extended Attributes With Need Ea Set: \
         0x{need_ea:X} Size Of Ea Data: 0x{ea_data:X} "
    ));
    lines.push(String::new());
    Some(lines)
}

/// `ReparsePoint.ReparsePointTag` for a tag value; an unlisted tag leaves
/// the property at its default, `ReservedZero`.
fn reparse_tag_name(tag: u32) -> &'static str {
    match tag {
        0x0000_0001 => "ReservedOne",
        0x0000_0002 => "ReservedTwo",
        0x8000_0005 => "DriverExtender",
        0x8000_0006 => "HierarchicalStorageManager2",
        0x8000_0007 => "SisFilterDriver",
        0x8000_0008 => "Wim",
        0x8000_0009 => "Csv",
        0x8000_000A => "DistributedFileSystem",
        0x8000_000B => "FilterManagerTestHarness",
        0x8000_0012 => "DistributedFileSystemR",
        0xA000_0003 => REPARSE_TAG_MOUNT_POINT,
        0xA000_000C => REPARSE_TAG_SYMBOLIC_LINK,
        0xC000_0004 => "HierarchicalStorageManager",
        0x8000_0013 => "DeDupe",
        0x8000_0014 => "Nfs",
        0x8000_0015 => "FilePlaceHolder",
        0x8000_0017 => "Wof",
        0x8000_0018 => "Wci",
        0x8000_0019 | 0xA000_0019 => "GlobalReparse",
        0x8000_001B => "AppExeCLink",
        0x8000_001E => "Hfs",
        0x8000_0020 => "Unhandled",
        0x8000_0021 => "OneDrive",
        0x9000_001A => "Cloud",
        0x9000_101A => "CloudRoot",
        0x9000_201A => "CloudOnDemand",
        0x9000_301A => "CloudRootOnDemand",
        0x9000_001C => "Gvfs",
        0xA000_0010 => "IisCache",
        0xA000_001D => "LxSymLink",
        0xA000_001F => "WciTombstone",
        0xA000_0022 => "GvfsTombstone",
        0xC000_0014 => "AppXStrim",
        _ => "ReservedZero",
    }
}

/// `ReparsePoint` ctor: (substitute name, print name, tag name).
fn reparse_names(header: &Header) -> Option<(String, String, &'static str)> {
    if header.content_length == 0 || header.content_length == 8 {
        return Some((String::new(), String::new(), "ReservedZero"));
    }
    let content = header.content()?;
    let tag = reparse_tag_name(read_u32(content, 0)?);
    let mut sub_offset = read_i16(content, 8)?;
    let sub_size = read_i16(content, 10)?;
    if sub_size == 0 {
        let print = dotnet_ascii(content.get(0x0C..)?);
        return Some((String::new(), print.trim_matches('\0').to_string(), tag));
    }
    let mut print_offset = read_i16(content, 12)?;
    let print_size = read_i16(content, 14)?;
    if tag != REPARSE_TAG_SYMBOLIC_LINK && tag != REPARSE_TAG_MOUNT_POINT {
        return Some((String::new(), String::new(), tag));
    }
    if tag == REPARSE_TAG_SYMBOLIC_LINK {
        read_i32(content, 16)?;
        sub_offset = sub_offset.wrapping_add(4);
    }
    let mut substitute = String::new();
    if sub_size > 0 {
        sub_offset = if sub_offset == 0 { 0x10 } else { 0x14 };
        substitute = dotnet_unicode(slice_at(
            content,
            i64::from(sub_offset),
            i64::from(sub_size),
        )?);
    }
    let mut print = String::new();
    if print_size > 0 {
        // `(short)(subNameOffset + …)`: the sum wraps to 16 bits.
        print_offset = if print_offset == 0 {
            sub_offset.wrapping_add(sub_size)
        } else {
            sub_offset.wrapping_add(print_offset)
        };
        print = dotnet_unicode(slice_at(
            content,
            i64::from(print_offset),
            i64::from(print_size),
        )?);
    }
    Some((substitute, print, tag))
}

/// `:2992-2999`.
fn reparse_point(header: &Header) -> Option<Vec<String>> {
    let (substitute, print, tag) = reparse_names(header)?;
    let mut lines = header.info("REPARSE POINT");
    lines.push(String::new());
    lines.push(format!(
        "  Substitute Name: {substitute} Print Name: {print} Tag: {tag}"
    ));
    lines.push(String::new());
    Some(lines)
}

/// `VolumeInformation` ctor: it reads from the content offset of the whole
/// attribute, whatever the content length says.
fn volume_information(header: &Header) -> Option<Vec<String>> {
    let raw = header.raw;
    let start = usize::try_from(header.content_offset).ok()?;
    let unknown = raw.get(start..start + 8)?;
    let major = *raw.get(start + 8)?;
    let minor = *raw.get(start + 9)?;
    let flags = i32::from(read_i16(raw, start + 0x0A)?);
    let mut lines = header.info("VOLUME INFORMATION");
    lines.push(String::new());
    lines.push(format!(
        "  Volume Flags: {} Major Version: 0x{major:X} Minor Version: 0x{minor:X} Unknown \
         Bytes: {} ",
        dotnet_flags(flags as u32, VOLUME_FLAGS, Some("None")),
        dotnet_hex(unknown),
    ));
    lines.push(String::new());
    Some(lines)
}

/// `VolumeName` ctor: UTF-16 from the content offset to the end of the
/// attribute (padding included), trailing NULs trimmed.
fn volume_name(header: &Header) -> Option<Vec<String>> {
    let start = usize::try_from(header.content_offset).ok()?;
    let name = dotnet_unicode(header.raw.get(start..)?);
    let mut lines = header.info("VOLUME NAME");
    lines.push(String::new());
    lines.push(format!("  Volume Name: {}", name.trim_end_matches('\0')));
    lines.push(String::new());
    Some(lines)
}

/// `bytes[offset..offset + len]` when all of it is in range; negative values
/// are out of range, as `Buffer.BlockCopy` and `GetString` reject them.
fn slice_at(bytes: &[u8], offset: i64, len: i64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    read_array(bytes, offset).map(u16::from_le_bytes)
}

fn read_i16(bytes: &[u8], offset: usize) -> Option<i16> {
    read_array(bytes, offset).map(i16::from_le_bytes)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    read_array(bytes, offset).map(u32::from_le_bytes)
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    read_array(bytes, offset).map(i32::from_le_bytes)
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    read_array(bytes, offset).map(u64::from_le_bytes)
}

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    read_array(bytes, offset).map(i64::from_le_bytes)
}

/// `MftEntryInfo`: a 48-bit entry number and a 16-bit sequence number.
fn read_reference(bytes: &[u8], offset: usize) -> Option<(u64, u16)> {
    let low = u64::from(read_u32(bytes, offset)?);
    let high = u64::from(read_u16(bytes, offset.checked_add(4)?)?);
    Some((low | (high << 32), read_u16(bytes, offset.checked_add(6)?)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::parse_file_record;
    use crate::record::testutil::{build_record, resident_attribute, standard_info_content};

    const TIME: &str = "2019-04-17 18:40:00.0000000";

    /// The sections of a record built from `attributes`, one per attribute.
    fn sections(attributes: &[Vec<u8>]) -> Vec<Vec<String>> {
        let mut raw = build_record(attributes);
        let record = parse_file_record(&mut raw, 0);
        assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
        record
            .attributes
            .iter()
            .map(|a| attribute_lines(&raw, a))
            .collect()
    }

    fn put(raw: &mut [u8], at: usize, bytes: &[u8]) {
        raw[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A non-resident attribute with no name and `runs` at 0x40.
    fn non_resident(attr_type: u32, runs: &[u8]) -> Vec<u8> {
        let size = (0x40 + runs.len()).div_ceil(8) * 8;
        let mut a = vec![0u8; size];
        put(&mut a, 0, &attr_type.to_le_bytes());
        put(&mut a, 4, &(size as u32).to_le_bytes());
        a[0x08] = 1;
        put(&mut a, 0x0A, &0x40u16.to_le_bytes());
        put(&mut a, 0x18, &0x8Bu64.to_le_bytes());
        put(&mut a, 0x20, &0x40u16.to_le_bytes());
        put(&mut a, 0x28, &0x8C000u64.to_le_bytes());
        put(&mut a, 0x30, &0x8B123u64.to_le_bytes());
        put(&mut a, 0x38, &0x8B123u64.to_le_bytes());
        put(&mut a, 0x40, runs);
        a
    }

    fn times(label_value: &str) -> Vec<String> {
        [
            "  Created On:         ",
            "  Modified On:        ",
            "  Record Modified On: ",
            "  Last Accessed On:   ",
        ]
        .iter()
        .map(|label| format!("{label}{label_value}"))
        .collect()
    }

    #[test]
    fn standard_info_header_line_matches_mftecmd() {
        let mut content = standard_info_content(0x48);
        content[0x20..0x24].copy_from_slice(&0x2000_0006u32.to_le_bytes());
        content[0x34..0x38].copy_from_slice(&0x101u32.to_le_bytes());
        content[0x40..0x48].copy_from_slice(&0u64.to_le_bytes());
        let section = &sections(&[resident_attribute(0x10, "", &content)])[0];
        let mut expected = vec![
            "**** STANDARD INFO ****".to_string(),
            "  Attribute #: 0x0, Size: 0x60, Content size: 0x48, Name size: 0x0, \
             ContentOffset 0x18. Resident: True"
                .to_string(),
            "  Flags: Hidden, System, IsIndexView, Max Version: 0x0, Flags 2: None, Class Id: 0x0, \
             Owner Id: 0x0, Security Id: 0x101, Quota charged: 0x0, Update sequence #: 0x0"
                .to_string(),
            String::new(),
        ];
        expected.extend(times(TIME));
        expected.push(String::new());
        assert_eq!(section, &expected);
    }

    #[test]
    fn empty_index_root_prints_nulls() {
        // The DESKTOP `$Secure` `$SDH` root: a view index whose only entry is
        // the last one (no key), 0x18 bytes long.
        let mut content = vec![0u8; 0x38];
        put(&mut content, 0x04, &0x12u32.to_le_bytes());
        put(&mut content, 0x08, &0x1000u32.to_le_bytes());
        put(&mut content, 0x0C, &1u32.to_le_bytes());
        put(&mut content, 0x10, &0x10u32.to_le_bytes());
        put(&mut content, 0x14, &0x28u32.to_le_bytes());
        put(&mut content, 0x18, &0x28u32.to_le_bytes());
        put(&mut content, 0x28, &0x18u16.to_le_bytes());
        put(&mut content, 0x2C, &2u32.to_le_bytes());
        let section = &sections(&[resident_attribute(0x90, "$SDH", &content)])[0];
        let mut expected = vec![
            "**** INDEX ROOT ****".to_string(),
            "  Attribute #: 0x0, Size: 0x58, Content size: 0x38, Name size: 0x4, \
             ContentOffset 0x20. Resident: True"
                .to_string(),
            "  Name: $SDH".to_string(),
            String::new(),
            "  Indexed Attribute Type: Unused Entry Size: 0x1000 Number Cluster Blocks: 0x1 \
             Collation Type: NtOfsSecurityHash Index entries count: 0x1"
                .to_string(),
            "  FileInfo Records Entries".to_string(),
            "  File name: null".to_string(),
            "  Flags: None, Name Type: Posix, Reparse Value: 0x0, Physical Size: 0x0, \
             Logical Size: 0x0"
                .to_string(),
            "  Entry-seq #: 0x0-0x0".to_string(),
            String::new(),
        ];
        expected.extend(times("null"));
        expected.extend([String::new(), String::new()]);
        assert_eq!(section, &expected);
    }

    #[test]
    fn attribute_list_prints_nothing() {
        let section = &sections(&[resident_attribute(0x20, "", &[0u8; 0x20])])[0];
        assert!(section.is_empty(), "{section:?}");
    }

    #[test]
    fn non_resident_data_prints_vcns_sizes_and_runs() {
        let runs = [0x31, 0x89, 0x37, 0xFB, 0x00, 0x11, 0x01, 0x92, 0x00];
        let section = &sections(&[non_resident(0x80, &runs)])[0];
        assert_eq!(
            section,
            &[
                "**** DATA ****",
                "  Attribute #: 0x0, Size: 0x50, Content size: 0x0, Name size: 0x0, \
                 ContentOffset 0x0. Resident: False",
                "",
                "  Non-Resident Data",
                "  Starting Virtual Cluster #: 0x0, Ending Virtual Cluster #: 0x8B, Allocated Size: \
                 0x8C000, Actual Size: 0x8B123, Initialized Size: 0x8B123 ",
                "",
                "  DataRuns Entries (Cluster offset -> # of clusters)",
                "  0xFB37                           ->      0x89",
                "  0xFFFFFFFFFFFFFF92               ->      0x1",
                "",
            ]
        );
    }

    #[test]
    fn resident_zone_identifier_keeps_its_crlf() {
        let zone = b"[ZoneTransfer]\r\nZoneId=3\r\n";
        let section = &sections(&[resident_attribute(0x80, "Zone.Identifier", zone)])[0];
        assert_eq!(section[2], "  Name: Zone.Identifier");
        assert_eq!(section[4], "  Resident Data");
        assert_eq!(
            section[6],
            "  Data: 5B-5A-6F-6E-65-54-72-61-6E-73-66-65-72-5D-0D-0A-5A-6F-6E-65-49-64-3D-33-0D-0A"
        );
        assert_eq!(section[8], "    ASCII:   [ZoneTransfer]\r\nZoneId=3\r\n");
        assert!(section[9].starts_with("    UNICODE: "));
        assert_eq!(section.len(), 11);
    }

    #[test]
    fn negative_header_fields_print_in_their_own_width() {
        // Attribute number -1 is an int (sign-extended short): 8 digits.
        let mut a = resident_attribute(0x80, "", b"x");
        a[0x0E..0x10].copy_from_slice(&(-1i16).to_le_bytes());
        // Compressed: printed; sparse (0x8000) is a negative short and is
        // not, as upstream's `AttributeDataFlag > 0` check skips it.
        a[0x0C..0x0E].copy_from_slice(&1u16.to_le_bytes());
        let mut sparse = resident_attribute(0x80, "", b"y");
        sparse[0x0C..0x0E].copy_from_slice(&0x8001u16.to_le_bytes());
        let all = sections(&[a, sparse]);
        assert_eq!(
            all[0][1],
            "  Attribute #: 0xFFFFFFFF, Size: 0x20, Content size: 0x1, Name size: 0x0, \
             ContentOffset 0x18. Resident: True"
        );
        assert_eq!(all[0][2], "  Attribute flags: Compressed");
        assert_eq!(all[1][2], "");
    }

    #[test]
    fn a_section_whose_class_would_throw_is_left_out() {
        // A `$VOLUME_INFORMATION` whose content offset is past its end: the
        // record walk keeps it (no column reads it), but upstream's
        // `VolumeInformation` constructor throws, so `--de` never sees it.
        let mut volume = resident_attribute(0x70, "", &[0u8; 0x0C]);
        volume[0x14..0x16].copy_from_slice(&0x7FF0u16.to_le_bytes());
        let mut raw = build_record(&[volume]);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(record.attributes.len(), 1);
        assert!(attribute_lines(&raw, &record.attributes[0]).is_empty());
        // An attribute pointing outside its buffer prints nothing.
        let mut raw = build_record(&[resident_attribute(0x80, "", b"abc")]);
        let record = parse_file_record(&mut raw, 0);
        let mut moved = record.attributes[0].clone();
        moved.raw_offset = 0x3F0;
        assert!(attribute_lines(&raw, &moved).is_empty());
    }

    #[test]
    fn security_descriptor_section_matches_mftecmd() {
        use crate::security::{sid_type_name, testutil::descriptor};
        let content = descriptor();
        let section = &sections(&[resident_attribute(0x50, "", &content)])[0];
        let head: Vec<&str> = section.iter().take(16).map(String::as_str).collect();
        let group_type = format!("    Group SID Type: {}", sid_type_name("S-1-5-32-544"));
        assert_eq!(
            head,
            [
                "**** SECURITY DESCRIPTOR ****",
                "  Attribute #: 0x0, Size: 0x68, Content size: 0x4C, Name size: 0x0, \
                 ContentOffset 0x18. Resident: True",
                "",
                "  Security Information",
                "    Revision: 0x1",
                "    Control:  SeDaclPresent, SeSelfRelative",
                "",
                "    Owner Offset:   0x14",
                "    Owner SID:      S-1-5-18",
                "    Owner SID Type: LocalSystem",
                "",
                "    Group Offset:   0x20",
                "    Group SID:      S-1-5-32-544",
                group_type.as_str(),
                "",
                "    Dacl Offset:    0x30",
            ]
        );
        assert_eq!(section[16], "    ACL Revision:   0x2");
        // The ACL lines end with a blank line; then a blank, the resident
        // data and a closing blank.
        let tail: Vec<&str> = section
            .iter()
            .rev()
            .take(9)
            .rev()
            .map(String::as_str)
            .collect();
        assert_eq!(tail[0], "");
        assert_eq!(tail[1], "");
        assert_eq!(tail[2], "  Resident Data");
        assert!(tail[4].starts_with("  Data: 01-00-04-80-14-00"));
        assert_eq!(tail[8], "");
    }

    #[test]
    fn non_resident_security_descriptor_prints_its_header_only() {
        let section = &sections(&[non_resident(0x50, &[0])])[0];
        assert_eq!(section.len(), 3, "{section:?}");
        assert_eq!(section[0], "**** SECURITY DESCRIPTOR ****");
        assert_eq!(section[2], "");
    }

    #[test]
    fn extended_attribute_sections_match_mftecmd() {
        let mut info = vec![0u8; 8];
        info[0..2].copy_from_slice(&0x87u16.to_le_bytes());
        info[4..8].copy_from_slice(&0x8Cu32.to_le_bytes());
        let mut ea = vec![0u8; 0x24];
        ea[0] = 0x24;
        ea[5] = 22;
        ea[6] = 3;
        ea[8..30].copy_from_slice(b"$KERNEL.CFDONOTCONVERT");
        ea[31..33].copy_from_slice(b"CM");
        let all = sections(&[
            resident_attribute(0xD0, "", &info),
            resident_attribute(0xE0, "", &ea),
        ]);
        assert_eq!(
            all[0],
            [
                "**** EXTENDED ATTRIBUTE INFORMATION ****",
                "  Attribute #: 0x0, Size: 0x20, Content size: 0x8, Name size: 0x0, \
                 ContentOffset 0x18. Resident: True",
                "",
                "  Ea Size: 0x87, Number Of Extended Attributes With Need Ea Set: 0x0 Size Of Ea \
                 Data: 0x8C ",
                "",
            ]
        );
        assert_eq!(all[1].len(), 7, "{:?}", all[1]);
        assert_eq!(all[1][0], "**** EXTENDED ATTRIBUTE ****");
        assert_eq!(all[1][2], "");
        assert!(all[1][3].starts_with("  Extended Attribute: 24-00-00-00-00-16-03-00-24-4B"));
        assert_eq!(all[1][6], "");
    }
}
