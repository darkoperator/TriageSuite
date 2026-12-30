//! One `$MFT` FILE record, decoded the way MFT 2026.10.4 (`MFT/FileRecord.cs`
//! and its `Attributes/*.cs`, commit 3eecafae) decodes it.
//!
//! The decoder never rejects a record. What upstream reports in
//! `FileRecord.ParseErrors` is reported here with the same text: a fixup array
//! that does not fit, a first-attribute offset outside the record, an
//! attribute whose size runs off the end, an attribute that cannot be parsed,
//! an attribute of an unknown type. Everything that could be read is kept.
//!
//! Upstream's tolerances are kept too:
//! - fixups are written into every sector end even when the sector does not
//!   end in the update sequence number; only `fixup_ok` records the mismatch;
//! - the attribute walk runs to the allocated size, not the used size, because
//!   a deleted record can have its used size cut while the attributes after it
//!   are intact. Past the used size, anything that does not parse ends the
//!   walk without an error.
//!
//! Only the attributes some MFTECmd column reads have their content decoded
//! (Ruling R7). `$ATTRIBUTE_LIST`, `$INDEX_ROOT`, `$EA` and the rest keep their
//! header and an [`AttributeBody::Other`] body.

use std::fmt;

/// A FILE record's header through the entry number at 0x2C.
const HEADER_SIZE: usize = 0x30;
/// A resident attribute's header, the smallest attribute there is.
const MIN_ATTRIBUTE_SIZE: i64 = 0x18;
/// Fixups sit at the end of every 512-byte sector, whatever the volume's
/// sector size.
const FIXUP_SECTOR: usize = 512;
/// `DateTime.MaxValue.ToFileTimeUtc()`: the last FILETIME .NET can represent.
pub const MAX_FILETIME: i64 = 2_650_467_743_999_999_999;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_OBJECT_ID: u32 = 0x40;
const ATTR_DATA: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_LOGGED_UTILITY_STREAM: u32 = 0x100;
const ATTR_END: u32 = 0xFFFF_FFFF;

const REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// What the signature at offset 0 says the record is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// `FILE`.
    File,
    /// `BAAD`, or a buffer too short to hold the header.
    Bad,
    /// Anything else: a record that was never written.
    Uninitialized,
}

/// Upstream's `FileRecord.GetKey()`: the entry number and the sequence number
/// of the record's current file. A free record's file is the one before the
/// last reuse, so its key has `sequence - 1` (and -1 for sequence 0).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RecordKey {
    pub entry: u64,
    pub sequence: i64,
}

impl fmt::Display for RecordKey {
    /// `{entry:X8}-{sequence:X8}`. The sequence is a .NET `int`, so -1 prints
    /// as `FFFFFFFF`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08X}-{:08X}", self.entry, self.sequence as u32)
    }
}

/// One decoded FILE record.
#[derive(Clone, Debug)]
pub struct FileRecord {
    /// Byte offset of the record in its `$MFT`. For a FILE record logged in
    /// `$LogFile` it is upstream's signed `long` target entry, stored as its
    /// bit pattern (a crafted negative entry wraps): read it back with
    /// `as i64` before rendering it.
    pub offset: u64,
    pub kind: RecordKind,
    /// 0x2C, or `offset / record length` when the fixup array starts below
    /// 0x30 (NTFS 3.0 records have no entry number field).
    pub entry_number: u32,
    /// 0x10.
    pub sequence_number: u16,
    /// 0x16: 1 in use, 2 directory.
    pub flags: u16,
    /// 0x08.
    pub logfile_sequence_number: i64,
    /// 0x14: `FirstAttributeOffset`, as stored.
    pub first_attribute_offset: i16,
    /// 0x1C: `AllocatedRecordSize`, as stored.
    pub allocated_size: i32,
    /// 0x20: the 48-bit entry number of the base record, 0 for a base record.
    pub base_entry: u64,
    /// 0x26: the base record's sequence number.
    pub base_sequence: u16,
    pub attributes: Vec<Attribute>,
    /// Upstream's `ParseErrors`, in the order upstream adds them.
    pub parse_errors: Vec<String>,
    /// False when a sector of an in-use record did not end in the update
    /// sequence number, or when the fixup array did not fit.
    pub fixup_ok: bool,
}

impl FileRecord {
    fn empty(offset: u64, kind: RecordKind) -> Self {
        Self {
            offset,
            kind,
            entry_number: 0,
            sequence_number: 0,
            flags: 0,
            logfile_sequence_number: 0,
            first_attribute_offset: 0,
            allocated_size: 0,
            base_entry: 0,
            base_sequence: 0,
            attributes: Vec::new(),
            parse_errors: Vec::new(),
            fixup_ok: false,
        }
    }

    /// `EntryFlags & InUse`.
    pub fn in_use(&self) -> bool {
        self.flags & 0x1 != 0
    }

    /// `EntryFlags & IsDirectory`. The `$FILE_NAME` flags are not consulted,
    /// as upstream's `IsDirectory()` does not consult them.
    pub fn is_directory(&self) -> bool {
        self.flags & 0x2 != 0
    }

    /// A record holding attributes that overflowed from a base record:
    /// upstream treats it as one when both the base entry and the base
    /// sequence are non-zero.
    pub fn is_extension(&self) -> bool {
        self.base_entry > 0 && self.base_sequence > 0
    }

    /// Upstream's `GetKey()`.
    pub fn key(&self) -> RecordKey {
        let sequence = i64::from(self.sequence_number);
        RecordKey {
            entry: u64::from(self.entry_number),
            sequence: if self.in_use() {
                sequence
            } else {
                sequence - 1
            },
        }
    }
}

/// One attribute: the common header fields and the decoded content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub attr_type: u32,
    /// 0x0E: the attribute's number within the record.
    pub number: i16,
    pub name: String,
    pub resident: bool,
    /// 0x10. For a non-resident attribute upstream reads the same field, which
    /// there holds the low half of the starting VCN.
    pub content_length: i32,
    pub body: AttributeBody,
    /// Where the attribute starts in the buffer it was decoded from: its
    /// FILE record (after fixups) for a record walk, 0 for
    /// [`parse_attribute`]. The `--de` dump re-reads it from there.
    pub raw_offset: u32,
    /// The attribute's size (its header's 0x04): `raw_offset..raw_offset +
    /// raw_size` is the whole attribute.
    pub raw_size: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttributeBody {
    StandardInfo(StandardInfo),
    FileName(FileNameAttr),
    Data(DataBody),
    /// The `$OBJECT_ID` GUID, its first 16 content bytes.
    ObjectId([u8; 16]),
    ReparsePoint {
        /// Empty unless the tag is a symbolic link or a mount point.
        substitute_name: String,
    },
    LoggedUtilityStream,
    /// A type no column reads (Ruling R7).
    Other,
}

/// `$STANDARD_INFORMATION`. Times are raw FILETIMEs after [`check_filetime`]:
/// 0 means "no time".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandardInfo {
    pub created: i64,
    pub modified: i64,
    pub record_changed: i64,
    pub accessed: i64,
    pub flags: i32,
    pub security_id: i32,
    pub usn: i64,
}

/// `$FILE_NAME`. Times are raw FILETIMEs after [`check_filetime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileNameAttr {
    pub parent_entry: u64,
    pub parent_sequence: u16,
    pub created: i64,
    pub modified: i64,
    pub record_changed: i64,
    pub accessed: i64,
    /// Allocated size (+0x28).
    pub physical_size: u64,
    pub logical_size: u64,
    pub flags: i32,
    /// Reparse tag or EA size (+0x3C).
    pub reparse_value: i32,
    /// The name length in UTF-16 code units (+0x40).
    pub name_length: u8,
    /// 0 POSIX, 1 Windows, 2 DOS, 3 DOS and Windows.
    pub name_type: u8,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataBody {
    Resident(Vec<u8>),
    NonResident { starting_vcn: u64, actual_size: u64 },
}

/// `FileTimes.Check`: the raw value, or 0 when it is not a FILETIME .NET can
/// represent (not positive, or past `DateTime.MaxValue`). This is the sentinel
/// policy only; conversion to a date stays in `triage_core::timestamp`.
pub fn check_filetime(raw: i64) -> i64 {
    if raw <= 0 || raw > MAX_FILETIME {
        0
    } else {
        raw
    }
}

/// The `AttributeType` enum's `ToString()`: the member name, or the decimal
/// value of the `int` for a value the enum does not define.
pub fn attribute_type_name(attr_type: u32) -> String {
    let name = match attr_type {
        0xFFFF_FFFF => "EndOfAttributes",
        0x00 => "Unused",
        0x10 => "StandardInformation",
        0x20 => "AttributeList",
        0x30 => "FileName",
        0x40 => "VolumeVersionObjectId",
        0x50 => "SecurityDescriptor",
        0x60 => "VolumeName",
        0x70 => "VolumeInformation",
        0x80 => "Data",
        0x90 => "IndexRoot",
        0xA0 => "IndexAllocation",
        0xB0 => "Bitmap",
        0xC0 => "ReparsePoint",
        0xD0 => "EaInformation",
        0xE0 => "Ea",
        0xF0 => "PropertySet",
        0x100 => "LoggedUtilityStream",
        0x1000 => "UserDefinedAttribute",
        _ => return (attr_type as i32).to_string(),
    };
    name.to_string()
}

/// How [`parse_file_record_with`] reads a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileRecordOptions {
    /// False for records that were never written to disk with fixups, such
    /// as the copies in `$LogFile`: there the sector ends hold real data.
    pub apply_fixups: bool,
}

/// Decodes the FILE record in `raw`, which sits at `offset` in its `$MFT`.
///
/// `raw` is the whole record (its length is the record size) and is modified
/// in place: the fixups are applied to it, as upstream applies them to its
/// buffer. Total: any bytes give a record, never a panic.
pub fn parse_file_record(raw: &mut [u8], offset: u64) -> FileRecord {
    parse_file_record_with(raw, offset, FileRecordOptions { apply_fixups: true })
}

/// [`parse_file_record`] with options: upstream's internal `FileRecord`
/// constructor with `applyFixups` (`recoverFromSlack` is always false here).
/// Without fixups, `raw` is not modified and `fixup_ok` is true.
pub fn parse_file_record_with(
    raw: &mut [u8],
    offset: u64,
    options: FileRecordOptions,
) -> FileRecord {
    if raw.len() < HEADER_SIZE {
        let mut record = FileRecord::empty(offset, RecordKind::Bad);
        record.parse_errors.push(format!(
            "Record is only 0x{:X} bytes; the header needs 0x{HEADER_SIZE:X}",
            raw.len()
        ));
        return record;
    }
    match raw.get(0..4) {
        Some(b"FILE") => {}
        Some(b"BAAD") => return FileRecord::empty(offset, RecordKind::Bad),
        _ => return FileRecord::empty(offset, RecordKind::Uninitialized),
    }

    let mut record = FileRecord::empty(offset, RecordKind::File);
    let fixup_offset = read_i16(raw, 0x04).unwrap_or(0);
    let fixup_count = read_i16(raw, 0x06).unwrap_or(0);
    record.flags = read_u16(raw, 0x16).unwrap_or(0);
    if options.apply_fixups {
        apply_fixups(raw, fixup_offset, fixup_count, &mut record);
    } else {
        record.fixup_ok = true;
    }

    record.logfile_sequence_number = read_i64(raw, 0x08).unwrap_or(0);
    record.sequence_number = read_u16(raw, 0x10).unwrap_or(0);
    let first_attribute = read_i16(raw, 0x14).unwrap_or(0);
    let actual_size = read_i32(raw, 0x18).unwrap_or(0);
    let allocated_size = read_i32(raw, 0x1C).unwrap_or(0);
    record.first_attribute_offset = first_attribute;
    record.allocated_size = allocated_size;
    (record.base_entry, record.base_sequence) = read_reference(raw, 0x20).unwrap_or((0, 0));
    record.entry_number = if usize::try_from(fixup_offset).is_ok_and(|o| o >= HEADER_SIZE) {
        read_u32(raw, 0x2C).unwrap_or(0)
    } else {
        // `(uint)(offset / rawBytes.Length)` on a signed `long` offset: the
        // length is at least 0x30 here. A `$LogFile` record's offset is its
        // target entry, which a crafted log can make negative (`as i64`
        // gives back that value); `$MFT` offsets are below 2^63 either way.
        ((offset as i64) / raw.len() as i64) as u32
    };

    walk_attributes(
        raw,
        first_attribute,
        actual_size,
        allocated_size,
        &mut record,
    );
    record
}

/// `FileRecord` ctor `:97-140`.
fn apply_fixups(raw: &mut [u8], fixup_offset: i16, fixup_count: i16, record: &mut FileRecord) {
    let total = i64::from(fixup_count) * 2;
    let array = (fixup_offset >= 0 && fixup_count >= 1)
        .then(|| slice_at(raw, i64::from(fixup_offset), total))
        .flatten()
        .map(<[u8]>::to_vec);
    let Some(array) = array else {
        record.parse_errors.push(format!(
            "Fixup array at 0x{:X} with 0x{:X} entries does not fit in the record; fixups not applied",
            fixup_offset as u16, fixup_count as u16
        ));
        return;
    };
    let Some(expected) = array.get(0..2).map(<[u8]>::to_vec) else {
        return;
    };
    record.fixup_ok = true;
    let mut sector_end = FIXUP_SECTOR;
    for replacement in array.get(2..).unwrap_or_default().as_chunks::<2>().0 {
        let Some(tail) = raw.get_mut(sector_end - 2..sector_end) else {
            // More fixups than sectors in the record.
            break;
        };
        // Upstream warns only for a record that is not free (`EntryFlags != 0`).
        if *tail != *expected && record.flags != 0 {
            record.fixup_ok = false;
        }
        tail.copy_from_slice(replacement);
        sector_end += FIXUP_SECTOR;
    }
}

/// `FileRecord` ctor `:175-275`.
fn walk_attributes(
    raw: &[u8],
    first_attribute: i16,
    actual_size: i32,
    allocated_size: i32,
    record: &mut FileRecord,
) {
    let len = raw.len() as i64;
    let end = if allocated_size > 0 && i64::from(allocated_size) <= len {
        i64::from(allocated_size)
    } else {
        len
    };
    let used = if actual_size > 0 && i64::from(actual_size) <= end {
        i64::from(actual_size)
    } else {
        end
    };

    let mut index = i64::from(first_attribute);
    if index < (HEADER_SIZE as i64) - 8 || index > end {
        record.parse_errors.push(format!(
            "First attribute offset 0x{:X} is outside the record",
            first_attribute as u16
        ));
        index = end;
    }

    while index + 8 <= end {
        let (Some(attr_type), Some(size)) = (read_u32_at(raw, index), read_i32_at(raw, index + 4))
        else {
            break;
        };
        if size == 0 || attr_type == ATTR_END {
            break;
        }
        let size = i64::from(size);
        let past_used = index >= used;
        if size < MIN_ATTRIBUTE_SIZE || size > end - index {
            if !past_used {
                record.parse_errors.push(format!(
                    "Attribute {} at 0x{index:X} has size 0x{:X}; 0x{:X} bytes are left in the record",
                    attribute_type_name(attr_type),
                    size as u32,
                    end - index
                ));
            }
            break;
        }
        let Some(raw_attribute) = slice_at(raw, index, size) else {
            break;
        };
        match decode_attribute(attr_type, raw_attribute) {
            Ok(Some(mut attribute)) => {
                // `index` is within the record here, so below 2^32.
                attribute.raw_offset = u32::try_from(index).unwrap_or(u32::MAX);
                record.attributes.push(attribute);
            }
            Ok(None) => {
                if past_used {
                    break;
                }
                record.parse_errors.push(format!(
                    "Unknown attribute type 0x{attr_type:X} at 0x{index:X}; skipped"
                ));
            }
            Err(OutOfRange) => {
                if past_used {
                    break;
                }
                // Ruling R6: upstream appends the .NET exception's message.
                record.parse_errors.push(format!(
                    "Attribute {} at 0x{index:X} could not be parsed: data out of range",
                    attribute_type_name(attr_type)
                ));
            }
        }
        index += size;
    }
}

/// A read that upstream would have thrown on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OutOfRange;

pub(crate) type Decoded<T> = Result<T, OutOfRange>;

fn need<T>(value: Option<T>) -> Decoded<T> {
    value.ok_or(OutOfRange)
}

/// `FileRecord.ParseAttribute` over one whole attribute (its type at offset
/// 0): `None` for a type upstream does not handle and for one it could not
/// decode (where upstream throws). This is the decode the FILE record walk
/// performs for each attribute.
pub fn parse_attribute(raw: &[u8]) -> Option<Attribute> {
    try_parse_attribute(raw).ok().flatten()
}

/// [`parse_attribute`], telling a decode failure (`Err`, upstream throws)
/// from a type upstream does not handle (`Ok(None)`).
pub(crate) fn try_parse_attribute(raw: &[u8]) -> Decoded<Option<Attribute>> {
    decode_attribute(need(read_u32(raw, 0))?, raw)
}

/// `FileRecord.ParseAttribute`: `Ok(None)` for a type upstream does not
/// handle.
fn decode_attribute(attr_type: u32, raw: &[u8]) -> Decoded<Option<Attribute>> {
    let known = matches!(
        attr_type,
        0x10 | 0x20
            | 0x30
            | 0x40
            | 0x50
            | 0x60
            | 0x70
            | 0x80
            | 0x90
            | 0xA0
            | 0xB0
            | 0xC0
            | 0xD0
            | 0xE0
            | 0x100
    );
    if !known {
        return Ok(None);
    }

    // `Attribute` base ctor.
    let number = need(read_i16(raw, 0x0E))?;
    let resident = *need(raw.get(0x08))? == 0;
    let name_size = i64::from(*need(raw.get(0x09))?);
    let name_offset = i64::from(need(read_i16(raw, 0x0A))?);
    let content_length = need(read_i32(raw, 0x10))?;
    let content_offset = i64::from(need(read_i16(raw, 0x14))?);
    let name = if name_size > 0 {
        utf16_dotnet(need(slice_at(raw, name_offset, name_size * 2))?)
    } else {
        String::new()
    };
    let content = || need(slice_at(raw, content_offset, i64::from(content_length)));

    let body = match attr_type {
        ATTR_STANDARD_INFORMATION => AttributeBody::StandardInfo(standard_info(raw)?),
        ATTR_FILE_NAME => {
            let start = need(usize::try_from(content_offset).ok())?;
            AttributeBody::FileName(file_name(need(raw.get(start..))?)?)
        }
        ATTR_DATA if resident => AttributeBody::Data(DataBody::Resident(content()?.to_vec())),
        ATTR_DATA => {
            // NonResidentData reads through InitializedSize at 0x38; its run
            // list decode stops at damage instead of throwing.
            need(read_u64(raw, 0x38))?;
            AttributeBody::Data(DataBody::NonResident {
                starting_vcn: need(read_u64(raw, 0x10))?,
                actual_size: need(read_u64(raw, 0x30))?,
            })
        }
        ATTR_OBJECT_ID => AttributeBody::ObjectId(object_id(content()?)?),
        ATTR_REPARSE_POINT => AttributeBody::ReparsePoint {
            substitute_name: if content_length == 0 || content_length == 8 {
                String::new()
            } else {
                substitute_name(content()?)?
            },
        },
        ATTR_LOGGED_UTILITY_STREAM => {
            content()?;
            AttributeBody::LoggedUtilityStream
        }
        _ => AttributeBody::Other,
    };
    Ok(Some(Attribute {
        attr_type,
        number,
        name,
        resident,
        content_length,
        body,
        raw_offset: 0,
        raw_size: u32::try_from(raw.len()).unwrap_or(u32::MAX),
    }))
}

/// `StandardInfo` ctor. Its offsets are relative to the attribute, not to the
/// content.
fn standard_info(raw: &[u8]) -> Decoded<StandardInfo> {
    let created = check_filetime(need(read_i64(raw, 0x18))?);
    let modified = check_filetime(need(read_i64(raw, 0x20))?);
    let record_changed = check_filetime(need(read_i64(raw, 0x28))?);
    let accessed = check_filetime(need(read_i64(raw, 0x30))?);
    let flags = need(read_i32(raw, 0x38))?;
    // MaxVersion, Flags2, ClassId.
    need(read_i32(raw, 0x44))?;
    let (security_id, usn) = if raw.len() <= 0x48 {
        (0, 0)
    } else {
        // OwnerId 0x48, QuotaCharged 0x50.
        need(read_i32(raw, 0x50))?;
        (need(read_i32(raw, 0x4C))?, need(read_i64(raw, 0x58))?)
    };
    Ok(StandardInfo {
        created,
        modified,
        record_changed,
        accessed,
        flags,
        security_id,
        usn,
    })
}

/// `FileInfo` ctor, over the content from the attribute's content offset to
/// its end.
fn file_name(content: &[u8]) -> Decoded<FileNameAttr> {
    need(decode_file_name_content(content))
}

/// `FileInfo` ctor: a `$FILE_NAME` body (the parent reference, four times,
/// the sizes, flags, reparse value, then the name), as a FILE record's
/// attribute and an `$I30` index entry both hold it. `None` when the name
/// runs past `content` (upstream throws).
pub fn decode_file_name_content(content: &[u8]) -> Option<FileNameAttr> {
    let (parent_entry, parent_sequence) = read_reference(content, 0)?;
    let name_length = *content.get(0x40)?;
    let name_type = *content.get(0x41)?;
    let name = utf16_dotnet(slice_at(content, 0x42, i64::from(name_length) * 2)?);
    Some(FileNameAttr {
        parent_entry,
        parent_sequence,
        created: check_filetime(read_i64(content, 0x08)?),
        modified: check_filetime(read_i64(content, 0x10)?),
        record_changed: check_filetime(read_i64(content, 0x18)?),
        accessed: check_filetime(read_i64(content, 0x20)?),
        physical_size: read_u64(content, 0x28)?,
        logical_size: read_u64(content, 0x30)?,
        flags: read_i32(content, 0x38)?,
        reparse_value: read_i32(content, 0x3C)?,
        name_length,
        name_type,
        name,
    })
}

/// `ObjectId_` ctor. Upstream copies 16 bytes at 0x0A, 0x20 and 0x30 unless
/// the content is exactly 16 bytes, so any other length below 0x40 throws.
fn object_id(content: &[u8]) -> Decoded<[u8; 16]> {
    let guid: [u8; 16] = need(content.get(0..16).and_then(|b| b.try_into().ok()))?;
    if content.len() != 16 && content.len() < 0x40 {
        return Err(OutOfRange);
    }
    Ok(guid)
}

/// `ReparsePoint` ctor from the tag on (content length 0 and 8 are handled by
/// the caller). Only symbolic links and mount points have a substitute name;
/// the print name is not kept but is still read, because a print name out of
/// range throws upstream.
fn substitute_name(content: &[u8]) -> Decoded<String> {
    let tag = need(read_u32(content, 0))?;
    let mut sub_offset = need(read_i16(content, 8))?;
    let sub_size = need(read_i16(content, 10))?;
    if sub_size == 0 {
        // Upstream decodes the print name as ASCII from 0x0C, which cannot
        // throw once 0x0C bytes were readable.
        return Ok(String::new());
    }
    let print_offset = need(read_i16(content, 12))?;
    let print_size = need(read_i16(content, 14))?;
    if tag != REPARSE_TAG_SYMLINK && tag != REPARSE_TAG_MOUNT_POINT {
        return Ok(String::new());
    }
    if tag == REPARSE_TAG_SYMLINK {
        // The symlink flags.
        need(read_i32(content, 16))?;
        sub_offset = sub_offset.wrapping_add(4);
    }
    let mut name = String::new();
    if sub_size > 0 {
        sub_offset = if sub_offset == 0 { 0x10 } else { 0x14 };
        name = utf16_dotnet(need(slice_at(
            content,
            i64::from(sub_offset),
            i64::from(sub_size),
        ))?);
    }
    if print_size > 0 {
        // `(short)(subNameOffset + ...)`: the sum wraps to 16 bits.
        let start = if print_offset == 0 {
            sub_offset.wrapping_add(sub_size)
        } else {
            sub_offset.wrapping_add(print_offset)
        };
        need(slice_at(content, i64::from(start), i64::from(print_size)))?;
    }
    Ok(name)
}

/// `Encoding.Unicode.GetString`: UTF-16LE with U+FFFD for an unpaired
/// surrogate and for a trailing odd byte.
pub(crate) fn utf16_dotnet(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair));
    let mut text: String = char::decode_utf16(units)
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    if bytes.len() % 2 == 1 {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text
}

/// `bytes[offset..offset + len]` when every part of it is in range. Offsets and
/// lengths come from the record as signed values, so negative ones are absent.
fn slice_at(bytes: &[u8], offset: i64, len: i64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

/// `MftEntryInfo`: a 48-bit entry number and a 16-bit sequence number.
fn read_reference(bytes: &[u8], offset: usize) -> Option<(u64, u16)> {
    let low = u64::from(read_u32(bytes, offset)?);
    let high = u64::from(read_u16(bytes, offset.checked_add(4)?)?);
    let sequence = read_u16(bytes, offset.checked_add(6)?)?;
    Some((low | (high << 32), sequence))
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

fn read_u32_at(bytes: &[u8], offset: i64) -> Option<u32> {
    read_u32(bytes, usize::try_from(offset).ok()?)
}

fn read_i32_at(bytes: &[u8], offset: i64) -> Option<i32> {
    read_i32(bytes, usize::try_from(offset).ok()?)
}

/// Builders for synthetic FILE records, shared by this crate's unit tests.
#[cfg(test)]
pub(crate) mod testutil {
    pub const RECORD_SIZE: usize = 0x400;
    pub const TEST_FILETIME: i64 = 132_000_000_000_000_000;
    const USN: [u8; 2] = [0x07, 0x00];

    fn align8(n: usize) -> usize {
        n.div_ceil(8) * 8
    }

    /// A resident attribute: name at 0x18, content after it (8-aligned), the
    /// whole attribute padded to 8 bytes.
    pub fn resident_attribute(attr_type: u32, name: &str, content: &[u8]) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let content_offset = align8(0x18 + name_units.len() * 2);
        let size = align8(content_offset + content.len());
        let mut attribute = vec![0u8; size];
        attribute[0..4].copy_from_slice(&attr_type.to_le_bytes());
        attribute[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        attribute[0x09] = name_units.len() as u8;
        attribute[0x0A..0x0C].copy_from_slice(&0x18_u16.to_le_bytes());
        attribute[0x10..0x14].copy_from_slice(&(content.len() as u32).to_le_bytes());
        attribute[0x14..0x16].copy_from_slice(&(content_offset as u16).to_le_bytes());
        for (i, unit) in name_units.iter().enumerate() {
            attribute[0x18 + i * 2..0x1A + i * 2].copy_from_slice(&unit.to_le_bytes());
        }
        attribute[content_offset..content_offset + content.len()].copy_from_slice(content);
        attribute
    }

    /// A non-resident `$DATA` with an empty run list.
    pub fn non_resident_data(name: &str, starting_vcn: u64, actual_size: u64) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_offset = 0x40;
        let size = align8(name_offset + name_units.len() * 2 + 1);
        let mut attribute = vec![0u8; size];
        attribute[0..4].copy_from_slice(&0x80_u32.to_le_bytes());
        attribute[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        attribute[0x08] = 1;
        attribute[0x09] = name_units.len() as u8;
        attribute[0x0A..0x0C].copy_from_slice(&(name_offset as u16).to_le_bytes());
        attribute[0x10..0x18].copy_from_slice(&starting_vcn.to_le_bytes());
        let runs = name_offset + name_units.len() * 2;
        attribute[0x20..0x22].copy_from_slice(&(runs as u16).to_le_bytes());
        attribute[0x30..0x38].copy_from_slice(&actual_size.to_le_bytes());
        for (i, unit) in name_units.iter().enumerate() {
            let at = name_offset + i * 2;
            attribute[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
        attribute
    }

    /// `$STANDARD_INFORMATION` content of `len` bytes (0x30 for NTFS 1.2,
    /// 0x48 for NTFS 3.x): four times, flags 0x20, security id 7, USN 99.
    pub fn standard_info_content(len: usize) -> Vec<u8> {
        let mut content = vec![0u8; len];
        for at in [0x00, 0x08, 0x10, 0x18] {
            content[at..at + 8].copy_from_slice(&TEST_FILETIME.to_le_bytes());
        }
        content[0x20..0x24].copy_from_slice(&0x20_u32.to_le_bytes());
        if len >= 0x48 {
            content[0x34..0x38].copy_from_slice(&7_u32.to_le_bytes());
            content[0x40..0x48].copy_from_slice(&99_u64.to_le_bytes());
        }
        content
    }

    /// `$FILE_NAME` content.
    pub fn file_name_content(
        parent_entry: u64,
        parent_sequence: u16,
        name_type: u8,
        name: &str,
    ) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut content = vec![0u8; 0x42 + units.len() * 2];
        let reference = (u64::from(parent_sequence) << 48) | parent_entry;
        content[0x00..0x08].copy_from_slice(&reference.to_le_bytes());
        for at in [0x08, 0x10, 0x18, 0x20] {
            content[at..at + 8].copy_from_slice(&(TEST_FILETIME + 10_000_000).to_le_bytes());
        }
        content[0x28..0x30].copy_from_slice(&4096_u64.to_le_bytes());
        content[0x30..0x38].copy_from_slice(&1234_u64.to_le_bytes());
        content[0x38..0x3C].copy_from_slice(&0x20_u32.to_le_bytes());
        content[0x40] = units.len() as u8;
        content[0x41] = name_type;
        for (i, unit) in units.iter().enumerate() {
            content[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&unit.to_le_bytes());
        }
        content
    }

    /// A `$STANDARD_INFORMATION` (attribute size 0x60) followed by one Windows
    /// `$FILE_NAME` "file.txt" in directory 5-5: the FN starts at 0x98.
    pub fn si_and_fn() -> Vec<Vec<u8>> {
        vec![
            resident_attribute(0x10, "", &standard_info_content(0x48)),
            resident_attribute(0x30, "", &file_name_content(5, 5, 1, "file.txt")),
        ]
    }

    /// An in-use 0x400-byte record, entry 42 sequence 1, with `attributes`
    /// from 0x38, an end marker, and valid fixups (array at 0x30).
    pub fn build_record(attributes: &[Vec<u8>]) -> Vec<u8> {
        build_record_with_fixups_at(attributes, 0x30)
    }

    pub fn build_record_with_fixups_at(attributes: &[Vec<u8>], fixup_offset: usize) -> Vec<u8> {
        let mut raw = vec![0u8; RECORD_SIZE];
        raw[0..4].copy_from_slice(b"FILE");
        raw[0x04..0x06].copy_from_slice(&(fixup_offset as u16).to_le_bytes());
        raw[0x06..0x08].copy_from_slice(&3_u16.to_le_bytes());
        raw[0x08..0x10].copy_from_slice(&123_u64.to_le_bytes());
        raw[0x10..0x12].copy_from_slice(&1_u16.to_le_bytes());
        raw[0x12..0x14].copy_from_slice(&1_u16.to_le_bytes());
        raw[0x14..0x16].copy_from_slice(&0x38_u16.to_le_bytes());
        raw[0x16..0x18].copy_from_slice(&1_u16.to_le_bytes());
        raw[0x1C..0x20].copy_from_slice(&(RECORD_SIZE as u32).to_le_bytes());
        raw[0x2C..0x30].copy_from_slice(&42_u32.to_le_bytes());
        let mut at = 0x38;
        for attribute in attributes {
            raw[at..at + attribute.len()].copy_from_slice(attribute);
            at += attribute.len();
        }
        raw[at..at + 4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        raw[0x18..0x1C].copy_from_slice(&(at as u32 + 8).to_le_bytes());
        // Protect: stash each sector's last two bytes and write the USN there.
        raw[fixup_offset..fixup_offset + 2].copy_from_slice(&USN);
        for (i, sector_end) in [0x200, 0x400].into_iter().enumerate() {
            let slot = fixup_offset + 2 + i * 2;
            let tail = [raw[sector_end - 2], raw[sector_end - 1]];
            raw[slot..slot + 2].copy_from_slice(&tail);
            raw[sector_end - 2..sector_end].copy_from_slice(&USN);
        }
        raw
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    fn file_names(record: &FileRecord) -> Vec<&FileNameAttr> {
        record
            .attributes
            .iter()
            .filter_map(|a| match &a.body {
                AttributeBody::FileName(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    fn put_u16(raw: &mut [u8], at: usize, v: u16) {
        raw[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u32(raw: &mut [u8], at: usize, v: u32) {
        raw[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn valid_record_decodes_header_and_attributes() {
        let mut raw = build_record(&si_and_fn());
        let record = parse_file_record(&mut raw, 0x2800);
        assert_eq!(record.kind, RecordKind::File);
        assert!(record.fixup_ok);
        assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
        assert_eq!(record.entry_number, 42);
        assert_eq!(record.sequence_number, 1);
        assert_eq!(record.logfile_sequence_number, 123);
        assert!(record.in_use() && !record.is_directory() && !record.is_extension());
        assert_eq!(record.attributes.len(), 2);
        let AttributeBody::StandardInfo(si) = record.attributes[0].body else {
            panic!("not SI: {:?}", record.attributes[0]);
        };
        assert_eq!(si.created, TEST_FILETIME);
        assert_eq!((si.flags, si.security_id, si.usn), (0x20, 7, 99));
        let fns = file_names(&record);
        assert_eq!(fns.len(), 1);
        let fname = fns[0];
        assert_eq!((fname.parent_entry, fname.parent_sequence), (5, 5));
        assert_eq!((fname.name.as_str(), fname.name_type), ("file.txt", 1));
        assert_eq!((fname.logical_size, fname.flags), (1234, 0x20));
        assert_eq!(fname.created, TEST_FILETIME + 10_000_000);
    }

    #[test]
    fn fixup_mismatch_still_applies_and_keeps_attributes() {
        let mut raw = build_record(&si_and_fn());
        raw[0x3FE] = 0xEE;
        let record = parse_file_record(&mut raw, 0);
        assert!(!record.fixup_ok);
        assert_eq!(file_names(&record).len(), 1);
        assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
        assert_eq!(
            &raw[0x3FE..0x400],
            &[0, 0],
            "the replacement is written anyway"
        );
    }

    #[test]
    fn fixup_mismatch_in_a_free_record_is_not_flagged_like_upstream() {
        // FileRecord.cs:127 only warns when EntryFlags != 0.
        let mut raw = build_record(&si_and_fn());
        put_u16(&mut raw, 0x16, 0);
        raw[0x3FE] = 0xEE;
        let record = parse_file_record(&mut raw, 0);
        assert!(record.fixup_ok);
        assert_eq!(&raw[0x3FE..0x400], &[0, 0]);
    }

    #[test]
    fn fixup_array_outside_record_is_a_parse_error() {
        let mut raw = build_record(&si_and_fn());
        put_u16(&mut raw, 0x04, 0x3FC);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["Fixup array at 0x3FC with 0x3 entries does not fit in the record; fixups not applied"]
        );
        assert!(!record.fixup_ok);
        assert_eq!(file_names(&record).len(), 1);

        // A negative offset prints as .NET's `{short:X}`.
        let mut raw = build_record(&si_and_fn());
        put_u16(&mut raw, 0x04, 0xFFFF);
        let record = parse_file_record(&mut raw, 0x2800);
        assert_eq!(
            record.parse_errors,
            ["Fixup array at 0xFFFF with 0x3 entries does not fit in the record; fixups not applied"]
        );
        assert_eq!(
            record.entry_number, 10,
            "a negative fixup offset is below 0x30"
        );
    }

    #[test]
    fn attributes_past_used_size_are_read_up_to_allocated_size() {
        let attributes = si_and_fn();
        let end_marker = 0x38 + attributes[0].len() + attributes[1].len();
        let mut raw = build_record(&attributes);
        put_u16(&mut raw, 0x16, 0);
        put_u32(&mut raw, 0x18, 0x98);
        put_u32(&mut raw, end_marker, 0x1234);
        put_u32(&mut raw, end_marker + 4, 0x20);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(file_names(&record).len(), 1);
        assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
    }

    #[test]
    fn bad_attribute_is_skipped_by_its_size() {
        let mut raw = build_record(&si_and_fn());
        raw[0x38 + 0x09] = 1;
        put_u16(&mut raw, 0x38 + 0x0A, 0x7FF0);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["Attribute StandardInformation at 0x38 could not be parsed: data out of range"]
        );
        assert_eq!(record.attributes.len(), 1);
        assert_eq!(file_names(&record).len(), 1);
    }

    #[test]
    fn attribute_with_bad_size_ends_walk() {
        let mut raw = build_record(&si_and_fn());
        put_u32(&mut raw, 0x98 + 4, 0x10);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["Attribute FileName at 0x98 has size 0x10; 0x368 bytes are left in the record"]
        );
        assert_eq!(record.attributes.len(), 1);
    }

    #[test]
    fn unknown_attribute_type_is_reported_and_skipped() {
        let mut attributes = si_and_fn();
        attributes.insert(1, resident_attribute(0xF0, "", &[0u8; 8]));
        let mut raw = build_record(&attributes);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["Unknown attribute type 0xF0 at 0x98; skipped"]
        );
        assert_eq!(file_names(&record).len(), 1);
    }

    #[test]
    fn first_attribute_offset_outside_record() {
        let mut raw = build_record(&si_and_fn());
        put_u16(&mut raw, 0x14, 0x10);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["First attribute offset 0x10 is outside the record"]
        );
        assert!(record.attributes.is_empty());
    }

    #[test]
    fn baad_and_uninitialized_records_have_no_attributes() {
        let mut raw = build_record(&si_and_fn());
        raw[0..4].copy_from_slice(b"BAAD");
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(record.kind, RecordKind::Bad);
        assert!(record.attributes.is_empty() && record.parse_errors.is_empty());

        let mut raw = vec![0u8; RECORD_SIZE];
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(record.kind, RecordKind::Uninitialized);
        assert!(record.attributes.is_empty() && record.parse_errors.is_empty());

        let mut raw = *b"FILE0\0\x03\0\0\0\0\0\0\0\0\0";
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(record.kind, RecordKind::Bad);
        assert_eq!(
            record.parse_errors,
            ["Record is only 0x10 bytes; the header needs 0x30"]
        );
    }

    #[test]
    fn ntfs30_record_takes_entry_number_from_offset() {
        let mut raw = build_record_with_fixups_at(&si_and_fn(), 0x2A);
        let record = parse_file_record(&mut raw, 0x2800);
        assert_eq!(record.entry_number, 10);
        assert!(record.fixup_ok);
        assert_eq!(file_names(&record).len(), 1);
    }

    #[test]
    fn standard_info_offsets_are_attribute_relative() {
        let mut content = standard_info_content(0x48);
        content[0x34..0x38].copy_from_slice(&264_u32.to_le_bytes());
        content[0x40..0x48].copy_from_slice(&0x1234_u64.to_le_bytes());
        let mut raw = build_record(&[resident_attribute(0x10, "", &content)]);
        let record = parse_file_record(&mut raw, 0);
        let AttributeBody::StandardInfo(si) = record.attributes[0].body else {
            panic!("not SI");
        };
        assert_eq!((si.security_id, si.usn), (264, 0x1234));

        let mut raw = build_record(&[resident_attribute(0x10, "", &standard_info_content(0x30))]);
        let record = parse_file_record(&mut raw, 0);
        let AttributeBody::StandardInfo(si) = record.attributes[0].body else {
            panic!("not SI");
        };
        assert_eq!((si.security_id, si.usn, si.flags), (0, 0, 0x20));

        let mut raw = build_record(&[resident_attribute(0x10, "", &standard_info_content(0x38))]);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["Attribute StandardInformation at 0x38 could not be parsed: data out of range"]
        );
        assert!(record.attributes.is_empty());
    }

    #[test]
    fn object_id_between_16_and_64_bytes_is_a_parse_error() {
        let mut raw = build_record(&[resident_attribute(0x40, "", &[0xAB; 0x20])]);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["Attribute VolumeVersionObjectId at 0x38 could not be parsed: data out of range"]
        );
        assert!(record.attributes.is_empty());

        let guid: [u8; 16] = std::array::from_fn(|i| i as u8);
        for content in [guid.to_vec(), [guid.to_vec(), vec![0; 0x30]].concat()] {
            let mut raw = build_record(&[resident_attribute(0x40, "", &content)]);
            let record = parse_file_record(&mut raw, 0);
            assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
            assert!(matches!(record.attributes[0].body, AttributeBody::ObjectId(g) if g == guid));
        }
    }

    fn reparse_content(tag: u32, target: &str, symlink: bool) -> Vec<u8> {
        let sub: Vec<u8> = target.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let print: Vec<u8> = "C:\\Users\\Default"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut content = Vec::new();
        content.extend_from_slice(&tag.to_le_bytes());
        content.extend_from_slice(&0_u32.to_le_bytes()); // data length, reserved
        content.extend_from_slice(&0_u16.to_le_bytes());
        content.extend_from_slice(&(sub.len() as u16).to_le_bytes());
        content.extend_from_slice(&(sub.len() as u16).to_le_bytes());
        content.extend_from_slice(&(print.len() as u16).to_le_bytes());
        if symlink {
            content.extend_from_slice(&0_u32.to_le_bytes());
        }
        content.extend_from_slice(&sub);
        content.extend_from_slice(&print);
        content
    }

    #[test]
    fn reparse_symlink_and_mount_point_substitute_names() {
        let target = r"\??\C:\Users\Default";
        for (tag, symlink) in [
            (REPARSE_TAG_SYMLINK, true),
            (REPARSE_TAG_MOUNT_POINT, false),
        ] {
            let content = reparse_content(tag, target, symlink);
            let mut raw = build_record(&[resident_attribute(0xC0, "", &content)]);
            let record = parse_file_record(&mut raw, 0);
            assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
            let AttributeBody::ReparsePoint { substitute_name } = &record.attributes[0].body else {
                panic!("not a reparse point");
            };
            assert_eq!(substitute_name, target, "tag {tag:X}");
        }
        // Another tag keeps an empty name; content of 8 bytes too.
        for content in [
            reparse_content(0x8000_0017, target, false),
            vec![0x17, 0, 0, 0x80, 0, 0, 0, 0],
        ] {
            let mut raw = build_record(&[resident_attribute(0xC0, "", &content)]);
            let record = parse_file_record(&mut raw, 0);
            assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
            assert!(matches!(&record.attributes[0].body,
                AttributeBody::ReparsePoint { substitute_name } if substitute_name.is_empty()));
        }
    }

    #[test]
    fn reparse_print_name_out_of_range_is_a_parse_error_like_upstream() {
        let mut content = reparse_content(REPARSE_TAG_MOUNT_POINT, r"\??\C:\x", false);
        content[14..16].copy_from_slice(&0x7000_u16.to_le_bytes());
        let mut raw = build_record(&[resident_attribute(0xC0, "", &content)]);
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.parse_errors,
            ["Attribute ReparsePoint at 0x38 could not be parsed: data out of range"]
        );
    }

    #[test]
    fn data_resident_and_non_resident() {
        let mut raw = build_record(&[
            resident_attribute(0x80, "Zone.Identifier", b"[ZoneTransfer]"),
            non_resident_data("", 0, 0x1_0000_0001),
        ]);
        let record = parse_file_record(&mut raw, 0);
        assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
        assert_eq!(record.attributes[0].name, "Zone.Identifier");
        assert!(record.attributes[0].resident);
        assert_eq!(
            record.attributes[0].body,
            AttributeBody::Data(DataBody::Resident(b"[ZoneTransfer]".to_vec()))
        );
        assert!(!record.attributes[1].resident);
        assert_eq!(
            record.attributes[1].body,
            AttributeBody::Data(DataBody::NonResident {
                starting_vcn: 0,
                actual_size: 0x1_0000_0001
            })
        );
    }

    #[test]
    fn logged_utility_stream_keeps_its_name_and_others_are_kept_undecoded() {
        let mut raw = build_record(&[
            resident_attribute(0x100, "$TXF_DATA", &[0u8; 0x38]),
            resident_attribute(0x90, "$I30", &[0u8; 0x20]),
        ]);
        let record = parse_file_record(&mut raw, 0);
        assert!(record.parse_errors.is_empty(), "{:?}", record.parse_errors);
        assert_eq!(record.attributes[0].name, "$TXF_DATA");
        assert_eq!(
            record.attributes[0].body,
            AttributeBody::LoggedUtilityStream
        );
        assert_eq!(record.attributes[1].body, AttributeBody::Other);
    }

    #[test]
    fn key_and_extension_follow_upstream() {
        let mut raw = build_record(&si_and_fn());
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record.key(),
            RecordKey {
                entry: 42,
                sequence: 1
            }
        );
        assert_eq!(record.key().to_string(), "0000002A-00000001");

        let mut raw = build_record(&si_and_fn());
        put_u16(&mut raw, 0x16, 2);
        put_u16(&mut raw, 0x10, 0);
        raw[0x20..0x28].copy_from_slice(&((3_u64 << 48) | 0x1_0000_0007).to_le_bytes());
        let record = parse_file_record(&mut raw, 0);
        assert!(!record.in_use() && record.is_directory());
        assert_eq!(record.key().to_string(), "0000002A-FFFFFFFF");
        assert_eq!(
            (record.base_entry, record.base_sequence),
            (0x1_0000_0007, 3)
        );
        assert!(record.is_extension());
    }

    #[test]
    fn check_filetime_blanks_nonpositive_and_past_9999() {
        assert_eq!(check_filetime(-1), 0);
        assert_eq!(check_filetime(0), 0);
        assert_eq!(check_filetime(2_650_467_744_000_000_000), 0);
        assert_eq!(
            check_filetime(2_650_467_743_999_999_999),
            2_650_467_743_999_999_999
        );
    }

    #[test]
    fn attribute_type_names_match_the_dotnet_enum() {
        assert_eq!(attribute_type_name(0x40), "VolumeVersionObjectId");
        assert_eq!(attribute_type_name(0x1000), "UserDefinedAttribute");
        assert_eq!(attribute_type_name(0x12345), "74565");
        assert_eq!(attribute_type_name(0x8000_0000), "-2147483648");
    }
}
