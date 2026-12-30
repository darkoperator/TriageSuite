//! .NET-compatible renderers for the values MFTECmd 2026.10.4 prints.
//!
//! MFTECmd formats several columns through .NET itself: `[Flags]` enums
//! through `Enum.ToString()` (with `", "` replaced by `"|"`), extensions
//! through `Path.GetExtension`, GUIDs through `Guid.ToString()`, and
//! resident `Zone.Identifier` streams through code page 1252. Each function
//! here reproduces one of those, so a column matches EZ byte for byte.

/// `StandardInfo.Flag` (MFT `Attributes/StandardInfo.cs`) without its `None`
/// member, which [`flags_to_string`] takes as `zero_name`. The enum is an
/// `int`, so it renders signed.
pub const SI_FLAGS: &[(u32, &str)] = &[
    (0x01, "ReadOnly"),
    (0x02, "Hidden"),
    (0x04, "System"),
    (0x08, "VolumeLabel"),
    (0x10, "Directory"),
    (0x20, "Archive"),
    (0x40, "Device"),
    (0x80, "Normal"),
    (0x100, "Temporary"),
    (0x200, "SparseFile"),
    (0x400, "ReparsePoint"),
    (0x800, "Compressed"),
    (0x1000, "Offline"),
    (0x2000, "NotContentIndexed"),
    (0x4000, "Encrypted"),
    (0x8000, "IntegrityStream"),
    (0x10000, "Virtual"),
    (0x20000, "NoScrubData"),
    (0x40000, "RecallOnOpen"),
    (0x80000, "Pinned"),
    (0x100000, "UnPinned"),
    (0x400000, "RecallOnDataAccess"),
    (0x1000_0000, "IsDirectory"),
    (0x2000_0000, "IsIndexView"),
];

/// `UsnEntry.UpdateReasonFlag` (MFT `Usn/UsnEntry.cs`), a `uint` enum with no
/// zero member: it renders unsigned and 0 prints as `0`.
pub const USN_REASONS: &[(u32, &str)] = &[
    (0x0000_0001, "DataOverwrite"),
    (0x0000_0002, "DataExtend"),
    (0x0000_0004, "DataTruncation"),
    (0x0000_0010, "NamedDataOverwrite"),
    (0x0000_0020, "NamedDataExtend"),
    (0x0000_0040, "NamedDataTruncation"),
    (0x0000_0100, "FileCreate"),
    (0x0000_0200, "FileDelete"),
    (0x0000_0400, "EaChange"),
    (0x0000_0800, "SecurityChange"),
    (0x0000_1000, "RenameOldName"),
    (0x0000_2000, "RenameNewName"),
    (0x0000_4000, "IndexableChange"),
    (0x0000_8000, "BasicInfoChange"),
    (0x0001_0000, "HardLinkChange"),
    (0x0002_0000, "CompressionChange"),
    (0x0004_0000, "EncryptionChange"),
    (0x0008_0000, "ObjectIdChange"),
    (0x0010_0000, "ReparsePointChange"),
    (0x0020_0000, "StreamChange"),
    (0x0040_0000, "TransactedChange"),
    (0x0080_0000, "IntegrityChange"),
    (0x8000_0000, "Close"),
];

/// `UsnEntry.FileAttributeFlag` (MFT `Usn/UsnEntry.cs`), an `int` enum with
/// no zero member: it renders signed and 0 prints as `0`.
pub const USN_FILE_ATTRIBUTES: &[(u32, &str)] = &[
    (0x01, "ReadOnly"),
    (0x02, "Hidden"),
    (0x04, "System"),
    (0x08, "VolumeLabel"),
    (0x10, "Directory"),
    (0x20, "Archive"),
    (0x40, "Device"),
    (0x80, "Normal"),
    (0x100, "Temporary"),
    (0x200, "SparseFile"),
    (0x400, "ReparsePoint"),
    (0x800, "Compressed"),
    (0x1000, "Offline"),
    (0x2000, "NotContentIndexed"),
    (0x4000, "Encrypted"),
    (0x8000, "IntegrityStream"),
    (0x10000, "Virtual"),
    (0x20000, "NoScrubData"),
    (0x40000, "HasEa"),
    (0x1000_0000, "IsDirectory"),
    (0x2000_0000, "IsIndexView"),
];

/// `NameTypes` (MFT `Attributes/FileInfo.cs`) without its zero member
/// `Posix`, which [`flags_to_string`] takes as `zero_name`. A `[Flags]` enum,
/// so a value with a bit no member covers (7) prints as the number.
pub const NAME_TYPES: &[(u32, &str)] = &[(1, "Windows"), (2, "Dos"), (3, "DosWindows")];

/// `NtfsOperation` (MFT `LogFile/NtfsLogRecord.cs`), a `ushort` enum that is
/// not `[Flags]`: [`ntfs_operation_name`] renders a value it does not define
/// as the decimal number.
pub const NTFS_OPERATIONS: &[(u16, &str)] = &[
    (0x00, "Noop"),
    (0x01, "CompensationLogRecord"),
    (0x02, "InitializeFileRecordSegment"),
    (0x03, "DeallocateFileRecordSegment"),
    (0x04, "WriteEndOfFileRecordSegment"),
    (0x05, "CreateAttribute"),
    (0x06, "DeleteAttribute"),
    (0x07, "UpdateResidentValue"),
    (0x08, "UpdateNonresidentValue"),
    (0x09, "UpdateMappingPairs"),
    (0x0A, "DeleteDirtyClusters"),
    (0x0B, "SetNewAttributeSizes"),
    (0x0C, "AddIndexEntryRoot"),
    (0x0D, "DeleteIndexEntryRoot"),
    (0x0E, "AddIndexEntryAllocation"),
    (0x0F, "DeleteIndexEntryAllocation"),
    (0x10, "WriteEndOfIndexBuffer"),
    (0x11, "SetIndexEntryVcnRoot"),
    (0x12, "SetIndexEntryVcnAllocation"),
    (0x13, "UpdateFileNameRoot"),
    (0x14, "UpdateFileNameAllocation"),
    (0x15, "SetBitsInNonresidentBitMap"),
    (0x16, "ClearBitsInNonresidentBitMap"),
    (0x17, "HotFix"),
    (0x18, "EndTopLevelAction"),
    (0x19, "PrepareTransaction"),
    (0x1A, "CommitTransaction"),
    (0x1B, "ForgetTransaction"),
    (0x1C, "OpenNonresidentAttribute"),
    (0x1D, "OpenAttributeTableDump"),
    (0x1E, "AttributeNamesDump"),
    (0x1F, "DirtyPageTableDump"),
    (0x20, "TransactionTableDump"),
    (0x21, "UpdateRecordDataRoot"),
    (0x22, "UpdateRecordDataAllocation"),
    (0x23, "UpdateRelativeDataInIndex"),
    (0x24, "UpdateRelativeDataInIndex2"),
    (0x25, "ZeroEndOfFileRecord"),
];

/// `NtfsOperation.ToString()`: the member name, or the decimal value.
pub fn ntfs_operation_name(op: u16) -> String {
    NTFS_OPERATIONS
        .iter()
        .find(|(v, _)| *v == op)
        .map_or_else(|| op.to_string(), |(_, name)| (*name).to_string())
}

/// `FileRecord.EntryFlag` (MFT `MFT/FileRecord.cs`), a `[Flags]` enum,
/// without its zero member `IsFree`, which [`flags_to_string`] takes as
/// `zero_name`. The field is read as a `short`, so it renders signed.
pub const ENTRY_FLAGS: &[(u32, &str)] = &[
    (0x1, "InUse"),
    (0x2, "IsDirectory"),
    (0x4, "IsMetaDataRecord"),
    (0x8, "IsIndexView"),
];

/// `SkSecurityDescriptor.ControlEnum` (MFT `Attributes/SKSecurityDescriptor.cs`),
/// an `int` enum with no zero member: 0 prints as `0`. The control word is a
/// `u16`, so signed and unsigned rendering agree.
pub const SD_CONTROL: &[(u32, &str)] = &[
    (0x0001, "SeOwnerDefaulted"),
    (0x0002, "SeGroupDefaulted"),
    (0x0004, "SeDaclPresent"),
    (0x0008, "SeDaclDefaulted"),
    (0x0010, "SeSaclPresent"),
    (0x0020, "SeSaclDefaulted"),
    (0x0040, "SeDaclUntrusted"),
    (0x0080, "SeServerSecurity"),
    (0x0100, "SeDaclAutoInheritReq"),
    (0x0200, "SeSaclAutoInheritReq"),
    (0x0400, "SeDaclAutoInherited"),
    (0x0800, "SeSaclAutoInherited"),
    (0x1000, "SeDaclProtected"),
    (0x2000, "SeSaclProtected"),
    (0x4000, "SeRmControlValid"),
    (0x8000, "SeSelfRelative"),
];

/// `AceRecord.AceFlagsEnum` (MFT `Attributes/ACERecord.cs`) without its
/// `None` member, which [`flags_to_string`] takes as `zero_name`.
pub const ACE_FLAGS: &[(u32, &str)] = &[
    (0x01, "ObjectInheritAce"),
    (0x02, "ContainerInheritAce"),
    (0x04, "NoPropagateInheritAce"),
    (0x08, "InheritOnlyAce"),
    (0x10, "InheritedAce"),
    (0x40, "SuccessfulAccessAceFlag"),
    (0x80, "FailedAccessAceFlag"),
];

/// `AceRecord.MasksEnum` (MFT `Attributes/ACERecord.cs`), an `int` enum with
/// no zero member. `FullControl` is the composite `0x000F003F`: .NET takes
/// the largest member that fits first, so it absorbs the bits it covers.
pub const ACE_MASKS: &[(u32, &str)] = &[
    (0x0000_0001, "FileReadDirList"),
    (0x0000_0002, "FileWriteFileAdd"),
    (0x0000_0004, "CreateSubDir"),
    (0x0000_0008, "ReadEa"),
    (0x0000_0010, "WriteEa"),
    (0x0000_0020, "FilEExecute"),
    (0x0000_0080, "ReadAttrs"),
    (0x0000_0100, "WriteAttrs"),
    (0x0000_0200, "WriteOwnProp"),
    (0x0000_0400, "DeleteOwnProp"),
    (0x0000_0800, "ViewOwnProp"),
    (0x0000_4000, "TrusteeOwn"),
    (0x0000_8000, "UserAsContact"),
    (0x0001_0000, "Delete"),
    (0x0002_0000, "ReadControl"),
    (0x0004_0000, "WriteDac"),
    (0x0008_0000, "WriteOwner"),
    (0x000F_003F, "FullControl"),
    (0x0010_0000, "Synchronize"),
];

/// .NET `[Flags]` `Enum.ToString()`, with the `", "` separator MFTECmd
/// replaces by `"|"`.
///
/// `members` holds the non-zero members; `zero_name` is the enum's zero
/// member, if it has one. A value with a bit no member covers prints as the
/// bare number, the way .NET does: `value as i32` for an `int` enum
/// (`signed`), `u32` otherwise.
pub fn flags_to_string(
    value: u32,
    members: &[(u32, &str)],
    zero_name: Option<&str>,
    signed: bool,
) -> String {
    if value == 0 {
        return zero_name.unwrap_or("0").to_string();
    }
    let mut sorted: Vec<(u32, &str)> = members.iter().copied().filter(|(v, _)| *v != 0).collect();
    sorted.sort_by_key(|(v, _)| *v);
    let mut remainder = value;
    let mut taken = Vec::new();
    for &(member, name) in sorted.iter().rev() {
        if remainder & member == member {
            remainder &= !member;
            taken.push(name);
        }
    }
    if remainder != 0 {
        return if signed {
            (value as i32).to_string()
        } else {
            value.to_string()
        };
    }
    taken.reverse();
    taken.join("|")
}

/// .NET `Path.GetExtension`: from the last `.` after the last directory
/// separator, or empty when there is none or the `.` is the last character.
///
/// Only `/` ends the scan. This follows the oracle, which was generated by
/// MFTECmd on macOS: Unix .NET's `Path.GetExtension("a.b\c")` is `.b\c`.
/// Windows MFTECmd also treats `\` as a separator and would give "" for such a
/// name, which a POSIX-namespace NTFS name (as ntfs-3g creates) can be. `:`
/// is not a separator on either platform.
pub fn get_extension(name: &str) -> String {
    for (index, ch) in name.char_indices().rev() {
        match ch {
            '.' => {
                return if index + 1 == name.len() {
                    String::new()
                } else {
                    name.get(index..).unwrap_or_default().to_string()
                };
            }
            '/' => return String::new(),
            _ => {}
        }
    }
    String::new()
}

/// `Guid.ToString()` ("D" format, lowercase) of a GUID's 16 raw bytes: the
/// first three groups are little-endian, the last two are in byte order.
pub fn guid_to_string(bytes: &[u8; 16]) -> String {
    let [a0, a1, a2, a3, b0, b1, c0, c1, d0, d1, e0, e1, e2, e3, e4, e5] = *bytes;
    format!(
        "{a3:02x}{a2:02x}{a1:02x}{a0:02x}-{b1:02x}{b0:02x}-{c1:02x}{c0:02x}-{d0:02x}{d1:02x}-\
         {e0:02x}{e1:02x}{e2:02x}{e3:02x}{e4:02x}{e5:02x}"
    )
}

/// 0x80..=0x9F of Windows-1252 as .NET's `CodePagesEncodingProvider` decodes
/// them. The five bytes 1252 leaves undefined (0x81, 0x8D, 0x8F, 0x90, 0x9D)
/// map to the C1 control of the same value; every other byte is Latin-1.
const CP1252_HIGH: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// `Encoding.GetEncoding(1252).GetString(bytes)`.
pub fn decode_cp1252(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0x9F => CP1252_HIGH
                .get(usize::from(b - 0x80))
                .copied()
                .unwrap_or(char::REPLACEMENT_CHARACTER),
            _ => char::from(b),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_with_unknown_bit_render_as_decimal() {
        assert_eq!(
            flags_to_string(0x8000_0006, SI_FLAGS, Some("None"), true),
            "-2147483642"
        );
        assert_eq!(
            flags_to_string(0x8100_0100, USN_REASONS, None, false),
            "2164261120"
        );
    }

    #[test]
    fn flags_render_ascending_with_pipes() {
        assert_eq!(
            flags_to_string(0x2000_0006, SI_FLAGS, Some("None"), true),
            "Hidden|System|IsIndexView"
        );
        assert_eq!(
            flags_to_string(0x8000_0100, USN_REASONS, None, false),
            "FileCreate|Close"
        );
    }

    #[test]
    fn zero_flags() {
        assert_eq!(flags_to_string(0, SI_FLAGS, Some("None"), true), "None");
        assert_eq!(flags_to_string(0, USN_REASONS, None, false), "0");
        assert_eq!(flags_to_string(0, USN_FILE_ATTRIBUTES, None, true), "0");
    }

    #[test]
    fn control_flags_render_ascending_with_pipes() {
        assert_eq!(
            flags_to_string(0x8C14, SD_CONTROL, None, false),
            "SeDaclPresent|SeSaclPresent|SeDaclAutoInherited|SeSaclAutoInherited|SeSelfRelative"
        );
    }

    #[test]
    fn mask_uses_composite_full_control() {
        assert_eq!(
            flags_to_string(0x001F_003F, ACE_MASKS, None, true),
            "FullControl|Synchronize"
        );
        // The DESKTOP `--ds 256` mask.
        assert_eq!(
            flags_to_string(0x0012_0089, ACE_MASKS, None, true),
            "FileReadDirList|ReadEa|ReadAttrs|ReadControl|Synchronize"
        );
        // The remainder 0x40 has no member: .NET prints the whole value.
        assert_eq!(
            flags_to_string(0x001F_01FF, ACE_MASKS, None, true),
            "2032127"
        );
    }

    #[test]
    fn get_extension_matches_dotnet() {
        for (name, expected) in [
            (".inUse", ".inUse"),
            ("13.0.0.0", ".0"),
            ("a.", ""),
            ("noext", ""),
            ("x.tar.gz", ".gz"),
            ("Zone.Identifier", ".Identifier"),
            ("dir.d/file", ""),
            // Unix .NET (the oracle's platform): `\` is not a separator.
            ("a.b\\c", ".b\\c"),
            ("c:x.y", ".y"),
        ] {
            assert_eq!(get_extension(name), expected, "{name}");
        }
    }

    #[test]
    fn guid_to_string_is_mixed_endian_lowercase() {
        let bytes = [
            0x90, 0xd8, 0x69, 0x29, 0xfc, 0x75, 0xa4, 0x43, 0x8e, 0x2a, 0xea, 0x61, 0x6f, 0x8b,
            0x70, 0x71,
        ];
        assert_eq!(
            guid_to_string(&bytes),
            "2969d890-75fc-43a4-8e2a-ea616f8b7071"
        );
    }

    #[test]
    fn cp1252_maps_euro_and_keeps_nul_and_undefined() {
        assert_eq!(
            decode_cp1252(&[0x80, 0x00, 0x81, 0x41]),
            "\u{20AC}\u{0}\u{81}A"
        );
    }
}
