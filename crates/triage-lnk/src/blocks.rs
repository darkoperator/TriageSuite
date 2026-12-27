//! Per-block validity of the ExtraData chain, as Lnk 2026.10 decides it.
//!
//! Lnk 2026.10's `LnkFile.ParseExtraBlock` (`LnkFile.cs` 417-445) builds each
//! block's class and turns any exception into a `DamagedDataBlock`. LECmd and
//! JLECmd surface the result only as `ExtraBlocksPresent` (each block's
//! `GetType().Name`), so a block is decoded here only as far as deciding which
//! of the two names it gets (plan ruling R1). The exceptions are:
//!
//! - a block shorter than 8 bytes (no signature);
//! - an unknown signature;
//! - `RequireSize` (`ExtraDataBase.cs`): each class's MS-SHLLINK minimum;
//! - `DarwinDataBlock`: a descriptor character outside its Base85 alphabet;
//! - `PropertyStoreDataBlock`: the ExtensionBlocks `PropertyStore` rule
//!   ([`crate::propstore`]).
//!
//! Nothing else in the 2026.10 block constructors can throw: their string
//! reads are clamped to the block (`Helpers.ReadAnsiZ`/`ReadUnicodeZ`) and the
//! Vista IDList collects its errors instead of throwing.

use triage_shellitems::Flavor;

/// The class name Lnk gives a block it could not parse.
pub(crate) const DAMAGED: &str = "DamagedDataBlock";

const DARWIN: u32 = 0xA000_0006;
const PROPERTY_STORE: u32 = 0xA000_0009;

/// (signature, C# class name, `RequireSize` minimum) for every block class
/// `ParseExtraBlock` knows (`ExtraDataTypes`, `ExtraData/*.cs`).
const BLOCKS: [(u32, &str, usize); 11] = [
    (0xA000_0001, "EnvironmentVariableDataBlock", 0x314),
    (0xA000_0002, "ConsoleDataBlock", 0xCC),
    (0xA000_0003, "TrackerDataBaseBlock", 0x60),
    (0xA000_0004, "ConsoleFeDataBlock", 0x0C),
    (0xA000_0005, "SpecialFolderDataBlock", 0x10),
    (DARWIN, "DarwinDataBlock", 0x314),
    (0xA000_0007, "IconEnvironmentDataBlock", 0x314),
    (0xA000_0008, "ShimDataBlock", 0x88),
    (PROPERTY_STORE, "PropertyStoreDataBlock", 0x0C),
    (0xA000_000B, "KnownFolderDataBlock", 0x1C),
    (0xA000_000C, "VistaAndAboveIdListDataBlock", 0x0A),
];

/// The name `ExtraBlocksPresent` gives `block` (the whole block, size and
/// signature included): its class name, or [`DAMAGED`]. `codepage` decodes
/// the Darwin descriptor's ANSI copy; `flavor` picks the ExtensionBlocks
/// PropertyStore rule (2026.10.8 for LECmd, 2026.10.0 for JLECmd).
pub(crate) fn classify(block: &[u8], codepage: u16, flavor: Flavor) -> &'static str {
    let Some(sig) = block.get(4..8) else {
        return DAMAGED;
    };
    let sig = u32::from_le_bytes([sig[0], sig[1], sig[2], sig[3]]);
    let Some(&(_, name, minimum)) = BLOCKS.iter().find(|(s, _, _)| *s == sig) else {
        return DAMAGED;
    };
    if block.len() < minimum {
        return DAMAGED;
    }
    let valid = match sig {
        DARWIN => darwin_is_valid(block, codepage),
        PROPERTY_STORE => {
            crate::propstore::property_store_is_valid(block.get(8..).unwrap_or(&[]), flavor)
        }
        _ => true,
    };
    if valid {
        name
    } else {
        DAMAGED
    }
}

/// `DarwinDataBlock.QuadToHex`'s alphabet; any other character throws.
const BASE85: &[u8] =
    b"!$%&'()*+,-.0123456789=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{}~";

/// Whether `DarwinDataBlock`'s constructor (`DarwinDataBlock.cs` 21-52) gets
/// through its descriptor without `QuadToHex` throwing.
///
/// The descriptor is the ANSI copy (offset 8, up to offset 268, decoded with
/// the code page, to its NUL) unless that is empty, then the UTF-16 copy
/// (offset 268, up to 788, to its NUL). It is split on `<` if it has one,
/// else `>`; the first 20 UTF-16 units of the first segment (the product code)
/// and of the second (the component id) are decoded when that segment has at
/// least 20, and every one of them must be in the Base85 alphabet. The
/// feature name after the product code is never decoded.
pub(crate) fn darwin_is_valid(block: &[u8], codepage: u16) -> bool {
    let descriptor = darwin_descriptor(block, codepage);
    let sep = if descriptor.contains(&u16::from(b'<')) {
        u16::from(b'<')
    } else {
        u16::from(b'>')
    };
    let mut segs = descriptor.split(|&u| u == sep);
    let decodable = |seg: &[u16]| {
        seg.len() < 20
            || seg[..20]
                .iter()
                .all(|&u| u8::try_from(u).is_ok_and(|b| BASE85.contains(&b)))
    };
    let product = segs.next().unwrap_or(&[]);
    let component = segs.next().unwrap_or(&[]);
    decodable(product) && decodable(component)
}

/// The descriptor `DarwinDataBlock` decodes, as UTF-16 units (the units of a
/// .NET string, which is what `Length` and `Substring` count).
fn darwin_descriptor(block: &[u8], codepage: u16) -> Vec<u16> {
    let ansi = block.get(8..block.len().min(268)).unwrap_or(&[]);
    let ansi = &ansi[..ansi.iter().position(|&b| b == 0).unwrap_or(ansi.len())];
    if !ansi.is_empty() {
        // Encoding.GetString does no BOM sniffing.
        let (text, _) = crate::stringdata::encoding_for(codepage).decode_without_bom_handling(ansi);
        return text.encode_utf16().collect();
    }
    let unicode = block.get(268..block.len().min(788)).unwrap_or(&[]);
    let units: Vec<u16> = unicode
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    // Encoding.Unicode.GetString replaces each lone surrogate with U+FFFD,
    // which is outside the alphabet either way.
    String::from_utf16_lossy(&units).encode_utf16().collect()
}
