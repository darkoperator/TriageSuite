//! Windows ShimCache (AppCompatCache) parser, a port of the AppCompatCache
//! library of AppCompatCacheParser 2026.10. Shared by RETriage's RECmd
//! AppCompatCache plugin and AppCompatTriage.
//!
//! [`parse_cache`] ports `AppCompatCache.Init`: it recognises the format from
//! the value itself and hands it to one reader per upstream parser.
//!
//! | Format | Recognised by | Reader |
//! |---|---|---|
//! | Windows XP | `u32@0 == 0xDEADBEEF` | `xp` (`WindowsXP`) |
//! | Vista / 2003 / 2008 | `u32@0 == 0xBADC0FFE` | `table` (`VistaWin2k3Win2k8`) |
//! | Windows 7 (x86, x64) | `u32@0 == 0xBADC0FEE` | `table` (`Windows7`) |
//! | Windows 8.0 / 2012 | `"00ts"` at 128 | [`win8`] (`Windows8x`) |
//! | Windows 8.1 / 2012 R2 | `"10ts"` at 128 | [`win8`] (`Windows8x`) |
//! | Windows 10 / 11 | `u32@0` = header size (`>= 0x30`), `"10ts"` there; `0x34` is Creators and later | [`win10`] (`Windows10`) |
//!
//! XP keeps 96 fixed slots and an LRU array of slot numbers in its header.
//! Vista and 7 keep a table of fixed-size entries pointing at their paths,
//! laid out differently on 32- and 64-bit Windows, so the layout is checked
//! against the data rather than taken from the hint. A damaged entry in
//! either is a parse error and the rest are still read.
//!
//! Windows 8 and later entry formats (each entry starts with its signature, then a `u32` the
//! parsers skip and a `u32` entry size counting the bytes after these 12):
//! - Windows 10/11: path size `u16`, UTF-16 path, FILETIME, data size `u32`,
//!   data. The data is tag records ([`data_tags`]); tag [`EXECUTED_TAG`]
//!   means executed.
//! - Windows 8.x: path size `u16`, UTF-16 path, package size `u16` and
//!   package, insertion flags `u32` (bit 2 means executed), shim flags `u32`,
//!   FILETIME, data size `u32`, data.
//!
//! In those, a damaged entry ends the walk with a parse error in [`Cache::errors`] and
//! keeps the entries before it, because the entry size is the only way to the
//! next entry. A value that is too small or of no known format is a
//! [`CacheError`]. Every read is bounds-checked (`read`), as upstream `Bytes`.
//!
//! [`slack_entries`] recovers the Windows 8 to 11 entries left in the slack of
//! the value's cell that are no longer in the cache (`Slack`).

use std::fmt;

use chrono::{DateTime, Utc};

mod read;
mod slack;
mod table;
mod win10;
mod win8;
mod xp;

pub use slack::{recover_slack, slack_entries};

/// Whether the cache says the file was executed (`AppCompatCache.Execute`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executed {
    Yes,
    No,
    /// The format does not record it (Windows XP; Vista on 32-bit systems).
    NotApplicable,
}

impl Executed {
    /// The value as AppCompatCacheParser writes it: `Yes`, `No` or `NA`.
    pub fn as_str(self) -> &'static str {
        match self {
            Executed::Yes => "Yes",
            Executed::No => "No",
            Executed::NotApplicable => "NA",
        }
    }
}

/// The cache format (`AppCompatCache.OperatingSystemVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    WindowsXp,
    Vista,
    Windows7x86,
    Windows7x64,
    Windows80,
    Windows81,
    Windows10,
    Windows10Creators,
}

impl Os {
    /// The upstream enum member's name, as AppCompatCacheParser logs it.
    pub fn ez_name(self) -> &'static str {
        match self {
            Os::WindowsXp => "WindowsXP",
            Os::Vista => "WindowsVistaWin2k3Win2k8",
            Os::Windows7x86 => "Windows7x86",
            Os::Windows7x64 => "Windows7x64_Windows2008R2",
            Os::Windows80 => "Windows80_Windows2012",
            Os::Windows81 => "Windows81_Windows2012R2",
            Os::Windows10 => "Windows10",
            Os::Windows10Creators => "Windows10C_11",
        }
    }
}

/// One cache entry (`CacheEntry`).
#[derive(Debug, Clone)]
pub struct ShimEntry {
    /// 0-based position in cache order (`CacheEntryPosition`).
    pub position: usize,
    /// The program path, without `\??\` (`Bytes.CleanPath`).
    pub path: String,
    /// The path size as stored (XP: 528, the fixed slot).
    pub path_size: u16,
    /// Last-modified UTC time (`Bytes.FileTime`): `None` for 0 and below,
    /// past 9999-12-31, or in the year 1601.
    pub modified_time: Option<DateTime<Utc>>,
    /// The raw FILETIME field, as read.
    pub filetime: u64,
    pub executed: Executed,
    /// Recovered from the value's data slack rather than read from the cache.
    pub from_slack: bool,
}

impl ShimEntry {
    /// The entry's identity across the cache and its slack
    /// (`CacheEntry.GetKey`): the FILETIME (0 when there is no modified time)
    /// then the path upper-cased.
    ///
    /// .NET's `ToUpperInvariant` maps each UTF-16 unit to one unit, so a
    /// character whose upper case is more than one (`ß` → `SS`) stays as it
    /// is (ruling 8).
    pub fn key(&self) -> String {
        let filetime = if self.modified_time.is_some() {
            self.filetime
        } else {
            0
        };
        let mut key = filetime.to_string();
        for c in self.path.chars() {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => key.push(u),
                _ => key.push(c),
            }
        }
        key
    }
}

/// What a value holds: its format, the entries in cache order, one message
/// per damaged entry (`IAppCompatCache.ParseErrors`), and the warnings
/// upstream logs while reading it (the Vista/Windows 7 layout differing from
/// the hint). The library prints nothing; the caller decides what to show.
#[derive(Debug, Clone)]
pub struct Cache {
    pub os: Os,
    pub entries: Vec<ShimEntry>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// A value that cannot be parsed at all: too small, or of no known format
/// (`AppCompatCacheParseException`). Also the error of a single damaged
/// entry, before the walk turns it into a parse error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheError {
    pub message: String,
}

impl CacheError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        CacheError {
            message: message.into(),
        }
    }
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CacheError {}

/// Parse an `AppCompatCache` value of any format (`AppCompatCache.Init`).
///
/// `is_32bit_hint` is the hive's `PROCESSOR_ARCHITECTURE == "x86"`; only the
/// Windows 7 and Vista layouts use it, and they check it against the data.
pub fn parse_cache(raw: &[u8], is_32bit_hint: bool) -> Result<Cache, CacheError> {
    if raw.len() < 8 {
        return Err(CacheError::new(format!(
            "The AppCompatCache value is too small ({} bytes)",
            raw.len()
        )));
    }
    let sig_num = read::u32_at(raw, 0, "Signature")?;
    match sig_num {
        0xDEAD_BEEF => return xp::parse(raw),
        0xBADC_0FFE => return Ok(entry_table(raw, 8, is_32bit_hint, false)),
        0xBADC_0FEE => return Ok(entry_table(raw, 128, is_32bit_hint, true)),
        _ => {}
    }
    match read::ascii4(raw, 128).as_ref() {
        Some(b"00ts") => return Ok(win8::parse(raw, Os::Windows80)),
        Some(b"10ts") => return Ok(win8::parse(raw, Os::Windows81)),
        _ => {}
    }
    let header = u64::from(sig_num);
    if header >= 0x30
        && read::fits(raw, header, 1)
        && read::ascii4(raw, header).as_ref() == Some(b"10ts")
    {
        let os = if header == 0x34 {
            Os::Windows10Creators
        } else {
            Os::Windows10
        };
        return win10::parse(raw, os);
    }
    Err(unknown_format(raw))
}

/// A Windows 7 (`Windows7`: header 128, insertion flag 0x2 means executed) or
/// Vista/2003/2008 (`VistaWin2k3Win2k8`: header 8, the flags mean executed
/// only in the 64-bit layout) value, read with the layout the data supports.
fn entry_table(raw: &[u8], table_start: u64, is_32bit_hint: bool, win7: bool) -> Cache {
    // `(int)` of the stored u32, as upstream: past i32::MAX it is negative.
    let count = read::u32_at(raw, 4, "Number of entries")
        .map(u32::cast_signed)
        .unwrap_or(0);
    let (l32, l64) = if win7 {
        (&table::WIN7X86, &table::WIN7X64)
    } else {
        (&table::VISTA32, &table::VISTA64)
    };
    let mut warnings = Vec::new();
    let is_32bit = table::is_32bit(
        raw,
        table_start,
        count,
        is_32bit_hint,
        (l32, l64),
        &mut warnings,
    );
    let mut errors = Vec::new();
    let layout = if is_32bit { l32 } else { l64 };
    let flags_mean_executed = win7 || !is_32bit;
    let entries = table::read(
        raw,
        table_start,
        count,
        layout,
        flags_mean_executed,
        &mut errors,
    );
    let os = match (win7, is_32bit) {
        (true, true) => Os::Windows7x86,
        (true, false) => Os::Windows7x64,
        (false, _) => Os::Vista,
    };
    Cache {
        os,
        entries,
        errors,
        warnings,
    }
}

/// `AppCompatCache.Init`'s error for a value of no known format, the length
/// grouped in thousands as .NET's `N0` writes it.
fn unknown_format(raw: &[u8]) -> CacheError {
    let start: Vec<String> = raw.iter().take(16).map(|b| format!("{b:02X}")).collect();
    CacheError::new(format!(
        "Unable to determine operating system! The AppCompatCache value ({} bytes) starts with {}. \
         If it is a valid cache, please send the hive to saericzimmerman@gmail.com",
        thousands(raw.len()),
        start.join("-")
    ))
}

/// `n` with a comma between each group of three digits (`{n:N0}`).
fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Walk the entries from `start` while 12 bytes remain and each starts with
/// `signature`, as the `Windows10` and `Windows8x` constructors do. A damaged
/// entry ends the walk with a parse error: entry sizes are what lead to the
/// next entry, so the rest cannot be found.
pub(crate) fn walk(
    raw: &[u8],
    start: u64,
    signature: &[u8; 4],
    read_entry: impl Fn(&[u8], u64, usize) -> Result<(ShimEntry, u64), CacheError>,
) -> (Vec<ShimEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut index = start;
    while read::fits(raw, index, 12) && read::ascii4(raw, index).as_ref() == Some(signature) {
        let position = entries.len();
        match read_entry(raw, index, position) {
            Ok((entry, next)) => {
                entries.push(entry);
                index = next;
            }
            Err(e) => {
                errors.push(format!("Entry {position} at offset 0x{index:X}: {e}"));
                break;
            }
        }
    }
    (entries, errors)
}

/// RETriage's plugin scope (ruling 5): the entries when `raw` is a Win10/11
/// value, else empty.
pub fn parse_win10(raw: &[u8]) -> Vec<ShimEntry> {
    parse_cache(raw, false)
        .ok()
        .filter(|c| matches!(c.os, Os::Windows10 | Os::Windows10Creators))
        .map(|c| c.entries)
        .unwrap_or_default()
}

/// The data tag Windows sets when the file was executed
/// (AppCompatCache 2026.10 `Windows10.ExecutedTag`).
pub const EXECUTED_TAG: u32 = 0x100;

/// The `(tag, value)` records of a Win10/11 entry's Data block: 4-byte
/// aligned records of a u32 tag, a u32 size and that many bytes of value.
/// Tag 0x100 marks execution; 0x800 and 0x2000 hold the PE machine type.
/// Stops at the first record that does not fit, as AppCompatCache does.
pub fn data_tags(data: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    let mut i: usize = 0;
    std::iter::from_fn(move || {
        let header = data.get(i..i.checked_add(8)?)?;
        let tag = u32::from_le_bytes(header[0..4].try_into().ok()?);
        let size = usize::try_from(u32::from_le_bytes(header[4..8].try_into().ok()?)).ok()?;
        let start = i + 8;
        let value = data.get(start..start.checked_add(size)?)?;
        // Records are padded to 4 bytes; a padded end past the data ends the walk.
        i = start.checked_add(size.checked_next_multiple_of(4)?)?;
        Some((tag, value))
    })
}

/// Windows FILETIME (100ns since 1601-01-01 UTC) → UTC DateTime. None if 0.
///
/// Mirrors `triage_core::timestamp::filetime_to_datetime`, which this crate
/// cannot call: it is deliberately a leaf with one dependency. The copy is
/// swept by `tests/boundary.rs`.
///
/// A tick count past 9999-12-31 is not a time — the cache entry was misread,
/// or the blob was crafted. chrono itself would happily return a year-58000
/// instant, which then renders as a 5-digit year that no consumer of the
/// suite's ISO 8601 contract can parse, so it is rejected as unset instead.
pub fn filetime_to_utc(ft: u64) -> Option<DateTime<Utc>> {
    /// FILETIME for 9999-12-31T23:59:59.9999999Z (.NET DateTime.MaxValue).
    const FILETIME_MAX: u64 = 2_650_467_743_999_999_999;
    if ft == 0 || ft > FILETIME_MAX {
        return None;
    }
    const FILETIME_TO_UNIX_SECS: i64 = 11_644_473_600;
    let secs = (ft / 10_000_000) as i64 - FILETIME_TO_UNIX_SECS;
    let nanos = ((ft % 10_000_000) * 100) as u32;
    DateTime::from_timestamp(secs, nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One Data-block tag record: tag, size, value, padded to 4 bytes.
    fn tag(tag: u32, value: &[u8]) -> Vec<u8> {
        let mut out = tag.to_le_bytes().to_vec();
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    #[test]
    fn data_tags_respect_four_byte_alignment() {
        let mut data = tag(0x800, &0x8664u16.to_le_bytes()); // 8 + 2 + 2 pad
        data.extend(tag(EXECUTED_TAG, &1u32.to_le_bytes()));
        let tags: Vec<u32> = data_tags(&data).map(|(t, _)| t).collect();
        assert_eq!(tags, [0x800, EXECUTED_TAG]);
        let first = data_tags(&data).next().unwrap();
        assert_eq!(first.1, 0x8664u16.to_le_bytes());
    }

    #[test]
    fn data_tags_stop_at_record_that_does_not_fit() {
        let mut data = tag(0x800, &[1, 2, 3, 4]);
        data.extend_from_slice(&EXECUTED_TAG.to_le_bytes());
        data.extend_from_slice(&100u32.to_le_bytes()); // runs past the end
        data.extend_from_slice(&[1, 0, 0, 0]);
        let tags: Vec<u32> = data_tags(&data).map(|(t, _)| t).collect();
        assert_eq!(tags, [0x800]);
    }

    #[test]
    fn known_filetime_converts() {
        let ft: u64 = 0x01dad8578959b0c1; // 2024-07-17 14:42:23.8961857 UTC
        let dt = filetime_to_utc(ft).unwrap();
        assert_eq!(
            dt.format("%Y-%m-%d %H:%M:%S").to_string(),
            "2024-07-17 14:42:23"
        );
    }

    #[test]
    fn too_small_values_fail() {
        for value in [&[][..], &[1, 2, 3][..]] {
            let err = parse_cache(value, false).unwrap_err();
            assert!(err.message.contains("too small"), "{err}");
        }
        assert!(parse_win10(&[]).is_empty());
    }

    #[test]
    fn unknown_formats_fail() {
        // As in an image whose data ran out ("PAST END OF IMG!" filler).
        let junk = " END OF IMG!PAST".repeat(64);
        let err = parse_cache(junk.as_bytes(), false).unwrap_err();
        assert!(
            err.message.contains("Unable to determine operating system"),
            "{err}"
        );
        assert_eq!(
            err.message,
            "Unable to determine operating system! The AppCompatCache value (1,024 bytes) starts with \
             20-45-4E-44-20-4F-46-20-49-4D-47-21-50-41-53-54. If it is a valid cache, please send \
             the hive to saericzimmerman@gmail.com"
        );
        assert!(parse_win10(junk.as_bytes()).is_empty());
    }

    #[test]
    fn thousands_groups_like_n0() {
        for (n, s) in [
            (0, "0"),
            (999, "999"),
            (1000, "1,000"),
            (123_456, "123,456"),
            (1_234_567, "1,234,567"),
        ] {
            assert_eq!(thousands(n), s);
        }
    }

    #[test]
    fn entry_time_nulls_like_bytes_filetime() {
        for ft in [0, -1, i64::MAX, 1_000_000_000] {
            assert_eq!(read::entry_time(ft), None, "{ft}");
        }
        assert!(read::entry_time(0x01dad8578959b0c1).is_some());
    }
}
