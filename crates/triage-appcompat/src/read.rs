//! Bounds-checked reads, mirroring upstream `Bytes` (AppCompatCache 2026.10).
//!
//! The value is evidence: it can be truncated or not be what it claims to be.
//! Every offset is a `u64`, every sum saturates, and every read is checked
//! with [`fits`] first, so no input can make a read panic. A read that does
//! not fit returns the `Bytes.Need` message for the field being read.

use chrono::{DateTime, Datelike, Utc};

use crate::{filetime_to_utc, CacheError};

/// FILETIME for 9999-12-31T23:59:59.9999999Z: `DateTimeOffset.MaxValue.UtcTicks`
/// less the 1601 epoch's ticks, the bound `Bytes.FileTime` checks.
const FILETIME_MAX: i64 = 2_650_467_743_999_999_999;

/// `len` bytes at `off` lie inside `raw` (`Bytes.Fits`).
pub(crate) fn fits(raw: &[u8], off: u64, len: u64) -> bool {
    off.checked_add(len)
        .is_some_and(|end| u64::try_from(raw.len()).is_ok_and(|n| end <= n))
}

fn past_end(raw: &[u8], off: u64, len: u64, field: &str) -> CacheError {
    CacheError::new(format!(
        "{field} (0x{len:X} bytes at 0x{off:X}) is past the end of the data (0x{:X} bytes)",
        raw.len()
    ))
}

/// `len` bytes at `off` lie inside `raw`, or the `Bytes.Need` error naming
/// `field`.
pub(crate) fn need(raw: &[u8], off: u64, len: u64, field: &str) -> Result<(), CacheError> {
    if fits(raw, off, len) {
        Ok(())
    } else {
        Err(past_end(raw, off, len, field))
    }
}

/// The `len` bytes at `off` (`Bytes.Slice`).
pub(crate) fn slice<'a>(
    raw: &'a [u8],
    off: u64,
    len: u64,
    field: &str,
) -> Result<&'a [u8], CacheError> {
    need(raw, off, len, field)?;
    let range = usize::try_from(off)
        .ok()
        .zip(usize::try_from(off.saturating_add(len)).ok());
    range
        .and_then(|(start, end)| raw.get(start..end))
        .ok_or_else(|| past_end(raw, off, len, field))
}

fn array<const N: usize>(raw: &[u8], off: u64, field: &str) -> Result<[u8; N], CacheError> {
    let bytes = slice(raw, off, N as u64, field)?;
    bytes
        .try_into()
        .map_err(|_| CacheError::new(format!("{field} is not {N} bytes")))
}

/// A little-endian `u16` at `off` (`Bytes.U16`).
pub(crate) fn u16_at(raw: &[u8], off: u64, field: &str) -> Result<u16, CacheError> {
    array(raw, off, field).map(u16::from_le_bytes)
}

/// A little-endian `u32` at `off` (`Bytes.U32`).
pub(crate) fn u32_at(raw: &[u8], off: u64, field: &str) -> Result<u32, CacheError> {
    array(raw, off, field).map(u32::from_le_bytes)
}

/// A little-endian `i64` at `off` (`Bytes.I64`).
pub(crate) fn i64_at(raw: &[u8], off: u64, field: &str) -> Result<i64, CacheError> {
    array(raw, off, field).map(i64::from_le_bytes)
}

/// `len` bytes at `off` decoded as .NET's `Encoding.Unicode` does
/// (`Bytes.Utf16`): an unpaired surrogate becomes U+FFFD, and so does an odd
/// trailing byte.
pub(crate) fn utf16(raw: &[u8], off: u64, len: u64, field: &str) -> Result<String, CacheError> {
    let bytes = slice(raw, off, len, field)?;
    let (pairs, rest) = bytes.as_chunks::<2>();
    let mut s: String = char::decode_utf16(pairs.iter().map(|p| u16::from_le_bytes(*p)))
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    if !rest.is_empty() {
        s.push(char::REPLACEMENT_CHARACTER);
    }
    Ok(s)
}

/// The 4 bytes at `off`, or `None` past the end (`Bytes.Ascii(b, off, 4)`;
/// comparing raw bytes equals comparing the ASCII text for a signature).
pub(crate) fn ascii4(raw: &[u8], off: u64) -> Option<[u8; 4]> {
    array(raw, off, "Signature").ok()
}

/// A cache entry's last-modified FILETIME as `Bytes.FileTime` reads it: `None`
/// for 0 and below, past 9999-12-31, or in the year 1601.
pub(crate) fn entry_time(ft: i64) -> Option<DateTime<Utc>> {
    if ft <= 0 || ft > FILETIME_MAX {
        return None;
    }
    filetime_to_utc(u64::try_from(ft).ok()?).filter(|t| t.year() != 1601)
}

/// A path as the cache stores it, without the `\??\` prefix (`Bytes.CleanPath`,
/// which removes every occurrence).
pub(crate) fn clean_path(path: &str) -> String {
    path.replace(r"\??\", "")
}
