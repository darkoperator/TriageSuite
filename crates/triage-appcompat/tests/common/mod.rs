//! Builders for AppCompatCache values in each format, ports of upstream's
//! `CacheBuilder` (AppCompatCacheParserTest, layouts from libyal's
//! winreg-kb). Shared by the format tests and the boundary sweeps, so a layout
//! fix reaches both. `src/slack.rs`'s unit tests include it too.

// Each test binary uses a different subset of the builders.
#![allow(dead_code)]

use chrono::{TimeZone, Utc};

/// `CacheBuilder.When`: 2024-05-06 07:08:09 UTC as a FILETIME.
pub fn when() -> i64 {
    let t = Utc.with_ymd_and_hms(2024, 5, 6, 7, 8, 9).unwrap();
    (t.timestamp() + 11_644_473_600) * 10_000_000
}

/// `s` as UTF-16LE bytes (`Encoding.Unicode.GetBytes`).
pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// `CacheBuilder.Tags`: (tag, size, value) records, 4-byte aligned.
pub fn tags(records: &[(u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, value) in records {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

/// `CacheBuilder.Win10Entry` with the path given as raw bytes.
pub fn win10_entry_bytes(path: &[u8], ft: i64, data: &[u8]) -> Vec<u8> {
    let mut body = (path.len() as u16).to_le_bytes().to_vec();
    body.extend_from_slice(path);
    body.extend_from_slice(&ft.to_le_bytes());
    body.extend_from_slice(&(data.len() as u32).to_le_bytes());
    body.extend_from_slice(data);
    let mut e = b"10ts".to_vec();
    e.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    e.extend_from_slice(&(body.len() as u32).to_le_bytes());
    e.extend(body);
    e
}

/// `CacheBuilder.Win10Entry`: one `"10ts"` entry.
pub fn win10_entry(path: &str, ft: i64, data: &[u8]) -> Vec<u8> {
    win10_entry_bytes(&utf16(path), ft, data)
}

/// `SlackEntriesAreRecovered`'s slack: it starts in the middle of an entry
/// (`C:\evicted.exe`, executed), has garbage after a signature, holds that
/// entry and `C:\also.exe` (a day older, not executed) whole, and ends with
/// the first entry cut off.
pub fn recovered_slack() -> Vec<u8> {
    // Tag 0x100 is `EXECUTED_TAG`, which this module cannot name: the crate's
    // own unit tests include it too.
    let entry = win10_entry(
        r"C:\evicted.exe",
        when(),
        &tags(&[(0x100, &1u32.to_le_bytes())]),
    );
    let other = win10_entry(
        r"C:\also.exe",
        when() - 864_000_000_000,
        &tags(&[(0x200, &0u32.to_le_bytes())]),
    );
    let mut slack = entry[20..].to_vec();
    slack.extend_from_slice(&[0x31, 0x30, 0x74, 0x73, 9, 9]);
    slack.extend_from_slice(&entry);
    slack.extend_from_slice(&other);
    slack.extend_from_slice(&entry[..entry.len() - 3]);
    slack
}

/// `CacheBuilder.Win10`: a 0x30 (Windows 10) or 0x34 (Creators and later)
/// header, then the entries.
pub fn win10(creators: bool, entries: &[Vec<u8>]) -> Vec<u8> {
    let header_size: usize = if creators { 0x34 } else { 0x30 };
    let mut v = vec![0u8; header_size];
    v[0..4].copy_from_slice(&(header_size as u32).to_le_bytes());
    let at = if creators { 0x28 } else { 0x24 };
    v[at..at + 4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        v.extend_from_slice(e);
    }
    v
}

/// `CacheBuilder.Win8`: a Windows 8.0 (`"00ts"`) or 8.1 (`"10ts"`) value of
/// (path, FILETIME, insertion flags, package data) entries.
pub fn win8(win81: bool, entries: &[(&str, i64, u32, &[u8])]) -> Vec<u8> {
    let mut v = vec![0u8; 128];
    v[0..4].copy_from_slice(&128u32.to_le_bytes());
    for (path, ft, flags, package) in entries {
        let p = utf16(path);
        let mut body = (p.len() as u16).to_le_bytes().to_vec();
        body.extend_from_slice(&p);
        body.extend_from_slice(&(package.len() as u16).to_le_bytes());
        body.extend_from_slice(package);
        body.extend_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&ft.to_le_bytes());
        body.extend_from_slice(&4u32.to_le_bytes());
        body.extend_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        v.extend_from_slice(if win81 { b"10ts" } else { b"00ts" });
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(&body);
    }
    v
}

/// `CacheBuilder.Table`: a Windows 7 (header 128) or Vista/2003/2008
/// (header 8) value of (path, FILETIME, insertion flags) entries, the entry
/// table followed by the NUL-terminated paths.
pub fn table(win7: bool, is32: bool, entries: &[(&str, i64, u32)]) -> Vec<u8> {
    let header = if win7 { 128 } else { 8 };
    let entry_size = match (win7, is32) {
        (true, true) => 32,
        (true, false) => 48,
        (false, true) => 24,
        (false, false) => 32,
    };
    let mut v = vec![0u8; header + entries.len() * entry_size];
    let sig: u32 = if win7 { 0xBADC_0FEE } else { 0xBADC_0FFE };
    v[0..4].copy_from_slice(&sig.to_le_bytes());
    v[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    for (n, (path, ft, flags)) in entries.iter().enumerate() {
        let p = utf16(path);
        let path_offset = v.len();
        v.extend_from_slice(&p);
        v.extend_from_slice(&[0, 0]);
        let e = header + n * entry_size;
        v[e..e + 2].copy_from_slice(&(p.len() as u16).to_le_bytes());
        v[e + 2..e + 4].copy_from_slice(&(p.len() as u16 + 2).to_le_bytes());
        if is32 {
            v[e + 4..e + 8].copy_from_slice(&(path_offset as u32).to_le_bytes());
            v[e + 8..e + 16].copy_from_slice(&ft.to_le_bytes());
            v[e + 16..e + 20].copy_from_slice(&flags.to_le_bytes());
        } else {
            v[e + 8..e + 16].copy_from_slice(&(path_offset as i64).to_le_bytes());
            v[e + 16..e + 24].copy_from_slice(&ft.to_le_bytes());
            v[e + 24..e + 28].copy_from_slice(&flags.to_le_bytes());
        }
    }
    v
}

/// `CacheBuilder.Xp`: 96 slots (`\??\` + path, modified and updated times,
/// in slot order) and the LRU array (most recent first).
pub fn xp(lru: &[u32], slots: &[(&str, i64, i64)]) -> Vec<u8> {
    let mut v = vec![0u8; 400 + 96 * 552];
    v[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    v[4..8].copy_from_slice(&96u32.to_le_bytes());
    v[8..12].copy_from_slice(&(lru.len() as u32).to_le_bytes());
    for (i, slot) in lru.iter().enumerate() {
        v[16 + i * 4..20 + i * 4].copy_from_slice(&slot.to_le_bytes());
    }
    for (i, (path, modified, updated)) in slots.iter().enumerate() {
        let at = 400 + i * 552;
        let p = utf16(&format!(r"\??\{path}"));
        v[at..at + p.len()].copy_from_slice(&p);
        v[at + 528..at + 536].copy_from_slice(&modified.to_le_bytes());
        v[at + 536..at + 544].copy_from_slice(&1234i64.to_le_bytes());
        v[at + 544..at + 552].copy_from_slice(&updated.to_le_bytes());
    }
    v
}
