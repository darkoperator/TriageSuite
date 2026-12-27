//! The LFS container of `$LogFile`: a port of MFT 2026.10.4's
//! `LogFile/LogFile.cs` (the constructor's LFS half, `ReadPages`, `Walk`,
//! `LsnToOffset`), `LogFile/Structures.cs` and `LogFile/LogRecord.cs`.
//!
//! Two restart pages, then (LFS 1.1) two tail pages or (LFS 2.0) 32 fast pages
//! that are copies of recent log pages, then the circular log area. Every page
//! is protected by fixups. An LSN is a sequence number (the high
//! `sequence_number_bits` bits) and the file offset / 8 (the rest), so a
//! record is only accepted where its own LSN says it is; records from earlier
//! passes through the log are kept too. Records are 8-byte aligned, never
//! start within the last 0x30 bytes of a page, and continue past a page end
//! into the next page's data area. A copy that is newer than the page it
//! copies is used instead of it, also for pages past the end of a `$LogFile`
//! that was not collected whole.
//!
//! Every read of the file goes through the checked `*_at` helpers, and every
//! sum of file-derived values is done in `i64`/`usize` from at most 32-bit
//! inputs, so no input panics.

use std::collections::{BTreeMap, HashMap, HashSet};

/// `LogFileParseException`: the data is not a usable `$LogFile`. Other
/// problems go to [`LfsLog::parse_errors`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LogFileError {
    #[error("$LogFile is 0x{0:X} bytes; at most 2 GB is supported")]
    TooLarge(u64),
    #[error("$LogFile is only 0x{0:X} bytes")]
    TooShort(usize),
    #[error("$LogFile has not been initialized (all 0xFF)")]
    Uninitialized,
    #[error("No valid restart page ('RSTR' or 'CHKD') found")]
    NoRestartPage,
}

/// `LogRecord`: the 0x30-byte `LFS_RECORD_HEADER` and the client data after
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsRecord {
    pub lsn: u64,
    /// `ClientPreviousLsn`: the client's previous record (0 for none).
    pub previous_lsn: u64,
    /// `ClientUndoNextLsn`: the next record to undo for this transaction.
    pub undo_next_lsn: u64,
    /// The length the header claims; `client_data` is shorter when truncated.
    pub client_data_length: u32,
    /// 1 `ClientRecord`, 2 `ClientRestart`.
    pub record_type: u32,
    pub transaction_id: u32,
    /// 0x1: the record continues on the next page(s).
    pub flags: u16,
    /// `LsnToSequenceNumber(lsn)`: how many times the log had wrapped.
    pub sequence_number: u64,
    /// Where the record header is in the file.
    pub file_offset: i64,
    /// The record continues into a page that is missing, damaged or not a log
    /// record page.
    pub truncated: bool,
    /// The client data (the part that could be read, when truncated).
    pub client_data: Vec<u8>,
}

/// One entry of upstream's `LogFile.Pages`: the log area's pages as they were
/// used (with newer copies in place), and the copies themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageInfo {
    pub offset: i64,
    /// A tail (LFS 1.1) or fast (LFS 2.0) copy of a page in the log area.
    pub is_copy: bool,
    /// For a copy: the offset of the page it was used for; -1 when it was
    /// not used (older than that page, or not a record page).
    pub copy_of: i64,
}

/// A parsed LFS log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsLog {
    pub page_size: u32,
    /// 1 (Windows 7 and older) or 2 (Windows 8 and later).
    pub major_version: i16,
    pub minor_version: i16,
    pub sequence_number_bits: u32,
    /// The restart area's `LogPageDataOffset` as stored. The walk uses 0x40
    /// instead when it is not usable (and says so in `parse_errors`).
    pub log_page_data_offset: u16,
    /// The current restart area's `CurrentLsn`.
    pub current_lsn: u64,
    /// The current restart area's flag 0x2.
    pub clean_dismount: bool,
    /// How many of the (up to two) restart pages are valid.
    pub restart_pages_valid: usize,
    /// Every log record found, in LSN order.
    pub records: Vec<LfsRecord>,
    /// Sorted by offset.
    pub pages: Vec<PageInfo>,
    /// Torn pages, truncated records and missing pages; the rest is kept.
    pub parse_errors: Vec<String>,
}

/// Pages between the restart pages and the log area in LFS 2.0.
const FAST_PAGES: i64 = 32;
/// Pages between the restart pages and the log area in LFS 1.1.
const TAIL_PAGES: i64 = 2;
/// `LogRecord.HeaderSize`: `LFS_RECORD_HEADER`.
const HEADER_SIZE: usize = 0x30;

fn array_at<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    array_at(b, at).map_or(0, u16::from_le_bytes)
}

fn i16_at(b: &[u8], at: usize) -> i16 {
    array_at(b, at).map_or(0, i16::from_le_bytes)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    array_at(b, at).map_or(0, u32::from_le_bytes)
}

fn i32_at(b: &[u8], at: usize) -> i32 {
    array_at(b, at).map_or(0, i32::from_le_bytes)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    array_at(b, at).map_or(0, u64::from_le_bytes)
}

fn i64_at(b: &[u8], at: usize) -> i64 {
    array_at(b, at).map_or(0, i64::from_le_bytes)
}

/// `Fixups.Apply`: puts back the last two bytes of each 512-byte sector from
/// the update sequence array. Returns false when the array does not fit or a
/// sector end does not hold the update sequence number (a torn write); each
/// sector end is overwritten even then.
fn apply_fixups(page: &mut [u8]) -> bool {
    let usa_offset = usize::from(u16_at(page, 4));
    let usa_count = usize::from(u16_at(page, 6));
    // u16 + 2 * u16 cannot overflow usize
    if usa_count < 2 || usa_offset < 8 || usa_offset + usa_count * 2 > page.len() {
        return false;
    }
    let usn = u16_at(page, usa_offset);
    let mut ok = true;
    let mut i = 1;
    while i < usa_count && i * 512 <= page.len() {
        let end = i * 512 - 2;
        if u16_at(page, end) != usn {
            ok = false;
        }
        // usa_offset + 2i + 2 <= usa_offset + 2 * usa_count <= len, and
        // end + 2 = 512i <= len: both ranges are in the page
        let src = usa_offset + i * 2;
        page.copy_within(src..src + 2, end);
        i += 1;
    }
    ok
}

/// `PageSizeAt`: the i32 at +20 when it is a usable page size, else 0x1000.
fn page_size_at(bytes: &[u8], offset: usize) -> usize {
    let size = offset.checked_add(20).map_or(0, |at| i32_at(bytes, at));
    if (0x200..=0x10000).contains(&size) && size & (size - 1) == 0 {
        size as usize
    } else {
        0x1000
    }
}

/// `RestartArea`: the fields the LFS walk uses.
#[derive(Clone, Copy, Debug)]
struct RestartArea {
    current_lsn: u64,
    flags: u16,
    sequence_number_bits: i32,
    file_size: i64,
    log_page_data_offset: u16,
}

/// `RestartPage`: one of the two restart pages ("RSTR", or "CHKD" after
/// chkdsk). Its `LogClient`s are not read: nothing in the LFS walk uses them.
#[derive(Clone, Copy, Debug)]
struct RestartPage {
    offset: i64,
    signature_ok: bool,
    fixup_ok: bool,
    log_page_size: i32,
    minor_version: i16,
    major_version: i16,
    /// None when the restart offset is outside the page.
    area: Option<RestartArea>,
}

impl RestartPage {
    fn parse(page: &mut [u8], offset: i64) -> Self {
        let signature = page.get(0..4);
        let signature_ok = signature == Some(b"RSTR") || signature == Some(b"CHKD");
        let fixup_ok = apply_fixups(page);
        let restart_offset = usize::from(u16_at(page, 24));
        let area = (restart_offset >= 0x1E && restart_offset + 0x30 <= page.len()).then(|| {
            let ra = restart_offset;
            RestartArea {
                current_lsn: u64_at(page, ra),
                flags: u16_at(page, ra + 14),
                sequence_number_bits: i32_at(page, ra + 16),
                file_size: i64_at(page, ra + 24),
                log_page_data_offset: u16_at(page, ra + 38),
            }
        });
        Self {
            offset,
            signature_ok,
            fixup_ok,
            log_page_size: i32_at(page, 20),
            minor_version: i16_at(page, 26),
            major_version: i16_at(page, 28),
            area,
        }
    }

    fn is_valid(&self) -> bool {
        self.signature_ok && self.area.is_some()
    }
}

/// `LogRecordPage`: an "RCRD" page header (zeros for any other page).
#[derive(Clone, Copy, Debug, Default)]
struct PageHeader {
    is_record_page: bool,
    fixup_ok: bool,
    /// The last LSN in the page (the file offset in LFS 1.1 tail pages).
    last_lsn_or_file_offset: u64,
    /// The LSN of the last record that ends in this page.
    last_end_lsn: u64,
}

impl PageHeader {
    /// Reads the header and, for a record page, unprotects the page in place.
    fn read(page: &mut [u8]) -> Self {
        if page.get(0..4) != Some(b"RCRD") {
            return Self::default();
        }
        Self {
            is_record_page: true,
            fixup_ok: apply_fixups(page),
            last_lsn_or_file_offset: u64_at(page, 8),
            last_end_lsn: u64_at(page, 32),
        }
    }
}

/// The checks [`parse_lfs`] makes before it looks for a restart page, from
/// the file's length `len` and its first bytes `head` (4 KB are enough):
/// over 2 GB, under 4 KB, or never initialized (the first 4 KB all `0xFF`).
pub fn check_log_start(len: u64, head: &[u8]) -> Result<(), LogFileError> {
    if len > i32::MAX as u64 {
        return Err(LogFileError::TooLarge(len));
    }
    if len < 0x1000 {
        // under 4 KB, so it fits
        return Err(LogFileError::TooShort(len as usize));
    }
    if head
        .get(..0x1000)
        .is_some_and(|h| h.iter().all(|&b| b == 0xFF))
    {
        // mkntfs and Windows leave it like this until the volume is first mounted
        return Err(LogFileError::Uninitialized);
    }
    Ok(())
}

/// Parses an LFS log held whole in memory (upstream reads the whole file too,
/// and refuses one over 2 GB).
pub fn parse_lfs(bytes: &[u8]) -> Result<LfsLog, LogFileError> {
    let read = bytes.len();
    check_log_start(read as u64, bytes)?;

    let mut restart_pages = Vec::with_capacity(2);
    for offset in [0, page_size_at(bytes, 0)] {
        if offset + 0x200 > read {
            continue;
        }
        let len = page_size_at(bytes, offset).min(read - offset);
        let mut page = bytes.get(offset..offset + len).unwrap_or_default().to_vec();
        restart_pages.push(RestartPage::parse(&mut page, offset as i64));
    }

    // the restart area with the most recent current LSN is the one in use
    // (OrderByDescending is stable: the first page wins a tie)
    let mut current: Option<(RestartPage, RestartArea)> = None;
    for rp in &restart_pages {
        let Some(area) = rp.area.filter(|_| rp.is_valid()) else {
            continue;
        };
        let size = rp.log_page_size;
        if !(0x200..=0x10000).contains(&size)
            || size & (size - 1) != 0
            || !(4..64).contains(&area.sequence_number_bits)
        {
            continue;
        }
        if current.is_none_or(|(_, c)| area.current_lsn > c.current_lsn) {
            current = Some((*rp, area));
        }
    }
    let Some((current, area)) = current else {
        return Err(LogFileError::NoRestartPage);
    };

    let mut parse_errors = Vec::new();
    for rp in restart_pages.iter().filter(|t| !t.fixup_ok) {
        parse_errors.push(format!(
            "Restart page at 0x{:X}: fixups do not match (torn write)",
            rp.offset
        ));
    }

    // checked above: a power of two in 0x200..=0x10000, and 4..=63 bits
    let page_size = i64::from(current.log_page_size);
    let bits = area.sequence_number_bits as u32;

    let mut data_offset = i64::from(area.log_page_data_offset);
    if data_offset < 0x28 || data_offset >= page_size - HEADER_SIZE as i64 {
        parse_errors.push(format!(
            "Log page data offset 0x{data_offset:X} is not usable; using 0x40"
        ));
        data_offset = 0x40;
    }

    let copies = if current.major_version >= 2 {
        FAST_PAGES
    } else {
        TAIL_PAGES
    };
    let log_start = (2 + copies) * page_size;

    // the log is as big as the restart area says; a file cut short is missing
    // the pages after its end
    let read_i = read as i64;
    let mut log_size = area.file_size;
    if log_size < log_start + page_size || log_size > i64::from(i32::MAX) {
        log_size = read_i;
    }
    let log_end = log_size - (log_size - log_start).max(0) % page_size;
    if read_i < log_end {
        parse_errors.push(format!(
            "$LogFile is 0x{read_i:X} bytes, but the log is 0x{log_end:X}; the pages after the end of the file are missing"
        ));
    }

    let mut walker = Walker {
        page_size,
        data_offset,
        log_start,
        log_end,
        bits,
        major_version: current.major_version,
        pages: HashMap::new(),
        visited: HashSet::new(),
        records: BTreeMap::new(),
        // log_end - log_start <= i32::MAX, so twice it fits usize
        budget: usize::try_from((log_end - log_start).max(0)).map_or(0, |a| a.saturating_mul(2)),
        retained: 0,
        parse_errors,
    };
    let pages = walker.read_pages(bytes, copies);

    // every page start can begin a run of records; runs also continue across pages
    let mut starts: Vec<i64> = walker.pages.keys().copied().collect();
    starts.sort_unstable();
    for &page in &starts {
        walker.walk(page + data_offset);
    }

    // records from earlier passes through the log can start in the middle of
    // a page that newer records only partly overwrote, where no run reaches
    // them: look for headers whose LSN says they are right there
    for &page in &starts {
        let mut at = data_offset;
        while at + HEADER_SIZE as i64 <= page_size {
            let here = page + at;
            if !walker.visited.contains(&here) {
                let value = walker
                    .pages
                    .get(&page)
                    .map_or(0, |data| u64_at(data, at as usize));
                if walker.lsn_to_offset(value) == here {
                    walker.walk(here);
                }
            }
            at += 8;
        }
    }

    Ok(LfsLog {
        page_size: current.log_page_size as u32,
        major_version: current.major_version,
        minor_version: current.minor_version,
        sequence_number_bits: bits,
        log_page_data_offset: area.log_page_data_offset,
        current_lsn: area.current_lsn,
        clean_dismount: area.flags & 0x2 == 0x2,
        restart_pages_valid: restart_pages.iter().filter(|t| t.is_valid()).count(),
        records: walker.records.into_values().collect(),
        pages,
        parse_errors: walker.parse_errors,
    })
}

/// The state of upstream's constructor between `ReadPages` and `Records`.
struct Walker {
    page_size: i64,
    data_offset: i64,
    log_start: i64,
    log_end: i64,
    bits: u32,
    major_version: i16,
    /// Unprotected log record pages, by their offset in the log area; each
    /// is `page_size` bytes.
    pages: HashMap<i64, Vec<u8>>,
    visited: HashSet<i64>,
    records: BTreeMap<u64, LfsRecord>,
    /// The most client data kept over all records: twice the log area.
    budget: usize,
    /// Client data kept so far.
    retained: usize,
    parse_errors: Vec<String>,
}

impl Walker {
    /// `LsnToOffset`: the file offset an LSN refers to.
    fn lsn_to_offset(&self, lsn: u64) -> i64 {
        (lsn.wrapping_shl(self.bits) >> (self.bits - 3)) as i64
    }

    /// `LsnToSequenceNumber`: how many times the log had wrapped.
    fn lsn_to_sequence_number(&self, lsn: u64) -> u64 {
        lsn >> (64 - self.bits)
    }

    fn page_bytes(bytes: &[u8], offset: i64, len: i64) -> Vec<u8> {
        let (Ok(start), Ok(len)) = (usize::try_from(offset), usize::try_from(len)) else {
            return Vec::new();
        };
        bytes
            .get(start..start.saturating_add(len))
            .unwrap_or_default()
            .to_vec()
    }

    /// `ReadPages`: unprotects every log page, and puts newer tail/fast copies
    /// in place of the pages they copy. Returns upstream's `Pages`.
    fn read_pages(&mut self, bytes: &[u8], copies: i64) -> Vec<PageInfo> {
        let ps = self.page_size;
        let read = bytes.len() as i64;
        let mut by_offset: BTreeMap<i64, PageHeader> = BTreeMap::new();

        let mut page = self.log_start;
        while page + ps <= read.min(self.log_end) {
            let mut data = Self::page_bytes(bytes, page, ps);
            let header = PageHeader::read(&mut data);
            by_offset.insert(page, header);
            if header.is_record_page {
                self.pages.insert(page, data);
                if !header.fixup_ok {
                    self.parse_errors.push(format!(
                        "Log page at 0x{page:X}: fixups do not match (torn write)"
                    ));
                }
            }
            page += ps;
        }

        let mut copy_pages = Vec::new();
        for i in 0..copies {
            let offset = (2 + i) * ps;
            if offset + ps > read.min(self.log_start) {
                break;
            }
            let mut data = Self::page_bytes(bytes, offset, ps);
            let copy = PageHeader::read(&mut data);
            let mut info = PageInfo {
                offset,
                is_copy: true,
                copy_of: -1,
            };

            // the page it copies is where its last record ends
            let target = if copy.is_record_page && copy.last_end_lsn != 0 {
                Some(self.lsn_to_offset(copy.last_end_lsn) / ps * ps)
            } else {
                None
            };
            if let Some(target) = target.filter(|t| (self.log_start..self.log_end).contains(t)) {
                // newer means a higher last LSN in the page (LFS 2.0). A copy
                // can have the same last LSN with a higher last end LSN when its
                // last record continues into the next page in the log area;
                // that copy is not newer. LFS 1.1 tail pages have their file
                // offset in that field, so they are compared by the last end LSN
                let newer = match by_offset.get(&target).filter(|e| e.is_record_page) {
                    Some(existing) if self.major_version >= 2 => {
                        copy.last_lsn_or_file_offset > existing.last_lsn_or_file_offset
                    }
                    Some(existing) => copy.last_end_lsn > existing.last_end_lsn,
                    None => true,
                };
                if newer {
                    // the copy is newer (or the page is missing): use its contents
                    // for that page. Upstream re-reads the unprotected copy's
                    // header for it; the header fields lie before the first
                    // sector end, so they are the copy's own
                    info.copy_of = target;
                    self.pages.insert(target, data);
                    by_offset.insert(target, copy);
                }
            }
            copy_pages.push(info);
        }

        let mut pages: Vec<PageInfo> = by_offset
            .keys()
            .map(|&offset| PageInfo {
                offset,
                is_copy: false,
                copy_of: -1,
            })
            .collect();
        pages.extend(copy_pages);
        pages.sort_by_key(|p| p.offset);
        pages
    }

    fn next_page(&self, page: i64) -> i64 {
        let next = page + self.page_size;
        if next >= self.log_end {
            self.log_start
        } else {
            next
        }
    }

    /// `Walk`: reads records from `position` on, for as long as each one is
    /// where its LSN says. Every pass of the loop either returns or adds a new
    /// position to `visited`, so it ends.
    fn walk(&mut self, mut position: i64) {
        let ps = self.page_size;
        loop {
            let page = position / ps * ps;
            let at = position - page;
            let Some(mut data) = self.pages.get(&page) else {
                return;
            };
            if ps - at < HEADER_SIZE as i64 || !self.visited.insert(position) {
                return;
            }
            // 0 <= at <= page_size - 0x30
            let at = at as usize;

            let lsn = u64_at(data, at);
            if lsn == 0 || self.lsn_to_offset(lsn) != position {
                self.visited.remove(&position);
                return;
            }

            let header = data.get(at..at + HEADER_SIZE).unwrap_or_default();
            let client_data_length = u32_at(header, 24);
            let record_type = u32_at(header, 32);
            if !(record_type == 1 || record_type == 2)
                || i64::from(client_data_length) > self.log_end - self.log_start
            {
                return;
            }

            // the client data, continuing into the following pages' data areas
            let want = client_data_length as usize;
            let mut client_data = Vec::with_capacity(want.min(ps as usize));
            let mut data_page = page;
            let mut data_at = at + HEADER_SIZE;
            let mut truncated = false;
            // Departure from upstream: client data kept over all records is
            // capped at `budget` (twice the log area). Every page start begins
            // a walk and continuations are not marked visited, so a crafted log
            // with a header on every page, each claiming the whole log area,
            // would make upstream keep pages x log area bytes (4 GB from a
            // 4 MB file). Real logs barely overlap and stay far below it.
            let keep = want.min(self.budget.saturating_sub(self.retained));
            let mut over_budget = false;
            while client_data.len() < want {
                if client_data.len() >= keep {
                    over_budget = true;
                    break;
                }
                let available = (ps as usize)
                    .saturating_sub(data_at)
                    .min(keep - client_data.len());
                if available > 0 {
                    client_data.extend_from_slice(
                        data.get(data_at..data_at + available).unwrap_or_default(),
                    );
                    data_at += available;
                }
                if client_data.len() >= want {
                    break;
                }
                if client_data.len() >= keep {
                    over_budget = true;
                    break;
                }
                data_page = self.next_page(data_page);
                match self.pages.get(&data_page) {
                    Some(next) if data_page != page => data = next,
                    _ => {
                        truncated = true;
                        break;
                    }
                }
                // 0x28 <= data_offset < page_size - 0x30
                data_at = self.data_offset as usize;
            }

            if over_budget {
                truncated = true;
                self.parse_errors.push(format!(
                    "LSN {lsn} at 0x{position:X}: 0x{client_data_length:X} bytes of client data, only 0x{:X} kept: client data kept is capped at 0x{:X} bytes, twice the log area (overlapping records)",
                    client_data.len(),
                    self.budget
                ));
            } else if truncated {
                self.parse_errors.push(format!(
                    "LSN {lsn} at 0x{position:X}: 0x{client_data_length:X} bytes of client data, only 0x{:X} could be read",
                    client_data.len()
                ));
            }

            let record = LfsRecord {
                lsn,
                previous_lsn: u64_at(header, 8),
                undo_next_lsn: u64_at(header, 16),
                client_data_length,
                record_type,
                transaction_id: u32_at(header, 36),
                flags: u16_at(header, 40),
                sequence_number: self.lsn_to_sequence_number(lsn),
                file_offset: position,
                truncated,
                client_data,
            };
            // the first record found for an LSN wins
            if let std::collections::btree_map::Entry::Vacant(slot) = self.records.entry(lsn) {
                self.retained = self.retained.saturating_add(record.client_data.len());
                slot.insert(record);
            }

            if truncated {
                return;
            }

            // the next record is 8 byte aligned after this one, or at the next
            // page's data area
            let next = ((data_at + 7) & !7) as i64;
            position = if ps - next < HEADER_SIZE as i64 {
                self.next_page(data_page) + self.data_offset
            } else {
                data_page + next
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logfile::testutil::{
        lsn, museum, LogFileBuilder, NtfsRecord, Rec, DATA_OFFSET, LOG_START, PAGE_SIZE,
    };
    use std::sync::mpsc;
    use std::time::Duration;

    /// Upstream's `Parse`: parsing must finish within 60 s.
    fn parse(bytes: Vec<u8>) -> Result<LfsLog, LogFileError> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(parse_lfs(&bytes));
        });
        rx.recv_timeout(Duration::from_secs(60))
            .expect("parsing must finish")
    }

    fn ok(bytes: Vec<u8>) -> LfsLog {
        parse(bytes).expect("a valid $LogFile")
    }

    fn redo_op(r: &LfsRecord) -> u16 {
        u16::from_le_bytes([r.client_data[0], r.client_data[1]])
    }

    #[test]
    fn server_sample_container() {
        let Some(bytes) = museum() else {
            return;
        };
        let lf = ok(bytes);
        assert_eq!(lf.major_version, 2);
        assert_eq!(lf.page_size, 4096);
        assert_eq!(lf.sequence_number_bits, 42);
        assert_eq!(lf.log_page_data_offset, 0x40);
        assert_eq!(lf.restart_pages_valid, 2);
        assert_eq!(lf.records.len(), 113_738);
        assert_eq!(lf.records.iter().filter(|r| r.record_type == 2).count(), 12);
        assert!(lf.records.windows(2).all(|w| w[0].lsn < w[1].lsn));
        assert_eq!(lf.records[0].lsn, 8_527_269);
        assert_eq!(lf.records[0].transaction_id, 24);
        assert_eq!(lf.records.last().map(|r| r.lsn), Some(223_591_708));
        // upstream's one parse error on this log is NTFS-level (LSN 9036281's
        // cut-off LCN list); the container itself reads clean
        assert!(lf.parse_errors.is_empty(), "{:?}", lf.parse_errors);
        assert!(lf.records.iter().all(|r| !r.truncated));
    }

    #[test]
    fn record_spanning_pages() {
        let mut b = LogFileBuilder::default();
        let big: Vec<u8> = (0..9000).map(|t| t as u8).collect();
        let data = NtfsRecord {
            redo: big[..4000].to_vec(),
            undo: big[4000..8000].to_vec(),
            ..NtfsRecord::ops(7, 7)
        }
        .bytes();
        let next = b.record(LOG_START + DATA_OFFSET, &data, Rec::default());
        b.record(next, &NtfsRecord::ops(0x1A, 0x01).bytes(), Rec::default());

        let lf = ok(b.build(None));

        assert!(lf.parse_errors.is_empty(), "{:?}", lf.parse_errors);
        assert_eq!(lf.records.len(), 2);
        assert_eq!(lf.records[0].client_data, data);
        assert_eq!(redo_op(&lf.records[1]), 0x1A);
        assert_eq!(lf.records[1].file_offset, next as i64);
    }

    #[test]
    fn newer_fast_page_is_used() {
        // the log area page has an old record; the fast page copy of it is newer
        let mut b = LogFileBuilder::default();
        b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::seq(1),
        );
        let mut newer = LogFileBuilder::default();
        newer.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1B, 0).bytes(),
            Rec::seq(2),
        );
        let newer_image = newer.build(None);
        let mut image = b.build(None);
        image[2 * PAGE_SIZE..3 * PAGE_SIZE]
            .copy_from_slice(&newer_image[LOG_START..LOG_START + PAGE_SIZE]);

        let lf = ok(image);

        assert_eq!(lf.records.len(), 1);
        assert_eq!(redo_op(&lf.records[0]), 0x1B);
        let copy: Vec<_> = lf
            .pages
            .iter()
            .filter(|p| p.offset == 2 * PAGE_SIZE as i64)
            .collect();
        assert_eq!(copy.len(), 1);
        assert!(copy[0].is_copy);
        assert_eq!(copy[0].copy_of, LOG_START as i64);
    }

    #[test]
    fn fast_page_with_the_same_last_lsn_is_not_newer() {
        // a copy whose last record continues into the next page has a higher
        // last end LSN, but the same last LSN
        let mut b = LogFileBuilder::default();
        let next = b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::default(),
        );
        let long = NtfsRecord {
            redo: vec![0; 5000],
            ..NtfsRecord::ops(7, 7)
        };
        b.record(next, &long.bytes(), Rec::default());
        b.fast_copy(0, LOG_START, None, Some(lsn(next, 1)));
        let mut image = b.build(None);
        image[2 * PAGE_SIZE + 0x100] ^= 0xFF; // would damage the first record if this copy were used

        let lf = ok(image);

        assert_eq!(lf.records.len(), 2);
        let copy: Vec<_> = lf
            .pages
            .iter()
            .filter(|p| p.offset == 2 * PAGE_SIZE as i64)
            .collect();
        assert_eq!(copy.len(), 1);
        assert_eq!(copy[0].copy_of, -1);
    }

    #[test]
    fn copies_supply_pages_past_the_end_of_the_file() {
        // collected $LogFiles can be cut short; the fast copy of a later page
        // still has its records
        let mut b = LogFileBuilder::default();
        let last_page = LOG_START + 15 * PAGE_SIZE;
        b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::default(),
        );
        b.record(
            last_page + DATA_OFFSET,
            &NtfsRecord::ops(0x1B, 0).bytes(),
            Rec::default(),
        );
        b.fast_copy(0, last_page, None, None);

        let lf = ok(b.build(Some(last_page)));

        let ops: Vec<u16> = lf.records.iter().map(redo_op).collect();
        assert_eq!(ops, [0x1A, 0x1B]);
        assert_eq!(lf.parse_errors.len(), 1, "{:?}", lf.parse_errors);
        assert!(lf.parse_errors[0].contains("pages after the end of the file are missing"));
    }

    #[test]
    fn old_records_mid_page_are_found() {
        // an older pass left records in the middle of a page; the newer record
        // at the start of the page is followed by leftover bytes, so no run of
        // records reaches the old ones
        let mut b = LogFileBuilder::default();
        b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::seq(3),
        );
        b.poke(LOG_START + DATA_OFFSET + 0x58, &[0xEE; 64]);
        let mid = NtfsRecord {
            redo: vec![0; 16],
            undo: vec![0; 16],
            ..NtfsRecord::ops(7, 7)
        };
        let old = b.record(LOG_START + 0x200, &mid.bytes(), Rec::seq(2));
        b.record(old, &NtfsRecord::ops(0x1B, 0).bytes(), Rec::seq(2));

        let lf = ok(b.build(None));

        let seqs: Vec<u64> = lf.records.iter().map(|r| r.sequence_number).collect();
        assert_eq!(seqs, [2, 2, 3]);
    }

    #[test]
    fn torn_page_is_reported() {
        let mut b = LogFileBuilder::default();
        b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::default(),
        );
        let mut image = b.build(None);
        // a sector end without the sequence number
        image[LOG_START + 1022..LOG_START + 1024].copy_from_slice(&0x9999_u16.to_le_bytes());

        let lf = ok(image);

        assert!(
            lf.parse_errors.iter().any(|e| e.contains("torn write")),
            "{:?}",
            lf.parse_errors
        );
        assert_eq!(lf.records.len(), 1);
    }

    #[test]
    fn truncated_record_keeps_what_is_there() {
        let mut b = LogFileBuilder::default();
        let long = NtfsRecord {
            redo: vec![0; 6000],
            ..NtfsRecord::ops(7, 7)
        };
        b.record(
            LOG_START + 14 * PAGE_SIZE + DATA_OFFSET,
            &long.bytes(),
            Rec::default(),
        );
        let mut image = b.build(None);
        // the page it continues into is not a log page
        image[LOG_START + 15 * PAGE_SIZE..LOG_START + 15 * PAGE_SIZE + 4].fill(0);

        let lf = ok(image);

        assert_eq!(lf.records.len(), 1);
        let r = &lf.records[0];
        assert!(r.truncated);
        assert_eq!(r.client_data.len(), PAGE_SIZE - DATA_OFFSET - 0x30);
        assert!(
            lf.parse_errors.iter().any(|e| e.contains("could be read")),
            "{:?}",
            lf.parse_errors
        );
    }

    #[test]
    fn not_a_logfile_is_an_artifact_error() {
        assert_eq!(parse(vec![0xFF; 0x10000]), Err(LogFileError::Uninitialized));
        assert_eq!(parse(vec![0; 0x10000]), Err(LogFileError::NoRestartPage));
        assert_eq!(parse(vec![0; 0x100]), Err(LogFileError::TooShort(0x100)));
        assert_eq!(
            LogFileError::Uninitialized.to_string(),
            "$LogFile has not been initialized (all 0xFF)"
        );
        assert_eq!(
            LogFileError::NoRestartPage.to_string(),
            "No valid restart page ('RSTR' or 'CHKD') found"
        );
        assert_eq!(
            LogFileError::TooShort(0x100).to_string(),
            "$LogFile is only 0x100 bytes"
        );
    }

    /// Makes a built LFS 2.0 image an LFS 1.1 one: two tail pages, and the log
    /// area from page 4 (the builder's records at page 34 are still in it).
    /// Synthetic only: every real log on hand is LFS 2.0 (plan R6).
    fn as_lfs_1_1(image: &mut [u8]) {
        for restart in [0, PAGE_SIZE] {
            // the major version is in the first sector, outside the fixups
            image[restart + 28..restart + 30].copy_from_slice(&1_i16.to_le_bytes());
        }
    }

    #[test]
    fn lfs_1_1_tail_page_is_compared_by_last_end_lsn() {
        // the same copy as fast_page_with_the_same_last_lsn_is_not_newer: an
        // LFS 1.1 tail page is newer by its last end LSN
        let mut b = LogFileBuilder::default();
        let next = b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::default(),
        );
        let long = NtfsRecord {
            redo: vec![0; 5000],
            ..NtfsRecord::ops(7, 7)
        };
        b.record(next, &long.bytes(), Rec::default());
        b.fast_copy(0, LOG_START, None, Some(lsn(next, 1)));
        let mut image = b.build(None);
        as_lfs_1_1(&mut image);

        let lf = ok(image);

        assert_eq!(lf.major_version, 1);
        assert_eq!(lf.records.len(), 2);
        let tail: Vec<_> = lf.pages.iter().filter(|p| p.is_copy).collect();
        assert_eq!(tail.len(), 2, "LFS 1.1 has two tail pages");
        assert_eq!(tail[0].copy_of, LOG_START as i64);
        // pages 4..34 are part of the log area now (not record pages)
        assert!(lf
            .pages
            .iter()
            .any(|p| p.offset == 4 * PAGE_SIZE as i64 && !p.is_copy));
    }

    #[test]
    fn unusable_data_offset_falls_back_to_0x40() {
        let mut b = LogFileBuilder::default();
        b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::default(),
        );
        let mut image = b.build(None);
        // LogPageDataOffset at restart area (0x30) + 38, in the first sector
        for restart in [0, PAGE_SIZE] {
            image[restart + 0x30 + 38..restart + 0x30 + 40]
                .copy_from_slice(&0x10_u16.to_le_bytes());
        }

        let lf = ok(image);

        assert_eq!(lf.log_page_data_offset, 0x10);
        assert_eq!(
            lf.parse_errors,
            ["Log page data offset 0x10 is not usable; using 0x40"]
        );
        assert_eq!(lf.records.len(), 1);
    }

    #[test]
    fn overlapping_records_cannot_exhaust_memory() {
        // one valid header at the start of every page, each claiming the data
        // areas of all the other pages: upstream keeps pages x log area bytes
        let pages = 16;
        let mut b = LogFileBuilder::new(pages);
        let claim = ((pages - 1) * (PAGE_SIZE - DATA_OFFSET) - 0x30) as u32;
        for p in 0..pages {
            let at = LOG_START + p * PAGE_SIZE + DATA_OFFSET;
            b.record(at, &NtfsRecord::ops(0x1A, 0).bytes(), Rec::default());
            b.poke(at + 24, &claim.to_le_bytes());
        }

        let lf = ok(b.build(None));

        let log_area = pages * PAGE_SIZE;
        let kept: usize = lf.records.iter().map(|r| r.client_data.len()).sum();
        assert_eq!(lf.records.len(), pages, "every header is still a record");
        assert!(kept <= 2 * log_area, "0x{kept:X} bytes of client data kept");
        assert!(lf.records.iter().any(|r| r.truncated));
        assert!(
            lf.parse_errors
                .iter()
                .any(|e| e.contains("twice the log area")),
            "{:?}",
            lf.parse_errors
        );
    }

    /// Rewrites a field of the restart area of the restart page at `restart`
    /// (0 or PAGE_SIZE); every field is in the first sector, outside the fixups.
    fn poke_restart(image: &mut [u8], restart: usize, field: usize, bytes: &[u8]) {
        let at = restart + 0x30 + field;
        image[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn one_record_image() -> (LogFileBuilder, Vec<u8>) {
        let mut b = LogFileBuilder::default();
        b.record(
            LOG_START + DATA_OFFSET,
            &NtfsRecord::ops(0x1A, 0).bytes(),
            Rec::default(),
        );
        let image = b.build(None);
        (b, image)
    }

    #[test]
    fn restart_page_with_the_higher_current_lsn_is_used() {
        let (b, mut image) = one_record_image();
        poke_restart(&mut image, PAGE_SIZE, 0, &(b.current_lsn + 5).to_le_bytes());
        assert_eq!(ok(image).current_lsn, b.current_lsn + 5);
    }

    #[test]
    fn restart_page_tie_keeps_page_0() {
        let (b, mut image) = one_record_image();
        // same current LSN; page 1 says the volume was cleanly dismounted
        poke_restart(&mut image, PAGE_SIZE, 0, &b.current_lsn.to_le_bytes());
        poke_restart(&mut image, PAGE_SIZE, 14, &2_u16.to_le_bytes());
        let lf = ok(image);
        assert_eq!(lf.current_lsn, b.current_lsn);
        assert!(!lf.clean_dismount, "page 0 wins the tie");
    }

    #[test]
    fn restart_page_with_bad_sequence_bits_or_page_size_is_skipped() {
        for bad in [3_i32, 64] {
            let (b, mut image) = one_record_image();
            // page 0 is newer but unusable: page 1 is used
            poke_restart(&mut image, 0, 16, &bad.to_le_bytes());
            let lf = ok(image);
            assert_eq!(lf.current_lsn, b.current_lsn / 2, "seqbits {bad}");
            assert_eq!(lf.restart_pages_valid, 2);
        }
        let (b, mut image) = one_record_image();
        // a page size that is not a power of two (page header +20)
        image[20..24].copy_from_slice(&0x1800_i32.to_le_bytes());
        let lf = ok(image);
        assert_eq!(lf.current_lsn, b.current_lsn / 2);
        assert_eq!(lf.page_size, 0x1000);
    }

    #[test]
    fn torn_restart_page_is_reported() {
        let (_, mut image) = one_record_image();
        // a sector end of restart page 1 without the sequence number
        image[PAGE_SIZE + 510..PAGE_SIZE + 512].copy_from_slice(&0x9999_u16.to_le_bytes());
        let lf = ok(image);
        assert_eq!(
            lf.parse_errors,
            ["Restart page at 0x1000: fixups do not match (torn write)"]
        );
        assert_eq!(lf.records.len(), 1);
    }

    #[test]
    fn walk_terminates_on_a_record_chain_that_wraps_to_itself() {
        // one record whose client data fills every page's data area of the
        // log area; its length then claims the whole log area, so its
        // continuation wraps back to its own page
        let mut b = LogFileBuilder::default();
        let fill = 16 * (PAGE_SIZE - DATA_OFFSET) - 0x30;
        b.record(LOG_START + DATA_OFFSET, &vec![0x11; fill], Rec::default());
        b.poke(
            LOG_START + DATA_OFFSET + 24,
            &(16 * PAGE_SIZE as u32).to_le_bytes(),
        );

        let lf = ok(b.build(None));

        assert_eq!(lf.records.len(), 1);
        assert!(lf.records[0].truncated);
        assert_eq!(lf.records[0].client_data.len(), fill);
        assert_eq!(lf.records[0].client_data_length, 16 * PAGE_SIZE as u32);
    }
}
