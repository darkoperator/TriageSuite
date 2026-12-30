//! Builds LFS 2.0 `$LogFile`s for tests: a port of MFT 2026.10.4's
//! `MFT.Test/LogFileBuilder.cs`.
//!
//! Two restart pages, 32 fast pages, then the log area. Records are placed at
//! file offsets (their LSN is the sequence number and the offset / 8) and
//! continue across page data areas like real ones. Page headers are filled in
//! from the records, and fixups are applied, by [`LogFileBuilder::build`].
//!
//! Upstream's optional parameters become the [`Rec`] and [`NtfsRecord`]
//! structs with `Default`, so no signature passes the suite's six-argument
//! clippy threshold.

use std::collections::BTreeMap;

pub const PAGE_SIZE: usize = 0x1000;
pub const DATA_OFFSET: usize = 0x40;
pub const SEQUENCE_NUMBER_BITS: u32 = 40;
pub const LOG_START: usize = 34 * PAGE_SIZE;

/// `LogFileBuilder.Lsn`: the sequence number in the high bits, the offset / 8
/// in the rest.
pub fn lsn(offset: usize, sequence: u64) -> u64 {
    (sequence << (64 - SEQUENCE_NUMBER_BITS)) | (offset as u64 >> 3)
}

/// `LogFileBuilder.NtfsRecord`: NTFS client data, the 0x20-byte header, the
/// LCNs, then the redo and undo data.
#[derive(Clone, Debug)]
pub struct NtfsRecord {
    pub redo_op: u16,
    pub undo_op: u16,
    pub redo: Vec<u8>,
    pub undo: Vec<u8>,
    pub vcn: i64,
    pub cluster_block_offset: u16,
    pub target_attribute: u16,
    pub lcns: Vec<i64>,
    pub target_block_size: u16,
}

impl Default for NtfsRecord {
    fn default() -> Self {
        Self {
            redo_op: 0,
            undo_op: 0,
            redo: Vec::new(),
            undo: Vec::new(),
            vcn: 0,
            cluster_block_offset: 0,
            target_attribute: 0x18,
            lcns: vec![1234],
            target_block_size: 2,
        }
    }
}

impl NtfsRecord {
    /// A record with just the two operations.
    pub fn ops(redo_op: u16, undo_op: u16) -> Self {
        Self {
            redo_op,
            undo_op,
            ..Self::default()
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let redo_offset = 0x20 + self.lcns.len() * 8;
        let undo_offset = redo_offset + ((self.redo.len() + 7) & !7);
        let mut d = vec![0u8; undo_offset + self.undo.len()];
        d[0..2].copy_from_slice(&self.redo_op.to_le_bytes());
        d[2..4].copy_from_slice(&self.undo_op.to_le_bytes());
        d[4..6].copy_from_slice(&(redo_offset as u16).to_le_bytes());
        d[6..8].copy_from_slice(&(self.redo.len() as u16).to_le_bytes());
        d[8..10].copy_from_slice(&(undo_offset as u16).to_le_bytes());
        d[10..12].copy_from_slice(&(self.undo.len() as u16).to_le_bytes());
        d[12..14].copy_from_slice(&self.target_attribute.to_le_bytes());
        d[14..16].copy_from_slice(&(self.lcns.len() as u16).to_le_bytes());
        d[20..22].copy_from_slice(&self.cluster_block_offset.to_le_bytes());
        d[22..24].copy_from_slice(&self.target_block_size.to_le_bytes());
        d[24..32].copy_from_slice(&self.vcn.to_le_bytes());
        for (i, lcn) in self.lcns.iter().enumerate() {
            d[0x20 + i * 8..0x28 + i * 8].copy_from_slice(&lcn.to_le_bytes());
        }
        d[redo_offset..redo_offset + self.redo.len()].copy_from_slice(&self.redo);
        d[undo_offset..].copy_from_slice(&self.undo);
        d
    }
}

/// `LogFileBuilder.Record`'s optional parameters.
#[derive(Clone, Copy, Debug)]
pub struct Rec {
    pub transaction: u32,
    pub sequence: u64,
    pub record_type: u32,
    pub previous: u64,
}

impl Default for Rec {
    fn default() -> Self {
        Self {
            transaction: 1,
            sequence: 1,
            record_type: 1,
            previous: 0,
        }
    }
}

impl Rec {
    pub fn seq(sequence: u64) -> Self {
        Self {
            sequence,
            ..Self::default()
        }
    }
}

/// Page header values: last LSN, last end LSN, next record offset.
type PageNote = (u64, u64, usize);

pub struct LogFileBuilder {
    image: Vec<u8>,
    pages: BTreeMap<usize, PageNote>,
    pub current_lsn: u64,
}

impl Default for LogFileBuilder {
    fn default() -> Self {
        Self::new(16)
    }
}

impl LogFileBuilder {
    pub fn new(log_pages: usize) -> Self {
        Self {
            image: vec![0u8; LOG_START + log_pages * PAGE_SIZE],
            pages: BTreeMap::new(),
            current_lsn: 0,
        }
    }

    /// Writes a record at `offset`; returns where the next record goes.
    pub fn record(&mut self, offset: usize, client_data: &[u8], rec: Rec) -> usize {
        let lsn = lsn(offset, rec.sequence);
        let mut header = [0u8; 0x30];
        header[0..8].copy_from_slice(&lsn.to_le_bytes());
        header[8..16].copy_from_slice(&rec.previous.to_le_bytes());
        header[24..28].copy_from_slice(&(client_data.len() as u32).to_le_bytes());
        header[32..36].copy_from_slice(&rec.record_type.to_le_bytes());
        header[36..40].copy_from_slice(&rec.transaction.to_le_bytes());

        let start_page = offset / PAGE_SIZE * PAGE_SIZE;
        self.image[offset..offset + 0x30].copy_from_slice(&header);
        self.note(start_page, Some(lsn), None, offset - start_page + 0x30);

        let mut at = offset + 0x30;
        let mut page = start_page;
        let mut copied = 0;
        while copied < client_data.len() {
            if at >= page + PAGE_SIZE {
                page += PAGE_SIZE;
                at = page + DATA_OFFSET;
                self.touch(page);
            }
            let n = (page + PAGE_SIZE - at).min(client_data.len() - copied);
            self.image[at..at + n].copy_from_slice(&client_data[copied..copied + n]);
            copied += n;
            at += n;
        }

        // the record ends in this page
        self.note(page, None, Some(lsn), at - page);
        self.current_lsn = self.current_lsn.max(lsn);

        let mut next = (at + 7) & !7;
        if page + PAGE_SIZE - next < 0x30 {
            next = page + PAGE_SIZE + DATA_OFFSET;
        }
        next
    }

    fn touch(&mut self, page: usize) {
        self.pages.entry(page).or_insert((0, 0, DATA_OFFSET));
    }

    fn note(&mut self, page: usize, last: Option<u64>, last_end: Option<u64>, next: usize) {
        let p = self.pages.get(&page).copied().unwrap_or((0, 0, 0));
        self.pages.insert(
            page,
            (last.unwrap_or(p.0), last_end.unwrap_or(p.1), next.max(p.2)),
        );
    }

    /// Copies a log page (as it will be built) to a fast page, optionally
    /// with a different last LSN or last end LSN.
    pub fn fast_copy(
        &mut self,
        fast_index: usize,
        page: usize,
        last_lsn: Option<u64>,
        last_end_lsn: Option<u64>,
    ) {
        let dest = (2 + fast_index) * PAGE_SIZE;
        self.image.copy_within(page..page + PAGE_SIZE, dest);
        let p = self.pages[&page];
        self.pages.insert(
            dest,
            (last_lsn.unwrap_or(p.0), last_end_lsn.unwrap_or(p.1), p.2),
        );
    }

    /// Overwrites bytes in the unprotected image (before [`Self::build`]).
    pub fn poke(&mut self, offset: usize, bytes: &[u8]) {
        self.image[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    pub fn build(&self, truncate_to: Option<usize>) -> Vec<u8> {
        let mut image = self.image.clone();
        let file_size = image.len() as i64;

        for restart in [0usize, PAGE_SIZE] {
            let mut page = vec![0u8; PAGE_SIZE];
            page[0..4].copy_from_slice(b"RSTR");
            page[4..6].copy_from_slice(&0x1E_u16.to_le_bytes());
            page[6..8].copy_from_slice(&9_u16.to_le_bytes());
            page[16..20].copy_from_slice(&(PAGE_SIZE as i32).to_le_bytes());
            page[20..24].copy_from_slice(&(PAGE_SIZE as i32).to_le_bytes());
            page[24..26].copy_from_slice(&0x30_u16.to_le_bytes());
            page[28..30].copy_from_slice(&2_i16.to_le_bytes());
            let ra = 0x30;
            let current = if restart == 0 {
                self.current_lsn
            } else {
                self.current_lsn / 2
            };
            page[ra..ra + 8].copy_from_slice(&current.to_le_bytes());
            page[ra + 8..ra + 10].copy_from_slice(&1_u16.to_le_bytes());
            page[ra + 10..ra + 12].copy_from_slice(&0xFFFF_u16.to_le_bytes());
            page[ra + 16..ra + 20].copy_from_slice(&(SEQUENCE_NUMBER_BITS as i32).to_le_bytes());
            page[ra + 20..ra + 22].copy_from_slice(&0xE0_u16.to_le_bytes());
            page[ra + 22..ra + 24].copy_from_slice(&0x40_u16.to_le_bytes());
            page[ra + 24..ra + 32].copy_from_slice(&file_size.to_le_bytes());
            page[ra + 36..ra + 38].copy_from_slice(&0x30_u16.to_le_bytes());
            page[ra + 38..ra + 40].copy_from_slice(&(DATA_OFFSET as u16).to_le_bytes());
            let client = ra + 0x40;
            page[client + 16..client + 18].copy_from_slice(&0xFFFF_u16.to_le_bytes());
            page[client + 18..client + 20].copy_from_slice(&0xFFFF_u16.to_le_bytes());
            page[client + 24..client + 28].copy_from_slice(&8_i32.to_le_bytes());
            for (i, c) in "NTFS".encode_utf16().enumerate() {
                page[client + 28 + i * 2..client + 30 + i * 2].copy_from_slice(&c.to_le_bytes());
            }
            protect(&mut page, 0x1E);
            image[restart..restart + PAGE_SIZE].copy_from_slice(&page);
        }

        for (&offset, &(last, last_end, next)) in &self.pages {
            let mut page = image[offset..offset + PAGE_SIZE].to_vec();
            page[0..4].copy_from_slice(b"RCRD");
            page[4..6].copy_from_slice(&0x28_u16.to_le_bytes());
            page[6..8].copy_from_slice(&9_u16.to_le_bytes());
            page[8..16].copy_from_slice(&last.to_le_bytes());
            page[16..20].copy_from_slice(&u32::from(last_end != 0).to_le_bytes());
            page[20..22].copy_from_slice(&1_u16.to_le_bytes());
            page[22..24].copy_from_slice(&1_u16.to_le_bytes());
            page[24..26].copy_from_slice(&(next as u16).to_le_bytes());
            page[32..40].copy_from_slice(&last_end.to_le_bytes());
            protect(&mut page, 0x28);
            image[offset..offset + PAGE_SIZE].copy_from_slice(&page);
        }

        if let Some(n) = truncate_to {
            image.truncate(n);
        }
        image
    }
}

/// Fixups: each sector's last two bytes go in the update sequence array,
/// replaced by the sequence number.
fn protect(page: &mut [u8], usa_offset: usize) {
    page[usa_offset..usa_offset + 2].copy_from_slice(&0x0042_u16.to_le_bytes());
    for i in 1..=PAGE_SIZE / 512 {
        let end = i * 512 - 2;
        page[usa_offset + i * 2] = page[end];
        page[usa_offset + i * 2 + 1] = page[end + 1];
        page[end..end + 2].copy_from_slice(&0x0042_u16.to_le_bytes());
    }
}

/// A FILE record as it is in memory (no fixups), cut at its used size as an
/// `InitializeFileRecordSegment` logs it: entry 77, sequence 3, in use, a
/// `$STANDARD_INFORMATION`, a `$FILE_NAME` "secret.docx" in 5-5, then
/// `extra` attributes. `upstream: RecordBuilder.Record(.., applyFixups: false)`.
pub fn logged_file_record(extra: &[Vec<u8>]) -> Vec<u8> {
    use crate::record::testutil::{
        file_name_content, resident_attribute, standard_info_content, RECORD_SIZE,
    };
    let mut attributes = vec![
        resident_attribute(0x10, "", &standard_info_content(0x48)),
        resident_attribute(0x30, "", &file_name_content(5, 5, 1, "secret.docx")),
    ];
    attributes.extend_from_slice(extra);
    let mut raw = vec![0u8; RECORD_SIZE];
    raw[0..4].copy_from_slice(b"FILE");
    raw[0x04..0x06].copy_from_slice(&0x30_u16.to_le_bytes());
    raw[0x06..0x08].copy_from_slice(&3_u16.to_le_bytes());
    raw[0x10..0x12].copy_from_slice(&3_u16.to_le_bytes());
    raw[0x14..0x16].copy_from_slice(&0x38_u16.to_le_bytes());
    raw[0x16..0x18].copy_from_slice(&1_u16.to_le_bytes());
    raw[0x1C..0x20].copy_from_slice(&(RECORD_SIZE as u32).to_le_bytes());
    raw[0x2C..0x30].copy_from_slice(&77_u32.to_le_bytes());
    let mut at = 0x38;
    for a in &attributes {
        raw[at..at + a.len()].copy_from_slice(a);
        at += a.len();
    }
    raw[at..at + 4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    raw[0x18..0x1C].copy_from_slice(&(at as u32 + 8).to_le_bytes());
    raw.truncate(at + 8);
    raw
}

/// `LogFileTests.OpenEntry`: an open attribute table entry as Windows 8 and
/// later write it (0x28 bytes).
pub fn open_entry(entry: u64, sequence: u16, attr_type: u32, buffer: u32) -> Vec<u8> {
    let mut e = vec![0u8; 0x28];
    e[0..4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    e[4..8].copy_from_slice(&buffer.to_le_bytes());
    e[8..12].copy_from_slice(&attr_type.to_le_bytes());
    e[0x10..0x18].copy_from_slice(&(entry | (u64::from(sequence) << 48)).to_le_bytes());
    e
}

/// An open attribute table entry as Windows 7 writes it (0x2C bytes).
pub fn open_entry_v0(entry: u64, sequence: u16, attr_type: u32) -> Vec<u8> {
    let mut e = vec![0u8; 0x2C];
    e[0..4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    e[0x08..0x10].copy_from_slice(&(entry | (u64::from(sequence) << 48)).to_le_bytes());
    e[0x10..0x18].copy_from_slice(&77_u64.to_le_bytes());
    e[0x1C..0x20].copy_from_slice(&attr_type.to_le_bytes());
    e[0x28..0x2C].copy_from_slice(&4096_u32.to_le_bytes());
    e
}

/// An `OpenAttributeTableDump` redo: the restart table header, then `entries`.
pub fn open_table(entry_size: u16, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut t = vec![0u8; 0x18];
    t[0..2].copy_from_slice(&entry_size.to_le_bytes());
    t[2..4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    for e in entries {
        t.extend_from_slice(e);
    }
    t
}

/// An `AttributeNamesDump` redo: (offset, name) pairs, each name followed by
/// a NUL, then the terminator.
pub fn names_dump(names: &[(u16, &str)]) -> Vec<u8> {
    let mut d = Vec::new();
    for (index, name) in names {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        d.extend_from_slice(&index.to_le_bytes());
        d.extend_from_slice(&(units.len() as u16).to_le_bytes());
        d.extend_from_slice(&units);
        d.extend_from_slice(&[0, 0]);
    }
    d.extend_from_slice(&[0, 0, 0, 0]);
    d
}

/// UTF-16LE bytes.
pub fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The DFIR Artifact Museum Server 2012 R2 `$LogFile` (MIT), gunzipped, or
/// `None` where the committed fixtures are not checked out and skipping is
/// allowed (`skip_if_missing`; a checkout without `private/` has none).
pub fn museum() -> Option<Vec<u8>> {
    use std::io::Read;
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../private/fixtures/mftecmd/museum/$LogFile.gz"
    );
    if triage_testkit::skip_if_missing(std::path::Path::new(path), "museum $LogFile fixture") {
        return None;
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).expect("museum $LogFile.gz"))
        .read_to_end(&mut out)
        .expect("gunzip");
    Some(out)
}
