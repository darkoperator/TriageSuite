//! A builder for small synthetic `.evtx` files, written token by token.
//!
//! Ported from Eric Zimmerman's `evtx.Test/EvtxBuilder.cs` (evtx 2026.10,
//! MIT licence, Copyright (c) Eric Zimmerman). A real log pins a parser's
//! behaviour only for the bytes it happens to hold: no capture log holds a
//! record hidden in another record's slack, so a test states those bytes here.
//!
//! The layout is the builder's, kept byte for byte:
//! - a 4096-byte file header (`ElfFile\0`, header size 0x80, version 3.1,
//!   chunk count) with its CRC32 over bytes 0..0x78 at 0x7C;
//! - 64 KiB chunks (`ElfChnk\0`) whose records start at 0x200. Each chunk
//!   header carries the first and last record numbers (as numbers and ids;
//!   -1 for an empty chunk), the last record's offset, the free-space offset,
//!   the CRC32 of the record data (0x200..free) at 0x34, and the header CRC32
//!   over 0..0x78 and 0x80..0x200 at 0x7C;
//! - each record is `**\0\0`, its size, number and FILETIME, its BinXml, then
//!   its slack, zero-padded so that the trailing size copy ends 8-aligned.
//!
//! BinXml is written outside templates (no dependency ids), as records
//! without templates are. Names are written inline the first time a chunk
//! uses them and referenced by offset after that. An element whose content
//! writes nothing is an empty tag (`0x03`), as upstream's null content is.

use std::collections::HashMap;

const FILE_HEADER_SIZE: usize = 0x1000;
const CHUNK_SIZE: usize = 0x1_0000;
const CHUNK_HEADER_SIZE: usize = 0x200;
const RECORD_SIGNATURE: u32 = 0x0000_2A2A;

/// The provider name [`simple_event`] writes.
pub const SIMPLE_PROVIDER: &str = "TriageSuite-Synthetic";
/// The computer name [`simple_event`] writes.
pub const SIMPLE_COMPUTER: &str = "SYNTHETIC";

/// CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320), as `Force.Crc32`.
fn crc32_append(crc: u32, bytes: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in bytes {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// Builds an `.evtx` file: a file header and chunks of records.
#[derive(Debug, Default)]
pub struct EvtxBuilder {
    chunks: Vec<ChunkBuilder>,
}

impl EvtxBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// A new chunk, appended after the ones already added.
    pub fn chunk(&mut self) -> &mut ChunkBuilder {
        let index = self.chunks.len();
        self.chunks.push(ChunkBuilder::new());
        &mut self.chunks[index]
    }

    pub fn build(&self) -> Vec<u8> {
        let mut header = vec![0u8; FILE_HEADER_SIZE];
        let count = self.chunks.len();
        header[0..8].copy_from_slice(b"ElfFile\0");
        header[0x10..0x18].copy_from_slice(&(count as i64 - 1).to_le_bytes());
        header[0x20..0x24].copy_from_slice(&0x80u32.to_le_bytes());
        header[0x24..0x26].copy_from_slice(&1u16.to_le_bytes());
        header[0x26..0x28].copy_from_slice(&3u16.to_le_bytes());
        header[0x28..0x2A].copy_from_slice(&0x1000u16.to_le_bytes());
        header[0x2A..0x2C].copy_from_slice(&(count as u16).to_le_bytes());
        let crc = crc32_append(0, &header[0..0x78]);
        header[0x7C..0x80].copy_from_slice(&crc.to_le_bytes());
        let mut out = header;
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.build());
        }
        out
    }
}

/// One 64 KiB chunk; records are written from 0x200.
#[derive(Debug)]
pub struct ChunkBuilder {
    b: Vec<u8>,
    names: HashMap<String, u32>,
    numbers: Vec<u64>,
    pos: usize,
    last_record: usize,
}

impl Default for ChunkBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkBuilder {
    pub fn new() -> Self {
        Self {
            b: vec![0u8; CHUNK_SIZE],
            names: HashMap::new(),
            numbers: Vec::new(),
            pos: CHUNK_HEADER_SIZE,
            last_record: 0,
        }
    }

    /// Where the next byte is written, from the chunk start.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// A record: its number, FILETIME and BinXml, then its slack (written
    /// inside the record, before the size copy). The chunk header counts it.
    pub fn record(
        &mut self,
        number: u64,
        filetime: u64,
        binxml: impl FnOnce(&mut Self),
        slack: Option<&dyn Fn(&mut Self)>,
    ) -> &mut Self {
        let start = self.write_record(number, filetime, binxml, slack);
        self.last_record = start;
        self.numbers.push(number);
        self
    }

    /// A record written in place (e.g. in another record's slack) that the
    /// chunk header does not count.
    pub fn hidden_record(
        &mut self,
        number: u64,
        filetime: u64,
        binxml: impl FnOnce(&mut Self),
    ) -> &mut Self {
        self.write_record(number, filetime, binxml, None);
        self
    }

    fn write_record(
        &mut self,
        number: u64,
        filetime: u64,
        binxml: impl FnOnce(&mut Self),
        slack: Option<&dyn Fn(&mut Self)>,
    ) -> usize {
        let start = self.pos;
        self.u32(RECORD_SIGNATURE);
        self.u32(0); // the size, patched below
        self.u64(number);
        self.u64(filetime);
        binxml(self);
        if let Some(slack) = slack {
            slack(self);
        }
        // the size copy ends 8-aligned
        while !(self.pos + 4 - start).is_multiple_of(8) {
            self.byte(0);
        }
        let size = (self.pos + 4 - start) as u32;
        self.u32(size);
        self.poke(start + 4, &size.to_le_bytes());
        start
    }

    /// The finished chunk, header and CRCs filled in.
    pub fn build(&self) -> Vec<u8> {
        let mut b = self.b.clone();
        b[0..8].copy_from_slice(b"ElfChnk\0");
        match (self.numbers.first(), self.numbers.last()) {
            (Some(first), Some(last)) => {
                b[0x08..0x10].copy_from_slice(&first.to_le_bytes());
                b[0x10..0x18].copy_from_slice(&last.to_le_bytes());
                b[0x18..0x20].copy_from_slice(&first.to_le_bytes());
                b[0x20..0x28].copy_from_slice(&last.to_le_bytes());
            }
            _ => b[0x18..0x20].copy_from_slice(&(-1i64).to_le_bytes()),
        }
        b[0x28..0x2C].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x2C..0x30].copy_from_slice(&(self.last_record as u32).to_le_bytes());
        b[0x30..0x34].copy_from_slice(&(self.pos as u32).to_le_bytes());
        let data_crc = crc32_append(0, &b[CHUNK_HEADER_SIZE..self.pos]);
        b[0x34..0x38].copy_from_slice(&data_crc.to_le_bytes());
        let crc = crc32_append(crc32_append(0, &b[0..0x78]), &b[0x80..0x200]);
        b[0x7C..0x80].copy_from_slice(&crc.to_le_bytes());
        b
    }

    // ===== BinXml tokens =====

    pub fn fragment_header(&mut self) -> &mut Self {
        self.bytes(&[0x0F, 1, 1, 0])
    }

    pub fn eof(&mut self) -> &mut Self {
        self.byte(0x00)
    }

    /// An element outside a template: start tag (with text-valued
    /// attributes), content, end tag; an empty tag when `content` writes
    /// nothing.
    pub fn element(
        &mut self,
        name: &str,
        attributes: &[(&str, &str)],
        content: impl FnOnce(&mut Self),
    ) -> &mut Self {
        self.byte(if attributes.is_empty() { 0x01 } else { 0x41 });
        let size_at = self.pos;
        self.u32(0);
        let start = self.pos;
        self.name(name);
        if !attributes.is_empty() {
            let list_at = self.pos;
            self.u32(0);
            let list_start = self.pos;
            for (i, (attribute, value)) in attributes.iter().enumerate() {
                self.byte(if i + 1 < attributes.len() { 0x46 } else { 0x06 });
                self.name(attribute);
                self.text(value);
            }
            let list_size = (self.pos - list_start) as u32;
            self.poke(list_at, &list_size.to_le_bytes());
        }
        let close_at = self.pos;
        self.byte(0x02);
        let content_start = self.pos;
        content(self);
        if self.pos == content_start {
            self.b[close_at] = 0x03;
        } else {
            self.byte(0x04);
        }
        let size = (self.pos - start) as u32;
        self.poke(size_at, &size.to_le_bytes());
        self
    }

    /// A string ValueText token.
    pub fn text(&mut self, s: &str) -> &mut Self {
        let units: Vec<u16> = s.encode_utf16().collect();
        self.byte(0x05);
        self.byte(0x01);
        self.u16(units.len() as u16);
        for unit in units {
            self.u16(unit);
        }
        self
    }

    /// Raw bytes, e.g. a planted record header in a record's slack.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.poke(self.pos, b);
        self.pos += b.len();
        self
    }

    /// A name: its offset, and the name itself the first time (inline).
    fn name(&mut self, name: &str) -> &mut Self {
        if let Some(&offset) = self.names.get(name) {
            return self.u32(offset);
        }
        let offset = (self.pos + 4) as u32;
        self.names.insert(name.to_owned(), offset);
        let units: Vec<u16> = name.encode_utf16().collect();
        self.u32(offset);
        self.u32(0); // next string
        self.u16(name_hash(&units));
        self.u16(units.len() as u16);
        for unit in units {
            self.u16(unit);
        }
        self.u16(0)
    }

    fn byte(&mut self, v: u8) -> &mut Self {
        self.bytes(&[v])
    }

    fn u16(&mut self, v: u16) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    fn u64(&mut self, v: u64) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    fn poke(&mut self, at: usize, bytes: &[u8]) {
        self.b[at..at + bytes.len()].copy_from_slice(bytes);
    }
}

fn name_hash(units: &[u16]) -> u16 {
    let mut h: u32 = 0;
    for &c in units {
        h = h.wrapping_mul(65599).wrapping_add(u32::from(c));
    }
    h as u16
}

/// The element that carries a synthetic event's named values.
#[derive(Debug, Clone, Copy, Default)]
pub enum Body<'a> {
    /// No data element.
    #[default]
    None,
    /// `EventData` holding one `Data Name="..."` element per pair.
    EventData(&'a [(&'a str, &'a str)]),
    /// `UserData` holding one element of the given name, whose children are
    /// the pairs.
    UserData(&'a str, &'a [(&'a str, &'a str)]),
}

/// What [`data_event`] writes.
#[derive(Debug, Clone, Copy)]
pub struct Event<'a> {
    pub event_id: u32,
    pub record_id: u64,
    pub system_time: &'a str,
    pub channel: &'a str,
    pub provider: &'a str,
    pub computer: &'a str,
    pub body: Body<'a>,
}

/// FragmentHeader, `Event/{System{Provider@Name, EventID,
/// TimeCreated@SystemTime, EventRecordID, Channel, Computer}, body}`, EOF.
pub fn data_event(c: &mut ChunkBuilder, event: &Event) {
    fn leaf(c: &mut ChunkBuilder, name: &str, value: &str) {
        c.element(name, &[], |x| {
            x.text(value);
        });
    }
    c.fragment_header()
        .element("Event", &[], |e| {
            e.element("System", &[], |s| {
                s.element("Provider", &[("Name", event.provider)], |_| {});
                leaf(s, "EventID", &event.event_id.to_string());
                s.element("TimeCreated", &[("SystemTime", event.system_time)], |_| {});
                leaf(s, "EventRecordID", &event.record_id.to_string());
                leaf(s, "Channel", event.channel);
                leaf(s, "Computer", event.computer);
            });
            match event.body {
                Body::None => {}
                Body::EventData(pairs) => {
                    e.element("EventData", &[], |d| {
                        for &(name, value) in pairs {
                            d.element("Data", &[("Name", name)], |x| {
                                x.text(value);
                            });
                        }
                    });
                }
                Body::UserData(wrapper, pairs) => {
                    e.element("UserData", &[], |u| {
                        u.element(wrapper, &[], |w| {
                            for &(name, value) in pairs {
                                leaf(w, name, value);
                            }
                        });
                    });
                }
            }
        })
        .eof();
}

/// A record of `depth` elements, each inside the one before: hostile input for
/// whatever walks a record's tree by recursion. A chunk holds about 5,900.
/// Building it recurses as deep, so call it on a thread with stack to match.
pub fn deep_event(c: &mut ChunkBuilder, depth: usize) {
    fn nest(c: &mut ChunkBuilder, depth: usize) {
        if depth > 0 {
            c.element("a", &[], |inner| nest(inner, depth - 1));
        }
    }
    c.fragment_header();
    nest(c, depth);
    c.eof();
}

/// A record whose template definition holds, as a literal BinXml value, an
/// instance of that same template: parsing it recurses without end.
pub fn self_instantiating_event(c: &mut ChunkBuilder) {
    const FRAGMENT: [u8; 4] = [0x0F, 1, 1, 0];
    c.fragment_header();
    // TemplateInstance: token, 1, template id, definition offset.
    c.bytes(&[0x0C, 1]).u32(0);
    let definition = c.position() as u32 + 4;
    c.u32(definition);
    // The instance written inside the definition, with no substitutions.
    let mut inner = FRAGMENT.to_vec();
    inner.extend([0x0C, 1]);
    inner.extend(0u32.to_le_bytes());
    inner.extend(definition.to_le_bytes());
    inner.extend(0u32.to_le_bytes());
    inner.push(0);
    // ValueText token of type BinXml (0x21), then the end of the stream.
    let mut data = FRAGMENT.to_vec();
    data.extend([0x05, 0x21]);
    data.extend((inner.len() as u16).to_le_bytes());
    data.extend(inner);
    data.push(0);
    // Definition header: next definition, GUID, data size.
    c.u32(0).bytes(&[7; 16]).u32(data.len() as u32).bytes(&data);
    // The outer instance's substitution count.
    c.u32(0).eof();
}

/// A [`data_event`] with no data element. The provider is [`SIMPLE_PROVIDER`]
/// (no map names it) and the computer [`SIMPLE_COMPUTER`].
pub fn simple_event(
    c: &mut ChunkBuilder,
    event_id: u32,
    record_id: u64,
    system_time: &str,
    channel: &str,
) {
    data_event(
        c,
        &Event {
            event_id,
            record_id,
            system_time,
            channel,
            provider: SIMPLE_PROVIDER,
            computer: SIMPLE_COMPUTER,
            body: Body::None,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-01-01T00:00:00Z as a FILETIME.
    const FILETIME_2026: u64 = 134_116_992_000_000_000;

    #[test]
    fn crc32_matches_the_check_value() {
        assert_eq!(crc32_append(0, b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn built_file_parses_in_the_evtx_crate() {
        let mut b = EvtxBuilder::new();
        b.chunk().record(
            1,
            FILETIME_2026,
            |r| simple_event(r, 4624, 1, "2026-01-01T00:00:00.0000000Z", "Security"),
            None,
        );
        let mut parser = evtx::EvtxParser::from_buffer(b.build()).expect("a valid file header");
        let records: Vec<_> = parser
            .records()
            .map(|r| r.expect("the record parses"))
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].event_record_id, 1);
        let xml = &records[0].data;
        for part in [
            "<EventID>4624</EventID>",
            "<Channel>Security</Channel>",
            "<EventRecordID>1</EventRecordID>",
            "SystemTime=\"2026-01-01T00:00:00.0000000Z\"",
            "Name=\"TriageSuite-Synthetic\"",
        ] {
            assert!(xml.contains(part), "{part} missing from {xml}");
        }
    }
}
