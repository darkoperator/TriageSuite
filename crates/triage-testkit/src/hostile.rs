//! Whole `.evtx` files crafted to exhaust a parser's stack, memory or time,
//! through templates, counts and string chains.
//!
//! Each file's first chunk holds one good record (id 1, `Security` 4624). The
//! second holds a record with the template definitions behind its end-of-file
//! token, and then the hostile records that instantiate them. The files of
//! many chunks repeat that second chunk.

use crate::evtx::{simple_event, ChunkBuilder, EvtxBuilder};

/// Where the file holds the second chunk.
const SECOND_CHUNK: usize = 0x1000 + 0x1_0000;
/// Where a chunk header holds its table of string offsets.
const STRING_TABLE: usize = 0x80;
const BINXML: u8 = 0x21;
pub(crate) const STRING: u8 = 0x01;
const STRING_ARRAY: u8 = 0x81;

/// The templates of the second chunk.
pub(crate) struct Templates<'a> {
    pub(crate) chunk: &'a mut ChunkBuilder,
    /// Where the element name `a` is written.
    pub(crate) name: u32,
    pub(crate) count: u16,
}

impl Templates<'_> {
    /// Writes a definition holding `body`, and returns its offset.
    pub(crate) fn define(&mut self, body: &[u8]) -> u32 {
        let at = self.chunk.position() as u32;
        self.count += 1;
        let mut guid = [9u8; 16];
        guid[..2].copy_from_slice(&self.count.to_le_bytes());
        let data = fragment(body);
        self.chunk
            .bytes(&[0; 4])
            .bytes(&guid)
            .bytes(&(data.len() as u32).to_le_bytes())
            .bytes(&data);
        at
    }

    /// Writes `text` as a name, and returns its offset: next string, hash,
    /// length, characters, terminator.
    pub(crate) fn name(&mut self, text: &str) -> u32 {
        let at = self.chunk.position() as u32;
        self.chunk
            .bytes(&[0; 6])
            .bytes(&(text.encode_utf16().count() as u16).to_le_bytes())
            .bytes(&utf16(text))
            .bytes(&[0; 2]);
        at
    }

    /// The definition of a whole `Security` event 4624, whose `EventData`
    /// holds `data`.
    fn event(&mut self, data: &[u8]) -> u32 {
        self.event_of(("4624", "Security", "Hostile"), data)
    }

    /// As `event`, with the id, channel and provider given.
    pub(crate) fn event_of(
        &mut self,
        (id, channel, provider): (&str, &str, &str),
        data: &[u8],
    ) -> u32 {
        let time_name = self.name("SystemTime");
        let time = attribute(time_name, &text("2026-01-01T00:00:00.0000000Z"));
        let provider_name = self.name("Name");
        let provider = attribute(provider_name, &text(provider));
        let mut system = Vec::new();
        for (name, attributes, content) in [
            ("Provider", provider, Vec::new()),
            ("EventID", Vec::new(), text(id)),
            ("TimeCreated", time, Vec::new()),
            ("Channel", Vec::new(), text(channel)),
            ("Computer", Vec::new(), text("WS01.corp.test")),
        ] {
            let name = self.name(name);
            system.extend(element(name, &attributes, &content));
        }
        let system_name = self.name("System");
        let data_name = self.name("EventData");
        let mut event = element(system_name, &[], &system);
        event.extend(element(data_name, &[], data));
        let event_name = self.name("Event");
        self.define(&element(event_name, &[], &event))
    }

    /// `count` different three-letter names. Each one's length follows the
    /// last one's characters, so that a chunk holds thousands.
    fn short_names(&mut self, count: usize) -> Vec<u32> {
        self.chunk.bytes(&[0; 6]);
        let letters: Vec<char> = ('a'..='z').chain('A'..='Z').collect();
        let names = (0..count)
            .map(|i| {
                let at = self.chunk.position() as u32 - 6;
                let name: String = [i % 52, i / 52 % 52, i / 2704 % 52]
                    .iter()
                    .map(|&n| letters[n])
                    .collect();
                self.chunk.bytes(&3u16.to_le_bytes()).bytes(&utf16(&name));
                at
            })
            .collect();
        self.chunk.bytes(&[0; 8]);
        names
    }

    /// `inner` inside `depth` elements named `a`, as a definition writes them.
    fn wrap(&self, depth: usize, inner: &[u8]) -> Vec<u8> {
        wrap_named(self.name, depth, inner)
    }
}

/// Elements in a definition carry a dependency identifier.
fn wrap_named(name: u32, depth: usize, inner: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..depth {
        out.extend([0x01, 0xFF, 0xFF, 0, 0, 0, 0]);
        out.extend(name.to_le_bytes());
        out.push(0x02);
    }
    out.extend(inner);
    out.resize(out.len() + depth, 0x04);
    out
}

/// An element as a definition writes it.
pub(crate) fn element(name: u32, attributes: &[u8], content: &[u8]) -> Vec<u8> {
    let token = if attributes.is_empty() { 0x01 } else { 0x41 };
    let mut out = vec![token, 0xFF, 0xFF, 0, 0, 0, 0];
    out.extend(name.to_le_bytes());
    if !attributes.is_empty() {
        out.extend((attributes.len() as u32).to_le_bytes());
        out.extend(attributes);
    }
    out.push(0x02);
    out.extend(content);
    out.push(0x04);
    out
}

/// An attribute token, and its `value`.
pub(crate) fn attribute(name: u32, value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    out.extend(name.to_le_bytes());
    out.extend(value);
    out
}

pub(crate) fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A literal string value.
pub(crate) fn text(text: &str) -> Vec<u8> {
    let mut out = vec![0x05, STRING];
    out.extend((text.encode_utf16().count() as u16).to_le_bytes());
    out.extend(utf16(text));
    out
}

/// A BinXml stream: fragment header, `body`, end of file.
pub(crate) fn fragment(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x0F, 1, 1, 0];
    out.extend(body);
    out.push(0);
    out
}

/// An instance of the template at `definition`, with typed `values`.
pub(crate) fn instance(definition: u32, values: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0x0C, 1, 0, 0, 0, 0];
    out.extend(definition.to_le_bytes());
    out.extend((values.len() as u32).to_le_bytes());
    for (kind, bytes) in values {
        out.extend((bytes.len() as u16).to_le_bytes());
        out.extend([*kind, 0]);
    }
    for (_, bytes) in values {
        out.extend(bytes);
    }
    out
}

/// A literal BinXml value holding `stream`.
fn literal(stream: &[u8]) -> Vec<u8> {
    let mut out = vec![0x05, BINXML];
    out.extend((stream.len() as u16).to_le_bytes());
    out.extend(stream);
    out
}

/// A substitution of value `index`, of type `kind`.
pub(crate) fn substitution(index: u16, kind: u8) -> Vec<u8> {
    let mut out = vec![0x0D];
    out.extend(index.to_le_bytes());
    out.push(kind);
    out
}

/// The file whose hostile records are the streams `make` returns.
fn log(make: impl Fn(&mut Templates) -> Vec<Vec<u8>>) -> Vec<u8> {
    log_of(1, make)
}

/// As `log`, with `chunks` hostile chunks.
fn log_of(chunks: usize, make: impl Fn(&mut Templates) -> Vec<Vec<u8>>) -> Vec<u8> {
    let mut builder = EvtxBuilder::new();
    builder.chunk().record(
        1,
        0,
        |r| simple_event(r, 4624, 1, "2026-01-01T00:00:00.0000000Z", "Security"),
        None,
    );
    let mut number = 1;
    for _ in 0..chunks {
        hostile_chunk(builder.chunk(), &mut number, &make);
    }
    builder.build()
}

/// The template record and the hostile ones, numbered from `number` on.
fn hostile_chunk(
    chunk: &mut ChunkBuilder,
    number: &mut u64,
    make: impl Fn(&mut Templates) -> Vec<Vec<u8>>,
) {
    let mut next = || {
        *number += 1;
        *number
    };
    let mut records = Vec::new();
    chunk.record(
        next(),
        0,
        |c| {
            c.fragment_header();
            // The name follows the token, the size and its own offset.
            let name = c.position() as u32 + 9;
            c.element("a", &[], |_| {});
            c.eof();
            // Zeros, so that no definition looks like a hidden record.
            c.bytes(&[0; 32]);
            records = make(&mut Templates {
                chunk: c,
                name,
                count: 0,
            });
        },
        None,
    );
    for record in &records {
        chunk.record(
            next(),
            0,
            |c| {
                c.bytes(&fragment(record));
            },
            None,
        );
    }
}

/// Templates that each hold, as a literal, 26 nested instances of the one
/// before: every step is shallow, and the cached trees get ever deeper.
pub fn deep_through_the_cache() -> Vec<u8> {
    log(|t| {
        let step = t.define(&t.wrap(250, &substitution(0, BINXML)));
        let mut records = vec![instance(step, &[])];
        for _ in 0..20 {
            let mut nest = records[records.len() - 1].clone();
            for _ in 0..26 {
                nest = instance(step, &[(BINXML, fragment(&nest))]);
            }
            let template = t.define(&t.wrap(1, &literal(&fragment(&nest))));
            records.push(instance(template, &[]));
        }
        records
    })
}

/// Templates that each instantiate the one before twice.
pub fn doubling_chain() -> Vec<u8> {
    log(|t| {
        let mut previous = t.define(&t.wrap(1, &[]));
        let mut records = vec![instance(previous, &[])];
        for _ in 0..40 {
            let one = literal(&fragment(&instance(previous, &[])));
            previous = t.define(&t.wrap(1, &one.repeat(2)));
            records.push(instance(previous, &[]));
        }
        records
    })
}

/// One record of four templates, each instantiating the next 200 times.
pub fn four_wide_levels() -> Vec<u8> {
    log(|t| {
        let mut previous = t.define(&t.wrap(1, &[]));
        for _ in 0..4 {
            let one = literal(&fragment(&instance(previous, &[])));
            previous = t.define(&t.wrap(1, &one.repeat(200)));
        }
        vec![instance(previous, &[])]
    })
}

/// 900 records of one template of 16,383 elements: each is within the limit
/// for one record.
pub fn many_large_records() -> Vec<u8> {
    log(|t| {
        let mut previous = t.define(&t.wrap(1, &[]));
        for _ in 0..13 {
            let one = literal(&fragment(&instance(previous, &[])));
            previous = t.define(&t.wrap(1, &one.repeat(2)));
        }
        vec![instance(previous, &[]); 900]
    })
}

/// A 5,000 character string substituted 2,000 times into an element that is
/// shown 4,000 times: few elements, 40 GB of text.
pub fn repeated_text() -> Vec<u8> {
    log(|t| {
        let leaf = t.define(&t.wrap(1, &substitution(0, STRING).repeat(2000)));
        let top = t.define(&t.wrap(1, &substitution(0, BINXML).repeat(4000)));
        let text: Vec<u8> = [b'x', 0].repeat(5000);
        let inner = fragment(&instance(leaf, &[(STRING, text)]));
        vec![instance(top, &[(BINXML, inner)])]
    })
}

/// 100 records of 3,000 elements under a 10,000 character name: 6 GB of
/// names, a record at a time.
pub fn repeated_name() -> Vec<u8> {
    log(|t| {
        let name = t.name(&"n".repeat(10_000));
        let children = wrap_named(name, 1, &[]).repeat(3000);
        let template = t.define(&t.wrap(1, &children));
        vec![instance(template, &[]); 100]
    })
}

/// A template instance that claims four billion substitutions.
pub fn huge_substitution_count() -> Vec<u8> {
    log(|_| {
        let mut record = instance(0x300, &[]);
        let at = record.len() - 4;
        record[at..].copy_from_slice(&u32::MAX.to_le_bytes());
        vec![record]
    })
}

/// Two names in the string table that each give the other as the next.
pub fn string_chain_cycle() -> Vec<u8> {
    let first = std::cell::Cell::new(0);
    let mut bytes = log(|t| {
        first.set(t.chunk.position() as u32);
        for next in [first.get() + 10, first.get()] {
            t.chunk.bytes(&next.to_le_bytes()).bytes(&[0; 6]);
        }
        Vec::new()
    });
    let slot = SECOND_CHUNK + STRING_TABLE;
    bytes[slot..slot + 4].copy_from_slice(&first.get().to_le_bytes());
    bytes
}

/// A name of 22,000 three-byte characters, as much as a chunk's names can take
/// in the cache, and after it in the chain one that an event uses: `Late`.
pub fn names_beyond_the_cache() -> Vec<u8> {
    let first = std::cell::Cell::new(0);
    let mut bytes = log(|t| {
        const LENGTH: u16 = 22_000;
        first.set(t.chunk.position() as u32);
        let late = first.get() + 8 + 2 * u32::from(LENGTH) + 2;
        t.chunk
            .bytes(&late.to_le_bytes())
            .bytes(&[0; 2])
            .bytes(&LENGTH.to_le_bytes())
            .bytes(&utf16("\u{4E00}").repeat(LENGTH.into()))
            .bytes(&[0; 2]);
        let late = t.name("Late");
        let template = t.event(&element(late, &[], &text("value")));
        vec![instance(template, &[])]
    });
    let slot = SECOND_CHUNK + STRING_TABLE;
    bytes[slot..slot + 4].copy_from_slice(&first.get().to_le_bytes());
    bytes
}

/// 800 literals, each an instance whose string array claims 40,000 bytes
/// that lie beyond the literal: all read the same zeros. The definition then
/// fails, so all four records read it again.
pub fn values_beyond_their_slice() -> Vec<u8> {
    log(|t| {
        const ZEROS: u16 = 40_000;
        let ok = t.define(&t.wrap(1, &[]));
        let mut one = instance(ok, &[]);
        let count = one.len() - 4;
        one[count..].copy_from_slice(&1u32.to_le_bytes());
        one.extend(ZEROS.to_le_bytes());
        one.extend([STRING_ARRAY, 0]);
        let mut inner = literal(&one).repeat(800);
        inner.push(0x07);
        let template = t.define(&t.wrap(1, &inner));
        t.chunk.bytes(&[0; ZEROS as usize + 64]);
        vec![instance(template, &[]); 4]
    })
}

/// One element of 2,500 attributes, shown 2,000 times. An XML parser
/// compares each attribute with those before it.
pub fn many_attributes() -> Vec<u8> {
    log(|t| {
        let attributes: Vec<u8> = t
            .short_names(2500)
            .into_iter()
            .flat_map(|name| attribute(name, &substitution(0, STRING)))
            .collect();
        let leaf = t.define(&element(t.name, &attributes, &[]));
        let top = t.define(&t.wrap(1, &substitution(0, BINXML).repeat(2000)));
        let inner = fragment(&instance(leaf, &[(STRING, utf16("x"))]));
        vec![instance(top, &[(BINXML, inner)])]
    })
}

/// As `many_attributes`, but the attributes are characters of one element
/// name.
pub fn attributes_in_a_name() -> Vec<u8> {
    log(|t| {
        let name: String = (0..2500).map(|i| format!("a{i:04}=\"\" ")).collect();
        let name = t.name(&format!("a {}", name.trim_end()));
        let children = element(name, &[], &[]).repeat(20);
        let template = t.define(&t.wrap(1, &children));
        vec![instance(template, &[]); 200]
    })
}

/// `chunks` chunks of three wanted events, each one field of 100 times a
/// 5,000 character string.
pub fn large_events(chunks: usize) -> Vec<u8> {
    log_of(chunks, |t| {
        let name = t.name("Data");
        let label = t.name("Name");
        let field = element(
            name,
            &attribute(label, &text("x")),
            &substitution(0, STRING).repeat(100),
        );
        let template = t.event(&field);
        vec![instance(template, &[(STRING, utf16(&"x".repeat(5000)))]); 3]
    })
}

/// As `large_events`, with four fields of 25 times the string after an
/// ordinary event of record 3 in each chunk, and one after them, so that the
/// texts are in a column each.
pub fn events_of_much_text(chunks: usize) -> Vec<u8> {
    log_of(chunks, |t| {
        let name = t.name("Data");
        let label = t.name("Name");
        let field = |times| {
            element(
                name,
                &attribute(label, &text("x")),
                &substitution(0, STRING).repeat(times),
            )
        };
        let large = t.event(&field(25).repeat(4));
        let ordinary = t.event(&field(1));
        let of = |template, value: &str| instance(template, &[(STRING, utf16(value))]);
        let much = of(large, &"x".repeat(5000));
        vec![
            of(ordinary, "before"),
            much.clone(),
            much.clone(),
            much,
            of(ordinary, "after"),
        ]
    })
}

/// `chunks` chunks of events that each hold another one in their slack. Each
/// takes 2,600 bytes, or 2,900 with the other, and holds 30,000 of text: more
/// than its own size allows for if the inner one's counts for both.
pub fn hidden_events_of_much_text(chunks: usize) -> Vec<u8> {
    const INNER: usize = 2600;
    let mut builder = EvtxBuilder::new();
    let mut number = 0;
    for _ in 0..chunks {
        let chunk = builder.chunk();
        let template = std::cell::Cell::new(0);
        hostile_chunk(chunk, &mut number, |t| {
            let name = t.name("Data");
            let label = t.name("Name");
            let shown = substitution(0, STRING).repeat(150);
            template.set(t.event(&element(name, &attribute(label, &text("x")), &shown)));
            Vec::new()
        });
        let event = instance(template.get(), &[(STRING, utf16(&"x".repeat(100)))]);
        let event = fragment(&event);
        while chunk.position() + INNER + 400 < 0x1_0000 {
            number += 2;
            let inner = |c: &mut ChunkBuilder| {
                c.hidden_record(number - 1, 0, |c| {
                    c.bytes(&event).bytes(&vec![0; INNER - event.len()]);
                });
            };
            let outer = |c: &mut ChunkBuilder| {
                c.bytes(&event);
            };
            chunk.record(number, 0, outer, Some(&inner));
        }
    }
    builder.build()
}

/// `count` events in each of `chunks` chunks, whose provider is a name of
/// 20,000 characters: text outside of the event's data.
pub fn events_of_a_long_provider(chunks: usize, count: usize) -> Vec<u8> {
    log_of(chunks, |t| {
        let provider = "p".repeat(20_000);
        let template = t.event_of(("4624", "Security", &provider), &[]);
        vec![instance(template, &[]); count]
    })
}

/// 200 nested elements that each declare five namespaces. An XML parser copies
/// the parent's into each, and compares them with one another.
pub fn nested_namespaces() -> Vec<u8> {
    log_of(20, |t| {
        let names: Vec<u32> = (0..1000)
            .map(|i| {
                t.name(&format!(
                    "xmlns:{}",
                    char::from_u32(0x4E00 + i).unwrap_or('x')
                ))
            })
            .collect();
        let mut nest = Vec::new();
        for declared in names.chunks(5) {
            let attributes: Vec<u8> = declared
                .iter()
                .flat_map(|&name| attribute(name, &substitution(0, STRING)))
                .collect();
            nest = element(t.name, &attributes, &nest);
        }
        let template = t.define(&nest);
        vec![instance(template, &[(STRING, utf16("u"))]); 200]
    })
}

/// `chunks` chunks of three whole events that cost much and show nothing: an
/// array of 10,000 empty strings, four times each.
pub fn costly_events(chunks: usize) -> Vec<u8> {
    log_of(chunks, |t| {
        let template = t.event(&substitution(0, STRING_ARRAY).repeat(4));
        vec![instance(template, &[(STRING_ARRAY, vec![0; 20_000])]); 3]
    })
}

/// Records of one field, `Text`, each holding `value`. For [`FIELD_MAP`].
fn mapped(value: &str, records: usize) -> Vec<u8> {
    log(|t| {
        let name = t.name("Data");
        let label = t.name("Name");
        let field = element(name, &attribute(label, &text("Text")), &text(value));
        let template = t.event(&field);
        vec![instance(template, &[]); records]
    })
}

/// A map for these files' events: its pattern looks for a `;` after each
/// `IP:`, and its template names a value inside another's text.
pub const FIELD_MAP: &str = r#"
Author: test
Channel: Security
Provider: Hostile
EventId: 4624
Description: Hostile
Maps:
  - Property: PayloadData1
    PropertyValue: "%a%"
    Values:
      - {Name: a, Value: '/Event/EventData/Data[@Name="Text"]', Refine: "(?<=IP:).*?(?=;)"}
      - {Name: b, Value: '/Event/EventData/Data[@Name="Text"]'}
"#;

/// A text in which [`FIELD_MAP`]'s pattern tries every pair of places.
pub fn slow_pattern() -> Vec<u8> {
    mapped(&"IP:".repeat(5000), 3)
}

/// A text that names the other value 5,000 times: 100 MB from 20 KB.
pub fn growing_template() -> Vec<u8> {
    mapped(&"%b% ".repeat(5000), 100)
}
