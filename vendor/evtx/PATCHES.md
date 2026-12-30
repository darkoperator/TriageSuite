# evtx 0.11.2, vendored

The `evtx` crate 0.11.2 (MIT/Apache-2.0, github.com/omerbenamram/evtx), as
published on crates.io: `src/`, the licenses and the README. The binary, test
and bench targets are left out, and their entries removed from `Cargo.toml`.

TriageSuite's changes, the first two so that `triage-evtx` can render a record
as EvtxECmd does:

- `src/binxml/ir.rs`, `EXPAND_ARRAYS = false`. An array substitution stays as
  one `Node::Value` holding the array, instead of repeating its containing
  element once per item (MS-EVEN6 3.1.4.7.5, as libevtx renders it).
  EvtxECmd writes the array as one element holding the joined items, and
  `triage-evtx` renders it that way itself (`render.rs`). The crate's own XML
  and JSON renderers are not used on such a tree.

- `src/binxml/ir.rs`, `resolve_placeholder_into`: a substituted string
  (`StringType`, `AnsiStringType`) stays a `Node::Value` instead of becoming a
  `Node::Text`. EvtxECmd cleans substituted strings (NULs trimmed, runs of
  control characters made ", ") but keeps a template's own text as it is, so
  the two must stay apart. Inline values are unchanged.

- `src/binxml/ir.rs`, `src/evtx_record.rs`, `src/evtx_chunk.rs`: the tree
  builder also returns how many bytes the record's tokens took
  (`EvtxRecord::binxml_read`), and `IterChunkRecords::record_at` reads the
  record at a given chunk offset with the iterator's template cache. EvtxECmd
  looks for a record hidden in a record's slack right after its tokens end,
  and reads it from there.

A third set, so that a crafted log costs its records and not the process.
A record refused by any of them fails to parse, and `triage-evtx` counts it as
skipped. Three rules hold whatever the shape of the file:

1. Every read stays inside the bytes it belongs to.
   - `src/binxml/ir.rs`, `read_tokens`: the cursor ends with the record, the
     definition or the value being read. `src/evtx_record.rs`,
     `template_instances`: the same.
   - `src/binxml/value_variant.rs`: a value of a given size is read from those
     bytes only. `ByteCursor::ending_at` makes the cursor for it. When they do
     not make a value of its type, such as a GUID of 3 bytes, it is null, and
     the record is read on behind it.
   - `src/binxml/tokens.rs`: a substitution count that the remaining bytes
     cannot hold is an error, before anything is allocated for it.
   - `src/binxml/name.rs`: a name's byte length no longer overflows `u16`.
2. All work and memory is charged where it happens, to one `Budget`
   (`src/budget.rs`) for each chunk: each record, the bytes of each token
   stream and the nodes room is made for, each element, attribute, value and
   node built or cloned, what values decode to, and each name the chunk's
   string table lacks. `EvtxChunk::iter_within` sets the budget and
   `IterChunkRecords::budget` gives it to the caller, so that `triage-evtx`
   charges rendering and the finished record to it too.
   - A definition that could not be read is remembered by its offset, and is
     not read again.
   - `src/string_cache.rs`: a name chain stops at an offset already read, and
     caching stops once the names and entries outgrow the chunk.
3. The total for a file is proportional to its size (`triage-evtx`,
   `parser.rs`). A log that costs more is read up to there, and
   `ReadReport::stopped` says how far. What the maps cost is apart from this
   (`refine.rs`): past its limit, values are left as logged, no record or
   column is lost, and `ReadReport::unrefined` says from where.

The unit of cost is about one byte of text handled. The weights are measured,
so that a unit of any work takes about as long as one of a real log's, 0.4 ns
here (up to 1.2 ns for the maps' patterns). The limits, and the most that 941
real logs (1.14 GB, 16,073 chunks, 1,381,325 records) and ordinary events at
the size the format allows need:

| Limit | Value | Most in real logs | Most the format gives an ordinary event |
|---|---|---|---|
| Cost of a file, for each byte (`FILE_COST_PER_BYTE`) | 352 | 116.9 | 191, in records with no data; 293, in records of 15 fields that are all empty |
| and beside that, for all files of a run (`COST_ALLOWANCE`) | 1,073,741,824 | 0 | |
| Cost of a chunk (`MAX_CHUNK_COST`) | 83,886,080 | 8,124,174 | 28 million: one array of 16,000 reals |
| Cost of rendering a record (`MAX_RECORD_COST`) | 33,554,432 | 390,445 | 27 million: the same |
| Cost of a file's maps, for each byte (`MAP_COST_PER_BYTE`) | 640 | 10.9 | 201, of all bundled maps with patterns, over values of up to 30,000 characters |
| Attributes of an element (`MAX_ATTRIBUTES`) | 64 | 3 | |
| Namespaces a record declares (`MAX_NAMESPACES`) | 32 | 2 | |

These bound the work, not what a caller writes out: a file within them can
still hold 40 bytes of text for each of its own. For who writes every record
out, `ParseOptions::limit_text` (`parser.rs`, `TEXT_PER_BYTE`) bounds that.

A file read by itself has no more allowance than its size allows, so a folder
of small files costs at most twice the limit for its size.

An XML parser compares attributes, and namespaces, with one another, which is
why those two have limits of their own. Two more protect the stack, which no
budget does:

- `src/binxml/ir.rs`, `src/model/ir.rs`: `MAX_ELEMENT_DEPTH` (256). The arena
  keeps each element's depth, checked as elements are attached and cloned, so
  that neither a record's tree nor a cached template's is ever deeper. The
  clone and the renderers recurse.
- `src/binxml/ir.rs`: `MAX_BINXML_NESTING` (32), for BinXml values and
  template definitions read inside one another (a definition can instantiate
  itself).

The source is also run through `cargo fmt`, because the gate's
`cargo fmt --all --check` covers path dependencies; that changes layout only.

To update: copy the new release's `src/` over this one, drop `src/bin` and
`src/benches`, rebuild `Cargo.toml` without the `[[bin]]`, `[[test]]` and
`[[bench]]` entries, re-apply the changes above, and run `cargo fmt` in this directory.
