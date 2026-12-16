# evtx 0.11.2, vendored

The `evtx` crate 0.11.2 (MIT/Apache-2.0, github.com/omerbenamram/evtx), as
published on crates.io: `src/`, the licenses and the README. The binary, test
and bench targets are left out, and their entries removed from `Cargo.toml`.

TriageSuite's changes, both so that `triage-evtx` can render a record as
EvtxECmd does:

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

The source is also run through `cargo fmt`, because the gate's
`cargo fmt --all --check` covers path dependencies; that changes layout only.

To update: copy the new release's `src/` over this one, drop `src/bin` and
`src/benches`, rebuild `Cargo.toml` without the `[[bin]]`, `[[test]]` and
`[[bench]]` entries, re-apply the changes above, and run `cargo fmt` in this directory.
