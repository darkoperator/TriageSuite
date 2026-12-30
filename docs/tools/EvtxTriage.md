# EvtxTriage

EvtxTriage parses Windows Event Log (`.evtx`) files, streaming each record out of the file chunk-by-chunk rather than buffering the whole log in memory (`triage_evtx::visit_evtx_file` iterates the parser's chunks and hands each parsed record to a callback as it is produced). Each record is enriched using a bundled corpus of EvtxECmd "maps", one per event id, channel and provider: YAML definitions that pull specific fields out of an event's XML body by XPath and assemble them into human-readable columns (a logon event's target user and source IP, for example, rather than a raw `EventData` blob). The underlying streaming parser and maps engine live in the `triage-evtx` crate; the `evtx-triage` crate wraps it with the CLI, the embedded maps corpus, and TriageSuite's shared orchestrator/output plumbing.

## Target Windows versions

The modern `.evtx` binary XML format was introduced in Windows Vista / Windows Server 2008, superseding the legacy `.evt` format used by Windows 2000, XP, and Server 2003. EvtxTriage targets `.evtx` files as produced by Windows Vista through Windows 11 and Server 2008 through the current Server release. It does not read legacy `.evt` files (`validate_legacy` checks for the `.evtx` `"ElfFile\0"` signature).

In directory mode, files named `._*` are skipped, as they are for every tool (see "Discovery is filename-based" in [TriageSuite.md](TriageSuite.md)). These are macOS AppleDouble sidecars, such as `._Security.evtx`. Because a `.evtx` name that fails the signature check is audited as corrupt, each sidecar used to be reported as a failed artifact and turned a clean run into a failed one. A sidecar named with `-f`/`--file` is still processed, because it was named explicitly.

## Compatibility

Output is compatible with Eric Zimmerman's EvtxECmd: the `EventRecord` struct's field order and `#[serde(rename)]` header names are chosen to match EvtxECmd's 27-column CSV exactly, and this is enforced by a unit test (`csv_header_matches_evtxecmd_order`) plus an integration test (`compat_evtxecmd.rs`) that diffs EvtxTriage's CSV against real EvtxECmd CSV fixtures. Value-level details are matched too — e.g. hex integers are uppercased and GUIDs lowercased in `PayloadData*`/`Payload` fields (`normalize_binxml_value`) to mirror EvtxECmd's casing convention, since the underlying `evtx` crate emits the opposite casing for both.

The bundled maps corpus uses EvtxECmd's own compatible maps format: each `.map` file is a YAML document with `Author`, `Description`, `EventId`, `Channel`, `Provider`, a `Maps:` list of `{Property, PropertyValue, Values}` entries (each value a `Name`, an XPath `Value`, and an optional `Refine` regex), and optional `Lookups`, the same shape used by EricZimmerman/evtx's `Maps/` directory. `--sync` downloads maps directly from that upstream repository's file tree, so the bundled maps are the current stock EvtxECmd corpus.

## Flags

EvtxTriage takes TriageSuite's shared input/output flags (`-d`/`--directory` or `-f`/`--file`, `--csv`, `--json`, `--csvf`, `--jsonf`, `--pretty`, `--overwrite`, `--nested-output`, `--debug`, `--trace`, `-q`/`--quiet`) plus these EvtxTriage-specific flags (`crates/evtx-triage/src/cli.rs`):

| Flag | Description |
|---|---|
| `--maps <DIR>` | Maps directory override. Default: the bundled corpus embedded at compile time. |
| `--split` | Also write one output file per source `.evtx`, named after the source file, in addition to the combined aggregate output. |
| `--sync` | Refresh the bundled maps corpus from GitHub (EricZimmerman/evtx), then exit — does not parse any `.evtx` files. |
| `--id <IDS>` | Include only these Event IDs (comma-separated). |
| `--ex <IDS>` | Exclude these Event IDs (comma-separated). |
| `--ch <SUBSTRING>` | Include only channels whose name contains this substring (case-insensitive). |
| `--sd <ISO8601>` | Start datetime, UTC, RFC 3339 — skip events before this. |
| `--ed <ISO8601>` | End datetime, UTC, RFC 3339 — skip events after this. |
| `--tdt <SECONDS>` | Time-discrepancy threshold in seconds (default `1.0`). Accepted for CLI compatibility but currently unused — EvtxTriage dropped the `TimeDiscrepancy` columns for EvtxECmd CSV parity. |

At least one of `--csv`/`--json` and one of `--directory`/`--file` is required (enforced by the shared `CommonArgs` validator).

## Maps

The maps system is the mechanism that turns a raw event's `EventData`/`UserData` XML into EvtxECmd-style readable columns. It follows EvtxECmd's own rules (EricZimmerman/evtx `EventLog.LoadMaps`, `EventLogMap.cs` and `EventRecord.ApplyMap`):

- **Loading.** Maps load in file-name order. A map needs `Author`, `Description`, `EventId`, `Channel` and `Provider`; each entry's `Property` must be `UserName`, `RemoteHost`, `ExecutableInfo` or `PayloadData1`–`PayloadData6` (compared without regard to case) with a `PropertyValue`; a map that fails any of these, or whose paths fall outside the XPath subset below, is skipped with a warning. Maps are keyed by event id, channel and provider (channel and provider compared without regard to case); a second map for a key already taken is skipped with a warning, so two providers that share an event id on one channel each keep their own map.
- **If a map matches** the record's event id, channel and provider: its `Description` becomes `MapDescription`, and each entry fills its column. Each value is the string value of the first node its path selects (an element's text, or an attribute's value), or empty when it selects nothing. A `Refine` regex (case-insensitive, lookarounds allowed) replaces the value with all of its matches joined with ` | `, or leaves it when nothing matches or the pattern does not compile. A `Lookups` table of the value's name (compared without regard to case) then replaces it with its entry, or with `Default (value)` when it has none. Each `%Name%` in the template is replaced with its value. An entry with no `Values` fills nothing.
- **If no map matches**: EvtxTriage falls back to dumping the raw `EventData/Data` elements (name-prefixed when a `Name` attribute is present) directly into `PayloadData1`–`PayloadData6`, up to six values.

The XPath subset is what the bundled maps use: absolute child steps, each with an optional `[@Name="value"]` (or single-quoted) or `[n]` predicate, optionally ending in `/@attribute`.

The bundled corpus lives at `resources/evtx-maps/` in the workspace root (468 `.map` files at the time of writing) and is embedded into the `EvtxTriage` binary at compile time via `include_dir!` (`crates/evtx-triage/src/maps_embed.rs`). `--maps <DIR>` overrides this with an on-disk directory loaded at runtime instead (`MapIndex::load`).

`--sync` (`crates/evtx-triage/src/sync.rs`) refreshes that bundled corpus: it queries the GitHub tree API for `EricZimmerman/evtx` at `master`, downloads every file under `evtx/Maps/*.map`, and writes them into `resources/evtx-maps/`. This only updates the on-disk corpus — because the maps are embedded at compile time, a refreshed corpus takes effect on the *next build* of the `EvtxTriage` binary, not immediately. `--sync` performs the download and exits; it does not also parse any `.evtx` files in the same invocation.

## Output layout

EvtxTriage uses TriageSuite's shared output layout (`triage-core`'s `OutputLayout`). By default (flat mode) every output file is written directly under the `--csv`/`--json` root, with the record's identity folded into the filename; `--nested-output` switches to the legacy `<root>/EvtxTriage/<identity>/...` tree. Because EvtxTriage's `Tool::scope()` is `SystemWide`, the identity is always `system`.

The single dataset is named `events`, with default basename `EvtxTriage_Output` and NDJSON framing for JSON output. Confirmed from the integration tests:

- Default (aggregate) run: a run-stamped file such as `<YYYYMMDDHHmmss>_EvtxTriage_Output.csv` / `.json`.
- `--split` is additive: it adds one file per source `.evtx`, named `<source-stem>_system.csv` / `.json` (flat mode folds the `system` identity into the name), alongside — not instead of — the aggregate `..._EvtxTriage_Output.*` file, which is still produced.
- `--csvf`/`--jsonf` override the basename portion of the aggregate filename.

### Velo layout

Under the default `--layout velo`, EvtxTriage's output lands in
`Processed-<HOST>-<stamp>/EventLogs/` (verified against a real run):

| File | Contents |
|---|---|
| `<stamp>_EvtxTriage_results.csv` | the aggregate dataset, every source `.evtx` merged |
| `Individual/<Channel>.csv` | one file per distinct `Channel` value seen across every source `.evtx`, written by default; skip with `--no-individual` |

There is no `PerUser/` directory and no `TriageUser` column: EvtxTriage is `Scope::SystemWide`.
`Individual/<Channel>.csv` filenames keep the channel name verbatim (e.g.
`Microsoft-Windows-PowerShell_Operational.csv`) -- no run stamp, no `_results` mangling --
since they are written through the dynamic-basename path, not `velo_basename()`. The basename is
derived from each record's own `Channel` field, not the source filename, so this is one file per
distinct channel, not strictly one per `.evtx` file: two channels whose names differ only by
case (real on the same physical `.evtx` file, since Windows itself can log inconsistent `Channel`
casing across records in one log) fold into a single file rather than colliding or losing
events -- `resolve_individual_stem` in `crates/evtx-triage/src/lib.rs` keeps the
lexicographically-smaller spelling as the canonical filename regardless of write order, while
every row's own `Channel` column still carries its exact original casing.

The orchestrator's `--start`/`--end` reach `EvtxTriage` (and the external Hayabusa/Takajo
stage), IISTriage and the USN journal of MFTriage; every other tool emits its full output; see "Time-range filtering" in
`docs/tools/TriageSuite.md`.

## Output fields

The base `EventRecord` struct (`crates/triage-evtx/src/record.rs`) has 28 fields, in this exact order (also the CSV column order, verified by a unit test against EvtxECmd 2026.10's header):

| # | Column | Notes |
|---|---|---|
| 1 | `RecordNumber` | Mirrors `EventRecordId` (EvtxECmd parity). |
| 2 | `EventRecordId` | The event's record ID within the log. |
| 3 | `TimeCreated` | ISO 8601 UTC, `yyyy-MM-ddTHH:mm:ss.fffffffZ`: `System/TimeCreated@SystemTime` at full 100ns precision. |
| 4 | `EventId` | Empty (no `EventId` key in JSON) when the record's `EventID` is missing or not a number, where EvtxECmd writes `0`. A warning says how many records and the first one. `--id` leaves such records out, `--ex` keeps them. |
| 5 | `Level` | EvtxECmd's names: `0` `LogAlways`, `1` `Critical`, `2` `Error`, `3` `Warning`, `4` `Info`, `5` `Verbose`, `8` `Success`, `16` `Failure`; any other value as it is. |
| 6 | `Provider` | `System/Provider@Name`. |
| 7 | `Channel` | |
| 8 | `ProcessId` | `System/Execution@ProcessID` as an integer, as EvtxECmd reads it: `0` when it is absent or not a 32-bit integer. |
| 9 | `ThreadId` | `System/Execution@ThreadID`, as `ProcessId`. |
| 10 | `Computer` | |
| 11 | `ChunkNumber` | 0-based index of the `.evtx` chunk the record lives in. |
| 12 | `UserId` | `System/Security@UserID` (the record's own security principal SID) — distinct from map-derived `UserName`. |
| 13 | `MapDescription` | The matching map's `Description`. |
| 14 | `UserName` | Map-derived. |
| 15 | `RemoteHost` | Map-derived. |
| 16 | `PayloadData1` | Map-derived, or raw `EventData` fallback when no map matches. |
| 17 | `PayloadData2` | " |
| 18 | `PayloadData3` | " |
| 19 | `PayloadData4` | " |
| 20 | `PayloadData5` | " |
| 21 | `PayloadData6` | " |
| 22 | `ExecutableInfo` | Map-derived. |
| 23 | `HiddenRecord` | `True` for a record hidden in another record's slack (see below), emitted right after the record that holds it; `False` otherwise. |
| 24 | `SourceFile` | Path to the source `.evtx`. |
| 25 | `Keywords` | EvtxECmd's names for whole keyword values: `0x8010000000000000` `Audit failure`, `0x8020000000000000` `Audit success`, `0x8000000000000010` `Time`, `0x8000000000000080` `State`, `0x8000000000000040` `Reboot`, `0x8000000000000018` `Installation`, `0x8000000000000014` `Download`, `0x8080000000000000` `Audit success, classic`, `0x8000000000000000` `Classic`; any other value as upper-case hex. |
| 26 | `ExtraDataOffset` | Where a record signature (`**`) starts in the record's slack, counted from the record's start: the first `0x2A` within 16 bytes after the record's BinXML, when another follows it. `0` for none. |
| 27 | `Payload` | The event's `EventData` or `UserData` element (or, with neither, the first element after `System`) as JSON, in the shape Json.NET's `SerializeXmlNode` gives it, as EvtxECmd writes it: attributes as `"@Name"`, text as `"#text"`, same-named children as an array, an element with only text as that text, an empty element as `""`, line breaks as LF. Empty when there is none. |
| 28 | `RenderingInfo` | For an event that carries a `RenderingInfo` element (forwarded events), its names and message as JSON in this order, absent ones left out: `Level`, `Opcode`, `Task`, `Channel`, `Provider`, `Keywords` (the `Keyword` elements joined with `,`), `Message`. Empty otherwise. |

### Values and hidden records

Values are rendered as EvtxECmd renders them (EricZimmerman/evtx `ValueFormatter.cs` and `XmlOutput.cs`), and the map paths and `Payload` read that rendering: times as `yyyy-MM-dd HH:mm:ss.fffffff` UTC, GUIDs in lower case without braces, hex integers as `0x` and upper case, binary as `AA-BB`, booleans as `True`/`False`, a substituted string with its NULs trimmed and each run of control characters made `, `, and an array substitution as one element holding its items joined with `, ` (strings) or `,` (the rest), where other renderings repeat the element once per item. The `evtx` crate is vendored for this (`vendor/evtx/PATCHES.md`).

A record whose slack holds a whole record with another record number (DanderSpritz's `eventlogedit` hides records this way) is followed by that record, with `HiddenRecord` `True`, as EvtxECmd does.

One difference remains: Json.NET writes an empty element that was written as an empty tag (`<x/>`) as `null` in `Payload`, and the `evtx` crate does not keep that distinction, so EvtxTriage writes `""` for both.

### Damaged logs

A log is held in chunks of 64 KB. When some of them are unreadable, zeroed or cut off, the rows of the others are written, a warning names the log and says what was lost, and the exit code is 5. The summary still counts such a log as parsed. `TriageSuite run` does the same, and names the damaged logs in its manifest (`damaged_samples`) and process log. Lost records inside a chunk are named there too, but do not change the exit code.

### Limit on text

A crafted log can show one value thousands of times through its templates. A record's columns may therefore hold 8 bytes of text for each byte it takes in the log, and the records of a log together another 8 for each byte of the log. Of 1.38 million real records none needs more than 5.7, and of 941 real logs none more than 4.4. A record over the limit keeps its row, with the record number, time, event ID, provider, channel and computer; `PayloadData1` says `Left out by TriageSuite: ...`, `Payload` holds the same as `{"TriageSuite":"..."}`, and the other columns of the event's data are empty. One whose provider or other fields of `System` alone are too long is skipped, with a warning. Either way a warning names the first such record, and the log counts as failed: exit code 5, or 6 when no log was read in full. `TriageSuite trace` writes no such rows and does not apply this limit.

Map-derived extra fields are not a separate side payload — they are written directly into the base record's own named columns (`MapDescription`, `UserName`, `RemoteHost`, `ExecutableInfo`, `PayloadData1`–`PayloadData6`). There is no separate `ExtraDataMapped`-style column; the full raw event body is always available in the `Payload` JSON column regardless of whether a map matched.

## Examples

```sh
# Parse every .evtx under a Velociraptor capture into CSV
EvtxTriage --directory /evidence/capture --csv /out/evtx

# Parse specific logs into JSON, pretty-printed
EvtxTriage --file Security.evtx --file System.evtx --json /out/evtx --pretty

# Only Security-channel logon/logoff events (4624/4625/4634) in a time window
EvtxTriage -d /evidence/capture --csv /out/evtx \
  --ch Security --id 4624,4625,4634 \
  --sd 2026-01-01T00:00:00Z --ed 2026-01-31T23:59:59Z

# Also emit one output file per source .evtx (alongside the aggregate), using a
# locally maintained maps directory
EvtxTriage -d /evidence/capture --csv /out/evtx --split --maps /opt/evtx-maps

# Refresh the bundled maps corpus from EricZimmerman/evtx (then rebuild to embed it)
EvtxTriage --sync
```
