# JLETriage

**Use JLETriage to show what files a user opened, with which application, how many times, and
when — including files on network shares and USB drives that are no longer attached.**

Windows builds a Jump List for each application so its taskbar right-click menu can offer
recent documents. That bookkeeping is a gift to an examiner: each entry records the target
file's full path, its size and timestamps, the volume it lived on, an interaction count, and
whether the user pinned it. Jump Lists are per-user and per-application, so a single entry
ties *this account* to *this file* through *this program*.

JLETriage reads both kinds: **AutomaticDestinations** (`.automaticDestinations-ms`, an OLE
compound file holding a DestList of MRU metadata plus numbered embedded LNK streams) and
**CustomDestinations** (`.customDestinations-ms`, a flat sequence of categorised embedded
LNKs).

## What it's for

- **Proving a user opened a specific file.** The strongest per-user file-access artifact
  Windows keeps, and it survives the file's deletion.
- **Recovering evidence of files that are gone.** Path, size, and timestamps for documents
  deleted, moved, or that lived on media you never had.
- **Removable media and network shares.** `DriveType`, `VolumeSerialNumber`, `VolumeLabel`,
  and UNC paths in `LocalPath`/`CommonPath` reveal a USB stick or share by name and serial,
  long after it was unplugged.
- **Ranking what mattered.** `InteractionCount` and `PinStatus` separate a file opened once
  from one the user worked in daily or deliberately pinned.
- **Naming the application.** `AppIdDescription` resolves the Jump List's AppId to the
  program, so you learn the user opened a document *in Word*, or a remote session *in mstsc*.
- **Attributing lateral movement.** An `mstsc.exe` Jump List names the hosts the user
  RDP'd to.
- **Establishing the machine of origin.** The embedded LNK tracker block carries a
  `MachineID` and MAC address — evidence a document travelled from another computer.

**Applies to:** Windows 7 through Windows 11, and Server 2008 R2 onward — any Windows that
maintains `AutomaticDestinations` and `CustomDestinations` under
`AppData\Roaming\Microsoft\Windows\Recent\`.

## Quick start

Find every Jump List in a capture:

```
JLETriage -d /mnt/triage --csv ./out --json ./out
```

One file you already care about:

```
JLETriage -f "/mnt/triage/C/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms" --csv ./out
```

Extend the AppId table with your own or newer mappings, so more AppIds resolve to program
names:

```
JLETriage -d /mnt/triage --csv ./out --json ./out --appIds /ref/custom_appids.txt
```

Full embedded-LNK detail on the console while investigating one file:

```
JLETriage -d /mnt/triage --csv ./out --fd --debug
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

Point `-d` at the capture and it will find them. In a real capture:

```
C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms
C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\*.customDestinations-ms
```

The filename is the AppId — a hash of the application's path — which is why
`AppIdDescription` and the bundled AppId table matter for reading results.

`--all` treats every file as a candidate (content validation still applies, and
non-Jump-List files are skipped with a warning). Use it when Jump Lists have been renamed or
collected without their extensions.

## Reading the output

Two datasets, and they answer slightly different questions.

### AutomaticDestinations — 44 columns, start here

One row per DestList entry: the MRU record plus everything from its embedded LNK (embedded-LNK
columns are empty when the entry has none). The columns that carry the analysis:

| Column | What you do with it |
|---|---|
| `Path` | The target file's path. Your primary lead. |
| `AppIdDescription` | Which application. Pair with `Path` for the sentence: "alice opened `X` in `Y`". |
| `LastModified` | When this entry was last touched, i.e. effectively last-opened. Your timeline key. |
| `CreationTime` | When the entry was first created — first access. |
| `InteractionCount` | How many times. High counts mark the files a user really worked in. |
| `PinStatus` | Deliberately pinned to the taskbar — a strong statement of intent. |
| `MRU` / `LastUsedEntryNumber` | Ordering within the Jump List, independent of timestamps. |
| `DriveType` | Fixed, removable, or network. **Removable or network is always worth a look.** |
| `VolumeSerialNumber`, `VolumeLabel` | Identify the specific USB device or volume. |
| `LocalPath`, `CommonPath` | The LNK's own view of the path, including UNC shares. |
| `TargetCreated/Modified/Accessed`, `FileSize` | The target file's own metadata, captured at access time — compare against the `$MFT` to spot timestomping or a different copy. |
| `TargetMFTEntryNumber`, `TargetMFTSequenceNumber` | Direct pivot into MFTriage output. |
| `MachineID`, `MachineMACAddress`, `TrackerCreatedOn` | The tracker block: which machine the link was created on. Gold for "this file came from elsewhere". |
| `Arguments` | Command-line arguments from the embedded LNK, parsed in full. |
| `Hostname`, `MacAddress` | From the DestList entry itself. |
| `SourceFile`, `SourceCreated/Modified/Accessed` | The Jump List file and its own filesystem times. |

### CustomDestinations — 28 columns

One row per embedded LNK, tagged with its category in `EntryName`. These are the entries an
application defines itself (a "Recent", "Frequent", or custom task list), so coverage is
narrower but the same embedded-LNK columns apply. `EntryName` is the extra signal — it tells
you which section of the application's jump list the entry sat in.

Pivots that pay off:

- **`TargetMFTEntryNumber` → MFTriage.** Resolve the entry to the real filesystem record.
- **`VolumeSerialNumber` → SBETriage.** Tie the volume to a USB device with vendor, serial,
  and first/last connect times.
- **`Path` → LETriage and RETriage.** Corroborate with `.lnk` files in `Recent\` and with
  RecentDocs/OpenSavePidlMRU registry values — three independent artifacts saying the same
  thing is a finding.
- **`LastModified` → EvtxTriage.** Place the file access inside a logon session.
- **`MachineID` → the other host.** If the machine ID is not this host, you have a second
  system in scope.

## Gotchas you will hit

- **A Jump List entry proves the file was *opened*, not that it still exists.** It also does
  not prove the content — only that the path was accessed through that application.
- **Entries are capped and roll over.** Windows keeps a limited number per application, so
  absence means nothing. Old entries are evicted silently.
- **An empty embedded-LNK column block is normal.** DestList entries without an embedded LNK
  stream give you the MRU metadata only.
- **`AppIdDescription` will sometimes say `Unknown AppId`.** The bundled AppId table cannot
  cover every application, especially in-house or newly released software. Use `--appIds` to
  extend it, or identify the AppId by hashing the application path yourself.
- **`--ld` / `--fd` change console output only.** CSV and JSON are unaffected — do not reach
  for them expecting extra columns.
- **All-zero values render as empty.** An all-zero MAC (`00:00:00:00:00:00`) and all-zero
  droid GUIDs come out blank rather than as zeros.
- **`--cp` matters for legacy strings.** Non-Unicode string fields decode with code page 1252
  by default; a non-Western system may need the right code page for paths to read correctly.
- **Timestamps are UTC**, where JLECmd writes local time. Intentional.
- **JLETriage parses long arguments in full**, where JLECmd truncates embedded-LNK arguments
  over 260 characters and drops those LNKs' extra blocks. If you are diffing the two, that is
  the difference.
- **When a run produces both system-scope and per-user Jump Lists for the same dataset**, the
  merge post-pass needs `--overwrite` to replace the system-scope file with the merged,
  `TriageUser`-tagged one. Without it the merge is skipped (recorded as a non-fatal failure)
  and the category-root file holds the system-scope slice only.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover Jump List files under this directory
-f, --file <FILE>             Explicit Jump List file (repeatable)
```

Output — at least one required:

```
--csv <DIR>                   Write CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
--overwrite                   Replace existing output files
```

JLETriage options:

```
--all                         Examine every file as a Jump List candidate (content
                               validation still applies; non-Jump-List files are skipped
                               with a warning)
--ld                          Extended embedded-LNK detail in console output
                               (does not affect CSV/JSON)
--fd                          Full embedded-LNK detail in console output
                               (does not affect CSV/JSON; implies --ld)
--withDir                     Include compound-file streams not referenced by the DestList
--appIds <FILE>                Load additional appid|description mappings; extends the
                               bundled AppId table
--cp <CODE_PAGE>               Code page for legacy (non-Unicode) string fields
                               (default: 1252)
--user <NAME>                 Username to record (e.g. the owner of the jump lists); adds
                               a leading User column to both CSVs, only when given
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/FileSystem/`:

| File | Contents |
|---|---|
| `<stamp>_JLETriage_results_AutomaticDestinations.csv` | every user (and any system-scope Jump Lists) merged, plus a trailing `TriageUser` column |
| `<stamp>_JLETriage_results_CustomDestinations.csv` | same, merged |
| `PerUser/AutomaticDestinations/<stamp>_JLETriage_results_AutomaticDestinations_<user>.csv` | one user, columns exactly as documented below |
| `PerUser/CustomDestinations/<stamp>_JLETriage_results_CustomDestinations_<user>.csv` | one user |

JLETriage is `UserElseSystem`-scoped: a Jump List can be system-scoped (written straight to
the category-root filename, no `TriageUser`) or per-user (`PerUser/`). See "The `TriageUser`
rule, stated precisely" in `docs/tools/TriageSuite.md`, and the `--overwrite` note under
Gotchas.

Standalone:

```
<out>/
  JLETriage/
    users/
      <username>/
        JLETriage_AutomaticDestinations_Output.csv   # one row per DestList entry
        JLETriage_AutomaticDestinations_Output.json
        JLETriage_CustomDestinations_Output.csv      # one row per embedded LNK
        JLETriage_CustomDestinations_Output.json
    system/
      JLETriage_AutomaticDestinations_Output.csv
      JLETriage_AutomaticDestinations_Output.json
      JLETriage_CustomDestinations_Output.csv
      JLETriage_CustomDestinations_Output.json
```

Jump Lists whose path contains a recognisable user-profile segment go to
`JLETriage/users/<username>/`; everything else to `JLETriage/system/`.

### Output fields

#### AutomaticDestinations (44 columns)

One row per DestList entry — MRU metadata plus its embedded-LNK columns, left empty when the
entry has no embedded LNK.

| # | Field | Notes |
|---|-------|-------|
| 1 | `SourceFile` | |
| 2 | `SourceCreated` | Filesystem timestamp of the source `.automaticDestinations-ms` file |
| 3 | `SourceModified` | |
| 4 | `SourceAccessed` | |
| 5 | `AppId` | |
| 6 | `AppIdDescription` | Resolved via the bundled / `--appIds`-extended AppId table |
| 7 | `HasSps` | `.NET`-style bool, rendered `"True"`/`"False"` |
| 8 | `DestListVersion` | |
| 9 | `LastUsedEntryNumber` | |
| 10 | `MRU` | |
| 11 | `EntryNumber` | |
| 12 | `CreationTime` | DestList entry creation time |
| 13 | `LastModified` | DestList entry last-modified time |
| 14 | `Hostname` | |
| 15 | `MacAddress` | All-zero MAC (`00:00:00:00:00:00`) renders as empty |
| 16 | `Path` | |
| 17 | `InteractionCount` | |
| 18 | `PinStatus` | `.NET`-style bool, rendered `"True"`/`"False"` |
| 19 | `FileBirthDroid` | All-zero GUID renders as empty |
| 20 | `FileDroid` | All-zero GUID renders as empty |
| 21 | `VolumeBirthDroid` | All-zero GUID renders as empty |
| 22 | `VolumeDroid` | All-zero GUID renders as empty |
| 23 | `TargetCreated` | From embedded LNK |
| 24 | `TargetModified` | From embedded LNK |
| 25 | `TargetAccessed` | From embedded LNK |
| 26 | `FileSize` | From embedded LNK |
| 27 | `RelativePath` | From embedded LNK |
| 28 | `WorkingDirectory` | From embedded LNK |
| 29 | `FileAttributes` | From embedded LNK |
| 30 | `HeaderFlags` | From embedded LNK; `0` when the link sets no data flags, as in JLECmd |
| 31 | `DriveType` | From embedded LNK |
| 32 | `VolumeSerialNumber` | From embedded LNK |
| 33 | `VolumeLabel` | From embedded LNK |
| 34 | `LocalPath` | From embedded LNK |
| 35 | `CommonPath` | From embedded LNK |
| 36 | `TargetIDAbsolutePath` | From embedded LNK shell items |
| 37 | `TargetMFTEntryNumber` | From embedded LNK shell items |
| 38 | `TargetMFTSequenceNumber` | From embedded LNK shell items |
| 39 | `MachineID` | From embedded LNK tracker block |
| 40 | `MachineMACAddress` | From embedded LNK tracker block |
| 41 | `TrackerCreatedOn` | From embedded LNK tracker block |
| 42 | `ExtraBlocksPresent` | From embedded LNK |
| 43 | `Arguments` | From embedded LNK; parsed fully regardless of length |
| 44 | `Notes` | |

#### CustomDestinations (28 columns)

One row per embedded LNK, tagged with its category.

| # | Field | Notes |
|---|-------|-------|
| 1 | `SourceFile` | |
| 2 | `SourceCreated` | Filesystem timestamp of the source `.customDestinations-ms` file |
| 3 | `SourceModified` | |
| 4 | `SourceAccessed` | |
| 5 | `AppId` | |
| 6 | `AppIdDescription` | Resolved via the bundled / `--appIds`-extended AppId table |
| 7 | `EntryName` | Category/entry name |
| 8 | `TargetCreated` | From embedded LNK |
| 9 | `TargetModified` | From embedded LNK |
| 10 | `TargetAccessed` | From embedded LNK |
| 11 | `FileSize` | From embedded LNK |
| 12 | `RelativePath` | From embedded LNK |
| 13 | `WorkingDirectory` | From embedded LNK |
| 14 | `FileAttributes` | From embedded LNK |
| 15 | `HeaderFlags` | From embedded LNK; `0` when the link sets no data flags, as in JLECmd |
| 16 | `DriveType` | From embedded LNK |
| 17 | `VolumeSerialNumber` | From embedded LNK |
| 18 | `VolumeLabel` | From embedded LNK |
| 19 | `LocalPath` | From embedded LNK |
| 20 | `CommonPath` | From embedded LNK |
| 21 | `TargetIDAbsolutePath` | From embedded LNK shell items |
| 22 | `TargetMFTEntryNumber` | From embedded LNK shell items |
| 23 | `TargetMFTSequenceNumber` | From embedded LNK shell items |
| 24 | `MachineID` | From embedded LNK tracker block |
| 25 | `MachineMACAddress` | From embedded LNK tracker block |
| 26 | `TrackerCreatedOn` | From embedded LNK tracker block |
| 27 | `ExtraBlocksPresent` | From embedded LNK |
| 28 | `Arguments` | From embedded LNK; parsed fully regardless of length |

### Compatibility with JLECmd

Column-compatible with Eric Zimmerman's JLECmd: `AutoCsvOut` (44 columns) and `CustomCsvOut`
(28 columns), same names and order, with the intentional ISO 8601 UTC timestamp difference.
JLETriage emits flattened NDJSON (one record per line) — the suite convention — rather than
JLECmd's nested per-file JSON dump. One documented behaviour difference: JLECmd truncates
embedded-LNK arguments longer than 260 characters and omits those LNKs' extra blocks;
JLETriage parses them fully.

`ExtraBlocksPresent` names a block `DamagedDataBlock` wherever JLECmd 2026.10.1 does. Its Lnk
2026.10.3 walks the chain and sets block minimums exactly as LECmd's Lnk does (see
`LETriage.md`, Compatibility):

- the terminal block, and a short or overrunning last block;
- unknown signatures;
- the `RequireSize` minimums;
- the Darwin descriptor's Base85 check.

JLECmd bundles the older ExtensionBlocks 2026.10.0, which judges a PropertyStore block
differently from LECmd's:

- **Any bad sheet damages the block.** A sheet fails on a version other than `1SPS`, a value
  size that does not fit the sheet, or a missing zero terminator. LECmd keeps the good sheets.
- **Unknown value type ids are recorded, not rejected.**
- **Sheet sizes.** One that is negative, or not below the payload length, quietly ends the
  store. One that only overruns what is left, and 1-3 bytes left after the last sheet, damage
  the block.

Only framing is checked, not value content (as in LETriage). This was measured with JLECmd
2026.10.1 on a synthetic custom destinations file.

A custom-destinations link with no target IDs leaves `TargetIDAbsolutePath` empty, as
JLECmd's custom writer does. The `LinkInfo` fallback applies to Automatic rows only.
