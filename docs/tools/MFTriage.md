# MFTriage

**Use MFTriage to get a complete file listing of an NTFS volume with all eight MACB
timestamps, plus the change journal — which records what happened to files even after they
were deleted.**

Six artifacts, one tool:

- **`$MFT`** — the Master File Table: one record per file and directory ever created on the
  volume, with `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps, size, parent, and
  attributes. Includes deleted files whose records have not yet been reused.
- **`$J`** (`$UsnJrnl:$J`) — the change journal: an append-only log of every create, write,
  rename, and delete, with reasons and timestamps. **This is where you see file activity that
  left no other trace.**
- **`$Boot`** — the volume's geometry and, importantly, its **serial number**, which ties this
  volume to shortcuts, Jump Lists, and USB registry entries.
- **`$Secure:$SDS`** — the volume's security descriptors: one per security id, the owner,
  group and access control lists that every file's `SecurityId` points at.
- **`$I30`** — a directory's index allocation: one entry per name in the directory, **plus
  the remains of entries for files since deleted or renamed**, recovered from the slack space
  of each index page.
- **`$LogFile`** — NTFS's transaction log: the last few minutes to hours of metadata
  changes, record by record. **This is where you see a timestamp being changed, with the
  value it had before**, and FILE records, attributes and directory entries as they were
  written.

Both `$MFT` and `$J` parse in a streaming, bounded-memory design, so multi-gigabyte artifacts
from large volumes are routine. A `$J` with an `$MFT` holds one compact entry per record while
it rewinds parent paths (a parent key and a path id, plus the name of each record whose entry
is some record's parent), then streams the rows in a final pass.

## What it's for

- **Timestomping detection.** The `SI<FN` column flags records where the
  `$STANDARD_INFORMATION` created time is earlier than the `$FILE_NAME` one — a classic sign
  that `$STANDARD_INFORMATION` was backdated. `uSecZeros` catches the cruder tools that write
  whole seconds (a zero millisecond part).
- **Seeing deleted activity.** `$J` records survive the file. A tool that was dropped, run,
  and deleted inside five minutes usually appears nowhere else — but the journal has the
  create, the writes, and the delete, with timestamps.
- **Anti-forensics.** Mass deletions, renames of system binaries, and wiping sprees are
  obvious in the journal once you sort by `UpdateTimestamp`.
- **Full-volume file listing.** `--fl` gives you a flat `FullPath` listing with sizes and
  times — the fastest way to answer "was this file ever on the disk?".
- **Alternate data streams.** ADS rows come out explicitly marked (`IsAds`, with `FileName`
  as `name:stream`), including the Zone.Identifier streams that tell you a file came from the
  internet.
- **Establishing what an attacker staged and when.** Creation times and sizes across a
  directory reconstruct an archive extraction or a toolkit drop.
- **Identifying the volume.** `$Boot`'s serial in all the formats Windows tooling uses, so you
  can match it to a `VolumeSerialNumber` from LETriage, JLETriage, or SBETriage.

**Applies to:** every NT-based Windows still in use (2000 through 11 / Server). `$MFT` and
`$Boot` always exist on an NTFS volume; `$J` exists whenever USN journaling is enabled — the
default since Vista / Server 2008. Nothing in MFTriage's parsing is gated to a Windows
release.

## Quick start

A single `$MFT`:

```bash
MFTriage -f /mnt/triage/C/\$MFT --csv ./out
```

A whole capture — every `$MFT`/`$J`/`$Boot`/`$SDS`/`$LogFile` across every drive present — plus the
flat file listing:

```bash
MFTriage -d /mnt/triage --csv ./out --fl
```

The timestomping-analysis run: DOS short names and every `$FILE_NAME` timestamp, CSV and
NDJSON:

```bash
MFTriage -f /mnt/triage/C/\$MFT --csv ./out --json ./out --sn --at
```

A `$J` whose `$MFT` is not its sibling (needed for parent-path resolution):

```bash
MFTriage -f "/mnt/triage/C/\$Extend/\$UsnJrnl%3A\$J" --mft /mnt/triage/C/\$MFT --csv ./out
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

| Artifact | Where it is in a capture |
|---|---|
| `$MFT` | `C:\$MFT` (volume root) |
| `$J` | `C:\$Extend\$UsnJrnl:$J` — collectors often escape the colon, e.g. `$UsnJrnl%3A$J` |
| `$Boot` | `C:\$Boot` |
| `$SDS` | `C:\$Secure:$SDS` — collectors escape the colon, e.g. `$Secure%3A$SDS` |
| `$LogFile` | `C:\$LogFile` (volume root) |
| `$I30` | A directory's `$INDEX_ALLOCATION:$I30` stream, extracted with a forensic tool. **Velociraptor collections do not include it**: pass it with `-f`. |

A file passed with `-f` whose name is none of these is typed by its first 50 bytes, as
MFTECmd's `GetFileType` does: `FILE` is an `$MFT`, `NTFS` at offset 3 a `$Boot`, the usual
first `$SDS` hash (or a first entry whose offset field is 0) an `$SDS`, `INDX` an `$I30`,
`RSTR` or `CHKD` a `$LogFile`, and zeros or a 2.0 version a `$J`. An info line (shown with
`--debug`) names the type it was given: `<file>: name is not an NTFS metadata file's; typed
as $SDS from its content`.

**Collect the `$MFT` alongside the `$J`.** `$J` records identify parents by entry number
only; without an `$MFT` to build a path index from, `ParentPath` comes out empty and you get
filenames with no directories. MFTriage auto-discovers the sibling `$MFT` next to a `$J`, or
takes `--mft` explicitly. This is the single most common avoidable loss of value in a `$J`
parse. The same holds for `$LogFile`: its `TargetPath` and `ParentPath` come from the `$MFT`
next to it.

## Reading the output

### `$MFT` — 35 columns

Rows and values are MFTECmd 2026.10.4's (`GetCsvData`), proven against its output on three
capture hosts by the compatibility suite. Booleans are `True`/`False` in
CSV, as MFTECmd writes them (`true`/`false` in JSON).

The columns that do the work:

| Column | What you do with it |
|---|---|
| `ParentPath` + `FileName` | Where the file is. Join them, or use `--fl` to get `FullPath` directly. `.` is the volume root. Paths are built as MFTECmd 2026.10.4 (`Mft.GetFullParentPath`) builds them: each directory's name is its first non-DOS `$FILE_NAME`, including one that sits in an extension record (a record whose attributes overflowed from the base record is merged into it first, and an extension record whose base record is gone still names its base entry). A deleted directory is found under the sequence number before it was freed (sequence - 1), which is what its children still reference. Whichever ancestor is not in this `$MFT`, or was reused under a new sequence number, or loops back onto a directory already in the chain, becomes `.\PathUnknown\Directory with ID 0x<entry>-<seq>` (eight hex digits each) for that one directory, as MFTECmd writes it — any known directory names between it and the file are kept, not discarded. |
| `Created0x10` / `LastModified0x10` / `LastRecordChange0x10` / `LastAccess0x10` | The `$STANDARD_INFORMATION` MACB set — the timestamps Explorer shows, and the ones timestomping tools change. |
| `Created0x30` / `LastModified0x30` / `LastRecordChange0x30` / `LastAccess0x30` | The `$FILE_NAME` MACB set — harder to modify, so the ones to trust. **Empty unless they differ from the `0x10` counterpart, unless you pass `--at`.** A record with no `$STANDARD_INFORMATION` shows its `$FILE_NAME` times instead, as MFTECmd does: `Created0x30` plus `LastModified0x10`, `LastRecordChange0x10` and `LastAccess0x10`, with `Created0x10` and the other `0x30` columns empty. |
| `SI<FN` | True = `$STANDARD_INFORMATION` created is earlier than `$FILE_NAME` created (so `Created0x30` is shown). Backdating `$SI` with a timestomping tool leaves exactly this. **Filter on this first when you suspect timestomping.** False when the record has no `$SI`. |
| `uSecZeros` | True when the millisecond part of `$SI` `Created0x10` or of `$SI` `LastModified0x10` is 0 — the signature of a blunt timestomping tool that writes whole seconds. False when the record has no `$SI`. |
| `InUse` | `False` = a deleted file whose record has not been reused. A free list of recently deleted files. |
| `IsDirectory`, `HasAds`, `IsAds` | `IsDirectory` is the FILE record's directory flag. `HasAds` marks a row whose record has alternate data streams; each stream gets its own `IsAds` row (`FileName` as `name:stream`) right after the name's row. |
| `ZoneIdContents` | On a `Zone.Identifier` stream's row: the stream's text (code page 1252) — `ZoneId=3` and the `HostUrl`/`ReferrerUrl` a download came from — or `(Zone.Identifier data is non-resident)` when it is too large to sit in the record. |
| `FileSize` | 0 for a directory. Otherwise the unnamed `$DATA` stream's size, else the first named stream's (so `$Secure` shows its `$SDS` size), or the `$FILE_NAME` size when there is no `$DATA`. A stream's row has the stream's size. Zero-byte files in odd places, and large archives, both tell stories. |
| `Extension` | Fast filtering: `.exe`, `.dll`, `.ps1`, `.7z` in user-writable directories. .NET `Path.GetExtension` of the name (from the last `.`, so `.inUse` is its own extension); empty for a directory; on a stream's row, the extension of the stream name (`.Identifier`). |
| `ObjectIdFileDroid` | The `$OBJECT_ID` GUID — the file's distributed link tracking ID, which LNK files and Jump Lists record as `FileDroid`. |
| `LoggedUtilStream` | The name of the record's first `$LOGGED_UTILITY_STREAM`, such as `$TXF_DATA` (transactional NTFS) or `$EFS` (an encrypted file). |
| `ParseErrors` | Problems in this FILE record — a damaged fixup array, an attribute that runs off the record, an unknown attribute type — joined with `; `, in MFTECmd's words. The attributes that could be read are still used. Empty on a healthy record. |
| `EntryNumber` / `SequenceNumber` | The record's identity — the pivot target from LETriage and JLETriage `TargetMFTEntryNumber`. |
| `Copied` | True when `$SI` LastModified is earlier than `$SI` Created (MFTECmd's definition): the file was copied onto this volume and kept its source's modified time. |
| `SiFlags` | The `$SI` attribute flags as MFTECmd prints them: `Hidden\|System`, `None` for 0, and the bare signed number (e.g. `-2147483642`) when a bit has no name. |
| `NameType` | `Posix`, `Windows`, `Dos` or `DosWindows` (one name serving as both). |
| `ReferenceCount` | The number of distinct (name, parent directory) pairs among the record's non-DOS `$FILE_NAME`s — its hard links, as MFTECmd counts them, not the header's link count. |
| `ReparseTarget` | A symbolic link's or junction's target, without the `\??\` prefix. |
| `SecurityId` | `$SI` SecurityId at offset 0x34 (index into `$Secure:$SDS`). |
| `UpdateSequenceNumber` | `$SI` USN at offset 0x40 (0 on NTFS 1.2 volumes, which have no USN field). |
| `LogfileSequenceNumber` | Correlate against `$LogFile` activity. |
| `SourceFile` | Which drive's `$MFT` the row came from — see Multi-drive captures. |

Note the row model: **one row per `$FILE_NAME` attribute** (so a file with a Win32 name and,
with `--sn`, a DOS 8.3 name gives two rows), **each followed by one row per alternate data
stream** (a named `$DATA`; a stream stored in several pieces is one row). Rows come in
MFTECmd's order: in-use records, then free records, each in file order; within a record, the
names in `NameType` order (`Posix`, `Windows`, `Dos`, `DosWindows`).

### `$J` — 13 columns

Sort by `UpdateTimestamp` and read `UpdateReasons`. This is the highest-resolution activity
timeline on the volume.

| Column | What you do with it |
|---|---|
| `UpdateTimestamp` | Your sort key. Journal resolution is per-operation, so you see sequence, not just day. A record whose timestamp is negative or past 9999 is kept with `0001-01-01T00:00:00.0000000Z` (.NET's `DateTimeOffset.MinValue`, as MFTECmd prints it). |
| `UpdateReasons` | `\|`-joined flags: `FileCreate`, `DataExtend`, `DataTruncation`, `RenameOldName`, `RenameNewName`, `FileDelete`, `Close`. The **lifecycle** of a file reads directly off this column. A bit with no name follows the known ones as hex, e.g. `FileCreate\|Close\|0x1000000`, and 0 prints as `0`. |
| `Name` + `ParentPath` | The file and where it lived. `ParentPath` needs an `$MFT` — see above. It is the path at the time of the record, rewound through the journal from the `$MFT` state (MFTECmd 2026.10 `-m`), so a file in a directory since renamed, moved or deleted shows the directory as it was then. |
| `Extension` | .NET `Path.GetExtension` of `Name`, the same rule as the `$MFT` dataset (`.inUse` is its own extension), so one `Extension` filter works across both datasets. |
| `EntryNumber` / `SequenceNumber` | Tie the journal record to the `$MFT` record. |
| `FileAttributes` | `\|`-joined flag names, with the same .NET rule for unnamed bits and 0. |
| `UpdateSequenceNumber`, `OffsetToData`, `SourceFile` | Ordering, position, and provenance. |

The patterns to look for: a `FileCreate` → `DataExtend` → `Close` → `FileDelete` sequence
inside minutes (dropped and cleaned up); `RenameOldName`/`RenameNewName` pairs where a system
binary name appears (masquerading); and bursts of `FileDelete` (a cleanup).

### `$SDS` — 13 columns

One row per security id in the `$Secure:$SDS` data blocks, in file order, as MFTECmd
2026.10.4 (`Sds.cs`, `ProcessSds`) writes them. Join `Id` to the `$MFT` `SecurityId` to see
who owns a file and who may touch it.

| Column | What you do with it |
|---|---|
| `Id` | The security id — the `$MFT` `SecurityId` of every file using this descriptor. |
| `OwnerSid` / `GroupSid` | The owner and primary group, e.g. `S-1-5-18` (SYSTEM), `S-1-5-32-544` (Administrators), or a user's `S-1-5-21-…` SID. A descriptor owned by an unexpected user stands out. |
| `Control` | The descriptor's control flags joined with `\|`, e.g. `SeDaclPresent\|SeSelfRelative`. |
| `DaclAceCount` / `UniqueDaclAceTypes` | How many entries the DACL has and which kinds (`AccessAllowed`, `AccessDenied`, …, distinct, in the order first seen). An `AccessDenied` entry is unusual on a workstation. |
| `SaclAceCount` / `UniqueSaclAceTypes` | The same for the SACL — auditing and mandatory-label (`SystemMandatoryLabel`) entries. |
| `Hash`, `Offset`, `FileOffset` | The entry's hash (its four bytes in file order, as hex), its own offset field, and where it was read in the file. |
| `FromMirror` | `True` on a copy from the mirror block that differs from the primary copy; see below. |

Each 256 KB data block is followed by a mirror of itself. The mirror copy is compared, not
read twice: when it differs from the primary, it is kept as a second row with
`FromMirror=True` and its own header fields. An entry header that is damaged mid-block is
reported (`Bad entry at 0x…`, a warning with `--debug` detail) and the walk resumes at the
next 16-byte-aligned header that is consistent with its position, so the entries after it
are kept. SIDs are read by their subauthority count, not by the bytes left, and ACE sizes as
16-bit values, so a large conditional ACE does not throw off the ones after it.

### `$I30` — 16 columns

One row per index entry of the directory, as MFTECmd 2026.10.4 (`I30.cs`, `ProcessI30`)
writes them: each 4 KB `INDX` page's active entries, then the entries recovered from that
page's slack.

| Column | What you do with it |
|---|---|
| `FromSlack` | `True` for an entry recovered from slack — **a name that was in this directory and no longer is**: a deleted file, or the old name of a renamed one. Filter on this first. |
| `FileName`, `NameType` | The name and its namespace (`Windows`, `Dos`, `DosWindows`, `Posix`). |
| `SelfMftEntry` / `SelfMftSequence` | The `$MFT` record the entry points at (48-bit entry numbers). Empty on slack rows, whose entry header is gone. |
| `ParentMftEntry` / `ParentMftSequence` | The directory itself. |
| `CreatedOn`, `ContentModifiedOn`, `RecordModifiedOn`, `LastAccessedOn` | The `$FILE_NAME` timestamps as the index recorded them — for a slack row, as they were when the entry was last written. |
| `PhysicalSize` / `LogicalSize`, `Flags` | Allocated and real size, and the attribute flags (`Archive`, `IsDirectory`, …). |
| `Offset` | Where the entry sits in the file. |

Each page's fixups are put back before it is read, even where a sector does not hold the
expected value (MFTECmd only warns there). Slack is searched for runs of three or more
printable UTF-16 characters; the byte before a run is taken as the name length and the entry
is decoded from 0x42 bytes before it. A recovered entry with an empty name or negative flags
is dropped, and the same slack bytes found twice in the file are one row.

### `$LogFile` — 39 columns

One row per log record, in LSN order, as MFTECmd 2026.10.4 (`LogFileRows.cs`) writes them.
Each NTFS record is a redo operation (what changed) and an undo operation (what was there
before). The row names both, says what they change, and decodes the data where it is a FILE
record, an attribute, an index entry or timestamps.

| Column | What you do with it |
|---|---|
| `Details` | What the decoded data is — start here (the kinds are below). |
| `RedoOperation` / `UndoOperation` | The NTFS operation names (`InitializeFileRecordSegment`, `UpdateResidentValue`, `AddIndexEntryAllocation`, …), the number when it has none. |
| `TargetEntryNumber`, `TargetSequenceNumber`, `TargetPath` | **The file the operation changes.** For an operation on a FILE record, the `$MFT` entry (worked out from where the record is: `TargetVcn`, `ClusterBlockOffset` and the cluster size); otherwise the file of the open attribute it writes to (an index buffer, non-resident data, a bitmap), from the log's checkpoints, with its sequence number. |
| `TargetAttributeType` / `TargetAttributeName` | For an operation on an open attribute: which one (`IndexAllocation` `$I30`, `Data` `$J`, …). |
| `EntryNumber`, `SequenceNumber`, `FileName`, `ParentEntryNumber`, `ParentSequenceNumber`, `ParentPath` | **The file the decoded data is about** — not always the target: an index entry added to a directory (the target) names the file it points to (here). |
| `CreatedOn`, `ContentModifiedOn`, `RecordModifiedOn`, `LastAccessedOn`, `FileSize`, `FileAttributes`, `AttributeType` | The decoded times, size, attribute flags and the attribute type the data is. |
| `TargetInferred` | `True` when the open attribute comes from a checkpoint across missing log data (left from an older pass): the table slot may have been reused since, so the target may be wrong. |
| `Truncated` | `True` when the record continues into a page that is missing or damaged: its data is cut short. |
| `TransactionId`, `TransactionFirstLsn`, `PreviousLsn`, `UndoNextLsn` | Group the records of one transaction: ids are reused, so group by `TransactionFirstLsn`. |
| `RecordType` | `ClientRecord`, or `ClientRestart` for a checkpoint. |
| `TargetAttribute`, `TargetVcn`, `Lcns`, `RecordOffset`, `AttributeOffset`, `ClusterBlockOffset`, `RedoLength`, `UndoLength`, `FileOffset` | The raw header: where the change is, and where the record sits in the file. |

The `Details` kinds:

- `$STANDARD_INFORMATION timestamps changed: Modified, Accessed; previous: Modified
  2024-06-28 23:29:40.4677662, …` — an update of the times in a record's first attribute,
  **the trace a time stomp leaves**: the changed times are in the time columns, and the old
  values after `previous:`.
- `Directory entry updated; previous: …` — a directory's copy of a file's times and size
  (`UpdateFileNameRoot`/`Allocation`); only the parts that changed are listed, `Size n` for
  the size, `(none)` for no time.
- `FILE record written (InUse|IsDirectory)` — a whole FILE record as it was (re)initialized:
  the name, parent, `$STANDARD_INFORMATION` times and flags, and size of the file.
- `FILE record freed` — the record was deallocated: the file was deleted.
- `Attribute created` / `Attribute deleted`, with `(named '…')` for a named attribute such as
  an alternate data stream — with the `$FILE_NAME`, times or size the attribute held.
- `Index entry added` / `Index entry deleted` — a name added to or removed from a directory,
  with its `$FILE_NAME`; `(not a file name index)` for the `$O`, `$Q`, `$R`, `$SDH` and
  `$SII` indexes.
- `Checkpoint (NTFS restart area 1.0): open attribute table at LSN …, attribute names at LSN
  …`, `Checkpoint (NTFS restart area), without tables`, `Checkpoint: open attribute table (n
  attributes)`, `Checkpoint: attribute names (n)` and `Attribute opened` — the bookkeeping the
  targets of later records are resolved from.
- empty — an operation whose data is not decoded (bitmaps, non-resident data, sizes).

Paths need the `$MFT` of the same volume, found next to the `$LogFile` (or `--mft`). Without
it `TargetPath` and `ParentPath` are empty and, on the capture hosts' logs (all LFS 2.0),
every other column is the same. A Windows 7 log's open attribute records carry no attribute
name, so there `TargetAttributeName` comes only from the `$MFT` too and is empty without it.
The whole log is read into memory, as MFTECmd does; a `$LogFile` over 2 GB is an error,
checked before it is read. Plan for roughly **12 times the log's size** in memory while it is
parsed: the decoded records, with their redo and undo data, sit beside the raw log. The 64 MB
STDC1 log peaked at about 810 MB resident, so a log near the 2 GB cap needs on the order of
25 GB. Under the orchestrator's `--jobs` this is the largest single allocation of a default
run; lower `--jobs` on a machine that will meet large logs.

### File listing — `--fl`, 7 columns

`FullPath, Extension, IsDirectory, FileSize, Created0x10, LastModified0x10, SourceFile`. One
row per `$MFT` row, alternate data streams included (`FullPath` ends in `name:stream`), as
MFTECmd's `--fl` writes it. `SourceFile` is MFTriage's addition: MFTECmd's listing has the
first six columns only. This is the dataset to grep when you just need "does this path exist
and when was it created".

### `$Boot` — 17 columns

One row per `$Boot`. The field you will use is the volume serial, in four renderings, as
MFTECmd writes them: `VolumeSerialNumberRaw` (the 64-bit value as hex, `0xEAD48E52D48E20C5`),
`VolumeSerialNumber` (its eight bytes in disk order, spaced: `C5 20 8E D4 52 8E D4 EA`),
`VolumeSerialNumber32` (the first four of those bytes: `C5 20 8E D4`) and
`VolumeSerialNumber32Reverse` (the same four reversed: `D4 8E 20 C5`). The reversed form, with
the spaces removed, is the serial Windows prints (`dir` shows `D48E-20C5`), and the form
to compare with `VolumeSerialNumber` in LETriage, JLETriage and SBETriage output — strip the
spaces (and any dash) on both sides before you join. `SectorSignature` is the sector's last two bytes, `55 AA` on a
healthy volume. The remaining columns are geometry: `BytesPerSector`, `SectorsPerCluster`,
`ClusterSize`, `TotalSectors`, `MftClusterBlockNumber`, and so on.

### Pivots that pay off

- **`EntryNumber` ← LETriage / JLETriage.** Their `TargetMFTEntryNumber` resolves here.
- **`UpdateSequenceNumber` ← AmcacheTriage `Usn`.** Ties an inventory record to the
  filesystem change record.
- **`$J` timestamps → EvtxTriage.** Bracket the journal burst in the event logs to find the
  session and the process.
- **`$MFT` `FileName` → AppCompatTriage / PETriage / AmcacheTriage.** Filesystem presence plus
  execution evidence plus a hash.
- **`$MFT` CSV → LolTriage.** Automatic filename matching against LOLDrivers and LOLRMM.
- **`VolumeSerialNumber` → SBETriage.** Identify the physical device.

## Gotchas you will hit

- **No `$MFT` means no `$J` paths.** Repeated because it matters: without an `$MFT`,
  `ParentPath` is empty on every `$J` row. With one, a parent the `$MFT` cannot resolve gets
  the `.\PathUnknown\Directory with ID 0x…` form, never an empty path.
- **`0x30` timestamps are empty by default.** They are only written when they differ from
  their `0x10` counterpart. Pass `--at` if you want all four populated unconditionally — and
  do pass it when timestomping is the question.
- **`$J` is a ring buffer.** It wraps. Old records are gone, and the window it covers may be
  hours on a busy server or months on a quiet workstation. Absence proves nothing.
- **`$MFT` entry numbers are only unique within a volume.** In a multi-drive capture, rows
  from `C:` and `D:` can share entry numbers. `SourceFile` is what keeps them apart — always
  include it in a multi-drive filter.
- **The FILE record size comes from the first record.** 1024 bytes normally, 4096 on 4Kn
  disks: whatever the first record declares at offset 0x1C, as MFTECmd reads it. A size that
  is not a power of two between 0x100 and 0x10000 (a zeroed or damaged first record) stops the
  `$MFT` with `Invalid FILE record size 0x… in the first record`, and a file that does not
  start with `FILE` with `Invalid header! Expected 'FILE' Signature.`
- **`InUse = False` does not mean recoverable.** The record survives; the data may not.
- **Short/malformed USN records are skipped, not fatal.** The scan follows MFTECmd's: V2 and
  V3 records are parsed and V4 (range-tracking) records are skipped by their length; zeros
  between records are skipped 8 bytes at a time; a length that is not a record (not a multiple
  of 8, outside 0x38–0x260, or an unknown major version) skips to the next 4 KB page; a record
  shorter than its fixed part is skipped. A journal whose start is sparse is searched for its
  first record, and one that is zeros to its end yields no rows. An empty `$J` yields no rows
  either, where MFTECmd reports a load failure. The parse continues.
- **Booleans are `True`/`False` in CSV.** MFTECmd's spelling, not `true`/`false`; filter
  accordingly (DuckDB reads either as a boolean).
- **`--sn` and `--at` affect `$MFT` only; `--mft` affects `$J` and `$LogFile` only** and is
  ignored for the other inputs.
- **`$LogFile` covers minutes to hours.** It is a circular log of a few tens of MB; on a
  busy volume it holds the last minutes of metadata changes. What is not there was not
  necessarily never done.
- **A `$LogFile` that cannot be a log is a failure, not empty output.** Content validation
  counts it `Corrupt` and its warning names the cause, in the words the parse would use:
  `$LogFile has not been initialized (all 0xFF)`, `$LogFile is only 0x… bytes` (under 4 KB),
  `$LogFile is 0x… bytes; at most 2 GB is supported`, or `No valid restart page ('RSTR' or
  'CHKD') found` (zeroed, or anything else that does not start with a restart page). One that
  starts with a restart page but has no valid one fails the parse with that last message.
- **Only the `NTFS` OEM ID at offset 3 is required for `$Boot`, for discovery.** A bad
  `0xAA55` signature is not an error: it is reported in `SectorSignature` (anything but
  `55 AA`), as MFTECmd only warns about it. A file shorter than 512 bytes is the one `$Boot`
  that fails.

## Reference

### Flags

```
Input (exactly one required):
  -d, --directory <DIR>         Recursively discover $MFT/$Boot/$J/$SDS/$I30/$LogFile files under this directory
  -f, --file <FILES>            Explicit artifact file (repeatable)

Output (at least one required):
  --csv <DIR>                   Write MFTECmd-compatible CSV output beneath this directory
  --json <DIR>                  Write MFTECmd-compatible NDJSON output beneath this directory
  --csvf <NAME>                 Override the default CSV basename
  --jsonf <NAME>                Override the default JSON basename
  --pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
  --overwrite                   Replace existing output files
  --nested-output               Preserve the legacy nested output layout under <root>/MFTriage/<identity>/

Diagnostics:
  --debug                       Emit debug-level diagnostics to stderr
  --trace                       Emit trace-level diagnostics to stderr (implies --debug)
  -q, --quiet                   Suppress per-file informational messages
```

MFTriage-specific:

```
  --sn                          Include DOS (8.3) short names in $MFT output
  --at                          Include all $FILE_NAME (0x30) timestamps, not only when
                                they differ from the corresponding $STANDARD_INFORMATION
                                (0x10) timestamp
  --fl                          Also emit the $MFT file-listing dataset
  --sd <DATETIME>               Start, UTC ISO 8601 (RFC 3339): drop $J records before it
  --ed <DATETIME>               End, UTC ISO 8601 (RFC 3339): drop $J records after it
  --mft <PATH>                  $MFT used to resolve $J and $LogFile paths (default:
                                the sibling $MFT in the NTFS root)
  --dr                          Dump every resident $DATA attribute of the $MFT to
                                <json or csv root>/Resident (needs exactly one -f input)
  --dd <DIR>                    Directory to write the FILE record chosen with --do to
                                (MFTriage_FILE_Offset0x<OFFSET>.bin)
  --do <OFFSET>                 FILE record to dump with --dd: an entry number, decimal
                                or 0x-prefixed hex
  --de <ENTRY>                  Print the details of one FILE record to stderr: an entry
                                number, or ENTRY-SEQUENCE, decimal or 0x-prefixed hex
  --ds <ID>                     Print one $SDS security descriptor to stderr by its id:
                                decimal or 0x-prefixed hex
```

`--sn` and `--at` affect `$MFT` parsing only. `--fl` derives one file-listing row per `$MFT`
row (alternate data streams included) into a second dataset. `--mft` matters only when parsing
a `$J` or a `$LogFile`.

### File dumps — `--dr`, `--dd`/`--do`, `--de`, `--ds`

**`--dr`** writes the bytes of every resident `$DATA` attribute (the file content NTFS keeps
inside the FILE record itself: small files, `Zone.Identifier` streams and the like) to
`Resident/` under the `--json` root, or the `--csv` root when there is no `--json`, as
MFTECmd 2026.10.4 does. It needs exactly one `-f` input, an `$MFT`, and `--csv` or `--json`;
anything else (another artifact type included) is a usage error (a `-d` run can find several `$MFT`s, whose dumps would mix in
one `Resident` directory, so dump one volume at a time).

- **Which files.** The same base records as the `$MFT` rows, in-use records first: for each
  `$FILE_NAME` row (in `NameType` order; DOS names only with `--sn`), every resident `$DATA`,
  named or not. A record with two names gets each dump twice, once per name. A record with no
  `$FILE_NAME` gets none. Empty resident data still gives an empty file. Non-resident data is
  never dumped.
- **Names.** `{EntryNumber}-{SequenceNumber}-{AttributeNumber}_{FileName}.bin`, all decimal,
  as MFTECmd writes them (`10-10-4_$UpCase.bin`). The `$FILE_NAME` comes from the evidence, so
  `/`, `\`, NUL and `:*?"<>|` in it become `_`: `../../x` gives `5-1-1_.._.._x.bin`, inside
  `Resident/`. MFTECmd joins the raw name into the path, so for such a name its file differs
  (none occurs in the reference captures, whose dumps match MFTECmd's file for file).
- **Repeats overwrite.** A name that repeats within a record (the same name in two
  namespaces) is written again and the later write wins, as MFTECmd's does. Two different
  names that only become the same after the substitution above also land on one file, the
  later in `NameType` order, and that is logged as a warning. Names that differ only in case,
  or only in Unicode normalization, are different files to MFTriage but one file on a
  case-insensitive or normalizing file system (APFS and NTFS by default): written there, the
  later silently replaces the earlier, with no warning.
- **Links are never followed.** Every file is created new: whatever was at its name is
  unlinked first. A symbolic link planted in `Resident/` is replaced, its target untouched,
  with a warning; a hard link is unlinked, so the file it shares stays as it was. A
  `Resident` that is already a symbolic link when the run starts is refused, and the run stops
  with an output error before anything is written. That check is made once: a `Resident`
  swapped for a link by another process while the run writes is not detected (the files are
  opened by path), so do not dump into a directory someone else can write to. A file that
  cannot be written (a directory in the way, a name too long for the file system) is skipped
  and counted in one warning; the export goes on.

**`--dd <DIR> --do <OFFSET>`** writes one raw FILE record: the 1,024 bytes at `OFFSET` times
the allocated size of the first in-use record (1,024 normally), or what is left of the file
when less, to `<DIR>/MFTriage_FILE_Offset0x<OFFSET in hex>.bin`. MFTECmd names the same bytes
`MFTECmd_FILE_Offset0x….bin`. `OFFSET` is the entry number: decimal (`5120`), or hex when it
starts with a lowercase `0x` (`0x1400`), as MFTECmd reads it — `0X1400` is not a number, and
any offset that cannot be read stops with `Could not parse <OFFSET> to valid value` before
anything runs. Each of `--dd` and `--do` needs the other, and the input is one `-f` `$MFT`.
`--dd` needs no `--csv`: alone it only dumps; with `--csv` or `--json` it runs after the
export. The line naming the written file goes to stderr. An offset past the end of the file
writes an empty file, as MFTECmd does; one whose position is negative or past 64 bits is an
error.

**`--de <ENTRY>`** prints everything MFTECmd 2026.10.4's `--de` prints about one FILE record,
in the same words, to stderr: the record header (entry and sequence numbers, offset, flags,
log sequence number, base record, reference count, the fixup values), then one
`**** <ATTRIBUTE> ****` section per attribute — standard information, file names, data
(resident content as hex, ASCII and UTF-16, or the run list), index root entries, index
allocation, bitmap, logged utility stream, object id (with the MAC address and creation time a
version-1 GUID carries), reparse point, volume name and volume information, security
descriptor (owner, group, each ACL and ACE with its SID type) and extended attributes. An
attribute list prints nothing, as in MFTECmd.

- **Extended attributes.** The `$EA` content prints as hex, ASCII and UTF-16, then each entry
  MFTECmd decodes, under `Sub items`: WSL's `$LXUID`/`$LXGID`/`$LXMOD` (hex), `LXATTRB` (mode,
  uid/gid, device and times) and `LXXATTR` (key/value pairs), `.LONGNAME`,
  `$KERNEL.PURGE.ESBCACHE` and `$KERNEL.PURGE.APPFIXCACHE` (times), `$CI.CATALOGHINT` (the
  hint) and `.CLASSINFO` (not decoded). An entry with any other name (such as
  `$KERNEL.CFDONOTCONVERT`) is not a sub-item and prints nothing more. `LXATTRB` times are
  printed exactly as MFTECmd prints them: the whole second, then `.` and .NET's text for the
  nanoseconds divided by 10^9 — with the leading `0.` cut from the access time only, and the
  modified time repeated on the `Inode Time` line.
- **An attribute MFTECmd cannot decode** (a security descriptor shorter than its header, an
  `LXATTRB` time past year 9999, a repeated `LXXATTR` key) has no section, as MFTECmd drops it
  from the record. In a damaged record, where such an attribute also runs past the record's
  used size, MFTECmd stops reading attributes there and drops the ones after it as well;
  MFTriage drops only that one section.
- **Values MFTECmd fails on while printing.** A SID cut short inside an otherwise valid
  security descriptor, and an ACL shorter than 6 bytes, make MFTECmd's `--de` stop with an
  unhandled exception partway through the dump. MFTriage prints the values it gives those
  elsewhere: an empty SID and an ACE count of 0.
- **Extension records.** A base record's attributes are followed by those of its extension
  records; an extension record asked for by its own key shows only its own.
- **Bytes as stored.** Resident bytes are printed as stored, so the CRLF line ends of a
  `Zone.Identifier` stream come out as CRLF.

- **Forms.** `9` or `0x9` is an entry number; `9-9` or `0x9-0x9` is an entry and sequence
  number (hex when the value starts with a lowercase `0x`; every `0x` is removed). Extra
  segments (`9-9-1`) are ignored. As in MFTECmd, an entry number that is not a number
  (`0X10`, `x`) is entry 0.
- **Which record.** In-use records first; a free record only when no in-use one has that
  entry, and then under its key, whose sequence number is one less than the record's
  (`7-2` for a free entry 7 with sequence 3).
- **Exit code 1** when the value names no record (`Could not find FILE record with specified
  Entry #. Use the --csv option and verify`) or more than one: then MFTECmd's warning is
  followed by one `0x<entry>-0x<sequence>` line per record, to pick from.
- **Inspect mode.** `--de` needs no `--csv`: alone it only prints. With `--csv` or `--json` it
  runs after the export (and after `--dd`), as MFTECmd's does. The input is one `-f` `$MFT`.
  Nothing goes to stdout; pipe with `2>&1`.
- **Proof.** The reference fixtures hold MFTECmd's `--de` text for entries 0, 3, 5, 9 and 11 of
  each capture host plus a reparse point, a `Zone.Identifier` (not on DESKTOP, which has
  none) and an extended attribute record; MFTriage's text equals it byte for byte.

**`--ds <ID>`** prints one security descriptor of an `$SDS` (`-f` the `$Secure:$SDS`
stream) as MFTECmd's `--ds` does, to stderr: the id, hash and offset, the control flags, the
owner and group, and each ACL with its ACEs (type, flags, access mask, trustee). A well-known
SID prints as its description (`S-1-5-18: An account that is used by the operating
system.`), any other as the SID. `ID` is decimal (`256`), or hex after `0x` or `0X`
(`0x100`). The first entry with that id is printed; an id no entry has prints
`Could not find entry with Id: <ID>` and still exits 0, as in MFTECmd, while one that is not
a number prints `Could not parse <ID> to valid value. Exiting` and exits 1. Like `--de` it
needs no `--csv`, and with `--csv` or `--json` runs after the export. The reference fixtures
hold MFTECmd's `--ds 256` text for each capture host; MFTriage's equals it byte for byte, the
source path aside.

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/FileSystem/`:

| File | Contents |
|---|---|
| `<stamp>_MFTriage_results_$MFT.csv` | one row per `$MFT` record |
| `<stamp>_MFTriage_results_$MFT_FileListing.csv` | only emitted with `--fl` |
| `<stamp>_MFTriage_results_$J.csv` | one row per `$UsnJrnl:$J` record |
| `<stamp>_MFTriage_results_$Boot.csv` | one row per `$Boot` record |
| `<stamp>_MFTriage_results_$SDS.csv` | one row per `$Secure:$SDS` security descriptor |
| `<stamp>_MFTriage_results_$I30.csv` | one row per `$I30` index entry, slack included |
| `<stamp>_MFTriage_results_$LogFile.csv` | one row per `$LogFile` record |

No `PerUser/` directory and no `TriageUser` column — MFTriage is system-scoped. `--dr`
writes its dumps to `Resident/` directly under the `--json` or `--csv` root, whatever the
layout.

Standalone, the default flat mode folds the `system` identity into each filename:

```
<out>/
  MFTriage_$MFT_Output_system.csv
  MFTriage_$MFT_Output_FileListing_system.csv   # only emitted with --fl
  MFTriage_$J_Output_system.csv
  MFTriage_$Boot_Output_system.csv
  MFTriage_$SDS_Output_system.csv
  MFTriage_$I30_Output_system.csv
  MFTriage_$LogFile_Output_system.csv
```

`--nested-output` gives the legacy tree:

```
<out>/
  MFTriage/
    system/
      MFTriage_$MFT_Output.csv
      MFTriage_$MFT_Output_FileListing.csv       # only emitted with --fl
      MFTriage_$J_Output.csv
      MFTriage_$Boot_Output.csv
      MFTriage_$SDS_Output.csv
      MFTriage_$I30_Output.csv
      MFTriage_$LogFile_Output.csv
```

Each dataset is one file per run: a directory scan that finds `$MFT`/`$J`/`$Boot`/`$SDS`/
`$LogFile`/`$I30` files from several drives appends all matching rows into the same
per-dataset file, distinguished by `SourceFile`.

### Output datasets and fields

#### `$MFT` records (35 columns)

`EntryNumber, SequenceNumber, InUse, ParentEntryNumber, ParentSequenceNumber, ParentPath,
FileName, Extension, FileSize, ReferenceCount, ReparseTarget, IsDirectory, HasAds, IsAds,
SI<FN, uSecZeros, Copied, SiFlags, NameType, Created0x10, Created0x30, LastModified0x10,
LastModified0x30, LastRecordChange0x10, LastRecordChange0x30, LastAccess0x10, LastAccess0x30,
UpdateSequenceNumber, LogfileSequenceNumber, SecurityId, ObjectIdFileDroid, LoggedUtilStream,
ZoneIdContents, SourceFile, ParseErrors`

- One row per `$FILE_NAME` (0x30) attribute on a record (a file can carry a Win32 name and,
  with `--sn`, a separate DOS 8.3 name), in `NameType` order; after each, one row per
  alternate data stream (a named `$DATA`, counted once however many pieces it is stored in),
  with `IsAds` set and `FileName` formatted `name:stream`. In-use records come first, then
  free records, each in file order.
- `SI<FN` is true when `$STANDARD_INFORMATION` created is earlier than `$FILE_NAME` created.
- `uSecZeros` is true when the millisecond part of `$SI` created or `$SI` modified is 0.
- The `…0x30` timestamp columns are empty unless they differ from their `…0x10` counterpart,
  unless `--at` is passed, in which case all four are always populated. Without a
  `$STANDARD_INFORMATION`, the `$FILE_NAME` times fill `Created0x30` and the other three
  `…0x10` columns, `SiFlags` is `None`, and `SI<FN`, `uSecZeros` and `Copied` are false.
- `ReferenceCount` counts distinct (name, parent) pairs among the non-DOS `$FILE_NAME`s.
- `FileSize` is 0 for a directory, else the unnamed `$DATA` stream's size, else the first
  named stream's, else the first `$FILE_NAME`'s logical size. It can differ from MFTECmd; see
  the deliberate divergences below. A stream's row has the stream's size.
- `Extension` is .NET `Path.GetExtension` of the name (of the stream name on a stream's row),
  and empty for a directory's own rows.
- `SiFlags` is .NET's `[Flags]` rendering joined with `|`: `None` for 0, the signed number when
  a bit has no name.
- `ObjectIdFileDroid` is the `$OBJECT_ID` GUID; `LoggedUtilStream` the first
  `$LOGGED_UTILITY_STREAM`'s name; `ReparseTarget` a symbolic link's or mount point's
  substitute name without `\??\`; `ZoneIdContents` a `Zone.Identifier` stream's text (code page
  1252) or `(Zone.Identifier data is non-resident)`. A record with more than one
  `$STANDARD_INFORMATION` or `$OBJECT_ID` uses the first (MFTECmd stops with an error there).
- `ParseErrors` is the record's problems joined with `; `, empty when there are none.
- Booleans are `True`/`False` in CSV, `true`/`false` in JSON.

#### File listing — `--fl` (7 columns)

`FullPath, Extension, IsDirectory, FileSize, Created0x10, LastModified0x10, SourceFile`

One row per `$MFT` row, alternate data streams included, in the same order. `FullPath` is
`ParentPath`, a backslash and `FileName`, nothing more, so the volume root is `.\.`.
`SourceFile` is MFTriage's addition (see Compatibility below).

#### `$J` / UsnJrnl records (13 columns)

`Name, Extension, EntryNumber, SequenceNumber, ParentEntryNumber, ParentSequenceNumber,
ParentPath, UpdateSequenceNumber, UpdateTimestamp, UpdateReasons, FileAttributes,
OffsetToData, SourceFile`

- `Extension` is .NET `Path.GetExtension` of `Name`, as MFTECmd's `JEntryOut` derives it.
- `UpdateReasons` and `FileAttributes` are `|`-joined flag names (e.g. `FileCreate|Close`); 0
  prints as `0`. Reason bits with no name follow the known ones as one hex number:
  `FileCreate|Close|0x1000000`. A `FileAttributes` value with an unnamed bit prints whole, in
  decimal, as .NET does.
- `--sd`/`--ed` filter this dataset only, by `UpdateTimestamp`, inclusive at both ends (the
  orchestrator's `--start`/`--end` do the same). A record with a zero or undecodable timestamp
  is kept. `$MFT` and the other datasets are never filtered. `--ed` before `--sd` exits with 2.
- `UpdateTimestamp` of a record whose FILETIME is negative or past 9999-12-31 is
  `0001-01-01T00:00:00.0000000Z`; the record is kept and the scan continues.
- `ParentPath` is the path at the time of the record, rewound through the journal from the
  `$MFT` state (`--mft` or the sibling `$MFT`), as MFTECmd 2026.10's `-m` does
  (`UsnRewind`): starting from the `$MFT`'s directories and walking the records newest first,
  a `RenameOldName` record restores the name and parent its entry had before the rename, and
  the newest record of an entry the `$MFT` no longer holds (a directory deleted and its record
  reused) supplies its name. A parent neither the journal nor the `$MFT` can place gets the
  `.\PathUnknown\Directory with ID ...` form; when no `$MFT` is available `ParentPath` is
  left empty.
- Records are read as MFTECmd 2026.10.4 reads them: V2 and V3 parsed, V4 skipped by length,
  zeros skipped 8 bytes at a time, an invalid length skipping to the next 4 KB page, a record
  shorter than its fixed part skipped. A name running past the end of its record is cut to
  what the record holds.

#### `$Boot` record (17 columns)

`EntryPoint, Signature, BytesPerSector, SectorsPerCluster, ClusterSize, ReservedSectors,
TotalSectors, MftClusterBlockNumber, MftMirrClusterBlockNumber, MftEntrySize, IndexEntrySize,
VolumeSerialNumberRaw, VolumeSerialNumber, VolumeSerialNumber32, VolumeSerialNumber32Reverse,
SectorSignature, SourceFile`

One row per `$Boot` sector parsed, as MFTECmd 2026.10.4 (`Boot.cs`) reads the first 512
bytes. `VolumeSerialNumberRaw` is the 64-bit serial at 0x48 as `0x`-prefixed hex without
leading zeros; `VolumeSerialNumber` is its eight bytes in file order as two-digit hex joined by
spaces; `VolumeSerialNumber32` the first four bytes and `VolumeSerialNumber32Reverse` those four
reversed. `SectorSignature` is bytes 510 and 511 the same way (`55 AA`). `BytesPerSector` and
`ReservedSectors` are read as signed 16-bit values and the 64-bit fields as signed, as upstream
does. A `SectorsPerCluster` byte above 0x80 means `2^(256 - value)` (clusters over 64 KB); a
FILE or index record-size byte above 127 means `2^(256 - value)` bytes, otherwise that many
clusters. Discovery requires the `NTFS` OEM ID at offset 3; nothing else is checked, and a
mismatched sector signature shows only in `SectorSignature`.

#### `$SDS` security descriptors (13 columns)

`Hash, Id, Offset, OwnerSid, GroupSid, Control, SaclAceCount, UniqueSaclAceTypes,
DaclAceCount, UniqueDaclAceTypes, FileOffset, SourceFile, FromMirror`

- One row per entry with an id in each 256 KB data block (blocks at 0, 0x80000, 0x100000, …),
  in file order; a freed entry (id 0) is skipped. The mirror copy 256 KB after an entry is a
  second row, `FromMirror=True`, only when its bytes differ.
- A header that is not an entry (a size under 0x14 or past the block, or an offset field that
  is not its own position) is a problem logged as `Bad entry at 0x… (id …, offset …, size …);
  looking for the next entry`; the walk resumes at the next 16-byte step whose header is
  self-consistent. A descriptor shorter than its 0x14-byte header is a problem too, and has
  no row. Problems are counted in one warning and listed with `--debug`.
- `Hash` is the hash's four bytes in file order as hex (`0x32FEC6CB` is `CBC6FE32`).
- `OwnerSid`/`GroupSid` are read by the SID's subauthority count, cut at the descriptor's end;
  empty when the offset is 0 or out of range.
- `Control` is .NET's `[Flags]` rendering joined with `|` (the number when a bit has no
  name, `0` for 0).
- The ACE counts and `Unique*AceTypes` (distinct ACE type names, first-seen order, joined with
  `|`) are filled when the SACL is present and has bytes, and when the DACL is present; 0 and
  empty otherwise. ACEs are read by their 16-bit size; an ACE whose size is under 8 or runs
  past the ACL ends the list.

#### `$I30` index entries (16 columns)

`Offset, FromSlack, SelfMftEntry, SelfMftSequence, FileName, Flags, NameType, ParentMftEntry,
ParentMftSequence, CreatedOn, ContentModifiedOn, RecordModifiedOn, LastAccessedOn,
PhysicalSize, LogicalSize, SourceFile`

- The file is read as 4 KB pages (the last may be short). A page of zeros is skipped. A first
  page without `INDX` is an error (`Invalid header! Expected 'INDX' Signature`) and nothing is
  written; a later one is a problem (`Page at 0x… has no 'INDX' signature; skipped`) and the
  other pages are kept. A page shorter than 0x28 bytes ends the file.
- Fixups are applied when the fixup array fits the page, whatever the sectors hold; otherwise
  the page is read as stored and a problem is logged.
- Active entries run from the node header's entries offset to its size (both relative to
  0x18). An entry whose size is under 0x10 or past that end stops the page with a problem
  (`… has size 0x…; rest of the page skipped`), so a size of 0 cannot loop. The entry for
  `$MFT` entry 0 (the end marker) has no row.
- Slack rows: `FromSlack=True`, empty `SelfMftEntry`/`SelfMftSequence`, and `Offset` 0x10
  before the recovered `$FILE_NAME` body. Identical slack bytes are one row however often they
  occur in the file.
- `Flags` is the `$FILE_NAME` flags as .NET renders them (`None` for 0, the signed number for
  an unnamed bit); `NameType` the `NameTypes` name, or the number when it has none (`7`).
- Problems are counted in one warning (`… problem(s) with pages or entries …`) and listed with
  `--debug`.

#### `$LogFile` records (39 columns)

`Lsn, TransactionId, TransactionFirstLsn, RedoOperation, UndoOperation, TargetEntryNumber,
TargetSequenceNumber, TargetAttributeType, TargetAttributeName, TargetPath, EntryNumber,
SequenceNumber, FileName, ParentEntryNumber, ParentSequenceNumber, ParentPath, CreatedOn,
ContentModifiedOn, RecordModifiedOn, LastAccessedOn, FileSize, FileAttributes, AttributeType,
Details, PreviousLsn, UndoNextLsn, RecordType, TargetAttribute, TargetInferred, TargetVcn,
Lcns, RecordOffset, AttributeOffset, ClusterBlockOffset, RedoLength, UndoLength, Truncated,
FileOffset, SourceFile`

- One row per LFS record, in LSN order: the restart page with the newest current LSN gives
  the log's layout; the log area's pages are walked with newer fast-page (LFS 2.0) or
  tail-page (LFS 1.1) copies in place of older ones, so records past a collector's cut are
  still read where a copy holds them.
- The cluster size is inferred as MFTECmd's `LoadLogFile` does: the size (512 B to 2 MiB,
  4096 first) under which the most logged FILE records land on their own entry number.
- `TargetEntryNumber` for a FILE record operation is computed in 64-bit signed arithmetic
  and, like MFTECmd's cast, a negative value wraps to a large unsigned number.
- Without a `$MFT`, an open attribute whose name the log does not hold (Windows 7 open
  records) has an empty `TargetAttributeName`; with it, the name of the record's only
  attribute of that type.
- A `$STANDARD_INFORMATION` update is decoded only when it is at the record's first
  attribute: the `$MFT` record's first attribute offset, else the most common one among the
  logged FILE records, else 0x38.
- `FileAttributes` is .NET's `[Flags]` rendering of the attribute flags joined with `|`
  (`None` for 0); a directory's `FileSize` is its `$FILE_NAME` size (0 on real volumes).
- Times are ISO 8601 in the columns and MFTECmd's `yyyy-MM-dd HH:mm:ss.fffffff` inside
  `Details`.
- Problems (pages that fail their checks, records that run off their data, data that cannot
  be decoded) are counted in one warning (`… problem(s) with pages or records …`) and listed
  with `--debug`.
- **The retained client data is capped at twice the log area.** A crafted log can make every
  page claim a record as long as the whole log, which in MFTECmd's reader adds up to many
  GB; past the cap a record is kept with `Truncated=True`, the bytes it got, and a problem.
  Real logs barely overlap, so no real row changes; every capture host matches MFTECmd.

### Multi-drive captures

Because rows from every matched input file are appended into the same per-dataset output file,
a capture containing both `C:\$MFT` and `D:\$MFT` produces one combined `$MFT` output rather
than one per drive. `SourceFile` — present on every dataset, including the `--fl` listing —
carries the path of the artifact each row came from, so rows from different drives stay
distinguishable even though `$MFT` entry numbers are only unique within a single volume.

### Compatibility with MFTECmd

Output follows Eric Zimmerman's MFTECmd 2026.10.4 — the same rows, in the same order, with the
same column names, column order and values for the `$MFT`, file-listing, `$J`, `$Boot`,
`$SDS`, `$I30` and `$LogFile` datasets.

**How that is proven.** The compatibility suite compares MFTriage with
MFTECmd's own output over three capture hosts (Windows 10, Windows 11, Server 2025), in two
ways:

- **On every test run**, against committed samples of MFTECmd's output: the full row count of
  each dataset, and every value of the sampled rows (every `$MFT` entry number divisible by
  211, every 997th `$J` record, plus the first rows of each rare class), and the whole `$Boot`
  row. These gates prove counts and values; they do not see row order beyond the sample.
- **At each fixture regeneration**, the opt-in `full_oracle` test streams MFTECmd's complete
  output and ours side by side: every row of every dataset, every value, and MFTECmd's row
  order. That covers `$MFT`, the file listing, `$J`, `$Boot`, `$SDS`, `$LogFile` with and
  without the `$MFT` on each host, the whole `--dr` manifest, the museum `$LogFile` and the
  four `$I30` samples.

`$LogFile`, `$SDS`, `$I30` and the `--dr`, `--de` and `--ds` outputs are proven by the
same gates:

- `$LogFile` and `$SDS` on the three hosts (sampled rows plus full counts on every run,
  every row at regeneration);
- `$I30` on MFTECmd's own four test samples, compared whole, because no capture holds one;
- `--dr`: file count, the sha256 of the full manifest (name, size and sha256 of every file)
  and the sampled manifest lines;
- `--de` (seven or eight records per host) and `--ds 256`: MFTECmd's console text, byte
  for byte.

`--dd` has no MFTECmd output in the oracle. Instead the `dd_*` gates run it on each capture
host's `$MFT` at five offsets (0, 5, mid-table, the last record and one past the end) and
check each file against the `$MFT` bytes themselves: the 1,024 at the offset times the first
in-use record's allocated size, read from the headers independently of the code under test,
and an empty file past the end, as MFTECmd writes.

**What the captures hold.** Velociraptor collections carry `$LogFile` and `$Secure:$SDS`, so
an orchestrator run parses both. They carry no `$I30`, because Velociraptor does not collect
index allocations: pass one extracted with another tool via `-f`.

The deliberate divergences:

- **`FileSize` is the file's own stream.** MFTECmd takes the first `$DATA` attribute it meets.
  When a file's attributes are spread over extension records, that can be a later extent (it
  prints 0 for a 26 MB `SRUDB.dat`) or a `Zone.Identifier` (160 for a 91 MB zip). MFTriage
  prints the unnamed stream's size. Checked against the raw records of three captures.
- **`UpdateReasons` stays readable beside an unknown bit.** MFTECmd prints the whole field as a
  decimal number (`2164261120`) when one bit has no name; MFTriage prints
  `FileCreate|Close|0x1000000`.
- **The file listing carries a trailing `SourceFile` column** that MFTECmd's does not, because
  rows from every input share one listing file (see Multi-drive captures). Its first six
  columns are MFTECmd's.
- **`$J` finds the sibling `$MFT` on its own.** MFTriage's default is MFTECmd's `-m`: parent
  paths come from the `$MFT` at the same NTFS root (or `--mft`). Without one, `ParentPath` is
  empty, as MFTECmd without `-m` leaves it.
- **Timestamps are ISO 8601** (`2024-06-29T03:00:53.5109721Z`) where MFTECmd writes
  `2024-06-29 03:00:53.5109721`: the same instant and precision.
- **`ParseErrors` text for an attribute that fails inside .NET.** The structural messages
  (record header, fixup array, first-attribute offset, attribute size, unknown type) are
  MFTECmd's word for word; where MFTECmd appends a .NET exception message, MFTriage writes
  `could not be parsed: data out of range`. No capture host has such a row.
- **An empty `$J` yields no rows**, where MFTECmd reports that the file could not be loaded.
- **An `$SDS` ACL shorter than 6 bytes has no ACEs** (its count is 0). MFTECmd throws reading
  its count, which aborts its whole `$SDS` export and leaves a truncated CSV; MFTriage writes
  the row and carries on. No capture host has such a descriptor.
- **The `$SDS` and `$I30` problem text for a part that cannot be read** ends `could not be
  parsed: data out of range` where MFTECmd appends a .NET exception message. It appears only
  in the warning log, never in a CSV column.
- **`$I30` is proven on MFTECmd's own four test samples**, compared whole (no capture holds an
  `$I30`).
- **`$LogFile` is proven on the three capture hosts and on MFTECmd's own test log** (the
  DFIR Artifact Museum Server 2012 R2 `$LogFile`, MIT), against MFTECmd run with `-m`; the
  same rows without the `$MFT` match MFTECmd run without it. All four are LFS 2.0 logs, so
  the LFS 1.1 layout and Windows 7's open attribute tables are proven by synthetic tests only.
- **`$LogFile` finds the sibling `$MFT` on its own**, as `$J` does, and writes no side `$MFT`
  CSV for it (MFTECmd's `-m` writes one).
- **The `$LogFile` client-data cap** (twice the log area, see above) applies only to crafted
  logs; MFTECmd has no cap.
- **The `$LogFile` problem text for data that cannot be decoded** ends `data could not be
  decoded: data out of range` where MFTECmd appends a .NET exception message. It appears only
  in the warning log.
- **Two crafted-`$I30` overflows.** An index node header whose entries offset is near the
  32-bit limit is worked out in 64 bits, where MFTECmd's unchecked `int` wraps: MFTECmd may
  then emit slack rows MFTriage does not, with no error, or report `Page … could not be
  processed`. A slack row's `Offset` in an `$I30` of 2 GB or more wraps at 64 bits where
  MFTECmd's wraps at 32. Neither occurs on a real index; MFTECmd's four samples match.
- **The inspection options print to stderr** (`--de`, `--ds`, and `--dd`'s confirmation),
  because MFTriage never writes stdout; MFTECmd logs them to the console. They need no
  `--csv`, as MFTECmd's do not.
- **`--dr` needs exactly one `-f` `$MFT`** and an output root; a `-d` run could find several
  `$MFT`s whose dumps would mix in one `Resident` directory. MFTECmd dumps whatever its
  single `-f` names.
- **`--dr` file names replace `/`, `\`, NUL and `:*?"<>|` with `_`.** MFTECmd joins the raw
  `$FILE_NAME` into the path, so a crafted `../../x` would write outside the dump directory.
  No capture host has such a name; their dumps match MFTECmd's file for file.
- **`--dd` names its file `MFTriage_FILE_Offset0x….bin`**, matching the suite's output
  prefix; MFTECmd's is `MFTECmd_FILE_Offset0x….bin`. The bytes are the same.
- **Not ported: `--fls` and `--body`.** MFTECmd's `--fls` directory listing sorts names with
  .NET's culture-sensitive ordering, which cannot be reproduced without ICU; filter the file
  listing by `ParentPath` instead. The `--body` bodyfile needs per-row attribute ids this
  port does not carry, and is a separate follow-up. Neither option exists in MFTriage.
- **JSON is not a parity target.** NDJSON rows carry the CSV values with JSON booleans, and an
  absent string is `""` where MFTECmd's JSON writes `null`.
- **`--de` of a damaged record drops only the attribute it cannot decode.** Where that
  attribute also runs past the record's used size, MFTECmd stops reading there and drops the
  attributes after it as well (see `--de` above).
- **`--de` prints values MFTECmd fails on while printing**: an empty SID for a SID cut short
  inside a valid security descriptor, and an ACE count of 0 for an ACL under 6 bytes, where
  MFTECmd's `--de` stops with an unhandled exception.
- **`--ds` groups the ACE count with `,`** (`ACE record count: 1,024`): MFTECmd formats it in
  the machine's culture, and the reference run's was en-US.
- **`--de` `$KERNEL.PURGE.*` times are converted as UTC.** MFTECmd goes through local time
  and back, which gives the same instant except where that round trip overflows (within a
  day of year 1601 or 9999), where it throws.
- **`--de` of a record whose fixup array does not fit** prints empty fixup values
  (`FixUp Data Actual:  | `) where MFTECmd stops with an unhandled exception. No capture host
  has such a record.

MFTECmd 2026.10's resident-data columns (`ResidentDataBase64`, `ResidentDataHex`,
`ResidentDataASCII`) need its `--ir` option and are not produced; MFTECmd's default output has
no such columns either.
