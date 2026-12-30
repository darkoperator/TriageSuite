# AmcacheTriage

**Use AmcacheTriage when you need the SHA-1 hash of a binary that ran on the box — plus the
installed-program inventory, and the driver and USB-device history.**

`Amcache.hve` is a registry hive at `C:\Windows\AppCompat\Programs\Amcache.hve` that Windows
maintains as an inventory of what it has seen: installed applications, individual executable
files (**with a SHA-1 hash for each one**), loaded driver binaries, driver packages, and
paired devices. It is the only common triage artifact that hands you a hash you can take
straight to a threat-intel lookup. AmcacheTriage walks that hive and emits eight datasets in
CSV and NDJSON, plus three `_OldFormat_*` datasets from a Windows 8-era hive, and the same
eight again as `_Databases_*` from the Windows 11 26H1+ `Inventory*.db` databases beside it.

## What it's for

- **Getting a hash for a suspicious binary.** The `SHA1` column on the file-entry datasets
  is the payoff. Submit it to VirusTotal, check it against a blocklist, or pivot to other
  hosts in the environment by hash rather than by filename.
- **Proving a binary existed after it was deleted.** File entries survive the file. A
  deleted dropper still has a path, a size, a compile date, and a hash in Amcache.
- **Finding unsigned or oddly-placed drivers.** The `DriverBinaries` dataset covers driver
  binaries the OS loaded, with signing, kernel-mode, and company fields — the artifact you
  want for BYOVD (bring-your-own-vulnerable-driver) hunting.
- **Spotting the compile date of a dropped tool.** `LinkDate` is the PE link timestamp.
  Recently-compiled binaries in user-writable directories are a classic custom-tooling
  signal.
- **Inventorying installed software** with install dates, publishers, and uninstall strings
  — useful for "when did this RMM tool arrive?" questions.
- **USB and peripheral history.** `DeviceContainers` and `DevicePnps` record paired and
  enumerated devices, complementing SBETriage's USB story with vendor, model, and pairing
  state.

**Applies to:** Windows 10 1607 and later, including Windows 11 and the Server releases
built on that hive layout. Windows 8/8.1 and Server 2012/2012 R2 hives use the older
`Root\File`/`Root\Programs` schema; it is read into the `_OldFormat_*` datasets (see
[Old format (Windows 8)](#old-format-windows-8)). From Windows 11 26H1, the `Root\Inventory*`
keys move into `Inventory*.db` SQLite databases beside the hive; they are read into the
`_Databases_*` datasets (see [Databases (Windows 11 26H1+)](#databases-windows-11-26h1)).

## Quick start

One hive from a capture:

```bash
AmcacheTriage -f "/mnt/triage/C/Windows/AppCompat/Programs/Amcache.hve" --csv ./out
```

Find every hive under a capture root, CSV plus NDJSON:

```bash
AmcacheTriage -d /mnt/triage --csv ./out --json ./out
```

No transaction logs collected alongside the hive:

```bash
AmcacheTriage -f /mnt/triage/C/Windows/AppCompat/Programs/Amcache.hve --csv ./out --nl
```

A folder of Windows 11 26H1+ databases with no hive beside them (see
[Databases](#databases-windows-11-26h1)):

```bash
AmcacheTriage -d /mnt/triage/C/Windows/AppCompat/Programs --csv ./out
```

Name the output after the host you are working:

```bash
AmcacheTriage -d /mnt/triage --json ./out --pretty --jsonf Host01_Amcache
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

One file: `C:\Windows\AppCompat\Programs\Amcache.hve`. Collect its transaction logs
(`Amcache.hve.LOG1`, `Amcache.hve.LOG2`) too — AmcacheTriage replays them by default so you
see the hive as the OS would after recovery, which routinely adds entries that a raw read
misses. Amcache is written far more frequently than ShimCache, so the logs matter here.
`--nl` skips the pairing when you do not have them. On Windows 11 26H1 and later, also
collect every `*.db` in the same folder (`Inventory*.db`, with any `-wal`/`-shm`); see
[Databases](#databases-windows-11-26h1).

### Transaction logs

AmcacheTriage pairs the logs AmcacheParser 2026.10 pairs (`Helper.LogFiles`): every file
beside the hive named `Amcache.hve.LOG`, `Amcache.hve.LOG1` or `Amcache.hve.LOG2`, in any
case, that is not empty, sorted by name ignoring case. The bare `.LOG` is the single log of
Windows 8 and earlier. A case-sensitive file system can hold two spellings of one log
(`Amcache.hve.LOG1` and `amcache.hve.log1`); both are paired, as AmcacheParser pairs both.
A zero-byte log (common in a collection of a clean hive) is ignored. Logs are looked for in
the hive's own directory, so `-f Amcache.hve` run from inside it pairs them too. This `.LOG` pairing is
AmcacheTriage's alone: RETriage, SBETriage and AppCompatTriage pair `.LOG1`/`.LOG2` only.

A `.LOG` in the Windows 8.1+ format (`HvLE` entries) is replayed like a `.LOG1`. A Windows
8.0 `.LOG` (a `DIRT` dirty-page vector) is recognized but not applied, so pairing one
changes nothing: dirty pages in such a log are not replayed, where AmcacheParser's Registry
library replays them. This is a deliberate difference.

Logs are replayed as Registry 2026.10 replays them: each log from its own sequence number,
stopping at the first gap or bad entry, with the log holding the earlier entries going first. A hive whose
header checksum is wrong is recovered from the newer log, as AmcacheParser 2026.10 recovers
it. A dirty hive with no log that can be applied (none collected, `--nl`, or every log empty or
skipped) is read as it is, with a `warning: … is dirty and no transaction log could be applied`
line.

Windows rewrites `Amcache.hve` from time to time and can restart its sequence numbers, leaving
the old copy's logs beside the new hive. A log whose base block does not carry the hive's
"last reorganized" time, and that would still be replayed, is left out with a `note: skipped`
line naming it. Skipping it is correct, not a problem: replaying it lays the old copy's pages
over the new one, and on one Windows 11 host that emptied `Root\InventoryApplicationFile` so
the run reported 0 records. This check is our divergence from AmcacheParser 2026.10, kept on
purpose. Every tool that opens hives (RETriage, SBETriage, AppCompatTriage) applies the same rule.

Inputs are validated by the `regf` magic header before parsing, and `*.LOG`/`*.LOG1`/`*.LOG2`
files are rejected as primary inputs — they are only ever consumed as siblings of a matched
`Amcache.hve`. A `.db` input is validated by the SQLite header (`SQLite format 3\0`); a
zero-length `.db` is skipped (not counted as corrupt), as AmcacheParser reads an empty
database as holding nothing.

### Databases (Windows 11 26H1+)

From Windows 11 26H1, the inventory that was in `Amcache.hve`'s `Root\Inventory*` keys is
kept in SQLite databases in the same folder (`InventoryApplication.db`,
`InventoryApplicationFile.db`, …). AmcacheTriage reads them as AmcacheParser 2026.10.0 does
(`AmcacheDatabases.cs`) into eight `_Databases_*` datasets with exactly the hive datasets'
columns.

**Discovery.** The databases are the `Inventory*.db` files (any case) in the hive's folder.

- A run on `Amcache.hve` reads the hive's datasets, then the databases beside it.
- A run on an `Inventory*.db` reads its folder's databases only when no valid
  `Amcache.hve` is there, and only when it is the first `Inventory*.db` (by name, ignoring
  case) that has a SQLite header. So `-d` on a folder emits the databases exactly once,
  whether or not the hive is in it. `-f InventoryApplicationFile.db` next to a hive outputs
  nothing: point `-f` at the hive, or `-d` at the folder (Ruling R14). A database that gives
  way logs, at info level (`--debug`), which file reads the databases.
- "Valid" means the hive passes validation (non-empty, `regf` magic). A zero-filled or
  truncated `Amcache.hve`, the usual result of a failed locked-file copy, is reported as
  corrupt and never parsed, so it does not take the databases: `-d` on the folder, or `-f`
  on its first database, still reads them. `-f` on such a hive reads nothing.
- A hive that passes validation but fails to open while databases sit beside it prints a
  `Warning:` line, the databases are still read, and the run succeeds (Ruling R15;
  AmcacheParser exits 1 there).
- Under the orchestrator's default content dedupe, a second copy of the Programs folder
  whose `Amcache.hve` is byte-identical to one already parsed is skipped, and so are the
  databases beside it (they are read through that hive's run). Copies that differ only in
  their databases lose those databases' rows; collect one Programs folder per host.

**Typed databases.** Seven databases feed the datasets, in this order:
`InventoryApplication` (ProgramEntries, which also resolves `ApplicationName`),
`InventoryApplicationFile` (Unassociated/AssociatedFileEntries), `InventoryApplicationShortcut`
(ShortCuts), `InventoryDeviceContainer`, `InventoryDevicePnp`, `InventoryDriverBinary`,
`InventoryDriverPackage`. A missing database contributes nothing; one that cannot be read at
all prints a `Warning:` line and the others are still read. Every other `*.db` in the folder
is read as well, for the other-table outputs below.

**Rows as keys.** In each database, tables are taken in creation order. `Metadata_*` tables
are metadata; the first other table is the data. Each row is read as the hive key it
replaces: `ItemKey` is the key name, `LastModified` (a FILETIME) the key's last write time,
and every other column a value of that name. So `KeyLastWriteTimestamp` /
`FileKeyLastWriteTimestamp` is `LastModified`; a `LastModified` of 0, negative or out of
range renders as .NET's `DateTimeOffset.MinValue`, `0001-01-01T00:00:00.0000000Z`. A file
row is associated when its `ProgramId` is that of a program read from
`InventoryApplication.db` (the first program with that id).

**Newest row wins.** A damaged database can hold older copies of a row. When a table has
both `ItemKey` and `LastModified`, only one row per `ItemKey` is kept: the one with the
greatest `LastModified` (a tie keeps the first), in first-appearance order.

**Value rendering** (`AsRegistryData`): `NULL` is empty, text as stored, integers in decimal,
BLOBs as uppercase hex with no separators. `DriverTimeStamp` in `InventoryDriverBinary` was
an unsigned DWORD in the hive, so a negative 32-bit value is read back unsigned (`-1` is
`4294967295`, decoded as 2106-02-07). A REAL renders with Rust's shortest round-trip form
where .NET writes `"R"` (Ruling R13; no known schema has a REAL column). After that the hive
rules apply unchanged (dates, `True`/`False`, the SHA-1 prefix strip). `LnkName` on
`_Databases_ShortCuts` is the `ShortcutPath` column, not the first value.

**Damage.** A table whose read fails part way keeps the rows read before the failure, with a
`Warning: <db>: reading <table> stopped after N rows` line; the database's other tables and
the other databases are still read. A table whose very first row fails to read is kept with
0 rows and the rest of the database is read; AmcacheParser loses the whole database there
(its reader throws before its row loop). A database whose table list cannot be read, or a
table that cannot be queried at all, is skipped with a warning: its data table is lost, but
the `Metadata_*` rows and extra tables read before the failure are kept, as AmcacheParser
keeps them. A column name that is not
valid UTF-8 is read with replacement characters, as AmcacheParser reads it.

**Per-row exceptions are not reproduced.** AmcacheParser parses each row's values in order
inside one `try`, so a value .NET cannot parse stops the rest of that row: for example a
NULL `Language` on a file row makes `int.Parse("")` throw, and every column after it keeps
its default (the file is kept that way; a program row that throws is dropped). AmcacheTriage
reads each value independently (a bad number is 0) and keeps the row whole, on the database
path as on the hive path.

**Other tables and Metadata** (`WriteDatabaseTables`). Besides the typed datasets,
AmcacheTriage writes AmcacheParser's other-table CSVs, with the tables' own columns:

- one `AmcacheTriage_Databases_<Name>.csv` per other table: every table of a `*.db` that is
  not one of the seven typed databases (`InventoryInstaller.db`, …), and any table after
  the first non-`Metadata_*` table of any database. `<Name>` is the table name without a
  trailing `_N` (`InventoryInstaller_0` is `InventoryInstaller`), made safe as a file name
  (`/`, `\`, `:` and the like become `_`).
- `AmcacheTriage_Databases_Metadata.csv` (`Database, Name, Value`): every `Metadata_*` row
  of every database, `Database` being the database's file name.

Cells render as AmcacheParser writes them: `NULL` empty, text as stored, integers in
decimal, BLOBs as uppercase hex, a REAL in Rust's shortest form (Ruling R13). An integer in
the (first) `LastModified` column is a FILETIME rendered as a time, empty when it is 0,
negative or out of range. A Metadata `Value` is rendered as a time when its `Name` contains
`time` or `sync` (any ASCII case: `lastFullSync`, `LastScanTime`,
`ProgramIdListEventSentTime`) and the value is text of digits only (trailing NULs allowed,
as .NET parses) that is a FILETIME from 1990 to 2100; otherwise as stored.

These names are fixed: no run stamp, and `--csvf` does not rename them (AmcacheParser
names them `<csvf stem>_<Name>.csv`); a second run into the same folder needs
`--overwrite`. With `--json` each gets an NDJSON sibling. A table with no rows writes no
file (AmcacheParser writes a header-only CSV).

When two tables strip to the same name (`Extra_1` in one database, `Extra_2` in another),
their rows are appended to one file (Ruling R16; AmcacheParser overwrites, keeping the last).
Names that differ only in case share a file too. If their columns differ, appending is
impossible, so the later table gets its own file, `<Name>-2` (then `-3`, …), with a
consistent header; AmcacheParser keeps only the last table there. The names hold for the
whole run, so a second database folder in one run (a `Windows.old` copy beside the live
one) follows the same rule: its same-named table appends when the columns agree and gets
`<Name>-2` when they differ.

**Journals.** A database with a `-wal` or `-shm` beside it is copied with them to a temporary
folder and the WAL is merged there; the evidence is never written. A hot `-journal` (a
database collected mid-transaction) is **not** rolled back: the database is opened read-only
as it is, so partly written rows can appear where AmcacheParser, which opens a copy
read-write, shows the rolled-back state (Ruling R12).

**Unknown schemas.** The `InventoryDeviceContainer`, `InventoryDevicePnp` and
`InventoryDriverPackage` schemas of a real 26H1 system have not been seen. Their columns are
assumed to carry the hive value names; if real columns are named differently those datasets'
cells come out empty (Ruling R11).

## Reading the output

Eight datasets. Where to start, in order of how often they matter:

### UnassociatedFileEntries and AssociatedFileEntries — start here

Both carry the same 21 columns, one row per executable file the OS inventoried. The split is
the useful part: an entry goes to **Associated** when its `ProgramId` matches a known
installed program, and to **Unassociated** when it does not.

**Unassociated entries are where the interesting things are.** A binary that belongs to no
installed program — no publisher, no install record — is exactly the shape of a dropped
tool. Make that file your first read.

Columns to work with:

| Column | What you do with it |
|---|---|
| `SHA1` | The hash. Intel lookups, cross-host pivots, blocklist checks. |
| `FullPath` | Filter for `\Temp\`, `\Users\Public\`, `\ProgramData\`, `\AppData\`, `$Recycle.Bin`, UNC paths. |
| `LinkDate` | PE compile timestamp. A build date days before the intrusion means custom tooling. |
| `FileKeyLastWriteTimestamp` | When Amcache last recorded this entry — your best proxy for when Windows saw the file. |
| `Size`, `ProductName`, `Description`, `Version` | PE metadata. Attacker binaries often carry blank, nonsensical, or impersonated values (a "Microsoft" product name from a path in `\Temp\`). |
| `IsOsComponent`, `IsPeFile`, `BinaryType` | Quick filters. `IsOsComponent = False` in a system directory deserves a look. |
| `Usn` | The USN journal sequence number, which you can correlate against MFTriage's `$J` output. |

### DriverBinaries — drivers

20 columns on driver binaries the OS loaded. Sort on `DriverSigned` and `DriverCompany`:
an unsigned or oddly-attributed kernel-mode driver is a serious finding. `DriverTimeStamp`
(the driver's own compile date) plus `DriverInBox = False` narrows it to third-party code.
Feed this CSV to **LolTriage** and it will match it against the LOLDrivers corpus for you,
by hash and by filename.

### ProgramEntries — installed software

29 columns, one row per installed program: `Name`, `Version`, `Publisher`, `InstallDate`,
`UninstallString`, `RootDirPath`, and (2026.10) `UserSid` for per-user installs. Use it to date the arrival of remote-access and RMM tools,
and to explain away file entries that belong to legitimate software.

### The rest

- **ShortCuts** (6 columns) — Start-menu shortcut inventory, now with the shortcut's target
  path and AUMID; occasionally confirms an install.
- **DriverPackages** (17 columns) — staged driver packages with provider and hardware IDs.
- **DeviceContainers** (17 columns) — paired devices with friendly name, manufacturer,
  model, and `IsPaired`/`IsConnected`/`IsNetworked` state. Good for peripherals and
  Bluetooth.
- **DevicePnps** (35 columns) — enumerated PnP devices with hardware IDs, driver names,
  install state, and (2026.10) install dates, filter drivers and location paths. Pairs with SBETriage for USB work.
- **OldFormat_UnassociatedFileEntries / OldFormat_AssociatedFileEntries / OldFormat_ProgramEntries**
  — the same inventory from a Windows 8-era hive (`Root\File`, `Root\Programs`), with the SHA-1,
  path, MFT reference and PE fields. On such a hive these are the only files you get; start
  with `OldFormat_UnassociatedFileEntries`. See [Old format (Windows 8)](#old-format-windows-8).

Pivots that pay off:

- **`SHA1` → intel, and → other hosts.** The single most valuable pivot in this tool.
- **`FullPath` → AppCompatTriage / PETriage.** Amcache gives the hash, ShimCache and
  Prefetch give the execution evidence. Together they make a case.
- **CSV → LolTriage.** Automatic matching against LOLDrivers and LOLRMM.
- **`Usn` → MFTriage `$J`.** Tie the inventory record to the filesystem change record.
- **`InstallDate` → event logs.** Bracket an install time in EvtxTriage output to find the
  session and the account behind it.

## Gotchas you will hit

- **A Windows 8 hive's rows are in the `_OldFormat_*` files, never the usual ones.** A hive
  without `Root\InventoryApplicationFile` is read as old format, and its rows go to
  `…_OldFormat_UnassociatedFileEntries.csv`, `…_OldFormat_AssociatedFileEntries.csv` and
  `…_OldFormat_ProgramEntries.csv`. AmcacheParser writes a pure old hive's files without
  the `_OldFormat` part (`…_UnassociatedFileEntries.csv`); the columns are the same, only
  the file names differ. One dataset has one schema, and the router and DuckDB views
  depend on that.
- **A new hive can carry old entries too.** A hive upgraded from Windows 8 keeps its
  `Root\File`/`Root\Programs` keys beside the `Root\Inventory*` tree. When either old key
  has a subkey, AmcacheTriage emits both: the eight new-format datasets and the three
  `_OldFormat_*` ones, as AmcacheParser 2026.10 does. No such hive has been seen in our
  evidence, so this dispatch is pinned by unit tests on `amcache_plan` alone.
- **A hive with neither layout writes nothing.** A hive lacking
  `Root\InventoryApplicationFile` that also lacks `Root\File` or `Root\Programs` prints
  `Hive does not contain a File and/or Programs key` on stderr and yields zero records.
- **Old-format rows are not a LolTriage source.** The `_OldFormat_*` headers are not the
  ones LolTriage recognizes, so Windows 8 entries are not matched against LOLDrivers or
  LOLRMM.
- **Old-format `FileExtension` follows Windows rules.** `\` and `/` both end the file name,
  as .NET's `Path.GetExtension` does on Windows (and as the new-format datasets already do).
  An AmcacheParser run on macOS or Linux treats only `/` as a separator, so for an
  extensionless file in a dotted directory (`C:\a.b\c`) it reports `.b\c` where we report
  an empty extension.
- **Amcache entries are not proof of execution.** Windows inventories files it has *seen* —
  scans, installers, and Defender activity can all create entries. Amcache establishes
  presence and gives you a hash; corroborate execution with Prefetch, ShimCache, event logs,
  or `$J`.
- **`LinkDate` is attacker-controlled.** A PE timestamp can be set to anything. Treat an
  absurd value (1970, or the future) as its own signal rather than as a fact.
- **`ApplicationName` is `"Unassociated"`, not blank,** on the unassociated dataset. Filter
  accordingly.
- **Timestamps are UTC ISO 8601 with 7 fractional digits,** where AmcacheParser's default
  is whole-second local formatting. Intentional.
- **`DriveBinaries` is now `DriverBinaries`,** following AmcacheParser 2026.10: the file is
  `…_DriverBinaries.csv` and the DuckDB view `amcachetriage_driver_binaries`. Queries written
  against the old view name need the new one.
- **DevicePnps `InstallDate` and `FirstInstallDate` are text, not timestamps.** Windows
  stores them as `MM-dd-yyyy` (`02-02-2025`) and they are emitted as stored, as AmcacheParser
  does, so DuckDB sees them as strings.
- **A date a program wrote badly is left empty.** `InstallDate`, `InstallDateMsi`,
  `MsiInstallDate`, `DriverLastWriteTime` and `Date` are blank when the value is not a date
  (Discord writes `53/16/2024`); the row is kept. AmcacheParser before 2026.10 dropped the
  whole entry.
- **A database row's key time can be `0001-01-01T00:00:00.0000000Z`.** That is a
  `LastModified` of 0 (or out of range) in an `Inventory*.db`, rendered as AmcacheParser
  renders it. Read it as "no time recorded".
- **`-f Inventory….db` beside a hive writes nothing.** The hive's run reads the databases;
  point `-f` at `Amcache.hve` or `-d` at the folder.
- **Some `LinkDate` values render as `0001-01-01T00:00:00.0000000Z`.** That is the .NET
  `DateTimeOffset.MinValue` literal, reproduced deliberately for parity — read it as
  "unparseable", not as a real date.

## Reference

### Flags

```
Input (exactly one required):
  -d, --directory <DIR>         Recursively discover Amcache.hve and Inventory*.db files
  -f, --file <FILE>             Explicit hive or Inventory*.db file (repeatable)

Output (at least one required):
  --csv <DIR>                   Write Zimmerman-compatible CSV output beneath this directory
  --json <DIR>                  Write Zimmerman-compatible JSON output beneath this directory
  --csvf <NAME>                 Override the default CSV basename
  --jsonf <NAME>                Override the default JSON basename
  --pretty                      Pretty-print JSON (whitespace only; ignored for NDJSON output)
  --overwrite                   Allow replacement of existing output files
  --nested-output               Preserve the legacy nested output layout under <root>/<ToolName>/<identity>/

AmcacheTriage options:
  --nl                          Skip pairing the hive with its .LOG/.LOG1/.LOG2 transaction log siblings

Diagnostics:
  -q, --quiet                   Suppress per-file informational messages (progress/summary remain)
  --debug                       Emit debug-level diagnostics to stderr
  --trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

AmcacheTriage is system-scoped — output is not attributed to a per-user identity.

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/Registry/`:

| File | Contents |
|---|---|
| `<stamp>_AmcacheTriage_results_UnassociatedFileEntries.csv` | primary dataset |
| `<stamp>_AmcacheTriage_results_AssociatedFileEntries.csv` | derived dataset |
| `<stamp>_AmcacheTriage_results_ProgramEntries.csv` | derived dataset |
| `<stamp>_AmcacheTriage_results_ShortCuts.csv` | derived dataset |
| `<stamp>_AmcacheTriage_results_DriverBinaries.csv` | derived dataset |
| `<stamp>_AmcacheTriage_results_DeviceContainers.csv` | derived dataset |
| `<stamp>_AmcacheTriage_results_DriverPackages.csv` | derived dataset |
| `<stamp>_AmcacheTriage_results_DevicePnps.csv` | derived dataset |
| `<stamp>_AmcacheTriage_results_OldFormat_UnassociatedFileEntries.csv` | derived dataset (old format) |
| `<stamp>_AmcacheTriage_results_OldFormat_AssociatedFileEntries.csv` | derived dataset (old format) |
| `<stamp>_AmcacheTriage_results_OldFormat_ProgramEntries.csv` | derived dataset (old format) |
| `<stamp>_AmcacheTriage_results_Databases_<Name>.csv` | derived datasets (databases): one per hive dataset name above, `UnassociatedFileEntries` … `DevicePnps` |
| `AmcacheTriage_Databases_<Table>.csv`, `AmcacheTriage_Databases_Metadata.csv` | the databases' other tables and Metadata (runtime columns; see [Databases](#databases-windows-11-26h1)) |

A file is written only when its dataset has rows, so a Windows 10/11 hive gives no
`OldFormat` files, a Windows 8 hive gives only those three, and only a Windows 11 26H1+
folder gives `Databases` files.

No `PerUser/` directory and no `TriageUser` column — every row is system-scoped.

Standalone with `--nested-output`:

```
<out>/
  AmcacheTriage/
    system/
      <stamp>_AmcacheTriage_UnassociatedFileEntries_Output.csv
      <stamp>_AmcacheTriage_UnassociatedFileEntries_Output.json
      <stamp>_AmcacheTriage_AssociatedFileEntries_Output.csv
      <stamp>_AmcacheTriage_ProgramEntries_Output.csv
      <stamp>_AmcacheTriage_ShortCuts_Output.csv
      <stamp>_AmcacheTriage_DriverBinaries_Output.csv
      <stamp>_AmcacheTriage_DeviceContainers_Output.csv
      <stamp>_AmcacheTriage_DriverPackages_Output.csv
      <stamp>_AmcacheTriage_DevicePnps_Output.csv
      <stamp>_AmcacheTriage_OldFormat_UnassociatedFileEntries_Output.csv
      <stamp>_AmcacheTriage_OldFormat_AssociatedFileEntries_Output.csv
      <stamp>_AmcacheTriage_OldFormat_ProgramEntries_Output.csv
      <stamp>_AmcacheTriage_Databases_UnassociatedFileEntries_Output.csv
      # ... one _Databases_<Name> file per hive dataset
      # ... plus a .json sibling for each, when --json is used
```

Each file is its dataset's default basename behind the run stamp. With `--csvf Host01.csv`,
the primary is `Host01.csv` verbatim and every other dataset is the primary's stem plus its
suffix: `Host01_AssociatedFileEntries.csv`, …, `Host01_OldFormat_ProgramEntries.csv`,
`Host01_Databases_UnassociatedFileEntries.csv`, …, `Host01_Databases_DevicePnps.csv`
(AmcacheParser's own `--csvf` names for the databases).

`unassociated_file_entries` is the one **primary** dataset (default basename
`AmcacheTriage_UnassociatedFileEntries_Output`) and it takes `--csvf`/`--jsonf` verbatim. The
other eighteen are **derived**: each appends a fixed suffix to the primary's stem
(`_AssociatedFileEntries`, `_ProgramEntries`, `_ShortCuts`, `_DriverBinaries`,
`_DeviceContainers`, `_DriverPackages`, `_DevicePnps`, `_OldFormat_UnassociatedFileEntries`,
`_OldFormat_AssociatedFileEntries`, `_OldFormat_ProgramEntries`, and `_Databases_<Name>`
for each of the eight hive datasets), the same stem+suffix
convention used elsewhere in the suite. The `_OldFormat_` suffixes are AmcacheParser's own
`--csvf` names for an upgraded hive's old entries.

### Output datasets and fields

#### ProgramEntries (from `Root\InventoryApplication`)

One row per installed-program subkey, 29 columns:

`ProgramId`, `KeyLastWriteTimestamp`, `Name`, `Version`, `Publisher`,
`InstallDateArpLastModified`, `InstallDate`, `InstallDateMsi`, `OSVersionAtInstallTime`,
`InstallDateFromLinkFile`, `BundleManifestPath`, `HiddenArp`, `InboxModernApp`, `Language`,
`ManifestPath`, `MsiPackageCode`, `MsiProductCode`, `PackageFullName`, `ProgramInstanceId`,
`RegistryKeyPath`, `RootDirPath`, `Type`, `Source`, `StoreAppType`, `UninstallString`,
`Manufacturer`, `KeyName`, `UserSid`, `MsiInstallDate`.

The last three are new in 2026.10: `KeyName` is the subkey name, `UserSid` the value of
that name, and `MsiInstallDate` a date rendered like `InstallDateMsi`.

The `ProgramId` → `Name` pairs collected here are what resolve `ApplicationName` on file
entries.

#### UnassociatedFileEntries / AssociatedFileEntries (from `Root\InventoryApplicationFile`)

One 27-column schema shared by both; rows go to `associated_file_entries` when the entry's
`ProgramId` matches a known `InventoryApplication` program, otherwise to
`unassociated_file_entries` with `ApplicationName` set to `"Unassociated"`. Columns:

`ApplicationName`, `ProgramId`, `FileKeyLastWriteTimestamp`, `SHA1`, `IsOsComponent`,
`FullPath`, `Name`, `FileExtension`, `LinkDate`, `ProductName`, `Size`, `Version`,
`ProductVersion`, `LongPathHash`, `BinaryType`, `IsPeFile`, `BinFileVersion`,
`BinProductVersion`, `Usn`, `Language`, `Description`, `OriginalFileName`, `Publisher`,
`Sha256`, `KeyName`, `AppxPackageFullName`, `AppxPackageRelativeId`.

The last six are new in 2026.10. `KeyName` is the subkey name (`<name>|<hash>`); the others
are the values of the same name. `Sha256` is empty in a hive (only the Windows 11 26H1
databases carry it).

Decoding details worth knowing:

- `SHA1` comes from the raw `FileId` value with its 4-character type prefix dropped and the
  remainder lowercased (`0006<40 hex>` → a 40-char lowercase SHA-1).
- `FileExtension` reproduces .NET's `Path.GetExtension` semantics against `FullPath`
  (falling back to `Name`), including its treatment of interior dots in directory segments —
  a `john.doe` path segment does not count as an extension.
- `Size` accepts `0x`-prefixed hex or decimal in the source value.
- `LinkDate` renders .NET's `DateTimeOffset.MinValue` literal
  (`0001-01-01T00:00:00.0000000Z`) when a non-empty value fails to parse.
- `IsOsComponent` / `IsPeFile` render as .NET-style `"True"`/`"False"` (source `"1"` = true).

#### ShortCuts (from `Root\InventoryApplicationShortcut`)

6 columns: `KeyName`, `LnkName`, `KeyLastWriteTimestamp`, `ShortcutTargetPath`,
`ShortcutAumid`, `ShortcutProgramId`. `LnkName` is the raw value data of the subkey's first
value (not matched by value name); the three 2026.10 columns are the values of the same name,
empty when the key lacks them.

#### DriverBinaries (from `Root\InventoryDriverBinary`)

20 columns: `KeyName`, `KeyLastWriteTimestamp`, `DriverTimeStamp`, `DriverLastWriteTime`,
`DriverName`, `DriverInBox`, `DriverIsKernelMode`, `DriverSigned`, `DriverCheckSum`,
`DriverCompany`, `DriverId`, `DriverPackageStrongName`, `DriverType`, `DriverVersion`,
`ImageSize`, `Inf`, `Product`, `ProductVersion`, `Service`, `WdfVersion`.

`DriverTimeStamp` decodes from Unix epoch seconds (values ≤ 0 render empty). `DriverId` has
its 4-character type prefix stripped without lowercasing — unlike DevicePnps' `DriverId`,
which is left raw.

#### DeviceContainers (from `Root\InventoryDeviceContainer`)

17 columns: `KeyName`, `KeyLastWriteTimestamp`, `Categories`, `DiscoveryMethod`,
`FriendlyName`, `Icon`, `IsActive`, `IsConnected`, `IsMachineContainer`, `IsNetworked`,
`IsPaired`, `Manufacturer`, `ModelId`, `ModelName`, `ModelNumber`, `PrimaryCategory`,
`State`.

#### DriverPackages (from `Root\InventoryDriverPackage`)

17 columns: `KeyName`, `KeyLastWriteTimestamp`, `Date`, `Class`, `Directory`, `DriverInBox`,
`Hwids`, `Inf`, `Provider`, `SubmissionId`, `SYSFILE`, `Version`, `ClassGuid`,
`DriverPackageStrongName`, `FlightIds`, `RecoveryIds`, `IsActive`. The last five (2026.10) are
raw value text; `IsActive` is `1`/`0` as stored, not `True`/`False`.

#### DevicePnps (from `Root\InventoryDevicePnp`)

25 columns: `KeyName`, `KeyLastWriteTimestamp`, `BusReportedDescription`, `Class`,
`ClassGuid`, `Compid`, `ContainerId`, `Description`, `DriverId`, `DriverPackageStrongName`,
`DriverName`, `DriverVerDate`, `DriverVerVersion`, `Enumerator`, `HWID`, `Inf`,
`InstallState`, `Manufacturer`, `MatchingId`, `Model`, `ParentId`, `ProblemCode`, `Provider`,
`Service`, `Stackid`, `DeviceState`, `InstallDate`, `FirstInstallDate`, `ExtendedInfs`,
`UpperClassFilters`, `LowerClassFilters`, `UpperFilters`, `LowerFilters`,
`DeviceInterfaceClasses`, `LocationPaths`. `DriverId` is raw here, not prefix-stripped. The
last ten (2026.10) are raw value text; the two dates are `MM-dd-yyyy`, not parsed.

### Old format (Windows 8)

A Windows 8/8.1 or Server 2012/2012 R2 hive keeps its inventory in two keys, read as
AmcacheParser 2026.10's `AmcacheOld` reads them:

- `Root\Programs\<ProgramID>`: one key per installed program, its values named `0`, `1`, … `18`, `Files`.
- `Root\File\<VolumeID>\<FileID>`: one key per file, its values named by hex numbers.

Programs are read first. A file whose `ProgramID` value is the key name of a program that
was read is **associated**: it goes to `_OldFormat_AssociatedFileEntries` with that program's
`ProgramName_0`. Any other file goes to `_OldFormat_UnassociatedFileEntries` with
`ProgramName` `Unassociated`. A key that AmcacheParser fails to parse is left out, as
AmcacheParser leaves it out:

- a **program** with a value `5`, `b`, `13`, `14`, `15`, `17` or `18` that is not a number,
  a `b` past year 9999, or a `Files` list with an entry that has no `@`. Its files then
  count as unassociated.
- a **file** with a value name that is not hex, a number value that is not a number of its
  type, a date out of range, or a key name that does not decode to an MFT reference.

A file without a `FullPath` (value `15`) is skipped silently.

#### OldFormat_UnassociatedFileEntries / OldFormat_AssociatedFileEntries

Both have the same 32 columns, in different orders: AmcacheParser orders them differently,
and so do we.

- Unassociated order: `ProgramName`, `ProgramID`, `VolumeID`, `VolumeIDLastWriteTimestamp`,
  `FileID`, `FileIDLastWriteTimestamp`, `SHA1`, `FullPath`, `FileExtension`,
  `MFTEntryNumber`, `MFTSequenceNumber`, `FileSize`, `FileVersionString`,
  `FileVersionNumber`, `FileDescription`, `SizeOfImage`, `PEHeaderHash`, `PEHeaderChecksum`,
  `BinProductVersion`, `BinFileVersion`, `LinkerVersion`, `BinaryType`, `IsLocal`,
  `GuessProgramID`, `Created`, `LastModified`, `LastModifiedStore`, `LinkDate`,
  `LanguageID`, `ProductName`, `CompanyName`, `SwitchBackContext`.
- Associated order: `ProgramName`, `ProgramID`, `ProductName`, `VolumeID`, `CompanyName`,
  `VolumeIDLastWriteTimestamp`, `FileID`, `FileIDLastWriteTimestamp`, `SHA1`, `FullPath`,
  `FileExtension`, `MFTEntryNumber`, `MFTSequenceNumber`, `FileSize`, `FileVersionString`,
  `FileVersionNumber`, `FileDescription`, `SwitchBackContext`, `SizeOfImage`,
  `PEHeaderHash`, `PEHeaderChecksum`, `BinProductVersion`, `BinFileVersion`,
  `LinkerVersion`, `BinaryType`, `IsLocal`, `GuessProgramID`, `Created`, `LastModified`,
  `LastModifiedStore`, `LinkDate`, `LanguageID`.

| Column | Comes from |
|---|---|
| `ProgramName` | The associated program's `ProgramName_0`, or `Unassociated` |
| `ProgramID` | Value `100` |
| `VolumeID`, `VolumeIDLastWriteTimestamp` | The volume key's name and last-write time |
| `FileID`, `FileIDLastWriteTimestamp` | The file key's name and last-write time |
| `SHA1` | Value `101`, its first 4 characters dropped, lowercased |
| `FullPath` | Value `15` |
| `FileExtension` | `FullPath`'s extension, as Windows' `Path.GetExtension` |
| `MFTEntryNumber`, `MFTSequenceNumber` | The file key's name, padded to 8 with `0`: the first 4 characters with trailing `0`s trimmed are the sequence, the rest the entry, both hex |
| `ProductName`, `CompanyName`, `FileVersionNumber`, `SwitchBackContext`, `FileVersionString` | Values `0`, `1`, `2`, `4`, `5` |
| `LanguageID`, `FileSize`, `SizeOfImage`, `PEHeaderChecksum` | Values `3`, `6`, `7`, `9`; empty when absent |
| `PEHeaderHash`, `FileDescription` | Values `8`, `c` |
| `BinProductVersion`, `BinFileVersion`, `LinkerVersion`, `BinaryType`, `IsLocal`, `GuessProgramID` | Values `a`, `b`, `d`, `10`, `16`, `106`; `0` when absent |
| `LinkDate` | Value `f`, Unix seconds |
| `LastModified`, `Created`, `LastModifiedStore` | Values `11`, `12`, `17`, FILETIMEs (`0` is 1601-01-01) |

#### OldFormat_ProgramEntries

22 columns: `ProgramID`, `LastWriteTimestamp`, `ProgramName_0`, `ProgramVersion_1`,
`VendorName_2`, `InstallDateEpoch_a`, `UnknownGuid_10`, `InstallDateEpoch_b`,
`LanguageCode_3`, `UnknownGuid_12`, `InstallSource_6`, `UninstallGuid_11`,
`UninstallRegistryKey_7`, `UnknownDword_5`, `PathsList_d`, `UnknownDword_13`,
`UnknownDword_14`, `UnknownDword_15`, `UnknownBytes_16`, `UnknownQWord_17`,
`UnknownDword_18`, `UninstallGuid_f`.

| Column | Comes from |
|---|---|
| `ProgramID`, `LastWriteTimestamp` | The program key's name and last-write time |
| `<Name>_<n>` | The value named `<n>` (`ProgramName_0` is value `0`, `PathsList_d` value `d`, and so on) |
| `InstallDateEpoch_a`, `InstallDateEpoch_b` | Values `a`, `b`, Unix seconds; empty when 0 or less. An `a` that is not a date is left empty; a `b` that is not one drops the program |
| `UnknownDword_13` | The last of values `13`, `14`, `15`: AmcacheParser assigns all three to this column, so `UnknownDword_14` and `UnknownDword_15` are always `0` |
| `UnknownBytes_16` | Value `16`'s bytes as `0x` plus uppercase hex; `0x` when absent |

The `Files` value (the program's `<volume>@<file>` list) is checked but not output, as in
AmcacheParser.

### Compatibility with AmcacheParser

Compatible with Eric Zimmerman's AmcacheParser **2026.10.0** in `-i` mode, column for column,
for the new format, the old (`_OldFormat`) format and the eight typed `_Databases` datasets
(Windows 11 26H1 `Inventory*.db`), and for its `_Databases` other-table and `Metadata`
outputs. Row decode
fidelity is checked against a captured AmcacheParser oracle; every row AmcacheTriage emits
must match an oracle row across all columns, with timestamps compared at whole-second
precision since AmcacheParser's default `--dt` is `yyyy-MM-dd HH:mm:ss` while AmcacheTriage
renders 7-digit ISO 8601 `…Z`. The old format is checked against AmcacheParser on the
DFIRArtifactMuseum Windows Server 2012 R2 hive: all 2 unassociated, 134 associated and 3
program rows match. The databases are checked against AmcacheParser on synthetic
`Inventory*.db` files (five schemas are Windows 11 26H2's per AmcacheParser's
test data, four of them typed databases plus `InventoryInstaller`, and the other three typed
databases are synthetic): every row of all eight typed datasets matches, and so does every row
of the `InventoryInstaller`, `ExtraTable` and `Metadata` (10 rows) other-table outputs, in order.
