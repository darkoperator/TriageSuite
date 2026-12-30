# SrumETriage

**Use SrumETriage to see how many bytes each application sent and received, per user, per hour,
for the last 30–60 days — the artifact that turns "we think data left" into a number.**

SRUM (System Resource Usage Monitor) is a Windows subsystem that periodically snapshots
per-application network, CPU, disk, energy, and notification activity into an ESE database at
`%SystemRoot%\System32\sru\SRUDB.dat`. Nothing else on a Windows host quantifies exfiltration
volume attributable to a specific binary and a specific user. SrumETriage parses that database
directly — no live ESE engine needed — into up to eleven datasets, resolving SRUM's internal integer app
and user references back to executable paths and usernames.

## What it's for

- **Quantifying exfiltration.** `BytesSent` per application per user, over a 30–60 day retention
  window. A browser or a `curl.exe` with gigabytes of `BytesSent` is the finding.
- **Attributing network activity to a binary.** SRUM names the executable, so you learn *which
  program* moved the data, not just that the host was busy.
- **Attributing it to a user.** `Sid`/`UserName` per record. With a SOFTWARE hive available, SIDs
  resolve to usernames automatically.
- **Proving execution when nothing else did.** A SRUM record for an executable is execution
  evidence in its own right, and SRUM covers a longer window than Prefetch on a busy host.
- **Off-hours activity.** SRUM's periodic snapshots (roughly hourly) let you see activity at 3
  a.m. that no logon record explains.
- **Which network it happened on.** `InterfaceType`, `L2ProfileId`, and the connection tables
  distinguish wired from Wi‑Fi from mobile broadband — and a VPN interface stands out.
- **Connection duration.** `ConnectedTime` and `ConnectStartTime` for how long a program held a
  connection.
- **Foreground/background split.** `AppResourceUseInfo` separates foreground from background I/O
  and CPU, which distinguishes a user actively working from a process running unattended.
- **Notification volume.** `PushNotifications` with payload sizes and network types.
- **Laptop power state.** `EnergyUsage` — charge level, AC/DC time, discharge — which tells you
  when the machine was plugged in, on battery, or in connected standby.

For a ready-made exfiltration rollup — daily volume totals, hourly fingerprints, and off-hours
sessions derived from this output — see the companion tool **SrumNetTriage**.

**Applies to:** Windows 8 and later (SRUM was introduced in Windows 8), through Windows 11 and
Server 2025. SrumETriage supports the modern ESE revision-300 page layout used by Windows 11 24H2
and Server 2025 as well as the older revisions. A SRUDB using an ESE revision newer than any the
parser supports is skipped with a warning rather than parsed into partial or incorrect records.

## Quick start

One database:

```
SrumETriage -f /mnt/triage/C/Windows/System32/sru/SRUDB.dat --csv ./out
```

Whole capture, CSV and NDJSON:

```
SrumETriage -d /mnt/triage --csv ./out --json ./out
```

**The run you actually want** — name the SOFTWARE hive so SIDs resolve to usernames:

```
SrumETriage -d /mnt/triage --csv ./out --software /mnt/triage/C/Windows/System32/config/SOFTWARE
```

Pretty JSON, replacing a prior run's output:

```
SrumETriage -d /mnt/triage --json ./out --pretty --overwrite
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

| File | Location | Why |
|---|---|---|
| `SRUDB.dat` | `C:\Windows\System32\sru\SRUDB.dat` | The database itself |
| `SOFTWARE` hive | `C:\Windows\System32\config\SOFTWARE` | SID → username resolution via `ProfileList` |

When `--software` is not given, SrumETriage walks the ancestors of the SRUDB path looking for a
sibling `.../Windows/System32/config/SOFTWARE` (or `Software`) hive in the same capture subtree.
If no hive is found, or a hive is found but a SID has no matching `ProfileList` entry, the `Sid`
is emitted as-is with an empty `UserName`. **Collect the SOFTWARE hive** — a table of raw SIDs is
markedly less useful than one with names. The hive is read as it is: its transaction logs are
not replayed and a dirty hive (the usual state of a live collection) draws no warning, as
SrumECmd 2026.10 reads it.

### Collect the whole `sru` folder, logs included

Collect everything in `C:\Windows\System32\sru\`, not only `SRUDB.dat`:

| File | Contents |
|---|---|
| `SRUDB.dat` | The database |
| `SRU.log`, `SRU<hex>.log`, `SRUtmp.log` | ESE transaction logs: changes not yet written into `SRUDB.dat` |
| `SRU.chk` | Checkpoint: how far the logs have been applied to the database |
| `SRUDB.jfm`, `SRUres*.jrs` | Flush map and reserve logs ESE keeps next to the database |

The KAPE-style SRUM target behind this repo's captures does take the whole folder. Keep it that
way if you customize the collection. Why the logs matter:

- **The database is open while Windows runs.** The Diagnostic Policy Service keeps `SRUDB.dat`
  open, so a live collection copies it mid-write and it is *dirty* (not cleanly shut down).
- **Recent activity may exist only in the logs.** SRUM buffers in memory and flushes roughly
  hourly; ESE then writes each change to the transaction log first and into `SRUDB.dat` later.
  The newest usage records can be in `SRU*.log` and nowhere else.
- **Without the logs a dirty database can only be repaired, not recovered.** Microsoft's ESE
  engine (which SrumECmd and `esentutl` use) needs the logs and checkpoint to replay those
  changes. Without them its only option is `esentutl /p`, which makes the file openable by
  discarding whatever it cannot reconcile.
- **SrumETriage does not replay logs.** It reads the pages of `SRUDB.dat` as they are and warns
  that the database is dirty, so changes that only reached the logs are missing from its output.

With the logs collected you can recover a clean copy first and then parse that. On Windows,
working on a **copy** of the folder:

```
cd <copy of the sru folder>
esentutl /r SRU /l . /s . /d .
esentutl /mh SRUDB.dat
```

`/mh` should then report `State: Clean Shutdown`, and SrumETriage and SrumECmd both read the
complete data from the recovered copy. The host running `esentutl` must be at least as new as
the one the database came from (a Windows 10 `esent.dll` cannot open a Windows 11 or Server 2025
database). Never run recovery against the original evidence: it rewrites the database and logs.

Recovery can still fail even with the folder complete, for example when the log generations the
checkpoint asks for were already recycled when the copy was taken. `esentutl /ml SRU.log` and
`esentutl /mk SRU.chk` show what the logs contain and what the checkpoint expects. SrumETriage
still reads such a database, with the dirty warning.

Two more collection notes:
- **Retention is 30–60 days**, and varies. SRUM ages data out; there is no setting you can read
  to know exactly how far back this database goes. Check the oldest `Timestamp` you see.

## Reading the output

Seven datasets on every system, plus four more on servers that have the newer providers
(below). Every one shares a common identity prefix resolved from the SRUDB's own
`SruDbIdMapTable` plus (optionally) the SOFTWARE hive:

- `ExeInfo` / `ExeInfoDescription` / `ExeTimestamp` — which executable the record belongs to.
- `SidType` / `Sid` / `UserName` — who. `SidType` is the well-known-SID classification
  (`LocalSystem`, `Administrator`, `UnknownOrUserSid`, …); `UserName` is populated only when a
  SOFTWARE hive's `ProfileList` resolves the SID.
- `Timestamp` — when SRUM took the snapshot.

### NetworkUsages — start here

**This is the exfiltration dataset.** One row per application per snapshot interval, with
`BytesSent` and `BytesReceived`.

How to work it:

1. Sum `BytesSent` grouped by `ExeInfo` and `UserName`. The top of that list is your suspect
   list.
2. Sort by `Timestamp` and look at the shape over time — a single large burst reads very
   differently from a steady trickle.
3. Check `InterfaceType` and `L2ProfileId` for which network carried it.
4. Filter out expected heavy talkers (backup agents, Windows Update, OneDrive) *knowingly*, not
   by reflex — those are also how data leaves.

### NetworkConnections

`ConnectedTime` and `ConnectStartTime` per application and interface — how long a program held a
network connection, and when it started. Pairs with NetworkUsages: one gives volume, the other
duration.

### AppResourceUseInfo

Per-application CPU (`ForegroundCycleTime` / `BackgroundCycleTime`), disk I/O
(`Foreground`/`BackgroundBytesRead`/`Written`, read/write operation counts, flushes), context
switches, and `FaceTime` (time the app was in front of the user).

The foreground/background split is the analytic value: heavy **background** I/O from a process
the user was not interacting with is the profile of an automated collection or encryption
routine. Large `BackgroundBytesRead` across a short window is what mass file-reading looks like.

### AppTimelineProvider

`EndTime` and `DurationMs` per application — how long applications ran — plus the seconds
each spent in focus, receiving keyboard/mouse input, holding the display on, and playing or
recording audio. A straightforward application-usage timeline.

### vfuprov

Per-app foreground-usage windows: `StartTime`, `EndTime`, `Flags`, and a computed `Duration`.
Another angle on "what was the user actually doing, and for how long".

### ProcessorTime, SizeInBytes, TotalUsed, NetworkBytes (servers)

Four newer SRUM providers seen on Windows Server 2022 and 2025. Microsoft does not document
what they measure, so — like SrumECmd — the datasets are named after their columns:
`ProcessorTime`; `SizeInBytes`; `Total` and `Used`; `BytesInBound`, `BytesOutBound` and
`BytesTotal`. Each is written only when its table has rows, which on most systems it does not.
`NetworkBytes` is the one to reach for on a server: per-app inbound/outbound byte counts where
`NetworkUsages` is often empty.

### PushNotifications

`NetworkType`, `NotificationType`, `PayloadSize` per application. Volume and shape, not content —
for content, see the `wpndatabase.db` map in SQLETriage.

### EnergyUsage

Battery and power state: `ChargeLevel`, `CycleCount`, `DesignedCapacity`,
`FullChargedCapacity`, AC/DC active time, discharge time, and connected-standby equivalents.
Rows from the base and long-term tables are merged, distinguished by `IsLt`. Useful for
establishing whether a laptop was plugged in, on battery, or asleep at a given time — which
sometimes contradicts a story about where the machine was.

### Pivots that pay off

- **`ExeInfo` → AmcacheTriage / PETriage / AppCompatTriage.** Hash the binary, and corroborate
  execution.
- **`Sid` → RETriage `ProfileList`.** When you did not pass `--software`, this is the manual
  lookup.
- **`Timestamp` window → EvtxTriage.** Find the logon session behind the traffic.
- **`BytesSent` spike → BrowserTriage, MFTriage `$J`, RBTriage.** What was uploaded, where it was
  staged, and what was deleted afterwards.
- **Whole output → SrumNetTriage.** The rollup tool that turns these rows into daily volumes,
  hourly fingerprints, and off-hours sessions.

## Gotchas you will hit

- **SRUM is periodic, not real-time.** Records are hourly-ish snapshots, so a single row covers
  an interval, not an instant. Do not read a `Timestamp` as the moment of a transfer.
- **Byte counts are per interval and approximate.** They are Windows' own accounting, intended
  for resource management rather than forensics. Use them for magnitude and comparison, not as an
  exact ledger.
- **Retention is limited and variable** (roughly 30–60 days). Nothing in the database tells you
  the configured retention.
- **No `UserName` without a SOFTWARE hive.** You get the raw `Sid` and an empty `UserName`.
- **`ProfileName` is always empty**, in both network datasets — no network-profile-name map is
  resolved. Use `L2ProfileId` and `InterfaceType` instead.
- **SRUM does not record destinations.** No remote IPs, no hostnames, no ports. It tells you
  *how much* and *by which program*, never *to where*. Pair it with firewall logs, proxy logs, or
  NetFlow for the other half.
- **Sentinel `-1` values are meaningful.** In `EnergyUsage`, a column that does not exist in one
  of the two merged source tables is emitted as `-1` (or an empty `EventTimestamp`), matching
  SrumECmd. That is "not applicable", not a real value.
- **No dataset for unknown providers.** The eleven datasets SrumECmd 2026.10 writes are wired
  up; there is no separate `VpnConnection` or generic unknown-provider dataset.
- **`vfuprov`'s `Duration` format is an approximation** of CsvHelper's default `TimeSpan`
  serialization, pending further fixture reconciliation.
- **A newer ESE revision means no output at all.** By design: a warning and a skip, rather than
  partial records.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover SRUDB.dat files under this directory
-f, --file <FILE>             Explicit SRUDB.dat file (repeatable)
```

Output — at least one required:

```
--csv <DIR>                   Write CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
--overwrite                   Replace existing output files
--nested-output               Preserve the legacy nested output layout under <root>/<ToolName>/<identity>/
```

SrumETriage-specific:

```
--software <PATH>             Path to a SOFTWARE hive for SID->username resolution
                               (overrides the auto-located hive in the SRUDB's capture
                               subtree)
```

Diagnostics:

```
--debug                       Emit debug-level diagnostics to stderr
```

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/SystemActivity/`:

| File | Contents |
|---|---|
| `<stamp>_SrumETriage_results_NetworkUsages.csv` | one row per network usage record |
| `<stamp>_SrumETriage_results_NetworkConnections.csv` | derived dataset |
| `<stamp>_SrumETriage_results_AppResourceUseInfo.csv` | derived dataset |
| `<stamp>_SrumETriage_results_PushNotifications.csv` | derived dataset |
| `<stamp>_SrumETriage_results_EnergyUsage.csv` | derived dataset |
| `<stamp>_SrumETriage_results_AppTimelineProvider.csv` | derived dataset |
| `<stamp>_SrumETriage_results_vfuprov.csv` | derived dataset |
| `<stamp>_SrumETriage_results_ProcessorTime.csv` | derived dataset, only when it has rows |
| `<stamp>_SrumETriage_results_SizeInBytes.csv` | derived dataset, only when it has rows |
| `<stamp>_SrumETriage_results_TotalUsed.csv` | derived dataset, only when it has rows |
| `<stamp>_SrumETriage_results_NetworkBytes.csv` | derived dataset, only when it has rows |

No `PerUser/` directory and no `TriageUser` column: SrumETriage is system-scoped, because the
SRUDB is a single machine-wide database. Per-record user attribution is carried in the
`UserName`/`Sid` columns of each row instead of in the output path.

Standalone with `--nested-output`:

```
<out>/
  SrumETriage/
    system/
      SrumETriage_NetworkUsages_Output.csv
      SrumETriage_NetworkConnections_Output.csv
      SrumETriage_AppResourceUseInfo_Output.csv
      SrumETriage_PushNotifications_Output.csv
      SrumETriage_EnergyUsage_Output.csv
      SrumETriage_AppTimelineProvider_Output.csv
      SrumETriage_vfuprov_Output.csv
      SrumETriage_ProcessorTime_Output.csv      (only when the table has rows; likewise below)
      SrumETriage_SizeInBytes_Output.csv
      SrumETriage_TotalUsed_Output.csv
      SrumETriage_NetworkBytes_Output.csv
```

Without `--nested-output`, the flat naming mode appends an identity suffix (e.g.
`SrumETriage_NetworkUsages_Output_system.csv`) directly under the chosen `--csv`/`--json` root
rather than nesting per-tool folders.

### Output datasets and fields

Every dataset shares a common identity/app prefix resolved from the SRUDB's `SruDbIdMapTable`
plus (optionally) a SOFTWARE hive: `ExeInfo`/`ExeInfoDescription`/`ExeTimestamp` from the app id,
and `SidType`/`Sid`/`UserName` from the user id.

#### NetworkUsages — ESE table `{973F5D5C-1D90-4944-BE8E-24B94231A174}`

- `Id`, `Timestamp`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`, `SidType`, `Sid`,
  `UserName`, `UserId`, `AppId`
- `BytesReceived`, `BytesSent`
- `InterfaceLuid`, `InterfaceType` (interface-type enum name decoded from bytes 6–7 of the LUID;
  unrecognized codes fall back to the raw numeric value), `L2ProfileFlags`, `L2ProfileId`,
  `ProfileName` (currently always empty — no network-profile-name map is resolved)

#### NetworkConnections — ESE table `{DD6636C4-8929-4683-974E-22C046A43763}`

- `Id`, `Timestamp`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`, `SidType`, `Sid`,
  `UserName`, `UserId`, `AppId`
- `ConnectedTime`, `ConnectStartTime` (decoded from a Windows FILETIME)
- `InterfaceLuid`, `InterfaceType`, `L2ProfileFlags`, `L2ProfileId`, `ProfileName` (always empty,
  same as NetworkUsages)

#### AppResourceUseInfo — ESE table `{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}`

- `Id`, `Timestamp`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`, `SidType`, `Sid`,
  `UserName`, `UserId`, `AppId`
- `BackgroundBytesRead`, `BackgroundBytesWritten`, `BackgroundContextSwitches`,
  `BackgroundCycleTime`, `BackgroundNumberOfFlushes`, `BackgroundNumReadOperations`,
  `BackgroundNumWriteOperations`
- `FaceTime`
- `ForegroundBytesRead`, `ForegroundBytesWritten`, `ForegroundContextSwitches`,
  `ForegroundCycleTime`, `ForegroundNumberOfFlushes`, `ForegroundNumReadOperations`,
  `ForegroundNumWriteOperations`

#### PushNotifications — ESE table `{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}`

- `Id`, `Timestamp`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`, `SidType`, `Sid`,
  `UserName`, `UserId`, `AppId`
- `NetworkType`, `NotificationType`, `PayloadSize`

#### EnergyUsage — ESE tables `{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}` (base) and `…LT` (long-term)

Rows from both the base and "LT" tables are merged into a single dataset, distinguished by `IsLt`.
Where a column does not exist in one of the two source tables it is emitted as `-1` (or an empty
timestamp for `EventTimestamp`) rather than omitted, matching SrumECmd. Base-table row IDs that
collide with an already-emitted LT-table ID are renumbered, mirroring SrumECmd's merge logic.

- `Id`, `Timestamp`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`, `SidType`, `Sid`,
  `UserName`, `UserId`, `AppId`
- `IsLt` (`"True"`/`"False"`), `ConfigurationHash`, `EventTimestamp` (LT rows: empty),
  `StateTransition` (LT rows: `-1`), `ChargeLevel` (LT rows: `-1`), `CycleCount`,
  `DesignedCapacity`, `FullChargedCapacity`
- `ActiveAcTime`, `ActiveDcTime`, `ActiveDischargeTime`, `ActiveEnergy` (base-table rows: `-1`)
- `CsAcTime`, `CsDcTime`, `CsDischargeTime`, `CsEnergy` (base-table rows: `-1`)

#### AppTimelineProvider — ESE table `{5C8CF1C7-7257-4F13-B223-970EF5939312}`

- `Id`, `Timestamp`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`, `SidType`, `Sid`,
  `UserName`, `UserId`, `AppId`
- `EndTime` (decoded from a Windows FILETIME), `DurationMs`
- `InFocusS`, `PsmForegroundS`, `UserInputS`, `KeyboardInputS`, `MouseInputS`,
  `DisplayRequiredS`, `AudioInS`, `AudioOutS`: seconds the app spent in each state
  during the interval (SrumECmd 2026.10). Empty when the cell is NULL or the
  database predates the column.

#### vfuprov — ESE table `{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}`

VFU provider activity (per-app foreground-usage/duration windows).

- `Id`, `Timestamp`, `UserId`, `AppId`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`,
  `SidType`, `Sid`, `UserName`
- `StartTime`, `EndTime` (both decoded from Windows FILETIME values)
- `Flags`
- `Duration` — computed as `EndTime - StartTime`, formatted as a .NET `TimeSpan`-style string
  (`[-]hh:mm:ss[.fffffff]`, or `[-]d.hh:mm:ss[.fffffff]` when the span covers one or more full
  days). This format approximates CsvHelper's default `TimeSpan` serialization pending further
  fixture reconciliation.

#### ProcessorTime, SizeInBytes, TotalUsed, NetworkBytes — the newer providers

Tables `{DC3D3B50-BB90-5066-FA4E-A5F90DD8B677}` (ProcessorTime),
`{841A7317-3805-518B-C2EA-AD224CB4AF84}` (SizeInBytes),
`{17F4D97B-F26A-5E79-3A82-90040A47D13D}` (TotalUsed) and
`{EEE2F477-0659-5C47-EF03-6D6BEFD441B3}` (NetworkBytes). Each emits the common prefix
(`Id`, `Timestamp`, `ExeInfo`, `ExeInfoDescription`, `ExeTimestamp`, `SidType`, `Sid`,
`UserName`, `UserId`, `AppId`) followed by its own Int64 columns, 0 when a column is missing:

- ProcessorTime: `ProcessorTime`
- SizeInBytes: `SizeInBytes`
- TotalUsed: `Total`, `Used`
- NetworkBytes: `BytesInBound`, `BytesOutBound`, `BytesTotal`

A dataset is written only when its table has rows (SrumECmd 2026.10 does the same).

There is no separate `VpnConnection` or generic unknown-provider dataset.

### Compatibility with SrumECmd

Compatible with Eric Zimmerman's SrumECmd — fixtures were verified, including the modern ESE
revision-300 layout. Field order in each dataset matches SrumECmd's declared column order, and
SID-resolution logic (SID type classification, username lookup) mirrors SrumECmd's behaviour, so
CSV/JSON output lines up column-for-column.
