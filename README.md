# TriageSuite

```
──[ NORMAL DIAGNOSTICS ]──/▄╗▀═══════════/\▄▄_/▀\▄──────[ ALERT: INVESTIGATION ACTIVE ]───
  ████████╗██████╗ ██╗ █████╗  ██████╗ ███████╗   ███████╗██╗   ██╗██╗████████╗███████╗
  ╚══██╔══╝██╔══██╗██║██╔══██╗██╔════╝ ██╔════╝   ██╔════╝██║   ██║██║╚══██╔══╝██╔════╝
     ██║   ██████╔╝██║███████║██║  ███╗█████╗     ███████╗██║   ██║██║   ██║   █████╗
     ██║   ██╔══██╗██║██╔══██║██║   ██║██╔══╝     ╚════██║██║   ██║██║   ██║   ██╔══╝
     ██║   ██║  ██║██║██║  ██║╚██████╔╝███████╗   ███████║╚██████╔╝██║   ██║   ███████╗
     ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚══════╝ ╚═════╝ ╚═╝   ╚═╝   ╚══════╝
  ══════════════════════════════════════════════════════════════════════════════════════
  ├── PROJECT: TRIAGE SUITE        ├── STATUS: COMPROMISED HOST ASSESSMENT
  └── ENGINE:  DFIR Core v0.4.0    └── TELEMETRY: ACTIVE & STREAMING
```

*(Printed in color at the start of every `TriageSuite run`.)*

<!-- At release: in the next line, replace docs/WALKTHROUGH.md with FILM_URL, the film's address, and delete this
     comment. See walkthrough/RELEASE.md. -->
[![A short loop: Setup installs Hayabusa and Takajo, one command processes a capture, and OxideLens shows the finished timeline](docs/media/walkthrough-loop.gif)](docs/WALKTHROUGH.md)

**New here?** [From a capture to a timeline](docs/WALKTHROUGH.md) goes through one case step by step, with and without an
AI agent.

This project is a collection of Rust command-line forensic parsers for Velociraptor Windows triage captures. They all produce output compatible with Eric Zimmerman tools, given that they have become kind of a industry standard, I wanted to ensure workflows stayed the same with little to no changes. All timestamps are ISO 8601 UTC (`2024-06-29T00:05:00.1234567Z`) regardless of how the source artifact stores them; this is a lesson I learned from working over 50 IR engagements each year, having all timestamps in UTC just makes life easier.


**Author:** Carlos (DarkOperator) Perez <carlos_perez@darkoperator.com>

---

## Installing

Get the installer for your system from the
[releases page](https://github.com/darkoperator/TriageSuite/releases):

| System | Installer |
|---|---|
| Windows x64 | `TriageSuite-<version>-windows-x64-setup.exe` |
| macOS, Apple silicon | `TriageSuite-<version>-macos-arm64.pkg` |

It installs every tool below, `TriageSuite` and OxideLens (the app, and its `oxidelens` command line),
and puts the command-line tools on `PATH`. It then downloads [Hayabusa and Takajo](#external-tools-hayabusa-and-takajo)
for you; if that does not work, the rest is still installed, and you can do it later with
`TriageSuite tools install`. In a new terminal:

```bash
TriageSuite --version
TriageSuite tools status
```

**Windows:** the installer is not signed, so SmartScreen may stop it with "Windows protected your PC".
Choose **More info**, then **Run anyway**. To check the download first, compare
`Get-FileHash <file>` with the `.sha256` file beside it on the releases page.

[docs/INSTALL.md](docs/INSTALL.md) has what goes where, upgrading, uninstalling, machines without a
network, and building the installers.

**Other systems, or without an installer:** the release archives hold the command-line tools for Linux,
Windows and macOS, without OxideLens. Unpack one and put its folder on `PATH`. Or [build from source](#build).

---

## Tools

Each tool has a full reference doc under [`docs/tools/`](docs/tools/) — flags, output layout,
exact output fields, target Windows versions, and worked examples. This README covers build
instructions, the orchestrator, and cross-tool notes; the per-tool docs are the detailed
reference.

| Tool | Description | Reference |
|---|---|---|
| PETriage | Windows Prefetch parser; compatible output with PECmd, verified against reference fixtures | [docs/tools/PETriage.md](docs/tools/PETriage.md) |
| JLETriage | Windows Jump List parser; compatible output with JLECmd, verified across all three captures | [docs/tools/JLETriage.md](docs/tools/JLETriage.md) |
| LETriage | Windows Shell Link (`.lnk`) parser; compatible output with LECmd, verified across all three captures | [docs/tools/LETriage.md](docs/tools/LETriage.md) |
| RBTriage | Windows Recycle Bin parser; compatible output with RBCmd, verified against reference fixtures | [docs/tools/RBTriage.md](docs/tools/RBTriage.md) |
| RETriage | Windows Registry parser; compatible output with RECmd, verified across all three captures | [docs/tools/RETriage.md](docs/tools/RETriage.md) |
| SBETriage | Windows shellbags parser; compatible output with SBECmd, verified against the SBECmd net9 binary | [docs/tools/SBETriage.md](docs/tools/SBETriage.md) |
| SQLETriage | Map-driven SQLite artifact parser; map-format-compatible with SQLECmd (93 bundled maps: browsers, sync clients, Windows Search, more); opt-in orchestrator tool | [docs/tools/SQLETriage.md](docs/tools/SQLETriage.md) |
| SrumETriage | SRUM (`SRUDB.dat`) parser; compatible output with SrumECmd, including ESE revision 300 | [docs/tools/SrumETriage.md](docs/tools/SrumETriage.md) |
| SumETriage | System Usage Monitor parser; compatible output with SumECmd, including ESE revision 300 (server role & licensing tracking, not "Setup & Execution Monitor") | [docs/tools/SumETriage.md](docs/tools/SumETriage.md) |
| WxTTriage | Windows Timeline (`ActivitiesCache.db`) parser; compatible output with WxTCmd (not "Windows XTension") | [docs/tools/WxTTriage.md](docs/tools/WxTTriage.md) |
| EvtxTriage | Windows Event Log (`.evtx`) streaming parser, compatible maps format with EvtxECmd | [docs/tools/EvtxTriage.md](docs/tools/EvtxTriage.md) |
| MFTriage | Streaming `$MFT`, `$J`, `$Boot`, `$SDS`, `$I30` and `$LogFile` parser, with MFTECmd's `--dr`/`--de`/`--ds`/`--dd` dumps; compatible output with MFTECmd | [docs/tools/MFTriage.md](docs/tools/MFTriage.md) |
| AmcacheTriage | Amcache execution/inventory parser: new format, Windows 8 old format (`_OldFormat`) and the Windows 11 26H1+ `Inventory*.db` databases (`_Databases`); compatible output with AmcacheParser | [docs/tools/AmcacheTriage.md](docs/tools/AmcacheTriage.md) |
| AppCompatTriage | AppCompatCache/ShimCache parser, Windows XP through 11, with slack entries recovered; compatible output with AppCompatCacheParser | [docs/tools/AppCompatTriage.md](docs/tools/AppCompatTriage.md) |
| PcaTriage | Windows 11 Program Compatibility Assistant (`PcaAppLaunchDic`/`PcaGeneralDb`) parser; no Zimmerman equivalent | [docs/tools/PcaTriage.md](docs/tools/PcaTriage.md) |
| RecentFileCacheTriage | Windows 7 / Server 2008 R2 `RecentFileCache.bcf` parser with CRC check; compatible output with RecentFileCacheParser | [docs/tools/RecentFileCacheTriage.md](docs/tools/RecentFileCacheTriage.md) |
| LolTriage | Cross-references AmcacheTriage/AppCompatTriage/MFTriage/PETriage/RBTriage output against LOLDrivers and LOLRMM reference snapshots; no Zimmerman equivalent | [docs/tools/LolTriage.md](docs/tools/LolTriage.md) |
| SrumNetTriage | Rolls up SrumETriage's NetworkUsages/NetworkConnections output into per-day exfil-volume and per-hour-of-day activity tables; no Zimmerman equivalent | [docs/tools/SrumNetTriage.md](docs/tools/SrumNetTriage.md) |
| IISTriage | IIS W3C access logs and HTTP.sys HTTPERR logs, one row per request; no Zimmerman equivalent | [docs/tools/IISTriage.md](docs/tools/IISTriage.md) |
| TriageSuite | Orchestrator: runs every applicable tool over a capture in one command | [docs/tools/TriageSuite.md](docs/tools/TriageSuite.md) |
| TriageSuite trace | Traces one host through the event logs of several captures: who came in, what they ran, where they went next | [docs/tools/Trace.md](docs/tools/Trace.md) |
| OxideLens | Case workbench for the output of `run` and `trace`: a desktop app, and `oxidelens` for the command line | [OxideLens README](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/README.md) |
| BrowserTriage | Browser artifacts (Chromium + Firefox): history, downloads, cookies, autofill, bookmarks, login metadata, searches, extensions; no Zimmerman equivalent | [docs/tools/BrowserTriage.md](docs/tools/BrowserTriage.md) |
| Hayabusa | Optional external tool, installed with `TriageSuite tools install`; no Zimmerman equivalent | [docs/tools/Hayabusa.md](docs/tools/Hayabusa.md) |
| Takajo | Optional external tool, chained off Hayabusa's output; no Zimmerman equivalent | [docs/tools/Takajo.md](docs/tools/Takajo.md) |

---

## Build

Requires [Rust](https://rustup.rs/) 1.75 or later.

```bash
cargo build --release
# PETriage binary at: target/release/PETriage
```

---

## PETriage

Windows Prefetch parser. Two datasets matching PECmd's output: a main record per prefetch
file (27 fields) and a timeline of loaded resources. Prefetch format versions 17–31 (XP
through Windows 11) are supported, including MAM-compressed files.

```bash
PETriage -d /mnt/triage --csv ./out --json ./out
```

Full reference: [docs/tools/PETriage.md](docs/tools/PETriage.md) (flags, output layout, all 27+2 fields, more examples).

---

## LETriage

Windows Shell Link (`.lnk`) parser. Parses the full LNK structure — header, target IDs via
the shell-items engine, LinkInfo, StringData, and the distributed link TrackerDataBlock
(MAC + OUI vendor lookup). 27 output fields, column-compatible with LECmd. Adds NDJSON
output that LECmd does not provide.

```bash
LETriage -d /mnt/triage --csv ./out --json ./out
```

Full reference: [docs/tools/LETriage.md](docs/tools/LETriage.md) (flags, output layout, all 27 fields, more examples).

---

## JLETriage

Windows Jump List parser. Handles both Automatic Destinations (OLE compound file, DestList
+ embedded LNKs) and Custom Destinations (flat embedded-LNK sequence). Two datasets,
column-compatible with JLECmd's AutoCsvOut (44 columns) and CustomCsvOut (28 columns).

```bash
JLETriage -d /mnt/triage --csv ./out --json ./out
```

Full reference: [docs/tools/JLETriage.md](docs/tools/JLETriage.md) (flags, output layout, all 44+28 fields, more examples).

---

## RBTriage

Windows Recycle Bin parser. Handles `$I` records in v1 (pre-Windows 10) and v2 (Windows
10+) format, plus legacy INFO2 files. One record per deleted file, column-compatible with
RBCmd, adding JSON output that RBCmd does not provide.

```bash
RBTriage -d /mnt/triage --csv ./out --json ./out
```

Full reference: [docs/tools/RBTriage.md](docs/tools/RBTriage.md) (flags, output layout, fields, known limitations, more examples).

---

## RETriage

Windows Registry parser. Reads any hive (SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat, SAM,
SECURITY, DEFAULT, RegBack copies) via [notatin](https://github.com/strozfriedberg/notatin)
and produces a batch CSV plus per-plugin detail CSVs, column-compatible with RECmd's
DFIRBatch.reb profile (15 batch columns, 34 ported plugins).

```bash
RETriage -d /mnt/triage --csv ./out
```

Full reference: [docs/tools/RETriage.md](docs/tools/RETriage.md) (flags, search flags, the full 34-plugin table, 9 documented accepted deltas, more examples).

---

## SBETriage

Windows shellbags parser. Walks the `BagMRU`/`Bags` registry tree in NTUSER.DAT and
UsrClass.dat, reconstructs each shellbag's absolute path/timestamps/MRU ordering, and
emits a 19-column record model column-compatible with SBECmd.

```bash
SBETriage -d /mnt/triage --csv ./out --json ./out
```

Full reference: [docs/tools/SBETriage.md](docs/tools/SBETriage.md) (flags, supported hive types, all 19 columns, 11 documented accepted deltas, more examples).

---

## SQLETriage

Map-driven SQLite artifact parser: runs a named set of SQL queries (a "map") against a
matched SQLite database and emits one row per query result row, with output columns
determined by the query itself rather than a fixed schema. 93 maps ship bundled, in a
format directly compatible with — and syncable from — Eric Zimmerman's SQLECmd Maps
repository. Coverage spans browsers (Chromium/Edge/Firefox), sync clients (Dropbox,
Google Drive), the SQLite-based Windows Search index (`Windows.db`), and more. Excluded
from the orchestrator's default tool selection — opt in explicitly.

```bash
SQLETriage -d /mnt/triage --csv ./out
```

Full reference: [docs/tools/SQLETriage.md](docs/tools/SQLETriage.md) (flags, the `--sync`/`--hunt` model, bundled-map breakdown, more examples).

---

## SrumETriage

System Resource Usage Monitor (SRUM, `SRUDB.dat`) parser — an ESE database tracking
per-application network/CPU/energy usage, introduced in Windows 8. Parses 7 datasets
(network usage, network connections, app resource use, push notifications, energy usage,
app timeline provider, VFU provider), column-compatible with SrumECmd, including the
modern ESE revision-300 page layout (Windows 11 24H2 / Server 2025).

```bash
SrumETriage -f /mnt/triage/C/Windows/System32/sru/SRUDB.dat --csv ./out
```

Full reference: [docs/tools/SrumETriage.md](docs/tools/SrumETriage.md) (flags, all 7 datasets' fields, more examples).

---

## SumETriage

System Usage Monitor (SUM) parser — the Windows Server role-usage and licensing-tracking
database set (`SystemIdentity.mdb` + chained per-year `Current.mdb` files, ESE format),
used by Automated VM Activation on Windows Server 2012 and later. Column-compatible with
SumECmd, including the modern ESE revision-300 page layout (Server 2025).

```bash
SumETriage -f /mnt/triage/C/Windows/System32/LogFiles/Sum/SystemIdentity.mdb --csv ./out
```

Full reference: [docs/tools/SumETriage.md](docs/tools/SumETriage.md) (flags, dataset fields, more examples).

---

## PcaTriage

Windows 11 (22H2+) Program Compatibility Assistant parser. Reads `PcaAppLaunchDic.txt`
(last-launch-per-path for GUI programs started via Explorer) and the rotating
`PcaGeneralDb0.txt`/`PcaGeneralDb1.txt` pair (compatibility events: abnormal exits, shim
resolutions, blocked drivers). Two datasets; no Zimmerman equivalent. `ProgramId` joins
directly to Amcache's.

```bash
PcaTriage -d /mnt/triage --csv ./out --json ./out
```

Full reference: [docs/tools/PcaTriage.md](docs/tools/PcaTriage.md) (flags, both datasets' fields, more examples).

---

## RecentFileCacheTriage

Windows 7 / Server 2008 R2 `RecentFileCache.bcf` parser: the programs that ran since the
last `ProgramDataUpdater` pass, one row per stored path. The header CRC-32 is checked; a
mismatch or a damaged entry is a warning and the rows before it are still written.
Compatible output with RecentFileCacheParser 2026.10.1.

```bash
RecentFileCacheTriage -d /mnt/triage --csv ./out --json ./out
```

Full reference: [docs/tools/RecentFileCacheTriage.md](docs/tools/RecentFileCacheTriage.md) (flags, fields, compatibility notes).

---

## WxTTriage

Windows Timeline (`ActivitiesCache.db`) parser — a SQLite database that backed the Windows
Timeline feature shipped in the Windows 10 April 2018 Update (1803) and removed around
2004/20H2. Parses the Activity, ActivityOperation, and Activity_PackageId tables, column-
compatible with WxTCmd.

```bash
WxTTriage -d /mnt/triage --csv ./out
```

Full reference: [docs/tools/WxTTriage.md](docs/tools/WxTTriage.md) (flags, dataset fields, more examples).

---

## EvtxTriage

Windows Event Log (`.evtx`) parser — the modern binary-XML format introduced in Vista /
Server 2008. Streaming parser, 27-field base record schema matching EvtxECmd's CSV header
order, enriched via a maps corpus (468 maps bundled, syncable from EricZimmerman/evtx)
compatible with EvtxECmd's own map format.

```bash
EvtxTriage -d /mnt/triage --csv ./out
```

Full reference: [docs/tools/EvtxTriage.md](docs/tools/EvtxTriage.md) (flags, the maps/`--sync` model, all fields, more examples).

---

## MFTriage

NTFS `$MFT`, `$J` (UsnJrnl change journal), and `$Boot` streaming parser, compatible output
with MFTECmd. Every `$MFT`/file-listing record carries a `SourceFile` field, so multi-drive
captures (C: and D: both collected) stay distinguishable by drive.

```bash
MFTriage -d /mnt/triage --csv ./out --fl
```

Full reference: [docs/tools/MFTriage.md](docs/tools/MFTriage.md) (flags, all 4 datasets' fields — 34/7/13/17 columns — multi-drive handling, more examples).

---

## AmcacheTriage

New-format Amcache (`Amcache.hve`) execution/inventory parser — introduced Windows 8,
new-format schema roughly Windows 10 1607 and later. 8 datasets covering programs,
associated/unassociated files, shortcuts, drivers, and devices, compatible output with
AmcacheParser.

```bash
AmcacheTriage -f /mnt/triage/C/Windows/AppCompat/Programs/Amcache.hve --csv ./out
```

Full reference: [docs/tools/AmcacheTriage.md](docs/tools/AmcacheTriage.md) (flags, all 8 datasets' fields, more examples).

---

## AppCompatTriage

AppCompatCache / ShimCache parser — reads the binary cache value from a SYSTEM hive's
`Session Manager\AppCompatCache` key across every `ControlSet00N`. Supports the Windows
10/11 (`"10ts"`) binary layout; compatible output with AppCompatCacheParser. (RETriage also
has a generic `AppCompatCache` registry plugin reading the same value from a different
angle — see [docs/tools/AppCompatTriage.md](docs/tools/AppCompatTriage.md) for how the two relate.)

```bash
AppCompatTriage -f /mnt/triage/C/Windows/System32/config/SYSTEM --csv ./out
```

Full reference: [docs/tools/AppCompatTriage.md](docs/tools/AppCompatTriage.md) (flags, all 7 fields, more examples).

---

## IISTriage

IIS log parser: W3C access logs (`u_ex*.log`/`ex*.log` under `inetpub\logs\LogFiles\W3SVC<n>`)
and HTTP.sys `httperr*.log`. Columns are mapped from each `#Fields:` directive by name, so a
mid-file field change is handled, and unknown or custom fields are kept as JSON.

```bash
IISTriage -d /mnt/triage --csv ./out
```

Full reference: [docs/tools/IISTriage.md](docs/tools/IISTriage.md) (fields, value handling, more examples).

---

## TriageSuite

Orchestrator binary that auto-detects a forensic capture (Velociraptor collection, folder of
collections, or raw mounted directory tree) and runs every applicable TriageSuite parser
over it in one command — plus, optionally, the external tools Hayabusa and Takajo (below)
if they are installed. Manages per-host/per-tool output routing, bounded parallelism,
output formats (CSV or NDJSON), and produces a `run_manifest.json` chain-of-custody report.

```bash
TriageSuite run /mnt/triage --out ./results
TriageSuite run /mnt/triage --out ./results --only pe,evtx,mft --csv --jobs 2
TriageSuite run /mnt/triage --out ./results --config triage.toml --profile quick

# Collector .zip archives are taken directly — one, or a whole folder of them
TriageSuite run ./Collection-HOST1.zip --out ./results
TriageSuite run ./engagement-zips      --out ./results

# Check a capture without processing it (exit 0 valid, 3 invalid)
TriageSuite validate ./Collection-HOST1.zip

# Trace one host across all captures: who came in, what they ran, where they went next
TriageSuite trace ./engagement-zips --host HOST1 --out ./results
```

`run` exits 5 when an event log is so damaged that part of it could not be read. The rows that could be
read are written, and the run manifest and the process log name the file.

Archives are extracted to `<out>/_extracted/` and kept, so re-runs skip extraction; anything
that isn't a usable capture is reported and skipped rather than failing the run.

### Output layout

By default (`--layout velo`), output lands under one `Processed-<HOST>-<stamp>/` directory
per host, grouped by forensic category (`FileSystem`, `Registry`, `EventLogs`,
`SystemActivity`, `BrowserActivity`, `SQLiteArtifacts`) rather than by tool — matching
VeloProcessor's own shape:

```
<out>/
  Processed-<HOST>-<stamp>/
    CaseInfo/          # SysInfo report, source hash log, per-file SHA256 output hashes
    FileSystem/        # mft, pe, le, jle, rb, rfc
    Registry/          # re, sbe, amc, acc
    EventLogs/         # evtx, plus Individual/ per-channel exports, plus Hayabusa if enabled
    SystemActivity/    # srum, sum, wxt, pca
    BrowserActivity/   # browser
    ThreatHunting/     # Takajo's automagic tree, if enabled -- no in-process tool writes here
    process_logs/      # one log per tool that processed something
    Sessions/          # Timeline Explorer .tle_sess session files
    VeloResults/       # passthrough of the capture's own Velociraptor results/ directory
  run_manifest.json
```

A per-user tool's category-root CSV merges every identity and carries a trailing
`TriageUser` column; its `PerUser/[<Dataset>/]<file>_<user>.csv` siblings are Zimmerman-exact
(a dataset with a discriminator gets a directory level of its own under `PerUser/`). `--layout
native` instead writes the legacy `<out>/<HOST>/<Tool>/<identity>/` tree. Additional flags:
`--skip-hashes` (skip the SHA256 hashing above), `--no-individual` (skip EvtxTriage's
per-channel exports), `--start`/`--end` (ISO 8601 UTC time-range bounds, reaching event
logs (EvtxTriage, Hayabusa/Takajo), IIS logs and the MFTriage USN journal — every other tool
and dataset emits its full output regardless), and
`--no-validate` (skip the pre-flight capture-validation gate). Full detail, including the
exact `TriageUser` rule and every category's contents, is in
[docs/tools/TriageSuite.md](docs/tools/TriageSuite.md#output-layout).

Collecting the input: see [Collecting a capture](docs/tools/TriageSuite.md#collecting-a-capture-velociraptor-offline-collector)
for the minimum set of artifacts a Velociraptor offline collector should be configured with,
the artifact-to-parser mapping, and the companion files (registry transaction logs, the full
`Sum\` directory, the `SOFTWARE` hive for SRUM) that are easy to leave out.

Full reference: [docs/tools/TriageSuite.md](docs/tools/TriageSuite.md) (all flags, tool keys, progress/status behavior, output layout, the full `run_manifest.json` schema, exit codes, external-tool configuration, more examples).

Every run also emits a DuckDB view layer under `<out>/duckdb/` — typed, queryable views
over the CSV output, generated alongside `run_manifest.json`. See
[docs/DuckDB.md](docs/DuckDB.md) for the one-liner that gets you querying, the raw/typed
view pair, and the idiom for telling a missing value from a conversion failure.

---

## OxideLens

Case workbench for TriageSuite output. A case is one file that holds the runs of any number of hosts, the
reports of `TriageSuite trace` and loose CSV, TSV or XLSX files. Filter, search, group and stack the rows, find a value on
every host, mark rows, and build a timeline whose entries point to their evidence. The evidence itself is
never changed. The installers include it; the release archives do not.

```bash
oxidelens case new --name "Case 42" ./case42.case.duckdb
oxidelens --case ./case42.case.duckdb load run ./results      # the output of `TriageSuite run`
oxidelens --case ./case42.case.duckdb load trace ./results    # the reports of `TriageSuite trace`
oxidelens --case ./case42.case.duckdb attention               # damaged or missing evidence, first
```

The app does the same with **Load run…** and **Load trace…**. Load the runs before the trace. Each row of a
trace then opens the event records it was read from, and a link that rests on time alone is marked "time
only": a lead, not a fact. See the [OxideLens README](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/README.md), and for the app
[APP.md](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/docs/APP.md).

---

## External tools: Hayabusa and Takajo

```bash
TriageSuite tools install                      # latest releases, for the current user
TriageSuite run /mnt/triage --out ./results    # now also runs both; no config needed
```

TriageSuite can optionally invoke two independently-developed, third-party tools per host —
never TriageSuite parsers. Neither is required, and a run without them is otherwise unaffected.

- **[Hayabusa](docs/tools/Hayabusa.md)** — Yamato Security's EVTX Sigma-rule fast forensics
  timeline / threat-hunting scanner. Runs up to three times per host (CSV timeline, JSONL timeline
  and logon summary).
- **[Takajo](docs/tools/Takajo.md)** — Yamato Security's Hayabusa-results analyzer. Chains
  automatically off Hayabusa's JSONL output via its `automagic` mode.

`tools install` downloads both from Yamato Security's GitHub releases and checks each against the
SHA-256 GitHub publishes for it. Run it again to update. TriageSuite does not include or
redistribute them; they are under their own licences: Hayabusa RPL-1.5, its rules the Detection Rule
License 1.1, Takajo AGPL-3.0.

```bash
TriageSuite tools status                       # what a run would use; exit 3 without Hayabusa
TriageSuite tools update-rules                 # newer detection rules for Hayabusa
TriageSuite tools install --from hayabusa-4.5.2-win-x64.zip --from takajo-2.17.0-win-x64.zip   # no network
```

A `bin` in a config that is not the default (`"hayabusa"`, `"takajo"`) is used instead of the
installed binary; without either, `hayabusa` and `takajo` are looked up on `PATH`. The run manifest records which binary ran, and its version.
See [`TriageSuite tools`](docs/tools/TriageSuite.md#triagesuite-tools) for the folder used on each
OS, `TRIAGE_TOOLS_DIR`, `GITHUB_TOKEN`, proxies and offline installs.

Configure both via an optional TOML file and `--config <path> --profile <name>` on
`TriageSuite run`; disable either (even when configured on) with `--skip hayabusa,takajo`.
See [docs/tools/TriageSuite.md](docs/tools/TriageSuite.md#external-tools-hayabusa--takajo)
for the CLI wiring and [docs/tools/Hayabusa.md](docs/tools/Hayabusa.md) /
[docs/tools/Takajo.md](docs/tools/Takajo.md) for the full config field reference.

---

## Agent skill (optional)

`skills/` holds an optional [Agent Skills](https://agentskills.io) skill,
`investigating-triage-captures`, that lets an AI agent investigate one or more host captures
against a description of suspicious behaviour through the DuckDB views: it orients on coverage,
sweeps and pivots with read-only helper scripts, logs every query, and writes a report whose
claims cite those queries. Release archives bundle it under `skills/`. See
[skills/README.md](skills/README.md) for installation and requirements (the `duckdb` CLI and
Python 3.9+).

OxideLens has a skill of its own, for an agent that works in a case beside the analyst. Install it with
`oxidelens skill install --dir <your agent's skills folder>`.

---

## Output compatibility

CSV column names and order match the corresponding Zimmerman tool for every tool listed
above; JSON property names match the CSV columns. The one systematic, intentional
difference: all timestamps are written as ISO 8601 UTC strings
(`2024-06-29T00:05:00.0000000Z`), where Zimmerman tools write local-time strings without a
zone designator.

Every tool's per-tool doc under [`docs/tools/`](docs/tools/) documents its own accepted
deltas (RETriage: 9, SBETriage: 11) and known limitations in full — fixture-based
compatibility tests enforce every accepted divergence; any undocumented divergence fails CI.

---

## License

MIT. Material from other projects is listed, with its licenses, in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
