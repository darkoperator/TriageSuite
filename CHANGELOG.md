# Changelog

All notable changes to TriageSuite are recorded here. Versions follow SemVer,
with the caveat that in `0.y.z` the **minor** carries what the major will carry
after 1.0: a `0.y` bump may break compatibility.

`run_manifest.json` carries its own `schema_version`, versioned against what
consumers parse rather than against the binary. It is **3** as of 0.3.0 and **4** as of 0.4.0.

## [Unreleased]

## [0.5.0] — 2026-12-30

### Breaking

- **AmcacheTriage: `_DriveBinaries` is now `_DriverBinaries`**, as in AmcacheParser 2026.10, and the
  DuckDB view is `amcachetriage_driver_binaries`. Queries on the old view name fail. OxideLens and
  LolTriage accept both.
- **PETriage: `FullPath` and `PathValidated` are inserted after `ExecutableName`**, so every later column
  moves two places. The timeline's `ExecutableName` is now the resolved path.
- **AmcacheTriage columns follow AmcacheParser 2026.10's order**, including ones it used to skip. An
  invalid date is blank instead of dropping the entry.
- **Columns added at the end of a row:** LETriage (`Name`, `IconLocation`, `ShowWindow`,
  `EnvironmentVariables`, the droids, `Anomalies`), RBTriage (`Removed`), SrumETriage (eight
  `AppTimelineProvider` columns), SumETriage (`SystemIdentInfo`), WxTTriage (`AppActivityId`,
  `ClipboardText`).

### Added

- **`TriageSuite trace`** follows one host through the event logs of several captures: who came in, what
  they ran, where they went next, and what the logs cannot show. It prints a page and writes
  `trace.json` and four CSV files. See `docs/tools/Trace.md`.
- `trace.json` gives the time of each source record as `time_utc`. Its `schema_version` stays 1, and the
  CSV files do not change.
- **OxideLens loads trace reports**, with *Load trace…* or `oxidelens load trace <folder>`. Every trace stays
  in the case, its rows are marked "from a trace", and links that rest on time alone say "time only". From
  a row you can open the event records it was read from, also with `oxidelens row <id> --sources`, and add
  its accounts, addresses and files to the case record. A record that only a replaced run of the host has is
  shown as such. *Needs attention* lists what a trace could not see.
- The OxideLens window shows the warnings of every load. It dropped them before.
- Both investigation skills say when to run `trace` and how to check its rows.
- `run_manifest.json` of a reused archive now carries the true `skipped_entries` of its extraction.
- **More DuckDB files beside `views.sql`:** `timeline.sql` (one row per timestamped event across
  artifacts), `coverage.sql` (rows and time span per host and view), `events.sql` (event logs with an
  `event_data` map) and `stacks.sql` (Takajo's frequency stacks across hosts, when Hayabusa ran).
- Hayabusa's `timeline.jsonl` is a DuckDB dataset, with `Details` as a structured value. OxideLens
  lists it and loads the CSV timeline beside it, as before.
- **An investigation skill for AI agents**, `skills/investigating-triage-captures`, which works
  through the DuckDB views.
- Four EvtxTriage maps: Quick Assist, OpenSSH (two) and Kernel-Power 105.
- **PcaTriage** (`pca`): the Windows 11 Program Compatibility Assistant launch logs.
- **RecentFileCacheTriage** (`rfc`): `RecentFileCache.bcf` from Windows 7 and Server 2008 R2. Both new
  tools run by default.
- **AmcacheTriage** reads the Windows 8 format (`_OldFormat_*`) and the Windows 11 26H1 `Inventory*.db`
  databases (`_Databases_*`).
- **LETriage and JLETriage** decode the PropertyStore, KnownFolder, Darwin, SpecialFolder, Console and
  ConsoleFE blocks. JLETriage `--user` adds a leading `User` column.
- **PETriage** reads `MAM\x84` compressed prefetch files.
- **RETriage: 52 plugins** (from 34), adding USBSTOR, USB, WindowsPortableDevices, SWD, MountedDevices,
  SAM/SAMBuiltin, RunMRU, TerminalServerClient, RecentApps, FeatureUsage, BluetoothServicesBthPort,
  AppCompatFlags (CIT), the 7-Zip histories and DsrmAdminLogonBehavior.
- **AppCompatTriage reads every ShimCache layout from Windows XP to 11**, and entries left in the
  value's slack (`FromSlack=True`, a new last column).
- **MFTriage reads `$LogFile` (39 columns), `$SDS` (13) and `$I30` with slack entries (16)**, and has
  MFTECmd's `--dr` resident-data, `--de` record, `--ds` security-descriptor and `--dd` record dumps.
  `$LogFile` is read whole: plan for about 12 times its size in memory.
- MFTriage `$MFT`: a `ParseErrors` column at the end of the row.
- MFTriage `$J`: parent paths of deleted and reused folders are recovered from the journal's own
  history, and a moved folder shows where it was at the time of the record.

### Changed

- `duckdb/datasets.json` is schema 3: each dataset has a `reader`. Older inventories still read.
- Hayabusa runs with its `verbose` profile unless the config names one, so Takajo's `TTPSummary.csv`
  has its MITRE columns.
- RETriage recovers deleted keys and values by RECmd 2026.10's own rules, so the `Deleted=True` rows of
  an old case can differ. `--recover false` still gives the live tree alone.
- Transaction logs are replayed as Registry 2026.10 does, checked byte for byte against its output, for
  every registry tool. Logs left from before a hive was reorganized are skipped, with a note.
- Registry string values keep the text after a NUL, as RECmd shows them, so a payload hidden there is
  visible, and so is junk left after a terminator.
- MFTriage prints booleans as `True`/`False` in CSV, as MFTECmd does. JSON keeps real booleans.
- MFTriage `$J`: a reason bit with no name is kept, as hex after the known names
  (`FileCreate|Close|0x1000000`). It was dropped before.

### Fixed

- `run` and `duckdb regenerate` with a relative `--out` wrote relative paths into `views.sql`, so the
  views only worked from that folder.
- **Transaction logs from before a hive was reorganized were replayed over it**, which could empty a key:
  one Amcache.hve gave 0 records and now gives 2,418. Re-run registry tools on such hives; the run
  names each skipped log.
- The system-info report could take a value from a `RegBack` hive copy instead of the live hive.
- **MFTriage `$MFT` columns that were wrong.** `SecurityId` and `UpdateSequenceNumber` were read from
  the NTFS 1.x offsets, so `SecurityId` was wrong on every row; `Copied` used the wrong rule;
  `ReferenceCount`, `uSecZeros` and `SiFlags` differed from MFTECmd; `ReparseTarget`,
  `ObjectIdFileDroid` and `LoggedUtilStream` were empty. Re-run old cases that relied on them.
- EvtxTriage and `trace` escape control and text-direction characters of log file names in warnings, so a
  name in the evidence cannot steer the terminal.
- EvtxTriage: a record whose event ID is missing or not a number has an empty `EventId` (no such
  key in JSON) and a warning says so. It was shown as event 0, as EvtxECmd does, and could match a filter for 0.
- **A crafted 20 MB event log made EvtxTriage write 1.6 GB of CSV.** The text of all rows is now limited
  to 16 times the size of the log, where the most of 941 real logs is 4.4 times. Every record that holds
  more than its share still has a row, which says that its text was left out. A warning names the first
  one, and the log counts as failed.
- EvtxTriage warns of the records it skips, with their numbers (the first five of a log, then how many
  more), and of zeroed, cut-off and incomplete chunks. Some were left out without a word.
  When a log lost chunks, its exit code is now 5 instead of 0.
- **`run` said nothing of damaged event logs but a warning.** It now exits 5 when a log lost chunks, as
  EvtxTriage does. The manifest entry has `damaged` and `damaged_samples`, for lost records too, and the
  process log names every damaged file. OxideLens lists them under Needs attention.

## [0.4.0] — not published; its changes are in 0.5.0

### Added

- **Installers for Windows (x64) and macOS (Apple silicon).** One file installs OxideLens and every
  command-line tool, puts the tools on `PATH`, and then installs Hayabusa and Takajo for the current
  user. If those two cannot be installed, the rest still is. The Windows installer is not signed; the
  macOS package is signed and notarized. See [docs/INSTALL.md](docs/INSTALL.md).
- OxideLens finds the installed `TriageSuite` by itself, and *Settings > Processing* shows which one. A
  path chosen there before still wins; **Use installed** switches to the installed one.
- A `LICENSE` file (MIT), also in the release archives. The installers add the licences of everything
  they contain, in `THIRD-PARTY-NOTICES.txt`.
- **`TriageSuite tools install` installs Hayabusa and Takajo.** It takes the latest releases from
  GitHub, checked against the SHA-256 published there, into a folder of the current user, and updates
  Hayabusa's rules. A bare `run` then uses both, without a config. Release zips and a rules archive
  can be given with `--from` on a machine without a network. `tools status`, `tools update-rules` and
  `tools use` go with it. See
  [docs/tools/TriageSuite.md](docs/tools/TriageSuite.md#triagesuite-tools).
- The external tools' entries in `run_manifest.json` say which binary ran: `bin`, `bin_source`
  (`config`, `managed` or `path`) and `version`. `config check --json` has `bin_source` too. The
  additions are optional; `schema_version` stays `4`.
- `config check` works without a TOML, and then checks the built-in defaults.
- OxideLens: *Settings > Processing* shows which Hayabusa and Takajo a run would use, and installs or
  updates them, from GitHub or from zips. *Update rules* updates an installed Hayabusa's rules.
- **Sigma detections for IIS logs.** IISTriage tests every `access` and `httperr` line against
  `category: webserver` Sigma rules as it parses, and writes `IISTriage_Detections` (one row per
  line and rule) and `IISTriage_Detections_Summary` (one row per rule). Detection is on by
  default. The pack built into the binary holds the 13 SigmaHQ `webserver_generic` rules
  (Detection Rule License 1.1, authors kept in a `RuleAuthor` column) and the suite's own. See
  [docs/tools/IISTriage.md](docs/tools/IISTriage.md#detections).
- IISTriage flags `--rules`, `--no-builtin-rules`, `--min-level`, `--detections-only`,
  `--no-detect` and `--check-rules`.
- `TriageSuite run --detections-only` / `--no-detect` and the `[iis.detections]` config table,
  checked by `config check`. A rule that does not load stops the run before anything is parsed.
- The IISTriage entry of `run_manifest.json` has a `detections` object (rules run, rules skipped
  or replaced, hits per rule). The addition is optional; `schema_version` stays `4`.
- OxideLens: a *Needs attention* check for web detections, and a newer detection run of a host
  replaces its earlier detections, even when it matched nothing. A re-scan with
  `--no-builtin-rules` therefore hides earlier built-in hits. A run that read no IIS log on a
  host replaces nothing there and is not reported as clean.

### Changed

- The suite, OxideLens and the installers share one version number, 0.4.0.
- The release archives have the tool pages in `docs/tools/`, not in `docs/`, and also `docs/INSTALL.md`
  and `docs/DuckDB.md`, so that the links in `README.md` work there.
- A Hayabusa or Takajo installed with `tools install` is used before one on `PATH`. A `bin` in
  the config still comes first if it is not the default (`"hayabusa"`, `"takajo"`).

### Fixed

- On Windows, `hayabusa.exe` and `takajo.exe` on `PATH` are found by their default names. Before, only
  a file without an extension was.
- `config check` reported `version_unreadable` for a working Hayabusa that has no `--version`, such as
  4.5.2.

## [0.3.0] — 2026-09-20

Two features dominate: `run` writes a VeloProcessor-compatible output tree **by
default**, and every run emits a typed DuckDB view layer beside
`run_manifest.json`. It also corrects four browser decode tables that were
silently producing wrong values in 0.2.0.

### ⚠️ Breaking

- **The default output tree has changed.** `TriageSuite run` now writes the
  VeloProcessor category tree: per-category directories, per-user output under
  `PerUser/<Dataset>/`, and one merged file per dataset at the category root
  carrying a trailing `TriageUser` column — the single permitted divergence from
  Zimmerman column compatibility, and only on merged files. Anything that
  globbed 0.2.0's per-tool, per-identity tree will find nothing.
  `--layout native` restores the old shape.

### Added

- **DuckDB view layer.** Every run writes `<out>/duckdb/` — a `datasets.json`
  inventory of what the run published, and a `views.sql` generated as a pure
  function of it. Each dataset gets a raw view and a typed view over it, so a
  timestamp can be compared and ordered as a timestamp instead of a string. A
  two-host run defines over 300 views. See [docs/DuckDB.md](docs/DuckDB.md).
- Typed columns keep their original cell text in a `__text` companion, which is
  what distinguishes a value that was *absent* from one that *failed to
  convert*: a NULL typed value with non-NULL text is a conversion failure; both
  NULL means the cell was blank.
- `TriageSuite duckdb regenerate --out <root>` re-derives scan paths after a
  collection moves. It refuses an inventory it did not produce: `sql_type` is
  interpolated unquoted into a `TRY_CAST`, so a tampered `datasets.json` is
  untrusted input, and the refusal rewrites neither file.
- Column types are declared per tool, including for datasets whose id is built
  at run time — EvtxTriage's per-channel `Individual/` exports and RETriage's
  per-plugin registry output, which between them are the registry and event-log
  sides of an investigation.
- **Query templates for incident response** in `docs/DuckDB.md`, ordered the way
  an investigation runs: what evidence survived, whether it is intact, then
  hunting. Every query was executed against a real collection before being
  documented.
- Chain-of-custody records alongside the new output tree: `OutputHashes.txt`, a
  source hash log, a per-collection SysInfo report, per-tool process logs naming
  the file and reason for every parse, merge and router failure, and Timeline
  Explorer session files.
- A pre-flight validation gate runs per collection, so a folder of collector
  ZIPs is accepted and a bad archive is skipped on its own with its reason
  recorded in the run manifest.
- `TRIAGE_REQUIRE_DUCKDB=1` makes the DuckDB view assertions fail rather than
  skip when no `duckdb` binary is present. CI sets it and installs DuckDB, so
  the generated SQL is proven to load on every run.
- `TRIAGE_RUN_STAMP` pins the output run stamp for tests whose runs must land on
  the same filename. Values are restricted to a short alphanumeric token, since
  the stamp becomes part of a path.

### Fixed

- **Four BrowserTriage decode tables named the wrong thing**, each with a green
  test that asserted the table against the literal written above it. Every
  corrected table is now pinned to its upstream constant by a test citing the
  source. **If you ran BrowserTriage on 0.2.0, these columns were wrong:**
  - *Chromium page transitions* were shifted one bit position against
    `ui/base/page_transition_types.h` — a server redirect decoded as Client
    Redirect, an address-bar navigation as Forward Back. Redirect-chain
    reconstruction was wrong on any row carrying qualifier bits.
  - *Extension disable reasons* were built by doubling, ignoring the gaps where
    `extensions/browser/disable_reason.h` retired reasons — Blocked By Policy
    read as Unknown, Corrupted as Remote Install.
  - *Firefox download states* used Chromium's table, which agrees only on `1` —
    Failed read as Cancelled, Canceled as Interrupted.
  - *Firefox visit sources* claimed syncing and importing; the real values are
    Organic, Sponsored, Bookmarked, Searched. The column was never emitted, so
    no shipped output was affected.
- BrowserTriage no longer discards evidence silently: an unreadable
  `downloads_url_chains` says so in the row's `Notes` instead of leaving a blank
  origin; a failure in the first Firefox keyword source no longer discards every
  row of the second; the modern path's INNER JOIN no longer drops a term whose
  metadata row was cleared — the survived-a-deletion evidence the dataset exists
  for; and a file whose tables all fail is recorded as failed rather than as a
  successful parse of zero rows.
- BrowserTriage profile identification no longer requires a Windows container
  segment, so Chrome, Edge and Brave on one macOS or Linux host stop collapsing
  into a single identity.
- `webkit_or_time_t` called `.abs()` on an integer read straight from an
  evidence cell; `i64::MIN.abs()` overflows.
- Output-path defects found across three rounds of independent review: a merge
  that could adopt a previous run's output; a per-user filename decoder that
  could publish one tool's schema under another tool's name; a rejected input
  that left no manifest at all; and session definitions that loaded a merged
  file and the slices it was built from at once.
- `scripts/build-release.sh` raises its own open-file limit. macOS gives a login
  shell a soft `NOFILE` of 256 and linking through `zig cc` needs more, so the
  build died with `ProcessFdQuotaExceeded` — which reads like a build error and
  is not one.

### Changed

- Every decoder is swept over the values that break its arithmetic
  (`triage_testkit::boundary`).
- The clean clippy set is denied workspace-wide, with every `#[allow]` carrying
  a reason that `scripts/check-allow-justifications.sh` enforces.
- Fixed-size decode sites across 12 crates use `as_chunks::<N>()` rather than
  `chunks_exact(N)`, putting the length in the type so the reads below them
  cannot index out of bounds even in principle.
- FILETIME decoding moved out of the RECmd plugins into `triage-core`.
- Testing is local, behind `scripts/check.sh`: a hosted runner can only ever
  execute the half of this suite that needs no evidence tree.
- `triage-orchestrator` had a cleanup pass with no behavior change — same flags,
  same output tree, same manifest JSON, same exit codes.

### Known limitations

- MFTriage parses `$MFT`, `$J` and `$Boot`. `$Secure:$SDS` is collected by
  Velociraptor but not yet parsed; `$LogFile` is not parsed and is not parsed by
  MFTECmd either. There is no MFTECmd comparison harness for MFTriage yet, so
  its column compatibility is documented rather than proven.
- The capture-gated tests skip on hosted CI, which has no evidence tree. A green
  `PR checks` run proves the tree builds clean and the generated views load; it
  does not exercise the parsers against real evidence. `scripts/check.sh`
  locally does.

## [0.2.0] — 2026-08-31

Added **BrowserTriage**, a first-party browser artifact parser for
Chromium-family and Firefox-family browsers, and restructured the orchestrator's
external-tool support. See the
[0.2.0 release notes](https://github.com/darkoperator/TriageSuite/releases/tag/v0.2.0).

## [0.1.0]

Initial release.
