# PcaTriage

**Use PcaTriage to show that a GUI program was launched via Explorer on Windows 11 22H2+ —
evidence that may corroborate, or add to, Prefetch, Amcache and other execution artifacts.**

The Program Compatibility Assistant (PCA) is a Windows 11 service that watches GUI programs
started from Explorer for compatibility problems (crashes, abnormal exits, blocked drivers).
Along the way it keeps two small text logs under `C:\Windows\appcompat\pca\`:
`PcaAppLaunchDic.txt`, a dictionary of every distinct path it has seen launched and the last
time it saw that launch, and `PcaGeneralDb0.txt` / `PcaGeneralDb1.txt`, a rotating pair of
event logs recording specific PCA-relevant incidents — an abnormal exit, a compatibility
shim resolution, a blocked driver — each carrying the program's path, publisher metadata,
and an `ExitMessage` describing what PCA saw.

PcaTriage reads both file types and emits one dataset per kind.

## What it's for

- **Corroborating execution.** PCA records GUI programs launched via Explorer on Windows 11
  22H2+. That record may corroborate Prefetch, Amcache and Shimcache, or add a launch they
  do not show; it is one more execution artifact, not a replacement for them.
- **Vendor and version metadata for free.** `PcaGeneralDb` carries `Description`, `Vendor`,
  and `FileVersion` straight from the binary's version resource — the same fields you would
  otherwise have to go recover from the file itself.
- **Abnormal-exit and compatibility-shim signal.** `RunStatus` and `ExitMessage` flag
  programs PCA intervened on, which is disproportionately where crash-prone or blocked
  tooling (including attacker tools that trip a kernel-driver shim) shows up.
- **Joining to Amcache.** `ProgramId` is the same identifier Amcache assigns, so a PCA
  event and an `amcachetriage_*_file_entries` row for the same binary can be joined
  directly.

**Applies to:** Windows 11, build 22H2 and later, only. Windows 10 has no `PcaGeneralDb*.txt`
or `PcaAppLaunchDic.txt` — its PCA implementation writes only `PcaWallpaperApp.txt`, which
PcaTriage deliberately does not parse (it has nothing to do with program execution).

## Quick start

Point it at a mounted capture and let it find both PCA logs:

```
PcaTriage -d /mnt/triage --csv ./out --json ./out
```

Quiet it down for a big capture:

```
PcaTriage -d /mnt/triage --csv ./out -q
```

Inside a full suite run you get this for free — `TriageSuite run <capture> --out <dir>`
invokes PcaTriage along with everything else.

## What to feed it

With `-d`, PcaTriage walks the tree and picks up both PCA files wherever they are. In a
real capture they live at:

```
C:\Windows\appcompat\pca\PcaAppLaunchDic.txt
C:\Windows\appcompat\pca\PcaGeneralDb0.txt
C:\Windows\appcompat\pca\PcaGeneralDb1.txt
```

PCA rotates between `PcaGeneralDb0.txt` and `PcaGeneralDb1.txt`, and it is normal for one of
the two to be zero bytes — that is not corruption, just the half of the rotation PCA has not
written to yet. PcaTriage reports a zero-byte file as unsupported, not corrupt, and keeps
going.

## Reading the output

Two datasets, each written as its own CSV/JSON pair.

**`app_launch`** (`PcaTriage_Output.csv`) — one row per distinct launched path, PCA's own
dictionary of "have I seen this program launched before, and when":

| Column | What you do with it |
|---|---|
| `Path` | The launched program's full path. Grep it for tool names, staging directories, or paths outside Program Files. |
| `LastRun` | ISO 8601 UTC — the last time PCA observed this path launched. This is a last-seen time, not a run count: a program launched fifty times shows one row. |
| `SourceFile` | Path to the `PcaAppLaunchDic.txt` this row came from. |

**`general_db`** (`PcaTriage_Output_GeneralDb.csv`) — one row per PCA event:

| Column | What you do with it |
|---|---|
| `RunTime` | ISO 8601 UTC — when PCA recorded the event. |
| `RunStatus` | PCA's numeric status code for the event. |
| `Path` | The program's path at the time of the event. |
| `Description` | The binary's version-resource description. |
| `Vendor` | The binary's version-resource company/vendor string. |
| `FileVersion` | The binary's version-resource file version. |
| `ProgramId` | Joins directly to `amcachetriage_*_file_entries.ProgramId` — pivot here first. |
| `ExitMessage` | Free text describing what PCA saw — an abnormal exit, a shim resolution, a blocked driver. Read this one in full; it is often the most specific evidence in the row. |
| `SourceFile` | Path to the `PcaGeneralDb0.txt`/`PcaGeneralDb1.txt` this row came from. |

Pivots that pay off:

- **`ProgramId` → Amcache.** Join to `amcachetriage_*_file_entries` for the binary's SHA1,
  install/link timestamps, and the rest of Amcache's inventory.
- **`Path` → Prefetch/Shimcache/UserAssist.** PCA's timestamps are UTC and independent of
  those artifacts' own clocks (some of which are local time) — a fast way to cross-check a
  suspicious execution window.
- **`ExitMessage` → triage the fleet.** Grep every host's `general_db` output for
  `DetectorShim_KernelDriver` or similar resolver names to find where a driver-loading tool
  (legitimate or not) tripped PCA.

## Gotchas you will hit

- **Presence, not a run count.** Both datasets record that PCA saw a launch or an event —
  never how many times. A program run five hundred times and a program run once look the
  same in `app_launch` (one row, `LastRun` only).
- **A zero-byte `PcaGeneralDb1.txt` is normal**, not evidence of tampering. PCA rotates
  between two files and only one is guaranteed to have content at any given time.
- **Windows 11 22H2+ only.** Earlier Windows 11 builds and all of Windows 10 do not have
  these files; do not read their absence as suspicious.
- **Times are UTC.** The files store UTC, and PcaTriage emits it unchanged, matching this
  suite's convention.
- **Unparseable lines are skipped silently.** A `PcaAppLaunchDic.txt` line with no `|`, an
  empty path or a time that does not parse produces no row, and no count of skipped lines
  is reported. If the row count looks low, compare it with the file's line count. A leading
  UTF-8 byte-order mark is stripped before parsing.
- **A GUI launch via Explorer, specifically.** Programs launched from a script, a service,
  or a command line PCA does not hook may never appear here even though they ran.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover PCA artifacts under this directory
-f, --file <FILE>              Explicit PcaAppLaunchDic.txt or PcaGeneralDb0/1.txt file (repeatable)
```

Output — at least one required:

```
--csv <DIR>                   Write CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
--overwrite                   Replace existing output files
--nested-output               Preserve the legacy nested output layout under <root>/PcaTriage/<identity>/
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

PcaTriage has no tool-specific flags beyond this shared set.

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/SystemActivity/`:

| File | Contents |
|---|---|
| `<stamp>_PcaTriage_results.csv` | `app_launch` dataset: one row per distinct launched path |
| `<stamp>_PcaTriage_results_GeneralDb.csv` | `general_db` dataset: one row per PCA event |

No `PerUser/` directory and no `TriageUser` column — PcaTriage is system-scoped, same as
SRUM/SUM/WxT.

Standalone, the default is flat: each file directly under the `--csv`/`--json` root with a
run stamp and the `system` identity folded into the name:

```
<out>/
  system_<stamp>_PcaTriage_Output.csv
  system_<stamp>_PcaTriage_Output_GeneralDb.csv
  ... (and the matching .json / NDJSON files if --json is used)
```

`--nested-output` gives the legacy tree
(`<out>/PcaTriage/system/PcaTriage_Output.csv`, `..._GeneralDb.csv`). `--csvf`/`--jsonf`
override the basename portion only; the run stamp and identity folding still apply.

### Output fields

`app_launch`:

| Field | Type | Notes |
|---|---|---|
| `Path` | string | Launched program's full path |
| `LastRun` | timestamp | Last-seen launch time, ISO 8601 UTC |
| `SourceFile` | string | Path to the source `PcaAppLaunchDic.txt` |

`general_db`:

| Field | Type | Notes |
|---|---|---|
| `RunTime` | timestamp | Event time, ISO 8601 UTC |
| `RunStatus` | integer (i64) | PCA's numeric status code |
| `Path` | string | Program's path |
| `Description` | string | Version-resource description |
| `Vendor` | string | Version-resource company/vendor |
| `FileVersion` | string | Version-resource file version |
| `ProgramId` | string | Amcache-compatible program identifier |
| `ExitMessage` | string | Free-text description of the PCA event |
| `SourceFile` | string | Path to the source `PcaGeneralDb0.txt`/`PcaGeneralDb1.txt` |

### Compatibility

No Zimmerman-tool equivalent exists for PCA. PcaTriage's column names and CSV/JSON shape
follow this suite's own conventions (see `docs/tools/TriageSuite.md`).
