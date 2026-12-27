# PETriage

**Use PETriage to prove a program ran, how many times, and exactly when — up to eight
timestamps per program — plus the full list of files and directories it touched on its first
run.**

Windows Prefetch exists to make applications start faster, and to do that it records, per
executable, the last run time, up to seven prior run times, a total run count, the volumes
involved, and every file and directory the program loaded during startup. For an examiner that
makes a `.pf` file the closest thing Windows offers to an execution receipt.

PETriage produces two datasets: one row per prefetch file, and a timeline with one row per
recorded run time.

## What it's for

- **Proving execution, with a count.** `RunCount` and `LastRun` are as close to
  "this program ran, N times, most recently at T" as host forensics gets.
- **Building an execution timeline.** `LastRun` plus `PreviousRun0`–`PreviousRun6` gives up to
  eight distinct execution events per program — and the Timeline dataset flattens them into
  one row each, ready to sort.
- **Seeing what a program loaded.** `FilesLoaded` names the DLLs, configs, scripts, and data
  files an executable touched. A `.pf` for `rundll32.exe` that loaded a DLL out of `\Temp\`
  tells you what it ran. This is the column that identifies the payload.
- **Catching renamed and masqueraded binaries.** The prefetch filename embeds a hash of the
  executable's **full path**. Two `.pf` files for the same `ExecutableName` with different
  hashes mean the program ran from two different locations — one of which is probably not
  `\System32\`.
- **Finding removable-media execution.** `Volume0Name` / `Volume1Name` plus the serials show a
  program that ran from a second volume.
- **Spotting deleted tooling.** A `.pf` survives the executable. The prefetch file is often the
  only evidence left.
- **Flagging suspicious loads automatically.** `-k`/`--keywords` warns on loaded-file paths
  containing your keywords; `temp` and `tmp` are always included.

**Applies to:** prefetch format versions 17 through 31, i.e. Windows XP through Windows 11,
including MAM-compressed files (Windows 10+):

| Version | Windows release |
|---|---|
| 17 | Windows XP or Windows Server 2003 |
| 23 | Windows Vista or Windows 7 |
| 26 | Windows 8.0, Windows 8.1, or Windows Server 2012(R2) |
| 30 | Windows 10 or Windows 11 |
| 31 | Windows 11 |

Any other value falls back to printing the raw numeric version.

MAM-compressed files are read the way PECmd 2026.10 reads them. Any file starting `MAM` is
treated as compressed. The low nibble of the fourth byte is the compression format and must be
4 (XPRESS Huffman); a file with any other format fails to parse. When that byte has bit `0x80` set
(`MAM\x84`), a CRC32 follows the size field and the compressed data starts at offset 12 instead
of 8. As in PECmd, the CRC is skipped and not verified. The declared decompressed size is read
as a full 32-bit value, and a file declaring more than 64 MiB fails to parse.

## Quick start

One prefetch file:

```
PETriage -f /mnt/triage/C/Windows/Prefetch/POWERSHELL.EXE-ABC12345.pf --csv ./out
```

The whole Prefetch directory, found automatically anywhere in a capture:

```
PETriage -d /mnt/triage --csv ./out
```

Flag loaded files in extra locations you care about:

```
PETriage -d /mnt/triage --csv ./out --json ./out -k appdata
```

Collapse byte-identical prefetch files by SHA-1 (useful across merged collections):

```
PETriage -d /mnt/triage --json ./out --dedupe true
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

`C:\Windows\Prefetch\*.pf`. A `-d` scan finds them wherever they are; the output directory is
excluded from discovery when it falls inside the input directory, so writing output under the
capture root is safe.

Two collection realities to know before you interpret an empty result:

- **Prefetch is usually disabled on Windows Server.** No `.pf` files on a server is the norm,
  not a finding. Check `EnablePrefetcher` in the registry (RETriage) before concluding
  anything.
- **Prefetch is frequently disabled on SSD-backed and VDI systems**, and it is capped: 128
  files on Windows XP–7, 1024 on Windows 8 and later. On a busy system the cap means older
  entries are evicted.

## Reading the output

### Main record — 29 columns, one row per `.pf`

| Column | What you do with it |
|---|---|
| `ExecutableName` | The program. Sort and scan for things that should not be there. |
| `FullPath` | Where the program ran from. With `PathValidated = True` it is proven: the path hashes to the prefetch hash, so this is the exact binary. With `False` it lists every loaded file named like the executable (best extension first: `.exe`, `.tmp`, `.bin`), joined by `, `. Hosting processes (`svchost.exe`, `dllhost.exe`, `rundll32.exe`, ...) and `/prefetch:N` launches hash part of their command line, so they never validate. An `ExecutableName` run from `\Users\Public\` rather than `\Windows\System32\` is a finding. |
| `PathValidated` | `True`/`False` (a JSON boolean): whether `FullPath` hashes to the header hash. |
| `RunCount` | How many times. A count of 1 on a system binary at an odd hour is interesting; so is a very high count on something unfamiliar. |
| `LastRun` | Most recent execution. Your primary timeline entry. Empty when the file records no run times. |
| `PreviousRun0`–`PreviousRun6` | Up to seven earlier executions — a frequency pattern, not just a point. |
| `FilesLoaded` | **Read this on every suspicious `.pf`.** Every resource path the program referenced, comma-space joined. This is where a loader's payload, a script path, or a config file shows up. |
| `Directories` | Directories referenced across the volumes. |
| `Hash` | The header hash, uppercase hex. Compare it against the hash in the prefetch *filename*: the filename hash derives from the executable's full path, so two `.pf` files for one `ExecutableName` mean two paths. |
| `Volume0Name` / `Volume0Serial` / `Volume0Created` | The volume the executable ran from. A device path other than the system volume deserves attention. |
| `Volume1Name` / `Volume1Serial` / `Volume1Created` | A second referenced volume — removable media, a mapped drive, a mounted image. |
| `Note` | Set only when the file references more than two volumes. Worth reading when present. |
| `SourceCreated` | Creation time of the `.pf` file itself — effectively **first execution** of that program from that path. |
| `SourceModified` | Modification time of the `.pf` — tracks the last run. |
| `SourceFilename`, `SourceAccessed` | Provenance and access time of the prefetch file. |
| `Size` | The decompressed prefetch payload size from the header, not the on-disk MAM-compressed size. |
| `Version` | Which Windows wrote it (see the table above) — useful on mixed captures. |
| `ParsingError` | `"True"`/`"False"`; always `"False"` in practice, since a parse failure aborts the record rather than emitting a partial one. |

The pairing worth internalising: **`SourceCreated` is first run, `LastRun` is last run,
`RunCount` is how many in between.** Three numbers, one sentence about the program's life on
the host.

### Timeline record — CSV only, 4 columns

One row per recorded run time (so up to `RunCount` rows per prefetch file, bounded by the
eight run-time slots the format keeps):

- `RunTime` — a single execution timestamp.
- `ExecutableName` — the main record's `FullPath`, or the bare executable name when it is
  empty.
- `SourceFilename` — the prefetch file the row came from.
- `PathValidated` — `True`/`False`, as in the main record.

This is the dataset to concatenate into a master timeline: it is already one row per event.

### Pivots that pay off

- **`ExecutableName` → AmcacheTriage.** Get the SHA-1 for the binary that ran.
- **`ExecutableName` → AppCompatTriage.** Corroborate presence; ShimCache also survives
  Prefetch deletion.
- **`FilesLoaded` → MFTriage.** Resolve a loaded payload path to its `$MFT` record and
  timestamps.
- **`LastRun` → EvtxTriage.** Find the logon session and the parent process around the
  execution.
- **`Volume1Serial` → SBETriage / MFTriage `$Boot`.** Identify the removable device.
- **Main CSV → LolTriage.** Automatic filename matching against LOLDrivers and LOLRMM.

## Gotchas you will hit

- **`RunCount` is not the number of run timestamps you get.** The format keeps at most eight
  (`LastRun` plus seven), while `RunCount` keeps counting. A count of 400 with 8 timestamps is
  normal.
- **Prefetch is per executable *path*, not per user.** A `.pf` file belongs to the machine,
  and nothing in it identifies who ran the program. PETriage is system-scoped for exactly that
  reason — do not attribute a prefetch record to a user without other evidence.
- **Absence is not evidence.** Disabled on most servers, often disabled on SSD/VDI builds, and
  capped at 128 (XP–7) or 1024 (8+) files.
- **`Volume0Created` is blanked when the year is 1601** (an uninitialized FILETIME), matching
  PECmd. Volume 1's creation time is *not* year-1601 blanked — a deliberate PECmd
  compatibility quirk.
- **`Directories` formatting is a reproduced PECmd quirk.** Directories are comma-space joined
  within a volume and then concatenated across volumes with *no* separator between volumes. If
  you are parsing that column programmatically, account for it.
- **`Note` is omitted from JSON when unset**, rather than emitted as an empty string.
- **Timestamps are UTC ISO 8601 with full 100 ns FILETIME precision**, where PECmd writes
  local time. Intentional.
- **`--dedupe` is off by default.** Turn it on only when you have deliberately merged
  collections; identical `.pf` files from one host are rare.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover prefetch files under this directory
-f, --file <FILE>             Explicit prefetch file (repeatable)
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

PETriage options:

```
-k, --keywords <kw,...>       Additional comma-separated keywords to flag in loaded-files
                               (temp and tmp are always included; PECmd semantics)
--dedupe <true|false>         Deduplicate identical prefetch files by SHA-1 (default: false)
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
| `<stamp>_PETriage_results.csv` | one row per prefetch file |
| `<stamp>_PETriage_results_Timeline.csv` | one row per recorded run time |

No `PerUser/` directory and no `TriageUser` column — PETriage is system-scoped, because a
`.pf` file belongs to the machine rather than to whichever user last ran the program. It has
never produced a `users/` tree.

Standalone:

```
<out>/
  PETriage/
    system/
      PETriage_Output.csv          # one row per prefetch file
      PETriage_Output_Timeline.csv # one row per recorded run time
```

### Output fields

#### Main record (`PETriage_Output`, CSV and JSON) — 29 columns

- `Note` — set only when the file references more than two volumes; otherwise omitted from
  JSON (null in `CsvOut` terms).
- `SourceFilename` — path to the prefetch file that was parsed.
- `SourceCreated` — creation time of the prefetch file itself (filesystem metadata).
- `SourceModified` — modification time of the prefetch file itself.
- `SourceAccessed` — access time of the prefetch file itself.
- `ExecutableName` — executable name recorded in the prefetch header.
- `FullPath` — the files-loaded entry named like the executable whose prefetch hash (XP or
  Vista+ algorithm, by format version; `\VOLUME{…}` paths retried as
  `\DEVICE\HARDDISKVOLUME1`–`255`) matches the header hash; with no match, every candidate of
  the best extension rank joined by `", "`; empty when there is none.
- `PathValidated` — `"True"`/`"False"` in CSV, a boolean in JSON.
- `Hash` — header hash, uppercase hex without zero-padding.
- `Size` — decompressed prefetch payload size from the header (not the on-disk MAM-compressed
  size).
- `Version` — human-readable OS description derived from the format version.
- `RunCount` — number of recorded executions.
- `LastRun` — most recent run; empty string when the file records no run times.
- `PreviousRun0` through `PreviousRun6` — up to seven earlier run timestamps; the oldest
  fields are omitted from JSON when the file records fewer runs.
- `Volume0Name` — device path of the first referenced volume; empty string if none.
- `Volume0Serial` — volume serial number, uppercase hex without zero-padding.
- `Volume0Created` — volume creation time; blanked to empty when the year is 1601
  (uninitialized FILETIME), matching PECmd's blanking rule.
- `Volume1Name` — device path of the second referenced volume; omitted from JSON when there
  are fewer than two volumes (volume 1's creation time is *not* year-1601 blanked).
- `Volume1Serial` — second volume's serial number.
- `Volume1Created` — second volume's creation time.
- `Directories` — directories referenced by all volumes, comma-space joined per volume and
  concatenated across volumes with no separator between volumes (a PECmd quirk reproduced
  exactly).
- `FilesLoaded` — comma-space joined list of every resource path referenced by the prefetch
  file.
- `ParsingError` — `"True"`/`"False"` string; always `"False"` in practice, since a parse
  failure aborts the record instead of emitting a partial one.

#### Timeline record (`PETriage_Output_Timeline`, CSV only) — 4 columns

One row per recorded run time (up to `RunCount` rows per prefetch file):

- `RunTime` — a single run timestamp from the prefetch file's run-time array.
- `ExecutableName` — `FullPath`, or the header executable name when that is empty.
- `SourceFilename` — path to the prefetch file.
- `PathValidated` — `"True"`/`"False"`.

### Compatibility with PECmd

Column-compatible with Eric Zimmerman's PECmd 2026.10 — same field names and order, including
`FullPath`/`PathValidated` from its executable-path resolver, verified row for row against
PECmd 2026.10 fixtures. The one intentional difference: timestamps render as ISO 8601 UTC
(`YYYY-MM-DDTHH:MM:SS.fffffffZ`, full 100-nanosecond FILETIME precision) rather than PECmd's
local-time strings.
