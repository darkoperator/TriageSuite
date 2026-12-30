# RecentFileCacheTriage

**Use RecentFileCacheTriage to list the programs a Windows 7 or Server 2008 R2 host ran
recently, from `RecentFileCache.bcf`. It is the Windows 7 forerunner of the Amcache hive.**

On Windows 7 and Server 2008 R2 the Application Experience service keeps
`C:\Windows\AppCompat\Programs\RecentFileCache.bcf`. The file lists the full paths of
executables that ran since the last pass of the `ProgramDataUpdater` scheduled task. That
task processes the list and then empties it, so the file usually holds only the most recent
executions. These are often programs run from removable
media, temp folders or other places outside Program Files.

The file is small and has no timestamps of its own. It is a 20-byte header (signature
`0xFFEEFFFE`, a CRC-32 at offset 0x10), then one entry per program: a 32-bit character
count, the UTF-16LE path and a NUL.

## What it's for

- **Recent execution on Windows 7.** Every path in the file is a program that ran after the
  last `ProgramDataUpdater` pass. That window is usually a day or less.
- **Cross-checking Prefetch and Shimcache.** A path here that Prefetch does not show (or the
  reverse) is worth a closer look.
- **Spotting a tampered file.** RecentFileCacheTriage checks the header CRC-32. A mismatch
  prints a warning, and the rows are still written.

**Applies to:** Windows 7 and Server 2008 R2. Windows 8 and later replaced the file with the
`Amcache.hve` hive (see AmcacheTriage). Its absence on a newer host is normal.

## Quick start

```
RecentFileCacheTriage -f C:\Windows\AppCompat\Programs\RecentFileCache.bcf --csv ./out
RecentFileCacheTriage -d /mnt/triage --csv ./out --json ./out
```

Inside a full suite run you get this for free: `TriageSuite run <capture> --out <dir>`
runs it under the key `rfc`.

## What to feed it

With `-d`, RecentFileCacheTriage picks up every `RecentFileCache*.bcf` under the tree. In a
capture that is:

```
C:\Windows\AppCompat\Programs\RecentFileCache.bcf
```

A matching file whose header is too short or whose signature is wrong is reported as
**corrupt**, not skipped.

## Reading the output

One dataset, `main` (`RecentFileCacheTriage_Output.csv`): one row per stored path, in file
order.

| Column | What you do with it |
|---|---|
| `SourceFile` | Path to the `RecentFileCache.bcf` the row came from. |
| `SourceCreated` | The `.bcf` file's own creation time (file-system metadata, ISO 8601 UTC). |
| `SourceModified` | The `.bcf` file's last-write time. On a live copy this is roughly when the newest entry was added. |
| `SourceAccessed` | The `.bcf` file's last-access time. |
| `Filename` | The executable's full path as Windows stored it (usually lower case). |

## Gotchas you will hit

- **No per-entry times.** The only times are the `.bcf` file's own, so every row of a file
  carries the same three. The file-system times are only as good as the copy you parse: a
  collection tool that does not keep them gives you the time of the copy.
- **Checksum mismatches are warnings.** When the stored CRC-32 does not match the contents,
  RecentFileCacheTriage prints
  `warning: <file>: Checksum mismatch: header has 0x…, contents give 0x…. The file may have been modified or damaged`
  on stderr and still writes every entry.
- **A damaged entry stops the walk.** Entries have no marker except their length. A length
  that runs past the end of the file ends parsing there, with a warning naming its offset
  (`Entry at 0x… has a length of … characters, but only … bytes remain. Stopping`). Every
  entry before it is kept. A missing or non-NUL terminator and trailing bytes too short for
  an entry are also reported as warnings.

## Reference

### Flags

Input (exactly one is required):

```
-d, --directory <DIR>         Recursively discover RecentFileCache*.bcf under this directory
-f, --file <FILE>              Explicit RecentFileCache.bcf file (repeatable)
```

Output (at least one is required):

```
--csv <DIR>                   Write CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
--overwrite                   Replace existing output files
--nested-output               Preserve the legacy nested output layout under <root>/RecentFileCacheTriage/<identity>/
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

RecentFileCacheTriage has no tool-specific flags beyond this shared set.

### Output layout

Inside `TriageSuite run` (key `rfc`, default `--layout velo`), output lands in
`Processed-<HOST>-<stamp>/FileSystem/<stamp>_RecentFileCacheTriage_results.csv`. The
Timeline Explorer session `Execution_Analysis` opens it. RecentFileCacheTriage is
system-scoped, so there is no `PerUser/` slice and no `TriageUser` column. The DuckDB view
is `recentfilecachetriage_main`, with the three `Source*` columns typed as UTC timestamps.

Standalone, the default is flat. Each file lands directly under the `--csv`/`--json` root,
with a run stamp and the `system` identity folded into the name:

```
<out>/
  system_<stamp>_RecentFileCacheTriage_Output.csv
  system_<stamp>_RecentFileCacheTriage_Output.json   (with --json)
```

`--nested-output` gives the legacy tree
(`<out>/RecentFileCacheTriage/system/RecentFileCacheTriage_Output.csv`).

### Output fields

| Field | Type | Notes |
|---|---|---|
| `SourceFile` | string | Path to the source `.bcf` |
| `SourceCreated` | timestamp | File-system creation time of the `.bcf`, ISO 8601 UTC |
| `SourceModified` | timestamp | File-system last-write time of the `.bcf`, ISO 8601 UTC |
| `SourceAccessed` | timestamp | File-system last-access time of the `.bcf`, ISO 8601 UTC |
| `Filename` | string | Stored executable path |

### Compatibility

The EZ equivalent is **RecentFileCacheParser 2026.10.1**. The columns, their order and the
rows match its CSV, and the warnings are its console problem lines, verbatim. The
compatibility suite compares against its output over the upstream samples and two damaged
copies.
No capture holds a `RecentFileCache.bcf`.

Known incompatibilities:

- **`Source*` times are ISO 8601** (`2026-10-25T17:45:46.1234567Z`), following the suite
  contract. RecentFileCacheParser prints `yyyy-MM-dd HH:mm:ss`.
- **JSON is one object per row**, in the same shape as the CSV. RecentFileCacheParser writes
  one whole-file dump with `Checksum`, `CalculatedChecksum`, `ChecksumValid` and
  `ParseErrors`. RecentFileCacheTriage reports the checksum and the problems as stderr
  warnings instead.
- **The compat gate accepts every `Source*` time and compares `SourceFile` by basename.**
  Those columns describe the copy each tool parsed, not the evidence.
