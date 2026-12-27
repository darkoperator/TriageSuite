# AppCompatTriage

**Use AppCompatTriage to get a list of program paths the operating system has seen — the
single best artifact for "was this binary ever on the box?", including binaries that are
now deleted.**

Windows keeps an Application Compatibility Cache (everyone calls it **ShimCache**) so it can
decide whether a program needs a compatibility shim. As a side effect, it records the *path*
and *last-modified time* of binaries the OS evaluated, and on modern Windows a flag saying
whether the binary was actually **executed**. The cache lives as one opaque binary blob in
the `SYSTEM` registry hive and is only flushed to disk at shutdown. AppCompatTriage decodes
that blob into one row per entry.

## What it's for

- **Proving a tool was present.** ShimCache entries persist after the binary is deleted, so
  `C:\Users\Public\psexec.exe` in the cache is evidence even when the file is long gone and
  Prefetch was wiped.
- **Finding execution from unusual locations.** Filter `Path` for `\Temp\`,
  `\Users\Public\`, `\ProgramData\`, `\PerfLogs\`, `\Windows\Tasks\`, `$Recycle.Bin`, or a
  UNC path. Legitimate software rarely runs from those.
- **Dating the binary, not the run.** `LastModifiedTimeUTC` is the file's own
  last-modified time. Attacker tooling often carries a suspicious or timestomped value
  here, and a cluster of identical timestamps across several paths usually means one
  dropped archive.
- **Filling gaps where Prefetch is off.** Servers usually have Prefetch disabled;
  ShimCache is still there.
- **Recovering the shape of a wiped system.** The cache survives many cleanup routines
  because attackers rarely think about a binary blob inside `SYSTEM`.

**Applies to:** Windows XP through 11 and Windows Server 2003 through 2025. The format is
chosen from the value itself, as AppCompatCacheParser 2026.10 does: XP (`0xDEADBEEF`),
Vista/2003/2008 (`0xBADC0FFE`), Windows 7/2008 R2 (`0xBADC0FEE`), Windows 8.0/2012 (`00ts`),
Windows 8.1/2012 R2 (`10ts` at offset 128) and Windows 10/11 (a header of `0x30` or `0x34`
bytes, then `10ts` entries).

Earlier versions of AppCompatTriage read only the Windows 10/11 layout. A Windows 8.1 value
was misread as Windows 10 by that reader; it is now parsed as Windows 8.1, so its rows and
`Executed` values change. Rows recovered from the value's slack (`FromSlack = True`) are new
too.

## Quick start

Let it find the `SYSTEM` hive anywhere in a mounted capture:

```bash
AppCompatTriage -d /mnt/triage --csv ./out
```

Name the hive yourself, CSV plus NDJSON:

```bash
AppCompatTriage -f "/mnt/triage/C/Windows/System32/config/SYSTEM" --csv ./out --json ./out
```

If your collector did not grab the hive's `.LOG1`/`.LOG2` transaction logs, tell
AppCompatTriage not to look for them:

```bash
AppCompatTriage -f "/mnt/triage/C/Windows/System32/config/SYSTEM" --csv ./out --nl
```

`TriageSuite run <capture> --out <dir>` runs it for you as part of a full pass.

## What to feed it

One file: `C:\Windows\System32\config\SYSTEM`. Bring its transaction logs
(`SYSTEM.LOG1`, `SYSTEM.LOG2`) along if you have them — AppCompatTriage replays them so you
read the hive as the OS would after recovery, which can add entries a raw hive read misses.
`--nl` skips that pairing. Logs are replayed as Registry 2026.10 replays them: each log from its own sequence number,
stopping at the first gap or bad entry, with the log holding the earlier entries going first. As AppCompatCacheParser 2026.10 does, the
hive is replayed only when its two sequence numbers differ, so a hive whose header checksum is
wrong but whose sequence numbers agree is read as it is; one that is replayed with a bad
checksum is recovered from the newer log. A zero-byte log is ignored. A dirty hive with no log
that can be applied (none collected, `--nl`, or every log empty or skipped) is read as it is,
with a `warning: … is dirty and no transaction log could be applied` line. A log written before the
hive was last reorganized is still skipped with a `warning:` line (our divergence, kept; see
[AmcacheTriage](AmcacheTriage.md#what-to-feed-it)).

On Windows XP the cache lives under `ControlSet00N\Control\Session Manager\AppCompatibility`
rather than `...\AppCompatCache`; AppCompatTriage looks there when the `AppCompatCache` key is
missing, as AppCompatCacheParser does. The value read is the one named exactly
`AppCompatCache`.

Vista and Windows 7 lay their entries out differently on 32- and 64-bit Windows. The hint
comes from the hive: `Select\Current` names the current control set, and its
`Control\Session Manager\Environment\PROCESSOR_ARCHITECTURE` equal to `x86` means 32-bit.
A hive that has neither is taken as 64-bit with a `warning:` line. The hint is then checked
against the first entry: when the data only makes sense in the other layout, that layout is
used and a `warning: ControlSet00N: The AppCompatCache entries are laid out as on NN bit
Windows…` line says so.

In directory mode the scan is content-validated, not name-based: a candidate must not be a
`.LOG*` sibling and must start with the `regf` hive magic. A file named `SYSTEM` that fails
the magic check is reported as corrupt rather than quietly skipped, so you find out about a
truncated collection instead of drawing conclusions from silence.

**Important collection caveat:** the cache is only written to the hive at **shutdown**. A
`SYSTEM` hive pulled from a live, still-running machine reflects the *previous* boot. If you
need entries from the current session, they are not there yet — that is Windows, not the
tool.

## Reading the output

Eight columns. How to use them:

| Column | What you do with it |
|---|---|
| `Path` | Your lead. Sort it, grep it for suspicious directories, compare it against a known-good baseline of the same OS build. |
| `Executed` | `Yes`/`No`, or `NA` where the format does not record it (XP, and 32-bit 2003/Vista/2008). `Yes` is strong evidence of execution. **`No` is not evidence of non-execution** — see Gotchas. |
| `LastModifiedTimeUTC` | The binary's own last-modified time, not the execution time. Cluster on it to group dropped files; compare it against the `$MFT` to spot timestomping. |
| `CacheEntryPosition` | The cache is roughly **most-recent-first** within a control set. A low position means the entry was touched recently relative to the others — useful for ordering when you have no timestamps. |
| `ControlSet` | Which `ControlSet00N` the row came from. Multiple control sets mean multiple snapshots of the cache; compare them. |
| `Duplicate` | `True` when the same (timestamp, path) pair already appeared earlier across all control sets. Filter these out for a clean list, keep them when you want to see what repeats across control sets. |
| `SourceFile` | The hive the row came from — matters on multi-host or multi-image work. |
| `FromSlack` | `True` for an entry recovered from the slack of the value's data cell — an entry that has dropped out of the cache. These follow the control set's live entries, numbered on from them. Collected hives usually zero-fill this slack, so `True` is rare; when it appears it is a lead the live cache no longer shows. |

Pivots that pay off:

- **`Path` → AmcacheTriage.** Amcache gives you a SHA-1 for the same binary, which you can
  take straight to VirusTotal or a hash blocklist. ShimCache has no hashes.
- **`Path` → PETriage.** If Prefetch exists for the same binary, you get real run counts
  and last-run times, which ShimCache cannot give you.
- **`Path` → MFTriage.** Recover creation time, size, and whether the file is still there.
- **`Path` → LolTriage.** Feed AppCompatTriage's CSV to LolTriage and it will flag known
  abused RMM tools and vulnerable drivers by filename automatically.
- **Order-only reasoning.** With no usable timestamps, use `CacheEntryPosition` to
  establish that binary A was cached more recently than binary B in the same control set.

## Gotchas you will hit

- **An unrecognisable value fails the whole hive.** If any control set's `AppCompatCache`
  value is too small or of no known format, AppCompatTriage reports an error for the hive
  and writes no file, as AppCompatCacheParser aborts before it opens its CSV. The message
  is AppCompatCacheParser's (`Unable to determine operating system! …`). A zero-length
  value counts as absent and that control set is skipped.
- **A damaged entry is a warning, not a failure.** Each one gives a
  `warning: ControlSet00N: Entry …` line and every entry that could be read is written. The
  run still succeeds, where AppCompatCacheParser writes the same rows and exits 1 — a
  script keyed on the exit code sees the difference. On Windows 8 and later a damaged entry
  ends that control set's walk, because the entry sizes are what lead to the next one.
- **`Executed = No` proves nothing.** The flag is set by the shim engine's own logic, not by
  a general execution monitor. Plenty of programs that ran show `No`. Treat `Yes` as
  evidence, `No` as absence of evidence.
- **The timestamp is the file's, not the run's.** A common misreading. ShimCache tells you
  *when the binary was last modified*, never when it ran.
- **Entries are not proof of execution at all**, strictly speaking — the cache records
  binaries the OS *evaluated*. Directory listings in Explorer have been shown to create
  entries. Use ShimCache to establish presence and to generate leads; corroborate execution
  with Prefetch, Amcache, event logs, or `$J`.
- **Only flushed at shutdown.** Repeated from above because it catches people out on live
  triage.
- **RETriage also reports `AppCompatCache`.** That is not a duplication to worry about:
  RETriage's plugin surfaces the raw registry value, AppCompatTriage decodes the blob's
  internal entries. Use AppCompatTriage for the entry list.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover SYSTEM hives under this directory
-f, --file <FILE>             Explicit SYSTEM hive file (repeatable)
```

Output — at least one required:

```
--csv <DIR>                   Write AppCompatCacheParser-compatible CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
--overwrite                   Replace existing output files
--nested-output               Preserve the legacy nested output layout under <root>/AppCompatTriage/<identity>/
```

AppCompatTriage options:

```
--nl                          Skip pairing the SYSTEM hive with its .LOG1/.LOG2 transaction-log siblings
```

The SYSTEM hive is read with its logs replayed but without deleted-record
recovery: the ShimCache value, and its slack, are read from the hive's
current state only.

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/Registry/`:

| File | Contents |
|---|---|
| `<stamp>_AppCompatTriage_results_AppCompatCache.csv` | one row per ShimCache entry |

No `PerUser/` directory and no `TriageUser` column — ShimCache is host-level data, so every
row is already system-scoped.

Standalone, the default output layout is flat: one file per dataset directly under the
`--csv`/`--json` root, with a `<yyyyMMddHHmmss>_` run stamp and the identity (`system` here)
folded into the name:

```
<out>/
  system_<yyyyMMddHHmmss>_AppCompatTriage_AppCompatCache_Output.csv
  system_<yyyyMMddHHmmss>_AppCompatTriage_AppCompatCache_Output.json   # NDJSON, if --json used
```

`--nested-output` gives the legacy tree instead:

```
<out>/
  AppCompatTriage/
    system/
      AppCompatTriage_AppCompatCache_Output.csv
      AppCompatTriage_AppCompatCache_Output.json
```

`--csvf`/`--jsonf` override the basename only; the run stamp and identity folding still
apply in flat mode. All rows from every `ControlSetNNN` key in one hive
go to a single file, ordered by control set and then by cache position, each control
set's slack rows after its live ones. A hive with no
cache at all (no `ControlSetNNN` key carries an `AppCompatCache` value) produces no file,
as AppCompatCacheParser does.

### Output fields

All 8 fields are strings; an empty string means absent.

| Field | Notes |
|---|---|
| `ControlSet` | Control set number the entry came from (e.g. `"1"` for `ControlSet001`) — not necessarily the active `CurrentControlSet`; every root key named `ControlSet` plus three digits is parsed, in ascending order |
| `CacheEntryPosition` | 0-based position of the entry within its control set's cache blob |
| `Path` | Program path as stored, with a leading `\??\` device prefix stripped |
| `LastModifiedTimeUTC` | ISO 8601 UTC from the entry's FILETIME; empty when the FILETIME is 0 or decodes to year 1601 |
| `Executed` | `"Yes"`/`"No"`/`"NA"`. Windows 10/11: `Yes` when the entry's data block carries tag `0x100`, the rule AppCompatCacheParser uses since 2026.10 (earlier versions, and this tool before then, tested whether the last 4 bytes equal 1, which missed some executions and flagged some entries that were not executed). Windows 7 and 8.x: `Yes` when insertion flag `0x2` is set; 64-bit 2003/Vista/2008 the same. `NA` for XP and 32-bit 2003/Vista/2008, which do not record it. |
| `Duplicate` | `"True"`/`"False"` — `"True"` when the entry's key (FILETIME, or 0 if nulled, plus the uppercased path) was already seen earlier in emission order, across all control sets, slack rows included |
| `SourceFile` | Full path to the SYSTEM hive the entry was read from |
| `FromSlack` | `"True"`/`"False"` — `"True"` for a Windows 8 to 11 entry recovered from the slack of the value's data cell that is no longer in the cache. Slack copies of entries still in the cache (same key as for `Duplicate`) are left out, as AppCompatCacheParser 2026.10 does |

### Compatibility with AppCompatCacheParser

Compatible with Eric Zimmerman's AppCompatCacheParser 2026.10: identical 8-column header
(`ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile,FromSlack`),
the same `\??\` prefix stripping, the same timestamp nulling for zero/epoch-1601 FILETIMEs,
the same format detection and `Executed` rules for every format, the same control-set
selection, the same slack recovery, and duplicate detection on the same key (FILETIME +
uppercased path) tracked in emission order across all control sets. AppCompatTriage adds
NDJSON output. Row-for-row parity, `FromSlack` included, is enforced against
AppCompatCacheParser 2026.10 CSV fixtures for the three test captures and for the DFIR
Artifact Museum Windows 11 hive AppCompatCacheParser's own tests use (its slack holds five
copies of live entries, none of which may become a row). No test capture holds a pre-Windows
10 hive: the legacy formats are proven entry by entry against upstream's sample values
(XP, 2008, Windows 7 x86/x64, 8.0, 8.1). Two differences: a damaged entry leaves the exit
code at success, and a dirty hive with no usable log is read with a warning where
AppCompatCacheParser aborts.
