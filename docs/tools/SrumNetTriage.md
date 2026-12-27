# SrumNetTriage

**Run SrumNetTriage after SrumETriage to get the two answers a data-theft investigation actually
needs: how much data left the host, per application per user per day — and at what hours.**

SrumETriage gives you one row per application per hourly SRUM snapshot, which is thousands of
rows of raw counters. SrumNetTriage rolls them up into three summary tables, sorted so the
findings are at the top: daily volume totals ranked by bytes sent, an hour-of-day fingerprint
that flags off-hours concentration, and connection-duration sessions.

Like LolTriage, its input is **another TriageSuite tool's CSV output**, not raw artifacts. Run
SrumETriage (or a full `TriageSuite run`) first, then point SrumNetTriage at the output. There is
no Zimmerman equivalent to this tool.

## What it's for

- **Answering "how much left, and who moved it?"** `DailySummary` is grouped by
  `(Date, ExeInfo, UserName)` and sorted by bytes sent descending. The first row is your lead.
- **Finding off-hours activity that raw volume hides.** `HourlyFingerprint` computes each hour's
  share of an executable's total bytes sent, so a browser that normally moves data all day but
  spiked at 3 a.m. surfaces even though its raw 3 a.m. volume is modest. Sorted so off-hours
  spikes rank first.
- **Distinguishing a burst from a habit.** Daily totals plus sample counts show whether an
  exfiltration was one event or a nightly routine.
- **Sizing connection activity.** `SessionSummary` totals connected seconds per application per
  day — a program holding a connection open for hours is a different story from one making brief
  calls.
- **Working in the host's local time.** `--tz`, or `--system-hive` to read the offset out of the
  capture's own SYSTEM hive, so "off-hours" means off-hours where the machine was.

## Quick start

Roll up a prior SrumETriage run:

```bash
SrumNetTriage -d /path/to/prior-srumetriage-output --csv ./out
```

**The run you actually want** — local time and the organisation's real business hours:

```bash
SrumNetTriage -d /path/to/prior-srumetriage-output --csv ./out --tz -05:00 --business-hours "07:00-19:00"
```

(`--tz=-05:00` also works, as a single argument.)

Let it read the timezone out of the capture instead of typing it:

```bash
SrumNetTriage -d /path/to/prior-srumetriage-output --csv ./out \
  --system-hive /mnt/triage/.../Windows/System32/config/SYSTEM
```

Specific files, CSV and NDJSON:

```bash
SrumNetTriage -f ./SrumETriage_NetworkUsages_Output.csv \
              -f ./SrumETriage_NetworkConnections_Output.csv --csv ./out --json ./out
```

## What to feed it

A `.csv` is accepted only if its **header line** matches one of two known exact schemas —
content-gated, never by filename: SrumETriage's `NetworkUsages` output, or its
`NetworkConnections` output. Anything else under `-d` is silently skipped, so pointing it at a
whole output tree is safe.

Which datasets you get depends on which inputs are present:

| Input present | Output you get |
|---|---|
| `NetworkUsages` | `DailySummary` and `HourlyFingerprint` |
| `NetworkConnections` | `SessionSummary` |

**Set the timezone.** SrumETriage's `Timestamp` column is UTC (the project-wide convention).
Without `--tz` or `--system-hive`, `HourOfDay` and `OutsideBusinessHours` reflect **UTC**, and
your off-hours analysis is wrong by the host's offset — silently, with no warning. Pass one of
them. `--tz` always wins when both are given.

Rows with an unparseable or blank `Timestamp` are skipped rather than grouped under an invented
date.

## Reading the output

### DailySummary — the exfil-volume answer

Grouped by `(Date, ExeInfo, UserName)` from `NetworkUsages` rows, **sorted by `BytesSentTotal`
descending**. Read from the top.

| Field | What you do with it |
|---|---|
| `BytesSentTotal` | The number. This is the column the investigation turns on. |
| `ExeInfo` + `UserName` | Which program, whose session. |
| `Date` | Local calendar day per `--tz`. |
| `BytesReceivedTotal`, `TotalBytes` | Context — a large *received* total with a small sent total is a download, not an upload. |
| `SampleCount` | How many SRUM samples contributed (roughly hourly), so you can tell a sustained day from a single spike. |
| `DominantInterfaceType` | Wired, Wi‑Fi, mobile broadband, VPN. |
| `DistinctProfiles` | How many distinct networks the activity spanned in that group. |

Work it by scanning the top rows for anything that is not an expected heavy talker (backup
agent, Windows Update, OneDrive, a browser during work hours) — then check whether the *user*
and the *day* make sense.

### HourlyFingerprint — the "hours of abuse" answer

Grouped by `(ExeInfo, UserName, HourOfDay)` with dates collapsed across the input file, **sorted
by `OutsideBusinessHours` descending, then `PctOfExeBytesSent` descending**. The top of this
file is, by construction, off-hours concentration.

| Field | What you do with it |
|---|---|
| `OutsideBusinessHours` | `true` when the hour falls outside `--business-hours`. |
| `PctOfExeBytesSent` | **The key column.** This bucket's bytes sent as a share of that executable's all-hour total. It normalises chatty applications, so a concentration at an unusual hour stands out even when the raw volume is unremarkable. |
| `HourOfDay` | 0–23, local per `--tz`. |
| `BytesSentTotal`, `BytesReceivedTotal`, `SampleCount` | The raw numbers behind the percentage. |

A high `PctOfExeBytesSent` in a single off-hours bucket is the signature you are looking for:
the program did most of its sending when nobody was supposed to be working.

### SessionSummary — connection duration

Grouped by `(Date, ExeInfo, UserName)` from `NetworkConnections` rows, sorted by
`TotalConnectedSeconds` descending. `TotalConnectedSeconds` is the sum, over the day's
connections, of each connection's largest `ConnectedTime` snapshot (the counter is cumulative).
`SessionCount` is the number of distinct connections, keyed by `ConnectStartTime` +
`InterfaceLuid` + `L2ProfileId`. Useful for spotting a tool that maintained a long-lived
connection — a reverse shell, a remote-access agent, a sync client.

### Pivots that pay off

- **Top `ExeInfo` → AmcacheTriage / PETriage.** Hash the binary and confirm execution.
- **`Date` + `HourOfDay` → EvtxTriage.** Who was logged on in that hour, and how (console, RDP,
  network)?
- **The spike day → BrowserTriage, MFTriage `$J`, RBTriage.** What was uploaded, where it was
  staged, what was deleted afterwards.
- **`UserName` → RETriage `ProfileList`, SBETriage, JLETriage.** Build out what that account was
  doing around the spike.

## Gotchas you will hit

- **Default is UTC, silently.** With neither `--tz` nor `--system-hive`, hour-of-day and
  business-hours flags reflect UTC and no warning is printed. This is the mistake to avoid.
- **`--system-hive` is not DST-aware.** It reads a single static offset snapshot
  (`ActiveTimeBias` if present, else `Bias` + `StandardBias`) from
  `ControlSet00N\Control\TimeZoneInformation` — not a per-timestamp calculation against
  `StandardStart`/`DaylightStart`. A capture spanning a DST transition will have part of its data
  off by the DST delta, normally 60 minutes.
- **`--system-hive` does not replay transaction logs.** Unlike RETriage, it opens the hive file
  directly and ignores sibling `SYSTEM.LOG1`/`SYSTEM.LOG2`, and, as SrumECmd 2026.10, says nothing
  when the hive is dirty (the usual state of a live collection). It falls back to UTC with a warning if
  the hive cannot be opened or no usable bias value is found.
- **Each input file is aggregated independently.** There is no cross-file rollup: `NetworkUsages`
  output from several hosts in one directory produces separate per-file rollups, not one combined
  view.
- **Volume figures inherit SRUM's accuracy.** They are Windows' own resource-management counters,
  good for magnitude and comparison, not an exact ledger. And SRUM records no destinations — no
  IPs, no hostnames, no ports.
- **Retention is SRUM's, roughly 30–60 days.** A quiet period at the start of the range may just
  be the edge of the data.
- **A connection spanning local midnight counts once on each date.** `SessionSummary` groups by
  local calendar day, so a connection whose hourly snapshots straddle local midnight is counted
  in both days' `SessionCount`, each contributing the largest `ConnectedTime` snapshot recorded
  on that particular date.
- **Which files appear is evidence-dependent.** A run over a tree with `NetworkConnections` output
  but no `NetworkUsages` produces only `SessionSummary`.
- **Not wired into `TriageSuite run`.** Always an explicit second pass, the same convention
  LolTriage uses.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover CSV output files under this directory
-f, --file <FILE>             Explicit CSV output file (repeatable)
```

Output — at least one required:

```
--csv <DIR>                   Write CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
--overwrite                   Replace existing output files
--nested-output               Preserve the legacy nested output layout under <root>/SrumNetTriage/<identity>/
```

SrumNetTriage options:

```
--tz <OFFSET>                 Local UTC offset used to bucket activity by hour-of-day
                               and calendar day, as "+HH:MM"/"-HH:MM" (also accepts
                               "UTC"). Default: UTC, or the value auto-detected from
                               --system-hive if given. Always wins over --system-hive
                               when both are passed.
--system-hive <PATH>          Optional SYSTEM hive to auto-detect the local UTC
                               offset from (ControlSet\Control\TimeZoneInformation),
                               instead of passing --tz by hand. Ignored if --tz is
                               also given. Falls back to UTC with a warning if the
                               hive can't be opened or no usable bias value is found.
--business-hours <WINDOW>     Local business-hours window used to flag off-hours
                               activity in the hourly-fingerprint dataset, as
                               "HH:MM-HH:MM". Supports overnight windows (e.g.
                               "22:00-06:00"). Default: "08:00-18:00".
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

### Output datasets and fields

#### DailySummary (`SrumNetTriage_DailySummary_Output`)

Grouped by `(Date, ExeInfo, UserName)`, sourced from `NetworkUsages` rows. Sorted by
`BytesSentTotal` descending.

| Field | Notes |
|---|---|
| `Date` | Local calendar day (per `--tz`), `YYYY-MM-DD` |
| `ExeInfo` | Executable, from the source row |
| `UserName` | From the source row |
| `BytesSentTotal` | Sum of `BytesSent` for the group |
| `BytesReceivedTotal` | Sum of `BytesReceived` for the group |
| `TotalBytes` | `BytesSentTotal + BytesReceivedTotal` |
| `SampleCount` | Row count in the group (SRUM samples roughly hourly) |
| `DominantInterfaceType` | Most frequent `InterfaceType` in the group |
| `DistinctProfiles` | Count of distinct `L2ProfileId` values in the group |

#### HourlyFingerprint (`SrumNetTriage_HourlyFingerprint_Output`)

Grouped by `(ExeInfo, UserName, HourOfDay)`, dates collapsed across the whole input file. Sorted
by `OutsideBusinessHours` descending, then `PctOfExeBytesSent` descending, so off-hours
concentration spikes rank first.

| Field | Notes |
|---|---|
| `ExeInfo`, `UserName` | As in `DailySummary` |
| `HourOfDay` | 0–23, local hour per `--tz` |
| `BytesSentTotal` / `BytesReceivedTotal` | Sum per bucket |
| `SampleCount` | Row count per bucket |
| `PctOfExeBytesSent` | This bucket's `BytesSentTotal` ÷ that exe's all-hour total across the file — normalizes chatty apps so a concentration at an unusual hour stands out even when raw volume is modest |
| `OutsideBusinessHours` | `true` when `HourOfDay` falls outside `--business-hours` |

#### SessionSummary (`SrumNetTriage_SessionSummary_Output`)

Grouped by `(Date, ExeInfo, UserName)`, sourced from `NetworkConnections` rows. Sorted by
`TotalConnectedSeconds` descending.

| Field | Notes |
|---|---|
| `Date`, `ExeInfo`, `UserName` | As in `DailySummary` |
| `SessionCount` | Distinct connections, keyed by `ConnectStartTime` + `InterfaceLuid` + `L2ProfileId` |
| `TotalConnectedSeconds` | Sum, over the day's connections, of each connection's largest `ConnectedTime` snapshot (the counter is cumulative) |

### What it reads, precisely

A `.csv` is accepted only if its header line matches SrumETriage's `NetworkUsages` or
`NetworkConnections` output schema exactly — mirroring those records' field order. Anything else
under `-d` is silently skipped. Rows with an unparseable or blank `Timestamp` are skipped rather
than grouped under an invented date. Each matched input file is aggregated independently: if
`NetworkUsages` output from several hosts is merged into one directory, per-file rollups remain
separate rather than becoming a single cross-file rollup.

### Output layout

The default layout is flat: every dataset file directly under the `--csv`/`--json` root, with a
14-digit `<yyyyMMddHHmmss>_` run stamp and the identity folded into the filename. SrumNetTriage
is system-scoped (findings are host-level), so the identity is `system`:

```
<out>/
  system_<yyyyMMddHHmmss>_SrumNetTriage_DailySummary_Output.csv
  system_<yyyyMMddHHmmss>_SrumNetTriage_HourlyFingerprint_Output.csv
  system_<yyyyMMddHHmmss>_SrumNetTriage_SessionSummary_Output.csv
```

`--nested-output` gives the legacy tree:

```
<out>/
  SrumNetTriage/
    system/
      SrumNetTriage_DailySummary_Output.csv
      SrumNetTriage_HourlyFingerprint_Output.csv
      SrumNetTriage_SessionSummary_Output.csv
```

`--csvf`/`--jsonf` override the primary (`DailySummary`) basename only; the other two datasets
derive their names from it via a suffix (`_HourlyFingerprint`, `_SessionSummary`), the same
convention SrumETriage uses for its own multi-dataset output.

#### No Velo layout — and what that means for Timeline Explorer

SrumNetTriage is a standalone second-pass CLI, not part of `TriageSuite run`'s tool registry, and
its CLI only ever builds a flat or nested layout. There is no `--layout` flag and no `velo` mode.
Run it as a second pass over a Velo-layout output tree's
`SrumETriage_results_NetworkUsages*.csv` / `_NetworkConnections*.csv` files exactly as shown
above.

**The bundled Timeline Explorer sessions already expect its output.** The `Network_And_Browser`
session in `resources/velo/TimelineExplorerSessions.json` names
`SystemActivity/*_SrumNetTriage_results*.csv`, which no `TriageSuite run` can produce — the
session is written in anticipation of the second pass, and an empty-looking result there means
the second pass has not been run, not that the pattern is wrong. To land output the pattern
matches, write into the `SystemActivity/` category with a `--csvf` basename carrying a 14-digit
run-stamp prefix:

```bash
C=<out>/Processed-<HOST>-<stamp>
SrumNetTriage -d "$C" --csv "$C/SystemActivity" \
    --csvf "<yyyyMMddHHmmss>_SrumNetTriage_results.csv"
```

Verified on a real tree, the names that produces are the ones the pattern's trailing `*` absorbs:
`system_<stamp>_SrumNetTriage_results.csv`, `..._results_HourlyFingerprint.csv`, and
`..._results_SessionSummary.csv`. *Which* of the three appear is evidence-dependent, as
everywhere else in this tree. The stamp prefix is what makes the flat layout put the identity
label in front rather than before the extension; with no `--csvf` the same run writes
`system_<stamp>_SrumNetTriage_DailySummary_Output.csv`, `..._HourlyFingerprint_Output.csv` and
`..._SessionSummary_Output.csv`, none of which that pattern matches. See "Timeline Explorer
sessions" in `docs/tools/TriageSuite.md`.
