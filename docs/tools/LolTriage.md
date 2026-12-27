# LolTriage

**Run LolTriage after a triage pass to have it tell you which of the files you already parsed
are known-abused tools: vulnerable signed drivers (LOLDrivers) and remote-management software
attackers live off (LOLRMM).**

Unlike every other tool in the suite, LolTriage's input is *other tools' CSV output*, not raw
forensic artifacts. It reads what AmcacheTriage, AppCompatTriage, MFTriage, PETriage, and
RBTriage produced, cross-references every path and hash against two checked-in reference
snapshots — [LOLDrivers](https://loldrivers.io) and [LOLRMM](https://lolrmm.io) — and emits one
row per match, with a confidence level and a MITRE ATT&CK ID where the reference data has one.

**It is a second pass.** Run a `TriageSuite run` (or the individual tools) first, then point
LolTriage at the output.

## What it's for

- **BYOVD detection.** A vulnerable or malicious signed driver on the box — matched by SHA-1
  where Amcache gave you one — is one of the highest-value findings in a triage, and easy to
  miss by eye among thousands of driver rows.
- **Finding the attacker's remote access.** LOLRMM covers the RMM tools (AnyDesk, ScreenConnect,
  Atera, and dozens more) that ransomware crews install as legitimate-looking persistence. If
  one is present and IT does not own it, you have found the access path.
- **Turning volume into leads.** You do not read 40,000 Amcache rows. LolTriage reads them for
  you and hands you the handful worth looking at.
- **ATT&CK mapping for a report.** `MitreAttackId` comes straight from LOLDrivers.
- **Working offline.** The reference snapshots are compiled into the binary, so it works on an
  air-gapped analysis host with no flags at all.

## Quick start

Point it at the output directory of a prior triage pass:

```bash
LolTriage -d /path/to/prior-triagesuite-output --csv ./out
```

Specific CSVs only, quietly:

```bash
LolTriage -f ./AmcacheTriage_UnassociatedFileEntries_Output.csv \
          -f ./AppCompatTriage_AppCompatCache_Output.csv --csv ./out -q
```

With newer reference data than the build has embedded:

```bash
LolTriage -d /path/to/prior-triagesuite-output --csv ./out --json ./out --refs ./custom-refdata
```

Refresh the embedded reference snapshots (needs network access, and a rebuild afterwards):

```bash
LolTriage --update-refs
```

## What to feed it

LolTriage accepts a `.csv` only if its **header line** matches one of six known exact schemas.
Matching is content-gated, never by filename, and anything else under `-d` is silently
skipped — so pointing it at a whole output tree is safe and is the normal way to run it.

The six accepted schemas, and what each contributes:

| Source | What it brings |
|---|---|
| Amcache `FileEntries` | Paths **and SHA-1 hashes** — the only source that enables `High`-confidence hash matching |
| Amcache `DriverBinaries` | Driver binaries, the primary LOLDrivers surface |
| AppCompatCache (ShimCache) | Paths of binaries the OS evaluated, including deleted ones |
| `$MFT` | Filenames present on the volume |
| Prefetch | Filenames of binaries that actually executed |
| Recycle Bin | Filenames of deleted files |

The practical consequence: **collect Amcache if you want hash-confidence matches.** The other
five sources can only support filename matching.

## Reading the output

One row per match. Read it in this order:

1. **`Confidence`** — `High` means a hash matched (Amcache SHA-1 against LOLDrivers);
   `Medium` means the filename matched and nothing more. Triage the `High` rows first.
2. **`ReferenceList`** — `LOLDrivers` (a vulnerable/malicious driver) or `LOLRMM` (an abused
   remote-management tool). Different investigations follow from each.
3. **`ReferenceName`** and **`ReferenceCategory`** — what the thing is: `vulnerable driver`,
   `RAT`, and so on.
4. **`EvidencePath`** — where it was on the box. A LOLRMM hit under `\Program Files\` may be
   IT's own tool; the same tool under `\Users\public\` or `\Temp\` is not.
5. **`EvidenceTimestamp`** — when, best-effort per source. Your entry into the timeline.
6. **`SourceTool`** / **`SourceDataset`** / **`SourceFile`** — which artifact said so, so you
   can go back and read the full original row, which always has more context than the match
   record.
7. **`MitreAttackId`** — for the report; LOLDrivers only.
8. **`EvidenceSha1`** — populated for Amcache-sourced rows only; take it to VirusTotal.

What to do next with a hit:

- **A `High`-confidence LOLDrivers match** → check whether the driver was actually loaded
  (`DriverBinaries` signing/kernel-mode fields, System event log 7045 service installs) and
  treat kernel-level compromise as the working hypothesis.
- **A LOLRMM match** → ask IT whether they own it. If not, find the install time
  (AmcacheTriage `ProgramEntries`, event logs) and treat it as the access vector. For AnyDesk
  specifically, the suite has a dedicated trace-log tool.
- **A `Medium` match on a real system path** → confirm the identity with a hash before you
  report it. Filename matching alone is a lead.

## Gotchas you will hit

- **`Medium` is not a positive.** Filename matching is **basename-only** — no directory-path
  or glob matching. A legitimate file that happens to share a name with a reference entry will
  match. Confirm with a hash.
- **Amcache's two file-entry datasets are indistinguishable to LolTriage.** AmcacheTriage
  writes Associated and Unassociated entries through the identical header and schema, so both
  report `SourceDataset` = `FileEntries`. Go back to the source file if the split matters.
- **LOLRMM hashes are never used.** LOLRMM's code-signing SHA-256 values are vendored but
  never compared, because none of the six source datasets record a SHA-256 — only Amcache's
  SHA-1. All LOLRMM matches are therefore filename-based and `Medium`.
- **Not wired into `TriageSuite run`.** It will not run itself; it is always an explicit second
  pass.
- **Reference data ages.** The snapshots are embedded at build time. On a long engagement, run
  `--update-refs` (or pass `--refs`) so you are matching against current data.
- **Absence of hits means very little.** LOLDrivers and LOLRMM cover known-abused tooling, not
  malware generally. A clean LolTriage run says nothing about custom implants.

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
--nested-output               Preserve the legacy nested output layout under <root>/LolTriage/<identity>/
```

LolTriage options:

```
--refs <DIR>                  Scan mode: load loldrivers_refs.json/lolrmm_refs.json from
                               this directory instead of the copies embedded in the binary.
                               --update-refs mode: write the freshly fetched snapshots here
                               instead of this source checkout's refdata/ directory.
--update-refs                 Fetch the latest LOLDrivers/LOLRMM data, reduce it, and write
                               loldrivers_refs.json/lolrmm_refs.json, then exit. Requires
                               network access. Cannot be combined with -d/-f/--csv/--json.
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

The reference snapshots are compiled into the binary at build time, so the tool works with no
`--refs` on any host you copy it to. Pass `--refs <DIR>` in a normal scan only to override
that with different or more recent data on disk; the directory must contain both
`loldrivers_refs.json` and `lolrmm_refs.json` in the reduced schema.

### Output fields

| Field | Notes |
|---|---|
| `SourceTool` | Which TriageSuite tool produced the matched row |
| `SourceDataset` | Which dataset within that tool |
| `SourceFile` | Path to the CSV LolTriage read the row from |
| `EvidencePath` | The path/filename value from the source row |
| `EvidenceSha1` | Empty unless the source row carried a hash (Amcache only) |
| `EvidenceTimestamp` | Best-effort per-source timestamp |
| `MatchType` | `Hash` or `Filename` |
| `ReferenceList` | `LOLDrivers` or `LOLRMM` |
| `ReferenceName` | Matched entry's driver filename tag / RMM tool name |
| `ReferenceCategory` | e.g. `vulnerable driver`, `RAT` |
| `MitreAttackId` | LOLDrivers' MITRE ATT&CK technique ID; empty for LOLRMM |
| `Confidence` | `High` (hash match) or `Medium` (filename-only match) |

### Output layout

The default layout is flat: every dataset file directly under the `--csv`/`--json` root, with a
14-digit `<yyyyMMddHHmmss>_` run stamp and the identity folded into the filename. LolTriage is
system-scoped (findings are host-level), so the identity is `system`:

```
<out>/
  system_<yyyyMMddHHmmss>_LolTriage_Output.csv
  system_<yyyyMMddHHmmss>_LolTriage_Output.json   # NDJSON, if --json used
```

`--nested-output` gives the legacy tree:

```
<out>/
  LolTriage/
    system/
      LolTriage_Output.csv
      LolTriage_Output.json
```

`--csvf`/`--jsonf` override the basename only; the run stamp and identity folding still apply
in flat mode. All findings from every input CSV go to a single output file (flat) or dataset
directory (nested).

#### No Velo layout — and what that means for Timeline Explorer

LolTriage is a standalone second-pass CLI, not part of `TriageSuite run`'s tool registry, and
its CLI only ever builds a flat or nested layout. There is no `--layout` flag on it and no
`velo` mode, so `--layout velo` has no effect. Run it as a second pass over a Velo-layout
output tree, pointing `--csv`/`--json` at the appropriate category directory.

**The bundled Timeline Explorer sessions already expect its output.** The
`Execution_Analysis` session in `resources/velo/TimelineExplorerSessions.json` names
`ThreatHunting/*_LolTriage_results.csv`, which no `TriageSuite run` can produce — the session
is written in anticipation of the second pass, and an empty-looking result there means the
second pass has not been run, not that the pattern is wrong. To land output the pattern
matches, write into the `ThreatHunting/` category with a `--csvf` basename carrying a 14-digit
run-stamp prefix:

```bash
C=<out>/Processed-<HOST>-<stamp>
LolTriage -d "$C" --csv "$C/ThreatHunting" \
    --csvf "<yyyyMMddHHmmss>_LolTriage_results.csv"   # -> system_<stamp>_LolTriage_results.csv
```

The stamp prefix is what makes the flat layout put the identity label in front rather than
before the extension; the default `--csvf` gives `system_<stamp>_LolTriage_Output.csv`, which
that pattern does not match. See "Timeline Explorer sessions" in `docs/tools/TriageSuite.md`.

### Refreshing the reference data

```bash
LolTriage --update-refs
```

Fetches `loldrivers.io` / `lolrmm.io`, reduces each to the schema above, and overwrites
`crates/lol-triage/refdata/loldrivers_refs.json` / `lolrmm_refs.json` in this source checkout —
the same files embedded into the binary at build time. Run it manually from a checkout with
network access and commit the result; it is never invoked automatically, and `LolTriage` must be
rebuilt afterwards to pick up the refreshed data as the embedded default.

Pass `--refs <DIR>` alongside `--update-refs` to write elsewhere instead — e.g. to inspect the
fetched data before deciding whether to commit it:

```bash
LolTriage --update-refs --refs /tmp/lol-refs-preview
```
