# RBTriage

**Use RBTriage to find out what a user deleted, when, and how big it was — even though the
file content is long gone.**

Every time a file is sent to the Recycle Bin, Windows writes a small metadata record beside
it recording the file's *original full path*, its *size*, and the *moment it was deleted*.
That record survives even after the recycled copy is purged in some cases, and it is
attributed to a specific user by the SID in its path. RBTriage reads those records — the
modern `$I` files and the legacy `INFO2` databases — and gives you one row per deleted file
in CSV and NDJSON.

## What it's for

- **Proving data staging or theft.** A user deleted `\\fileserver\HR\Salaries_2026.xlsx`
  from their desktop at 02:14 — the original path names the source, the size tells you how
  much, and the timestamp puts it on your timeline.
- **Anti-forensics and cleanup.** A burst of deletions clustered in minutes, especially of
  tools, logs, or scripts, usually marks an attacker tidying up before leaving.
- **Recovering what you cannot see.** Deleted filenames and paths are often the only
  surviving evidence that a file ever existed on the box. The path alone can name a tool
  (`mimikatz.exe`), an archive (`exfil.7z`), or a staging directory.
- **Attribution.** Records are keyed by the owning SID, so "who deleted it" comes for free.
- **Dating an intrusion window.** `DeletedOn` is a reliable, hard-to-forge timestamp
  written by the OS.

**Applies to:** any Windows from 95 through Windows 11. RBTriage reads all three formats it
may meet — v1 `$I` (XP–8.1), v2 `$I` (10/11), and `INFO2` (95–XP/2003) — and tells you which
one produced each row.

## Quick start

Point it at a mounted capture and let it find every Recycle Bin on the volume:

```
RBTriage -d /mnt/triage --csv ./out --json ./out
```

Just one record you already care about:

```
RBTriage -f "/mnt/triage/C/\$Recycle.Bin/S-1-5-21-1234/\$IABC123.docx" --csv ./out
```

Quiet it down for a big capture, where per-file chatter buries the summary:

```
RBTriage -d /mnt/triage --csv ./out -q
```

Inside a full suite run you get this for free — `TriageSuite run <capture> --out <dir>`
invokes RBTriage along with everything else.

## What to feed it

With `-d`, RBTriage walks the tree and picks up Recycle Bin artifacts wherever they are. In
a real capture they live at:

| Windows | Path |
|---|---|
| Vista and later | `C:\$Recycle.Bin\<SID>\$I******.<ext>` |
| XP / 2003 | `C:\RECYCLER\<SID>\INFO2` |
| 95–XP (FAT) | `C:\RECYCLED\INFO2` |

You do **not** need the paired `$R` file (the recycled content itself) for RBTriage to
work — the `$I` metadata record stands alone. If your collector grabbed the `$R` files too,
keep them: they are the actual recoverable data, and RBTriage's output tells you which ones
are worth carving out.

## Reading the output

One row per deleted file. Five columns, and each one earns its place:

| Column | What you do with it |
|---|---|
| `FileName` | The **original full path** before deletion — your primary lead. Sort on it, grep it for tool names, archive extensions, and paths outside the user profile. |
| `DeletedOn` | ISO 8601 UTC. Sort ascending and look for bursts; correlate against logon sessions, process execution, and file-create times from MFTriage. |
| `FileSize` | Bytes. Large deletions of archives are a staging signal; a 4 GB `.7z` deleted after an outbound transfer tells a story. |
| `FileType` | `$I` or `INFO2`, i.e. which artifact format the row came from. Useful when a capture spans systems of different vintages. |
| `SourceName` | Path to the artifact on disk, so you can go back to the raw record — and, critically, the **SID** that owns the deletion. |

Pivots that pay off:

- **Deleted path → MFT.** Take `FileName` to MFTriage's `$MFT` output to recover
  creation/modification times and, if the entry is still resident, the data itself.
- **Deleted path → `$J`.** The change journal often holds the whole lifecycle of the file:
  created, renamed, written, deleted. RBTriage gives you the name to search for.
- **`DeletedOn` → event logs.** Bracket the deletion time in EvtxTriage output to see who
  was logged on and what ran.
- **SID → user.** RBTriage reports the raw SID (see Gotchas); RETriage's ProfileList
  output resolves it to a username.

## Gotchas you will hit

- **SIDs are not resolved to usernames.** Identity is the raw Recycle Bin SID from the
  artifact path. Map it yourself against a SOFTWARE hive's ProfileList (RETriage's
  ProfileList plugin, or RETriage output from the same capture). Automatic resolution is
  planned for a later milestone.
- **Deleted *folders* are listed only when their `$R` directory was collected.** As RBCmd
  does, a folder's `$I` row is followed by one row per file under its sibling `$R`
  directory (`FileName` = the folder's original path plus the relative path; the `$I`'s
  `SourceName` and `DeletedOn`). A collection that took only the `$I` files gets the
  folder's own row and nothing about its contents; go to the `$MFT` for the children then.
- **`Removed` is about INFO2 only.** On XP-era systems a restored or emptied file keeps its
  INFO2 record with the first byte of its ANSI path cleared; `Removed` is `True` for those.
  It is always `False` for `$I` rows.
- **A purged Recycle Bin can still leave `$I` records**, and an `$I` record does not promise
  the content is recoverable. Treat the row as evidence of a deletion event, not as a
  guarantee of a file you can pull back.
- **Timestamps are UTC, RBCmd's are local.** If you are diffing against an RBCmd run, that
  difference is intentional, not a bug.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover Recycle Bin artifacts under this directory
-f, --file <FILE>             Explicit $I or INFO2 file (repeatable)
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

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

RBTriage has no tool-specific flags beyond this shared set.

### Output layout

Under the default `--layout velo`, output lands in
`Processed-<HOST>-<stamp>/FileSystem/`:

| File | Contents |
|---|---|
| `<stamp>_RBTriage_results.csv` | every SID merged, plus a trailing `TriageUser` column |
| `PerUser/<stamp>_RBTriage_results_<SID>.csv` | one SID, columns exactly as documented above |

RBTriage is a user-specific tool: every record belongs to an identity, so the
category-root file is always the merge, and `TriageUser` is how you filter it.

Under `--layout native`:

```
<out>/
  RBTriage/
    users/
      <SID>/
        RBTriage_Output.csv     # one row per deleted file
        RBTriage_Output.json    # same records as NDJSON
```

### Output fields

| Field | Type | Notes |
|---|---|---|
| `SourceName` | string | Full path to the source `$I` or `INFO2` file |
| `FileType` | string | `"$I"` or `"INFO2"` — which artifact format produced the record |
| `FileName` | string | Original path/name of the deleted file, as recorded by the Recycle Bin |
| `FileSize` | integer (i64) | Size of the deleted file in bytes |
| `DeletedOn` | timestamp | Deletion time as ISO 8601 UTC |
| `Removed` | bool | INFO2: the file has left the Recycle Bin (restored or emptied). Always `False` for `$I` |

### Compatibility with RBCmd

Column-compatible with Eric Zimmerman's RBCmd 2026.10 — same field names, with the
intentional ISO 8601 UTC timestamp difference against RBCmd's local-time strings. INFO2
files with 280-byte (Windows 95/98/ME, ANSI path only) and 800-byte records are both read.
RBTriage adds NDJSON output, which RBCmd does not provide.
