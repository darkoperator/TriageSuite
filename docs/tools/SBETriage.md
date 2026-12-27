# SBETriage

**Use SBETriage to show which folders a user browsed in Explorer — including folders on USB
drives, network shares, and encrypted containers that no longer exist.**

Windows stores a per-user record of every folder opened in Explorer, so it can remember that
window's size, position, and view mode. That bookkeeping — **shellbags** — leaves behind the
folder's full path, first and last interaction times, MRU ordering, and whether the user
actually explored it. It is one of the very few artifacts that proves a user *browsed* a
location, and it survives the folder's deletion.

SBETriage walks the `BagMRU`/`Bags` registry trees in NTUSER.DAT and UsrClass.dat,
reconstructs each entry's absolute path, and emits 19 columns of CSV and NDJSON.

## What it's for

- **Proving a user knew a folder existed.** Shellbags are created by *browsing*, so an entry
  for `\\fileserver\finance\payroll` is evidence the user navigated there — not merely that
  the share was mapped.
- **Recovering deleted, unmounted, and encrypted paths.** Entries persist after the folder is
  gone. Shellbags routinely name TrueCrypt/VeraCrypt volumes, mounted ISOs, and USB
  directories long after the media is detached.
- **Removable media and network shares.** The path itself tells you the drive letter or UNC
  share; correlate with SBETriage's timestamps to date the access.
- **Staging directories.** An attacker (or an insider) who assembled files somewhere leaves a
  shellbag for the directory they browsed to do it.
- **Establishing intent.** `HasExplored` distinguishes a folder the user actually opened from
  one merely enumerated as a parent in a path.
- **Ordering activity without absolute timestamps.** `MRUPosition` gives you relative
  recency within a bag even where timestamps are thin.

**Applies to:** Windows Vista through Windows 11 / Server. Shellbags exist from XP onward, but
the `BagMRU`/`Bags` layout parsed here — `Shell\BagMRU` and `ShellNoRoam\BagMRU` under
NTUSER.DAT, plus the UsrClass.dat variant — is the Vista-and-later structure. UsrClass.dat is a
separate per-user hive introduced in Vista and is parsed with its own BagMRU root.

## Quick start

One user's hive:

```bash
SBETriage -f "/mnt/triage/C/Users/alice/NTUSER.DAT" --csv ./out
```

Everything in a capture, CSV and NDJSON:

```bash
SBETriage -d /mnt/triage --csv ./out --json ./out
```

A dirty hive collected without its transaction logs:

```bash
SBETriage -f "/mnt/triage/C/Users/alice/UsrClass.dat" --csv ./out --nl
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

**Collect both hives per user — they hold different things:**

| Hive | Location | BagMRU root(s) |
|---|---|---|
| `UsrClass.dat` | `C:\Users\<u>\AppData\Local\Microsoft\Windows\UsrClass.dat` | `Local Settings\Software\Microsoft\Windows\Shell\BagMRU` |
| `NTUSER.DAT` | `C:\Users\<u>\NTUSER.DAT` | `Software\Microsoft\Windows\Shell\BagMRU`, `Software\Microsoft\Windows\ShellNoRoam\BagMRU` |

On modern Windows, **`UsrClass.dat` holds the bulk of the shellbag data** — if you collect only
one, collect that. The hive type is auto-detected from the filename.

Bring the transaction logs (`.LOG1`/`.LOG2` siblings). They are replayed when present, which
recovers entries a raw hive read would miss, and deleted records visible to the allocator scan
are recovered too. `--nl` processes hives that have no logs (allowing dirty hives) — use it when
your collector did not grab them, not as a default. A dirty hive read without a log it can apply
(under `--nl`, or with every log empty or skipped) draws a `warning: … is dirty and no
transaction log could be applied` line and is read as it is. Logs are replayed as Registry 2026.10 replays them: each log from its own sequence number,
stopping at the first gap or bad entry, with the log holding the earlier entries going first. A hive whose header
checksum is wrong is recovered from the newer log, as EZ's Registry library 2026.10 recovers it. A zero-byte
log is ignored. A log written before the hive was last reorganized is still skipped with a
`warning:` line (our divergence, kept; see [AmcacheTriage](AmcacheTriage.md#what-to-feed-it)).

## Reading the output

One row per shellbag entry, 19 columns:

| Column | What you do with it |
|---|---|
| `AbsolutePath` | **The reconstructed folder path — your primary lead.** Sort it, and scan for UNC paths, unusual drive letters, and directories that no longer exist. |
| `LastInteracted` | When the user last interacted with this folder. Your timeline key. |
| `FirstInteracted` | When the folder was first browsed — the "they found it on this date" timestamp. |
| `HasExplored` | The user actually opened this folder, rather than it merely appearing as a parent segment. **Filter on this to separate intent from path structure.** |
| `MRUPosition` | Recency ordering within the bag. Position 0 is most recent. |
| `LastWriteTime` | The registry key's last-write time — an independent timestamp on the entry. |
| `CreatedOn`, `ModifiedOn`, `AccessedOn` | The *target folder's* own timestamps as recorded in the shell item, which is how you learn about a folder you no longer have. |
| `MFTEntry`, `MFTSequenceNumber` | Direct pivot into MFTriage `$MFT` output. |
| `ShellType` | What kind of item this is — a drive, a folder, a control-panel item, a zip's contents, a network share. Useful for filtering the noise out. |
| `Value` | The raw item name as decoded from the shell item. |
| `BagPath`, `Slot`, `NodeSlot`, `ChildBags` | The tree structure: which bag, which slot, and how many children. Use these to reconstruct hierarchy and spot pruned branches. |
| `ExtensionBlockCount`, `Miscellaneous` | Structural detail and leftover fields. |

How to work the file in practice:

1. Filter `HasExplored` to true — the deliberate navigations.
2. Sort by `FirstInteracted`, and look for the day the interesting paths appear.
3. Scan `AbsolutePath` for anything not on `C:` — UNC shares, `E:`/`F:` drive letters,
   container mount points.
4. For each interesting path, check whether it exists in MFTriage's file listing. If it does
   not, the shellbag is the only surviving record of it.

Pivots that pay off:

- **`MFTEntry` → MFTriage.** Resolve the folder to its `$MFT` record.
- **Drive letter → SBETriage's own `ShellType` plus RETriage `VolumeInfoCache` and
  MFTriage `$Boot`.** Identify the volume, then name the physical device.
- **`AbsolutePath` → LETriage / JLETriage.** Browsing the folder and opening a file inside it
  are two artifacts; having both is a much stronger statement.
- **`FirstInteracted` → EvtxTriage.** Place the browsing inside a logon session, and check
  whether it was an RDP or network session.
- **`AbsolutePath` → RETriage `ComDlg32 OpenSavePidlMRU`.** Independent corroboration of the
  same directory from a different registry artifact.

## Gotchas you will hit

- **A shellbag proves browsing, not file access.** It says the user opened the folder, not that
  they opened anything in it. Pair with LETriage or JLETriage for file-level evidence.
- **Parent folders get entries too.** Navigating to a deep path creates entries for the
  intermediate directories. `HasExplored` is how you tell a deliberate stop from a passing
  segment — do not report every path in the file as a place the user went.
- **Timestamps are sparser than you want.** Not every entry carries every timestamp; the
  registry key's `LastWriteTime` is sometimes all you have.
- **Both hives, or you will miss most of it.** `UsrClass.dat` carries the bulk on modern
  Windows.
- **Zip contents show the item's own name.** `Value` is the name inside the archive; the folder
  that follows it in the item is not appended (SBECmd 2026.10 does the same).
- **An unresolved parent propagates downward.** Where a class-0x00 item's embedded PropertyStore
  display name cannot be decoded, `Value` becomes `Unknown-0x00` and every child entry inherits
  that as a path segment. A path containing `Unknown-0x00` is a decode gap, not a real directory
  name.
- **`--dedupe` is opt-in.** It collapses identical records (same `BagPath` + `Slot`).
- **`--dt` changes the timestamp format** from the ISO 8601 UTC default. SBECmd renders
  whole-second local time; SBETriage renders 7-digit FILETIME fractional seconds. Intentional.

## Reference

### Flags

```
Input (exactly one required):
  -d, --directory <DIR>         Recursively discover NTUSER.DAT / UsrClass.dat files
  -f, --file <FILE>             Explicit hive file (repeatable)

Output (at least one required):
  --csv <DIR>                   Write CSV output beneath this directory
  --json <DIR>                  Write NDJSON output beneath this directory
  --csvf <NAME>                 Override the default CSV basename
  --jsonf <NAME>                Override the default JSON basename
  --pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
  --overwrite                   Replace existing output files

SBETriage options:
  --nl                          No-logs mode: process hives that have no transaction-log
                                siblings (allow dirty / unclean hives without logs)
  --dedupe                      Deduplicate identical records (same BagPath + Slot)
  --dt <FORMAT>                 Timestamp format string for output (default: ISO 8601 UTC)

Diagnostics:
  -q, --quiet                   Suppress per-file informational messages
  --debug                       Emit debug-level diagnostics to stderr
  --trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/Registry/`:

| File | Contents |
|---|---|
| `<stamp>_SBETriage_results_Shellbags.csv` | every user merged, plus a trailing `TriageUser` column |
| `PerUser/Shellbags/<stamp>_SBETriage_results_Shellbags_<user>.csv` | one user, columns exactly as documented below |

SBETriage is `UserSpecific`-scoped: every shellbag hive is per-user, so the category-root file
is always the merge — unlike a `UserElseSystem` tool, there is no competing system-scope write to
collide with it.

Standalone:

```
<out>/
  SBETriage/
    users/
      <username>/
        SBETriage_Shellbags_Output.csv   # one row per shellbag entry
        SBETriage_Shellbags_Output.json  # same records as NDJSON
    system/
      SBETriage_Shellbags_Output.csv
      SBETriage_Shellbags_Output.json
```

Hives whose path contains a recognisable user-profile segment go to
`SBETriage/users/<username>/`; everything else to `SBETriage/system/`.

### Output columns (19)

`BagPath`, `Slot`, `NodeSlot`, `MRUPosition`, `AbsolutePath`, `ShellType`, `Value`, `ChildBags`,
`CreatedOn`, `ModifiedOn`, `AccessedOn`, `LastWriteTime`, `MFTEntry`, `MFTSequenceNumber`,
`ExtensionBlockCount`, `FirstInteracted`, `LastInteracted`, `HasExplored`, `Miscellaneous`.

### Compatibility with SBECmd, and accepted deltas

Column-compatible with Eric Zimmerman's SBECmd 2026.10 (19-column record model). Hive parsing
uses the triage-registry engine (transaction-log replay as Registry 2026.10 does it, then
deleted-record recovery via notatin); shell items are decoded by the triage-shellitems engine shared with LETriage and
JLETriage, with ExtensionBlocks 2026.10's rules (the ones SBECmd 2026.10 uses): items recognized
by layout (zip contents, Windows 11 archive contents, document drives) whatever their class
byte, and Beef0004 names taken from the long name even when a localized name follows.

SBECmd is **closed-source** (no public repository). Compatibility fixtures are generated by
running the official **SBECmd 2026.10 .NET 10 binary** on macOS with a user-local .NET 10
SDK. That differs from the other
tools in this suite, where reference fixtures come from open-source binaries.

Eight documented divergences are accepted in the compat test suite; all others fail it:

1. **ShellType: CLSID_SearchFolder → "Users property view"** — SBECmd names class-0x1F
   "Users property view" items that way; SBETriage renders their `Value` the same way but uses
   `"Root folder: GUID"` as the ShellType for every 0x1F item.
2. **ShellType: class-0x71 control-panel GUID → "GUID: Control panel"** — SBECmd maps some
   class-0x71 GUID-backed control-panel sub-items that way via GUID lookup; SBETriage emits
   `"Users property view"` for all 0x71 items without GUID overrides.
3. **ShellType: class-0x00 → "Variable: Users property view"** — some class-0x00 items SBECmd
   renders that way (via a PropertyStore probe) lack the `0xAFBB00B5` signature SBETriage
   detects; SBETriage emits `"Variable"`.
4. **Value: class-0x00 unresolved PropertyStore → "Unknown-0x00"** — class-0x00 items whose
   embedded PropertyStore display name cannot be decoded emit `"Unknown-0x00"` instead of the
   resolved name.
5. **AbsolutePath: class-0x00 unresolved** — rows whose `Value` is `"Unknown-0x00"` diverge from
   SBECmd's resolved path.
6. **AbsolutePath: cascade from unresolved parent** — children of an unresolved class-0x00
   parent inherit `"Unknown-0x00"` as a path segment, propagating into all deeper entries.
7. **ExtensionBlockCount undercount for CLSID_SearchFolder** — some class-0x1F items embed a
   full IDList in their body; the forward BEEF-block scanner finds blocks inside the IDList and
   terminates there, missing outer BEEF blocks. Undercount only (reference > SBETriage's); the
   root fix requires class-specific layout parsing.
8. **NodeSlot `0` for root-level slots without a child subkey** — handled by the walker's own
   fallback, so no comparison delta is needed; listed for completeness.

The SBECmd 2026.5 parse-error row and the zip-content Value/ShellType/AbsolutePath deltas are
gone: SBECmd 2026.10 parses that item, and zip contents now match on every capture.

**Timestamps** are compared at whole-second precision (SBECmd renders whole-second; SBETriage
renders 7-digit FILETIME fractional seconds for the same instant). SBETriage's CSV is
pre-normalized before comparison, so no timestamp accepted-delta is needed.
