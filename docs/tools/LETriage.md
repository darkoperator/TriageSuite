# LETriage

**Use LETriage to read `.lnk` shortcut files — the artifact that says a user opened a
particular file, names the volume it lived on, and often names the *machine* the shortcut was
created on.**

Windows creates a shortcut in `Recent\` every time a user opens a document, and shortcuts
appear all over a system besides: the desktop, the Start menu, startup folders, and inside
malicious archives. Each `.lnk` carries far more than a target path — the target's size and
timestamps at the time of access, the volume's drive type, serial and label, a network share
path, command-line arguments, and a distributed-link tracker block holding the originating
machine's NetBIOS name and MAC address.

LETriage parses the whole structure — header, target IDs via the shell-items engine, LinkInfo,
StringData, and the extra-data blocks — into 36 columns of CSV and NDJSON.

## What it's for

- **Proving a user opened a file.** The `Recent\` folder's `.lnk` files are per-user
  file-access evidence that outlives the file itself.
- **USB exfiltration.** `-r`/`--removable-only` gives you, in one command, every shortcut
  whose target lived on removable media — with the volume serial and label to identify the
  device.
- **Network-share access.** `NetworkPath` names the UNC share a user reached into.
- **Identifying a foreign machine.** `MachineID`, `MachineMACAddress` and `MACVendor` come
  from the tracker block: if they do not match the host you are examining, the shortcut — and
  probably the document — came from another computer.
- **Malicious LNK payloads.** Attackers ship `.lnk` files in archives and email whose
  `Arguments` contain a PowerShell or `cmd` one-liner. `Arguments`, `RelativePath`, and
  `WorkingDirectory` are where you read the payload.
- **Persistence.** Shortcuts dropped in a Startup folder, with `Arguments` doing the work.
- **Recovering target metadata for a deleted file.** `TargetCreated/Modified/Accessed` and
  `FileSize` are the target's values *as of the access*, which is also how you catch
  timestomping by comparing them with the `$MFT`.

**Applies to:** the Shell Link format has been essentially unchanged since Windows 2000/XP, so
LETriage parses shortcuts from XP through Windows 11 identically, with no version-specific
branching.

## Quick start

Every `.lnk` in a capture:

```
LETriage -d /mnt/triage --csv ./out --json ./out
```

One shortcut:

```
LETriage -f "/mnt/triage/C/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/report.lnk" --csv ./out
```

USB-exfiltration triage — removable-media targets only:

```
LETriage -d /mnt/triage --csv ./out -r
```

A non-Western system, where legacy string fields need the right code page:

```
LETriage -d /mnt/triage --csv ./out --json ./out --cp 932
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

`-d` finds every `.lnk` under the capture. The locations that matter:

| Location | Why |
|---|---|
| `C:\Users\<u>\AppData\Roaming\Microsoft\Windows\Recent\` | Per-user file-access history — the big one |
| `…\Recent\AutomaticDestinations\` / `CustomDestinations\` | Jump Lists — use **JLETriage** for these, not LETriage |
| `…\Start Menu\Programs\Startup\` and the all-users equivalent | Persistence |
| Desktop, Quick Launch, Start menu | Installed and pinned software |
| `…\Windows\Recent\Office\` and Office-specific recents | Document history |
| Anywhere unusual — `\Temp\`, `\Downloads\`, an extracted archive | Malicious LNK payloads |

`--all` treats every file as an LNK candidate (content validation still applies;
non-LNK files are skipped with a warning) — useful when shortcuts were collected without
their extensions.

## Reading the output

One row per `.lnk`, 36 columns. What each group buys you:

**The target**

| Column | What you do with it |
|---|---|
| `TargetIDAbsolutePath` | The path rendered from the shell-item list — often the most reliable path in the record. |
| `LocalPath`, `CommonPath`, `RelativePath` | The LinkInfo and StringData views of the same target. Compare them; discrepancies are interesting. |
| `NetworkPath` | UNC share, when the target was on the network. |
| `Arguments` | Command line. **Read this on every unexpected `.lnk`** — encoded PowerShell here is a finding by itself. |
| `WorkingDirectory` | Where the shortcut would run from. |
| `FileSize`, `FileAttributes` | Target metadata as of access. |
| `TargetCreated`, `TargetModified`, `TargetAccessed` | Target timestamps as of access — diff against the `$MFT`. |

**The volume**

| Column | What you do with it |
|---|---|
| `DriveType` | Fixed / removable / network. `(None)` means LinkInfo was absent. |
| `VolumeSerialNumber`, `VolumeLabel` | Identify the specific device or volume — the pivot into SBETriage's USB history. |

**The origin machine**

| Column | What you do with it |
|---|---|
| `MachineID` | NetBIOS name of the machine where the link was created. |
| `MachineMACAddress` + `MACVendor` | MAC and resolved OUI vendor. A VMware or VirtualBox OUI on a physical host tells you the file came from a VM. |
| `TrackerCreatedOn` | When the tracker block was created. |
| `VolumeDroid`, `FileDroid`, `VolumeDroidBirth`, `FileDroidBirth` | The tracker's object IDs. `FileDroid` matches the target's `$OBJECT_ID` in the `$MFT`, so you can find the target even after it was renamed or moved; the Birth pair is the IDs it had when first tracked. |

`MachineMACAddress`, `MACVendor` and `TrackerCreatedOn` are only filled in when `FileDroid` is
a version-1 (time-based) UUID. Other droids encode neither a MAC nor a time, so those cells are
empty rather than wrong.

**How the shortcut presents itself**

| Column | What you do with it |
|---|---|
| `Name` | The shortcut's description (hover text). Phishing LNKs often set a benign one. |
| `IconLocation` | The icon file. A document-looking icon (`shell32.dll`, a Word or PDF icon) on a shortcut whose target is `cmd.exe` or `powershell.exe` is the classic disguise. |
| `ShowWindow` | How the target window opens: `SwNormal`, `SwMaximize`, `SwShowminnoactive` (minimized without focus — a common choice for payloads that should not be seen). |
| `EnvironmentVariables` | The target as an environment-variable path (e.g. `%windir%\system32\control.exe`), from the EnvironmentVariableDataBlock. |
| `Anomalies` | Problems worth a look, joined by ` \| `: `Arguments` longer than the 260 characters the shortcut properties dialog shows, or a run of 32 or more whitespace characters in them. Both are known ways of hiding a payload. |

**The shortcut file itself**

`SourceFile`, `SourceCreated`, `SourceModified`, `SourceAccessed` — `SourceCreated` on a
`Recent\` shortcut is effectively *first time this user opened the target*, and
`SourceModified` is *last time*. That pair is the timeline value people most often overlook.

Also: `TargetMFTEntryNumber` / `TargetMFTSequenceNumber` (hex, from the last target ID's
Beef0004 block) and `HeaderFlags` / `ExtraBlocksPresent` for structure.

Pivots that pay off:

- **`TargetMFTEntryNumber` → MFTriage.** Resolve the shortcut to the actual file record.
- **`VolumeSerialNumber` → SBETriage.** Name the USB device, with first/last connect times.
- **`MachineID` → scope.** A machine ID that is not this host puts another system in scope.
- **`SourceCreated`/`SourceModified` → EvtxTriage.** Place the access inside a logon session.
- **`Arguments` → AmcacheTriage / PETriage.** Take the invoked binary to Amcache for a hash
  and to Prefetch for execution evidence.
- **Same target in JLETriage and RETriage RecentDocs.** Three artifacts agreeing is a
  conclusion; one is a lead.

## Gotchas you will hit

- **A `.lnk` proves access, not content.** And a shortcut on the desktop proves it was
  created, not that the target was ever opened.
- **Not every `.lnk` has LinkInfo or a tracker block.** Blank `DriveType` (`(None)`),
  `MachineID`, or `VolumeSerialNumber` means the block was absent, not that the answer is
  "no". Shortcuts created by some applications and by copy operations omit them.
- **Windows Search property-view targets are not extracted.** `CLSID_SearchFolder` targets
  and their MFT references are a known gap against LECmd.
- **`--nid` and `--neb` change console output only.** CSV and JSON are unaffected.
- **`--cp` affects legacy string fields only** (default 1252). Wrong code page means mangled
  paths on non-Western systems, not an error.
- **Timestamps are UTC**, where LECmd writes local time. Intentional.
- **Absent optional fields become `null` in JSON and an empty cell in CSV.** Matching LECmd's
  `ToJson` behaviour; do not read `null` as a distinct value.
- **Jump Lists are not LETriage's job.** The embedded LNKs inside
  `.automaticDestinations-ms` / `.customDestinations-ms` are parsed by JLETriage, which uses
  the same LNK engine.
- **When a run produces both system-scope and per-user `.lnk`s**, the merge post-pass needs
  `--overwrite` — see Output layout below.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover .lnk files under this directory
-f, --file <FILE>             Explicit .lnk file (repeatable)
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

LETriage options:

```
-r, --removable-only          Only emit records whose target volume type is removable
--all                         Examine every file as an LNK candidate (content validation
                               still applies; non-LNK files are skipped with a warning)
--nid                         Suppress Target-ID detail block in console output
                               (does not affect CSV/JSON)
--neb                         Suppress Extra-Block detail in console output
                               (does not affect CSV/JSON)
--cp <CODE_PAGE>               Code page for legacy (non-Unicode) string fields
                               (default: 1252)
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
| `<stamp>_LETriage_results.csv` | every user (and any system-scope `.lnk`s) merged, plus a trailing `TriageUser` column |
| `PerUser/<stamp>_LETriage_results_<user>.csv` | one user, columns exactly as documented below |

LETriage is `UserElseSystem`-scoped: a `.lnk` can be system-scoped (written straight to the
category-root filename, no `TriageUser`) or per-user (`PerUser/`). When a run produces both,
the merge post-pass needs `--overwrite` to replace the system-scope file with the merged,
`TriageUser`-tagged one. Verified on a real capture: without `--overwrite`, the category-root
file held the system-scope rows only (same header as `PerUser/`, no `TriageUser` column, and a
different row count); with `--overwrite`, the merge post-pass first *reclaims* the
system-scope file into `PerUser/` under a reserved, never-a-real-account label (see "PerUser
reclaim" in `docs/tools/TriageSuite.md`) rather than dropping it, then writes the merged file
with every user's rows *and* the system-scope rows, the latter tagged `TriageUser=system`. On
that capture: 9 `localadmin` rows + 5 system rows = 14 rows in the merged file, matching the
header's own record count, with the reclaimed 5-row file in `PerUser/` under the reserved
label. See also "The `TriageUser` rule, stated precisely" in `docs/tools/TriageSuite.md`.

Standalone:

```
<out>/
  LETriage/
    users/
      <username>/
        LETriage_Output.csv     # one row per .lnk file under a user profile
        LETriage_Output.json    # same records as NDJSON
    system/
      LETriage_Output.csv       # one row per .lnk not attributed to a user profile
      LETriage_Output.json
```

LNKs whose path contains a recognisable user-profile segment go to
`LETriage/users/<username>/`; everything else to `LETriage/system/`.

### Output fields

36 columns, names and order pinned to match LECmd 2026.10:

| # | Field | Notes |
|---|-------|-------|
| 1 | `SourceFile` | Path to the `.lnk` file itself |
| 2 | `SourceCreated` | Filesystem creation time of the `.lnk` file |
| 3 | `SourceModified` | Filesystem modified time of the `.lnk` file |
| 4 | `SourceAccessed` | Filesystem accessed time of the `.lnk` file |
| 5 | `TargetCreated` | Target creation timestamp from the LNK header |
| 6 | `TargetModified` | Target modified timestamp from the LNK header |
| 7 | `TargetAccessed` | Target accessed timestamp from the LNK header |
| 8 | `FileSize` | Target file size from the LNK header |
| 9 | `RelativePath` | StringData relative path |
| 10 | `WorkingDirectory` | StringData working directory |
| 11 | `FileAttributes` | Target file attributes, rendered as a flag string |
| 12 | `HeaderFlags` | LNK header data-flags, rendered as a flag string; `0` when the link sets no data flags (C# `[Flags]` rendering, as LECmd) |
| 13 | `DriveType` | LinkInfo volume drive type (`(None)` sentinel when absent) |
| 14 | `VolumeSerialNumber` | LinkInfo volume serial number |
| 15 | `VolumeLabel` | LinkInfo volume label |
| 16 | `LocalPath` | LinkInfo local path |
| 17 | `NetworkPath` | LinkInfo network share path |
| 18 | `CommonPath` | LinkInfo common path suffix |
| 19 | `Arguments` | StringData command-line arguments |
| 20 | `TargetIDAbsolutePath` | Absolute path rendered from the LinkTargetIDList via the shell-items engine |
| 21 | `TargetMFTEntryNumber` | MFT entry number from the last target ID's Beef0004 extension block (hex) |
| 22 | `TargetMFTSequenceNumber` | MFT sequence number from the same extension block (hex) |
| 23 | `MachineID` | TrackerDataBlock machine identifier |
| 24 | `MachineMACAddress` | TrackerDataBlock MAC address (only for a version-1 `FileDroid`) |
| 25 | `MACVendor` | OUI vendor lookup on `MachineMACAddress` (resolved only when a MAC is present) |
| 26 | `TrackerCreatedOn` | TrackerDataBlock creation timestamp (only for a version-1 `FileDroid`) |
| 27 | `ExtraBlocksPresent` | Comma-joined list of extra-data block types present in the LNK |
| 28 | `Name` | StringData name (the shortcut's description) |
| 29 | `IconLocation` | StringData icon location |
| 30 | `ShowWindow` | Header ShowCommand as Lnk's `ShowWindowOption` name (`SwNormal`, …), or the number when it has none |
| 31 | `EnvironmentVariables` | First EnvironmentVariableDataBlock's Unicode target, else its ANSI one |
| 32 | `VolumeDroid` | TrackerDataBlock volume droid GUID |
| 33 | `FileDroid` | TrackerDataBlock file droid GUID |
| 34 | `VolumeDroidBirth` | TrackerDataBlock birth volume droid GUID |
| 35 | `FileDroidBirth` | TrackerDataBlock birth file droid GUID |
| 36 | `Anomalies` | `" \| "`-joined argument checks (over 260 characters; 32+ consecutive whitespace) |

Optional fields serialize as JSON `null` (omitted by the null-nuking output sink) when absent
but render as an empty CSV cell, matching LECmd's `ToJson` behaviour. `FileSize`,
`TargetIDAbsolutePath`, and `ExtraBlocksPresent` are always emitted by LECmd, though the
latter two use `Option` internally, so an empty value nukes to `null` in JSON while staying an
empty (not absent) CSV cell.

### Compatibility with LECmd

Column-compatible with Eric Zimmerman's LECmd 2026.10 (36 columns, matching names and order;
the bundled MAC OUI table powers `MACVendor`), including its target-path rendering through
ExtensionBlocks 2026.10's shell items. LETriage adds NDJSON output, which LECmd does not
provide. Documented incompatibilities:

- Windows Search property-view targets (`CLSID_SearchFolder`) and their MFT references are not
  yet extracted.
- LECmd's `Anomalies` also lists the Lnk library's parse errors (damaged blocks, data after the
  terminal block, out-of-range timestamps). LETriage reports only the argument checks.

`ExtraBlocksPresent` walks the ExtraData chain the way Lnk 2026.10 does, and names a block
`DamagedDataBlock` wherever Lnk 2026.10 does:

- **Walk.** A size below 4 is the terminal block. A size below 8, or one that runs past the
  end of the file, makes all the remaining bytes the last block, and the walk stops there.
- **Unknown signature, or fewer than 8 bytes.** Damaged.
- **Minimum size (`RequireSize`).** A block shorter than its minimum is damaged:
  - Tracker 0x60;
  - Console 0xCC;
  - ConsoleFE 0x0C;
  - Darwin, EnvironmentVariable and IconEnvironment 0x314;
  - KnownFolder 0x1C;
  - PropertyStore 0x0C;
  - Shim 0x88;
  - SpecialFolder 0x10;
  - VistaAndAboveIdList 0x0A.
- **Darwin.** The descriptor is the ANSI copy, or the Unicode copy when the ANSI one is empty.
  The block is damaged when a decoded part of it (the first 20 characters of the product code,
  or of the component id after `<`/`>`) holds a character outside the MSI Base85 alphabet.
- **PropertyStore** (ExtensionBlocks 2026.10.8). Each sheet needs:
  - the `1SPS` version;
  - value sizes that fit the sheet;
  - a type id on every value from the types ExtensionBlocks decodes;
  - a zero terminator.

  The block is damaged only when no sheet passes and at least one fails.

Only the framing of a PropertyStore is checked, not the decoded content of its values. A
store whose sheets all fail on content alone (a string length past the end, say) reads
`PropertyStoreDataBlock` here, where LECmd reads `DamagedDataBlock`. The rules are proven
against LECmd 2026.10.2 on a set of synthetic links.
