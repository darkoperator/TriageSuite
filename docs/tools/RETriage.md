# RETriage

**Use RETriage to pull the answers out of the Windows registry — program execution, USB and
network history, persistence, services, scheduled tasks, user file access, and the system's own
identity — without knowing a single key path.**

RETriage reads any registry hive (SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat, SAM, SECURITY,
DEFAULT, and `RegBack` copies) and runs **52 plugins** over them. Each plugin knows which key
holds a given artifact and how to decode it, so instead of navigating to
`…\Explorer\UserAssist\{GUID}\Count` and un-ROT13-ing value names, you get a CSV of program
names, run counts, and last-run times.

You get two kinds of output: one **batch CSV** with a row per decoded entry across every
plugin, and a **per-plugin detail CSV** with that plugin's own richer columns.

## What it's for

Pick the question, and the plugin follows:

**"What ran on this machine, and who ran it?"**

| Plugin | What it gives you |
|---|---|
| `UserAssist` | GUI program execution **per user**, with run counts and last-run times. The best per-user execution artifact in the registry. |
| `BamDam` | Background Activity Moderator — last execution time per binary, per user SID. Excellent, and often overlooked. |
| `AppCompatCache` | ShimCache from the SYSTEM hive (use **AppCompatTriage** for the full decoded entry list). |
| `JumplistData` | Program execution timestamps from the Jump List data key. |
| `AppCompatFlags` | Executable paths from the CIT\System telemetry store (SOFTWARE), LZNT1-compressed, one row per executable. |
| `AppCompatFlags2` | Compatibility-layer flags per executable — attackers sometimes set these. |
| `RunMRU` | Commands typed in the Run dialog (NTUSER), most recent first (MRU 0 carries the key's last-write time). |
| `RecentApps` | Apps Windows Search recorded as launched (NTUSER): AppId and path, launch count, last access, and the documents each opened. |
| `FeatureUsage` | Taskbar launch, switch, jump-view and badge counts per app (NTUSER), one row per app and counter. |

**"Did they move laterally?"**

| Plugin | What it gives you |
|---|---|
| `TerminalServerClient` | RDP servers this user connected to (NTUSER), with the username hint and MRU order. |

**"How did they persist?"**

| Plugin | What it gives you |
|---|---|
| `Services` | Every service and driver, with image path, start type, and account. The first place to look for a malicious service. |
| `TaskCache` | Task Scheduler's cache — scheduled-task persistence. |
| `UnInstall` | Add/Remove Programs entries, machine-wide and per-user — when did that RMM tool arrive? |
| `Products` | Windows Installer product registration. |
| `AppPaths` | Per-application default launch paths, an under-watched hijack surface. |
| `ETW` | Registered Event Tracing providers — relevant to ETW-tampering. |
| `DsrmAdminLogonBehaviour Value` | A domain controller's DSRM administrator logon behaviour (SYSTEM `ControlSet00*\Control\Lsa`). The value is absent by default; 1 or 2 lets the DSRM account log on over the network, a known persistence technique, and is flagged `PersistenceDetection` = `True`. |

Like RECmd, the plugin runs only for a batch entry naming `DsrmAdminLogonBehavior`. A key holding only the British `DsrmAdminLogonBehaviour` is reported by a default-dump entry, not by the plugin.

**"What devices were attached?"**

| Plugin | What it gives you |
|---|---|
| `BluetoothBthPort` | Paired Bluetooth devices (SYSTEM): name, address, and when each was last seen. |
| `DeviceClasses` | Device class GUIDs and their device entries. |
| `MountedDevices` | Drive letters and volume GUIDs mapped to disks (SYSTEM `MountedDevices`); GPT volumes show `DMIO:ID` partition GUIDs. The key's one timestamp covers all values. |
| `SCSI` | Storage-controller enumeration. |
| `SWD` | Software-enumerated devices (SYSTEM `ControlSet00*\Enum\SWD`): audio endpoints, print queues, WPD/MTP bus children, with install and connect times. **`DFIRBatch.reb` has no `Enum\SWD` entry, so SWD only runs with a batch file that names `ControlSet*\Enum\SWD`.** |
| `USB` | VID/PID devices (SYSTEM `ControlSet00*\Enum\USB`) with serial, ParentIdPrefix, install/first-install/last-connected/last-removed times from the device property store; match the serial against USBSTOR and SBETriage. A device-property time .NET cannot represent drops the rest of that vendor key's instances, as RECmd does. |
| `USBSTOR` | USB mass-storage devices (SYSTEM `ControlSet00*\Enum\USBSTOR`): vendor/product/revision, serial, device name, partition-manager DiskId, install/connect/remove times. `Timestamp` and `DiskId` are per vendor key, as in RECmd (see Gotchas). |
| `VolumeInfoCache` | Volume labels and file-system cache — match against `VolumeSerialNumber` from LETriage/JLETriage. |
| `Windows App` | Store application registrations (UsrClass). |
| `WindowsPortableDevices` | MTP/WPD devices (SOFTWARE `Microsoft\Windows Portable Devices\Devices`): device, serial and FriendlyName, often the volume label the user saw; the timestamp is the device key's last write. A device key whose name does not parse is skipped, as in RECmd. |

For a focused USB story, **SBETriage** is the dedicated tool.

**"What did the network look like?"**

| Plugin | What it gives you |
|---|---|
| `Known networks` | Network profile and managed-network history, including MAC addresses — which Wi‑Fi and wired networks this machine joined, and when. Travel and off-site evidence. |
| `NetworkAdapters` | Adapter hardware configuration. |
| `NetworkSetup2` | Network setup configuration. |
| `FirewallRules` | Inbound and outbound firewall rules — attackers add them; look for anything permitting inbound on an odd port. |

**"What did the user open, search for, and type?"**

| Plugin | What it gives you |
|---|---|
| `Recent documents` | The RecentDocs MRU — per-user file access. |
| `Office MRU` | Office most-recently-used lists. |
| `TrustedDocuments` | Documents where the user clicked "Enable content" — i.e. **enabled macros**. A direct answer to "did they open the malicious attachment?" |
| `ComDlg32 OpenSavePidlMRU` | Open/Save dialog folder history — where files were saved from and to. |
| `ComDlg32 LastVisitedPidlMRU` | Last-visited folder per application. |
| `ComDlg32 CIDSizeMRU`, `First folder` | Dialog-box size and first-folder MRUs; corroborating detail. |
| `WordWheelQuery` | Windows Search typed queries — **what the user was looking for**, in their own words. |
| `TypedURLs` | URLs typed into Internet Explorer / Edge. |
| `File Extensions` | Registered extension handlers — hijacked associations show here. |
| `Taskband`, `IconLayouts` | Pinned taskbar items and desktop icon layout. |
| `7-Zip copy history`, `7-Zip folder history` | Folders 7-Zip's file manager copied to and browsed (NTUSER `7-Zip\FM`), one row per path. |
| `7-Zip extraction path history` | Folders the user extracted archives into (NTUSER `7-Zip\Extraction`) — where the payload landed. |
| `7-Zip archive history` | Archives the user created with 7-Zip (NTUSER `7-Zip\Compression`) — a staging-for-exfiltration lead. |

**"Who had accounts here?"**

| Plugin | What it gives you |
|---|---|
| `SAMBuiltin` | Built-in local groups and their member SIDs (SAM `Domains\Builtin\Aliases`); domain SIDs here are domain groups nested into local groups. |
| `UserAccounts` | Local accounts (SAM `Domains\Account\Users`): RID, created/last-login/password-change/lockout times, login counts, account flags, password hint, security-question JSON (`ResetData`), and local group membership matched by full SID. |

**"What is this machine, and what time is it in?"**

| Plugin | What it gives you |
|---|---|
| `TimeZoneInfo` | The active time zone. **Read this before you interpret any timestamp** — all suite output is UTC, and "2 a.m. activity" means nothing until you know the offset. |
| `ProfileList` | SID → profile path mappings. This is how you turn the raw SIDs in RBTriage, SrumETriage, and BAM output into usernames. |
| `RADAR` | Resource Exhaustion Detection and Resolution data (Windows 10+). |

And a general-purpose escape hatch: **`--sk` / `--sv` / `--sd` search** any hive by key name,
value name, or value data, with regex support — for the times when no plugin covers what you
need.

**Applies to:** hive parsing is universal across NT-based Windows (2000 through 11 / Server) —
the binary format has not changed. Individual plugins depend on when the key they target was
introduced: `RADAR` and `Known networks` target Windows 10+ keys, for instance. A plugin simply
returns no rows on a hive predating its key path.

## Quick start

The whole capture — every hive found automatically:

```bash
RETriage -d /mnt/triage --csv ./out
```

One system hive:

```bash
RETriage -f /mnt/triage/C/Windows/System32/config/SYSTEM --csv ./out
```

One user's hive, CSV and NDJSON:

```bash
RETriage -f "/mnt/triage/C/Users/alice/NTUSER.DAT" --csv ./out --json ./out
```

Search every hive for autorun keys:

```bash
RETriage -d /mnt/triage --csv ./out --sk "Run"
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

| Hive | Location | Carries |
|---|---|---|
| `SYSTEM` | `C:\Windows\System32\config\SYSTEM` | Services, devices, network adapters, ShimCache, BAM, time zone, firewall |
| `SOFTWARE` | `C:\Windows\System32\config\SOFTWARE` | Installed products, profiles, scheduled tasks, known networks, RADAR |
| `NTUSER.DAT` | `C:\Users\<user>\NTUSER.DAT` | Per-user: UserAssist, RecentDocs, typed URLs, MRUs, Office |
| `UsrClass.dat` | `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat` | Shellbags (use **SBETriage**), Store apps |
| `SAM`, `SECURITY`, `DEFAULT` | `C:\Windows\System32\config\` | Local accounts, policy, the default profile |
| `RegBack` copies | `C:\Windows\System32\config\RegBack\` | An **older snapshot** — parse these too; differences between a live hive and its RegBack copy can show what was changed |

A `-d` scan finds them all, including the service-profile hives (`Default`, `LocalService`,
`NetworkService`) and the `RegBack` copies. Collect hive transaction logs where your collector
supports it. Logs are replayed as Registry 2026.10 replays them: each log from its own sequence number,
stopping at the first gap or bad entry, with the log holding the earlier entries going first. A hive whose header checksum is wrong is recovered from the
newer log, as RECmd 2026.10 recovers it. A zero-byte log is ignored. Logs are looked for in the
hive's own directory, so `-f NTUSER.DAT` run from inside it pairs them too. A dirty hive with no log
that can be applied (none collected, `--nl`, or every log empty or skipped) is read as it is,
with a `warning: … is dirty and no transaction log could be applied` line. A log written before the
hive was last reorganized is still not replayed and is named in a `note: skipped` line (our
divergence, kept; see [AmcacheTriage](AmcacheTriage.md#what-to-feed-it)).

## Reading the output

### Start with the batch CSV

15 columns, one row per decoded entry across all plugins:

| Column | What you do with it |
|---|---|
| `Description` | The plain-English label for what this row is. **Scan this column first.** |
| `Category` | Plugin grouping — filter to the question you are working. |
| `KeyPath` + `ValueName` | Where it came from, for your notes and for going back to the raw hive. |
| `ValueData`, `ValueData2`, `ValueData3` | The decoded content. What lands in each depends on the plugin — read them together. |
| `LastWriteTimestamp` | The key's last-write time. Often your only timestamp for a registry artifact, and frequently the key evidence. |
| `Comment` | Plugin-supplied annotation; sometimes carries the interpretation. |
| `HivePath` + `HiveType` | Which hive, which type. Essential on a multi-hive run. |
| `Deleted` | `True` for a deleted key recovered from free space (see `--recover`). Worth a second look when true. A recovered value on a live key reads `False`. |
| `Recursive` | Produced by recursive key traversal rather than a direct plugin hit. |
| `PluginDetailFile` | **The pointer to the richer per-plugin CSV** — see below. |

### Then follow `PluginDetailFile`

The batch CSV flattens everything into a common 15-column shape, which necessarily loses
plugin-specific detail. `PluginDetailFile` names the per-plugin CSV that has the real columns
(a `Services` detail CSV, for instance, has image paths and start types in their own fields).
**When a batch row matters, open its detail file.**

The value is that file's routed destination as a `/`-separated path relative to **this tool's
output root**, so it names the file actually on disk — including the profile name folded into a
per-user side-car's filename (`TypedURLs_NTUSER.DAT_alice.csv`) and, in the default Velo
layout, the `PerUser/` directory it lives in.

The output root is:

| Layout | Root the reference is relative to |
|---|---|
| Velo (orchestrator default) | the category directory, e.g. `Processed-<HOST>-<stamp>/Registry/` |
| Flat (standalone CLI default) | the `--csv`/`--json` output directory |
| Nested | the tool's per-identity directory, e.g. `<out>/RETriage/users/alice/` |

Under Velo the reference resolves relative to the merged batch CSV's own directory, because the
merged file sits at that root. It does **not** resolve relative to a `PerUser/Batch/` per-user
slice: the same row text is published to both files, they sit at different depths, and no single
relative path can resolve against both. From a slice, resolve against the category root two
levels up.

### Pivots that pay off

- **`ProfileList` → every SID you have.** RBTriage, SrumETriage, BAM, and event logs all give
  you SIDs; this is the lookup table.
- **`TimeZoneInfo` → your whole timeline.** Do this once, first, for every host.
- **`UserAssist` / `BamDam` → PETriage, AmcacheTriage.** Registry execution evidence plus
  Prefetch run counts plus a hash is a complete execution story.
- **`Services` image paths → AmcacheTriage, MFTriage.** Hash and timestamp the service binary.
- **`TrustedDocuments` → BrowserTriage, MFTriage.** Trace the macro-enabled document back to
  its download.
- **`Known networks` → a location timeline.** Which networks, in which order.
- **`VolumeInfoCache` → LETriage / JLETriage `VolumeSerialNumber`.** Name the volume behind a
  shortcut.
- **Batch CSV → `CaseInfo/<stamp>_SysInfo.txt`.** The orchestrator's system-summary file is a
  second pass over this CSV rather than a re-parse of the hives, so it reflects what RETriage
  actually wrote for the run.

## Gotchas you will hit

- **Registry timestamps are key-level, not value-level.** `LastWriteTimestamp` tells you when
  the *key* was last written, which is not necessarily when a particular value inside it
  changed. Multiple values under one key share a single timestamp.
- **Deleted keys and values are recovered by default, by RECmd 2026.10's rules, with known gaps
  in plugin output.** `--recover` (default `true`, as in RECmd) adds two kinds of record to the
  live tree [notatin](https://github.com/strozfriedberg/notatin) reads:
  - values left in a live key's value list past its value count. They print with the key's
    other values, `Deleted=False`;
  - deleted keys whose parent is a live key, and the deleted keys under them, with their
    values. They print as the parent's last subkeys, `Deleted=True`.

  A deleted record with no live parent, or a value no key lists, is not printed, as in RECmd.
  A deleted key whose path a live key also has is dumped with it, but a batch entry naming that
  path, exactly or by wildcard, reaches only the live key, as in RECmd. `--recover false` gives
  the live tree alone.

  Plugins are where RETriage and RECmd part ways. The default key dump of recovered records
  matches RECmd, but plugin output does not in two places:
  - **No plugin runs on a deleted key.** RECmd activates plugins on a deleted key whose path
    matches, and prints `(plugin)` rows with `Deleted=True`, for example for a deleted
    `RecentDocs\.docx`, `bam\State\UserSettings\<SID>` or `UserAssist\{GUID}\Count`. RETriage
    gives a deleted key the plain key dump instead, so such a key shows its raw values, not
    the plugin's decoded rows.
  - **Some plugins see only part of the recovered tree.** Plugins that read the key they
    matched through a snapshot (RunMRU, SWD, USBSTOR, USB, 7-Zip, AppCompatFlags and the
    others) see its recovered values and deleted subkeys at every depth, as RECmd's do.
    UnInstall and UserAccounts handle recovery themselves, so a deleted local account shows up
    as a user row. The plugins listed under the accepted deltas walk the live tree directly:
    they see the extra values of the key they matched, and nothing else that was recovered.

  On the captures neither gap changes any row.
- **String data is shown past a NUL, as RECmd shows it.** `REG_SZ`, `REG_EXPAND_SZ` and
  `REG_MULTI_SZ` follow Registry 2026.10's `ValueData`: the data is cut at the first double NUL,
  and the NUL-separated parts before it are joined with spaces; with no double NUL the whole
  string is kept, embedded NULs included, with NULs trimmed from the ends. `REG_LINK` turns
  every NUL into a space and trims whitespace. So a payload hidden after a single NUL in a Run
  value is visible in `ValueData`, in plugin rows and to `--sd`, and so is any junk Windows
  left after a string's terminator (common in MUI cache values). The same rule applies in
  every registry tool: AmcacheTriage, AppCompatTriage, SBETriage and SRUM's registry reads.
- **A plugin returning no rows is usually normal.** Either the feature is newer than the OS that
  wrote the hive, or the artifact genuinely is not present.
- **Search mode replaces batch mode.** Passing any of `--sk`/`--sv`/`--sd` switches RETriage to
  the `search` dataset; you do not get batch output in the same run. `--sd` searches value
  *data*, not slack (RECmd's slack search is not ported). Search covers recovered records too,
  as described under Search flags.
- **Per-plugin detail CSVs are never merged.** They are a dynamic-basename mechanism outside the
  static dataset list the merge post-pass walks, so a user-scope
  `<PluginName>_<HiveBasename>_<user>.csv` in `PerUser/` has no merged, `TriageUser`-tagged
  counterpart at the category root — regardless of `--overwrite`.
- **The batch CSV does need `--overwrite` to merge.** When a run produces both system-scope and
  per-user batch output, the merge post-pass needs `--overwrite` to replace the system-scope file
  with the merged, `TriageUser`-tagged one. Without it the merge is skipped (recorded as a
  non-fatal failure) and `<stamp>_RETriage_results_Batch.csv` holds the system-scope rows only.
- **Parse the `RegBack` copies too**, and expect the same plugin to produce two detail files —
  the stem is qualified with the hive's parent directory to keep them apart
  (`AppCompatCache_SYSTEM.csv` vs `AppCompatCache_SYSTEM_RegBack.csv`).
- **USBSTOR keeps RECmd's per-vendor quirks.** Every serial row of a vendor key
  (`Disk&Ven_X&Prod_Y&Rev_Z`) carries the *vendor* key's last write as `Timestamp` and the
  *vendor* key's path as `BatchKeyPath`, and `DiskId` comes from the vendor's *first* serial's
  `Device Parameters\Partmgr`, shared by all of them. A vendor key whose name does not split on
  `&` into exactly four parts produces no rows.
- **UserAccounts group membership is matched on the full SID.** A user's `Groups` lists the
  local groups with `S-1-5-21-<computer>-<RID>` among their members, so a domain account with
  the same RID (a domain `-500` in `Administrators`) is not attributed to the local user. Only
  when the computer SID can't be read does it fall back to matching the RID alone.
- **Use the dedicated tools where they exist.** `AppCompatCache` here gives you the raw value;
  **AppCompatTriage** decodes the entries. Shellbags are in UsrClass; **SBETriage** is the
  shellbag parser. RETriage's plugin coverage is breadth, not depth.
- **`RETriage_Search_Output` never appears in an orchestrator run.** See the note under Output
  layout.

## Reference

### Flags

```
Input (exactly one required):
  -d, --directory <DIR>         Recursively discover hive files under this directory
  -f, --file <FILES>            Explicit hive file (repeatable)

Output (at least one required):
  --csv <DIR>                   Write CSV output beneath this directory
  --json <DIR>                  Write NDJSON output beneath this directory
  --csvf <NAME>                 Override the default CSV basename
  --jsonf <NAME>                Override the default JSON basename
  --pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
  --overwrite                   Replace existing output files
  --nested-output               Legacy nested layout under <root>/RETriage/<identity>/

Recovery:
  --recover <true|false>        Recover deleted keys and values as RECmd 2026.10 does
                                [default: true]

Diagnostics:
  --debug                       Emit debug-level diagnostics to stderr
```

#### Search flags

Key-path and value-name search, mirroring RECmd's `--sk`/`--sv`/`--sd`:

```
  --sk <TERM>                   Search for <term> in key names
  --sv <TERM>                   Search for <term> in value names
  --sd <TERM>                   Search for <term> in value data
  --regex                       Treat search terms as regular expressions
  --literal                     Force literal (substring) matching even if --regex is set
  --minSize <BYTES>             Minimum value data size in bytes (for --sd) [default: 0]
```

Search mode is mutually exclusive with batch mode.

With `--recover` (the default), search covers recovered keys and values as RECmd 2026.10's does.
A hit on a deleted key, or on one of its values, reads `Deleted=True`. A hit on a recovered
value of a live key reads `Deleted=False`, because the flag is the key's. Recovered hits follow
every live hit. A deleted key whose path a live key already has is not searched, because RECmd's
search never reaches it. `--recover false` searches the live tree alone. RECmd 2026.10.1 writes no
search CSV, so we compared against its console hit list. Over DESKTOP `SOFTWARE`, `--sk Run`
gives 641 hits with recovery and 636 without. Over STCL1 `localadmin` `NTUSER.DAT`,
`--sv OneDriveConsumer` gives 1 hit with recovery and 0 without. Both tools give the same
numbers.

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/Registry/`:

| File | Contents |
|---|---|
| `<stamp>_RETriage_results_Batch.csv` | every hive (system and user) merged, plus a trailing `TriageUser` column |
| `<PluginName>_<HiveBasename>.csv` | per-plugin detail CSV, system-scope hives only (dynamic runtime basename, no run stamp) |
| `PerUser/Batch/<stamp>_RETriage_results_Batch_<user>.csv` | one user's batch rows |
| `PerUser/<PluginName>_<HiveBasename>_<user>.csv` | that user's per-plugin detail CSV |

Where the same plugin runs over two hives whose filenames alone would collide in one directory,
the stem is qualified with the hive's parent directory — `AppCompatCache_SYSTEM.csv` for
`System32/config/SYSTEM` but `AppCompatCache_SYSTEM_RegBack.csv` for
`System32/config/RegBack/SYSTEM`, and `TypedURLs_NTUSER.DAT_Default.csv` / `_LocalService.csv` /
`_NetworkService.csv` for the three service and default profile hives. See "`--layout velo`
(default)" in `docs/tools/TriageSuite.md` for why a dynamic side-car needs that qualifier and a
stamped dataset file does not.

RETriage is `UserElseSystem`-scoped: the batch CSV can be system-scoped (SYSTEM/SOFTWARE/etc.,
written straight to the category-root filename, no `TriageUser`) or per-user (`PerUser/`). See
the `--overwrite` and detail-CSV notes under Gotchas, and "The `TriageUser` rule, stated
precisely" in `docs/tools/TriageSuite.md`.

**`RETriage_Search_Output` is deliberately absent from that table.** RETriage declares a second
dataset, `search` (Velo discriminator `Search`, so `<stamp>_RETriage_results_Search.csv` with
per-user slices in `PerUser/Search/`), but it is produced only in search mode — `--sk`/`--sv`/
`--sd` on the standalone CLI. `TriageSuite run` never sets those, so no orchestrator run of any
layout emits it, and the standalone CLI that does has no `--layout velo` of its own: its flat
layout names the files `<identity>_<stamp>_RETriage_Search_Output.csv` (verified on a real
capture: one per identity, e.g. `system_`, `Administrator_`, `cperez_`). The Velo names above are
what the dataset *would* be routed to; nothing ships that routes it there today.

Standalone, the default is flat — every file directly under the `--csv`/`--json` root with the
identity folded into the name. The batch CSV carries a 14-digit `<yyyyMMddHHmmss>_` run stamp;
the per-plugin detail CSVs are dynamic side-cars and carry none:

```
<out>/
  system_<yyyyMMddHHmmss>_RETriage_Batch_Output.csv       # SYSTEM/SOFTWARE/etc.
  <username>_<yyyyMMddHHmmss>_RETriage_Batch_Output.csv   # one per user hive set
  <PluginName>_<HiveBasename>_system.csv                  # per-plugin detail CSV
  <PluginName>_<HiveBasename>_<username>.csv
```

`--nested-output` selects the legacy per-identity tree:

```
<out>/
  RETriage/
    system/
      <yyyyMMddHHmmss>_RETriage_Batch_Output.csv
      <PluginName>_<HiveBasename>.csv   # no stamp: a dynamic side-car keeps its runtime name
    users/
      <username>/
        <yyyyMMddHHmmss>_RETriage_Batch_Output.csv
        <PluginName>_<HiveBasename>.csv
```

### Plugins (52)

| Plugin name | Hive | Description |
|---|---|---|
| 7-Zip archive history | NTUSER | Archives created with 7-Zip (`7-Zip\Compression` `ArcHistory`) |
| 7-Zip copy history | NTUSER | 7-Zip file-manager copy destinations (`7-Zip\FM` `CopyHistory`) |
| 7-Zip extraction path history | NTUSER | 7-Zip extraction destinations (`7-Zip\Extraction` `PathHistory`) |
| 7-Zip folder history | NTUSER | Folders browsed in the 7-Zip file manager (`7-Zip\FM` `FolderHistory`) |
| AppCompatCache | SYSTEM | Application Compatibility Cache (ShimCache) execution artefacts |
| AppCompatFlags | SOFTWARE | Executable paths from `AppCompatFlags\CIT\System` (LZNT1-compressed) |
| AppCompatFlags2 | NTUSER | AppCompat compatibility layer flags per executable |
| AppPaths | SOFTWARE | Per-application default launch paths (`App Paths` key) |
| BamDam | SYSTEM | Background Activity Moderator execution times |
| BluetoothBthPort | SYSTEM | Paired Bluetooth devices: name, address and last-seen time |
| ComDlg32 CIDSizeMRU | NTUSER | Common dialog box size MRU for each program |
| ComDlg32 LastVisitedPidlMRU | NTUSER | Common dialog "last visited" folder per extension |
| ComDlg32 OpenSavePidlMRU | NTUSER | Common dialog open/save folder MRU |
| DeviceClasses | SYSTEM | Device class GUIDs and associated device entries |
| DsrmAdminLogonBehaviour Value | SYSTEM | DSRM administrator logon behaviour (`Control\Lsa`); 1 or 2 flags potential persistence |
| ETW | SOFTWARE | Event Tracing for Windows registered providers |
| FeatureUsage | NTUSER | Taskbar launch, switch, jump-view and badge counts per app |
| File Extensions | NTUSER | Registered file extension handlers |
| FirewallRules | SYSTEM | Windows Firewall inbound and outbound rules |
| First folder | NTUSER | First folder opened per program (ComDlg32) |
| IconLayouts | NTUSER | Desktop icon position layout |
| JumplistData | NTUSER | Program execution timestamps from Jump List data key |
| Known networks | SOFTWARE | Network connection history (profiles, managed networks, MAC) |
| MountedDevices | SYSTEM | Drive letters and volume GUIDs mapped to disks; GPT volumes show `DMIO:ID` partition GUIDs, others the UTF-16 device path or the cp1252-decoded MBR signature |
| NetworkAdapters | SYSTEM | Network adapter hardware configuration |
| NetworkSetup2 | SYSTEM | Network setup configuration |
| Office MRU | NTUSER | Microsoft Office most-recently-used file lists |
| Products | SOFTWARE | Windows Installer product registration |
| ProfileList | SOFTWARE | User profile SID-to-path mappings |
| RADAR | SOFTWARE | Resource Exhaustion Detection and Resolution data |
| RecentApps | NTUSER | Apps launched via Windows Search, with launch count, last access and recent documents |
| Recent documents | NTUSER | Shell recent-documents MRU (RecentDocs key) |
| RunMRU | NTUSER | Commands typed in the Run dialog, most recent first (MRU 0 carries the key's last-write time) |
| SAMBuiltin | SAM | Built-in local groups (`Domains\Builtin\Aliases`) with their comment and member SIDs |
| SCSI | SYSTEM | SCSI/storage controller enumeration |
| Services | SYSTEM | Windows Services and drivers |
| SWD | SYSTEM | Software-enumerated devices: audio endpoints, print queues, WPD/MTP bus children, with install and connect times (needs a batch entry naming `ControlSet*\Enum\SWD`; `DFIRBatch.reb` has none) |
| Taskband | NTUSER | Pinned taskbar items |
| TaskCache | SOFTWARE | Task Scheduler task cache |
| TerminalServerClient | NTUSER | RDP servers this user connected to, with username hint and MRU order |
| TrustedDocuments | NTUSER | Microsoft Office trusted-document records |
| TypedURLs | NTUSER | Internet Explorer / Edge typed URL history |
| UnInstall | SOFTWARE / NTUSER | Add/Remove Programs (Uninstall) entries |
| USB | SYSTEM | VID/PID devices with serial, ParentIdPrefix, install/first-install/last-connected/last-removed times from the device property store; match the serial against USBSTOR and SBETriage |
| USBSTOR | SYSTEM | USB mass-storage devices: vendor/product/revision, serial, device name, partition-manager DiskId, install/connect/remove times |
| UserAccounts | SAM | Local accounts: RID, account times, login counts, flags, password hint, `ResetData`, and local groups matched by full SID |
| UserAssist | NTUSER | GUI program execution tracking (ROT-13 encoded) |
| VolumeInfoCache | SOFTWARE | Volume label and file-system cache |
| Windows App | UsrClass | Windows Store application registrations |
| WindowsPortableDevices | SOFTWARE | MTP/WPD devices: device, serial and FriendlyName, often the volume label the user saw |
| WordWheelQuery | NTUSER | Windows Search typed query history |
| TimeZoneInfo | SYSTEM | Active time zone configuration |

### Output fields (batch CSV)

15 columns, matching RECmd's `DFIRBatch.reb` profile in name, order, and content:

| Column | Description |
|---|---|
| `HivePath` | Path to the source hive file |
| `HiveType` | Hive type enum member (NtUser, Software, UsrClass, System, …) |
| `Description` | Human-readable description of the entry |
| `Category` | Plugin category/grouping |
| `KeyPath` | Full registry key path |
| `ValueName` | Name of the registry value |
| `ValueType` | Registry value type, spelled as RECmd does (`RegSz`, `RegDword`, …, `(plugin)` for plugin rows). A type number the Registry library has no name for (12–15, 17–256) prints as the number, e.g. `13`/`14` for SAM's `Builtin\Aliases` default value, whose type field holds a count |
| `ValueData` | Primary decoded/rendered value data |
| `ValueData2` | Secondary decoded/rendered value data |
| `ValueData3` | Tertiary decoded/rendered value data |
| `Comment` | Plugin-supplied annotation |
| `Recursive` | Whether the entry was produced by recursive key traversal |
| `Deleted` | `True` for a row of a deleted key recovered by `--recover` (RECmd's `NkRecord.IsDeleted`); `False` for live keys, including a recovered value on a live key |
| `LastWriteTimestamp` | Key's last-write timestamp |
| `PluginDetailFile` | The corresponding per-plugin detail CSV, if any, as a `/`-separated path relative to this tool's output root |

### Compatibility with RECmd, and accepted deltas

Column-compatible with Eric Zimmerman's RECmd 2026.10 — same 15 batch columns, same order, matching
RECmd's `DFIRBatch.reb` profile. Per-plugin detail CSVs follow RECmd's plugin model, including
2026.10's changes: `AppCompatCache` carries `Executed` (in `ValueData3` and the detail CSV) and
`FromSlack` (always `False`: slack entries are not recovered); ETW provider names come from
GuidMapping 2026.10.2, including its GUID-family prefixes; and a key holding the same value
name twice yields the first.

A plugin that declares a ValueName (AppCompatCache, Taskband, the 7-Zip histories, DsrmAdminLogonBehaviour) runs only for a batch entry that names that ValueName, as in RECmd.

`DFIRBatch.reb` names the FeatureUsage subkeys (`…\Explorer\FeatureUsage\AppLaunch` and so on)
rather than the key the plugin is registered on, so under the default profile those counts show
as plain values, exactly as RECmd shows them. A custom batch that names
`Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage` gets the plugin.

`AppCompatFlags` reads `Microsoft\Windows NT\CurrentVersion\AppCompatFlags\CIT\System` in
SOFTWARE, which `DFIRBatch.reb` does not name, so it runs only under a custom batch. Each value
is `<compSize><decompSize><LZNT1 stream>`; the stream is decompressed with a port of the plugin's
own LZNT1 decoder, including its .NET `int` arithmetic (a compressed size that wraps past
`i32::MAX` decodes nothing, as in RECmd), and every NUL-separated UTF-16 path of at least 8
characters from the first `\DEV` is one row. It is a different plugin from `AppCompatFlags2`
(NTUSER `Layers` / Compatibility Assistant), which is unchanged.

The following divergences are documented and understood, not defects; each is covered by a named
`AcceptedDelta` in the compat test suite:

- **HivePath**: RETriage emits the path as provided on the command line; RECmd uses its own
  temp-directory copy. Compared by basename only.
- **PluginDetailFile**: RECmd emits an absolute path into its own per-run temp directory;
  RETriage emits a path relative to its output root, and appends qualifiers RECmd has no need
  for. Compared by basename, allowing an appended qualifier.
- **PluginDetailFile naming**: RECmd names detail CSVs using its internal class name (e.g.
  `AppCompat`, `OfficeMRU`, `RecentDocs`, `FileExts`, `FirstFolder`); RETriage uses the plugin
  name (e.g. `AppCompatCache`, `Office MRU`, `Recent documents`, `File Extensions`,
  `First folder`). Compared by stripping the known prefix differences.
- **TypedURLs ValueData3**: slack bytes beyond the value's null terminator may differ between
  RECmd and notatin (heap-state dependent). Informational only.
- **OpenSave/LastVisited Details**: the `Details` column, and the `Details:` tail of the batch
  `ValueData3`, are ExtensionBlocks' `ShellBag.ToString()` text, which RETriage leaves empty.
  Absolute paths match RECmd 2026.10 exactly: shell items are rendered as ExtensionBlocks
  2026.10 renders them.
- **Recent documents ValueData2**: ExtensionLastOpened requires a cross-key hive lookup and is
  left empty in RETriage.
- **TrustedDocuments ValueData2**: RECmd's underlying `DateTime.ToString` uses a NARROW NO-BREAK
  SPACE (U+202F) before AM/PM on Windows; RETriage uses a regular space.
- **RecentApps RecentDocs times**: RECmd renders each recent item's time with the host
  culture's `DateTimeOffset.ToString()`, so the text depends on the machine it ran on.
  RETriage pins en-US (`M/d/yyyy h:mm:ss tt +00:00`, with the NARROW NO-BREAK SPACE U+202F
  that .NET's ICU en-US pattern puts before AM/PM), which is what the committed RECmd oracle shows.
- **OfficeMRU and RecentDocs duplicate rows**: RECmd's plugin-activation logic adds OfficeMRU
  twice for its overlapping key paths and adds RecentDocs rows twice (plugin + engine
  recursion). RETriage deduplicates — reference fixture occurrences #2+ are absent by design.
- **Orphaned records**: the deleted keys and values RECmd's library recovers are recovered here
  too (`--recover`), and the fixtures and the gate both run at that default. One row RECmd
  prints with or without recovery is still absent: a DESKTOP OneDrive `InstallPath` value whose
  bytes come from a transaction-log remnant no value list reaches.
- **Plugins on deleted keys (known divergence)**: RECmd runs a matching plugin on a deleted key
  and prints its `(plugin)` rows with `Deleted=True`. RETriage never runs a plugin there and
  prints the deleted key's plain dump instead. No capture has such a key.
- **Plugins that walk the live tree directly (known divergence)**: these plugins see the
  extra values of the key they matched but no other recovered record: no deleted subkey, no
  recovered value of another key. In RECmd they would see both.
  - AppCompatFlags2, AppPaths, DeviceClasses, ETW, FileExtensions, IconLayouts, Knownnetworks,
    NetworkAdapters, NetworkSetup2, OfficeMRU, ComDlg32OpenSavePidlMRU, Products, ProfileList,
    RADAR, Recentdocuments, SCSI, Services, TaskCache, TimeZoneInfo, TrustedDocuments, TypedURLs,
    VolumeInfoCache, WindowsApp and WordWheelQuery.
  - The device-property reads behind USB, USBSTOR and SWD (a deleted device's `Properties`
    times stay empty), and USBSTOR's `Partmgr` `DiskId`.
  - UserAccounts' `Builtin` and `Aliases` key lookups.

  No capture row is affected.
