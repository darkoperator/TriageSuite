# WxTTriage

**Use WxTTriage to reconstruct what a user was doing minute by minute — which applications were
in focus, which documents were open, for how long, and what they copied to the clipboard.**

Windows Timeline (Activity History) recorded user activity into a per-user SQLite database,
`ActivitiesCache.db`. Unlike most execution artifacts, it stores **start and end times** — so you
get durations, not just points — along with the document or URL title in `DisplayText`, the
content URI, the device platform, and the user's own timezone. Cloud Clipboard entries can even
carry the clipboard **contents**.

WxTTriage reads the `Activity`, `ActivityOperation`, and `Activity_PackageId` tables and emits
WxTCmd's three corresponding datasets.

"WxT" means **W**indows **T**imeline — not any "XTension" artifact.

## What it's for

- **Building a minute-by-minute user activity timeline.** `StartTime`, `EndTime`, and `Duration`
  per activity, which no other common Windows artifact gives you.
- **Seeing which document or page was open.** `DisplayText` carries the window/document title and
  `ContentInfo` the content URI — file paths, URLs, document names.
- **Clipboard contents.** `ClipboardText` on Cloud Clipboard activities: the text formats of
  `ClipboardPayload`, base64-decoded. When it is populated, it is sometimes the single most
  valuable field in a case.
- **Distinguishing focus from mere launch.** `ActivityType` separates `InFocus` (the user was
  actually working in it) from `ExecuteOpen` (it was opened) — evidence of attention, not just
  execution.
- **Cross-device activity.** `PlatformDeviceId` and `DevicePlatform` show activity synced from the
  user's *other* devices, including phones and other PCs. A second machine can appear in a
  single-host capture.
- **The user's timezone, per activity.** `TimeZone` comes from the payload — so you can tell where
  the user was, and catch a machine that travelled.
- **Toast notifications.** `ToastNotification` activities capture notification content.

**Applies to:** Windows 10 1803 (April 2018 Update) through roughly 2004/20H2. Microsoft
discontinued the Timeline UI starting with Windows 10 2004/20H2, and it is absent from Windows 11.
On later builds the database may still exist as a leftover from an in-place upgrade, or from
`ConnectedDevicesPlatform` activity tracking that continued after the UI was removed — **always
look for it**, even on Windows 11, because when it is there it is worth a great deal.

An `ActivitiesCache.db` written before 1803 (seen in Server 2016 and Server 2022 profiles)
has an older `Activity` and `ActivityOperation` layout without `StartTime`, `EndTime`,
`ClipboardPayload`, `LastModifiedOnClient`, `OriginalLastModifiedOnClient`, `CreatedInCloud`
or `PackageIdHash`. WxTTriage reads such a database; the columns it lacks are empty in the
output.

## Quick start

Find every database in a capture:

```
WxTTriage -d /mnt/triage --csv ./out --json ./out
```

One user's database:

```
WxTTriage -f "/mnt/triage/C/Users/alice/AppData/Local/ConnectedDevicesPlatform/L.alice/ActivitiesCache.db" --csv ./out
```

Re-run over a prior output directory, with diagnostics:

```
WxTTriage -d /mnt/triage --csv ./out --overwrite --debug
```

Legacy per-user tree, pretty JSON:

```
WxTTriage -d /mnt/triage --json ./out --pretty --nested-output
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

```
C:\Users\<user>\AppData\Local\ConnectedDevicesPlatform\<CDP-ID>\ActivitiesCache.db
```

One per user, under a per-user `ConnectedDevicesPlatform` folder whose `<CDP-ID>` is derived from
the account. A `-d` scan finds them all.

**Collect the `-wal` and `-shm` siblings.** This is SQLite: the newest activity may live in the
write-ahead log rather than the main database. Without the WAL you may be reading a database that
is hours or days stale — and the recent activity is usually the activity you care about.

## Reading the output

### Activity — 22 columns, start here

One row per `Activity` row. Sort by `StartTime` and read across:

| Column | What you do with it |
|---|---|
| `StartTime` / `EndTime` / `Duration` | **The timeline.** `Duration` is a .NET `TimeSpan`-style `[d.]hh:mm:ss`. Long durations mark real work; a burst of short ones marks browsing or scanning. |
| `ActivityType` | `InFocus` = the user was working in it. `ExecuteOpen` = it was opened. `CloudClipboard` / `CopyPaste` = clipboard. `ToastNotification` = a notification. Filter on this first. |
| `Executable` | The application, resolved from the `AppId` JSON (a leading `{GUID}` path segment is expanded via the shared GUID-mapping table). |
| `DisplayText` | The document or window title. Often names the file or page directly. |
| `ContentInfo` | Built from the payload's `description` and URL-decoded `contentUri` — file paths and URLs. |
| `ClipboardText` | The clipboard's text, decoded from the base64 in `ClipboardPayload`. **Read it on every `CloudClipboard` row.** |
| `ClipboardPayload` | The raw clipboard JSON (UTF-8). |
| `Payload` | The whole payload text (UTF-8), the literal `(Binary data)` when it is not a JSON object, or empty when there is none. Go here when the named columns are thin. |
| `AppActivityId` | The application's own identifier for the activity — often a document path or URL. |
| `TimeZone` | The user's timezone at the time (`userTimezone` from the payload). |
| `DevicePlatform` / `PlatformDeviceId` | Which device the activity came from — a non-local value means another machine. |
| `IsLocalOnly` | `False` means it synced to the cloud, and therefore to the user's other devices. |
| `LastModifiedTime`, `LastModifiedOnClient`, `OriginalLastModifiedOnClient`, `CreatedInCloud`, `ExpirationTime` | Sync-side timestamps; useful for reconciling records that were edited or synced later. |
| `Id`, `ActivityTypeOrg`, `ETag`, `PackageIdHash` | Identity, the raw type integer, and version/package bookkeeping. |

### ActivityOperation — 23 columns

The pending/in-flight operations queue: activities not yet folded into the `Activity` table. Same
shape, plus `OperationType`, `OperationOrder`, `OperationExpirationTime`, `CreatedTime`, and the
raw `AppId` JSON kept alongside the derived `Executable`.

**Read this table too.** Because it holds operations that were still queued, it sometimes contains
activity the main `Activity` table never received — particularly at the very end of a user's
session, which is often exactly when the interesting thing happened.

### Activity_PackageId — 5 columns

One row per `Activity_PackageId` row; an activity can have several (one per platform). `Id` joins
back to `Activity.Id`, `Platform` is normalised (`Win32`, `ExecutablePath`, `Package`), `Name` is
the raw package name, `AdditionalInformation` carries a GUID-resolved description where
applicable, and `Expires` is the expiration time.

Use it to resolve an activity to a concrete executable path when `Activity.Executable` is a
package identifier rather than a path.

### Pivots that pay off

- **`Executable` → PETriage / AmcacheTriage / AppCompatTriage.** Timeline gives duration and
  focus; those give run counts and a hash.
- **`ContentInfo` file paths → MFTriage, LETriage, JLETriage.** Corroborate the file access from
  the filesystem and shortcut artifacts.
- **`ContentInfo` URLs → BrowserTriage.** Match a page title to the browser history entry.
- **`PlatformDeviceId` → another machine.** A device ID that is not this host puts a second
  system in scope.
- **`StartTime`/`EndTime` window → EvtxTriage.** Confirm the logon session, and whether it was
  local or remote.
- **`TimeZone` → RETriage `TimeZoneInfo`.** A per-activity timezone that disagrees with the
  machine's configured zone means the user (or the account) moved.

## Gotchas you will hit

- **Look for it even on Windows 11.** The UI is gone, the database sometimes is not.
- **Records expire.** `ExpirationTime` is real — Timeline ages activities out, typically after
  about 30 days for local activity. Absence proves nothing about older periods.
- **Without the WAL you may be reading stale data.** The most common avoidable loss with this
  artifact.
- **`Payload` may be `(Binary data)`.** That is the literal string written when the payload is not
  a JSON object, not a decode failure you can fix.
- **`Duration` is empty in legitimate cases**: when either time is absent, they are equal, or the
  end's year is ≤ 1970. An empty `Duration` is not a missing value to chase. An end before the
  start gives a negative `Duration` (`-hh:mm:ss`).
- **`Description` on ActivityOperation is always empty** in the current implementation.
- **`--dt` does nothing.** It is accepted for WxTCmd CLI parity; output is always ISO 8601
  regardless of what you pass.
- **`Executable` derivation differs between the two tables.** On `Activity`, the GUID-segment
  mapping is always applied; on `ActivityOperation` it is applied only when the chosen
  `Application` string contains `.exe`, and otherwise the raw string is kept. A raw-looking value
  in one table and a resolved one in the other is expected.
- **An empty dataset produces no file at all.** A run with no `ActivityOperation` rows writes only
  the `Activity` and `Activity_PackageId` files — merged and `PerUser/` alike. A missing file means
  zero rows, not a failure.
- **Timestamps are UTC with 7-digit fractional seconds**, where WxTCmd renders whole seconds.
  Intentional; the compat suite normalises it away.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover ActivitiesCache.db files under this directory
-f, --file <FILE>             Explicit ActivitiesCache.db file (repeatable)
```

Output — at least one required:

```
--csv <DIR>                   Write CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (no effect on NDJSON-framed output)
--overwrite                   Replace existing output files
--nested-output               Preserve the legacy nested output layout under <root>/<ToolName>/<identity>/
```

WxTTriage options:

```
--dt <FORMAT>                 Datetime format (accepted for WxTCmd CLI parity only; output
                               is always ISO-8601 regardless of this value)
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/SystemActivity/`:

| File | Contents |
|---|---|
| `<stamp>_WxTTriage_results_Activity.csv` | every user merged, plus a trailing `TriageUser` column |
| `<stamp>_WxTTriage_results_ActivityOperation.csv` | merged, plus `TriageUser` |
| `<stamp>_WxTTriage_results_Activity_PackageId.csv` | merged, plus `TriageUser` |
| `PerUser/Activity/<stamp>_WxTTriage_results_Activity_<user>.csv` | one user, columns exactly as documented below |
| `PerUser/ActivityOperation/<stamp>_WxTTriage_results_ActivityOperation_<user>.csv` | one user |
| `PerUser/Activity_PackageId/<stamp>_WxTTriage_results_Activity_PackageId_<user>.csv` | one user |

A dataset with zero rows this run produces no file at all, merged or `PerUser/`. WxTTriage is
`UserSpecific`-scoped: every row is per-user, so the category-root file is always the merge.

Standalone, the default layout is:

```
<out>/
  WxTTriage_Activity_Output.csv                    # one row per Activity row
  WxTTriage_Activity_Output.json
  WxTTriage_ActivityOperation_Output.csv           # one row per ActivityOperation row
  WxTTriage_ActivityOperation_Output.json
  WxTTriage_Activity_PackageId_Output.csv          # one row per Activity_PackageId row
  WxTTriage_Activity_PackageId_Output.json
```

`--nested-output` mirrors the per-user attribution:

```
<out>/
  WxTTriage/
    users/
      <username>/
        WxTTriage_Activity_Output.csv
        WxTTriage_Activity_Output.json
        WxTTriage_ActivityOperation_Output.csv
        WxTTriage_ActivityOperation_Output.json
        WxTTriage_Activity_PackageId_Output.csv
        WxTTriage_Activity_PackageId_Output.json
      unknown/
        ... (same files, for captures with no derivable user identity)
```

Every `ActivitiesCache.db` is attributed to a user identity derived from its capture path (it
normally lives under a per-user `ConnectedDevicesPlatform` folder); unattributable captures fall
back to `users/unknown` rather than a system-wide bucket. JSON output is NDJSON (one record per
line) for all three datasets.

### Output datasets and fields

#### Activity (22 columns)

One row per row of the `Activity` table.

| # | Field | Notes |
|---|-------|-------|
| 1 | `Id` | GUID identity column; decoded from a 16-byte BLOB (.NET `Guid.ToString("D")` byte order) or taken as-is if already TEXT |
| 2 | `ActivityTypeOrg` | Raw integer `ActivityType` value |
| 3 | `ActivityType` | Named form: `ToastNotification` (2), `ExecuteOpen` (5), `InFocus` (6), `CloudClipboard` (10), `CopyPaste` (16); unknown values render as the raw integer |
| 4 | `Executable` | Derived from the `AppId` JSON array: prefers `windows_win32`/`x_exe_path`, then `windows_universal`, else the first entry; a leading `{GUID}` path segment is resolved via the shared GUID-mapping table |
| 5 | `DisplayText` | `displayText` from the decoded `Payload` JSON, followed by ` (appDisplayName)` when the payload has a `description` or `contentUri` and an app name |
| 6 | `ContentInfo` | `description (uri)` from the decoded `Payload` JSON, or `description` alone when there is no `contentUri`; the URI is URL-decoded (`+` is a space) and a known folder GUID right after `file:` / `file:///` is replaced by the folder's name |
| 7 | `Payload` | UTF-8 payload text, the literal `(Binary data)` when it is not a JSON object, or empty when the column is empty |
| 8 | `ClipboardPayload` | UTF-8 `ClipboardPayload` BLOB/TEXT, empty when the source is empty |
| 9 | `StartTime` | From Unix epoch seconds; 0 renders as empty |
| 10 | `EndTime` | Same rule |
| 11 | `Duration` | .NET `TimeSpan` constant form `[d.]hh:mm:ss`; empty when end is absent, equal to start, or end's year is ≤ 1970 |
| 12 | `LastModifiedTime` | |
| 13 | `LastModifiedOnClient` | |
| 14 | `OriginalLastModifiedOnClient` | |
| 15 | `ExpirationTime` | |
| 16 | `CreatedInCloud` | |
| 17 | `IsLocalOnly` | `.NET`-style bool, rendered `"True"`/`"False"` |
| 18 | `ETag` | Raw integer |
| 19 | `PackageIdHash` | |
| 20 | `PlatformDeviceId` | |
| 21 | `DevicePlatform` | From the decoded `Payload` JSON |
| 22 | `TimeZone` | From the decoded `Payload` JSON (`userTimezone`) |
| 23 | `AppActivityId` | The `AppActivityId` column, as stored |
| 24 | `ClipboardText` | The text formats in `ClipboardPayload` (base64 content that is valid UTF-8), joined with ` \| ` |

Payload JSON property names match in any case, and a value that is not a string is written as
its JSON text. A column the database's schema lacks reads as empty.

#### ActivityOperation (25 columns)

One row per row of the `ActivityOperation` table.

| # | Field | Notes |
|---|-------|-------|
| 1 | `Id` | Same GUID decoding as `Activity.Id` |
| 2 | `ActivityTypeOrg` | Raw integer |
| 3 | `ActivityType` | Same named mapping as `Activity.ActivityType` |
| 4 | `Executable` | Same rule as `Activity.Executable` (WxTCmd 2026.10) |
| 5 | `DisplayText` | From decoded `Payload` |
| 6 | `ContentInfo` | From decoded `Payload` |
| 7 | `Payload` | Same rule as Activity |
| 8 | `ClipboardPayload` | UTF-8 |
| 9 | `StartTime` | |
| 10 | `EndTime` | |
| 11 | `Duration` | Same rule as Activity |
| 12 | `LastModifiedTime` | |
| 13 | `LastModifiedTimeOnClient` | |
| 14 | `CreatedTime` | |
| 15 | `ExpirationTime` | |
| 16 | `OperationExpirationTime` | |
| 17 | `OperationOrder` | Raw integer |
| 18 | `AppId` | Raw `AppId` JSON text (unlike Activity, the raw column is kept alongside the derived `Executable`) |
| 19 | `OperationType` | Raw integer |
| 20 | `Description` | Always empty in the current implementation |
| 21 | `PlatformDeviceId` | |
| 22 | `DevicePlatform` | From decoded `Payload` |
| 23 | `TimeZone` | From decoded `Payload` |
| 24 | `AppActivityId` | As stored |
| 25 | `ClipboardText` | Same rule as Activity |

#### Activity_PackageId (5 columns)

One row per row of the `Activity_PackageId` table (an Activity can have several PackageId rows,
e.g. one per platform).

| # | Field | Notes |
|---|-------|-------|
| 1 | `Id` | The associated `ActivityId`, GUID-decoded the same way as `Activity.Id` |
| 2 | `Platform` | Renamed from the raw column: `windows_win32` → `Win32`, `x_exe_path` → `ExecutablePath`, `packageId` → `Package`; anything else passes through unchanged |
| 3 | `Name` | Raw `PackageName` |
| 4 | `AdditionalInformation` | Populated only when `Name` contains `.exe` and its leading `\`-separated segment is a `{GUID}` resolvable via the shared GUID-mapping table (the GUID segment is then replaced with its description); empty otherwise |
| 5 | `Expires` | From `ExpirationTime`; 0/negative renders as empty |

### Compatibility with WxTCmd

Compatible with Eric Zimmerman's WxTCmd — fixtures verified against captures from multiple hosts
and users. One accepted, understood difference: WxTTriage's timestamps render as ISO 8601 with
7-digit fractional seconds (e.g. `…:49.0000000Z`) while WxTCmd renders whole seconds; the compat
test suite normalizes that away before comparing, since both denote the same instant.
