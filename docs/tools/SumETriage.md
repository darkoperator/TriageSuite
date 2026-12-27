# SumETriage

**Use SumETriage on a Windows Server to get a per-day record of which accounts accessed which
server roles, from which source IP — going back years.**

Windows Server maintains a **System Usage Monitor (SUM)** database set for license and role-usage
auditing. For an examiner that bookkeeping is unusually valuable: it records the *authenticated
username*, the *source IP*, and an access count **per calendar day**, retained for years rather
than the weeks or days most Windows artifacts survive. When you need to know whether an account
touched a file server or a domain controller eighteen months ago, this is often the only artifact
that still knows.

SumETriage parses the whole set: `SystemIdentity.mdb` (server identity, the role GUID → name map,
and the index of chained per-year databases) plus `Current.mdb` and its chained siblings (per-role
client access detail, DNS resolution history, first/last role access, and Automated VM Activation
records).

## What it's for

- **Long-range access history.** Per-day access counts per user per role, spanning years. This is
  the artifact for "when did this account first touch this server?"
- **Source IP attribution.** `IpAddress` and `ClientName` per client record — which host the
  access came from, which is what makes lateral-movement reconstruction possible long after the
  event logs rolled.
- **Finding the first touch.** `RoleAccesses` gives `FirstSeen` and `LastSeen` per role — the
  outer bounds of a role's use.
- **Accounts that should not be there.** Scan the authenticated usernames for service accounts
  used interactively, accounts from other domains, or accounts you did not know existed.
- **DNS resolution history for those clients.** The `DNS` table maps hostnames to addresses with
  a last-seen time — a small internal DNS history on the server itself.
- **Virtual machines that reported in.** `VmInfo` records serial numbers, BIOS and VM GUIDs, and
  last-seen-active times for VMs that activated against this host — useful for inventorying a
  virtualization estate, or spotting a VM that should not exist.
- **Establishing the server's identity and build.** `SystemIdentInfo` gives OS major/minor/build,
  the database's creation time, and the host's DNS name, domain, hardware model, serial numbers,
  SMBIOS UUID, last boot time, time zone, product type (workstation / DC / server), processor
  counts and memory.

**Applies to:** Windows Server 2012 and later. **This is not a client-OS artifact** — do not
expect it on a workstation. SumETriage's ESE reader supports both the classic page-format
revisions used by older Server builds and the modern **ESE revision-300** layout introduced with
Windows 11 24H2 and Windows Server 2025; its compatibility fixtures were captured from a rev-300
set, so both are exercised in CI.

**A note on the name:** SUM is the **System Usage Monitor** — the role and license usage tracking
feature Microsoft ships for Automated VM Activation and server-role auditing. It is *not* "Setup
& Execution Monitor"; the README's tool-keys one-liner expands the acronym wrongly. The crate's
own module doc calls it a "SUM / User Access Logging" parser, reflecting SUM's place in the same
license/usage-auditing family as Windows' User Access Logging (UAL).

## Quick start

Point it at the SUM directory:

```bash
SumETriage -d /mnt/triage/C/Windows/System32/LogFiles/Sum --csv ./out
```

Or name `SystemIdentity.mdb` explicitly — the siblings come along automatically:

```bash
SumETriage -f "/mnt/triage/C/Windows/System32/LogFiles/Sum/SystemIdentity.mdb" \
  --csv ./out --json ./out
```

A whole capture, pretty JSON, replacing a prior run:

```bash
SumETriage -d /mnt/triage --json ./out --pretty --overwrite
```

The legacy nested tree, with diagnostics:

```bash
SumETriage -d /mnt/triage --csv ./out --nested-output --debug
```

`TriageSuite run <capture> --out <dir>` runs it as part of a full pass.

## What to feed it

Everything lives in `C:\Windows\System32\LogFiles\Sum\`:

| File | Contents |
|---|---|
| `SystemIdentity.mdb` | Server identity, role GUID → name map, index of chained databases |
| `Current.mdb` | The current year's client access detail |
| `<GUID>.mdb` (chained) | One per earlier year — **this is where the long history lives** |
| `Svc*.log`, `edb*.log`, `*tmp.log` | ESE transaction logs: changes not yet written into the `.mdb` files |
| `Svc.chk`, `edb.chk` | Checkpoints: how far each log has been applied to its databases |
| `*.jfm`, `*res*.jrs` | Flush maps and reserve logs that ESE keeps next to the databases |

### Collect the whole folder, logs included

Collect everything in `C:\Windows\System32\LogFiles\Sum\`, not only the `.mdb` files. The
KAPE-style SUM target behind this repo's captures takes the folder with its `Svc*` logs and
checkpoint; keep it that way if you customize the collection. A collection that takes `*.mdb`
alone loses data you cannot get back afterwards.

Why the logs matter:

- **The databases are open while the server runs.** The User Access Logging service keeps them
  open, so a live collection copies them mid-write: the `.mdb` files are *dirty* (not cleanly
  shut down).
- **Recent activity may exist only in the logs.** ESE writes every change to the transaction log
  first and copies it into the `.mdb` later. Until then the newest client accesses, day counts
  and DNS entries are in `Svc*.log` / `edb*.log`, not in the database file.
- **Without the logs a dirty database can only be repaired, not recovered.** Microsoft's ESE
  engine (which SumECmd and `esentutl` use) needs the logs and checkpoint to replay those
  changes. Without them its only option is `esentutl /p`, which makes the file openable by
  discarding whatever it cannot reconcile; SumECmd tries exactly that on a copy, and refuses
  the database when it fails.
- **SumETriage does not replay logs.** It reads the pages of the `.mdb` as they are and warns that
  the database is dirty, so changes that only reached the logs are missing from its output too.

With the logs collected you can recover a clean copy first and then parse that. On Windows,
working on a **copy** of the folder:

```
cd <copy of the Sum folder>
esentutl /r Svc /l . /s . /d .
esentutl /r edb /l . /s . /d .
```

(The base name after `/r` is the prefix of the `.log` files; run it once per prefix present.)
Afterwards `esentutl /mh <name>.mdb` should report `State: Clean Shutdown`, and both SumETriage
and SumECmd read the complete data from the recovered copy. Never run recovery against the
original evidence: it rewrites the database and log files.

In Velociraptor, add the folder as a file collection alongside the KAPE targets, for example
`Generic.Collectors.File` with the glob `C:\Windows\System32\LogFiles\Sum\*`. The files are
small — tens of MB on a busy server — so there is no reason to be selective.

### How SumETriage finds the databases

SumETriage discovers its input by matching the filename
`SystemIdentity.mdb` and then automatically opens, from the same directory, `Current.mdb`, the
chained `.mdb` files listed in its `CHAINED_DATABASES` table, and any other yearly `.mdb` the list
omits (SumECmd 2026.10 order) — you never name the siblings individually. But a chained database
that is not present alongside `SystemIdentity.mdb` is **skipped silently** (matching SumECmd), so
a partial collection quietly costs you years of history. Check `ChainedDbInfo` output against
what you actually collected.

A listed database's day counts are dated in its `CHAINED_DATABASES` year. `Current.mdb` and
unlisted databases store no year, so theirs comes from the data: the year of the latest access
in the database, else the year after the newest chained database, else the year the file was
last written.

If any opened database was not cleanly shut down, SumETriage parses it anyway but prints a "not
cleanly shut down (dirty)" warning to stderr — emitted records may be incomplete.

## Reading the output

Eight datasets: three from `SystemIdentity.mdb` (the summary pass) and five from `Current.mdb`
and each chained database (the detail pass, run once per database and tagged with that
database's `SourceFile`).

### ClientsDetailed — start here

The `CLIENTS` table stores sparse `Day1`..`Day366` columns holding a per-day access count for
that calendar year. SumETriage expands each populated day column into its own row, which turns
an awkward wide table into **one row per user per role per day**:

| Column | What you do with it |
|---|---|
| `Date` + `Count` | The day, and how many accesses. Your timeline. |
| `AuthenticatedUserName` | **The account.** Sort on it, and look for what should not be there. |
| `IpAddress` + `ClientName` | Where the access came from. The lateral-movement column. |
| `RoleDescription` | Which server role was accessed (resolved from `RoleGuid`). |
| `TotalAccesses`, `InsertDate`, `LastAccess` | The parent client record's totals and bounds. |
| `TenantId`, `DayNumber`, `SourceFile` | Tenant, day-of-year, and which yearly database the row came from. |

Work it by pivoting on `(AuthenticatedUserName, IpAddress)` and looking for an account/source
pair that appears only in a narrow window — a first appearance is often the intrusion.

### Clients

The unexpanded view: one row per client per role, with `TotalAccesses`, `InsertDate`,
`LastAccess`, `IpAddress`, `ClientName`. Use it for a compact summary; use `ClientsDetailed`
when you need day-level resolution.

### RoleAccesses

`FirstSeen` / `LastSeen` per role. The quickest way to answer "was this role ever used, and
between when?"

### DnsInfo

`HostName`, `Address`, `LastSeen`. A small internal DNS history — useful for resolving an
`IpAddress` from the client tables to a hostname, and for spotting a host that no longer exists.

### VmInfo

`SerialNumber`, `CreationTime`, `LastSeenActive`, `BiosGuid`, `VmGuid`. Virtual machines that
activated against this host.

### SystemIdentInfo, RoleInfos, ChainedDbInfo

Context, and worth reading first: the server's OS build and database creation time; the role
GUID → name and product mapping; and the list of chained yearly databases (which tells you how
far back the history *should* go — compare it against what you collected).

### Pivots that pay off

- **`IpAddress` → the source host.** Then run the whole suite against that machine.
- **`AuthenticatedUserName` → EvtxTriage 4624/4625.** SUM gives you the long-range view; the
  event logs give you detail for whatever window they still cover.
- **`IpAddress` → `DnsInfo`.** Resolve to a hostname without leaving the artifact.
- **`Date` + account → the rest of the suite.** Once SUM has told you which day mattered, bring
  MFTriage `$J`, RETriage, and BrowserTriage to bear on that window.

## Gotchas you will hit

- **Server-only.** There is no SUM database on a client OS. An empty run on a workstation means
  the feature does not exist there.
- **Daily granularity, not per-event.** `ClientsDetailed` gives you a count for a day, not
  timestamps for individual accesses. SUM tells you *that* and *how often*, not *at what minute*.
- **A missing chained database is skipped silently.** The single biggest way to lose value here.
  Read `ChainedDbInfo` and compare it against the files you actually have.
- **Dirty databases are parsed anyway, with a warning.** Records may be incomplete; take the
  stderr warning seriously. If the folder's logs were collected, recover a copy with
  `esentutl /r` first (see "Collect the whole folder, logs included").
- **`(Unknown Role Guid)` means the join failed.** `RoleDescription` is resolved by joining
  `RoleGuid` against the identity pass's `ROLE_IDS` map; an unmatched GUID renders that way. It
  is usually a missing or mismatched `SystemIdentity.mdb`, not a mystery role.
- **Unset timestamps render empty.** Timestamps decode from either an ESE `DateTime` column or a
  100 ns-tick Int64 FILETIME (both forms occur across SUM revisions), and `<= 0`/unset values
  come out as an empty timestamp, not as an epoch date.
- **SUM counts authenticated access to roles**, which is not the same as every network
  connection. Absence of a user is not proof they never touched the server.

## Reference

### Flags

SumETriage takes only the common TriageSuite arguments — it defines no SUM-specific flags:

```
Input (exactly one required):
  -d, --directory <DIR>   Velociraptor capture root or artifact directory to search
                           recursively for SystemIdentity.mdb
  -f, --file <FILE>       Explicit SystemIdentity.mdb path (repeatable)

Output (at least one required):
  --csv <DIR>              Write Zimmerman-compatible CSV output beneath this directory
  --json <DIR>             Write Zimmerman-compatible JSON (NDJSON) output beneath this directory
  --csvf <NAME>             Override the default CSV basename
  --jsonf <NAME>            Override the default JSON basename
  --pretty                  Pretty-print JSON (whitespace only; ignored for NDJSON framing)
  --overwrite               Allow replacement of existing output files
  --nested-output           Preserve the legacy nested output layout under <root>/<ToolName>/<identity>/

Diagnostics:
  -q, --quiet               Suppress per-file informational messages
  --debug                   Emit debug-level diagnostics to stderr
  --trace                   Emit trace-level diagnostics to stderr (implies --debug)
```

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/SystemActivity/`:

| File | Contents |
|---|---|
| `<stamp>_SumETriage_results_SystemIdentInfo.csv` | one row per system identity record |
| `<stamp>_SumETriage_results_RoleInfos.csv` | derived dataset |
| `<stamp>_SumETriage_results_ChainedDbInfo.csv` | derived dataset |
| `<stamp>_SumETriage_results_Clients.csv` | derived dataset |
| `<stamp>_SumETriage_results_ClientsDetailed.csv` | derived dataset |
| `<stamp>_SumETriage_results_DnsInfo.csv` | derived dataset |
| `<stamp>_SumETriage_results_RoleAccesses.csv` | derived dataset |
| `<stamp>_SumETriage_results_VmInfo.csv` | derived dataset |

No `PerUser/` directory and no `TriageUser` column — SumETriage is system-scoped.

Standalone, the default is flat: each file directly under the `--csv`/`--json` root with a
14-digit `<yyyyMMddHHmmss>_` run stamp and the `system` identity folded into the name:

```
<out>/
  system_<yyyyMMddHHmmss>_SumETriage_SystemIdentInfo_Output.csv
  system_<yyyyMMddHHmmss>_SumETriage_RoleInfos_Output.csv
  system_<yyyyMMddHHmmss>_SumETriage_ChainedDbInfo_Output.csv
  system_<yyyyMMddHHmmss>_SumETriage_Clients_Output.csv
  system_<yyyyMMddHHmmss>_SumETriage_ClientsDetailed_Output.csv
  system_<yyyyMMddHHmmss>_SumETriage_DnsInfo_Output.csv
  system_<yyyyMMddHHmmss>_SumETriage_RoleAccesses_Output.csv
  system_<yyyyMMddHHmmss>_SumETriage_VmInfo_Output.csv
  ... (and the matching .json / NDJSON files if --json is used)
```

`--nested-output` gives the legacy tree
(`<out>/SumETriage/system/SumETriage_<Dataset>_Output.csv`). `--csvf`/`--jsonf` override the
basename portion only; the run stamp and identity folding still apply.

### Output datasets and fields

Three datasets come from `SystemIdentity.mdb` (the summary pass) and five from `Current.mdb` /
each chained `.mdb` (the detail pass, run once per database and tagged with that database's
`SourceFile`).

#### SystemIdentInfo (from `SYSTEM_IDENTITY`)

`CreationTime`, `OsMajor`, `OsMinor`, `OsBuild`, then (SumECmd 2026.10) `SystemDnsHostName`,
`SystemDomainName`, `SystemManufacturer`, `SystemProductName`, `SystemSerialNumber`,
`SystemSmbiosUuid`, `OsSerialNumber`, `OsLastBootUpTime` (the stored WMI CIM_DATETIME text),
`OsCountryCode`, `OsCurrentTimeZone` (minutes from UTC), `OsDaylightInEffect`, `OsProductType`
(1 workstation, 2 domain controller, 3 server), `OsSuiteMask`, `OsPlatformId`,
`ServicePackMajor`, `ServicePackMinor`, `PhysicalProcessorCount`, `CoresPerPhysicalProcessor`,
`LogicalProcessorsPerPhysicalProcessor`, `MaximumMemory`. Each is empty when the column is
missing or NULL.

#### RoleInfos (from `ROLE_IDS`)

`RoleGuid`, `RoleName`, `ProductName`

#### ChainedDbInfo (from `CHAINED_DATABASES`)

`Year`, `FileName`

#### Clients (from `CLIENTS`, one row per client per role)

`RoleGuid`, `RoleDescription`, `AuthenticatedUserName`, `TotalAccesses`, `InsertDate`,
`LastAccess`, `IpAddress`, `ClientName`, `TenantId`, `SourceFile`

#### ClientsDetailed (from `CLIENTS`, day-column expansion)

Each `CLIENTS` row can carry sparse `Day1`..`Day366` tagged columns holding a per-day access
count (unsigned 16-bit) for that calendar year; SumETriage expands each populated day column
into its own row:
`Date`, `Count`, `DayNumber`, `RoleGuid`, `RoleDescription`, `AuthenticatedUserName`,
`TotalAccesses`, `InsertDate`, `LastAccess`, `IpAddress`, `ClientName`, `TenantId`, `SourceFile`

#### DnsInfo (from `DNS`)

`HostName`, `Address`, `LastSeen`, `SourceFile`

#### RoleAccesses (from `ROLE_ACCESS`)

`RoleGuid`, `RoleDescription`, `FirstSeen`, `LastSeen`, `SourceFile`

#### VmInfo (from `VIRTUALMACHINES`)

`SerialNumber`, `CreationTime`, `LastSeenActive`, `BiosGuid`, `VmGuid`, `SourceFile`

All timestamp fields decode from either an ESE `DateTime` column or a 100 ns-tick Int64 FILETIME
(both forms are seen across SUM database revisions), with `<= 0`/unset values rendered as an
empty timestamp. GUID columns render in canonical lowercase `Guid.ToString("D")` form to match
SumECmd. `RoleDescription` is resolved by joining `RoleGuid` against the identity pass's
`ROLE_IDS` map; an unmatched role GUID renders as `(Unknown Role Guid)`.

### Compatibility with SumECmd

Compatible with Eric Zimmerman's SumECmd — fixtures verified, including the modern ESE
revision-300 layout.
