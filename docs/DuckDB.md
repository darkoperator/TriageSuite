# DuckDB view layer

Every `TriageSuite run` emits a small DuckDB artifact pair alongside `run_manifest.json`
that turns the run's CSV output into typed, queryable views — no schema-writing, no
per-file globbing, no guessing which columns are actually numbers or timestamps. Point
DuckDB at it and query:

```bash
duckdb -c ".read /path/to/out/duckdb/views.sql" -c "SELECT * FROM amcachetriage_device_containers LIMIT 5;"
```

That's it for the common case. The rest of this document covers the two things worth
understanding before you write a real query: which view to use, and how to tell a
missing value from a conversion failure.

## Where the artifacts live

```
<out>/
  run_manifest.json          chain-of-custody report, unchanged by this feature
  duckdb/
    datasets.json            the inventory this run produced views from
    views.sql                generated SQL: one raw/typed view pair per dataset
    stacks.sql               Takajo-equivalent frequency stacks (only if Hayabusa ran)
    coverage.sql             per host, per view, per timestamp column: rows and time span
    events.sql               triage_events: event logs plus an event_data map (only if EvtxTriage ran)
    timeline.sql             triage_timeline: one row per timestamped event across artifacts
```

Load order matters for the files that read the views rather than the raw CSV:
`views.sql`, then `stacks.sql` (optional, only when Hayabusa ran), then `coverage.sql`,
then `events.sql` (optional, only when EvtxTriage published events), then `timeline.sql`.
`events.sql` is written and removed by the same rule as `stacks.sql`.

`datasets.json` and `views.sql` are written on **every** run, best-effort, and never
change the run's exit status — they are derived convenience data, not evidence. `datasets.json` carries a
top-level `status` field that tells you what you're looking at before you load
anything:

| `status` | Meaning | `views.sql` |
|---|---|---|
| `ok` | the run published CSV | real views |
| `no-csv-output` | a `--json`-only run, or one that found nothing to write | comment-only, names the reason |
| `run-rejected` | the input was rejected, nothing ran | comment-only, names the reason |
| `generation-failed` | the inventory could not be serialized (a path that is not valid UTF-8) | comment-only; the error is in the top-level `warnings` |

```bash
jq '.status' /path/to/out/duckdb/datasets.json
# "ok"
```

`stacks.sql` is the exception: it is written only when the run has a Hayabusa detection
timeline to build the stacks over, and **deleted** rather than left behind when it does
not. That is not tidiness — DuckDB binds a view at `CREATE VIEW` time, so a `stacks.sql`
naming a view this generation never created fails the whole `.read`. Read it *after*
`views.sql`, which defines the views it reads:

```bash
duckdb -c ".read out/duckdb/views.sql" -c ".read out/duckdb/stacks.sql" \
       -c "SELECT * FROM stack_processes LIMIT 10;"
```

Every file here carries the same `generation` string, so if you ever see them disagree
(they shouldn't), don't trust any of them.

### Inventory schema versions

`datasets.json` carries its own `schema_version`, independent of `run_manifest.json`'s.

| Version | Change |
|---|---|
| 1 | the original inventory |
| 2 | each file gained a `run_id` field, the run that wrote it |
| 3 | each dataset gained a `reader` field (`read-csv` or `read-json-auto`) |

An older inventory still reads back and regenerates: an absent `reader` means
`read-csv`, which is what every dataset was before version 3. The top-level `reader_options`
block still describes `read_csv` only, and a `read-json-auto` dataset ignores it —
`delim`, `quote`, `escape` and `all_varchar` have no meaning for `read_json_auto`, and
the generated call passes none of them.

**Several runs into one `--out` combine.** A run that finds an earlier `datasets.json`
in the same output folder merges into it instead of replacing it: for each dataset, the
newest run wins per host, and files of hosts that run did not touch stay in the views.
Each file records the run that wrote it (`run_id` in its `files` entry; schema-1
inventories take the inventory's own), and `_triage_run_id` shows that run per row, so a
combined view can hold several distinct values. A listed file that is no longer on disk
is left out with a warning. A rejected run keeps the earlier runs' views and adds a
warning saying it was rejected. An earlier inventory that is unreadable, not `ok`, or
from a newer schema is ignored with a warning. OxideLens reads the same
combined `datasets.json`, so loading such an output folder loads every host it lists,
each from the run that wrote its files, as one source.

## The raw/typed view pair, and when to use which

Every dataset gets two views. Take `AmcacheTriage`'s `device_containers` dataset:

- **`raw_amcachetriage_device_containers`** — every column as `VARCHAR`, straight off
  the CSV. Nothing can fail to load into it; a value that looks like garbage stays as
  the exact text the tool wrote.
- **`amcachetriage_device_containers`** — a typed projection over the raw view: columns
  this tool declared a SQL type for (timestamps, booleans, big integers) are
  `TRY_CAST` to that type; every other column stays `VARCHAR` exactly as in the raw
  view.

Use the typed view for anything you'd normally write a `WHERE` clause or a range
comparison against — it's the one that lets `KeyLastWriteTimestamp > '2026-01-01'` or
`IsActive = true` work without you casting by hand. Reach for the raw view only when
you suspect the typed view is lying to you (see the next section) or when a column has
no declared type at all, in which case the two views show identical text anyway.

```sql
-- typed: filter on a real TIMESTAMP
SELECT KeyName, KeyLastWriteTimestamp
FROM amcachetriage_device_containers
WHERE KeyLastWriteTimestamp > TIMESTAMP '2026-01-01 00:00:00';

-- raw: see exactly what the CSV cell contained, no cast applied
SELECT KeyName, KeyLastWriteTimestamp
FROM raw_amcachetriage_device_containers
LIMIT 5;
```

Only datasets that got at least one declared column type gain any actual casting in
their typed view — v1 declares types for `AmcacheTriage`, `PETriage`, `LETriage`,
`JLETriage`, `RBTriage`, `SrumETriage`, `WxTTriage` and `IISTriage`; every other tool's typed view is
all-`VARCHAR` too, which is still a real DuckDB view with the four metadata columns
below, just with no `TRY_CAST` in it.

## Finding conversion failures: the `col` / `col__text` idiom

This is the core of the design, so it gets its own worked example. For every column the
typed view casts, it *also* keeps the original, uncast text next to it, suffixed
`__text`. Querying both together tells you which of three states a row is in:

| `col__text` | `col` | Meaning |
|---|---|---|
| `NULL` | `NULL` | the cell was blank — no value was ever written |
| non-`NULL` | non-`NULL` | the cast succeeded |
| non-`NULL` | `NULL` | **the cast failed** — the original text survives, queryable |

A blank cell and a failed cast both leave the typed column `NULL`; without `__text`
you cannot tell them apart. The documented idiom for finding every conversion failure
in a dataset is:

```sql
SELECT *
FROM amcachetriage_device_containers
WHERE "KeyLastWriteTimestamp" IS NULL
  AND "KeyLastWriteTimestamp__text" IS NOT NULL;
```

Zero rows back means every non-blank value in that column really did convert. This is
also why the raw view still matters even for a fully-typed dataset: `col__text` in the
typed view and the same column in the raw view show the same text, but the raw view
lets you inspect *every* column that way, not just the ones with a declared type.

## The four metadata columns, and their real names

Every view — raw or typed, on every dataset — is prefixed with four columns that carry
provenance the CSV itself doesn't:

- `_triage_run_id` — the run that produced this row
- `_triage_host` — the host it came from
- `_triage_identity` — the per-user identity, or `NULL` for a merged, multi-user file
  (see below)
- `_triage_output_file` — the CSV path the row was read from, distinct from any
  `SourceFile`-style evidence-path column the tool's own record already carries

These names are checked against every real header in the dataset (case-insensitively,
and against the `__text` names above too) and suffixed `_1`, `_2`, ... until free — so
if a dataset happens to already have a column literally called `_triage_host`, the
injected one becomes `_triage_host_1` instead of colliding with it. **Never assume the
plain name is what you'll see** — look it up:

```bash
jq '.datasets[] | select(.view == "amcachetriage_device_containers") | .metadata_columns' \
  /path/to/out/duckdb/datasets.json
# {
#   "run_id": "_triage_run_id",
#   "host": "_triage_host",
#   "identity": "_triage_identity",
#   "output_file": "_triage_output_file"
# }
```

The same per-dataset record also names the column carrying the tool's own evidence
path, if it has one, as `evidence_path_column` (`null` when there isn't one) — that's a
different thing from `_triage_output_file` above and is never invented if the dataset
doesn't actually have one.

## Timestamp precision and zone semantics

Every declared timestamp column becomes a microsecond-resolution `TIMESTAMP`, never
`TIMESTAMP_NS` — `TIMESTAMP_NS`'s range silently nulls anything before 1677, which
would erase legitimate 1601 FILETIME-epoch values this suite emits on purpose. The
source text carries 100-nanosecond (7-fractional-digit) resolution; the 7th digit is
not preserved in the typed column, only in `__text`:

```sql
SELECT KeyLastWriteTimestamp, KeyLastWriteTimestamp__text
FROM amcachetriage_device_containers
LIMIT 1;
-- KeyLastWriteTimestamp:       2026-09-17 12:00:00.123456
-- KeyLastWriteTimestamp__text: 2026-09-17T12:00:00.1234567Z
```

Zone semantics are **declared per column, never assumed**. `datasets.json` records a
`time_semantics` value (`"utc"`, `"local"`, or `"unknown"`) alongside every timestamp
column's entry in `effective_types`:

```bash
jq '.datasets[] | select(.view == "amcachetriage_device_containers")
    | .effective_types.KeyLastWriteTimestamp' /path/to/out/duckdb/datasets.json
# {
#   "sql_type": "TIMESTAMP",
#   "text_column": "KeyLastWriteTimestamp__text",
#   "precision": "microsecond; source text has 100ns resolution",
#   "time_semantics": "utc"
# }
```

v1 only declares `"utc"` for columns whose value is known to come from
`triage_core::timestamp`; a column whose zone can't be established this way stays
plain `VARCHAR` rather than being typed as if it were UTC. Check `time_semantics`
before comparing a timestamp column across hosts or against a wall-clock value you
supply.

## Why merged Velo files exclude their per-user slices

Under the default `--layout velo` output tree, a per-user dataset's category-level file
(e.g. `FileSystem/<stamp>_LETriage_results.csv`) is a merge: it already contains every
row from every per-user slice, plus a trailing `TriageUser` column recording which user
each row came from. The slices themselves
(`PerUser/<stamp>_LETriage_results_jdoe.csv`, `PerUser/..._asmith.csv`, ...) are left on
disk byte-identical, because they're the Zimmerman-exact compatibility output.

The view layer scans the merged file **and not** its slices — scanning both would
double-count every row the merge already folded in. This is recorded per file in
`datasets.json`'s `role` field: the merged file is `"role": "merged"` with
`"included_in_view": true`; each slice it absorbed is `"role": "slice"` with
`"included_in_view": false` and `"derived_into"` naming the merged file it went into.
Nothing is lost by excluding the slices — the merged file's `TriageUser` column carries
the same per-row identity, which is also why a merged file's `_triage_identity` is
`NULL`: there is no single identity for the row, look at `TriageUser` instead.

```sql
SELECT TriageUser, count(*) FROM letriage_main GROUP BY TriageUser;
```

A merge that only partially succeeded inverts this: the partial merged file is
excluded and its slices are included instead, each with its own real
`_triage_identity` — over-counting is recoverable by an analyst; silently dropping
evidence is not.

## Query templates for an incident response analyst

These are ordered the way an investigation actually runs: establish what evidence
survived, establish whether it is intact, then hunt. Every query below was run against
a real collection; the outputs shown are real.

### 1. What do I actually have?

Ask the inventory, not the views — this works even if the collection has moved and the
views' paths are stale, because `datasets.json` is readable as SQL on its own:

```sql
SELECT d.tool, d.dataset_id, d.view,
       len(d.files)                   AS files,
       cardinality(d.effective_types) AS typed_cols
FROM read_json('duckdb/datasets.json') j, UNNEST(j.datasets) AS t(d)
ORDER BY d.tool, d.dataset_id;
```

A tool that ran but produced nothing has **no row here at all**, which is itself a
finding: an artifact class the host should have had and does not. Pair it with
`j.dropped_overrides` and `j.warnings` for anything the generator itself flagged.

Row counts and the real time span come from `triage_coverage`, a generated view in
`coverage.sql` with one row per host, per view, per declared timestamp column — no
hand-written `UNION ALL` per artifact needed:

```sql
SELECT host, view_name, ts_column, row_count, min_ts, max_ts
FROM triage_coverage WHERE ts_column IS NOT NULL ORDER BY host, view_name, ts_column;
```

`min_ts` of 1601 or 1754 is a placeholder value, not an event.

Which users are represented — a profile that should be there and is not is a lead:

```sql
SELECT TriageUser, count(*) n FROM jletriage_auto GROUP BY 1 ORDER BY n DESC;
```

### 2. Is the evidence intact?

**Channel coverage and window.** Run this before concluding anything from an *absence*
of events:

```sql
SELECT Channel, count(*) AS events,
       min(TimeCreated) AS first_event, max(TimeCreated) AS last_event,
       date_diff('day', min(TimeCreated), max(TimeCreated)) AS days
FROM evtxtriage_events
GROUP BY Channel ORDER BY events DESC;
```

On a real host this returned `Application` covering 964 days and `Security` covering 24
on the same machine. That is either rollover under audit volume or a clearing, and the
difference matters before you read anything into a missing logon.

**Blackout gaps — and whether they correlate.** A gap in one channel is suspicious; the
same gap in three is the machine being switched off. Always check more than one:

```sql
WITH e AS (
  SELECT Channel, TimeCreated,
         lag(TimeCreated) OVER (PARTITION BY Channel ORDER BY TimeCreated) AS prev
  FROM evtxtriage_events
  WHERE Channel IN ('Security','System','Microsoft-Windows-Sysmon/Operational')
)
SELECT Channel, prev AS gap_start, TimeCreated AS gap_end,
       date_diff('hour', prev, TimeCreated) AS gap_hours
FROM e
WHERE prev IS NOT NULL AND date_diff('hour', prev, TimeCreated) >= 24
ORDER BY gap_hours DESC;
```

**Explicit clearing.** Zero rows is a result, not a failure:

```sql
SELECT TimeCreated, Channel, EventId, MapDescription, UserName, Computer
FROM evtxtriage_events
WHERE (Channel = 'Security' AND EventId = 1102)
   OR (Channel = 'System'   AND EventId IN (104, 1100))
ORDER BY TimeCreated;
```

**Record-number discontinuities.** Catches selective record removal that leaves the time
series looking continuous:

```sql
WITH r AS (
  SELECT SourceFile, EventRecordId,
         lag(EventRecordId) OVER (PARTITION BY SourceFile ORDER BY EventRecordId) AS prev
  FROM evtxtriage_events
)
SELECT regexp_extract(SourceFile, '[^/\\]+$') AS log,
       prev AS after_record, EventRecordId AS next_record,
       EventRecordId - prev - 1 AS missing
FROM r
WHERE prev IS NOT NULL AND EventRecordId - prev > 1
ORDER BY missing DESC;
```

**Did anything stop parsing?** The `__text` idiom above, applied as a health check — a
column that suddenly fails to convert is a format change or corruption, not an empty
host:

```sql
SELECT count(*) FILTER (WHERE TimeCreated IS NULL AND TimeCreated__text <> '') AS cast_failures,
       count(*) FILTER (WHERE TimeCreated__text = '')                          AS blank
FROM evtxtriage_events;
```

### 3. What can I hunt for?

The provider and event-ID map for a channel, with the window each ID actually covers:

```sql
SELECT Provider, EventId, MapDescription, count(*) AS n,
       min(TimeCreated) AS first, max(TimeCreated) AS last
FROM evtxtriage_events
WHERE Channel = 'Security'
GROUP BY ALL ORDER BY n DESC;
```

A `NULL` `MapDescription` means no EvtxECmd map covers that event ID, so its payload
fields are not broken out — worth knowing before assuming a field is parsed.

### 4. Pivots

**Cross-artifact timeline around an anchor.** `triage_timeline` (below) already unions
every artifact, so a window is one `WHERE`. Note `anchor`, not `pivot`: `PIVOT` is a
reserved word in DuckDB.

```sql
WITH anchor AS (SELECT TIMESTAMP '2026-02-14 15:04:07' AS t, INTERVAL 30 MINUTE AS w)
SELECT ts, source, user_name, summary
FROM triage_timeline, anchor
WHERE ts BETWEEN anchor.t - anchor.w AND anchor.t + anchor.w
  AND source <> 'USN'          -- the journal dominates any window over a few minutes
ORDER BY ts;
```

**One binary across every execution source**, which is the query that turns three
artifacts into one answer:

```sql
SELECT 'Prefetch' AS src, ExecutableName AS item, RunTime AS ts
  FROM petriage_timeline WHERE lower(ExecutableName) LIKE '%<name>%'
UNION ALL SELECT 'Amcache', FullPath, FileKeyLastWriteTimestamp
  FROM amcachetriage_unassociated_file_entries WHERE lower(FullPath) LIKE '%<name>%'
UNION ALL SELECT 'AppCompat', Path, NULL
  FROM appcompattriage_appcompat WHERE lower(Path) LIKE '%<name>%'
ORDER BY ts NULLS LAST;
```

**Deletion evidence** from the journal, which records deletions the Recycle Bin never
sees:

```sql
SELECT UpdateTimestamp, ParentPath, Name, UpdateReasons
FROM mftriage_usn
WHERE UpdateReasons LIKE '%FileDelete%'
  AND UpdateTimestamp BETWEEN TIMESTAMP '<from>' AND TIMESTAMP '<to>'
ORDER BY UpdateTimestamp DESC;
```

### Querying a dataset that has no declared types

Not every dataset declares column types; the inventory query in §1 shows which do
(`typed_cols`). An undeclared dataset still gets both views, with every column VARCHAR,
so comparisons and ordering need an explicit cast:

```sql
SELECT Name, StartMode, ImagePath,
       TRY_CAST(SomeUndeclaredColumn AS TIMESTAMP) AS ts
FROM some_untyped_view
WHERE TRY_CAST(SomeUndeclaredColumn AS TIMESTAMP) > TIMESTAMP '<from>'
ORDER BY ts DESC;
```

A column can be undeclared for two quite different reasons, and `typed_cols` does not
distinguish them. Either no one has declared it yet — most datasets, and a matter of
time — or it was declared and **deliberately rejected** because the values are not what
the column name suggests. `UserAssist_NTUSER.DAT.FocusTime` reads `0d, 0h, 00m, 00s`: a
duration, not an instant, so TIMESTAMP would be wrong even where it parsed.
`ETW_SYSTEM.LastWriteTimestamp` reads `8/31/2022 2:17:27 AM +00:00`, which DuckDB
rejects outright. Declaring either would turn the whole column into NULLs with only its
`__text` companion surviving, which is worse than leaving it VARCHAR for you to cast
deliberately. Those cases are recorded in each tool's `COLUMN_TYPES` doc comment, with
the value that disqualified them.

Use `TRY_CAST`, never `CAST`: one malformed cell aborts the whole query with `CAST`,
while `TRY_CAST` yields `NULL` for that row and leaves the original text beside it — the
same guarantee the declared columns give you through `__text`.

### Takajo's stacks, as `stacks.sql`

Takajo writes a `ThreatHunting/` directory of stacked CSVs — `StackProcesses.csv`,
`StackSuccessfulLogons.csv`, `StackServices.csv` and so on. Those files are still **not**
part of the view layer: the orchestrator registers `ThreatHunting` as one directory, so
the inventory records it under `inventory_only` with reason `external-not-viewable`.

They do not need to be. Every `Stack*` file is a `GROUP BY` over Hayabusa's timeline,
and that timeline *is* a view — so the run ships the stacks as SQL instead, in
`duckdb/stacks.sql`. Read it after `views.sql` and query:

```bash
duckdb -c ".read out/duckdb/views.sql" -c ".read out/duckdb/stacks.sql" \
       -c "SELECT * FROM stack_processes WHERE host = 'STCL1' ORDER BY count DESC LIMIT 10;"
```

| View | Takajo equivalent |
|---|---|
| `stack_hayabusa_events` | the typed timeline the rest read |
| `stack_processes` | `StackProcesses.csv` (Sysmon 1 + Security 4688) |
| `stack_services` | `StackServices.csv` (System 7045 + Security 4697) |
| `stack_logons_unfiltered` | `Stack*Logons-NoFiltering.csv` (4624 + 4625) |
| `stack_logons` | `StackSuccessfulLogons.csv` / `StackFailedLogons.csv` |

Every view spans hosts with `host` as its first column — Takajo runs per host, so
`WHERE host = ...` recovers its per-host file and leaving it off is the cross-host
answer the files cannot give you.

Checked against Takajo 2.16.1's own output on a three-host collection: `stack_processes`
**535 rows to Takajo's 535**, all identical down to the `levels` and `alerts` strings;
`stack_services` **77 to 77**, likewise; and every row of every
`StackSuccessfulLogons.csv` reproduced exactly.

#### `stack_hayabusa_events`: the typed timeline

External datasets are untyped — the inventory's `effective_types` is empty for them,
because an external tool's output carries no declared column types. The base view is
where the three columns that matter get typed, with the same `__text` contract the rest
of the view layer uses:

| Column | Type | Text companion |
|---|---|---|
| `ts` | `TIMESTAMP` | `ts__text` |
| `event_id` | `BIGINT` | `event_id__text` |
| `record_id` | `UBIGINT` | `record_id__text` |

On the reference collection all 158,599 rows convert cleanly, so a NULL `ts` beside a
non-empty `ts__text` is a real conversion failure rather than a blank.

`details` is a `MAP(VARCHAR, VARCHAR)`, so a field is one lookup:

```sql
SELECT element_at(details, 'Proc')[1] AS process FROM stack_hayabusa_events;
```

A map lookup returns a list — empty for an absent key — so the `[1]` is what turns "no
such key" into NULL instead of an error.

#### Where `details` comes from

Hayabusa publishes the same timeline twice, and both are datasets now:

| View | Source | `Details` |
|---|---|---|
| `ext_hayabusa_json_timeline` | `timeline.jsonl`, via `read_json_auto` | a structured object |
| `ext_hayabusa_csv_timeline` | `timeline.csv`, via `read_csv` | `Key: value ¦ Key: value`, packed into one string |

`stacks.sql` prefers the JSON one and falls back to the CSV one, normalizing either into
the same `MAP(VARCHAR, VARCHAR)`. Prefer the JSON timeline in your own queries for the
same reason: the packed CSV form is ambiguous where a value contains `¦` or `: `, and
the structured form cannot be.

Querying the JSON timeline directly needs one wrinkle. `read_json_auto` types an object
column as a `MAP` only once it has seen more distinct keys than its
`map_inference_threshold` (200 by default), and as a `STRUCT` below that — so `Details`
is a MAP on a busy host and a STRUCT on a quiet one. Cast through `JSON` to get one
shape either way:

```sql
SELECT CAST("Details" AS JSON) ->> '$.Proc' AS process
FROM ext_hayabusa_json_timeline;
```

The cast normalizes both shapes to `JSON`, and `->>` reads a field out of it as text.
`stack_hayabusa_events` does the same thing once, turning the whole column into a
`MAP(VARCHAR, VARCHAR)` — which is the other reason to read the stacks rather than
reimplement them.

#### Counting alerts versus counting events

`stack_processes` and `stack_services` count **timeline rows**, which is to say alerts.
`stack_logons` counts `DISTINCT record_id`, which is to say events. That asymmetry is
Takajo's, reproduced rather than tidied: one 4624 typically matches several Sigma rules
at once, so counting rows would call a single RDP logon two logons — on the reference
collection the difference is 4 against Takajo's 2.

#### Takajo's filtering, and the one place this diverges

**Takajo filters by default, and that is the thing to be deliberate about.** It ships
`-NoFiltering` variants precisely because the unfiltered stack is mostly machine
accounts and `SYSTEM`, which is why both logon views ship here:

```sql
-- stack_logons is stack_logons_unfiltered minus:
--   target_user = 'SYSTEM', 'ANONYMOUS LOGON', or ending in '$'
SELECT * FROM stack_logons_unfiltered WHERE event_id = 4624;
```

Neither answer is wrong; the SQL is better only because the choice is on the page rather
than inside a binary.

One divergence is known and deliberate. Takajo applies a further filter to its logon
stacks that its own `TimelineLogon.csv` does not: on the reference collection it drops
logon type 2 (`INTERACTIVE`) rows that its timeline file contains. `stack_logons` keeps
them, so it can return rows Takajo's file does not — every row Takajo *does* emit is
reproduced exactly. If you are reconciling against a Takajo CSV, that is the difference
you will see.

#### The raw form, if you need it

`stacks.sql` is generated, and regenerating it is `TriageSuite duckdb regenerate`. If
you want to adapt a stack rather than use it, read the file — it is plain SQL with the
reasoning in comments. To work against the CSV timeline by hand, `Details` unpacks with
one `regexp_extract` per field:

```sql
trim(regexp_extract(Details, 'Proc: ([^¦]*)', 1))      -- process image
trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1))   -- target user
trim(regexp_extract(Details, 'Type: ([^¦]*)', 1))      -- logon type
trim(regexp_extract(Details, 'Svc: ([^¦]*)', 1))       -- service name
```

The `List*` files (`ListIP-Addresses.txt`, `ListHashes-*.txt`) have no generated view;
they are `SELECT DISTINCT` over the same extractions.

### Event fields: `triage_events.event_data`

EvtxECmd breaks an event's fields out into `PayloadData1..6` only for the channels its
maps cover. NTLM/Operational, SMBServer/*, vendor channels such as SentinelOne, and many
more keep their fields only inside the `Payload` JSON, so `MapDescription` is NULL and
the field you need is buried in a string. `events.sql` defines `triage_events`: every
column of `evtxtriage_events` plus `event_data MAP(VARCHAR, VARCHAR)`, one entry per
named field. Read it after `views.sql`:

```sql
SELECT TimeCreated, event_data['ClientIP'] AS client_ip, event_data['Username'] AS user_name,
       event_data['NtlmVersion'] AS ntlm, event_data['ProcessName'] AS served_by
FROM triage_events
WHERE Channel = 'Microsoft-Windows-NTLM/Operational' AND EventId = 4023
ORDER BY TimeCreated;
```

`event_data['Name']` returns the value itself. Do **not** append `[1]`: on a `VARCHAR`
that takes the first character. An absent key returns NULL.

| `Payload` shape | `event_data` |
|---|---|
| `$.EventData.Data` is an array | one entry per item |
| `$.EventData.Data` is a single object | one entry |
| no `EventData.Data` (`UserData` events), NULL, empty, or invalid JSON | empty map |

An item's key is its `@Name`, or `_1`, `_2`, ... by position when it has none; its value
is the item's `#text`, or the item itself when it is a bare value. When a name repeats
inside one event, the **first** value wins and the rest are not in the map. A repeated
name is usually a per-item list rather than a duplicate: `Microsoft-Windows-Ntfs/Operational`
146 repeats `IoTypeIndex`, `TotalBytes`, `IoCount` and `TotalLatencyUs` with up to 64
distinct values in one event. For those events read `Payload` itself
(`json_extract(Payload, '$.EventData.Data')`). How many events this affects varies by
host: 649 on one Windows 11 reference host, 6,707 on another. On the reference host every `UserData`
event's `Payload` is `{"UserData":{"Data":[]}}`, so its map is empty and `PayloadData*`
remains the place to look. If a future dataset already has a
column named `event_data`, the map takes the next free name (`event_data_1`), and the
`-- map column:` line at the top of `events.sql` says which.

### One timeline: `triage_timeline`

`timeline.sql` defines `triage_timeline`, which unions every main artifact dataset into
one row per timestamped event:

| Column | Meaning |
|---|---|
| `ts` | the event time, `TIMESTAMP`, UTC |
| `source` | short label for the artifact (below) |
| `view_name`, `ts_column` | the view and the column the row came from |
| `host`, `user_name` | provenance; `user_name` is NULL where the artifact has none |
| `summary` | the leg's descriptive columns joined with ` \| `, at most 500 characters |
| `output_file` | the CSV the row was read from, as `_triage_output_file` |

| `source` | View | `ts` column | Summary |
|---|---|---|---|
| EVTX | `evtxtriage_events` | TimeCreated | Channel, EventId, MapDescription, ExecutableInfo, PayloadData1, PayloadData2 |
| Prefetch | `petriage_timeline` | RunTime | ExecutableName |
| PCA, PCA launch | `pcatriage_general_db`, `pcatriage_app_launch` | RunTime, LastRun | Path, RunStatus / Path |
| MFT created ($FN) | `mftriage_mft` | Created0x30 | ParentPath, FileName |
| USN | `mftriage_usn` | UpdateTimestamp | ParentPath, Name, UpdateReasons |
| RecycleBin | `rbtriage_main` | DeletedOn | FileName |
| LNK | `letriage_main` | SourceModified | LocalPath, TargetIDAbsolutePath (URL and shell-item targets), Arguments |
| JumpList | `jletriage_auto` | LastModified | Path |
| ShellBag | `sbetriage_shellbags` | LastInteracted | AbsolutePath |
| Browser | `browsertriage_timeline` | Timestamp | Timestamp Type, Artifact, Value (cookie expiry rows excluded: a deadline, not an event) |
| BAM, UserAssist | `retriage_bamdam_system`, `retriage_userassist_ntuser_dat` | ExecutionTime, LastExecuted | Program / ProgramName |
| Task created, Service key | `retriage_taskcache_software`, `retriage_services_system` | CreatedOn, NameKeyLastWrite | Path, Command, Arguments / Name, ImagePath |
| Activity | `wxttriage_activity` | StartTime | Executable, DisplayText |
| Sigma | `ext_hayabusa_json_timeline` (CSV if no JSON) | Timestamp | Level, RuleTitle, Channel, EventID |

A leg appears only when its dataset was produced and has every column it reads, so the
view always loads; a missing artifact simply contributes no rows. Rows before
`1980-01-02` are dropped: 1601, 1970 and the 1980-01-01 DOS epoch are what these tools
write for "no value". Three sources are left out on purpose: SRUM (hourly buckets, not
instants), the AppCompatCache time (a file modification time, not an event), and MFT
`$STANDARD_INFORMATION` times (user-settable; `$FN` creation and the USN journal cover
the same ground). The view has no `ORDER BY`; add one.

```sql
SELECT ts, source, user_name, summary
FROM triage_timeline
WHERE ts BETWEEN TIMESTAMP '2026-10-13 17:05:00' AND TIMESTAMP '2026-10-13 17:12:00'
ORDER BY ts;
```

### The same by hand, and in OxideLens

An OxideLens case holds the dataset views but not `triage_coverage`, `triage_timeline`,
`triage_events` or the stacks. These queries need only the dataset views, so they run in both.

**Rows and time span of each main dataset:**

```sql
SELECT 'evtx'    AS ds, count(*) n, min(TimeCreated) lo, max(TimeCreated) hi FROM evtxtriage_events
UNION ALL SELECT 'mft',  count(*), min(Created0x10), max(Created0x10)         FROM mftriage_mft
UNION ALL SELECT 'usn',  count(*), min(UpdateTimestamp), max(UpdateTimestamp) FROM mftriage_usn
UNION ALL SELECT 'pf',   count(*), min(RunTime), max(RunTime)                 FROM petriage_timeline
ORDER BY ds;
```

**A timeline around an anchor:**

```sql
WITH anchor AS (SELECT TIMESTAMP '2026-02-14 15:04:07' AS t, INTERVAL 30 MINUTE AS w)
SELECT e.ts, e.src, e.what, e.who FROM (
  SELECT TimeCreated AS ts, 'EVTX' AS src,
         Channel || ' ' || coalesce(EventId::VARCHAR, '') || ' ' || coalesce(MapDescription, '') AS what,
         coalesce(UserName, '') AS who                          FROM evtxtriage_events
  UNION ALL SELECT RunTime,   'Prefetch',   ExecutableName, ''   FROM petriage_timeline
  UNION ALL SELECT DeletedOn, 'RecycleBin', FileName, TriageUser FROM rbtriage_main
  UNION ALL SELECT UpdateTimestamp, 'USN',
         ParentPath || '\' || Name || ' [' || UpdateReasons || ']', '' FROM mftriage_usn
) e, anchor p
WHERE e.ts BETWEEN p.t - p.w AND p.t + p.w
ORDER BY e.ts;
```

**Hayabusa alerts per process:**

```sql
WITH e AS (
  SELECT _triage_host AS host,
         trim(regexp_extract(Details, 'Proc: ([^¦]*)', 1)) AS process,
         Level, RuleTitle
  FROM ext_hayabusa_csv_timeline
  WHERE EventID IN ('1', '4688')
),
lv AS (SELECT host, process, Level,     count(*) n FROM e GROUP BY ALL),
al AS (SELECT host, process, RuleTitle, count(*) n FROM e GROUP BY ALL)
SELECT e.host, count(*) AS "Count", e.process AS "processes",
       (SELECT string_agg(Level     || ' (' || n || ')', ' | ' ORDER BY n DESC)
          FROM lv WHERE lv.host = e.host AND lv.process = e.process) AS "Levels",
       (SELECT string_agg(RuleTitle || ' (' || n || ')', ' | ' ORDER BY n DESC)
          FROM al WHERE al.host = e.host AND al.process = e.process) AS "Alerts"
FROM e GROUP BY e.host, e.process
ORDER BY "Count" DESC;
```

**Hayabusa service installs:**

```sql
SELECT _triage_host AS host, count(*) AS "Count", Channel, EventID,
       trim(regexp_extract(Details, 'Svc: ([^¦]*)',  1)) AS "ServiceName",
       trim(regexp_extract(Details, 'Path: ([^¦]*)', 1)) AS "Path"
FROM ext_hayabusa_csv_timeline
WHERE EventID IN ('7045', '4697')
GROUP BY ALL ORDER BY "Count" DESC;
```

**Hayabusa logons:**

```sql
SELECT _triage_host AS host, count(*) AS "Count",
       trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) AS "TgtUser",
       Computer                                             AS "TgtComp",
       trim(regexp_extract(Details, 'Type: ([^¦]*)',    1)) AS "LogonType",
       trim(regexp_extract(Details, 'SrcIP: ([^¦]*)',   1)) AS "SrcIP",
       trim(regexp_extract(Details, 'SrcComp: ([^¦]*)', 1)) AS "SrcComp"
FROM ext_hayabusa_csv_timeline
WHERE EventID = '4624'
  -- Takajo's default filter. Drop these two lines for its *-NoFiltering variant.
  AND trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) NOT IN ('SYSTEM', 'ANONYMOUS LOGON')
  AND trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) NOT LIKE '%$'
GROUP BY ALL ORDER BY "Count" DESC;
```

### Multiple hosts

Every view carries `_triage_host`, so the cross-host form of any query above is one
`GROUP BY _triage_host` away — provided the runs share a database. Views from separate
runs use the same view names, so loading two `views.sql` files into one session makes
the second win. To compare hosts, materialize each run into tables first:

```sql
.read /run-a/duckdb/views.sql
CREATE TABLE IF NOT EXISTS t_evtx AS SELECT * FROM evtxtriage_events LIMIT 0;
INSERT INTO t_evtx BY NAME SELECT * FROM evtxtriage_events;
-- repeat for /run-b, then query t_evtx across both
```

`BY NAME` absorbs the column differences between runs. Materialize into a database whose
tables were created from a **typed** run: if a table is created all-VARCHAR first, later
typed inserts are silently down-cast to match it, with no error.

## Moving a collection: `duckdb regenerate`

`views.sql` contains absolute paths (neither `read_csv` nor `read_json_auto` has any
notion of a base directory), so copying or moving an output tree breaks it.
`datasets.json` stores every path relative to `out_root` for exactly this reason. After
a move, re-render against the new location without re-parsing any evidence:

```bash
TriageSuite duckdb regenerate --out /new/location/of/the/collection
```

This reads only `<out>/duckdb/datasets.json`, rewrites `views.sql` with absolute paths
under the new root, re-renders `stacks.sql` beside it, and writes one new matched
`generation` across all three. It runs no parsers and touches no evidence file.
`stacks.sql` needs no separate step: it reads the views rather than the files, so it
carries no paths of its own. `--out` may be given as a relative path (including `.`);
it is resolved to an absolute path before it is written into `views.sql`.
