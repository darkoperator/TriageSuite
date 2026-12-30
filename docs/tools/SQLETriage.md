# SQLETriage

**Use SQLETriage to pull evidence out of the SQLite databases scattered across a Windows
system — cloud-sync clients, Windows Search, notifications, Sticky Notes, Phone Link, antivirus
logs, and dozens more — without knowing any of their schemas.**

Modern applications store their history in SQLite, and every one uses a different schema.
SQLETriage solves that with **maps**: 93 bundled `.smap` files, each naming a database and the
SQL queries worth running against it. You point the tool at a capture; it identifies every
database it recognises, runs the matching queries, and writes one CSV per query.

It is the general-purpose SQLite tool. For browsers specifically, see the note below.

## What it's for

- **Cloud-sync exfiltration.** Dropbox (11 maps) and Google Drive (5 maps) client databases
  record what was synced, when, and to which account — the evidence path for data leaving via a
  personal cloud account.
- **Windows Search index.** `Windows.db` and `Windows-gather.db` hold indexed content and file
  metadata, including for **files that have since been deleted** — sometimes the only surviving
  copy of a document's text.
- **Windows Timeline / activity history.** `ActivitiesCache.db` records application and document
  activity per user.
- **Notifications.** `wpndatabase.db` captures toast notification content — message previews,
  email subjects, alerts, in the user's own words.
- **Telemetry.** `EventTranscript.db` (DiagTrack) is a rich and under-used record of program
  execution and system events.
- **Phone Link.** Contacts, SMS, photos and notifications synced from a paired phone — a whole
  second device's data sitting on the workstation.
- **Copy tools and file managers.** TeraCopy history, FileZilla queues, IDrive backups — direct
  records of files being moved off the box.
- **Remote access and admin tooling.** RemoteDesktopManager, Nessus preferences.
- **Sticky Notes.** People keep passwords and plans in them.
- **Antivirus history.** Bitdefender and Cylance databases, for what was detected and when.
- **Mobile artifacts.** Android (SMS, MMS, contacts, calls, logs) and iOS (SMS, Health, Photos,
  Accounts, Calls, Cellular Usage) maps, for when a phone extraction lands on your desk.
- **Anything with a map.** Any `.smap` written for SQLECmd works here as-is, so you can add
  coverage without touching the tool.

**On browsers:** the corpus includes Chromium (13 maps), Firefox (8) and Edge (3) databases, but
**BrowserTriage is the better tool for browser work** — it is schema-aware, builds a unified
cross-browser timeline, and does not depend on a map matching. Use SQLETriage for browsers when
you want a specific SQLECmd-compatible query output, or when a database's schema is too old or
too new for BrowserTriage.

**Applies to:** SQLETriage itself is not tied to any Windows version or artifact — applicability
is entirely per-map. A map returns nothing when the schema it expects is not there.

## Quick start

The default run — scan for known SQLite filenames, run every matching map:

```
SQLETriage -d /mnt/triage --csv ./out --json ./out
```

**Hunt mode** — open and probe *every* file by content, regardless of name. Slower, and the way
you find databases that were renamed, carved, or collected without extensions:

```
SQLETriage -d /mnt/triage --hunt --csv ./out
```

One database, CSV only, with BLOBs suppressed so the output stays readable:

```
SQLETriage -f /mnt/triage/C/Users/alice/AppData/Local/Microsoft/Windows/Windows.db --csv ./out --noblob
```

Refresh the bundled map corpus from upstream SQLECmd (takes effect on the next build):

```
SQLETriage --sync
```

Inside a full suite run, SQLETriage is **opt-in**: `TriageSuite run <capture> --out <dir>
--only sqle`.

## What to feed it

Point `-d` at the capture root. Discovery works in one of two modes:

- **Default**: only files matching a fixed set of patterns are opened — `*.db`, `*.sqlite`,
  `*.sqlite3`, plus the literal names `History`, `Cookies`, `Web Data`, `places.sqlite`,
  `favicons`, `shortcuts`, `ActivitiesCache.db`, and `wpndatabase.db`.
- **`--hunt`**: every file is opened and validated by SQLite header magic, regardless of name.

A database then has to be *identified* before its queries run:

- **Default**: the filename must match the map's `FileName` pattern **and** the map's
  `IdentifyQuery` must return the expected `IdentifyValue` against the file's schema.
- **`--hunt`**: the filename check is skipped entirely; the `IdentifyQuery`/`IdentifyValue`
  check alone decides.

**Collect the WAL and journal files.** A SQLite database's most recent writes may live in a
`-wal` or `-journal` sibling rather than the main file. Without them you may be reading a
stale database, and the rows that matter most — the newest ones — are exactly the ones you
lose.

Because one file can satisfy several maps, and one map can define several queries, a single
input database often produces several output datasets.

## Reading the output

**There is no fixed schema.** Each output dataset's columns are exactly the columns that map
query's own `SELECT` returns — whatever aliases the SQL author chose. SQLETriage appends exactly
one column of its own: **`SourceFile`**, the full path of the database the row came from.
Nothing else is injected or normalised — no fixed timestamp, identity, or path fields beyond
what each query selects.

So reading the output is a two-step process:

1. **Read the filenames to find out what you got.** Each file is named
   `<MapCSVPrefix>_<QueryBaseFileName>` — the map's `CSVPrefix` joined with the query's
   `BaseFileName`. `Dropbox_SyncHistory.csv`, `Windows_Joined_PropertyStore_Metadata.csv`,
   `EventTranscript_*.csv`. The filename tells you the artifact and the question the query
   asked.
2. **Open the ones relevant to your investigation.** The map author already picked useful
   columns and joined the right tables, so the columns usually read plainly.

Practical guidance:

- **Timestamps vary per map.** SQLite stores time as Unix seconds, Unix milliseconds, WebKit
  microseconds, or ISO text, depending on the application. A query may or may not convert it.
  Check what a timestamp column actually contains before you sort a timeline on it — this is
  the single most common source of wrong conclusions from SQLite artifacts.
- **`SourceFile` is your identity column.** Since per-user rows are never tagged with a
  `TriageUser` column (see Output layout), `SourceFile` — with the user profile in its path —
  is how you attribute a row to a user.
- **BLOBs render as `0x` + uppercase hex** by default, which can dominate a CSV. `--noblob`
  writes the literal `<BLOB>` marker instead. Use it for readability, drop it when the blob
  content is the evidence.
- **REAL values that are integer-valued print without a decimal point** (`5.0` → `5`), matching
  SQLECmd.

Pivots that pay off:

- **Windows Search index → deleted documents.** Search hits for a path MFTriage shows as gone
  may still carry the indexed content.
- **Cloud-sync history → BrowserTriage downloads and MFTriage `$J`.** Reconstruct the whole
  path of a file from creation to upload.
- **`ActivitiesCache.db` → WxTTriage.** WxTTriage is the dedicated Windows Timeline parser; use
  it for depth and SQLETriage's map for a quick cross-check.
- **`EventTranscript.db` → PETriage / AmcacheTriage.** Independent execution evidence.
- **Notification content → email and chat.** A toast preview can name the phishing message.

## Gotchas you will hit

- **Opt-in under the orchestrator.** `TriageSuite run` does not run SQLETriage unless you pass
  `--only sqle`. It is easy to assume it ran.
- **No map, no output.** An unrecognised database produces nothing at all, silently. Absence of
  a file means "no map matched", not "the database was empty". Run `--hunt` before concluding a
  database is not there.
- **Output is never merged, ever.** SQLETriage declares no static datasets, so the merge
  post-pass has no stems to look for. There is no `TriageUser` column anywhere for this tool,
  regardless of `--overwrite`: `PerUser/` files are permanently the only place per-user rows
  appear. Use `SourceFile` for attribution.
- **Same map/query, several databases → one file.** Output files are opened in append mode and
  keyed by `(identity, basename)`, so several source databases resolving to the same identity and
  the same map/query basename merge into one CSV, with the header written only once.
  `SourceFile` is how you tell the rows apart.
- **`--sync` needs a rebuild.** The corpus is embedded at compile time; a `--sync` run takes
  effect on the next build.
- **Dedupe is on by default.** Databases whose SHA-1 content hash was already seen in the run
  are skipped; `--no-dedupe` disables that.
- **Six bundled maps are test fixtures.** The `TestFiles_*` maps exist for corpus and engine
  testing. If you see them match real evidence, something is odd.
- **`--hunt` is slow on a big capture.** It opens every file. Worth it when you suspect renamed
  databases; not the default for a reason.
- **Queries are as good as the map.** A map author's `SELECT` decides what you see. When a result
  looks thin, read the `.smap` — and consider writing your own, since the format is plain YAML.

## Reference

### Flags

Input — exactly one required:

```
-d, --directory <DIR>         Recursively discover candidate files under this directory
-f, --file <FILE>             Explicit database file (repeatable)
```

Output — at least one required:

```
--csv <DIR>                   Write Zimmerman-compatible CSV output beneath this directory
--json <DIR>                  Write Zimmerman-compatible JSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename
--jsonf <NAME>                Override the default JSON basename
--pretty                      Pretty-print JSON (whitespace only)
--overwrite                   Allow replacement of existing output files
--nested-output               Preserve the legacy nested output layout under <root>/<ToolName>/<identity>/
```

SQLETriage-specific:

```
--hunt                        Inspect every discovered file by content instead of limiting
                               discovery to known SQLite database filename patterns
--no-dedupe                   Disable dedupe (default: skip databases whose SHA-1 content
                               hash was already seen in this run)
--noblob                      Suppress BLOB values in query output (writes "<BLOB>" instead
                               of hex-encoded content)
--sync                        Refresh the bundled map corpus from the upstream SQLECmd
                               GitHub repository into resources/sqlite-maps/, then exit
                               (takes effect on the next build, since the corpus is
                               embedded at compile time)
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

### How a map matches

A `.smap` file names a SQLite database (by filename pattern and/or a schema-detection query) and
lists one or more named SQL queries to run against it. A database matches a map in one of two
ways:

- **Default**: the database's filename must match the map's `FileName` pattern *and* the map's
  `IdentifyQuery` must return the expected `IdentifyValue` against the file's schema.
- **`--hunt`**: the filename check is skipped entirely; the `IdentifyQuery`/`IdentifyValue` check
  alone decides applicability, and every file is opened and probed by content.

### Output fields

Each output dataset's columns are exactly the column list returned by that map query's own
`SELECT` statement — whatever aliases or column names the SQL author used, taken verbatim as the
CSV header. SQLETriage appends exactly one extra column to every dataset: `SourceFile`, holding
the full path of the source database file. There is no other injected or normalized column.

### Output layout

Under the default `--layout velo` (with `--only sqle`, since SQLETriage is opt-in), output lands
in `Processed-<HOST>-<stamp>/SQLiteArtifacts/`:

| File | Contents |
|---|---|
| `<MapCSVPrefix>_<QueryBaseFileName>.csv` | system-scope rows for that map/query |
| `PerUser/<MapCSVPrefix>_<QueryBaseFileName>_<user>.csv` | that user's rows for that map/query |

SQLETriage is `UserElseSystem`-scoped, but its output is **never merged**, regardless of
`--overwrite`: the merge post-pass walks a tool's static `DatasetSpec` list to know which stems
to look for, and SQLETriage has none. So there is no `TriageUser` column anywhere for this tool —
`PerUser/` files are permanently the only place per-user rows appear, and a
`<MapCSVPrefix>_<QueryBaseFileName>.csv` at the category root (when SQLETriage found
system-scope databases) never gains a `TriageUser` column the way LETriage's or RETriage's
equivalent file can. Basenames keep their runtime `CSVPrefix_BaseFileName` shape verbatim — no
run stamp, no `velo_basename()` mangling — since they go through the dynamic-write path, the same
mechanism RETriage's per-plugin detail CSVs use.

Standalone, the default is flat:

```
<out>/
  <MapCSVPrefix>_<QueryBaseFileName>_<identity>.csv
  <MapCSVPrefix>_<QueryBaseFileName>_<identity>.json
```

`--nested-output` gives the legacy tree:

```
<out>/
  SQLETriage/
    users/
      <identity>/
        <MapCSVPrefix>_<QueryBaseFileName>.csv
        <MapCSVPrefix>_<QueryBaseFileName>.json
    system/
      <MapCSVPrefix>_<QueryBaseFileName>.csv
      <MapCSVPrefix>_<QueryBaseFileName>.json
```

The basename for each dataset is `{CSVPrefix}_{BaseFileName}` — the map's `CSVPrefix` joined with
the individual query's `BaseFileName`. For example, the Windows Search `Windows.db` map
(`CSVPrefix: Windows`) with its "Joined PropertyStore Metadata" query
(`BaseFileName: Joined_PropertyStore_Metadata`) produces
`Windows_Joined_PropertyStore_Metadata.csv`. Output files are opened in append mode and keyed by
`(identity, basename)`, so several source databases resolving to the same identity and basename
merge into one CSV/NDJSON pair, with the header written once. SQLETriage declares no static
datasets — every output file is created dynamically at runtime based on which maps matched.

### Bundled maps (93)

The corpus ships under `resources/sqlite-maps/` and is embedded into the binary at compile time.
By rough grouping:

- **Windows Search Index** (2): `Windows.db` (SystemIndex_1_Properties / PropertyStore /
  PropertyStore_Metadata) and `Windows-gather.db` (SystemIndex_Gthr / GthrPth / GthrAppOwner).
  These are the SQLite-backed Windows Search index used on builds where Windows replaced the
  older ESE-based `Windows.edb`. Neither map states an exact build range.
- **Chromium-family browsers** (13): History, Cookies, Autofill entries and profiles, Downloads,
  Favicons, Top Sites, Keyword Searches, Network Action Predictor, Omnibox Shortcuts, Masked
  Credit Cards, Media History Playback/Session
- **Edge** (3): Collections, Navigation History, History Screenshots
- **Firefox** (8): places.sqlite History (current and legacy schema), Cookies, Bookmarks, Form
  History, Favicons, Downloads (Downloads and Places variants)
- **Dropbox desktop client** (11): Aggregation DB, Configurations, File Cache, Icon DB, Instance
  DB, Non-Local Resources, Recent Items, SFJ Resources, Starred Items, Sync History, Tray
  Thumbnails
- **Google Drive desktop client** (5): Changes, CloudGraph DB, metadata sqlite DB, Snapshot DB,
  Sync Config DB
- **Your Phone / Phone Link** (5): Contacts DB, Notifications DB, Phone DB SMS Messages, Photos
  DB, Settings DB
- **Bitdefender** (4): Antiphishing, cache, es, RansomwareRecover
- **Other single-artifact Windows maps** (~23): ActivitiesCache, WPNDatabase (Notifications,
  WNSPushChannel), EventTranscript.db (data-sampling and no-data-sampling variants), TeraCopy
  (History, MainDB), Sticky Notes (Microsoft and SimpleStickyNotes), RemoteDesktopManager, Nessus
  Preferences, Notion Entries, Msty Database, Ivanti IvAppMon, IDrive File Backup, FileZilla
  Queue, FastStone Image Viewer, Cylance chpDatabase, 4K Video Downloader History, pCloud,
  Photos, Windows Update StoreDB
- **Android** (7): Calls, Contacts2 DB, Frosting, LocalAppState, Logs, mmssms DB, SMS
- **iOS** (9): Accounts (and Accounts4), Calls, Cellular Usage, HealthDb (and HealthDb_Secure),
  Photos, SMS
- **Test fixtures** (6, prefixed `TestFiles_`): BlobTest variants, CarsDB, Contacts — for
  corpus/engine testing rather than real-world triage

### Compatibility with SQLECmd

The map loader parses the same `.smap` YAML structure Eric Zimmerman's SQLECmd uses:
`Description`, `CSVPrefix`, `FileName`, `IdentifyQuery`, `IdentifyValue`, and a `Queries` list of
`Name`/`Query`/`BaseFileName` (with `BindToTable` accepted as an alias for older maps). This is
map-format compatible by construction — the bundled corpus is synced directly from the upstream
SQLECmd Maps repository (`github.com/EricZimmerman/SQLECmd`) via `--sync`, so any `.smap` written
for SQLECmd is usable as-is.

Cell rendering follows SQLECmd's formatting for the cells the bundled maps select: REAL
values that are integer-valued render without a decimal point (`5.0` → `"5"`), BLOBs render as
`0x` + uppercase hex unless `--noblob` is given (in which case the literal `<BLOB>` marker is
written), and every output row gets a trailing `SourceFile` column — mirroring SQLECmd's own
trailing `SourceFile`. Two known differences remain:

- **DATETIME-declared columns render as stored.** SQLECmd reads a column declared `DATETIME`
  through System.Data.SQLite as a .NET `DateTime` and writes it as `MM/dd/yyyy HH:mm:ss`, in UTC
  since 2026.10. SQLETriage writes the cell's raw text. None of the bundled maps' compat
  fixtures select such a column, and System.Data.SQLite's parse rules could not be checked
  against an oracle, so a map that selects a raw `DATETIME` column differs from SQLECmd there.
- **The identify comparison trims both sides.** `IdentifyValue` is compared with the
  `IdentifyQuery` result after trimming surrounding whitespace from both; SQLECmd compares them
  untrimmed. This tolerates YAML scalars that carry whitespace, but a database whose identify
  value differs only by surrounding whitespace is matched here and not by SQLECmd.
