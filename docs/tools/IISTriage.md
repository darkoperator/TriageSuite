# IISTriage

IISTriage parses Microsoft IIS logs written in W3C extended format, one row per request. It
reads two artifacts into two datasets:

| Dataset | Files | Location |
|---|---|---|
| `access` | `u_ex*.log` (UTF-8), `ex*.log` (ANSI) | `inetpub\logs\LogFiles\W3SVC<n>\`, and any other site directory written in W3C (`FTPSVC<n>`, `SMTPSVC<n>`) |
| `httperr` | `httperr*.log` | `Windows\System32\LogFiles\HTTPERR\` |

The access log records the requests a site served. The HTTPERR log is written by the
HTTP.sys kernel driver. It records requests rejected before they reached a site (bad
requests, unknown hosts, an application pool that is down), plus connection timeouts.

There is no Zimmerman equivalent, so the column names are this suite's own. W3C field names
are mapped to columns as listed below.

## Target versions

IIS 7.0 (Windows Server 2008) through IIS 10.0 (Windows Server 2016 through 2025, and the
IIS feature on Windows 10 and 11) all write W3C extended format by default. The fields
logged are configurable, so IISTriage maps columns by name, never by position.

IIS's own `in*.log` format, NCSA `nc*.log` and centralized binary logging (`.ibl`) are not
W3C and are not read.

## How a file is read

- **Validation.** The file must start with a `#` directive, and its header (the first 4 KiB)
  must contain a `#Fields:` line. `ex*.log` is a broad pattern, so a non-W3C file matching
  it, such as `export.log`, is skipped as unsupported rather than reported as corrupt.
- **Dataset by filename.** `httperr*.log` goes to `httperr`, every other file to `access`.
- **The header can change mid-file.** IIS writes a new header block each time the service
  starts or the field selection changes. Each `#Fields:` line sets the columns for the data
  lines after it.
- **Directive lines** start with `#` and produce no row. A `#` inside a data line is data
  (the NemesIIS exploit's request contains `#If`).
- **Lines end at LF only.** U+2028 (line separator) and U+2029 (paragraph separator) inside
  a request are data. The NemesIIS exploit's request line contains U+2028, so splitting on
  it would cut the very rows an analyst is looking for in two.
- **`Timestamp` is UTC.** W3C `date` and `time` are always UTC. The "use local time"
  setting changes only file naming and rollover.

## Values

Values are written as logged, with two exceptions:

- A lone `-`, W3C's "no value", becomes empty (an empty CSV cell, JSON `null` for numbers).
- Control characters (C0, DEL, C1 such as U+0085) and U+2028/U+2029 become `<U+XXXX>`, for
  example `<U+2028>`. DuckDB's CSV reader treats U+2028 as a line break, so a raw one would
  split the row when the output is loaded.

Nothing is URL-decoded. IIS logs spaces in the user agent and referer as `+`, and query
strings as received.

## Fields

### `access` (`IISTriage_Output`)

| Column | W3C field | Type |
|---|---|---|
| `Timestamp` | `date` + `time` | timestamp, UTC |
| `SiteName` | `s-sitename` | text |
| `ComputerName` | `s-computername` | text |
| `ServerIp` | `s-ip` | text |
| `ServerPort` | `s-port` | integer |
| `Method` | `cs-method` | text |
| `UriStem` | `cs-uri-stem` | text |
| `UriQuery` | `cs-uri-query` | text |
| `Username` | `cs-username` | text |
| `ClientIp` | `c-ip` | text |
| `ProtocolVersion` | `cs-version` | text |
| `UserAgent` | `cs(User-Agent)` | text |
| `Cookie` | `cs(Cookie)` | text |
| `Referer` | `cs(Referer)` | text |
| `Host` | `cs-host` | text |
| `Status` | `sc-status` | integer |
| `SubStatus` | `sc-substatus` | integer |
| `Win32Status` | `sc-win32-status` | integer |
| `BytesSent` | `sc-bytes` | integer |
| `BytesReceived` | `cs-bytes` | integer |
| `TimeTakenMs` | `time-taken` | integer, milliseconds |
| `ExtraFields` | any other field | JSON object, field name (lower case) to value |
| `Anomaly` | | why the line did not parse cleanly; empty when it did |
| `RawLine` | | the line as logged, set only when `Anomaly` is |
| `LogDirectory` | | the directory holding the log, e.g. `W3SVC1` |
| `SourceFile` | | |
| `LineNumber` | | 1-based line in `SourceFile` |

A field the server did not log leaves its column empty. Custom fields, such as an
`X-Forwarded-For` header added through IIS custom logging, go in `ExtraFields`.

### `httperr` (`IISTriage_Output_HttpErr`)

| Column | W3C field | Type |
|---|---|---|
| `Timestamp` | `date` + `time` | timestamp, UTC |
| `ClientIp` | `c-ip` | text |
| `ClientPort` | `c-port` | integer |
| `ServerIp` | `s-ip` | text |
| `ServerPort` | `s-port` | integer |
| `ProtocolVersion` | `cs-version` | text |
| `Method` | `cs-method` | text |
| `Uri` | `cs-uri` | text, query included |
| `StreamId` | `streamid` | text |
| `StreamIdEx` | `streamid_ex` | text |
| `Status` | `sc-status` | integer; empty for a connection-level entry such as `Timer_ConnectionIdle` |
| `SiteId` | `s-siteid` | text |
| `Reason` | `s-reason` | text, e.g. `BadRequest`, `Hostname`, `Timer_ConnectionIdle` |
| `QueueName` | `s-queuename` | text, the application pool |
| `Transport` | `transport` | text |
| `ExtraFields`, `Anomaly`, `RawLine`, `SourceFile`, `LineNumber` | | as for `access` |

### Anomalies

A malformed line is still a row, never an error. `Anomaly` names what was wrong, and
`RawLine` keeps the line so nothing is lost:

- the line has more or fewer values than `#Fields:` names (surplus values are only in
  `RawLine`);
- a numeric field holds something else;
- `date`/`time` is missing or does not parse;
- a data line comes before any `#Fields:` directive.

## Flags

Input (exactly one required):

```
-d, --directory <DIR>         Recursively discover IIS logs under this directory
-f, --file <FILE>             Explicit log file (repeatable)
```

Output (at least one required):

```
--csv <DIR>                   Write CSV output beneath this directory
--json <DIR>                  Write NDJSON output beneath this directory
--csvf <NAME>                 Override the default CSV basename (HTTPERR gets a _HttpErr suffix)
--jsonf <NAME>                Override the default JSON basename
--overwrite                   Replace existing output files
--nested-output               Preserve the legacy nested output layout under <root>/<ToolName>/<identity>/
```

Time range (both optional, RFC 3339 UTC, inclusive; `--ed` before `--sd` exits 2):

```
--sd <DATETIME>               Skip files and rows before this
--ed <DATETIME>               Skip files and rows after this
```

Diagnostics:

```
-q, --quiet                   Suppress per-file informational messages
--debug                       Emit debug-level diagnostics to stderr
--trace                       Emit trace-level diagnostics to stderr (implies --debug)
```

## Output layout

Scope is `SystemWide`: every log is attributed to the system.

```
<out>/
  IISTriage_Output.csv                 # access, one row per request
  IISTriage_Output.json
  IISTriage_Output_HttpErr.csv         # httperr, one row per entry
  IISTriage_Output_HttpErr.json
```

### Velo layout

Under the orchestrator's default `--layout velo`, output lands in
`Processed-<HOST>-<stamp>/WebServer/` as `<stamp>_IISTriage_results.csv` and
`<stamp>_IISTriage_results_HttpErr.csv`. VeloProcessor has no IIS stage, so `WebServer` is
this suite's own category name.

The orchestrator key is `iis` (`--only iis`). The orchestrator's `--start`/`--end` reach IISTriage as
`--sd`/`--ed` (same file-name and row filtering as below, both datasets); the manifest records
`time_filter: "applied"` and the number of log files ruled out as `files_outside_range`. That
count covers directory input. For zip input the ruled-out logs are never unpacked: they stay
packed and the archive entry counts them as `entries_outside_range`, so the IIS tool entry's
`files_outside_range` is `0`.

## Time range

With `--sd` and/or `--ed` the run is limited in two steps, both inclusive and in UTC.

- **By file name.** An access log whose name proves it cannot hold a row in range is skipped
  (reported as outside the time range, not as unsupported or failed). Eight digits after
  `u_ex`/`ex` name one day, four digits a whole month; each is widened by one day on each side.
  Six digits are either a daily file or a weekly rollover (`u_exYYMMww`) and cannot be told
  apart, so the name is read as covering its whole month (YYMM decides; the day part is
  ignored) and widened by seven days each side. Any other name is of unknown coverage and
  is never skipped, and `httperr*.log` is never skipped by name.
- **By row.** Rows whose `Timestamp` falls outside the range are not written. `LineNumber` still
  counts every line of the file, so it stays the real line.

Undated rows (`date`/`time` missing or unparseable) are kept, with their anomaly note.

## Examples

```bash
# Every IIS log in a capture
IISTriage -d /mnt/triage --csv ./out

# One file
IISTriage -f /mnt/triage/C/inetpub/logs/LogFiles/W3SVC1/u_ex261209.log --csv ./out
```

Requests since a date, from the orchestrator's DuckDB views:

```sql
SELECT Timestamp, ClientIp, Method, UriStem, UriQuery, Status
FROM iistriage_access
WHERE Timestamp >= TIMESTAMP '2026-12-08 00:00:00'
ORDER BY Timestamp;
```
