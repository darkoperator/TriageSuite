# IISTriage

IISTriage parses Microsoft IIS logs written in W3C extended format, one row per request. It
reads two artifacts into two datasets, and tests every request against [Sigma](https://sigmahq.io)
web server rules as it goes (see [Detections](#detections), which adds two more datasets):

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

Nothing in these two datasets is URL-decoded (the detection rules also try decoded forms, see
[Decoding](#decoding)). IIS logs spaces in the user agent and referer as `+`, and query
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

Detection (see [Detections](#detections); detection is on by default):

```
--rules <PATH>                Sigma rule file or directory (recursive, *.yml/*.yaml); repeatable
--no-builtin-rules            Run only the rules given by --rules
--min-level <LEVEL>           informational (default), low, medium, high or critical; rules below it are not run
--detections-only             Write only the detections and their summary, not the access/httperr datasets
--no-detect                   Skip detection; conflicts with the four flags above (exit 2)
--check-rules                 Load and list the rules, then exit; no input or output needed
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
  system_<stamp>_IISTriage_Output.csv                 # access, one row per request
  system_<stamp>_IISTriage_Output_HttpErr.csv         # httperr, one row per entry
  system_<stamp>_IISTriage_Detections.csv             # one row per request and rule it matched
  system_<stamp>_IISTriage_Detections_Summary.csv     # one row per rule that matched
```

`--json` writes the same names with `.json` (one object per line). A dataset with no rows
writes no file, so a run whose rules matched nothing has neither detection file.

### Velo layout

Under the orchestrator's default `--layout velo`, output lands in
`Processed-<HOST>-<stamp>/WebServer/` as `<stamp>_IISTriage_results.csv` and
`<stamp>_IISTriage_results_HttpErr.csv`, beside `<stamp>_IISTriage_results_Detections.csv` and
`<stamp>_IISTriage_results_Detections_Summary.csv`. VeloProcessor has no IIS stage, so `WebServer` is
this suite's own category name.

The orchestrator key is `iis` (`--only iis`). The orchestrator's `--start`/`--end` reach IISTriage as
`--sd`/`--ed` (same file-name and row filtering as below, both datasets); the manifest records
`time_filter: "applied"` (the detection datasets hold only rows in range too) and the number of log files ruled out as `files_outside_range`. That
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

## Detections

IISTriage evaluates Sigma rules whose log source is `category: webserver` against every
`access` and `httperr` line it parses, in the same pass. A rule pack is built into the binary;
you can add your own. Rows outside `--sd`/`--ed` are not evaluated; undated rows are.

A match means a request looked like the attack. It does not show that the attack worked.

### Built-in rules

- The 13 [SigmaHQ `webserver_generic` rules](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/web/webserver_generic),
  unmodified (`RuleSource` `builtin:sigmahq`).
- The suite's own rules (`builtin:suite`): command execution in the query string; known webshell
  file names (answered `404` they are a separate rule at level `low`) and webshell command
  parameters; sensitive files served; ViewState deserialization markers; Exchange ProxyLogon and
  Autodiscover path confusion (an `@` alone is not enough, since Outlook sends
  `Email=user@domain`); SharePoint ToolPane; Log4j/JNDI; Spring4Shell; the NemesIIS request
  shape; and counterparts for path traversal, IIS short-name scanning and the F5 iControl
  endpoint that look in `cs-uri-stem`, where IIS logs the path.

`IISTriage --check-rules` lists every rule with its id, level, title and source.

The SigmaHQ rules are licensed under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Their authors
are named in the `RuleAuthor` column of every match; keep it when you pass matches on. The full
notice is `NOTICE` in a release archive, `crates/triage-sigma/NOTICE` in the source.

### Output

`detections` (`IISTriage_Detections`), one row per line and rule it matched:

| Column | Content |
|---|---|
| `Timestamp` | UTC |
| `RuleId`, `RuleTitle`, `Level` | from the rule |
| `Tags` | the rule's tags, joined with `,` |
| `RuleSource` | `builtin:sigmahq`, `builtin:suite`, or the path of your rule file |
| `RuleAuthor` | the rule's `author`; empty when it has none |
| `Matched` | what matched, `selection:field` (the selection's name alone for keywords), joined with `; ` |
| `Decoded` | `True` when the rule matched only once values were percent-decoded |
| `Dataset` | `access` or `httperr` |
| `ClientIp`, `Method`, `Status` | as in the source row |
| `Uri` | `UriStem?UriQuery`, or the `httperr` `Uri` |
| `UserAgent`, `Referer`, `Host` | empty for `httperr` |
| `ServerIp`, `ServerPort` | |
| `SiteName`, `ComputerName`, `Username` | empty for `httperr` |
| `ExtraFields` | as in the source row |
| `RawLine` | the whole line, always set (the cookie, byte counts and time taken are read from here) |
| `SourceFile`, `LineNumber` | where the line is in the log |

`detections_summary` (`IISTriage_Detections_Summary`), one row per rule that matched, the most
severe first and then the most hits: `RuleId`, `RuleTitle`, `Level`, `RuleSource`, `RuleAuthor`,
`Hits`, `FirstSeen`, `LastSeen`, `DistinctClientIps` and `TopClientIps` (up to five,
`ip (hits)`). Client addresses are counted up to 1,000,000 per rule; the run manifest lists any
rule that reached it under `client_ips_capped`.

With DuckDB, the two are `iistriage_detections` and `iistriage_detections_summary`.

### Writing a rule

Say a (made-up) portal's export handler turns out to accept a stylesheet from any host, and you
want every capture checked for it. Save this as `rules/portal_export_xsl.yml`:

```yaml
title: Portal Export Handler Loads Remote Stylesheet
id: 9b0f2c7e-4a51-4d0a-9a9e-2f6d3c1b7a10
status: experimental
description: The export handler is given a stylesheet on another host
author: WS01 responder
level: critical
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-method: 'POST'
        cs-uri-stem|endswith: '/portal/export.ashx'
        cs-uri-query|contains|all:
            - 'format=xsl'
            - 'src=http://'
    filter_internal:
        c-ip|startswith: '10.'
    condition: selection and not filter_internal
falsepositives:
    - Integrations that send their own stylesheet
```

`title`, `id` (any unique string; use a new UUID), `level`, `logsource.category: webserver` and
`detection` with a `condition` are required. Check it before you have logs to hand:

```bash
IISTriage --check-rules --no-builtin-rules --rules ./rules
```

```
9b0f2c7e-4a51-4d0a-9a9e-2f6d3c1b7a10  critical       Portal Export Handler Loads Remote Stylesheet  [./rules/portal_export_xsl.yml]
```

A mistake is reported with the file, the rule and what is wrong:

```
IISTriage: bad.yml: Portal Export Handler Loads Remote Stylesheet: selection: unknown field 'cs-methd' (did you mean 'cs-method'?)
```

Then run it over the logs:

```bash
IISTriage -d /mnt/triage --csv ./out --detections-only --no-builtin-rules --rules ./rules
```

Given these two lines,

```
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status
2026-12-09 11:02:34 10.0.0.5 POST /portal/export.ashx format=xsl&src=report.xsl 443 - 203.0.113.7 Mozilla/5.0 200
2026-12-09 11:03:10 10.0.0.5 POST /portal/export.ashx format=xsl&src=http%3A%2F%2F198.51.100.9%2Fa.xsl 443 - 198.51.100.9 python-requests/2.31 200
```

the second is written, with `Matched` `selection:cs-method; selection:cs-uri-stem;
selection:cs-uri-query` and `Decoded` `True`: the rule says `src=http://`, the log holds it
percent-encoded.

**Give a rule some text to look for.** Lines are first searched for the text the rules need, and a
rule is evaluated only on lines that hold its text. A rule that can match by `re` alone, by `not`
alone, or by values shorter than three bytes alone has no such text: it is evaluated on every line
and costs more. Over large logs, add a plain value the request must also hold, such as
`cs-uri-stem|contains: '/portal/'` beside a `re`.

### Loading rules

- `--rules` takes a file (read whatever its extension) or a directory, searched recursively for
  `*.yml` and `*.yaml`. A file may hold several YAML documents. A path that yields no rule file
  is an error, and so is a file with no rule in it (empty, or only comments).
- A Sigma rule for another log source is skipped with a message, so you can point at a mixed
  rules folder. A YAML file that is not a Sigma rule (no `detection`) is an error.
- A rule that cannot be loaded stops the run before any log is read: every problem is listed and
  IISTriage exits `2`. A rule is never partly applied or silently ignored.
- A run with no rules left (`--no-builtin-rules` without `--rules`, or a `--min-level` above
  every rule) exits `2` with `no detection rules to run`.
- A rule of yours with the `id` of a built-in one replaces it, whatever its level: copy a
  built-in rule, change it, and keep its `id`. The replacement is reported and recorded in the
  manifest. Two of your own rules with the same `id` are an error. Ids compare without case.
- In a detection run, `-q` silences the skipped and replaced messages. `--check-rules` prints them
  even with `-q`.
- `--check-rules` reports on every rule, the good ones too, and exits `0` when none has an error
  and `1` otherwise. It exits `0` for an empty set, printing `no detection rules to run`.

### Supported Sigma

- A selection is a map of field to value or list of values (any of them), all fields of the map
  together; a list of maps (any of them); or a list of keywords.
- Modifiers: `contains`, `startswith`, `endswith`, `all`, `cased`, and `re` (Rust
  [`regex` syntax](https://docs.rs/regex/latest/regex/#syntax), with `re|i`, `re|m`, `re|s`).
  `re` cannot be combined with `contains`, `startswith`, `endswith` or `cased`.
- Matching ignores case unless `cased` is given. A regular expression is case-sensitive unless
  it says `(?i)` or uses `re|i`.
- `*` and `?` are wildcards in plain values; `\*`, `\?` and `\\` are the literal characters.
- A number matches the field's text. String modifiers work on its decimal form, so
  `sc-status|startswith: '5'` and `sc-status|contains: 40` mean what they look like.
- `null` matches a field that is empty (`-`) or not logged. It cannot be used with `contains`,
  `startswith`, `endswith` or `re`.
- Conditions: `and`, `or`, `not`, parentheses, `1 of name*`, `all of name*`, `1 of them` and
  `all of them`. `them` leaves out selections whose name starts with `_`. A list of conditions
  matches when any of them does.
- `%name%` is ordinary text. Sigma gives it a meaning only under `|expand`, which is not
  supported.

Everything else is a load error that names it: other modifiers (`base64`, `base64offset`,
`utf16`, `utf16le`, `utf16be`, `wide`, `windash`, `cidr`, `exists`, `expand`, `fieldref`, `gt`,
`gte`, `lt`, `lte`), aggregations (`|` in a condition), `near`, `timeframe`, correlation rules,
rule collections (`action: global`/`repeat`) and decimal (floating point) values.

**Keywords** are searched for anywhere in the line as logged, not in one field.

Rules see values **as logged**, before the changes the output makes (see [Values](#values)): a
rule can look for a raw U+2028 although every output column shows `<U+2028>`.

### Fields

Rules use the W3C field names, in any case:

| Field | `access` | `httperr` |
|---|---|---|
| `date`, `time` | as logged | as logged |
| `c-ip`, `s-ip`, `s-port` | `ClientIp`, `ServerIp`, `ServerPort` | same |
| `cs-method` | `Method` | `Method` |
| `cs-uri-stem` | `UriStem` | `Uri` before the `?` |
| `cs-uri-query` | `UriQuery` | `Uri` after the `?` |
| `cs-uri` | `UriStem?UriQuery` | `Uri` |
| `cs-user-agent`, `cs(User-Agent)` | `UserAgent` | |
| `cs-referer`, `cs(Referer)` | `Referer` | |
| `cs-cookie`, `cs(Cookie)` | `Cookie` | |
| `cs-host`, `cs(Host)` | `Host` | |
| `cs-username` | `Username` | |
| `cs-version` | `ProtocolVersion` | `ProtocolVersion` |
| `sc-status` | `Status` | `Status` |
| `sc-substatus`, `sc-win32-status` | `SubStatus`, `Win32Status` | |
| `s-sitename`, `s-computername` | `SiteName`, `ComputerName` | |
| `s-reason` | | `Reason` |

Also accepted:

- `cs-bytes`, `sc-bytes`, `time-taken`, `c-port`, `s-siteid`, `s-queuename`, `streamid`,
  `streamid_ex`, `transport`;
- the other W3C extended log fields: `bytes`, `cached`, and `ip`, `dns`, `status`, `comment`,
  `method`, `uri`, `uri-stem`, `uri-query` with the prefix `c-`, `s-`, `r-`, `cs-`, `sc-`, `sr-`
  or `rs-`;
- the header forms `cs(Name)`, `sc(Name)` and `s(Name)`. Write an IIS custom field this way:
  `cs(X-Forwarded-For)` matches a logged field named `X-Forwarded-For` or
  `cs(X-Forwarded-For)`.

Any other name is a load error, with a suggestion when one is close.

A field a log does not have (`cs-user-agent` against `httperr`) is treated like an empty one. A
test for a value fails on it, and `null` matches it. That does not mean a rule naming the field
never matches there: `not` over such a test is true, and another branch of the condition (an `or`,
or `1 of`) can match without the field.

### Decoding

Attackers encode, so a rule that does not match the values as logged is tried once more with
them percent-decoded, when a value it tests holds a `%`. In `cs-uri-query`, `cs-uri`, the user
agent and the referer, `+` also triggers this and reads as a space (IIS logs the spaces of the
user agent and referer as `+`). Keywords are searched in the percent-decoded line, where `+`
stays `+`. Values are decoded once, never twice. In the second pass each value is tested both
as logged and decoded, so a filter still applies. Such a match has `Decoded` `True`.

### Re-scanning with a new rule

`--detections-only` parses the logs and writes only the two detection datasets. Through the
orchestrator, this makes a normal run folder per host with a manifest:

```bash
TriageSuite run <capture> --out <dir> --only iis --skip hayabusa,takajo \
  --detections-only --config ./triage.toml
```

with your rules listed under `[iis.detections]` (see
[TriageSuite](TriageSuite.md#iis-detections-iisdetections)). Load that run folder into an open
OxideLens case like any other.

**A re-scan replaces a host's earlier detections in OxideLens.** The newest detection run of a
host is the one that counts, for both detection datasets, even when it matched nothing and so
wrote no file. A re-scan with `--no-builtin-rules` (or a narrower rule set, or a higher
`--min-level`) therefore hides what only the earlier rules matched. Keep the built-in rules on when you want both, or remove the
re-scan from the case to bring the earlier detections back. A detections-only re-scan does not
touch the `access` and `httperr` rows. A run with `--no-detect`, one that read no IIS log on the
host, or one where IISTriage failed and wrote nothing, replaces no detections.

In OxideLens, *Needs attention* lists each rule that matched a host at `medium` or above and
counts the `low` and `informational` ones in one line per host. When no run in the case read an IIS
log, the check is listed as not run, not as clean.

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
