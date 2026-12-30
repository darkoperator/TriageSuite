# The commands an investigation uses

Each command prints one JSON answer. The examples assume `OXIDELENS_CASE` names the
case and `OXIDELENS_ACTOR` is `agent:<your name>`; otherwise add `--case <file>` and
`--as agent:<your name>`. `--json` prints the answer on one line. Every list takes
`--limit` (at most 1,000) and `--offset`, and says `truncated` when there is more.

Ids: row ids are plain numbers. Entries are `E-12`, hosts `H-3`, accounts `A-7`, IOCs
`I-40`; the bare number works too. Proposals and batches are plain numbers.

Times you pass are UTC, written `2026-01-05T02:14:07Z`.

## Learn the tool and the case

`capabilities`: commands, limits, error codes. Needs no case.

```
oxidelens capabilities
```

`overview`: a card per host and the coverage of every dataset by host.

```
oxidelens overview
```

`attention`: the integrity checks, each `ran` with findings or `not_run` with a reason.

```
oxidelens attention
```

`sources`: everything loaded into the case.

```
oxidelens sources
```

`schema`: every relation, or one relation's columns with type, `time_semantics` and
comment.

```
oxidelens schema evtxtriage_events
```

## Look at rows

`rows`: a page of a relation. `--filter` takes a filter document: one condition
`{"column": …, "op": …, "value": …}`, or `{"and": […]}`, `{"or": […]}`, `{"not": …}`
around conditions. Ops include `eq`, `ne`, `contains`, `starts_with`, `ends_with`,
`regex`, `in`, `between`, `gt`, `lt`, `is_empty` and `not_empty`. `--search` looks in
every column.

```
oxidelens rows evtxtriage_events --host WS01 --filter '{"column":"EventId","op":"eq","value":"4624"}' --columns TimeCreated,EventId,UserName,RemoteHost --sort TimeCreated --limit 100
```

`count`: how many rows a filter selects.

```
oxidelens count evtxtriage_events --host SRV01 --filter '{"column":"EventId","op":"eq","value":"7045"}'
```

`groups`: one level of grouping, with first and last time per group.

```
oxidelens groups evtxtriage_events --by EventId --host WS01 --limit 50
```

`histogram`: rows per time bucket; `untimed` counts rows whose time failed to convert.
With `--host` it is that host's own span of the relation, the coverage a negative
needs: the first and last buckets with rows bound it and empty buckets are holes.
`--host` works for every command that takes it, whatever the relation's host column
is called.

```
oxidelens histogram evtxtriage_events --host DC01 --buckets 48
```

`row`: one row in full, with its standing (active, superseded or removed).

```
oxidelens row 5120
```

`row --sources`: the event records a row of a `trace_*` relation was read from. `found`
has one outcome for each, in the order of the wrapped list: `row` (`row_id` is the
event), `several` (`total` events match, and `row_ids` has the first 20), `superseded`
(only an earlier run, which a newer one replaced, has it: no relation or query shows the
rows in `row_ids`, but `row <id>` does), `not_found`, `host_not_in_case`, `host_unclear` (`could_be` in the wrapped record names the hosts) or
`log_only` (a log or file as a whole). With `time_checked` false the trace gave no time,
and the event can be another one with the same number.

```
oxidelens rows trace_sessions --host WS01 --filter '{"column":"routine","op":"is_empty"}' --columns time_utc,summary,link,basis
oxidelens row 5210 --sources
```

`candidates`: the accounts and indicators a row names. For a service in `trace_actions`
whose path has blanks and no quotes, the path can be wrong: check `command_line`.

```
oxidelens candidates --row 5120
```

## Hunt

`find`: a value in every relation. Modes `exact` (the default), `contains` and
`subnet24`. The summary lists `searched`, `no_hit` and `hosts_not_seen`; `--rows`
returns the rows and their ids. `--relation <r>` (repeatable) searches only the
relations named.

A relation the value is found in more than 1,000,000 rows of is not broken down
into hits. The summary lists it in `common` instead, with `rows_at_least` and
`open`, the chips that select those rows (use them with `rows` or `count`). Name it
in `--break-down <r>` (repeatable) to get its hits; that can be slow. `--rows` leaves
common relations out: it names them in `left_out`, each with a line in
`left_out_notes` ("<r> not included: found in more than 1,000,000 rows. Break it
down to include it."). Add `--break-down <r>` to include one. A relation in
`common` is not a relation with no hit. A host of a relation in `common` is never
listed in `hosts_not_seen`, whatever other relations have it: that relation's rows
were not all looked at. Break it down to have its hosts counted.

```
oxidelens find da39a3ee5e6b4b0d3255bfef95601890afd80709
oxidelens find 203.0.113.7 --mode subnet24 --from 2026-01-05T00:00:00Z --to 2026-01-06T00:00:00Z
oxidelens find rclone --mode contains --host WS01 --rows --limit 200
oxidelens find svchost --mode contains --relation evtxtriage_events --break-down evtxtriage_events
```

`stack`: distinct combinations, rarest first, with how many hosts each is on. `--sql`
prints the SELECT behind it, to keep or run with `query`.

```
oxidelens stack amcachetriage_unassociated_file_entries --by Name,ProductName,SHA1 --order rarest --limit 100
```

`around`: what every relation holds near a row's time on its host, or near a moment on
a host. The window is a half-width, `30s` to `24h`.

```
oxidelens around --row 5120 --window 5m
oxidelens around --host SRV01 --at 2026-01-05T02:14:07Z --window 15m --rows --limit 200
```

`query`: one read-only `SELECT` over the case, with a time limit. `_ox_row` is the row
id. Name the columns, aggregate first, keep a `LIMIT`. In SQL there is no `--host`: the
relation's host column is the one the engine records,
`SELECT name, host_column FROM ox.relation`, usually `_triage_host` but renamed (as
`_triage_host_1`) when the tool's own output already had a column of that name.

```
oxidelens query "SELECT _triage_host, ExecutableName, count(*) AS n FROM petriage_timeline GROUP BY ALL ORDER BY n LIMIT 50"
```

DuckDB 2.0 syntax: write `lambda x: x + 1`, not `x -> x + 1`. `~` now matches anywhere in the
string (it was a full match in 1.x); use `regexp_full_match(col, pattern)` for a full
match. Integer division by zero (`1 // 0`, `1 % 0`) is an error, where 1.x gave NULL. Old syntax comes back `invalid` with
DuckDB's own message.

`notebook list`, `notebook show` and `notebook run`: the saved queries, the starter
set first. `[name]` placeholders are filled with `--param`.

```
oxidelens notebook list
oxidelens notebook show starter:15-one_binary
oxidelens notebook run starter:15-one_binary --param name=rclone
```

`notebook add`: keep a query you relied on, so the analyst can re-run it. It is
labelled yours.

```
oxidelens notebook add --title "Service installs on SRV01" --sql @service_installs.sql
```

`account logons`: an account record's Security logon counts by host and logon type.

```
oxidelens account logons --id A-2
```

`ioc sightings`: where an IOC record's value occurs in the case.

```
oxidelens ioc sightings --id I-4
```

## Record findings

Every command here that makes a review item takes `--reason`.

`entry promote`: one timeline entry per row, with the row attached as evidence.

```
oxidelens entry promote --rows 5120,5133 --reason "4624 type 10 from 203.0.113.7 to WS01, then a service install 40 s later"
```

`entry add`: an entry written by you; attach its evidence next. Tactics are written as
ATT&CK names, such as `"Credential Access"`.

```
oxidelens entry add --title "Credential dumping tool run on SRV01" --time 2026-01-05T02:17:02Z --tactic "Credential Access" --technique T1003.001 --reason "Prefetch run and a 4688 for the same hash"
```

`entry attach`, `entry detach`: evidence by row id.

```
oxidelens entry attach E-4 --rows 5120,5133 --reason "the logon and the service install it led to"
oxidelens entry detach E-4 --row 5133 --reason "the install belongs to the update, not the attacker"
```

`entry edit`, `entry delete`: your own unreviewed entries change at once; the
analyst's become proposals.

```
oxidelens entry edit E-4 --description @finding.md --reason "added the rename evidence"
oxidelens entry delete E-5 --reason "duplicate of E-4"
```

`entry list`, `entry show`, `evidence list`: read the timeline and an entry's rows.

```
oxidelens entry list --status unreviewed
oxidelens entry show E-4
oxidelens evidence list --entry E-4
```

`host add`, `account add`, `ioc add`: entity records. IOC types include `ip`,
`domain`, `url`, `md5`, `sha1`, `sha256`, `file_name`, `file_path`, `registry_key`,
`service` and `scheduled_task`.

```
oxidelens host add --name SRV01 --role "file server" --reason "target of the RDP logon"
oxidelens account add --name svc_backup --domain acme.local --privilege service --reason "ran the renamed binary"
oxidelens ioc add --type sha1 --value da39a3ee5e6b4b0d3255bfef95601890afd80709 --reason "hash of the renamed binary on WS01 and SRV01"
```

`host list`, `account list`, `ioc list`, and `show` on each: the records and their
linked entries.

```
oxidelens ioc list --type sha1
oxidelens host show H-2
```

`ioc edit`, `ioc merge` (and the same for `host` and `account`): change your own
unreviewed records; the analyst's become proposals.

```
oxidelens ioc merge --from I-6 --into I-4 --reason "the same hash recorded twice"
```

`link add`, `link remove`: link an entry to a record.

```
oxidelens link add --entry E-4 --kind ioc --id I-4 --reason "the entry's binary has this hash"
oxidelens link remove --entry E-4 --kind host --id H-3 --reason "wrong host"
```

`note add`, `note list`: free text on a row. A note is never evidence.

```
oxidelens note add --row 5120 --text "Logon type 10 is interactive over RDP."
oxidelens note list --row 5120
```

`mark set`, `mark clear`, `mark list`: mark rows suspicious. Each `mark set` call is
one batch the analyst accepts or rejects.

```
oxidelens mark set --rows 5120,5133,5140 --reason "the RDP session's logon, install and log clearing"
oxidelens mark clear --rows 5140
oxidelens mark list --by agent:<your name>
```

`tag add`, `tag list`: your tags start `ai:`.

```
oxidelens tag add --rows 5120,5133 --tag ai:lateral-movement
oxidelens tag list
```

## Follow your items

`review list`, `review counts`: what waits for the analyst. You may read the queue; you
may not decide it.

```
oxidelens review list --agent <your name>
oxidelens review counts
```

`proposal list`, `proposal show`, `proposal withdraw`: your changes to the analyst's
work. A `stale` proposal's target changed after you proposed it.

```
oxidelens proposal list --state open
oxidelens proposal show 7
oxidelens proposal withdraw 7
```

`batch list`, `batch rows`: your mark calls and the rows each still marks.

```
oxidelens batch list --state open
oxidelens batch rows 3
```

`history`: every change made to the case, newest first.

```
oxidelens history --kind entry --id E-4
```

## The skill itself

`skill install` writes this skill into an agent's skills folder; `skill show` prints
`SKILL.md`. Neither needs a case.

```
oxidelens skill install --dir <skills-dir>
oxidelens skill show
```

## Errors

| `error.code` | Exit | What to do |
|---|---|---|
| `invalid` | 2 | Fix the input; the message says what is wrong |
| `not_found` | 3 | The id or name is not in the case |
| `refused` | 4 | A rule said no; do not retry another way, report it |
| `case_locked` | 5 | Another process holds the case; wait or ask the analyst |
| `needs_upgrade` | 6 | The case is newer than this tool; ask the analyst |
| `engine`, `io` | 10 | Retry once; then report the message |
| `internal` | 11 | Report it; nothing you change fixes it |
