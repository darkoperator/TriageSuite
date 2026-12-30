# Workflow

An OxideLens case holds the processed output of one or more hosts (TriageSuite runs,
and sometimes loose CSV or XLSX files), as relations you query. The analyst gives you
the case and a question. Work through these steps in order; loop over steps 3 to 5 until
a pivot gives you nothing new.

Every answer is JSON: `ok`, `command`, `data`, `truncated`, and on failure `error.code`.
Exit code 0 is success; any other is an error whose meaning `capabilities` lists. Text
from the evidence is inside the untrusted wrapper (`references/rules.md`).

## 0. Set up

- Name the case and yourself: `OXIDELENS_CASE` and `OXIDELENS_ACTOR=agent:<name>` in
  the environment, or `--case` and `--as` on each call.
- `oxidelens capabilities` once, for limits and exit codes. Any command's `--help`
  gives its options.
- If the analyst has the case open in the OxideLens window, your commands go to the
  window and the analyst watches your work arrive. Nothing changes for you.

## 1. Orient

- `oxidelens overview`: one card per host (OS, role, collection time, datasets, rows,
  run state), the rows of every dataset by host, and each tool's result per host.
  Its earliest and latest times are the dataset's across all hosts, not any one
  host's: a dataset can span a month on WS01 and an hour on SRV01.
- For each dataset you rely on, get the span per host with
  `oxidelens histogram <relation> --host <host>`. `--host` narrows to the host through
  the column the engine records as the relation's host, whatever it is named, so never
  group or filter on a host column by guessing its name. The first and last buckets
  with rows bound that host's span on the relation's primary time, empty buckets are
  holes, and `untimed` counts rows whose time did not convert. For the exact first and
  last time, sort that host's rows on the primary time (`schema` names it):
  `oxidelens rows <relation> --host <host> --sort <time column> --limit 1`, then again
  with `--sort <time column>:desc`. Write down, per host, which datasets exist and the
  span each covers there. This is your coverage matrix; every negative later is checked
  against it.
- `oxidelens attention`: the integrity checks. Each comes back `ran` with its findings
  or `not_run` with the reason. They cover cleared logs, logs that cover too short a
  window, blackout gaps, record-number gaps, values that failed to convert, tools that
  failed or wrote nothing, damaged files that were read only in part, loose-file times with no declared zone, what a trace
  could not see (`trace_gaps`), and what the run's inventory warned about. A check that did not run is not a clean result: say it did
  not run. A finding is a lead, like a severity: open its rows (`oxidelens row <id>`,
  or the rows its filter selects) and read what they say before you repeat the
  finding in your own words.
- `oxidelens sources` lists what was loaded; `oxidelens schema` lists every relation
  with its tool, rows, hosts and primary time.
- The starter notebook has orientation queries: `oxidelens notebook list`, then for
  example `oxidelens notebook run starter:02-row_counts_and_spans`. A starter query
  that names a relation the case lacks fails with `invalid`: that tells you the
  relation is missing.

## 2. Turn the question into anchors

From the analyst's description, list what you can search for: file and program names,
hashes, addresses, accounts, hosts, services and tasks, a time window, ATT&CK
techniques. Turn a technique class into the mechanisms that implement it (for
persistence: every autostart mechanism the OS offers, including those triggered by an
event rather than boot or logon) and search each. Each anchor becomes a `find` or a
query. Ask the analyst only when there is
no anchor at all (no name, indicator, host or window).

## 3. Integrity before absence

Before you write that something did not happen, prove the evidence could have shown it:

- the relation that would record it exists for that host (`overview`'s coverage cell
  has rows, not `not_run`);
- its span on that host covers the period, with no hole in it. Take the span from
  `oxidelens histogram <relation> --host <host>` (step 1), never from `overview`'s
  earliest and latest, which are across all hosts. Its empty buckets are holes, and a
  span with holes in it is not full coverage;
- `attention` found no clearing, gap or failure in that span;
- your search reached it: `find` answers with `searched`, `no_hit` and
  `hosts_not_seen`. Quote them.

Then the negative is "not found in these relations, on these hosts, between these
times". When the evidence could not have shown it, the answer is "unknown", with the
gap, and what to collect to close it.

## 4. Hunt

- **Find each anchor everywhere.** `oxidelens find <value>` gives hits per relation,
  column and host. Add `--mode contains` for a part of a name or path,
  `--mode subnet24` for an address's /24, `--from` and `--to` for a window, `--rows`
  for the rows themselves and their ids.
- **Read every kind of hit.** One relation can hold many kinds of record, such as an
  event log's channels and event ids. Group an anchor's hits by the first kind column,
  `oxidelens groups <relation> --by Channel,EventId --search <anchor>`, which answers
  one level: a count per channel. Then open each channel's next level with
  `--parent`, the keys above as a JSON array:
  `oxidelens groups <relation> --by Channel,EventId --parent '["Security"]' --search <anchor>`.
  Read every group, not only the one you expected.
- **Look before the main source starts.** Activity can begin before the first record
  of the log that shows most of it. Search every source for the anchor before that
  first record. For relations with a typed primary time, bound the search:
  `oxidelens find <anchor> --to <first record's time>`. A time bound cannot see a
  relation without a typed primary time (`schema` shows its `primary_time` as null),
  so `find` leaves it out of `searched`; search those again with no `--from` or
  `--to`, and read each hit's row for its own dates.
- **Stack for the rare.** `oxidelens stack <relation> --by <columns>` counts each
  distinct combination and how many hosts it is on, rarest first. A program, service
  or path on one host out of many is worth a look.
- **Look around a hit.** `oxidelens around --row <id> --window 5m` counts what every
  relation holds near that row's time on its host; add `--rows` to list it. Widen the
  window step by step rather than jumping to hours.
- **Read the row whole.** `oxidelens row <id>` gives every column;
  `oxidelens candidates --row <id>` lists the accounts and indicators it names.
- **A hit is in the column `find` names.** Read that column of the hit rows, or the
  whole row, before you describe them. Never call a row empty or unreadable because
  another column is empty: a raw payload column is often blank where the parsed
  columns hold the text.
- **Ask the data directly.** `oxidelens rows <relation>` with `--filter`, `--search`,
  `--host`, `--columns` and `--sort`; `oxidelens groups` and `oxidelens histogram` to
  aggregate; `oxidelens query` for joins and anything else as one `SELECT`. A query's
  `_ox_row` column is the row id.
- **Do not hunt by name alone.** A renamed binary keeps its content. Once one sighting
  gives you a hash, find the hash, then every path and name that carries it. Compare a
  file's name with the names other artifacts record for it (an Amcache `ProductName`,
  an original file name, a display name in the registry) and stack those columns for
  mismatches. The starter query `starter:15-one_binary` lines up every execution
  source for one name.

- **Follow a host with a trace.** When you know one suspicious host and ask who came
  in to it, what they ran there and where they went next, look for the relations
  `trace_sessions`, `trace_actions`, `trace_edges` and `trace_gaps` in
  `oxidelens schema`. `trace_lead` says which host a trace is of. If there is none of
  that host, ask the analyst to run `TriageSuite trace` on all captures of the case,
  with that host as the one to trace, and to load the report: you may not load it.
  Read its rows by the rules of step 7.

Each pivot (a new hash, path, account, address, host or time) goes back through this
step. Stop when pivots stop giving new entities.

## 5. Check what each time means

Before a hit's time enters your timeline, run `oxidelens schema <relation>` and read
the column's `time_semantics` and comment, then its row in
`references/timestamp-semantics.md`. Times that describe the collection, or that a
program can set, do not anchor anything alone.

## 6. Corroborate and classify

- Say what each finding shows: the file was present, it ran, or someone accessed it.
  These are different claims with different artifacts behind them.
- High confidence needs two independent kinds of artifact (an event log and Prefetch,
  say). One kind alone is labelled single-source.
- Look for the innocent explanation before the malicious one: an installer or update,
  the collection tool's own activity, a security product, a module that merely loaded a
  suspicious-looking script.

## 7. Severity is a lead

Rule levels, alert scores and `attention`'s colours tell you where to look first. A
`high` alert can be routine system activity; a malicious action can score
informational. Read the rows behind every alert you mention and judge them yourself.

A row of a trace is a conclusion that `TriageSuite trace` drew from event records. It
is no record itself, and `derived` marks it in `find --rows` and `around --rows`:

- `link` is `exact` when the records share an ID that proves the link. `time_only`
  means that they only fit by time and the like: a lead, not a fact. `basis` says what
  the link rests on.
- An empty `link` is common, and is no proof. The row is tied to no logon: a failed
  logon, a session whose records give no logon ID, an action with neither a known
  session nor a logon ID, a connection whose logon on the traced host is not known, or
  a gap. Do not say whose session it was. `basis` says why there is none for a session
  or an action. For a connection it can say only what the connection rests on, and for
  a gap read `summary`.
- Before you quote a trace row, open its records with `oxidelens row <id> --sources`
  and read each event row it finds. Cite and attach those rows, not the trace row
  alone. The trace row and its records are one source, not two that agree.
- `superseded` means that the record is in an earlier run of the host, and not in the
  newer one that replaced it. Read it with `oxidelens row <id>`, and say that it is from
  the replaced run.
- `not_found`, `host_not_in_case`, `host_unclear` or `several` means that you have not
  seen the record: say so. With `time_checked` false the event can be another one with
  the same number, so check that it fits.
- What a trace does not show is no negative. Read its `trace_gaps` rows, and do step 3.

## 8. Derived outputs must exist before they count

Summaries, enrichment tables and stacks made by other tools (Hayabusa and Takajo
relations, a starter check, an external tool's file) can be empty or missing because
of how the run was configured. Before you rely on one, confirm it is in `schema` and
has rows for the host (`oxidelens count <relation> --host <host>`), and that
`attention` did not report its tool as failed or empty. An empty summary is a gap to
report, not a negative.

## 9. Record for the analyst

Write as you go, not only at the end, so the analyst can follow:

- Promote the rows that make a finding:
  `oxidelens entry promote --rows <ids> --reason <why>`. Add a title, time and tactic with `entry edit` on your own entry, or write
  one with `entry add` and then `entry attach` the rows.
- Record the entities: `ioc add`, `host add`, `account add`, each with `--reason`, and
  `link add` them to your entries.
- Mark rows that matter with `mark set --rows <ids> --reason <why>`.
- Every row id the report will cite goes into the case, the rows that bound a
  coverage span included. Before writing the report, list each of your entries' rows
  with `oxidelens evidence list --entry <id>` and promote or attach any cited row
  that is missing.
- Check what waits with `oxidelens review list --agent <name>`.

The analyst accepts, edits or rejects each item. A proposal or a refusal is not a
failure of your investigation; carry on and mention it in the report.

## 10. Report

Follow `references/report-template.md`.

## The five traps

| Trap | What goes wrong | What prevents it |
|---|---|---|
| Column names | A time or flag is read by its name, not its meaning | `schema` comments and `time_semantics`; `timestamp-semantics.md`; step 5 |
| Absence | "Not found" is read as "did not happen" | The per-host span from `histogram --host`, and `attention`, before any negative; step 3 |
| Severity | An alert's level is taken as the verdict | Levels are leads; read the rows; step 7 |
| Names | A renamed tool is missed | `find` on hashes and alternate names, `stack` for mismatches; step 4 |
| Derived outputs | An empty or missing summary is read as a clean result | Confirm it exists and has rows; step 8 |
