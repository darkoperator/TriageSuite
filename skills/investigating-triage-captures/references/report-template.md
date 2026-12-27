# Report template

Write `report.md` in the case directory in this shape.

## Summary
Three to six sentences: what happened, on which hosts, when (UTC), confidence.

## Findings ledger
| # | Host | Time (UTC) | Claim | Class (presence / execution / access / config) | Evidence (view, query id) | Corroborated by | Confidence |
|---|---|---|---|---|---|---|---|

- Confidence is **high** only when two independent artifact classes agree (e.g. Prefetch + Sysmon 1 for execution).
  Amcache and ShimCache show presence, never execution.
  Otherwise **single-source**.
- Every row cites at least one query id from `queries.sql`.

## Timeline
UTC, one line per event: `time  host  source  what  (Qnnnn)`.

Coverage line (required): the `window_timeline.py` query id(s) covering the first to the last
event on each host. Any span between them not covered goes under Gaps as
"unchecked span <t0> → <t1>". A run that printed `TRUNCATED at --limit N` does not cover its
window: split the window or raise `--limit` and re-run before citing it here.

## Not found, and why that is (or is not) meaningful
Each line, on one line: what was looked for, which sources (all levels / channels / Sysmon), the
coverage window checked as `first → last` **plus any hole longer than a week inside it** (from a
month-level `count(*)`, or the host's last-shutdown/power-off gap in `orient.md`), and the query id
that returned the zero. A claim without its window does not belong here.

## Gaps and recommended collection
Uncollected hosts seen as sources (name each one), artifacts outside retention, tools that were
not collected, unchecked time spans.

## Leads not pursued
Anything suspicious outside the question asked.

## Query ids
`queries.sql` is written by `tsq.Session.query`: run every query through it, one SQL statement per
call, never through a separate CLI session. Failed attempts stay in the log; say which query id
superseded each.
