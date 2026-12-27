# What each timestamp means

All TriageSuite output is UTC. Convert to the host's zone (from `orient.md`) only in the final report.

| Source (view.column) | Meaning | Trust for a timeline |
|---|---|---|
| `petriage_timeline.RunTime` | a recorded execution (about 10 s after launch) | yes |
| `petriage_main.SourceCreated/SourceModified/SourceAccessed` | the collected `.pf` copy's file times | **no**, collection artifact |
| `amcachetriage_*_file_entries.FileKeyLastWriteTimestamp` | when Amcache (re)inventoried the file | yes, as inventory, not execution |
| `appcompattriage_appcompat.LastModifiedTimeUTC` | the binary's own `$SI` modified time | yes, as file time, **never** as execution |
| `retriage_bamdam_system.ExecutionTime` | last run per user | yes |
| `retriage_userassist_ntuser_dat.LastExecuted` | last GUI launch via Explorer | yes |
| `pcatriage_app_launch.LastRun` | last GUI launch (Windows 11) | yes |
| `srumetriage_*."Timestamp"` | end of an hourly SRUM interval | yes, as "during the hour before" |
| `mftriage_usn.UpdateTimestamp` | a change journal event | yes |
| `mftriage_mft.Created0x10` etc. (`$SI`) | user-modifiable file times | yes, but compare with `0x30` (`$FN`) for timestomping |
| `mftriage_mft.Copied` | `$SI` modified < `$SI` created: consistent with a copy onto this volume; also archive extraction, installers, timestomping | flag, not proof |
| `letriage_main.TargetCreated/Modified/Accessed` | the target's times when the shortcut was written | yes |
| `letriage_main.SourceCreated/SourceModified/SourceAccessed` | the collected `.lnk` copy's times | **no**, collection artifact |
| `jletriage_auto.LastModified` | DestList last-used time | yes |
| `jletriage_auto.SourceCreated/SourceModified/SourceAccessed` | collected file's times | **no**, collection artifact |
| `rbtriage_main.DeletedOn` | when the file entered the Recycle Bin | yes |
| `ext_hayabusa_csv_timeline."Timestamp"` | event time of the matched record (**text**) | yes; `Level` is a lead |
| `evtxtriage_events.TimeCreated` (and per-channel views) | event time | yes |

Rules:
- If `orient.md` has a "Known issues in this output" section, the columns it lists are unreliable
  in this output, whatever this table says. Use the workaround it names.
- `min_ts` values of 1601 or 1754 are placeholder values, not events.
- A timestamp column not in this table: look it up with `find_columns.py` and treat its meaning as
  unknown until you can say what writes it.
- `Source*` times on LNK, JumpList and Prefetch rows cluster at the collection time. A burst of
  them is the collector copying files, not user activity.

## Text timestamps

Not every time column is typed. `datasets.json` lists the typed ones under `effective_types`; the
rest are `VARCHAR` ISO-8601 with a `T` and a `Z` (`2026-02-08T18:35:37.2816150Z`). Common text ones:
Hayabusa `"Timestamp"`, `"First Logon"`/`"Last Logon"`; `appcompattriage_appcompat.LastModifiedTimeUTC`;
`retriage_taskcache_software.CreatedOn/LastStart`; `retriage_userassist_ntuser_dat.LastExecuted`;
`sbetriage_shellbags.*Interacted`; browser `"Start Time"`/`"Search Time"`; `sumetriage_clients.InsertDate/LastAccess`.

- Check with `typeof(col)` before filtering on time.
- Filter with `TRY_CAST(col AS TIMESTAMP) BETWEEN TIMESTAMP '…' AND TIMESTAMP '…'`.
- Never compare the raw text to a space-separated literal: `'2026-02-08T18:…' BETWEEN
  '2026-02-08 13:30:00' AND '2026-02-08 19:10:00'` is false for every row of that day, and the
  query silently returns nothing. That exact bug once produced a false "zero detections" claim.
