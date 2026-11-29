-- title: Timeline around an anchor
-- needs: evtxtriage_events, petriage_timeline, rbtriage_main, mftriage_usn
-- params: [time] [minutes]
-- Every event log entry, Prefetch run, Recycle Bin deletion and journal entry
-- within [minutes] minutes either side of [time] (UTC), across artifacts. Add
-- or drop legs as the case needs. The CTE is anchor, not pivot: PIVOT is a
-- reserved word in DuckDB.
WITH anchor AS (SELECT TIMESTAMP '[time]' AS t, INTERVAL ([minutes]) MINUTE AS w)
SELECT e.ts, e.src, e.what, e.who FROM (
  SELECT TimeCreated AS ts, 'EVTX' AS src,
         Channel || ' ' || EventId || ' ' || coalesce(MapDescription, '') AS what,
         coalesce(UserName, '') AS who                          FROM evtxtriage_events
  UNION ALL SELECT RunTime,   'Prefetch',   ExecutableName, ''   FROM petriage_timeline
  UNION ALL SELECT DeletedOn, 'RecycleBin', FileName, TriageUser FROM rbtriage_main
  UNION ALL SELECT UpdateTimestamp, 'USN',
         ParentPath || '\' || Name || ' [' || UpdateReasons || ']', '' FROM mftriage_usn
) e, anchor p
WHERE e.ts BETWEEN p.t - p.w AND p.t + p.w
ORDER BY e.ts;
