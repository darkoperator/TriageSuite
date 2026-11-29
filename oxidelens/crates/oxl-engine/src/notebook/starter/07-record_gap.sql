-- title: Record-number gaps
-- check: record_gap
-- needs: evtxtriage_events
-- columns: host, source_file, after_record, next_record, missing, after_time, next_time, total
-- Jumps of more than one in EventRecordId, per host and log file: selective
-- record removal that leaves the time series looking continuous. Largest
-- first; total is how many gaps there are in all, on every row. Hosts share
-- log file paths, so a file is only ever compared with itself on its host.
WITH r AS (
  SELECT _triage_host AS host, SourceFile AS source_file,
         EventRecordId AS record, TimeCreated AS t,
         lag(EventRecordId) OVER (PARTITION BY _triage_host, SourceFile ORDER BY EventRecordId) AS prev,
         lag(TimeCreated) OVER (PARTITION BY _triage_host, SourceFile ORDER BY EventRecordId) AS prev_time
  FROM evtxtriage_events
  WHERE EventRecordId IS NOT NULL
)
SELECT host, source_file, prev AS after_record, record AS next_record,
       record - prev - 1 AS missing, prev_time AS after_time, t AS next_time,
       count(*) OVER () AS total
FROM r
WHERE prev IS NOT NULL AND record - prev > 1
ORDER BY missing DESC, host, source_file, after_record;
