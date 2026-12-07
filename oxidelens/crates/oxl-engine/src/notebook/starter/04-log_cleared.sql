-- title: Event logs cleared
-- check: log_cleared
-- needs: evtxtriage_events
-- columns: host, time, channel, event_id, cleared_log, total
-- Explicit clearing: Security 1102, and System 104 or 1100, one row per
-- event. System 104 is logged in System whichever log was cleared:
-- cleared_log is the cleared log's name, read from the map's PayloadData1
-- ("The Application log file was cleared"), and NULL when the row does not
-- carry it (read through the row as JSON, so a relation without
-- PayloadData1 still runs). total is how many there are in all, on every
-- row. Zero rows is a result, not a failure.
SELECT _triage_host AS host,
       TimeCreated AS time,
       Channel AS channel,
       EventId AS event_id,
       CASE WHEN EventId = 104 THEN
           nullif(regexp_extract(to_json(e) ->> 'PayloadData1',
                                 '^The (.+) log file was cleared$', 1), '')
       END AS cleared_log,
       count(*) OVER () AS total
FROM evtxtriage_events AS e
WHERE (Channel = 'Security' AND EventId = 1102)
   OR (Channel = 'System'   AND EventId IN (104, 1100))
ORDER BY time, host, channel;
