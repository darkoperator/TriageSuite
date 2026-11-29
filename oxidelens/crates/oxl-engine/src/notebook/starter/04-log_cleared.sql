-- title: Event logs cleared
-- check: log_cleared
-- needs: evtxtriage_events
-- columns: host, time, channel, event_id, total
-- Explicit clearing: Security 1102, and System 104 or 1100, one row per
-- event. total is how many there are in all, on every row. Zero rows is a
-- result, not a failure.
SELECT _triage_host AS host,
       TimeCreated AS time,
       Channel AS channel,
       EventId AS event_id,
       count(*) OVER () AS total
FROM evtxtriage_events
WHERE (Channel = 'Security' AND EventId = 1102)
   OR (Channel = 'System'   AND EventId IN (104, 1100))
ORDER BY time, host, channel;
