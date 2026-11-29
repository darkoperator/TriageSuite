-- title: A log that covers too short a window
-- check: channel_window
-- needs: evtxtriage_events
-- columns: host, channel, events, first_event, last_event, span_seconds, longest_channel, longest_seconds
-- On one host, among the channels with at least 10 events, a Security, System
-- or Sysmon channel whose span is under 25 % of the host's longest channel's
-- span, when that longest is at least 7 days. Spans are in seconds.
WITH c AS (
  SELECT _triage_host AS host, Channel AS channel, count(*) AS events,
         min(TimeCreated) AS first_event, max(TimeCreated) AS last_event,
         date_diff('second', min(TimeCreated), max(TimeCreated)) AS span_seconds
  FROM evtxtriage_events
  GROUP BY ALL
  HAVING count(*) >= 10
),
longest AS (
  SELECT host, arg_max(channel, span_seconds) AS longest_channel,
         max(span_seconds) AS longest_seconds
  FROM c GROUP BY host
)
SELECT c.host, c.channel, c.events, c.first_event, c.last_event, c.span_seconds,
       l.longest_channel, l.longest_seconds
FROM c JOIN longest l ON l.host = c.host
WHERE c.channel IN ('Security', 'System', 'Microsoft-Windows-Sysmon/Operational')
  AND l.longest_seconds >= 7 * 86400
  AND c.span_seconds * 4 < l.longest_seconds
ORDER BY c.host, c.channel;
