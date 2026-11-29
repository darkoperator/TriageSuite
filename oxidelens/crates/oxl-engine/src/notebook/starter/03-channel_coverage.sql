-- title: Channel coverage and window
-- needs: evtxtriage_events
-- Each host's event log channels: how many events, the first and last, and
-- the days between. Run this before concluding anything from an absence of
-- events: a Security log covering far fewer days than Application on the
-- same machine is rollover under audit volume or a clearing.
SELECT _triage_host AS host, Channel, count(*) AS events,
       min(TimeCreated) AS first_event, max(TimeCreated) AS last_event,
       date_diff('day', min(TimeCreated), max(TimeCreated)) AS days
FROM evtxtriage_events
GROUP BY ALL ORDER BY host, events DESC, Channel;
