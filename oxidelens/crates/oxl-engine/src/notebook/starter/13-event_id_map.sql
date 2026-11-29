-- title: What can I hunt for: the provider and event-id map
-- needs: evtxtriage_events
-- The providers and event ids of one channel, with the window each id
-- actually covers. A NULL MapDescription means no EvtxECmd map covers that
-- event id, so its payload fields are not broken out: worth knowing before
-- assuming a field is parsed. Change the channel to map another.
SELECT Provider, EventId, MapDescription, count(*) AS n,
       min(TimeCreated) AS first, max(TimeCreated) AS last
FROM evtxtriage_events
WHERE Channel = 'Security'
GROUP BY ALL ORDER BY n DESC, Provider, EventId;
