-- title: What do I have: row counts and time spans
-- needs: evtxtriage_events, mftriage_mft, mftriage_usn, petriage_timeline
-- Row counts and the real time span of the datasets that matter most. There
-- is no loop over relation names, and that is fine: choosing which datasets
-- matter is the analyst's job. Add or drop legs as the case needs.
SELECT 'evtx'    AS ds, count(*) n, min(TimeCreated) lo, max(TimeCreated) hi FROM evtxtriage_events
UNION ALL SELECT 'mft',  count(*), min(Created0x10), max(Created0x10)         FROM mftriage_mft
UNION ALL SELECT 'usn',  count(*), min(UpdateTimestamp), max(UpdateTimestamp) FROM mftriage_usn
UNION ALL SELECT 'pf',   count(*), min(RunTime), max(RunTime)                 FROM petriage_timeline
ORDER BY ds;
