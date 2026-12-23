-- title: Web attacks the detection rules matched
-- check: web_detections
-- needs: iistriage_detections_summary
-- columns: host, rule_id, rule_title, level, hits, first_seen, last_seen
-- One row per host and Sigma rule that matched a line of its IIS or HTTPERR
-- logs, the most severe level first, then the most hits. The matched lines
-- are in iistriage_detections, by RuleId. A later run of a host replaces its
-- detections, so a re-scan with fewer rules leaves out what only the earlier
-- rules matched.
WITH d AS (
  SELECT _triage_host AS host, coalesce(RuleId, '') AS rule_id,
         coalesce(RuleTitle, '') AS rule_title,
         lower(coalesce("Level", '')) AS rule_level,
         CAST(sum("Hits") AS BIGINT) AS rows_matched,
         min(FirstSeen) AS first_seen, max(LastSeen) AS last_seen
  FROM iistriage_detections_summary
  WHERE "Hits" > 0
  GROUP BY ALL
)
SELECT host, rule_id, rule_title, rule_level AS level, rows_matched AS hits,
       first_seen, last_seen
FROM d
ORDER BY CASE rule_level
           WHEN 'critical' THEN 5 WHEN 'high' THEN 4
           WHEN 'low' THEN 2 WHEN 'informational' THEN 1
           ELSE 3 END DESC,
         rows_matched DESC, host, rule_id;
