-- title: What the run's inventory warned about
-- check: inventory_notes
-- columns: source_id, run_id, kind, view, dataset_id, detail_json
-- Each warning and dropped type override the generator recorded in a loaded
-- run's datasets.json. detail_json is the entry exactly as the run held it.
-- A note is left out once later runs have superseded everything it is about:
-- its view's datasets, or the whole run's for a note naming no view. A run
-- that produced no dataset keeps its notes. A note names no host or tool,
-- so the tool checks' rule (a later run's entry for the same tool on the
-- same host replaces a run's) has none to apply to here.
SELECT n.source_id, s.run_id, n.kind, n."view" AS "view", n.dataset_id, n.detail_json
FROM ox.inventory_note n
JOIN ox.source s ON s.id = n.source_id AND NOT s.removed
WHERE n.kind IN ('warning', 'dropped_override')
  AND (NOT EXISTS (SELECT 1 FROM ox.source_dataset d
                    WHERE d.source_id = n.source_id
                      AND (n."view" IS NULL OR d.relation = n."view"))
       OR EXISTS (SELECT 1 FROM ox.source_dataset d
                   WHERE d.source_id = n.source_id
                     AND (n."view" IS NULL OR d.relation = n."view")
                     AND d.active))
ORDER BY n.source_id, n.kind, n."view" NULLS FIRST, n.dataset_id NULLS FIRST, n.detail_json;
