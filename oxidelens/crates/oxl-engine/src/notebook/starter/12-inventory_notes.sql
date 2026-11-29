-- title: What the run's inventory warned about
-- check: inventory_notes
-- columns: source_id, run_id, kind, view, dataset_id, detail_json
-- Each warning and dropped type override the generator recorded in a loaded
-- run's datasets.json. detail_json is the entry exactly as the run held it.
SELECT n.source_id, s.run_id, n.kind, n."view" AS "view", n.dataset_id, n.detail_json
FROM ox.inventory_note n
JOIN ox.source s ON s.id = n.source_id AND NOT s.removed
WHERE n.kind IN ('warning', 'dropped_override')
ORDER BY n.source_id, n.kind, n."view" NULLS FIRST, n.dataset_id NULLS FIRST, n.detail_json;
