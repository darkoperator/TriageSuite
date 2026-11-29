-- title: What do I have: the datasets
-- One row per dataset of every loaded run, read from the case's copy of each
-- run's inventory rather than from datasets.json: the tool, the dataset, the
-- relation it is queried as, how many files fed it, how many of its columns
-- the suite types, the column the timeline uses, and the rows the case holds
-- for it. A tool that ran and wrote nothing has no row here at all, which is
-- itself a finding; the "Tools that ran and wrote nothing" check lists those.
SELECT s.run_id,
       d.tool,
       d.dataset_id,
       d."view" AS relation,
       (SELECT count(*) FROM ox.inventory_file f
         WHERE f.source_id = d.source_id AND f."view" = d."view") AS files,
       len(json_keys(d.effective_types_json)) AS typed_columns,
       r.primary_time AS time_column,
       (SELECT sum(sd.rows) FROM ox.source_dataset sd
         WHERE sd.source_id = d.source_id AND sd.relation = d."view" AND sd.active) AS rows_in_case
FROM ox.inventory_dataset d
JOIN ox.source s ON s.id = d.source_id AND NOT s.removed
LEFT JOIN ox.relation r ON r.name = d."view"
ORDER BY s.run_id, d.tool, d.dataset_id;
