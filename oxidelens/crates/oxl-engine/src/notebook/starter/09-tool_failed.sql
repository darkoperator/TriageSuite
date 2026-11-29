-- title: Tools that failed
-- check: tool_failed
-- columns: source_id, run_id, host, tool, error, records, parsed, failed, reason_samples
-- From each run's run_manifest.json: a tool with an error, or one that failed
-- on some input and wrote no record. reason_samples is the manifest's list,
-- as JSON text. A run loaded without a manifest has no row here.
WITH m AS (
  SELECT id AS source_id, run_id, CAST(manifest_json AS JSON) AS doc
  FROM ox.source
  WHERE NOT removed AND manifest_json IS NOT NULL AND json_valid(manifest_json)
),
h AS (
  SELECT source_id, run_id,
         unnest(CAST(json_extract(doc, '$.hosts') AS JSON[])) AS host_doc
  FROM m
),
t AS (
  SELECT source_id, run_id, host_doc ->> 'host' AS host,
         unnest(CAST(json_extract(host_doc, '$.tools') AS JSON[])) AS tool_doc
  FROM h
),
tools AS (
  SELECT source_id, run_id, host,
         tool_doc ->> 'tool' AS tool,
         tool_doc ->> 'error' AS error,
         TRY_CAST(tool_doc ->> 'records' AS BIGINT) AS records,
         TRY_CAST(tool_doc ->> 'parsed' AS BIGINT) AS parsed,
         TRY_CAST(tool_doc ->> 'failed' AS BIGINT) AS failed,
         CAST(json_extract(tool_doc, '$.reason_samples') AS VARCHAR) AS reason_samples
  FROM t
)
SELECT source_id, run_id, host, tool, error, records, parsed, failed, reason_samples
FROM tools
WHERE error IS NOT NULL OR (failed > 0 AND records = 0)
ORDER BY source_id, host, tool;
