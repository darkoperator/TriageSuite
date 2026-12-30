-- title: Tools that read damaged files in part
-- check: tool_damaged
-- columns: source_id, run_id, host, tool, error, records, parsed, failed, damaged, reason_samples
-- From each run's run_manifest.json: a tool that read files whose content is
-- partly lost, such as an event log with unreadable chunks. The rows that could
-- be read are in the case, so nothing found in them does not mean that nothing
-- was there. reason_samples is the manifest's damaged_samples, as JSON text: the
-- first files, each with what it lost. A later run of the same tool on the same
-- host replaces it; a run loaded without a manifest has no row here. The block
-- between the shared markers is the same in 09-tool_failed.sql.

-- begin shared: manifest tools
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
         CAST(json_extract(tool_doc, '$.reason_samples') AS VARCHAR) AS reason_samples,
         TRY_CAST(tool_doc ->> 'damaged' AS BIGINT) AS damaged,
         CAST(json_extract(tool_doc, '$.damaged_samples') AS VARCHAR) AS damaged_samples,
         json_extract(tool_doc, '$.detections') AS detections,
         coalesce(TRY_CAST(json_extract_string(tool_doc, '$.detections.detections_only')
                           AS BOOLEAN), false) AS detections_only
  FROM t
  -- A run's entry for a tool on a host reports until a later run (a higher
  -- source id, the load order supersession follows; not removed) lists the
  -- same tool for the same host in its own manifest, which replaces it
  -- whatever its outcome. Host and tool names are the same when they differ
  -- only in ASCII case (WS01 and ws01), as the engine compares host names.
  -- A later run without that tool for the host, or with no manifest, leaves
  -- it reporting. So does a later --detections-only run after a full one: it
  -- wrote none of the tool's other output, so the full run still answers for
  -- that, and both entries report.
  WHERE NOT EXISTS (SELECT 1 FROM t later
                     WHERE later.source_id > t.source_id
                       AND (coalesce(TRY_CAST(json_extract_string(t.tool_doc, '$.detections.detections_only') AS BOOLEAN), false)
                            OR NOT coalesce(TRY_CAST(json_extract_string(later.tool_doc, '$.detections.detections_only') AS BOOLEAN), false))
                       AND translate(later.host, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
                         = translate(t.host, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
                       AND translate(later.tool_doc ->> 'tool', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
                         = translate(t.tool_doc ->> 'tool', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'))
)
-- end shared: manifest tools
SELECT source_id, run_id, host, tool, error, records, parsed, failed, damaged,
       damaged_samples AS reason_samples
FROM tools
WHERE damaged > 0
ORDER BY source_id, host, tool;
