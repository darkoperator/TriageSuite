-- title: Stack: run keys (Takajo StackRunKeys)
-- kind: stack
-- needs: ext_hayabusa_csv_timeline
-- Registry values set under a Run or RunOnce key, Sysmon 13, stacked per
-- host, key, value written and the process that wrote it.
SELECT _triage_host AS host, count(*) AS "Count",
       trim(regexp_extract(Details, 'TgtObj: ([^¦]*)',  1)) AS "TgtObj",
       trim(regexp_extract(Details, 'Details: ([^¦]*)', 1)) AS "Details",
       trim(regexp_extract(Details, 'Proc: ([^¦]*)',    1)) AS "Proc"
FROM ext_hayabusa_csv_timeline
WHERE EventID = '13'
  AND regexp_matches(Details, 'TgtObj: [^¦]*\\CurrentVersion\\Run(Once)?\\', 'i')
GROUP BY ALL ORDER BY "Count" DESC, host, "TgtObj";
