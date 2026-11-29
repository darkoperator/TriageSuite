-- title: Stack: services installed (Takajo StackServices)
-- kind: stack
-- needs: ext_hayabusa_csv_timeline
-- Service installation, System 7045 and Security 4697, stacked per host,
-- service name and image path.
SELECT _triage_host AS host, count(*) AS "Count", Channel, EventID,
       trim(regexp_extract(Details, 'Svc: ([^¦]*)',  1)) AS "ServiceName",
       trim(regexp_extract(Details, 'Path: ([^¦]*)', 1)) AS "Path"
FROM ext_hayabusa_csv_timeline
WHERE EventID IN ('7045', '4697')
GROUP BY ALL ORDER BY "Count" DESC, host, "ServiceName";
