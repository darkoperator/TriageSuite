-- title: Stack: DNS queries (Takajo StackDNS)
-- kind: stack
-- needs: ext_hayabusa_csv_timeline
-- DNS queries, Sysmon 22, stacked per host, name queried and the process
-- that asked.
SELECT _triage_host AS host, count(*) AS "Count",
       trim(regexp_extract(Details, 'Query: ([^¦]*)', 1)) AS "Query",
       trim(regexp_extract(Details, 'Proc: ([^¦]*)',  1)) AS "Proc"
FROM ext_hayabusa_csv_timeline
WHERE EventID = '22'
GROUP BY ALL ORDER BY "Count" DESC, host, "Query";
