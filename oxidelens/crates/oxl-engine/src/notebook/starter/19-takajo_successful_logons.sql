-- title: Stack: successful logons (Takajo StackSuccessfulLogons)
-- kind: stack
-- needs: ext_hayabusa_csv_timeline
-- Security 4624, stacked per host, target user, logon type and source. The
-- two filter lines are Takajo's default filter, which drops SYSTEM, anonymous
-- and machine-account logons; drop them for its NoFiltering variant.
SELECT _triage_host AS host, count(*) AS "Count",
       trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) AS "TgtUser",
       Computer                                             AS "TgtComp",
       trim(regexp_extract(Details, 'Type: ([^¦]*)',    1)) AS "LogonType",
       trim(regexp_extract(Details, 'SrcIP: ([^¦]*)',   1)) AS "SrcIP",
       trim(regexp_extract(Details, 'SrcComp: ([^¦]*)', 1)) AS "SrcComp"
FROM ext_hayabusa_csv_timeline
WHERE EventID = '4624'
  -- Takajo's default filter. Drop these two lines for its *-NoFiltering variant.
  AND trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) NOT IN ('SYSTEM', 'ANONYMOUS LOGON')
  AND trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) NOT LIKE '%$'
GROUP BY ALL ORDER BY "Count" DESC, host, "TgtUser";
