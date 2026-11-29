-- title: Stack: target users (Takajo StackTargetUsers)
-- kind: stack
-- needs: ext_hayabusa_csv_timeline
-- Every event that names a target user (logons, failed logons, explicit
-- credentials and the rest), stacked per host and user with the event ids
-- seen. The two filter lines are Takajo's default filter; drop them for its
-- StackTargetUsers-NoFiltering variant, which is mostly machine accounts.
SELECT _triage_host AS host, count(*) AS "Count",
       trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) AS "TgtUser",
       string_agg(DISTINCT EventID, ', ' ORDER BY EventID) AS "EventIDs"
FROM ext_hayabusa_csv_timeline
WHERE Details LIKE '%TgtUser: %'
  -- Takajo's default filter. Drop these two lines for its *-NoFiltering variant.
  AND trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) NOT IN ('SYSTEM', 'ANONYMOUS LOGON')
  AND trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) NOT LIKE '%$'
GROUP BY host, "TgtUser" ORDER BY "Count" DESC, host, "TgtUser";
