-- title: Stack: scheduled tasks (Takajo StackTasks)
-- kind: stack
-- needs: ext_hayabusa_csv_timeline
-- Scheduled task creation, Security 4698, stacked per host, task name, what
-- it runs and who created it.
SELECT _triage_host AS host, count(*) AS "Count",
       trim(regexp_extract(Details, 'Name: ([^¦]*)',    1)) AS "TaskName",
       trim(regexp_extract(Details, 'Content: ([^¦]*)', 1)) AS "Content",
       trim(regexp_extract(Details, 'User: ([^¦]*)',    1)) AS "User"
FROM ext_hayabusa_csv_timeline
WHERE EventID = '4698'
GROUP BY ALL ORDER BY "Count" DESC, host, "TaskName";
