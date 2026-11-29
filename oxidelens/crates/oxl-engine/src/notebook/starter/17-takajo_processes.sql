-- title: Stack: processes (Takajo StackProcesses)
-- kind: stack
-- needs: ext_hayabusa_csv_timeline
-- Process creation, Sysmon 1 plus Security 4688, stacked per host and image
-- from Hayabusa's timeline, with the rule levels and titles counted per
-- process as Takajo's Levels and Alerts columns count them.
WITH e AS (
  SELECT _triage_host AS host,
         trim(regexp_extract(Details, 'Proc: ([^¦]*)', 1)) AS process,
         Level, RuleTitle
  FROM ext_hayabusa_csv_timeline
  WHERE EventID IN ('1', '4688')
),
lv AS (SELECT host, process, Level,     count(*) n FROM e GROUP BY ALL),
al AS (SELECT host, process, RuleTitle, count(*) n FROM e GROUP BY ALL)
SELECT e.host, count(*) AS "Count", e.process AS "processes",
       (SELECT string_agg(Level     || ' (' || n || ')', ' | ' ORDER BY n DESC, Level)
          FROM lv WHERE lv.host = e.host AND lv.process = e.process) AS "Levels",
       (SELECT string_agg(RuleTitle || ' (' || n || ')', ' | ' ORDER BY n DESC, RuleTitle)
          FROM al WHERE al.host = e.host AND al.process = e.process) AS "Alerts"
FROM e GROUP BY e.host, e.process
ORDER BY "Count" DESC, e.host, e.process;
