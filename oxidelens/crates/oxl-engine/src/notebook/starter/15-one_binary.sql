-- title: One binary across every execution source
-- needs: petriage_timeline, amcachetriage_unassociated_file_entries, appcompattriage_appcompat
-- params: [name]
-- Every Prefetch run, Amcache entry and AppCompat entry whose path holds
-- [name] (lowercase), in time order: three artifacts turned into one answer.
SELECT 'Prefetch' AS src, ExecutableName AS item, RunTime AS ts
  FROM petriage_timeline WHERE lower(ExecutableName) LIKE '%[name]%'
UNION ALL SELECT 'Amcache', FullPath, FileKeyLastWriteTimestamp
  FROM amcachetriage_unassociated_file_entries WHERE lower(FullPath) LIKE '%[name]%'
UNION ALL SELECT 'AppCompat', Path, NULL
  FROM appcompattriage_appcompat WHERE lower(Path) LIKE '%[name]%'
ORDER BY ts NULLS LAST;
