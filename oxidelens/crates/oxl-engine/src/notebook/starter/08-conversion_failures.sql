-- title: Values that failed to convert
-- check: conversion_failures
-- columns: relation, column, failures
-- Typed columns with cells whose text did not convert to the column's type,
-- by relation and column, counted when each source was loaded. A column that
-- suddenly fails to convert is a format change or corruption, not an empty
-- host. Only the hosts whose rows are still in view count.
SELECT c.relation, c."column", CAST(sum(c.failures) AS BIGINT) AS failures
FROM ox.conversion_count c
JOIN ox.source s ON s.id = c.source_id AND NOT s.removed
JOIN ox.source_dataset d ON d.source_id = c.source_id
                        AND d.relation = c.relation
                        AND d.host IS NOT DISTINCT FROM c.host
                        AND d.active
GROUP BY c.relation, c."column"
ORDER BY c.relation, c."column";
