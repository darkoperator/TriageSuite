-- title: Loose-file times with no declared zone
-- check: undeclared_zone
-- columns: relation, column
-- Timestamp columns of a loaded file whose zone nobody has declared: the
-- times are read as written, and may not be UTC. Declare the zone to place
-- them on the timeline.
SELECT c.relation, c.name AS "column"
FROM ox.column_catalog c
JOIN ox.relation r ON r.name = c.relation
WHERE r.kind = 'file' AND c.time_semantics = 'unknown'
ORDER BY c.relation, c.ordinal;
