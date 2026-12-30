-- OxideLens case file: the upgrade from format 6 to format 7, run in the
-- same transaction as the rest of the upgrade (see case/mod.rs), after
-- upgrade_5_6.sql for an older case, so a failure anywhere leaves the file
-- at the format it had.
--
-- It must make exactly what schema.sql makes for a new case;
-- tests/case_upgrade.rs compares the two catalogs, comments included.

-- Where a source's rows are kept: 'table' (the DuckDB table in schema
-- src_<id>, as every source of an older case) or 'parquet' (files in the
-- case data folder, with a view of the same name in schema src_<id>).
-- DuckDB cannot add a NOT NULL column, so the table is made again with it.
CREATE TABLE ox.source_table_new (
    source_id BIGINT NOT NULL,
    relation VARCHAR NOT NULL,
    table_schema VARCHAR NOT NULL,
    first_row BIGINT,
    last_row BIGINT,
    rows BIGINT NOT NULL,
    storage VARCHAR NOT NULL DEFAULT 'table'
);
INSERT INTO ox.source_table_new (source_id, relation, table_schema, first_row, last_row, rows)
SELECT source_id, relation, table_schema, first_row, last_row, rows FROM ox.source_table;
DROP TABLE ox.source_table;
ALTER TABLE ox.source_table_new RENAME TO source_table;
COMMENT ON TABLE ox.source_table IS 'One row per table a source materialized, and the row-id range it took.';
COMMENT ON COLUMN ox.source_table.source_id IS 'The ox.source this table belongs to.';
COMMENT ON COLUMN ox.source_table.relation IS 'The relation (view name) the table feeds.';
COMMENT ON COLUMN ox.source_table.table_schema IS 'The schema holding the table, src_<source id>.';
COMMENT ON COLUMN ox.source_table.first_row IS 'The smallest _ox_row in the table; NULL when it has no rows.';
COMMENT ON COLUMN ox.source_table.last_row IS 'The largest _ox_row in the table; NULL when it has no rows.';
COMMENT ON COLUMN ox.source_table.rows IS 'Row count at load time.';
COMMENT ON COLUMN ox.source_table.storage IS 'Where the relation''s rows are kept: table (a DuckDB table in schema src_<source id>) or parquet (files listed in ox.source_file, read through a view of the same name).';

CREATE TABLE ox.source_file (
    source_id BIGINT NOT NULL,
    relation VARCHAR NOT NULL,
    host VARCHAR,
    file VARCHAR NOT NULL,
    first_row BIGINT NOT NULL,
    rows BIGINT NOT NULL
);
COMMENT ON TABLE ox.source_file IS 'One row per Parquet file of a source stored as parquet: the rows of one relation (and host) it holds, and the row-id range it took.';
COMMENT ON COLUMN ox.source_file.source_id IS 'The ox.source the file belongs to.';
COMMENT ON COLUMN ox.source_file.relation IS 'The relation (view name) the file feeds.';
COMMENT ON COLUMN ox.source_file.host IS 'The host whose rows the file holds; NULL when the relation has no host.';
COMMENT ON COLUMN ox.source_file.file IS 'The file, relative to the case data folder (for example src_12/3.parquet).';
COMMENT ON COLUMN ox.source_file.first_row IS 'The _ox_row of the file''s first row; its rows are numbered consecutively from it.';
COMMENT ON COLUMN ox.source_file.rows IS 'Row count of the file.';

COMMENT ON COLUMN ox.source.kind IS 'run (a TriageSuite output root), file (a loose file) or trace (the folder of one trace report).';
