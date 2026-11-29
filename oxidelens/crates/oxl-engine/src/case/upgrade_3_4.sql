-- OxideLens case file: the upgrade from format 3 to format 4, run in the
-- same transaction as the rest of the upgrade (see case/mod.rs), after
-- upgrade_2_3.sql for an older case, so a failure anywhere leaves the file
-- at the format it had. The counts of every source already in the case are
-- written after it, in the same transaction (load/conversion.rs).
--
-- It must make exactly what schema.sql makes for a new case beyond format 3;
-- tests/case_upgrade.rs compares the two catalogs, comments included.

-- A workbook is one source per sheet (XLSX loose files); appended, as
-- schema.sql declares it last.
ALTER TABLE ox.source ADD COLUMN sheet VARCHAR;
COMMENT ON COLUMN ox.source.sheet IS 'The worksheet an XLSX workbook''s rows came from: a workbook is one source per sheet. NULL for a run and for a CSV or TSV file.';

CREATE SEQUENCE ox.notebook_seq START 1;

CREATE TABLE ox.notebook_query (
    id BIGINT PRIMARY KEY,
    title VARCHAR NOT NULL,
    sql VARCHAR NOT NULL,
    description VARCHAR NOT NULL,
    position INTEGER NOT NULL,
    created_by VARCHAR NOT NULL,
    agent BOOLEAN NOT NULL,
    created_at VARCHAR NOT NULL,
    removed BOOLEAN NOT NULL DEFAULT false
);
COMMENT ON TABLE ox.notebook_query IS 'The case''s notebook: saved SQL queries, listed by position. Removal is soft: a removed query keeps its row, so the history row that removed it still has its before.';
COMMENT ON COLUMN ox.notebook_query.id IS 'Query id, from ox.notebook_seq.';
COMMENT ON COLUMN ox.notebook_query.title IS 'The query''s title.';
COMMENT ON COLUMN ox.notebook_query.sql IS 'The query''s SQL text, as saved.';
COMMENT ON COLUMN ox.notebook_query.description IS 'What the query is for; empty when there is none.';
COMMENT ON COLUMN ox.notebook_query.position IS 'Where the query is listed in the notebook, lowest first.';
COMMENT ON COLUMN ox.notebook_query.created_by IS 'Who added it (actor label); an agent''s label stays.';
COMMENT ON COLUMN ox.notebook_query.agent IS 'True when an agent added it: everything an agent creates is labelled.';
COMMENT ON COLUMN ox.notebook_query.created_at IS 'When it was added (UTC text).';
COMMENT ON COLUMN ox.notebook_query.removed IS 'True once removed; the row is kept.';

-- "column" is a keyword in DuckDB's grammar: every statement that names
-- ox.conversion_count's column column quotes it.
CREATE TABLE ox.conversion_count (
    source_id BIGINT NOT NULL,
    relation VARCHAR NOT NULL,
    host VARCHAR,
    "column" VARCHAR NOT NULL,
    failures BIGINT NOT NULL
);
COMMENT ON TABLE ox.conversion_count IS 'Cells whose text did not convert to their column''s type (typed value NULL, text not empty), counted when the source was loaded and again when an analyst types the column: one row per source, relation, host and typed column with at least one. They count while that source''s dataset for that host is active in ox.source_dataset; removing the source deletes them.';
COMMENT ON COLUMN ox.conversion_count.source_id IS 'The ox.source whose table holds the cells.';
COMMENT ON COLUMN ox.conversion_count.relation IS 'The relation the table feeds.';
COMMENT ON COLUMN ox.conversion_count.host IS 'The host the rows describe; NULL for a loose file loaded without one.';
COMMENT ON COLUMN ox.conversion_count."column" IS 'The column, as ox.column_catalog names it.';
COMMENT ON COLUMN ox.conversion_count.failures IS 'How many of the host''s rows in the table failed to convert; always more than 0.';

COMMENT ON COLUMN ox.history.target_kind IS 'source, relation, row_mark, row_tag, note, case, saved_view, entry, evidence, host, account, ioc, link or notebook_query.';
