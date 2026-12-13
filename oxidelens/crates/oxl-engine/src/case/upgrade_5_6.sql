-- OxideLens case file: the upgrade from format 5 to format 6, run in the
-- same transaction as the rest of the upgrade (see case/mod.rs), after
-- upgrade_4_5.sql for an older case, so a failure anywhere leaves the file
-- at the format it had.
--
-- It must make exactly what schema.sql makes for a new case;
-- tests/case_upgrade.rs compares the two catalogs, comments included.

-- The Malicious mark an analyst stores (ox.row_mark.mark = 'malicious'):
-- ox.row_state reads it as malicious_flagged, under an analyst's evidence
-- and over an agent's. No table changes, and no stored mark is rewritten.
-- Replacing the view drops its comments, so they are made again.
CREATE OR REPLACE VIEW ox.row_state AS
WITH live_evidence AS (
    SELECT v.row_id,
           e.id AS entry_id,
           e.created_by,
           NOT starts_with(e.created_by, 'agent:') OR e.status = 'reviewed' AS analysts
    FROM ox.evidence AS v
    JOIN ox.entry AS e ON e.id = v.entry_id
    WHERE NOT e.deleted
),
evidence_state AS (
    SELECT row_id,
           bool_or(analysts) AS analysts,
           arg_min(created_by, entry_id) FILTER (WHERE analysts) AS analyst_by,
           arg_min(created_by, entry_id) AS agent_by
    FROM live_evidence
    GROUP BY row_id
),
flag AS (
    SELECT row_id, marked_by FROM ox.row_mark WHERE mark = 'malicious'
)
SELECT s.row_id,
       CASE WHEN s.analysts THEN 'malicious'
            WHEN f.row_id IS NOT NULL THEN 'malicious_flagged'
            ELSE 'agent_malicious' END AS mark,
       CASE WHEN s.analysts THEN s.analyst_by
            WHEN f.row_id IS NOT NULL THEN f.marked_by
            ELSE s.agent_by END AS "by"
FROM evidence_state AS s
LEFT JOIN flag AS f ON f.row_id = s.row_id
UNION ALL
-- The stored mark as it is, not a constant, except that a stored malicious
-- reads malicious_flagged: the engine writes only suspicious and
-- malicious, so any other value is a damaged case, which the readers
-- report instead of showing the row unmarked.
SELECT m.row_id,
       CASE WHEN m.mark = 'malicious' THEN 'malicious_flagged' ELSE m.mark END AS mark,
       m.marked_by AS "by"
FROM ox.row_mark AS m
WHERE NOT EXISTS (SELECT 1 FROM evidence_state AS s WHERE s.row_id = m.row_id);
COMMENT ON VIEW ox.row_state IS 'One row per marked row: malicious when it is evidence on a live entry an analyst created or reviewed; else malicious_flagged when ox.row_mark stores malicious for it (an analyst''s flag outranks an agent''s entry); else agent_malicious when it is evidence only on live unreviewed agent entries; else the stored mark from ox.row_mark (suspicious; any other value is a damaged case).';
COMMENT ON COLUMN ox.row_state.row_id IS 'The marked row''s _ox_row.';
COMMENT ON COLUMN ox.row_state.mark IS 'malicious, malicious_flagged, agent_malicious or suspicious.';
COMMENT ON COLUMN ox.row_state."by" IS 'Who the mark is from (actor label): the creator of the lowest-numbered entry that gives it, or the setter of the stored mark.';
