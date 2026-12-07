-- OxideLens case file: the upgrade from format 4 to format 5, run in the
-- same transaction as the rest of the upgrade (see case/mod.rs), after
-- upgrade_3_4.sql for an older case, so a failure anywhere leaves the file
-- at the format it had.
--
-- It must make exactly what schema.sql makes for a new case beyond format 4;
-- tests/case_upgrade.rs compares the two catalogs, comments included. Each
-- added column is appended, as schema.sql declares it last.

-- The storage of the agent's review items (job 11): its reasons, its mark
-- batches and its proposals.

ALTER TABLE ox.row_mark ADD COLUMN batch_id BIGINT;
COMMENT ON COLUMN ox.row_mark.batch_id IS 'The ox.agent_batch the mark was set in: every agent mark call is one batch. NULL for an analyst''s mark, which has no batch, and for every mark set before format 5.';

ALTER TABLE ox.entry ADD COLUMN agent_reason VARCHAR;
COMMENT ON COLUMN ox.entry.agent_reason IS 'The reason given with --reason when the entry was created (entry add, entry promote): an agent''s is its own words, shown labelled as the agent''s; NULL when none was given.';

ALTER TABLE ox.host ADD COLUMN agent_reason VARCHAR;
COMMENT ON COLUMN ox.host.agent_reason IS 'The reason given with --reason when the record was created (host add): an agent''s is its own words, shown labelled as the agent''s; NULL when none was given.';

ALTER TABLE ox.account ADD COLUMN agent_reason VARCHAR;
COMMENT ON COLUMN ox.account.agent_reason IS 'The reason given with --reason when the record was created (account add): an agent''s is its own words, shown labelled as the agent''s; NULL when none was given.';

ALTER TABLE ox.ioc ADD COLUMN agent_reason VARCHAR;
COMMENT ON COLUMN ox.ioc.agent_reason IS 'The reason given with --reason when the record was created (ioc add): an agent''s is its own words, shown labelled as the agent''s; NULL when none was given.';

CREATE SEQUENCE ox.proposal_seq START 1;
CREATE SEQUENCE ox.batch_seq START 1;

CREATE TABLE ox.proposal (
    id BIGINT PRIMARY KEY,
    kind VARCHAR NOT NULL,
    target_kind VARCHAR NOT NULL,
    target_id VARCHAR NOT NULL,
    before_json VARCHAR NOT NULL,
    after_json VARCHAR NOT NULL,
    reason VARCHAR,
    created_by VARCHAR NOT NULL,
    created_at VARCHAR NOT NULL,
    state VARCHAR NOT NULL,
    decided_by VARCHAR,
    decided_at VARCHAR
);
COMMENT ON TABLE ox.proposal IS 'An agent''s change to an item it may not change (an analyst''s entry, a reviewed record), stored instead of applied, for an analyst to accept or reject. Proposals never merge: each is decided on its own. A row is never deleted.';
COMMENT ON COLUMN ox.proposal.id IS 'Proposal id, from ox.proposal_seq.';
COMMENT ON COLUMN ox.proposal.kind IS 'entry_edit, entry_delete, evidence_attach, evidence_detach, link_add, link_remove, record_edit, record_delete or record_merge.';
COMMENT ON COLUMN ox.proposal.target_kind IS 'What the change is to: entry, host, account or ioc.';
COMMENT ON COLUMN ox.proposal.target_id IS 'The target''s id, as text.';
COMMENT ON COLUMN ox.proposal.before_json IS 'The changed fields as they were when proposed, as a JSON object; an accept finding them changed makes the proposal stale.';
COMMENT ON COLUMN ox.proposal.after_json IS 'The requested values, or the operation''s arguments, as a JSON object: the agent''s words.';
COMMENT ON COLUMN ox.proposal.reason IS 'The reason the agent gave (--reason), its own words; NULL when none was given.';
COMMENT ON COLUMN ox.proposal.created_by IS 'The agent that proposed it (actor label).';
COMMENT ON COLUMN ox.proposal.created_at IS 'When it was proposed (UTC text).';
COMMENT ON COLUMN ox.proposal.state IS 'open (to decide), accepted (applied as the deciding analyst), rejected (nothing applied), withdrawn (by the agent that proposed it) or stale (the target changed or is gone; it can only be rejected).';
COMMENT ON COLUMN ox.proposal.decided_by IS 'Who decided it (actor label): the analyst who accepted or rejected it, or the agent that withdrew it; NULL until then.';
COMMENT ON COLUMN ox.proposal.decided_at IS 'When it was decided (UTC text); NULL until then.';

CREATE TABLE ox.agent_batch (
    id BIGINT PRIMARY KEY,
    kind VARCHAR NOT NULL,
    created_by VARCHAR NOT NULL,
    created_at VARCHAR NOT NULL,
    reason VARCHAR,
    rows BIGINT NOT NULL,
    state VARCHAR NOT NULL,
    decided_by VARCHAR,
    decided_at VARCHAR
);
COMMENT ON TABLE ox.agent_batch IS 'One agent mark call: its marks in ox.row_mark carry the batch''s id. An analyst accepts it, keeping the marks (still the agent''s), or rejects it, clearing every mark of it the agent still holds. A row is never deleted.';
COMMENT ON COLUMN ox.agent_batch.id IS 'Batch id, from ox.batch_seq.';
COMMENT ON COLUMN ox.agent_batch.kind IS 'What the call set: mark.';
COMMENT ON COLUMN ox.agent_batch.created_by IS 'The agent that made the call (actor label).';
COMMENT ON COLUMN ox.agent_batch.created_at IS 'When the call was made (UTC text).';
COMMENT ON COLUMN ox.agent_batch.reason IS 'The reason the agent gave (--reason), its own words; NULL when none was given.';
COMMENT ON COLUMN ox.agent_batch.rows IS 'How many rows the call marked. The marks still live are those in ox.row_mark with this batch_id.';
COMMENT ON COLUMN ox.agent_batch.state IS 'open (to decide), accepted or rejected.';
COMMENT ON COLUMN ox.agent_batch.decided_by IS 'The analyst who accepted or rejected it (actor label); NULL while open.';
COMMENT ON COLUMN ox.agent_batch.decided_at IS 'When it was decided (UTC text); NULL while open.';

-- A batch's and a proposal's creation and decision are history rows of their own.
COMMENT ON COLUMN ox.history.target_kind IS 'source, relation, row_mark, row_tag, note, case, saved_view, entry, evidence, host, account, ioc, link, notebook_query, agent_batch or proposal.';
