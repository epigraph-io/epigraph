-- Undo migration 483 (drop_analyses_input_evidence_ids): put the column
-- `analyses.input_evidence_ids` back as 001 declared it, EMPTY in every row.
--
-- EFFECT: a binary from before the release that stopped using the column can
-- file and read analyses again. Such a binary reports the array together with
-- the `interpreted_by` edges, so every linked input is still reported. What
-- the arrays held is not restored: 483 refused to drop a reference to an
-- existing row that had no edge, so only references to rows that no longer
-- existed are gone.
--
-- ORDER: run it BEFORE rolling the binary back. It shares no object with any
-- other undo. A newer binary runs the same with the column and without it.
-- The column comes back as the table's last one; no statement depends on that.
--
-- Run on the migration DSN (the table's owner). Idempotent. 483's
-- `_sqlx_migrations` row stays: dropping the column again is a NEW migration.
BEGIN;
SET LOCAL lock_timeout = '3s';

ALTER TABLE public.analyses
    ADD COLUMN IF NOT EXISTS input_evidence_ids uuid[] DEFAULT '{}'::uuid[];

COMMIT;
