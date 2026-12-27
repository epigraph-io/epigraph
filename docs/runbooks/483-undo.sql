-- Undo migration 483 (drop_analyses_input_evidence_ids): put the column
-- `analyses.input_evidence_ids` back as 001 declared it, EMPTY in every row.
--
-- EFFECT: a binary from before the release that stopped using the column can
-- file and read analyses again. The arrays' values are NOT restored; the copy
-- saved before 483 is the only one. Such a binary reports the array together
-- with the `interpreted_by` edges, so with the arrays empty it reports every
-- input that has an evidence link with no end date, and no longer reports:
--   * an input whose link was retired, or has an end date;
--   * a claim named as an input: its edge stands, but the edge half of the read
--     takes evidence only;
--   * a reference to a row that no longer existed.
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
