-- ===================================================================
-- 372-undo.sql: take migration 372 (the `dedup_moved` BBA slot kind) back
-- out, in ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: a dedup repair run by a binary with 372's code moves a
-- duplicate's live BBA onto its canonical on the slot ('dedup_moved',
-- <duplicate id>). 267's check refuses that kind, so this undo REFUSES
-- (55000, nothing changed) while any such row exists. Put those rows back
-- first by un-marking each dedup that made them (the un-mark restores a
-- re-keyed row to its original key on the duplicate):
--   SELECT DISTINCT slot_id AS duplicate, claim_id AS canonical
--     FROM public.mass_functions WHERE slot_kind = 'dedup_moved';
-- and roll the binaries back to a build without 372's code BEFORE running
-- this: with 267's check back, a 372 binary's dedup that would re-key a
-- row is refused (23514) and its repair rolls back.
--
-- Run it BEFORE `267-undo.sql` (267's undo would read a `dedup_moved` row as
-- an evidence slot).
--
-- WHAT IT DOES: drops 372's `mass_functions_one_live_unslotted_per_source`
-- index, re-creates `mass_functions_slot_shape` with 267's kind list
-- ('edge', 'evidence', 'assessment') and puts back 267's `slot_kind` column
-- comment. Like 372 it holds ACCESS EXCLUSIVE on `mass_functions` through
-- the check's full-table scan.
--
-- WHAT IT LEAVES: 372's `_sqlx_migrations` row; delete it as well if 372 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 372;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    n bigint;
BEGIN
    SELECT count(*) INTO n FROM public.mass_functions WHERE slot_kind = 'dedup_moved';
    IF n > 0 THEN
        RAISE EXCEPTION '372-undo: % mass_functions row(s) sit on a dedup_moved slot; '
                        'un-mark the dedups that moved them first', n
            USING ERRCODE = '55000';
    END IF;
END $$;

DROP INDEX IF EXISTS public.mass_functions_one_live_unslotted_per_source;

ALTER TABLE public.mass_functions
    DROP CONSTRAINT IF EXISTS mass_functions_slot_shape,
    ADD CONSTRAINT mass_functions_slot_shape CHECK (
        (slot_kind IS NULL) = (slot_id IS NULL)
        AND (slot_kind IS NULL OR slot_kind IN ('edge', 'evidence', 'assessment'))
        AND (slot_kind IS NULL OR perspective_id IS NULL));

COMMENT ON COLUMN public.mass_functions.slot_kind IS
    'What keys this BBA besides (claim, frame, source agent) when it is not a '
    'perspective''s: ''edge'' (slot_id = the edge''s id; the edge factor), '
    '''evidence'' (slot_id = the evidence row''s id; the DS evidence auto-wire) '
    'or ''assessment'' (slot_id = the owner''s derived assessment slot; '
    '/claims/:id/assess). NULL for every other row. Never set together with '
    'perspective_id. Migration 267.';

COMMIT;
