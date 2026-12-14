-- ===================================================================
-- 422-undo.sql: take migration 422 (the `analysis` BBA slot kind and the
-- promotion's BBA move definer) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- READ FIRST: roll the binaries back to a build without 422's code BEFORE
-- running this. A 422 binary writes `analysis` slots (refused 23514 once
-- 372's check is back) and calls `epigraph_promote_hypothesis_bbas` on every
-- promotion (42883 once it is dropped: every promotion answers 500 and rolls
-- back).
--
-- This undo REFUSES (55000, nothing changed) while any row sits on an
-- `analysis` slot: such a row cannot go back to the agent's unslotted key
-- without colliding with that agent's other analyses on the same frame.
-- Count them, and decide per hypothesis which one row each agent keeps:
--   SELECT claim_id, frame_id, source_agent_id, count(*)
--     FROM public.mass_functions WHERE slot_kind = 'analysis'
--    GROUP BY 1, 2, 3;
--
-- Run it BEFORE `372-undo.sql` (that undo restores 267's kind list and
-- would refuse an `analysis` row as well).
--
-- WHAT IT DOES: drops `epigraph_promote_hypothesis_bbas(uuid)`, re-creates
-- `mass_functions_slot_shape` with 372's kind list and puts back 372's
-- `slot_kind` column comment. BBAs a promotion moved stay on
-- `research_validity` (they were moved, not copied; that is the frame a
-- promoted hypothesis's readers read).
--
-- WHAT IT LEAVES: 422's `_sqlx_migrations` row; delete it as well if 422 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 422;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    n bigint;
BEGIN
    SELECT count(*) INTO n FROM public.mass_functions WHERE slot_kind = 'analysis';
    IF n > 0 THEN
        RAISE EXCEPTION '422-undo: % mass_functions row(s) sit on an analysis slot; '
                        'decide which row each agent keeps first', n
            USING ERRCODE = '55000';
    END IF;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_promote_hypothesis_bbas(uuid);

ALTER TABLE public.mass_functions
    DROP CONSTRAINT IF EXISTS mass_functions_slot_shape,
    ADD CONSTRAINT mass_functions_slot_shape CHECK (
        (slot_kind IS NULL) = (slot_id IS NULL)
        AND (slot_kind IS NULL
             OR slot_kind IN ('edge', 'evidence', 'assessment', 'dedup_moved'))
        AND (slot_kind IS NULL OR perspective_id IS NULL));

COMMENT ON COLUMN public.mass_functions.slot_kind IS
    'What keys this BBA besides (claim, frame, source agent) when it is not a '
    'perspective''s: ''edge'' (slot_id = the edge''s id; the edge factor), '
    '''evidence'' (slot_id = the evidence row''s id; the DS evidence auto-wire), '
    '''assessment'' (slot_id = the owner''s derived assessment slot; '
    '/claims/:id/assess) or ''dedup_moved'' (slot_id = the duplicate claim''s '
    'id; a dedup repair moved this unslotted row onto its canonical past a '
    'retracted row holding its key, migration 372). NULL for every other row. '
    'Never set together with perspective_id. Migration 267.';

COMMIT;
