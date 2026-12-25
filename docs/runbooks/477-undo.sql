-- Undo migration 477 (evidence under a sealed claim): drop the EVS01 and EVS02
-- triggers and their functions.
--
-- READ FIRST: the undo lifts the rule, so the database no longer keeps new
-- plaintext evidence out of a sealed claim's own group. No binary needs rolling back.
--
-- Rows are never touched: 477 changed none, and this changes none.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent.
-- 477's `_sqlx_migrations` row stays; re-introducing the guards is a NEW
-- migration, never a re-run of 477.
--
-- PRECONDITION: each live trigger function body must be 477's (or already
-- absent), else this refuses 55000 and changes nothing. A later migration that
-- re-states a function is undone first, so this never drops a newer guard.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_fn  text;
    v_md5 text;
    v_got text;
BEGIN
    FOR v_fn, v_md5 IN VALUES
        ('epigraph_evidence_under_seal_guard', '13bd101217c687985d03dcda6ca1c21a'),
        ('epigraph_sealed_claim_owner_guard', 'd1af269ea6a1fd925f9b40f9bd96b79a')
    LOOP
        SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure('public.' || v_fn || '()');
        IF v_got IS NOT NULL AND v_got IS DISTINCT FROM v_md5 THEN
            RAISE EXCEPTION '477-undo: % (prosrc md5 %) is not 477''s body: a later migration '
                            're-stated it. Undo that migration first; nothing was changed',
                            v_fn, v_got
                  USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

DROP TRIGGER IF EXISTS sealed_claim_owner_guard ON public.claims;
DROP TRIGGER IF EXISTS evidence_under_seal_guard ON public.evidence;
DROP FUNCTION IF EXISTS public.epigraph_sealed_claim_owner_guard();
DROP FUNCTION IF EXISTS public.epigraph_evidence_under_seal_guard();

COMMIT;
