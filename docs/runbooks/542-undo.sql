-- Undo migration 542 (matcher_words_of_sealed_claims): drop its trigger and
-- function.
--
-- READ FIRST: the database then stores the verifier's words about a sealed claim
-- when a run hands them over. A binary built with 542 still clears the words that
-- are there when it seals, and still offers no sealed claim to the matcher. No
-- binary needs rolling back.
--
-- No row is changed: words that 542 or a seal cleared do not come back.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. 542's
-- `_sqlx_migrations` row stays; re-introducing the trigger is a NEW migration.
--
-- PRECONDITION: the live body is 542's (or already absent), else this refuses
-- 55000 and changes nothing: a later migration that re-stated it is undone first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_match_candidate_sealed_words()');
    IF v_got IS NOT NULL AND v_got IS DISTINCT FROM '213cbd5b155caafcabbc18f326b87e28' THEN
        RAISE EXCEPTION '542-undo: epigraph_match_candidate_sealed_words (prosrc md5 %) is not '
                        '542''s body: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS match_candidate_sealed_words ON public.match_candidates;
DROP FUNCTION IF EXISTS public.epigraph_match_candidate_sealed_words();

COMMIT;
