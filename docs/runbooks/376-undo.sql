-- ===================================================================
-- 376-undo.sql: take migration 376 (audited operator corrections of a
-- papers row) back out, in ONE transaction, on the migration (superuser)
-- DSN.
--
-- READ FIRST. No binary calls 376's definers, so the undo has no binary
-- ordering of its own. The undo destroys the audit trail with the tables, so
-- it REFUSES, changing nothing, while `paper_correction_audit` holds a row.
-- Export the rows first, for example
--   \copy (SELECT * FROM paper_correction_audit ORDER BY at, id) TO 'paper_correction_audit.csv' CSV HEADER
-- then, in one session on this DSN, `DELETE FROM paper_key_unresolved;
-- DELETE FROM paper_correction_audit;` and run this file.
--
-- WHAT IT DOES: drops the definers `epigraph_correct_paper_doi`,
-- `epigraph_mark_paper_key_unresolved` and `epigraph_correct_paper_metadata`,
-- the tables `paper_key_unresolved`
-- and `paper_correction_audit`.
--
-- WHAT IT LEAVES: every `papers` row as it stands (a corrected key, title
-- or journal stays corrected) and 376's `_sqlx_migrations` row, so the migrator never runs
-- 376 again: re-introducing it is a NEW migration. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_n bigint;
BEGIN
    IF to_regclass('public.paper_correction_audit') IS NOT NULL THEN
        EXECUTE 'SELECT count(*) FROM public.paper_correction_audit' INTO v_n;
        IF v_n > 0 THEN
            RAISE EXCEPTION 'epigraph 376 undo: paper_correction_audit holds % audit rows, '
                            'which the undo would destroy; nothing was changed', v_n
                USING ERRCODE = '55000',
                      HINT = 'Export them, delete them (and every paper_key_unresolved '
                             'row) on this DSN, then re-run (see the header of this file).';
        END IF;
    END IF;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_correct_paper_doi(uuid, text, text);
DROP FUNCTION IF EXISTS public.epigraph_mark_paper_key_unresolved(uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_correct_paper_metadata(uuid, text, text, text);
DROP TABLE IF EXISTS public.paper_key_unresolved;
DROP TABLE IF EXISTS public.paper_correction_audit;

COMMIT;
