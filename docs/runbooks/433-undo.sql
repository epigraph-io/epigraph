-- Undo migration 433 (claim_versions_frozen): drop the CVF01 trigger and its
-- function, and give the application role back its INSERT on
-- `claim_versions`.
--
-- READ FIRST: no binary needs rolling back. A binary built with 433 issues no
-- version INSERT, so after the undo the table simply stays without new rows
-- until a binary that writes them is deployed. A binary from before 433
-- writes its version row again once this undo has run.
--
-- Rows are never touched: 433 deleted none, and this adds none.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent.
-- 433's `_sqlx_migrations` row stays; re-introducing the freeze is a NEW
-- migration, never a re-run of 433.
--
-- PRECONDITION: the live trigger function body must be 433's (or already
-- absent: the undo is idempotent), else this refuses 55000 and changes
-- nothing. A later migration that re-states the function is undone first, so
-- this never silently drops a newer guard.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claim_versions_frozen()');
    IF v_got IS NOT NULL AND v_got IS DISTINCT FROM 'ea4be01c974539a6ff1d70645cf12356' THEN
        RAISE EXCEPTION '433-undo: epigraph_claim_versions_frozen (prosrc md5 %) is not 433''s '
                        'body: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS claim_versions_frozen ON public.claim_versions;
DROP FUNCTION IF EXISTS public.epigraph_claim_versions_frozen();

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT INSERT ON public.claim_versions TO epigraph_app';
    END IF;
END $$;

COMMENT ON TABLE public.claim_versions IS NULL;

COMMIT;
