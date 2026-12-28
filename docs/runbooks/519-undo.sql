-- Undo migration 519 (ledger_rows_of_sealed_claims): restore 421's
-- `epigraph_provenance_log_append_only()` body, under which an UPDATE of
-- `provenance_log` may change only the tenancy columns, and drop the trigger
-- that calls it on INSERT (that body refuses one).
--
-- ORDER:
--   1. unseal the claims whose ledger rows are sealed, while the binary built
--      with 519 still runs: an older one does not restore those rows;
--   2. roll the binary back (one built with 519 cannot seal a claim that has
--      ledger rows without it);
--   3. this file;
--   4. docs/runbooks/421-undo.sql, if 421 is undone too.
--
-- REFUSES (55000, nothing changed) while a ledger row is in its sealed form:
-- under 421's body no unseal could restore it. Step 1 was not done, or not for
-- every claim. To list them:
--   SELECT p.record_type, p.record_id, count(*) FROM provenance_log p
--    WHERE p.content_hash = sha256(convert_to('[sealed:x' || replace(p.id::text, '-', '')
--                                             || ']', 'UTF8'))
--    GROUP BY 1, 2;
-- That reads the whole table once, and so does this file. SHARE ROW EXCLUSIVE
-- keeps a seal from adding such a row meanwhile; ledger writers wait for it,
-- readers do not.
--
-- Leaves 519's `_sqlx_migrations` row: re-introducing the rule is a NEW
-- migration, never a re-run of 519.
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. CREATE OR
-- REPLACE keeps the function's owner, its ACL and 421's trigger.
--
-- PRECONDITION: the live body is 519's (or already 421's), else this refuses
-- 55000: a later migration re-stated the function, and it is undone first.
--
-- The `security_events` rows 519's body wrote stay.
BEGIN;
SET LOCAL lock_timeout = '3s';
LOCK TABLE public.provenance_log IN SHARE ROW EXCLUSIVE MODE;

DO $$
DECLARE
    v_got    text;
    v_sealed bigint;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_provenance_log_append_only()');
    IF v_got IS DISTINCT FROM 'ad266e1b9885e8b546aba15cc6a6d7be'
       AND v_got IS DISTINCT FROM '245fcedf9fc0145e0c598338d1e7b034' THEN
        RAISE EXCEPTION '519-undo: epigraph_provenance_log_append_only (prosrc md5 %) is neither '
                        '519''s body nor 421''s: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
    SELECT count(*) INTO v_sealed FROM public.provenance_log p
     WHERE p.content_hash = sha256(convert_to('[sealed:x' || replace(p.id::text, '-', '')
                                              || ']', 'UTF8'));
    IF v_sealed > 0 THEN
        RAISE EXCEPTION '519-undo: % provenance_log rows are in their sealed form, and no unseal '
                        'could restore them under 421''s body. Unseal their claims first; '
                        'nothing was changed', v_sealed
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS provenance_log_not_sealed_at_insert ON public.provenance_log;

CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_append_only() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'provenance_log is append-only: DELETE is prohibited'
            USING ERRCODE = 'P0001';
    END IF;
    IF (to_jsonb(NEW) - ARRAY['owner_group_id', 'visibility', 'co_owner_group_id',
                              'tenancy_basis'])
       IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['owner_group_id', 'visibility', 'co_owner_group_id',
                              'tenancy_basis']) THEN
        RAISE EXCEPTION 'provenance_log is append-only: an UPDATE may change only the '
                        'tenancy columns (migration 421)'
            USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END $$;

COMMENT ON FUNCTION public.epigraph_provenance_log_append_only() IS NULL;

COMMIT;
