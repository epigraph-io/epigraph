-- Undo migration 530 (backlog 75d6dd3c): restore 001's
-- `trigger_validate_edge_refs()` byte for byte, on the path 271 gave it. Every
-- UPDATE of an edge then checks both ends again, so ending or editing an edge
-- with an end the session does not read is refused (23503).
--
-- WHAT IT LEAVES: every row, the trigger, the function's owner and grants, and
-- 530's `_sqlx_migrations` row, so `epigraph-migrate` does not run 530 again.
-- To put it back, apply the file by hand:
--   psql -v ON_ERROR_STOP=1 -1 -f migrations/530_edge_update_checks_changed_ends.sql
--
-- ORDER: first undo any later migration that hides rows which edges name,
-- because edges of those rows cannot be ended while this body stands. 538 is one
-- (`events`): refused (55000) until `538-undo.sql` has run. Before
-- `271-undo.sql` when both run: that file unpins 001's body only, and leaves
-- 530's on its path. After it, this file pins the path again; that is safe.
--
-- Refuses (55000, nothing changed) over any body but 530's or 001's.
--
-- Run on the migration (superuser) DSN, with `psql -v ON_ERROR_STOP=1`. One
-- transaction, idempotent.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE v_body text;
BEGIN
    SELECT md5(p.prosrc) INTO v_body FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.trigger_validate_edge_refs()');
    IF v_body IS NULL OR v_body NOT IN ('a5191bde7e69610743949890fb4f7495',
                                        '2245f627060bd9d301f88bf701e4814d') THEN
        RAISE EXCEPTION '530-undo: trigger_validate_edge_refs() (prosrc md5 %) is neither 001''s body '
                        'nor 530''s: another migration re-stated it. Undo that migration first; nothing was changed', v_body
              USING ERRCODE = '55000';
    END IF;
    IF pg_catalog.to_regprocedure('public.epigraph_event_subjects_readable(jsonb, uuid[])')
       IS NOT NULL THEN
        RAISE EXCEPTION '530-undo: migration 538 is applied; run 538-undo.sql first; nothing was '
                        'changed' USING ERRCODE = '55000';
    END IF;
END $do$;

CREATE OR REPLACE FUNCTION public.trigger_validate_edge_refs()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NOT validate_edge_reference(NEW.source_id, NEW.source_type) THEN
        RAISE EXCEPTION 'Edge source references nonexistent % with id %',
            NEW.source_type, NEW.source_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF NOT validate_edge_reference(NEW.target_id, NEW.target_type) THEN
        RAISE EXCEPTION 'Edge target references nonexistent % with id %',
            NEW.target_type, NEW.target_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION public.trigger_validate_edge_refs() IS NULL;
COMMIT;
