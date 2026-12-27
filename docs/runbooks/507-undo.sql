-- Undo migration 507 (backlog 8c1cd095): restore 486's
-- `epigraph_edges_record_public_restatement()` byte for byte, and take back the
-- comment on `public_restatement_log.application_name`. A record that fails is
-- then reported as 486 reported it. Which links are recorded does not change.
--
-- WHAT IT LEAVES: the table, its rows, the triggers, the function's owner and
-- grants, and 507's `_sqlx_migrations` row, so `epigraph-migrate` does not run
-- 507 again. To put it back, apply the file by hand:
--   psql -v ON_ERROR_STOP=1 -1 -f migrations/507_restatement_log_quiet_failure.sql
--
-- ORDER: before or after `486-undo.sql`, which drops the function whichever
-- body it has. Where that has run, this changes nothing: it does not create the
-- function again.
--
-- Refuses (55000, nothing changed) over any body but 507's or 486's: a later
-- migration re-stated the function, and it is undone first.
--
-- Run on the migration (superuser) DSN, with `psql -v ON_ERROR_STOP=1`. One
-- transaction, idempotent.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE v_body text;
BEGIN
    SELECT md5(p.prosrc) INTO v_body FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_record_public_restatement()');
    IF v_body IS NULL THEN
        RAISE NOTICE '507-undo: epigraph_edges_record_public_restatement() is absent; nothing to '
                     'restore.';
        RETURN;
    END IF;
    IF v_body NOT IN ('3f461b36996f0da31f77aa9d7ff58d6c', 'ce7dbd343bba0e6da549683acd86295f') THEN
        RAISE EXCEPTION '507-undo: epigraph_edges_record_public_restatement (prosrc md5 %) is '
                        'neither 507''s body nor 486''s: a later migration re-stated it. Undo '
                        'that migration first; nothing was changed', v_body
              USING ERRCODE = '55000';
    END IF;

    EXECUTE $create$
CREATE OR REPLACE FUNCTION public.epigraph_edges_record_public_restatement()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE sg uuid; sv text; tg uuid; tv text;
BEGIN
    -- One scan for both ends, so the row policy is set up once.
    SELECT (array_agg(c.owner_group_id) FILTER (WHERE c.id = NEW.source_id))[1],
           (array_agg(c.visibility::text) FILTER (WHERE c.id = NEW.source_id))[1],
           (array_agg(c.owner_group_id) FILTER (WHERE c.id = NEW.target_id))[1],
           (array_agg(c.visibility::text) FILTER (WHERE c.id = NEW.target_id))[1]
      INTO sg, sv, tg, tv
      FROM public.claims c WHERE c.id IN (NEW.source_id, NEW.target_id);
    IF sv IS NULL OR tv IS NULL OR (sv = 'public') = (tv = 'public') THEN
        RETURN NULL;
    END IF;
    -- The block (a subtransaction) is entered only for a row to record. The
    -- link stands whatever happens to its record.
    BEGIN
        INSERT INTO public.public_restatement_log
            (operation, edge_id, relationship, source_claim, target_claim, private_end,
             private_owner_group_id, public_owner_group_id, writer_agent, db_role,
             application_name)
        VALUES
            (CASE TG_OP WHEN 'INSERT' THEN 'insert' ELSE 'repoint' END,
             NEW.id, NEW.relationship, NEW.source_id, NEW.target_id,
             CASE WHEN sv = 'public' THEN 'target' ELSE 'source' END,
             CASE WHEN sv = 'public' THEN tg ELSE sg END,
             CASE WHEN sv = 'public' THEN sg ELSE tg END,
             public.epigraph_principal_id(), session_user,
             NULLIF(pg_catalog.current_setting('application_name', true), ''));
    EXCEPTION WHEN OTHERS THEN
        -- LOG goes to the server log, not to the client. No id, no message.
        RAISE LOG 'epigraph: public_restatement_log: one row was not recorded (SQLSTATE %)',
                  SQLSTATE;
    END;
    RETURN NULL;
END $$;
    $create$;

    IF to_regclass('public.public_restatement_log') IS NOT NULL THEN
        COMMENT ON COLUMN public.public_restatement_log.application_name IS NULL;
    END IF;
END $do$;
COMMIT;
