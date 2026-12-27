-- 507: a restatement record that fails stays out of the writer's session and
-- leaves the statement's text out of the server log (backlog 8c1cd095, a
-- follow-up of 486).
--
-- WHAT IT CHANGES: `epigraph_edges_record_public_restatement()` (486), in two
-- places; the rows it records are the same.
--   * It reports a dropped record with a WARNING, not a LOG. A WARNING sorts
--     below `log_min_error_statement` at its default, `error`, so the
--     statement's text does not follow it in the server log; a LOG sorts above.
--     The message names the SQLSTATE and no id. Its CONTEXT line names the
--     functions it ran in and, for a link written from inside PL/pgSQL, that
--     statement.
--   * It runs with `client_min_messages = error`, so a dropped record tells the
--     client nothing, whatever the session has set.
-- It also describes the column `application_name`: free text the client sets.
--
-- WHAT STAYS AS 486 MADE IT: the table, its rows and grants, the two triggers,
-- and the function's owner and grants (CREATE OR REPLACE keeps both). It still
-- refuses nothing: whichever record of a transaction fails, its link is
-- written. A cancel is no failure of the record: a `statement_timeout` or a
-- cancel request that arrives while a link waits here ends that statement, as
-- it does anywhere else.
--
-- ONE SUBTRANSACTION PER RECORDED ROW, on purpose. A transaction that records
-- more than 64 rows outgrows a backend's subtransaction cache, and until it
-- ends other sessions' large scans of `edges` run slower (reads by index showed
-- no such change). Signing an edge already costs a savepoint each
-- (`insert_attested_conn`). The cheaper shapes give up more:
--   * a block for a transaction's first row only: a later row that fails (a
--     dropped grant, a full disk, a constraint) would refuse its link;
--   * one write at COMMIT: a trigger there sees one link at a time, so the list
--     would have to live in a setting, which the writing session can change, or
--     in a table, whose write can fail the same way.
--
-- PRECONDITION: the function's body is 486's or already this one, else 55000
-- and nothing changes: another migration re-stated it. Where `486-undo.sql` has
-- taken the function out, this file changes nothing and leaves it out.
--
-- LOCKS: none on `edges` or `claims`, so it waits for no writer of a link.
-- `lock_timeout` is 3 s for the column's comment: on 55P03 re-run.
--
-- DEPLOY ORDER: after 486, in the same run or a later one; none against the
-- binaries. Undo: `docs/runbooks/507-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE v_body text;
BEGIN
    SELECT md5(p.prosrc) INTO v_body FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_record_public_restatement()');
    IF v_body IS NULL THEN
        RAISE WARNING '507: epigraph_edges_record_public_restatement() is absent (486 was undone); '
                      'nothing to change.';
        RETURN;
    END IF;
    IF v_body NOT IN ('ce7dbd343bba0e6da549683acd86295f', '3f461b36996f0da31f77aa9d7ff58d6c') THEN
        RAISE EXCEPTION '507: epigraph_edges_record_public_restatement (prosrc md5 %) is not the '
                        'body this file replaces: another migration re-stated it. Nothing was '
                        'changed', v_body
              USING ERRCODE = '55000';
    END IF;

    EXECUTE $create$
CREATE OR REPLACE FUNCTION public.epigraph_edges_record_public_restatement()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET client_min_messages = error AS $$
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
    -- The block (a subtransaction) is entered only for a row to record, and for
    -- every such row: outside it, a record that fails would refuse the link.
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
        -- WARNING, not LOG: the server log then leaves out the statement's
        -- text. No id and no SQLERRM, which can quote a row.
        RAISE WARNING 'epigraph: public_restatement_log: one row was not recorded (SQLSTATE %)',
                      SQLSTATE;
    END;
    RETURN NULL;
END $$;
    $create$;

    IF to_regclass('public.public_restatement_log') IS NOT NULL THEN
        COMMENT ON COLUMN public.public_restatement_log.application_name IS
            'The session''s application_name: free text chosen by the client, so a hint, not an identity. '
            'NULL when empty.';
    END IF;
END $do$;
