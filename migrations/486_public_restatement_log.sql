-- 486: record a new restatement link between a public claim and a group's
-- claim (backlog 8c1cd095, first step: the record only).
--
-- WHAT IT ADDS
--   * `public_restatement_log`: one row per restatement link (`decomposes_to`
--     or `derived_from`, in any letter case) written between two claims of
--     which exactly one is public. It holds ids, the link's type, which end is
--     the group's, the two owners, and who wrote it: the session principal, the
--     login role and `application_name`, a free text the client sets. Never
--     content.
--   * `epigraph_edges_record_public_restatement()` and two AFTER ROW triggers
--     on `edges` that fill it: one on INSERT, one on an UPDATE that moves an
--     end or changes the type (a re-point writes a new link too).
--
-- WHAT IT DOES NOT DO
--   * It refuses nothing and changes no row but its own. A recording that
--     fails (the INSERT into the table, whichever row of a transaction it is)
--     is dropped, and the link is written all the same. A cancel is no failure
--     of the record: a `statement_timeout` or a cancel request that arrives
--     while a link waits here ends that statement, as it does anywhere else.
--   * A dropped record tells the client nothing, at any `client_min_messages`:
--     the function sets its own. The server log gets a WARNING that names the
--     SQLSTATE and no id, with its CONTEXT: the functions it ran in and, for a
--     link written from inside PL/pgSQL, that statement. A WARNING
--     sorts below `log_min_error_statement` at its default, `error`, so the
--     statement's text does not follow it; a LOG would sort above.
--   * It answers nobody. The application role holds no privilege on the table,
--     no route or tool reads it, and the function returns NULL. Read it on the
--     maintenance DSN (`docs/tenancy.md`, "The restatement log").
--   * It decides nothing: whether such a link is one day refused, warned about
--     or only counted stays open. This is the measurement for that choice.
--
-- WHAT A ROW MEANS
--   * The types are `RESTATEMENT_EDGE_TYPES` in epigraph-db's
--     repos/privatization.rs, the ones the post-apply rescan follows, and
--     "one end public" is the rescan's question too. A test compares the lists.
--   * `private_end` is 'source' or 'target'. Both `decomposes_to` and
--     `derived_from` are recorded in both directions, as the rescan reads them.
--     A group's note derived from a public claim is therefore a row as well
--     ('source' of a `derived_from`): filter on it when reading.
--   * The ends are read when the statement writes the link. A claim that is
--     re-tenanted later leaves its row as it was written, and re-tenanting
--     alone adds none: the rescan answers for links older than the change.
--   * Two ends private to two different groups are not recorded: neither is
--     public. Nor are links written before 486.
--
-- COST. The WHEN clauses run first, on the row alone. A link one of whose ends
-- is a group's is always stored `visibility = 'group'` (413's
-- `epigraph_edges_tenancy`, which fires BEFORE), so a link between public
-- claims, and any other relationship, never calls the function. A call is one
-- primary-key scan of `claims` for the two ends, and one INSERT when exactly
-- one end is public: 0.05 to 0.5 ms on a throwaway database, for a link that
-- takes 1 to 2 ms to write.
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
-- The table has no index but its key: it is written often and read by hand.
--
-- No foreign key: a row outlives its link and its claims, and a key would add a
-- lock on both claims to every recorded write.
--
-- LOCKS: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `edges`, waits for open
-- writers and blocks new ones until this commits; nothing is scanned.
-- `lock_timeout` is 3 s: on 55P03 re-run.
--
-- DEPLOY ORDER: none; no binary reads or needs it. It re-states no function and
-- depends on no migration after 450.
--
-- Undo: `docs/runbooks/486-undo.sql`. It keeps the table; this file can then be
-- run again, and goes on with the table and rows it finds.

SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS public.public_restatement_log (
    id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    recorded_at            timestamptz NOT NULL DEFAULT now(),
    operation              text NOT NULL CHECK (operation IN ('insert', 'repoint')),
    edge_id                uuid NOT NULL,
    relationship           text NOT NULL,
    source_claim           uuid NOT NULL,
    target_claim           uuid NOT NULL,
    private_end            text NOT NULL CHECK (private_end IN ('source', 'target')),
    private_owner_group_id uuid NOT NULL,
    public_owner_group_id  uuid NOT NULL,
    writer_agent           uuid,
    db_role                text NOT NULL,
    application_name       text
);

COMMENT ON TABLE public.public_restatement_log IS
    'Migration 486: one row per decomposes_to / derived_from link written between two claims of '
    'which exactly one was public at that moment. Ids and owners only, never content. Written by '
    'the triggers edges_record_public_restatement and edges_record_public_restatement_repoint; '
    'nothing reads it but a maintenance session. Maintenance only: it names a group''s claims. '
    'No foreign key: a row outlives its link.';
COMMENT ON COLUMN public.public_restatement_log.writer_agent IS
    'The session principal (epigraph_principal_id()); NULL on an unstamped session.';
COMMENT ON COLUMN public.public_restatement_log.application_name IS
    'The session''s application_name: free text chosen by the client, so a hint, not an identity. '
    'NULL when empty.';
COMMENT ON COLUMN public.public_restatement_log.db_role IS
    'The login role (session_user), which tells the application''s writes from maintenance ones.';

-- 077's default privileges hand the application role DML on a new table: taken
-- back here, all of it.
REVOKE ALL ON public.public_restatement_log FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'REVOKE ALL ON public.public_restatement_log FROM epigraph_maintenance';
        EXECUTE 'GRANT SELECT, INSERT ON public.public_restatement_log TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; 486''s '
                     'public_restatement_log is reachable by its owner only.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.public_restatement_log FROM epigraph_app';
    END IF;
END $$;

-- AFTER ROW, so NEW is the row as every BEFORE trigger left it and row security
-- has admitted it. A definer because the writing session holds no privilege on
-- the table and may not read both ends. client_min_messages = error keeps the
-- WARNING below from the client.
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
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_record_public_restatement() FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_edges_record_public_restatement() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 486 definer '
                     'body stays owned by the migration runner.';
    END IF;
END $$;
COMMENT ON FUNCTION public.epigraph_edges_record_public_restatement() IS
    'Migration 486: records in public_restatement_log a restatement link between a public claim '
    'and a group''s claim. Refuses nothing and returns NULL.';

CREATE TRIGGER edges_record_public_restatement
    AFTER INSERT ON public.edges
    FOR EACH ROW
    WHEN (NEW.visibility = 'group'
          AND NEW.source_type = 'claim' AND NEW.target_type = 'claim'
          AND lower(NEW.relationship) IN ('decomposes_to', 'derived_from'))
    EXECUTE FUNCTION public.epigraph_edges_record_public_restatement();

CREATE TRIGGER edges_record_public_restatement_repoint
    AFTER UPDATE ON public.edges
    FOR EACH ROW
    WHEN ((OLD.source_id, OLD.source_type, OLD.target_id, OLD.target_type,
           lower(OLD.relationship))
          IS DISTINCT FROM
          (NEW.source_id, NEW.source_type, NEW.target_id, NEW.target_type,
           lower(NEW.relationship))
          AND NEW.visibility = 'group'
          AND NEW.source_type = 'claim' AND NEW.target_type = 'claim'
          AND lower(NEW.relationship) IN ('decomposes_to', 'derived_from'))
    EXECUTE FUNCTION public.epigraph_edges_record_public_restatement();
