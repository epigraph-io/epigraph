-- 530: an UPDATE of an edge checks only what it changes (backlog 75d6dd3c, a
-- part of it).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `edges_validate_refs` (001) looks up both ends of an edge on every INSERT and
-- every UPDATE, as the session that writes. An UPDATE that touches neither end
-- (ending an edge with `valid_to`, editing `properties`) is then refused
-- (23503, "references nonexistent") whenever one end has no row the session
-- reads: the row is gone, or row security hides it. An edge's own policies
-- already decide who may change it, and nothing about its ends is in question.
--
-- ===================================================================
-- 2. THE RULE
-- ===================================================================
--
--   * INSERT: both ends are checked, as before.
--   * UPDATE: an end is checked when its id or its type changes.
--   * UPDATE that changes the edge's audience (`visibility`, `owner_group_id`,
--     `co_owner_group_id`), whoever changes it: both ends are checked, as
--     before.
--
-- The third line is there because the audience is computed from both ends
-- (`epigraph_edges_tenancy`, and the re-meets that follow a claim or another
-- node), and `epigraph_node_tenancy` answers "public" for an end that has no
-- row. Without it, a private edge whose private end was deleted would lose that
-- end's group the next time its audience is computed: the refusal is what keeps
-- the edge as narrow as it was. So the re-meets that skip an edge with a
-- dangling end (258, 260, 284, 426, 472, 476, the tenancy backfill) are still
-- right to skip it.
--
-- What cannot happen: an UPDATE that gives an edge an end that does not exist,
-- or that the session does not read. Every new (id, type) is checked. An edge
-- whose unchanged end is gone was in that state before the UPDATE.
--
-- What does not change: the lookup stays SECURITY INVOKER, so attaching an edge
-- to a row still needs a session that reads the row; the trigger, its name (it
-- sorts last of the BEFORE ROW triggers of `edges`, so it sees the audience
-- they computed) and `validate_edge_reference`. `INSERT .. ON CONFLICT DO
-- UPDATE` runs the INSERT check first, so it still checks both ends.
--
-- ===================================================================
-- 3. LOCKS, ORDER, UNDO
-- ===================================================================
--
-- PRECONDITION: the function's body is 001's or already this one, else 55000
-- and nothing changes.
--
-- LOCKS: none on `edges`; one catalog row, so it takes no measurable time at
-- any table size. No row is read or changed.
--
-- DEPLOY ORDER: none, against the binaries. Undo: `docs/runbooks/530-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE v_body text;
BEGIN
    SELECT md5(p.prosrc) INTO v_body FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.trigger_validate_edge_refs()');
    IF v_body IS NULL OR v_body NOT IN ('a5191bde7e69610743949890fb4f7495',
                                        '2ee29c855258eab0de815b9a25d4d950') THEN
        RAISE EXCEPTION '530: trigger_validate_edge_refs() (prosrc md5 %) is neither 001''s body '
                        'nor 530''s: another migration re-stated it. Nothing was changed', v_body
              USING ERRCODE = '55000';
    END IF;
END $do$;

-- The path is 271's: `validate_edge_reference` lives in `public` and pins none.
CREATE OR REPLACE FUNCTION public.trigger_validate_edge_refs()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    -- INSERT checks both ends.
    v_source boolean := true;
    v_target boolean := true;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        -- A changed audience is computed from both ends, and an end with no row
        -- counts as public there: check both. OLD is read on UPDATE only.
        IF (NEW.visibility, NEW.owner_group_id, NEW.co_owner_group_id)
               IS NOT DISTINCT FROM
           (OLD.visibility, OLD.owner_group_id, OLD.co_owner_group_id) THEN
            v_source := (NEW.source_id, NEW.source_type)
                            IS DISTINCT FROM (OLD.source_id, OLD.source_type);
            v_target := (NEW.target_id, NEW.target_type)
                            IS DISTINCT FROM (OLD.target_id, OLD.target_type);
        END IF;
    END IF;

    IF v_source AND NOT validate_edge_reference(NEW.source_id, NEW.source_type) THEN
        RAISE EXCEPTION 'Edge source references nonexistent % with id %',
            NEW.source_type, NEW.source_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF v_target AND NOT validate_edge_reference(NEW.target_id, NEW.target_type) THEN
        RAISE EXCEPTION 'Edge target references nonexistent % with id %',
            NEW.target_type, NEW.target_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION public.trigger_validate_edge_refs() IS
    'Both ends of a new edge exist for the writing session (001). An UPDATE checks the ends it '
    'changes, and both when it changes the edge''s audience (530).';
