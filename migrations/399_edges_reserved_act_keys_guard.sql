-- 399: the remaining reserved edge property keys are their owning act's
-- alone, in the database (backlog 9fbd69f7, follow-up of 69c78f9a).
--
-- ===================================================================
-- 1. WHY
--
-- `epigraph_db::RESERVED_EDGE_PROPERTIES` names the edge `properties` keys
-- only an act or the document ingest writes. Every application surface that
-- writes caller edge `properties` refuses a body carrying one (HTTP and MCP
-- edge create and patch, the relate and hierarchical routes, the staged
-- promote). Two of them already have a database refusal: `ingest_written`
-- (198/208's `edges_ingest_written_guard`) and `dedup` (369's
-- `edges_dedup_identity_guard`). The other five had none, so a writer that
-- skipped the application check (a later route, a workflow step, a tool on
-- the maintenance DSN, a raw INSERT or UPDATE) could write them:
--
--   * `supersede_act` marks a supersession's act edge
--     (`agent -AUTHORED-> claim`): the operator arming census counts it, and
--     the re-point cascades leave it on the claim it records. A forged one
--     credits an agent with a supersession it never made;
--   * `ingested_by`, `created_claim`, `ingest_authors` are the document
--     ingest's record of a claim (`paper -ingested_claim-> claim`). An ingest
--     record on a group-private claim is owned by that group, whose writers
--     could patch a convergence into a creation (`created_claim`), rewrite who
--     ingested it (`ingested_by`) or rewrite the primary authors the creating
--     ingest recorded (`ingest_authors`). 198 refuses a forged marker, but
--     not a rewrite of these values on a marked record;
--   * `ingested_by` and `replaces_author` on an author's
--     `agent -authored-> paper` edge are the ingest's record of who named a
--     pending author and of which name-derived author a replacement removed
--     (`PaperRepository::retracted_author_ids_conn` withholds the removed
--     author's credit on it).
--
-- ===================================================================
-- 2. THE GUARD (`edges_reserved_act_keys_guard`)
--
-- A SECURITY INVOKER BEFORE INSERT OR UPDATE row trigger on `edges`, on
-- 369's model, sharing no function with 198, 369 or any other guard. Its
-- WHEN clause fires it only for a row whose NEW `properties` carry one of
-- the five keys, so no other edge write runs any code.
--
-- A key is WRITTEN by an INSERT carrying it (any value, JSON null
-- included, on any relationship), or by an UPDATE that adds it or changes
-- its value. A written key is refused (SQLSTATE 42501) unless its owning act
-- declared itself with a transaction-local setting:
--
--   key              owning act's setting             the act's edge                 code
--   supersede_act    epigraph.supersede_act_edge      agent -AUTHORED-> claim        REK01
--   created_claim    epigraph.ingest_record_edge      paper -ingested_claim-> claim  REK02
--   ingest_authors   epigraph.ingest_record_edge      paper -ingested_claim-> claim  REK02
--   ingested_by      epigraph.ingest_record_edge      paper -ingested_claim-> claim  REK02
--                 or epigraph.ingest_authorship_edge  agent -authored-> paper        REK03
--   replaces_author  epigraph.ingest_authorship_edge  agent -authored-> paper        REK03
--
-- (`ingested_by` is refused REK03 on an `agent -authored-> paper` row, REK02
-- on any other.) Only these writers declare, each with set_config(..., true)
-- around its own INSERT inside a savepoint of its own, then clear it:
--
--   * `epigraph.supersede_act_edge`: the supersede act's act-edge INSERT
--     (`ClaimRepository::supersede_act_conn`; every supersede path reaches
--     it: REST, MCP `supersede_claim` and its `claims:admin` borrow, the
--     operator's `custodial-supersede`);
--   * `epigraph.ingest_record_edge`: the ingest record's writer
--     (`ClaimIngestRepository::record_signed_conn`; the document walk and the
--     operator's ingest-marker backfill call it);
--   * `epigraph.ingest_authorship_edge`: the document ingest's marked-edge
--     writer (`create_ingest_written_edge_if_absent_conn`), only when the
--     edge it writes is an author's `agent -authored-> paper` (so a key
--     smuggled into the walk's other marked edges is refused).
--
-- Like 369, the setting is the gate and the row's shape is not judged: the
-- owning acts write only their own shape, and a test fixture or an operator
-- repair can then still seed a keyed row of another shape (the re-point
-- cascades' tests do) by declaring the act.
--
-- MOVE ARM (act edges only). An UPDATE that keeps `supersede_act` at a
-- value naming a supersede path ('supersede_claim', 'custodial-supersede':
-- `epigraph_db::SUPERSEDE_ACT_TOOLS`) on a row it MOVES (any of
-- `source_id`, `source_type`, `target_id`, `target_type`, `relationship`
-- changed) is refused REK01 the same way: re-pointing an act edge onto
-- another claim or agent forges one as surely as an INSERT. Every re-point
-- cascade (supersede, dedup repair, consolidate) already excludes exactly
-- these rows (`properties->>'supersede_act' = ANY(SUPERSEDE_ACT_TOOLS)`), so
-- none is refused. The ingest keys get no move arm, because the operator's
-- `merge-papers` re-points a paper's ingest records keeping their values and
-- must pass. 198's guard drops the `ingest_written` marker from a row an
-- undeclared UPDATE moves, and the ingest record's read contract
-- (`ClaimIngestRepository`) reads only marked records, so a moved record
-- stops counting there. KNOWN GAP: two operator tools read `created_claim`
-- without the marker (the reciprocal-edges rule ranks a paper's record by
-- it to pick the paper whose publication date it uses; the ingest-marker
-- backfill skips a claim that already has a creating record), so an
-- undeclared re-point of a record onto another claim can still steer those
-- two operator heuristics.
--
-- Every other UPDATE passes: one that keeps the keys' values on a row it
-- does not move (a tenancy re-meet, a retraction, the countersign's label
-- write, a merge of other properties, the operator `merge-papers` re-point
-- of a paper's ingest records) or drops a key.
--
-- No privileged arm: the superuser and maintenance roles are refused like
-- the application role. KNOWN LIMIT: a database login can set any of the
-- settings itself, as it can write any row (the transaction-local settings
-- are not privileges). The guarantee is against every writer that does not
-- declare itself the owning act (HTTP, MCP, the staged promote, the workflow
-- executor, a maintenance tool, any later writer), not against a deliberate
-- forger holding a database login. The application layer still refuses the
-- keys first, so an application caller reads a 400 rather than this error.
--
-- Does not touch 391's `AUTHORED` source guard (backlog 5fb527c4, its own
-- function): that judges who an `AUTHORED` edge is FROM; this judges who may
-- write the `supersede_act` key at all.
--
-- Shape: plpgsql, SECURITY INVOKER, `SET search_path = pg_catalog, pg_temp`
-- (271's rule for trigger functions), every built-in schema-qualified.
-- EXECUTE revoked from PUBLIC (a trigger function needs none to fire). Not
-- re-owned (369's shape): as an invoker its owner decides no answer.
--
-- ===================================================================
-- 3. EXISTING ROWS
--
-- Untouched: the guard judges writes only. A row a writer forged before
-- this guard stays until an operator measures and retracts it
-- (migrations/README.md, 399, gives the queries).
--
-- ===================================================================
-- UNDO: docs/runbooks/399-undo.sql
--   DROP TRIGGER IF EXISTS edges_reserved_act_keys_guard ON public.edges;
--   DROP FUNCTION IF EXISTS public.epigraph_edges_reserved_act_keys_guard();
-- No rows, tables or policies change here.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_edges_reserved_act_keys_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    -- COALESCE: an unset setting reads NULL on a session that never set it
    -- (and '' on one that did), and a NULL here would admit the write.
    v_act boolean := COALESCE(
        pg_catalog.current_setting('epigraph.supersede_act_edge', true) = 'on', false);
    v_record boolean := COALESCE(
        pg_catalog.current_setting('epigraph.ingest_record_edge', true) = 'on', false);
    v_authorship boolean := COALESCE(
        pg_catalog.current_setting('epigraph.ingest_authorship_edge', true) = 'on', false);
    v_key text;
BEGIN
    FOREACH v_key IN ARRAY ARRAY['supersede_act', 'created_claim', 'ingest_authors',
                                 'ingested_by', 'replaces_author'] LOOP
        -- Not carried, or kept at its value by an UPDATE: not written.
        CONTINUE WHEN NOT COALESCE(NEW.properties ? v_key, false);
        CONTINUE WHEN TG_OP = 'UPDATE'
                  AND COALESCE(OLD.properties ? v_key, false)
                  AND (NEW.properties -> v_key) IS NOT DISTINCT FROM (OLD.properties -> v_key);
        IF v_key = 'supersede_act' AND NOT v_act THEN
            RAISE EXCEPTION 'REK01: properties.supersede_act is reserved for the AUTHORED edge '
                            'a supersession writes (supersede_claim, custodial-supersede); '
                            'nothing was written'
                USING ERRCODE = '42501';
        ELSIF v_key IN ('created_claim', 'ingest_authors') AND NOT v_record THEN
            RAISE EXCEPTION 'REK02: properties.% is reserved for the ingest record '
                            '(paper -ingested_claim-> claim) the document ingest writes; '
                            'nothing was written', v_key
                USING ERRCODE = '42501';
        ELSIF v_key = 'ingested_by' AND NOT (v_record OR v_authorship) THEN
            IF NEW.source_type = 'agent' AND NEW.relationship = 'authored'
               AND NEW.target_type = 'paper' THEN
                RAISE EXCEPTION 'REK03: properties.ingested_by on an agent -authored-> paper '
                                'edge is reserved for the authorship the document ingest '
                                'writes; nothing was written'
                    USING ERRCODE = '42501';
            END IF;
            RAISE EXCEPTION 'REK02: properties.ingested_by is reserved for the ingest record '
                            '(paper -ingested_claim-> claim) the document ingest writes; '
                            'nothing was written'
                USING ERRCODE = '42501';
        ELSIF v_key = 'replaces_author' AND NOT v_authorship THEN
            RAISE EXCEPTION 'REK03: properties.replaces_author is reserved for the agent '
                            '-authored-> paper edge the document ingest writes; nothing was '
                            'written'
                USING ERRCODE = '42501';
        END IF;
    END LOOP;
    -- The move arm: an act edge (its marker kept at a supersede path's name)
    -- re-pointed by an undeclared UPDATE.
    IF TG_OP = 'UPDATE' AND NOT v_act
       AND (OLD.properties ->> 'supersede_act') IN ('supersede_claim', 'custodial-supersede')
       AND (NEW.properties -> 'supersede_act') IS NOT DISTINCT FROM (OLD.properties -> 'supersede_act')
       AND (NEW.source_id, NEW.source_type, NEW.target_id, NEW.target_type, NEW.relationship)
           IS DISTINCT FROM
           (OLD.source_id, OLD.source_type, OLD.target_id, OLD.target_type, OLD.relationship) THEN
        RAISE EXCEPTION 'REK01: a supersession''s act edge (properties.supersede_act) is moved '
                        'only by the supersede act; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_reserved_act_keys_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS edges_reserved_act_keys_guard ON public.edges;
CREATE TRIGGER edges_reserved_act_keys_guard
    BEFORE INSERT OR UPDATE ON public.edges
    FOR EACH ROW
    WHEN (NEW.properties ?| ARRAY['supersede_act', 'created_claim', 'ingest_authors',
                                  'ingested_by', 'replaces_author'])
    EXECUTE FUNCTION public.epigraph_edges_reserved_act_keys_guard();
