-- 391: an `AUTHORED` edge is written FROM its writer (backlog 5fb527c4).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `agent -AUTHORED-> claim` is the record of who wrote or restated a claim:
-- the claim-submission paths (REST `POST /api/v1/claims`, the packet and
-- convention routes, MCP `submit_claim` / `memorize` / `batch_submit_claims`),
-- the workflow writes (`record_caller_authorship`: ingest, add_step, evolve)
-- and the supersede act (its act edge, `properties.supersede_act`) write it.
-- Credit is read from it. Until now a generic edge writer could write one:
-- `POST /api/v1/edges` admitted it from the caller or an agent it operates
-- (the staged promote already refuses every agent-credit edge,
-- `staged_provenance_refusal_sql`), and a raw application INSERT or UPDATE
-- could name anybody. The application now refuses it
-- on every generic edge writer (`epigraph_db::authored_act_only_refusal`,
-- AUT01); this migration is the database half: an application session writes
-- an `AUTHORED` edge only from the agent it is writing as.
--
-- ===================================================================
-- 2. THE GUARD (`edges_authored_source_guard`)
-- ===================================================================
--
-- A SECURITY INVOKER BEFORE INSERT row trigger on `edges`, keyed by its WHEN
-- clause on the source type and the relationship, so no other edge write
-- runs any code: an AGENT-sourced edge (`source_type = 'agent'`) in every
-- spelling that case-folds to `AUTHORED` EXCEPT the lower-case `authored`,
-- which is a different relationship (an author's `authored` edge into a
-- paper, the document ingest's) and is not touched. Only an agent-sourced
-- `AUTHORED` edge credits anybody (every credit reader, e.g. the operator
-- arming census, matches `source_type = 'agent'`), so an `AUTHORED` edge
-- from a claim, trace or other node (e.g. one a document or workflow
-- extraction names in its `relationships`) is not judged: refusing it would
-- fail that whole ingest with a bare 42501 and protect no credit. The generic
-- edge writers still refuse every `AUTHORED` (AUT01). The insert is admitted
-- when ANY of these holds, and refused otherwise:
--
--   (a) a PRIVILEGED session (`epigraph_bypass()`: the maintenance role or a
--       superuser, e.g. the custodial supersede on the maintenance DSN), or
--       a maintenance-owned definer frame (`epigraph_definer_bypass()`). No
--       migrated definer writes `AUTHORED` today; the arm keeps one that
--       does from being refused for running inside its own frame;
--   (b) the source IS the session principal (`epigraph_principal_id()`): the
--       submit paths on a caller-stamped transaction, the workflow writes'
--       `record_caller_authorship` (MCP and REST), the novelty gate, the
--       convention route, and the supersede act on the caller's own stamp;
--   (c) the source is an agent the principal OPERATES through a live binding
--       (`epigraph_human_of(source, true) = principal`): exactly the rule
--       `AgentRepository::speaks_for` applies, which `POST /api/v1/claims/:id
--       /provenance` uses for the author nodes it writes `AUTHORED` from;
--   (d) the target is a claim whose own recorded author (`claims.agent_id`)
--       is the source, the claim names no `supersedes`, and the edge is not
--       an act edge. This arm is NOT principal equality, on purpose: two act
--       paths write the claim's author where the principal differs. REST
--       `POST /api/v1/claims` writes a public claim's structural edges after
--       its commit on the unstamped pool (no principal), and a delegated
--       `POST /api/v1/submit/packet` is stamped with the token's principal
--       while the packet names its author (e.g. a sibling agent of the
--       caller's human, which 123's attribution rule admits and arm (c) does
--       not). Both write the edge from the
--       author the claims row already records, so the edge asserts nothing
--       the row does not (the claims trigger, 122/185, decides who may be
--       named as a claim's author). It is not bound to the transaction that
--       wrote the claim: the claim writers bind an application-side
--       `created_at` (`ClaimRepository::create_strict`), so `created_at =
--       now()` does not identify that transaction. A stamped principal may
--       therefore add an edge from a claim's own author later, with
--       properties of its choosing; the edge still names the true author.
--       A successor (a claim naming
--       `supersedes`) is excluded: since 185 its author is INHERITED from
--       the retired claim, so an edge from it would credit the predecessor's
--       author with a restatement it did not write;
--   (e) a SUPERSESSION'S ACT EDGE: `properties->>'supersede_act'` is
--       `supersede_claim` (the custodial supersede runs on the maintenance
--       session, arm a), the target is a current claim this transaction
--       inserted (`created_at = now()`, the act's own INSERT) naming a
--       `supersedes` predecessor that is retired and that this transaction
--       updated (`updated_at = now()`; the act's retire sets it, and so does
--       any other UPDATE of that row in the same transaction), on a session
--       with a principal. The act records its ACTOR, which is the principal
--       except on the MCP `claims:admin` borrow, where the transaction is
--       stamped with the server's agent and the actor is the calling admin.
--       The database cannot see that caller, so the arm cannot check the
--       source: it is only as tight as the application's reservation of the
--       `supersede_act` key (`epigraph_db::RESERVED_EDGE_PROPERTIES`: every
--       application surface that writes caller edge properties refuses it).
--       KNOWN GAP: a principal that supersedes a claim it writes can, by raw
--       SQL in that same transaction, write the act edge from ANY agent. A
--       recorded, definer-written borrow actor is the follow-up that
--       replaces this arm (backlog 5fb527c4 stays open for it).
--
-- AUT02 is raised with SQLSTATE 42501 and a message that opens `AUT02: ` and
-- names only the source and the principal (both the caller's own): never the
-- target's author. The target is read as the caller (SECURITY INVOKER, so
-- row security applies): a claim the session cannot see is never found, and
-- its author is never compared, so the guard answers a claim the caller
-- cannot read exactly as one whose author differs. `refusal_codes.rs`
-- registers AUT02 as a guard refusal (REST 403, MCP the coded text).
--
-- INSERT AND RE-POINT. A second row trigger on the same function,
-- `edges_authored_source_guard_update`, judges an UPDATE that turns a row
-- into, or moves, a guarded `AUTHORED` edge: one that changes `source_id`,
-- `source_type`, `target_id`, `target_type` or `relationship`, or the value
-- of `properties->'supersede_act'` (the act marker). An agent-sourced edge
-- onto a GROUP claim is owned by that group's writers, so without it a
-- principal could insert its own edge (arm b) and then re-source it to any
-- agent, or turn an `asserts` edge into another agent's `AUTHORED`. The
-- updates the application makes to an edge it owns (`valid_to`, the other
-- `properties` keys, the signature and tenancy columns) change none of these
-- and do not fire it (`IS DISTINCT FROM` in its WHEN clause, so a no-op
-- `SET source_id = source_id` touch does not either). The re-point cascades
-- that move edges between claims exclude agent authorship and run on the
-- maintenance session, arm (a).
--
-- Shape: plpgsql, SECURITY INVOKER, `SET search_path = pg_catalog, pg_temp`
-- (271's rule), every name schema-qualified; EXECUTE revoked from PUBLIC (a
-- trigger function needs none to fire). Not re-owned (369's shape): as an
-- invoker its owner decides no answer.
--
-- ===================================================================
-- 3. EXISTING ROWS
-- ===================================================================
--
-- Untouched: the guard judges writes only. An edge a generic writer wrote
-- from another agent before this migration stays until an operator measures
-- and retracts it (migrations/README.md, 391, gives the query).
--
-- ===================================================================
-- UNDO: docs/runbooks/391-undo.sql
--   DROP TRIGGER IF EXISTS edges_authored_source_guard ON public.edges;
--   DROP TRIGGER IF EXISTS edges_authored_source_guard_update ON public.edges;
--   DROP FUNCTION IF EXISTS public.epigraph_edges_authored_source_guard();
-- No rows, tables or policies change here.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_edges_authored_source_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid;
    v_author uuid;
    v_supersedes uuid;
    v_current boolean;
    v_created timestamptz;
BEGIN
    -- (a) a privileged session, or a maintenance-owned definer frame.
    IF public.epigraph_bypass() OR public.epigraph_definer_bypass() THEN
        RETURN NEW;
    END IF;
    v_principal := public.epigraph_principal_id();
    IF NEW.source_type = 'agent' THEN
        -- (b) the writer itself.
        IF NEW.source_id = v_principal THEN
            RETURN NEW;
        END IF;
        -- (c) an agent the writer operates through a live binding.
        IF v_principal IS NOT NULL
           AND public.epigraph_human_of(NEW.source_id, true) = v_principal THEN
            RETURN NEW;
        END IF;
        IF NEW.target_type = 'claim' THEN
            -- Read as the caller: a claim it cannot see is not found.
            SELECT c.agent_id, c.supersedes, COALESCE(c.is_current, true), c.created_at
              INTO v_author, v_supersedes, v_current, v_created
              FROM public.claims c
             WHERE c.id = NEW.target_id;
            IF FOUND THEN
                -- (d) the claim's own recorded author, on a claim that is no
                -- successor, by an edge that is no act edge.
                IF v_author = NEW.source_id AND v_supersedes IS NULL
                   AND NOT COALESCE(NEW.properties ? 'supersede_act', false) THEN
                    RETURN NEW;
                END IF;
                -- (e) a `supersede_claim` act edge, onto the current
                -- successor this transaction inserted, naming a retired
                -- predecessor this transaction updated.
                IF COALESCE(NEW.properties ->> 'supersede_act' = 'supersede_claim', false)
                   AND v_principal IS NOT NULL
                   AND v_supersedes IS NOT NULL AND v_current
                   AND v_created = pg_catalog.now()
                   AND EXISTS (SELECT 1 FROM public.claims p
                                WHERE p.id = v_supersedes
                                  AND NOT COALESCE(p.is_current, true)
                                  AND p.updated_at = pg_catalog.now()) THEN
                    RETURN NEW;
                END IF;
            END IF;
        END IF;
    END IF;
    RAISE EXCEPTION 'AUT02: an AUTHORED edge records who wrote or restated a claim, so an '
                    'application session writes it only from the agent it writes as (%), an '
                    'agent that agent operates through a live binding, the claim''s own '
                    'recorded author, or a supersession''s actor in the act that wrote the '
                    'successor; this one is from % % and nothing was written',
                    COALESCE(v_principal::text, 'no principal'), NEW.source_type, NEW.source_id
        USING ERRCODE = '42501',
              HINT = 'AUTHORED is written by the act that creates or restates the claim '
                     '(submit_claim, POST /api/v1/claims, a workflow write, supersede_claim), '
                     'never by a generic edge writer.';
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_authored_source_guard() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_edges_authored_source_guard() IS
    'Migration 391 (backlog 5fb527c4): an application session inserts or re-points an AUTHORED edge only '
    'from its principal, an agent it operates, the target claim''s own author, or as a '
    'supersession''s act edge; AUT02 (42501) otherwise. See the migration header.';

DROP TRIGGER IF EXISTS edges_authored_source_guard ON public.edges;
CREATE TRIGGER edges_authored_source_guard
    BEFORE INSERT ON public.edges
    FOR EACH ROW
    WHEN (NEW.source_type = 'agent'
          AND pg_catalog.upper(NEW.relationship) = 'AUTHORED' AND NEW.relationship <> 'authored')
    EXECUTE FUNCTION public.epigraph_edges_authored_source_guard();

-- The re-point half (section 2, "INSERT AND RE-POINT"): the same check on an
-- UPDATE that moves or re-marks a guarded edge, and on no other UPDATE.
DROP TRIGGER IF EXISTS edges_authored_source_guard_update ON public.edges;
CREATE TRIGGER edges_authored_source_guard_update
    BEFORE UPDATE OF source_id, source_type, target_id, target_type, relationship, properties
    ON public.edges
    FOR EACH ROW
    WHEN (NEW.source_type = 'agent'
          AND pg_catalog.upper(NEW.relationship) = 'AUTHORED' AND NEW.relationship <> 'authored'
          AND (NEW.source_id IS DISTINCT FROM OLD.source_id
               OR NEW.source_type IS DISTINCT FROM OLD.source_type
               OR NEW.target_id IS DISTINCT FROM OLD.target_id
               OR NEW.target_type IS DISTINCT FROM OLD.target_type
               OR NEW.relationship IS DISTINCT FROM OLD.relationship
               OR (NEW.properties -> 'supersede_act') IS DISTINCT FROM (OLD.properties -> 'supersede_act')))
    EXECUTE FUNCTION public.epigraph_edges_authored_source_guard();
