-- 374: a `decomposes_to` edge does not attach above another group's ROOT
-- claim (backlog bf139ec8).
--
-- ===================================================================
-- 1. WHY
--
-- A claim's role is structure (`epigraph_db::repos::claim_role`): a tree is
-- PROCEDURAL, and so out of the atom belief program, when every root its
-- nodes reach is stamped as a workflow root (`source_type: workflow` on a
-- claim authored by the registered `workflow-ingest` system agent). "Every
-- root" closes the attach BELOW a node: a stamped claim attached onto a node
-- of an ordinary tree leaves that tree's ordinary root above the node, so the
-- node stays non-procedural. It cannot close the attach ABOVE a ROOT: once a
-- stamped claim decomposes into an ordinary tree's root, that root has an
-- in-edge, is no root any more, and the stamped claim is the only root left,
-- so the whole tree reads procedural for every reader. Any session that can
-- write an edge could do that to any group's tree: edge INSERT asks the
-- writer for its own group (120), never for the target's.
--
-- ===================================================================
-- 2. THE GUARD (`edges_decomposes_to_root_attach_guard`)
--
-- A SECURITY INVOKER BEFORE INSERT row trigger on `edges`. It refuses the
-- INSERT, DCR01 (SQLSTATE 42501), exactly when ALL of:
--   * the edge is `decomposes_to` (any spelling: `lower()`, so a writer that
--     is canonicalised later is still judged) from a claim to a claim. A
--     `decomposes_to` edge from any other node type is no parent in the
--     role rule, so it cannot take a root's place;
--   * the session is not privileged (`epigraph_bypass()`: a maintenance
--     member or a superuser, i.e. the seed, backfill and migration writers);
--   * the target claim is a ROOT: no in-force `decomposes_to` in-edge from a
--     CURRENT claim, the same root test the role rule uses
--     (`claim_role.rs::decomposed_from!`, canonical spelling);
--   * the session does not write the target's owner group
--     (115's caller-bound `epigraph_session_writes_node(id, 'claim')`).
--
-- So a writer may still decompose its own claim into new atoms it wrote (the
-- atoms are its group's), attach anything under a node that already has a
-- parent, and attach above a root of a group it writes. A writer of the root's
-- group is the one who may change what the tree is.
--
-- WHY INVOKER. The in-edge probe runs under the caller's row security: an
-- in-edge the caller cannot read does not count, so the target reads as a
-- root and the attach is refused unless the caller writes the target. That
-- is the stricter answer (a hidden parent never lets an attach through), and
-- it discloses nothing: the refusal is the same for a hidden in-edge, a
-- hidden target and a missing target. A definer probe would have let the
-- caller learn whether a claim it may not read has a parent.
--
-- WHAT IT DOES NOT GUARD.
--   * An UPDATE that re-points an existing edge (`target_id`) or renames its
--     relationship onto a root (117 section 1a lets the edge's owner re-point
--     it). The supersede and dedup migrations re-point in-edges onto the
--     replacement claim through that UPDATE; judging them here is a separate
--     decision for the operator, not this file's.
--   * An un-retract (`valid_to` back to NULL) of an edge written before the
--     guard.
--   * Existing rows: no edge already in the graph is judged or changed.
--
-- Shape: plpgsql, SECURITY INVOKER, `SET search_path = pg_catalog, pg_temp`
-- (271's rule for trigger functions), every relation and function
-- schema-qualified. EXECUTE revoked from PUBLIC (a trigger function needs
-- none to fire). It calls `epigraph_session_writes_node`, EXECUTE-granted to
-- `epigraph_app` and `epigraph_maintenance` by 115, only after the bypass and
-- root tests, so no other role reaches it unless that role inserts a
-- decomposes_to edge onto a root without bypass.
--
-- The application reads DCR01 through `epigraph_db::refusal_codes`
-- (`DECOMPOSES_TO_ROOT_ATTACH_REFUSED`): `From<sqlx::Error>` answers it as
-- the caller's authority refusal (HTTP 403, the MCP tool error) with this
-- text. `decompose_claims` skips and reports the one atom it refuses.
--
-- ===================================================================
-- DEPLOY: HOLD until the pre-deploy breakdown of backlog bf139ec8 and its
-- expected refusal rate are recorded (how many decomposes_to INSERTs by
-- non-privileged sessions land on a root of a group the writer does not
-- write: the decompose runner's `if_not_exists` dedup onto an existing
-- standalone claim, a document ingest's reuse of an existing claim).
-- No binary depends on it; a binary built without the DCR01 registry entry
-- answers the refusal as the redacted 500.
--
-- UNDO: docs/runbooks/374-undo.sql
--   DROP TRIGGER IF EXISTS edges_decomposes_to_root_attach_guard ON public.edges;
--   DROP FUNCTION IF EXISTS public.epigraph_edges_decomposes_to_root_attach_guard();
-- No rows, tables or policies change here.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_edges_decomposes_to_root_attach_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF pg_catalog.lower(NEW.relationship::text) IS DISTINCT FROM 'decomposes_to'
       OR NEW.source_type IS DISTINCT FROM 'claim'
       OR NEW.target_type IS DISTINCT FROM 'claim' THEN
        RETURN NEW;
    END IF;
    IF public.epigraph_bypass() THEN
        RETURN NEW;
    END IF;
    -- The role rule's root test: an in-force in-edge from a current claim.
    IF EXISTS (SELECT 1
                 FROM public.edges e
                 JOIN public.claims p ON p.id = e.source_id
                WHERE e.target_id = NEW.target_id
                  AND e.source_type = 'claim'
                  AND e.target_type = 'claim'
                  AND e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now())
                  AND COALESCE(p.is_current, true)) THEN
        RETURN NEW;
    END IF;
    IF public.epigraph_session_writes_node(NEW.target_id, 'claim') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'DCR01: a decomposes_to edge may not attach above a claim that is the '
                    'root of its tree unless the session writes that claim''s group; '
                    'nothing was written'
        USING ERRCODE = '42501',
              DETAIL = pg_catalog.format('source %s, target %s', NEW.source_id, NEW.target_id);
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_decomposes_to_root_attach_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS edges_decomposes_to_root_attach_guard ON public.edges;
CREATE TRIGGER edges_decomposes_to_root_attach_guard
    BEFORE INSERT ON public.edges
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_edges_decomposes_to_root_attach_guard();
