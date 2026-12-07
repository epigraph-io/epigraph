-- 407: a `decomposes_to` edge does not attach above another group's ROOT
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
-- A SECURITY INVOKER BEFORE INSERT OR UPDATE row trigger on `edges`. It
-- refuses the write, DCR01 (SQLSTATE 42501), exactly when ALL of:
--   * the row as written is an IN-FORCE `decomposes_to` edge (any spelling:
--     `lower()`, so a writer canonicalised later is still judged) from a
--     claim to a claim. A `decomposes_to` edge from any other node type is no
--     parent in the role rule, so it cannot take a root's place;
--   * on UPDATE, the write MOVES or REVIVES it: a change of `source_id`,
--     `source_type`, `target_id`, `target_type` or the relationship, or an
--     edge that was out of force (`valid_to` in the past) put back in force.
--     117 lets an edge's owner re-point it, so without this arm a writer
--     inserts `S -> own claim` and re-points it onto another group's root.
--     A retraction, a properties merge or a tenancy re-meet passes;
--   * the session is not privileged: `epigraph_bypass()` (a maintenance
--     member or a superuser: the seed, backfill and migration writers) on
--     INSERT; on UPDATE, `epigraph_session_is_privileged_writer()` (114), the
--     predicate the supersede, dedup and consolidate cascades already require
--     (`require_privileged_session`) before they re-point in-edges onto the
--     replacement or canonical claim, so none of them is refused here;
--   * the target claim is a ROOT for some reader: it has no in-force PUBLIC
--     `decomposes_to` in-edge from a CURRENT PUBLIC claim (other than the row
--     being updated). That is the role rule's root test
--     (`claim_role.rs::decomposed_from!`, canonical spelling) restricted to
--     the parents EVERY reader can see. A private in-edge does not count even
--     when the writer can read it: a reader who cannot would see the target
--     as a root whose only parent is the new one, which is the attack;
--   * the session does not write the target's owner group, by the same
--     arms the edges row security admits an INSERT with: the session's own
--     write set (115's caller-bound `epigraph_session_writes_node(id,
--     'claim')`, `epigraph_writable_groups()`, as `edges_tenancy`'s WITH
--     CHECK), or, on an INSERT by the application role, the operator teams
--     392 lets an operated agent write through its live human operator's
--     writer membership (`epigraph_session_operator_teams`, the arm
--     `edges_operator_team_insert` admits). That arm is not credited on an
--     UPDATE: 392 grants no edge UPDATE, and 117's `edges_update_owner`
--     asks the session's own write set only. It is asked with the class
--     `edge_write`, the class 370's `edges_agent_scope_door` charges an edge
--     write: while 370's scopes are armed, the operated agent needs a live
--     declared `edge_write` scope in the TARGET's team. The policy passes NULL
--     classes because 370's door charges the same row's group; the guard's
--     group is the target's, which is not the edge's group when the edge is
--     writer-owned (120: two public endpoints), so the door would not ask
--     about it and the guard asks itself (392's rule: armed scopes narrow the
--     whole arm).
--
-- So a writer may still decompose its own claim into new atoms it wrote (the
-- atoms are its group's), attach anything under a node that already has a
-- public parent, and attach above a root of a group it writes, directly or
-- through its operator's team membership. A writer of the root's group is
-- the one who may change what the tree is; an operated agent whose operator
-- does not write that group is refused.
--
-- INVOKER, no definer probe: the probe reads only public rows, which every
-- session reads, so its answer does not depend on who asks, and it discloses
-- nothing: the refusal is the same for a private parent, a hidden target and
-- a missing target.
--
-- WHAT IT DOES NOT GUARD. It judges the ATTACH-TIME write only:
--   * existing rows. No edge already in the graph is judged or changed; a
--     tree some writer attached above before 407 stays as it is until an
--     operator measures and retracts it;
--   * a node that BECOMES a root later. An outsider may attach under a node
--     that has a public parent when it writes. If the tree's own group then
--     retires that parent edge, makes the parent or the edge private, or
--     supersedes the parent, the outsider's claim is the only parent the
--     node has (or the only one an outsider sees) and the node's subtree
--     reads procedural. The trigger returns early on a retraction and never
--     judges a `claims` UPDATE, so it does not see this;
--   * the role walk's depth cap (`ROLE_MAX_DEPTH`). An attach under a node
--     deeper than the cap below its ordinary root leaves the outsider's
--     claim the only root a walk from below reaches.
--
-- Shape: plpgsql, SECURITY INVOKER, `SET search_path = pg_catalog, pg_temp`
-- (271's rule for trigger functions), every relation and function
-- schema-qualified. EXECUTE revoked from PUBLIC (a trigger function needs
-- none to fire). It calls `epigraph_session_writes_node` (EXECUTE-granted to
-- `epigraph_app` and `epigraph_maintenance` by 115) and, for a member of
-- `epigraph_app` only, `epigraph_session_operator_teams` (granted to the same
-- two roles by 392), only after the privilege and root tests, so no other
-- role reaches them unless that role writes a decomposes_to edge onto a root
-- without privilege.
--
-- The application reads DCR01 through `epigraph_db::refusal_codes`
-- (`DECOMPOSES_TO_ROOT_ATTACH_REFUSED`): `From<sqlx::Error>` answers it as
-- the caller's authority refusal (HTTP 403, the MCP tool error) with this
-- text. `decompose_claims` skips and reports the one atom it refuses.
--
-- ===================================================================
-- DEPLOY: the pre-deploy breakdown of backlog bf139ec8 is recorded on the
-- item: the measured cross-group decomposes_to workload is dominated by
-- operated agents writing into their operator's teams through the
-- operator's writer membership, not through a membership of their own. The
-- guard credits that inherited membership exactly as the edges row security
-- does (section 2), so that workload is not refused. Where it does refuse,
-- `decompose_claims` and the document walk skip and report the one edge
-- instead of failing the run.
-- No binary depends on it; a binary built without the DCR01 registry entry
-- answers the refusal as the redacted 500.
--
-- UNDO: docs/runbooks/407-undo.sql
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
       OR NEW.target_type IS DISTINCT FROM 'claim'
       OR NOT (NEW.valid_to IS NULL OR NEW.valid_to > pg_catalog.now()) THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        -- Only a move onto a target, or a revival, attaches anything.
        IF (NEW.source_id, NEW.source_type, NEW.target_id, NEW.target_type,
            pg_catalog.lower(NEW.relationship::text))
               IS NOT DISTINCT FROM
           (OLD.source_id, OLD.source_type, OLD.target_id, OLD.target_type,
            pg_catalog.lower(OLD.relationship::text))
           AND (OLD.valid_to IS NULL OR OLD.valid_to > pg_catalog.now()) THEN
            RETURN NEW;
        END IF;
        IF public.epigraph_session_is_privileged_writer() THEN
            RETURN NEW;
        END IF;
    ELSIF public.epigraph_bypass() THEN
        RETURN NEW;
    END IF;
    -- The role rule's root test over the parents every reader sees: an
    -- in-force public in-edge from a current public claim, not this row.
    IF EXISTS (SELECT 1
                 FROM public.edges e
                 JOIN public.claims p ON p.id = e.source_id
                WHERE e.target_id = NEW.target_id
                  AND e.id IS DISTINCT FROM NEW.id
                  AND e.source_type = 'claim'
                  AND e.target_type = 'claim'
                  AND e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now())
                  AND e.visibility = 'public'
                  AND p.visibility = 'public'
                  AND COALESCE(p.is_current, true)) THEN
        RETURN NEW;
    END IF;
    IF public.epigraph_session_writes_node(NEW.target_id, 'claim') THEN
        RETURN NEW;
    END IF;
    -- 392's inherited arm, as `edges_operator_team_insert` admits it: an
    -- INSERT by the application role onto a claim of a team the session's
    -- live human operator writes, narrowed (while 370's scopes are armed) to
    -- a team where the agent declared the class 370's edges door charges.
    IF TG_OP = 'INSERT'
       AND pg_catalog.pg_has_role(current_user, 'epigraph_app', 'USAGE')
       AND EXISTS (SELECT 1
                     FROM public.claims c
                    WHERE c.id = NEW.target_id
                      AND c.owner_group_id = ANY (
                          public.epigraph_session_operator_teams(ARRAY['edge_write']))) THEN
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
    BEFORE INSERT OR UPDATE OF source_id, source_type, target_id, target_type, relationship,
                               valid_to
    ON public.edges
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_edges_decomposes_to_root_attach_guard();
