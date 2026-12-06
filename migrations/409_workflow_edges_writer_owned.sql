-- 409: an edge between two public endpoints where an end is a WORKFLOW is
-- owned by its writer, as an edge between two public claims is (backlog
-- 0239f852).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- 120 made a public-public edge its writer's only inside
-- `epigraph_edge_writer_scope(src_type, tgt_type)`: both ends `claim` or
-- `evidence` (a `synthesis` source too), "the two types
-- `epigraph_node_tenancy` gives real tenancy". Every other public-meet edge
-- stayed ('public', world), administrative: patch, retract and delete of one
-- is refused to every application session.
--
-- 219 gave `epigraph_node_tenancy` a `workflow` arm (a workflow endpoint is
-- met with its own row's tenancy) and left the scope unchanged, so:
--
--   * a workflow reference between two public workflows (`invokes`,
--     `depends_on`, `related_to`, `alternative_of`), a step claim's `invokes`
--     of a public workflow, and a public plan's `executes` edge onto a public
--     step (what `store_workflow`, `add_step` and `link_hierarchical` write)
--     are world-owned. Their writer cannot patch or retract them; only the
--     maintenance path can;
--   * the MCP tools refused every reference touching a NON-public workflow,
--     a refusal written when a workflow endpoint was met as public. Since
--     219 such an edge takes the workflow's group (the meet), so the refusal
--     guards nothing any more; the tool change that lifts it ships with this
--     file.
--
-- ===================================================================
-- 1. WHAT THIS FILE CHANGES
-- ===================================================================
--
-- `epigraph_edge_writer_scope(text, text)`, CREATE OR REPLACE (never DROP: a
-- DROP resets the ACL, and the edges trigger, the publicize definer and the
-- legacy re-own name it): `workflow` joins both sides. Same signature,
-- LANGUAGE sql, IMMUTABLE, SECURITY INVOKER, and 271's search path
-- (`pg_catalog, pg_temp`); 120's REVOKE and owner/GRANT block re-stated.
-- No index or constraint names the function (an IMMUTABLE body change is
-- therefore safe), and no row is rewritten here.
--
-- Every reader follows, as 120 designed ("one scope, read in every recompute
-- site"):
--   * the write-time stamp (`epigraph_edges_tenancy`, 284's body): a NEW
--     both-public edge with a workflow end, written by a stamped session, is
--     owned by `writer_group_id`; a principal-less INSERT still gets world;
--     a re-point of a public edge keeps its owner (arm (u));
--   * 354's `epigraph_publicize_claims` and the privatization revert
--     (`PrivatizationRepository::recompute_boundary_meet_conn`): a both-public
--     re-meet restores the recorded writer's group, else world;
--   * 253's `epigraph_reown_legacy_edges_to_signer` (operator-run, never run
--     here): legacy world-owned workflow-endpoint edges become candidates,
--     under its server-signer exclusions unchanged.
--
-- Relationships whose type pair is now in scope when both ends are public:
-- `executes` (workflow -> claim), `invokes` (workflow|claim -> workflow),
-- `depends_on`, `related_to`, `alternative_of`, `variant_of` and
-- `supersedes` (workflow -> workflow). `AUTHORED` (agent -> workflow) is not:
-- `agent` stays out of scope.
--
-- Visibility never widens: the scope decides only WHO owns a both-public
-- edge. A group or co-owned meet is 072's meet, byte for byte.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE (stated)
-- ===================================================================
--
--   * Existing world-owned workflow-endpoint edges stay world-owned here.
--     Re-owning them is the deploy-time step `epigraph-operator
--     reown-workflow-edges` (section 3), not run by this file: edges with a
--     workflow end follow the workflow's owning group (ownership belongs to
--     the owning team, not the author), a workflow source's own group, else
--     the target workflow's, with a before-image manifest.
--   * BUT edges of that population written by a stamped session after 120
--     carry a non-NULL `writer_group_id`. A publicize or a privatization
--     revert that re-meets one of them to both-public now restores the
--     writer's group, not world: such a revert does not restore that edge's
--     pre-apply owner. It never widens visibility (the edge is public either
--     way); it hands the edge to its recorded author, the same answer the
--     re-own step gives. Measure the population before deploy:
--       SELECT e.relationship, (e.writer_group_id IS NULL) AS no_writer, count(*)
--         FROM edges e
--        WHERE e.visibility = 'public'
--          AND e.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid
--          AND 'workflow' IN (e.source_type, e.target_type)
--          AND e.source_type IN ('claim', 'evidence', 'synthesis', 'workflow')
--          AND e.target_type IN ('claim', 'evidence', 'workflow')
--        GROUP BY 1, 2 ORDER BY 1, 2;
--   * `epigraph_edges_tenancy`, `epigraph_node_tenancy`, the propagation and
--     every policy. A caller who cannot write a SINGLE-group meet's group is
--     still refused by `edges_tenancy`'s WITH CHECK, with nothing written.
--     Row security does NOT refuse every co-owned meet: a writer of the
--     owner group who only READS the co-owner group passes both the WITH
--     CHECK and RETURNING's intersection read, so such an edge is admitted
--     (owner, co-owner). The MCP reference tools (`link_hierarchical`,
--     `link_alternative`) refuse that case themselves, by requiring every
--     group-private workflow or step-claim end to be a group the caller
--     writes; the HTTP edges route does not (a gap since 219, not widened
--     here: this file changes only who owns a BOTH-PUBLIC edge).
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- Deploy-time step, after this file is applied (the operator binary built
-- with it, on the maintenance DSN): `epigraph-operator reown-workflow-edges
-- --operator <uuid>` (a dry run: the measure query above by relationship and
-- `writer_group_id IS NULL`, and the eligible edges by relationship and target
-- group kind), then the same with `--apply --confirm-count <ELIGIBLE-EDGES>
-- --manifest-out <file> --ruling <text> --reason <text>`. Its undo is
-- `epigraph-operator reverse-workflow-edges --manifest <file> --operator
-- <uuid> --apply --reason <text>`, compare-and-swapped per edge.
--
-- Order: either. A pre-409 binary on a 409 database refuses non-public
-- workflow references itself and writes writer-owned public ones; a 409
-- binary on a pre-409 database writes a private-to-private reference with
-- the meet (219) and a public one world-owned. Undo (roll the 409 binary
-- back first): `docs/runbooks/409-undo.sql` re-states 120's body; the edges
-- written writer-owned in between stay their writers' (still public).
--
-- GUARD: re-state only over 120's body (by md5 of `prosrc`); a re-statement
-- applied before this file fails it loudly (55000) instead of being
-- silently reverted. A later file that re-states the scope must start from
-- this body.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v text;
BEGIN
    SELECT md5(p.prosrc) INTO v FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_edge_writer_scope(text, text)'::regprocedure;
    IF v IS DISTINCT FROM '0b969be2cba076e02f352d0613a20260' THEN
        RAISE EXCEPTION '409: epigraph_edge_writer_scope (prosrc md5 %) is not 120''s body; '
                        're-state the merged body in a later migration instead', v
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_edge_writer_scope(src_type text, tgt_type text)
RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(src_type IN ('claim', 'evidence', 'synthesis', 'workflow')
                    AND tgt_type IN ('claim', 'evidence', 'workflow'), false)
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edge_writer_scope(text, text) FROM PUBLIC;

-- 120 section 9's re-own, repeated for its stated reason.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_edge_writer_scope(text, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_edge_writer_scope(text, text) '
                'TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; '
                     'epigraph_edge_writer_scope stays app-owned. Run '
                     '`epigraph-tenancy-backfill verify` before deploying.';
    END IF;
END $$;
