-- 379: an existence-only definer that tells a session which WRITES a parent
-- claim whether that parent already has an in-force `decomposes_to` edge,
-- including one row security hides from it (backlog 7200fafd, split 1/2 of
-- d3c48874).
--
-- ===================================================================
-- 1. WHY
--
-- `decompose_claims --as-agent` runs on the ordinary application login
-- (`ScopedPool`), so `edges` and `claims` (FORCE ROW LEVEL SECURITY) show it
-- only rows that are public or of the acting agent's groups. Two of its probes
-- read `edges` that way:
--   * "already decomposed": the undecomposed predicate's `NOT EXISTS` over
--     `decomposes_to` out-edges (`DecompositionPriorityRepository::
--     list_undecomposed_*`). A public parent whose only decomposition edges
--     are private to a group the runner is not in reads as undecomposed and
--     is sent to the model again: a second set of atoms;
--   * the edge dedup before wiring an atom
--     (`EdgeRepository::create_if_absent_including_retracted_conn`). Where the
--     hidden edge points at a PUBLIC atom and the model returns the same text,
--     the atom POST's `if_not_exists` hands back that atom and a second
--     `(parent, atom, decomposes_to)` edge is written next to the hidden one.
-- The maintenance path sees every row and has neither problem.
--
-- ===================================================================
-- 2. THE CHANGE
--
-- `public.epigraph_decomposition_exists(p_parent uuid, p_child uuid DEFAULT
-- NULL) RETURNS boolean`: SECURITY DEFINER, owned by `epigraph_maintenance`
-- (whose frame passes every tenancy policy through
-- `epigraph_definer_bypass()`), STABLE, with 172's pinned path
-- `pg_catalog, pg_temp` and every name schema-qualified.
--   * NULL unless the session writes `p_parent`
--     (115's `public.epigraph_session_writes_node(p_parent, 'claim')`: the
--     parent's owning group is in the session's own writable set). So it
--     answers nothing about a parent the caller can only read, and nothing
--     about a missing id;
--   * otherwise whether an IN-FORCE (`valid_to` unset or in the future)
--     `decomposes_to` edge from claim `p_parent` to claim `p_child` exists,
--     or, with `p_child` NULL, to any claim, whatever the edge's visibility
--     or owner.
--
-- WHAT IT REVEALS. One bit per call, and only to a writer of the parent:
-- whether that parent has a decomposition edge (to `p_child`). Never an id, a
-- count, an owner or any content. The writer of a node already decides what
-- that node asserts; this is the same class of disclosure as the other
-- existence bits a writer of a node is given about its incident structure.
-- A caller that can only READ the parent gets NULL, and its decomposition run
-- keeps today's row-security-filtered probe (a residual, docs/tenancy.md).
--
-- WHAT IT DOES NOT COVER. A retracted hidden edge is not counted (the
-- row-security probe counts a VISIBLE retracted one), and a hidden INCOMING
-- `decomposes_to` edge (the parent is itself another parent's hidden atom)
-- is not asked about. Both behave as before this migration.
--
-- EXECUTE: revoked from PUBLIC; granted to `epigraph_app` (the `--as-agent`
-- run on the application login), role-guarded like 193. The maintenance path
-- reads every row and does not call it. A superuser connection (the migrator,
-- `sqlx::test`) needs no grant.
--
-- REGISTERED in `crates/epigraph-cli/src/bin/tenancy_backfill.rs`
-- `DEFERRED_DEFINER_FUNCTIONS` and `OPERATOR_FUNCTION_GRANTS` at 379: under a
-- non-bypassing owner its edge read is row-security filtered and it fails OPEN
-- to the duplication above, so the owner is load-bearing.
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
--
-- Apply BEFORE a `decompose_claims` binary that calls it runs `--as-agent`:
-- without it such a run errors (42883) on its first selection. An older
-- binary ignores it.
--
-- UNDO, only AFTER rolling `decompose_claims` back to a build that does not
-- call it: `docs/runbooks/379-undo.sql`. Undoing re-opens the duplication in
-- section 1 for writable parents.
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_decomposition_exists(
    p_parent uuid,
    p_child uuid DEFAULT NULL)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE
        WHEN public.epigraph_session_writes_node(p_parent, 'claim') THEN
            EXISTS (SELECT 1 FROM public.edges d
                     WHERE d.source_id = p_parent
                       AND d.source_type = 'claim'
                       AND d.target_type = 'claim'
                       AND d.relationship = 'decomposes_to'
                       AND (p_child IS NULL OR d.target_id = p_child)
                       AND (d.valid_to IS NULL OR d.valid_to > pg_catalog.now()))
    END
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_decomposition_exists(uuid, uuid) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_decomposition_exists(uuid, uuid) '
                'OWNER TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_decomposition_exists(uuid, uuid) '
                'TO epigraph_app';
    END IF;
END $$;
