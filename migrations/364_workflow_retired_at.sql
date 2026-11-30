-- 364_workflow_retired_at.sql
-- Workflow lifecycle gets its own column: `workflows.retired_at`, instead of
-- the `truth_value = 0.05` value deprecation used to write into the belief
-- column (backlog 99f6dd92).
--
-- ===================================================================
-- 1. WHY
--
-- `deprecate_workflow` (MCP and HTTP) retired a hierarchical workflow by
-- writing `workflows.truth_value = 0.05`, and `delete_step` "deleted" a step
-- by writing `claims.truth_value = 0.05` on the step claim and changing
-- nothing else. Every workflow reader then inferred lifecycle from belief
-- (`truth_value >= min_truth`, `truth_value <= 0.05`), so a row whose belief
-- was legitimately low read as deprecated, and a deleted step kept its
-- `executes` edge, its embedding and its plan slot (`ordered_steps`, which
-- `add_step` places by, has no truth filter at all).
--
-- After this migration:
--   * a `workflows` row is retired when `retired_at IS NOT NULL`. NULL is
--     live. `deprecate_workflow` sets it (once; it is never cleared by the
--     server) and leaves `truth_value` alone;
--   * a step leaves a plan when its `executes` edge is retired, through the
--     edges table's own mechanism (`valid_to`, `EDGE_IN_FORCE`). No new edge
--     column: `delete_step` retracts the head workflow's membership edge and
--     leaves the shared step claim's `truth_value` alone;
--   * `truth_value` is belief only.
--
-- ===================================================================
-- 2. THE COLUMN
--
-- `ADD COLUMN ... timestamptz` with no default and no constraint is a
-- catalog-only change: no table rewrite, no scan.
--
-- ===================================================================
-- 3. THE BACKFILL (two populations, both idempotent)
--
-- (a) Rows. Every `workflows` row whose `truth_value` is at or below the
--     sentinel ceiling (0.05 + 1e-6, `WorkflowRepository`'s old
--     `DEPRECATED_TRUTH_CEILING`) gets `retired_at = now()`: the time of this
--     migration, not the time of the deprecation, which was never recorded.
--     `truth_value` is NOT reset here: an old binary still serving during the
--     deploy window filters on it, and a reset would bring those rows back
--     for it. Resetting is an operator step after the deploy
--     (`docs/runbooks/364-undo.sql` names it).
-- (b) Step membership. `delete_step` recorded no workflow, only the step
--     claim's truth, so there is no exact reconstruction. The rule: retire the
--     in-force `executes` edge from the CURRENT LINEAGE HEAD (the highest
--     `generation` of its `canonical_name`, the row `delete_step` resolves)
--     into a level-2 claim that is still current, sits at the sentinel, and
--     carries no `workflow_deprecation_retired` marker (a hierarchical
--     deprecation's retirement, which also wrote 0.05), and whose row was
--     last changed at or after the head was created (`c.updated_at >=
--     w.created_at`; `claims_updated_at` bumps it on every UPDATE). A claim
--     unchanged since before the head existed was already at 0.05 when the
--     head was ingested: the head executes it on purpose (step claims are
--     content-addressed per `canonical_name`, so a generation that keeps a
--     step deleted on an older one executes the same row), and no
--     `delete_step` on the head wrote it. The gate only excludes rows; a
--     claim touched later for another reason (an embedding, a revive) still
--     passes it, so measure before deploying. Older generations' plans are
--     left as they are, so their frozen-plan digests do not move. The step
--     claim's truth is not restored: its earlier value is unknown.
--
-- The deploy window, both directions:
--   * a deprecation the OLD binary makes writes 0.05 and no `retired_at`.
--     Re-run section 3 after the binary swap (the statements are idempotent;
--     the runbook names them);
--   * an ADMIN deprecation the old binary makes goes through section 4's
--     re-bodied definer, which sets only `retired_at`: the old binary's
--     readers, which filter on `truth_value`, keep listing that row as live
--     until the swap. Keep the window short (no re-run fixes this one; the
--     new binary reads `retired_at`).
--
-- ===================================================================
-- 4. THE ADMIN DEFINER
--
-- 237's `epigraph_admin_deprecate_workflow_row` is re-bodied with the same
-- signature, owner, grants and search path: it sets `retired_at = now()` on a
-- row where it is NULL (so it can never un-retire one) and writes nothing
-- else to the row; the audit's row facts become `retired_at_before` /
-- `retired_at_after`. `CREATE OR REPLACE` keeps 237's owner
-- (`epigraph_maintenance`) and its EXECUTE grant.
--
-- ===================================================================
-- 5. THE PLAN STEP SKELETON
--
-- The step-order readers (`ordered_steps`, `resolve_steps_to_heads*`,
-- `plan_chain_order`, the step texts `find_workflow` returns) now drop a step
-- whose `executes` edge is out of force, so slot `i` is the same step in all
-- of them. The outcome reports' `step_index` resolution
-- (`WorkflowRepository::plan_step_claim_ids`) must agree, and it reads the
-- whole plan through 259's `epigraph_plan_step_skeleton`. That definer is
-- re-bodied with the same signature (so 259's owner and grant are kept): an
-- out-of-force `executes` edge is still returned, keeping its ordinal (a
-- deleted step is a hole in the plan, not an edge hidden from the caller, so
-- it must not cut every later position), with `level = NULL`, which the
-- server reads as "not a step". At most ONE row is kept per ordinal: a retired
-- edge is left out when a LIVE edge of the plan holds the same ordinal (an
-- append after deleting the last step reuses it; a retired edge takes no part
-- in where a new item goes), or when an EARLIER retired edge (by
-- `(created_at, id)`) holds it (that append deleted in turn). Either would
-- read as a repeated ordinal and cut the plan there. The caller-side read does
-- the same.
--
-- ===================================================================
-- 6. RETIRING A PLAN MEMBERSHIP
--
-- Since 120 an edge is owned by its WRITER's group, so the `executes` edges
-- of a plan the shared system agent ingested (before workflow writes moved to
-- the caller) are owned by that agent's group, or by the world group for an
-- edge older than 120. A writer of the plan's own owner group, who could
-- soft-delete such a step by writing its claim, could not retire its
-- membership edge on the stamp: `edges_update_owner` (117) admits only the
-- edge's owner or co-owner group.
--
-- `epigraph_retire_plan_members(p_workflow, p_edges)` retires exactly the
-- edges named (the caller read them on its own stamp, so it never names an
-- edge it cannot see), all or nothing:
--   * an elevated session is refused (WFO01, 42501);
--   * ADMISSION, first, so that a refusal says nothing about the ids named:
--     the session must be privileged (`epigraph_bypass()`, as in 117's
--     `edges_update_owner`), or write the `workflows` row's owner group (237's
--     `workflows_update_owner` predicate), or write the owner or co-owner
--     group of every id named, each an existing edge (117's rule); otherwise
--     WFO05, 42501, nothing written;
--   * then MEMBERSHIP: every id must be an in-force `executes` edge whose
--     source is `p_workflow` (WFO06, 22023, nothing written);
--   * then `valid_to = now()` on each, and the count is returned.
-- It writes no other column and no other row. SECURITY DEFINER on
-- `pg_catalog, pg_temp`, every name qualified, owned by
-- `epigraph_maintenance` (so its UPDATE passes `edges_update_owner` through
-- `epigraph_definer_bypass()`), EXECUTE revoked from PUBLIC and granted to
-- `epigraph_app` (`delete_step` runs on the request DSN). Under any other
-- owner its UPDATE is row-security filtered and the call fails closed: every
-- retirement of an edge the caller does not own matches no row.
--
-- ===================================================================
-- UNDO: `docs/runbooks/364-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
-- ===================================================================

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 2. THE COLUMN
-- ===================================================================
ALTER TABLE public.workflows ADD COLUMN IF NOT EXISTS retired_at timestamptz;

COMMENT ON COLUMN public.workflows.retired_at IS
    'When the workflow row was retired (deprecate_workflow); NULL while it is live. '
    'Lifecycle only: truth_value is belief. Rows retired before migration 364 carry '
    'the time 364 ran, not the time of their deprecation (backlog 99f6dd92).';

-- ===================================================================
-- 3. THE BACKFILL
-- ===================================================================
-- (a) Rows at the old deprecation value.
UPDATE public.workflows
   SET retired_at = now()
 WHERE retired_at IS NULL
   AND truth_value <= 0.05 + 1e-6;

-- (b) The lineage head's membership edge into a step `delete_step` deleted.
UPDATE public.edges e
   SET valid_to = now()
  FROM public.workflows w, public.claims c
 WHERE e.source_id = w.id
   AND e.source_type = 'workflow'
   AND e.target_type = 'claim'
   AND e.relationship = 'executes'
   AND e.valid_to IS NULL
   AND (e.valid_from IS NULL OR e.valid_from < now())
   AND c.id = e.target_id
   AND c.is_current
   AND c.truth_value <= 0.05 + 1e-6
   AND btrim(c.properties->>'level') = '2'
   AND NOT (COALESCE(c.properties, '{}'::jsonb) ? 'workflow_deprecation_retired')
   AND c.updated_at >= w.created_at
   AND w.generation = (SELECT max(h.generation)
                         FROM public.workflows h
                        WHERE h.canonical_name = w.canonical_name);

-- ===================================================================
-- 4. THE ADMIN DEFINER
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_admin_deprecate_workflow_row(
    p_client_id uuid,
    p_token_jti uuid,
    p_workflow  uuid,
    p_details   jsonb)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_admin uuid := public.epigraph_principal_id();
    v_owner_group uuid;
    v_visibility text;
    v_before timestamptz;
    v_after timestamptz;
    v_changed bigint;
BEGIN
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'WFO01: an elevated session writes no workflow row'
            USING ERRCODE = '42501';
    END IF;
    IF v_admin IS NULL THEN
        RAISE EXCEPTION 'ADM01: the admin workflow deprecation needs the session principal '
            '(epigraph.principal_id) set to the admin; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.oauth_clients c
         WHERE c.id = p_client_id
           AND c.agent_id = v_admin
           AND c.status = 'active'
           AND 'claims:admin' = ANY (c.granted_scopes)) THEN
        RAISE EXCEPTION 'ADM02: principal % holds no active claims:admin grant through '
            'client %; nothing was written', v_admin, p_client_id
            USING ERRCODE = '42501';
    END IF;
    IF p_details IS NOT NULL AND pg_catalog.jsonb_typeof(p_details) <> 'object' THEN
        RAISE EXCEPTION 'ADM05: the audit details must be a JSON object; nothing was written'
            USING ERRCODE = '22023';
    END IF;

    SELECT w.owner_group_id, w.visibility::text, w.retired_at
      INTO v_owner_group, v_visibility, v_before
      FROM public.workflows w
     WHERE w.id = p_workflow
       FOR UPDATE OF w;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ADM04: workflow % not found; nothing was written', p_workflow
            USING ERRCODE = 'P0002';
    END IF;

    UPDATE public.workflows w
       SET retired_at = pg_catalog.now()
     WHERE w.id = p_workflow
       AND w.retired_at IS NULL
    RETURNING w.retired_at INTO v_after;
    GET DIAGNOSTICS v_changed = ROW_COUNT;
    IF v_changed = 0 AND v_before IS NULL THEN
        -- Only under an owner that is not a maintenance member: loud.
        RAISE EXCEPTION 'WFO04: workflow % was not deprecated (0 rows); '
                        'is this function owned by epigraph_maintenance?', p_workflow
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details, correlation_id)
    VALUES (
        'workflows.admin_write',
        v_admin,
        true,
        COALESCE(p_details, '{}'::jsonb) || pg_catalog.jsonb_build_object(
            'admin_agent_id', v_admin,
            'client_id',      p_client_id,
            'token_jti',      p_token_jti,
            'workflow_id',    p_workflow,
            'workflow_row',   pg_catalog.jsonb_build_object(
                'owner_group_id',    v_owner_group,
                'visibility',        v_visibility,
                'retired_at_before', v_before,
                'retired_at_after',  COALESCE(v_after, v_before),
                'changed',           v_changed > 0)),
        pg_catalog.left(p_token_jti::text, 64));

    RETURN v_changed;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_admin_deprecate_workflow_row(uuid, uuid, uuid, jsonb)
    FROM PUBLIC;

-- ===================================================================
-- 5. THE PLAN STEP SKELETON
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_plan_step_skeleton(p_workflow uuid, p_visible uuid[])
RETURNS TABLE (
    slot integer,
    token integer,
    claim_id uuid,
    level text,
    plan_index integer,
    successors integer[]
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH ex AS (
        SELECT e.target_id,
               CASE WHEN e.valid_to IS NULL OR e.valid_to > pg_catalog.now()
                    THEN c.properties->>'level' END AS level,
               CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                    THEN (e.properties->>'plan_index')::int END AS plan_index,
               (row_number() OVER (
                    ORDER BY CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                                  THEN (e.properties->>'plan_index')::int
                                  ELSE 2147483647 END,
                             e.created_at ASC, c.id ASC))::int AS slot
          FROM public.edges e
          JOIN public.claims c ON c.id = e.target_id
         WHERE e.source_id = p_workflow AND e.relationship = 'executes'
           AND ((e.valid_to IS NULL OR e.valid_to > pg_catalog.now()) OR NOT EXISTS (
                SELECT 1 FROM public.edges l
                 WHERE l.source_id = p_workflow AND l.relationship = 'executes'
                   AND l.id <> e.id
                   AND ((l.valid_to IS NULL OR l.valid_to > pg_catalog.now())
                        OR (l.created_at, l.id) < (e.created_at, e.id))
                   AND (CASE WHEN l.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                             THEN (l.properties->>'plan_index')::int END)
                     = (CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                             THEN (e.properties->>'plan_index')::int END)))
    ), tok AS (
        SELECT ex.*, (min(ex.slot) OVER (PARTITION BY ex.target_id))::int AS token
          FROM ex
    ), ids AS (
        SELECT DISTINCT tok.target_id, tok.token FROM tok
    )
    SELECT t.slot,
           t.token,
           CASE WHEN t.target_id = ANY (p_visible) THEN t.target_id END,
           t.level,
           t.plan_index,
           COALESCE((SELECT array_agg(DISTINCT n.token ORDER BY n.token)
                       FROM public.edges f
                       JOIN ids n ON n.target_id = f.target_id
                      WHERE f.relationship = 'step_follows'
                        AND f.source_id = t.target_id
                        AND f.target_id <> t.target_id),
                    '{}'::int[])
      FROM tok t
     ORDER BY t.slot
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_plan_step_skeleton(uuid, uuid[]) FROM PUBLIC;

-- ===================================================================
-- 6. RETIRING A PLAN MEMBERSHIP
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_retire_plan_members(
    p_workflow uuid,
    p_edges    uuid[])
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_ids uuid[] := ARRAY(SELECT DISTINCT x FROM pg_catalog.unnest(p_edges) AS x
                           WHERE x IS NOT NULL);
    v_writable uuid[] := public.epigraph_writable_groups();
    v_owner uuid;
    v_members bigint;
    v_changed bigint;
BEGIN
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'WFO01: an elevated session writes no workflow row'
            USING ERRCODE = '42501';
    END IF;
    IF pg_catalog.cardinality(v_ids) = 0 THEN
        RETURN 0;
    END IF;

    SELECT w.owner_group_id INTO v_owner
      FROM public.workflows w
     WHERE w.id = p_workflow;

    -- ADMISSION FIRST, on positive evidence, so a refusal discloses nothing
    -- about the ids: a privileged session; a writer of the row's owner group
    -- (the row must exist); or a writer of the owner or co-owner group of
    -- EVERY id named, each an existing edge. An id that names no edge, or an
    -- edge of a group the session does not write, earns WFO05 like any other.
    IF NOT public.epigraph_bypass()
       AND NOT COALESCE(v_owner = ANY (v_writable), false)
       AND (SELECT pg_catalog.count(*)
              FROM public.edges e
             WHERE e.id = ANY (v_ids)
               AND (COALESCE(e.owner_group_id = ANY (v_writable), false)
                    OR COALESCE(e.co_owner_group_id = ANY (v_writable), false)))
           <> pg_catalog.cardinality(v_ids) THEN
        RAISE EXCEPTION 'WFO05: this session writes neither the owner group of workflow % '
                        'nor the group that owns each edge named; nothing was written', p_workflow
            USING ERRCODE = '42501';
    END IF;

    -- Then MEMBERSHIP: every id an in-force `executes` edge of this workflow.
    SELECT pg_catalog.count(*) INTO v_members
      FROM public.edges e
     WHERE e.id = ANY (v_ids)
       AND e.source_id = p_workflow
       AND e.source_type = 'workflow'
       AND e.relationship = 'executes'
       AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now());
    IF v_owner IS NULL OR v_members <> pg_catalog.cardinality(v_ids) THEN
        RAISE EXCEPTION 'WFO06: an edge named is not an in-force executes edge of workflow %; '
                        'nothing was written', p_workflow
            USING ERRCODE = '22023';
    END IF;

    UPDATE public.edges e
       SET valid_to = pg_catalog.now()
     WHERE e.id = ANY (v_ids)
       AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now());
    GET DIAGNOSTICS v_changed = ROW_COUNT;
    IF v_changed <> pg_catalog.cardinality(v_ids) THEN
        -- Only under an owner that is not a maintenance member: loud.
        RAISE EXCEPTION 'WFO05: % of % executes edges of workflow % were retired; '
                        'is this function owned by epigraph_maintenance?',
                        v_changed, pg_catalog.cardinality(v_ids), p_workflow
            USING ERRCODE = '42501';
    END IF;
    RETURN v_changed;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_retire_plan_members(uuid, uuid[]) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_retire_plan_members(uuid, uuid[]) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 364 plan '
                     'membership body stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_retire_plan_members(uuid, uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;
