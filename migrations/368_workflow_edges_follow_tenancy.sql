-- 368: re-tenanting a `workflows` row re-meets that row's own edges
-- (backlog 67befd57).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- Since 219 a `workflow` endpoint contributes its own row's tenancy
-- (`workflows.owner_group_id`, `visibility`, 183) to an edge's meet. Two
-- writers apply that meet: the write-time stamp (`epigraph_edges_tenancy`,
-- 120/284) and the claim-side propagation (`epigraph_propagate_tenancy`, arm
-- (d), 122/219/354), which fires when a CLAIM changes its pair. Nothing fired
-- when only a WORKFLOW row changed its pair; 219's "NOT changed" recorded it.
-- The acts that re-tenant a plan re-meet its edges themselves (the
-- privatization batch's `restrict_plan_workflows_conn` and
-- `restore_plan_workflows_conn`, and `epigraph-cli reown-workflows`), but any
-- other re-tenant of a `workflows` row by a privileged session (183's
-- `workflows_owner_immutable` / `workflows_visibility_immutable` admit no
-- other) left the row's `executes`, `variant_of` and `AUTHORED` edges on the
-- old tuple:
--
--   * moved from group A to group B, they stayed A's: a member of A, no
--     longer a reader of the plan, still listed its step links and lineage,
--     and a member of B, its new reader, did not;
--   * narrowed from public into a group, they stayed public: a reader listing
--     the edges into a public step or a public parent generation saw the
--     now-private plan.
--
-- (`tenancy-backfill` meets a workflow endpoint since its MET_ENDPOINTS
-- gained `workflows`, so its settle of world edges over private endpoints
-- covers the second case after the fact; nothing covered the first.)
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `epigraph_workflow_edges_follow()`, a maintenance-owned SECURITY
--      DEFINER trigger body. It re-meets every edge with the changed row as
--      its `workflow` source or target, by arm (d)'s rule EXACTLY (354's
--      body): each endpoint is read from its own row (claims, evidence,
--      workflows, papers and the four registries; any other type is
--      ('public', world)); the meet is 072's three CASEs; a DECLARED edge
--      (260) takes `epigraph_edge_declared_meet` (284: its declaration
--      intersected with the meet), a derived one the meet itself; and an edge
--      is written only when the meet is `group` and its (owner, visibility,
--      co-owner) triple differs. So it narrows and moves between groups, and
--      NEVER makes an edge public: a workflow widened back to public keeps an
--      edge whose other end is public where it is, as a claim widened outside
--      publicize does. The acts that widen a plan widen its edges themselves
--      (the privatization restore's `recompute_boundary_meet_conn`,
--      `reown-workflows`' reversal). It can still hand an edge to a wider
--      reader set within the group rule, exactly as arm (d) does: an edge
--      from a workflow in group A to a claim in group B is met `(A, co B)`,
--      readable by a member of both; widen the workflow to public and the
--      meet is `(B, no co-owner)`, readable by every member of B, who reads
--      both endpoints by then.
--      Like arm (d) it refuses to run RLS-filtered (42501): under an owner
--      that is not `epigraph_maintenance` (or a superuser) its UPDATE would
--      see only the edges the re-tenanting session's stamp reads.
--   2. One opt-out, for a caller that re-meets the edges itself: a
--      PRIVILEGED session (`epigraph_bypass()`, keyed on session_user) that
--      sets `epigraph.workflow_edges_remeet_xact` to ITS OWN transaction id
--      (`pg_current_xact_id()::text`) around its `workflows` UPDATE. The
--      value names one transaction, so the opt-out cannot outlive it: a
--      session-level `SET`, an `ALTER ROLE ... SET`, or a `-c` option on a
--      connection string holds a fixed value that no later transaction's id
--      matches, and a constant such as `on` matches none (the
--      `epigraph.atlas_layout_bumped_xact` shape, 197).
--      `reown-workflows` does, forward and reverse: it narrows the
--      plan's workflow-only edges itself, compare-and-swapped on their prior,
--      and its census counts every update on `edges` against its plan, so a
--      trigger write ahead of it (or a second write of an edge between a
--      moving workflow and a moving claim in a group-to-group move: once
--      half-met, once met) would refuse every narrowing batch. Nothing else
--      sets it, and an application session cannot use it: it changes the
--      pair only through a maintenance-owned definer (183's guards), and
--      `epigraph_bypass()` is false for it whatever it sets.
--   3. `workflows_edges_inherit_tenancy`, AFTER UPDATE OF owner_group_id,
--      visibility ON workflows, FOR EACH ROW, WHEN the pair is DISTINCT: 240's
--      `workflows_behavioral_executions_inherit_tenancy` shape, so the
--      workflow writes that touch neither column (metadata, truth value, goal
--      embedding) never reach it. A row trigger fires after the whole
--      statement, so an edge between two workflows moved by one statement is
--      met with both new rows (the first firing writes it, the second finds
--      it already met). Named inside the `%_inherit_tenancy` pattern so the
--      enabled-trigger checks (`AppState::assert_tenancy_triggers_armed_on`,
--      `tenancy_required.rs` A5, `tenancy_triggers.rs`,
--      `locked_decisions.rs` D1) report it when it is disabled.
--   4. Re-owns the body to `epigraph_maintenance` (guarded on the role, as
--      240 section 7), registered in `tenancy_backfill.rs`'s deferred
--      definer list.
--
-- Within the acts that already re-meet: the privatization batch re-tenants
-- its rows first and re-meets after, on one transaction, so this trigger
-- writes first and the batch's re-meet finds the edges already at the same
-- answer (its `held` report is decided from the meet, not from what it
-- writes; its widening restore is left to it, item 1). `reown-workflows`
-- opts out (item 2) and keeps re-meeting its own edges as before.
--
-- NOT changed:
--   * no one-time re-meet. An edge left stale by an earlier re-tenant stays
--     until a re-tenant of its workflow or claim fires again, or an operator
--     re-meets it (`tenancy-backfill` settles a world edge over a private
--     endpoint; a group edge left in the OLD group has no settle). Measure it
--     before deciding (migrations/README.md, 368).
--   * `epigraph_propagate_tenancy`, `epigraph_edges_tenancy`,
--     `epigraph_node_tenancy`, every policy. No shared body is re-stated, so
--     there is no md5 guard.
--   * the other endpoint types that carry their own tenancy (papers, frames,
--     contexts, perspectives, communities): re-tenanting one of THOSE rows
--     still does not re-meet its edges.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Apply as the maintenance role or a superuser (the OWNER TO below needs a
-- member of `epigraph_maintenance`). Deploy order: roll out the operator
-- binary built with this change (its `reown-workflows` sets the opt-out; on a
-- database below 368 the setting is read by nothing) BEFORE or WITH the
-- migration. An older `reown-workflows` on a 368 database does not opt out:
-- the trigger moves the workflow-only edges first, the tool's
-- compare-and-swap then writes none of them and its census refuses the
-- `--apply` (exit non-zero, nothing commits; rerun with the new binary). No
-- other binary depends on it.
--
-- Undo: `docs/runbooks/368-undo.sql` drops the trigger and the function. The
-- edges it re-met STAY re-met (fail-closed).

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 1. THE BODY: arm (d)'s edge statement, keyed on the changed workflow
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_workflow_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: a workflow''s edge re-meet requires a '
                        'maintenance-role owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    -- A privileged SESSION that re-meets the row's edges itself, on the same
    -- transaction, says so (section 1, item 2): `reown-workflows`, whose
    -- census accounts for every edge write it makes. `epigraph_bypass()`
    -- reads session_user, so no application session can opt out, through a
    -- definer or otherwise.
    -- The marker must name THIS transaction (section 1, item 2), so a
    -- session-, role- or connection-level setting never opts out.
    IF public.epigraph_bypass()
       AND pg_catalog.current_setting('epigraph.workflow_edges_remeet_xact', true)
           = pg_catalog.pg_current_xact_id()::text THEN
        RETURN NULL;
    END IF;
    -- 354's arm (d) statement, byte for byte but for `e2`: the edges with the
    -- changed row as a `workflow` endpoint, found by two equi-joins (122,
    -- OB6), instead of the edges touching the changed claims.
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.source_id = NEW.id AND x.source_type = 'workflow'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'workflow') e2
          LEFT JOIN public.claims   sc ON e2.source_type = 'claim'    AND sc.id = e2.source_id
          LEFT JOIN public.evidence se ON e2.source_type = 'evidence' AND se.id = e2.source_id
          LEFT JOIN public.workflows sw ON e2.source_type = 'workflow' AND sw.id = e2.source_id
          LEFT JOIN public.papers    sa ON e2.source_type = 'paper'    AND sa.id = e2.source_id
          LEFT JOIN public.frames       sf ON e2.source_type = 'frame'       AND sf.id = e2.source_id
          LEFT JOIN public.contexts     sx ON e2.source_type = 'context'     AND sx.id = e2.source_id
          LEFT JOIN public.perspectives sp ON e2.source_type = 'perspective' AND sp.id = e2.source_id
          LEFT JOIN public.communities  sm ON e2.source_type = 'community'   AND sm.id = e2.source_id
          LEFT JOIN public.claims   tc ON e2.target_type = 'claim'    AND tc.id = e2.target_id
          LEFT JOIN public.evidence te ON e2.target_type = 'evidence' AND te.id = e2.target_id
          LEFT JOIN public.workflows tw ON e2.target_type = 'workflow' AND tw.id = e2.target_id
          LEFT JOIN public.papers    ta ON e2.target_type = 'paper'    AND ta.id = e2.target_id
          LEFT JOIN public.frames       tf ON e2.target_type = 'frame'       AND tf.id = e2.target_id
          LEFT JOIN public.contexts     tx ON e2.target_type = 'context'     AND tx.id = e2.target_id
          LEFT JOIN public.perspectives tp ON e2.target_type = 'perspective' AND tp.id = e2.target_id
          LEFT JOIN public.communities  tm ON e2.target_type = 'community'   AND tm.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            'public'::character varying(16)) AS v) t
          ) mm
          CROSS JOIN LATERAL public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND NOT (e.visibility = 'group' AND m.v = 'public')
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_workflow_edges_follow() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_workflow_edges_follow() IS
    'Migration 368: re-meets the edges of a workflows row whose (owner_group_id, visibility) '
    'changed, by epigraph_propagate_tenancy''s edge rule (narrows or moves, never makes an edge public; a '
    'declared edge takes epigraph_edge_declared_meet). Trigger body of '
    'workflows_edges_inherit_tenancy; maintenance-owned.';

-- ===================================================================
-- 2. THE TRIGGER: 240's shape
-- ===================================================================
DROP TRIGGER IF EXISTS workflows_edges_inherit_tenancy ON public.workflows;
CREATE TRIGGER workflows_edges_inherit_tenancy
    AFTER UPDATE OF owner_group_id, visibility ON public.workflows
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_workflow_edges_follow();

-- ===================================================================
-- 3. OWNERSHIP. Guarded on the role, as 240 section 7.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_workflow_edges_follow() '
                'OWNER TO epigraph_maintenance';
    END IF;
END $$;
