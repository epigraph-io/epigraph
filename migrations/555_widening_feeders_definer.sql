-- 555: which claims that feed others a widening act has yet to follow up.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- A widening act (publicize, share, a plan's revert, an operator's move) derives
-- the BBAs its claims' edges give anew, and leaves what its session cannot do to
-- the maintenance replay. An act that refolds a claim fed by such a one derives
-- that edge anew itself (`epigraph_engine::visibility_act`), so it asks which
-- those are. What the replay still has to do is on audit rows that only the
-- maintenance session reads (514), and publicize and share run as their caller.
--
--   1. `epigraph_unfollowed_feeders(uuid[], uuid[])`: the pairs (source, holder)
--      of the holders named, for which an act on the source is not followed up
--      yet; the second list are sources to leave out. The rule is stated here
--      once: `epigraph_db::repos::admin_cascade::unfollowed_feeders` only calls
--      it, on either kind of session.
--   2. `security_events_widening_repair_read` (514) gains one arm: a body running
--      as `epigraph_maintenance` reads the `cascade.widening_continued` rows,
--      where an operator's move and a repair in passes keep their claims. The
--      other rows 514 names stay as they were. No other definer reads a row of
--      that type: each one that reads this table names the types it wants.
--
-- WHO GETS WHAT. The maintenance session: every pair. Any other session: a pair
-- only when it may write the holder, and may read the source, the edge and the
-- BBA by the rules row security applies to them. So it learns of a claim it reads
-- already, through a link it reads already, that its number is still being
-- followed up; not by whose act, of which kind, when, or with which other claims.
--
-- WHICH ACTS. Those from 2026-12-17 on (`admin_cascade::WIDENING_ACTS_FROM`),
-- until their repair is recorded as applied, also where it failed or was retired:
-- the claims moved and those a record of the progress names. Of a plan's revert,
-- only the claims whose cached belief was written while the plan held them
-- (`admin_cascade::unchanged_while_held`), since the replay leaves what the
-- others give.
--
-- ===================================================================
-- 2. DEPLOY
-- ===================================================================
--
-- BEFORE the binaries built with it: they call the function in every publicize,
-- share, plan revert, operator move and replay. An older binary does not call it.
-- After 514, which it re-states, and 415. No row is read or changed. The policy
-- takes ACCESS EXCLUSIVE on `security_events` for an instant; `lock_timeout` is
-- 3s, and a run that times out has changed nothing. Undo:
-- `docs/runbooks/555-undo.sql`, once the binaries are rolled back.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    -- `pg_get_expr` prints `public.` or not after the session's search_path.
    v_qual text;
BEGIN
    SELECT md5(replace(pg_get_expr(p.polqual, p.polrelid), 'public.', '')) INTO v_qual
      FROM pg_catalog.pg_policy p
     WHERE p.polrelid = 'public.security_events'::regclass
       AND p.polname = 'security_events_widening_repair_read'
       AND p.polcmd = 'r' AND NOT p.polpermissive AND p.polroles = '{0}'::oid[];
    IF v_qual IS DISTINCT FROM 'a87ca03dbb1f9557abd9f98d6c11e546' THEN
        RAISE EXCEPTION '555: policy security_events_widening_repair_read (md5 %) is not 514''s; '
                        'nothing was changed', COALESCE(v_qual, '(absent)')
              USING ERRCODE = '55000',
                    HINT = 'Another migration re-stated it, or 514 is not applied. Apply a reconciling migration that carries both deltas instead of this one.';
    END IF;
END $$;

ALTER POLICY security_events_widening_repair_read ON public.security_events
    USING (
        (lower(btrim(event_type)) <> 'cascade.widening_continued'
         AND (lower(btrim(event_type)) <> 'cascade.belief_rederived_ids'
              OR (details->>'cause') IS DISTINCT FROM 'widening'))
        OR (SELECT public.epigraph_bypass())
        OR (lower(btrim(event_type)) = 'cascade.widening_continued'
            AND (SELECT public.epigraph_definer_bypass())));

-- New, with no predecessor: plain CREATE, so a name already taken fails the
-- migration instead of being replaced.
CREATE FUNCTION public.epigraph_unfollowed_feeders(p_holders uuid[], p_except uuid[])
RETURNS TABLE (source_id uuid, holder_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_all      boolean := public.epigraph_bypass();
    v_reads    uuid[]  := public.epigraph_session_groups();
    v_writes   uuid[]  := public.epigraph_writable_groups();
    v_sources  uuid[];
    v_holders  uuid[];
    v_open     uuid[];
BEGIN
    SELECT array_agg(f.s ORDER BY f.s, f.h), array_agg(f.h ORDER BY f.s, f.h)
      INTO v_sources, v_holders
      FROM (SELECT DISTINCT ed.source_id AS s, mf.claim_id AS h
              FROM public.mass_functions mf
              JOIN public.edges ed ON ed.id = mf.slot_id
              JOIN public.claims src ON src.id = ed.source_id
              JOIN public.claims held ON held.id = mf.claim_id
             WHERE mf.claim_id = ANY(p_holders)
               AND mf.slot_kind = 'edge' AND mf.retracted_at IS NULL
               AND ed.source_type = 'claim'
               AND ed.source_id <> ALL(COALESCE(p_except, '{}'))
               AND (v_all
                    OR (held.owner_group_id = ANY(v_writes)
                        AND (src.visibility = 'public' OR src.owner_group_id = ANY(v_reads))
                        AND (mf.visibility = 'public' OR mf.owner_group_id = ANY(v_reads))
                        AND (ed.visibility = 'public'
                             OR (ed.owner_group_id = ANY(v_reads)
                                 AND (ed.co_owner_group_id IS NULL
                                      OR ed.co_owner_group_id = ANY(v_reads))))))) f;
    IF v_sources IS NULL THEN
        RETURN;
    END IF;

    WITH unfinished AS MATERIALIZED (
        SELECT e.id::text AS id, e.event_type, e.details, e.created_at
          FROM public.security_events e
         WHERE e.event_type IN ('claim.publicized', 'claim.shared_with_team',
                                'cascade.plan_reverted', 'cascade.operator_moved')
           AND e.success
           AND e.created_at >= '2026-12-17T00:00:00Z'::timestamptz
           AND NOT EXISTS (SELECT 1 FROM public.security_events a
                            WHERE a.event_type = 'cascade.admin_applied'
                              AND a.details->>'cause' = 'widening'
                              AND a.details->'trigger'->>'subject_id' = e.id::text)),
    lists AS (
        SELECT u.details->'claim_ids' AS ids FROM unfinished u
         UNION ALL
        SELECT p.details->'progress'->'next' FROM unfinished u
          JOIN public.security_events p ON p.event_type = 'cascade.widening_continued'
                                       AND p.details->'trigger'->>'subject_id' = u.id),
    listed AS MATERIALIZED (
        SELECT DISTINCT x.id FROM lists l CROSS JOIN LATERAL jsonb_array_elements_text(
            CASE WHEN jsonb_typeof(l.ids) = 'array' THEN l.ids ELSE '[]' END) AS x(id))
    SELECT array_agg(o.id) INTO v_open
      FROM (SELECT s.id FROM unnest(v_sources) AS s(id)
             WHERE s.id::text IN (SELECT listed.id FROM listed)
             UNION
            SELECT a.entity_id
              FROM unfinished u
              JOIN public.privatization_audit a ON a.plan_id = (u.details->>'plan_id')::uuid
              JOIN public.claims c ON c.id = a.entity_id
             WHERE u.event_type = 'cascade.plan_reverted'
               AND a.kind = 'claim' AND a.action = 'item.revert'
               AND a.created_at = u.created_at AND a.entity_id = ANY(v_sources)
               -- Not one whose cache is from before the plan took it.
               AND (c.pignistic_prob IS NOT NULL
                    AND c.plausibility - c.belief > 1e-9
                    AND c.belief_folded_at <
                        (SELECT min(t.created_at) FROM public.privatization_audit t
                          WHERE t.plan_id = a.plan_id AND t.entity_id = a.entity_id
                            AND t.kind = 'claim'
                            AND t.action IN ('item.apply', 'item.reassign'))) IS NOT TRUE) o;

    RETURN QUERY
        SELECT f.s, f.h FROM unnest(v_sources, v_holders) WITH ORDINALITY AS f(s, h, n)
         WHERE f.s IN (SELECT unnest(v_open)) ORDER BY f.n;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_unfollowed_feeders(uuid[], uuid[]) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_unfollowed_feeders(uuid[], uuid[]) IS
    'Migration 555: of the claims named, which hold a BBA over an edge from a claim that a '
    'widening act has yet to follow up, as (source, holder). An application session is told only '
    'of holders it writes, over sources, edges and BBAs it reads.';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_unfollowed_feeders(uuid[], uuid[]) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 555 body stays '
                     'owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_unfollowed_feeders(uuid[], uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;
