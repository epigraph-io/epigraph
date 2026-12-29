-- ===================================================================
-- 426-undo.sql: take migration 426 (`experiments` and `experiment_results`
-- carry their hypothesis's tenancy under FORCEd row security; backlog
-- 75d6dd3c) back out, in ONE transaction, on the migration (superuser or
-- maintenance) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 426 lists both tables in
-- `FORCE_PROTECTED_SET` and refuses to serve where they exist un-FORCEd; it
-- requires 426's triggers only while one of 426's functions exists, and this
-- file drops all of them.
--
-- WHAT IT DOES:
--   * drops the follow trigger on `claims`, and on both tables the INSERT
--     stamp, the results follow, the row guard and the owner guard;
--   * drops the five functions 426 created;
--   * restores 405's `epigraph_node_tenancy` body, verbatim (an edge onto an
--     experiment or a result meets as ('public', world) again);
--   * drops every policy 426 created, then NO FORCE and DISABLE row security;
--   * drops the two indexes, the six constraints and the four columns;
--   * puts the `experiment` and `experiment_result` tiers back to `derived`
--     and restores 069's `tenancy_exempt` row, verbatim.
--
-- WHAT IT LEAVES:
--   * every experiment and result row, with its tenancy columns gone: both
--     tables are readable to every application session again, the posture
--     they had before 426 (the routes' hypothesis gate still guards the
--     first-party reads);
--   * the edges 426's one-time re-meet narrowed: they STAY narrowed
--     (fail-closed; an operator re-meets them if that is wanted);
--   * 426's `_sqlx_migrations` row. Re-introducing the posture is a NEW
--     migration, never a re-run of 426;
--   * both tables in `docs/runbooks/079-undo.sql`'s list: `NO FORCE` on a
--     table that is not FORCEd is a no-op.
--
-- ORDER: run it before 405's undo (this file restores 405's oracle body), and
-- after `546-undo.sql`, whose propagation reads the columns this file drops
-- (`472-undo.sql`, which goes before this one, refuses until that has run).
-- Run 470's undo before it: 470's `_declared_edges_follow` triggers on both
-- tables name the columns this file drops, and while they stand it REFUSES
-- (55000, nothing changed).
-- It REFUSES (55000, nothing changed) unless `epigraph_node_tenancy` is
-- 426's body or the 405 body it restores: a later migration that re-stated
-- the oracle (another arm) must be undone first, or restoring 405's body here
-- would silently drop that arm and its edges would meet as public. Idempotent:
-- a second run finds 405's body and changes nothing.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regprocedure('public.epigraph_declared_edges_follow()') IS NOT NULL THEN
        RAISE EXCEPTION '426-undo: migration 470 is in place, and its triggers name columns '
                        'this file drops. Run 470-undo.sql first; nothing was changed'
              USING ERRCODE = '55000';
    END IF;
END $$;

DO $$
DECLARE v_node text;
BEGIN
    SELECT md5(p.prosrc) INTO v_node FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_node_tenancy(uuid, text)'::regprocedure;
    -- 426's body, or 405's (a second run).
    IF v_node IS DISTINCT FROM '97241dbf3627cd87e3192465e7a84b51'
       AND v_node IS DISTINCT FROM 'c93127fbae664606bfa2cdd5485dd22b' THEN
        RAISE EXCEPTION '426-undo: epigraph_node_tenancy (prosrc md5 %) is neither 426''s '
                        'body nor 405''s: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', v_node
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS claims_experiments_inherit_tenancy ON public.claims;
DROP TRIGGER IF EXISTS experiments_inherit_tenancy ON public.experiments;
DROP TRIGGER IF EXISTS experiments_experiment_results_inherit_tenancy ON public.experiments;
DROP TRIGGER IF EXISTS experiments_row_guard ON public.experiments;
DROP TRIGGER IF EXISTS experiments_owner_immutable ON public.experiments;
DROP TRIGGER IF EXISTS experiment_results_inherit_tenancy ON public.experiment_results;
DROP TRIGGER IF EXISTS experiment_results_row_guard ON public.experiment_results;
DROP TRIGGER IF EXISTS experiment_results_owner_immutable ON public.experiment_results;

DROP FUNCTION IF EXISTS public.epigraph_experiment_inherit_tenancy();
DROP FUNCTION IF EXISTS public.epigraph_experiment_result_inherit_tenancy();
DROP FUNCTION IF EXISTS public.epigraph_claim_experiments_follow();
DROP FUNCTION IF EXISTS public.epigraph_experiment_results_follow();
DROP FUNCTION IF EXISTS public.epigraph_experiment_row_guard();

-- 405's oracle, byte for byte.
CREATE OR REPLACE FUNCTION public.epigraph_node_tenancy(p_id uuid, p_type text)
RETURNS TABLE (g uuid, v character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF p_type = 'claim' THEN
        RETURN QUERY SELECT c.owner_group_id, c.visibility FROM public.claims c WHERE c.id = p_id;
    ELSIF p_type = 'evidence' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility FROM public.evidence e WHERE e.id = p_id;
    ELSIF p_type = 'workflow' THEN
        -- 219: a plan's row carries its tenancy since 183.
        RETURN QUERY SELECT w.owner_group_id, w.visibility FROM public.workflows w WHERE w.id = p_id;
    ELSIF p_type = 'paper' THEN
        -- 246: a paper's row carries its ingest's tenancy.
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.papers p WHERE p.id = p_id;
    ELSIF p_type = 'frame' THEN
        -- 258: the four registries carry their tenancy since 062.
        RETURN QUERY SELECT f.owner_group_id, f.visibility FROM public.frames f WHERE f.id = p_id;
    ELSIF p_type = 'context' THEN
        RETURN QUERY SELECT x.owner_group_id, x.visibility FROM public.contexts x WHERE x.id = p_id;
    ELSIF p_type = 'perspective' THEN
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.perspectives p WHERE p.id = p_id;
    ELSIF p_type = 'community' THEN
        RETURN QUERY SELECT m.owner_group_id, m.visibility FROM public.communities m WHERE m.id = p_id;
    ELSIF p_type = 'agent' THEN
        -- 405: a group author node carries its ingest's tenancy. Every other
        -- agent (no scope) finds no row here and gets the old answer below.
        RETURN QUERY SELECT a.scope_group_id, 'group'::character varying(16)
                       FROM public.agents a
                      WHERE a.id = p_id AND a.scope_group_id IS NOT NULL;
    END IF;
    -- An edge pointing at an unscoped agent or a task has no tenancy of its own,
    -- so it contributes 'public' to the meet and never BLOCKS privatization.
    IF NOT FOUND THEN
        RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,
                            'public'::character varying(16);
    END IF;
END $$;

DO $$
DECLARE t text; p text;
BEGIN
    FOREACH t IN ARRAY ARRAY['experiments', 'experiment_results'] LOOP
        FOREACH p IN ARRAY ARRAY['_tenancy', '_delete_owner', '_elevated_no_insert',
                                 '_elevated_no_update', '_elevated_no_delete'] LOOP
            EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || p, t);
        END LOOP;
        EXECUTE format('ALTER TABLE public.%I NO FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE public.%I DISABLE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP INDEX IF EXISTS public.%I', t || '_group_owner_idx');
        EXECUTE format('ALTER TABLE public.%I '
                       'DROP CONSTRAINT IF EXISTS %I, '
                       'DROP CONSTRAINT IF EXISTS %I, '
                       'DROP CONSTRAINT IF EXISTS %I, '
                       'DROP COLUMN IF EXISTS owner_group_id, '
                       'DROP COLUMN IF EXISTS visibility',
                       t, t || '_group_needs_real_group', t || '_owner_group_fkey',
                       t || '_visibility_check');
    END LOOP;
END $$;

UPDATE public.entity_types SET tenancy_tier = 'derived'
 WHERE type_name IN ('experiment', 'experiment_result');

-- 069's row, verbatim.
INSERT INTO public.tenancy_exempt (table_name, reason, residual, reviewed_by) VALUES
 ('experiments',
  'Generator B hit via experiments_hypothesis_id_fkey. Carries protocol text '
  'derived from a claim but was not in 062''s tier-A list; adding columns now '
  'would give it coverage that 070/074/077 do not extend, which is worse than '
  'a stated exemption.',
  'protocol / protocol_source disclose the design of an experiment whose '
  'hypothesis is a private claim. NOT CLOSED IN V1. Must become tier A before '
  'PR-18 ships privatization.',
  'PENDING')
ON CONFLICT (table_name) DO NOTHING;

COMMIT;
