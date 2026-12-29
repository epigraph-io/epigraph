-- ===================================================================
-- 472-undo.sql: take migration 472 (`analyses` carries the tenancy of the
-- claims it concludes on, under FORCEd row security; backlog 75d6dd3c) back
-- out, in ONE transaction, on the migration (superuser or maintenance) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 472 lists `analyses` in
-- `FORCE_PROTECTED_SET`, refuses to serve where it is un-FORCEd, and writes
-- `concluded_claim_ids`, which this file drops.
--
-- WHAT IT DOES: drops 472's triggers, functions, policies, indexes,
-- constraints and three columns; NO FORCE and DISABLE row security; restores
-- 426's `epigraph_node_tenancy` and 421's `epigraph_provenance_record_tenancy`
-- verbatim; puts the `analysis` tier back to `derived`.
--
-- WHAT IT LEAVES:
--   * every analysis row, readable to every application session again;
--   * the edges and the `provenance_log` rows 472 narrowed: they STAY narrowed;
--   * 472's `_sqlx_migrations` row. Re-introducing the posture is a NEW
--     migration, never a re-run of 472;
--   * `analyses` in `docs/runbooks/079-undo.sql`'s list, a no-op there.
--
-- ORDER: after `545-undo.sql` and `544-undo.sql` where those stand (544's trigger on
-- `analyses` names two of the columns; this file fails on it and changes nothing);
-- before 470's undo, which drops the function one of 472's triggers
-- calls (it refuses, 55000, while 472 stands), and before 426's and 421's,
-- which this file's two restored bodies belong to. AFTER `546-undo.sql`: 546's
-- tenancy propagation reads the columns this file drops, and it REFUSES
-- (55000) while that body stands. It also REFUSES (55000, nothing changed) unless both functions are
-- 472's bodies or the ones it restores. Idempotent.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_node text; v_rec text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.oid = to_regprocedure('public.epigraph_propagate_tenancy()')
                  AND strpos(p.prosrc, 'public.analyses') > 0) THEN
        RAISE EXCEPTION '472-undo: migration 546 is in place, and its tenancy propagation reads '
                        'columns this file drops. Run 546-undo.sql first; nothing was changed'
              USING ERRCODE = '55000';
    END IF;
    SELECT md5(p.prosrc) INTO v_node FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_node_tenancy(uuid, text)'::regprocedure;
    SELECT md5(p.prosrc) INTO v_rec FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_provenance_record_tenancy(text, uuid)'::regprocedure;
    IF v_node NOT IN ('77ead2c4086d2b687687b4a92ebeee8c', '97241dbf3627cd87e3192465e7a84b51')
       OR v_rec NOT IN ('aaffabe02d6907082ed7c9ae507a6a9b', 'e8dba2280d94559639f661de2c87d73c') THEN
        RAISE EXCEPTION '472-undo: epigraph_node_tenancy (prosrc md5 %) or '
                        'epigraph_provenance_record_tenancy (%) is neither 472''s body nor the '
                        'one this file restores: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', v_node, v_rec
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS claims_analyses_inherit_tenancy ON public.claims;
DROP TRIGGER IF EXISTS analyses_provenance_log_inherit_tenancy ON public.analyses;
DROP TRIGGER IF EXISTS analyses_declared_edges_follow ON public.analyses;
DROP TRIGGER IF EXISTS analyses_inherit_tenancy ON public.analyses;
DROP TRIGGER IF EXISTS analyses_row_guard ON public.analyses;
DROP TRIGGER IF EXISTS analyses_owner_immutable ON public.analyses;

DROP FUNCTION IF EXISTS public.epigraph_claim_analyses_follow();
DROP FUNCTION IF EXISTS public.epigraph_analysis_inherit_tenancy();
DROP FUNCTION IF EXISTS public.epigraph_analysis_row_guard();
DROP FUNCTION IF EXISTS public.epigraph_analysis_conclusion_tenancy(uuid[], uuid, uuid);

-- 426's body, on 447's search_path.
CREATE OR REPLACE FUNCTION public.epigraph_node_tenancy(p_id uuid, p_type text)
RETURNS TABLE (g uuid, v character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
    ELSIF p_type = 'experiment' THEN
        -- 426: an experiment carries its hypothesis's tenancy.
        RETURN QUERY SELECT q.owner_group_id, q.visibility FROM public.experiments q WHERE q.id = p_id;
    ELSIF p_type = 'experiment_result' THEN
        -- 426: a result carries its experiment's tenancy.
        RETURN QUERY SELECT k.owner_group_id, k.visibility
                       FROM public.experiment_results k WHERE k.id = p_id;
    END IF;
    -- An edge pointing at an unscoped agent or a task has no tenancy of its own,
    -- so it contributes 'public' to the meet and never BLOCKS privatization.
    IF NOT FOUND THEN
        RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,
                            'public'::character varying(16);
    END IF;
END $$;

-- 421's oracle, byte for byte.
CREATE OR REPLACE FUNCTION public.epigraph_provenance_record_tenancy(p_type text, p_id uuid)
RETURNS TABLE (g uuid, v character varying(16), co uuid)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_type = 'claim' THEN
        RETURN QUERY SELECT c.owner_group_id, c.visibility, NULL::uuid
                       FROM public.claims c WHERE c.id = p_id FOR SHARE;
    ELSIF p_type = 'evidence' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility, NULL::uuid
                       FROM public.evidence e WHERE e.id = p_id FOR SHARE;
    ELSIF p_type = 'trace' THEN
        RETURN QUERY SELECT t.owner_group_id, t.visibility, NULL::uuid
                       FROM public.reasoning_traces t WHERE t.id = p_id FOR SHARE;
    ELSIF p_type = 'frame' THEN
        RETURN QUERY SELECT f.owner_group_id, f.visibility, NULL::uuid
                       FROM public.frames f WHERE f.id = p_id FOR SHARE;
    ELSIF p_type = 'edge' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility, e.co_owner_group_id
                       FROM public.edges e WHERE e.id = p_id FOR SHARE;
    ELSIF p_type = 'agent' THEN
        RETURN QUERY SELECT COALESCE(a.scope_group_id,
                                     '00000000-0000-0000-0000-000000000000'::uuid),
                            (CASE WHEN a.scope_group_id IS NULL THEN 'public'
                                  ELSE 'group' END)::character varying(16),
                            NULL::uuid
                       FROM public.agents a WHERE a.id = p_id FOR SHARE;
    ELSIF p_type = 'analysis' THEN
        RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,
                            'public'::character varying(16), NULL::uuid
                       FROM public.analyses a WHERE a.id = p_id;
    END IF;
END $$;

DROP POLICY IF EXISTS analyses_tenancy ON public.analyses;
DROP POLICY IF EXISTS analyses_delete_owner ON public.analyses;
DROP POLICY IF EXISTS analyses_elevated_no_insert ON public.analyses;
DROP POLICY IF EXISTS analyses_elevated_no_update ON public.analyses;
DROP POLICY IF EXISTS analyses_elevated_no_delete ON public.analyses;
ALTER TABLE public.analyses NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.analyses DISABLE ROW LEVEL SECURITY;
DROP INDEX IF EXISTS public.analyses_group_owner_idx;
DROP INDEX IF EXISTS public.analyses_concluded_claims_idx;
ALTER TABLE public.analyses
    DROP CONSTRAINT IF EXISTS analyses_group_needs_real_group,
    DROP CONSTRAINT IF EXISTS analyses_owner_group_fkey,
    DROP CONSTRAINT IF EXISTS analyses_visibility_check,
    DROP COLUMN IF EXISTS owner_group_id,
    DROP COLUMN IF EXISTS visibility,
    DROP COLUMN IF EXISTS concluded_claim_ids;

UPDATE public.entity_types SET tenancy_tier = 'derived' WHERE type_name = 'analysis';

COMMIT;
