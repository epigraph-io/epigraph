-- 518: a `refines` or `derived_from` edge mints no BP factor.
--
-- WHY. Both relationships are neutral: they record how a claim came to be, and
-- are not evidence for or against it. No edge-slot BBA is written for them
-- (`epigraph_engine` `restriction_kind`: Neutral), but the factor mint still
-- mapped them to `directional_support`, so belief propagation moved belief
-- along them.
--
-- WHAT THIS FILE DOES
--   1. Refuses (`55000`, nothing applied) unless the mint is 417's body.
--   2. Re-states that body with ONE addition: an early return for the two
--      relationships. The edge INSERT trigger and the candidate-commit trigger
--      both call this function, so it covers both. The match is exact:
--      `DERIVED_FROM` (a synthetic paraphrase to its source) is a different
--      relationship, and it and `derives_from` still mint.
--
-- NOT CHANGED HERE
--   * `edge_to_factor_type` keeps both rows: graph views, clustering and the
--     atlas flow read it for edge weights.
--   * Factors minted before 518 are NOT deleted, and BP reads them until they
--     are. `epigraph-operator factor-audit --class D2`, then `--class C2`
--     (each a dry run by default, each with a manifest that reverses it):
--     D2 passes a factor that holds the slot of a parallel belief-carrying
--     edge to that edge, C2 deletes the others. One that another class
--     describes (C1, C3, D, E) stays until that class is run.
--     `docs/runbooks/factor-audit.md`.
--   * `REGENERATE_EDGE_FACTORS_SQL` (repos/claim, the dedup and supersede
--     cascades) skips the two in the same change.
--
-- LOCK: none on a table; CREATE OR REPLACE of one function.
-- UNDO: `docs/runbooks/518-undo.sql` (re-states 417's body).

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_mint text;
BEGIN
    SELECT md5(p.prosrc) INTO v_mint FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_mint_edge_factor(public.edges)');
    IF v_mint IS DISTINCT FROM 'f081aa665438adec8835ea4e416ce80a' THEN
        RAISE EXCEPTION '518: epigraph_mint_edge_factor is not 417''s body (md5 %); nothing was changed',
                        COALESCE(v_mint, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_mint_edge_factor(p_edge public.edges)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    ft  VARCHAR;
    fwd DOUBLE PRECISION;
    rev DOUBLE PRECISION;
    pot JSONB;
    var_ids UUID[];
    matcher_score DOUBLE PRECISION;
BEGIN
    IF p_edge.source_type != 'claim' OR p_edge.target_type != 'claim' THEN
        RETURN;
    END IF;

    -- 262: a decomposition is not a BP coupling: a compound's belief is a
    -- query over its atoms' beliefs, never a factor between them, so no
    -- factor is minted for a `decomposes_to` edge, in any spelling.
    IF pg_catalog.lower(p_edge.relationship) = 'decomposes_to' THEN
        RETURN;
    END IF;

    -- 518: `refines` and `derived_from` record how a claim came to be, not
    -- evidence for or against it, so they couple nothing. Exact spellings:
    -- `DERIVED_FROM` is a different relationship and still mints.
    IF p_edge.relationship IN ('refines', 'derived_from') THEN
        RETURN;
    END IF;

    -- 417: a candidate or rejected edge, or one with a candidate or rejected
    -- endpoint, couples nothing. Its factor is minted when the last of the
    -- three is committed (epigraph_mint_factors_on_candidate_commit).
    IF p_edge.candidate_state <> 'committed'
       OR EXISTS (SELECT 1 FROM public.claims
                   WHERE id IN (p_edge.source_id, p_edge.target_id)
                     AND candidate_state <> 'committed') THEN
        RETURN;
    END IF;

    -- Skip edges involving superseded claims (unchanged from migration 090).
    IF EXISTS (SELECT 1 FROM public.claims WHERE id = p_edge.source_id AND COALESCE(is_current, true) = false)
       OR EXISTS (SELECT 1 FROM public.claims WHERE id = p_edge.target_id AND COALESCE(is_current, true) = false) THEN
        RETURN;
    END IF;

    SELECT factor_type, forward_strength, reverse_strength
    INTO ft, fwd, rev
    FROM public.edge_to_factor_type(p_edge.relationship);

    IF ft IS NULL THEN
        RETURN;
    END IF;

    -- Matcher-derived evidential_support edges carry their own per-edge
    -- strength in properties.score. Use it (clamped to [0, 1]) instead of
    -- the constant fallback so calibration of the matcher flows through.
    IF ft = 'evidential_support'
       AND p_edge.properties ? 'source'
       AND p_edge.properties->>'source' = 'cross_source_matcher'
       AND p_edge.properties ? 'score' THEN
        matcher_score := (p_edge.properties->>'score')::double precision;
        IF matcher_score IS NOT NULL THEN
            fwd := GREATEST(0.0, LEAST(1.0, matcher_score));
            rev := fwd;
        END IF;
    END IF;

    IF ft = 'mutual_exclusion' THEN
        pot := '{}';
    ELSIF ft = 'directional_support' THEN
        pot := pg_catalog.jsonb_build_object(
            'forward_strength', fwd,
            'reverse_strength', rev,
            'source_var', p_edge.source_id::text
        );
    ELSE
        pot := pg_catalog.jsonb_build_object('strength', fwd);
    END IF;

    IF p_edge.source_id < p_edge.target_id THEN
        var_ids := ARRAY[p_edge.source_id, p_edge.target_id];
    ELSE
        var_ids := ARRAY[p_edge.target_id, p_edge.source_id];
    END IF;

    INSERT INTO public.factors (factor_type, variable_ids, potential, description, properties)
    VALUES (
        ft,
        var_ids,
        pot,
        pg_catalog.format('Auto-generated from %s edge %s', p_edge.relationship, p_edge.id),
        pg_catalog.jsonb_build_object(
            'source_edge_id', p_edge.id,
            'relationship', p_edge.relationship,
            'edge_source_id', p_edge.source_id,
            'edge_target_id', p_edge.target_id
        )
    )
    ON CONFLICT DO NOTHING;
END;
$$;
COMMENT ON FUNCTION public.epigraph_mint_edge_factor(public.edges) IS
    'Migration 417: 262''s edge factor mint as a function of the edge row, skipping an edge '
    'that is not committed or has a non-committed claim endpoint. Migration 518: also skips '
    '`refines` and `derived_from`. Called by auto_create_factor_from_edge (INSERT) and '
    'epigraph_mint_factors_on_candidate_commit.';

REVOKE EXECUTE ON FUNCTION public.epigraph_mint_edge_factor(public.edges) FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_mint_edge_factor(public.edges) '
                'OWNER TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_mint_edge_factor(public.edges) '
                'FROM epigraph_app';
    END IF;
END $$;
