-- ===================================================================
-- 417-undo.sql: take migration 417 (the candidate state on claims and
-- edges, backlog d24e7189) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Drops the guard and commit-mint triggers and their two functions.
--   2. Re-states 262's `auto_create_factor_from_edge()` (the factor mint
--      inline again) and drops 417's `epigraph_mint_edge_factor(edges)`.
--   3. Re-states 386's `epigraph_enqueue_belief_recompute_edges()`.
--   4. Drops the four columns on `claims` and on `edges`, then the enum.
--
-- REFUSES (and changes nothing) while any claim or edge is still a
-- CANDIDATE: dropping the column would make it an ordinary committed row
-- that was never wired (no edge-slot BBA, no factor, no recompute). Commit
-- or reject every candidate first, or delete the staged rows.
--
-- WHAT IT LOSES:
--   * Rejected rows become ordinary rows: their reason, who decided and when
--     are dropped with the columns, and nothing stops a later recompute,
--     factor backfill or cascade from wiring them. Delete them first if
--     they must stay out of the graph:
--       SELECT count(*) FROM claims WHERE candidate_state = 'rejected';
--       SELECT count(*) FROM edges  WHERE candidate_state = 'rejected';
--   * Who committed each formerly staged row, and when.
--
-- ROLL THE BINARY BACK FIRST: a binary built with 417 reads
-- `candidate_state` on every edge wire and in the cascades' factor
-- regeneration, so it fails those paths without the columns.
--
-- WHAT IT LEAVES:
--   * 417's `_sqlx_migrations` row; delete it as well if 417 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 417;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_claims bigint := 0;
    v_edges  bigint := 0;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                WHERE attrelid = 'public.claims'::pg_catalog.regclass
                  AND attname = 'candidate_state' AND NOT attisdropped) THEN
        EXECUTE 'SELECT count(*) FROM public.claims WHERE candidate_state = ''candidate'''
           INTO v_claims;
        EXECUTE 'SELECT count(*) FROM public.edges WHERE candidate_state = ''candidate'''
           INTO v_edges;
    END IF;
    IF v_claims > 0 OR v_edges > 0 THEN
        RAISE EXCEPTION '417-undo: % candidate claim(s) and % candidate edge(s) are still '
                        'staged; commit, reject or delete them first. Nothing was changed',
                        v_claims, v_edges
            USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS claims_candidate_state_guard ON public.claims;
DROP TRIGGER IF EXISTS edges_candidate_state_guard ON public.edges;
DROP TRIGGER IF EXISTS claims_mint_factors_on_candidate_commit ON public.claims;
DROP TRIGGER IF EXISTS edges_mint_factor_on_candidate_commit ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_candidate_state_guard();
DROP FUNCTION IF EXISTS public.epigraph_mint_factors_on_candidate_commit();

-- 262's body, verbatim (migrations/262_stop_decomposes_to_factor_mint.sql).
CREATE OR REPLACE FUNCTION public.auto_create_factor_from_edge()
RETURNS trigger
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
    -- 217: only the edges table's own AFTER INSERT row trigger.
    IF TG_RELID <> 'public.edges'::pg_catalog.regclass
       OR TG_OP <> 'INSERT' OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' THEN
        RAISE EXCEPTION 'FCT01: auto_create_factor_from_edge runs only as the AFTER INSERT row trigger on public.edges'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.source_type != 'claim' OR NEW.target_type != 'claim' THEN
        RETURN NEW;
    END IF;

    -- 262: a decomposition is not a BP coupling (atom-level belief SPEC
    -- §6.2, D3): a compound is a query over its atoms, so no factor is
    -- minted for a `decomposes_to` edge, in any spelling.
    IF pg_catalog.lower(NEW.relationship) = 'decomposes_to' THEN
        RETURN NEW;
    END IF;

    -- Skip edges involving superseded claims (unchanged from migration 090).
    IF EXISTS (SELECT 1 FROM public.claims WHERE id = NEW.source_id AND COALESCE(is_current, true) = false)
       OR EXISTS (SELECT 1 FROM public.claims WHERE id = NEW.target_id AND COALESCE(is_current, true) = false) THEN
        RETURN NEW;
    END IF;

    SELECT factor_type, forward_strength, reverse_strength
    INTO ft, fwd, rev
    FROM public.edge_to_factor_type(NEW.relationship);

    IF ft IS NULL THEN
        RETURN NEW;
    END IF;

    -- Matcher-derived evidential_support edges carry their own per-edge
    -- strength in properties.score. Use it (clamped to [0, 1]) instead of
    -- the constant fallback so calibration of the matcher flows through.
    IF ft = 'evidential_support'
       AND NEW.properties ? 'source'
       AND NEW.properties->>'source' = 'cross_source_matcher'
       AND NEW.properties ? 'score' THEN
        matcher_score := (NEW.properties->>'score')::double precision;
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
            'source_var', NEW.source_id::text
        );
    ELSE
        pot := pg_catalog.jsonb_build_object('strength', fwd);
    END IF;

    IF NEW.source_id < NEW.target_id THEN
        var_ids := ARRAY[NEW.source_id, NEW.target_id];
    ELSE
        var_ids := ARRAY[NEW.target_id, NEW.source_id];
    END IF;

    INSERT INTO public.factors (factor_type, variable_ids, potential, description, properties)
    VALUES (
        ft,
        var_ids,
        pot,
        pg_catalog.format('Auto-generated from %s edge %s', NEW.relationship, NEW.id),
        pg_catalog.jsonb_build_object(
            'source_edge_id', NEW.id,
            'relationship', NEW.relationship,
            'edge_source_id', NEW.source_id,
            'edge_target_id', NEW.target_id
        )
    )
    ON CONFLICT DO NOTHING;

    RETURN NEW;
END;
$$;

DROP FUNCTION IF EXISTS public.epigraph_mint_edge_factor(public.edges);

-- 386's body, verbatim (migrations/386_belief_recompute_queue.sql).
CREATE OR REPLACE FUNCTION public.epigraph_enqueue_belief_recompute_edges()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    -- The claim targets of belief-moving edges (section 2). UPDATE: only a
    -- change the fold can see, and both the old and the new target.
    IF TG_OP = 'INSERT' THEN
        INSERT INTO public.belief_recompute_queue (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT DISTINCT n.target_id AS claim_id FROM newrows n
                 WHERE n.target_type = 'claim'
                   AND public.epigraph_relationship_moves_belief(n.relationship)) d;
    ELSIF TG_OP = 'UPDATE' THEN
        WITH moved AS (
            SELECT o.target_id AS old_target, o.target_type AS old_type,
                   n.target_id AS new_target, n.target_type AS new_type
              FROM oldrows o JOIN newrows n ON n.id = o.id
             WHERE (public.epigraph_relationship_moves_belief(o.relationship)
                    OR public.epigraph_relationship_moves_belief(n.relationship))
               AND (o.valid_to IS DISTINCT FROM n.valid_to
                    OR o.valid_from IS DISTINCT FROM n.valid_from
                    OR o.relationship IS DISTINCT FROM n.relationship
                    OR o.source_id IS DISTINCT FROM n.source_id
                    OR o.source_type IS DISTINCT FROM n.source_type
                    OR o.target_id IS DISTINCT FROM n.target_id
                    OR o.target_type IS DISTINCT FROM n.target_type
                    OR o.visibility IS DISTINCT FROM n.visibility
                    OR o.owner_group_id IS DISTINCT FROM n.owner_group_id
                    OR o.co_owner_group_id IS DISTINCT FROM n.co_owner_group_id))
        INSERT INTO public.belief_recompute_queue (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT m.old_target AS claim_id FROM moved m WHERE m.old_type = 'claim'
                UNION
                SELECT m.new_target FROM moved m WHERE m.new_type = 'claim') d;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO public.belief_recompute_queue (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT DISTINCT o.target_id AS claim_id FROM oldrows o
                 WHERE o.target_type = 'claim'
                   AND public.epigraph_relationship_moves_belief(o.relationship)) d;
    END IF;
    RETURN NULL;
END $$;

REVOKE EXECUTE ON FUNCTION public.auto_create_factor_from_edge() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_enqueue_belief_recompute_edges() FROM PUBLIC;

ALTER TABLE public.claims
    DROP COLUMN IF EXISTS candidate_state,
    DROP COLUMN IF EXISTS candidate_decided_by,
    DROP COLUMN IF EXISTS candidate_decided_at,
    DROP COLUMN IF EXISTS candidate_reason;
ALTER TABLE public.edges
    DROP COLUMN IF EXISTS candidate_state,
    DROP COLUMN IF EXISTS candidate_decided_by,
    DROP COLUMN IF EXISTS candidate_decided_at,
    DROP COLUMN IF EXISTS candidate_reason;
DROP TYPE IF EXISTS public.epigraph_candidate_state;

COMMIT;
