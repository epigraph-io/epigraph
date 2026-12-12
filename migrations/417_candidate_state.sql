-- Migration 417: a CANDIDATE state for claims and edges, so a write can wait
-- for review before it moves anyone's belief (backlog d24e7189, part 1:
-- claims and edges).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- Every claim and edge write is live the moment it commits: an epistemic edge
-- is wired at once (an edge-slot BBA on its target, `auto_wire_ds_for_edge`),
-- the edge INSERT trigger mints its BP factor (`auto_create_factor_from_edge`,
-- 262), and 386's trigger queues its target for a belief recompute. There is
-- no way to stage an extraction, an import or an agent's proposal for a human
-- to look at first. The item asks for a candidate state: a candidate row is
-- stored and readable, but contributes no belief mass, no edge factor and no
-- recompute until it is COMMITTED, which wires it exactly as a normal write
-- would and records who committed it and when. REJECTING keeps the row, with
-- a reason, who and when.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- (a) Enum `public.epigraph_candidate_state` ('candidate', 'committed',
--     'rejected') and four columns on `claims` and on `edges`:
--     `candidate_state` (NOT NULL DEFAULT 'committed': every existing row and
--     every writer that does not ask for a candidate is committed, as now),
--     `candidate_decided_by uuid`, `candidate_decided_at timestamptz`,
--     `candidate_reason text`. An enum, not a CHECK: a CHECK added with the
--     column validates every row under the lock; a constant default is a
--     catalog-only ADD COLUMN. No FK on `candidate_decided_by` either (adding
--     one validates the table); it is the deciding session's principal.
--
-- (b) `epigraph_candidate_state_guard()`, a BEFORE row trigger on both tables
--     for INSERT and for UPDATE OF the four columns. It is the one place the
--     state machine lives:
--       * INSERT: a row is inserted 'committed' or 'candidate', never
--         'rejected', and never with a decision or reason recorded (`CND01`). When the
--         transaction armed `epigraph.candidate_writes = 'on'`
--         (`CandidateStateRepository::arm_candidate_writes`) a row that would be
--         inserted 'committed' is inserted 'candidate' instead, so a route
--         can stage a whole write without changing any writer's SQL.
--       * UPDATE that keeps the state may not touch the decision columns
--         (`CND02`): who decided and when are stamped here, never written, and
--         the reason is written with the decision only, so a rejection's
--         reason cannot be rewritten after the fact.
--       * A decision moves 'candidate' to 'committed' or 'rejected', once:
--         any other change is refused (`CND03`), so a decision is terminal
--         and a committed row can never be demoted to a candidate.
--       * A decision needs a principal (`CND04`): the stamp is who decided.
--       * A rejection needs a non-blank reason (`CND05`).
--       * Then `candidate_decided_by := epigraph_principal_id()` and
--         `candidate_decided_at := clock_timestamp()`, overwriting anything
--         the statement supplied.
--     SECURITY INVOKER: it reads only the session's own settings. Row
--     security on the UPDATE decides WHO may decide: the repo spends the
--     WRITABLE marker, so a decision is an owner-group writer's act.
--
-- (c) No belief from a non-committed row:
--     * 386's `epigraph_enqueue_belief_recompute_edges()` is re-stated so an
--       edge queues its target only while the edge is committed and its
--       source is not a non-committed claim. Committing an edge (or the
--       source claim, whose wiring stores edge-slot BBAs) queues the target
--       then, through the UPDATE arm (`candidate_state` joins its change
--       list) or 386's mass_functions trigger.
--     * 262's factor mint moves (its code verbatim) into
--       `epigraph_mint_edge_factor(public.edges)` plus one skip: the edge
--       and both its claim endpoints must be committed.
--       `auto_create_factor_from_edge()` keeps its FCT01 guard and calls it.
--       A new definer `epigraph_mint_factors_on_candidate_commit()`, an AFTER
--       row trigger on each table WHEN a row goes candidate -> committed,
--       mints the factors the INSERT skipped: the edge's own, or every
--       in-force claim-to-claim edge touching the committed claim (the helper
--       skips those whose other end is still a candidate). ON CONFLICT DO
--       NOTHING, as before, makes a second mint of one pair a no-op.
--     * The edge-slot BBA itself is the engine's (`auto_wire_ds_for_edge_with`
--       refuses to store one for a non-committed edge or source claim), and
--       `REGENERATE_EDGE_FACTORS_SQL` (the cascades' set-form mint) gains the
--       same committed filter.
--
-- Operator-team grants (392/415's `epigraph_operator_team_claim_guard`) do
-- not admit the candidate columns: a decision through a team grant is
-- refused OPW01, as every non-belief column of a claim is. The role-agent
-- author check (166) reads the decision as author speech, so an attached role
-- agent in its holder gap is refused as for any other claim column.
--
-- ===================================================================
-- 3. WHAT IT LEAVES
-- ===================================================================
--   * Observations, K4 requests and imported bundle members (the item's other
--     three kinds) do not exist yet; each gets the state when it lands.
--   * No index for the review queue: `CREATE INDEX` on `claims` / `edges` in
--     a transaction scans them under lock. A partial index
--     `WHERE candidate_state = 'candidate'` needs its own `-- no-transaction`
--     CONCURRENTLY migration.
--   * Reads (neighborhood, search, sheaf and scoped-belief walks of live
--     edges) still return candidate rows; they carry `candidate_state` for a
--     caller that wants to tell.
--   * A candidate claim's OWN evidence BBAs still fold into its own cache:
--     the state stops the row moving OTHER claims' belief.
--
-- Lock: ADD COLUMN and CREATE TRIGGER take ACCESS EXCLUSIVE / SHARE ROW
-- EXCLUSIVE on `claims` and `edges` for the (catalog-only) duration of this
-- transaction; `lock_timeout` bounds acquiring them.
--
-- ===================================================================
-- UNDO: `docs/runbooks/417-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
-- ===================================================================

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 0. PRECONDITIONS: the two bodies this file re-states are 262's and 386's
-- ===================================================================
DO $$
DECLARE
    v_mint    text;
    v_enqueue text;
BEGIN
    SELECT md5(p.prosrc) INTO v_mint FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.auto_create_factor_from_edge()');
    IF v_mint IS DISTINCT FROM '3420cbc025d6c3fd827006ea4da4094c' THEN
        RAISE EXCEPTION '417: auto_create_factor_from_edge is not the body 417 re-states '
                        '(262''s, md5 3420cbc025d6c3fd827006ea4da4094c); found md5 %. Another '
                        'migration re-bodied it; nothing was changed', COALESCE(v_mint, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the function with both '
                         'deltas instead of this one.';
    END IF;
    SELECT md5(p.prosrc) INTO v_enqueue FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_enqueue_belief_recompute_edges()');
    IF v_enqueue IS DISTINCT FROM '35225f9fc58289392573bb39c18f65c6' THEN
        RAISE EXCEPTION '417: epigraph_enqueue_belief_recompute_edges is not the body 417 '
                        're-states (386''s, md5 35225f9fc58289392573bb39c18f65c6); found md5 %. '
                        'Another migration re-bodied it; nothing was changed',
                        COALESCE(v_enqueue, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the function with both '
                         'deltas instead of this one.';
    END IF;
END $$;

-- ===================================================================
-- 1. THE STATE AND ITS COLUMNS
-- ===================================================================
CREATE TYPE public.epigraph_candidate_state AS ENUM ('candidate', 'committed', 'rejected');
COMMENT ON TYPE public.epigraph_candidate_state IS
    'Migration 417 (backlog d24e7189): a row''s review state. Only a committed row moves '
    'belief; candidate -> committed | rejected, once (epigraph_candidate_state_guard).';

ALTER TABLE public.claims
    ADD COLUMN IF NOT EXISTS candidate_state public.epigraph_candidate_state
        NOT NULL DEFAULT 'committed',
    ADD COLUMN IF NOT EXISTS candidate_decided_by uuid,
    ADD COLUMN IF NOT EXISTS candidate_decided_at timestamptz,
    ADD COLUMN IF NOT EXISTS candidate_reason text;

ALTER TABLE public.edges
    ADD COLUMN IF NOT EXISTS candidate_state public.epigraph_candidate_state
        NOT NULL DEFAULT 'committed',
    ADD COLUMN IF NOT EXISTS candidate_decided_by uuid,
    ADD COLUMN IF NOT EXISTS candidate_decided_at timestamptz,
    ADD COLUMN IF NOT EXISTS candidate_reason text;

COMMENT ON COLUMN public.claims.candidate_state IS
    'Migration 417: committed (the default; moves belief), candidate (stored, moves no '
    'other claim''s belief until committed) or rejected (kept, never moves belief).';
COMMENT ON COLUMN public.claims.candidate_decided_by IS
    'Migration 417: the principal that committed or rejected this candidate. Stamped by '
    'epigraph_candidate_state_guard, never written. No FK (adding one scans the table).';
COMMENT ON COLUMN public.claims.candidate_decided_at IS
    'Migration 417: when this candidate was committed or rejected (stamped by the guard).';
COMMENT ON COLUMN public.claims.candidate_reason IS
    'Migration 417: the reviewer''s reason; required for a rejection.';
COMMENT ON COLUMN public.edges.candidate_state IS
    'Migration 417: committed (the default; wired, factored, queued) , candidate (stored, '
    'no edge BBA, factor or recompute until committed) or rejected (kept, never wired).';
COMMENT ON COLUMN public.edges.candidate_decided_by IS
    'Migration 417: the principal that committed or rejected this candidate. Stamped by '
    'epigraph_candidate_state_guard, never written. No FK (adding one scans the table).';
COMMENT ON COLUMN public.edges.candidate_decided_at IS
    'Migration 417: when this candidate was committed or rejected (stamped by the guard).';
COMMENT ON COLUMN public.edges.candidate_reason IS
    'Migration 417: the reviewer''s reason; required for a rejection.';

-- ===================================================================
-- 2. THE STATE MACHINE
-- ===================================================================
CREATE FUNCTION public.epigraph_candidate_state_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.candidate_state = 'rejected'
           OR NEW.candidate_decided_by IS NOT NULL
           OR NEW.candidate_decided_at IS NOT NULL
           OR NEW.candidate_reason IS NOT NULL THEN
            RAISE EXCEPTION 'CND01: a % row is inserted committed or candidate, with no '
                            'decision or reason recorded', TG_TABLE_NAME
                USING ERRCODE = '22023';
        END IF;
        IF NEW.candidate_state = 'committed'
           AND pg_catalog.current_setting('epigraph.candidate_writes', true) = 'on' THEN
            NEW.candidate_state := 'candidate';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.candidate_state = OLD.candidate_state THEN
        IF NEW.candidate_decided_by IS DISTINCT FROM OLD.candidate_decided_by
           OR NEW.candidate_decided_at IS DISTINCT FROM OLD.candidate_decided_at
           OR NEW.candidate_reason IS DISTINCT FROM OLD.candidate_reason THEN
            RAISE EXCEPTION 'CND02: who decided a % row, when and why are written by its '
                            'decision only', TG_TABLE_NAME
                USING ERRCODE = '22023';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.candidate_state <> 'candidate' OR NEW.candidate_state = 'candidate' THEN
        RAISE EXCEPTION 'CND03: % row % is %; only a candidate is committed or rejected, '
                        'once', TG_TABLE_NAME, OLD.id, OLD.candidate_state
            USING ERRCODE = '55000';
    END IF;

    v_principal := public.epigraph_principal_id();
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'CND04: deciding a candidate records who decided; this session '
                        'has no principal'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.candidate_state = 'rejected'
       AND pg_catalog.btrim(COALESCE(NEW.candidate_reason, '')) = '' THEN
        RAISE EXCEPTION 'CND05: rejecting a candidate needs a reason'
            USING ERRCODE = '22023';
    END IF;

    NEW.candidate_decided_by := v_principal;
    NEW.candidate_decided_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_candidate_state_guard() FROM PUBLIC;

CREATE TRIGGER claims_candidate_state_guard
    BEFORE INSERT OR UPDATE OF candidate_state, candidate_decided_by,
                               candidate_decided_at, candidate_reason
    ON public.claims
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_candidate_state_guard();
CREATE TRIGGER edges_candidate_state_guard
    BEFORE INSERT OR UPDATE OF candidate_state, candidate_decided_by,
                               candidate_decided_at, candidate_reason
    ON public.edges
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_candidate_state_guard();

-- ===================================================================
-- 3. NO RECOMPUTE FROM A NON-COMMITTED EDGE (386 re-stated)
-- ===================================================================
-- 386's body with one change: a row counts only while it is committed and
-- its source is not a non-committed claim; `candidate_state` joins the
-- UPDATE arm's change list, so a commit queues the target.
CREATE OR REPLACE FUNCTION public.epigraph_enqueue_belief_recompute_edges()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    -- The claim targets of belief-moving edges (section 2). UPDATE: only a
    -- change the fold can see, and both the old and the new target.
    -- 417: an edge counts only while committed and from no candidate or
    -- rejected claim.
    IF TG_OP = 'INSERT' THEN
        INSERT INTO public.belief_recompute_queue (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT DISTINCT n.target_id AS claim_id FROM newrows n
                 WHERE n.target_type = 'claim'
                   AND public.epigraph_relationship_moves_belief(n.relationship)
                   AND n.candidate_state = 'committed'
                   AND NOT EXISTS (SELECT 1 FROM public.claims s
                                    WHERE n.source_type = 'claim' AND s.id = n.source_id
                                      AND s.candidate_state <> 'committed')) d;
    ELSIF TG_OP = 'UPDATE' THEN
        WITH sides AS (
            SELECT o.target_id AS old_target, o.target_type AS old_type,
                   n.target_id AS new_target, n.target_type AS new_type,
                   (o.candidate_state = 'committed'
                    AND NOT EXISTS (SELECT 1 FROM public.claims s
                                     WHERE o.source_type = 'claim' AND s.id = o.source_id
                                       AND s.candidate_state <> 'committed')) AS old_counts,
                   (n.candidate_state = 'committed'
                    AND NOT EXISTS (SELECT 1 FROM public.claims s
                                     WHERE n.source_type = 'claim' AND s.id = n.source_id
                                       AND s.candidate_state <> 'committed')) AS new_counts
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
                    OR o.co_owner_group_id IS DISTINCT FROM n.co_owner_group_id
                    OR o.candidate_state IS DISTINCT FROM n.candidate_state)),
        moved AS (
            SELECT * FROM sides WHERE old_counts OR new_counts)
        INSERT INTO public.belief_recompute_queue (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT m.old_target AS claim_id FROM moved m
                 WHERE m.old_type = 'claim' AND m.old_counts
                UNION
                SELECT m.new_target FROM moved m
                 WHERE m.new_type = 'claim' AND m.new_counts) d;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO public.belief_recompute_queue (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT DISTINCT o.target_id AS claim_id FROM oldrows o
                 WHERE o.target_type = 'claim'
                   AND public.epigraph_relationship_moves_belief(o.relationship)
                   AND o.candidate_state = 'committed'
                   AND NOT EXISTS (SELECT 1 FROM public.claims s
                                    WHERE o.source_type = 'claim' AND s.id = o.source_id
                                      AND s.candidate_state <> 'committed')) d;
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_enqueue_belief_recompute_edges() FROM PUBLIC;

-- ===================================================================
-- 4. NO FACTOR FROM A NON-COMMITTED EDGE OR ENDPOINT (262 moved)
-- ===================================================================
-- 262's code, verbatim from the claim-type test down, with NEW read as
-- p_edge, plus the 417 skip; its one spec citation is stated as the rule. Callable only by its maintenance-owned callers.
CREATE FUNCTION public.epigraph_mint_edge_factor(p_edge public.edges)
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
    'that is not committed or has a non-committed claim endpoint. Called by '
    'auto_create_factor_from_edge (INSERT) and epigraph_mint_factors_on_candidate_commit.';

CREATE OR REPLACE FUNCTION public.auto_create_factor_from_edge()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- 217: only the edges table's own AFTER INSERT row trigger.
    IF TG_RELID <> 'public.edges'::pg_catalog.regclass
       OR TG_OP <> 'INSERT' OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' THEN
        RAISE EXCEPTION 'FCT01: auto_create_factor_from_edge runs only as the AFTER INSERT row trigger on public.edges'
            USING ERRCODE = '42501';
    END IF;

    -- 417: the body (262's) is epigraph_mint_edge_factor, shared with the
    -- candidate commit.
    PERFORM public.epigraph_mint_edge_factor(NEW);
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.epigraph_mint_factors_on_candidate_commit()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    r public.edges;
BEGIN
    IF TG_RELID NOT IN ('public.edges'::pg_catalog.regclass, 'public.claims'::pg_catalog.regclass)
       OR TG_OP <> 'UPDATE' OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' THEN
        RAISE EXCEPTION 'FCT01: epigraph_mint_factors_on_candidate_commit runs only as the '
                        'AFTER UPDATE row trigger on public.edges or public.claims'
            USING ERRCODE = '42501';
    END IF;
    IF OLD.candidate_state <> 'candidate' OR NEW.candidate_state <> 'committed' THEN
        RETURN NULL;
    END IF;

    IF TG_RELID = 'public.edges'::pg_catalog.regclass THEN
        SELECT e.* INTO r FROM public.edges e WHERE e.id = NEW.id;
        IF FOUND AND r.valid_to IS NULL THEN
            PERFORM public.epigraph_mint_edge_factor(r);
        END IF;
    ELSE
        FOR r IN SELECT e.* FROM public.edges e
                  WHERE (e.source_id = NEW.id OR e.target_id = NEW.id)
                    AND e.source_type = 'claim' AND e.target_type = 'claim'
                    AND e.valid_to IS NULL
        LOOP
            PERFORM public.epigraph_mint_edge_factor(r);
        END LOOP;
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER edges_mint_factor_on_candidate_commit
    AFTER UPDATE OF candidate_state ON public.edges
    FOR EACH ROW
    WHEN (OLD.candidate_state = 'candidate' AND NEW.candidate_state = 'committed')
    EXECUTE FUNCTION public.epigraph_mint_factors_on_candidate_commit();
CREATE TRIGGER claims_mint_factors_on_candidate_commit
    AFTER UPDATE OF candidate_state ON public.claims
    FOR EACH ROW
    WHEN (OLD.candidate_state = 'candidate' AND NEW.candidate_state = 'committed')
    EXECUTE FUNCTION public.epigraph_mint_factors_on_candidate_commit();

-- ===================================================================
-- 5. OWNER AND EXECUTE
-- ===================================================================
REVOKE EXECUTE ON FUNCTION public.epigraph_mint_edge_factor(public.edges) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.auto_create_factor_from_edge() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_mint_factors_on_candidate_commit() FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_mint_edge_factor(public.edges) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_mint_factors_on_candidate_commit() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 417 factor '
                     'mint definers stay owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_mint_edge_factor(public.edges) '
                'FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.auto_create_factor_from_edge() '
                'FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_mint_factors_on_candidate_commit() '
                'FROM epigraph_app';
    END IF;
END $$;
