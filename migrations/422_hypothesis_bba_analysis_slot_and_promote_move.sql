-- ===================================================================
-- 422: a hypothesis's belief in ONE fold (backlog 4146768d)
-- ===================================================================
--
-- ===================================================================
-- 1. WHAT WAS WRONG
-- ===================================================================
--
-- (a) The experiment loop's `analyze` writes its error-derived BBA on the
--     hypothesis's status frame (`hypothesis_assessment`, or
--     `research_validity` once promoted) under the agent's UNSLOTTED key.
--     267's `mass_functions_unique_per_key` is NULLS NOT DISTINCT, so a
--     second analysis by the same agent REPLACED the first: of two
--     analyses only the last one ever reached the fold.
-- (b) A promotion copied only the LATEST row of `hypothesis_assessment`
--     onto `research_validity` and retired it. Every other row (another
--     agent's analysis, an edge factor, an evidence row) stayed behind, on
--     a frame no reader of a promoted hypothesis reads. The promoting
--     session could not have moved them itself: another agent's BBA is
--     owned by that agent's group (114's writer-owned rows), outside the
--     promoter's writable set.
--
-- ===================================================================
-- 2. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `mass_functions_slot_shape` admits a fifth slot kind, `analysis`:
--      the BBA an analysis of one experiment result (its
--      `experiment_results.id` is the `slot_id`) concludes on a hypothesis.
--      Each analysed result is its own row, so analyses of different
--      results by one agent all reach the fold, and a re-analysis of the
--      same result replaces its row rather than counting it twice. (The
--      E3 observation slot, backlog a9b886ca, replaces this key when
--      observations land.) The other four kinds and the shape rules are
--      372's, unchanged.
--   2. `public.epigraph_promote_hypothesis_bbas(claim) RETURNS bigint`,
--      SECURITY DEFINER on `pg_catalog, pg_temp`, owned by
--      `epigraph_maintenance`, EXECUTE for `epigraph_app` (and the
--      maintenance role) only, the BBA twin of 345's
--      `epigraph_promote_hypothesis_factors`. It MOVES every BBA row of
--      `claim` on `hypothesis_assessment` to `research_validity` by an
--      UPDATE of `frame_id` in place: the row keeps its id, owner group,
--      visibility, author, slot, masses and retraction state (a delete and
--      re-insert on the maintenance role would re-own every writer-owned
--      row to the claim's group). Retracted rows move too, so an
--      un-retract restores the row on the frame its readers read. Both
--      frames are resolved by name in the body; the caller names neither.
--      It refuses (nothing moved):
--        * BPB01 (42501) unless the session writes the claim (a privileged
--          session, or `epigraph_session_writes_node`), checked first, so a
--          session that does not write the claim learns nothing about it;
--        * BPB02 (55000) unless the claim's `hypothesis_status` is
--          `promoted` (the route writes it first, in the same transaction);
--        * BPB03 (P0002) when either frame is missing;
--        * BPB04 (23505) when a moved row would collide with a row already
--          on `research_validity` under the same key (267's unique key, or
--          372's one-live-unslotted index): it never merges two rows and
--          never drops one. The census binary `hypothesis_fold_census`
--          lists such hypotheses; the operator decides each one;
--        * 22004 for a NULL claim.
--
-- WHAT IS NOT CHANGED: no reader, policy or other grant. A BBA left on
-- `binary_truth` by a writer from before this change stays there (the
-- census reports it; any move is an operator decision).
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- Deploy order: migrate, then the binary. A 422 binary writes `analysis`
-- slots (refused 23514 before 422) and calls the definer (42883 before
-- 422). An older binary runs unchanged beside 422.
--
-- UNDO: `docs/runbooks/422-undo.sql` (roll the binary back first; refuses
-- while any `analysis` slot row exists). Run it BEFORE `372-undo.sql`.
--
-- Slot 422 was assigned by the 2026-12-14 backlog triage.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 1. THE `analysis` SLOT KIND
-- ===================================================================
ALTER TABLE public.mass_functions
    DROP CONSTRAINT mass_functions_slot_shape,
    ADD CONSTRAINT mass_functions_slot_shape CHECK (
        (slot_kind IS NULL) = (slot_id IS NULL)
        AND (slot_kind IS NULL
             OR slot_kind IN ('edge', 'evidence', 'assessment', 'dedup_moved', 'analysis'))
        AND (slot_kind IS NULL OR perspective_id IS NULL));

COMMENT ON COLUMN public.mass_functions.slot_kind IS
    'What keys this BBA when it is not a perspective''s: ''edge'' (an edge '
    'factor; slot_id = the edge), ''evidence'' (an evidence row''s auto-wire; '
    'slot_id = the evidence row), ''assessment'' (an owner''s /assess row), '
    '''dedup_moved'' (372) or ''analysis'' (an analysis''s conclusion on a '
    'hypothesis; slot_id = the analysed experiment result, 422). NULL for '
    'an unslotted row.';

-- ===================================================================
-- 2. THE PROMOTION'S BBA MOVE
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_promote_hypothesis_bbas(p_claim uuid)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_status   text;
    v_hyp      uuid;
    v_rv       uuid;
    v_collide  bigint;
    v_moved    bigint;
BEGIN
    IF p_claim IS NULL THEN
        RAISE EXCEPTION 'epigraph_promote_hypothesis_bbas: a claim is required'
            USING ERRCODE = '22004';
    END IF;
    IF NOT (public.epigraph_bypass()
            OR public.epigraph_session_writes_node(p_claim, 'claim')) THEN
        RAISE EXCEPTION 'BPB01: this session does not write claim %, so it may not move its '
                        'BBAs', p_claim
            USING ERRCODE = '42501';
    END IF;
    SELECT c.properties->>'hypothesis_status' INTO v_status
      FROM public.claims c
     WHERE c.id = p_claim;
    IF v_status IS DISTINCT FROM 'promoted' THEN
        RAISE EXCEPTION 'BPB02: claim % is not a promoted hypothesis; its BBAs stay in '
                        'their frame', p_claim
            USING ERRCODE = '55000';
    END IF;
    SELECT f.id INTO v_hyp FROM public.frames f WHERE f.name = 'hypothesis_assessment';
    SELECT f.id INTO v_rv FROM public.frames f WHERE f.name = 'research_validity';
    IF v_hyp IS NULL OR v_rv IS NULL THEN
        RAISE EXCEPTION 'BPB03: the hypothesis_assessment and research_validity frames must '
                        'both exist'
            USING ERRCODE = 'P0002';
    END IF;

    -- Lock the rows that move, so the collision verdict and the move see
    -- the same set.
    PERFORM 1 FROM public.mass_functions s
      WHERE s.claim_id = p_claim AND s.frame_id = v_hyp
      FOR UPDATE;

    SELECT count(*) INTO v_collide
      FROM public.mass_functions s
     WHERE s.claim_id = p_claim AND s.frame_id = v_hyp
       AND EXISTS (
           SELECT 1 FROM public.mass_functions t
            WHERE t.claim_id = p_claim AND t.frame_id = v_rv
              AND t.source_agent_id IS NOT DISTINCT FROM s.source_agent_id
              AND t.perspective_id IS NOT DISTINCT FROM s.perspective_id
              AND (
                  -- 267's unique key (NULLS NOT DISTINCT).
                  (t.slot_kind IS NOT DISTINCT FROM s.slot_kind
                   AND t.slot_id IS NOT DISTINCT FROM s.slot_id)
                  -- 372's one live unslotted view per source.
                  OR (s.retracted_at IS NULL AND t.retracted_at IS NULL
                      AND s.source_agent_id IS NOT NULL
                      AND s.perspective_id IS NULL
                      AND (s.slot_kind IS NULL OR s.slot_kind = 'dedup_moved')
                      AND (t.slot_kind IS NULL OR t.slot_kind = 'dedup_moved'))));
    IF v_collide > 0 THEN
        -- No count in the text: it is counted with definer rights, across
        -- rows the caller may not read, and the route returns this text.
        RAISE EXCEPTION 'BPB04: a BBA row of claim % on hypothesis_assessment already has '
                        'a row under the same key on research_validity; nothing was moved',
                        p_claim
            USING ERRCODE = '23505',
                  HINT = 'Run the hypothesis_fold_census binary and decide which row stays.';
    END IF;

    UPDATE public.mass_functions
       SET frame_id = v_rv
     WHERE claim_id = p_claim
       AND frame_id = v_hyp;
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    RETURN v_moved;
END $$;

REVOKE EXECUTE ON FUNCTION public.epigraph_promote_hypothesis_bbas(uuid) FROM PUBLIC;
-- Under a non-member owner without the definer arm of the policies every
-- row is filtered (nothing moves, silently): `epigraph-tenancy-backfill
-- verify` checks the owner (DEFERRED_DEFINER_FUNCTIONS) and the app grant
-- (OPERATOR_FUNCTION_GRANTS).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_promote_hypothesis_bbas(uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_promote_hypothesis_bbas(uuid) '
                'TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_promote_hypothesis_bbas(uuid) '
                'TO epigraph_app';
    END IF;
END $$;
