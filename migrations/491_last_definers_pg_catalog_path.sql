-- 491: the last 14 SECURITY DEFINER functions of this schema whose path listed
-- `public` run on `search_path = pg_catalog, pg_temp` (backlog 368ce622, after
-- 190's, 224's and 352's families and 447's sweep).
--
-- EVIDENCE (measured on a database migrated from empty to 475)
-- 447 pinned every definer whose body it could pin by path alone and left 14
-- registered: five whose bodies held a form that depends on `public` being on
-- the path, and nine that other work was re-stating. No migration above 447
-- moves the path of any of the 14 (459 re-states five of them on `public,
-- pg_temp`). A scan of the 14 bodies at 475 (every identifier, not only the
-- ones after FROM) finds a path-dependent form in the same five, and none in
-- the other nine (`COLLATE "C"`, in the prompt history, is pg_catalog's).
--
-- CHANGE
-- 1. A precondition refuses to run (55000, nothing changed) unless each of the
--    14 carries the body (md5 of `prosrc`) and the path this file was written
--    against. `docs/runbooks/491-precheck.sql` is the same comparison,
--    read-only.
-- 2. Four bodies are re-stated on the new path, each its latest body with only
--    these changes:
--    - epigraph_foreign_belief_cache (267's body): `evidence`, `edges` and
--      `claims` in its admissibility test are written `public.<name>`.
--    - epigraph_inherit_tenancy_stmt (168's): `UPDATE %I` is `UPDATE
--      public.%I`. Every table that fires it is in `public`.
--    - epigraph_propagate_tenancy (420's): `FROM %I` and `UPDATE %I`, over its
--      own literal list of tables, are `public.%I`.
--    - epigraph_register_agent_identity (459's): AID09 names the table that
--      binds the agent, and the scan is ordered by table name. A `regclass`
--      renders as `public.<table>` once `public` is off the path, so both
--      drop that prefix: the message and the order are what they were.
-- 3. The other ten move by `ALTER FUNCTION` alone. One of them,
--    epigraph_attach_agent_to_role, also renders a `regclass`, but no caller
--    can see it: the text goes into a variable that is only tested for NULL,
--    and into an ORDER BY of a loop that asks whether ANY table binds the
--    agent.
-- Signature, language, volatility, owner, ACL and behaviour are unchanged. This
-- file grants and revokes nothing.
--
-- `newrows`, `changed` and `prev` are the triggers' transition tables. They are
-- found by name before any schema is searched, so they stay unqualified.
--
-- A function that pins no path runs on its caller's. Every trigger function here
-- pins one, and none of the unpinned functions the 14 reach needs `public`.
--
-- A LATER MIGRATION THAT RE-STATES ONE OF THE 14 must write
-- `SET search_path = pg_catalog, pg_temp` (CREATE OR REPLACE replaces the path
-- whole) and qualify every public name. The ratchet
-- (`crates/epigraph-db/tests/definer_search_path_ratchet.rs`) fails otherwise:
-- its register of definers on a public path is now empty.
--
-- UNDO: `docs/runbooks/491-undo.sql` (guarded by md5, idempotent), before the
-- older undos it lists.
SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- 1. Precondition: the 14 bodies and paths this file was written against.
-- -------------------------------------------------------------------
DO $$
DECLARE
    r      record;
    v_md5  text;
    v_path text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_agent_prompt_history(uuid)',
         'a1206ba3f0f994b4631da8ffef326513', 'public, pg_temp'),
        ('public.epigraph_attach_agent_to_role(text, uuid, timestamp with time zone, timestamp with time zone, text)',
         'bed63883c8e54225b990bd3e4e951a95', 'public, pg_temp'),
        ('public.epigraph_claims_require_operator_binding()',
         'fee74ff3aaf9d12add3fd7eaf663fc0f', 'public, pg_temp'),
        ('public.epigraph_foreign_belief_cache(uuid, double precision, double precision, double precision, double precision, double precision, uuid)',
         '5fee4545a4714d7babf3ddc68a409ede', 'pg_catalog, public, pg_temp'),
        ('public.epigraph_inherit_tenancy_stmt()',
         '430e2dd11ac2fe9e2b06dbb577b2569f', 'public, pg_temp'),
        ('public.epigraph_operator_writes_group(uuid, uuid)',
         '5ed9bc0ec585738da04be339bfee3a29', 'public, pg_temp'),
        ('public.epigraph_propagate_tenancy()',
         '966f36d063494fb3a86fa3f7221ea894', 'public, pg_temp'),
        ('public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb, text)',
         'b54528fc125f2f9a706485397a404ccb', 'pg_catalog, public, pg_temp'),
        ('public.epigraph_record_legacy_succession(uuid, uuid, text, text)',
         'a34642cbcb4bbca9fd7ee0af46221629', 'public, pg_temp'),
        ('public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)',
         '7070fc3b2a62d7a856bff156beb456d2', 'public, pg_temp'),
        ('public.epigraph_require_writer_scope(uuid, uuid)',
         'bb4f779a0dcee9b1b8e0a4873a54c664', 'public, pg_temp'),
        ('public.epigraph_role_agent_may_run(uuid)',
         'a7963aa58fadeff3f76af83cac9cd7b9', 'public, pg_temp'),
        ('public.epigraph_role_agents_follow_lineage()',
         '86449ba503d57f58425d80bb4cd6addd', 'public, pg_temp'),
        ('public.epigraph_role_derived_memberships(uuid, timestamp with time zone)',
         'c4371803ed4d3b21184f899ca4800118', 'public, pg_temp'))
        AS t(sig, md5, old_path)
    LOOP
        SELECT pg_catalog.md5(p.prosrc),
               (SELECT pg_catalog.substr(c, 13) FROM pg_catalog.unnest(p.proconfig) c
                 WHERE c LIKE 'search_path=%' LIMIT 1)
          INTO v_md5, v_path
          FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig) AND p.prosecdef;
        IF v_md5 IS DISTINCT FROM r.md5 OR v_path IS DISTINCT FROM r.old_path THEN
            RAISE EXCEPTION '491: % is not the function 491 moves (md5 % on search_path %); '
                            'found md5 % on search_path %. Nothing was changed',
                            r.sig, r.md5, r.old_path,
                            COALESCE(v_md5, '(absent)'), COALESCE(v_path, '(unpinned)')
                USING ERRCODE = '55000',
                      HINT = 'docs/runbooks/491-precheck.sql lists every such function.';
        END IF;
    END LOOP;
END $$;

-- -------------------------------------------------------------------
-- 2. Four bodies that needed a name written out. Each is the body named
-- above it with the header's changes and no other.
-- -------------------------------------------------------------------

-- 267's body.
CREATE OR REPLACE FUNCTION public.epigraph_foreign_belief_cache(
    p_claim uuid, p_belief double precision, p_plausibility double precision,
    p_mass_on_empty double precision, p_pignistic_prob double precision,
    p_mass_on_missing double precision, p_belief_frame_id uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_owner uuid := public.epigraph_foreign_aggregate_target(p_claim);
        v_before jsonb; v_after jsonb; v_frame uuid; v_cached boolean;
        v_target text; v_action text := 'belief_cache';
BEGIN
    -- The cache carries ONE frame's combination (`belief_frame_id`). A non-owner
    -- may refresh it on THAT frame (every writer's BBAs there, recombined), or
    -- SEED it when the claim has no cache at all; it may NOT re-point it to
    -- another frame -- e.g. one it just created, holding only its own BBA --
    -- which would replace the claim's cross-writer combination on its own
    -- authority. Which frame carries a claim's belief is the owner's decision.
    -- (243: one exception, the owner rule's own re-point off a recorded frame
    -- whose every input is inadmissible; see the ELSIF arm below.)
    -- A refused write is a no-op (0), not an error: the BBA is stored either way.
    --
    -- A cache with NO frame recorded (written before `belief_frame_id` existed:
    -- the common shape among older claims) is "frame unknown", never "no cache":
    -- treating it as seedable would let one non-owner BBA overwrite it and then
    -- own the frame (review finding W1). So a seed needs every cache column NULL,
    -- and it lands only on the canonical `binary_truth` frame, the designated
    -- summary frame; a non-owner cannot make a frame of its own choosing the one
    -- that carries a claim's belief. Backfilling `belief_frame_id` for older
    -- caches is a maintenance recompute, not this path.
    SELECT c.belief_frame_id,
           (c.belief IS NOT NULL OR c.plausibility IS NOT NULL
            OR c.pignistic_prob IS NOT NULL OR c.classification IS NOT NULL)
      INTO v_frame, v_cached
      FROM public.claims c WHERE c.id = p_claim;
    IF v_frame IS NULL THEN
        IF v_cached THEN RETURN 0; END IF;
        IF NOT EXISTS (SELECT 1 FROM public.frames f
                        WHERE f.id = p_belief_frame_id AND f.name = 'binary_truth') THEN
            RETURN 0;
        END IF;
    ELSIF v_frame IS DISTINCT FROM p_belief_frame_id THEN
        -- 243: the ONE re-point a non-owner may make. Every condition is read
        -- here with the definer's rights (the whole graph, not the caller's
        -- view), and each is the cache-owner rule's own
        -- (`MassFunctionRepository::cache_owner_frame_for_claim`): the
        -- combine inputs exclude cached combination rows, retracted rows and
        -- ingest template rows, and an input is admissible by
        -- `derivation_scope::cache_admissible_predicate`. All of:
        --   (R1) the claim is not a compound (it has no owner frame at all);
        --   (R2) the RECORDED frame holds no admissible input, so the cache
        --        is a fold of nothing any reader of the claim may read (the
        --        narrowed-evidence leak, backlog 0296077b) and the owner rule
        --        has already moved the cache off it;
        --   (R3) the new frame is `binary_truth` with an admissible input, or
        --        `claim_validity` with an admissible input while
        --        `binary_truth` has none: the frame the owner rule elects.
        -- Anything else stays a no-op (0), as in 114: a frame of the writer's
        -- own choosing never carries a claim's belief.
        SELECT f.name INTO v_target FROM public.frames f WHERE f.id = p_belief_frame_id;
        IF v_target IS NULL OR v_target NOT IN ('binary_truth', 'claim_validity') THEN
            RETURN 0;
        END IF;
        IF public.epigraph_claim_is_compound(p_claim) THEN
            RETURN 0;
        END IF;
        IF EXISTS (
            SELECT 1
              FROM public.mass_functions mf
              JOIN public.frames f ON f.id = mf.frame_id
              JOIN public.claims c ON c.id = mf.claim_id
             WHERE mf.claim_id = p_claim AND mf.frame_id = v_frame
               AND NOT COALESCE(mf.source_agent_id IS NULL AND mf.perspective_id IS NULL
                     AND mf.slot_id IS NULL
                     AND (mf.combination_method IN ('Conjunctive', 'Dempster', 'YagerOpen', 'YagerClosed', 'DuboisPrade', 'Inagaki', 'TbmConjunctive', 'cached_unfolded')
                          OR mf.combination_method LIKE 'cautious+%'), false)
               AND mf.retracted_at IS NULL
               AND NOT COALESCE(f.name = 'research_validity'
                     AND mf.combination_method IS NULL
                     AND abs(COALESCE(mf.source_strength, 0) - 0.3) < 0.000001
                     AND COALESCE((mf.masses->>'0,1')::float8, 0) >= 0.8, false)
               AND (mf.retracted_at IS NULL
                 AND (mf.visibility = 'public'
                      OR (c.visibility <> 'public' AND mf.owner_group_id = c.owner_group_id))
                 AND (mf.evidence_id IS NULL
                      OR EXISTS (SELECT 1 FROM public.evidence e
                                  WHERE e.id = mf.evidence_id
                                    AND (e.visibility = 'public'
                                         OR (c.visibility <> 'public'
                                             AND e.owner_group_id = c.owner_group_id))))
                 AND (mf.combination_method IS DISTINCT FROM 'edge_factor'
                      OR (mf.perspective_id IS NULL AND mf.slot_id IS NULL)
                      OR (mf.slot_kind = 'edge'
                          AND EXISTS (SELECT 1 FROM public.edges ed
                                  WHERE ed.id = mf.slot_id
                                    AND (ed.visibility = 'public'
                                         OR (c.visibility <> 'public'
                                             AND ed.owner_group_id = c.owner_group_id
                                             AND ed.co_owner_group_id IS NULL))
                                    AND EXISTS (SELECT 1 FROM public.claims s
                                                 WHERE s.id = ed.source_id
                                                   AND (s.visibility = 'public'
                                                        OR (c.visibility <> 'public'
                                                            AND s.owner_group_id = c.owner_group_id)))))))) THEN
            RETURN 0;
        END IF;
        IF NOT EXISTS (
            SELECT 1
              FROM public.mass_functions mf
              JOIN public.frames f ON f.id = mf.frame_id
              JOIN public.claims c ON c.id = mf.claim_id
             WHERE mf.claim_id = p_claim AND mf.frame_id = p_belief_frame_id
               AND NOT COALESCE(mf.source_agent_id IS NULL AND mf.perspective_id IS NULL
                     AND mf.slot_id IS NULL
                     AND (mf.combination_method IN ('Conjunctive', 'Dempster', 'YagerOpen', 'YagerClosed', 'DuboisPrade', 'Inagaki', 'TbmConjunctive', 'cached_unfolded')
                          OR mf.combination_method LIKE 'cautious+%'), false)
               AND mf.retracted_at IS NULL
               AND NOT COALESCE(f.name = 'research_validity'
                     AND mf.combination_method IS NULL
                     AND abs(COALESCE(mf.source_strength, 0) - 0.3) < 0.000001
                     AND COALESCE((mf.masses->>'0,1')::float8, 0) >= 0.8, false)
               AND (mf.retracted_at IS NULL
                 AND (mf.visibility = 'public'
                      OR (c.visibility <> 'public' AND mf.owner_group_id = c.owner_group_id))
                 AND (mf.evidence_id IS NULL
                      OR EXISTS (SELECT 1 FROM public.evidence e
                                  WHERE e.id = mf.evidence_id
                                    AND (e.visibility = 'public'
                                         OR (c.visibility <> 'public'
                                             AND e.owner_group_id = c.owner_group_id))))
                 AND (mf.combination_method IS DISTINCT FROM 'edge_factor'
                      OR (mf.perspective_id IS NULL AND mf.slot_id IS NULL)
                      OR (mf.slot_kind = 'edge'
                          AND EXISTS (SELECT 1 FROM public.edges ed
                                  WHERE ed.id = mf.slot_id
                                    AND (ed.visibility = 'public'
                                         OR (c.visibility <> 'public'
                                             AND ed.owner_group_id = c.owner_group_id
                                             AND ed.co_owner_group_id IS NULL))
                                    AND EXISTS (SELECT 1 FROM public.claims s
                                                 WHERE s.id = ed.source_id
                                                   AND (s.visibility = 'public'
                                                        OR (c.visibility <> 'public'
                                                            AND s.owner_group_id = c.owner_group_id)))))))) THEN
            RETURN 0;
        END IF;
        IF v_target = 'claim_validity'
           AND EXISTS (
            SELECT 1
              FROM public.mass_functions mf
              JOIN public.frames f ON f.id = mf.frame_id
              JOIN public.claims c ON c.id = mf.claim_id
             WHERE mf.claim_id = p_claim AND f.name = 'binary_truth'
               AND NOT COALESCE(mf.source_agent_id IS NULL AND mf.perspective_id IS NULL
                     AND mf.slot_id IS NULL
                     AND (mf.combination_method IN ('Conjunctive', 'Dempster', 'YagerOpen', 'YagerClosed', 'DuboisPrade', 'Inagaki', 'TbmConjunctive', 'cached_unfolded')
                          OR mf.combination_method LIKE 'cautious+%'), false)
               AND mf.retracted_at IS NULL
               AND NOT COALESCE(f.name = 'research_validity'
                     AND mf.combination_method IS NULL
                     AND abs(COALESCE(mf.source_strength, 0) - 0.3) < 0.000001
                     AND COALESCE((mf.masses->>'0,1')::float8, 0) >= 0.8, false)
               AND (mf.retracted_at IS NULL
                 AND (mf.visibility = 'public'
                      OR (c.visibility <> 'public' AND mf.owner_group_id = c.owner_group_id))
                 AND (mf.evidence_id IS NULL
                      OR EXISTS (SELECT 1 FROM public.evidence e
                                  WHERE e.id = mf.evidence_id
                                    AND (e.visibility = 'public'
                                         OR (c.visibility <> 'public'
                                             AND e.owner_group_id = c.owner_group_id))))
                 AND (mf.combination_method IS DISTINCT FROM 'edge_factor'
                      OR (mf.perspective_id IS NULL AND mf.slot_id IS NULL)
                      OR (mf.slot_kind = 'edge'
                          AND EXISTS (SELECT 1 FROM public.edges ed
                                  WHERE ed.id = mf.slot_id
                                    AND (ed.visibility = 'public'
                                         OR (c.visibility <> 'public'
                                             AND ed.owner_group_id = c.owner_group_id
                                             AND ed.co_owner_group_id IS NULL))
                                    AND EXISTS (SELECT 1 FROM public.claims s
                                                 WHERE s.id = ed.source_id
                                                   AND (s.visibility = 'public'
                                                        OR (c.visibility <> 'public'
                                                            AND s.owner_group_id = c.owner_group_id)))))))) THEN
            RETURN 0;
        END IF;
        v_action := 'belief_cache_repoint';
    END IF;
    -- A cached triple no mass function can represent is refused rather than
    -- stored: Bel <= BetP <= Pl (the `claims_*_bounds` checks bound each value
    -- to [0, 1] but do not order them).
    IF p_belief IS NOT NULL AND p_plausibility IS NOT NULL AND p_pignistic_prob IS NOT NULL
       AND NOT (p_belief <= p_pignistic_prob + 1e-9
                AND p_pignistic_prob <= p_plausibility + 1e-9) THEN
        RAISE EXCEPTION 'FA05: belief % / pignistic % / plausibility % is not an ordered '
            'DS triple; nothing was written', p_belief, p_pignistic_prob, p_plausibility
            USING ERRCODE = '22023';
    END IF;
    SELECT jsonb_build_object('belief', c.belief, 'plausibility', c.plausibility,
                              'pignistic_prob', c.pignistic_prob,
                              'mass_on_empty', c.mass_on_empty,
                              'mass_on_missing', c.mass_on_missing,
                              'belief_frame_id', c.belief_frame_id)
      INTO v_before FROM public.claims c WHERE c.id = p_claim;
    v_after := jsonb_build_object('belief', p_belief, 'plausibility', p_plausibility,
                                  'pignistic_prob', p_pignistic_prob,
                                  'mass_on_empty', p_mass_on_empty,
                                  'mass_on_missing', p_mass_on_missing,
                                  'belief_frame_id', p_belief_frame_id);
    -- 243: a re-point also clears the verdict. It was the verdict on the
    -- recorded frame's fold, the fold of evidence no reader may read; the
    -- new frame's verdict, if it has one, is written after this (114's
    -- classification definer, on the frame the cache now records).
    IF v_action = 'belief_cache_repoint' THEN
        v_before := v_before || jsonb_build_object(
            'classification', (SELECT c.classification FROM public.claims c WHERE c.id = p_claim));
        v_after := v_after || jsonb_build_object('classification', NULL::text);
    END IF;
    UPDATE public.claims
       SET belief = p_belief, plausibility = p_plausibility, mass_on_empty = p_mass_on_empty,
           pignistic_prob = p_pignistic_prob, mass_on_missing = p_mass_on_missing,
           belief_frame_id = p_belief_frame_id,
           classification = CASE WHEN v_action = 'belief_cache_repoint' THEN NULL
                                 ELSE classification END,
           updated_at = now()
     WHERE id = p_claim;
    IF v_before IS DISTINCT FROM v_after THEN
        PERFORM public.epigraph_foreign_aggregate_audit(
            p_claim, v_owner, v_action, v_before, v_after);
    END IF;
    RETURN 1;
END $$;

-- 168's body.
CREATE OR REPLACE FUNCTION public.epigraph_inherit_tenancy_stmt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE n_orphan bigint;
BEGIN
    -- ===============================================================
    -- THIS ARM IS INTENTIONALLY UNCONDITIONAL -- IT HAS NO NO-WIDENING GATE.
    -- A claim-DERIVED row is a projection of its parent claim, so "a derived
    -- row always equals its parent" IS the invariant (070's comment, in full
    -- in 110). The `IS DISTINCT FROM` below is an IDEMPOTENCE guard, not a
    -- direction guard.
    --
    -- THE TWO EXCEPTIONS:
    --   * 110: an `evidence` row an operator explicitly HID is PINNED in
    --     `evidence_visibility_pins`, and this re-sync skips it.
    --   * 114: an `evidence`, `mass_functions` or `reasoning_traces` row a
    --     writer ATTACHED to a public claim it could not write is
    --     `writer_owned`: it is the writer's, not a projection of the claim's
    --     owner, and this re-sync skips it. Only `<table>_attach_writer` sets
    --     the flag, and only a maintenance session can change it.
    --   * 168: an OUTSIDER's `challenges` row (ruling R-CH1) is writer-owned
    --     the same way, and skipped the same way.
    -- ===============================================================
    -- NO epigraph_definer_bypass() ASSERTION HERE, DELIBERATELY (070): arm (c)
    -- fires on every ordinary application INSERT.
    EXECUTE format(
      'UPDATE public.%I t SET owner_group_id = c.owner_group_id, visibility = c.visibility
         FROM public.claims c
        WHERE c.id = t.claim_id
          AND t.claim_id IN (SELECT n.claim_id FROM newrows n WHERE n.claim_id IS NOT NULL)
          AND (t.owner_group_id, t.visibility)
              IS DISTINCT FROM (c.owner_group_id, c.visibility)', TG_TABLE_NAME)
      || CASE WHEN TG_TABLE_NAME = 'evidence' THEN
             ' AND NOT EXISTS (SELECT 1 FROM public.evidence_visibility_pins vp'
             ' WHERE vp.evidence_id = t.id)'
         ELSE '' END
      || CASE WHEN TG_TABLE_NAME IN ('evidence', 'mass_functions', 'reasoning_traces',
                                     'challenges') THEN
             ' AND NOT t.writer_owned'
         ELSE '' END;
    -- Unresolvable parent => RAISE, never a default.
    EXECUTE 'SELECT count(*) FROM newrows n
              WHERE n.claim_id IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM public.claims c WHERE c.id = n.claim_id)'
      INTO n_orphan;
    IF n_orphan > 0 THEN
        RAISE EXCEPTION 'epigraph tenancy: % row(s) in % reference a nonexistent '
                        'parent claim', n_orphan, TG_TABLE_NAME
            USING ERRCODE = '23503';
    END IF;
    RETURN NULL;
END $$;

-- 420's body.
CREATE OR REPLACE FUNCTION public.epigraph_propagate_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE t text; expected bigint; actual bigint; pin_skip text;
        derived text[] := ARRAY[
          'triples','entity_mentions','claim_versions','mass_functions',
          'ds_combined_beliefs','ds_bayesian_divergence','claim_frames',
          'evidence',
          'challenges','reasoning_traces','experiment_triples',
          'experiment_entity_mentions','claim_clusters','claim_cluster_membership',
          'claim_neighborhood_membership','claim_signature_revocations',
          'claim_embeddings'];
        writer_tables text[] := ARRAY['evidence','mass_functions','reasoning_traces'];
BEGIN
    -- The firing gate. MUST stay ahead of the assertion below.
    IF NOT EXISTS (
        SELECT 1 FROM changed ch JOIN prev p ON p.id = ch.id
         WHERE (ch.owner_group_id, ch.visibility)
               IS DISTINCT FROM (p.owner_group_id, p.visibility))
    THEN RETURN NULL; END IF;

    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: propagation requires a maintenance-role '
                        'owner; refusing to run RLS-filtered' USING ERRCODE = '42501';
    END IF;
    FOREACH t IN ARRAY derived LOOP
        -- 110: a PINNED evidence row is left to the statement after the loop.
        -- (An IF, not a conditional expression: `tenancy_triggers.rs` counts
        -- this body's conditional expressions to pin the edges meet at three.)
        IF t = 'evidence' THEN
            pin_skip := ' AND NOT EXISTS (SELECT 1 FROM public.evidence_visibility_pins vp'
                        ' WHERE vp.evidence_id = d.id)';
        ELSE
            pin_skip := '';
        END IF;
        -- 114: a WRITER-OWNED row is left to the statement after the loop.
        IF t = ANY (writer_tables) THEN
            pin_skip := pin_skip || ' AND NOT d.writer_owned';
        END IF;
        -- 168 (R-CH1): an OUTSIDER's challenge is the challenger's, and it
        -- never follows the claim, so it is not in `writer_tables` and the
        -- narrowing statement after the loop does not re-own it either.
        IF t = 'challenges' THEN
            pin_skip := pin_skip || ' AND NOT d.writer_owned';
        END IF;
        EXECUTE format(
          'SELECT count(*) FROM public.%I d JOIN changed ch ON ch.id = d.claim_id
             WHERE (d.owner_group_id, d.visibility)
                   IS DISTINCT FROM (ch.owner_group_id, ch.visibility)', t) || pin_skip
          INTO expected;
        EXECUTE format(
          'UPDATE public.%I d SET owner_group_id = ch.owner_group_id, visibility = ch.visibility
             FROM changed ch
            WHERE ch.id = d.claim_id
              AND (d.owner_group_id, d.visibility)
                  IS DISTINCT FROM (ch.owner_group_id, ch.visibility)', t) || pin_skip;
        GET DIAGNOSTICS actual = ROW_COUNT;
        IF actual <> expected THEN
            RAISE EXCEPTION 'epigraph tenancy: propagation to % updated % of % rows '
                            '(RLS filtered?)', t, actual, expected;
        END IF;
    END LOOP;
    -- 110: PINNED evidence. Never widened, owner never changed.
    SELECT count(*) INTO expected
      FROM public.evidence d
      JOIN changed ch ON ch.id = d.claim_id
      JOIN public.evidence_visibility_pins vp ON vp.evidence_id = d.id
     WHERE d.visibility IS DISTINCT FROM 'group'::character varying(16);
    IF expected > 0 THEN
        UPDATE public.evidence d
           SET visibility = 'group'::character varying(16)
          FROM changed ch, public.evidence_visibility_pins vp
         WHERE ch.id = d.claim_id
           AND vp.evidence_id = d.id
           AND d.visibility IS DISTINCT FROM 'group'::character varying(16);
        GET DIAGNOSTICS actual = ROW_COUNT;
        IF actual <> expected THEN
            RAISE EXCEPTION 'epigraph tenancy: propagation to pinned evidence updated % '
                            'of % rows (RLS filtered?)', actual, expected;
        END IF;
    END IF;
    -- 114: WRITER-OWNED rows. While the claim stays public they are left
    -- alone: their owner is the writer's whoever the claim moves to, and their
    -- visibility is already the claim's (or narrower, for pinned evidence).
    -- When the claim NARROWS to non-public they become the claim's: owner and
    -- visibility follow the claim and the flag is cleared (review finding W5).
    -- Keeping the writer as owner there would leave rows about a private claim
    -- readable by the writer's group and hidden from the claim's own owner,
    -- which is sequestering evidence from the one party who now holds the
    -- claim; privatization's seal already encrypts every evidence row of the
    -- claim with the claim group's key, the writer's included. Pinned evidence
    -- is re-owned too (its visibility is 'group' either way, set above).
    -- Issued only when a count finds a row to change.
    FOREACH t IN ARRAY writer_tables LOOP
        EXECUTE format(
          'SELECT count(*) FROM public.%I d JOIN changed ch ON ch.id = d.claim_id
             WHERE d.writer_owned
               AND ch.visibility IS DISTINCT FROM ''public''', t)
          INTO expected;
        IF expected > 0 THEN
            EXECUTE format(
              'UPDATE public.%I d SET owner_group_id = ch.owner_group_id,
                               visibility     = ch.visibility,
                               writer_owned   = false
                 FROM changed ch
                WHERE ch.id = d.claim_id
                  AND d.writer_owned
                  AND ch.visibility IS DISTINCT FROM ''public''', t);
            GET DIAGNOSTICS actual = ROW_COUNT;
            IF actual <> expected THEN
                RAISE EXCEPTION 'epigraph tenancy: propagation to writer-owned % updated % '
                                'of % rows (RLS filtered?)', t, actual, expected;
            END IF;
        END IF;
    END LOOP;
    -- 354: the fragment arm (089, 218) went with the tables it wrote.
    -- Edges are the MEET of their (possibly changed) endpoints, recomputed from
    -- BOTH endpoints (072's header). 122 (OB6): the edges touching the batch
    -- are found by two equi-joins (source side, target side) instead of one OR
    -- join, and each endpoint's tenancy is read by a join, not by one
    -- `epigraph_node_tenancy` call per endpoint; same edges, same meet.
    -- 219: a `workflow` endpoint is met with its OWN row (183's columns), as
    -- `epigraph_node_tenancy` now meets it.
    -- 246: so is a `paper` endpoint (246's columns).
    -- 258: so is a `frame`, `context`, `perspective` or `community` endpoint
    -- (062's columns on the four registries).
    -- 405: so is a group author node at an `agent` endpoint (its
    -- `scope_group_id`); an unscoped agent joins nothing and stays public.
    -- 284: a DECLARED edge (260's record) only narrows: `mm` is the meet, and
    -- `epigraph_edge_declared_meet` gives a declared edge the meet intersected
    -- with its declaration (the privatization re-meet's rule) and a derived
    -- edge the meet itself. `m.v` stays the MEET's visibility, so the
    -- statement still writes only where the meet is `group`.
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
                  JOIN changed ch ON x.source_id = ch.id AND x.source_type = 'claim'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                  JOIN changed ch ON x.target_id = ch.id AND x.target_type = 'claim') e2
          LEFT JOIN public.claims   sc ON e2.source_type = 'claim'    AND sc.id = e2.source_id
          LEFT JOIN public.evidence se ON e2.source_type = 'evidence' AND se.id = e2.source_id
          LEFT JOIN public.workflows sw ON e2.source_type = 'workflow' AND sw.id = e2.source_id
          LEFT JOIN public.papers    sa ON e2.source_type = 'paper'    AND sa.id = e2.source_id
          LEFT JOIN public.frames       sf ON e2.source_type = 'frame'       AND sf.id = e2.source_id
          LEFT JOIN public.contexts     sx ON e2.source_type = 'context'     AND sx.id = e2.source_id
          LEFT JOIN public.perspectives sp ON e2.source_type = 'perspective' AND sp.id = e2.source_id
          LEFT JOIN public.communities  sm ON e2.source_type = 'community'   AND sm.id = e2.source_id
          LEFT JOIN (SELECT ag.id, ag.scope_group_id AS owner_group_id,
                            'group'::character varying(16) AS visibility
                       FROM public.agents ag WHERE ag.scope_group_id IS NOT NULL) sn
                 ON e2.source_type = 'agent' AND sn.id = e2.source_id
          LEFT JOIN public.claims   tc ON e2.target_type = 'claim'    AND tc.id = e2.target_id
          LEFT JOIN public.evidence te ON e2.target_type = 'evidence' AND te.id = e2.target_id
          LEFT JOIN public.workflows tw ON e2.target_type = 'workflow' AND tw.id = e2.target_id
          LEFT JOIN public.papers    ta ON e2.target_type = 'paper'    AND ta.id = e2.target_id
          LEFT JOIN public.frames       tf ON e2.target_type = 'frame'       AND tf.id = e2.target_id
          LEFT JOIN public.contexts     tx ON e2.target_type = 'context'     AND tx.id = e2.target_id
          LEFT JOIN public.perspectives tp ON e2.target_type = 'perspective' AND tp.id = e2.target_id
          LEFT JOIN public.communities  tm ON e2.target_type = 'community'   AND tm.id = e2.target_id
          LEFT JOIN (SELECT ag.id, ag.scope_group_id AS owner_group_id,
                            'group'::character varying(16) AS visibility
                       FROM public.agents ag WHERE ag.scope_group_id IS NOT NULL) tn
                 ON e2.target_type = 'agent' AND tn.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id, sn.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            sn.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id, tn.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            tn.visibility,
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

-- 459's body.
CREATE OR REPLACE FUNCTION public.epigraph_register_agent_identity(
    p_identity_pubkey bytea,
    p_parent_agent    uuid,
    p_model           text,
    p_prompt_hash     text,
    p_group_folder    text,
    p_signing_pubkey  bytea,
    p_snapshot        jsonb)
RETURNS TABLE (agent_id uuid,
               agent_created boolean,
               succession_created boolean,
               snapshot_id uuid,
               snapshot_created boolean,
               signing_key_registered boolean,
               operator_id uuid,
               inherited boolean,
               link_live boolean,
               inherit_reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    -- 459: the four part names of the pre-459 document, accepted at its top
    -- level until every host sends `parts`.
    c_legacy     constant text[] := ARRAY['identity_md', 'global_claude_md',
                                          'group_claude_md', 'learned_md'];
    v_legacy     boolean;  -- 459
    v_parts      jsonb;  -- 459
    v_host_meta  jsonb;  -- 459
    v_name       text;  -- 459
    v_names      text[] := '{}';  -- 459
    v_hashes     bytea[] := '{}';  -- 459
    v_parts_key  bytea;  -- 459
    v_child      uuid;
    v_props      jsonb;
    v_parent     uuid := p_parent_agent;
    v_created    boolean := false;
    v_succ_rows  integer := 0;
    v_snapshot   uuid;
    v_snap_new   boolean := false;
    v_key_new    boolean := false;
    v_parent_op  uuid;
    v_child_op   uuid;
    v_inherited  boolean := false;
    v_reason     text;
    v_in_prompt  jsonb;
    v_refused    text[] := '{}';
    v_entry      jsonb;
    v_hash       bytea;
    v_size       integer;
    v_stored     integer;
    v_unknown    text[];
    v_live       boolean;
    v_link_live  boolean;
    v_personal   uuid;
    v_fk         record;
    v_hit        boolean;
    v_binding    text;
    v_bound      bytea;
    v_rec_model  text;
    v_rec_hash   text;
    v_roles_new  integer := 0;  -- 166
    v_shared     boolean := false;  -- 166
    v_withheld   integer := 0;  -- 180
    v_group      uuid;  -- 388
    v_prev_group uuid;  -- 388
    v_group_set  boolean := false;  -- 388
    v_group_diff boolean := false;  -- 388
    v_reconciled boolean := false;  -- 424
    v_frame      bytea;  -- 424
    v_stored_frame bytea;  -- 424
    v_conflicts  jsonb := '[]'::jsonb;  -- 424
BEGIN
    -- Inputs.
    IF p_identity_pubkey IS NULL OR octet_length(p_identity_pubkey) <> 32 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the identity public key must be 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    IF p_model IS NULL OR btrim(p_model) = '' OR length(p_model) > 255 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a model is required'
            USING ERRCODE = '22023';
    END IF;
    IF p_prompt_hash IS NULL OR p_prompt_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the prompt hash must be 64 lowercase hex '
                        'characters'
            USING ERRCODE = '22023';
    END IF;
    IF p_group_folder IS NULL OR p_group_folder = '' OR length(p_group_folder) > 255 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a group folder is required'
            USING ERRCODE = '22023';
    END IF;
    IF p_signing_pubkey IS NOT NULL AND octet_length(p_signing_pubkey) <> 32 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the signing public key must be 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    IF p_signing_pubkey = p_identity_pubkey THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the signing key must not be the '
                        'identity key'
            USING ERRCODE = '22023';
    END IF;
    IF p_snapshot IS NULL OR jsonb_typeof(p_snapshot) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the snapshot must be a JSON object'
            USING ERRCODE = '22023';
    END IF;
    -- 459: two forms, never mixed. `parts` + `host_meta`, or the pre-459 four
    -- top-level files + `runner_version` + `host_sha`.
    v_legacy := NOT (p_snapshot ? 'parts' OR p_snapshot ? 'host_meta');
    SELECT array_agg(k ORDER BY k) INTO v_unknown
      FROM jsonb_object_keys(p_snapshot) AS k
     WHERE k <> ALL (ARRAY['in_prompt', 'group_id', 'frames_reconciled']  -- 388, 424
                     || CASE WHEN v_legacy
                             THEN c_legacy || ARRAY['runner_version', 'host_sha']
                             ELSE ARRAY['parts', 'host_meta'] END);  -- 459
    IF v_unknown IS NOT NULL THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: unknown snapshot keys %', v_unknown
            USING ERRCODE = '22023';
    END IF;
    -- 459: both forms become one: the parts by name, and the host's metadata.
    IF v_legacy THEN
        SELECT COALESCE(jsonb_object_agg(k, p_snapshot -> k), '{}'::jsonb) INTO v_parts
          FROM unnest(c_legacy) AS k
         WHERE p_snapshot ? k;
        v_host_meta := jsonb_strip_nulls(jsonb_build_object(
                           'runner_version', p_snapshot ->> 'runner_version',
                           'host_sha', p_snapshot ->> 'host_sha'));
        IF length(p_snapshot ->> 'runner_version') > 255
           OR length(p_snapshot ->> 'host_sha') > 255 THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.runner_version and '
                            'snapshot.host_sha are at most 255 characters'
                USING ERRCODE = '22023';
        END IF;
    ELSE
        v_parts := p_snapshot -> 'parts';
        -- As sent; absent or null is no metadata.
        v_host_meta := COALESCE(NULLIF(p_snapshot -> 'host_meta', 'null'::jsonb), '{}'::jsonb);
    END IF;
    IF v_parts IS NULL OR jsonb_typeof(v_parts) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.parts must be a JSON object'
            USING ERRCODE = '22023';
    END IF;
    IF jsonb_typeof(v_host_meta) <> 'object' OR length(v_host_meta::text) > 4096 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.host_meta must be a JSON '
                        'object of at most 4096 characters'
            USING ERRCODE = '22023';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_parts)) > 64 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a snapshot has at most 64 parts'
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(k ORDER BY k) INTO v_unknown
      FROM jsonb_object_keys(v_parts) AS k
     WHERE k !~ '^[a-z][a-z0-9_]{0,62}$';
    IF v_unknown IS NOT NULL THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a part name is lowercase letters, '
                        'digits and underscores, a letter first, at most 63: %', v_unknown
            USING ERRCODE = '22023';
    END IF;
    -- 424: a writer that read every stored frame under the hashes it sends
    -- (epigraph_agent_prompt_stored_frame), verified it, and sends it back.
    IF p_snapshot ? 'frames_reconciled' THEN
        IF jsonb_typeof(p_snapshot -> 'frames_reconciled') IS DISTINCT FROM 'boolean' THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.frames_reconciled must '
                            'be a boolean'
                USING ERRCODE = '22023';
        END IF;
        v_reconciled := (p_snapshot ->> 'frames_reconciled')::boolean;
    END IF;
    v_in_prompt := p_snapshot -> 'in_prompt';
    IF v_in_prompt IS NULL OR jsonb_typeof(v_in_prompt) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.in_prompt must be a JSON object'
            USING ERRCODE = '22023';
    END IF;
    -- 388: the tenancy group of the snapshot's folder, when the host knows
    -- it (absent or null: unknown, and the snapshot is then readable by
    -- admins only). Malformed, or naming no group: refused, nothing written.
    IF jsonb_typeof(p_snapshot -> 'group_id') IS DISTINCT FROM 'null'
       AND p_snapshot ? 'group_id' THEN
        IF jsonb_typeof(p_snapshot -> 'group_id') <> 'string'
           OR NOT COALESCE(p_snapshot ->> 'group_id'
                           ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
                           false) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.group_id must be null or '
                            'a group uuid'
                USING ERRCODE = '22023';
        END IF;
        v_group := (p_snapshot ->> 'group_id')::uuid;
        IF NOT EXISTS (SELECT 1 FROM public.groups g WHERE g.id = v_group) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.group_id % names no group',
                            v_group
                USING ERRCODE = '22023';
        END IF;
    END IF;

    -- Every link write and every registration, one at a time (107 section 10).
    PERFORM pg_advisory_xact_lock(hashtext('epigraph.operator_links'));

    -- The parent. Equal to the child (same key): no lineage to record.
    IF v_parent IS NOT NULL THEN
        IF NOT EXISTS (SELECT 1 FROM public.agents a WHERE a.id = v_parent) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: parent % does not exist', v_parent
                USING ERRCODE = '22023';
        END IF;
        IF EXISTS (SELECT 1 FROM public.agents a
                    WHERE a.id = v_parent AND a.public_key = p_identity_pubkey) THEN
            v_parent := NULL;
        -- 180: a legacy fleet identity (agent_type 'human' by the old create
        -- path's column default, a LIVE operator link, a backfilled
        -- identity-legacy key, and no human marker) is an LLM agent too; see
        -- `epigraph_is_legacy_fleet_parent`.
        ELSIF (NOT EXISTS (SELECT 1 FROM public.agents a
                            WHERE a.id = v_parent
                              AND (a.key_kind = 'derived' OR a.properties ? 'llm_model')
                              AND a.agent_type IS DISTINCT FROM 'human')
               AND NOT public.epigraph_is_legacy_fleet_parent(v_parent))  -- 180
              OR public.epigraph_is_human_operator(v_parent) THEN
            RAISE EXCEPTION 'AID03: parent % is not an LLM agent', v_parent
                USING ERRCODE = 'AID03',
                      HINT = 'A parent is the identity the host last registered for this group.';
        END IF;
    END IF;

    -- 1. Find or create the agent by its identity key.
    SELECT a.id, a.properties INTO v_child, v_props
      FROM public.agents a WHERE a.public_key = p_identity_pubkey;
    IF v_child IS NULL THEN
        INSERT INTO public.agents (public_key, agent_type, key_kind, properties)
        VALUES (p_identity_pubkey, 'llm', 'derived',
                jsonb_build_object('llm_model', p_model, 'llm_prompt_hash', p_prompt_hash,
                                   'source', 'epiclaw'))
        RETURNING id INTO v_child;
        v_created := true;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM public.agent_succession s WHERE s.child_agent_id = v_child)
           AND NOT EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                            WHERE s.agent_id = v_child)
           AND EXISTS (SELECT 1 FROM public.claims c WHERE c.agent_id = v_child) THEN
            RAISE EXCEPTION 'AID05: agent % has authored claims and was never registered; it is '
                            'not an EpiClaw identity to adopt', v_child
                USING ERRCODE = 'AID05';
        END IF;
        -- AID09: a never-registered agent is adopted only when it is FRESH,
        -- decided by a GENERIC scan rather than a list, so a binding table
        -- added later fails closed without touching this function. Fresh means
        -- no row in any table references the agent through a foreign key into
        -- `agents`, except:
        --   * its GENUINE personal group (`kind 'personal'`, the personal
        --     did_key, created by the agent itself) and its own membership of
        --     that group, which is the shape epigraph-mcp creates when it meets
        --     an identity before the host registers it;
        --   * its own `identity-legacy` key (the 161 backfill);
        --   * audit rows (`security_events`), which bind nothing;
        --   * `claims`, which AID05 already decides.
        -- It also refuses the two bindings no foreign key into `agents` can
        -- see: being an OAuth client's owner, and sharing the personal group
        -- with any other member.
        IF NOT EXISTS (SELECT 1 FROM public.agent_succession s WHERE s.child_agent_id = v_child)
           AND NOT EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                            WHERE s.agent_id = v_child) THEN
            SELECT g.id INTO v_personal
              FROM public.groups g
             WHERE g.did_key = 'did:epigraph:personal:' || v_child::text
               AND g.kind = 'personal'
               AND g.created_by_agent_id = v_child;
            FOR v_fk IN
                SELECT c.conrelid AS rel, a.attname AS col
                  FROM pg_catalog.pg_constraint c
                  JOIN pg_catalog.pg_attribute a
                    ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
                 WHERE c.contype = 'f'
                   AND c.confrelid = 'public.agents'::regclass
                   AND array_length(c.conkey, 1) = 1
                   AND c.conrelid NOT IN ('public.security_events'::regclass,
                                          'public.claims'::regclass)
                 ORDER BY regexp_replace(c.conrelid::regclass::text, '^public\.', ''), a.attname
            LOOP
                -- A table this owner cannot read is not "unbound": fail closed.
                BEGIN
                EXECUTE format(
                    'SELECT EXISTS (SELECT 1 FROM %s WHERE %I = $1%s)',
                    v_fk.rel::regclass, v_fk.col,
                    CASE
                        WHEN v_fk.rel = 'public.groups'::regclass
                            THEN ' AND id IS DISTINCT FROM $2'
                        WHEN v_fk.rel = 'public.group_memberships'::regclass
                            THEN ' AND group_id IS DISTINCT FROM $2'
                        WHEN v_fk.rel = 'public.agent_keys'::regclass
                             AND v_fk.col = 'agent_id'
                            THEN ' AND key_type <> ''identity-legacy'''
                        ELSE ''
                    END)
                  INTO v_hit
                  USING v_child, v_personal;
                EXCEPTION WHEN insufficient_privilege THEN
                    v_hit := true;
                END;
                IF v_hit THEN
                    v_binding := regexp_replace(v_fk.rel::regclass::text, '^public\.', '')
                                 || '.' || v_fk.col;
                    EXIT;
                END IF;
            END LOOP;
            IF v_binding IS NULL AND EXISTS (SELECT 1 FROM public.oauth_clients oc
                                            WHERE oc.owner_id = v_child) THEN
                v_binding := 'oauth_clients.owner_id';
            END IF;
            IF v_binding IS NULL AND v_personal IS NOT NULL
               AND EXISTS (SELECT 1 FROM public.group_memberships m
                            WHERE m.group_id = v_personal AND m.agent_id <> v_child) THEN
                v_binding := 'another member of its personal group';
            END IF;
            IF v_binding IS NOT NULL THEN
                RAISE EXCEPTION 'AID09: agent % was never registered and is not fresh (bound '
                                'through %); it is not an EpiClaw identity to adopt',
                                v_child, v_binding
                    USING ERRCODE = 'AID09';
            END IF;
        END IF;
        -- What the identity was registered under: its earliest snapshot.
        SELECT s.model, s.prompt_hash INTO v_rec_model, v_rec_hash
          FROM public.agent_prompt_snapshots s
         WHERE s.agent_id = v_child
         ORDER BY s.first_seen, s.id
         LIMIT 1;
        IF FOUND AND (v_rec_model IS DISTINCT FROM p_model
                      OR v_rec_hash IS DISTINCT FROM p_prompt_hash) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: agent % is registered under another '
                            'model or prompt hash; the identity key is a function of both',
                            v_child
                USING ERRCODE = '22023';
        END IF;
        -- Display only, re-asserted (and only written when it differs, so a
        -- repeat start writes nothing here).
        IF v_props ->> 'llm_model' IS DISTINCT FROM p_model
           OR v_props ->> 'llm_prompt_hash' IS DISTINCT FROM p_prompt_hash THEN
            UPDATE public.agents a
               SET properties = COALESCE(a.properties, '{}'::jsonb)
                                || jsonb_build_object('llm_model', p_model,
                                                      'llm_prompt_hash', p_prompt_hash),
                   updated_at = now()
             WHERE a.id = v_child;
        END IF;
    END IF;

    -- 2. The blobs, then the snapshot (D4).
    -- 459: in name order, so one part set and one refused set have one form.
    FOR v_name, v_entry IN
        SELECT p.key, p.value FROM jsonb_each(v_parts) AS p ORDER BY p.key COLLATE "C"
    LOOP
        CONTINUE WHEN v_entry IS NULL OR jsonb_typeof(v_entry) = 'null';
        IF jsonb_typeof(v_entry) <> 'object' THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.% must be null or an object',
                            v_name
                USING ERRCODE = '22023';
        END IF;
        IF v_entry ? 'refused' THEN
            IF v_entry <> '{"refused": true}'::jsonb THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: a refused file is exactly '
                                '{"refused": true} (snapshot.%)', v_name
                    USING ERRCODE = '22023';
            END IF;
            v_refused := v_refused || v_name;
            CONTINUE;
        END IF;
        IF (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(v_entry) AS k)
           IS DISTINCT FROM ARRAY['blob_hash', 'codec', 'content', 'raw_size']
           OR v_entry ->> 'codec' IS DISTINCT FROM 'zstd'
           OR NOT COALESCE(v_entry ->> 'blob_hash' ~ '^[0-9a-f]{64}$', false)
           OR jsonb_typeof(v_entry -> 'raw_size') IS DISTINCT FROM 'number'
           OR NOT COALESCE(v_entry ->> 'content' ~ '^([0-9a-f]{2})+$', false) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.% must be '
                            '{blob_hash: 64 hex, raw_size: integer, codec: "zstd", content: hex}',
                            v_name
                USING ERRCODE = '22023';
        END IF;
        v_hash := decode(v_entry ->> 'blob_hash', 'hex');
        v_size := (v_entry ->> 'raw_size')::integer;
        v_frame := decode(v_entry ->> 'content', 'hex');  -- 424
        INSERT INTO public.agent_prompt_blobs (blob_hash, codec, raw_size, content)
        VALUES (v_hash, 'zstd', v_size, v_frame)  -- 424: v_frame
        ON CONFLICT (blob_hash) DO NOTHING;
        IF NOT FOUND THEN
            SELECT b.raw_size, b.content INTO v_stored, v_stored_frame  -- 424: and the frame
              FROM public.agent_prompt_blobs b
             WHERE b.blob_hash = v_hash;
            IF v_stored IS DISTINCT FROM v_size THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: blob % is stored with a '
                                'different size; refusing to record it',
                                v_entry ->> 'blob_hash'
                    USING ERRCODE = '22023';
            END IF;
            -- 424: a frame other than the stored one. The same text compressed
            -- another way, or other text under this key: only a writer that
            -- decompresses can tell. A reconciled document must carry the
            -- stored bytes (another writer stored a frame since it read), so
            -- it is refused; otherwise the stored frame is kept, as before,
            -- and the conflict is recorded (step 6).
            IF v_stored_frame IS DISTINCT FROM v_frame THEN
                IF v_reconciled THEN
                    RAISE EXCEPTION 'AID11: blob % is stored as a different frame than the '
                                    'reconciled document sends (snapshot.%); read it again',
                                    v_entry ->> 'blob_hash', v_name
                        USING ERRCODE = 'AID11';
                END IF;
                v_conflicts := v_conflicts || jsonb_build_array(jsonb_build_object(
                    'file', v_name,
                    'blob_hash', v_entry ->> 'blob_hash',
                    'stored_frame_sha256', encode(pg_catalog.sha256(v_stored_frame), 'hex'),
                    'sent_frame_sha256', encode(pg_catalog.sha256(v_frame), 'hex')));
            END IF;
        END IF;
        v_names := v_names || v_name;
        v_hashes := v_hashes || v_hash;
    END LOOP;

    -- 459: also over the refused names and in_prompt: the whole state.
    v_parts_key := public.epigraph_prompt_parts_key(v_names, v_hashes, v_refused, v_in_prompt);
    INSERT INTO public.agent_prompt_snapshots
           (agent_id, context_key, model, prompt_hash, parts_key, in_prompt, blob_refused,
            host_meta, group_id)  -- 388, 459
    VALUES (v_child, p_group_folder, p_model, p_prompt_hash, v_parts_key, v_in_prompt,
            v_refused, v_host_meta, v_group)
    ON CONFLICT ON CONSTRAINT agent_prompt_snapshots_one_per_state DO NOTHING
    RETURNING id INTO v_snapshot;
    IF v_snapshot IS NOT NULL THEN
        v_snap_new := true;
        -- 459: every part in ONE statement: the table's trigger checks the
        -- set against the snapshot's parts_key at its end.
        INSERT INTO public.agent_prompt_snapshot_parts (snapshot_id, part_name, blob_hash)
        SELECT v_snapshot, u.n, u.h FROM unnest(v_names, v_hashes) AS u(n, h);
        v_group_set := v_group IS NOT NULL;  -- 388
    ELSE
        SELECT s.id, s.group_id INTO v_snapshot, v_prev_group  -- 388: and its group
          FROM public.agent_prompt_snapshots s
         WHERE s.agent_id = v_child AND s.context_key = p_group_folder AND s.model = p_model
           AND s.parts_key = v_parts_key;  -- 459
        -- 388: a snapshot recorded with no group takes the first group the
        -- host names for it; a recorded group is never changed (the guard).
        v_group_set := v_prev_group IS NULL AND v_group IS NOT NULL;
        -- 388: the host names a group other than the recorded one (the
        -- folder moved groups): the recorded group is kept, and the
        -- mismatch is audited so it can be seen.
        v_group_diff := v_prev_group IS NOT NULL AND v_group IS NOT NULL
                        AND v_prev_group <> v_group;
        UPDATE public.agent_prompt_snapshots s
           SET last_seen = GREATEST(s.last_seen, now()),
               group_id = COALESCE(s.group_id, v_group)
         WHERE s.id = v_snapshot;
    END IF;

    -- 3. The succession, and the display parent.
    IF v_parent IS NOT NULL THEN
        INSERT INTO public.agent_succession (child_agent_id, parent_agent_id, group_folder,
                                             snapshot_id)
        VALUES (v_child, v_parent, p_group_folder, v_snapshot)
        ON CONFLICT DO NOTHING;
        GET DIAGNOSTICS v_succ_rows = ROW_COUNT;
        UPDATE public.agents a SET parent_agent_id = v_parent, updated_at = now()
         WHERE a.id = v_child AND a.parent_agent_id IS NULL;
    END IF;

    -- 4. The signing key (D2). The same key again is a no-op and is checked
    -- against nothing else, so a copy of it that someone records elsewhere
    -- once it is public cannot block the identity. A fresh binding must be
    -- bound nowhere as an attested key (this agent's rotated or revoked keys
    -- included: a key is never re-activated) and be no agent's identity key.
    IF p_signing_pubkey IS NOT NULL THEN
        SELECT k.public_key INTO v_bound
          FROM public.agent_keys k
         WHERE k.agent_id = v_child AND k.key_type = 'signing' AND k.status = 'active';
        IF v_bound IS NULL THEN
            IF EXISTS (SELECT 1 FROM public.agent_keys k
                        WHERE k.public_key = p_signing_pubkey
                          AND lower(btrim(k.key_type)) IN ('signing', 'identity-legacy'))
               OR EXISTS (SELECT 1 FROM public.agents a WHERE a.public_key = p_signing_pubkey) THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: the signing key is already bound '
                                '(to another agent, or to this one before a rotation or revocation)'
                    USING ERRCODE = '22023';
            END IF;
            INSERT INTO public.agent_keys (agent_id, public_key, key_type, status)
            VALUES (v_child, p_signing_pubkey, 'signing', 'active');
            v_key_new := true;
        ELSIF v_bound <> p_signing_pubkey THEN
            RAISE EXCEPTION 'AID08: agent % already has a different active signing key; nothing '
                            'was recorded', v_child
                USING ERRCODE = 'AID08',
                      HINT = 'Revoking a bound signing key is a maintenance act; the host then '
                             'registers its new key.';
        END IF;
    END IF;

    -- 5. Inherit the link.
    v_child_op := public.epigraph_human_of(v_child, false);
    IF v_parent IS NULL THEN
        v_reason := 'no_parent';
    ELSE
        v_parent_op := public.epigraph_human_of(v_parent, true);
        IF v_parent_op IS NULL THEN
            v_reason := CASE WHEN EXISTS (SELECT 1 FROM public.operator_links l
                                           WHERE l.agent_id = v_parent AND l.retired)
                             THEN 'parent_link_retired'
                             ELSE 'parent_unlinked' END;
        ELSIF v_child_op IS NULL
              AND EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                           WHERE s.agent_id = v_child AND s.context_key <> p_group_folder) THEN
            -- A SHARED identity (it already runs in another group) that nobody
            -- has linked: whichever group's parent named it first would decide
            -- the operator of every group running it, and a container chooses
            -- its next identity through its own LEARNED.md. Record the lineage,
            -- link nothing; a shared identity is linked by a manual act.
            v_reason := 'shared_identity';
        ELSIF v_child_op IS NULL THEN
            -- The link body's own refusals (55000: 107's shared-signer
            -- fingerprint, single hop, one operator ever) refuse the LINK, not
            -- the registration. Their inputs include OPERATED_BY edges, which
            -- any application session can write, so letting one abort the
            -- call would let a container stop its group starting. The block
            -- rolls back only the body's own writes.
            BEGIN
                SELECT b.link_live INTO v_live
                  FROM public.epigraph_link_operator_body(
                           v_child, v_parent_op,
                           jsonb_build_object('source', 'epigraph_register_agent_identity',
                                              'inherited_from', v_parent,
                                              'group_folder', p_group_folder)) b;
                -- The body recorded the link (the child had none): that is
                -- the inheritance, live or not; `link_live` below says which.
                v_inherited := true;
                IF NOT COALESCE(v_live, false) THEN
                    v_reason := 'link_not_live';
                END IF;
            EXCEPTION WHEN SQLSTATE '55000' THEN
                v_reason := 'link_refused';
            END;
        ELSIF v_child_op = v_parent_op THEN
            -- Linked to the same operator already; a RETIRED link cannot
            -- write, which the host must hear about rather than "linked".
            v_reason := CASE WHEN EXISTS (SELECT 1 FROM public.operator_links l
                                           WHERE l.agent_id = v_child AND l.retired)
                             THEN 'child_link_retired'
                             ELSE 'already_linked' END;
        ELSE
            RAISE EXCEPTION 'AID07: agent % is linked to operator %, but its parent % is live-linked '
                            'to operator %; nothing was recorded', v_child, v_child_op, v_parent,
                            v_parent_op
                USING ERRCODE = 'AID07',
                      HINT = 'Re-pointing an agent to another operator is an out-of-band act.';
        END IF;
    END IF;
    v_child_op := public.epigraph_human_of(v_child, false);
    v_link_live := public.epigraph_human_of(v_child, true) IS NOT NULL;

    -- 5b (166). The parent's role attachments: every un-detached attachment
    -- of the parent that has not ended (live, or not yet started) is copied
    -- to the child over its window from now (or its own later start) to its
    -- own end, naming the row it came from: ONE ROW PER GAP the child's own
    -- un-detached rows for that role leave in that window, none where they
    -- cover it. So the child is attached for the whole of the parent's
    -- window (a short row of its own never ends its coverage early), a
    -- repeat registration finds nothing uncovered, and no copy overlaps a
    -- live row (the guard never aborts the registration). A parent row the
    -- child has ever inherited is not copied again (detached included: a
    -- detach is final, so a repeat registration naming the same parent never
    -- undoes an operator's detach). So a LEARNED.md edit or a model change
    -- does not detach an agent from its role. Each copy meets the table's
    -- guards and writes its own audit row. An attachment only ever refuses,
    -- so a copy never grants the child anything.
    -- A SHARED child (it already runs in another group folder: step 5's
    -- `shared_identity`) is copied ALIKE: an attachment only ever refuses,
    -- so skipping it would leave a linked, write-capable identity outside
    -- the role's restriction. The cost, accepted, is that the shared
    -- identity is dormant in every group it runs in while the role has no
    -- holder, so the audit row below FLAGS it (`role_attachments_shared =
    -- 'shared_identity'`) for the host to alert every group affected.
    -- 180: NEVER BACK ONTO ITS SOURCE. A parent row is not copied when the
    -- child is that row's own source: when its `inherited_from` chain
    -- (detached rows included: a detached source is exactly the case) reaches
    -- a row of the child. Copying would hand the earlier identity back the
    -- very attachment the operator may have detached from it. Withheld rows
    -- are counted in the audit row (`role_attachments_withheld`).
    -- 195: that is the only guard. A REVERT whose parent row does not come
    -- from the child (the host names the later identity as the earlier one's
    -- parent; "the parent succeeded the child" may be on record) is copied
    -- like any succession, so the reverted identity is held by the role's
    -- restriction exactly as its parent is. Whether the copy also GRANTS
    -- (179's attached mode) is the derivation's question: never to an
    -- identity the operator detached (the sticky rule there).
    IF v_parent IS NOT NULL THEN
        SELECT count(*) INTO v_withheld  -- 180
          FROM public.role_agents pr
         WHERE pr.agent_id = v_parent AND pr.detached_at IS NULL
           AND (pr.valid_to IS NULL OR pr.valid_to > now())
           AND NOT EXISTS (
                   SELECT 1 FROM public.role_agents c
                    WHERE c.agent_id = v_child AND c.inherited_from = pr.id)
           AND EXISTS (  -- 195: the chain guard alone
                   WITH RECURSIVE up (hop_id, hop_agent, hop_source) AS (
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u WHERE u.id = pr.inherited_from
                       UNION
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u JOIN up ON u.id = up.hop_source
                   )
                   SELECT 1 FROM up WHERE up.hop_agent = v_child);
        INSERT INTO public.role_agents (role, agent_id, valid_from, valid_to, reason,
                                        inherited_from)
        SELECT pr.role, v_child, lower(g.gap), upper(g.gap),
               'succession from ' || v_parent::text || ' in ' || p_group_folder, pr.id
          FROM public.role_agents pr
         CROSS JOIN LATERAL unnest(
                   tstzmultirange(tstzrange(GREATEST(now(), pr.valid_from), pr.valid_to))
                   - COALESCE((SELECT range_agg(tstzrange(c.valid_from, c.valid_to))
                                 FROM public.role_agents c
                                WHERE c.agent_id = v_child AND c.role = pr.role
                                  AND c.detached_at IS NULL),
                              '{}'::tstzmultirange)) AS g(gap)
         WHERE pr.agent_id = v_parent AND pr.detached_at IS NULL
           AND (pr.valid_to IS NULL OR pr.valid_to > now())
           AND NOT EXISTS (
                   SELECT 1 FROM public.role_agents c
                    WHERE c.agent_id = v_child AND c.inherited_from = pr.id)
           -- 180: never back onto its source (above); 195: the chain guard alone.
           AND NOT EXISTS (
                   WITH RECURSIVE up (hop_id, hop_agent, hop_source) AS (
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u WHERE u.id = pr.inherited_from
                       UNION
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u JOIN up ON u.id = up.hop_source
                   )
                   SELECT 1 FROM up WHERE up.hop_agent = v_child)
         ORDER BY pr.role, lower(g.gap);
        GET DIAGNOSTICS v_roles_new = ROW_COUNT;
        v_shared := v_roles_new > 0
                    AND EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                                 WHERE s.agent_id = v_child
                                   AND s.context_key <> p_group_folder);
    END IF;

    -- 6. The audit row, when something new was recorded.
    IF v_created OR v_succ_rows > 0 OR v_snap_new OR v_key_new OR v_inherited
       OR v_roles_new > 0 OR v_group_set OR v_group_diff THEN  -- 388: or a group set or contradicted
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('agent.identity_registered', v_child, true,
                jsonb_build_object('parent_agent_id', v_parent,
                                   'group_folder', p_group_folder,
                                   'model', p_model,
                                   'prompt_hash', p_prompt_hash,
                                   'operator_id', v_child_op,
                                   'snapshot_id', v_snapshot,
                                   'agent_created', v_created,
                                   'succession_created', v_succ_rows > 0,
                                   'snapshot_created', v_snap_new,
                                   'signing_key_registered', v_key_new,
                                   'inherited', v_inherited,
                                   'link_live', v_link_live,
                                   'inherit_reason', v_reason,
                                   'role_attachments_copied', v_roles_new,
                                   'role_attachments_shared',
                                   CASE WHEN v_shared THEN 'shared_identity' END,
                                   'role_attachments_withheld', v_withheld,  -- 180
                                   'group_id', COALESCE(v_prev_group, v_group),  -- 388: as stored
                                   'group_sent', v_group,  -- 388
                                   'group_recorded', v_group_set,  -- 388
                                   'group_mismatch', v_group_diff,  -- 388
                                   'recorded_by', session_user));
    END IF;

    -- 424: the frames an unreconciled document sent that differ from the
    -- stored ones (the stored frames were kept), unless this identity has
    -- already recorded these conflicts for this group folder.
    IF jsonb_array_length(v_conflicts) > 0
       AND NOT EXISTS (SELECT 1 FROM public.security_events e
                        WHERE e.agent_id = v_child
                          AND e.event_type = 'agent.identity_prompt_frame_conflict'
                          AND e.details ->> 'group_folder' IS NOT DISTINCT FROM p_group_folder
                          AND e.details -> 'files' @> v_conflicts) THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('agent.identity_prompt_frame_conflict', v_child, false,
                jsonb_build_object('snapshot_id', v_snapshot,
                                   'group_folder', p_group_folder,
                                   'files', v_conflicts,
                                   'recorded_by', session_user));
    END IF;

    RETURN QUERY
    SELECT v_child, v_created, v_succ_rows > 0, v_snapshot, v_snap_new, v_key_new,
           v_child_op, v_inherited, v_link_live, v_reason;
END $$;

-- -------------------------------------------------------------------
-- 3. Ten bodies that already name every public object `public.<name>`.
-- -------------------------------------------------------------------
ALTER FUNCTION public.epigraph_agent_prompt_history(uuid)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_attach_agent_to_role(text, uuid, timestamp with time zone, timestamp with time zone, text)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_claims_require_operator_binding()
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_operator_writes_group(uuid, uuid)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb, text)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_record_legacy_succession(uuid, uuid, text, text)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_require_writer_scope(uuid, uuid)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_role_agent_may_run(uuid)
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_role_agents_follow_lineage()
    SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION public.epigraph_role_derived_memberships(uuid, timestamp with time zone)
    SET search_path = pg_catalog, pg_temp;
