-- Migration 401: the database refuses an invalid belief-profile override, and
-- a change to a frame's belief tier queues the frame's cached beliefs for a
-- recompute (backlog 8773a687; ruling a2162099 on backlog 4d14e902).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- A `belief_profile` object in `frames.properties` or
-- `perspectives.properties` is a JSON merge patch over the served belief
-- profile (`epigraph_engine::belief_profile`). The read path REJECTS an
-- object that names an unknown parameter, has a wrong type, carries a number
-- out of range or names `lens`, logs a warning and folds under the tier
-- below. `set_frame_overrides` refuses such an object in Rust, but nothing
-- stopped a raw SQL write (an operator's `UPDATE frames ...`, a fixture, a
-- frame or perspective owner's own session under 117's owner-scoped UPDATE)
-- from storing one, and it then stayed silently inert at every read.
--
-- A change of a frame's belief tier is also a cache event: `claims.belief`
-- and its siblings are folded under the served profile WITH the owner
-- frame's tier, so a frame override write leaves every cache folded on that
-- frame stale. The operator ruled (a2162099, on 4d14e902): an override write
-- must schedule the affected frame's recompute in the same act. 386's queue
-- covered BBA and edge writes only and named `frames.properties` as NOT
-- COVERED.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- (a) `public.epigraph_belief_profile_shape()`: the profile's parameter tree
--     as a jsonb literal, one node per parameter. KEEP IN STEP with
--     `epigraph_engine::belief_profile::BeliefProfile` (every struct, field,
--     map, enum and range). `crates/epigraph-engine/tests/
--     belief_profile_override_db_check.rs` compares this tree with the
--     serialized served profile field by field, and runs a corpus through
--     both validators; either fails when they drift.
--     Node kinds:
--       "unit"     a number in [0, 1]
--       "weight"   a number >= 0 (and finite as f64)
--       "days"     a whole number in [0, 4294967295] (a u32: no fraction)
--       "string"   a JSON string
--       "triple"   an array of exactly three "unit" numbers
--       {"struct": {field: node, ...}}   every field required (no serde
--                                        default), unknown fields refused
--       {"map": node}                    any key; a null entry removes it
--       {"enum": [variant, ...]}         a unit-variant string
--       {"list": node}                   an array of node
--       {"tagged": {"unit": [...], "newtype": {variant: node}}}
--                                        serde's externally tagged enum
-- (b) `public.epigraph_belief_profile_override_problem(jsonb)`: NULL when
--     the object is one the read path applies, else why not. It mirrors
--     `BeliefProfile::with_overrides` as a merge patch: a null on a struct
--     field removes a required field (refused), a null on an unknown field
--     or a map entry is a no-op or a removal (accepted), a non-object where
--     a struct or map stands replaces it (refused). IMMUTABLE, invoker.
--     Stricter than the Rust check in two corners only, never looser:
--       * `testimonial_when_evidenced` as an object must carry `weight`
--         itself; the Rust merge would keep a served `{"weight": w}` under
--         `{}`. The served default is `"suppress"`, where `{}` is refused by
--         both.
--       * a decimal the f64 parse would round into range (1.00000000000000001)
--         is refused; jsonb compares it exactly.
-- (c) `public.epigraph_belief_profile_override_guard()`: BEFORE INSERT OR
--     UPDATE OF properties on `frames` and on `perspectives`, invoker. It
--     raises `23514` (check_violation) when the row's `belief_profile`
--     object is refused by (b). An UPDATE that leaves the object as it was
--     is not checked, so a row that holds an invalid object from before 401
--     can still have its other keys written; the object itself can only be
--     replaced by a valid one or removed.
-- (d) `public.epigraph_enqueue_belief_recompute_frame()`: AFTER UPDATE OF
--     properties on `frames`, per row, when the frame's belief tier changed:
--     `belief_profile`, `intra_evidence_locality_factor` or
--     `evidence_type_weights` (the three keys
--     `epigraph_engine::belief_profile::FrameTier` reads; KEEP IN STEP).
--     It queues, in the writer's transaction, every claim with a BBA on the
--     frame and every claim whose cache records the frame
--     (`claims.belief_frame_id`): the owner frame a recompute folds on is
--     one of a claim's BBA frames, so these are every cache the tier moves.
--     Reason `frame_profile` (386's reason check is widened to admit it).
--     A new frame has no claim; a perspective's tier never reaches the
--     shared cache (lens reads only), so neither queues anything.
--     SECURITY DEFINER, owner `epigraph_maintenance` (386's, for the same
--     reason: the application role holds no privilege on the queue), path
--     `pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC.
--
-- VOLUME: a world frame (`binary_truth`) carries a BBA of nearly every
-- claim, so a change of its tier queues nearly the corpus, one row per
-- claim, in the writer's one statement. That is what the ruling asks (every
-- such cache is stale); the operator verb `epigraph-operator
-- frame-belief-profile` prints the count in its dry run and wants it
-- confirmed.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- No binary depends on 401. Rows holding an invalid object before 401 are
-- not touched (the guard checks writes, not rows); list them after the
-- migration with
--   SELECT 'frames', id FROM public.frames
--    WHERE properties ? 'belief_profile'
--      AND public.epigraph_belief_profile_override_problem(properties->'belief_profile') IS NOT NULL
--   UNION ALL
--   SELECT 'perspectives', id FROM public.perspectives
--    WHERE properties ? 'belief_profile'
--      AND public.epigraph_belief_profile_override_problem(properties->'belief_profile') IS NOT NULL;
-- The migration prints the two counts as a NOTICE.
--
-- LOCK BUDGET: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `frames` and
-- `perspectives`; the reason check swap takes ACCESS EXCLUSIVE on
-- `belief_recompute_queue` (every BBA and edge write enqueues there) and
-- re-checks its rows. `lock_timeout` makes a busy table fail this migration
-- fast (re-run it).
--
-- Undo: docs/runbooks/401-undo.sql.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- (a) THE SHAPE
-- ===================================================================
CREATE FUNCTION public.epigraph_belief_profile_shape()
RETURNS jsonb
LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT '{"struct": {
        "reliability": {"struct": {
            "unknown_evidence_type_weight": "unit",
            "cross_locality_factor": "unit",
            "intra_evidence_locality_factor": "unit",
            "evidence_type_weights": {"map": "unit"},
            "evidence_type_aliases": {"map": "string"}}},
        "combination": {"struct": {
            "conflict_threshold": "unit"}},
        "tables": {"struct": {
            "default_journal_reliability": "unit",
            "journal_reliability": {"map": "unit"},
            "methodology_profiles": {"map": "triple"},
            "methodology_aliases": {"map": "string"},
            "methodology_fallback": "triple",
            "section_tier_weights": {"map": "unit"},
            "default_section_tier_weight": "unit"}},
        "edge_factor": {"struct": {
            "open_world_fraction_default": "unit",
            "vacuous_width": "unit",
            "vacuous_belief": "unit"}},
        "construction": {"struct": {
            "simple_support_mass_min": "unit",
            "simple_support_mass_max": "unit",
            "truth_seed_min": "unit",
            "truth_seed_max": "unit"}},
        "classifier": {"struct": {
            "nei_threshold": "unit",
            "support_threshold": "unit",
            "conflict_threshold": "unit",
            "has_opposing_threshold": "unit"}},
        "gates": {"struct": {
            "confirmed_score": "unit",
            "band_report_width": "unit"}},
        "attribution_k": {"struct": {
            "full": "unit",
            "partial": "unit",
            "weak": "unit"}},
        "class_weight": {"struct": {
            "primary": "unit",
            "reported": "unit",
            "testimonial": "unit",
            "methods_detail_factor": "unit"}},
        "testimonial_ceiling": "unit",
        "testimonial_when_evidenced": {"tagged": {
            "unit": ["suppress", "ceiling"],
            "newtype": {"weight": "unit"}}},
        "testimonial_grouping": {"enum": ["class", "owner"]},
        "within_group_rule": {"enum": ["max_same_dempster_opposite", "dempster"]},
        "forecast": {"struct": {
            "pre_resolution_ceiling": "unit",
            "model_weight": "unit",
            "overdue_grace_days": "days"}},
        "necessity": {"struct": {
            "sources": {"list": {"enum": ["explicit", "model"]}},
            "default_strength": "unit"}},
        "test_selection": {"struct": {
            "testimony_interest": "weight"}},
        "lens": {"struct": {
            "frame_evidence_type_weights": {"map": "unit"},
            "perspective_source_reliability": {"map": "unit"},
            "perspective_locality_reliability": {"map": "unit"}}}
    }}'::jsonb
$$;
COMMENT ON FUNCTION public.epigraph_belief_profile_shape() IS
    'Migration 401: the belief profile''s parameter tree (KEEP IN STEP with '
    'epigraph_engine::belief_profile::BeliefProfile), read by '
    'epigraph_belief_profile_override_problem. `lens` is listed for the drift test; an '
    'override naming it is refused.';

-- ===================================================================
-- (b) THE CHECK
-- ===================================================================
-- One node of an override object against one node of the shape. NULL when
-- the value is one the merge patch accepts there, else why not.
CREATE FUNCTION public.epigraph_belief_profile_node_problem(
    p_value jsonb, p_shape jsonb, p_path text)
RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_kind   text;
    v_n      numeric;
    v_key    text;
    v_child  jsonb;
    v_node   jsonb;
    v_why    text;
    v_count  integer;
BEGIN
    IF pg_catalog.jsonb_typeof(p_shape) = 'string' THEN
        v_kind := p_shape #>> '{}';
        IF v_kind = 'string' THEN
            IF pg_catalog.jsonb_typeof(p_value) <> 'string' THEN
                RETURN pg_catalog.format('parameter `%s` must be a string', p_path);
            END IF;
            RETURN NULL;
        END IF;
        IF v_kind = 'triple' THEN
            IF pg_catalog.jsonb_typeof(p_value) <> 'array'
               OR pg_catalog.jsonb_array_length(p_value) <> 3 THEN
                RETURN pg_catalog.format(
                    'parameter `%s` must be an array of three numbers', p_path);
            END IF;
            FOR v_child IN SELECT e FROM pg_catalog.jsonb_array_elements(p_value) AS t(e) LOOP
                v_why := public.epigraph_belief_profile_node_problem(v_child, '"unit"', p_path);
                IF v_why IS NOT NULL THEN
                    RETURN v_why;
                END IF;
            END LOOP;
            RETURN NULL;
        END IF;
        -- The numeric kinds.
        IF pg_catalog.jsonb_typeof(p_value) <> 'number' THEN
            RETURN pg_catalog.format('parameter `%s` must be a number', p_path);
        END IF;
        v_n := (p_value #>> '{}')::numeric;
        IF v_kind = 'unit' THEN
            IF v_n < 0 OR v_n > 1 THEN
                RETURN pg_catalog.format(
                    'parameter `%s` = %s is out of range ([0, 1])', p_path, v_n);
            END IF;
        ELSIF v_kind = 'weight' THEN
            IF v_n < 0 OR v_n > 1.7976931348623157e308 THEN
                RETURN pg_catalog.format(
                    'parameter `%s` = %s is out of range (a finite weight >= 0)', p_path, v_n);
            END IF;
        ELSIF v_kind = 'days' THEN
            -- A u32: serde refuses a float, and jsonb keeps `30.0` as written.
            IF (p_value #>> '{}') !~ '^[0-9]+$' OR v_n > 4294967295 THEN
                RETURN pg_catalog.format(
                    'parameter `%s` = %s is out of range (a whole number of days)', p_path, v_n);
            END IF;
        ELSE
            RAISE EXCEPTION 'epigraph_belief_profile_shape: unknown node kind %', v_kind;
        END IF;
        RETURN NULL;
    END IF;

    IF p_shape ? 'struct' THEN
        IF pg_catalog.jsonb_typeof(p_value) <> 'object' THEN
            RETURN pg_catalog.format('parameter group `%s` must be an object', p_path);
        END IF;
        FOR v_key, v_child IN SELECT k, v FROM pg_catalog.jsonb_each(p_value) AS t(k, v) LOOP
            v_node := p_shape -> 'struct' -> v_key;
            IF v_node IS NULL THEN
                -- Removing a key that is not there changes nothing.
                IF pg_catalog.jsonb_typeof(v_child) = 'null' THEN
                    CONTINUE;
                END IF;
                RETURN pg_catalog.format('unknown parameter `%s`',
                    pg_catalog.ltrim(p_path || '.' || v_key, '.'));
            END IF;
            IF pg_catalog.jsonb_typeof(v_child) = 'null' THEN
                RETURN pg_catalog.format('parameter `%s` cannot be removed',
                    pg_catalog.ltrim(p_path || '.' || v_key, '.'));
            END IF;
            v_why := public.epigraph_belief_profile_node_problem(
                v_child, v_node, pg_catalog.ltrim(p_path || '.' || v_key, '.'));
            IF v_why IS NOT NULL THEN
                RETURN v_why;
            END IF;
        END LOOP;
        RETURN NULL;
    END IF;

    IF p_shape ? 'map' THEN
        IF pg_catalog.jsonb_typeof(p_value) <> 'object' THEN
            RETURN pg_catalog.format('parameter `%s` must be an object (a map)', p_path);
        END IF;
        FOR v_key, v_child IN SELECT k, v FROM pg_catalog.jsonb_each(p_value) AS t(k, v) LOOP
            -- A null entry removes it.
            IF pg_catalog.jsonb_typeof(v_child) = 'null' THEN
                CONTINUE;
            END IF;
            v_why := public.epigraph_belief_profile_node_problem(
                v_child, p_shape -> 'map', p_path || '.' || v_key);
            IF v_why IS NOT NULL THEN
                RETURN v_why;
            END IF;
        END LOOP;
        RETURN NULL;
    END IF;

    IF p_shape ? 'enum' THEN
        IF pg_catalog.jsonb_typeof(p_value) <> 'string'
           OR NOT (p_shape -> 'enum') @> pg_catalog.jsonb_build_array(p_value) THEN
            RETURN pg_catalog.format('parameter `%s` must be one of %s', p_path, p_shape -> 'enum');
        END IF;
        RETURN NULL;
    END IF;

    IF p_shape ? 'list' THEN
        IF pg_catalog.jsonb_typeof(p_value) <> 'array' THEN
            RETURN pg_catalog.format('parameter `%s` must be an array', p_path);
        END IF;
        FOR v_child IN SELECT e FROM pg_catalog.jsonb_array_elements(p_value) AS t(e) LOOP
            v_why := public.epigraph_belief_profile_node_problem(
                v_child, p_shape -> 'list', p_path);
            IF v_why IS NOT NULL THEN
                RETURN v_why;
            END IF;
        END LOOP;
        RETURN NULL;
    END IF;

    IF p_shape ? 'tagged' THEN
        IF pg_catalog.jsonb_typeof(p_value) = 'string' THEN
            IF NOT (p_shape -> 'tagged' -> 'unit') @> pg_catalog.jsonb_build_array(p_value) THEN
                RETURN pg_catalog.format('parameter `%s` must be one of %s or {"%s": ...}',
                    p_path, p_shape -> 'tagged' -> 'unit',
                    (SELECT pg_catalog.string_agg(k, '|')
                       FROM pg_catalog.jsonb_object_keys(p_shape -> 'tagged' -> 'newtype') AS t(k)));
            END IF;
            RETURN NULL;
        END IF;
        IF pg_catalog.jsonb_typeof(p_value) <> 'object' THEN
            RETURN pg_catalog.format('parameter `%s` must be a string or an object', p_path);
        END IF;
        -- After the merge exactly one variant key may remain, with a value:
        -- a null entry is a removal, so it does not count (and a null on the
        -- variant itself leaves no variant).
        v_count := 0;
        FOR v_key, v_child IN SELECT k, v FROM pg_catalog.jsonb_each(p_value) AS t(k, v) LOOP
            IF pg_catalog.jsonb_typeof(v_child) = 'null' THEN
                CONTINUE;
            END IF;
            v_node := p_shape -> 'tagged' -> 'newtype' -> v_key;
            IF v_node IS NULL THEN
                RETURN pg_catalog.format('unknown variant `%s` of `%s`', v_key, p_path);
            END IF;
            v_count := v_count + 1;
            v_why := public.epigraph_belief_profile_node_problem(
                v_child, v_node, p_path || '.' || v_key);
            IF v_why IS NOT NULL THEN
                RETURN v_why;
            END IF;
        END LOOP;
        IF v_count <> 1 THEN
            RETURN pg_catalog.format('parameter `%s` must name exactly one variant', p_path);
        END IF;
        RETURN NULL;
    END IF;

    RAISE EXCEPTION 'epigraph_belief_profile_shape: unknown node %', p_shape;
END $$;
COMMENT ON FUNCTION public.epigraph_belief_profile_node_problem(jsonb, jsonb, text) IS
    'Migration 401: one node of a belief-profile override against one node of '
    'epigraph_belief_profile_shape(); NULL when the merge patch accepts it there.';

CREATE FUNCTION public.epigraph_belief_profile_override_problem(p_override jsonb)
RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_override IS NULL OR pg_catalog.jsonb_typeof(p_override) <> 'object' THEN
        RETURN 'a belief_profile override must be a JSON object';
    END IF;
    IF p_override ? 'lens' THEN
        RETURN '`lens` is filled from the frame/perspective reliability keys, not overridable';
    END IF;
    RETURN public.epigraph_belief_profile_node_problem(
        p_override, public.epigraph_belief_profile_shape(), '');
END $$;
COMMENT ON FUNCTION public.epigraph_belief_profile_override_problem(jsonb) IS
    'Migration 401: NULL when a belief_profile override object is one '
    'epigraph_engine::belief_profile::validate_overrides accepts, else the reason it is '
    'refused (never looser than the Rust check; see the migration header for the two '
    'stricter corners).';

-- ===================================================================
-- (c) THE GUARD ON frames AND perspectives
-- ===================================================================
CREATE FUNCTION public.epigraph_belief_profile_override_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_why text;
BEGIN
    IF NEW.properties IS NULL OR NOT (NEW.properties ? 'belief_profile') THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.properties IS NOT NULL
       AND (OLD.properties -> 'belief_profile') IS NOT DISTINCT FROM
           (NEW.properties -> 'belief_profile') THEN
        RETURN NEW;
    END IF;
    v_why := public.epigraph_belief_profile_override_problem(NEW.properties -> 'belief_profile');
    IF v_why IS NOT NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = 'check_violation',
            MESSAGE = pg_catalog.format('%s.properties.belief_profile refused: %s',
                                        TG_TABLE_NAME, v_why),
            HINT = 'write a frame''s object with epigraph-operator frame-belief-profile '
                   '(epigraph_engine::belief_profile::set_frame_overrides); see migration 401';
    END IF;
    RETURN NEW;
END $$;
COMMENT ON FUNCTION public.epigraph_belief_profile_override_guard() IS
    'Migration 401: BEFORE INSERT OR UPDATE OF properties on frames and perspectives; '
    'refuses (23514) a belief_profile object epigraph_belief_profile_override_problem '
    'refuses. An UPDATE that keeps the object unchanged is not checked.';

CREATE TRIGGER frames_belief_profile_override_guard
    BEFORE INSERT OR UPDATE OF properties ON public.frames
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_belief_profile_override_guard();
CREATE TRIGGER perspectives_belief_profile_override_guard
    BEFORE INSERT OR UPDATE OF properties ON public.perspectives
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_belief_profile_override_guard();

-- ===================================================================
-- (d) THE ENQUEUE ON A FRAME'S BELIEF TIER
-- ===================================================================
ALTER TABLE public.belief_recompute_queue
    DROP CONSTRAINT belief_recompute_queue_reason_known,
    ADD CONSTRAINT belief_recompute_queue_reason_known
        CHECK (reason IN ('mass_function', 'edge', 'operator', 'frame_profile'));

CREATE FUNCTION public.epigraph_enqueue_belief_recompute_frame()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- Every cache the frame's tier moves (section 2 (d)). A plain INSERT,
    -- never an upsert (386, section 3).
    INSERT INTO public.belief_recompute_queue (claim_id, reason, enqueued_at)
    SELECT d.claim_id, 'frame_profile', pg_catalog.clock_timestamp()
      FROM (SELECT mf.claim_id FROM public.mass_functions mf WHERE mf.frame_id = NEW.id
            UNION
            SELECT c.id FROM public.claims c WHERE c.belief_frame_id = NEW.id) d;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_enqueue_belief_recompute_frame() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_enqueue_belief_recompute_frame() IS
    'Migration 401: AFTER UPDATE OF properties on frames when the frame''s belief tier '
    '(belief_profile, intra_evidence_locality_factor, evidence_type_weights) changed; '
    'queues every claim with a BBA on the frame or whose cache records it, reason '
    'frame_profile.';

-- KEEP IN STEP with `epigraph_engine::belief_profile::FrameTier`'s keys.
CREATE TRIGGER frames_enqueue_belief_recompute_profile
    AFTER UPDATE OF properties ON public.frames
    FOR EACH ROW
    WHEN ((OLD.properties -> 'belief_profile') IS DISTINCT FROM (NEW.properties -> 'belief_profile')
       OR (OLD.properties -> 'intra_evidence_locality_factor')
              IS DISTINCT FROM (NEW.properties -> 'intra_evidence_locality_factor')
       OR (OLD.properties -> 'evidence_type_weights')
              IS DISTINCT FROM (NEW.properties -> 'evidence_type_weights'))
    EXECUTE FUNCTION public.epigraph_enqueue_belief_recompute_frame();

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_enqueue_belief_recompute_frame() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 401 frame '
                     'enqueue runs as its creator.';
    END IF;
END $$;

-- ===================================================================
-- ROWS THAT ALREADY HOLD A REFUSED OBJECT (section 3)
-- ===================================================================
DO $$
DECLARE
    v_frames bigint;
    v_perspectives bigint;
BEGIN
    SELECT pg_catalog.count(*) INTO v_frames FROM public.frames
     WHERE properties ? 'belief_profile'
       AND public.epigraph_belief_profile_override_problem(properties -> 'belief_profile')
           IS NOT NULL;
    SELECT pg_catalog.count(*) INTO v_perspectives FROM public.perspectives
     WHERE properties ? 'belief_profile'
       AND public.epigraph_belief_profile_override_problem(properties -> 'belief_profile')
           IS NOT NULL;
    IF v_frames > 0 OR v_perspectives > 0 THEN
        RAISE NOTICE 'migration 401: % frame(s) and % perspective(s) already hold a '
                     'belief_profile object the read path ignores; they are left as they are '
                     '(see the migration header for the query that lists them).',
                     v_frames, v_perspectives;
    END IF;
END $$;
