-- ===================================================================
-- 435-undo.sql: take migration 435 (plan membership written by the owner
-- group's writers, retired by its admins) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST: roll the binaries back to a build before 435 FIRST. A 435
-- binary refuses a submitter-only caller in Rust, which stays a refusal
-- below 435; a pre-435 binary on a 435 database meets WFO07 / WFO05 for the
-- callers 435 dropped.
--
-- WHAT IT DOES: re-states 414's `epigraph_add_plan_member` body (the
-- submitter, operator and delegate arms) and 364's
-- `epigraph_retire_plan_members` body (a writer of the row's owner group, or
-- of each edge's owner / co-owner group). CREATE OR REPLACE keeps owner and
-- ACL.
--
-- GUARD: it refuses (55000, nothing changed) unless both bodies are 435's,
-- or both already 414's / 364's (then the re-statements are no-ops), so it
-- never reverts a later re-statement.
--
-- WHAT IT LEAVES: edges written or retired while 435 was applied stay as
-- they are; 435's `_sqlx_migrations` row (delete it as well if 435 is to be
-- re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 435;).
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_add text; v_retire text;
BEGIN
    SELECT md5(p.prosrc) INTO v_add FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_add_plan_member(uuid, uuid[], jsonb[], uuid[], timestamptz[], bytea[], bytea[], uuid, uuid, uuid, boolean)'::regprocedure;
    SELECT md5(p.prosrc) INTO v_retire FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_retire_plan_members(uuid, uuid[])'::regprocedure;
    IF NOT ((v_add = '12ee078358f8f88b20f431f9d8108a10' AND v_retire = 'b384b32f56dfba05fe2306c3e58d4fd5')
            OR (v_add = '43124936e814e91cf90f6d9bef780ff5'
                AND v_retire = '603e410ab8257d0f4ec59b80ef3fece2')) THEN
        RAISE EXCEPTION '435-undo: epigraph_add_plan_member (prosrc md5 %) and '
                        'epigraph_retire_plan_members (prosrc md5 %) are neither 435''s nor '
                        '414''s / 364''s bodies; a later migration re-stated them, undo that first',
                        v_add, v_retire
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_add_plan_member(
    p_workflow     uuid,
    p_steps        uuid[],
    p_properties   jsonb[],
    p_ids          uuid[],
    p_created_at   timestamptz[],
    p_digests      bytea[],
    p_signatures   bytea[],
    p_signer       uuid,
    p_admin_client uuid,
    p_admin_jti    uuid,
    p_any_state    boolean)
RETURNS TABLE (
    out_step        uuid,
    out_id          uuid,
    out_properties  jsonb,
    out_valid_from  timestamptz,
    out_valid_to    timestamptz,
    out_created_at  timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal  uuid := public.epigraph_principal_id();
    v_found      boolean;
    v_owner      uuid;
    v_visibility text;
    v_name       text;
    v_generation integer;
    v_submitter  uuid;
    v_operator   uuid;
    v_actor      uuid;
    v_arm        text;
    v_acted_for  uuid;
    v_n          integer := pg_catalog.cardinality(p_steps);
    v_i          integer;
    v_edge       uuid;
    v_edge_vis   text;
    v_edge_owner uuid;
BEGIN
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'WFO01: an elevated session writes no workflow row'
            USING ERRCODE = '42501';
    END IF;

    -- ADMISSION FIRST: live workflow authority over the row.
    SELECT w.owner_group_id, w.visibility::text, w.canonical_name, w.generation,
           CASE WHEN pg_catalog.jsonb_typeof(w.metadata) = 'object'
                     AND w.metadata->>'epigraph_submitted_by'
                         ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
                THEN (w.metadata->>'epigraph_submitted_by')::uuid END
      INTO v_owner, v_visibility, v_name, v_generation, v_submitter
      FROM public.workflows w
     WHERE w.id = p_workflow;
    v_found := FOUND;

    IF v_found AND v_principal IS NOT NULL THEN
        IF v_submitter IS NOT NULL THEN
            IF v_submitter = v_principal THEN
                v_arm := 'submitter';
            ELSE
                SELECT o.operator_id INTO v_operator
                  FROM public.epigraph_operator_of_author(v_submitter) o
                 LIMIT 1;
                IF v_operator = v_principal THEN
                    v_arm := 'operator';
                    v_acted_for := v_principal;
                ELSE
                    -- 107's link lock, shared, held to the commit; the read
                    -- below is its own statement, so it sees a retire that
                    -- committed while this waited.
                    PERFORM pg_catalog.pg_advisory_xact_lock_shared(
                        pg_catalog.hashtext('epigraph.operator_links'));
                    SELECT a.operator_id INTO v_actor
                      FROM public.epigraph_operator_actor(v_principal) a
                     LIMIT 1;
                    IF v_actor IS NOT NULL
                       AND (v_actor = v_submitter OR v_actor = v_operator) THEN
                        v_arm := 'delegate';
                        v_acted_for := v_actor;
                    END IF;
                END IF;
            END IF;
        END IF;
        IF v_arm IS NULL
           AND COALESCE(v_owner = ANY (public.epigraph_writable_groups()), false)
           AND EXISTS (SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                        WHERE m.group_id = v_owner AND m.role IN ('writer', 'admin')) THEN
            v_arm := 'owner_group_writer';
        END IF;
        IF v_arm IS NULL AND p_admin_client IS NOT NULL
           AND EXISTS (SELECT 1 FROM public.oauth_clients c
                        WHERE c.id = p_admin_client
                          AND c.agent_id = v_principal
                          AND c.status = 'active'
                          AND 'claims:admin' = ANY (c.granted_scopes)) THEN
            v_arm := 'admin';
        END IF;
    END IF;
    IF v_arm IS NULL THEN
        RAISE EXCEPTION 'WFO07: this session holds no live workflow authority over workflow % '
                        '(its submitter, the submitter''s operator, a delegate live-linked to '
                        'either, a writer of its owner group, or a live claims:admin grant); '
                        'nothing was written', p_workflow
            USING ERRCODE = '42501';
    END IF;

    -- 370's agent scope, once armed (a no-op disarmed, and for a human).
    PERFORM public.epigraph_require_agent_scope(v_principal, v_owner, 'edge_write');

    -- SHAPE: a public plan in a real group, its head or a planless row.
    IF v_visibility IS DISTINCT FROM 'public'
       OR v_owner IS NULL
       OR v_owner IN ('00000000-0000-0000-0000-000000000000'::uuid,
                      '00000000-0000-0000-0000-00000000dead'::uuid)
       OR (v_generation IS DISTINCT FROM (SELECT pg_catalog.max(h.generation)
                                            FROM public.workflows h
                                           WHERE h.canonical_name = v_name)
           AND EXISTS (SELECT 1 FROM public.edges e
                        WHERE e.source_id = p_workflow AND e.relationship = 'executes'
                          AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now()))) THEN
        RAISE EXCEPTION 'WFO08: workflow % is not a public plan in a real group that is the '
                        'head of its lineage or has no plan yet, so this function adds no plan '
                        'member to it; nothing was written', p_workflow
            USING ERRCODE = '22023';
    END IF;
    IF v_n IS NULL OR v_n < 1 OR v_n > 1000
       OR pg_catalog.cardinality(p_properties) IS DISTINCT FROM v_n
       OR pg_catalog.cardinality(p_ids) IS DISTINCT FROM v_n
       OR pg_catalog.cardinality(p_created_at) IS DISTINCT FROM v_n
       -- (The two-array `unnest` is the FROM-clause form, which takes no
       -- schema qualification; `pg_catalog` leads the search path.)
       OR NOT ((p_digests IS NULL AND p_signatures IS NULL AND p_signer IS NULL)
               OR (pg_catalog.cardinality(p_digests) = v_n
                   AND pg_catalog.cardinality(p_signatures) = v_n
                   AND p_signer IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM unnest(p_digests, p_signatures)
                                                  AS a(d, s)
                                    WHERE a.d IS NULL OR a.s IS NULL)))
       OR EXISTS (SELECT 1 FROM unnest(p_ids, p_created_at) AS a(i, t)
                   WHERE a.i IS NULL OR a.t IS NULL)
       OR (SELECT pg_catalog.count(DISTINCT s) FROM pg_catalog.unnest(p_steps) AS s) <> v_n
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(p_properties) AS p(v)
                   WHERE p.v IS NULL
                      OR pg_catalog.jsonb_typeof(p.v) <> 'object'
                      OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_object_keys(p.v) k
                                  WHERE k NOT IN ('level', 'plan_index'))) THEN
        RAISE EXCEPTION 'WFO08: plan members take one step each, named once, with properties '
                        'keyed only level and plan_index, an id, a creation time and the whole '
                        'attestation or none; nothing was written'
            USING ERRCODE = '22023';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.unnest(p_steps) AS s(id)
                WHERE NOT EXISTS (SELECT 1 FROM public.claims c
                                   WHERE c.id = s.id AND c.visibility::text = 'public')) THEN
        RAISE EXCEPTION 'WFO08: a step named is not an existing public claim, so its membership '
                        'of workflow % is not this function''s; nothing was written', p_workflow
            USING ERRCODE = '22023';
    END IF;

    FOR v_i IN 1 .. v_n LOOP
        -- The dedup, re-asked here: a membership is not written twice (in
        -- force, or in any state for the ingest's re-run).
        CONTINUE WHEN EXISTS (
            SELECT 1 FROM public.edges e
             WHERE e.source_id = p_workflow AND e.target_id = p_steps[v_i]
               AND e.relationship = 'executes'
               AND (p_any_state OR e.valid_to IS NULL OR e.valid_to > pg_catalog.now()));

        INSERT INTO public.edges (id, source_id, source_type, target_id, target_type,
                                  relationship, properties, valid_from, valid_to, created_at,
                                  content_hash, signature, signer_id, visibility, owner_group_id)
        VALUES (p_ids[v_i], p_workflow, 'workflow', p_steps[v_i], 'claim', 'executes',
                p_properties[v_i], NULL, NULL, p_created_at[v_i], p_digests[v_i],
                p_signatures[v_i], p_signer, 'public', v_owner)
        RETURNING id, visibility::text, owner_group_id, properties, valid_from, valid_to,
                  created_at
             INTO v_edge, v_edge_vis, v_edge_owner, out_properties, out_valid_from,
                  out_valid_to, out_created_at;
        IF v_edge_vis IS DISTINCT FROM 'public' OR v_edge_owner IS DISTINCT FROM v_owner THEN
            RAISE EXCEPTION 'WFO09: the executes edge of workflow % was stored % in group %, '
                            'not public in the plan''s group; nothing was written. Is this '
                            'function owned by epigraph_maintenance, and is 413''s edges '
                            'trigger in force?', p_workflow, v_edge_vis, v_edge_owner
                USING ERRCODE = '42501';
        END IF;

        INSERT INTO public.security_events (event_type, agent_id, success, details,
                                            correlation_id)
        VALUES (
            'workflows.plan_member_write',
            v_principal,
            true,
            pg_catalog.jsonb_build_object(
                'arm',           v_arm,
                'acting_agent',  v_principal,
                'acted_for',     v_acted_for,
                'workflow_id',   p_workflow,
                'submitter',     v_submitter,
                'owner_group',   v_owner,
                'edge_id',       v_edge,
                'step_claim_id', p_steps[v_i],
                'client_id',     CASE WHEN v_arm = 'admin' THEN p_admin_client END,
                'token_jti',     CASE WHEN v_arm = 'admin' THEN p_admin_jti END),
            CASE WHEN v_arm = 'admin' THEN pg_catalog.left(p_admin_jti::text, 64) END);

        out_step := p_steps[v_i];
        out_id := v_edge;
        RETURN NEXT;
    END LOOP;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_retire_plan_members(
    p_workflow uuid,
    p_edges    uuid[])
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_ids uuid[] := ARRAY(SELECT DISTINCT x FROM pg_catalog.unnest(p_edges) AS x
                           WHERE x IS NOT NULL);
    v_writable uuid[] := public.epigraph_writable_groups();
    v_owner uuid;
    v_members bigint;
    v_changed bigint;
BEGIN
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'WFO01: an elevated session writes no workflow row'
            USING ERRCODE = '42501';
    END IF;
    IF pg_catalog.cardinality(v_ids) = 0 THEN
        RETURN 0;
    END IF;

    SELECT w.owner_group_id INTO v_owner
      FROM public.workflows w
     WHERE w.id = p_workflow;

    -- ADMISSION FIRST, on positive evidence, so a refusal discloses nothing
    -- about the ids: a privileged session; a writer of the row's owner group
    -- (the row must exist); or a writer of the owner or co-owner group of
    -- EVERY id named, each an existing edge. An id that names no edge, or an
    -- edge of a group the session does not write, earns WFO05 like any other.
    IF NOT public.epigraph_bypass()
       AND NOT COALESCE(v_owner = ANY (v_writable), false)
       AND (SELECT pg_catalog.count(*)
              FROM public.edges e
             WHERE e.id = ANY (v_ids)
               AND (COALESCE(e.owner_group_id = ANY (v_writable), false)
                    OR COALESCE(e.co_owner_group_id = ANY (v_writable), false)))
           <> pg_catalog.cardinality(v_ids) THEN
        RAISE EXCEPTION 'WFO05: this session writes neither the owner group of workflow % '
                        'nor the group that owns each edge named; nothing was written', p_workflow
            USING ERRCODE = '42501';
    END IF;

    -- Then MEMBERSHIP: every id an in-force `executes` edge of this workflow.
    SELECT pg_catalog.count(*) INTO v_members
      FROM public.edges e
     WHERE e.id = ANY (v_ids)
       AND e.source_id = p_workflow
       AND e.source_type = 'workflow'
       AND e.relationship = 'executes'
       AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now());
    IF v_owner IS NULL OR v_members <> pg_catalog.cardinality(v_ids) THEN
        RAISE EXCEPTION 'WFO06: an edge named is not an in-force executes edge of workflow %; '
                        'nothing was written', p_workflow
            USING ERRCODE = '22023';
    END IF;

    UPDATE public.edges e
       SET valid_to = pg_catalog.now()
     WHERE e.id = ANY (v_ids)
       AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now());
    GET DIAGNOSTICS v_changed = ROW_COUNT;
    IF v_changed <> pg_catalog.cardinality(v_ids) THEN
        -- Only under an owner that is not a maintenance member: loud.
        RAISE EXCEPTION 'WFO05: % of % executes edges of workflow % were retired; '
                        'is this function owned by epigraph_maintenance?',
                        v_changed, pg_catalog.cardinality(v_ids), p_workflow
            USING ERRCODE = '42501';
    END IF;
    RETURN v_changed;
END $$;

COMMIT;
