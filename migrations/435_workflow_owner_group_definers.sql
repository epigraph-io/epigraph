-- 435: a workflow's plan membership is the OWNER GROUP's to write and its
-- ADMIN's to retire. Re-bodies the two membership definers so the database
-- agrees with the workflow authority gate (ownership P1, "teams own"; backlog
-- ee290133 under umbrella 2e2c3ec3).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- The workflow authority gate (`require_workflow_authority` in the MCP
-- crate, `workflow_authority` in the API) admitted callers by IDENTITY: the
-- plan's recorded submitter, the submitter's operator and a delegate
-- live-linked to either, beside a writer of the plan's owner group and the
-- audited `claims:admin` arm. Control now follows the owner group alone: an
-- edit (add_step, evolve_step, a new generation, a rival link) needs a live
-- WRITER of the plan's owner group; a retirement (deprecate_workflow,
-- delete_step) needs a live ADMIN of it. The recorded submitter stays a
-- recorded, inherited value with no authority.
--
-- Two definers re-checked the old arms in the database and are re-bodied
-- here so a caller that skips the Rust gate meets the same rule:
--
--   * 414's `epigraph_add_plan_member` (add_step's and the ingest's
--     membership write into a public plan the session does not write): the
--     submitter, operator and delegate arms are dropped; the owner-group
--     writer arm and the audited `claims:admin` arm (`p_admin_client`) stay.
--     The submitter is still read, for the audit row only. Refusal: WFO07
--     (42501), its text naming the two arms left.
--   * 364's `epigraph_retire_plan_members(uuid, uuid[])` (delete_step): a
--     privileged session (`epigraph_bypass()`, the maintenance runbooks), or
--     a live ADMIN of the row's owner group on a stamp that writes it (the
--     same two facts as `owner_group_control_conn`'s `Control::Admin`). The
--     writer-of-the-row's-group arm and the per-edge owner / co-owner writer
--     arm are dropped. Refusal: WFO05 (42501). The function takes no admin
--     client, so a `claims:admin` holder that is no admin of the group is
--     refused here, as it was before for a group it does not write.
--
-- Signatures, owners and grants are unchanged (CREATE OR REPLACE keeps the
-- owner and ACL; both are re-stated below, idempotently).
--
-- ===================================================================
-- 1. DEPLOY AND UNDO
-- ===================================================================
--
-- PRECONDITION: the re-home of PUBLIC workflows owned by personal groups to
-- their teams, by lineage (backlog ae0e49cb), runs BEFORE this migration or
-- the matching binary deploys. Without it a lineage left in a personal group
-- is controlled by that personal group alone once the submitter and operator
-- arms are gone.
--
-- Order: migrate, then the binary. Only add_step (through
-- `epigraph_add_plan_member`) and delete_step (through
-- `epigraph_retire_plan_members`) reach these definers: a pre-435 binary on a
-- 435 database meets WFO07 / WFO05 there for a submitter-only caller (nothing
-- written), but still admits that caller to evolve_step, new generations and
-- link_alternative, which no 435 definer guards; those depend on the binary.
-- A 435 binary on a pre-435 database refuses those callers in Rust first.
-- Undo (roll the binary back first): `docs/runbooks/435-undo.sql` re-states
-- 414's and 364's bodies.
--
-- GUARD: re-state only over 414's `epigraph_add_plan_member` body and 364's
-- `epigraph_retire_plan_members` body (by md5 of `prosrc`); a re-statement
-- applied before this file fails it loudly (55000) instead of being silently
-- reverted. A later file that re-states either must start from this file's
-- body.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_add text; v_retire text;
BEGIN
    SELECT md5(p.prosrc) INTO v_add FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_add_plan_member(uuid, uuid[], jsonb[], uuid[], timestamptz[], bytea[], bytea[], uuid, uuid, uuid, boolean)'::regprocedure;
    SELECT md5(p.prosrc) INTO v_retire FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_retire_plan_members(uuid, uuid[])'::regprocedure;
    IF v_add IS DISTINCT FROM '43124936e814e91cf90f6d9bef780ff5'
       OR v_retire IS DISTINCT FROM '603e410ab8257d0f4ec59b80ef3fece2' THEN
        RAISE EXCEPTION '435: epigraph_add_plan_member (prosrc md5 %) or '
                        'epigraph_retire_plan_members (prosrc md5 %) is not the body this file '
                        'was written from (414''s, 364''s); re-state the merged bodies in a later '
                        'migration instead', v_add, v_retire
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

    -- 435: control is the plan's OWNER GROUP. The recorded submitter, its
    -- operator and their delegates are no arm; the submitter is read only for
    -- the audit row below.
    IF v_found AND v_principal IS NOT NULL THEN
        IF COALESCE(v_owner = ANY (public.epigraph_writable_groups()), false)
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
                        '(a writer of its owner group, or a live claims:admin grant); '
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
REVOKE EXECUTE ON FUNCTION public.epigraph_add_plan_member(
    uuid, uuid[], jsonb[], uuid[], timestamptz[], bytea[], bytea[], uuid, uuid, uuid, boolean)
    FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_add_plan_member(uuid, uuid[], jsonb[], uuid[], '
                'timestamptz[], bytea[], bytea[], uuid, uuid, uuid, boolean) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 435 plan '
                     'membership definer stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_add_plan_member(uuid, uuid[], jsonb[], '
                'uuid[], timestamptz[], bytea[], bytea[], uuid, uuid, uuid, boolean) '
                'TO epigraph_app';
    END IF;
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
    -- about the ids: a privileged session, or (435) an ADMIN of the row's
    -- owner group (the row must exist): a live 'admin' membership of the
    -- session principal in it, on a stamp that writes it. Retiring a plan
    -- membership is a retirement, an owner-group admin's act; a writer of the
    -- group, or of the group that owns an edge, is no longer admitted.
    IF NOT public.epigraph_bypass()
       AND NOT (COALESCE(v_owner = ANY (v_writable), false)
                AND EXISTS (SELECT 1
                              FROM public.epigraph_live_memberships(public.epigraph_principal_id()) m
                             WHERE m.group_id = v_owner AND m.role = 'admin')) THEN
        RAISE EXCEPTION 'WFO05: this session is no admin of the owner group of workflow %; '
                        'nothing was written', p_workflow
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
REVOKE EXECUTE ON FUNCTION public.epigraph_retire_plan_members(uuid, uuid[]) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_retire_plan_members(uuid, uuid[]) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 435 plan '
                     'membership body stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_retire_plan_members(uuid, uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;
