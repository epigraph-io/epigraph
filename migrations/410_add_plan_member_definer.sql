-- 410: `add_step` writes a public plan's `executes` edge through a SECURITY
-- DEFINER that re-checks live workflow authority and stamps the plan's group
-- (backlog 0239f852; operator ruling 2026-12-06, option 1).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- Since 409 a both-public edge with a workflow end is owned by its SOURCE
-- end's group, so a public plan's `executes` edge is the plan's group's, and
-- `edges_tenancy`'s WITH CHECK admits its INSERT only from a session that
-- writes that group. The workflow authority gate (`require_workflow_authority`
-- in the MCP crate, `workflow_authority` in the API) admits callers by
-- IDENTITY as well: the plan's recorded submitter, the submitter's operator,
-- a delegate live-linked to either (ruling R-183), and the audited
-- `claims:admin` arm. Such a caller need not write the plan's group, and its
-- `add_step` on a public plan then failed with the row-security refusal of
-- the membership edge. The ruling: "delegates write executes edges only
-- through the workflow tools, via a SECURITY DEFINER function that checks
-- live workflow authority and stamps the plan's group (as delete_step's
-- definer, migration 364, does); the generic edge tools stay
-- tenancy-bound."
--
-- `add_step` calls this definer ONLY when the session does not write the
-- plan's group; a writer of it keeps the ordinary INSERT on its own stamp.
--
-- ===================================================================
-- 1. epigraph_add_plan_member
-- ===================================================================
--
-- `epigraph_add_plan_member(p_workflow, p_step, p_properties, p_id,
-- p_created_at, p_digest, p_signature, p_signer, p_admin_client,
-- p_admin_jti)` writes ONE edge, `p_workflow -executes-> p_step`, and returns
-- the stored attestation columns (`out_id`, `out_properties`,
-- `out_valid_from`, `out_valid_to`, `out_created_at`), or no row when an
-- in-force `executes` edge between the two already exists (the dedup the
-- caller's probe made, re-asked under the definer).
--
-- The edge is ATTESTED AT INSERT by the caller (ruling R-50): `p_id`,
-- `p_created_at`, `p_digest` (`content_hash`), `p_signature` and `p_signer`
-- (`signer_id`) are computed in Rust by the transport's signing key over the
-- attestation the row stores (`edge_signature`'s digest), and bound as they
-- are. The triple is all or none (an entry point with no signing key writes
-- the edge unsigned, as its ordinary INSERT would), and the stored row is
-- returned so the caller re-makes the INSERT once over it if the database
-- rewrote a column.
--
-- In order, nothing written on any refusal:
--   * an elevated session is refused (WFO01, 42501, 364's code and text);
--   * ADMISSION, on the workflow row, before anything about the target is
--     read: the session principal (`epigraph_principal_id()`) must hold LIVE
--     workflow authority over `p_workflow`, by one of the gate's arms,
--     re-checked here:
--       - SUBMITTER: the row's recorded `epigraph_submitted_by`;
--       - OPERATOR: the operator of the submitter's link record
--         (`epigraph_operator_of_author`, retired links included: the gate's
--         upward arm);
--       - DELEGATE: the principal's ACTING link
--         (`epigraph_operator_actor`: a not-retired link and a live writer
--         row in the operator's group) names the submitter or the
--         submitter's operator, read after 107's link advisory lock in
--         shared mode (`AgentRepository::operator_actor_for_act`'s lock), so
--         a retire in flight is waited for;
--       - OWNER-GROUP WRITER: the session's stamp writes the row's owner
--         group and the principal holds a live writer or admin membership
--         of it (`epigraph_live_memberships`);
--       - ADMIN, only when `p_admin_client` is given and no arm above
--         admits: 237's and 364's admin-definer predicate (111's): an
--         active `oauth_clients` row `p_admin_client`, bound to the
--         principal, granting `claims:admin`. The database cannot see the
--         token's scope; the request path checks it before it passes the
--         client (and, with admin scopes armed, closes the arm, since a
--         write transaction is never elevated), exactly as for
--         `epigraph_admin_deprecate_workflow_row`.
--     No submitter recorded: only the owner-group writer and admin arms.
--     A missing row, no principal or no admitting arm: WFO07 (42501). The
--     row is read with the definer's authority, so the refusal is the same
--     whether or not the row exists;
--   * 370's agent scope, once armed: the principal must hold a live
--     declared `edge_write` scope in the plan's group (AGS01;
--     `epigraph_require_agent_scope` is a no-op disarmed and for a human
--     operator), the door the row-security path charges and a definer frame
--     would otherwise skip;
--   * SHAPE (WFO08, 22023): the workflow is PUBLIC, the HEAD of its
--     canonical name (the highest generation; `add_step` extends only the
--     head) and owned by a real group (not the world or seed group); the
--     target is an existing PUBLIC claim; `p_properties` is an object whose
--     keys are only `level` and `plan_index`; `p_id` and `p_created_at` are
--     given and the attestation triple is all present or all absent;
--   * the INSERT, binding `visibility = 'public'` and `owner_group_id` = the
--     plan's group (never taken from the caller), then a CHECK of the stored
--     row: public and owned by the plan's group, else WFO09 (42501, loud,
--     the "is this function owned by epigraph_maintenance?" class of 364's
--     WFO04/WFO05: 409's trigger arm and this bind agree by construction);
--   * one `security_events` row, `workflows.plan_member_write`, attributed
--     to the principal, naming the arm, the workflow, its submitter, the
--     principal the arm acted for (operator / delegate), the edge, the step,
--     the plan's group and, on the admin arm, the client and token.
--
-- It writes no other row. SECURITY DEFINER on `pg_catalog, pg_temp`, every
-- name qualified, owned by `epigraph_maintenance` (so its INSERT passes
-- `edges_tenancy` through `epigraph_definer_bypass()`), EXECUTE revoked from
-- PUBLIC and granted to `epigraph_app` (`add_step` runs on the request DSN).
-- Under any other owner the INSERT is refused by row security for every
-- caller it exists for (fails closed).
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE
-- ===================================================================
--
--   * 409's trigger, 120's scope, every policy. The generic edge tools
--     (`POST /api/v1/edges`, `link_hierarchical`, `link_alternative`) stay
--     tenancy-bound: they never call this function.
--   * `delete_step` (364's `epigraph_retire_plan_members`) and the workflow
--     ingest's own `executes` loop.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- Order: migrate, then the binary (a 410 binary on a pre-410 database fails
-- the identity-arm `add_step` with 42883, as it failed before with the
-- row-security refusal). Undo (roll the binary back first):
-- `docs/runbooks/410-undo.sql` drops the function; edges it wrote stay the
-- plan group's.
-- **Applied to throwaway databases only, NOT to any deployed database.**

SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_add_plan_member(
    p_workflow     uuid,
    p_step         uuid,
    p_properties   jsonb,
    p_id           uuid,
    p_created_at   timestamptz,
    p_digest       bytea,
    p_signature    bytea,
    p_signer       uuid,
    p_admin_client uuid,
    p_admin_jti    uuid)
RETURNS TABLE (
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
    v_target_vis text;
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

    -- SHAPE: a public plan membership of the head, in a real group.
    IF v_visibility IS DISTINCT FROM 'public'
       OR v_owner IS NULL
       OR v_owner IN ('00000000-0000-0000-0000-000000000000'::uuid,
                      '00000000-0000-0000-0000-00000000dead'::uuid)
       OR v_generation IS DISTINCT FROM (SELECT pg_catalog.max(h.generation)
                                           FROM public.workflows h
                                          WHERE h.canonical_name = v_name) THEN
        RAISE EXCEPTION 'WFO08: workflow % is not the public head of its lineage in a real '
                        'group, so this function adds no plan member to it; nothing was written',
                        p_workflow
            USING ERRCODE = '22023';
    END IF;
    SELECT c.visibility::text INTO v_target_vis
      FROM public.claims c
     WHERE c.id = p_step;
    IF v_target_vis IS DISTINCT FROM 'public' THEN
        RAISE EXCEPTION 'WFO08: the step % is not an existing public claim, so its membership '
                        'of workflow % is not this function''s; nothing was written',
                        p_step, p_workflow
            USING ERRCODE = '22023';
    END IF;
    IF p_properties IS NULL
       OR pg_catalog.jsonb_typeof(p_properties) <> 'object'
       OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_object_keys(p_properties) k
                   WHERE k NOT IN ('level', 'plan_index'))
       OR p_id IS NULL OR p_created_at IS NULL
       OR NOT ((p_digest IS NULL AND p_signature IS NULL AND p_signer IS NULL)
               OR (p_digest IS NOT NULL AND p_signature IS NOT NULL AND p_signer IS NOT NULL)) THEN
        RAISE EXCEPTION 'WFO08: a plan membership takes properties with only level and '
                        'plan_index, an id, a creation time and the whole attestation or none; '
                        'nothing was written'
            USING ERRCODE = '22023';
    END IF;

    -- The dedup, re-asked here: an in-force membership is not written twice.
    IF EXISTS (SELECT 1 FROM public.edges e
                WHERE e.source_id = p_workflow AND e.target_id = p_step
                  AND e.relationship = 'executes'
                  AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now())) THEN
        RETURN;
    END IF;

    INSERT INTO public.edges (id, source_id, source_type, target_id, target_type, relationship,
                              properties, valid_from, valid_to, created_at, content_hash,
                              signature, signer_id, visibility, owner_group_id)
    VALUES (p_id, p_workflow, 'workflow', p_step, 'claim', 'executes',
            p_properties, NULL, NULL, p_created_at, p_digest,
            p_signature, p_signer, 'public', v_owner)
    RETURNING id, visibility::text, owner_group_id, properties, valid_from, valid_to, created_at
         INTO v_edge, v_edge_vis, v_edge_owner, out_properties, out_valid_from, out_valid_to,
              out_created_at;
    IF v_edge_vis IS DISTINCT FROM 'public' OR v_edge_owner IS DISTINCT FROM v_owner THEN
        RAISE EXCEPTION 'WFO09: the executes edge of workflow % was stored % in group %, not '
                        'public in the plan''s group; nothing was written. Is this function '
                        'owned by epigraph_maintenance, and is 409''s edges trigger in force?',
                        p_workflow, v_edge_vis, v_edge_owner
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details, correlation_id)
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
            'step_claim_id', p_step,
            'client_id',     CASE WHEN v_arm = 'admin' THEN p_admin_client END,
            'token_jti',     CASE WHEN v_arm = 'admin' THEN p_admin_jti END),
        CASE WHEN v_arm = 'admin' THEN pg_catalog.left(p_admin_jti::text, 64) END);

    out_id := v_edge;
    RETURN NEXT;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_add_plan_member(
    uuid, uuid, jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_add_plan_member(uuid, uuid, jsonb, uuid, '
                'timestamptz, bytea, bytea, uuid, uuid, uuid) OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 410 plan '
                     'membership definer stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_add_plan_member(uuid, uuid, jsonb, '
                'uuid, timestamptz, bytea, bytea, uuid, uuid, uuid) TO epigraph_app';
    END IF;
END $$;
