-- 505: what a workflow edit may link, and a plan written again (follow-up to
-- 482, backlog 63018764; ruling 88a74b48).
--
-- ===================================================================
-- 1. WHAT THIS FILE CHANGES
-- ===================================================================
--
-- `epigraph_add_plan_claim_link` (482), the SECURITY DEFINER function behind a
-- workflow edit's link out of a plan claim its caller does not write for, is
-- re-stated with three changes:
--
--   1. A public link already stored between the two claims is the answer,
--      whatever its relationship, right after the admission and the agent
--      scope. 482 judged the relationship first, so a new generation that
--      repeated a link its reused steps already had was refused where that
--      relationship is not one the function writes. Nothing is written for a
--      stored link.
--   2. `alternative_of` and `shifted_to` join the relationships it writes, so a
--      workflow extraction may state them out of a reused step of another
--      group. `alternative_of` is symmetric and a pair of claims holds one in
--      force (042, 091), so its stored link is looked for in both directions.
--      `shifted_to` has a direction: the reverse of a stored one is refused by
--      358's pair index, as from every other writer.
--   3. The refusal of any other new relationship (`WFO08`, 22023) names it and
--      the accepted ones.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE
-- ===================================================================
--
--   * Who may call it (435's two arms, re-checked live), which claims it takes
--     (two public claims in force in the plan, the source the plan's own), who
--     owns the link (the source claim's group) and its audit row.
--   * The link tools and routes. They never call it: `link_alternative` and
--     `link_epistemic` out of another group's public claim stay refused
--     (`LNK01`).
--   * Its twin `epigraph_remove_plan_step_link`, and every stored row.
--
-- KNOWN LIMIT (482's, unchanged). Authority is asked over the generation the
-- edit names, by that generation's owner group, not over the groups that own
-- earlier generations. Where an admin has made a generation that another group
-- owns, that group's writers edit it, links out of the steps it reuses
-- included. Such a link belongs to the group that owns the step, which can
-- retire it, and each one is recorded in `security_events`.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- No order against the binaries: the signature and the answer's columns are
-- 482's. A binary built before 505 answers `WFO08` without its class (HTTP
-- 500) as it did on 482.
--
-- GUARD: re-states only over 482's body (md5 of `prosrc`); anything else fails
-- (55000), nothing changed. No table is locked and no row is changed.
--
-- Undo: `docs/runbooks/505-undo.sql`, before `482-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_found text;
BEGIN
    SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_add_plan_claim_link(uuid, uuid, uuid, text, '
                                   'jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid, '
                                   'boolean)');
    IF v_found IS DISTINCT FROM '91687eba71a62eeccb77bce8da9fe021' THEN
        RAISE EXCEPTION '505: epigraph_add_plan_claim_link (prosrc md5 %) is not the body this '
                        'file was written from (482''s); re-state the merged body in a later '
                        'migration instead', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_add_plan_claim_link(
    p_workflow     uuid,
    p_source       uuid,
    p_target       uuid,
    p_relationship text,
    p_properties   jsonb,
    p_id           uuid,
    p_created_at   timestamptz,
    p_digest       bytea,
    p_signature    bytea,
    p_signer       uuid,
    p_admin_client uuid,
    p_admin_jti    uuid,
    p_any_state    boolean)
RETURNS TABLE (
    out_id          uuid,
    out_properties  jsonb,
    out_valid_from  timestamptz,
    out_valid_to    timestamptz,
    out_created_at  timestamptz,
    out_created     boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    c_relationships CONSTANT text[] := ARRAY[
        'decomposes_to', 'step_follows', 'phase_follows',
        'supports', 'contradicts', 'refutes', 'corroborates', 'elaborates',
        'generalizes', 'specializes', 'refines', 'qualifies', 'cites', 'relates_to',
        'alternative_of', 'shifted_to'];
    v_principal  uuid := public.epigraph_principal_id();
    v_owner      uuid;
    v_name       text;
    v_arm        text;
    v_ends       bigint;
    v_group      uuid;
    v_own        boolean;
    v_edge_vis   text;
    v_edge_owner uuid;
BEGIN
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'WFO01: an elevated session writes no workflow row'
            USING ERRCODE = '42501';
    END IF;

    -- ADMISSION FIRST: live workflow authority over the row, 435's two arms.
    SELECT w.owner_group_id, w.canonical_name INTO v_owner, v_name
      FROM public.workflows w WHERE w.id = p_workflow;
    IF FOUND AND v_principal IS NOT NULL THEN
        IF COALESCE(v_owner = ANY (public.epigraph_writable_groups()), false)
           AND EXISTS (SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                        WHERE m.group_id = v_owner AND m.role IN ('writer', 'admin')) THEN
            v_arm := 'owner_group_writer';
        ELSIF p_admin_client IS NOT NULL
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
    PERFORM public.epigraph_require_agent_scope(v_principal, v_owner, 'edge_write');

    -- THE LINK ALREADY THERE is the answer, whatever a new one would be refused
    -- for: a plan written again repeats its links and never fails on one. Asked
    -- over the public rows only (in force, or in any state for the ingest's
    -- re-run), and nothing is written. `alternative_of` is symmetric and a pair
    -- holds one (042, 091), so the link stored the other way round is it.
    SELECT e.id, e.properties, e.valid_from, e.valid_to, e.created_at, false
      INTO out_id, out_properties, out_valid_from, out_valid_to, out_created_at, out_created
      FROM public.edges e
     WHERE ((e.source_id = p_source AND e.target_id = p_target)
            OR (p_relationship = 'alternative_of'
                AND e.source_id = p_target AND e.target_id = p_source))
       AND e.source_type = 'claim' AND e.target_type = 'claim'
       AND e.relationship = p_relationship AND e.visibility::text = 'public'
       AND (p_any_state OR e.valid_to IS NULL OR e.valid_to > pg_catalog.now())
     LIMIT 1;
    IF FOUND THEN
        RETURN NEXT;
        RETURN;
    END IF;

    -- SHAPE: what the workflow tools write, a chain link (no properties) or an
    -- extraction's cross-reference (`rationale` / `strength`) in one of the
    -- claim -> claim relationships of `c_relationships`, in the spelling a
    -- writer stores.
    IF p_source IS NULL OR p_target IS NULL OR p_source = p_target
       OR p_id IS NULL OR p_created_at IS NULL OR p_any_state IS NULL
       OR p_relationship IS NULL
       OR p_properties IS NULL
       OR pg_catalog.jsonb_typeof(p_properties) <> 'object'
       OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_object_keys(p_properties) k
                   WHERE k NOT IN ('rationale', 'strength'))
       OR pg_catalog.num_nulls(p_digest, p_signature, p_signer) NOT IN (0, 3) THEN
        RAISE EXCEPTION 'WFO08: a link between two claims of a plan takes two different claims, a '
                        'relationship, properties keyed only rationale and strength, an id, a '
                        'creation time and the whole attestation or none; nothing was written'
            USING ERRCODE = '22023';
    END IF;
    IF p_relationship <> ALL (c_relationships) THEN
        RAISE EXCEPTION 'WFO08: a workflow edit writes no new "%" link from a claim the caller does '
                        'not write for; nothing was written. It writes these, in this spelling: %',
                        pg_catalog.left(p_relationship, 64),
                        pg_catalog.array_to_string(c_relationships, ', ')
            USING ERRCODE = '22023';
    END IF;

    -- MEMBERSHIP: both ends are public claims this plan executes now.
    SELECT pg_catalog.count(DISTINCT c.id) INTO v_ends
      FROM public.claims c
      JOIN public.edges e ON e.target_id = c.id AND e.target_type = 'claim'
                         AND e.source_id = p_workflow AND e.source_type = 'workflow'
                         AND e.relationship = 'executes'
                         AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now())
     WHERE c.id IN (p_source, p_target) AND c.visibility::text = 'public';
    IF v_ends <> 2 THEN
        RAISE EXCEPTION 'WFO08: a claim named is not a public claim in the plan of workflow %, so '
                        'the link is not this function''s; nothing was written', p_workflow
            USING ERRCODE = '22023';
    END IF;

    -- THE PLAN'S OWN source claim: one the plan's group owns, or a step, phase
    -- or thesis that only this workflow's generations execute, in or out of
    -- force, by an edge this session did not write itself (its id is derived
    -- from the workflow's name, so an earlier generation, or an admin who added
    -- it, may have left it in another group). Naming another team's claim in a
    -- plan does not open links from it.
    SELECT public.epigraph_edge_claim_source_owner('claim', 'claim', c.owner_group_id),
           c.owner_group_id = v_owner
           OR ((COALESCE(c.labels && ARRAY['workflow_step', 'workflow_thesis']::text[], false)
                OR COALESCE(c.properties->>'kind' IN ('workflow_step', 'workflow_thesis'), false))
               AND NOT EXISTS (SELECT 1 FROM public.edges x
                                 JOIN public.workflows xw ON xw.id = x.source_id
                                WHERE x.target_id = c.id AND x.target_type = 'claim'
                                  AND x.source_type = 'workflow'
                                  AND x.relationship = 'executes'
                                  AND xw.canonical_name IS DISTINCT FROM v_name)
               AND EXISTS (SELECT 1 FROM public.edges x
                            WHERE x.target_id = c.id AND x.target_type = 'claim'
                              AND x.source_type = 'workflow' AND x.relationship = 'executes'
                              AND x.writer_group_id
                                  IS DISTINCT FROM public.epigraph_writer_group()))
      INTO v_group, v_own
      FROM public.claims c WHERE c.id = p_source;
    IF v_group IS NULL THEN
        RAISE EXCEPTION 'WFO08: the source claim has no team, so its link is an ordinary write; '
                        'nothing was written'
            USING ERRCODE = '22023';
    END IF;
    IF v_own IS NOT TRUE THEN
        RAISE EXCEPTION 'LNK01: a link from a public claim is written by the team or person that owns '
                        'that claim, and this session does not write for the source claim''s owner; '
                        'nothing was written. A link from a claim you own is open to you'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.edges (id, source_id, source_type, target_id, target_type,
                              relationship, properties, valid_from, valid_to, created_at,
                              content_hash, signature, signer_id, visibility, owner_group_id)
    VALUES (p_id, p_source, 'claim', p_target, 'claim', p_relationship,
            p_properties, NULL, NULL, p_created_at, p_digest,
            p_signature, p_signer, 'public', v_group)
    RETURNING id, visibility::text, owner_group_id, properties, valid_from, valid_to,
              created_at, true
         INTO out_id, v_edge_vis, v_edge_owner, out_properties, out_valid_from,
              out_valid_to, out_created_at, out_created;
    IF v_edge_vis IS DISTINCT FROM 'public' OR v_edge_owner IS DISTINCT FROM v_group THEN
        RAISE EXCEPTION 'WFO09: the link was stored % in group %, not public in its source '
                        'claim''s group; nothing was written. Is this function owned by '
                        'epigraph_maintenance?', v_edge_vis, v_edge_owner
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details, correlation_id)
    VALUES (
        'workflows.plan_claim_link_write',
        v_principal,
        true,
        pg_catalog.jsonb_build_object(
            'arm',             v_arm,
            'acting_agent',    v_principal,
            'workflow_id',     p_workflow,
            'owner_group',     v_owner,
            'edge_id',         out_id,
            'edge_owner',      v_group,
            'source_claim_id', p_source,
            'target_claim_id', p_target,
            'relationship',    p_relationship,
            'client_id',       CASE WHEN v_arm = 'admin' THEN p_admin_client END,
            'token_jti',       CASE WHEN v_arm = 'admin' THEN p_admin_jti END),
        CASE WHEN v_arm = 'admin' THEN pg_catalog.left(p_admin_jti::text, 64) END);
    RETURN NEXT;
END $$;

REVOKE EXECUTE ON FUNCTION public.epigraph_add_plan_claim_link(
    uuid, uuid, uuid, text, jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid, boolean)
    FROM PUBLIC;

-- CREATE OR REPLACE keeps the owner and the grants; re-asserted.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_add_plan_claim_link(uuid, uuid, uuid, text, '
                'jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid, boolean) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 505 body stays '
                     'owned by the migration runner. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_add_plan_claim_link(uuid, uuid, uuid, '
                'text, jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid, boolean) '
                'TO epigraph_app';
    END IF;
END $$;
