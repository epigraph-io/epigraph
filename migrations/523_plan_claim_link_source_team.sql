-- 523: a plan link that is not the plan's structure is written for the team
-- that owns its source claim, and a withdrawn order link orders nothing
-- (follow-up to 482 and 505, backlog 63018764; ruling 88a74b48).
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- `epigraph_add_plan_claim_link` (482, 505), the SECURITY DEFINER function
-- behind a workflow edit's link out of a plan claim its caller does not write
-- for, tells two kinds of new link apart:
--
--   * STRUCTURE, on the plan's authority as before: thesis over phase and phase
--     over step (`decomposes_to`), phase after phase (`phase_follows`), step
--     after step (`step_follows`), without properties. Judged by the level and
--     the kind of BOTH claims and by the level each has in this plan, never by
--     the relationship's name alone.
--   * EVERYTHING ELSE, a step's link to an operation and an extraction's
--     cross-reference included: the caller is a live writer of the team that
--     owns the SOURCE claim, or acts by the audited `claims:admin` arm. Anyone
--     else is refused `LNK01` (42501; HTTP 403), nothing written.
--
-- Between two claims that a PROTECTED generation executes, a link counts as
-- structure only where that generation already has it. Protected are the live
-- generations of the source claim's team, and every other team's live
-- generation of the name of the plan being written.
--
--   * An ordering link: the generation's own claims lead from the source to
--     the target, next to each other or further apart, by public links of that
--     relationship in force. Two steps of different phases have no such order.
--     Every protected generation that executes both is asked.
--   * A nesting link: it is stored already, and is then the answer.
--
-- Anything else between two such claims is of the second kind. So two teams
-- with live generations of one name do not order a claim neither writes for in
-- different ways: a writer of the claim's team, or an admin, does.
--
-- The search is bounded: 100,000 rows read for one new link over all those
-- generations (the links of equal ones are read once), and 5,000 claims and
-- 5,000 ordering links in each. Past a bound the order is not established and
-- the link is of the second kind, with a text that says so.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE
-- ===================================================================
--
--   * Who owns a link: the source claim's group, in both kinds.
--   * A public link already stored is still the answer, before this is asked.
--     Stored means committed (417): one that waits for review, or was rejected,
--     does not count and is not changed.
--   * The admission, the accepted relationships (`WFO08`), the rule that the
--     source is the plan's own claim, and the audit row. A caller who holds
--     both arms and needs the admin one for a link is recorded under it.
--   * A step's removal: the link that closes its gap is structure on the terms
--     above, and where it is not, the removal succeeds without it and says so.
--   * `epigraph_remove_plan_step_link`, the link tools, and every stored row.
--
-- `epigraph_plan_step_skeleton` (259, 364), the masked plan behind an outcome
-- report's step indexes, names the committed `step_follows` in force only, as
-- the binary's plan readers built with this file do. Its signature and what it
-- masks are 364's.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- No order against the binaries: the signature, the answer's columns and the
-- refusal code are 505's. A binary built before 523 does not name the admin act
-- when a `claims:admin` caller makes a NEW generation, so until it is replaced
-- such a generation is refused (`LNK01`) where it states a new link of the
-- second kind out of a reused claim, and a step removal is refused where its gap
-- link is not structure instead of leaving that link out. It also still counts
-- a withdrawn `step_follows` in the order it shows, so on a plan with one an
-- outcome report can prove fewer step indexes until it is replaced.
--
-- GUARD: re-states only over 505's and 364's bodies (md5 of `prosrc`); anything
-- else fails (55000), nothing changed. No table is locked and no row is changed.
--
-- Undo: `docs/runbooks/523-undo.sql`, before `505-undo.sql` and `364-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_found text;
BEGIN
    SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_add_plan_claim_link(uuid, uuid, uuid, text, '
                                   'jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid, '
                                   'boolean)');
    IF v_found IS DISTINCT FROM 'b2d9be2ad0e1ec15b9ae52980a4729ce' THEN
        RAISE EXCEPTION '523: epigraph_add_plan_claim_link (prosrc md5 %) is not the body this '
                        'file was written from (505''s); re-state the merged body in a later '
                        'migration instead', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000';
    END IF;
    SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_plan_step_skeleton(uuid, uuid[])');
    IF v_found IS DISTINCT FROM '2670c44286d954203fbfa26acfe39d0c' THEN
        RAISE EXCEPTION '523: epigraph_plan_step_skeleton (prosrc md5 %) is not the body this '
                        'file was written from (364''s); re-state the merged body in a later '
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
    v_structural boolean;
    -- The search for a protected plan that runs both claims.
    c_rows   CONSTANT bigint := 100000;  -- read in all
    c_size   CONSTANT bigint := 5000;    -- claims, and ordering links, of one plan
    v_rows   bigint := 0;
    v_read   bigint;
    v_found  bigint;
    v_plan   uuid;
    v_claims uuid[];
    v_from   uuid[];
    v_to     uuid[];
    v_seen   text[] := '{}';
    v_order  text;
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
    -- holds one (042, 091), so the link stored the other way round is it. A link
    -- waiting for review, or rejected in one (417), is not there: its review is
    -- for a writer of the source's team, and the new link stands beside it.
    SELECT e.id, e.properties, e.valid_from, e.valid_to, e.created_at, false
      INTO out_id, out_properties, out_valid_from, out_valid_to, out_created_at, out_created
      FROM public.edges e
     WHERE ((e.source_id = p_source AND e.target_id = p_target)
            OR (p_relationship = 'alternative_of'
                AND e.source_id = p_target AND e.target_id = p_source))
       AND e.source_type = 'claim' AND e.target_type = 'claim'
       AND e.relationship = p_relationship AND e.visibility::text = 'public'
       AND e.candidate_state::text = 'committed'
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

    -- THE PLAN'S STRUCTURE or a CLAIM'S STATEMENT. What orders and nests a plan
    -- is written on the plan's authority: thesis over phase, phase over step,
    -- phase after phase, step after step, with no properties. It is judged by
    -- the level and the kind of BOTH claims and by the level each has in this
    -- plan, never by the relationship's name alone (an evolved step carries its
    -- level and lineage, no kind).
    SELECT EXISTS (
        SELECT 1
          FROM (VALUES ('decomposes_to', '0', 'workflow_thesis', '1', 'workflow_step'),
                       ('decomposes_to', '1', 'workflow_step',   '2', 'workflow_step'),
                       ('phase_follows', '1', 'workflow_step',   '1', 'workflow_step'),
                       ('step_follows',  '2', 'workflow_step',   '2', 'workflow_step'))
               AS k (relationship, s_level, s_kind, t_level, t_kind)
          JOIN public.claims s ON s.id = p_source
                              AND s.properties->>'level' = k.s_level
                              AND (k.s_kind = ANY (s.labels) OR s.properties->>'kind' = k.s_kind
                                   OR (s.properties->>'kind' IS NULL
                                       AND s.step_lineage_id IS NOT NULL))
          JOIN public.claims t ON t.id = p_target
                              AND t.properties->>'level' = k.t_level
                              AND (k.t_kind = ANY (t.labels) OR t.properties->>'kind' = k.t_kind
                                   OR (t.properties->>'kind' IS NULL
                                       AND t.step_lineage_id IS NOT NULL))
         WHERE k.relationship = p_relationship
           AND p_properties = '{}'::jsonb
           AND NOT EXISTS (SELECT 1 FROM public.edges x
                            WHERE x.source_id = p_workflow AND x.source_type = 'workflow'
                              AND x.target_id IN (p_source, p_target) AND x.target_type = 'claim'
                              AND x.relationship = 'executes'
                              AND (x.valid_to IS NULL OR x.valid_to > pg_catalog.now())
                              AND x.properties->>'level'
                                  <> CASE x.target_id WHEN p_source THEN k.s_level
                                                      ELSE k.t_level END))
      INTO v_structural;

    -- Between two claims of a PROTECTED plan, a live one of the source's team or
    -- of another team under this plan's name, the structure is what that plan
    -- has. A nesting it has is stored, and was answered above. An ORDER leads
    -- from the source to the target along the plan's own chain, in each such
    -- plan. Each step reads by one key and stops at its bound, so the time it
    -- takes does not follow what others linked.
    IF v_structural AND v_arm <> 'admin' THEN
        FOR v_plan IN
            SELECT g.id FROM public.workflows g
             WHERE (g.owner_group_id = v_group
                    OR (g.canonical_name = v_name AND g.owner_group_id IS DISTINCT FROM v_owner))
               AND g.retired_at IS NULL
               AND 2 = (SELECT pg_catalog.count(DISTINCT x.target_id) FROM public.edges x
                         WHERE x.source_id = g.id AND x.source_type = 'workflow'
                           AND x.target_id IN (p_source, p_target) AND x.target_type = 'claim'
                           AND x.relationship = 'executes'
                           AND (x.valid_to IS NULL OR x.valid_to > pg_catalog.now()))
             ORDER BY g.id
        LOOP
            IF p_relationship = 'decomposes_to' THEN
                v_order := 'not nested';
                EXIT;
            END IF;
            SELECT pg_catalog.count(*),
                   pg_catalog.array_agg(DISTINCT r.target_id ORDER BY r.target_id)
                       FILTER (WHERE r.target_type = 'claim' AND r.relationship = 'executes'
                                 AND (r.valid_to IS NULL OR r.valid_to > pg_catalog.now()))
              INTO v_read, v_claims
              FROM (SELECT x.target_id, x.target_type, x.relationship, x.valid_to
                      FROM public.edges x
                     WHERE x.source_id = v_plan AND x.source_type = 'workflow'
                     LIMIT c_rows - v_rows + 1) r;
            v_rows := v_rows + v_read;
            IF v_rows > c_rows OR pg_catalog.cardinality(v_claims) > c_size THEN
                v_order := 'too long';
                EXIT;
            END IF;
            -- Generations of one plan mostly execute the same claims.
            CONTINUE WHEN pg_catalog.md5(v_claims::text) = ANY (v_seen);
            v_seen := v_seen || pg_catalog.md5(v_claims::text);

            SELECT pg_catalog.count(*),
                   pg_catalog.count(*) FILTER (WHERE r.own),
                   pg_catalog.array_agg(r.source_id) FILTER (WHERE r.own),
                   pg_catalog.array_agg(r.target_id) FILTER (WHERE r.own)
              INTO v_read, v_found, v_from, v_to
              FROM (SELECT b.source_id, b.target_id,
                           b.target_type = 'claim' AND b.relationship = p_relationship
                           AND b.visibility::text = 'public'
                           AND b.candidate_state::text = 'committed'
                           AND (b.valid_to IS NULL OR b.valid_to > pg_catalog.now())
                           AND b.target_id = ANY (v_claims) AS own
                      FROM public.edges b
                     WHERE b.source_id = ANY (v_claims) AND b.source_type = 'claim'
                     LIMIT c_rows - v_rows + 1) r;
            v_rows := v_rows + v_read;
            IF v_rows > c_rows OR v_found > c_size THEN
                v_order := 'too long';
                EXIT;
            END IF;

            -- From the source along those links (UNION: a circle ends the walk).
            IF NOT EXISTS (
                WITH RECURSIVE link AS MATERIALIZED (
                    SELECT u.f, u.t FROM ROWS FROM (pg_catalog.unnest(v_from),
                                                    pg_catalog.unnest(v_to)) AS u (f, t)
                ), ahead (id) AS (
                    SELECT p_source
                    UNION
                    SELECT k.t FROM ahead a JOIN link k ON k.f = a.id)
                SELECT 1 FROM ahead WHERE ahead.id = p_target) THEN
                v_order := 'not its order';
                EXIT;
            END IF;
        END LOOP;
        v_structural := v_order IS NULL;
    END IF;

    -- Every other link says something about the source claim: it takes a live
    -- writer of the team that owns that claim, or the audited claims:admin arm.
    IF v_structural IS NOT TRUE AND v_arm <> 'admin' THEN
        IF COALESCE(v_group = ANY (public.epigraph_writable_groups()), false)
           AND EXISTS (SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                        WHERE m.group_id = v_group AND m.role IN ('writer', 'admin')) THEN
            PERFORM public.epigraph_require_agent_scope(v_principal, v_group, 'edge_write');
        ELSIF p_admin_client IS NOT NULL
           AND EXISTS (SELECT 1 FROM public.oauth_clients c
                        WHERE c.id = p_admin_client
                          AND c.agent_id = v_principal
                          AND c.status = 'active'
                          AND 'claims:admin' = ANY (c.granted_scopes)) THEN
            v_arm := 'admin';
        ELSIF v_order IS NOT NULL THEN
            RAISE EXCEPTION 'LNK01: a live plan of the source claim''s team, or of another team under '
                            'this plan''s name, runs both claims, %; nothing was written. A workflow '
                            'edit states between them only the order and nesting that plan already '
                            'has. Another one is written by a writer of the team that owns the '
                            'source claim, or by an operator with claims:admin',
                            CASE v_order
                                WHEN 'too long' THEN 'which is too large to look for an order in'
                                WHEN 'not nested' THEN 'which does not have that one under this one'
                                ELSE 'which does not lead from this one to that one' END
                USING ERRCODE = '42501';
        ELSE
            RAISE EXCEPTION 'LNK01: a link from a public claim is written by the team or person that '
                            'owns that claim, and this session does not write for the source '
                            'claim''s owner; nothing was written. A workflow edit writes only the '
                            'plan''s own order and nesting from it. A link from a claim you own is '
                            'open to you'
                USING ERRCODE = '42501';
        END IF;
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
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 523 body stays '
                     'owned by the migration runner. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_add_plan_claim_link(uuid, uuid, uuid, '
                'text, jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid, boolean) '
                'TO epigraph_app';
    END IF;
END $$;

-- ===================================================================
-- THE PLAN STEP SKELETON: 364's, a withdrawn order link left out
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_plan_step_skeleton(p_workflow uuid, p_visible uuid[])
RETURNS TABLE (
    slot integer,
    token integer,
    claim_id uuid,
    level text,
    plan_index integer,
    successors integer[]
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH ex AS (
        SELECT e.target_id,
               CASE WHEN e.valid_to IS NULL OR e.valid_to > pg_catalog.now()
                    THEN c.properties->>'level' END AS level,
               CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                    THEN (e.properties->>'plan_index')::int END AS plan_index,
               (row_number() OVER (
                    ORDER BY CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                                  THEN (e.properties->>'plan_index')::int
                                  ELSE 2147483647 END,
                             e.created_at ASC, c.id ASC))::int AS slot
          FROM public.edges e
          JOIN public.claims c ON c.id = e.target_id
         WHERE e.source_id = p_workflow AND e.relationship = 'executes'
           AND ((e.valid_to IS NULL OR e.valid_to > pg_catalog.now()) OR NOT EXISTS (
                SELECT 1 FROM public.edges l
                 WHERE l.source_id = p_workflow AND l.relationship = 'executes'
                   AND l.id <> e.id
                   AND ((l.valid_to IS NULL OR l.valid_to > pg_catalog.now())
                        OR (l.created_at, l.id) < (e.created_at, e.id))
                   AND (CASE WHEN l.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                             THEN (l.properties->>'plan_index')::int END)
                     = (CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$'
                             THEN (e.properties->>'plan_index')::int END)))
    ), tok AS (
        SELECT ex.*, (min(ex.slot) OVER (PARTITION BY ex.target_id))::int AS token
          FROM ex
    ), ids AS (
        SELECT DISTINCT tok.target_id, tok.token FROM tok
    )
    SELECT t.slot,
           t.token,
           CASE WHEN t.target_id = ANY (p_visible) THEN t.target_id END,
           t.level,
           t.plan_index,
           COALESCE((SELECT array_agg(DISTINCT n.token ORDER BY n.token)
                       FROM public.edges f
                       JOIN ids n ON n.target_id = f.target_id
                      WHERE f.relationship = 'step_follows'
                        AND (f.valid_to IS NULL OR f.valid_to > pg_catalog.now())
                        AND f.candidate_state::text = 'committed'
                        AND f.source_id = t.target_id
                        AND f.target_id <> t.target_id),
                    '{}'::int[])
      FROM tok t
     ORDER BY t.slot
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_plan_step_skeleton(uuid, uuid[]) FROM PUBLIC;

-- Its owner and grants are kept as well; re-asserted.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_plan_step_skeleton(uuid, uuid[]) '
                'OWNER TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_plan_step_skeleton(uuid, uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;
