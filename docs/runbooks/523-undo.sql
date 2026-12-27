-- ===================================================================
-- 523-undo.sql: take migration 523 (a plan link that is not the plan's
-- structure is written for the team that owns its source claim) back out, in
-- ONE transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES: re-states 505's `epigraph_add_plan_claim_link` and 364's
-- `epigraph_plan_step_skeleton` byte for byte (CREATE OR REPLACE keeps their
-- owners and grants). No binary has to be rolled back. Afterwards the first asks
-- what 505 asked, and the second counts withdrawn `step_follows` links again.
--
-- GUARD: it refuses (55000, nothing changed) unless each body is 523's, or
-- already the earlier one (a second run). Where the function is absent, 482 is undone
-- (its undo drops the function in any state) and this does nothing.
--
-- ORDER: before `docs/runbooks/505-undo.sql`, `docs/runbooks/482-undo.sql` and
-- `docs/runbooks/364-undo.sql`.
--
-- WHAT IT LEAVES: every link written while 523 was applied, and 523's
-- `_sqlx_migrations` row. Delete that row if 523 is to be re-applied by
-- `epigraph-migrate`, and always together with 505's and 482's, since
-- re-applying those alone brings back their bodies:
--   DELETE FROM _sqlx_migrations WHERE version = 523;
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $epigraph_523_undo$
DECLARE v_found text;
BEGIN
    SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_add_plan_claim_link(uuid, uuid, uuid, text, '
                                   'jsonb, uuid, timestamptz, bytea, bytea, uuid, uuid, uuid, '
                                   'boolean)');
    IF v_found IS NULL THEN
        RAISE NOTICE '523-undo: epigraph_add_plan_claim_link is absent (482 is undone); nothing '
                     'to restore';
        RETURN;
    END IF;
    IF v_found NOT IN ('e77ca3dde5ff92bb0c44f4f412539688', 'b2d9be2ad0e1ec15b9ae52980a4729ce') THEN
        RAISE EXCEPTION '523-undo: epigraph_add_plan_claim_link (prosrc md5 %) is neither 523''s '
                        'body nor 505''s; a later migration re-stated it, undo that first; '
                        'nothing was changed', v_found
            USING ERRCODE = '55000';
    END IF;
    -- 505's body, byte for byte.
    EXECUTE $epigraph_523_body$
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
$epigraph_523_body$;
END $epigraph_523_undo$;

DO $epigraph_523_undo$
DECLARE v_found text;
BEGIN
    SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_plan_step_skeleton(uuid, uuid[])');
    IF v_found IS NULL THEN
        RAISE NOTICE '523-undo: epigraph_plan_step_skeleton is absent (259 is undone); nothing '
                     'to restore';
        RETURN;
    END IF;
    IF v_found NOT IN ('d70fa3fbe7f4c1c144ea73cbe540f274', '2670c44286d954203fbfa26acfe39d0c') THEN
        RAISE EXCEPTION '523-undo: epigraph_plan_step_skeleton (prosrc md5 %) is neither 523''s '
                        'body nor 364''s; a later migration re-stated it, undo that first; '
                        'nothing was changed', v_found
            USING ERRCODE = '55000';
    END IF;
    -- 364's body, byte for byte.
    EXECUTE $epigraph_523_body$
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
                        AND f.source_id = t.target_id
                        AND f.target_id <> t.target_id),
                    '{}'::int[])
      FROM tok t
     ORDER BY t.slot
$$;
$epigraph_523_body$;
END $epigraph_523_undo$;

COMMIT;
