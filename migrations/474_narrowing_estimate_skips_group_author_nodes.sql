-- 474_narrowing_estimate_skips_group_author_nodes.sql
-- The estimate of readers a claim loses by leaving public counts the agents
-- every reader can read (backlog 34864fb5).
--
-- WHY
-- `epigraph_narrowing_readers_losing` (396) counts, for a claim that leaves
-- public, the guest audience plus the registered agents that do not read the
-- target. It took "registered agents" to be every `agents` row. Since 405 that
-- table also holds a group's author nodes (`scope_group_id` set): names on a
-- group's documents, which sign nothing in and read nothing.
--
-- CHANGE (this one body, and only its public arm)
--   * the total is the agents with `scope_group_id IS NULL`;
--   * the readers of the target that are subtracted from it are taken from the
--     same agents, so a membership row naming a group author node does not
--     lower the count below the readers that leave.
-- A public ingest's author node has no scope and is counted as before: the
-- count still only over-states.
--
-- UNCHANGED: the group-to-group arm, the signature, the owner, the grants, the
-- `search_path`, and every decision of the act. The count out of public is
-- still at least 1, so leaving public is still admitted by the undo window
-- only, never by "no reader loses".
--
-- UNDO: `docs/runbooks/474-undo.sql`, BEFORE `455-undo.sql`, `405-undo.sql`
-- (which drops the column this body reads; a function body is not a recorded
-- dependency, so nothing else would stop it) and `396-undo.sql`.
-- 469 to 472 share no object with it; all undone together run newest first:
-- 474, 472, 471, 470, 469, then the older ones.
--
-- DEPLOY: after 405. No binary depends on it.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_narrowing_readers_losing(boolean, uuid, uuid)');
    IF v_found IS DISTINCT FROM '053ad8e5706be07d3d0444108a06dd9c' THEN
        RAISE EXCEPTION '474: public.epigraph_narrowing_readers_losing(boolean, uuid, uuid) is not 396''s body '
                        '(found md5 %): a re-statement was applied in between. Re-base 474 on it; '
                        'nothing was changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_narrowing_readers_losing(
    p_from_public boolean, p_from_group uuid, p_to_group uuid)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH direct_s AS (
        SELECT m.agent_id FROM public.group_memberships m
         WHERE m.group_id = p_from_group AND m.revoked_at IS NULL
    ), direct_t AS (
        SELECT m.agent_id FROM public.group_memberships m
         WHERE m.group_id = p_to_group AND m.revoked_at IS NULL
    ), cand_s AS (
        SELECT d.agent_id FROM direct_s d
        UNION
        SELECT l.agent_id FROM public.operator_links l
         WHERE NOT l.retired AND l.operator_id IN (SELECT d.agent_id FROM direct_s d)
        UNION
        SELECT r.agent_id FROM public.author_binding_clients r
         WHERE r.revoked_at IS NULL AND r.operator_id IN (SELECT d.agent_id FROM direct_s d)
    ), cand_t AS (
        SELECT d.agent_id FROM direct_t d
        UNION
        SELECT l.agent_id FROM public.operator_links l
         WHERE NOT l.retired AND l.operator_id IN (SELECT d.agent_id FROM direct_t d)
        UNION
        SELECT r.agent_id FROM public.author_binding_clients r
         WHERE r.revoked_at IS NULL AND r.operator_id IN (SELECT d.agent_id FROM direct_t d)
    )
    SELECT CASE
      WHEN p_from_public THEN
        -- The guest audience, plus every agent every reader can read (no
        -- `scope_group_id`) that does not read the target. The readers of the
        -- target are taken from the same agents; one derived from a role
        -- binding is not counted as staying, so the count only over-states.
        1 + GREATEST(0, (SELECT count(*) FROM public.agents a
                          WHERE a.scope_group_id IS NULL)
                        - (SELECT count(*) FROM cand_t c
                             JOIN public.agents a ON a.id = c.agent_id
                            WHERE a.scope_group_id IS NULL
                              AND public.epigraph_reads_group(c.agent_id, p_to_group)))
      ELSE
        (SELECT count(*) FROM cand_s c
          WHERE public.epigraph_reads_group(c.agent_id, p_from_group)
            AND NOT public.epigraph_reads_group(c.agent_id, p_to_group))
        + (SELECT count(*) FROM public.group_role_bindings b
            WHERE b.group_id = p_from_group AND b.revoked_at IS NULL
              AND NOT EXISTS (SELECT 1 FROM public.group_role_bindings b2
                               WHERE b2.group_id = p_to_group AND b2.revoked_at IS NULL
                                 AND b2.role = b.role))
    END
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_narrowing_readers_losing(boolean, uuid, uuid)
    FROM PUBLIC;
