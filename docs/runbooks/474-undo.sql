-- Undo migration 474 (narrowing_estimate_skips_group_author_nodes): put 396's
-- body of `epigraph_narrowing_readers_losing(boolean, uuid, uuid)` back.
--
-- EFFECT: the number `narrow_claims` shows for a claim leaving public counts
-- every `agents` row again, group author nodes included. No admission changes:
-- that count is at least 1 under both bodies. No binary depends on 474.
--
-- ORDER: run this BEFORE `455-undo.sql`, `405-undo.sql` and `396-undo.sql`.
-- 405's undo drops `agents.scope_group_id`, which 474's body reads: with 474
-- still in place every narrowing would then fail (42703).
-- 469 to 472 share no object with 474. Undoing them all runs newest first:
-- 474, 472, 471, 470, 469, then the older ones.
--
-- PRECONDITION: the body must be 474's (or already 396's), else 55000 and
-- nothing is changed: a later migration that re-stated it is undone first.
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. CREATE
-- OR REPLACE keeps the owner and the grants. 474's `_sqlx_migrations` row
-- stays; re-introducing the change is a NEW migration.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_narrowing_readers_losing(boolean, uuid, uuid)');
    IF v_found IS NULL
       OR v_found NOT IN ('c6989547dda372a7c8d0c063bc49ff50',
                          '053ad8e5706be07d3d0444108a06dd9c') THEN
        RAISE EXCEPTION '474-undo: public.epigraph_narrowing_readers_losing(boolean, uuid, uuid) is neither '
                        '474''s body nor 396''s (found md5 %): a later migration re-stated it. '
                        'Undo that migration first; nothing was changed',
                        COALESCE(v_found, '(absent)')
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
        -- The guest audience, plus every registered agent that does not read
        -- the target (a reader of the target is one of its candidates, or
        -- derived from a role binding and so not counted as staying: the
        -- count only over-states).
        1 + GREATEST(0, (SELECT count(*) FROM public.agents)
                        - (SELECT count(*) FROM cand_t c
                            WHERE public.epigraph_reads_group(c.agent_id, p_to_group)))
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

COMMIT;
