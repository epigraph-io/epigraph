-- ===================================================================
-- 364-undo.sql: take migration 364 (`workflows.retired_at`, its backfill and
-- the re-bodied admin deprecation definer) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST: roll the binaries back to a build before 364 FIRST. A 364
-- binary reads lifecycle from `retired_at` only; once the column is dropped
-- its every workflow read fails.
--
-- WHAT IT DOES:
--   1. Writes the old deprecation value back where the old binary reads it:
--      `truth_value = 0.05` on every row with `retired_at` set (a row retired
--      by a 364 binary keeps its belief, so without this the old readers
--      would list it as live again).
--   2. Restores 237's body of `epigraph_admin_deprecate_workflow_row` and
--      259's body of `epigraph_plan_step_skeleton` (same signatures, owners
--      and grants; `CREATE OR REPLACE` keeps them).
--   3. Drops 364's `epigraph_retire_plan_members` and `workflows.retired_at`.
--
-- WHAT IT LEAVES:
--   * The `executes` edges 364's backfill or a 364 `delete_step` retired keep
--     their `valid_to`. The pre-364 step readers do not filter on it, so such
--     a step is listed in its plan again (at the truth it has: a 364
--     `delete_step` no longer writes 0.05 on the step claim). Nothing records
--     which retractions were deletes, so they are not reopened here.
--   * 364's `_sqlx_migrations` row; delete it as well if 364 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 364;
--
-- OPERATOR STEPS THAT ARE NOT AN UNDO (run them only with 364 applied):
--   * After the 364 binary is live, re-run 364's section 3 (both UPDATEs, as
--     written in `migrations/364_workflow_retired_at.sql`): a deprecation the
--     old binary made during the deploy window wrote 0.05 and no
--     `retired_at`. Idempotent. The other direction has no re-run: an ADMIN
--     deprecation the old binary makes in the window goes through 364's
--     re-bodied definer, which sets only `retired_at`, so the old binary
--     keeps listing that row as live until the swap. Keep the window short.
--   * Optional, after that: give rows 364 retired their belief back. Before
--     364 the only writer of a value other than the 1.0 default was
--     deprecation, so this is exact for rows the server wrote; measure first
--       SELECT count(*) FROM workflows
--        WHERE retired_at IS NOT NULL AND truth_value <= 0.05 + 1e-6;
--     then
--       UPDATE workflows SET truth_value = 1.0
--        WHERE retired_at IS NOT NULL AND truth_value <= 0.05 + 1e-6;
--     Step 1 of this undo writes 0.05 back on those rows.
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'workflows'
                  AND column_name = 'retired_at') THEN
        UPDATE public.workflows
           SET truth_value = 0.05
         WHERE retired_at IS NOT NULL
           AND truth_value IS DISTINCT FROM 0.05::double precision;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_admin_deprecate_workflow_row(
    p_client_id uuid,
    p_token_jti uuid,
    p_workflow  uuid,
    p_details   jsonb)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_admin uuid := public.epigraph_principal_id();
    v_owner_group uuid;
    v_visibility text;
    v_before double precision;
    v_changed bigint;
BEGIN
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'WFO01: an elevated session writes no workflow row'
            USING ERRCODE = '42501';
    END IF;
    IF v_admin IS NULL THEN
        RAISE EXCEPTION 'ADM01: the admin workflow deprecation needs the session principal '
            '(epigraph.principal_id) set to the admin; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.oauth_clients c
         WHERE c.id = p_client_id
           AND c.agent_id = v_admin
           AND c.status = 'active'
           AND 'claims:admin' = ANY (c.granted_scopes)) THEN
        RAISE EXCEPTION 'ADM02: principal % holds no active claims:admin grant through '
            'client %; nothing was written', v_admin, p_client_id
            USING ERRCODE = '42501';
    END IF;
    IF p_details IS NOT NULL AND pg_catalog.jsonb_typeof(p_details) <> 'object' THEN
        RAISE EXCEPTION 'ADM05: the audit details must be a JSON object; nothing was written'
            USING ERRCODE = '22023';
    END IF;

    SELECT w.owner_group_id, w.visibility::text, w.truth_value
      INTO v_owner_group, v_visibility, v_before
      FROM public.workflows w
     WHERE w.id = p_workflow
       FOR UPDATE OF w;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ADM04: workflow % not found; nothing was written', p_workflow
            USING ERRCODE = 'P0002';
    END IF;

    UPDATE public.workflows w
       SET truth_value = 0.05
     WHERE w.id = p_workflow
       AND w.truth_value IS DISTINCT FROM 0.05::double precision;
    GET DIAGNOSTICS v_changed = ROW_COUNT;
    IF v_changed = 0 AND v_before IS DISTINCT FROM 0.05::double precision THEN
        -- Only under an owner that is not a maintenance member: loud.
        RAISE EXCEPTION 'WFO04: workflow % was not deprecated (0 rows); '
                        'is this function owned by epigraph_maintenance?', p_workflow
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details, correlation_id)
    VALUES (
        'workflows.admin_write',
        v_admin,
        true,
        COALESCE(p_details, '{}'::jsonb) || pg_catalog.jsonb_build_object(
            'admin_agent_id', v_admin,
            'client_id',      p_client_id,
            'token_jti',      p_token_jti,
            'workflow_id',    p_workflow,
            'workflow_row',   pg_catalog.jsonb_build_object(
                'owner_group_id',     v_owner_group,
                'visibility',         v_visibility,
                'truth_value_before', v_before,
                'truth_value_after',  0.05,
                'changed',            v_changed > 0)),
        pg_catalog.left(p_token_jti::text, 64));

    RETURN v_changed;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_admin_deprecate_workflow_row(uuid, uuid, uuid, jsonb)
    FROM PUBLIC;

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
               c.properties->>'level' AS level,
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

DROP FUNCTION IF EXISTS public.epigraph_retire_plan_members(uuid, uuid[]);

ALTER TABLE public.workflows DROP COLUMN IF EXISTS retired_at;

COMMIT;
