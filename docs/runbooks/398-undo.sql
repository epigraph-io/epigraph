-- ===================================================================
-- 398-undo.sql: take migration 398 (the retraction act's typed retirement
-- record and its `retraction` cascade cause) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST. Roll the binary back to one without `retract_claim` (MCP) and
-- `POST /api/v1/claims/{id}/retract` (HTTP) FIRST: a 398 binary's act names
-- the columns this drops (42703, nothing commits) and records a deferral
-- cause the restored definer refuses (CX01).
--
-- Run `446-undo.sql` first when 446 is applied: its update trigger names the
-- columns this drops, so the DROP COLUMN is refused (2BP01) until it is gone.
-- Before that, run `489-undo.sql` when 489 is applied.
--
-- WHAT IT DISCARDS: every typed retirement record (`retired_kind`,
-- `retired_into`, `retired_at`, `retired_by`). A claim retracted while 398
-- was in force STAYS retired (`is_current = false`) and keeps its
-- `retracted_by` edge, which still names the retracting claim; only the
-- record on the row goes. A pending `cascade.deferred` row of cause
-- `retraction` is left in `security_events`; a replay binary without the
-- cause reads it as unreadable and skips it, so apply (or retire) those
-- before undoing: `SELECT id FROM security_events WHERE event_type =
-- 'cascade.deferred' AND details->>'cause' = 'retraction'`.
--
-- WHAT IT DOES
--   1. Restores migration 267's body of
--      `public.epigraph_record_cascade_deferral(...)` byte for byte, and
--      re-asserts its owner.
--   2. Drops 398's two triggers and their guard function.
--   3. Drops 398's two CHECKs and the four columns.
--
-- WHAT IT LEAVES: 398's `_sqlx_migrations` row. Re-introducing the record is
-- a NEW migration, never a re-run of 398. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

-- 1. Migration 267's body, verbatim.
CREATE OR REPLACE FUNCTION public.epigraph_record_cascade_deferral(p_cause text, p_agent_id uuid, p_subject uuid, p_object uuid, p_sources uuid[], p_oauth jsonb, p_reason text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE
    -- session_user, not current_user: inside this frame current_user is the
    -- owner (epigraph_maintenance).
    v_priv boolean := public.epigraph_bypass()
        OR COALESCE((SELECT r.rolsuper OR r.rolbypassrls FROM pg_catalog.pg_roles r
                      WHERE r.rolname = session_user), false);
    v_principal uuid := public.epigraph_principal_id();
    v_sources uuid[] := COALESCE(p_sources, ARRAY[]::uuid[]);
    v_agent uuid;
    v_ok boolean;
    v_oauth jsonb;
    v_status text;
    v_trigger jsonb;
    v_id uuid := gen_random_uuid();
BEGIN
    IF p_cause IS NULL OR p_cause NOT IN ('supersede', 'dedup', 'consolidate', 'match_retire',
                                          'edge_retract') THEN
        RAISE EXCEPTION 'CX01: unknown cascade cause %; no deferral was recorded', p_cause
            USING ERRCODE = '22023';
    END IF;
    IF p_subject IS NULL
       OR (p_cause IN ('supersede', 'dedup')) <> (p_object IS NOT NULL)
       OR (p_cause = 'edge_retract'
           AND (p_object IS NOT NULL OR cardinality(v_sources) > 0))
       OR (p_cause <> 'edge_retract'
           AND (p_cause = 'consolidate') <> (cardinality(v_sources) > 0)) THEN
        RAISE EXCEPTION 'CX01: a % deferral names a subject%; no deferral was recorded', p_cause,
            CASE p_cause WHEN 'supersede' THEN ' and an object, and no sources'
                         WHEN 'dedup' THEN ' and an object, and no sources'
                         WHEN 'consolidate' THEN ' and its sources, and no object'
                         WHEN 'edge_retract' THEN
                             ', and no object or sources (the database derives them)'
                         ELSE ', and no object or sources' END
            USING ERRCODE = '22023';
    END IF;

    IF v_priv THEN
        v_agent := COALESCE(p_agent_id, v_principal);
    ELSIF v_principal IS NULL OR p_agent_id IS DISTINCT FROM v_principal THEN
        RAISE EXCEPTION 'CX02: a deferral is attributed to the session principal, and this '
            'session''s principal (%) is not the one named (%); no deferral was recorded',
            v_principal, p_agent_id
            USING ERRCODE = '42501';
    ELSE
        v_agent := v_principal;
    END IF;

    IF p_cause = 'supersede' THEN
        v_ok := EXISTS (SELECT 1 FROM public.claims o JOIN public.claims n ON n.id = p_object
                         WHERE o.id = p_subject AND NOT COALESCE(o.is_current, true)
                           AND n.supersedes = o.id)
            AND (v_priv OR (public.epigraph_session_writes_node(p_subject, 'claim')
                            AND public.epigraph_session_writes_node(p_object, 'claim')));
    ELSIF p_cause = 'dedup' THEN
        v_ok := EXISTS (SELECT 1 FROM public.claims d
                         WHERE d.id = p_subject AND d.supersedes = p_object
                           AND NOT COALESCE(d.is_current, true))
            AND (v_priv OR (public.epigraph_session_writes_node(p_subject, 'claim')
                            AND EXISTS (SELECT 1 FROM public.claims k
                                         WHERE k.id = p_object
                                           AND (k.visibility::text = 'public'
                                                OR public.epigraph_session_writes_node(k.id, 'claim')))));
    ELSIF p_cause = 'consolidate' THEN
        v_ok := (SELECT count(DISTINCT s) FROM unnest(v_sources) s) = cardinality(v_sources)
            AND (SELECT count(*) FROM public.claims s
                  WHERE s.id = ANY (v_sources) AND s.supersedes = p_subject
                    AND NOT COALESCE(s.is_current, true)) = cardinality(v_sources)
            AND (v_priv OR NOT EXISTS (
                    SELECT 1 FROM unnest(v_sources) s
                     WHERE NOT public.epigraph_session_writes_node(s, 'claim')));
    ELSIF p_cause = 'edge_retract' THEN
        -- The edge is out of force (a retract, or a row the act closed before
        -- deleting it: `withdraw_edge_bbas_conn` sets `valid_to = now()` first),
        -- so no deferral names an edge in force.
        v_ok := EXISTS (SELECT 1 FROM public.edges e
                         WHERE e.id = p_subject
                           AND e.valid_to <= now()
                           AND (v_priv
                                OR e.owner_group_id = ANY (public.epigraph_writable_groups())
                                OR e.co_owner_group_id = ANY (public.epigraph_writable_groups())))
            -- 267: the edge carries a BBA keyed on its slot (any writer's,
            -- retracted or live; this frame reads past row security).
            AND EXISTS (SELECT 1 FROM public.mass_functions m
                         WHERE m.slot_kind = 'edge' AND m.slot_id = p_subject);
        -- The sources are STATE, never the caller's word: the claims of the
        -- session's OWN BBA rows keyed on the edge (the rows the act deletes
        -- right after this call). A caller naming another writer's claims
        -- would otherwise make the privileged replay rewrite or clear their
        -- belief caches.
        IF COALESCE(v_ok, false) THEN
            v_sources := ARRAY(SELECT DISTINCT m.claim_id FROM public.mass_functions m
                                WHERE m.slot_kind = 'edge' AND m.slot_id = p_subject
                                  AND m.owner_group_id
                                      = ANY (public.epigraph_writable_groups())
                                ORDER BY m.claim_id);
        END IF;
    ELSE
        SELECT mc.status INTO v_status FROM public.match_candidates mc WHERE mc.id = p_subject;
        v_ok := v_status IS NOT NULL;
    END IF;
    IF NOT COALESCE(v_ok, false) THEN
        RAISE EXCEPTION 'CX03: the % act on % is not recorded as one this session made; a '
            'deferral names only a committed act of its own session; no deferral was recorded',
            p_cause, p_subject
            USING ERRCODE = '42501';
    END IF;

    IF p_oauth IS NULL OR jsonb_typeof(p_oauth) = 'null' THEN
        v_oauth := 'null'::jsonb;
    ELSIF jsonb_typeof(p_oauth) <> 'object'
          OR EXISTS (SELECT 1 FROM jsonb_object_keys(p_oauth) k
                      WHERE k NOT IN ('client_id', 'owner_id', 'agent_id')) THEN
        RAISE EXCEPTION 'CX01: the OAuth principal must be an object of client_id, owner_id and '
            'agent_id; no deferral was recorded'
            USING ERRCODE = '22023';
    ELSE
        v_oauth := jsonb_build_object('client_id', (p_oauth->>'client_id')::uuid,
                                      'owner_id',  (p_oauth->>'owner_id')::uuid,
                                      'agent_id',  (p_oauth->>'agent_id')::uuid);
    END IF;

    v_trigger := jsonb_build_object('agent_id', v_agent, 'oauth', v_oauth,
                                    'subject_id', p_subject, 'object_id', p_object);
    IF p_cause = 'consolidate'
       OR (p_cause = 'edge_retract' AND cardinality(v_sources) > 0) THEN
        v_trigger := v_trigger || jsonb_build_object('sources', to_jsonb(v_sources));
    ELSIF p_cause = 'match_retire' THEN
        v_trigger := v_trigger || jsonb_build_object('candidate_status', v_status);
    END IF;
    INSERT INTO public.security_events (id, event_type, agent_id, success, details)
    VALUES (v_id, 'cascade.deferred', v_agent, false,
            jsonb_build_object('cause', p_cause, 'trigger', v_trigger, 'migration', 117,
                               'reason', p_reason, 'session_user', session_user::text,
                               'recorded_by', 'epigraph_record_cascade_deferral'));
    RETURN v_id;
END $function$;
REVOKE EXECUTE ON FUNCTION public.epigraph_record_cascade_deferral(
    text, uuid, uuid, uuid, uuid[], jsonb, text) FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_record_cascade_deferral('
                'text, uuid, uuid, uuid, uuid[], jsonb, text) OWNER TO epigraph_maintenance';
    END IF;
END $$;

-- 2. The guard.
DROP TRIGGER IF EXISTS claims_retirement_record_guard_insert ON public.claims;
DROP TRIGGER IF EXISTS claims_retirement_record_guard_update ON public.claims;
DROP FUNCTION IF EXISTS public.epigraph_claims_retirement_record_guard();

-- 3. The record.
ALTER TABLE public.claims DROP CONSTRAINT IF EXISTS claims_retraction_record_shape;
ALTER TABLE public.claims DROP CONSTRAINT IF EXISTS claims_retired_kind_known;
ALTER TABLE public.claims
    DROP COLUMN IF EXISTS retired_by,
    DROP COLUMN IF EXISTS retired_at,
    DROP COLUMN IF EXISTS retired_into,
    DROP COLUMN IF EXISTS retired_kind;

-- Postcondition: 267's body is back.
DO $$
DECLARE v text;
BEGIN
    SELECT md5(p.prosrc) INTO v FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure(
         'public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb, text)');
    IF v IS DISTINCT FROM 'ec943302627b18b1bf680997cf435ae9' THEN
        RAISE EXCEPTION '398-undo: the deferral definer is not 267''s body (md5 %)', v;
    END IF;
END $$;

COMMIT;
