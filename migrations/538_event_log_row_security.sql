-- 538: row security for `events` and `learning_events`, and column grants on
-- `workflow_executions`.
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `events` and `learning_events` name no owner, so neither carries tenancy
-- columns, and until now who may read a row was decided only by the statement
-- that read it (`EventRepository::list_query` / `list_after`,
-- `LearningEventRepository::list`). This file states the same rules in the
-- database, so they hold for every statement of an application session.
--
-- `workflow_executions` (506) keeps INSERT and SELECT for the application role;
-- its table-wide UPDATE becomes the four columns the repository updates. A row's
-- identity and authorship are fixed once written.
--
-- ===================================================================
-- 2. THE RULES
-- ===================================================================
--
-- `events`, SELECT. A maintenance session or a maintenance-owned definer reads
-- every row. An application session reads a row when BOTH hold:
--
--   * `events_session_kind` (restrictive): a `tool.invoked` row is read by the
--     agent it names as actor and by nobody else (no actor: nobody), and an
--     `edge.*` row only while the edge its `edge_id` names exists. Elevation
--     does not widen either, as `EventRepository::list` documents.
--   * `events_read` or `events_elevated_read`: every claim and every edge named
--     by a uuid anywhere in the payload is readable by the session's groups (a
--     co-owned edge by a member of both), or the session is elevated.
--
-- So the ROWS WITHOUT AN OWNER have an explicit rule: a row that names no claim
-- and no edge (`agent.registered`, `community.formed`, a caller's own type) is
-- read by every session, stamped or not, as before.
--
-- `events`, INSERT: every session, as before. Events are written on stamped,
-- unstamped, elevated and maintenance connections; the grant and the
-- `events_assessment_guard` trigger (250) decide, and no writer reads its row
-- back. UPDATE and DELETE: maintenance only (telemetry retention).
--
-- `learning_events`, SELECT: a row is read when its challenge, the challenged
-- claim and each conflict claim it names are readable. The subqueries run as the
-- session, so `challenges` and `claims` policies answer, elevated arms included.
-- INSERT: every session but an elevated one, which 126 refuses the challenge
-- write it would accompany. UPDATE: maintenance (471's seal). The application
-- role holds neither UPDATE nor DELETE on either table; that does not change.
--
-- ===================================================================
-- 3. FUNCTIONS
-- ===================================================================
--
--   * `epigraph_event_subjects_readable(jsonb, uuid[])`, SECURITY INVOKER: the
--     payload rule above. It reads 086's and 450's tenancy labels with the
--     caller's own EXECUTE, so it answers nothing the caller could not ask.
--   * `epigraph_event_edge_exists(jsonb)`, SECURITY INVOKER: the `edge_id` rule.
--   * `epigraph_events_latest_version()`, SECURITY DEFINER: the highest
--     `graph_version`, over the whole log. `GET /api/v1/graph/snapshot/:version`
--     compares a request with it; over the readable rows it would answer "no
--     such version" for one that exists.
--   * `epigraph_event_log_bounds(xid8, bigint, uuid)`, SECURITY DEFINER: the
--     snapshot horizon, the end of the log below it, and where a 2,000-event
--     scan from a position ends (`EventRepository::LOG_SCAN_BUDGET`). Over the
--     readable rows a page's scan would have no bound and its cursor would
--     depend on the reader. It returns positions only: no id, type, actor or
--     payload.
--
-- ===================================================================
-- 4. DEPLOY AND UNDO
-- ===================================================================
--
-- No row is read or changed, whatever the tables hold. ACCESS EXCLUSIVE on
-- `learning_events` and `events` for an instant, in the order the conflict
-- resolution writes them. Every write path inserts an event, so a long open
-- write transaction makes the 3s `lock_timeout` fail the file with nothing
-- changed: re-run it.
--
-- Apply BEFORE the binaries built with it: they call the two definers and
-- refuse to serve where the tables are not FORCEd. A binary older than 538 keeps
-- serving on it with two gaps until it is replaced: it lists events by `since`
-- and reads snapshots on an unstamped connection, so a member is not served the
-- events about its own groups' records, and its `after` feed counts its scan
-- over readable rows only. Replace it in the same window.
--
-- AFTER 530. `edges_validate_refs` looks an end up as the session that writes, so
-- a new edge onto an `event`, or one re-pointed there, needs an event the
-- session reads (23503 otherwise, as for a claim). With 530 an edge whose
-- `event` end its writer does not read can still be ended and edited; without
-- it those updates would be refused too.
--
-- Undo: `docs/runbooks/538-undo.sql`, after rolling the binaries back.

SET LOCAL lock_timeout = '3s';

LOCK TABLE public.learning_events IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.events IN ACCESS EXCLUSIVE MODE;

-- Another classification of either table is not this file's to override: a
-- permissive policy already on it would widen this one's.
DO $$
DECLARE v_other text;
BEGIN
    SELECT string_agg(o.what, ', ' ORDER BY o.what) INTO v_other
      FROM (SELECT p.polrelid::regclass::text || ' policy ' || p.polname::text AS what
              FROM pg_catalog.pg_policy p
             WHERE p.polrelid IN ('public.events'::regclass, 'public.learning_events'::regclass)
               AND p.polname <> ALL (ARRAY[
                   'events_bypass', 'events_insert', 'events_read', 'events_elevated_read',
                   'events_session_kind', 'learning_events_bypass', 'learning_events_insert',
                   'learning_events_read', 'learning_events_elevated_no_insert',
                   'learning_events_elevated_no_update', 'learning_events_elevated_no_delete'])
            UNION ALL
            SELECT a.attrelid::regclass::text || ' column ' || a.attname::text
              FROM pg_catalog.pg_attribute a
             WHERE a.attrelid IN ('public.events'::regclass, 'public.learning_events'::regclass)
               AND NOT a.attisdropped
               AND a.attname IN ('owner_group_id', 'visibility')) o;
    IF v_other IS NOT NULL THEN
        RAISE EXCEPTION '538: events or learning_events already carries tenancy this file did '
                        'not create (%). Nothing was changed', v_other
              USING ERRCODE = '55000',
                    HINT = 'Reconcile by hand, then re-run.';
    END IF;
END $$;

-- ===================================================================
-- FUNCTIONS
-- ===================================================================

-- The uuid pattern is `EventRepository::fetch`'s, over the same text: a uuid
-- under any key, in an array or inside a sentence counts.
CREATE OR REPLACE FUNCTION public.epigraph_event_subjects_readable(p_payload jsonb, p_groups uuid[])
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_ids uuid[];
BEGIN
    v_ids := ARRAY(
        SELECT DISTINCT m[1]::uuid
          FROM pg_catalog.regexp_matches(p_payload::text,
               '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
               'g') AS m);
    IF pg_catalog.cardinality(v_ids) = 0 THEN
        RETURN true;
    END IF;
    RETURN NOT EXISTS (
               SELECT 1 FROM public.epigraph_claim_tenancy_by_ids(v_ids) c
                WHERE (c.visibility = 'public' OR c.owner_group_id = ANY (p_groups)) IS NOT TRUE)
       AND NOT EXISTS (
               SELECT 1 FROM public.epigraph_edge_tenancy_by_ids(v_ids) e
                WHERE (e.visibility = 'public'
                       OR (e.owner_group_id = ANY (p_groups)
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY (p_groups)))) IS NOT TRUE);
END $$;

COMMENT ON FUNCTION public.epigraph_event_subjects_readable(jsonb, uuid[]) IS
    'Migration 538: true when every claim and every edge named by a uuid anywhere in the '
    'payload is public or readable by p_groups (a co-owned edge: by both owners). A uuid that '
    'names neither hides nothing. The read rule of the events policy events_read.';

CREATE OR REPLACE FUNCTION public.epigraph_event_edge_exists(p_payload jsonb)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_id text := p_payload->>'edge_id';
BEGIN
    IF v_id IS NULL OR v_id !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
        RETURN false;
    END IF;
    RETURN EXISTS (SELECT 1 FROM public.epigraph_edge_tenancy_by_ids(ARRAY[v_id::uuid]));
END $$;

COMMENT ON FUNCTION public.epigraph_event_edge_exists(jsonb) IS
    'Migration 538: whether the payload''s edge_id names an edge that exists. An edge.* event '
    'whose edge is gone has nothing left to say who may read it, so no application session does.';

CREATE OR REPLACE FUNCTION public.epigraph_events_latest_version()
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(pg_catalog.max(e.graph_version), 0) FROM public.events e
$$;

COMMENT ON FUNCTION public.epigraph_events_latest_version() IS
    'Migration 538: the highest graph_version of the whole event log, 0 when it is empty. '
    'A write counter, not a row; backs EventRepository::get_latest_version.';

CREATE OR REPLACE FUNCTION public.epigraph_event_log_bounds(
    p_after_xact xid8, p_after_version bigint, p_after_id uuid)
RETURNS TABLE (horizon xid8, head_xact xid8, budget_xact xid8, budget_version bigint)
LANGUAGE sql STABLE SECURITY DEFINER ROWS 1
SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.horizon,
           (SELECT e.written_xact FROM public.events e
             WHERE e.written_xact < s.horizon
             ORDER BY e.written_xact DESC LIMIT 1),
           b.written_xact, b.graph_version
      FROM (SELECT pg_catalog.pg_snapshot_xmin(pg_catalog.pg_current_snapshot()) AS horizon) s
      LEFT JOIN LATERAL (
           SELECT e.written_xact, e.graph_version FROM public.events e
            WHERE (e.written_xact, e.graph_version, e.id)
                  > (p_after_xact, p_after_version, p_after_id)
              AND e.written_xact < s.horizon
            ORDER BY e.written_xact, e.graph_version, e.id
            OFFSET 2000 - 1 LIMIT 1) b ON true
$$;

COMMENT ON FUNCTION public.epigraph_event_log_bounds(xid8, bigint, uuid) IS
    'Migration 538: the snapshot horizon, the newest transaction below it with an event, and the '
    'position of the 2,000th event after the given one (NULL when fewer remain). Over the whole '
    'log; positions only. Backs EventRepository::list_after.';

REVOKE EXECUTE ON FUNCTION public.epigraph_event_subjects_readable(jsonb, uuid[]) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_event_edge_exists(jsonb) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_events_latest_version() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_event_log_bounds(xid8, bigint, uuid) FROM PUBLIC;

DO $$
DECLARE f text;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.epigraph_event_subjects_readable(jsonb, uuid[])',
        'public.epigraph_event_edge_exists(jsonb)',
        'public.epigraph_events_latest_version()',
        'public.epigraph_event_log_bounds(xid8, bigint, uuid)']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
            EXECUTE 'ALTER FUNCTION ' || f || ' OWNER TO epigraph_maintenance';
        ELSE
            RAISE NOTICE '538: role epigraph_maintenance absent; % stays owned by the migration '
                         'runner.', f;
        END IF;
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
            EXECUTE 'GRANT EXECUTE ON FUNCTION ' || f || ' TO epigraph_app';
        END IF;
    END LOOP;
END $$;

-- ===================================================================
-- events
-- ===================================================================

ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS events_bypass ON public.events;
CREATE POLICY events_bypass ON public.events
    FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()));

DROP POLICY IF EXISTS events_insert ON public.events;
CREATE POLICY events_insert ON public.events
    FOR INSERT TO PUBLIC
    WITH CHECK (true);

DROP POLICY IF EXISTS events_read ON public.events;
CREATE POLICY events_read ON public.events
    FOR SELECT TO epigraph_app
    USING (public.epigraph_event_subjects_readable(
               payload, (SELECT public.epigraph_session_groups())));

DROP POLICY IF EXISTS events_elevated_read ON public.events;
CREATE POLICY events_elevated_read ON public.events
    FOR SELECT TO epigraph_app
    USING ((SELECT public.epigraph_is_elevated()));

-- `tool.invoked` is `EventRepository::ACTOR_PRIVATE_EVENT_TYPES`, compared
-- exactly, as the repository does.
DROP POLICY IF EXISTS events_session_kind ON public.events;
CREATE POLICY events_session_kind ON public.events
    AS RESTRICTIVE FOR SELECT TO epigraph_app
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR ((event_type <> 'tool.invoked'
             OR COALESCE(actor_id = (SELECT public.epigraph_principal_id()), false))
            AND (public.epigraph_event_type_norm(event_type) NOT LIKE 'edge.%'
                 OR public.epigraph_event_edge_exists(payload))));

-- ===================================================================
-- learning_events
-- ===================================================================

ALTER TABLE public.learning_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.learning_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS learning_events_bypass ON public.learning_events;
CREATE POLICY learning_events_bypass ON public.learning_events
    FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()));

DROP POLICY IF EXISTS learning_events_insert ON public.learning_events;
CREATE POLICY learning_events_insert ON public.learning_events
    FOR INSERT TO PUBLIC
    WITH CHECK (true);

DROP POLICY IF EXISTS learning_events_read ON public.learning_events;
CREATE POLICY learning_events_read ON public.learning_events
    FOR SELECT TO epigraph_app
    USING (
        EXISTS (SELECT 1 FROM public.challenges ch JOIN public.claims c ON c.id = ch.claim_id
                 WHERE ch.id = learning_events.challenge_id)
        AND (conflict_claim_a IS NULL
             OR EXISTS (SELECT 1 FROM public.claims a WHERE a.id = learning_events.conflict_claim_a))
        AND (conflict_claim_b IS NULL
             OR EXISTS (SELECT 1 FROM public.claims b WHERE b.id = learning_events.conflict_claim_b)));

DROP POLICY IF EXISTS learning_events_elevated_no_insert ON public.learning_events;
CREATE POLICY learning_events_elevated_no_insert ON public.learning_events
    AS RESTRICTIVE FOR INSERT TO epigraph_app
    WITH CHECK (NOT (SELECT public.epigraph_is_elevated()));
DROP POLICY IF EXISTS learning_events_elevated_no_update ON public.learning_events;
CREATE POLICY learning_events_elevated_no_update ON public.learning_events
    AS RESTRICTIVE FOR UPDATE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));
DROP POLICY IF EXISTS learning_events_elevated_no_delete ON public.learning_events;
CREATE POLICY learning_events_elevated_no_delete ON public.learning_events
    AS RESTRICTIVE FOR DELETE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));

-- ===================================================================
-- workflow_executions: the columns `WorkflowExecutionRepository` updates.
-- The table-level REVOKE comes first: it takes column grants with it.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE UPDATE ON public.workflow_executions FROM epigraph_app';
        EXECUTE 'GRANT UPDATE (state, tasks_completed, tasks_failed, updated_at) '
                'ON public.workflow_executions TO epigraph_app';
    END IF;
END $$;
