-- 524_workflow_rows_follow_share.sql
-- A workflow's rows move with its plan claims when a person shares them with
-- a team, and come back when that share is taken back (backlogs 159c1462,
-- b40a1dfc; spec `docs/tenancy/share-with-team.md` section 3.2).
--
-- WHY
-- `epigraph_share_claims_with_team` (206, last re-stated by 479) moves claims.
-- A hierarchical plan is a `workflows` row, its `executes` edges and the claims
-- they name, and only a maintenance session could move the row (183), so a
-- plan whose claims were shared stayed listed under its owner's private group.
--
-- WHAT (new functions and one policy; no existing body is re-stated)
--   1. `epigraph_workflow_plan_claims(uuid[])`: what a plan IS, in one place.
--      The claims a row executes over an edge in force, less level-3 operation
--      atoms (global by content, so another plan or a document may use one),
--      and the other versions of its steps (`step_lineage_id`). Atoms are
--      answered too, marked. SECURITY INVOKER: a caller sees what it reads.
--   2. `epigraph_share_workflow_rows(uuid[], uuid, text)`: moves the rows of
--      whole lineages (every generation the caller reads, ruling R10) from the
--      caller's home group into the team. It carries 456's gate for claims
--      whole: a registered person, a live writer or admin of the home group,
--      only what the caller submitted when that group is another person's, a
--      team the caller writes by its OWN membership, no reader of home left
--      out, nothing sealed. On top of it: the rows move only when every plan
--      claim the caller reads is already readable by the team (owned by it, or
--      public). So the act shows the team no plan whose claims it was not
--      given, and never leaves a half-moved one. A generation or plan claim
--      the caller cannot read stays; the answer says whether there was one
--      (`parts_unread`), not how many nor which. Same in (3).
--   3. `epigraph_return_workflow_rows(uuid[], text)`: the inverse, for the
--      person whose own share moved the rows, under `share_settings`' undo
--      window or when nobody loses them; refused once the workflow was built on
--      (a generation, a step or another link; a run merely started is its
--      starter's own record and does not count). An edge names its signer,
--      which for a tool's edge is the server, not the person: one that is
--      unsigned, or signed by an agent that does not read the home group,
--      counts whoever drew it, the sharer included. Refused also
--      once the workflow has an execution record or outcome report its share
--      did not list, and while a plan claim is still private to another group.
--      The share's audit row lists the records that moved with the rows. The
--      ones their reporter owns do not move, so they are not listed. It lists
--      the rows' edges too, those the sharer reads (the sharer can read the
--      audit row): an edge counts as added since when it is not in that list
--      and the sharer reads it, or when it is not in it and was made after the
--      share.
--   4. The audit events of both are the definers' to write, as 396 did for the
--      claim acts: (3) decides on them.
--
-- WHAT FOLLOWS THE ROW, by triggers that already exist: its edges (368: the
-- endpoint meet, a declared edge never past its declaration, never public),
-- its execution records (240) and outcome reports (363), except the ones their
-- reporter owns. `workflow_runs` (425) stay their starter's.
--
-- LOCKS: the home group's share lock (456, 479), then rows in id order, then
-- claims in id order, then edges. Every caller that edits a plan takes its row
-- before its claims, and so does the share: the engine takes all four in that
-- order before these functions run (`epigraph_engine::visibility_act`, "Lock
-- order"). Rows and claims are taken here with SKIP LOCKED
-- and a count: a row or claim another transaction holds answers VIS04 (retry)
-- instead of waiting while this transaction holds what that one wants.
--
-- NOT CHANGED: who may share a claim, publicize (rows do not follow it), the
-- default owner of a new plan, and every plan already split: sharing it again
-- moves the rows left behind.
--
-- UNDO: `docs/runbooks/524-undo.sql`, before `396-undo.sql` (which drops the
-- settings (3) reads) and `240-undo.sql` / `363-undo.sql`. It re-states no
-- object of another migration.
--
-- DEPLOY: before the binaries that call it: `share_claims_with_team` and
-- `narrow_claims` call these functions.

SET LOCAL lock_timeout = '3s';

-- PL/pgSQL looks up what a body names when it runs, so a function or column
-- that is missing here would show as a failed share, not as a failed migration.
DO $$
DECLARE
    v_missing text;
BEGIN
    SELECT string_agg(x.what, ', ' ORDER BY x.what) INTO v_missing FROM (
        SELECT f.sig AS what
          FROM unnest(ARRAY[
                'epigraph_bypass()', 'epigraph_definer_bypass()',
                'epigraph_principal_id()', 'epigraph_session_groups()',
                'epigraph_is_human_operator(uuid)', 'epigraph_operator_actor(uuid)',
                'epigraph_live_memberships(uuid)', 'epigraph_writable_teams(uuid)',
                'epigraph_reads_group(uuid, uuid)',
                'epigraph_share_readers_losing(uuid, uuid, uuid)',
                'epigraph_narrowing_readers_losing(boolean, uuid, uuid)',
                'epigraph_require_agent_scope(uuid, uuid, text)',
                'epigraph_workflow_lock_readable(uuid)']) AS f(sig)
         WHERE to_regprocedure('public.' || f.sig) IS NULL
        UNION ALL
        SELECT t.tab || '.' || c.col
          FROM (VALUES
                ('workflows', ARRAY['id', 'canonical_name', 'generation', 'visibility',
                                    'owner_group_id', 'metadata']),
                ('claims', ARRAY['id', 'properties', 'step_lineage_id', 'candidate_state',
                                 'visibility', 'owner_group_id']),
                ('edges', ARRAY['id', 'source_id', 'source_type', 'target_id', 'target_type',
                                'relationship', 'valid_to', 'created_at', 'signer_id',
                                'visibility', 'owner_group_id', 'co_owner_group_id']),
                ('edge_encryption', ARRAY['edge_id']),
                ('groups', ARRAY['id', 'did_key', 'kind']),
                ('security_events', ARRAY['id', 'event_type', 'agent_id', 'success',
                                          'created_at', 'details']),
                ('share_settings', ARRAY['singleton', 'undo_window', 'audit_trusted_from']),
                ('behavioral_executions', ARRAY['id', 'workflow_id', 'reporter_owned',
                                                'created_at', 'visibility', 'owner_group_id']),
                ('workflow_outcome_reports', ARRAY['id', 'workflow_id', 'reporter_owned',
                                                   'created_at', 'visibility',
                                                   'owner_group_id'])
               ) AS t(tab, cols), unnest(t.cols) AS c(col)
         WHERE NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_attribute a
                 WHERE a.attrelid = to_regclass('public.' || t.tab)
                   AND a.attname = c.col AND a.attnum > 0 AND NOT a.attisdropped)) x;
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION '524: this database lacks what the workflow share functions use: %. '
                        'Nothing was changed', v_missing
            USING ERRCODE = '55000';
    END IF;
    -- `security_events` is under FORCE ROW LEVEL SECURITY: a role it filters
    -- would see none of the rows asked about next (446's rule).
    IF pg_catalog.row_security_active('public.security_events')
       AND NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION '524: role % does not read every row of security_events, so it cannot '
                        'say that none is a workflow share; nothing was changed', current_user
            USING ERRCODE = '42501',
                  HINT = 'Run as a superuser, a BYPASSRLS role or the maintenance login.';
    END IF;
    IF EXISTS (SELECT 1 FROM public.security_events e
                WHERE e.event_type IN ('workflow.shared_with_team',
                                       'workflow.returned_from_team')) THEN
        RAISE EXCEPTION '524: security_events already holds workflow share rows, which no '
                        'definer wrote; account for them first. Nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- 1. WHAT A PLAN IS
-- ===================================================================

CREATE FUNCTION public.epigraph_workflow_plan_claims(p_workflow_ids uuid[])
RETURNS TABLE (workflow_id uuid, claim_id uuid, is_operation boolean)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
    WITH run AS (
        SELECT DISTINCT e.source_id AS wid, c.id AS cid, c.step_lineage_id AS line,
               (c.properties ->> 'level') IS NOT DISTINCT FROM '3' AS op
          FROM public.edges e
          JOIN public.claims c ON c.id = e.target_id
         WHERE e.source_type = 'workflow' AND e.source_id = ANY(p_workflow_ids)
           AND e.target_type = 'claim' AND e.relationship = 'executes'
           AND (e.valid_to IS NULL OR e.valid_to > now())
    )
    SELECT run.wid, run.cid, run.op FROM run
    UNION
    SELECT run.wid, b.id, false
      FROM run JOIN public.claims b ON b.step_lineage_id = run.line
     WHERE NOT run.op AND b.id <> run.cid
       AND b.candidate_state IS DISTINCT FROM 'rejected'
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_workflow_plan_claims(uuid[]) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_workflow_plan_claims(uuid[]) IS
    'Migration 524: the claims that make up the plans of these workflows rows (executed over an '
    'edge in force, and the other versions of their steps), with level-3 operation atoms marked. '
    'Reads as its caller.';

-- ===================================================================
-- 2. THE ROWS FOLLOW A SHARE
-- ===================================================================

CREATE FUNCTION public.epigraph_share_workflow_rows(
    p_workflow_ids uuid[], p_group_id uuid, p_reason text)
RETURNS TABLE (workflow_id uuid, canonical_name text, generation integer, outcome text,
               claims_behind uuid[], records_moved bigint, parts_unread boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_home uuid;
    v_home_linked boolean;
    v_home_writer boolean;
    v_person boolean;
    v_team_ok boolean;
    v_losing bigint := 0;
    v_ids uuid[];
    v_rows uuid[];
    v_mine uuid[];
    v_all bigint;
    v_got bigint;
    v_out_ids uuid[];
    v_out text[];
    v_go uuid[];
    v_runs uuid[] := ARRAY[]::uuid[];
    v_reports uuid[] := ARRAY[]::uuid[];
    v_links uuid[] := ARRAY[]::uuid[];
    v_unread boolean := false;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: sharing with a team needs an authenticated principal; '
                        'nothing was changed' USING ERRCODE = '42501';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_workflow_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 OR p_group_id IS NULL
       OR p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: sharing a workflow needs 1 to 500 workflow ids, a group and a '
                        'non-empty reason; nothing was changed' USING ERRCODE = '22023';
    END IF;

    -- 456's gate, arm for arm (its comments say why each is there).
    v_person := public.epigraph_is_human_operator(v_principal);
    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;
    v_home_linked := v_home IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.groups g
         WHERE g.id = v_home AND g.did_key = 'did:epigraph:personal:' || v_principal::text);
    v_home_writer := v_home IS NOT NULL AND EXISTS (
        SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
         WHERE m.group_id = v_home AND m.role IN ('writer', 'admin'));
    v_team_ok := p_group_id IS DISTINCT FROM v_home AND EXISTS (
        SELECT 1 FROM public.epigraph_writable_teams(v_principal) t
         WHERE t.group_id = p_group_id AND t.via = 'own');
    IF v_person AND v_home_writer AND v_team_ok THEN
        v_losing := public.epigraph_share_readers_losing(v_principal, v_home, p_group_id);
    END IF;

    -- Whole lineages: every generation the caller reads. One it cannot read is
    -- neither moved nor mentioned.
    SELECT array_agg(w.id ORDER BY w.id) INTO v_rows
      FROM public.workflows w
     WHERE (w.visibility::text = 'public' OR w.owner_group_id = ANY(v_readable))
       AND w.canonical_name IN (
             SELECT n.canonical_name FROM public.workflows n
              WHERE n.id = ANY(v_ids)
                AND (n.visibility::text = 'public' OR n.owner_group_id = ANY(v_readable)));
    v_rows := COALESCE(v_rows, ARRAY[]::uuid[]);

    -- The rows that may move, then every group-private claim an edge of theirs
    -- names and every version of their steps (header, LOCKS).
    SELECT count(*) INTO v_all FROM public.workflows w
     WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home;
    SELECT array_agg(l.id ORDER BY l.id) INTO v_mine FROM (
        SELECT w.id FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home
         ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
    v_mine := COALESCE(v_mine, ARRAY[]::uuid[]);
    IF v_all <> cardinality(v_mine) THEN
        RAISE EXCEPTION 'VIS04: a workflow changed while it was being shared; nothing was '
                        'changed, retry' USING ERRCODE = '40001';
    END IF;
    IF v_person AND v_home_writer AND v_team_ok AND cardinality(v_mine) > 0 THEN
        WITH far AS MATERIALIZED (
            SELECT e.target_id AS id FROM public.edges e
             WHERE e.source_type = 'workflow' AND e.source_id = ANY(v_mine)
               AND e.target_type = 'claim'
            UNION
            SELECT e.source_id FROM public.edges e
             WHERE e.target_type = 'workflow' AND e.target_id = ANY(v_mine)
               AND e.source_type = 'claim'
            UNION
            SELECT p.claim_id FROM public.epigraph_workflow_plan_claims(v_mine) p
        ), held AS MATERIALIZED (
            SELECT c.id FROM public.claims c
             WHERE c.id IN (SELECT far.id FROM far) AND c.visibility::text = 'group'
             ORDER BY c.id FOR NO KEY UPDATE SKIP LOCKED
        )
        SELECT (SELECT count(*) FROM public.claims c
                 WHERE c.id IN (SELECT far.id FROM far) AND c.visibility::text = 'group'),
               (SELECT count(*) FROM held)
          INTO v_all, v_got;
        IF v_all <> v_got THEN
            RAISE EXCEPTION 'VIS04: a claim of the workflow changed while it was being shared; '
                            'nothing was changed, retry' USING ERRCODE = '40001';
        END IF;
    END IF;

    WITH behind AS MATERIALIZED (
        SELECT p.workflow_id AS wid, array_agg(p.claim_id ORDER BY p.claim_id) AS ids
          FROM public.epigraph_workflow_plan_claims(v_mine) p
          JOIN public.claims c ON c.id = p.claim_id
         WHERE NOT p.is_operation AND c.visibility::text = 'group'
           AND c.owner_group_id IS DISTINCT FROM p_group_id
           AND (c.owner_group_id = v_home OR c.owner_group_id = ANY(v_readable))
         GROUP BY p.workflow_id
    ), judged AS (
        SELECT w.id, w.canonical_name AS cn,
               CASE
                 WHEN w.visibility::text = 'public' OR w.owner_group_id = p_group_id
                   THEN 'already_there'
                 WHEN NOT v_person THEN 'refused_not_human'
                 WHEN w.owner_group_id IS DISTINCT FROM v_home THEN 'refused_not_private'
                 WHEN NOT v_home_writer THEN 'refused_not_writer'
                 WHEN v_home_linked
                      AND (w.metadata ->> 'epigraph_submitted_by')
                          IS DISTINCT FROM v_principal::text
                   THEN 'refused_not_author'
                 WHEN EXISTS (SELECT 1 FROM public.edge_encryption x
                                JOIN public.edges e ON e.id = x.edge_id
                               WHERE (e.source_type = 'workflow' AND e.source_id = w.id)
                                  OR (e.target_type = 'workflow' AND e.target_id = w.id))
                   THEN 'refused_sealed_edge'
                 WHEN NOT v_team_ok THEN 'refused_not_team_writer'
                 WHEN v_losing > 0 THEN 'refused_share_readers_losing'
                 WHEN EXISTS (SELECT 1 FROM behind b WHERE b.wid = w.id)
                   THEN 'refused_plan_behind'
                 ELSE 'share'
               END AS o
          FROM public.workflows w WHERE w.id = ANY(v_rows)
    ), whole AS (
        -- A lineage moves whole or not at all.
        SELECT j.id,
               CASE WHEN j.o = 'share'
                         AND EXISTS (SELECT 1 FROM judged k
                                      WHERE k.cn = j.cn
                                        AND k.o NOT IN ('share', 'already_there'))
                    THEN 'refused_generation_behind' ELSE j.o END AS o
          FROM judged j
    )
    SELECT array_agg(h.id ORDER BY h.id), array_agg(h.o ORDER BY h.id),
           COALESCE(array_agg(h.id ORDER BY h.id) FILTER (WHERE h.o = 'share'), ARRAY[]::uuid[])
      INTO v_out_ids, v_out, v_go
      FROM whole h;

    IF cardinality(v_go) > 0 THEN
        PERFORM public.epigraph_require_agent_scope(v_principal, v_home, 'share_publicize');
        PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
        UPDATE public.workflows w SET owner_group_id = p_group_id
         WHERE w.id = ANY(v_go) AND w.visibility::text = 'group' AND w.owner_group_id = v_home;
        GET DIAGNOSTICS v_got = ROW_COUNT;
        IF v_got <> cardinality(v_go) THEN
            RAISE EXCEPTION 'VIS04: a workflow changed while it was being shared; nothing was '
                            'changed, retry' USING ERRCODE = '40001';
        END IF;
        v_unread := EXISTS (
                SELECT 1 FROM public.workflows w
                 WHERE NOT w.id = ANY(v_rows)
                   AND w.canonical_name IN (SELECT m.canonical_name FROM public.workflows m
                                             WHERE m.id = ANY(v_go)))
            OR EXISTS (
                SELECT 1 FROM public.epigraph_workflow_plan_claims(v_go) p
                  JOIN public.claims c ON c.id = p.claim_id
                 WHERE NOT p.is_operation AND c.visibility::text = 'group'
                   AND c.owner_group_id IS DISTINCT FROM p_group_id
                   AND c.owner_group_id IS DISTINCT FROM v_home
                   AND NOT c.owner_group_id = ANY(v_readable));
        -- Which records moved: the undo refuses once there is another.
        SELECT COALESCE(array_agg(b.id ORDER BY b.id), ARRAY[]::uuid[]) INTO v_runs
          FROM public.behavioral_executions b
         WHERE b.workflow_id = ANY(v_go) AND NOT b.reporter_owned;
        SELECT COALESCE(array_agg(r.id ORDER BY r.id), ARRAY[]::uuid[]) INTO v_reports
          FROM public.workflow_outcome_reports r
         WHERE r.workflow_id = ANY(v_go) AND NOT r.reporter_owned;
        -- And which links the rows had, of those the sharer reads.
        SELECT COALESCE(array_agg(e.id ORDER BY e.id), ARRAY[]::uuid[]) INTO v_links
          FROM public.edges e
         WHERE ((e.source_type = 'workflow' AND e.source_id = ANY(v_go))
                OR (e.target_type = 'workflow' AND e.target_id = ANY(v_go)))
           AND (e.visibility::text = 'public'
                OR (e.owner_group_id = ANY(v_readable)
                    AND (e.co_owner_group_id IS NULL OR e.co_owner_group_id = ANY(v_readable))));
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('workflow.shared_with_team', v_principal, true,
                jsonb_build_object('workflow_ids', to_jsonb(v_go),
                                   'from_group_id', v_home, 'to_group_id', p_group_id,
                                   'reason', p_reason,
                                   'records_moved', cardinality(v_runs) + cardinality(v_reports),
                                   'run_record_ids', to_jsonb(v_runs),
                                   'outcome_report_ids', to_jsonb(v_reports),
                                   'link_ids', to_jsonb(v_links),
                                   'migration', 524, 'session_user', session_user::text));
        PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);
    END IF;

    RETURN QUERY
        SELECT w.id, w.canonical_name::text, w.generation::integer,
               CASE WHEN u.o = 'share' THEN 'shared' ELSE u.o END,
               CASE WHEN u.o = 'refused_plan_behind' THEN ARRAY(
                    SELECT p.claim_id FROM public.epigraph_workflow_plan_claims(ARRAY[w.id]) p
                      JOIN public.claims c ON c.id = p.claim_id
                     WHERE NOT p.is_operation AND c.visibility::text = 'group'
                       AND c.owner_group_id IS DISTINCT FROM p_group_id
                       AND (c.owner_group_id = v_home OR c.owner_group_id = ANY(v_readable))
                     ORDER BY p.claim_id) ELSE ARRAY[]::uuid[] END,
               CASE WHEN u.o = 'share' THEN
                    (SELECT count(*) FROM public.behavioral_executions b
                      WHERE b.workflow_id = w.id AND NOT b.reporter_owned)
                  + (SELECT count(*) FROM public.workflow_outcome_reports r
                      WHERE r.workflow_id = w.id AND NOT r.reporter_owned)
                    ELSE 0 END,
               v_unread
          FROM unnest(v_out_ids, v_out) AS u(id, o)
          JOIN public.workflows w ON w.id = u.id
        UNION ALL
        SELECT i.id, NULL::text, NULL::integer, 'not_found', ARRAY[]::uuid[], 0::bigint,
               false
          FROM unnest(v_ids) AS i(id) WHERE NOT i.id = ANY(v_rows)
         ORDER BY 2, 3, 1;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_share_workflow_rows(uuid[], uuid, text) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_share_workflow_rows(uuid[], uuid, text) IS
    'Migration 524: moves the rows of whole workflow lineages from the caller''s home group into '
    'a team, once the team can read every plan claim. Same gate as epigraph_share_claims_with_team; '
    'one workflow.shared_with_team audit row. A lineage that may not move is answered with the '
    'reason and left as it was.';

-- ===================================================================
-- 3. AND COME BACK WITH IT
-- ===================================================================

CREATE FUNCTION public.epigraph_return_workflow_rows(p_workflow_ids uuid[], p_reason text)
RETURNS TABLE (workflow_id uuid, canonical_name text, generation integer, outcome text,
               claims_behind uuid[], records_moved bigint, records_since bigint,
               records_since_ids uuid[], parts_unread boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_home uuid;
    v_registered boolean;
    v_window interval;
    v_trusted_from timestamptz;
    v_ids uuid[];
    v_rows uuid[];
    v_away uuid[];
    v_all bigint;
    v_got bigint;
    v_out_ids uuid[];
    v_out text[];
    v_go uuid[];
    v_out_since bigint[];
    v_out_named jsonb[];
    v_unread boolean := false;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: taking a workflow back needs an authenticated principal; '
                        'nothing was changed' USING ERRCODE = '42501';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_workflow_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500
       OR p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: taking a workflow back needs 1 to 500 workflow ids and a '
                        'non-empty reason; nothing was changed' USING ERRCODE = '22023';
    END IF;
    v_registered := public.epigraph_is_human_operator(v_principal);
    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;
    SELECT s.undo_window, s.audit_trusted_from INTO v_window, v_trusted_from
      FROM public.share_settings s WHERE s.singleton;
    v_window := COALESCE(v_window, interval '0');
    v_trusted_from := COALESCE(v_trusted_from, 'infinity'::timestamptz);

    SELECT array_agg(w.id ORDER BY w.id) INTO v_rows
      FROM public.workflows w
     WHERE (w.visibility::text = 'public' OR w.owner_group_id = ANY(v_readable))
       AND w.canonical_name IN (
             SELECT n.canonical_name FROM public.workflows n
              WHERE n.id = ANY(v_ids)
                AND (n.visibility::text = 'public' OR n.owner_group_id = ANY(v_readable)));
    v_rows := COALESCE(v_rows, ARRAY[]::uuid[]);

    SELECT count(*) INTO v_all FROM public.workflows w
     WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
       AND w.owner_group_id IS DISTINCT FROM v_home;
    SELECT array_agg(l.id ORDER BY l.id) INTO v_away FROM (
        SELECT w.id FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
           AND w.owner_group_id IS DISTINCT FROM v_home
         ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
    v_away := COALESCE(v_away, ARRAY[]::uuid[]);
    IF v_all <> cardinality(v_away) THEN
        RAISE EXCEPTION 'VIS04: a workflow changed while it was being taken back; nothing was '
                        'changed, retry' USING ERRCODE = '40001';
    END IF;
    IF v_registered AND cardinality(v_away) > 0 THEN
        WITH far AS MATERIALIZED (
            SELECT e.target_id AS id FROM public.edges e
             WHERE e.source_type = 'workflow' AND e.source_id = ANY(v_away)
               AND e.target_type = 'claim'
            UNION
            SELECT e.source_id FROM public.edges e
             WHERE e.target_type = 'workflow' AND e.target_id = ANY(v_away)
               AND e.source_type = 'claim'
            UNION
            SELECT p.claim_id FROM public.epigraph_workflow_plan_claims(v_away) p
        ), held AS MATERIALIZED (
            SELECT c.id FROM public.claims c
             WHERE c.id IN (SELECT far.id FROM far) AND c.visibility::text = 'group'
             ORDER BY c.id FOR NO KEY UPDATE SKIP LOCKED
        )
        SELECT (SELECT count(*) FROM public.claims c
                 WHERE c.id IN (SELECT far.id FROM far) AND c.visibility::text = 'group'),
               (SELECT count(*) FROM held)
          INTO v_all, v_got;
        IF v_all <> v_got THEN
            RAISE EXCEPTION 'VIS04: a claim of the workflow changed while it was being taken '
                            'back; nothing was changed, retry' USING ERRCODE = '40001';
        END IF;
    END IF;

    WITH act AS MATERIALIZED (
        -- The latest move of each row, when it is the caller's own share out
        -- of this home group into the group that owns the row now.
        SELECT w.id, w.canonical_name AS cn, w.visibility::text AS vis, w.owner_group_id AS own,
               l.created_at AS at,
               CASE WHEN jsonb_typeof(l.details -> 'run_record_ids') = 'array'
                     AND jsonb_typeof(l.details -> 'outcome_report_ids') = 'array'
                     AND jsonb_typeof(l.details -> 'link_ids') = 'array'
                    THEN l.details END AS listed
          FROM public.workflows w
          LEFT JOIN LATERAL (
               SELECT e.* FROM (
                    SELECT s.event_type, s.agent_id, s.created_at, s.details
                      FROM public.security_events s
                     WHERE s.event_type IN ('workflow.shared_with_team',
                                            'workflow.returned_from_team')
                       AND s.success AND s.created_at >= v_trusted_from
                       AND s.created_at <= pg_catalog.now()
                       AND (s.details -> 'workflow_ids') @> pg_catalog.jsonb_build_array(w.id)
                     ORDER BY s.created_at DESC, s.id LIMIT 1) e
                WHERE e.event_type = 'workflow.shared_with_team'
                  AND e.agent_id = v_principal
                  AND (e.details ->> 'to_group_id') = w.owner_group_id::text
                  AND (e.details ->> 'from_group_id') = v_home::text) l ON true
         WHERE w.id = ANY(v_rows)
    ), known AS MATERIALIZED (
        SELECT a.id AS wid, x.rid
          FROM act a, LATERAL (
               SELECT jsonb_array_elements_text(a.listed -> 'run_record_ids')
               UNION ALL
               SELECT jsonb_array_elements_text(a.listed -> 'outcome_report_ids')) x(rid)
    ), since AS MATERIALIZED (
        -- The records that would go home with the row and did not come with it.
        SELECT x.wid, count(*) AS n,
               COALESCE(jsonb_agg(x.rid ORDER BY x.rid) FILTER (WHERE x.readable AND x.nth <= 100),
                        '[]'::jsonb) AS named
          FROM (SELECT o.wid, o.rid, o.readable,
                       row_number() OVER (PARTITION BY o.wid, o.readable ORDER BY o.rid) AS nth
                  FROM (SELECT b.workflow_id AS wid, b.id::text AS rid,
                               b.visibility::text = 'public'
                               OR b.owner_group_id = ANY(v_readable) AS readable
                          FROM public.behavioral_executions b
                         WHERE b.workflow_id = ANY(v_away) AND NOT b.reporter_owned
                        UNION ALL
                        SELECT r.workflow_id, r.id::text,
                               r.visibility::text = 'public'
                               OR r.owner_group_id = ANY(v_readable)
                          FROM public.workflow_outcome_reports r
                         WHERE r.workflow_id = ANY(v_away) AND NOT r.reporter_owned) o
                 WHERE NOT EXISTS (SELECT 1 FROM known k
                                    WHERE k.wid = o.wid AND k.rid = o.rid)) x
         GROUP BY x.wid
    ), away AS (
        SELECT a.*, public.epigraph_narrowing_readers_losing(false, a.own, v_home) AS losing
          FROM act a WHERE a.id = ANY(v_away) AND v_registered AND v_home IS NOT NULL
    ), judged AS (
        SELECT a.id, a.cn,
               CASE
                 WHEN NOT a.id = ANY(v_away) THEN 'already_there'
                 WHEN v_registered IS NOT TRUE THEN 'refused_undo_not_human'
                 WHEN v_home IS NULL THEN 'refused_no_home'
                 -- A generation the team holds that this share did not move
                 -- was added there: somebody built on the plan.
                 WHEN a.at IS NULL AND EXISTS (
                        SELECT 1 FROM act k
                         WHERE k.cn = a.cn AND k.own = a.own AND k.at IS NOT NULL)
                   THEN 'refused_built_on'
                 WHEN a.at IS NULL THEN 'refused_not_own'
                 WHEN y.losing > 0 AND a.at < pg_catalog.now() - v_window
                   THEN 'refused_readers_losing'
                 WHEN a.listed IS NULL THEN 'refused_records_unknown'
                 WHEN n.n > 0 THEN 'refused_records_since'
                 WHEN EXISTS (
                        SELECT 1 FROM public.workflow_outcome_reports r
                         WHERE r.workflow_id = a.id AND r.created_at >= a.at
                           AND r.reporter_owned)
                   OR EXISTS (
                        SELECT 1 FROM public.behavioral_executions b
                         WHERE b.workflow_id = a.id AND b.created_at >= a.at
                           AND b.reporter_owned)
                   OR EXISTS (
                        SELECT 1 FROM public.edges e
                         WHERE ((e.source_type = 'workflow' AND e.source_id = a.id)
                                OR (e.target_type = 'workflow' AND e.target_id = a.id))
                           -- `created_at` is when the link's transaction
                           -- began, which may be before the share.
                           AND NOT (a.listed -> 'link_ids')
                                   @> pg_catalog.to_jsonb(e.id::text)
                           AND (e.created_at >= a.at
                                OR e.visibility::text = 'public'
                                OR (e.owner_group_id = ANY(v_readable)
                                    AND (e.co_owner_group_id IS NULL
                                         OR e.co_owner_group_id = ANY(v_readable))))
                           AND (e.signer_id IS NULL
                                OR NOT public.epigraph_reads_group(e.signer_id, v_home)))
                   THEN 'refused_built_on'
                 WHEN EXISTS (SELECT 1 FROM public.edge_encryption x
                                JOIN public.edges e ON e.id = x.edge_id
                               WHERE (e.source_type = 'workflow' AND e.source_id = a.id)
                                  OR (e.target_type = 'workflow' AND e.target_id = a.id))
                   THEN 'refused_sealed_edge'
                 WHEN EXISTS (
                        SELECT 1 FROM public.epigraph_workflow_plan_claims(ARRAY[a.id]) p
                          JOIN public.claims c ON c.id = p.claim_id
                         WHERE NOT p.is_operation AND c.visibility::text = 'group'
                           AND c.owner_group_id IS DISTINCT FROM v_home
                           AND c.owner_group_id = ANY(v_readable))
                   THEN 'refused_plan_behind'
                 ELSE 'return'
               END AS o, n.n, n.named
          FROM act a LEFT JOIN away y ON y.id = a.id LEFT JOIN since n ON n.wid = a.id
    ), whole AS (
        SELECT j.id,
               CASE WHEN j.o = 'return'
                         AND EXISTS (SELECT 1 FROM judged k
                                      WHERE k.cn = j.cn
                                        AND k.o NOT IN ('return', 'already_there'))
                    THEN 'refused_generation_behind' ELSE j.o END AS o,
               j.n, j.named
          FROM judged j
    )
    SELECT array_agg(h.id ORDER BY h.id), array_agg(h.o ORDER BY h.id),
           COALESCE(array_agg(h.id ORDER BY h.id) FILTER (WHERE h.o = 'return'), ARRAY[]::uuid[]),
           array_agg(h.n ORDER BY h.id), array_agg(h.named ORDER BY h.id)
      INTO v_out_ids, v_out, v_go, v_out_since, v_out_named
      FROM whole h;

    IF cardinality(v_go) > 0 THEN
        PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
        UPDATE public.workflows w SET owner_group_id = v_home
         WHERE w.id = ANY(v_go) AND w.visibility::text = 'group';
        GET DIAGNOSTICS v_got = ROW_COUNT;
        IF v_got <> cardinality(v_go) THEN
            RAISE EXCEPTION 'VIS04: a workflow changed while it was being taken back; nothing '
                            'was changed, retry' USING ERRCODE = '40001';
        END IF;
        v_unread := EXISTS (
                SELECT 1 FROM public.workflows w
                 WHERE NOT w.id = ANY(v_rows)
                   AND w.canonical_name IN (SELECT m.canonical_name FROM public.workflows m
                                             WHERE m.id = ANY(v_go)))
            OR EXISTS (
                SELECT 1 FROM public.epigraph_workflow_plan_claims(v_go) p
                  JOIN public.claims c ON c.id = p.claim_id
                 WHERE NOT p.is_operation AND c.visibility::text = 'group'
                   AND c.owner_group_id IS DISTINCT FROM v_home
                   AND NOT c.owner_group_id = ANY(v_readable));
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('workflow.returned_from_team', v_principal, true,
                jsonb_build_object('workflow_ids', to_jsonb(v_go), 'to_group_id', v_home,
                                   'reason', p_reason, 'migration', 524,
                                   'session_user', session_user::text));
        PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);
    END IF;

    RETURN QUERY
        SELECT w.id, w.canonical_name::text, w.generation::integer,
               CASE WHEN u.o = 'return' THEN 'returned' ELSE u.o END,
               CASE WHEN u.o = 'refused_plan_behind' THEN ARRAY(
                    SELECT p.claim_id FROM public.epigraph_workflow_plan_claims(ARRAY[w.id]) p
                      JOIN public.claims c ON c.id = p.claim_id
                     WHERE NOT p.is_operation AND c.visibility::text = 'group'
                       AND c.owner_group_id IS DISTINCT FROM v_home
                       AND c.owner_group_id = ANY(v_readable)
                     ORDER BY p.claim_id) ELSE ARRAY[]::uuid[] END,
               CASE WHEN u.o = 'return' THEN
                    (SELECT count(*) FROM public.behavioral_executions b
                      WHERE b.workflow_id = w.id AND NOT b.reporter_owned)
                  + (SELECT count(*) FROM public.workflow_outcome_reports r
                      WHERE r.workflow_id = w.id AND NOT r.reporter_owned)
                    ELSE 0 END,
               CASE WHEN u.o = 'refused_records_since' THEN u.n ELSE 0 END,
               CASE WHEN u.o = 'refused_records_since' THEN ARRAY(
                    SELECT x::uuid FROM jsonb_array_elements_text(u.named) x ORDER BY 1)
                    ELSE ARRAY[]::uuid[] END,
               v_unread
          FROM unnest(v_out_ids, v_out, v_out_since, v_out_named) AS u(id, o, n, named)
          JOIN public.workflows w ON w.id = u.id
        UNION ALL
        SELECT i.id, NULL::text, NULL::integer, 'not_found', ARRAY[]::uuid[], 0::bigint,
               0::bigint, ARRAY[]::uuid[], false
          FROM unnest(v_ids) AS i(id) WHERE NOT i.id = ANY(v_rows)
         ORDER BY 2, 3, 1;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_return_workflow_rows(uuid[], text) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_return_workflow_rows(uuid[], text) IS
    'Migration 524: takes back the caller''s own epigraph_share_workflow_rows, whole lineages, '
    'inside share_settings.undo_window (or when no reader loses them), while no generation, step '
    'or link was added that the home group did not itself sign, and it has no run record or '
    'outcome report the share did not list; one workflow.returned_from_team audit row.';

-- ===================================================================
-- 4. THE AUDIT ROWS ARE THE DEFINERS' (396 section 2's rule)
-- ===================================================================

CREATE POLICY security_events_workflow_share_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(btrim(event_type)) NOT IN ('workflow.shared_with_team',
                                         'workflow.returned_from_team')
        OR ((SELECT public.epigraph_bypass()) AND created_at = pg_catalog.now())
        OR ((SELECT public.epigraph_definer_bypass()) AND created_at = pg_catalog.now()));

-- ===================================================================
-- 5. OWNERSHIP AND GRANTS
-- ===================================================================

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_workflow_plan_claims(uuid[]) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_share_workflow_rows(uuid[], uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_return_workflow_rows(uuid[], text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 524 bodies stay '
                     'owned by the migrating role. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_workflow_plan_claims(uuid[]) '
                'TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_share_workflow_rows(uuid[], uuid, '
                'text) TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_return_workflow_rows(uuid[], text) '
                'TO epigraph_app';
    END IF;
END $$;
