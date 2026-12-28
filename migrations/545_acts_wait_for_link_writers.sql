-- 545_acts_wait_for_link_writers.sql: publicizing, sharing and taking back lock the
-- claims they move against the links being written to them, before anything else, and
-- give way to a writer they would wait for in a circle.
--
-- WHY. 544 makes a change of a claim's audience wait for the open links to it, in a
-- trigger on the row. The acts lock their claims first (206, 479), but in the mode an
-- ordinary update takes, which a link writer's lock does not stop. An act that got it
-- would then wait, in the trigger, for a writer which waits for the act as soon as it
-- writes the claim's belief: a deadlock, and a long ingest can be the one that is
-- ended. So the acts take the strong lock up front.
--
-- HOW (`epigraph_lock_claims_for_audience_change`). The claims in id order: those that
-- move `FOR UPDATE`, those only read next to them `FOR NO KEY UPDATE`, as before. It
-- asks for each again and again and never waits inside the statement: `FOR UPDATE` waits
-- for one link writer after another, which no `lock_timeout` ends. All of it in turns,
-- each a subtransaction of at most 400 ms: a turn that does not get every lock gives
-- back those it got. That is less than `deadlock_timeout` (1 s by
-- default), so a writer that needs one of them is never ended by the database for it.
-- After 5 s, or the session's own `lock_timeout` when that is shorter, the act is
-- refused with a sentence that says to retry (`VIS04`, 40001) and nothing is changed.
-- Before this an act passed next to an open transaction that had attached something to
-- its claim; now it waits for it.
--
-- PLANS (`epigraph_lock_workflows_for_audience_change`). An act on claims locks the
-- `workflows` rows of the plans that run them first. It did so through 237's function,
-- which 544 weakens for the plan edits, so the acts have their own: the rows the session
-- reads, `FOR UPDATE`, in the same turns and with the same limit. The rows are then held
-- before any claim, as a link writer takes them. 524's two functions look at rows they
-- expect to be free; they try for up to 1 s instead of once.
--
-- TAKING BACK (`epigraph_lock_claims_for_narrowing`). A take-back that hides author
-- records locks the table `edges` against writers (516). When there are such records,
-- that lock and the ones 516 takes before it are taken in the same turn, ahead of the
-- claims: a writer waiting inside its INSERT for a claim already holds the table. Only
-- claims the caller could take back are locked; any other one refuses the act.
--
-- WHAT CHANGES IN THE FIVE FUNCTIONS. Only the statements that lock:
-- `epigraph_lock_claims_for_share` (479), `epigraph_publicize_claims` (482),
-- `epigraph_narrow_claims` (516), `epigraph_share_workflow_rows` and
-- `epigraph_return_workflow_rows` (524). Each definition is read, that statement replaced and
-- the result compared with the expected one, as 478 does; owner, ACL and comment stay.
--
-- GUARD: refuses (55000) over any other body of the five. A later migration that
-- re-states one of them starts from the body this file leaves.
--
-- DEPLOY: after 544, in the same run; BEFORE the binaries, whose shares,
-- take-backs and privatization batches call the lock functions. An older binary runs unchanged on it.
-- UNDO: `docs/runbooks/545-undo.sql`, before `544-undo.sql` and the undo of any of the
-- five; roll the binaries back first.
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regprocedure('public.epigraph_lock_edge_ends(uuid, text, uuid, text)') IS NULL THEN
        RAISE EXCEPTION '545: apply 544 first; nothing was changed' USING ERRCODE = '55000';
    END IF;
END $$;

-- `p_author_groups`: not NULL when the act hides author records; the groups whose
-- epochs 516 locks.
CREATE FUNCTION public.epigraph_lock_claims_for_audience_change(
    p_claims uuid[], p_moving uuid[], p_author_groups uuid[] DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_was text := pg_catalog.current_setting('lock_timeout');
    v_own integer := (SELECT s.setting::integer FROM pg_catalog.pg_settings s
                       WHERE s.name = 'lock_timeout');
    v_until timestamptz;
    v_turn timestamptz;
    v_id uuid;
BEGIN
    IF COALESCE(cardinality(p_claims), 0) = 0 THEN
        RETURN;
    END IF;
    v_until := pg_catalog.clock_timestamp()
        + CASE WHEN v_own > 0 THEN LEAST(v_own, 5000) ELSE 5000 END * interval '1 millisecond';
    LOOP
        -- One turn: what it has locked goes with its subtransaction when it fails.
        BEGIN
            v_turn := LEAST(v_until, pg_catalog.clock_timestamp() + interval '400 milliseconds');
            IF p_author_groups IS NOT NULL THEN
                -- As 516 takes them. A row lock is asked for, a table lock is one wait.
                FOR v_id IN SELECT s.owner_group_id FROM public.readable_set_epochs s
                             WHERE s.owner_group_id = ANY (p_author_groups)
                             ORDER BY s.owner_group_id LOOP
                    LOOP
                        PERFORM 1 FROM public.readable_set_epochs s
                          WHERE s.owner_group_id = v_id FOR NO KEY UPDATE SKIP LOCKED;
                        EXIT WHEN FOUND;
                        IF pg_catalog.clock_timestamp() >= v_turn THEN
                            RAISE lock_not_available;
                        END IF;
                        PERFORM pg_catalog.pg_sleep(0.005);
                    END LOOP;
                END LOOP;
                PERFORM pg_catalog.set_config('lock_timeout', '400ms', true);
                LOCK TABLE public.edges IN SHARE ROW EXCLUSIVE MODE;
                PERFORM pg_catalog.set_config('lock_timeout', v_was, true);
                v_turn := pg_catalog.clock_timestamp() + interval '400 milliseconds';
            END IF;
            FOR v_id IN SELECT c.id FROM public.claims c
                         WHERE c.id = ANY (p_claims) ORDER BY c.id LOOP
                LOOP
                    IF v_id = ANY (p_moving) THEN
                        PERFORM 1 FROM public.claims c WHERE c.id = v_id FOR UPDATE SKIP LOCKED;
                    ELSE
                        PERFORM 1 FROM public.claims c
                          WHERE c.id = v_id FOR NO KEY UPDATE SKIP LOCKED;
                    END IF;
                    EXIT WHEN FOUND;
                    IF pg_catalog.clock_timestamp() >= v_turn THEN
                        -- Raises when it is busy; no row: deleted, or not the session's.
                        PERFORM 1 FROM public.claims c
                          WHERE c.id = v_id FOR NO KEY UPDATE NOWAIT;
                        EXIT WHEN NOT FOUND;
                        RAISE lock_not_available;
                    END IF;
                    PERFORM pg_catalog.pg_sleep(0.005);
                END LOOP;
            END LOOP;
            RETURN;
        EXCEPTION WHEN lock_not_available THEN
            IF pg_catalog.clock_timestamp() >= v_until THEN
                IF p_author_groups IS NOT NULL THEN
                    RAISE EXCEPTION 'AGM12: other writes are using the author records of these '
                                    'claims; nothing was changed, retry'
                        USING ERRCODE = '40001';
                END IF;
                RAISE EXCEPTION 'VIS04: other writes are using these claims or links to them; '
                                'nothing was changed, retry'
                    USING ERRCODE = '40001';
            END IF;
        END;
        PERFORM pg_catalog.pg_sleep(0.02);
    END LOOP;
END $$;
COMMENT ON FUNCTION public.epigraph_lock_claims_for_audience_change(
    uuid[], uuid[], uuid[]) IS
    'Migration 545: the locks of an act that changes who reads claims, all or none, in short '
    'turns.';

-- DEFINER, as 237's: row security lets a session lock only the rows it may update, and an
-- act also has to wait for the plans of others that run its claims. It locks what the
-- session reads and answers nothing about the rest.
CREATE FUNCTION public.epigraph_lock_workflows_for_audience_change(p_workflows uuid[])
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_own integer := (SELECT s.setting::integer FROM pg_catalog.pg_settings s
                       WHERE s.name = 'lock_timeout');
    v_until timestamptz := pg_catalog.clock_timestamp()
        + CASE WHEN v_own > 0 THEN LEAST(v_own, 5000) ELSE 5000 END * interval '1 millisecond';
    v_turn timestamptz;
    v_id uuid;
BEGIN
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'WFO01: an elevated session writes no workflow row'
            USING ERRCODE = '42501';
    END IF;
    LOOP
        BEGIN
            v_turn := LEAST(v_until, pg_catalog.clock_timestamp() + interval '400 milliseconds');
            FOR v_id IN SELECT w.id FROM public.workflows w
                         WHERE w.id = ANY (p_workflows)
                           AND (public.epigraph_bypass()
                                OR w.visibility = 'public'
                                OR w.owner_group_id
                                   = ANY (public.epigraph_session_groups()::uuid[]))
                         ORDER BY w.id LOOP
                LOOP
                    PERFORM 1 FROM public.workflows w WHERE w.id = v_id FOR UPDATE SKIP LOCKED;
                    EXIT WHEN FOUND;
                    IF pg_catalog.clock_timestamp() >= v_turn THEN
                        PERFORM 1 FROM public.workflows w WHERE w.id = v_id FOR UPDATE NOWAIT;
                        EXIT;
                    END IF;
                    PERFORM pg_catalog.pg_sleep(0.005);
                END LOOP;
            END LOOP;
            RETURN;
        EXCEPTION WHEN lock_not_available THEN
            IF pg_catalog.clock_timestamp() >= v_until THEN
                RAISE EXCEPTION 'VIS04: other writes are using these claims or links to them; '
                                'nothing was changed, retry'
                    USING ERRCODE = '40001';
            END IF;
        END;
        PERFORM pg_catalog.pg_sleep(0.02);
    END LOOP;
END $$;
COMMENT ON FUNCTION public.epigraph_lock_workflows_for_audience_change(uuid[]) IS
    'Migration 545: the plan rows an act on their claims takes first, all or none, in short '
    'turns; the rows the session reads.';

CREATE FUNCTION public.epigraph_lock_claims_for_narrowing(
    p_claims uuid[], p_to text, p_readable uuid[], p_home uuid, p_person boolean)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_claims uuid[];
    v_from uuid[];
    v_to uuid[];
    v_groups uuid[];
    v_principal CONSTANT uuid := public.epigraph_principal_id();
BEGIN
    -- What the caller could move (455): their own claims, and those they published or
    -- shared themselves inside the undo window. One claim beyond that refuses the whole
    -- act, so it is not waited for, nor kept from anybody.
    SELECT array_agg(c.id), array_agg(c.owner_group_id),
           array_agg(CASE WHEN p_to = 'private' THEN COALESCE(p_home, c.owner_group_id)
                          ELSE c.owner_group_id END)
      INTO v_claims, v_from, v_to
      FROM public.claims c
     WHERE c.id = ANY (p_claims)
       AND (c.visibility::text = 'public' OR c.owner_group_id = ANY (p_readable))
       AND p_person
       AND (c.agent_id = v_principal
            OR public.epigraph_human_of(c.agent_id, false) = v_principal
            OR EXISTS (
                SELECT 1 FROM public.security_events e
                 WHERE e.agent_id = v_principal
                   AND e.success
                   AND e.created_at >= pg_catalog.now()
                       - (SELECT s.undo_window FROM public.share_settings s WHERE s.singleton)
                   AND e.event_type = CASE WHEN p_to = 'group' THEN 'claim.publicized'
                                           ELSE 'claim.shared_with_team' END
                   AND (e.details -> 'claim_ids') @> pg_catalog.jsonb_build_array(c.id)));
    -- Only a person's take-back can move anything (455), so nobody else's locks the
    -- table. 516 asks the same question again once the claims are held.
    IF p_person AND NOT public.epigraph_narrowing_rehearsed()
       AND EXISTS (SELECT 1 FROM public.epigraph_author_take_back_candidates(
                              v_claims, v_from, v_to, p_to) a WHERE a.stays IS NULL) THEN
        v_groups := v_from || v_to || '00000000-0000-0000-0000-000000000000'::uuid;
    END IF;
    PERFORM public.epigraph_lock_claims_for_audience_change(
        v_claims, v_claims, p_author_groups => v_groups);
END $$;
COMMENT ON FUNCTION public.epigraph_lock_claims_for_narrowing(
    uuid[], text, uuid[], uuid, boolean) IS
    'Migration 545: the locks epigraph_narrow_claims takes before it reads its claims, on those '
    'its caller could take back.';

DO $do$
DECLARE
    r record;
    v_md5 text;
    v_def text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])',
         '0e8f3946cfb741cdf1932833f794e9f7', 'd5d5749499fa79806f91f8aad58592f7'),
        ('public.epigraph_publicize_claims(uuid[], text)',
         'e47dfb11e4beefc1ba40992450049900', 'e56658690b41d6a880ead9917acd280d'),
        ('public.epigraph_narrow_claims(uuid[], text, text)',
         'c8f39f660cd2c3c723464f3294e7722e', '2394cc5571ce455f900d876ab4d6cf2b'),
        ('public.epigraph_share_workflow_rows(uuid[], uuid, text)',
         '1ee5c40a372a6acaa82f0f8d42fb1cf1', 'ed0566993820f74bea75602615b80a8c'),
        ('public.epigraph_return_workflow_rows(uuid[], text)',
         '5108e4b4b4e4a1eeb6f8dedabebedc6f', '2f82ce88aae84151144b1c808be7f46a')) x(fn, was, becomes)
    LOOP
        SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure(r.fn);
        IF v_md5 IS DISTINCT FROM r.was THEN
            RAISE EXCEPTION '545: % (prosrc md5 %) is not the body this file edits; edit the present body in a later '
                            'migration instead. Nothing was changed', r.fn, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    -- epigraph_lock_claims_for_share
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])'));
    v_def := replace(v_def, $old$            PERFORM 1 FROM public.claims c
              WHERE c.id = ANY(v_need) ORDER BY c.id FOR NO KEY UPDATE;
$old$, $new$            -- 545: what moves, against the links being written to it.
            PERFORM public.epigraph_lock_claims_for_audience_change(v_need, ARRAY(
                SELECT c.id FROM public.claims c
                 WHERE c.id = ANY(v_need)
                   AND c.visibility::text = 'group' AND c.owner_group_id = v_home));
$new$);
    v_def := replace(v_def, $old$            SELECT count(*) INTO v_locked FROM (
                SELECT 1 FROM public.claims c
                 WHERE c.id = ANY(v_need) ORDER BY c.id FOR NO KEY UPDATE SKIP LOCKED) l;
$old$, $new$            SELECT (SELECT count(*) FROM (
                       SELECT 1 FROM public.claims c
                        WHERE c.id = ANY(v_need)
                          AND c.visibility::text = 'group' AND c.owner_group_id = v_home
                        ORDER BY c.id FOR UPDATE SKIP LOCKED) m)
                 + (SELECT count(*) FROM (
                       SELECT 1 FROM public.claims c
                        WHERE c.id = ANY(v_need)
                          AND NOT (c.visibility::text = 'group' AND c.owner_group_id = v_home)
                        ORDER BY c.id FOR NO KEY UPDATE SKIP LOCKED) o)
              INTO v_locked;
$new$);
    EXECUTE v_def;
    -- epigraph_publicize_claims
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_publicize_claims(uuid[], text)'));
    v_def := replace(v_def, $old$    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
        AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[]))
      ORDER BY c.id FOR NO KEY UPDATE;
$old$, $new$    -- 545: against the links being written to them too.
    v_todo := ARRAY(SELECT c.id FROM public.claims c
                     WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
                       AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])));
    PERFORM public.epigraph_lock_claims_for_audience_change(v_todo, v_todo);
$new$);
    EXECUTE v_def;
    -- epigraph_narrow_claims
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)'));
    v_def := replace(v_def, $old$    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids)
        AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable))
      ORDER BY c.id FOR NO KEY UPDATE;
$old$, $new$    -- 545: against the links being written to them too.
    PERFORM public.epigraph_lock_claims_for_narrowing(v_ids, p_to, v_readable, v_home, v_person);
$new$);
    EXECUTE v_def;
    -- epigraph_share_workflow_rows
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_share_workflow_rows(uuid[], uuid, text)'));
    v_def := replace(v_def, $old$    SELECT count(*) INTO v_all FROM public.workflows w
     WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home;
    SELECT array_agg(l.id ORDER BY l.id) INTO v_mine FROM (
        SELECT w.id FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home
         ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
    v_mine := COALESCE(v_mine, ARRAY[]::uuid[]);
$old$, $new$    -- 545: a link to one of them may be being written; that is short.
    FOR v_try IN 1..40 LOOP
        SELECT count(*) INTO v_all FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home;
        SELECT array_agg(l.id ORDER BY l.id) INTO v_mine FROM (
            SELECT w.id FROM public.workflows w
             WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home
             ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
        v_mine := COALESCE(v_mine, ARRAY[]::uuid[]);
        EXIT WHEN v_all = cardinality(v_mine);
        PERFORM pg_catalog.pg_sleep(0.025);
    END LOOP;
$new$);
    EXECUTE v_def;
    -- epigraph_return_workflow_rows
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)'));
    v_def := replace(v_def, $old$    SELECT count(*) INTO v_all FROM public.workflows w
     WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
       AND w.owner_group_id IS DISTINCT FROM v_home;
    SELECT array_agg(l.id ORDER BY l.id) INTO v_away FROM (
        SELECT w.id FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
           AND w.owner_group_id IS DISTINCT FROM v_home
         ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
    v_away := COALESCE(v_away, ARRAY[]::uuid[]);
$old$, $new$    -- 545: a link to one of them may be being written; that is short.
    FOR v_try IN 1..40 LOOP
        SELECT count(*) INTO v_all FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
           AND w.owner_group_id IS DISTINCT FROM v_home;
        SELECT array_agg(l.id ORDER BY l.id) INTO v_away FROM (
            SELECT w.id FROM public.workflows w
             WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
               AND w.owner_group_id IS DISTINCT FROM v_home
             ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
        v_away := COALESCE(v_away, ARRAY[]::uuid[]);
        EXIT WHEN v_all = cardinality(v_away);
        PERFORM pg_catalog.pg_sleep(0.025);
    END LOOP;
$new$);
    EXECUTE v_def;

    IF (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])')) IS DISTINCT FROM 'd5d5749499fa79806f91f8aad58592f7'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_publicize_claims(uuid[], text)')) IS DISTINCT FROM 'e56658690b41d6a880ead9917acd280d'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)')) IS DISTINCT FROM '2394cc5571ce455f900d876ab4d6cf2b'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_share_workflow_rows(uuid[], uuid, text)')) IS DISTINCT FROM 'ed0566993820f74bea75602615b80a8c'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)')) IS DISTINCT FROM '2f82ce88aae84151144b1c808be7f46a' THEN
        RAISE EXCEPTION '545: an edited body is not the expected one; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $do$;

DO $$
DECLARE f text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        FOREACH f IN ARRAY ARRAY[
        'public.epigraph_lock_claims_for_audience_change(uuid[], uuid[], uuid[])',
        'public.epigraph_lock_workflows_for_audience_change(uuid[])',
        'public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)'] LOOP
            EXECUTE format('ALTER FUNCTION %s OWNER TO epigraph_maintenance', f);
        END LOOP;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the new functions '
                     'stay owned by the migration runner.';
    END IF;
    FOREACH f IN ARRAY ARRAY[
        'public.epigraph_lock_claims_for_audience_change(uuid[], uuid[], uuid[])',
        'public.epigraph_lock_workflows_for_audience_change(uuid[])',
        'public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)'] LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f);
    END LOOP;
END $$;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        GRANT EXECUTE ON FUNCTION public.epigraph_lock_workflows_for_audience_change(uuid[])
            TO epigraph_app;
    END IF;
END $$;
