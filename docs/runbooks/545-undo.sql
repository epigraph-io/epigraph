-- Undo migration 545 (acts_wait_for_link_writers): put back the statements it replaced
-- in `epigraph_lock_claims_for_share` (479), `epigraph_publicize_claims` (482),
-- `epigraph_narrow_claims` (516), `epigraph_share_workflow_rows` and
-- `epigraph_return_workflow_rows` (524), and drop its six functions.
--
-- ORDER: roll the binaries back first (a share, a take-back and a privatization batch
-- call them), then this, BEFORE 544-undo.sql, 524-undo.sql,
-- 516-undo.sql, 482-undo.sql and 479-undo.sql.
--
-- WHAT IT LEAVES: every row, and 545's `_sqlx_migrations` row (re-introducing the rule
-- is a NEW migration). While 544 stands, an act and a link writer can then end in a
-- deadlock, which one of them reports as a conflict to retry.
--
-- Run on the migration (superuser) DSN. One transaction, idempotent; owners and ACLs
-- stay. PRECONDITION: each live body is 545's or already the restored one, else it
-- refuses (55000) and changes nothing.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE
    r record;
    v_md5 text;
    v_def text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])',
         'd5d5749499fa79806f91f8aad58592f7', '0e8f3946cfb741cdf1932833f794e9f7'),
        ('public.epigraph_publicize_claims(uuid[], text)',
         'e56658690b41d6a880ead9917acd280d', 'e47dfb11e4beefc1ba40992450049900'),
        ('public.epigraph_narrow_claims(uuid[], text, text)',
         'ab35a3d1e3c40a59797cb9853846f60b', 'c8f39f660cd2c3c723464f3294e7722e'),
        ('public.epigraph_share_workflow_rows(uuid[], uuid, text)',
         'ed0566993820f74bea75602615b80a8c', '1ee5c40a372a6acaa82f0f8d42fb1cf1'),
        ('public.epigraph_return_workflow_rows(uuid[], text)',
         'e229d98208e46002e7c311d1cb211645', '5108e4b4b4e4a1eeb6f8dedabebedc6f')) x(fn, was, becomes)
    LOOP
        SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure(r.fn);
        IF v_md5 IS DISTINCT FROM r.was AND v_md5 IS DISTINCT FROM r.becomes THEN
            RAISE EXCEPTION '545-undo: % (prosrc md5 %) is neither 545''s body nor the one 545 edited: a later '
                            'migration re-stated it. Undo that one first; nothing was changed', r.fn, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    -- epigraph_lock_claims_for_share
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])'));
    v_def := replace(v_def, $old$            -- 545: what moves, against the links being written to it.
            PERFORM public.epigraph_lock_claims_for_audience_change(v_need, ARRAY(
                SELECT c.id FROM public.claims c
                 WHERE c.id = ANY(v_need)
                   AND c.visibility::text = 'group' AND c.owner_group_id = v_home));
$old$, $new$            PERFORM 1 FROM public.claims c
              WHERE c.id = ANY(v_need) ORDER BY c.id FOR NO KEY UPDATE;
$new$);
    v_def := replace(v_def, $old$            SELECT (SELECT count(*) FROM (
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
$old$, $new$            SELECT count(*) INTO v_locked FROM (
                SELECT 1 FROM public.claims c
                 WHERE c.id = ANY(v_need) ORDER BY c.id FOR NO KEY UPDATE SKIP LOCKED) l;
$new$);
    EXECUTE v_def;
    -- epigraph_publicize_claims
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_publicize_claims(uuid[], text)'));
    v_def := replace(v_def, $old$    -- 545: against the links being written to them too.
    v_todo := ARRAY(SELECT c.id FROM public.claims c
                     WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
                       AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])));
    PERFORM public.epigraph_lock_claims_for_audience_change(v_todo, v_todo);
$old$, $new$    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
        AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[]))
      ORDER BY c.id FOR NO KEY UPDATE;
$new$);
    EXECUTE v_def;
    -- epigraph_narrow_claims
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)'));
    v_def := replace(v_def, $old$    v_authors uuid[];
    v_links uuid[];  -- 545
BEGIN
$old$, $new$    v_authors uuid[];
BEGIN
$new$);
    v_def := replace(v_def, $old$    -- 545: against the links being written to them too, and first the links there are.
    v_links := public.epigraph_links_before_take_back(v_ids, ARRAY[]::uuid[]);
    PERFORM public.epigraph_lock_claims_for_narrowing(v_ids, p_to, v_readable, v_home, v_person);
$old$, $new$    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids)
        AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable))
      ORDER BY c.id FOR NO KEY UPDATE;
$new$);
    v_def := replace(v_def, $old$                      AND public.epigraph_take_back_built_on(c2.id, c2.tgt, c2.ev_at, v_links)
$old$, $new$                      AND public.epigraph_narrowing_built_on(c2.id, c2.tgt, c2.ev_at)
$new$);
    v_def := replace(v_def, $old$    -- 545: the links of what follows the claims.
    PERFORM public.epigraph_meet_links_of_followers(v_todo);

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    SELECT 'claim.narrowed', v_principal, true,
$old$, $new$    INSERT INTO public.security_events (event_type, agent_id, success, details)
    SELECT 'claim.narrowed', v_principal, true,
$new$);
    EXECUTE v_def;
    -- epigraph_share_workflow_rows
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_share_workflow_rows(uuid[], uuid, text)'));
    v_def := replace(v_def, $old$    -- 545: a link to one of them may be being written; that is short.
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
$old$, $new$    SELECT count(*) INTO v_all FROM public.workflows w
     WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home;
    SELECT array_agg(l.id ORDER BY l.id) INTO v_mine FROM (
        SELECT w.id FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group' AND w.owner_group_id = v_home
         ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
    v_mine := COALESCE(v_mine, ARRAY[]::uuid[]);
$new$);
    EXECUTE v_def;
    -- epigraph_return_workflow_rows
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)'));
    v_def := replace(v_def, $old$    v_unread boolean := false;
    v_links uuid[];  -- 545
BEGIN
$old$, $new$    v_unread boolean := false;
BEGIN
$new$);
    v_def := replace(v_def, $old$    -- 545: a link to one of them may be being written; that is short. What it adds
    -- meanwhile does not refuse: first the links there are.
    v_links := public.epigraph_links_before_take_back(ARRAY[]::uuid[], v_rows);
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
$old$, $new$    SELECT count(*) INTO v_all FROM public.workflows w
     WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
       AND w.owner_group_id IS DISTINCT FROM v_home;
    SELECT array_agg(l.id ORDER BY l.id) INTO v_away FROM (
        SELECT w.id FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
           AND w.owner_group_id IS DISTINCT FROM v_home
         ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
    v_away := COALESCE(v_away, ARRAY[]::uuid[]);
$new$);
    v_def := replace(v_def, $old$                         WHERE ((e.source_type = 'workflow' AND e.source_id = a.id)
                                OR (e.target_type = 'workflow' AND e.target_id = a.id))
                           AND pg_catalog.md5(e.id::text)::uuid = ANY (v_links)  -- 545
                           -- `created_at` is when$old$, $new$                         WHERE ((e.source_type = 'workflow' AND e.source_id = a.id)
                                OR (e.target_type = 'workflow' AND e.target_id = a.id))
                           -- `created_at` is when$new$);
    EXECUTE v_def;

    IF (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])')) IS DISTINCT FROM '0e8f3946cfb741cdf1932833f794e9f7'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_publicize_claims(uuid[], text)')) IS DISTINCT FROM 'e47dfb11e4beefc1ba40992450049900'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)')) IS DISTINCT FROM 'c8f39f660cd2c3c723464f3294e7722e'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_share_workflow_rows(uuid[], uuid, text)')) IS DISTINCT FROM '1ee5c40a372a6acaa82f0f8d42fb1cf1'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)')) IS DISTINCT FROM '5108e4b4b4e4a1eeb6f8dedabebedc6f' THEN
        RAISE EXCEPTION '545-undo: an edited body is not the expected one; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $do$;

DROP FUNCTION IF EXISTS public.epigraph_lock_claims_for_narrowing(
    uuid[], text, uuid[], uuid, boolean);
DROP FUNCTION IF EXISTS public.epigraph_lock_claims_for_audience_change(
    uuid[], uuid[], uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_lock_workflows_for_audience_change(uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_meet_links_of_followers(uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_take_back_built_on(uuid, uuid, timestamptz, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_links_before_take_back(uuid[], uuid[]);
COMMIT;
