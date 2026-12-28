-- 541: the guards on a privatization plan count LIVE admins of the target group.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- 081's two trigger functions on `privatization_plans` ask who administers the
-- target group:
--
--   * `epigraph_privatization_plan_guard()` wants at least two admins other than
--     the plan's author;
--   * `epigraph_privatization_approver_guard()` wants the approver to be one.
--
-- Both now read 273's `epigraph_group_live_roster(group)`, which leaves out a
-- membership that is still stored but has lapsed. The API route
-- (`InstanceAdminRepository::privatization_authority`), the preview's author-loss
-- count and the dispatch check
-- (`PrivatizationRepository::is_live_group_admin_conn`) read the same roster, so
-- a plan has one answer to "who is an admin here".
--
-- NOBODY GAINS ANYTHING. The roster is a subset of the rows 081 read: the
-- unrevoked rows of the same table, less the lapsed ones.
--
-- A SESSION THAT CANNOT READ THE ROSTER gets no rows from it, so both guards
-- refuse. Plans are written on the maintenance session (087 and 088's policies;
-- the application role holds only SELECT on the table), which reads every roster.
--
-- UNCHANGED: every other check and its order, the texts and codes, the early
-- return when nothing the guard governs changed (a membership that lapses does
-- not freeze a plan already approved; the dispatch check reads it again), the
-- triggers, the owners and the grants. The `search_path` drops `public`: the
-- bodies name every object in full.
--
-- ===================================================================
-- 2. DEPLOY
-- ===================================================================
--
-- After 273 and 271. Either order with the binaries. Takes no table lock and
-- reads no row. A plan already stored is judged again only when its author,
-- target, mode or approver changes.
--
-- PRECONDITION: both live bodies are 081's (md5 of prosrc), else 55000 and
-- nothing is changed. Undo: `docs/runbooks/541-undo.sql`, BEFORE `273-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_fn    text;
    v_known text[];
    v_got   text;
BEGIN
    FOR v_fn, v_known IN VALUES
        ('epigraph_privatization_plan_guard',
         ARRAY['b9cdfb9c07968e0da81db33cfcde0d48']),
        ('epigraph_privatization_approver_guard',
         ARRAY['28e19600a25ee2c4455d846bf6eb36c2'])
    LOOP
        SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure('public.' || v_fn || '()');
        IF v_got IS NULL OR NOT (v_got = ANY (v_known)) THEN
            RAISE EXCEPTION '541: % (prosrc md5 %) is not 081''s body: a re-statement '
                            'was applied in between. Re-base 541 on it; nothing was changed',
                            v_fn, COALESCE(v_got, '(absent)')
                  USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_privatization_plan_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
DECLARE k text; g_created timestamptz; ep int; n_other_admins int;
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.target_group_id IS NOT DISTINCT FROM OLD.target_group_id
       AND NEW.mode            IS NOT DISTINCT FROM OLD.mode
       AND NEW.created_by      IS NOT DISTINCT FROM OLD.created_by THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' AND OLD.approved_by IS NOT NULL THEN
        RAISE EXCEPTION 'privatization: plan % is already approved; its target, mode and '
                        'author are frozen. Abort it and create a new plan.', OLD.id
            USING ERRCODE = '42501';
    END IF;

    SELECT g.kind, g.created_at INTO k, g_created FROM public.groups g
     WHERE g.id = NEW.target_group_id AND g.status = 'active';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'privatization: target group % is absent or not active',
                        NEW.target_group_id USING ERRCODE = '42501';
    END IF;
    IF g_created > now() - interval '24 hours' THEN
        RAISE EXCEPTION 'privatization: target group % is less than 24h old; a '
                        'privatization target must pre-exist the plan',
                        NEW.target_group_id USING ERRCODE = '42501';
    END IF;
    -- 541: LIVE admins, as `privatization_authority` counts them.
    SELECT count(*) INTO n_other_admins
      FROM public.epigraph_group_live_roster(NEW.target_group_id) r
     WHERE r.role = 'admin' AND r.agent_id <> NEW.created_by;
    IF n_other_admins < 2 THEN
        RAISE EXCEPTION 'privatization: target group % has % live admin(s) other '
                        'than the plan author; at least 2 are required',
                        NEW.target_group_id, n_other_admins USING ERRCODE = '42501';
    END IF;
    IF NEW.mode = 'seal' THEN
        IF k <> 'team' THEN
            RAISE EXCEPTION 'privatization: mode=seal requires a keyed group '
                            '(kind=team); % is kind=%', NEW.target_group_id, k
                USING ERRCODE = '42501';
        END IF;
        SELECT e.epoch INTO ep FROM public.group_key_epochs e
         WHERE e.group_id = NEW.target_group_id AND e.status = 'active';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'privatization: group % has no active key epoch',
                            NEW.target_group_id USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_privatization_approver_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.approved_by     IS NOT DISTINCT FROM OLD.approved_by
       AND NEW.target_group_id IS NOT DISTINCT FROM OLD.target_group_id THEN
        RETURN NEW;
    END IF;
    IF NEW.approved_by IS NOT NULL
       -- 541: a LIVE admin, as `is_live_group_admin_conn` asks at dispatch.
       AND NOT EXISTS (SELECT 1
                         FROM public.epigraph_group_live_roster(NEW.target_group_id) r
                        WHERE r.agent_id = NEW.approved_by AND r.role = 'admin') THEN
        RAISE EXCEPTION 'privatization: approver % is not an admin of target group %',
                        NEW.approved_by, NEW.target_group_id USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
