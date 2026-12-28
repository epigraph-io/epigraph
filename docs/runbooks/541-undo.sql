-- Undo migration 541 (privatization_guards_count_live_admins): put 081's bodies
-- of the two guards on `privatization_plans` back, on the `search_path` 271 gave
-- them.
--
-- READ FIRST: the database's own check then counts every unrevoked admin row of
-- the target group again, a lapsed one included. The API route and the dispatch
-- check still read live members. No row changes, and no binary depends on 541.
--
-- ORDER: before `273-undo.sql` (which drops the roster 541 reads) and before
-- `271-undo.sql` (which leaves a body it does not know on its own path).
--
-- PRECONDITION: each body is 541's (or already 081's), else 55000 and nothing is
-- changed: a later migration that re-stated one is undone first.
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. CREATE OR
-- REPLACE keeps the owners, the grants and the triggers. 541's
-- `_sqlx_migrations` row stays; re-introducing the change is a NEW migration.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_fn    text;
    v_known text[];
    v_got   text;
BEGIN
    FOR v_fn, v_known IN VALUES
        ('epigraph_privatization_plan_guard',
         ARRAY['1878e8a3aab5a7ea34b1908cdf43a6fb',
               'b9cdfb9c07968e0da81db33cfcde0d48']),
        ('epigraph_privatization_approver_guard',
         ARRAY['de7b473aa77efb3434deeb84f3c5fd63',
               '28e19600a25ee2c4455d846bf6eb36c2'])
    LOOP
        SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure('public.' || v_fn || '()');
        IF v_got IS NULL OR NOT (v_got = ANY (v_known)) THEN
            RAISE EXCEPTION '541-undo: % (prosrc md5 %) is neither 541''s body nor 081''s: a later '
                            'migration re-stated it. Undo that migration first; nothing was changed',
                            v_fn, COALESCE(v_got, '(absent)')
                  USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_privatization_plan_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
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
    SELECT count(*) INTO n_other_admins FROM public.group_memberships m
     WHERE m.group_id = NEW.target_group_id AND m.role = 'admin'
       AND m.revoked_at IS NULL AND m.agent_id <> NEW.created_by;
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
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.approved_by     IS NOT DISTINCT FROM OLD.approved_by
       AND NEW.target_group_id IS NOT DISTINCT FROM OLD.target_group_id THEN
        RETURN NEW;
    END IF;
    IF NEW.approved_by IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public.group_memberships m
                        WHERE m.group_id = NEW.target_group_id
                          AND m.agent_id = NEW.approved_by
                          AND m.role = 'admin' AND m.revoked_at IS NULL) THEN
        RAISE EXCEPTION 'privatization: approver % is not an admin of target group %',
                        NEW.approved_by, NEW.target_group_id USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

COMMIT;
