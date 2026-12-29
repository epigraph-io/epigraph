-- Undo migration 555 (widening_feeders_definer): drop the function and put 514's
-- `security_events_widening_repair_read` policy back.
--
-- ORDER: roll back every binary built with 555 FIRST: publicize, share and a plan's
-- revert call the function and fail without it (42883, nothing changed); the
-- operator's moves and the maintenance replay go on without its answer. Run this
-- BEFORE `514-undo.sql`,
-- which drops the policy; where that has run already, this leaves it dropped.
--
-- PRECONDITION: the function must be 555's (or gone), and the policy 555's (or
-- 514's, or gone), else 55000 and nothing is changed: a later migration that
-- re-stated one is undone first. Run on the migration (superuser) DSN, in one
-- transaction. Idempotent. No row changes. 555's `_sqlx_migrations` row stays;
-- re-introducing the change is a NEW migration.
-- After it, `epigraph-tenancy-backfill verify` built with 555 reports the function
-- as absent while that row is there: expected until 555 is applied again.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_body text;
    -- `pg_get_expr` prints `public.` or not after the session's search_path.
    v_qual text;
    v_514  text := '(((lower(btrim((event_type)::text)) <> ''cascade.widening_continued''::text) AND ((lower(btrim((event_type)::text)) <> ''cascade.belief_rederived_ids''::text) OR ((details ->> ''cause''::text) IS DISTINCT FROM ''widening''::text))) OR ( SELECT epigraph_bypass() AS epigraph_bypass))';
    v_555  text := '(((lower(btrim((event_type)::text)) <> ''cascade.widening_continued''::text) AND ((lower(btrim((event_type)::text)) <> ''cascade.belief_rederived_ids''::text) OR ((details ->> ''cause''::text) IS DISTINCT FROM ''widening''::text))) OR ( SELECT epigraph_bypass() AS epigraph_bypass) OR ((lower(btrim((event_type)::text)) = ''cascade.widening_continued''::text) AND ( SELECT epigraph_definer_bypass() AS epigraph_definer_bypass)))';
BEGIN
    SELECT md5(p.prosrc) INTO v_body FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_unfollowed_feeders(uuid[], uuid[])');
    IF v_body <> '96e814cabeef8af48c672936f288ae39' THEN
        RAISE EXCEPTION '555-undo: epigraph_unfollowed_feeders (md5 %) is not 555''s; '
                        'nothing was changed', v_body
            USING ERRCODE = '55000',
                  HINT = 'A later migration re-stated it. Undo that migration first.';
    END IF;

    SELECT replace(pg_get_expr(p.polqual, p.polrelid), 'public.', '') INTO v_qual
      FROM pg_catalog.pg_policy p
     WHERE p.polrelid = 'public.security_events'::regclass
       AND p.polname = 'security_events_widening_repair_read';
    IF v_qual IS NOT NULL AND v_qual <> v_514 AND v_qual <> v_555 THEN
        RAISE EXCEPTION '555-undo: policy security_events_widening_repair_read is not 555''s or '
                        '514''s (USING %); nothing was changed', v_qual
            USING ERRCODE = '55000',
                  HINT = 'A later migration re-stated it. Undo that migration first.';
    END IF;

    DROP FUNCTION IF EXISTS public.epigraph_unfollowed_feeders(uuid[], uuid[]);
    IF v_qual = v_555 THEN
        ALTER POLICY security_events_widening_repair_read ON public.security_events
            USING (
                (lower(btrim(event_type)) <> 'cascade.widening_continued'
                 AND (lower(btrim(event_type)) <> 'cascade.belief_rederived_ids'
                      OR (details->>'cause') IS DISTINCT FROM 'widening'))
                OR (SELECT public.epigraph_bypass()));
    END IF;
END $$;

COMMIT;
