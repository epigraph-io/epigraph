-- ===================================================================
-- 452-undo.sql: take migration 452 (the kernel table of readable-set epochs
-- and its audience triggers) back out, in ONE transaction, on the migration
-- (superuser) DSN. It puts back 197's `atlas_layout_epoch`, 210's
-- `atlas_map_epochs`, their four functions and five triggers, and the
-- RESTRICT keys.
--
-- ORDER. Stop the Atlas builders and the operator movers, run this, then
-- restart the API on a binary from before 452. In between, a binary from 452
-- answers the Atlas routes, `/claims/:id/placement` and `/graph/links` with an
-- error (42P01): nothing stale is served.
--
-- THE OLD BINARY MAY REFUSE TO START. 452's `_sqlx_migrations` row stays, so a
-- binary from before 452 that migrates on boot (EPIGRAPH_MIGRATE_ON_BOOT)
-- finds the database ahead of it and refuses (`DbAheadOfBinary`). Start it
-- with migrate-on-boot off, or with EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD=1.
--
-- Run it BEFORE 210-undo.sql when 210 is to go too.
--
-- THE COUNTERS ARE CARRIED BACK AS THEY STAND NOW, never as they were before
-- 452 and never as 0: a counter that went back would make a run that was
-- withheld after a narrowing servable again. The tables a bump starts from
-- are locked first (452, section 3), so no change is lost while this runs;
-- each lock waits at most 3 s, and a timeout rolls everything back (in a
-- deadlock with a live write either side can be cancelled, as in 452). A
-- REPEATABLE READ writer whose snapshot predates this undo is refused with
-- 40001 by 210's restored upsert, as 452's refuses one (452, section 3).
--
-- WHAT IT LEAVES: every claim, edge, evidence, run and level row; 452's
-- `_sqlx_migrations` row. Re-introducing the kernel table is a NEW migration.
-- It refuses (55000) if the public counter is missing. Idempotent: a second
-- run finds no kernel table and does nothing.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $undo$ BEGIN
IF to_regclass('public.readable_set_epochs') IS NULL THEN
    RAISE NOTICE '452-undo: no readable_set_epochs table; nothing to undo';
    RETURN;
END IF;
EXECUTE $body$
LOCK TABLE public.groups IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.claims, public.edges, public.evidence IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.atlas_map_runs, public.atlas_map_levels IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.readable_set_epochs IN ACCESS EXCLUSIVE MODE;

-- 197's counter and 210's.
CREATE TABLE public.atlas_layout_epoch (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    n         bigint  NOT NULL DEFAULT 0 CHECK (n >= 0)
);
CREATE TABLE public.atlas_map_epochs (
    owner_group_id  uuid NOT NULL PRIMARY KEY,
    visibility      character varying(16) NOT NULL,
    -- section 1: any arrival or departure / departures only
    n               bigint NOT NULL CHECK (n >= 0),
    left_n          bigint NOT NULL CHECK (left_n >= 0),
    -- section 2: the transaction that last bumped each counter
    n_xact          xid8 NOT NULL,
    left_xact       xid8,
    CONSTRAINT atlas_map_epochs_visibility_check
        CHECK (visibility IN ('public', 'group')),
    CONSTRAINT atlas_map_epochs_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT,
    CONSTRAINT atlas_map_epochs_group_needs_real_group CHECK (
        visibility <> 'group'
        OR owner_group_id NOT IN (
             '00000000-0000-0000-0000-000000000000'::uuid,
             '00000000-0000-0000-0000-00000000dead'::uuid)),
    -- The public map is the world group's, and only it.
    CONSTRAINT atlas_map_epochs_public_is_world CHECK (
        (visibility = 'public')
        = (owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid))
);
DO $chk$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.readable_set_epochs
                    WHERE visibility = 'public' AND narrowed_n IS NOT NULL) THEN
        RAISE EXCEPTION '452-undo: the public readable-set epoch is missing; its counter '
                        'cannot be carried back'
            USING ERRCODE = '55000';
    END IF;
END $chk$;
INSERT INTO public.atlas_layout_epoch (n)
SELECT narrowed_n FROM public.readable_set_epochs WHERE visibility = 'public';
INSERT INTO public.atlas_map_epochs
       (owner_group_id, visibility, n, left_n, n_xact, left_xact)
SELECT owner_group_id, visibility, n, left_n, n_xact, left_xact
  FROM public.readable_set_epochs;

CREATE TRIGGER atlas_map_epochs_require_tenancy BEFORE INSERT ON public.atlas_map_epochs
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_root_require_tenancy();
CREATE TRIGGER atlas_map_epochs_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.atlas_map_epochs
    FOR EACH ROW WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();
CREATE TRIGGER atlas_map_epochs_visibility_immutable
    BEFORE UPDATE OF visibility ON public.atlas_map_epochs
    FOR EACH ROW WHEN (OLD.visibility IS DISTINCT FROM NEW.visibility)
    EXECUTE FUNCTION public.epigraph_atlas_map_visibility_guard();
ALTER TABLE public.atlas_map_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.atlas_map_epochs FORCE ROW LEVEL SECURITY;
CREATE POLICY atlas_map_epochs_tenancy ON public.atlas_map_epochs FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));
CREATE POLICY atlas_map_epochs_delete_owner ON public.atlas_map_epochs
    AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- The functions and triggers, as 197 and 210 state them.
CREATE OR REPLACE FUNCTION public.epigraph_atlas_layout_narrowed()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    xact text := pg_catalog.txid_current()::text;
BEGIN
    IF pg_catalog.current_setting('epigraph.atlas_layout_bumped_xact', true)
           IS DISTINCT FROM xact THEN
        UPDATE public.atlas_layout_epoch SET n = n + 1 WHERE singleton;
        PERFORM pg_catalog.set_config('epigraph.atlas_layout_bumped_xact', xact, true);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_atlas_layout_narrowed() FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_atlas_map_bump(changed_keys uuid[], left_keys uuid[])
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    cur xid8 := pg_catalog.pg_current_xact_id();
BEGIN
    -- n: one upsert, which also locks every map row it reaches, in key order
    -- (a row it skips is locked all the same).
    INSERT INTO public.atlas_map_epochs AS e
           (owner_group_id, visibility, n, left_n, n_xact, left_xact)
    SELECT k.k,
           CASE WHEN k.k = '00000000-0000-0000-0000-000000000000'::uuid
                THEN 'public' ELSE 'group' END,
           1, 0, cur, NULL
      FROM (SELECT DISTINCT u AS k
              FROM pg_catalog.unnest(changed_keys || left_keys) AS u
             WHERE u IS NOT NULL) k
      JOIN public.groups g ON g.id = k.k
     WHERE g.kind IN ('world', 'team', 'community')
     ORDER BY k.k
    ON CONFLICT (owner_group_id) DO UPDATE
       SET n = e.n + 1, n_xact = cur
     WHERE e.n_xact IS DISTINCT FROM cur;
    -- left_n: the departed maps (the same kind filter), every one of which
    -- the upsert just reached and locked, so this takes no new row lock.
    IF pg_catalog.cardinality(left_keys) > 0 THEN
        UPDATE public.atlas_map_epochs e
           SET left_n = e.left_n + 1, left_xact = cur
          FROM public.groups g
         WHERE e.owner_group_id = ANY (left_keys)
           AND g.id = e.owner_group_id
           AND g.kind IN ('world', 'team', 'community')
           AND e.left_xact IS DISTINCT FROM cur;
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_atlas_map_bump(uuid[], uuid[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_atlas_map_stale()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    changed_keys uuid[];
    left_keys    uuid[];
BEGIN
    -- One scan: the old and new key of every claim whose signature changed
    -- (a claim's signature is its key: world for public, else its owner).
    SELECT pg_catalog.array_agg(DISTINCT m.ok) || pg_catalog.array_agg(DISTINCT m.nk),
           pg_catalog.array_agg(DISTINCT m.ok) FILTER (WHERE m.nv <> 'public')
      INTO changed_keys, left_keys
      FROM (SELECT CASE WHEN p.visibility::text = 'public'
                        THEN '00000000-0000-0000-0000-000000000000'::uuid
                        ELSE p.owner_group_id END AS ok,
                   CASE WHEN ch.visibility::text = 'public'
                        THEN '00000000-0000-0000-0000-000000000000'::uuid
                        ELSE ch.owner_group_id END AS nk,
                   ch.visibility::text AS nv
              FROM changed ch JOIN prev p ON p.id = ch.id) m
     WHERE m.ok IS DISTINCT FROM m.nk;
    -- The firing gate: no claim's signature changed, nothing to do.
    IF changed_keys IS NULL THEN RETURN NULL; END IF;
    PERFORM public.epigraph_atlas_map_bump(changed_keys,
                                           COALESCE(left_keys, '{}'::uuid[]));
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_atlas_map_stale() FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_atlas_map_stale_row()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    old_co   uuid;
    new_co   uuid;
    old_keys uuid[];
    new_keys uuid[];
BEGIN
    IF TG_TABLE_NAME = 'edges' THEN
        old_co := OLD.co_owner_group_id;
        new_co := NEW.co_owner_group_id;
    END IF;
    old_keys := CASE WHEN OLD.visibility::text = 'public'
                     THEN ARRAY['00000000-0000-0000-0000-000000000000'::uuid]
                     ELSE ARRAY[OLD.owner_group_id, old_co] END;
    new_keys := CASE WHEN NEW.visibility::text = 'public'
                     THEN ARRAY['00000000-0000-0000-0000-000000000000'::uuid]
                     ELSE ARRAY[NEW.owner_group_id, new_co] END;
    PERFORM public.epigraph_atlas_map_bump(
        old_keys || new_keys,
        CASE WHEN NEW.visibility::text = 'public' THEN '{}'::uuid[] ELSE old_keys END);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_atlas_map_stale_row() FROM PUBLIC;

DROP TRIGGER claims_audience_narrowed ON public.claims;
DROP TRIGGER edges_audience_narrowed ON public.edges;
DROP TRIGGER claims_audience_shifted ON public.claims;
DROP TRIGGER edges_audience_shifted ON public.edges;
DROP TRIGGER evidence_audience_shifted ON public.evidence;

CREATE TRIGGER claims_atlas_layout_narrowed AFTER UPDATE ON public.claims
    FOR EACH ROW
    WHEN (OLD.visibility = 'public' AND NEW.visibility IS DISTINCT FROM 'public')
    EXECUTE FUNCTION public.epigraph_atlas_layout_narrowed();
CREATE TRIGGER edges_atlas_layout_narrowed AFTER UPDATE ON public.edges
    FOR EACH ROW
    WHEN (OLD.visibility = 'public' AND NEW.visibility IS DISTINCT FROM 'public')
    EXECUTE FUNCTION public.epigraph_atlas_layout_narrowed();

CREATE TRIGGER claims_atlas_map_stale AFTER UPDATE
    ON public.claims REFERENCING OLD TABLE AS prev NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_atlas_map_stale();

CREATE TRIGGER edges_atlas_map_stale AFTER UPDATE ON public.edges
    FOR EACH ROW
    WHEN ((OLD.visibility::text,
           CASE WHEN OLD.visibility::text = 'public' THEN NULL ELSE OLD.owner_group_id END,
           CASE WHEN OLD.visibility::text = 'public' THEN NULL ELSE OLD.co_owner_group_id END)
          IS DISTINCT FROM
          (NEW.visibility::text,
           CASE WHEN NEW.visibility::text = 'public' THEN NULL ELSE NEW.owner_group_id END,
           CASE WHEN NEW.visibility::text = 'public' THEN NULL ELSE NEW.co_owner_group_id END))
    EXECUTE FUNCTION public.epigraph_atlas_map_stale_row();
CREATE TRIGGER evidence_atlas_map_stale AFTER UPDATE ON public.evidence
    FOR EACH ROW
    WHEN ((OLD.visibility::text,
           CASE WHEN OLD.visibility::text = 'public' THEN NULL ELSE OLD.owner_group_id END)
          IS DISTINCT FROM
          (NEW.visibility::text,
           CASE WHEN NEW.visibility::text = 'public' THEN NULL ELSE NEW.owner_group_id END))
    EXECUTE FUNCTION public.epigraph_atlas_map_stale_row();

DROP FUNCTION public.epigraph_readable_set_narrowed();
DROP FUNCTION public.epigraph_readable_set_shifted();
DROP FUNCTION public.epigraph_readable_set_shifted_row();
DROP FUNCTION public.epigraph_readable_set_bump(uuid[], uuid[]);
DROP TABLE public.readable_set_epochs;
DROP FUNCTION public.epigraph_readable_set_epoch_visibility_guard();

ALTER TABLE public.atlas_map_runs
    DROP CONSTRAINT atlas_map_runs_owner_group_fkey,
    ADD CONSTRAINT atlas_map_runs_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT;
ALTER TABLE public.atlas_map_levels
    DROP CONSTRAINT atlas_map_levels_owner_group_fkey,
    ADD CONSTRAINT atlas_map_levels_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT;

COMMENT ON TABLE public.atlas_map_epochs IS
    'Migration 210 (Atlas W2): the staleness counters of one Atlas map, bumped at most once '
    'per transaction by the *_atlas_map_stale triggers on claims, edges and evidence: n when '
    'a row enters or leaves the map''s half of the readable set, left_n when one leaves it '
    'for somewhere not public. (world, public) is the public map.';
COMMENT ON TABLE public.atlas_map_runs IS
    'Migration 210 (Atlas W2): one nightly build of one Atlas map; served only once '
    'finished_at is set; current only while map_epoch and public_epoch still equal '
    'atlas_map_epochs.n, and holding no departed row while map_left_epoch and '
    'public_left_epoch still equal atlas_map_epochs.left_n.';

DO $acl$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE
            ON public.atlas_layout_epoch, public.atlas_map_epochs FROM epigraph_app;
        GRANT SELECT ON public.atlas_layout_epoch, public.atlas_map_epochs TO epigraph_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        GRANT SELECT, UPDATE ON public.atlas_layout_epoch TO epigraph_maintenance;
        GRANT SELECT, INSERT, UPDATE ON public.atlas_map_epochs TO epigraph_maintenance;
        ALTER FUNCTION public.epigraph_atlas_layout_narrowed() OWNER TO epigraph_maintenance;
        ALTER FUNCTION public.epigraph_atlas_map_bump(uuid[], uuid[]) OWNER TO epigraph_maintenance;
        ALTER FUNCTION public.epigraph_atlas_map_stale() OWNER TO epigraph_maintenance;
        ALTER FUNCTION public.epigraph_atlas_map_stale_row() OWNER TO epigraph_maintenance;
    END IF;
END $acl$;
$body$;
END $undo$;

COMMIT;
