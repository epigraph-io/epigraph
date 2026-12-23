-- 452: one kernel table of readable-set epochs, written by kernel-named
-- triggers, in place of the Atlas-named counters of 197 and 210 (backlog
-- f5b980b5).
--
-- ===================================================================
-- 1. WHY, AND WHAT CHANGES
-- ===================================================================
--
-- "Which rows may a reader of this group see, and has that set changed since
-- I looked?" is a kernel question: the answer moves with `claims`, `edges`
-- and `evidence` tenancy. Its counters were stored in two Atlas-named tables
-- and moved by five Atlas-named triggers, so the kernel's narrowing path
-- named one product. Now:
--
--   atlas_layout_epoch (197, one row)        \
--   atlas_map_epochs   (210, one row a group) > readable_set_epochs
--
--   claims_atlas_layout_narrowed   -> claims_audience_narrowed
--   edges_atlas_layout_narrowed    -> edges_audience_narrowed
--   claims_atlas_map_stale         -> claims_audience_shifted
--   edges_atlas_map_stale          -> edges_audience_shifted
--   evidence_atlas_map_stale       -> evidence_audience_shifted
--
-- The firing rules are 197's and 210's, unchanged: the same events, levels
-- and WHEN conditions, the same bodies but for the table they write. The new
-- trigger names sort where the old ones did (AFTER triggers fire in name
-- order, and 210 needs its claims trigger ahead of
-- `claims_propagate_tenancy`).
--
-- The Atlas run tables stay as they are and keep the epoch each run recorded;
-- the serve path compares it with this table. This migration and that switch
-- ship together.
--
-- ===================================================================
-- 2. THE TABLE
-- ===================================================================
--
-- One row per group whose readable set is tracked: the world group's row
-- ('public') is the public rows, a team or community group's row ('group') is
-- the rows that group owns or co-owns. Three counters, each with its own
-- meaning; none can stand in for another:
--
--   n           a claim, edge or evidence row ENTERED OR LEFT the set (210).
--   left_n      such a row LEFT it for somewhere not public (210).
--   narrowed_n  the world row only: a public CLAIM OR EDGE became non-public
--               (197's `atlas_layout_epoch.n`). Not `left_n`: 197 does not
--               fire on evidence, and the two have counted since different
--               migrations, so their values differ.
--
-- `narrowed_n` is NULL for every other row. A reader must compare it so that
-- NULL, or no row at all, reads as "changed" (withhold), never as 0.
--
-- A missing row of a team or community GROUP reads as 0, as it did in 210:
-- its row is made by its first bump, so no row means that no bump was ever
-- recorded for it. Only the public row is required to exist.
--
-- The world row is created here and never by a trigger's INSERT in ordinary
-- use. Were it ever lost, 210's upsert would make it again with `narrowed_n`
-- NULL, which no recorded epoch equals.
--
-- ===================================================================
-- 3. THE COUNTERS CARRY OVER; NO CONCURRENT CHANGE IS LOST
-- ===================================================================
--
-- Every stored run is valid exactly while its recorded epoch equals the
-- counter, so the counters are copied as they stand. A run valid before 452
-- is valid after it, and one already withheld stays withheld.
--
-- A tenancy change that commits after the copy, having bumped the OLD
-- counter, would be lost. So every table a bump can start from (`claims`,
-- `edges`, `evidence`) and both old counter tables are locked ACCESS
-- EXCLUSIVE before the first read of a counter (DROP TRIGGER needs that mode
-- anyway). LOCK TABLE takes no snapshot, so the copy's snapshot is later than
-- every lock:
--   * a change already in flight holds ROW EXCLUSIVE on its table. The lock
--     waits for it, and the copy then reads its committed bump;
--   * a change that starts later waits for this transaction and fires the new
--     triggers.
--   * a REPEATABLE READ writer whose snapshot is older than this commit
--     cannot see the copied rows. The narrowing bump, a plain UPDATE, matches
--     no row in it. But whatever fires that bump also fires the matching
--     *_audience_shifted trigger, whose upsert of the public row fails with
--     40001, so the change is refused and never commits unrecorded.
-- `groups` is locked first because dropping the old foreign keys needs ACCESS
-- EXCLUSIVE on it too, and a stamped session reads `groups` before it writes a
-- claim. Each lock waits at most `lock_timeout` (3 s). On a timeout the whole
-- migration rolls back and is run again. In a deadlock EITHER side can be the
-- victim: a writer that already holds a row lock on `claims` and then needs
-- `groups` (it changes an owner) closes the cycle, and PostgreSQL cancels
-- whichever session finds it. If that is 452, it rolls back and is run again;
-- if it is the writer, that write fails with 40P01 and its client must retry.
-- Stop the writers first, or expect a few 40P01. While it holds the
-- locks every read of `claims` waits, so run it at a quiet time and not while
-- the Atlas nightly holds its build snapshot open. The work under the locks is
-- catalog changes and a copy of a handful of counter rows; no row of
-- `claims`, `edges` or `evidence` is read or rewritten.
--
-- ===================================================================
-- 4. THE FOREIGN KEYS TO `groups` CASCADE
-- ===================================================================
--
-- The epoch row, the run and the level document of a group are derived from
-- its claims and are rebuilt by the nightly, so they no longer keep a group
-- from being deleted. What a deleted group now takes with it: its own epoch
-- row, its map's runs and their levels, and nothing else (no table references
-- the epochs; only the levels reference the runs). An epoch row never goes
-- alone: the same delete removes every run that recorded it.
--
-- This opens no new way to delete a group. 060's `epigraph_block_group_delete`
-- still refuses a DELETE that does not set its escape setting, and every
-- RESTRICT key on source data (claims, edges, evidence, frames, ...) still
-- refuses a forced one.
--
-- ===================================================================
-- 5. ORDER WITH THE BINARIES
-- ===================================================================
--
-- The old tables and functions are dropped, not kept as frozen copies or
-- views: a frozen `atlas_layout_epoch` would keep an old binary serving a run
-- after a narrowing it can no longer see. So on either mismatch every reader
-- of the epochs FAILS CLOSED: the Atlas routes, two routes outside them that
-- read the layout run (`GET /api/v1/claims/:id/placement` and
-- `GET /api/v1/graph/links`), the builders and the operator movers:
--   * a binary from before 452 on this database: its reads of the old tables
--     are errors (42P01), so those routes answer 500 and nothing is served;
--   * a binary from 452 on an older database: the same, for the new table.
-- Apply 452, then restart the binaries at once. Do not run the Atlas builders
-- or an operator mover from one side against the other.
--
-- Undo: docs/runbooks/452-undo.sql (carries the CURRENT counters back).

SET LOCAL lock_timeout = '3s';

LOCK TABLE public.groups IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.claims, public.edges, public.evidence IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.atlas_map_runs, public.atlas_map_levels IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.atlas_layout_epoch, public.atlas_map_epochs IN ACCESS EXCLUSIVE MODE;

-- ===================================================================
-- The table, and the counters as they stand
-- ===================================================================
CREATE TABLE public.readable_set_epochs (
    owner_group_id  uuid NOT NULL PRIMARY KEY,
    visibility      character varying(16) NOT NULL,
    n               bigint NOT NULL CHECK (n >= 0),
    left_n          bigint NOT NULL CHECK (left_n >= 0),
    narrowed_n      bigint CHECK (narrowed_n >= 0),
    -- the transaction that last bumped n / left_n (210, section 2)
    n_xact          xid8 NOT NULL,
    left_xact       xid8,
    CONSTRAINT readable_set_epochs_visibility_check
        CHECK (visibility IN ('public', 'group')),
    CONSTRAINT readable_set_epochs_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE CASCADE,
    CONSTRAINT readable_set_epochs_group_needs_real_group CHECK (
        visibility <> 'group'
        OR owner_group_id NOT IN (
             '00000000-0000-0000-0000-000000000000'::uuid,
             '00000000-0000-0000-0000-00000000dead'::uuid)),
    CONSTRAINT readable_set_epochs_public_is_world CHECK (
        (visibility = 'public')
        = (owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid)),
    CONSTRAINT readable_set_epochs_narrowed_is_world CHECK (
        narrowed_n IS NULL OR visibility = 'public')
);

DO $$ BEGIN
    IF (SELECT count(*) FROM public.atlas_layout_epoch) <> 1 THEN
        RAISE EXCEPTION '452: atlas_layout_epoch does not hold its one row; '
                        'its counter cannot be carried over'
            USING ERRCODE = '55000';
    END IF;
END $$;

INSERT INTO public.readable_set_epochs
       (owner_group_id, visibility, n, left_n, narrowed_n, n_xact, left_xact)
SELECT m.owner_group_id, m.visibility, m.n, m.left_n,
       CASE WHEN m.visibility = 'public' THEN l.n END, m.n_xact, m.left_xact
  FROM public.atlas_map_epochs m CROSS JOIN public.atlas_layout_epoch l
UNION ALL
-- No public row has moved since 210: its counters read as 0 until now, and
-- xid 0 is no transaction's.
SELECT '00000000-0000-0000-0000-000000000000'::uuid, 'public', 0, 0, l.n, '0'::xid8, NULL
  FROM public.atlas_layout_epoch l
 WHERE NOT EXISTS (SELECT 1 FROM public.atlas_map_epochs m
                    WHERE m.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid);

-- ===================================================================
-- 062's tier-A shape: declared tenancy, immutable tenancy, row security
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_readable_set_epoch_visibility_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = public, pg_temp AS $$
BEGIN
    IF public.epigraph_session_is_privileged_writer() THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'epigraph tenancy: an UPDATE of % changes visibility; '
                    'only a maintenance session re-tenants a readable-set epoch', TG_TABLE_NAME
        USING ERRCODE = '42501';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_readable_set_epoch_visibility_guard() FROM PUBLIC;

CREATE TRIGGER readable_set_epochs_require_tenancy
    BEFORE INSERT ON public.readable_set_epochs
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_root_require_tenancy();
CREATE TRIGGER readable_set_epochs_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.readable_set_epochs
    FOR EACH ROW WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();
CREATE TRIGGER readable_set_epochs_visibility_immutable
    BEFORE UPDATE OF visibility ON public.readable_set_epochs
    FOR EACH ROW WHEN (OLD.visibility IS DISTINCT FROM NEW.visibility)
    EXECUTE FUNCTION public.epigraph_readable_set_epoch_visibility_guard();

ALTER TABLE public.readable_set_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readable_set_epochs FORCE ROW LEVEL SECURITY;
CREATE POLICY readable_set_epochs_tenancy ON public.readable_set_epochs FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));
CREATE POLICY readable_set_epochs_delete_owner ON public.readable_set_epochs
    AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- ===================================================================
-- The bump functions
-- ===================================================================
-- All SECURITY DEFINER on 172's path, every public object qualified, EXECUTE
-- revoked from PUBLIC, owned by epigraph_maintenance (last section), so their
-- writes pass the FORCEd policy whoever ran the UPDATE.

-- 197's narrowing bump: once per transaction, guarded by a transaction-local
-- setting holding this transaction's id, so a bulk narrowing costs one setting
-- read per further row and no table access. ROLLBACK TO SAVEPOINT reverts the
-- guard together with the bump it guarded.
CREATE OR REPLACE FUNCTION public.epigraph_readable_set_narrowed()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    xact text := pg_catalog.txid_current()::text;
BEGIN
    IF pg_catalog.current_setting('epigraph.readable_set_narrowed_xact', true)
           IS DISTINCT FROM xact THEN
        UPDATE public.readable_set_epochs SET narrowed_n = narrowed_n + 1
         WHERE owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid;
        PERFORM pg_catalog.set_config('epigraph.readable_set_narrowed_xact', xact, true);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_readable_set_narrowed() FROM PUBLIC;

-- 210's bump: n for every key in `changed_keys`, left_n for every key in
-- `left_keys` (a subset of `changed_keys`), each at most once per
-- transaction, for world and team/community groups only, in key order.
CREATE OR REPLACE FUNCTION public.epigraph_readable_set_bump(changed_keys uuid[], left_keys uuid[])
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    cur xid8 := pg_catalog.pg_current_xact_id();
BEGIN
    -- n: one upsert, which also locks every row it reaches, in key order (a
    -- row it skips is locked all the same).
    INSERT INTO public.readable_set_epochs AS e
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
    -- left_n: the departed sets (the same kind filter), every one of which
    -- the upsert just reached and locked, so this takes no new row lock.
    IF pg_catalog.cardinality(left_keys) > 0 THEN
        UPDATE public.readable_set_epochs e
           SET left_n = e.left_n + 1, left_xact = cur
          FROM public.groups g
         WHERE e.owner_group_id = ANY (left_keys)
           AND g.id = e.owner_group_id
           AND g.kind IN ('world', 'team', 'community')
           AND e.left_xact IS DISTINCT FROM cur;
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_readable_set_bump(uuid[], uuid[]) FROM PUBLIC;

-- claims: once per statement, over the transition tables 070's trigger
-- already captures.
CREATE OR REPLACE FUNCTION public.epigraph_readable_set_shifted()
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
    PERFORM public.epigraph_readable_set_bump(changed_keys,
                                              COALESCE(left_keys, '{}'::uuid[]));
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_readable_set_shifted() FROM PUBLIC;

-- edges and evidence: per row, queued only by the WHENs below. Only edges
-- carry a co-owner.
CREATE OR REPLACE FUNCTION public.epigraph_readable_set_shifted_row()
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
    PERFORM public.epigraph_readable_set_bump(
        old_keys || new_keys,
        CASE WHEN NEW.visibility::text = 'public' THEN '{}'::uuid[] ELSE old_keys END);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_readable_set_shifted_row() FROM PUBLIC;

-- ===================================================================
-- The triggers: 197's two and 210's three, renamed
-- ===================================================================
DROP TRIGGER claims_atlas_layout_narrowed ON public.claims;
DROP TRIGGER edges_atlas_layout_narrowed ON public.edges;
DROP TRIGGER claims_atlas_map_stale ON public.claims;
DROP TRIGGER edges_atlas_map_stale ON public.edges;
DROP TRIGGER evidence_atlas_map_stale ON public.evidence;

-- No column list (197): 070's BEFORE trigger on edges rewrites visibility
-- when an endpoint is repointed, which a column list would miss.
CREATE TRIGGER claims_audience_narrowed AFTER UPDATE ON public.claims
    FOR EACH ROW
    WHEN (OLD.visibility = 'public' AND NEW.visibility IS DISTINCT FROM 'public')
    EXECUTE FUNCTION public.epigraph_readable_set_narrowed();
CREATE TRIGGER edges_audience_narrowed AFTER UPDATE ON public.edges
    FOR EACH ROW
    WHEN (OLD.visibility = 'public' AND NEW.visibility IS DISTINCT FROM 'public')
    EXECUTE FUNCTION public.epigraph_readable_set_narrowed();

CREATE TRIGGER claims_audience_shifted AFTER UPDATE
    ON public.claims REFERENCING OLD TABLE AS prev NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_readable_set_shifted();
-- The WHENs compare whole signatures; an owner change of a public row is none.
CREATE TRIGGER edges_audience_shifted AFTER UPDATE ON public.edges
    FOR EACH ROW
    WHEN ((OLD.visibility::text,
           CASE WHEN OLD.visibility::text = 'public' THEN NULL ELSE OLD.owner_group_id END,
           CASE WHEN OLD.visibility::text = 'public' THEN NULL ELSE OLD.co_owner_group_id END)
          IS DISTINCT FROM
          (NEW.visibility::text,
           CASE WHEN NEW.visibility::text = 'public' THEN NULL ELSE NEW.owner_group_id END,
           CASE WHEN NEW.visibility::text = 'public' THEN NULL ELSE NEW.co_owner_group_id END))
    EXECUTE FUNCTION public.epigraph_readable_set_shifted_row();
CREATE TRIGGER evidence_audience_shifted AFTER UPDATE ON public.evidence
    FOR EACH ROW
    WHEN ((OLD.visibility::text,
           CASE WHEN OLD.visibility::text = 'public' THEN NULL ELSE OLD.owner_group_id END)
          IS DISTINCT FROM
          (NEW.visibility::text,
           CASE WHEN NEW.visibility::text = 'public' THEN NULL ELSE NEW.owner_group_id END))
    EXECUTE FUNCTION public.epigraph_readable_set_shifted_row();

-- ===================================================================
-- The old functions and counters go; the run tables' keys CASCADE
-- ===================================================================
DROP FUNCTION public.epigraph_atlas_layout_narrowed();
DROP FUNCTION public.epigraph_atlas_map_stale();
DROP FUNCTION public.epigraph_atlas_map_stale_row();
DROP FUNCTION public.epigraph_atlas_map_bump(uuid[], uuid[]);
DROP TABLE public.atlas_layout_epoch;
DROP TABLE public.atlas_map_epochs;

ALTER TABLE public.atlas_map_runs
    DROP CONSTRAINT atlas_map_runs_owner_group_fkey,
    ADD CONSTRAINT atlas_map_runs_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE CASCADE;
ALTER TABLE public.atlas_map_levels
    DROP CONSTRAINT atlas_map_levels_owner_group_fkey,
    ADD CONSTRAINT atlas_map_levels_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE CASCADE;

-- ===================================================================
-- Comments, ownership and grants
-- ===================================================================
COMMENT ON TABLE public.readable_set_epochs IS
    'Migration 452: how often the rows a group''s readers may see have changed, bumped at most '
    'once per transaction by the *_audience_narrowed and *_audience_shifted triggers on claims, '
    'edges and evidence: n when a row enters or leaves the set, left_n when one leaves it for '
    'somewhere not public, narrowed_n (the world row only) when a public claim or edge becomes '
    'non-public. (world, public) is the public set. A stored aggregate records the counters it '
    'was built at and is served only while they are unchanged.';
COMMENT ON TABLE public.atlas_map_runs IS
    'Migration 210 (Atlas W2): one nightly build of one Atlas map; served only once '
    'finished_at is set; current only while map_epoch and public_epoch still equal '
    'readable_set_epochs.n (452), and holding no departed row while map_left_epoch and '
    'public_left_epoch still equal readable_set_epochs.left_n.';

-- 077's ALTER DEFAULT PRIVILEGES grants epigraph_app SELECT, INSERT, UPDATE,
-- DELETE on every new table; the application only reads this one. No role
-- holds DELETE.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.readable_set_epochs '
                'FROM epigraph_app';
        EXECUTE 'GRANT SELECT ON public.readable_set_epochs TO epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON public.readable_set_epochs '
                'TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_readable_set_narrowed() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_readable_set_bump(uuid[], uuid[]) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_readable_set_shifted() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_readable_set_shifted_row() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; '
                     'the epigraph_readable_set_* functions stay owned by the migration runner.';
    END IF;
END $$;
