-- 421: a `provenance_log` row carries the tenancy of the record it is about,
-- under FORCEd row security (backlog 95c3f4fc).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- `provenance_log` (001, 006) is the signed, append-only ledger of who wrote
-- what: `record_type` / `record_id` name the record, `action` says what was
-- done, and a patch row carries the patch itself (`patch_payload`). It had no
-- tenancy columns and no row security, so EVERY application session read
-- every row: the corrected content of a patch to a group-private claim, and
-- the existence of every group-private record the ledger names.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- A row belongs to its record, so it takes the record's tenancy, per kind:
--
--     record_type   record                 pair copied
--     claim         claims                 (owner_group_id, visibility)
--     evidence      evidence               (owner_group_id, visibility)
--     trace         reasoning_traces       (owner_group_id, visibility)
--     frame         frames                 (owner_group_id, visibility)
--     edge          edges                  (owner_group_id, visibility,
--                                           co_owner_group_id)
--     agent         agents                 ('group', scope_group_id) for a
--                                           group author node (405), else
--                                           ('public', world)
--     analysis      analyses               ('public', world): `analyses`
--                                           carries no tenancy of its own
--
--   1. `owner_group_id uuid` and `visibility varchar(16)`, the tier-A shape of
--      062 (the same CHECK, FK and group-needs-real-group constraint names),
--      NOT NULL with NO default; `co_owner_group_id uuid` (NULL unless the
--      row is about a co-owned edge, 072's shape); and `tenancy_basis`
--      (`record` or `orphan`, NOT NULL, no default).
--   2. ORPHANS. A row whose record does not exist (deleted, or a kind this
--      file does not know) has no tenancy to copy. Making it public would be
--      the leak this file closes, and refusing it would block the migration
--      on data nobody can repair. It is classified `tenancy_basis = 'orphan'`
--      and stamped ('group', seed): the seed group is memberless by design
--      (062, locked decision D2), so no application session reads the row and
--      only a maintenance session does. The table's
--      `provenance_log_group_needs_real_group` admits the seed group for an
--      orphan only (never for a `record` row, never the world group). Who
--      should own an orphan is an operator ruling this file does not make.
--   3. The backfill (section 3): one UPDATE per kind, then the orphans; the
--      count per `record_type` and basis is reported (RAISE NOTICE).
--   4. `provenance_log_inherit_tenancy` (BEFORE INSERT): the record's pair
--      over any declaration, as 240's run stamp. The record row is locked
--      `FOR SHARE`, so a row inserted while its record is being narrowed
--      either waits for the narrowing and takes the narrowed pair, or commits
--      first and is re-stamped by item 5. A record that does not exist stamps
--      an orphan, which no application session may insert (the INSERT policy
--      is the READ predicate), so a missing record is refused exactly as a
--      record private to another group is (42501): no existence oracle.
--   5. A row FOLLOWS its record: one AFTER UPDATE row trigger per kind with a
--      tenancy of its own (`claims`, `evidence`, `reasoning_traces`, `edges`,
--      `frames`, `agents`), WHEN the record's pair changed, re-stamps that
--      record's rows. These are the per-kind propagation arms
--      `epigraph_propagate_tenancy` (070, last re-stated by 420) never had: it
--      cascades from claims only. Because the arms sit on the record tables,
--      they also catch every re-tenant propagation itself performs (a claim's
--      evidence, traces and edges), and every re-tenant made elsewhere (an
--      operator regroup of a claim or edge, a declared-edge narrowing),
--      without re-stating propagation's body. No code path re-tenants a frame
--      or an agent today (a maintenance UPDATE is the only way); their arms
--      are defensive, so the next re-tenant of either is covered.
--   6. The ledger stays append-only: 001's `provenance_log_immutable`
--      (`raise_immutable_error`, shared with other tables and NOT changed)
--      is replaced on this table by `epigraph_provenance_log_append_only`,
--      which refuses every DELETE and every UPDATE that changes any column but
--      the four tenancy columns. Row security then admits a tenancy UPDATE only
--      for a maintenance session or its definers (the follow arms).
--   7. Row security, ENABLEd and FORCEd (section 6):
--        * READ: public, or owned by a group in the session's read set AND
--          (no co-owner, or the co-owner too), which is `edges_tenancy`'s read
--          predicate (077), so an edge's provenance is read exactly when the
--          edge is.
--        * INSERT: the SAME predicate as READ (240's rule): the stamp has
--          already given the row its record's pair, so a session records
--          provenance only about a record it reads.
--        * UPDATE: only the maintenance session and its definers.
--        * DELETE: no permissive policy (the application role holds no DELETE,
--          118), plus 115's restrictive owner-writer rule and 115's
--          `owner_immutable` guard.
--        * 126's census: refusal-only (class T-PLAN), the three restrictive
--          elevated policies 240 gives `behavioral_executions`.
--
-- NOT changed:
--   * grants: the application role keeps SELECT and INSERT (118); the
--     maintenance role keeps SELECT, INSERT and UPDATE (070);
--   * the signed content: `content_hash` and `provenance_sig` cover the ledger
--     columns, none of which this file adds or changes;
--   * the revision-store columns (revision, revision_hash, snapshot,
--     signature) the backlog item names for runs and requests: a later file.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Apply as the maintenance role or a superuser: section 0 refuses (PRV01)
-- whenever the table holds a row and the migrator cannot read every record
-- row, because an RLS-filtered backfill would find no private record and
-- classify every private row as an orphan.
--
-- Locks and cost: the ADD COLUMNs are catalog-only, but the file takes ACCESS
-- EXCLUSIVE on `provenance_log` and SHARE ROW EXCLUSIVE on the six record
-- tables and `groups` up front (LOCK ORDER below), held until the migration
-- commits, and the backfill then rewrites every row (one new tuple each)
-- under them. Every write to those tables queues behind it, so migrate in a
-- write-quiet window; a lock it cannot take within `lock_timeout` aborts the
-- whole file with nothing changed, and it can be retried.
-- Measure first:
--   SELECT record_type, count(*) FROM provenance_log GROUP BY 1 ORDER BY 1;
--   SELECT pg_size_pretty(pg_total_relation_size('public.provenance_log'));
-- and the orphans the backfill will classify, per kind (section 3's NOTICE
-- reports the same numbers).
--
-- DEPLOY ORDER: migrate BEFORE, or with, the binary built with this change.
-- That binary records provenance on the caller's stamped connection, lists the
-- table in `FORCE_PROTECTED_SET` and requires this file's triggers once its
-- functions exist. An OLDER binary on a migrated database records provenance
-- on its unstamped pool: a row about a public record still lands, a row about
-- a group record is refused (the route logs a warning and answers success),
-- so roll the binary out promptly.
--
-- Undo (roll the binary back first): `docs/runbooks/421-undo.sql`.

SET LOCAL lock_timeout = '3s';

-- LOCK ORDER. Every writer that records provenance in a transaction that also
-- writes the record (`patch_claim`, whose UPDATE propagates to evidence,
-- traces and edges) locks the RECORD tables first and `provenance_log` last.
-- This file needs SHARE ROW EXCLUSIVE on the record tables (section 5's
-- CREATE TRIGGERs) and on `groups` (section 4's foreign keys), and ACCESS
-- EXCLUSIVE on `provenance_log` (section 1). Taken in the file's own order,
-- the ledger came first: under live PATCH traffic the migration held the
-- ledger and waited on `claims` while the patch held `claims` and waited on
-- the ledger, a deadlock. Taken here, up front and in the writers' order, the
-- migration either holds every lock before it changes anything or gives up
-- after `lock_timeout` with nothing changed.
LOCK TABLE public.claims, public.evidence, public.reasoning_traces, public.frames,
           public.edges, public.agents, public.groups IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE public.provenance_log IN ACCESS EXCLUSIVE MODE;

-- ===================================================================
-- 0. A BACKFILL NEEDS A MIGRATOR THAT READS EVERY RECORD (240's check)
-- ===================================================================
DO $$
DECLARE reads_all boolean;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.provenance_log) THEN
        RETURN;
    END IF;
    SELECT r.rolsuper OR r.rolbypassrls INTO reads_all
      FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;
    reads_all := COALESCE(reads_all, false)
        OR public.epigraph_bypass()
        OR COALESCE((SELECT pg_catalog.pg_has_role(current_user, 'epigraph_maintenance', 'MEMBER')
                      WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                                     WHERE rolname = 'epigraph_maintenance')), false);
    IF NOT reads_all THEN
        RAISE EXCEPTION 'PRV01: migration 421 derives provenance_log rows from their records, '
                        'which are FORCEd, and role % cannot read every row of them (not a '
                        'superuser, no BYPASSRLS, not a member of epigraph_maintenance); nothing '
                        'was changed. Run as a superuser or maintenance login.', current_user
            USING ERRCODE = '42501';
    END IF;
END $$;

-- ===================================================================
-- 1. THE COLUMNS, NULLABLE UNTIL THE DERIVATION HAS RUN
--
-- DRIFT GUARD: a column of one of these names in another shape is not this
-- file's, and ADD COLUMN IF NOT EXISTS would pass it silently.
-- ===================================================================
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT column_name, data_type
               FROM information_schema.columns
              WHERE table_schema = 'public' AND table_name = 'provenance_log'
                AND column_name IN ('owner_group_id', 'visibility', 'co_owner_group_id',
                                    'tenancy_basis')
    LOOP
        IF (r.column_name IN ('owner_group_id', 'co_owner_group_id') AND r.data_type <> 'uuid')
        OR (r.column_name IN ('visibility', 'tenancy_basis')
            AND r.data_type <> 'character varying') THEN
            RAISE EXCEPTION 'public.provenance_log.% already exists as %, a shape 421 did not '
                            'create. Reconcile by hand, then re-run.',
                r.column_name, r.data_type;
        END IF;
    END LOOP;
END $$;

ALTER TABLE public.provenance_log
    ADD COLUMN IF NOT EXISTS owner_group_id uuid,
    ADD COLUMN IF NOT EXISTS visibility character varying(16),
    ADD COLUMN IF NOT EXISTS co_owner_group_id uuid,
    ADD COLUMN IF NOT EXISTS tenancy_basis character varying(16);

-- ===================================================================
-- 2. THE LEDGER STAYS APPEND-ONLY, EXCEPT FOR ITS TENANCY
--
-- 001's trigger refuses every UPDATE, so the backfill below and every follow
-- re-stamp would raise. It is replaced on THIS table only; the shared
-- `raise_immutable_error()` is untouched. The comparison is over the whole row
-- minus the four tenancy columns, so a column a later file adds is protected
-- without restating this body.
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_append_only() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'provenance_log is append-only: DELETE is prohibited'
            USING ERRCODE = 'P0001';
    END IF;
    IF (to_jsonb(NEW) - ARRAY['owner_group_id', 'visibility', 'co_owner_group_id',
                              'tenancy_basis'])
       IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['owner_group_id', 'visibility', 'co_owner_group_id',
                              'tenancy_basis']) THEN
        RAISE EXCEPTION 'provenance_log is append-only: an UPDATE may change only the '
                        'tenancy columns (migration 421)'
            USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_provenance_log_append_only() FROM PUBLIC;
DROP TRIGGER IF EXISTS provenance_log_immutable ON public.provenance_log;
CREATE TRIGGER provenance_log_immutable
    BEFORE DELETE OR UPDATE ON public.provenance_log
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_provenance_log_append_only();

-- ===================================================================
-- 3. DERIVE EXISTING ROWS FROM THEIR RECORD, PER KIND; CLASSIFY ORPHANS
-- ===================================================================
UPDATE public.provenance_log p
   SET owner_group_id = c.owner_group_id, visibility = c.visibility,
       co_owner_group_id = NULL, tenancy_basis = 'record'
  FROM public.claims c
 WHERE p.record_type = 'claim' AND c.id = p.record_id AND p.tenancy_basis IS NULL;

UPDATE public.provenance_log p
   SET owner_group_id = e.owner_group_id, visibility = e.visibility,
       co_owner_group_id = NULL, tenancy_basis = 'record'
  FROM public.evidence e
 WHERE p.record_type = 'evidence' AND e.id = p.record_id AND p.tenancy_basis IS NULL;

UPDATE public.provenance_log p
   SET owner_group_id = t.owner_group_id, visibility = t.visibility,
       co_owner_group_id = NULL, tenancy_basis = 'record'
  FROM public.reasoning_traces t
 WHERE p.record_type = 'trace' AND t.id = p.record_id AND p.tenancy_basis IS NULL;

UPDATE public.provenance_log p
   SET owner_group_id = f.owner_group_id, visibility = f.visibility,
       co_owner_group_id = NULL, tenancy_basis = 'record'
  FROM public.frames f
 WHERE p.record_type = 'frame' AND f.id = p.record_id AND p.tenancy_basis IS NULL;

UPDATE public.provenance_log p
   SET owner_group_id = e.owner_group_id, visibility = e.visibility,
       co_owner_group_id = e.co_owner_group_id, tenancy_basis = 'record'
  FROM public.edges e
 WHERE p.record_type = 'edge' AND e.id = p.record_id AND p.tenancy_basis IS NULL;

UPDATE public.provenance_log p
   SET owner_group_id = COALESCE(a.scope_group_id,
                                 '00000000-0000-0000-0000-000000000000'::uuid),
       visibility = CASE WHEN a.scope_group_id IS NULL THEN 'public' ELSE 'group' END,
       co_owner_group_id = NULL, tenancy_basis = 'record'
  FROM public.agents a
 WHERE p.record_type = 'agent' AND a.id = p.record_id AND p.tenancy_basis IS NULL;

UPDATE public.provenance_log p
   SET owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid, visibility = 'public',
       co_owner_group_id = NULL, tenancy_basis = 'record'
  FROM public.analyses a
 WHERE p.record_type = 'analysis' AND a.id = p.record_id AND p.tenancy_basis IS NULL;

-- Everything left names no record: an orphan (section 1, item 2).
UPDATE public.provenance_log p
   SET owner_group_id = '00000000-0000-0000-0000-00000000dead'::uuid, visibility = 'group',
       co_owner_group_id = NULL, tenancy_basis = 'orphan'
 WHERE p.tenancy_basis IS NULL;

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT record_type, tenancy_basis, count(*) AS n
               FROM public.provenance_log GROUP BY 1, 2 ORDER BY 1, 2
    LOOP
        RAISE NOTICE '421 backfill: provenance_log record_type=% basis=% rows=%',
            r.record_type, r.tenancy_basis, r.n;
    END LOOP;
END $$;

ALTER TABLE public.provenance_log
    ALTER COLUMN owner_group_id SET NOT NULL,
    ALTER COLUMN visibility SET NOT NULL,
    ALTER COLUMN tenancy_basis SET NOT NULL;

-- ===================================================================
-- 4. 062's CONSTRAINTS (and 072's co-owner pair), VALIDATED AT CREATION
-- ===================================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.provenance_log'::regclass
                      AND conname = 'provenance_log_visibility_check') THEN
        ALTER TABLE public.provenance_log
            ADD CONSTRAINT provenance_log_visibility_check
            CHECK (visibility IN ('public', 'group'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.provenance_log'::regclass
                      AND conname = 'provenance_log_owner_group_fkey') THEN
        ALTER TABLE public.provenance_log
            ADD CONSTRAINT provenance_log_owner_group_fkey
            FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT;
    END IF;
    -- ('group', world) is a row nobody can read back. ('group', seed) is the
    -- same black hole, and it is admitted for an ORPHAN only, on purpose
    -- (section 1, item 2): never for a row about a record that exists.
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.provenance_log'::regclass
                      AND conname = 'provenance_log_group_needs_real_group') THEN
        ALTER TABLE public.provenance_log
            ADD CONSTRAINT provenance_log_group_needs_real_group CHECK (
                visibility <> 'group'
                OR (owner_group_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND (owner_group_id <> '00000000-0000-0000-0000-00000000dead'::uuid
                         OR tenancy_basis = 'orphan')));
    END IF;
    -- A `record` row carries whatever pair its record has, ('public', seed)
    -- included: 074's legacy arm leaves rows public and seed-owned.
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.provenance_log'::regclass
                      AND conname = 'provenance_log_tenancy_basis_check') THEN
        ALTER TABLE public.provenance_log
            ADD CONSTRAINT provenance_log_tenancy_basis_check CHECK (
                (tenancy_basis = 'record'
                 AND (visibility <> 'group'
                      OR owner_group_id <> '00000000-0000-0000-0000-00000000dead'::uuid))
                OR (tenancy_basis = 'orphan' AND visibility = 'group'
                    AND owner_group_id = '00000000-0000-0000-0000-00000000dead'::uuid
                    AND co_owner_group_id IS NULL));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.provenance_log'::regclass
                      AND conname = 'provenance_log_co_owner_fkey') THEN
        ALTER TABLE public.provenance_log
            ADD CONSTRAINT provenance_log_co_owner_fkey
            FOREIGN KEY (co_owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.provenance_log'::regclass
                      AND conname = 'provenance_log_co_owner_shape') THEN
        ALTER TABLE public.provenance_log
            ADD CONSTRAINT provenance_log_co_owner_shape CHECK (
                co_owner_group_id IS NULL
                OR (visibility = 'group' AND co_owner_group_id <> owner_group_id
                    AND record_type = 'edge'));
    END IF;
END $$;

-- The row policy's predicate (`owner_group_id = ANY(...)` beside `visibility`).
CREATE INDEX IF NOT EXISTS provenance_log_group_owner_idx
    ON public.provenance_log (owner_group_id) WHERE visibility = 'group';

-- ===================================================================
-- 5. THE WRITE SIDE: STAMPED FROM THE RECORD, AND FOLLOWING IT
-- ===================================================================
-- The oracle: the record's (owner, visibility, co-owner), its row locked FOR
-- SHARE, or no row when the record does not exist (or the kind is unknown).
-- A maintenance-owned definer, so the read of the FORCEd record tables finds
-- the record for any writer (their `epigraph_definer_bypass()` arms). It is
-- not granted to the application role: it would answer for any id.
CREATE OR REPLACE FUNCTION public.epigraph_provenance_record_tenancy(p_type text, p_id uuid)
RETURNS TABLE (g uuid, v character varying(16), co uuid)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_type = 'claim' THEN
        RETURN QUERY SELECT c.owner_group_id, c.visibility, NULL::uuid
                       FROM public.claims c WHERE c.id = p_id FOR SHARE;
    ELSIF p_type = 'evidence' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility, NULL::uuid
                       FROM public.evidence e WHERE e.id = p_id FOR SHARE;
    ELSIF p_type = 'trace' THEN
        RETURN QUERY SELECT t.owner_group_id, t.visibility, NULL::uuid
                       FROM public.reasoning_traces t WHERE t.id = p_id FOR SHARE;
    ELSIF p_type = 'frame' THEN
        RETURN QUERY SELECT f.owner_group_id, f.visibility, NULL::uuid
                       FROM public.frames f WHERE f.id = p_id FOR SHARE;
    ELSIF p_type = 'edge' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility, e.co_owner_group_id
                       FROM public.edges e WHERE e.id = p_id FOR SHARE;
    ELSIF p_type = 'agent' THEN
        RETURN QUERY SELECT COALESCE(a.scope_group_id,
                                     '00000000-0000-0000-0000-000000000000'::uuid),
                            (CASE WHEN a.scope_group_id IS NULL THEN 'public'
                                  ELSE 'group' END)::character varying(16),
                            NULL::uuid
                       FROM public.agents a WHERE a.id = p_id FOR SHARE;
    ELSIF p_type = 'analysis' THEN
        RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,
                            'public'::character varying(16), NULL::uuid
                       FROM public.analyses a WHERE a.id = p_id;
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_provenance_record_tenancy(text, uuid) FROM PUBLIC;

-- The stamp: the record's pair over any declaration, or an orphan.
CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_inherit_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record;
BEGIN
    SELECT * INTO r FROM public.epigraph_provenance_record_tenancy(NEW.record_type, NEW.record_id);
    IF FOUND THEN
        NEW.owner_group_id    := r.g;
        NEW.visibility        := r.v;
        NEW.co_owner_group_id := r.co;
        NEW.tenancy_basis     := 'record';
    ELSE
        NEW.owner_group_id    := '00000000-0000-0000-0000-00000000dead'::uuid;
        NEW.visibility        := 'group';
        NEW.co_owner_group_id := NULL;
        NEW.tenancy_basis     := 'orphan';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_provenance_log_inherit_tenancy() FROM PUBLIC;
DROP TRIGGER IF EXISTS provenance_log_inherit_tenancy ON public.provenance_log;
CREATE TRIGGER provenance_log_inherit_tenancy
    BEFORE INSERT ON public.provenance_log
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_provenance_log_inherit_tenancy();

-- The per-kind follow arms. AFTER UPDATE, on the RECORD table, so no
-- `provenance_log` trigger restamps its own row (115's owner guard and
-- `no_other_table_restamps_its_owner_on_update`). A row trigger with a WHEN
-- clause, not a statement trigger over transition tables: it fires only on a
-- record whose pair changed, so the hot UPDATEs (truth values, embeddings,
-- labels) never reach it. NO column list (`UPDATE OF ...`), on purpose: a
-- column list matches the columns an UPDATE names, not the ones a BEFORE
-- trigger rewrites, and `edges_tenancy` re-stamps an edge's pair when an
-- UPDATE moves only its endpoints; the WHEN clause compares the final row.
-- TG_ARGV[0] is the record_type the table's rows are
-- logged under. A maintenance-owned definer, because the session that
-- re-tenants a record (the privatization batch, an operator verb,
-- propagation's own definer) is not one the application role's grants admit,
-- and the ledger must follow whoever moved the record.
CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_follow() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16); co uuid;
BEGIN
    IF TG_TABLE_NAME = 'agents' THEN
        g  := COALESCE(NEW.scope_group_id, '00000000-0000-0000-0000-000000000000'::uuid);
        v  := CASE WHEN NEW.scope_group_id IS NULL THEN 'public' ELSE 'group' END;
        co := NULL;
    ELSIF TG_TABLE_NAME = 'edges' THEN
        g := NEW.owner_group_id; v := NEW.visibility; co := NEW.co_owner_group_id;
    ELSE
        g := NEW.owner_group_id; v := NEW.visibility; co := NULL;
    END IF;
    UPDATE public.provenance_log p
       SET owner_group_id = g, visibility = v, co_owner_group_id = co
     WHERE p.record_type = TG_ARGV[0]
       AND p.record_id = NEW.id
       AND p.tenancy_basis = 'record'
       AND (p.owner_group_id, p.visibility, p.co_owner_group_id) IS DISTINCT FROM (g, v, co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_provenance_log_follow() FROM PUBLIC;

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
                 ('claims', 'claim'), ('evidence', 'evidence'),
                 ('reasoning_traces', 'trace'), ('frames', 'frame')) AS k(tbl, kind)
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON public.%I',
                       r.tbl || '_provenance_log_inherit_tenancy', r.tbl);
        EXECUTE format(
          'CREATE TRIGGER %I AFTER UPDATE ON public.%I
             FOR EACH ROW
             WHEN ((OLD.owner_group_id, OLD.visibility)
                   IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
             EXECUTE FUNCTION public.epigraph_provenance_log_follow(%L)',
          r.tbl || '_provenance_log_inherit_tenancy', r.tbl, r.kind);
    END LOOP;
END $$;

DROP TRIGGER IF EXISTS edges_provenance_log_inherit_tenancy ON public.edges;
CREATE TRIGGER edges_provenance_log_inherit_tenancy
    AFTER UPDATE ON public.edges
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility, OLD.co_owner_group_id)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility, NEW.co_owner_group_id))
    EXECUTE FUNCTION public.epigraph_provenance_log_follow('edge');

DROP TRIGGER IF EXISTS agents_provenance_log_inherit_tenancy ON public.agents;
CREATE TRIGGER agents_provenance_log_inherit_tenancy
    AFTER UPDATE ON public.agents
    FOR EACH ROW
    WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id)
    EXECUTE FUNCTION public.epigraph_provenance_log_follow('agent');

-- ===================================================================
-- 6. ROW SECURITY (section 1, item 7)
-- ===================================================================
ALTER TABLE public.provenance_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.provenance_log FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS provenance_log_read ON public.provenance_log;
CREATE POLICY provenance_log_read ON public.provenance_log
    FOR SELECT TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR (owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[])
            AND (co_owner_group_id IS NULL
                 OR co_owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))));

-- READ-based on purpose (section 1, item 7): the stamp has set the pair to
-- the record's, so this admits a row exactly when the session reads its
-- record, and refuses an orphan (seed is memberless).
DROP POLICY IF EXISTS provenance_log_insert ON public.provenance_log;
CREATE POLICY provenance_log_insert ON public.provenance_log
    FOR INSERT TO PUBLIC
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR (owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[])
            AND (co_owner_group_id IS NULL
                 OR co_owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))));

-- Only a maintenance session or its definers (the follow arms).
DROP POLICY IF EXISTS provenance_log_maintenance_update ON public.provenance_log;
CREATE POLICY provenance_log_maintenance_update ON public.provenance_log
    FOR UPDATE TO PUBLIC
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));

-- 115's DELETE rule. There is no permissive DELETE policy, and the append-only
-- trigger refuses every DELETE; this binds a maintenance session's own delete
-- only if one is ever admitted.
DROP POLICY IF EXISTS provenance_log_delete_owner ON public.provenance_log;
CREATE POLICY provenance_log_delete_owner ON public.provenance_log
    AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

DROP TRIGGER IF EXISTS provenance_log_owner_immutable ON public.provenance_log;
CREATE TRIGGER provenance_log_owner_immutable
    BEFORE UPDATE OF owner_group_id, co_owner_group_id ON public.provenance_log
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id
          OR OLD.co_owner_group_id IS DISTINCT FROM NEW.co_owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();

-- 126's census, refusal-only (class T-PLAN), as `behavioral_executions` (240).
DROP POLICY IF EXISTS provenance_log_elevated_no_insert ON public.provenance_log;
CREATE POLICY provenance_log_elevated_no_insert ON public.provenance_log
    AS RESTRICTIVE FOR INSERT TO epigraph_app
    WITH CHECK (NOT (SELECT public.epigraph_is_elevated()));
DROP POLICY IF EXISTS provenance_log_elevated_no_update ON public.provenance_log;
CREATE POLICY provenance_log_elevated_no_update ON public.provenance_log
    AS RESTRICTIVE FOR UPDATE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));
DROP POLICY IF EXISTS provenance_log_elevated_no_delete ON public.provenance_log;
CREATE POLICY provenance_log_elevated_no_delete ON public.provenance_log
    AS RESTRICTIVE FOR DELETE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));

-- ===================================================================
-- 7. OWNERSHIP. Guarded on the role, as 074's section 6 and 240's 7.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_provenance_record_tenancy(text, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_provenance_log_inherit_tenancy() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_provenance_log_follow() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 421 definer '
                     'bodies stay owned by the migration runner.';
    END IF;
END $$;

COMMENT ON COLUMN public.provenance_log.owner_group_id IS
    'The owner group of the record the row is about (record_type, record_id), stamped at '
    'INSERT by provenance_log_inherit_tenancy and re-stamped when the record''s pair changes '
    '(migration 421). The memberless seed group for an orphan. Never declared by a writer.';
COMMENT ON COLUMN public.provenance_log.visibility IS
    'The visibility of the row''s record; see owner_group_id (migration 421).';
COMMENT ON COLUMN public.provenance_log.co_owner_group_id IS
    'The co-owner of the row''s record when it is a co-owned edge (072), else NULL '
    '(migration 421).';
COMMENT ON COLUMN public.provenance_log.tenancy_basis IS
    'record: the pair is the record''s. orphan: no record of that kind and id existed when '
    'the row was stamped, so the row is read by no application session (migration 421).';
