-- 426: an `experiments` row carries the tenancy of the hypothesis it tests,
-- and an `experiment_results` row the tenancy of its experiment, under
-- FORCEd row security (backlog 75d6dd3c, NRS T1, first slice).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- `experiments` and `experiment_results` (023) hold the design of an
-- experiment (`protocol`, `protocol_source`, `method_ids`) and its raw and
-- processed measurements. Neither had tenancy columns or row security: 069
-- ledgered `experiments` in `tenancy_exempt` (reviewer PENDING, residual
-- "protocol / protocol_source disclose the design of an experiment whose
-- hypothesis is a private claim. NOT CLOSED IN V1. Must become tier A before
-- PR-18 ships privatization"), and `experiment_results` was not in the
-- generated set at all. So EVERY application session read every experiment
-- and every result, a group-private hypothesis's included. The first-party
-- readers gate on the hypothesis claim (`hypothesis_target_of`), but a
-- raw query on the application DSN, or a reader that forgot the gate
-- (`get_for_hypothesis` on an unreadable hypothesis id), read them all. And
-- `epigraph_node_tenancy` met an `experiment` or `experiment_result` edge
-- endpoint as ('public', world), so the `result_of` and `analyzes` edges of a
-- private experiment were public edges.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- An experiment belongs to its hypothesis claim, and a result to its
-- experiment, so each takes its parent's pair (240's shape for workflow runs).
--
--   1. `owner_group_id uuid` and `visibility varchar(16)` on both tables, the
--      tier-A shape of 062 (the same CHECK, FK and group-needs-real-group
--      constraint names), NOT NULL with NO default.
--   2. The backfill (section 2): every experiment takes its hypothesis
--      claim's pair, every result its experiment's. Both parent columns are
--      NOT NULL foreign keys, so no row can be an orphan on a schema this
--      repository built; on one created out of band (023's header) a row the
--      backfill cannot derive refuses the file (EXP02), names the count and
--      changes nothing.
--   3. The stamps (BEFORE INSERT, maintenance-owned definers):
--      `experiments_inherit_tenancy` copies the hypothesis claim's pair, and
--      `experiment_results_inherit_tenancy` the experiment's, over any
--      declaration (070 arm (c)). A missing parent is 23503. Each locks its
--      parent (114 section 2(e)): a row inserted while its parent is being
--      re-tenanted either waits and takes the new pair, or commits first and
--      is re-stamped by item 4. The experiment stamp locks the claim
--      `FOR SHARE`. The result stamp locks the experiment
--      `FOR NO KEY UPDATE`, because a result submission then UPDATEs that
--      experiment's status in the same transaction: under `FOR SHARE` two
--      concurrent submissions to one experiment each held a share lock the
--      other's UPDATE waited on (40P01, measured). `FOR NO KEY UPDATE`
--      conflicts with itself and with the follow's UPDATE but not with the
--      foreign-key checks, so the second submission waits for the first
--      (227's and 420's choice for the same shape).
--   4. The follows (AFTER UPDATE OF the pair, WHEN it is DISTINCT, 240's
--      shape): `claims_experiments_inherit_tenancy` re-stamps a claim's
--      experiments, and `experiments_experiment_results_inherit_tenancy` an
--      experiment's results, whenever the parent's pair changes (the
--      privatization batch, `restrict-claims`, `reown`, `regroup`, publicize,
--      share-with-team, or any other maintenance re-tenant). The chain is
--      claim -> experiments -> results; nothing re-stamps a row from a trigger
--      on its own table.
--   5. `experiments_row_guard` / `experiment_results_row_guard` (BEFORE UPDATE
--      OF the parent column and `visibility`): the parent column never
--      changes (no writer re-points one, and a re-pointed row would keep its
--      old parent's pair; EXP03), and only a privileged writer (a maintenance
--      session or its definers: the follows) changes `visibility`, as 115's
--      `owner_immutable` guard does for `owner_group_id` (also installed).
--   6. Row security, ENABLEd and FORCEd, in 077's tier-A shape (the policy
--      set `experiment_triples` carries):
--        * `<t>_tenancy` (ALL): read when public or owned by a group in the
--          session's read set; write (INSERT, and the new row of an UPDATE)
--          only into a group in the session's WRITABLE set. That is the
--          routes' rule exactly: `experiment_loop.rs::admit` refuses every
--          experiment write unless the caller writes the hypothesis's owner
--          group, and the stamp gives the row that group.
--        * `<t>_delete_owner` (RESTRICTIVE, 115): a DELETE needs the owner
--          group writable.
--        * 126's census: refusal-only (class T-PLAN), the three restrictive
--          elevated policies; an elevated session reads experiments as its
--          plain viewer and writes none.
--   7. `epigraph_node_tenancy` (405's body, md5-guarded) gains an
--      `experiment` and an `experiment_result` arm, so an edge onto either
--      meets with the row's own pair at write time (`epigraph_edges_tenancy`),
--      in publicize and share re-meets and in the privatization boundary
--      re-meet. A one-time re-meet (section 7, 258 section 4's statement)
--      narrows every existing edge with a group-private experiment or result
--      endpoint.
--   8. `entity_types.tenancy_tier` = 'columns' for `experiment` and
--      `experiment_result` (069's vocabulary: the backing table has the NOT
--      NULL pair and RLS; `tenancy_coverage.rs` assertion (a) now checks
--      both), and 069's `tenancy_exempt` row for `experiments` goes: a
--      covered table keeps none.
--
-- NOT changed:
--   * `experiment_entities`, the third table of 001's experiment family. It
--     is the instance-wide entity registry (no claim, no parent, a global
--     unique index on (lower(canonical_name), entity_type); the application
--     role holds SELECT only) whose mentions and triples carry the tenancy
--     (062). No owner can be derived for a row, so its class needs an operator
--     ruling with the `entities` registry (docs/tenancy/AUTHORITY.md).
--   * `epigraph_propagate_tenancy`. Its derived loop keys on `claim_id`, and
--     its edge arm (d) meets an experiment endpoint as ('public', world); that
--     gives a `tests_hypothesis` edge its hypothesis's pair, which is the
--     experiment's own, so the answer is the same. An edge from an experiment
--     to a claim OTHER than its hypothesis is met only with that claim there.
--   * Re-tenanting an experiment (through its hypothesis) does not re-meet
--     the edges with no claim endpoint (`result_of`, `analyzes`), as 368 left
--     the paper and registry endpoints: they keep the pair they were met with
--     until an operator re-meets them. Their write-time stamp and this file's
--     one-time re-meet are correct; the re-tenant follow is a later slice.
--   * grants: the application role keeps SELECT, INSERT, UPDATE and DELETE on
--     both tables (118), and the readers keep their hypothesis gate (defense
--     in depth; it now agrees with the row policy).
--   * the operator CLIs (`experiment`, `hypothesis`, `protocol_gen`,
--     `method_search`) run on the maintenance pool and still read every row.
--   * a private experiment on a public hypothesis is not expressible: the row
--     always carries its hypothesis's pair (backlog d24cfff7's design).
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Apply as the maintenance role or a superuser: section 0 refuses (EXP01)
-- whenever either table holds a row and the migrator cannot read every claim
-- and experiment, because an RLS-filtered backfill would find no private
-- parent. Before deploying, diff the live schema of both tables against 023
-- (023 says they were created out of band) and measure the orphans:
--   SELECT count(*) FROM experiments x
--    WHERE NOT EXISTS (SELECT 1 FROM claims c WHERE c.id = x.hypothesis_id);
-- A non-zero count blocks the migration (EXP02) until an operator resolves
-- those experiments.
--
-- Locks: SHARE ROW EXCLUSIVE on `claims` (writers wait, readers do not), then
-- ACCESS EXCLUSIVE on `experiments` and `experiment_results`, up front and in
-- the writers' order (an experiment insert locks its claim first), held
-- through the backfill so no claim is re-tenanted between the backfill and the
-- follow trigger. Migrate in a write-quiet window; a lock not taken within the
-- 3s `lock_timeout` aborts the file with nothing changed.
--
-- DEPLOY ORDER: migrate, then the binary built with this change (it lists both
-- tables in `FORCE_PROTECTED_SET` and requires this file's triggers once their
-- functions exist; the operator CLIs account for the rows the follows
-- re-stamp). An older binary runs unchanged on a migrated database: every API
-- experiment write is already on the caller's stamped transaction behind the
-- hypothesis write gate, so the row policy admits it; an older OPERATOR binary
-- refuses (rolls back) a restrict / reown / regroup batch over a claim that
-- has experiments, because its census does not expect the follow's updates.
--
-- Undo (roll the binary back first): `docs/runbooks/426-undo.sql` drops this
-- file's triggers, functions and policies, NO FORCE and DISABLE row security,
-- the constraints, indexes and columns, restores 405's oracle body, the
-- `derived` tiers and 069's `tenancy_exempt` row. Edges this file re-met STAY
-- re-met (fail-closed).

SET LOCAL lock_timeout = '3s';

LOCK TABLE public.claims IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE public.experiments IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.experiment_results IN ACCESS EXCLUSIVE MODE;

-- ===================================================================
-- 0. A BACKFILL NEEDS A MIGRATOR THAT READS EVERY PARENT (240's guard)
-- ===================================================================
DO $$
DECLARE reads_all boolean;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.experiments)
       AND NOT EXISTS (SELECT 1 FROM public.experiment_results) THEN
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
        RAISE EXCEPTION 'EXP01: migration 426 derives experiments rows from claims, which are '
                        'FORCEd, and role % cannot read every claim (not a superuser, no '
                        'BYPASSRLS, not a member of epigraph_maintenance); nothing was changed. '
                        'Run as a superuser or maintenance login.', current_user
            USING ERRCODE = '42501';
    END IF;
END $$;

-- The oracle this file re-states must be the body it was written from
-- (405's). A later migration that re-bodied it must be merged by hand.
DO $$
DECLARE v_node text;
BEGIN
    SELECT md5(p.prosrc) INTO v_node FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)');
    IF v_node IS DISTINCT FROM 'c93127fbae664606bfa2cdd5485dd22b' THEN
        RAISE EXCEPTION '426: epigraph_node_tenancy (prosrc md5 %) is not the body 426 builds '
                        'on (405''s). Another migration re-bodied it; nothing was changed',
                        COALESCE(v_node, '(absent)')
              USING ERRCODE = '55000',
                    HINT = 'Re-state the MERGED body in a later migration instead.';
    END IF;
END $$;

-- ===================================================================
-- 1. THE COLUMNS, NULLABLE UNTIL THE DERIVATION HAS RUN
--
-- DRIFT GUARD (062's, 240's): a column of either name in another shape is
-- not this file's, and ADD COLUMN IF NOT EXISTS would pass it silently.
-- ===================================================================
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT table_name, column_name, data_type
               FROM information_schema.columns
              WHERE table_schema = 'public'
                AND table_name IN ('experiments', 'experiment_results')
                AND column_name IN ('owner_group_id', 'visibility')
    LOOP
        IF (r.column_name = 'owner_group_id' AND r.data_type <> 'uuid')
        OR (r.column_name = 'visibility' AND r.data_type <> 'character varying') THEN
            RAISE EXCEPTION 'public.%.% already exists as %, a shape 426 did not create. '
                            'Reconcile by hand, then re-run.',
                r.table_name, r.column_name, r.data_type;
        END IF;
    END LOOP;
END $$;

ALTER TABLE public.experiments
    ADD COLUMN IF NOT EXISTS owner_group_id uuid,
    ADD COLUMN IF NOT EXISTS visibility character varying(16);
ALTER TABLE public.experiment_results
    ADD COLUMN IF NOT EXISTS owner_group_id uuid,
    ADD COLUMN IF NOT EXISTS visibility character varying(16);

-- ===================================================================
-- 2. DERIVE EXISTING ROWS FROM THEIR PARENT, OR REFUSE
-- ===================================================================
UPDATE public.experiments x
   SET owner_group_id = c.owner_group_id,
       visibility     = c.visibility
  FROM public.claims c
 WHERE c.id = x.hypothesis_id
   AND (x.owner_group_id, x.visibility) IS DISTINCT FROM (c.owner_group_id, c.visibility);

UPDATE public.experiment_results r
   SET owner_group_id = x.owner_group_id,
       visibility     = x.visibility
  FROM public.experiments x
 WHERE x.id = r.experiment_id
   AND (r.owner_group_id, r.visibility) IS DISTINCT FROM (x.owner_group_id, x.visibility);

DO $$
DECLARE n_exp bigint; n_res bigint;
BEGIN
    SELECT count(*) INTO n_exp FROM public.experiments
     WHERE owner_group_id IS NULL OR visibility IS NULL;
    SELECT count(*) INTO n_res FROM public.experiment_results
     WHERE owner_group_id IS NULL OR visibility IS NULL;
    IF n_exp > 0 OR n_res > 0 THEN
        RAISE EXCEPTION 'EXP02: migration 426 cannot derive an owner for % experiments row(s) '
                        '(no hypothesis claim) and % experiment_results row(s) (no '
                        'experiment), so no tenancy can be inherited; nothing was changed. '
                        'Resolve those rows (an operator decision) and re-run.', n_exp, n_res
            USING ERRCODE = '23503';
    END IF;
END $$;

ALTER TABLE public.experiments
    ALTER COLUMN owner_group_id SET NOT NULL,
    ALTER COLUMN visibility SET NOT NULL;
ALTER TABLE public.experiment_results
    ALTER COLUMN owner_group_id SET NOT NULL,
    ALTER COLUMN visibility SET NOT NULL;

-- ===================================================================
-- 3. 062's CONSTRAINTS, VALIDATED AT CREATION
-- ===================================================================
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['experiments', 'experiment_results'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_constraint
                        WHERE conrelid = format('public.%I', t)::regclass
                          AND conname = t || '_visibility_check') THEN
            EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I '
                           'CHECK (visibility IN (''public'', ''group''))',
                           t, t || '_visibility_check');
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_constraint
                        WHERE conrelid = format('public.%I', t)::regclass
                          AND conname = t || '_owner_group_fkey') THEN
            EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I '
                           'FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) '
                           'ON DELETE RESTRICT',
                           t, t || '_owner_group_fkey');
        END IF;
        -- ('group', world) and ('group', seed) are rows nobody can read back:
        -- both groups are memberless by design (062). A ('public', seed) row
        -- (074's legacy arm) stays admissible.
        IF NOT EXISTS (SELECT 1 FROM pg_constraint
                        WHERE conrelid = format('public.%I', t)::regclass
                          AND conname = t || '_group_needs_real_group') THEN
            EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I CHECK ('
                           'visibility <> ''group'' OR owner_group_id NOT IN ('
                           '''00000000-0000-0000-0000-000000000000''::uuid, '
                           '''00000000-0000-0000-0000-00000000dead''::uuid))',
                           t, t || '_group_needs_real_group');
        END IF;
    END LOOP;
END $$;

-- The row policy's predicate (`owner_group_id = ANY(...)` beside `visibility`).
CREATE INDEX IF NOT EXISTS experiments_group_owner_idx
    ON public.experiments (owner_group_id) WHERE visibility = 'group';
CREATE INDEX IF NOT EXISTS experiment_results_group_owner_idx
    ON public.experiment_results (owner_group_id) WHERE visibility = 'group';

-- ===================================================================
-- 4. THE WRITE SIDE: STAMPED FROM THE PARENT, AND FOLLOWING IT
-- ===================================================================
-- The experiment stamp. A maintenance-owned definer so the read of the FORCEd
-- `claims` finds the hypothesis for any writer (077's
-- `epigraph_definer_bypass()` arm). It returns nothing to the caller but the
-- row it stamps; the row policy then decides whether the caller may write it.
CREATE OR REPLACE FUNCTION public.epigraph_experiment_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16);
BEGIN
    SELECT c.owner_group_id, c.visibility INTO g, v
      FROM public.claims c WHERE c.id = NEW.hypothesis_id
       FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'epigraph tenancy: experiments.hypothesis_id=% names no claim',
                        NEW.hypothesis_id
            USING ERRCODE = '23503';
    END IF;
    NEW.owner_group_id := g;
    NEW.visibility     := v;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_experiment_inherit_tenancy() FROM PUBLIC;
DROP TRIGGER IF EXISTS experiments_inherit_tenancy ON public.experiments;
CREATE TRIGGER experiments_inherit_tenancy
    BEFORE INSERT ON public.experiments
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_experiment_inherit_tenancy();

-- The result stamp: the experiment's pair (already its hypothesis's).
-- FOR NO KEY UPDATE, not FOR SHARE: the submitting transaction UPDATEs this
-- experiment next (section 1, item 3).
CREATE OR REPLACE FUNCTION public.epigraph_experiment_result_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16);
BEGIN
    SELECT x.owner_group_id, x.visibility INTO g, v
      FROM public.experiments x WHERE x.id = NEW.experiment_id
       FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'epigraph tenancy: experiment_results.experiment_id=% names no '
                        'experiment', NEW.experiment_id
            USING ERRCODE = '23503';
    END IF;
    NEW.owner_group_id := g;
    NEW.visibility     := v;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_experiment_result_inherit_tenancy() FROM PUBLIC;
DROP TRIGGER IF EXISTS experiment_results_inherit_tenancy ON public.experiment_results;
CREATE TRIGGER experiment_results_inherit_tenancy
    BEFORE INSERT ON public.experiment_results
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_experiment_result_inherit_tenancy();

-- A hypothesis's experiments follow it. AFTER UPDATE, on the PARENT, so no
-- trigger on `experiments` restamps its own row (115's owner guard and
-- `no_other_table_restamps_its_owner_on_update`). A row trigger with a WHEN
-- clause: it fires only on a claim whose pair changed, so the hot `claims`
-- UPDATEs (truth values, embeddings, labels) never reach its body. A
-- maintenance-owned definer, because the session that re-tenants a claim is
-- not one the application role's grants would admit, and the experiments must
-- follow whoever moved the claim.
CREATE OR REPLACE FUNCTION public.epigraph_claim_experiments_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE public.experiments x
       SET owner_group_id = NEW.owner_group_id,
           visibility     = NEW.visibility
     WHERE x.hypothesis_id = NEW.id
       AND (x.owner_group_id, x.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_claim_experiments_follow() FROM PUBLIC;
DROP TRIGGER IF EXISTS claims_experiments_inherit_tenancy ON public.claims;
CREATE TRIGGER claims_experiments_inherit_tenancy
    AFTER UPDATE OF owner_group_id, visibility ON public.claims
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_claim_experiments_follow();

-- An experiment's results follow it (and so, through the trigger above, its
-- hypothesis). The follow's own UPDATE names both columns, so this fires.
CREATE OR REPLACE FUNCTION public.epigraph_experiment_results_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE public.experiment_results r
       SET owner_group_id = NEW.owner_group_id,
           visibility     = NEW.visibility
     WHERE r.experiment_id = NEW.id
       AND (r.owner_group_id, r.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_experiment_results_follow() FROM PUBLIC;
DROP TRIGGER IF EXISTS experiments_experiment_results_inherit_tenancy ON public.experiments;
CREATE TRIGGER experiments_experiment_results_inherit_tenancy
    AFTER UPDATE OF owner_group_id, visibility ON public.experiments
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_experiment_results_follow();

-- ===================================================================
-- 5. THE ROW GUARDS (section 1, item 5)
-- ===================================================================
-- Invoker: it reads no table. The parent column never changes (for anyone:
-- a re-pointed row would keep its old parent's pair, and nothing re-stamps it
-- on its own table); `visibility` changes only for a privileged writer (the
-- follows run as their maintenance owner), as 115's guard rules the owner.
CREATE OR REPLACE FUNCTION public.epigraph_experiment_row_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE moved boolean;
BEGIN
    -- PL/pgSQL resolves every record field an expression names, so each
    -- table's parent column is read only on its own branch.
    IF TG_TABLE_NAME = 'experiments' THEN
        moved := OLD.hypothesis_id IS DISTINCT FROM NEW.hypothesis_id;
    ELSE
        moved := OLD.experiment_id IS DISTINCT FROM NEW.experiment_id;
    END IF;
    IF moved THEN
        RAISE EXCEPTION 'EXP03: epigraph tenancy: an UPDATE of %.% moves it to another parent; '
                        'a row carries its parent''s tenancy and is never re-pointed',
                        TG_TABLE_NAME, OLD.id
            USING ERRCODE = '42501';
    END IF;
    IF OLD.visibility IS DISTINCT FROM NEW.visibility
       AND NOT public.epigraph_session_is_privileged_writer() THEN
        RAISE EXCEPTION 'EXP04: epigraph tenancy: an UPDATE of %.% changes its visibility; '
                        'it follows its parent''s, and only a maintenance session re-tenants it',
                        TG_TABLE_NAME, OLD.id
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_experiment_row_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS experiments_row_guard ON public.experiments;
CREATE TRIGGER experiments_row_guard
    BEFORE UPDATE OF hypothesis_id, visibility ON public.experiments
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_experiment_row_guard();
DROP TRIGGER IF EXISTS experiment_results_row_guard ON public.experiment_results;
CREATE TRIGGER experiment_results_row_guard
    BEFORE UPDATE OF experiment_id, visibility ON public.experiment_results
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_experiment_row_guard();

DROP TRIGGER IF EXISTS experiments_owner_immutable ON public.experiments;
CREATE TRIGGER experiments_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.experiments
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();
DROP TRIGGER IF EXISTS experiment_results_owner_immutable ON public.experiment_results;
CREATE TRIGGER experiment_results_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.experiment_results
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();

-- ===================================================================
-- 6. ROW SECURITY (section 1, item 6): 077's tier-A policy set
-- ===================================================================
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['experiments', 'experiment_results'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);

        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_tenancy', t);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR ALL TO PUBLIC '
            'USING ((SELECT public.epigraph_bypass()) '
            '    OR (SELECT public.epigraph_definer_bypass()) '
            '    OR visibility = ''public'' '
            '    OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[])) '
            'WITH CHECK ((SELECT public.epigraph_bypass()) '
            '    OR (SELECT public.epigraph_definer_bypass()) '
            '    OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]))',
            t || '_tenancy', t);

        -- 115's DELETE rule.
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_delete_owner', t);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I AS RESTRICTIVE FOR DELETE TO PUBLIC '
            'USING ((SELECT public.epigraph_bypass()) '
            '    OR (SELECT public.epigraph_definer_bypass()) '
            '    OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]))',
            t || '_delete_owner', t);

        -- 126's census, refusal-only (class T-PLAN), as `behavioral_executions`
        -- (240) and `provenance_log` (421).
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_elevated_no_insert', t);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I AS RESTRICTIVE FOR INSERT TO epigraph_app '
            'WITH CHECK (NOT (SELECT public.epigraph_is_elevated()))',
            t || '_elevated_no_insert', t);
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_elevated_no_update', t);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I AS RESTRICTIVE FOR UPDATE TO epigraph_app '
            'USING (NOT (SELECT public.epigraph_is_elevated()))',
            t || '_elevated_no_update', t);
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_elevated_no_delete', t);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I AS RESTRICTIVE FOR DELETE TO epigraph_app '
            'USING (NOT (SELECT public.epigraph_is_elevated()))',
            t || '_elevated_no_delete', t);
    END LOOP;
END $$;

-- ===================================================================
-- 7. THE ORACLE: 405's body plus the experiment and result arms
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_node_tenancy(p_id uuid, p_type text)
RETURNS TABLE (g uuid, v character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF p_type = 'claim' THEN
        RETURN QUERY SELECT c.owner_group_id, c.visibility FROM public.claims c WHERE c.id = p_id;
    ELSIF p_type = 'evidence' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility FROM public.evidence e WHERE e.id = p_id;
    ELSIF p_type = 'workflow' THEN
        -- 219: a plan's row carries its tenancy since 183.
        RETURN QUERY SELECT w.owner_group_id, w.visibility FROM public.workflows w WHERE w.id = p_id;
    ELSIF p_type = 'paper' THEN
        -- 246: a paper's row carries its ingest's tenancy.
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.papers p WHERE p.id = p_id;
    ELSIF p_type = 'frame' THEN
        -- 258: the four registries carry their tenancy since 062.
        RETURN QUERY SELECT f.owner_group_id, f.visibility FROM public.frames f WHERE f.id = p_id;
    ELSIF p_type = 'context' THEN
        RETURN QUERY SELECT x.owner_group_id, x.visibility FROM public.contexts x WHERE x.id = p_id;
    ELSIF p_type = 'perspective' THEN
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.perspectives p WHERE p.id = p_id;
    ELSIF p_type = 'community' THEN
        RETURN QUERY SELECT m.owner_group_id, m.visibility FROM public.communities m WHERE m.id = p_id;
    ELSIF p_type = 'agent' THEN
        -- 405: a group author node carries its ingest's tenancy. Every other
        -- agent (no scope) finds no row here and gets the old answer below.
        RETURN QUERY SELECT a.scope_group_id, 'group'::character varying(16)
                       FROM public.agents a
                      WHERE a.id = p_id AND a.scope_group_id IS NOT NULL;
    ELSIF p_type = 'experiment' THEN
        -- 426: an experiment carries its hypothesis's tenancy.
        RETURN QUERY SELECT q.owner_group_id, q.visibility FROM public.experiments q WHERE q.id = p_id;
    ELSIF p_type = 'experiment_result' THEN
        -- 426: a result carries its experiment's tenancy.
        RETURN QUERY SELECT k.owner_group_id, k.visibility
                       FROM public.experiment_results k WHERE k.id = p_id;
    END IF;
    -- An edge pointing at an unscoped agent or a task has no tenancy of its own,
    -- so it contributes 'public' to the meet and never BLOCKS privatization.
    IF NOT FOUND THEN
        RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,
                            'public'::character varying(16);
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_node_tenancy(uuid, text) FROM PUBLIC;

-- ===================================================================
-- 8. THE ONE-TIME RE-MEET OF EDGES WITH A GROUP-PRIVATE EXPERIMENT OR RESULT
-- ===================================================================
-- 258 section 4's statement, driven from the group-private experiment and
-- result rows by equi-joins (source side, target side), so it never scans
-- `edges` for a type. The rule is the propagation's: an edge takes the meet
-- only when the meet is `group`, never widens, is written only when its
-- (owner, visibility, co-owner) triple differs, and an edge already
-- group-private keeps every group it requires (a legacy declared edge goes
-- co-owned rather than to the experiment's group alone). An edge whose meet
-- and current tuple need three groups is HELD and counted; one with a
-- dangling endpoint is SKIPPED and counted (an UPDATE of `edges` fires
-- `edges_validate_refs`, and one dangling endpoint would abort this file).
-- Section 0's guard has already refused a migrator that cannot read every row
-- when either table is non-empty; with both empty there is no edge to meet.
DO $$
DECLARE v_summary text; v_total bigint; v_held bigint; v_dangling bigint;
BEGIN
    -- `epigraph_node_tenancy` runs as its owner, the maintenance role, which is
    -- subject to row security and reaches the FORCEd kernel through
    -- `epigraph_definer_bypass()`. A runner session with `row_security = off`
    -- would make that frame raise instead, so it is turned on for the rest of
    -- this transaction, as 318 does; a superuser runner is unaffected.
    PERFORM pg_catalog.set_config('row_security', 'on', true);
    WITH exp_edges AS (
        SELECT x.id FROM public.edges x
          JOIN public.experiments r ON x.source_type = 'experiment' AND x.source_id = r.id
         WHERE r.visibility <> 'public'
        UNION
        SELECT x.id FROM public.edges x
          JOIN public.experiments r ON x.target_type = 'experiment' AND x.target_id = r.id
         WHERE r.visibility <> 'public'
        UNION
        SELECT x.id FROM public.edges x
          JOIN public.experiment_results r
            ON x.source_type = 'experiment_result' AND x.source_id = r.id
         WHERE r.visibility <> 'public'
        UNION
        SELECT x.id FROM public.edges x
          JOIN public.experiment_results r
            ON x.target_type = 'experiment_result' AND x.target_id = r.id
         WHERE r.visibility <> 'public'
    ), m AS (
        SELECT e2.id, e2.relationship,
               e2.source_id, e2.source_type, e2.target_id, e2.target_type,
               e2.visibility AS old_v, e2.owner_group_id AS old_g,
               e2.co_owner_group_id AS old_co,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM exp_edges k
          JOIN public.edges e2 ON e2.id = k.id
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e2.source_id, e2.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e2.target_id, e2.target_type) t
    ), n AS (
        SELECT m.*,
               ARRAY(SELECT DISTINCT x
                       FROM unnest(ARRAY[m.co,
                                         CASE WHEN m.old_v = 'group' THEN m.old_g END,
                                         CASE WHEN m.old_v = 'group' THEN m.old_co END]) x
                      WHERE x IS NOT NULL AND x <> m.g) AS others
          FROM m
         WHERE m.v = 'group'
    ), d AS (
        SELECT n.id, n.relationship, n.g, n.v, n.others[1] AS co,
               cardinality(n.others) > 1 AS held,
               (public.validate_edge_reference(n.source_id, n.source_type)
                AND public.validate_edge_reference(n.target_id, n.target_type)) AS refs_ok,
               CASE WHEN n.old_v = 'public' THEN 'public to group'
                    WHEN n.others[1] IS NOT NULL AND n.old_co IS NULL THEN 'group to co-owned'
                    WHEN n.old_g IS DISTINCT FROM n.g THEN 'group to another group'
                    ELSE 'co-owner changed' END AS transition
          FROM n
         WHERE (n.old_g, n.old_v, n.old_co) IS DISTINCT FROM (n.g, n.v, n.others[1])
    ), upd AS (
        UPDATE public.edges e
           SET owner_group_id    = d.g,
               visibility        = d.v,
               co_owner_group_id = d.co
          FROM d
         WHERE e.id = d.id
           AND NOT d.held
           AND d.refs_ok
        RETURNING d.relationship, d.transition
    ), counts AS (
        SELECT relationship, transition, count(*) AS n FROM upd GROUP BY 1, 2
    )
    SELECT COALESCE((SELECT sum(n) FROM counts), 0),
           COALESCE((SELECT string_agg(format('%s %s: %s', relationship, transition, n), '; '
                                       ORDER BY relationship, transition) FROM counts), 'none'),
           (SELECT count(*) FROM d WHERE d.held AND d.refs_ok),
           (SELECT count(*) FROM d WHERE NOT d.refs_ok)
      INTO v_total, v_summary, v_held, v_dangling;
    RAISE NOTICE '426: re-met % edge(s) with a group-private experiment or experiment_result '
                 'endpoint (%); % held (they need three groups); % skipped with a dangling '
                 'endpoint', v_total, v_summary, v_held, v_dangling;
END $$;

-- ===================================================================
-- 9. THE REGISTRIES
-- ===================================================================
-- 069's vocabulary: the backing table now has the NOT NULL pair and RLS.
UPDATE public.entity_types SET tenancy_tier = 'columns'
 WHERE type_name IN ('experiment', 'experiment_result');

-- A covered table keeps no exemption.
DELETE FROM public.tenancy_exempt WHERE table_name = 'experiments';

-- ===================================================================
-- 10. OWNERSHIP. Guarded on the role, as 074's section 6 and 240's 7.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_experiment_inherit_tenancy() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_experiment_result_inherit_tenancy() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_claim_experiments_follow() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_experiment_results_follow() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_node_tenancy(uuid, text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 426 definer '
                     'bodies stay owned by the migration runner.';
    END IF;
END $$;

COMMENT ON COLUMN public.experiments.owner_group_id IS
    'The owner group of the experiment''s hypothesis claim, stamped at INSERT by '
    'experiments_inherit_tenancy and re-stamped when the claim''s pair changes '
    '(migration 426). Never declared by a writer.';
COMMENT ON COLUMN public.experiments.visibility IS
    'The visibility of the experiment''s hypothesis claim; see owner_group_id (migration 426).';
COMMENT ON COLUMN public.experiment_results.owner_group_id IS
    'The owner group of the result''s experiment (so of its hypothesis claim), stamped at '
    'INSERT by experiment_results_inherit_tenancy and re-stamped when the experiment''s pair '
    'changes (migration 426). Never declared by a writer.';
COMMENT ON COLUMN public.experiment_results.visibility IS
    'The visibility of the result''s experiment; see owner_group_id (migration 426).';
