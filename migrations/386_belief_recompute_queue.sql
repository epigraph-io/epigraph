-- 386_belief_recompute_queue.sql
-- A trigger-filled queue of claims whose cached belief is owed a recompute
-- (backlog d67397eb, first of its three PRs: the queue, its triggers and the
-- maintenance drain).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `claims.{belief, plausibility, pignistic_prob, mass_on_empty,
-- mass_on_missing, open_world_mass, belief_frame_id}` is ONE shared cache per
-- claim, folded from the claim's admissible BBAs. Nothing in the schema
-- records that a cache is stale: the request path refolds the claim it is
-- writing, viewer-scoped, and a write that bypasses it (a script, a retract
-- cascade on another claim, an edge whose deletion makes an edge-factor BBA
-- inadmissible) leaves the cache as it was until an operator lists the claim
-- for `recompute_claim_belief`. There was no list to give it.
--
-- This file makes the debt durable: every write that can move a claim's fold
-- leaves the claim in `belief_recompute_queue`, in the writer's own
-- transaction, and `recompute_claim_belief --from-queue` (the maintenance
-- timer, deploy/systemd/epigraph-recompute-belief.*) refolds and dequeues it.
-- Triggers, not writer code, so no write path can forget.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- `public.belief_recompute_queue`, one row per owed claim:
--   claim_id     the claim (PRIMARY KEY: a claim is queued at most once)
--   reason       what queued it last: 'mass_function' (a BBA of the claim was
--                inserted, updated or deleted), 'edge' (a belief-moving edge
--                into it changed), 'operator' (an operator's hand enqueue,
--                e.g. a seeding of caches known to be stale)
--   enqueued_at  clock time of the LATEST enqueue (see 3)
-- No foreign key to `claims`: a claim delete cascades into `mass_functions`,
-- whose DELETE trigger then queues the deleted claim; an FK would refuse
-- that and so refuse every claim delete. The drain dequeues a row whose claim
-- is gone.
--
-- `public.epigraph_relationship_moves_belief(text)`: whether an edge
-- relationship transmits belief, case-insensitively. KEEP IN STEP with
-- `epigraph_engine::sheaf::restriction_kind_with_profile`: true exactly for
-- its arms that are not `RestrictionKind::Neutral` (every profile maps the
-- same relationships; only the factors differ).
-- `crates/epigraph-cli/tests/belief_recompute_queue_drain.rs` reads both and
-- fails when they diverge.
--
-- Two statement-level trigger functions, SECURITY DEFINER, owner
-- `epigraph_maintenance`, EXECUTE revoked from PUBLIC, each fired AFTER
-- INSERT, AFTER UPDATE and AFTER DELETE through transition tables:
--   * `epigraph_enqueue_belief_recompute_bbas()` on `mass_functions`: queues
--     the `claim_id` of every row inserted or deleted, and BOTH the old and
--     the new `claim_id` of every row updated (a BBA can move between claims:
--     the dedup move keeps its row and re-points it). Every UPDATE counts:
--     retraction (`retracted_at`), masses, strength and tenancy all move the
--     fold or its admissibility.
--   * `epigraph_enqueue_belief_recompute_edges()` on `edges`: queues the
--     claim target (`target_type = 'claim'`) of every inserted or deleted edge
--     whose relationship moves belief, and the old and new claim target of
--     every updated edge whose old or new relationship does, when the update
--     changes what the fold can see: `valid_to`, `valid_from`, the
--     relationship, either endpoint, or the edge's tenancy (an edge-factor
--     BBA is admissible only while its edge is visible to the claim's
--     audience, `derivation_scope::cache_admissible_predicate`).
-- Each enqueue is
--   INSERT ... SELECT DISTINCT claim_id ... ORDER BY claim_id
--   ON CONFLICT (claim_id) DO UPDATE SET enqueued_at = GREATEST(old, new)
-- DISTINCT because one statement may touch a claim twice (an ON CONFLICT DO
-- UPDATE may not affect one row twice); ORDER BY so concurrent writers take
-- the queue rows' locks in one order.
--
-- ===================================================================
-- 3. WHY DO UPDATE, NOT DO NOTHING (the drain's correctness rests on it)
-- ===================================================================
--
-- The drain takes a queue row with `FOR UPDATE SKIP LOCKED`, folds the claim
-- and deletes the row in ONE transaction. With `DO NOTHING` an enqueue onto an
-- already-queued claim takes no lock: a writer that retracts a BBA
-- (uncommitted) while the drain holds the row would see the conflict, do
-- nothing, and commit after the drain folded WITHOUT the retraction and
-- deleted the row. The change would never be folded. `DO UPDATE` locks the
-- row until the writer commits: a drain that already holds it makes the
-- writer wait until the drain commits (the writer's upsert then inserts a
-- fresh row), and a drain that comes later skips the writer's locked row and
-- leaves it queued. The bump to the latest `enqueued_at` is what lets the
-- drain keep a row re-queued after its run began (`enqueued_at <= run
-- start` on the delete).
--
-- The cost on the write path: a writer holds the claim's queue row lock until
-- it commits, so two transactions writing BBAs or edges of ONE claim
-- serialize on it. Where the request path also writes that claim's cache it
-- already serialized on the `claims` row; where it does not (an edge whose
-- source has no belief yet, a target whose cache another frame owns) this
-- is a new wait. The ORDER BY orders the locks within one statement only:
-- two multi-statement transactions (two document ingests, say) that touch
-- the same claims in different statement orders can deadlock on queue rows,
-- and PostgreSQL then aborts one of them.
--
-- ===================================================================
-- 4. PRIVILEGES AND TENANCY
-- ===================================================================
--
-- The application role holds NO privilege on the queue (stricter than an
-- INSERT-only grant: an application session cannot even queue a claim id of
-- its choosing, or learn which claims are queued). Only the triggers write
-- it, through their owner; the maintenance role reads, updates and deletes
-- (the drain) and inserts (an operator's hand enqueue, reason 'operator').
-- No row security: no tenant-scoped session reads the table at all.
--
-- The table has a `claim_id`, so it is in the generated protected set of
-- `crates/epigraph-db/tests/tenancy_coverage.rs` and gets a `tenancy_exempt`
-- row (below): a queued id names a claim whose own tenancy governs every read
-- of it, and the drain reads the claim on the maintenance connection.
--
-- Owner: the enqueue's INSERT/UPDATE on the queue needs the owner's grants
-- (`epigraph_maintenance`'s, below). Under any other non-superuser owner the
-- enqueue is refused 42501 and so is every BBA and edge write; `tenancy_backfill
-- verify` reports the owner (registered at 386). Path: 172's form,
-- `SET search_path = pg_catalog, pg_temp`, every `public` name qualified.
--
-- ===================================================================
-- 5. DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- No binary depends on the queue being there, and no binary before this
-- change reads it. Migrate, then install the drain's timer. Until the timer
-- runs, the queue only grows (one row per touched claim, at most one per
-- claim in the corpus). The queue starts EMPTY: caches already stale at
-- migrate time are not queued by this file; queue them by hand on the
-- maintenance connection if wanted:
--   INSERT INTO public.belief_recompute_queue (claim_id, reason)
--   SELECT id, 'operator' FROM public.claims WHERE <the stale set>
--   ON CONFLICT (claim_id) DO NOTHING;
--
-- LOCK BUDGET: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `mass_functions`
-- and `edges` (blocks writes, not reads) for the catalog update only;
-- `lock_timeout` makes a busy table fail this migration fast (re-run it).
--
-- Undo: docs/runbooks/386-undo.sql (drops the triggers, the functions and the
-- queue with every row in it; roll the drain's timer back first).

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- THE QUEUE
-- ===================================================================
CREATE TABLE public.belief_recompute_queue (
    claim_id     uuid PRIMARY KEY,
    reason       text NOT NULL
                 CONSTRAINT belief_recompute_queue_reason_known
                 CHECK (reason IN ('mass_function', 'edge', 'operator')),
    enqueued_at  timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);
CREATE INDEX belief_recompute_queue_enqueued_at
    ON public.belief_recompute_queue (enqueued_at, claim_id);
COMMENT ON TABLE public.belief_recompute_queue IS
    'Migration 386: claims whose cached belief is owed a recompute, queued by triggers on '
    'mass_functions and on belief-moving edges in the writer''s transaction, and dequeued by '
    'recompute_claim_belief --from-queue on the maintenance connection. No FK to claims: a '
    'deleted claim''s row is dequeued by the drain.';

REVOKE ALL ON public.belief_recompute_queue FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        -- 077's ALTER DEFAULT PRIVILEGES handed the app role DML on the new
        -- table; take all of it back (section 4: not even SELECT).
        EXECUTE 'REVOKE ALL ON public.belief_recompute_queue FROM epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON public.belief_recompute_queue '
                'TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 386 queue is '
                     'readable and writable by its owner only.';
    END IF;
END $$;

-- The tenancy declaration (section 4). `reviewed_by` is 'PENDING': nobody has
-- reviewed this exemption yet.
INSERT INTO public.tenancy_exempt (table_name, reason, residual, reviewed_by) VALUES
 ('belief_recompute_queue',
  'Migration 386: a work queue of claim ids whose cached belief is owed a recompute, '
  'written only by the enqueue trigger definers on mass_functions and edges and read, '
  'updated and deleted by the maintenance drain (recompute_claim_belief --from-queue). '
  'No row security and no tenancy columns: the application role holds no privilege on '
  'it at all, and each row names a claim whose own tenancy governs every read of it.',
  'A login holding the maintenance role (or a superuser) learns which claims, across '
  'every group, had a BBA or a belief-moving edge written since the last drain, and '
  'when. The application role learns nothing from the table.',
  'PENDING')
ON CONFLICT (table_name) DO NOTHING;

-- ===================================================================
-- WHICH RELATIONSHIPS MOVE BELIEF
-- ===================================================================
-- KEEP IN STEP with `epigraph_engine::sheaf::restriction_kind_with_profile`
-- (section 2): its non-Neutral arms, lower-cased.
CREATE FUNCTION public.epigraph_relationship_moves_belief(p_relationship text)
RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT pg_catalog.lower(p_relationship) IN (
        'supports', 'corroborates',
        'elaborates', 'specializes',
        'generalizes',
        'refutes',
        'contradicts',
        'informs',
        'frame_validates')
$$;
COMMENT ON FUNCTION public.epigraph_relationship_moves_belief(text) IS
    'Migration 386: true when an edge of this relationship transmits belief to its target '
    '(the non-Neutral arms of epigraph_engine::sheaf::restriction_kind_with_profile), '
    'case-insensitively.';

-- ===================================================================
-- THE ENQUEUE ON mass_functions
-- ===================================================================
CREATE FUNCTION public.epigraph_enqueue_belief_recompute_bbas()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    -- One transition table per event (section 2); UPDATE queues the old and
    -- the new claim of each row. DO UPDATE, never DO NOTHING (section 3).
    IF TG_OP = 'INSERT' THEN
        INSERT INTO public.belief_recompute_queue AS q (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'mass_function', v_now
          FROM (SELECT DISTINCT n.claim_id FROM newrows n) d
         ORDER BY d.claim_id
        ON CONFLICT (claim_id) DO UPDATE
           SET enqueued_at = GREATEST(q.enqueued_at, EXCLUDED.enqueued_at),
               reason = EXCLUDED.reason;
    ELSIF TG_OP = 'UPDATE' THEN
        INSERT INTO public.belief_recompute_queue AS q (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'mass_function', v_now
          FROM (SELECT o.claim_id FROM oldrows o
                UNION
                SELECT n.claim_id FROM newrows n) d
         ORDER BY d.claim_id
        ON CONFLICT (claim_id) DO UPDATE
           SET enqueued_at = GREATEST(q.enqueued_at, EXCLUDED.enqueued_at),
               reason = EXCLUDED.reason;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO public.belief_recompute_queue AS q (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'mass_function', v_now
          FROM (SELECT DISTINCT o.claim_id FROM oldrows o) d
         ORDER BY d.claim_id
        ON CONFLICT (claim_id) DO UPDATE
           SET enqueued_at = GREATEST(q.enqueued_at, EXCLUDED.enqueued_at),
               reason = EXCLUDED.reason;
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_enqueue_belief_recompute_bbas() FROM PUBLIC;

CREATE TRIGGER mass_functions_enqueue_belief_recompute_ins
    AFTER INSERT ON public.mass_functions
    REFERENCING NEW TABLE AS newrows
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_enqueue_belief_recompute_bbas();
CREATE TRIGGER mass_functions_enqueue_belief_recompute_upd
    AFTER UPDATE ON public.mass_functions
    REFERENCING OLD TABLE AS oldrows NEW TABLE AS newrows
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_enqueue_belief_recompute_bbas();
CREATE TRIGGER mass_functions_enqueue_belief_recompute_del
    AFTER DELETE ON public.mass_functions
    REFERENCING OLD TABLE AS oldrows
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_enqueue_belief_recompute_bbas();

-- ===================================================================
-- THE ENQUEUE ON edges
-- ===================================================================
CREATE FUNCTION public.epigraph_enqueue_belief_recompute_edges()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    -- The claim targets of belief-moving edges (section 2). UPDATE: only a
    -- change the fold can see, and both the old and the new target.
    IF TG_OP = 'INSERT' THEN
        INSERT INTO public.belief_recompute_queue AS q (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT DISTINCT n.target_id AS claim_id FROM newrows n
                 WHERE n.target_type = 'claim'
                   AND public.epigraph_relationship_moves_belief(n.relationship)) d
         ORDER BY d.claim_id
        ON CONFLICT (claim_id) DO UPDATE
           SET enqueued_at = GREATEST(q.enqueued_at, EXCLUDED.enqueued_at),
               reason = EXCLUDED.reason;
    ELSIF TG_OP = 'UPDATE' THEN
        WITH moved AS (
            SELECT o.target_id AS old_target, o.target_type AS old_type,
                   n.target_id AS new_target, n.target_type AS new_type
              FROM oldrows o JOIN newrows n ON n.id = o.id
             WHERE (public.epigraph_relationship_moves_belief(o.relationship)
                    OR public.epigraph_relationship_moves_belief(n.relationship))
               AND (o.valid_to IS DISTINCT FROM n.valid_to
                    OR o.valid_from IS DISTINCT FROM n.valid_from
                    OR o.relationship IS DISTINCT FROM n.relationship
                    OR o.source_id IS DISTINCT FROM n.source_id
                    OR o.source_type IS DISTINCT FROM n.source_type
                    OR o.target_id IS DISTINCT FROM n.target_id
                    OR o.target_type IS DISTINCT FROM n.target_type
                    OR o.visibility IS DISTINCT FROM n.visibility
                    OR o.owner_group_id IS DISTINCT FROM n.owner_group_id
                    OR o.co_owner_group_id IS DISTINCT FROM n.co_owner_group_id))
        INSERT INTO public.belief_recompute_queue AS q (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT m.old_target AS claim_id FROM moved m WHERE m.old_type = 'claim'
                UNION
                SELECT m.new_target FROM moved m WHERE m.new_type = 'claim') d
         ORDER BY d.claim_id
        ON CONFLICT (claim_id) DO UPDATE
           SET enqueued_at = GREATEST(q.enqueued_at, EXCLUDED.enqueued_at),
               reason = EXCLUDED.reason;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO public.belief_recompute_queue AS q (claim_id, reason, enqueued_at)
        SELECT d.claim_id, 'edge', v_now
          FROM (SELECT DISTINCT o.target_id AS claim_id FROM oldrows o
                 WHERE o.target_type = 'claim'
                   AND public.epigraph_relationship_moves_belief(o.relationship)) d
         ORDER BY d.claim_id
        ON CONFLICT (claim_id) DO UPDATE
           SET enqueued_at = GREATEST(q.enqueued_at, EXCLUDED.enqueued_at),
               reason = EXCLUDED.reason;
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_enqueue_belief_recompute_edges() FROM PUBLIC;

CREATE TRIGGER edges_enqueue_belief_recompute_ins
    AFTER INSERT ON public.edges
    REFERENCING NEW TABLE AS newrows
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_enqueue_belief_recompute_edges();
CREATE TRIGGER edges_enqueue_belief_recompute_upd
    AFTER UPDATE ON public.edges
    REFERENCING OLD TABLE AS oldrows NEW TABLE AS newrows
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_enqueue_belief_recompute_edges();
CREATE TRIGGER edges_enqueue_belief_recompute_del
    AFTER DELETE ON public.edges
    REFERENCING OLD TABLE AS oldrows
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_enqueue_belief_recompute_edges();

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_enqueue_belief_recompute_bbas() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_enqueue_belief_recompute_edges() '
                'OWNER TO epigraph_maintenance';
    END IF;
END $$;
