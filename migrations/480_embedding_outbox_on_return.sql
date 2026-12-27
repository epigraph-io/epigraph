-- 480_embedding_outbox_on_return.sql
-- A claim an UPDATE makes embeddable again, and that has no vector, enqueues
-- ONE `embedding_generation` job in the transaction that updated it. 375 does
-- this for a claim that is inserted; this is its counterpart for a row that
-- comes back.
--
-- ===================================================================
-- 1. WHAT
--
-- `claims_enqueue_embedding_on_return`, a CONSTRAINT trigger, AFTER UPDATE OF
-- is_current, labels, properties ON public.claims, DEFERRABLE INITIALLY
-- DEFERRED, FOR EACH ROW, WHEN the new row has no vector and passes the
-- embedded population's column clauses and the old row did not pass them. It
-- covers every path at once: the un-mark of a duplicate, the reuse of a step a
-- workflow deprecation retired, the reversal of a withdrawal, and the removal
-- of the `telemetry` label or of `properties.event`.
--
-- `public.epigraph_enqueue_claim_embedding_on_return()`, a plpgsql trigger
-- function, SECURITY DEFINER, owner `epigraph_maintenance`, EXECUTE revoked
-- from PUBLIC and the application role. At COMMIT it re-reads the row by id
-- under the WHOLE population, the seal clause included, so a sealed claim, or
-- one that left again or gained a vector in the same transaction, gets no job.
-- The job row is 375's exactly: a fixed type, and a payload that holds the
-- claim's id and nothing else of it.
--
-- NO SECOND JOB. A claim with a pending job keeps that one. The function locks
-- it (FOR UPDATE SKIP LOCKED) until COMMIT, so the drain cannot start it on the
-- row as it was before this transaction and complete it as a skip, and gives
-- its spent attempts back, so it is worth what a new job would be. It keeps
-- its not-before time, its last error and its place in the queue. A job
-- the drain is taking or running may already have read that older row, so it
-- does not count and a new one is written; if the first one does store a
-- vector, the second completes as an `already_embedded` skip.
--
-- Under REPEATABLE READ or SERIALIZABLE the COMMIT can fail with 40001 when the
-- drain took the pending job after the transaction's snapshot: retry it whole.
--
-- `jobs_pending_claim_embedding_idx`, a partial index over pending embedding
-- jobs by claim id, serves that look-up, so its cost does not grow with the
-- number pending. `jobs` is under FORCE RLS, its policies bind the function's
-- owner too, and PostgreSQL uses a condition as an index condition ahead of a
-- policy only when it is LEAKPROOF, which jsonb's `#>>` is not. The index and
-- the look-up therefore both read the id through
-- `public.epigraph_embedding_job_claim_id(jsonb)`, as 335 does for `edges`:
--   * LEAKPROOF is true of it: `#>>` with a constant path returns the member's
--     text or NULL for any jsonb and never raises. It returns text, not uuid: a
--     cast could raise with the value in its message.
--   * Its SET clause keeps it from being inlined back to the bare `#>>`.
--   * EXECUTE stays with PUBLIC: it reads no table, and every role that writes
--     an embedding job evaluates the index expression.
-- The trigger function sets `enable_seqscan = off` for itself: its plans are
-- cached for the session, and one made while `jobs` is a page or less would
-- otherwise scan the table for every row of a bulk return, reading all the jobs
-- that return itself has added.
--
-- KEEP IN STEP with `EMBEDDABLE_POPULATION`
-- (`crates/epigraph-db/src/repos/claim/mod.rs`), as 375's header says of its own
-- trigger: a change to the const re-states both in a new migration.
-- `crates/epigraph-db/tests/claims_embedding_outbox.rs` fails when they
-- diverge.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT DO
--
-- * An UPDATE that names none of the three columns (beliefs, themes, vectors,
--   tenancy, content) does not evaluate the WHEN. One that names them and
--   changes no membership evaluates the WHEN and queues no trigger event.
-- * `jobs_app` (119) is unchanged: an application session's own `INSERT INTO
--   jobs` is still refused 42501.
-- * Unsealing is not an UPDATE into the population's column clauses; the unseal
--   enqueues its own job.
-- * A workflow's `embed_opt_out` is not read, as in 375: the drain completes
--   such a job as an `embed_opt_out` skip.
-- * Claims that came back before this migration get no job; `embed_backfill`
--   fills them.
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
--
-- No binary depends on it. As for 375, the drain's provider must own
-- `claims.embedding`.
--
-- LOCKS: CREATE INDEX takes SHARE on `jobs` for one scan of it, and every claim
-- insert waits meanwhile (375 writes `jobs`). CREATE TRIGGER takes SHARE ROW
-- EXCLUSIVE on `claims` for the catalog update. `lock_timeout` makes a busy
-- table fail this migration fast; re-run it. On a large `jobs`, build the index
-- first by hand, as a superuser: `epigraph_embedding_job_claim_id` as written
-- below, then the index with CREATE INDEX CONCURRENTLY. This file then keeps it
-- and takes no lock on `jobs`. It refuses an index of that name that is INVALID
-- or is not this one (55000, nothing changed): drop that index and re-run.
--
-- PRECONDITION (LKP03, 42501, nothing changed): only a superuser may declare a
-- function LEAKPROOF, as for 335 and 351.
--
-- Undo: `docs/runbooks/480-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF NOT COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles r
                      WHERE r.rolname = current_user), false) THEN
        RAISE EXCEPTION 'LKP03: 480 declares a LEAKPROOF function, which only a superuser may '
                        'do; run the migrations as a superuser; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
END $$;

-- An index built beforehand must be valid and this one. `pg_get_indexdef` names
-- the accessor with or without its schema, by the session's search_path.
DO $$
BEGIN
    IF pg_catalog.to_regclass('public.jobs_pending_claim_embedding_idx') IS NOT NULL
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_index i
            WHERE i.indexrelid = pg_catalog.to_regclass('public.jobs_pending_claim_embedding_idx')
              AND i.indisvalid
              AND pg_catalog.replace(pg_catalog.pg_get_indexdef(i.indexrelid), 'public.', '') =
                  'CREATE INDEX jobs_pending_claim_embedding_idx ON jobs USING btree '
                  '(epigraph_embedding_job_claim_id(payload)) '
                  'WHERE (((job_type)::text = ''embedding_generation''::text) '
                  'AND ((state)::text = ''pending''::text))')
    THEN
        RAISE EXCEPTION '480: jobs_pending_claim_embedding_idx exists but is INVALID (a failed '
                        'CREATE INDEX CONCURRENTLY) or is another index; nothing was changed'
            USING ERRCODE = '55000',
                  HINT = 'DROP INDEX CONCURRENTLY public.jobs_pending_claim_embedding_idx, '
                         'then re-run.';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_embedding_job_claim_id(p_payload jsonb)
RETURNS text
LANGUAGE sql IMMUTABLE LEAKPROOF PARALLEL SAFE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT p_payload #>> '{EmbeddingGeneration,claim_id}'
$$;

-- Created only where absent: CREATE INDEX takes its table lock before it looks at
-- IF NOT EXISTS, so an index built beforehand must not reach the statement.
DO $$
BEGIN
    IF pg_catalog.to_regclass('public.jobs_pending_claim_embedding_idx') IS NULL THEN
        CREATE INDEX jobs_pending_claim_embedding_idx
            ON public.jobs (public.epigraph_embedding_job_claim_id(payload))
            WHERE job_type = 'embedding_generation' AND state = 'pending';
    END IF;
END $$;

CREATE FUNCTION public.epigraph_enqueue_claim_embedding_on_return()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET enable_seqscan = off AS $$
DECLARE
    v_job uuid;
BEGIN
    -- Deferred to COMMIT: the row as this transaction leaves it decides, not
    -- `NEW`. KEEP IN STEP with `EMBEDDABLE_POPULATION`, every clause.
    PERFORM 1
       FROM public.claims c
      WHERE c.id = NEW.id
        AND c.embedding IS NULL
        AND COALESCE(c.is_current, true) = true
        AND NOT ('telemetry' = ANY(c.labels))
        AND (c.properties->>'event') IS NULL
        AND NOT EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c.id);
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    -- A pending job is enough, once it is locked against the drain (header, 1).
    SELECT j.id INTO v_job
       FROM public.jobs j
      WHERE j.job_type = 'embedding_generation'
        AND j.state = 'pending'
        AND public.epigraph_embedding_job_claim_id(j.payload) = NEW.id::text
      LIMIT 1
        FOR UPDATE SKIP LOCKED;
    IF FOUND THEN
        UPDATE public.jobs
           SET retry_count = 0, updated_at = pg_catalog.now()
         WHERE id = v_job AND retry_count > 0;
        RETURN NULL;
    END IF;

    INSERT INTO public.jobs (id, job_type, payload, state, retry_count, max_retries,
                             created_at, updated_at)
    VALUES (pg_catalog.gen_random_uuid(),
            'embedding_generation',
            pg_catalog.jsonb_build_object(
                'EmbeddingGeneration', pg_catalog.jsonb_build_object('claim_id', NEW.id)),
            'pending', 0, 3, pg_catalog.now(), pg_catalog.now());
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_enqueue_claim_embedding_on_return() FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION '
                'public.epigraph_enqueue_claim_embedding_on_return() FROM epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_enqueue_claim_embedding_on_return() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_embedding_job_claim_id(jsonb) '
                'OWNER TO epigraph_maintenance';
    END IF;
END $$;

-- KEEP IN STEP with `EMBEDDABLE_POPULATION`: its clauses less the
-- `claim_encryption` one (a WHEN cannot hold a subquery; the body checks it),
-- of the new row, and not all of them of the old one.
CREATE CONSTRAINT TRIGGER claims_enqueue_embedding_on_return
    AFTER UPDATE OF is_current, labels, properties ON public.claims
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (NEW.embedding IS NULL
          AND COALESCE(NEW.is_current, true) = true
          AND NOT ('telemetry' = ANY(NEW.labels))
          AND (NEW.properties->>'event') IS NULL
          AND (COALESCE(OLD.is_current, true) = true
               AND NOT ('telemetry' = ANY(OLD.labels))
               AND (OLD.properties->>'event') IS NULL) IS NOT TRUE)
    EXECUTE FUNCTION public.epigraph_enqueue_claim_embedding_on_return();
