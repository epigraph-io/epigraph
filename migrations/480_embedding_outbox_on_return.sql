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
-- row as it was before this transaction and complete it as a skip. A job
-- the drain is taking or running may already have read that older row, so it
-- does not count and a new one is written; if the first one does store a
-- vector, the second completes as an `already_embedded` skip.
--
-- `jobs_pending_claim_embedding_idx`, a partial index over pending embedding
-- jobs by claim id, makes that look-up one probe however many are pending.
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
-- first by hand with CREATE INDEX CONCURRENTLY; this file then keeps it.
--
-- Undo: `docs/runbooks/480-undo.sql`.

SET LOCAL lock_timeout = '3s';

CREATE INDEX IF NOT EXISTS jobs_pending_claim_embedding_idx
    ON public.jobs ((payload #>> '{EmbeddingGeneration,claim_id}'))
    WHERE job_type = 'embedding_generation' AND state = 'pending';

CREATE FUNCTION public.epigraph_enqueue_claim_embedding_on_return()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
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
    PERFORM 1
       FROM public.jobs j
      WHERE j.job_type = 'embedding_generation'
        AND j.state = 'pending'
        AND j.payload #>> '{EmbeddingGeneration,claim_id}' = NEW.id::text
      LIMIT 1
        FOR UPDATE SKIP LOCKED;
    IF FOUND THEN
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
