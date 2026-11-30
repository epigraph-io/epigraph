-- 375_claims_embedding_outbox.sql
-- Every new current claim that has no embedding enqueues ONE
-- `embedding_generation` job, in the transaction that inserted it (backlog
-- ccb47d69, split 1/3 of 9a4af27e).
--
-- ===================================================================
-- 1. WHY
--
-- A claim's vector is written AFTER its insert commits, best-effort: the MCP
-- submission path and `POST /api/v1/claims` (a newly created public claim,
-- when a storing embedder is configured) embed post-commit, and document
-- ingest runs a post-commit loop. A process that dies, a
-- provider that times out, or a store refused on an unstamped session leaves
-- `is_current = true AND embedding IS NULL` (CLAUDE.md's `live_missing`), and
-- only the maintenance backfill's next sweep notices. Nothing durable records
-- that the vector is owed.
--
-- This file makes the debt durable: the claim's own transaction writes a job
-- row the `drain_jobs` timer carries out (`ConfigurableEmbeddingHandler` over
-- `ClaimEmbeddingJobService`), so a claim cannot commit without either a
-- vector or a pending job to make one. A rolled-back insert leaves no job.
--
-- ===================================================================
-- 2. WHAT
--
-- `public.epigraph_enqueue_claim_embedding()`, a plpgsql trigger function,
-- SECURITY DEFINER, owner `epigraph_maintenance`, EXECUTE revoked from
-- PUBLIC, inserts into `public.jobs`:
--   id gen_random_uuid(), job_type 'embedding_generation',
--   payload {"EmbeddingGeneration": {"claim_id": "<claim id>"}},
--   state 'pending', retry_count 0, max_retries 3, created_at/updated_at now().
-- The payload is exactly `serde_json::to_value(EpiGraphJob::EmbeddingGeneration
-- { claim_id })` (the enum is externally tagged; `epigraph-jobs`'s
-- `embedding_generation_payload_shape_is_pinned` pins that shape, and
-- 3 is `ConfigurableEmbeddingHandler::max_retries`).
--
-- `claims_enqueue_embedding`, a CONSTRAINT trigger, AFTER INSERT ON
-- public.claims, DEFERRABLE INITIALLY DEFERRED, FOR EACH ROW, WHEN the row
-- has no vector and passes the embedded population's column clauses; the
-- body enqueues only if, at COMMIT, the row is still in the WHOLE population
-- (the seal clause included) and still has no vector.
--
-- DEFERRED, NOT A PLAIN AFTER INSERT TRIGGER (a deviation from the item's
-- sketch, for this reason). `POST /api/v1/claims`
-- (`crates/epigraph-api/src/routes/claims.rs`, `create_claim_core`) and
-- `POST /api/v1/submit/packet` (`routes/submit.rs`) write `properties` and
-- `labels` with an UPDATE after the INSERT, in the same transaction. A plain
-- AFTER INSERT trigger sees the row as INSERTed (no labels, no properties),
-- so every telemetry claim and every `properties.event` claim on those paths
-- would get a job that can never succeed (the handler's text read applies the
-- population rules and answers nothing; the job fails transiently three times
-- into `failed`). Host-provenance telemetry dominates the corpus, so that is a
-- job storm. A deferred trigger fires at COMMIT, and its body re-reads the
-- row's COMMITTED-TO state by id: the UPDATEs are visible, and a vector a
-- batch path wrote in the same transaction is too. PostgreSQL evaluates a
-- constraint trigger's WHEN at the INSERT (not at the deferred firing), so the
-- WHEN is a pre-filter (a row INSERTed telemetry-labelled, or with a vector,
-- queues no event at all) and the body's predicate is the decision.
--
-- KEEP IN STEP (2b3db4d1's skip rule). The body's predicate is
-- `crates/epigraph-db/src/repos/claim.rs::EMBEDDABLE_POPULATION`, clause for
-- clause and in its order, behind `embedding IS NULL`, its `claim_encryption`
-- clause included. The WHEN is the same LESS that clause, because a WHEN
-- cannot hold a subquery. The seal clause must be in the body: a row CAN be
-- sealed inside its own insert transaction. `POST /api/v1/claims` with
-- `privacy_tier = "fully_private"` inserts the claim and then its
-- `claim_encryption` row before it commits, and that row passes the WHEN.
-- Without the body's seal clause it would queue a job the handler always
-- refuses (`claim_text_for_embedding` answers nothing for a sealed row), which
-- fails three times into `failed` and turns each drain run red. The handler
-- still re-checks the seal (`claim_text_for_embedding` and
-- `store_embedding_if_unsealed_and_missing`) for a row sealed after COMMIT.
-- A change to the const must re-state this trigger and its function in a new
-- migration. `crates/epigraph-db/tests/claims_embedding_outbox.rs` fails when
-- they diverge: `the_trigger_when_is_the_embeddable_population_less_the_seal`
-- compares PostgreSQL's own deparse of the WHEN against one built from the
-- const's source text and requires every const clause in the body; the
-- in-transaction UPDATE tests and the `fully_private` HTTP test hold the
-- body's behaviour.
--
-- ===================================================================
-- 3. WHY THIS DOES NOT REOPEN 119
--
-- 119 emptied `jobs_app`'s allowlist because an application session that can
-- enqueue can schedule work that runs with maintenance authority. That stays
-- true: `jobs_app` is NOT changed, and an application session's own
-- `INSERT INTO jobs` is still refused 42501. What this file adds is one fixed
-- job an application session causes, not one it composes: the type is the
-- literal 'embedding_generation', the payload is built from the inserted row's
-- id alone, and the row is a claim the session itself just inserted (and which
-- its own `claims_tenancy` WITH CHECK admitted). The handler it schedules
-- reads that claim's text through the embedded-population rules and writes
-- only `claims.embedding` on an unsealed row with no vector; the worst a
-- caller can do is ask for a vector its claim is owed anyway (it already can,
-- by inserting the claim, which the backfill then embeds).
--
-- OWNER. The insert into `jobs` is admitted by `jobs_app`'s
-- `epigraph_definer_bypass()` arm (the frame's `current_user` is a member of
-- `epigraph_maintenance`), and the re-reads of `claims` and
-- `claim_encryption` by `claims_tenancy`'s and `claim_encryption_tenancy`'s
-- (077; 070 granted the owner SELECT on both). Under any other non-superuser owner the job insert is
-- refused 42501 at COMMIT, so every claim write would fail: loud, and
-- `tenancy_backfill verify` reports the owner (registered at 375).
--
-- PATH. 172's form: `SET search_path = pg_catalog, pg_temp`, every name
-- qualified (`definer_search_path_ratchet`), not the `pg_catalog, public`
-- the item's sketch named (271 requires `pg_temp` last, and a definer whose
-- path names `public` is a register entry that may only shrink).
--
-- COST. One indexed read of `claims` by primary key, one probe of
-- `claim_encryption` by its key, and one `jobs` insert per qualifying claim, paid at COMMIT (bulk ingests pay it for every row they
-- create). `jobs` is not pruned on a schedule (220's header), so it grows by
-- one row per new claim; a job whose claim the inline path already embedded
-- completes as an `already_embedded` skip (backlog 1b83b2a1) without a
-- provider call.
--
-- ===================================================================
-- 4. DEPLOY ORDER AND UNDO
--
-- No binary depends on it. BEFORE applying, the drain's provider must own
-- `claims.embedding` (OpenAI): otherwise `jobs_drain` does not register the
-- embedding handler, every new claim adds a pending job of an unregistered
-- type, and every drain run exits 4 until they are cancelled
-- (`drain_jobs --cancel-pending embedding_generation`).
--
-- LOCK BUDGET: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `claims` (blocks
-- writes, not reads) for the catalog update only; `lock_timeout` makes a busy
-- table fail this migration fast (re-run it) instead of queueing every claim
-- write behind it.
--
-- Undo (`docs/runbooks/375-undo.sql`, one transaction, migration DSN):
--   DROP TRIGGER IF EXISTS claims_enqueue_embedding ON public.claims;
--   DROP FUNCTION IF EXISTS public.epigraph_enqueue_claim_embedding();
-- Jobs it already enqueued stay; they are ordinary embedding jobs the drain
-- carries out (or cancel them with `drain_jobs --cancel-pending
-- embedding_generation`). The `_sqlx_migrations` row stays: re-introducing
-- the trigger is a NEW migration, never a re-run of 375.

SET LOCAL lock_timeout = '3s';

CREATE FUNCTION public.epigraph_enqueue_claim_embedding()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- Deferred to COMMIT: re-read the row by id, so the labels and properties
    -- a route wrote by UPDATE after its INSERT, and a vector a batch path
    -- wrote in the same transaction, are what decide, and so does a
    -- `claim_encryption` row the same transaction wrote (a `fully_private`
    -- create seals its claim before COMMIT). `NEW` is the row as it was
    -- INSERTed. KEEP IN STEP with `EMBEDDABLE_POPULATION`, every clause
    -- (header, 2).
    INSERT INTO public.jobs (id, job_type, payload, state, retry_count, max_retries,
                             created_at, updated_at)
    SELECT pg_catalog.gen_random_uuid(),
           'embedding_generation',
           pg_catalog.jsonb_build_object(
               'EmbeddingGeneration', pg_catalog.jsonb_build_object('claim_id', c.id)),
           'pending', 0, 3, pg_catalog.now(), pg_catalog.now()
      FROM public.claims c
     WHERE c.id = NEW.id
       AND c.embedding IS NULL
       AND COALESCE(c.is_current, true) = true
       AND NOT ('telemetry' = ANY(c.labels))
       AND (c.properties->>'event') IS NULL
       AND NOT EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c.id);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_enqueue_claim_embedding() FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_enqueue_claim_embedding() '
                'OWNER TO epigraph_maintenance';
    END IF;
END $$;

-- KEEP IN STEP with `EMBEDDABLE_POPULATION` (header, 2): its clauses, in its
-- order, behind `embedding IS NULL`, less the `claim_encryption` clause (a
-- WHEN cannot hold a subquery; the body checks it at COMMIT).
CREATE CONSTRAINT TRIGGER claims_enqueue_embedding
    AFTER INSERT ON public.claims
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (NEW.embedding IS NULL
          AND COALESCE(NEW.is_current, true) = true
          AND NOT ('telemetry' = ANY(NEW.labels))
          AND (NEW.properties->>'event') IS NULL)
    EXECUTE FUNCTION public.epigraph_enqueue_claim_embedding();
