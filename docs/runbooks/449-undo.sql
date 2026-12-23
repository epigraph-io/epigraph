-- ===================================================================
-- 449-undo.sql: take migration 449 (the per-space evidence vector store and
-- the first image space, backlog 770e32e0) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST: ROLL THE BINARIES BACK BEFORE THIS RUNS. A 449 binary's
-- privatization seal deletes from `evidence_embeddings` and fails without the
-- table (42P01; the seal rolls back). Its boot check requires the store's
-- tenancy triggers only while one of 449's functions exists.
--
-- WHAT IT DOES:
--   * drops the follow trigger 449 put on `evidence` and the commit-time
--     constraint trigger on `evidence_encryption`, then `evidence_embeddings`
--     (its triggers, policies and indexes go with it), then 449's four
--     functions;
--   * deletes every space that holds evidence from `embedding_spaces`
--     (`jina-v4-1024`, and any registered since), then the `holds` column, and
--     restores 420's trigger function, which does not name it. REFUSED (23503,
--     nothing changed) while `claim_embeddings` holds a vector in such a space.
--
-- WHAT IT LOSES: every row of `evidence_embeddings`. Caption vectors in
-- `evidence.embedding` are untouched; image vectors exist nowhere else and
-- must be computed again.
--
-- WHAT IT LEAVES: 449's `_sqlx_migrations` row; delete it as well if 449 is
-- to be re-applied by `epigraph-migrate`:
--     DELETE FROM _sqlx_migrations WHERE version = 449;
--
-- LOCKS: ACCESS EXCLUSIVE on `evidence`, `evidence_encryption`, `groups` and
-- `embedding_spaces` (dropping a trigger or a foreign key takes it on the table
-- it points at), so READS of those tables wait too, until COMMIT. Run it in a
-- quiet window. `lock_timeout` is 3s: on a timeout nothing has changed, run it
-- again.
--
-- ORDER: before 420's undo, which drops `embedding_spaces`.
-- Idempotent: a second run changes nothing.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS evidence_evidence_embeddings_inherit_tenancy ON public.evidence;
DROP TRIGGER IF EXISTS evidence_encryption_seal_needs_no_embeddings
    ON public.evidence_encryption;
DROP TABLE IF EXISTS public.evidence_embeddings;
DROP FUNCTION IF EXISTS public.epigraph_evidence_embedding_guard();
DROP FUNCTION IF EXISTS public.epigraph_sealed_evidence_has_no_embeddings();
DROP FUNCTION IF EXISTS public.epigraph_evidence_embedding_inherit_tenancy();
DROP FUNCTION IF EXISTS public.epigraph_evidence_embeddings_follow();

-- 420's body. Before the column goes, because 449's names it.
CREATE OR REPLACE FUNCTION public.epigraph_embedding_space_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.name, NEW.provider, NEW.model, NEW.dimension, NEW.weights_hash,
        NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.name, OLD.provider, OLD.model, OLD.dimension, OLD.weights_hash,
        OLD.created_at)
    THEN
        RAISE EXCEPTION 'epigraph embeddings: space % is immutable; register a new space '
                        'for a new model, dimension or weights', OLD.name
            USING ERRCODE = '55000';
    END IF;
    IF OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at THEN
        RAISE EXCEPTION 'epigraph embeddings: space % is retired, and a retirement is final',
                        OLD.name
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $$;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_attribute
                WHERE attrelid = 'public.embedding_spaces'::regclass
                  AND attname = 'holds' AND NOT attisdropped) THEN
        EXECUTE 'DELETE FROM public.embedding_spaces WHERE holds = ''evidence''';
        ALTER TABLE public.embedding_spaces DROP COLUMN holds;
    END IF;
END $$;

COMMIT;
