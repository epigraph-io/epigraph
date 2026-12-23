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
--   * deletes the `jina-v4-1536` row of `embedding_spaces`. REFUSED (23503,
--     nothing changed) while `claim_embeddings` holds a vector in that space.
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

DELETE FROM public.embedding_spaces WHERE id = '7275ad55-8832-471a-a56d-3ffe62e04846';

COMMIT;
