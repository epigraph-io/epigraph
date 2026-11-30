-- ===================================================================
-- 380-undo.sql: take migration 380 (the durable packet-submit idempotency
-- records) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: roll the api binary back to one from before 380 FIRST. A
-- binary from 380 on reads and writes `submit_idempotency_records` on every
-- submit that carries an idempotency key, and fails such a submit (500) once
-- the table is gone. The binary from before 380 keeps its answers in process
-- memory and reads nothing 380 adds.
--
-- Undoing 380 DISCARDS every stored response. After it, a retry of a key
-- whose first submit committed is no longer answered with that submit's
-- response; the claim's own (content_hash, agent_id) de-duplication answers it
-- with the canonical claim and an empty evidence list, as before 380.
--
-- WHAT IT DOES: drops the table (its policies, trigger and primary key go
-- with it).
--
-- WHAT IT LEAVES: 380's `_sqlx_migrations` row; delete it as well if 380 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 380;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS public.submit_idempotency_records;

COMMIT;
