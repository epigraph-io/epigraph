-- ===================================================================
-- 498-undo.sql: take migration 498 (`epigraph_revoke_claim_signature`;
-- backlog 02962931) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: roll the API binary back to a build before 498 FIRST. A 498 binary
-- without the function fails every signature revocation (42883), nothing
-- written.
--
-- WHAT GOES: the only path on which the application role revokes a claim
-- signature. A pre-498 binary revokes nothing there.
--
-- WHAT IT LEAVES: every `claim_signature_revocations` and `security_events`
-- row, and every claim whose signature was revoked (still unsigned); 498's
-- `_sqlx_migrations` row (delete it as well if `epigraph-migrate` is to
-- re-apply 498: DELETE FROM _sqlx_migrations WHERE version = 498;).
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP FUNCTION IF EXISTS public.epigraph_revoke_claim_signature(
    uuid, uuid, uuid, text, uuid, bytea);
COMMIT;
