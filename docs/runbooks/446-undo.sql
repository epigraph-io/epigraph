-- ===================================================================
-- 446-undo.sql: take migration 446 (the index and foreign key on
-- `claims.retired_into`, the retirement record's integrity triggers, the audit
-- of a reopen and its event type's policy; backlog de65d02f) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: any order with the binary. Run it BEFORE `398-undo.sql`, whose DROP
-- COLUMN is refused (2BP01) while 446's update trigger names the columns, and
-- AFTER `489-undo.sql` when 489 is applied: 489 re-stated both functions.
--
-- WHAT GOES: SR02 and SR04, the clearing of the record on a reopen that
-- leaves it, the audit row of a reopen, and the refusal to delete a claim
-- something was retired into. Once the policy is gone, a
-- `claim.reopen.transitional` row dated later is not the database's word.
--
-- LOCKS: ACCESS EXCLUSIVE on `claims` and `security_events` to COMMIT (the
-- DROPs), so reads wait too. No scan. `lock_timeout` gives up after 3 s with
-- nothing changed; re-run.
--
-- WHAT IT LEAVES: every `claims` row and record; the
-- `claim.reopen.transitional` rows of `security_events`; 446's
-- `_sqlx_migrations` row. Re-introducing any of it is a NEW migration.
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP TRIGGER IF EXISTS claims_retirement_record_integrity_insert ON public.claims;
DROP TRIGGER IF EXISTS claims_retirement_record_integrity_update ON public.claims;
DROP TRIGGER IF EXISTS claims_retirement_record_reopen_audit ON public.claims;
DROP FUNCTION IF EXISTS public.epigraph_claims_retirement_record_integrity();
DROP FUNCTION IF EXISTS public.epigraph_claims_reopen_audit();
ALTER TABLE public.claims DROP CONSTRAINT IF EXISTS claims_retired_into_fkey;
DROP INDEX IF EXISTS public.claims_retired_into_idx;
DROP POLICY IF EXISTS security_events_claim_reopen_privileged ON public.security_events;
COMMIT;
