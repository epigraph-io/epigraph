-- ===================================================================
-- 445-undo.sql: take migration 445 (a seal's touched-theme record is written
-- and read by the maintenance session only) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST. After this runs an instance admin's application session reads
-- the `privatization.seal_themes_touched` rows again (which themes lost a
-- member to a seal), and any application session can write one.
--
-- WHAT IT DOES: drops 445's two RESTRICTIVE policies on `security_events`.
-- 445 re-stated no other policy, so nothing is re-created.
--
-- ORDER: either order with the binary, and independent of 129's and 169's
-- undos (they re-create `security_events_read`, which 445 does not touch).
--
-- WHAT IT LEAVES: every `security_events` row (445 changed none) and 445's
-- `_sqlx_migrations` row. Re-introducing the policies is a NEW migration,
-- never a re-run of 445. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP POLICY IF EXISTS security_events_seal_themes_read ON public.security_events;
DROP POLICY IF EXISTS security_events_seal_themes_privileged ON public.security_events;

COMMIT;
