-- ===================================================================
-- 499-undo.sql: take migration 499 (the claims a widening act's repair names
-- are read by the maintenance session only) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST. After this runs `security_events_read` and
-- `security_events_elevated_read` alone decide who reads
-- `cascade.widening_continued` and `cascade.belief_rederived_ids` rows.
--
-- WHAT IT DOES: drops 499's one RESTRICTIVE policy on `security_events`.
-- 499 re-stated no other policy, so nothing is re-created.
--
-- ORDER: either order with the binary, and independent of 129's, 169's and
-- 445's undos.
--
-- WHAT IT LEAVES: every `security_events` row (499 changed none) and 499's
-- `_sqlx_migrations` row. Re-introducing the policy is a NEW migration, never
-- a re-run of 499. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP POLICY IF EXISTS security_events_widening_repair_read ON public.security_events;

COMMIT;
