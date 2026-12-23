-- ===================================================================
-- 442-undo.sql: take migration 442 (`experiment_entities` is
-- maintenance-only; backlog 15fc940e) back out, in ONE transaction, on the
-- migration (superuser or table-owner) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 442 lists
-- `experiment_entities` in `FORCE_PROTECTED_SET` and refuses to serve where
-- the table exists un-FORCEd.
--
-- WHAT GOES: the one policy and both row-security flags. EVERY application
-- session can then read every row again, as before 442, including any row a
-- maintenance session wrote while 442 was in force. If the table holds rows
-- (`SELECT count(*) FROM experiment_entities` on the maintenance DSN), decide
-- that deliberately first.
--
-- WHAT IT LEAVES: every row; the grants (442 changed none, so the application
-- role still cannot write the table); 442's `_sqlx_migrations` row
-- (re-introducing the posture is a NEW migration); the table's name in
-- `docs/runbooks/079-undo.sql`, where `NO FORCE` on a table that is not FORCEd
-- is a no-op.
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP POLICY IF EXISTS experiment_entities_bypass_only ON public.experiment_entities;
ALTER TABLE public.experiment_entities NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.experiment_entities DISABLE ROW LEVEL SECURITY;
COMMIT;
