-- ===================================================================
-- 367-undo.sql: take migration 367 (a non-owner's belief-cache write carries
-- the open-world mass, backlog 9ad84331) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST: roll the binaries back FIRST. A binary built with 367 writes a
-- non-owner's cache through the eight-argument definer this file drops, so
-- after this file every such write fails (42883, function does not exist)
-- until that binary is replaced. An owner's write (a plain UPDATE) is not
-- affected.
--
-- WHAT IT DOES: drops
-- `public.epigraph_foreign_belief_cache(uuid, double precision x5, uuid,
-- double precision)`. The seven-argument definer is 267's and is not touched.
--
-- WHAT IT LEAVES: every `claims.open_world_mass` value written since 367
-- (owner and non-owner writes alike). Edge restriction keeps reading them; a
-- full reset to 367's starting state is `UPDATE claims SET open_world_mass =
-- 0` (and a belief recompute, since edge BBAs written since read them), an
-- operator decision this file does not make. Also 367's `_sqlx_migrations`
-- row: re-introducing the definer is a NEW migration, never a re-run of 367.
-- Idempotent (a second run drops nothing).
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_foreign_belief_cache(
    uuid, double precision, double precision, double precision, double precision,
    double precision, uuid, double precision);

COMMIT;
