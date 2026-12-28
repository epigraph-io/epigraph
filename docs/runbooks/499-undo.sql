-- ===================================================================
-- 499-undo.sql: take migration 499 (`events.written_xact`, the column and
-- index the `after` event cursor pages by) back out, in ONE transaction, on
-- the migration (owner) DSN.
--
-- WHAT IT DOES:
--   1. Drops `events.written_xact` and, with it, `idx_events_written_xact`.
--
-- WHAT IT LOSES:
--   * Which transaction wrote each event. Every `after` cursor a consumer
--     holds is void: after 499 is re-applied, consumers restart from
--     `after=start` and dedupe by event id. The events themselves, and the
--     `since` cursor, are untouched.
--
-- ROLL THE BINARY BACK FIRST, unless this is the logical-restore repair in
-- 499's header: a binary built with 499 answers an `after` request with an
-- error without the column. Its other event reads and writes do not name it.
--
-- RUN `538-undo.sql` FIRST where 538 is applied (refused otherwise, 55000,
-- nothing changed): `epigraph_event_log_bounds()` reads the column. For the
-- logical-restore repair the whole order is: stop every binary, 538-undo, this
-- file, 499's statements, 538's statements, start the binaries. `events` has no
-- row security between the second step and the last, so nothing may read it then.
--
-- THE OLDER BINARY AND A DATABASE THAT IS AHEAD: while 499's
-- `_sqlx_migrations` row is there, a binary built without 499 that migrates on
-- boot (EPIGRAPH_MIGRATE_ON_BOOT) refuses to start unless
-- EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD=1 is set. Set it for the rollback and unset
-- it afterwards, or delete the row (below) with this undo.
--
-- WHAT IT LEAVES:
--   * 499's `_sqlx_migrations` row; delete it as well if 499 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 499;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$ BEGIN
    IF pg_catalog.to_regprocedure('public.epigraph_event_log_bounds(xid8, bigint, uuid)')
       IS NOT NULL THEN
        RAISE EXCEPTION '499-undo: migration 538 is applied; run 538-undo.sql first; nothing was '
                        'changed' USING ERRCODE = '55000';
    END IF;
END $$;

ALTER TABLE public.events DROP COLUMN IF EXISTS written_xact;

COMMIT;
