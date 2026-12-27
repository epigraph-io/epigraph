-- Migration 499: `events.written_xact`, the transaction that wrote an event,
-- so a consumer can page the event log exactly once (backlog 5dbfa597).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- The `since` cursor orders events by `created_at`, the START of the writing
-- transaction, while a reader sees the row only at COMMIT. An event that
-- commits after a later-started one lands behind a cursor that has already
-- moved past it, and is never delivered. `graph_version` (a `nextval` at
-- INSERT) has the same defect.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
--   * `events.written_xact xid8 NOT NULL DEFAULT pg_current_xact_id()`: the
--     TOP-LEVEL transaction id of the writer (a savepoint does not change it,
--     and `EventRepository::publish_or_log_conn` inserts inside one). xid8 is
--     64-bit and never wraps. No writer names the column.
--   * `idx_events_written_xact (written_xact, graph_version, id)`: the order
--     `EventRepository::list_after` pages in.
--
-- The reader serves only rows with `written_xact < pg_snapshot_xmin(
-- pg_current_snapshot())`. Every transaction below that horizon has ended, so
-- the set of rows below it can only lose rows, never gain one: a cursor that
-- moves only below the horizon cannot be overtaken by a late commit.
--
-- Not the system column `xmin`: it is 32-bit, cannot be indexed, and an
-- UPDATE of the row (the `actor_id` detach in `AgentRepository::delete`)
-- rewrites it.
--
-- ===================================================================
-- 3. EXISTING ROWS, AND THE LOCK
-- ===================================================================
--
-- `pg_current_xact_id()` is STABLE, not VOLATILE, so ADD COLUMN evaluates the
-- default once and stores it in the catalog (`attmissingval`): no table
-- rewrite. Every existing row reads as written by THIS transaction, and the
-- index then orders those rows by `graph_version`, their insertion order.
--
-- ADD COLUMN takes ACCESS EXCLUSIVE on `events` and the index is built under
-- it, so event writers and readers wait for one index build over the table.
-- `lock_timeout` makes a busy table fail this file with nothing changed.
--
-- ===================================================================
-- 4. RESTORES
-- ===================================================================
--
-- ANY RESTORE THAT LOSES COMMITS (point-in-time recovery, an older backup,
-- failover to a standby that was behind) voids every `after` cursor.
-- Consumers restart from `after=start` and drop repeats by event id. The
-- restore turns the transaction counter back, so new events reuse ids that an
-- old cursor has already passed. The reader refuses a cursor that is ahead of
-- the log, but only TEMPORARILY: once the counter passes it, the cursor is
-- accepted and the events behind it are skipped with no error. The rows need
-- no repair. A physical restore that loses no commit, and pg_upgrade, keep the
-- counter and need nothing.
--
-- A LOGICAL RESTORE INTO ANOTHER CLUSTER also needs the rows repaired. The stored ids belong to this cluster's transaction counter. A pg_dump
-- restored into a cluster with a LOWER counter carries ids that are still in
-- the future there, and the reader withholds those rows until the counter
-- passes them. After such a restore run docs/runbooks/499-undo.sql and then
-- this file's statements again (all rows become one block, in
-- `graph_version` order), and restart consumers as above.
--
-- No grant or policy change: a new column is covered by the table's grants,
-- and `events` has no row security.
--
-- Undo: docs/runbooks/499-undo.sql.
SET LOCAL lock_timeout = '3s';

-- Drift guard: a column this file did not create is a shape it must not
-- silently adopt.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'events'
                  AND column_name = 'written_xact') THEN
        RAISE EXCEPTION '499: public.events.written_xact already exists, a shape 499 did not create';
    END IF;
END $$;

ALTER TABLE public.events
    ADD COLUMN written_xact xid8 NOT NULL DEFAULT pg_catalog.pg_current_xact_id();

CREATE INDEX idx_events_written_xact
    ON public.events USING btree (written_xact, graph_version, id);

COMMENT ON COLUMN public.events.written_xact IS
  'Top-level transaction that wrote the event (migration 499, backlog 5dbfa597). Set by the '
  'default, never by a writer. Rows that existed before 499 carry 499''s own transaction. '
  'Compare only with this cluster''s ids: see 499''s header for restores.';
