-- ===================================================================
-- authored-edge-repair-2c06774e-undo.sql: undo what
-- `authored-edge-repair-2c06774e.sql` applied, from
-- `ops_backup.authored_edge_repair_2c06774e`. Backlog 2c06774e.
--
-- Run on the migration (superuser) DSN, as the repair itself. For every
-- backed-up row that is STILL exactly as the apply left it:
--   * the replacement (resolution `restore`) is DELETED: it is the row the
--     apply inserted, still in force, unsigned, on the original claim, with
--     the moved row's attested columns. It is deleted rather than retired so
--     the edge set is what it was before the apply, row for row;
--   * the moved edge gets back the `valid_to` it had (NULL), and nothing else
--     changes on it (retiring touched `valid_to` only);
--   * the backup row is removed, so a later dry run censuses the edge again.
-- The backup table holds only applied rows: `restore` or `retire_only` with
-- `author_match` (its CHECKs). The report-only resolutions (`own_claim`,
-- `author_mismatch`, `ambiguous` and the rest) were never written, so there
-- is nothing of theirs to undo. Every backed-up row is undone whatever its
-- columns say: the undo reverses what an apply wrote, never re-decides it.
-- A row changed since the apply (its moved edge's `valid_to` is no longer
-- the repair's, or its replacement was retired, edited, signed or deleted) is
-- left alone, kept in the backup table and counted: undoing half of it would
-- leave the agent credited twice or not at all. Idempotent: a second run
-- finds nothing to undo.
--
-- Drop the backup once the repair is accepted:
--   DROP TABLE ops_backup.authored_edge_repair_2c06774e;
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

-- Fail closed on a DSN row-level security filters: `edges` is FORCE RLS, so
-- on any other role every statement below would silently see only the rows
-- that role may read, and the report would look complete.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles
                    WHERE rolname = current_user AND (rolsuper OR rolbypassrls))
       OR NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION 'authored repair undo: run on the migration (superuser) DSN; % is subject to row-level security on edges and claims', current_user
            USING ERRCODE = '42501';
    END IF;
END $$;

DO $$
DECLARE
    v_undone bigint;
    v_kept   bigint;
BEGIN
    IF to_regclass('ops_backup.authored_edge_repair_2c06774e') IS NULL THEN
        RAISE NOTICE 'authored repair undo: no backup table, nothing to undo';
        RETURN;
    END IF;

    PERFORM 1 FROM public.edges e
      JOIN ops_backup.authored_edge_repair_2c06774e k
        ON e.id = k.edge_id OR e.id = k.replacement_edge_id
     ORDER BY e.id FOR UPDATE OF e;

    CREATE TEMP TABLE authored_repair_undo ON COMMIT DROP AS
    SELECT k.edge_id, k.replacement_edge_id, k.edge_row
      FROM ops_backup.authored_edge_repair_2c06774e k
      JOIN public.edges m ON m.id = k.edge_id
     WHERE m.valid_to = k.repaired_at
       AND (k.resolution = 'retire_only'
            OR EXISTS (
                SELECT 1 FROM public.edges r
                 WHERE r.id = k.replacement_edge_id
                   AND r.source_id = k.source_id AND r.source_type = 'agent'
                   AND r.target_id = k.original_id AND r.target_type = 'claim'
                   AND r.relationship = 'AUTHORED'
                   AND r.properties = k.edge_row -> 'properties'
                   AND r.created_at = (k.edge_row ->> 'created_at')::timestamptz
                   AND r.valid_from IS NOT DISTINCT FROM (k.edge_row ->> 'valid_from')::timestamptz
                   AND r.valid_to IS NULL
                   AND r.signature IS NULL AND r.content_hash IS NULL));

    DELETE FROM public.edges r
     USING authored_repair_undo u
     WHERE r.id = u.replacement_edge_id;

    UPDATE public.edges e
       SET valid_to = (u.edge_row ->> 'valid_to')::timestamptz
      FROM authored_repair_undo u
     WHERE e.id = u.edge_id;

    DELETE FROM ops_backup.authored_edge_repair_2c06774e k
     USING authored_repair_undo u
     WHERE k.edge_id = u.edge_id;

    SELECT count(*) INTO v_undone FROM authored_repair_undo;
    SELECT count(*) INTO v_kept FROM ops_backup.authored_edge_repair_2c06774e;
    RAISE NOTICE 'authored repair undo: % repairs undone; % changed since the apply and left as they are (still in the backup table)',
        v_undone, v_kept;
END $$;

COMMIT;
