-- Undo migration 486 (public_restatement_log, backlog 8c1cd095): drop its two
-- triggers on `edges` and their function. Links are then written as before,
-- with no record.
--
-- WHAT IT LEAVES, on purpose:
--   * `public_restatement_log` and its rows, no longer written. They name
--     groups' claims, so leave the grants as they are. To take it out for good:
--       DROP TABLE public.public_restatement_log;
--   * 486's `_sqlx_migrations` row. Re-introducing it is a NEW migration.
--
-- ORDER: none. No binary and no other migration depends on it.
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. DROP
-- TRIGGER takes ACCESS EXCLUSIVE on `edges`, bounded by the 3 s lock_timeout.
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS edges_record_public_restatement ON public.edges;
DROP TRIGGER IF EXISTS edges_record_public_restatement_repoint ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_record_public_restatement();

COMMIT;
