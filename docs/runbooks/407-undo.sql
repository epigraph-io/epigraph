-- ===================================================================
-- 407-undo.sql: take migration 407 (`edges_decomposes_to_root_attach_guard`;
-- backlog bf139ec8) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: any. No binary depends on the guard: a binary of this change only
-- recognises DCR01 when the database raises it (and `decompose_claims`
-- skips the refused atom), so without the guard every edge it writes simply
-- lands. An older binary against a database at 407 answers DCR01 as the
-- redacted 500, and its `decompose_claims` fails the refused parent's whole
-- line instead of skipping one atom.
--
-- WHAT GOES: the database's refusal of a `decomposes_to` edge inserted,
-- re-pointed or revived onto a claim with no public parent, by a
-- non-privileged session that does not write the claim's group. A stamped workflow root attached above another
-- group's ordinary root can again make that whole tree procedural for every
-- reader (`epigraph_db::repos::claim_role`).
--
-- WHAT IT LEAVES: every `edges` row (407 changed none, and an edge the guard
-- refused was never written); 407's `_sqlx_migrations` row. Re-introducing
-- the guard is a NEW migration, never a re-run of 407. Idempotent.
-- ===================================================================
-- BEGIN/COMMIT: `SET LOCAL` outside a transaction block only warns, so under
-- `psql -f` in autocommit the DROP TRIGGER would wait unbounded for its
-- ACCESS EXCLUSIVE lock on `edges`, queueing every edges read and write
-- behind it.
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP TRIGGER IF EXISTS edges_decomposes_to_root_attach_guard ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_decomposes_to_root_attach_guard();
COMMIT;
