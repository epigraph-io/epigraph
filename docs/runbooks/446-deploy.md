# Deploying migration 446 (retirement record integrity)

What it adds is in the header of `migrations/446_retirement_record_integrity.sql`. It needs 398 and
goes in either order with the binary. Run every step on a login that reads every claim (a superuser
or the maintenance login): row security filters the counts on any other, and 446 refuses there
(42501).

1. **No dangling pointer.** Must return 0; 446 refuses otherwise (55000) and changes nothing.

   ```sql
   SELECT count(*) FROM claims c WHERE c.retired_into IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM claims k WHERE k.id = c.retired_into);
   ```

2. **Build the index first**, outside a transaction. 446 keeps it. Without this step the scan of
   `claims` runs while writes wait.

   ```sql
   CREATE INDEX CONCURRENTLY claims_retired_into_idx ON public.claims USING btree (retired_into) WHERE retired_into IS NOT NULL;
   ```

   A failed build leaves an INVALID index, which 446 refuses: `DROP INDEX CONCURRENTLY
   public.claims_retired_into_idx`, then build it again.

3. **Apply 446.** Writes to `claims` wait until it commits; reads do not. `security_events` is
   locked for reads and writes for the last statement only. Each lock is waited for at most 3 s; on
   a timeout nothing is changed, and it can be run again.

   446 locks `claims`, then `security_events`. A transaction that writes `security_events` first and
   `claims` second can deadlock with it, and PostgreSQL ends one of the two (40P01). If that is 446,
   nothing was applied: run it again. It may be the other transaction, whose caller then has to
   retry. Apply it when few writes are running.

Afterwards:

- A claim that something was retired into is not hard-deleted alone (23503 at COMMIT,
  `claims_retired_into_fkey`). A script that deletes claims deletes both in one transaction, or
  re-types the retired one first.
- Every reopen of a retired claim that has a record is audited (`claim.reopen.transitional` in
  `security_events`). A reopen on a session whose principal has no `agents` row therefore fails with
  23503, `security_events_agent_id_fkey`. Register the agent, or run it on a maintenance session with
  no principal; do not work around the audit.
- Undo: `docs/runbooks/446-undo.sql`, before `398-undo.sql` and after
  `489-undo.sql` when 489 is applied.
