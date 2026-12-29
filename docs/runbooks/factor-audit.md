# Runbook: repair belief-propagation factors (`factor-audit`)

`epigraph-operator factor-audit` classifies the factors that do not match the
edge they name and, by class, deletes, regenerates or re-keys them.
`factor-audit-reverse` undoes one applied run. The classes and the checks an
apply makes are in the module doc
(`crates/epigraph-cli/src/operator/factor_audit.rs`); this is the order to run
them in.

Both read `EPIGRAPH_OPERATOR_MAINTENANCE_DSN` only.

## Before the first run

1. Use a binary built from the merged code, and take new dry runs with it. An
   apply refuses a review that lacks the fields it checks.
2. **Stop every graph writer, for D2 as well**, and run no match retirement,
   claim retirement or restore, or other operator verb until the last apply
   has been checked. This is required.
   - An apply and a reversal lock `edges`, then claims, then factors. An
     ordinary writer may take them in another order: one that updates a
     claim and then writes an edge can deadlock with an apply, and so can
     retiring a match, which deletes factors, then writes edges. PostgreSQL
     breaks a deadlock by failing one of the two, and it may be the writer.
   - A D2 apply does not lock `edges`, so it does not hold writers off. One
     later change to a factor it re-keyed ends the undo of the whole run.
3. On a large graph, time the dry run of step 4 first: its cost grows with
   `edges` and `factors`, and an apply repeats its reads while it holds its
   locks. Give it a short `--statement-timeout` if it must not run long; it
   then stops and has written nothing.

## The runs

4. Dry run of every class. Keep its manifest as the baseline: its header names
   the in-force edges that can hold a factor and have none
   (`uncoupled_edge_ids`), and the output counts them (`UNCOUPLED-EDGES`).
   An edge counts as coupled when ANY factor holds its type and pair. That
   includes a `decomposes_to` row and a framed factor with no source edge,
   from which belief propagation serves nothing for that edge.

   The header also names the live links that should hold a belief entry of
   their own and do not (`edge_entry_missing_ids`; the output counts them,
   `EDGE-ENTRIES-MISSING`). The entry is written apart from the factor, so a
   link can miss one and hold the other. No class of this command writes
   either: see "Links that miss a factor or a belief entry".

       epigraph-operator factor-audit --class A,A2,B,C1,C2,C3,D,D2,E --operator <person> --manifest-out baseline.jsonl

5. D2 first, and alone. Dry run, review, then apply that review:

       epigraph-operator factor-audit --class D2 --operator <person> --manifest-out d2-review.jsonl
       epigraph-operator factor-audit --class D2 --operator <person> --manifest-out d2-apply.jsonl --apply --reviewed d2-review.jsonl --ruling <id> --reason <text>

   Before the apply, check each of these against the decision it carries out:
   - the count, and the `REKEY <old> -> <new>` lines (which relationships);
   - each `rekey_to` in the manifest;
   - `REKEY-READERS`: every `wider`, `narrower` or `different` re-key changes
     who can read the factor, and someone has to accept that.

   After migration 518, D2 also takes the factor of a `refines` or
   `derived_from` edge (after 572, a `derives_from` one too) that holds the slot
   of a parallel edge which does carry belief (`REKEY refines -> supports`): the re-key gives that edge its
   factor, with its own potential. A factor keyed to a `decomposes_to` edge
   that belief propagation reads is treated the same way.
6. After EACH apply, repeat step 4 into a new file. The applied class must be
   0 or, after `--class A --unframed-only`, equal to that run's `FRAMED-KEPT`.
   No edge may be in its `uncoupled_edge_ids` that is in neither the
   baseline's nor the review's `freed_slot_edge_ids`. The apply names each new
   one (`UNCOUPLED-NEW`). `SELECTED-FACTORS 0` and `FREED-SLOT-EDGES 0` alone do
   not show an edge without a factor.
7. Then the other classes, each with its own dry run, review and decision, one
   at a time. `--class A --unframed-only` keeps the framed factors
   (`FRAMED-KEPT` counts them). Stop if `FREED-SLOT-EDGES` is not 0: the
   review names the in-force edges that would be left with no
   factor keyed to them. This also catches a slot that a framed factor with no source
   edge still holds, which `UNCOUPLED-EDGES` does not. Neither number shows a
   slot held by a `decomposes_to` row.

   After migration 518, class C2 also takes the other factors of `refines` and
   `derived_from` edges (after 572, of `derives_from` ones too), which mint none
   any more: those with no
   belief-carrying edge to pass to. Regeneration mints nothing for them
   (`REGENERATED-NONE`), so the apply removes them.

Resume the writers only after the last check, and after deciding whether to
undo. Keep the review and the apply manifest of every run.

## Links that miss a factor or a belief entry

Take the ids from the header of a current dry run, one per line, and look at
what the repair would do. Without `--apply` it writes nothing:

    backfill_factors --phase missing-factors --edges-from links.txt
    backfill_factors --phase missing-factors --edges-from links.txt --apply --undo-record links.undo.json

It connects as the other phases of `backfill_factors` do, not with this
command's DSN. For each link it prints the factor and the belief entry apart:
present, written, or none due and why. Then it prints each target claim whose
belief changes, before and after. A withdrawn entry counts as present and is
not stored again.

- **One fact, one entry.** A link that repeats another link in force (same
  claims, same relationship) which holds an entry is due none, and the output
  names that link. The dry run of step 4 counts such links apart and does not
  list them. Of repeats that all hold none, it lists each, and the repair stores
  one entry.
- **A chain takes more than one round.** A number may be lower until its links
  are derived again, and a link is listed only once its source has a belief to
  give. So after an `--apply`, repeat the dry run of step 4 and repair what it
  lists then, until it lists none that you want repaired.
- **Sealed links are repaired like others.** A seal of a claim or of a link
  leaves its factors and belief entries in place, and so does a normal write.
  Their lines end in `sealed`, and the last line counts them (`sealed=`).
- `--apply` refuses (exit 2) when the calibration file does not load.
- The whole list is one transaction, in the dry run too. It holds locks on the
  target claims until it ends and gives up after ten seconds on a lock another
  writer holds, so keep a list to a few hundred links.
- Any failure names its link and writes nothing of the list.
- **`--apply` needs `--undo-record`**, a file that must not exist yet. The run
  writes there the factors, belief entries and frame assignments it changes and
  the stored belief of each target it moves, before and after, and syncs the
  file before it commits. Keep it as long as the run may have to be undone;
  `factor-audit-reverse` does not read it. The file names claims and links, and
  only its owner can read it.
- To take the run back, dry run first:

      backfill_factors --phase undo-missing-factors --undo-record links.undo.json
      backfill_factors --phase undo-missing-factors --undo-record links.undo.json --apply

  It removes the factors, belief entries and frame assignments the run added
  and puts the targets' stored belief back, `open_world_mass` included, in one
  transaction. It refuses and names the rows when any of them was written after
  the run: then keep the newer writes, remove what the run added by hand and
  recompute those targets.
  `nothing to undo` means that the run never committed or was undone already.
- Not taken back: an empty `binary_truth` frame, if the run was the first to
  need one; belief propagation messages of a removed factor, which go with it;
  the times in `claims.belief_folded_at` and `claims.updated_at`; and what other
  runs derived from a target's new belief since, which `--phase rewire-edges`
  refreshes. The removal queues the targets in `belief_recompute_queue`, as the
  run did.
  The log `mass_function_masses_writes` keeps a row for each removed entry.
- An undo record does not outlive a migration that adds or removes a column of
  `factors`, `mass_functions` or `claim_frames`: the undo then takes every such
  row for one written since, and refuses.
- Keep its output, and take a dry run of step 4 before and after.

## Undo

    epigraph-operator factor-audit-reverse --manifest <apply manifest> --operator <person> --reason <text> [--apply]

Run it without `--apply` first and read each `UNCOUPLED-NEW` line: an edge it
would leave with no factor, one written since the run included. The reversal
reports these and does not refuse.

It is all or nothing: if any factor the run minted or re-keyed has changed or
gone since, the whole manifest is refused. It takes the same locks and the same
`--lock-timeout` and `--statement-timeout` as an apply. Undo runs in the
reverse of the order they were applied.

## If a run stops

- **`locking ...; nothing was written`:** something still holds a lock. Find
  the writer; do not only raise `--lock-timeout`.
- **A refusal that names the review:** the graph changed. Take a new dry run
  and review it.
- **A failure after the manifest was written:** the transaction rolled back.
  That manifest reverses nothing and cannot be overwritten; use a new path.
- **`COMMIT failed`:** whether the repair landed is unknown. Keep the manifest
  and look for the `operator.factors_audited` row in `security_events`.
