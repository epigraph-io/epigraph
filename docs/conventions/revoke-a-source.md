# Revoking a Source

How to withdraw one paper (or any other source) without withdrawing what other
sources still support (backlog `610068df`).

**There is no single "revoke this paper" operation.** Nothing takes a DOI and
retracts everything the paper contributed. The sanctioned procedure is the one
below, one claim at a time.

## The rule

**Revoke evidence, not claims.** Retract the source's own mass functions (BBAs)
with `retract_bba` (HTTP: `POST /api/v1/mass-functions/:id/retract`). The claim
stays current, the other sources' BBAs stay live, and the cached belief is
refolded from what remains. When nothing remains, the belief becomes vacuous
(Bel 0, Pl 1, BetP 0.5) and the claim is still current.

Do **not** use `retract_claim`, `supersede_claim` or `mark_duplicate` to revoke a
source on a claim another source supports. They retire the claim itself, for
every source. One claim row is shared by every document that states it, whoever
wrote it first, so retiring "paper A's atoms" also withdraws what paper B says.

## What a second source leaves on a shared claim

| How the second source arrived | Its evidence row | Its BBA | Its other record |
|---|---|---|---|
| `update_with_evidence` on the claim | yes | yes, keyed to that evidence row | none |
| `submit_claim`, `memorize` or `batch_submit_claims`, attached by the novelty gate (`deduplicated.by = "novelty_gate"`) | yes | yes, keyed to that evidence row | `CORROBORATED` edge |
| `submit_claim` by the same agent with identical content (`deduplicated.by = "content_hash"`) | yes | **no** | `CORROBORATED` edge |
| `ingest_document` converging on an existing atom | **no** | **no** | the paper's `asserts` edge and its `ingested_claim` record |

The **no** cells matter. There, the only support on record is the first
source's, so retracting it leaves the belief vacuous although the second source
still states the claim. Step 2 repairs that before anything is retracted.

## Procedure

For a revoked paper A:

1. **List what A asserts.** `query_paper` with A's DOI lists the claims of one
   ingest of it at a time (`ingests[]`, `ingested_by`). For each claim, check
   whether another paper has an `asserts` edge onto it, and what evidence it
   holds (`get_provenance`).
2. **Record the surviving sources first.** For each other source that states the
   claim but has no BBA of its own on it, call `update_with_evidence` with that
   source's passage as `evidence_data` and its DOI as `source_url`. Read the
   source: an `asserts` edge says it was ingested, not how strongly it supports
   the claim.
3. **Retract A's BBAs**, each with `retract_bba` and a reason naming the
   revocation. Leave the BBAs of other sources alone. On an atom that A's ingest
   created, A's BBA is the ingesting agent's row with no perspective, no slot and
   no `evidence_id`; evidence attached later is keyed by `evidence_id` to a row
   that carries its source.
4. **Retire A's own relationships.** A link that only A supports still carries
   belief to its target. Take it out of force with `delete_edge`, and check the
   target's belief: a BBA another writer keyed to that edge is removed by the
   deferred cascade, not by the call.
5. **Check each claim:** `is_current` is true, the other sources' BBAs are live,
   and `get_belief` reads what those sources support.

A claim no other source supports is left current with a vacuous belief. Retire it
with `retract_claim` only if it should stop being served at all; that is a
separate decision about the claim.

## Limits today

- **Finding a BBA's id.** `update_with_evidence` and `submit_ds_evidence` return
  `mass_function_id`; the ingest does not, and no tool lists a claim's BBAs.
  Someone with read access to the database has to look them up:

  ```sql
  SELECT mf.id, mf.source_agent_id, mf.perspective_id, mf.slot_kind, mf.evidence_id
    FROM mass_functions mf
   WHERE mf.claim_id = $1 AND mf.retracted_at IS NULL;
  ```

- **Order matters when the ingest converged.** After A's BBA is retracted,
  ingesting B again as the same agent does not restore B's support: the
  retracted row holds that agent's key on the atom, so a new BBA there is
  refused (RT07) and the response counts the atom in `claims_missing_bba`.
  `update_with_evidence` still works at that point.
- **What stays.** `retract_bba` keeps the BBA for audit and leaves A's evidence
  rows, `asserts` edges and `ingested_claim` records in place, and evidence
  search can still return A's passages. It never changes `truth_value`.
- **Who may.** Only a writer of the group that owns the BBA, or a caller holding
  `claims:admin`, may retract it.

`unretract_bba` reverses a retraction made in error.

## Tests

- `crates/epigraph-mcp/tests/revoke_source_two_papers.rs`: two ingested papers on
  one atom, in the order above, and the gap when step 2 is skipped.
- `revoking_the_first_source_keeps_the_claim_and_the_second_sources_support` in
  `crates/epigraph-mcp/tests/novelty_gate_corroboration_app_role.rs`: two sources
  joined by the novelty gate, on the application role.
