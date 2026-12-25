# Duplicates vs index hygiene: `mark_duplicate`, `same_as`, label dedup

Three things can look like "dedup":

- retiring a claim that restates another;
- linking two claims that stay current;
- keeping an operational index clean.

They have different tools, and choosing the wrong one either loses knowledge
or hides it. Use this page to decide.

## Which tool

| You have | Use | What happens |
|---|---|---|
| A claim that restates another claim, and only one should stay current | `mark_duplicate(claim_id, canonical_id, reason)` | The duplicate becomes non-current, `supersedes` the canonical, and loses its embeddings (it leaves semantic recall). A `same_as` identity edge records the tool, the rule, who marked it, and your `reason` when you give one. The dedup cascade then re-points the duplicate's edges (see [What a mark moves](#what-a-mark-moves)). |
| Many identical restatements across the corpus | `sweep_semantic_duplicates`, an operator job (the CLI on the maintenance connection; a request-serving MCP server refuses it) | Dry-run by default. It collapses only claims with identical content (the same hash), across agents but within one owner group and one visibility, onto the survivor it picks (highest truth value, then earliest), through the same act as `mark_duplicate`, with rule `exact_restatement`. A cluster across owner groups or visibilities is held and reported in `held_cross_group`. Near-duplicates come back as merge candidates for `consolidate_claims`. |
| 2 to 20 claims that restate ONE of them | `consolidate_claims(mode='identity', survivor_claim_id)` | No claim is written. Every other source is marked a duplicate of the survivor through `mark_duplicate`'s act: it gets the identity edge, its belief inputs pool onto the survivor, its edges move, and it can be un-marked. Every source and your authority over every pair are checked before any is marked, and the marks are one transaction: all the sources are marked or none is (a source another writer changes mid-call refuses the whole call). The sources must all be marked under one write identity, so a `claims:admin` call mixing sources whose owning group you write with sources you do not is refused; split it by owning group. |
| 2 to 20 complementary claims that should become ONE new, merged claim | `consolidate_claims(mode='merge')` (`rewrite` is accepted as `merge`) | A new claim is written, and the sources supersede into it. Their edges move to it, but their belief inputs do not (no belief cascade follows). There is no identity edge and no un-mark: the sources are not duplicates of each other. Sources spanning two owner groups are refused. |
| 2 to 20 claims that a new, more general claim should sum up while they stay current | `consolidate_claims(mode='abstract')` | A new claim is written and linked to each source by a `generalizes` edge marked `"moves_belief": false`, so the factor backfill and the sheaf skip it and the abstraction's confidence, which comes from the sources, is not fed back into them. Nothing is retired and no edge moves. |
| A claim whose content is wrong or out of date | `supersede_claim` | A new version replaces it. |
| Two claims that say the same thing but should BOTH stay current (two sources, two scopes, two owners) | A `SAME_MEANING_AS` edge, the identity assertion: MCP `link_epistemic` with `relationship: "SAME_MEANING_AS"`, or HTTP `POST /api/v1/edges` (scope `edges:write`), in that exact upper-case spelling. For EVIDENCE that the two are equivalent, the lower-case `equivalent_to` over HTTP `POST /api/v1/edges`; or `link_epistemic` with `corroborates` when one should support the other's belief. | Nothing is retired. `SAME_MEANING_AS` moves no belief. `equivalent_to` creates a belief-propagation `evidential_support` factor (strength 0.95), and `corroborates` moves belief too. |
| Items of an operational index family (a lead list, a tracker): duplicates, past-due items, partial retirements | `plan_label_dedup`, then `apply_label_dedup` | Duplicates are marked through `mark_duplicate`'s act, and the rest is label bookkeeping. See [label-dedup.md](label-dedup.md). |

### `SAME_MEANING_AS`, `equivalent_to` and the legacy `EQUIVALENT_TO`

The neutral identity link was first written as `EQUIVALENT_TO`. That name
differed from the evidential `equivalent_to` only by case, while the two do
opposite things to belief, so the neutral link is now `SAME_MEANING_AS`:

| Relationship | Meaning | Belief effect | Written by |
|---|---|---|---|
| `SAME_MEANING_AS` | Identity assertion: the two claims say the same thing and both stay current. Directional. | None: no mass function, no belief-propagation factor. | MCP `link_epistemic`, HTTP `POST /api/v1/edges` |
| `equivalent_to` | Evidence of equivalence. | An `evidential_support` belief-propagation factor (strength 0.95). | HTTP `POST /api/v1/edges` |
| `EQUIVALENT_TO` (legacy) | The identity link, under its old name. | None. | Do not write it. MCP `link_epistemic` and HTTP `POST /api/v1/edges` refuse it with a pointer to both choices above, and write nothing. |

Existing `EQUIVALENT_TO` edges are not rewritten: they keep their signatures,
and the graph view lists them beside `SAME_MEANING_AS` as the identity link.

Two writers do not refuse `EQUIVALENT_TO` yet and store it as given: the
`relationships` of a document ingest, and `POST /api/v1/edges-staging/promote`
for a staged row. Use `SAME_MEANING_AS` there too.

## An un-mark is an operator job

An un-mark (`unmark_duplicate`, HTTP `POST /api/v1/claims/:id/undedup`, and
`revert_label_dedup` for a label-dedup apply) runs the dedup's reversal on
the server's administrative (maintenance) connection. It has no deferred form.

Request-serving MCP and HTTP servers hold no maintenance connection, so there
these calls are refused with nothing written. An operator runs the un-mark
with the `unmark_duplicate` CLI (epigraph-cli) on the maintenance DSN, as the
sweep runs:

- `unmark_duplicate --acting-agent <operator> --claim-id <dup>` checks the
  un-mark read-only and writes nothing (dry run by default). Add
  `--canonical <id>` and `--identity-edge <id>` to refuse a claim marked since
  onto another claim, or marked again.
- `--applied-marks <file>` takes an `apply_label_dedup` response and un-marks
  each of its marks newest first, with the canonical and identity edge the
  apply recorded. Every mark is checked before any is un-marked; one refusal
  writes nothing. The check refuses what the act would: a mark with no
  in-force identity edge, and a mark with nothing to reverse it from (no
  revert record, no open cascade, not a backfilled legacy mark). A record
  the check cannot read (one that names no applied row) fails the whole run
  before anything is written: exit 1, no plan. A failure only the act can
  see (for example a revert record whose body does not parse) still stops
  that mark after earlier ones committed: the report's `status` is then
  `partial` and the failed step says why. Revert the apply's label
  writes with `revert_label_dedup` and `applied_units` only, which needs no
  maintenance connection.
- `--apply` un-marks. Each un-mark is audited as cause `undedup` naming
  `--acting-agent`, and the restored claim is re-embedded when the CLI has an
  `OPENAI_API_KEY` (otherwise `embed_backfill` fills it). It does not run
  beside a cascade replay: while the replay holds its lock, nothing is
  written; run it again.

The dry run's `chain` is what the check read; the act reads the canonical's
chain again when it commits, so `current_canonical_id` in the `--apply`
report is the one it was restored against.

The sweep remembers the pair an un-mark split. An un-marked claim is current
again, with no `supersedes`, and its retracted identity edge still joins it to
the claim it was marked onto. `sweep_semantic_duplicates` reads those
retracted edges: it does not put the two claims in one cluster, and it does
not forward one at the other, even when a third identical claim close to both
joins them in one cluster. The report counts each such pair in
`skipped_unmarked`.

The sweep remembers only the pair the retracted edge joins directly. A claim
that no identity edge joins to the restored claim can still collapse with it:

- a third identical claim that is the cluster's survivor: the sweep forwards
  both claims of the un-marked pair at it. No identity edge then joins the
  two, but both are retired;
- the claim the old canonical was later marked onto: nothing links the
  restored claim to it, so the next sweep can collapse the two;
- the far end of a chain whose every link was un-marked (for example B was
  marked onto A and A onto A2, and both were un-marked): the sweep skips
  B and A, and A and A2, but can still collapse B and A2.

To keep the restored claim current in these cases, change one of the claims
first.

Only the sweep reads the retracted edge. A later `mark_duplicate` of the same
pair still marks it.

So a mark is not one-way, but undoing one takes an operator. Mark only what
you are sure of.

Where an un-mark does run, it puts back only rows that are still where the
dedup left them. A row a later write has changed is left alone and reported
as `drifted`.

By contrast, a label write can always be undone with `update_labels`. Mark
only what you are sure of.

## What a mark moves

The dedup's repair runs after the mark. On a request-serving server it is
deferred, and the replay timer applies it.

- **Edges.** The duplicate's edges, incoming and outgoing, are re-pointed onto
  the canonical. An edge whose triple the canonical already has is retracted
  instead. Edges that record the duplicate itself stay on it, neither moved
  nor retracted:
  - an agent's authorship of it (`AUTHORED` or `asserts` from an agent);
  - a supersede act edge (one carrying the `supersede_act` marker);
  - retracted edges, and lineage edges (`supersedes`, in either spelling);
  - the identity edge;
  - the document ingest's own edges;
  - a non-public duplicate's `executes` edges.
- **Belief inputs (mass functions).** They follow the edges and pool onto the
  canonical, except:
  - copies of a source the canonical already holds;
  - `attributed_v1` rows;
  - every row, when the canonical is a compound (an in-force `decomposes_to`
    out-edge).
- **Ownership of what moves.**
  - On a group-private canonical, moved rows take its owner's group.
  - On a public canonical, each keeps its writer's group.
- **Evidence.** It stays with the duplicate.

## Rules

- **A duplicate is a graph fact, not a label.**
  - Mark it; never tag it `duplicate-of:<id>`.
  - Readers find a duplicate by its non-current state and its `same_as`
    identity edge. Label dedup writes no loser label.
- **`properties.dedup` is reserved for the dedup act.**
  - The application edge routes (create, patch) and `patch_edge` refuse it.
  - A plain `same_as` edge, without that key, retires nothing, and neither
    the index view nor an un-mark follows it.
  - A plain `same_as` is NOT belief-neutral: between two current claims it
    creates a belief-propagation evidential-support factor (strength 0.95).
    Use `SAME_MEANING_AS` (MCP `link_epistemic`) for a neutral identity link.
- **Label dedup is for index families only.**
  - Every family a profile names must declare `family_kind: "index"`, and the
    operator must allowlist it (`EPIGRAPH_LABEL_DEDUP_INDEX_FAMILIES`).
  - Duplicates of knowledge claims are marked with `mark_duplicate`, by a
    caller with write authority over both claims.
- **Label dedup never marks across owners.**
  - It refuses any cluster whose members have more than one owner, whatever
    the caller's grant, and lists it in `review`.
  - A human who decides the pair is a duplicate marks it with
    `mark_duplicate`.
- **A marked duplicate keeps what it knew.**
  - Its fields (a later deadline, an extra id) stay on its own claim.
  - Index readers get them through the canonical: `label_dedup_index_view`
    (MCP), or the planner's own reads.
  - Do not copy them onto the canonical as labels.

## Picking the canonical

- Keep the claim with the most evidence and the best content, not the oldest
  or the newest by default.
- Pick a CURRENT canonical. `mark_duplicate` refuses a mark onto a retired
  claim (nothing is written); a chain is built only by marking a claim that
  already has duplicates onto a current canonical.
- Un-mark a chain from the canonical end: first the duplicate whose canonical
  is current. `unmark_duplicate` refuses a duplicate whose canonical is itself
  still a marked duplicate (un-mark that one first).
- A canonical superseded or consolidated after the mark is followed to its
  current replacement, and the duplicate is restored against that one
  (`current_canonical_id`); you need the same write authority over every claim
  of that chain as over the canonical.
- A duplicate the pre-2026-10 raw-SQL `fuzzy_dedup_claims` marked is
  un-markable once `backfill_dedup_identity_edges --apply` has written its
  identity edge. That script kept no repair record, so nothing is put back
  (`legacy_mark`); a legacy mark the backfill cannot reconstruct is refused
  with the reason.
- A compound canonical takes none of the duplicate's belief inputs.
- Write authority:
  - you must write the groups that own both claims, or hold `claims:admin`;
  - without `claims:admin`, a duplicate bound FALSE on `binary_truth` cannot
    be marked onto a canonical you cannot write that has no such binding
    (FA07).
