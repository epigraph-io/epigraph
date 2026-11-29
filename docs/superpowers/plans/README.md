# Implementation plans: outcome index

`docs/superpowers/plans/` holds the step-by-step implementation plans written
before a piece of work, kept as written. Their `- [ ]` checkboxes were rarely
ticked as the work landed, so a box's state says nothing about the tree. This
index records what happened to each plan.

- A plan still being worked on stays in `plans/` with the status `live`.
- A finished plan (any other status) moves to `plans/archive/`, with a one-line
  `**Outcome:**` header as the first line after its title. The rest of the
  file is unchanged except that relative links are re-pointed for the deeper
  directory, so paths and commands inside an archived plan are as they were
  when it was written.
- A finished plan stays in `plans/` only when another file (a migration, a
  test, a script, a spec) cites its path; it still carries the header, and its
  row names one citing file.

Design specs have their own index, `docs/superpowers/README.md`.

## Status vocabulary

| Status | Meaning |
|---|---|
| `live` | Not finished; the work it describes is still to do, or its state is outside the tree (an operator run). |
| `implemented` | Everything it asks of this repository is in the tree. Work it asks of another repository or of an operator run is named in the header when the tree cannot show it. |
| `partial` | Only part of what it asks of this repository is in the tree. The header names the rest and says whether it was dropped, deferred, reverted or later retired, or only not traced here; `partial` alone does not mean the rest was abandoned. |
| `superseded` | Replaced by a later plan or spec, named in the header. |
| `abandoned` | Dropped without a replacement. |

## How to record an outcome

1. List what the plan says it ships, look for each item on `origin/main`
   (`git grep`, `git log -S<symbol>`), and find the PR that landed it.
2. Add the header after the title:
   `**Outcome:** <status> (checked against origin/main <sha>, <date>). <evidence>`.
3. `git mv` the plan into `archive/` unless another file cites its path, and
   update its row below.

A pull request that adds a plan adds its row here as `live`.
`.github/scripts/tests/test_plan_index.py`, run by CI's `plan` job, fails when
a plan has no row, a row names a missing file, a status is outside the
vocabulary, a finished plan has no header or its header disagrees with its
row, a finished plan stays in `plans/` with no other file citing it, or a file
outside the archive cites a plan path that does not exist.

## Plans

Checked against `origin/main` at `60e7f72c7` on 2026-11-29. The PR column
names the PRs that landed the work; "via staging #N" means the PR was closed
and its commits reached `main` through that staging merge.

| File | Status | PR | Notes |
|---|---|---|---|
| `2026-05-16-backlog-retirement.md` | implemented | #152, #154, #155 | Stays here: `crates/epigraph-db/tests/list_by_labels.rs` cites this path. |
| `2026-05-17-openstax-hierarchical-reingest.md` | live | #153 (pre-flight) | Pre-flight steps 0.1 and 0.2 landed in #153; the per-book re-ingest is an operator run whose state is not in the tree. |
| `2026-05-18-embedding-pipeline-fix.md` | implemented | #159, #162 | Stays here: `docs/decisions/0001-null-embedding-when-claim-stops-being-current.md` cites this path. |
| `2026-05-27-locality-aware-discounting.md` | partial | #185, #191 | Stays here: `docs/superpowers/specs/2026-05-28-locality-aware-combine-spec.md` cites this path. |
| `2026-05-28-locality-tag-schema.md` | implemented | #198, #200, #202, #203, #205, #207 | Stays here: `migrations/045_mass_functions_locality_tag.sql` cites this path. |
| `2026-06-02-pr-hierarchical-ingestion-core.md` | implemented | #257 | Stays here: `docs/superpowers/specs/2026-06-03-plan-2.5-server-side-ingestion-idempotency.md` cites this path. |
| `2026-09-15-epigraph-explorer-handoff.md` | superseded |  | Stays here: `docs/superpowers/plans/2026-09-15-epigraph-explorer-impl-plan.md` cites this path. |
| `2026-09-15-epigraph-explorer-impl-plan.md` | implemented | #461 | Stays here: `services/explorer/src/lib.rs` cites this path. |
| `2026-09-16-provenance-bba-migration.md` | live | #472 (script) | `scripts/migrate_provenance_bba.py` landed in #472; the plan says the migration is not run, and whether it ran is a production fact. |
| `2026-11-13-atlas-w12-latency-gate-plan.md` | implemented | #827 via staging #923 | Stays here: `crates/epigraph-api/tests/atlas_latency_gate.rs` cites this path. |
| `archive/2026-04-26-forward-port-092-103.md` | implemented | #6 |  |
| `archive/2026-04-29-extract-claims-mcp-port.md` | implemented | #14 |  |
| `archive/2026-04-29-s1-noun-claim-foundation-port.md` | implemented | #16 |  |
| `archive/2026-04-29-s3-multi-provider-oauth-port.md` | implemented | #24 |  |
| `archive/2026-04-29-s3a-mcp-writer-migration-port.md` | implemented | #17 |  |
| `archive/2026-04-29-s4-ds-engine-port.md` | partial | #22 |  |
| `archive/2026-04-29-s5-db-repo-port.md` | implemented | #20 |  |
| `archive/2026-04-30-epigraph-table-graph.md` | implemented | #70 |  |
| `archive/2026-04-30-github-issues-batch.md` | implemented | #37 |  |
| `archive/2026-04-30-hierarchical-workflow-primitive.md` | partial | #55, #58, #137 |  |
| `archive/2026-04-30-issue-34-followups-train.md` | implemented | #62, #82, #85 |  |
| `archive/2026-05-08-pr100-followups.md` | implemented | #110, #112, #113, #115, #119 |  |
| `archive/2026-05-08-workflow-claim-mcp-api-parity.md` | implemented | #100 |  |
| `archive/2026-05-09-admin-scope-audit-fixes.md` | implemented | #123 to #127 |  |
| `archive/2026-05-11-github-issues-resolution.md` | implemented | #132, #133, #134, #135 |  |
| `archive/2026-05-11-issue-122-mcp-bearer-auth.md` | implemented | #135 |  |
| `archive/2026-05-18-cross-source-anchor.md` | implemented | #175 |  |
| `archive/2026-05-19-onboarding-docs.md` | implemented | #168, #175 |  |
| `archive/2026-05-21-cross-source-matching.md` | implemented | #173 |  |
| `archive/2026-05-27-alt-set-lifecycle.md` | implemented | #189 |  |
| `archive/2026-05-27-alternative-of-and-max-pl-combine.md` | implemented | #187 |  |
| `archive/2026-05-27-claims-belief-bounds-clamp.md` | implemented | #184 |  |
| `archive/2026-05-27-locality-backfill-redesign.md` | implemented | #191, #192 |  |
| `archive/2026-06-01-workflow-evolution-gepa.md` | implemented | #229 |  |
| `archive/2026-06-03-epigraphv2-theme-system-report.md` | implemented | #272 |  |
| `archive/2026-06-03-hybrid-recall.md` | implemented | #256 |  |
| `archive/2026-06-03-matcher-renormalize-fired-features.md` | implemented | #271 |  |
| `archive/2026-06-03-plan-2.5-ingestion-idempotency-impl.md` | implemented | #261 |  |
| `archive/2026-06-03-plan-3-git-ingest-reconciler-impl.md` | implemented | #263 |  |
| `archive/2026-06-18-verbatim-spine-ingest.md` | implemented | #283 |  |
| `archive/2026-07-09-backlog-resolution.md` | partial | #316 to #338 |  |
| `archive/2026-10-08-router-extension-seam.md` | implemented | #553 |  |
| `archive/2026-10-09-batch-claims-persist.md` | implemented | #557 |  |
| `archive/2026-11-13-atlas-evidence-claim-edges-plan.md` | implemented | #806 |  |
| `archive/2026-11-13-atlas-w1-theme-cap-split-plan.md` | implemented | #802 |  |
| `archive/2026-11-13-atlas-w10-routes-plan.md` | implemented | #813 via staging #923 |  |
| `archive/2026-11-13-atlas-w10a-payload-contract-plan.md` | implemented | #801 |  |
| `archive/2026-11-13-atlas-w11-front-end-plan.md` | implemented | #807 via staging #918 |  |
| `archive/2026-11-13-atlas-w2-team-layout-storage-plan.md` | implemented | #803 |  |
| `archive/2026-11-13-atlas-w3-leaf-node-sets-plan.md` | implemented | #805 via staging #923 |  |
| `archive/2026-11-13-atlas-w4-meaning-hierarchy-plan.md` | implemented | #810 via staging #923 |  |
| `archive/2026-11-13-atlas-w5-links-hierarchy-plan.md` | implemented | #812 via staging #923 |  |
| `archive/2026-11-13-atlas-w6-layout-plan.md` | implemented | #808 via staging #923 |  |
| `archive/2026-11-13-atlas-w7-flow-weights-plan.md` | implemented | #809 via staging #923 |  |
| `archive/2026-11-13-atlas-w8-group-naming-plan.md` | implemented | #811 via staging #923 |  |
| `archive/2026-11-13-atlas-w9-nightly-plan.md` | implemented | #815 via staging #923 |  |
