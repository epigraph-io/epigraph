# epigraph-cli

Command-line binaries for operating, maintaining and experimenting with an
EpiGraph deployment, plus the library they share (`src/lib.rs`). Each binary's
own `//!` header is the reference for its flags, its connection and what it
writes; `docs/deploy.md` lists the schedules and environment variables.

The crate mixes several kinds of tool, and that is not visible from
`Cargo.toml`. The table below classifies every `[[bin]]` target.
`tests/readme_bin_classification.rs` fails when a `[[bin]]` has no row, when a
row names no `[[bin]]`, or when a row's class is not one of the five below.

## Classes

| Class | Meaning |
|---|---|
| `standing` | Standing maintenance: runs on a timer or at a regular cadence against a live deployment. |
| `admin` | Operator admin or ceremony: a deliberate, reusable operator act run by hand when needed (provisioning, authority and ownership, group keys and sealing, reviewed belief-cache waves and their undo, repairs of named rows). |
| `one-shot` | A backfill, sweep, repair or measurement tied to one change, migration or incident. Once that change has been applied everywhere it is a retirement candidate (backlog `02de2b85`), unless its row says it is an *undo path*: keep that one while its change can still be undone. |
| `ingest` | Ingest client: writes source content into the graph, through the HTTP API or the ingestion pipeline. |
| `experiment` | Research experiment or analysis: graph analyses, enrichment and bridging pipelines, hypothesis and experiment tooling, calibration harnesses. Not needed to operate a deployment. |

## Binaries

| Binary | Class | What it does |
|---|---|---|
| `replay_deferred_cascades` | standing | Applies the administrative cascades request processes defer (every 90 s on the cascade-replay timer). |
| `enqueue_job` | standing | Enqueues one job for the job-drain timer (e.g. the nightly graph clustering). |
| `embed_backfill` | standing | Fills missing claim embeddings and workflow goal embeddings; the recovery path for the write paths. A claim that is due to be sealed is held and reported; `--send-held` names one to send all the same. `--space` fills a local embedding space instead. |
| `embedding_audit` | standing | Reports missing, stale and sealed vectors for each embedding space; exit 3 if a sealed row carries one. Read only. |
| `prune_recall_events` | standing | Daily retention prune of the recall audit log and telemetry events. |
| `assign_unthemed_themes` | standing | Nightly: assigns every unthemed, embedded claim to its nearest theme. |
| `recompute_theme_centroids` | standing | Nightly, after `scripts/maintain_themes.py` whatever that returned: recomputes each theme's centroid and count over every member claim. |
| `atlas_nightly` | standing | The nightly Atlas refresh (`deploy/systemd/epigraph-atlas-nightly.timer`). |
| `cross_source_sweep` | standing | Batch driver for the cross-source matcher over recently touched, unscanned claims; `--recent [--window 1d]` drains only never-scanned, embedded, non-status claims written within the window that pass the matcher's eligibility gate, then claims with a pair to ask about again after a failed call. `--max-model-calls` (default 100) bounds one run; the seeds it does not finish stay due. It waits out rate limits for `--rate-limit-wait-mins` (default 20) in all, then exits 4 and the next run goes on. |
| `sweep_semantic_duplicates` | standing | Sweeps one page of the corpus for semantic near-duplicates; collapses exact restatements with `--apply`. |
| `atomicity_sweep` | standing | Labels current atoms that still assert several things `compound-atom`, and unlabels claims that no longer qualify. |
| `atom_faithfulness_audit` | standing | Samples atoms whose paragraph edge was written within the window (default one day), checks each against its paragraph with the NLI service, reports the failure rate, and labels the ones no visible paragraph entails `atom-unfaithful` with `--apply`. |
| `decompose_claims` | standing | Splits standalone compound claims into atoms with `decomposes_to` edges (the decomposition schedule's primitive). |
| `epigraph-operator` | admin | The audited operator verbs: role grants, passkeys, groups and roles, client approval, identity links, reownership, restriction. |
| `epigraph-instance-admin` | admin | Checks and lists the privatization authority (writes nothing since migration 123). |
| `epigraph-group` | admin | Client-side group key ceremony: mint, wrap, unwrap, rotate and re-wrap group keys; talks to no server or database. |
| `epigraph-privatize` | admin | Client half of the seal ceremony: seals, unseals and reseals a plan's members over HTTP with locally derived keys. |
| `epigraph-tenancy-backfill` | admin | The batched tenancy backfill of pre-existing rows (`run`, one-shot), and the `verify` subcommand used as a standing deploy pre-flight. |
| `bootstrap_clients` | admin | Idempotently provisions the three service OAuth clients of a new deployment. |
| `unmark_duplicate` | admin | Un-marks a duplicate on the maintenance connection. |
| `export_provenance` | admin | Exports a claim's provenance graph as PROV-O JSON-LD; read-only. |
| `recompute_claim_belief` | standing | Drains the belief recompute queue (`--from-queue`, every 5 min on the recompute-belief timer, migration 386), and recomputes the cached belief columns of listed claims from their current mass functions as an operator wave. |
| `recompute_betp` | admin | Reviewed belief-cache waves over evidenced atoms, and the accepted-vacate path. |
| `belief_snapshot` | admin | Snapshots every current claim's belief-cache columns to JSON lines (the rollback baseline). |
| `restore_belief_cache` | admin | Undoes a wave's belief-cache writes by compare-and-swap. |
| `atlas_layout` | admin | Builds the shared Atlas theme layout from public claims and edges as one layout run, by hand (the nightly refresh lays out changed levels itself). |
| `atlas_meaning` | admin | Hand-run export/apply halves of the Atlas "by meaning" hierarchy for one map. |
| `atlas_links` | admin | Hand-run export/apply halves of the Atlas "by links" hierarchy for one map. |
| `atlas_naming` | admin | Hand-run LLM naming of one Atlas map's groups. |
| `delete_empty_centroids` | admin | Deletes the stored cluster centroids whose cluster has no member left. A dry run without `--apply`, which needs a `--reason`. |
| `cache_owner_audit` | one-shot | Read-only measurement for the cache-owner repair (backlog `d33a5c9f`). |
| `hypothesis_fold_census` | one-shot | Read-only census of hypotheses whose belief is not one fold on their status frame, run before any recompute (backlog `4146768d`). |
| `model_dependence_census` | one-shot | Read-only census of agent assessments by the model behind them, with a dry-run refold of the claims they share under a model-family grouping (backlog `c308b118`). Changes no belief. |
| `belief_shadow_report` | one-shot | Read-only report of served beliefs beside the atom-fold derivation, for the atom-level belief cutover review. |
| `supersede_belief_delta` | one-shot | Read-only dry-run belief delta of the supersede belief fixes. |
| `r131_factor_mint` | one-shot | Mints the missing BP factors of factorless claim-to-claim `corroborates`/`refutes` edges (backlog `5094766c`). |
| `decomposes_to_factor_sweep` | one-shot | Exports and deletes the BP factors of `decomposes_to` edges minted before migration 262 (backlog `444b1f4a`). *Undo path:* its `--restore` mode is the factor-restore step of the migration 262 undo runbook (`docs/runbooks/262-undo.sql`). |
| `sweep_retired_source_bbas` | one-shot | Retroactively removes the BBAs retired claims froze onto current claims, with dry run and undo. |
| `backfill_factors` | one-shot | Tier A factor backfill (evidence phase, edge rewire phases). `--limit`/`--offset` page the evidence and edge phases by claim; exit 1 when a row failed. |
| `restore_edge_factors` | one-shot | Undoes a targeted edge-factor rewire's row writes by compare-and-swap. *Undo path* of `backfill_factors`'s rewire phases. |
| `refresh_truth_mirrors` | one-shot | Compare-and-set refresh of `claims.truth_value` copies of an old belief cache, from recompute wave files, and its undo. |
| `retire_match_candidates` | one-shot | Retires listed match candidates and retracts the evidential edges they promoted (a same-source provenance leak), all or nothing, with a new undo record per run. |
| `backfill_evidence_type` | one-shot | Types legacy mass-function rows whose provenance determines their evidence type (backlog `bc06ec6f`). |
| `replay_beta_track` | one-shot | Rebuilds the Beta-Bernoulli track of claims still on the prior by replaying their BBAs. |
| `rebuild_moved_beta_tracks` | one-shot | Rebuilds the Beta-Bernoulli track of claims moved to a new audience before the act rebuilt it (backlog `6e4ff46e`). |
| `backfill_dedup_identity_edges` | one-shot | Writes the missing `same_as` identity edge of duplicates the legacy raw-SQL dedup script marked (backlog `d5781a48`). |
| `ingest_literature` | ingest | Submits a JSON file of literature extractions as signed packets to the API. |
| `ingest_git` | ingest | Submits the repository's git history (Epistemic Commit Protocol) as signed packets to the API. |
| `import_rulings_docket` | ingest | Imports a private JSON export of Rulings Docket dossiers and rulings through the rulings write API, with the operator's own token (backlog `f717ae8c`). A dossier may carry stakes and an evidence context, and one item may carry several dossiers (written in file order, oldest first). A ruling may carry the chosen option's label and the ids of the legacy ruling claims it restates (linked by `derived_from`). `--check-items` writes nothing and reports, by row, what a run would meet (unreadable or non-docket items, items already holding another dossier or ruling). The export is never committed. |
| `ingest-document` | ingest | Operator wrapper of the hierarchical `ingest_document` pipeline with a per-invocation database target. Its write transaction names the acting agent (the signer) as its principal, with the groups that agent really writes. A document's `labels` merge onto an existing claim it converges onto only when that agent, or the human who operates it, writes the claim's owner group; otherwise the claim gets the `doi:` label only and is counted in `converged_claims_caller_labels_withheld`. If the agent's groups cannot be read, the ingest still runs, says so on stderr (a `tenancy` warning, which the default log filter shows), and withholds the labels from every converged claim. An internal failure is printed without its cause; the default log filter puts the cause on stderr (target `mcp.internal_error`). |
| `dekg` | ingest | HTTP client for the Dempster-Shafer routes: frames, beliefs, divergence, evidence submission, entities. |
| `analyze_graph` | experiment | Runs the Datalog reasoning engine over all claims and the claim-to-claim edges in force, and prints an analysis report. |
| `compare_routes` | experiment | Compares reasoning entropy across database variants of evidence-promotion routes. |
| `embed_bridge` | experiment | Embedding-based cross-component bridge detection with LLM classification. |
| `rerank_bridges` | experiment | LLM re-ranking of embedding-similar claim pairs before they become edges. |
| `bridge_component` | experiment | Bridges one disconnected component into the giant component via LLM-validated edges. |
| `bridge_sweep` | experiment | Bridges many disconnected components, with a combined spine-destination report. |
| `calibrate_matcher` | experiment | SciFact-driven calibration harness for the cross-source matcher thresholds. |
| `contamination_split` | experiment | Post-sweep contamination split of a cross-source run's pairs. |
| `reembed` | experiment | Batch re-embedding at 3072 dimensions for side-by-side large-model experiments. Needs `OPENAI_API_KEY`. Holds a claim that is due to be sealed, and its evidence, as `embed_backfill` does; the evidence of a sealed claim is held always. |
| `hypothesis` | experiment | Hypothesis lifecycle: create, status, promote. Runs as the agent named by `--agent-id` (or `EPIGRAPH_AGENT_ID`) on `DATABASE_URL`, and reads and writes only what that agent may. |
| `experiment` | experiment | Experiment lifecycle: create, design, search methods, start, submit results. Runs as the agent named by `--agent-id`, like `hypothesis`; `design --llm` and `search-methods` run `protocol_gen` and `method_search` as the same agent. |
| `method_search` | experiment | List the methods of a hypothesis's experiments that lack evidence and print unverified leads recalled by an LLM. Runs no search and stores nothing. Runs as the agent named by `--agent-id`, like `hypothesis`. |
| `protocol_gen` | experiment | LLM-generated experimental protocol for a hypothesis, from the claims every reader of the hypothesis may read. Keeps an existing protocol unless `--overwrite` is given. A hypothesis that is not public needs a file named with `--output`, which only its owner can open. Runs as the agent named by `--agent-id`, like `hypothesis`. |

## Examples

`examples/table_graph` is a cargo example, not a binary: it narrates each
migration table of two checkouts (`cargo run -p epigraph-cli --example
table_graph -- discover --epigraph-root <dir> --episcience-root <dir>`).
