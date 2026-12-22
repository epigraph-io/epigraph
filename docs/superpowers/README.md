# Design specs: status index

`docs/superpowers/specs/` holds the design specs, kept as written: a spec records
what was decided when it was written, and the code may have moved on since. This
index records, for each spec, what happened to it, so a reader can tell a live
design from a historical one without re-deriving it from the tree.

`plans/` (implementation plans), `reports/` and `artifacts/` are not indexed here.

## Status vocabulary

Every spec's first `Status` line starts with one of these words, and its row
below uses the same word.

| Status | Meaning |
|---|---|
| `proposed` | Written, not yet approved. |
| `approved` | Approved, no implementation in the tree yet. |
| `in-progress` | Partly in the tree; the row says which parts. |
| `implemented` | In the tree as designed (minor file placement aside). |
| `implemented-with-deviations` | In the tree, but it differs from the text in ways a reader would trip on; the row (and usually the spec) lists them. |
| `superseded` | Replaced by a later spec or decision, named in the row. |
| `abandoned` | Dropped without a replacement. |
| `unverified` | Transitional: not yet checked against the tree. Removed from the vocabulary once every row is checked. |

## How to verify a spec

1. List what the spec says it ships: tables and migrations, functions, MCP tools,
   routes, scripts, files.
2. Look for each in `origin/main` (`git grep`, `git log -S<symbol>`, `ls`), and find
   the PR or commits that landed it.
3. Pick the status word. Prefer `in-progress` over `implemented` when part of the
   spec is missing, and `implemented-with-deviations` when what landed differs
   from the text.
4. Rewrite the spec's first `Status` line to
   `**Status:** <word> (checked against origin/main <sha>, <date>). <evidence>`,
   keeping the old line as `Original status:`, and update the row below.

A pull request that adds a spec adds its row here in the same change, as
`proposed` with `**Status:** proposed` as the spec's first `Status` line. A
`proposed` line needs no `(checked against ...)` citation, since nothing is in
the tree to check yet; every other status cites its check. A pull request that
implements, deviates from or abandons a spec updates both its `Status` line and
its row here (CLAUDE.md, "Workflow"). `.github/scripts/tests/test_spec_index.py`,
run by CI's `plan` job, fails when a spec has no row.
`.github/scripts/tests/test_spec_index.py` fails when a spec has no row, a row
names a missing file, a status word is outside the vocabulary, or a checked spec's
`Status` word disagrees with its row.

## Specs

Rows up to `2026-05-27-alt-set-lifecycle-design.md`, and those from
`2026-06-03-plan-2.5-server-side-ingestion-idempotency.md` to
`2026-11-24-human-identity-visibility-design.md`, were checked against `origin/main` at
`ad30094c5` on 2026-11-27; the eleven from
`2026-05-27-alternative-and-dependency-edges-design.md` to
`2026-06-03-perspective-lens-reads-design.md` at `3a3b2c2e9` on 2026-11-29.

| File | Status | Implementing PR / commits | Deviations / superseded by |
|---|---|---|---|
| `2026-04-25-noun-claims-and-verb-edges-design.md` | implemented-with-deviations | #16; `ClaimRepository::create_or_get`, `if_not_exists` on the claim routes, `docs/architecture/noun-claims-and-verb-edges.md` | The `UNIQUE (content_hash, agent_id)` constraint the design relies on (migration 013 here) was dropped by migration 150; an advisory lock in `create_or_get_signed` and `POST /api/v1/claims` enforces the dedup instead. |
| `2026-04-26-multi-provider-identity-design.md` | implemented | #24; `crates/epigraph-api/src/oauth/providers/` (`ExternalIdentityProvider`, `ProviderRegistry`, `CloudflareAccessProvider`, `JwksCache`, `provision_external_user`), `cloudflare_access_jwt` grant | |
| `2026-04-26-s3a-epigraph-mcp-writer-migration-design.md` | implemented | #17; `crates/epigraph-mcp/src/claim_helper.rs::create_claim_idempotent` | |
| `2026-04-30-epigraph-table-graph-design.md` | implemented-with-deviations | `crates/epigraph-cli/examples/table_graph/` | The tool lives in `epigraph-cli`'s examples, not a `crates/epigraph-tools` crate; `docs/superpowers/artifacts/2026-04-30-table-graph/` holds only its README and signer key, no narratives. |
| `2026-04-30-hierarchical-workflow-primitive-design.md` | implemented-with-deviations | `workflows` table, `epigraph-ingest` workflow module, `epigraph-ingest-executor` | Listed in the spec's Status section: `store_workflow` runs the hierarchical ingest, the read and outcome tools are bridged, no migration CLI, different tool names. |
| `2026-04-30-issue-34-followups-train-design.md` | implemented-with-deviations | #82, #85; commits `5e6420b3e` (build-from-corpus), `626571f85` (theme and cluster ids on search) | Landed as separate PRs, not one train. The build-from-corpus route was later retired with the k-means prototype (`3c92cc408`). |
| `2026-05-16-backlog-retirement-design.md` | implemented | `resolve_backlog_item` (`crates/epigraph-mcp/src/tools/claims.rs`), `scripts/cleanup_backlog_labels.py`, `scripts/reconcile_backlog_labels.py`, `docs/conventions/backlog-retirement.md` | Later hardening (ownership gate on the `resolved` label) is in CLAUDE.md, "Retiring backlog items". |
| `2026-05-18-cross-source-anchor-design.md` | implemented | `scripts/classify_paper_document_type.py`, `seed_themes_from_textbooks.py`, `anchor_papers_to_themes.py`, `update_theme_workflow_steps.py`; `INSTANTIATES` in `routes/edges.rs`; `embedding_neighborhood_density` | The k-means theme prototype it extended was retired later (`3c92cc408`). |
| `2026-05-19-onboarding-docs-design.md` | implemented | `README.md`, `docs/intro/01-quickstart.md` to `05-next-steps.md` | The episcience half lives in that repository and was not checked here. |
| `2026-05-21-cross-source-matching-design.md` | implemented | Migration 036 (`match_candidates`); MCP `find_cross_source_matches`, `list_match_candidates`, `decide_match_candidate`; `GET /api/v1/claims/:id/cross_source_matches`; `cross_source_sweep`, `calibrate_matcher` | Phase 1 only, as the spec scopes it; its Phase 2 (`match_queue`, ingest hook) is left to a follow-on spec and is not in the tree. |
| `2026-05-27-alt-set-lifecycle-design.md` | implemented | Migration 043 (`alt_set_decisions` view); `suggest_alternative_sets` `exclude_settled` and `surface_reconsiderations` | |
| `2026-05-27-alternative-and-dependency-edges-design.md` | implemented-with-deviations | #187 (migration 042: `alternative_of`, `edges_alternative_of_symmetric_uniq`, the `alternative_set` view; `combine_alternative_set` in `cdst_bp.rs`; `suggest_alternative_sets`); #185 (migration 041, `same_source_papers`) | The §2 locality discount landed differently: intra-source is detected through the supporter's evidence and asserting paper, one `intra_evidence_locality_factor` in `calibration.toml` replaces the two `config/calibration.toml` keys, and the factor is applied at combine time (`2026-05-28-locality-aware-combine-spec.md`). The backfill script was reverted (#191). The HTTP twin is `GET /api/v1/alternative-sets/suggestions`. |
| `2026-05-27-claims-belief-bounds-clamp-design.md` | implemented-with-deviations | #184; `epigraph_ds::measures::clamp_claim_belief_measures`, `MassFunctionRepository::update_claim_belief`, `update_with_evidence_plausibility_one.rs`, `bp_apply_plausibility_bounds.rs` | Not every write site calls the helper: the BP-apply write in `routes/computation.rs` relies on upstream clamping (pinned by `bp_apply_plausibility_bounds.rs`) and is now refused unless an operator flag enables it. No red reproduction of #139 was achieved. |
| `2026-05-28-locality-aware-combine-spec.md` | implemented | #205; `effective_source_strength` (`edge_factor.rs`), `CalibrationConfig::evidence_type_weight_present`, `effective_source_strength_unit.rs`, `auto_wire_ds_update_recalibration_flows_through_combine` | The combine paths now call the belief-profile wrapper `effective_source_strength_profiled`. The §7 production rollout SQL was not checked. |
| `2026-05-28-per-frame-evidence-type-weights-spec.md` | implemented | #207; `FrameRepository::get_per_frame_evidence_type_weights`, `set_evidence_type_weight`, `per_frame_evidence_type_weight_override_applied`, `frame_repository_properties.rs` | |
| `2026-06-02-commit-ingestion-automation-design.md` | implemented-with-deviations | #257; `ingest_git --pr-ingest` (repo, PR and commit claims, `decomposes_to` with `valid_from`, the reference resolver) | The backlog link is a `RESOLVED_BY` edge from the backlog claim to the PR claim, not `resolves`. The Actions trigger (§3) and per-repo rollout (§5) are superseded by `scripts/git_ingest_reconciler.py` (`2026-06-03-plan-3-git-ingest-reconciler-design.md`). |
| `2026-06-03-cross-source-bootstrap-matching-design.md` | implemented | #271 (merged through #273); `scorer::score_pair` over fired features, `scorer_features.rs`, `[matcher.bands]` `mid = 0.80`, `high = 1.01` | There is no `auto_promote` key in `calibration.toml`; `high = 1.01` keeps promotion unreachable. |
| `2026-06-03-epigraphv2-theme-system-report-design.md` | implemented | #272 (merged through #273); `scripts/project_to_themes.py`, `theme_pipeline.py`, `theme_lib.py`, `refine_clusters.py --auto`, migration 051 | The Base stage the spec calls `cluster_base.py` is `scripts/cluster_claims.py`, which #272 extended and `theme_pipeline.py` imports; no `cluster_base.py` exists. Whether production runs the pipeline (`docs/ops/theme-v2-promotion-runbook.md`) was not checked. |
| `2026-06-03-hybrid-recall-design.md` | implemented | #256; migration 050 (`content_tsv`), `ClaimRepository::search_hybrid_scoped`, `search_lexical_scoped`, `HybridHit`, `rrf_score` and `matched_via` on `recall` | Later work added `_since` and in-theme variants and a `theme` value of `matched_via`. |
| `2026-06-03-link-epistemic-mcp-design.md` | in-progress | #260; `crates/epigraph-mcp/src/tools/link_epistemic.rs`, `("link_epistemic", "claims:write")` in `scope_map.rs` | Per-edge provenance recording (§5 step 6) is not in the tree. It also accepts the neutral `cites` and `qualifies`, dedups `contradicts` and `corroborates` on the unordered pair, and a re-hit wires an edge that has no BBA yet. |
| `2026-06-03-oauth-provision-email-allowlist-design.md` | implemented-with-deviations | #259 (merged through #262); `email_is_allowed`, `allowed_emails` and `allowed_domains`, `oauth_provision_denied`, `oauth_refresh_denied` | `642909771` (merged through #485) reversed the empty-allowlist default: an empty allowlist provisions nobody unless `EPIGRAPH_ALLOW_ALL_IDENTITIES=true`, and the server refuses to boot (instead of warning) when `auto_provision` is on, both allowlists are empty, `EPIGRAPH_ALLOW_ALL_IDENTITIES` is not `true`, and `EPIGRAPH_ENV` is not a declared non-production value (unset counts as production; `provisioning_posture_is_safe`). |
| `2026-06-03-perspective-lens-reads-design.md` | implemented | #264; `tools/lens.rs`, `lensed_belief` on `recall`, `recall_with_context`, `get_claim`, `get_belief`; `list_perspectives` lens maps; `perspective_lens_reads.rs` | |
| `2026-06-03-plan-2.5-server-side-ingestion-idempotency.md` | implemented | #261; `persist_packet` through `ClaimRepository::create_or_get` (`routes/submit.rs`), `AgentRepository::create_or_get_declaring` (`routes/agents.rs`) | |
| `2026-06-03-plan-3-git-ingest-reconciler-design.md` | implemented | `scripts/git_ingest_reconciler.py` | Sections 3.5, 3.6, 4 and 5 revised 2026-11-26 (backlog 39dfef78). |
| `2026-06-15-rdf-triple-matching-experiment-design.md` | implemented | #275; `experiments/rdf-triple-matching/` | The experiment ran and its result was negative (`CONCLUSION.md`); the triple layer stays a stub that reports whether it is populated (`0dcaa51aa`, `09bb5958f`). |
| `2026-06-18-deterministic-spine-ingest-design.md` | implemented | `crates/epigraph-ingest/src/document/structure.rs`; `structure_source` (MCP and HTTP twin); `PIPELINE_VERSION_BASE = hierarchical_extraction_v2` | `structure_source` lives in `tools/ingestion.rs`, not a separate `tools/structure_source.rs`. |
| `2026-07-11-review-divergence-expected-behavior.md` | implemented | The note itself | A policy note whose decision (document, do not backfill) needs no code. |
| `2026-07-23-mcp-federation-gateway-design.md` | implemented-with-deviations | `crates/epigraph-mcp/src/federation/`, `EPIGRAPH_MCP_EXTENSIONS` | Shipped with a loopback TCP transport, not the Unix socket the text describes; the episcience socket transport and deployment (§B, §C) are follow-on work. |
| `2026-09-15-epigraph-explorer-ui-design.md` | in-progress | `services/explorer/` (phases 1 and 2: `/search`, `/claim/{id}`, `/claim/{id}/graph`, `/theme/{id}`), the MCP twin routes | Phase 3 is superseded by `2026-11-04-epigraph-explorer-atlas-design.md`; phase 4 (writes from the UI) is not in the tree. |
| `2026-09-26-episcience-operator-authority-design.md` | in-progress | Kernel: the RFC 8693 token-exchange grant (`72c8cc27f`, `oauth/token_exchange.rs`) | `Viewer::resolve_operated` is not in the tree, the gateway still forwards the caller's bearer (CLAUDE.md), and the episcience port is in that repository. |
| `2026-11-04-epigraph-explorer-atlas-design.md` | in-progress | `services/explorer/` Atlas routes and `static/atlas.js` | Per its §10 phasing table: P3a in the tree, P3b and P3c partly, P3d not. Its neighbourhood level (§4.2, P3e) is replaced by `2026-11-12-atlas-nested-groups-and-subgraph-view-design.md`. |
| `2026-11-12-atlas-nested-groups-and-subgraph-view-design.md` | implemented | Atlas waves W1-W12 (plans `2026-11-13-atlas-w*`); `atlas_meaning`, `atlas_links`, `atlas_naming`, `atlas_layout` binaries; `services/explorer/tests/atlas_nested.rs`, `atlas_latency.rs`; `crates/epigraph-api/tests/atlas_latency_gate.rs`; `4e494dfce` | |
| `2026-11-24-human-identity-visibility-design.md` | implemented-with-deviations | #1088 through staging #1111 (`8dc5c6f43`); migrations 309-344 | §16a of the spec lists the part B deviations. |
| `2026-12-22-cross-team-change-proposals-design.md` | proposed | none; backlog ec700291 | Awaits an operator ruling on its thirteen open questions (section 10). |
