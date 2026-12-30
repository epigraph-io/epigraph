//! **The register of claim readers** (migration 417, the review of staged
//! claims).
//!
//! A claim waits for review (`candidate_state = 'candidate'`), is committed,
//! or is rejected. The rule: a read that DECIDES something from claims, or
//! offers them for use, takes committed ones only; a read that shows a claim
//! either tells its state or is known not to. Nothing in the schema hides an
//! uncommitted claim, so each reader has to follow the rule by itself. This
//! file lists every reader with the way it does, and refuses a new one that is
//! not on the list.
//!
//! # What counts
//!
//! A **read** is a Rust string literal that holds, outside its SQL comments,
//! `FROM` or `JOIN` followed by one of [`TABLES`] (`public.` allowed;
//! `DELETE FROM` is a write). Scanned: `crates/*/src/**/*.rs`, `#[cfg(test)]`
//! items excluded. A read whose own literal names `candidate_state` says what
//! it does and needs no entry. Every other one is counted per unit (the
//! function or `const` that holds it) and must be in [`REGISTER`] at exactly
//! that count, with its [`Class`] and the reason.
//!
//! A new reader that fails here has three ways out, in this order: test the
//! state in the statement; tell the state beside each claim
//! (`CandidateStateRepository::uncommitted_among`) and register the statement
//! as [`Class::Marked`]; or register it under another class with the reason.
//!
//! # Known limits, stated so a green run is not read as more
//!
//! * The class is a reviewer's statement. The scan proves that a reader was
//!   looked at, not that its class is right; the behaviour tests do that.
//! * A literal that names the state is not checked further: one with two reads
//!   and one test passes, and so does one that merely returns the column.
//! * SQL functions and views in `migrations/`, the Python in `scripts/`,
//!   statements whose table name is put in at run time, and reads of rows that
//!   only point at a claim (`edges`, `evidence`, `mass_functions`) are not
//!   scanned.
//! * Lower-case SQL is not SQL to this scan; the tree has none today.

mod belief_lint;
mod source_files;

use belief_lint::{
    find_words, rust_sources, rust_view, sql_without_comments, with_scratch, RustUnits, Source,
};
use std::collections::BTreeMap;

/// Claims, and the rows written out of a claim's text that are served without
/// going through it.
const TABLES: [&str; 3] = ["claims", "triples", "entity_mentions"];

/// How a read that does not name `candidate_state` follows the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Committed claims only, by a shared fragment or by the ids it is given.
    Filtered,
    /// Shows a claim in any state; its caller tells the state beside it.
    Marked,
    /// Shows a claim in any state and does not tell it. Deliberate: the page
    /// is a map or a view of one named claim.
    Unmarked,
    /// Reads one column or a stored result of a claim its caller names.
    ById,
    /// Part of a write: its lock, its owner, its version, what it touches. The
    /// act has its own check of the state.
    Write,
    /// A number, or whether something exists.
    Count,
    /// An operator's repair, audit or report, over claims in every state.
    Maintenance,
    /// A unit test inside `src/`.
    Test,
}
use Class::{ById, Count, Filtered, Maintenance, Marked, Test, Unmarked, Write};

/// `(path, class, units, reason)`, sorted by path. A unit is written `name`,
/// `const:NAME`, or `name*2` when it holds two such literals.
#[rustfmt::skip]
const REGISTER: &[(&str, Class, &str, &str)] = &[
    ("crates/epigraph-api/src/routes/belief.rs", Write, "submit_evidence*4", "locks and re-reads the claim it writes; the refusal of an uncommitted claim is the shared write check"),
    ("crates/epigraph-api/src/routes/claims.rs", Test, "test_create_claim_core_missing_scope_403 test_patch_labels_add_remove test_patch_properties_merges test_patch_properties_overwrites_key test_patch_provenance_failure_rolls_back test_patch_truth_value_ignored", "unit test in the source tree; it seeds and reads its own database"),
    ("crates/epigraph-api/src/routes/computation.rs", Write, "apply_bp_updates", "writes the propagated belief onto the claims of a named frame"),
    ("crates/epigraph-api/src/routes/conventions.rs", Write, "forget_convention", "the labels of the claim it is about to retire"),
    ("crates/epigraph-api/src/routes/cross_source.rs", ById, "get_cross_source_matches", "whether the caller can read the claim it names; the matches carry both states"),
    ("crates/epigraph-api/src/routes/crud.rs", Write, "reassign_claim", "the theme of the claim it moves"),
    ("crates/epigraph-api/src/routes/edges.rs", Write, "trigger_edge_ds_recomputation", "the end claims of an edge that is live"),
    ("crates/epigraph-api/src/routes/policies.rs", Count, "challenge_rows", "a challenge repeats only when the claim exists already"),
    ("crates/epigraph-api/src/routes/policies.rs", Test, "create_challenge_behind_a_large_ingest_answers_a_retryable_409", "unit test in the source tree; it seeds and reads its own database"),
    ("crates/epigraph-api/src/routes/submit.rs", Test, "submit_packet_rejects_unexpanded_label_and_writes_no_claim", "unit test in the source tree; it seeds and reads its own database"),
    ("crates/epigraph-api/src/routes/workflows.rs", Test, "a_bound_agent_and_the_submitting_human_need_a_writer_of_the_owner_group_over_http a_legacy_workflow_is_refused_to_a_stranger_over_http*2", "unit test in the source tree; it seeds and reads its own database"),
    ("crates/epigraph-api/src/state.rs", Count, "rls_verdict warn_on_privileged_connection_on", "start-up probe of what the pool role may see; it reads no claim out"),
    ("crates/epigraph-cli/src/analyze_graph.rs", Maintenance, "load_claims", "operator report on the graph"),
    ("crates/epigraph-cli/src/atom_faithfulness.rs", Maintenance, "audience_paragraphs sample_atoms", "operator report on how atoms were split"),
    ("crates/epigraph-cli/src/backfill_factors.rs", Maintenance, "const:EDGE_QUERY const:REWIRE_EDGE_QUERY const:TARGETED_REWIRE_EDGE_QUERY const:TARGETED_UNSELECTABLE_EDGE_QUERY rewire_one source_interval", "operator repair: stores the belief an edge between live claims owes"),
    ("crates/epigraph-cli/src/belief_cache.rs", Maintenance, "read_cache_columns restore_wave_with write_snapshot", "operator snapshot and restore of the belief cache"),
    ("crates/epigraph-cli/src/beta_replay.rs", Maintenance, "candidate_page reverse run", "operator replay of stored outcomes"),
    ("crates/epigraph-cli/src/bin/analyze_graph.rs", Maintenance, "main*2", "operator report on the graph"),
    ("crates/epigraph-cli/src/bin/backfill_factors.rs", Maintenance, "const:EVIDENCE_QUERY", "operator repair: claims that hold evidence and no stored belief"),
    ("crates/epigraph-cli/src/bin/compare_routes.rs", Maintenance, "load_and_analyze", "operator comparison of two read routes"),
    ("crates/epigraph-cli/src/bin/dekg.rs", Maintenance, "handle_migrate*4", "operator migration of a legacy store"),
    ("crates/epigraph-cli/src/bin/embed_bridge.rs", Filtered, "find_bridge_candidates", "the seeds and the neighbours test the state; the statement left reads the content of a pair already selected"),
    ("crates/epigraph-cli/src/bin/ingest_git/signed_run.rs", Test, "a_pr_ingest_completes_with_signatures_required_and_repeats_as_a_no_op an_outside_contributors_commits_are_credited_to_the_system_agent commit_claim credits nodes", "unit test in the source tree; it seeds and reads its own database"),
    ("crates/epigraph-cli/src/bin/method_search.rs", ById, "run", "the text of the claim the operator names, used as the query"),
    ("crates/epigraph-cli/src/bin/protocol_gen.rs", ById, "run*2", "the claim the operator names; its neighbours test the state"),
    ("crates/epigraph-cli/src/bin/recompute_betp.rs", Maintenance, "run_cohort_v1_report", "operator report on stored beliefs"),
    ("crates/epigraph-cli/src/bin/tenancy_backfill.rs", Maintenance, "backfill_claims claims_batch_update_sql materialize_personal_groups*4 residual_for", "operator repair of ownership columns"),
    ("crates/epigraph-cli/src/bridge/candidates.rs", Filtered, "bridgeable_atoms", "public_current, added by format!, tests the state"),
    ("crates/epigraph-cli/src/bridge/candidates.rs", Filtered, "build_candidate_table", "the ids come from bridgeable_atoms"),
    ("crates/epigraph-cli/src/bridge/spine.rs", Write, "compute_spine_destination*2", "the audience of the claims a bridge is written between"),
    ("crates/epigraph-cli/src/cache_owner_audit.rs", Maintenance, "claim_page edge_page", "operator audit of the belief cache"),
    ("crates/epigraph-cli/src/cross_source_recent.rs", Filtered, "due_seeds_sql", "CROSS_SOURCE_SEED_RULE, added by format!, tests the state"),
    ("crates/epigraph-cli/src/cross_source_recent.rs", Filtered, "sweep_seeds", "the ids come from due_seeds_sql"),
    ("crates/epigraph-cli/src/hypothesis_fold_census.rs", Maintenance, "hypothesis_page", "operator census of hypothesis beliefs"),
    ("crates/epigraph-cli/src/k10_retro.rs", Maintenance, "const:RESTORE_PROBE_SQL const:RESTORE_ROW_SQL reinsert_rows", "operator undo: puts back rows it removed"),
    ("crates/epigraph-cli/src/missing_factors_undo.rs", Maintenance, "read_stored_beliefs", "undo record of a run: the stored belief of the claims it refolds"),
    ("crates/epigraph-cli/src/model_dependence_census.rs", Maintenance, "assessment_counts census", "operator census of what beliefs rest on"),
    ("crates/epigraph-cli/src/operator/arm.rs", Maintenance, "census_writes", "operator act: counts writes in progress before a switch"),
    ("crates/epigraph-cli/src/operator/backfill_markers.rs", Maintenance, "provable_from signers_statement", "operator act: repairs markers on existing claims"),
    ("crates/epigraph-cli/src/operator/clear_belief_cache.rs", Maintenance, "clear_one", "operator act: clears the cache of a named claim"),
    ("crates/epigraph-cli/src/operator/custodian.rs", Maintenance, "custodial_supersede*2", "operator act: supersede by a custodian; the supersede act has its own check"),
    ("crates/epigraph-cli/src/operator/delete_frames.rs", Maintenance, "plan", "operator act: plans the removal of a frame"),
    ("crates/epigraph-cli/src/operator/document_factors.rs", Maintenance, "reach", "operator act: stores the belief a document's claims owe"),
    ("crates/epigraph-cli/src/operator/document_factors_apply.rs", Maintenance, "changed_since reverse", "operator act: re-reads what the plan read, and counts the rows of sealed claims a reversal would meet"),
    ("crates/epigraph-cli/src/operator/evidence_edges.rs", Maintenance, "missing_page", "operator act: adds the edge an evidence row owes"),
    ("crates/epigraph-cli/src/operator/factor_audit.rs", Maintenance, "classify_sql fetch_selected lock_claims", "operator act: audit of stored factors"),
    ("crates/epigraph-cli/src/operator/factor_rekey.rs", Maintenance, "put_back target_edge_sql uncoupled_edges", "operator act: repairs the key of stored factors"),
    ("crates/epigraph-cli/src/operator/frame_belief_profile.rs", Maintenance, "run", "operator act: moves a frame to another profile"),
    ("crates/epigraph-cli/src/operator/hallucination_screen.rs", Maintenance, "contradictions orphans snowballs*3", "operator act: screen of stored claims for an operator to review"),
    ("crates/epigraph-cli/src/operator/legacy_dedup_residue.rs", Maintenance, "census_sql strip_batch", "operator act: strips markers an old dedup left"),
    ("crates/epigraph-cli/src/operator/reciprocal_edges.rs", Maintenance, "claim_facts on_retired_claim", "operator act: repairs edges written twice"),
    ("crates/epigraph-cli/src/operator/regroup.rs", Maintenance, "claim_followers reverse_batch states_after", "operator act: moves claims between groups; states_after predicts where the triggers move an analysis, and 472 counts its conclusions in every state"),
    ("crates/epigraph-cli/src/operator/reown_linked.rs", Maintenance, "candidates retired_left_behind", "operator act: moves claims to their owning team"),
    ("crates/epigraph-cli/src/operator/reown_seed.rs", Maintenance, "orphaned_seed_runs seed_claims", "operator act: moves seeded claims to their owning team"),
    ("crates/epigraph-cli/src/operator/reown_workflows.rs", Maintenance, "plan reverse_tx still_public", "operator act: moves workflows to their owning team"),
    ("crates/epigraph-cli/src/operator/resolutions.rs", Maintenance, "load", "operator act: loads the resolutions an operator lists"),
    ("crates/epigraph-cli/src/operator/restrict.rs", Maintenance, "reverse_batch", "operator act: undo of a restriction"),
    ("crates/epigraph-cli/src/operator/retirement_drift.rs", Maintenance, "check const:DRIFT_SQL", "operator act: finds claims whose retirement flag drifted"),
    ("crates/epigraph-cli/src/operator/reverse.rs", Maintenance, "run_batch", "operator act: undo of an operator batch"),
    ("crates/epigraph-cli/src/operator/scope_authors.rs", Maintenance, "candidates", "operator act: scopes the author rows of claims"),
    ("crates/epigraph-cli/src/operator/split_paper.rs", Maintenance, "lock_ends read_shape*3", "operator act: splits one paper row in two"),
    ("crates/epigraph-cli/src/operator/split_plans.rs", Maintenance, "list", "operator act: lists workflow plans to split"),
    ("crates/epigraph-cli/src/operator/tables.rs", Maintenance, "<module>*2 app_readable_inner const:PROVENANCE_AND_RECORD_SQL expect_into*3 fetch_claims", "operator act: loads the claims an operator batch names"),
    ("crates/epigraph-cli/src/operator/type_retirements.rs", Maintenance, "census const:CLASSIFY_SQL const:OUTSIDE_AUDIENCE_SQL", "operator act: marks why existing claims were retired"),
    ("crates/epigraph-cli/src/operator/withdraw_claims.rs", Maintenance, "act reverse", "operator act: withdraws the claims an operator names"),
    ("crates/epigraph-cli/src/operator/workflow_edges.rs", Maintenance, "read_candidates", "operator act: adds the edges a stored plan owes"),
    ("crates/epigraph-cli/src/recompute_betp.rs", Maintenance, "lock_cache resync_scoped_rows select_wave_cohort", "operator recompute of stored beliefs, each from its own evidence"),
    ("crates/epigraph-cli/src/reembed.rs", Write, "update_embedding_3072", "locks the claim of the evidence row it writes; no column is read"),
    ("crates/epigraph-cli/src/rerank/core.rs", Filtered, "create_edge find_candidates_from_table find_candidates_global read_claims", "bridge::candidates::public_current, added by format!, tests the state"),
    ("crates/epigraph-cli/src/shadow_report.rs", Maintenance, "next_page read_bases", "operator comparison of two belief rules"),
    ("crates/epigraph-cli/src/truth_mirror.rs", Maintenance, "read_states restore_into", "operator mirror of a claim's own belief into its truth value"),
    ("crates/epigraph-db/src/repos/admin_cascade.rs", Write, "reverted_and_showing_their_cache showing_their_cache unchanged_while_held", "checks that a held change is still the one that was planned"),
    ("crates/epigraph-db/src/repos/agent_key.rs", ById, "attested_keys_for_claim", "the signing keys of the claim named"),
    ("crates/epigraph-db/src/repos/agent_lookup.rs", Count, "counts", "how many claims an agent has written"),
    ("crates/epigraph-db/src/repos/analysis.rs", ById, "get_claims_for_analysis", "the ids an analysis was given; no text and no score"),
    ("crates/epigraph-db/src/repos/atlas_layout.rs", Unmarked, "any_visible_member links_between*2 placement_layout read_public_inputs*2 viewer_regions visible_themes", "the map: every current claim has a place, and the claim page tells its state"),
    ("crates/epigraph-db/src/repos/atlas_leaf.rs", Unmarked, "map_claim_links read_leaf_rows", "the map: every current claim has a place, and the claim page tells its state"),
    ("crates/epigraph-db/src/repos/atlas_meaning.rs", Unmarked, "claim_labels embedded_theme_ids_on_map theme_ids_on_map theme_members themes_over_member_cap unembedded_members_on_map unthemed_embedded_count", "the names of the map's regions, from every current member"),
    ("crates/epigraph-db/src/repos/atlas_serve.rs", Unmarked, "leaves_of_claim readable_leaf_nodes theme_claims", "the map: every current claim has a place, and the claim page tells its state"),
    ("crates/epigraph-db/src/repos/atom_axiom.rs", ById, "atom_input_rows", "the stored evidence of the atoms named, for their own belief"),
    ("crates/epigraph-db/src/repos/atomicity_screen.rs", Marked, "labelled_page rows_by_ids screen_rows*2 window_keys", "the atomicity screen marks each row through uncommitted_among"),
    ("crates/epigraph-db/src/repos/authored_by.rs", ById, "for_claim", "the authors of the claim named"),
    ("crates/epigraph-db/src/repos/behavioral_execution.rs", Count, "behavioral_affinity_lineage deviation_summary promotion_stats recent_executions success_stats", "statistics of runs already recorded; the claim gives only the audience"),
    ("crates/epigraph-db/src/repos/belief_recompute_queue.rs", Write, "lock_claim_nowait", "locks one claim for the refold of its own belief"),
    ("crates/epigraph-db/src/repos/challenge.rs", Unmarked, "get get_gap_challenges list_for_claim list_open_for_parents open_counts_by_claim_ids", "challenges, which are open to review as well; the claim gives only the audience"),
    ("crates/epigraph-db/src/repos/challenge.rs", Write, "admission_of open_duplicate_of", "the claim a challenge is filed on"),
    ("crates/epigraph-db/src/repos/claim.rs", ById, "content_and_properties content_hashes_for edge_source_interval get_agent_id get_belief_columns get_beta_params get_classification get_labels get_properties pairwise_cosine_distance_from", "a column of the claims named; the caller tells or tests the state"),
    ("crates/epigraph-db/src/repos/claim.rs", Count, "count*2 count_filtered", "the total beside a list that marks its rows"),
    ("crates/epigraph-db/src/repos/claim.rs", Marked, "claim_ids_by_methodology claim_ids_by_theme contents_by_ids contents_by_ids_any_version effective_belief_batch get_by_id get_by_id_with_labels get_by_ids_with_labels graph_expand_seeds_since_conn labels_by_ids list*2 list_by_belief_range list_by_evidence_type list_by_labels list_by_reasoning_type list_filtered search_by_label_and_text search_hybrid_page_in_space_conn search_lexical_scoped_since_in_theme semantic_selected_claims version_history", "the claim reads, lists and searches mark each claim through uncommitted_among, or the caller named the claims"),
    ("crates/epigraph-db/src/repos/claim.rs", Marked, "semantic_search_flat_on", "the literal left is the middle of a theme, which the search ranks by; the route marks each hit"),
    ("crates/epigraph-db/src/repos/claim.rs", Test, "merge_properties_preserves_siblings_and_overwrites_target*3 set_properties_writes_jsonb_column test_pairwise_cosine_distance", "unit test in the source tree; it seeds and reads its own database"),
    ("crates/epigraph-db/src/repos/claim.rs", Unmarked, "embedding_radius_breakdown embedding_radius_density frame_claims_sorted list_by_belief_bounds", "beliefs by range or by frame, and the density around a text"),
    ("crates/epigraph-db/src/repos/claim.rs", Write, "are_all_current canonical_chain*3 consolidate_act_conn*2 create_conn_serialized current_state_locked delete evolve_step_conn is_current_conn latest_in_lineage lock_pairs_in_key_order lock_repoint_destination migrate_consolidated_edges migrate_consolidated_edges_conn non_public_frozen_relationships patch_claim_atomic_conn promotion_flag promotion_standing_of readable_by_readers_of record_moved_steps retired_steps tenancy_and_author_of_conn tenancy_of_conn tenancy_on_session_conn set_properties_conn update_labels_conn write_target_of", "the claim a write names: its lock, its owner, its version"),
    ("crates/epigraph-db/src/repos/claim.rs", Write, "backfill_legacy_dedup_identity_edges_conn*2 const:MOVE_BBAS_ONTO_CANONICAL_SQL legacy_mark_refusal lock_dedup_sources_conn lock_rows_of_the_mark mark_duplicate_act_attributed_conn marked_duplicates_of poolable_bba_sql repair_marked_duplicate*7 repair_marked_duplicate_conn reverse_marked_duplicate*2 session_may_unmark_conn strip_legacy_dedup_residue_conn*2 unmark_duplicate_act_authorized_conn*2", "the duplicate act and its undo, which have their own check of the state"),
    ("crates/epigraph-db/src/repos/claim.rs", Write, "claim_has_embedding claim_in_embed_opted_out_plan claim_text_for_embedding claim_text_if_embedding_missing claim_text_to_backfill claims_held_for_sealing const:NOT_EMBED_OPTED_OUT_PLAN_CLAIM embedding_refusal_of_conn find_claims_needing_embeddings store_backfilled_embedding store_embedding store_embedding_if_unsealed store_embedding_if_unsealed_and_missing", "text to embed and the store of the vector: an uncommitted claim has one too, and each search marks or leaves out"),
    ("crates/epigraph-db/src/repos/claim.rs", Write, "migrate_superseded_edges*3 migrate_superseded_edges_conn migrate_superseded_edges_to_head_conn refuse_sealed_predecessor revive_workflow_deprecation_retired supersede_act_conn", "the supersede act, which has its own check of the state"),
    ("crates/epigraph-db/src/repos/claim.rs", Write, "either_sealed_conn*2 refuse_challenge_of_unopened_conn sealed_advice withhold_link_words_conn", "whether the claim a write names is sealed: the act refuses it, or keeps no words"),
    ("crates/epigraph-db/src/repos/claim_context.rs", Marked, "children*2 first_paper first_parent first_parent_ids papers*2 parents*2 root", "claim_context marks the root, its parents and its children through uncommitted_among"),
    ("crates/epigraph-db/src/repos/claim_embedding.rs", Write, "const:LOCK_CLAIM_TO_RETIRE find_claims_missing store_if_missing*2 text_if_missing", "text to embed and the store of the vector: an uncommitted claim has one too, and each search marks or leaves out"),
    ("crates/epigraph-db/src/repos/claim_encryption.rs", ById, "get_by_claim_ids_conn sealed_form_conn", "the sealed form of the claims named"),
    ("crates/epigraph-db/src/repos/claim_history.rs", Marked, "predecessors_of search_retired_lexical_scoped", "history and recall mark each version through uncommitted_among"),
    ("crates/epigraph-db/src/repos/claim_id_prefix.rs", Marked, "matches", "resolve_claim_id_prefix marks each claim it returns"),
    ("crates/epigraph-db/src/repos/claim_ingest.rs", ById, "for_claims", "how the claims named were ingested"),
    ("crates/epigraph-db/src/repos/claim_retraction.rs", ById, "retirement_record", "why the claim named was retired"),
    ("crates/epigraph-db/src/repos/claim_retraction.rs", Write, "retract_act_conn retraction_recorded_conn", "the retract act, which refuses an uncommitted claim"),
    ("crates/epigraph-db/src/repos/claim_role.rs", ById, "<module>*6 leaf_closure_batch roles_batch*2 visible_non_compounds", "whether the claims named are atoms or compounds, from live edges"),
    ("crates/epigraph-db/src/repos/claim_shift.rs", ById, "shifted_pairs_among", "which of the pairs named have moved"),
    ("crates/epigraph-db/src/repos/claim_theme.rs", Maintenance, "assign_unthemed_batch bulk_assign find_distant_claims find_split_candidates preview_recompute_centroids preview_unthemed_assignment recompute_centroids seal_emptied_themes set_centroid_from_claims settle_seal_emptied_themes*2 split_parts_without_newer_run", "theme upkeep: every current claim has a theme"),
    ("crates/epigraph-db/src/repos/claim_theme.rs", Marked, "claims_in_theme_exact_at_dim claims_in_themes_at_dim_since find_similar_visible_themes_at_dim member_claim_ids nearest_theme_coverage_since", "recall and get_theme mark each claim; a theme here is only the way to it"),
    ("crates/epigraph-db/src/repos/claim_theme.rs", Unmarked, "count_summaries find_boundary_claims find_by_label get_claim_embedding_str get_claim_theme_distance get_summary get_theme_embeddings list_summaries overview_page", "theme pages: sizes and members of the map"),
    ("crates/epigraph-db/src/repos/claim_visibility.rs", Write, "claims_not_writable_on_session mirror_refolded_cache_into_truth_conn private_claims_not_writable_on_session", "the ownership check of a write, and the mirror of a claim's own belief"),
    ("crates/epigraph-db/src/repos/claim_withdrawal.rs", Write, "const:REVIVE_PROBE_SQL const:REVIVE_SQL", "the revive act on the claim named"),
    ("crates/epigraph-db/src/repos/cluster_run.rs", Write, "sealed_among_locked_conn", "locks the claims a run is about to store, by id, in whatever state"),
    ("crates/epigraph-db/src/repos/cluster_run.rs", Unmarked, "bridge_edges bridge_paragraphs claim_placement louvain_claim_nodes", "clusters: every current claim has a place, as on the map"),
    ("crates/epigraph-db/src/repos/compound_valuation.rs", ById, "atom_cache_batch compound_own_rows refuting_edges_into", "the stored beliefs of the atoms of the compound named, over live edges"),
    ("crates/epigraph-db/src/repos/corpus_stats.rs", Filtered, "cross_source_sweep_status_conn", "CROSS_SOURCE_SEED_RULE, added by format!, tests the state"),
    ("crates/epigraph-db/src/repos/counterfactual.rs", ById, "get_for_claims", "the scenarios stored for the pair named"),
    ("crates/epigraph-db/src/repos/decomposition_priority.rs", ById, "count_in_force_children decomposes_to_lineage_hashes", "what one parent was already split into, so that a split is not written twice"),
    ("crates/epigraph-db/src/repos/derivation_scope.rs", Write, "cache_admissible cache_admissible_predicate cache_age_unproven cache_could_have_folded cache_to_judge claim_has_fold_cache claim_tenancy_among const:VIEWER_DERIVED_PREDICATE edge_factor_would_be_admissible scope_reaches_claim_audience*2", "the audience a stored belief may be shown to"),
    ("crates/epigraph-db/src/repos/edge.rs", Count, "authored_write_telemetry count_claims_attributed_to", "how many edges or claims there are"),
    ("crates/epigraph-db/src/repos/edge.rs", Marked, "get_claims_attributed_to links_onto_page", "the claim lists of an agent and of a page mark each claim"),
    ("crates/epigraph-db/src/repos/edge.rs", Write, "claim_dependents claim_neighbors_for_selection create_plan_claim_link_signed_conn link_sources_not_written list_current_claim_targets live_edge_bbas_sourced_by lock_claims_of_links_around_once_conn*2 lock_claims_of_links_between_conn targets_with_refold_since", "the ends of an edge a write touches, and what a write reaches"),
    ("crates/epigraph-db/src/repos/ego.rs", Unmarked, "edges*3 hydrate", "the neighbourhood of the one claim the caller names"),
    ("crates/epigraph-db/src/repos/embedding_space.rs", Count, "claims_with_vector theme_member_counts", "how many claims of a theme hold a vector"),
    ("crates/epigraph-db/src/repos/embedding_space.rs", Maintenance, "audit relation_sql", "operator audit of an embedding space"),
    ("crates/epigraph-db/src/repos/evidence.rs", Marked, "search_by_embedding search_figure_claims_by_embedding search_figure_claims_in_space", "evidence and figure search mark each claim through uncommitted_among"),
    ("crates/epigraph-db/src/repos/evidence.rs", Write, "evidence_for_embedding linked_claim_id record_derivation_conn store_restored_embedding*2", "the claim an evidence row belongs to, for a write"),
    ("crates/epigraph-db/src/repos/experiment.rs", ById, "hypothesis_target_of", "the hypothesis of the experiment named"),
    ("crates/epigraph-db/src/repos/external_identity.rs", Marked, "resolve", "resolve_external_id marks the claim it returns"),
    ("crates/epigraph-db/src/repos/external_identity.rs", Write, "declare_conn import_claim_conn*4 import_edge_conn lock_claims", "the import act: whether the claim exists already"),
    ("crates/epigraph-db/src/repos/factor.rs", ById, "bp_priors load_bp_scope*2", "the claims of the factors in scope; a factor exists only for a live edge"),
    ("crates/epigraph-db/src/repos/foreign_attach.rs", Write, "const:FOREIGN_PUBLIC_CLAIM is_operator_team_public_claim may_add_own_evidence", "the ownership check of a write of evidence on a claim"),
    ("crates/epigraph-db/src/repos/graph_view.rs", Unmarked, "center_decomposition claim_neighborhood_ids cluster_overview*2 cluster_overview_edges cluster_visible_size compound_center_content compound_neighbors expand_cluster_nodes neighborhood_atomic_nodes neighborhood_compound_groups neighborhood_compound_nodes neighborhood_direct_edges neighborhood_induced_edges neighborhood_is_readable neighborhood_structural_edges subgraph_claims theme_neighborhood_edges theme_neighborhoods theme_visible_summary", "the graph pages: every current claim is a node, and the claim page tells its state"),
    ("crates/epigraph-db/src/repos/learning_event.rs", ById, "list", "the learning events of the conflict named"),
    ("crates/epigraph-db/src/repos/lineage.rs", Unmarked, "ancestor_graph get_ancestor_ids_probed get_descendant_ids get_descendants_marked_conn get_lca get_lineage_marked_conn", "the ancestors of the one claim the caller names; the MCP tools mark each"),
    ("crates/epigraph-db/src/repos/mass_function.rs", Maintenance, "list_claim_ids untyped_provenance_page", "operator repair of stored evidence"),
    ("crates/epigraph-db/src/repos/mass_function.rs", Write, "lock_claim_for_refold recorded_cache_frame resolve_cache_owner_frames*2", "one claim, for the refold of its own belief"),
    ("crates/epigraph-db/src/repos/match_blocker.rs", Filtered, "content_hash_twins nearest_to_claim nearest_to_vector probe_seeds shared_triple_mates theme_mates", "eligible_ids, which tests the state, selects every id that enters or leaves"),
    ("crates/epigraph-db/src/repos/match_candidate.rs", Marked, "get_readable_conn list_conn*2 list_for_claim_conn", "the match lists mark both claims"),
    ("crates/epigraph-db/src/repos/match_candidate.rs", Write, "corroborates_edges_for_claim_conn is_structural_conn last_match_scan_at_conn promote_if_pending_conn", "the decision on one pair, which refuses an uncommitted claim"),
    ("crates/epigraph-db/src/repos/match_features.rs", Filtered, "content_digests pair_features*3", "the pairs come from the blocker, which takes committed claims only"),
    ("crates/epigraph-db/src/repos/paper.rs", Count, "count_asserted_claims_by count_claims_by_doi_label", "how many claims a paper has"),
    ("crates/epigraph-db/src/repos/paper.rs", Marked, "asserted_claims_conn list_asserted_claims list_asserted_claims_by public_twin_recorded_claims_conn", "query_paper marks each claim"),
    ("crates/epigraph-db/src/repos/policy.rs", ById, "get_challenge", "the policy challenge named"),
    ("crates/epigraph-db/src/repos/privatization.rs", Write, "apply_meets_plaintext_count_conn authors_losing_own_claims classify_reverts_conn count_selected count_visible freeze_into hull_round key_check_row_conn left_open_by_reseal_conn lock_claims_for_seal_conn not_resealable_conn omitted_edge_types open_for_reseal_sql plan_conflicts_conn planned_seal_until_sql public_items_of_other_groups_conn record_item_audit_conn record_seal_audit_conn restatement_drift_conn restore_plan_workflows_conn restrict_plan_items_conn restrict_plan_workflows_conn revert_meets_plaintext_count_conn seal_claims_conn*5 seal_commit_rows_conn seal_manifest_items_conn seal_manifest_page_conn select_closure skipped_item_counts_conn unseal_claims_conn visible_conflicts visible_previews", "the plan and the act that move claims to another audience, whatever their state"),
    ("crates/epigraph-db/src/repos/provenance_chain.rs", Unmarked, "chain_marked_conn*2", "the chain of the one claim the caller names; the MCP tool marks each link"),
    ("crates/epigraph-db/src/repos/resolution.rs", ById, "views", "the resolutions of the pair or the challenge named"),
    ("crates/epigraph-db/src/repos/rulings_docket.rs", Filtered, "item_by_id items_page", "item_predicate and companions_for, added by format!, test the state"),
    ("crates/epigraph-db/src/repos/run.rs", Write, "create_conn", "the workflow a run is recorded on"),
    ("crates/epigraph-db/src/repos/seal_ledger.rs", Write, "covered_ledger_rows verify_carried_conn", "the ledger rows of the claims a seal covers or an unseal restores, whatever their state"),
    ("crates/epigraph-db/src/repos/seal_map_rows.rs", Write, "const:QUOTES_CLAIM const:SEALED_IDS", "the seal act clears the map's copy of a sealed text"),
    ("crates/epigraph-db/src/repos/sources.rs", Unmarked, "agents name_people papers web", "who and what the claims named rest on"),
    ("crates/epigraph-db/src/repos/supersede_delta.rs", Write, "claim_cache_rows const:RETIRED_SOURCE_EDGE_BBAS_SQL const:RETIRED_SOURCE_RETRACTED_BBAS_SQL const:SUPERSEDES_EDGE_BBAS_SQL", "what a supersede will change"),
    ("crates/epigraph-db/src/repos/trace.rs", ById, "get_by_claim get_by_id get_children get_parents", "the reasoning traces of the claim named"),
    ("crates/epigraph-db/src/repos/triple.rs", Count, "claim_has_triples index_counts index_populated", "whether there are triples, and how many"),
    ("crates/epigraph-db/src/repos/workflow.rs", Marked, "find_by_embedding find_by_text list_flat_page resolve_steps_to_heads_batched*2 search_hierarchical_by_thesis_in_space step_texts_for_hierarchical", "the workflow lists and searches mark each workflow and step"),
    ("crates/epigraph-db/src/repos/workflow.rs", Write, "executed_structural_claims frozen_plan is_step_shaped lock_step_lineage_for_evolve lock_step_lineage_shared plan_chain_order plan_gap_edges plan_is_public plan_step_claim_ids plan_structure_edges references_of_conn resolve_steps_to_heads_conn viewer_reads_plan_structure workflows_executing_step_lineage", "the plan of the one workflow a write or a run names"),
    ("crates/epigraph-db/src/repos/workflow_visibility.rs", Write, "operation_atoms_among plan_claims_beside_rows plan_to_share plans_over_claims rows_apart_from_claims used_outside", "which claims and rows change owner when a workflow is shared with a team or taken back: a claim moves in the state it has"),
    ("crates/epigraph-engine/src/matching/source_key.rs", ById, "derive_source_key", "the source of the claim named"),
    ("crates/epigraph-engine/src/retraction_cascade.rs", Write, "claim_holds_belief_cache", "whether the claim holds a stored belief to refold"),
    ("crates/epigraph-engine/src/supersede_delta/r173.rs", Write, "candidates stored_and_roles", "what a supersede will change"),
    ("crates/epigraph-engine/src/visibility_act.rs", Write, "rebuild_moved_beta_tracks", "the belief of the claims that moved"),
    ("crates/epigraph-ingest-executor/src/workflow_steps.rs", Write, "add_step_as*2 delete_step find_phase ordered_steps_with_follows", "the steps of the workflow being written"),
    ("crates/epigraph-jobs/src/cluster_graph/neighborhood.rs", Unmarked, "run_one_theme", "clusters: every current claim has a place, as on the map"),
    ("crates/epigraph-mcp/src/tools/ds.rs", Write, "submit_ds_evidence", "the claim evidence is submitted on; the shared write check tests its state"),
    ("crates/epigraph-mcp/src/tools/link_epistemic.rs", Write, "wire_link_belief", "the ends of the link just written"),
    ("crates/epigraph-mcp/src/tools/workflows.rs", ById, "is_workflow_claim", "whether the claim named is a workflow"),
    ("crates/epigraph-service/src/dedup_sweep.rs", Write, "check_pair_guard*3", "the pair guard; the duplicate act has its own check of the state"),
    ("crates/epigraph-service/src/ds_auto.rs", Write, "auto_wire_ds_update_filed_on", "the claim whose belief is written"),
    ("crates/epigraph-service/src/recall_context.rs", Count, "compute_corpus_scope", "how large the corpus is"),
    ("crates/epigraph-service/src/recall_context.rs", Marked, "fetch_batched_context*8", "recall_with_context marks each claim through uncommitted_among"),
];

/// Whether one comment-free SQL text reads one of [`TABLES`].
fn reads_claims(sql: &str) -> bool {
    let flat = sql
        .replace("\\\n", " ")
        .replace("\\n", " ")
        .replace("\\t", " ");
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    TABLES.iter().any(|table| {
        find_words(&flat, table).into_iter().any(|at| {
            let before = flat[..at].trim_end();
            let before = before.strip_suffix("public.").unwrap_or(before).trim_end();
            let last = before
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or_default();
            last == "JOIN" || (last == "FROM" && !before.ends_with("DELETE FROM"))
        })
    })
}

/// The reads that do not name the state, keyed `(path, unit)`, with the number
/// of literals.
fn measure(rust: &[Source]) -> BTreeMap<(String, String), usize> {
    let mut out: BTreeMap<(String, String), usize> = BTreeMap::new();
    for s in rust {
        let view = rust_view(&s.text);
        let units = RustUnits::new(&view.code);
        for lit in &view.literals {
            let sql = sql_without_comments(&lit.text);
            if reads_claims(&sql) && !sql.contains("candidate_state") {
                let unit = units.unit_at(lit.start).0.replace(' ', ":");
                *out.entry((s.key(), unit)).or_default() += 1;
            }
        }
    }
    out
}

/// [`REGISTER`] as `(path, unit) -> count`, and the entries written twice.
fn registered() -> (BTreeMap<(String, String), usize>, Vec<String>) {
    let mut out = BTreeMap::new();
    let mut twice = Vec::new();
    for (path, _, units, _) in REGISTER {
        for word in units.split_whitespace() {
            let (unit, n) = word.split_once('*').map_or((word, 1), |(u, n)| {
                (u, n.parse().expect("a count follows the `*`"))
            });
            if out
                .insert((path.to_string(), unit.to_string()), n)
                .is_some()
            {
                twice.push(format!("  {path}::{unit}: registered twice"));
            }
        }
    }
    (out, twice)
}

/// The verdict over `measured`, one line per finding.
fn findings(measured: &BTreeMap<(String, String), usize>) -> Vec<String> {
    let (register, mut out) = registered();
    for ((path, unit), n) in measured {
        match register.get(&(path.clone(), unit.clone())) {
            None => out.push(format!(
                "  {path}::{unit}: {n} read(s) of claims that do not say what they do with a \
                 claim nobody has committed. Test candidate_state in the statement, or tell the \
                 state beside each claim, or register the unit here with its class and reason."
            )),
            Some(e) if e != n => out.push(format!(
                "  {path}::{unit}: recorded {e}, measured {n}. Look at the statement that was \
                 added or removed, then correct the count in the same commit."
            )),
            Some(_) => {}
        }
    }
    for (path, unit) in register.keys() {
        if !measured.contains_key(&(path.clone(), unit.clone())) {
            out.push(format!(
                "  {path}::{unit}: registered but measures nothing; REMOVE the entry"
            ));
        }
    }
    out
}

#[test]
fn every_reader_of_claims_says_what_it_does_with_an_uncommitted_one() {
    let f = findings(&measure(&rust_sources()));
    assert!(
        f.is_empty(),
        "the register of claim readers is out of date. {} finding(s):\n{}",
        f.len(),
        f.join("\n")
    );
}

/// A new reader fails; the same reader with a test of the state passes; a
/// second statement in a registered unit fails.
#[test]
fn a_new_reader_fails_until_it_names_the_state() {
    let rust = rust_sources();
    let path = "crates/epigraph-db/src/repos/scratch_reader.rs";
    let reader = |sql: &str| {
        format!(
            "pub async fn scratch_reader(pool: &sqlx::PgPool) {{\n    \
             let _ = sqlx::query(\"{sql}\").fetch_all(pool).await;\n}}\n"
        )
    };
    let named = |sql: &str| {
        findings(&measure(&with_scratch(&[], path, &reader(sql))))
            .iter()
            .any(|f| f.contains(path))
    };
    for bare in [
        "SELECT id FROM claims",
        "SELECT t.id FROM edges e JOIN public.triples t ON t.claim_id = e.source_id",
        "SELECT id FROM\n   claims c -- candidate_state is not read here",
        "SELECT claim_id FROM entity_mentions /* candidate_state */",
    ] {
        assert!(named(bare), "must be a finding: {bare}");
    }
    for quiet in [
        "SELECT id FROM claims WHERE candidate_state = 'committed'",
        "SELECT id, candidate_state FROM claims",
        "SELECT id FROM claims_archive",
        "SELECT claims FROM frames",
        "DELETE FROM triples WHERE claim_id = $1",
        "UPDATE claims SET truth_value = 0.5",
    ] {
        assert!(!named(quiet), "must not be a finding: {quiet}");
    }

    let mut more = measure(&rust);
    let first = more.keys().next().expect("the tree has readers").clone();
    *more.get_mut(&first).expect("the key was read") += 1;
    assert!(findings(&more).iter().any(|f| f.contains(&first.1)));
    more.remove(&first);
    assert!(findings(&more)
        .iter()
        .any(|f| f.contains(&first.1) && f.contains("REMOVE")));
}

/// Calibration: the scan sees the readers it is about, so a green run is not a
/// scan that reads nothing; and each entry gives a reason.
#[test]
fn the_named_readers_are_scanned() {
    let measured = measure(&rust_sources());
    for (path, unit) in [
        ("crates/epigraph-db/src/repos/claim.rs", "list_by_labels"),
        (
            "crates/epigraph-db/src/repos/rulings_docket.rs",
            "items_page",
        ),
        ("crates/epigraph-db/src/repos/workflow.rs", "find_by_text"),
        (
            "crates/epigraph-db/src/repos/graph_view.rs",
            "subgraph_claims",
        ),
        ("crates/epigraph-db/src/repos/triple.rs", "index_counts"),
        (
            "crates/epigraph-service/src/recall_context.rs",
            "fetch_batched_context",
        ),
    ] {
        assert!(
            measured.contains_key(&(path.to_string(), unit.to_string())),
            "{path}::{unit} reads claims and the scan does not see it"
        );
    }
    for (path, _, units, why) in REGISTER {
        assert!(
            !units.is_empty() && why.len() > 15,
            "{path}: no units or no reason"
        );
    }
}

/// `repos/claim.rs` is a directory module: its files key under the one
/// registered path (`Source::key`), so moving code between them changes
/// nothing here.
#[test]
fn splitting_the_claim_module_measures_the_same() {
    let rust = rust_sources();
    assert_eq!(
        measure(&belief_lint::with_claim_split(&rust)),
        measure(&rust)
    );
}
