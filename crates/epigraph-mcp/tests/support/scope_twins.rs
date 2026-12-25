//! The parity table: every MCP tool of `epigraph_service::catalog::SCOPE_MAP`,
//! the HTTP route that does the same thing, and the scopes that route accepts
//! (backlog 1393e60b).
//!
//! Included by two test files, so that neither half can drift alone:
//!
//! * `epigraph-mcp/tests/scope_parity.rs` compares each tool's scope with its
//!   row here, and fails on a tool that has no row;
//! * `epigraph-api/tests/mutating_route_scope_lint.rs` compares each row with
//!   the scope the route's handler checks in its source.
//!
//! **Adding a tool?** Add its row to [`TWINS`], or, when no route does the
//! same thing, to [`MCP_ONLY`] with its scope and the reason for it.

/// What an HTTP route asks of a bearer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http {
    /// Any ONE of these scopes is enough.
    AnyOf(&'static [&'static str]),
    /// The route asks per request: this scope for the act the tool does, and
    /// these for its other acts.
    ForAct(&'static str, &'static [&'static str]),
    /// The route names no scope: any signed-in caller, whose own visibility
    /// filters what it reads. The tool then asks for `claims:read`.
    SignedIn,
}

/// How the tool's scope follows from the route's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// The tool asks for a scope the route accepts.
    AsRoute,
    /// The tool's scope was set on purpose and differs from the route's:
    /// exactly this scope, for this reason.
    Set(&'static str, &'static str),
}

/// One tool and its route.
#[derive(Debug, Clone, Copy)]
pub struct Twin {
    pub tool: &'static str,
    /// `METHOD path`, spelled as `routes/mod.rs` registers it.
    pub route: &'static str,
    pub http: Http,
    pub rule: Tool,
    /// A second scope the tool asks for inside the call, and for which calls:
    /// the ones that write what the route does not. `None` for most tools.
    pub also: Option<(&'static str, &'static str)>,
}

const READ: Http = Http::AnyOf(&["claims:read"]);
const WRITE: Http = Http::AnyOf(&["claims:write"]);
const ADMIN: Http = Http::AnyOf(&["claims:admin"]);
const EDGES: Http = Http::AnyOf(&["edges:write"]);
const EVIDENCE: Http = Http::AnyOf(&["evidence:write", "evidence:submit"]);
const GROUPS_READ: Http = Http::AnyOf(&["groups:read"]);
const GROUPS: Http = Http::AnyOf(&["groups:write"]);
const AGENTS: Http = Http::AnyOf(&["agents:write"]);

const BELIEF_EVIDENCE: &str =
    "by operator ruling, the MCP tools that write or withdraw belief evidence ask for evidence:write while their routes ask for claims:write (backlog c2dbcf27)";

const fn same(tool: &'static str, route: &'static str, http: Http) -> Twin {
    Twin {
        tool,
        route,
        http,
        rule: Tool::AsRoute,
        also: None,
    }
}

/// `twin`, whose tool asks for `scope` as well in the calls `when` names.
const fn also(twin: Twin, scope: &'static str, when: &'static str) -> Twin {
    Twin {
        also: Some((scope, when)),
        ..twin
    }
}

const fn set(
    tool: &'static str,
    route: &'static str,
    http: Http,
    scope: &'static str,
    why: &'static str,
) -> Twin {
    Twin {
        tool,
        route,
        http,
        rule: Tool::Set(scope, why),
        also: None,
    }
}

/// Every tool with an HTTP twin.
pub const TWINS: &[Twin] = &[
    same("check_already_ingested", "GET /api/v1/ingest/already-ingested", READ),
    same("check_sheaf_consistency", "GET /api/v1/sheaf/consistency", Http::SignedIn),
    same("claim_context", "GET /api/v1/claims/:id/context", Http::SignedIn),
    same("compare_methods", "GET /api/v1/claims/:id/compare-methods", READ),
    same("docket_item", "GET /api/v1/rulings/docket/:item_id", Http::SignedIn),
    same("docket_list", "GET /api/v1/rulings/docket", Http::SignedIn),
    same("embedding_neighborhood_density", "POST /api/v1/embeddings/neighborhood-density", Http::SignedIn),
    same("find_agent", "GET /api/v1/agents/search", READ),
    same("find_cross_source_matches", "GET /api/v1/claims/:id/cross_source_matches", READ),
    same("find_workflow", "GET /api/v1/workflows/search", Http::SignedIn),
    same("find_workflow_hierarchical", "GET /api/v1/workflows/hierarchical/search", Http::SignedIn),
    same("get_agent", "GET /api/v1/agents/:id", Http::SignedIn),
    same("get_belief", "GET /api/v1/claims/:id/belief", Http::SignedIn),
    same("get_claim", "GET /api/v1/claims/:id", Http::SignedIn),
    same("get_divergence", "GET /api/v1/claims/:id/divergence", Http::SignedIn),
    same("get_neighborhood", "GET /api/v1/claims/:id/neighborhood", Http::SignedIn),
    same("get_perspective", "GET /api/v1/perspectives/:id", Http::SignedIn),
    same("get_provenance", "GET /api/v1/claims/:id/provenance", Http::SignedIn),
    same("get_provenance_chain", "GET /api/v1/claims/:id/provenance-chain", Http::SignedIn),
    same("get_recall_events", "GET /api/v1/recall-events", READ),
    same("get_theme", "GET /api/v1/graph/themes/:theme_id/expand", Http::SignedIn),
    same("get_workflow_plan", "GET /api/v1/workflows/:id/plan", READ),
    same("list_challenges", "GET /api/v1/claims/:id/challenges", Http::SignedIn),
    same("list_events", "GET /api/v1/events", Http::SignedIn),
    same("list_frames", "GET /api/v1/frames", Http::SignedIn),
    same("list_candidates", "GET /api/v1/candidates", READ),
    same("list_match_candidates", "GET /api/v1/match_candidates", READ),
    same("list_mcp_tools", "GET /api/v1/mcp/tools", Http::SignedIn),
    same("list_perspectives", "GET /api/v1/perspectives", Http::SignedIn),
    same("list_themes", "GET /api/v1/graph/themes/overview", Http::SignedIn),
    same("list_workflows", "GET /api/v1/workflows", Http::SignedIn),
    same("propose_admin_act", "POST /api/v1/admin/acts", Http::SignedIn),
    same("query_claims", "GET /api/v1/claims", Http::SignedIn),
    same("query_claims_by_label", "GET /api/v1/claims/by-labels", Http::SignedIn),
    same("query_paper", "GET /api/v1/papers", Http::SignedIn),
    same("query_undecomposed_claims", "GET /api/v1/claims/undecomposed", READ),
    same("recall", "POST /api/v1/recall", READ),
    same("recall_with_context", "POST /api/v1/recall/context", READ),
    same("reconcile_sheaf", "POST /api/v1/sheaf/reconcile", Http::SignedIn),
    same("resolve_claim_id_prefix", "GET /api/v1/resolve/prefix", READ),
    same("resolve_external_id", "GET /api/v1/resolve/external", READ),
    same("scoped_belief", "GET /api/v1/claims/:id/belief/scoped", Http::SignedIn),
    same("sheaf_cohomology", "GET /api/v1/sheaf/cohomology", Http::SignedIn),
    same("structure_source", "POST /api/v1/ingest/structure-source", READ),
    same("suggest_alternative_sets", "GET /api/v1/alternative-sets/suggestions", READ),
    same("system_stats", "GET /api/v1/stats", Http::SignedIn),
    same("verify_claim", "GET /api/v1/claims/:id/verify", READ),
    same("add_step", "POST /api/v1/workflows/steps", WRITE),
    same("challenge_claim", "POST /api/v1/claims/:id/challenge", WRITE),
    same("countersign_authorship", "POST /api/v1/papers/:id/authors/countersign", WRITE),
    same("create_frame", "POST /api/v1/frames", WRITE),
    same("create_perspective", "POST /api/v1/perspectives", WRITE),
    same("decide_candidate_claims", "POST /api/v1/candidates/claims/decide", WRITE),
    same("stage_candidate_claim", "POST /api/v1/candidates/claims", WRITE),
    same("decide_match_candidate", "POST /api/v1/match_candidates/:id/decide", Http::ForAct("claims:write", &["claims:admin"])),
    same("delete_step", "POST /api/v1/workflows/steps/delete", WRITE),
    same("deprecate_workflow", "DELETE /api/v1/workflows/:id", WRITE),
    same("docket_put_dossier", "PUT /api/v1/rulings/docket/:item_id/dossier", WRITE),
    same("docket_record_ruling", "POST /api/v1/rulings/docket/:item_id/ruling", WRITE),
    same("evolve_step", "POST /api/v1/workflows/steps/:id/evolve", WRITE),
    same("ingest_document_inline", "POST /api/v1/ingest/document", WRITE),
    same("ingest_document_spine", "POST /api/v1/ingest/document/spine", WRITE),
    same("ingest_workflow", "POST /api/v1/workflows/ingest", WRITE),
    same("mark_duplicate", "POST /api/v1/claims/:id/dedup", WRITE),
    same("narrow_claims", "POST /api/v1/claims/narrow", WRITE),
    same("patch_claim", "PATCH /api/v1/claims/:id", WRITE),
    same("publicize_claims", "POST /api/v1/claims/publicize", WRITE),
    same("publish_event", "POST /api/v1/events", WRITE),
    same("report_hierarchical_outcome", "POST /api/v1/workflows/hierarchical/:id/outcome", WRITE),
    same("report_workflow_outcome", "POST /api/v1/workflows/:id/outcome", WRITE),
    same("resolve_challenge", "POST /api/v1/challenges/:id/resolve", WRITE),
    same("retract_claim", "POST /api/v1/claims/:id/retract", WRITE),
    same("set_default_group", "PUT /api/v1/agents/me/default-group", WRITE),
    same("set_source_reliability", "PUT /api/v1/perspectives/:id/source-reliability", WRITE),
    same("share_claims_with_team", "POST /api/v1/claims/share-with-team", WRITE),
    same("store_workflow", "POST /api/v1/workflows", WRITE),
    same("submit_claim", "POST /api/v1/claims", WRITE),
    same("supersede_claim", "POST /api/v1/claims/:id/supersede", WRITE),
    same("unmark_duplicate", "POST /api/v1/claims/:id/undedup", WRITE),
    same("update_labels", "PATCH /api/v1/claims/:id/labels", WRITE),
    same("withdraw_challenge", "POST /api/v1/challenges/:id/withdraw", WRITE),
    also(
        same("link_alternative", "POST /api/v1/edges", EDGES),
        "claims:write",
        "a pair of workflows: changing a workflow asks for claims:write, as add_step does",
    ),
    same("decide_candidate_edges", "POST /api/v1/candidates/edges/decide", EDGES),
    same("stage_candidate_edge", "POST /api/v1/candidates/edges", EDGES),
    same("link_epistemic", "POST /api/v1/edges", EDGES),
    // `asserts` (agent -> claim) is not a relationship of the hierarchical
    // route; `POST /api/v1/edges` writes it, for `edges:write` too.
    also(
        same("link_hierarchical", "POST /api/v1/edges/hierarchical", EDGES),
        "claims:write",
        "a workflow at either end (executes, invokes, depends_on, related_to): changing a workflow asks for claims:write, as add_step does",
    ),
    same("patch_edge", "PATCH /api/v1/edges/:id", EDGES),
    // The route stores the evidence and its edges and never writes the claim
    // row. The tool also recombines the cached belief.
    also(
        same("update_with_evidence", "POST /api/v1/evidence", EVIDENCE),
        "claims:write",
        "the claim row (labels, truth_value), the scope of PATCH /api/v1/claims/:id and .../labels",
    ),
    same("accept_group_invitation", "POST /api/v1/group-invitations/:id/accept", GROUPS),
    same("create_team_group", "POST /api/v1/groups/team", GROUPS),
    same("decline_group_invitation", "POST /api/v1/group-invitations/:id/decline", GROUPS),
    same("invite_to_group", "POST /api/v1/groups/:id/invitations", GROUPS),
    same("list_my_groups", "GET /api/v1/groups/mine", GROUPS_READ),
    same("link_agent_identity", "POST /api/v1/admin/agents/:id/identity-links", ADMIN),
    same("unlink_agent_identity", "DELETE /api/v1/admin/agents/:id/identity-links/:link_id", ADMIN),
    same("retire_match_candidate", "POST /api/v1/match_candidates/:id/decide", Http::ForAct("claims:admin", &["claims:write"])),
    // DELIBERATE, by operator ruling (backlog c2dbcf27): these three routes ask
    // for claims:write and the MCP evidence tools for evidence:write. Do not
    // align either side with the other without a new ruling.
    set("submit_ds_evidence", "POST /api/v1/frames/:id/evidence", WRITE, "evidence:write", BELIEF_EVIDENCE),
    set("retract_bba", "POST /api/v1/mass-functions/:id/retract", WRITE, "evidence:write", BELIEF_EVIDENCE),
    set("unretract_bba", "POST /api/v1/mass-functions/:id/unretract", WRITE, "evidence:write", BELIEF_EVIDENCE),
    set("delete_edge", "DELETE /api/v1/edges/:id", EDGES, "claims:admin", "taking any edge out of force is kept to admins on the tool surface agents hold; patch_edge closes an edge at a chosen time for edges:write"),
    set("set_profile_visibility", "PUT /api/v1/agents/:id", AGENTS, "claims:write", "a self-only setter, at the scope of set_default_group; the route also edits agent records"),
];

/// Tools no HTTP route does the same thing as: the scope each asks for, and
/// why that one. Having no route does not weaken the scope: a tool that links
/// existing claims asks for `edges:write`, one that writes evidence on an
/// existing claim for `evidence:write`, and one that creates or changes claims
/// or workflows, with the edges and evidence that belong to that act, for
/// `claims:write`. A tool that gains a route moves to [`TWINS`].
pub const MCP_ONLY: &[(&str, &str, &str)] = &[
    (
        "compare_workflow_cohorts",
        "claims:read",
        "reads workflow executions, writes nothing",
    ),
    (
        "evaluate_workflow_promotion",
        "claims:read",
        "reads a workflow's record, writes nothing",
    ),
    (
        "export_provenance_prov_o",
        "claims:read",
        "reads provenance, writes nothing",
    ),
    (
        "get_workflow_executions",
        "claims:read",
        "reads behavioral executions; the route only records one",
    ),
    (
        "label_dedup_index_view",
        "claims:read",
        "reads the dedup index, writes nothing",
    ),
    (
        "lint_claim_id_citations",
        "claims:read",
        "reads claims by id, writes nothing",
    ),
    (
        "list_my_bug_reports",
        "claims:read",
        "reads the caller's own bug reports",
    ),
    (
        "memory_health_stats",
        "claims:read",
        "reads write-path telemetry, writes nothing",
    ),
    (
        "plan_label_dedup",
        "claims:read",
        "plans a label dedup, writes nothing",
    ),
    (
        "probe_label_dedup",
        "claims:read",
        "probes for near duplicates, writes nothing",
    ),
    (
        "query_claims_by_evidence",
        "claims:read",
        "searches claims, writes nothing",
    ),
    (
        "query_claims_by_methodology",
        "claims:read",
        "searches claims, writes nothing",
    ),
    (
        "query_compound_claims",
        "claims:read",
        "searches claims, writes nothing",
    ),
    (
        "screen_claim_atomicity",
        "claims:read",
        "screens a claim's text, writes nothing",
    ),
    (
        "sudo",
        "claims:read",
        "acts on the connection's own token family, no corpus row",
    ),
    (
        "unsudo",
        "claims:read",
        "acts on the connection's own token family, no corpus row",
    ),
    (
        "traverse",
        "claims:read",
        "walks the readable graph, writes nothing",
    ),
    (
        "batch_link_epistemic",
        "edges:write",
        "the batch form of link_epistemic: the same edges, the same scope",
    ),
    (
        "apply_label_dedup",
        "claims:write",
        "retires duplicates as mark_duplicate does, each with its same_as edge, and writes labels",
    ),
    (
        "revert_label_dedup",
        "claims:write",
        "undoes apply_label_dedup through unmark_duplicate and update_labels",
    ),
    (
        "batch_submit_claims",
        "claims:write",
        "creates claims with their evidence, each as submit_claim does; a restatement's evidence goes to the claim it restates",
    ),
    (
        "consolidate_claims",
        "claims:write",
        "creates or retires claims; its edges record that act",
    ),
    (
        "docket_file_item_with_dossier",
        "claims:write",
        "creates the item and dossier claims and the edge between them; the dossier route asks for the same scope",
    ),
    (
        "improve_workflow_hierarchy",
        "claims:write",
        "creates a workflow generation, as ingest_workflow does",
    ),
    (
        "ingest_document",
        "claims:write",
        "creates a document's claims, as ingest_document_inline does",
    ),
    (
        "memorize",
        "claims:write",
        "creates one claim with its evidence, as submit_claim does; a restatement's evidence goes to the claim it restates",
    ),
    (
        "refresh_workflow_promotion",
        "claims:write",
        "writes a workflow's promotion property, no edge or evidence",
    ),
    (
        "resolve_backlog_item",
        "claims:write",
        "creates the resolution claim with the justifies edges into it, and labels the resolved one",
    ),
    (
        "set_workflow_portability",
        "claims:write",
        "writes a workflow's portability marker, no edge or evidence",
    ),
    (
        "start_workflow_run",
        "claims:write",
        "writes one run record, no edge or evidence",
    ),
    (
        "submit_bug_report",
        "claims:write",
        "creates one claim in the intake group",
    ),
    (
        "backfill_embeddings",
        "claims:admin",
        "a maintenance job over the whole corpus",
    ),
    (
        "recompute_beliefs",
        "claims:admin",
        "a maintenance job over the whole corpus",
    ),
    (
        "sweep_semantic_duplicates",
        "claims:admin",
        "a maintenance job over the whole corpus",
    ),
];
