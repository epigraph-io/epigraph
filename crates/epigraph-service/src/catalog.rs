//! The tool catalog: which OAuth scope each operation requires, and which
//! operations a caller is listed (backlog 7299e380, a step of 93e01896).
//!
//! # Why it lives here
//!
//! The scope table was the MCP crate's (`scope_map`), and the REST catalog
//! route of the HTTP API imported it from there, so the API front end read its
//! registry out of another front end. The table, its lookup and the listing
//! rule are pure data over kernel types (`epigraph_auth::AuthContext`), so
//! they move here; the MCP crate re-exports them under their old paths
//! (`scope_map::{SCOPE_MAP, required_scope, CLAIMS_ADMIN}`,
//! `tools::elevation::{ManifestCaller, PROPOSE_ADMIN_ACT, listed}` and its
//! `catalog_for`), so no MCP caller changes.
//!
//! # The tool list
//!
//! The kernel tools are the MCP server's static tool router (its `#[tool]`
//! methods), which cannot move. [`mcp_tools`] is a checked-in copy of what
//! that router lists (`catalog/mcp_tools.json`), so the REST route serves the
//! list without linking the MCP crate (backlog 2c0d2ea9). The copy cannot go
//! stale unseen: `epigraph-mcp/tests/checked_in_tool_list.rs` compares it with
//! the router and names the command that writes it again. [`catalog_for`]
//! takes the tools as input and is generic over the tool type, so this crate
//! needs no MCP SDK. The coverage tests that make [`SCOPE_MAP`] total over the
//! registered tools (and free of stale rows) stay beside the router, in the
//! MCP crate's `scope_map` module.
//!
//! # Room for a per-operation scope declaration
//!
//! [`required_scope`] is the one lookup every caller goes through. If each
//! operation later declares its own scope (a proposal, not implemented), the
//! declaration can answer here and [`SCOPE_MAP`] can shrink to the
//! undeclared rest, with no caller changing.

use std::sync::LazyLock;

use epigraph_auth::AuthContext;

/// The MCP server's kernel tools (`name`, `description`, `inputSchema`, ...),
/// in name order, from the checked-in list. Unfiltered: pass it through
/// [`catalog_for`] before a caller sees it.
///
/// # Panics
/// On first use if the checked-in file is not a JSON array. It is compiled in,
/// and this module's tests parse it.
#[must_use]
pub fn mcp_tools() -> &'static [serde_json::Value] {
    static TOOLS: LazyLock<Vec<serde_json::Value>> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../catalog/mcp_tools.json"))
            .expect("catalog/mcp_tools.json is a JSON array")
    });
    &TOOLS
}

/// The name of one [`mcp_tools`] entry.
#[must_use]
pub fn mcp_tool_name(tool: &serde_json::Value) -> &str {
    tool["name"].as_str().unwrap_or_default()
}

/// The admin tier of this map, named once (`epigraph_core::canonical_scopes`).
/// It gates the `claims:admin` rows of [`SCOPE_MAP`] at dispatch, and inside
/// a tool the admin-only half of a tool whose ordinary use is `claims:write`.
/// Checked only through `AuthContext::has_scope`, the admin-scope chokepoint
/// (`epigraph-api/tests/admin_scope_literals.rs`).
pub use epigraph_core::canonical_scopes::CLAIMS_ADMIN;

/// Look up the OAuth scope required to dispatch `tool_name`.
///
/// Returns `None` for unknown tools. The call site MUST treat `None` as a
/// hard 403 — never let an unmapped tool pass.
#[must_use]
pub fn required_scope(tool_name: &str) -> Option<&'static str> {
    SCOPE_MAP
        .iter()
        .find_map(|(name, scope)| (*name == tool_name).then_some(*scope))
}

/// Source-of-truth scope table. Keep alphabetised within each scope bucket.
///
/// **Adding a new tool?** Add it here and to the matching scope bucket. The
/// coverage test (in the MCP crate's `scope_map` module, beside the tool
/// router) will fail until you do. Then add its row, with its HTTP twin's
/// scope, to `crates/epigraph-mcp/tests/support/scope_twins.rs`:
/// `scope_parity` fails until the two agree. Last, write the checked-in tool
/// list again (`epigraph-mcp/tests/checked_in_tool_list.rs` says how).
pub const SCOPE_MAP: &[(&str, &str)] = &[
    // ─── claims:read ───────────────────────────────────────────────────
    ("check_already_ingested", "claims:read"),
    ("check_sheaf_consistency", "claims:read"),
    ("claim_context", "claims:read"),
    ("compare_methods", "claims:read"),
    // Backlog 4a338576: two SELECTs on the caller's stamped read; advisory.
    ("compare_workflow_cohorts", "claims:read"),
    // Rulings Docket reads (backlog 3ed8be55): the viewer-stamped docket read.
    ("docket_item", "claims:read"),
    ("docket_list", "claims:read"),
    ("embedding_neighborhood_density", "claims:read"),
    ("evaluate_workflow_promotion", "claims:read"),
    // PROV-O JSON-LD export (backlog 4ba388eb): SELECTs only, on the caller's
    // viewer-stamped read, so a read-scoped principal can export what it can read.
    ("export_provenance_prov_o", "claims:read"),
    ("find_agent", "claims:read"),
    ("find_cross_source_matches", "claims:read"),
    ("find_workflow", "claims:read"),
    ("find_workflow_hierarchical", "claims:read"),
    ("get_belief", "claims:read"),
    ("get_agent", "claims:read"),
    ("get_claim", "claims:read"),
    ("get_divergence", "claims:read"),
    ("get_neighborhood", "claims:read"),
    ("get_perspective", "claims:read"),
    ("get_provenance", "claims:read"),
    ("get_provenance_chain", "claims:read"),
    ("get_recall_events", "claims:read"),
    // The theme READ path. `claims:read`, deliberately NOT the `claims:write`
    // the retired k-means `theme_cluster` carried: these two issue only
    // SELECTs, and gating them at write level would recreate exactly the gap
    // they closed — a read-only principal unable to see what topics the corpus
    // holds.
    ("get_theme", "claims:read"),
    ("list_themes", "claims:read"),
    ("consolidate_claims", "claims:write"),
    ("countersign_authorship", "claims:write"),
    ("get_workflow_executions", "claims:read"),
    ("get_workflow_plan", "claims:read"),
    ("list_challenges", "claims:read"),
    // One claim's stored BBAs (backlog 5d0f3d49): viewer-stamped SELECTs only.
    ("list_claim_bbas", "claims:read"),
    ("list_events", "claims:read"),
    ("list_frames", "claims:read"),
    ("list_candidates", "claims:read"),
    ("list_match_candidates", "claims:read"),
    // The caller's own intake reports (migration 207).
    ("list_my_bug_reports", "claims:read"),
    ("list_mcp_tools", "claims:read"),
    ("list_perspectives", "claims:read"),
    // Write-path telemetry (backlog c9e81bb0): counts the caller-readable
    // AUTHORED edges of one agent's submissions; SELECTs only.
    ("memory_health_stats", "claims:read"),
    // Enumerates the workflows the caller reads (backlog 039ef40a): SELECTs
    // only, on the caller's viewer-stamped read.
    ("list_workflows", "claims:read"),
    ("query_claims", "claims:read"),
    ("query_claims_by_evidence", "claims:read"),
    ("query_claims_by_label", "claims:read"),
    // Abbreviated-id resolution and the citation lint (backlog 30d8b667):
    // viewer-stamped SELECTs only.
    ("lint_claim_id_citations", "claims:read"),
    ("resolve_claim_id_prefix", "claims:read"),
    ("resolve_external_id", "claims:read"),
    ("query_claims_by_methodology", "claims:read"),
    ("query_paper", "claims:read"),
    ("query_undecomposed_claims", "claims:read"),
    // The atomicity screen (backlogs 72850d43, c4a8436b): viewer-stamped
    // SELECTs plus a text heuristic; nothing is written.
    ("query_compound_claims", "claims:read"),
    ("screen_claim_atomicity", "claims:read"),
    ("recall", "claims:read"),
    ("recall_with_context", "claims:read"),
    // Proposes interval corrections from a viewer-stamped read and writes
    // nothing (its own description says so); same tier as `sheaf_cohomology`.
    ("reconcile_sheaf", "claims:read"),
    ("scoped_belief", "claims:read"),
    ("sheaf_cohomology", "claims:read"),
    ("structure_source", "claims:read"),
    ("suggest_alternative_sets", "claims:read"),
    ("system_stats", "claims:read"),
    ("traverse", "claims:read"),
    // Checks a stored signature and digest on a viewer-stamped read. At
    // `claims:write` a read-scoped principal could read a claim but not ask
    // whether it had been tampered with.
    ("verify_claim", "claims:read"),
    // The caller's own elevation (elevation plan EL-11): `claims:read`
    // because neither reads nor writes a corpus row and neither is refused
    // to an elevated request; the authority is the database's (migration
    // 125's principal-bound definers refuse anyone who may not elevate).
    ("sudo", "claims:read"),
    ("unsudo", "claims:read"),
    // Proposing an admin act (elevation plan EL-12b): `claims:read`, so
    // `refuse_elevated_write` lets it through to an ELEVATED request, the only
    // kind that can propose. It writes no corpus row: one authority record
    // through migration 130's elevation-gated definer (ELV07 refuses any
    // unelevated connection), which the proposer's passkey must still confirm
    // and the maintenance CLI must still execute. Listed only to an elevated
    // request (`tools::elevation::listed`).
    ("propose_admin_act", "claims:read"),
    // ─── claims:write ──────────────────────────────────────────────────
    ("add_step", "claims:write"),
    ("batch_submit_claims", "claims:write"),
    ("challenge_claim", "claims:write"),
    // The claim owner's twin of `POST /api/v1/challenges/:id/resolve`
    // (ruling R-3): it writes the four resolution columns of a challenge
    // through migration 168's definer, as the calling principal.
    ("resolve_challenge", "claims:write"),
    // The challenger's twin of `POST /api/v1/challenges/:id/withdraw`: the
    // same scope that files a challenge (`challenge_claim`).
    ("withdraw_challenge", "claims:write"),
    ("create_frame", "claims:write"),
    ("create_perspective", "claims:write"),
    ("decide_candidate_claims", "claims:write"),
    ("decide_match_candidate", "claims:write"),
    ("delete_step", "claims:write"),
    ("deprecate_workflow", "claims:write"),
    ("evolve_step", "claims:write"),
    ("improve_workflow_hierarchy", "claims:write"),
    ("ingest_document", "claims:write"),
    ("ingest_document_inline", "claims:write"),
    ("ingest_document_spine", "claims:write"),
    ("ingest_workflow", "claims:write"),
    ("memorize", "claims:write"),
    ("patch_claim", "claims:write"),
    ("refresh_workflow_promotion", "claims:write"),
    ("publish_event", "claims:write"),
    ("report_hierarchical_outcome", "claims:write"),
    ("report_workflow_outcome", "claims:write"),
    ("resolve_backlog_item", "claims:write"),
    ("set_source_reliability", "claims:write"),
    // The owning team's portability marker in one `workflows` row's metadata
    // (backlog 893cb6d6), behind the workflow authority gate.
    ("set_workflow_portability", "claims:write"),
    // Records one run row, the caller's own (migration 425); the outcome it is
    // reported with is a `report_hierarchical_outcome` write.
    ("start_workflow_run", "claims:write"),
    ("store_workflow", "claims:write"),
    ("stage_candidate_claim", "claims:write"),
    ("submit_claim", "claims:write"),
    // Migration 207's write-only intake: the caller files into a group it
    // need not belong to, through the definer, and reads nothing back.
    ("submit_bug_report", "claims:write"),
    // Rulings Docket writes (backlog 3ed8be55): a team-owned item, dossier or
    // ruling the caller authors, through the docket's gate. The ruling is
    // further limited to a registered human operator inside the tool.
    ("docket_file_item_with_dossier", "claims:write"),
    ("docket_put_dossier", "claims:write"),
    ("docket_record_ruling", "claims:write"),
    // The two claim-retiring ACTS (batch OA1, operator decision D1). The act
    // is the caller's own write to a claim it may write; the per-claim rule
    // (admin/writer membership in the owning group, for a dedup of both the
    // duplicate and the canonical, or claims:admin for any readable claim) is
    // `epigraph_auth::claim_act`, enforced in `tools/supersede.rs`. The
    // cascade that follows re-points OTHER writers' rows, so it is
    // administrative: it runs on the maintenance connection and is deferred to
    // the replay timer, never with the caller's authority.
    ("mark_duplicate", "claims:write"),
    // Its reversal: the same per-claim rule over the duplicate and the
    // canonical it was marked onto; the reversal itself is administrative.
    ("unmark_duplicate", "claims:write"),
    // The retraction act (migration 398, backlog 5f0c974a): the same per-claim
    // rule over the retracted claim (the retracting claim must be readable,
    // current, and public or written by the caller: the act's FA04); its
    // cascade (cause `retraction`) is administrative and deferred like the
    // others.
    ("retract_claim", "claims:write"),
    ("supersede_claim", "claims:write"),
    ("update_labels", "claims:write"),
    // The visibility controls (migration 206, docs/tenancy/claim-visibility-
    // controls.md). The per-claim rule is the definer's own: a live ADMIN of
    // the owning group to publish (owner decision D-V2); a live writer or admin
    // of the home group (migration 430; writing the claim alone admits
    // nothing), to share a private claim with a team the caller writes. Every
    // act is audited in its own transaction.
    ("publicize_claims", "claims:write"),
    ("share_claims_with_team", "claims:write"),
    // Narrowing (migration 396): a person takes their OWN claims back from
    // public or from a team, decided by the definer (no reader loses them, or
    // inside the undo window of their own publicize or share).
    ("narrow_claims", "claims:write"),
    ("set_default_group", "claims:write"),
    // Human-identity visibility (migration 310): a person sets whether their
    // own name is shown to everyone. Self only, decided by the definer; the
    // same scope as set_default_group, the other self-service setter.
    ("set_profile_visibility", "claims:write"),
    // Person-facing keyless team groups and consented invitations (migration
    // 263). The same scopes as their REST twins (`routes/team_groups.rs`):
    // groups:write to create, invite, accept or decline, groups:read to list.
    // The definers decide which group and which invitation: only a Person
    // signed in as themselves acts, only a live admin invites, and only the
    // invitee answers.
    ("accept_group_invitation", "groups:write"),
    ("create_team_group", "groups:write"),
    ("decline_group_invitation", "groups:write"),
    ("invite_to_group", "groups:write"),
    ("list_my_groups", "groups:read"),
    // ─── edges:write ───────────────────────────────────────────────────
    // The edge writers ask for the scope the HTTP edge routes ask for (backlog
    // c2dbcf27), for one edge or a batch of them. link_alternative and
    // link_hierarchical ask for `claims:write` as well when an end is a
    // workflow (`epigraph-mcp` `workflow_authority::require_workflow_edge_scope`).
    ("batch_link_epistemic", "edges:write"),
    ("decide_candidate_edges", "edges:write"),
    ("link_alternative", "edges:write"),
    ("link_epistemic", "edges:write"),
    ("link_hierarchical", "edges:write"),
    // Non-destructive edge correction: closes the lifecycle window and/or
    // merges properties, leaving the row and its audit trail intact. Its
    // sibling `delete_edge` is admin-gated below. Setting `valid_to` on an edge
    // with a workflow at either end asks for `claims:write` as well.
    ("patch_edge", "edges:write"),
    ("stage_candidate_edge", "edges:write"),
    // ─── evidence:write ────────────────────────────────────────────────
    // The tools that write or withdraw belief evidence (backlog c2dbcf27).
    //
    // Retracts ONE BBA (ruling R-79). The per-row rule (a writer of the BBA's
    // owning group, or a live claims:admin grant on the token's own client
    // record) is migration 184's definer, behind `tools/bba_retract.rs`.
    ("retract_bba", "evidence:write"),
    ("submit_ds_evidence", "evidence:write"),
    // Makes ONE retracted BBA live again (ruling R-103), under the same
    // per-row rule as retract_bba (migration 184's un-retract definer).
    ("unretract_bba", "evidence:write"),
    // Its writes to the claim row itself (labels, truth_value) also need
    // `claims:write`, checked inside the tool (`tools/claims.rs`).
    ("update_with_evidence", "evidence:write"),
    // ─── claims:admin ──────────────────────────────────────────────────
    // Retirement withdraws an assertion another principal made (the matcher's,
    // never the caller's own), hence admin rather than the claims:write that
    // covers promote/reject on `decide_match_candidate`. Supersession and
    // dedup were in this bucket until batch OA1; they are the caller's own act
    // on its own claim and moved to claims:write above.
    ("retire_match_candidate", CLAIMS_ADMIN),
    // Takes an edge out of force now, whatever it says: a retraction
    // (`EdgeRepository::retract_by_id` closes `valid_to`, keeps the row and
    // records `edge.deleted`), the act of DELETE /api/v1/edges/:id. STRICTER
    // than that route, which asks for `edges:write`: a tool handed to
    // autonomous agents that withdraws any edge its caller's groups own is kept to
    // admins, and `patch_edge` (edges:write) is the ordinary way to close one.
    ("delete_edge", CLAIMS_ADMIN),
    // The three corpus-wide maintenance jobs. They run on a bypass viewer over
    // the maintenance connection, so they read and write EVERY tenant's rows
    // regardless of the caller: `sweep_semantic_duplicates` returns other
    // tenants' private claim ids and, with dry_run=false, retires them. At
    // `claims:write` any ordinary bearer could do that (measured by the batch
    // H-a review on config A: a claims:write-only principal with no membership
    // listed two foreign group-private ids and retired one). Cross-tenant power
    // is admin power, the same tier as `mark_duplicate`, which the sweep calls.
    ("backfill_embeddings", CLAIMS_ADMIN),
    ("recompute_beliefs", CLAIMS_ADMIN),
    ("sweep_semantic_duplicates", CLAIMS_ADMIN),
    // Migration 371 (backlog 9e24553e): an instance admin links a document
    // ingest's person author record to its registered human, and ends the
    // link. Admin on both transports (the REST twins in routes/mcp_twins.rs
    // TWINS); the definer also requires a live instance admin.
    ("link_agent_identity", CLAIMS_ADMIN),
    ("unlink_agent_identity", CLAIMS_ADMIN),
    // Migration 556: an instance admin corrects an ingested author's name, on
    // both transports alike.
    ("correct_author_name", CLAIMS_ADMIN),
];

/// Who is asking for the manifest, as [`listed`] needs it.
#[derive(Debug, Clone, Copy)]
pub struct ManifestCaller<'a> {
    /// The HTTP transport (stdio: `false`).
    pub http: bool,
    /// The request's `AuthContext`, with the admin-scope switch and the
    /// database-checked elevation already stamped (`None` on stdio).
    pub auth: Option<&'a AuthContext>,
    /// Whether the principal holds a live elevating role (the database's
    /// answer; `false` when it could not be asked).
    pub holds_elevating_role: bool,
    /// Whether this server serves connector-mode elevation.
    pub connector_elevation: bool,
}

/// The tool that proposes an admin act (elevation plan EL-12b): listed only
/// to an ELEVATED request, resolved and recorded at dispatch like every other
/// tool (it is NOT one of the MCP crate's `ELEVATION_ACTS`).
pub const PROPOSE_ADMIN_ACT: &str = "propose_admin_act";

/// Whether `tool` is listed to `caller` (elevation plan EL-11, EL-12b).
///
/// * `sudo`: only over HTTP, to a holder of a live elevating role, while
///   connector mode is on (off, it could only refuse).
/// * `unsudo`: only over HTTP, to a holder of a live elevating role.
/// * `propose_admin_act`: only over HTTP, to a request whose elevation the
///   database confirmed (`AuthContext::elevation`).
/// * An admin-only-scoped tool, over HTTP: only when the request's scope gate
///   would admit it (`has_scope`, which armed is "the request is elevated"
///   and unarmed is "the token carries the scope"). Over stdio, as before:
///   stdio has no scope gate.
/// * Everything else: listed. General per-scope filtering is out of scope.
#[must_use]
pub fn listed(tool: &str, caller: &ManifestCaller<'_>) -> bool {
    match tool {
        "sudo" => caller.http && caller.holds_elevating_role && caller.connector_elevation,
        "unsudo" => caller.http && caller.holds_elevating_role,
        PROPOSE_ADMIN_ACT => caller.http && caller.auth.is_some_and(|a| a.elevation.is_some()),
        _ => match required_scope(tool) {
            Some(scope) if caller.http && epigraph_auth::is_admin_only_scope(scope) => {
                caller.auth.is_some_and(|a| a.has_scope(scope))
            }
            _ => true,
        },
    }
}

/// The REST catalog's tools as `auth` may see them (elevation plan EL-11):
/// `tools` minus `sudo`/`unsudo`, and minus every admin-only-scoped tool the
/// caller's scope gate would refuse (`AuthContext::has_scope`, with the switch
/// and the database-checked elevation already stamped by the API's bearer and
/// recorder layers). `name` reads a tool's name.
///
/// `sudo`/`unsudo` are left out for EVERY caller: they act on an MCP
/// connection's own refresh family, the API process cannot see whether an
/// MCP listener serves connector mode, and leaving them out is the
/// fail-closed side of "listed only to role holders". The MCP manifest is
/// where a holder sees them.
///
/// The caller supplies `tools`: [`mcp_tools`] for the REST route, the router
/// itself inside the MCP crate.
#[must_use]
pub fn catalog_for<T>(
    tools: impl IntoIterator<Item = T>,
    name: impl Fn(&T) -> &str,
    auth: &AuthContext,
) -> Vec<T> {
    let caller = ManifestCaller {
        http: true,
        auth: Some(auth),
        holds_elevating_role: false,
        connector_elevation: false,
    };
    tools
        .into_iter()
        .filter(|t| listed(name(t), &caller))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_auth::{AdminScopePosture, ClientType, ElevationRef};
    use uuid::Uuid;

    fn auth(scopes: &[&str], posture: AdminScopePosture, elevated: bool) -> AuthContext {
        AuthContext {
            client_id: Uuid::new_v4(),
            agent_id: Some(Uuid::new_v4()),
            owner_id: None,
            client_type: ClientType::Human,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            jti: Uuid::new_v4(),
            family_id: Some(Uuid::new_v4()),
            elevation_claim: None,
            elevation: elevated.then(|| ElevationRef {
                session_id: Uuid::new_v4(),
                family_id: Uuid::new_v4(),
            }),
            admin_scopes: posture,
            delegated_by: None,
        }
    }

    /// The checked-in list parses, and names exactly the operations of
    /// [`SCOPE_MAP`], in name order. Whether it equals the MCP router is
    /// checked in the MCP crate, which has the router.
    #[test]
    fn the_checked_in_list_names_every_mapped_operation_once() {
        let names: Vec<&str> = mcp_tools().iter().map(mcp_tool_name).collect();
        let mut mapped: Vec<&str> = SCOPE_MAP.iter().map(|(name, _)| *name).collect();
        mapped.sort_unstable();
        assert_eq!(names, mapped);
    }

    /// The tools a caller is listed, from a synthetic tool list.
    fn listed_names(auth: &AuthContext) -> Vec<&'static str> {
        let tools = [
            "get_claim",
            "delete_edge",
            "sudo",
            "unsudo",
            PROPOSE_ADMIN_ACT,
        ];
        catalog_for(tools, |t| t, auth)
    }

    /// The REST catalog applies the listing rule to the list it is GIVEN:
    /// `sudo`/`unsudo` never (even to a caller who might hold a role, which
    /// the API cannot ask), an admin-only tool only where the scope gate
    /// admits it, `propose_admin_act` only to an elevated request, and every
    /// other tool, in the given order. Mutations: the REST caller built with
    /// `holds_elevating_role: true, connector_elevation: true` (sudo
    /// listed); the admin-scope arm dropped from `listed` (delete_edge listed
    /// to a reader); `catalog_for` ignoring `name` and listing everything.
    #[test]
    fn the_rest_catalog_filters_the_tools_it_is_given() {
        let admin = required_scope("delete_edge").expect("mapped");
        assert!(epigraph_auth::is_admin_only_scope(admin), "CALIBRATION");

        let reader = auth(&["claims:read"], AdminScopePosture::Unarmed, false);
        assert_eq!(listed_names(&reader), vec!["get_claim"]);

        let holder_unarmed = auth(&["claims:read", admin], AdminScopePosture::Unarmed, false);
        assert_eq!(
            listed_names(&holder_unarmed),
            vec!["get_claim", "delete_edge"]
        );

        let holder_armed = auth(&["claims:read", admin], AdminScopePosture::Armed, false);
        assert_eq!(listed_names(&holder_armed), vec!["get_claim"]);

        // Elevated: `propose_admin_act` is listed; an admin tool only with
        // the scope carried (the elevation does not grant it).
        let elevated_reader = auth(&["claims:read"], AdminScopePosture::Armed, true);
        assert_eq!(
            listed_names(&elevated_reader),
            vec!["get_claim", PROPOSE_ADMIN_ACT]
        );
        let elevated_holder = auth(&["claims:read", admin], AdminScopePosture::Armed, true);
        assert_eq!(
            listed_names(&elevated_holder),
            vec!["get_claim", "delete_edge", PROPOSE_ADMIN_ACT]
        );
    }

    /// An operation missing from the table has no scope, so the dispatch
    /// refuses it (fail closed). Mutation: a default scope for unknown names.
    #[test]
    fn an_unmapped_operation_has_no_scope() {
        assert_eq!(required_scope("no_such_tool"), None);
        assert_eq!(required_scope("get_claim"), Some("claims:read"));
        assert_eq!(required_scope("delete_edge"), Some(CLAIMS_ADMIN));
    }

    /// Every row names one operation once: a duplicate would make the row
    /// `required_scope` answers depend on table order.
    #[test]
    fn the_table_names_each_operation_once() {
        let mut seen = std::collections::HashSet::new();
        let dups: Vec<&str> = SCOPE_MAP
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| !seen.insert(*n))
            .collect();
        assert!(dups.is_empty(), "duplicate SCOPE_MAP rows: {dups:?}");
    }
}
