//! Per-tool OAuth scope map.
//!
//! Every tool registered on `EpiGraphMcpFull` MUST have an entry in
//! [`SCOPE_MAP`]. The coverage test at the bottom of this file enforces that —
//! a new tool without a scope mapping fails closed (`required_scope` returns
//! `None`, which `call_tool` translates into 403 Forbidden) AND fails the test
//! suite.
//!
//! The table and its lookup live in the service crate
//! (`epigraph_service::catalog`, backlog 7299e380), so every front end reads
//! one registry; they are re-exported here under their old paths. The
//! coverage tests stay here because they need the tool router
//! (`EpiGraphMcpFull::all_tools_json`), which is this crate's. **Adding a new
//! tool?** Add its row to `crates/epigraph-service/src/catalog.rs`, and its
//! HTTP twin's scope to `tests/support/scope_twins.rs`: `tests/scope_parity.rs`
//! fails when a tool has no row there or asks for another scope than its twin.

pub use epigraph_service::catalog::{required_scope, CLAIMS_ADMIN, SCOPE_MAP};

/// Whether `tool_name` writes, by its [`SCOPE_MAP`] row: every scope but a
/// `:read` one (`claims:read`, `groups:read`) is a write, and a tool with no
/// row fails closed as one.
///
/// The one rule both dispatch-time write refusals read: a `--read-only`
/// server's (`EpiGraphMcpFull::refuse_if_read_only`, backlog 9ab1ffcb) and an
/// elevated request's (`EpiGraphMcpFull::refuse_elevated_write`), so the two
/// cannot disagree about which tools write.
#[must_use]
pub fn tool_writes(tool_name: &str) -> bool {
    required_scope(tool_name).is_none_or(|scope| !scope.ends_with(":read"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EpiGraphMcpFull;

    /// Extract tool names from the JSON produced by `all_tools_json()`.
    fn registered_tool_names() -> Vec<String> {
        let json = EpiGraphMcpFull::all_tools_json();
        json.as_array()
            .expect("all_tools_json must return a JSON array")
            .iter()
            .map(|tool| {
                tool.get("name")
                    .and_then(|n| n.as_str())
                    .expect("each tool entry must have a string `name` field")
                    .to_string()
            })
            .collect()
    }

    /// Every tool registered on the MCP server has an entry in `SCOPE_MAP`.
    /// New tools added without a scope mapping fail this test loudly, so they
    /// cannot become covert auth bypasses.
    #[test]
    fn every_registered_tool_has_a_scope() {
        let registered = registered_tool_names();
        let missing: Vec<String> = registered
            .iter()
            .filter(|name| required_scope(name).is_none())
            .cloned()
            .collect();
        assert!(
            missing.is_empty(),
            "tools registered on EpiGraphMcpFull but missing from scope_map::SCOPE_MAP: {missing:?}\n\
             Add each one to crates/epigraph-mcp/src/scope_map.rs."
        );
    }

    /// Inverse direction: the scope map does not reference tools that don't
    /// exist anymore (catches deletions / renames).
    #[test]
    fn scope_map_has_no_stale_entries() {
        let registered: std::collections::HashSet<String> =
            registered_tool_names().into_iter().collect();
        let stale: Vec<&str> = SCOPE_MAP
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !registered.contains(*name))
            .collect();
        assert!(
            stale.is_empty(),
            "scope_map entries reference tools not registered on EpiGraphMcpFull: {stale:?}"
        );
    }

    /// A tool gated on a scope outside the `claims:*` family says so in its
    /// description (`Requires scope <scope>`), so a caller holding only the
    /// claims scopes learns from the manifest which grant it lacks instead of
    /// from a Forbidden. Backlog 6cb1d860: `list_my_groups` needs
    /// `groups:read` and its description never said so. The `claims:*` tools
    /// are left out: reading and writing claims is every tool's default.
    ///
    /// Red on the old code: the five group tools named no scope.
    #[test]
    fn a_tool_outside_the_claims_scopes_names_its_scope() {
        let tools = EpiGraphMcpFull::all_tools_json();
        let description = |name: &str| -> String {
            tools
                .as_array()
                .expect("an array")
                .iter()
                .find(|t| t["name"] == name)
                .and_then(|t| t["description"].as_str())
                .unwrap_or_default()
                .to_string()
        };
        let gated: Vec<(&str, &str)> = SCOPE_MAP
            .iter()
            .copied()
            .filter(|(_, scope)| !scope.starts_with("claims:"))
            .collect();
        assert!(
            gated.iter().any(|(name, _)| *name == "list_my_groups"),
            "CALIBRATION: {gated:?}"
        );
        let silent: Vec<(&str, &str)> = gated
            .into_iter()
            .filter(|(name, scope)| !description(name).contains(&format!("Requires scope {scope}")))
            .collect();
        assert!(
            silent.is_empty(),
            "tools whose description does not say `Requires scope <scope>`: {silent:?}"
        );
    }

    /// The theme READ tools must sit at `claims:read`, not the `claims:write`
    /// the retired k-means `theme_cluster` carried.
    ///
    /// Backlog `ac4d02b9`: the whole point of adding them is that a
    /// read-scoped principal (pre-access sensitivity screening, partition
    /// design) could not learn what topics the corpus covers without invoking
    /// the destructive clusterer. Mapping them to `claims:write` would compile,
    /// pass `every_registered_tool_has_a_scope`, and silently preserve that
    /// gap — so it is asserted explicitly rather than left to the coverage
    /// test.
    #[test]
    fn theme_read_tools_are_read_scoped() {
        assert_eq!(required_scope("list_themes"), Some("claims:read"));
        assert_eq!(required_scope("get_theme"), Some("claims:read"));
    }

    /// The backlog batch B41 read tools write nothing, so a read-scoped
    /// principal reaches them. Asserted by name: their tests call the tool
    /// functions directly, past the router's scope check, and the coverage
    /// test passes for any mapping.
    #[test]
    fn b41_read_tools_are_read_scoped() {
        for tool in [
            "claim_context",
            "export_provenance_prov_o",
            "lint_claim_id_citations",
            "resolve_claim_id_prefix",
        ] {
            assert_eq!(required_scope(tool), Some("claims:read"), "{tool}");
        }
    }

    /// The K9 identifier read (backlog 16f30831) writes nothing. Asserted by
    /// name for the same reason as the B41 tools above.
    #[test]
    fn k9_identifier_read_is_read_scoped() {
        assert_eq!(required_scope("resolve_external_id"), Some("claims:read"));
    }

    /// The atomicity screen's tools write nothing. Asserted by name for the
    /// same reason as the B41 tools above.
    #[test]
    fn atomicity_screen_tools_are_read_scoped() {
        for tool in ["query_compound_claims", "screen_claim_atomicity"] {
            assert_eq!(required_scope(tool), Some("claims:read"), "{tool}");
        }
    }

    /// `verify_claim` and `reconcile_sheaf` write nothing: both open only a
    /// viewer-stamped read (`server.read_as`). They sat in the `claims:write`
    /// bucket (backlog 6fb9e913), so a read-scoped principal could not verify
    /// a claim's signature. Asserted by name because the coverage test passes
    /// for any mapping.
    #[test]
    fn pure_read_tools_are_read_scoped() {
        for tool in ["verify_claim", "reconcile_sheaf"] {
            assert_eq!(required_scope(tool), Some("claims:read"), "{tool}");
        }
    }

    /// Sanity-check the known mutation tools cited in issue #122 are gated on
    /// `claims:admin`.
    ///
    /// `update_partition` was a fourth assertion here until PR-14 deleted the
    /// tool. It is not merely removed: issue #122's concern was that a
    /// `claims:write` token could reach a declassification power, and PR-12
    /// recorded that MCP `assign_ownership` did exactly that at `claims:write`
    /// while the HTTP route for the same power demanded `claims:admin`.
    /// Deleting both tools closes that asymmetry at the source rather than by
    /// levelling the two entries.
    ///
    /// `mark_duplicate` and `supersede_claim` were asserted here too until batch
    /// OA1 moved them to `claims:write`; see
    /// `claim_acts_are_write_scoped`.
    #[test]
    fn issue_122_admin_tools_are_admin_gated() {
        assert_eq!(
            required_scope("retire_match_candidate"),
            Some("claims:admin"),
            "retirement is destructive+authoritative; claims:write must not reach it"
        );
        assert_eq!(required_scope("delete_edge"), Some("claims:admin"));
    }

    /// Batch OA1 (operator decision D1): supersede and dedup are the CALLER's
    /// act on a claim it may write, so the scope is `claims:write`, and the
    /// per-claim authority rule lives in `epigraph_auth::claim_act`. Asserted
    /// by name, because the coverage test passes for any mapping: leaving them
    /// at `claims:admin` would keep a human from retiring even their own claim
    /// over OAuth, since no registration path grants a human client an
    /// admin-only scope.
    #[test]
    fn claim_acts_are_write_scoped() {
        assert_eq!(required_scope("supersede_claim"), Some("claims:write"));
        assert_eq!(required_scope("mark_duplicate"), Some("claims:write"));
        assert_eq!(required_scope("apply_label_dedup"), Some("claims:write"));
        assert_eq!(required_scope("unmark_duplicate"), Some("claims:write"));
        assert_eq!(required_scope("revert_label_dedup"), Some("claims:write"));
        // The claim owner's resolution of a challenge (R-3/R-13): the tool
        // tests call it directly, past the router's scope check.
        assert_eq!(required_scope("resolve_challenge"), Some("claims:write"));
        // The challenger's withdrawal: the scope that files a challenge, and
        // the HTTP twin's (`POST /api/v1/challenges/:id/withdraw`).
        assert_eq!(required_scope("withdraw_challenge"), Some("claims:write"));
    }

    /// Backlog c2dbcf27: the edge writers ask for `edges:write`,
    /// and the tools that write or withdraw belief evidence for
    /// `evidence:write`. Asserted by name, because their tool tests call the
    /// functions directly, past the router's scope check, and the coverage
    /// test passes for any mapping.
    #[test]
    fn edge_and_evidence_writers_ask_for_their_own_scopes() {
        for tool in [
            "batch_link_epistemic",
            "decide_candidate_edges",
            "link_alternative",
            "link_epistemic",
            "link_hierarchical",
            "patch_edge",
            "stage_candidate_edge",
        ] {
            assert_eq!(required_scope(tool), Some("edges:write"), "{tool}");
        }
        for tool in [
            "retract_bba",
            "submit_ds_evidence",
            "unretract_bba",
            "update_with_evidence",
        ] {
            assert_eq!(required_scope(tool), Some("evidence:write"), "{tool}");
        }
    }

    /// Plan and probe only read, so a `claims:read` bearer reaches them; apply
    /// writes (above). Asserted by name: the label-dedup tool tests call the
    /// tool functions directly and never pass through the router's scope
    /// check, and the coverage test passes for any mapping.
    #[test]
    fn label_dedup_reads_are_read_scoped() {
        assert_eq!(required_scope("plan_label_dedup"), Some("claims:read"));
        assert_eq!(required_scope("probe_label_dedup"), Some("claims:read"));
        assert_eq!(
            required_scope("label_dedup_index_view"),
            Some("claims:read")
        );
    }

    /// The three maintenance tools act across every tenant on a bypass viewer,
    /// so a `claims:write` bearer must not reach them.
    ///
    /// Asserted by name rather than left to the coverage test, which passes for
    /// any mapping at all: the batch H-a review measured the `claims:write`
    /// mapping letting a non-admin HTTP principal list and retire other
    /// tenants' private claims once the tools were enabled.
    #[test]
    fn cross_tenant_maintenance_tools_are_admin_gated() {
        for tool in [
            "sweep_semantic_duplicates",
            "recompute_beliefs",
            "backfill_embeddings",
        ] {
            assert_eq!(
                required_scope(tool),
                Some("claims:admin"),
                "{tool} runs on a bypass viewer over every tenant; claims:write must not reach it"
            );
        }
    }
}
