//! Each MCP tool asks for the scope its HTTP twin asks for (backlogs c2dbcf27
//! and 1393e60b).
//!
//! `tests/support/scope_twins.rs` holds the table: every tool of `SCOPE_MAP`
//! with the route that does the same thing and the scopes that route accepts,
//! or, with no route, its own scope and the reason. This file compares the tools with the table;
//! `epigraph-api/tests/mutating_route_scope_lint.rs` compares the table with
//! the scope each route's handler checks. A tool can therefore not be mapped,
//! added or moved without a row that a reviewer reads.
//!
//! The comparison is a function over a map ([`violations`]), so the tests
//! below also run it on damaged copies of `SCOPE_MAP`: a moved row put back to
//! `claims:write`, a row removed, a tool with no row.
//!
//! No database.

use epigraph_mcp::scope_map::{required_scope, SCOPE_MAP};
use epigraph_mcp::EpiGraphMcpFull;
use std::collections::BTreeSet;

#[path = "support/scope_twins.rs"]
mod scope_twins;

use scope_twins::{Http, Tool, Twin, MCP_ONLY, TWINS};

type Map<'a> = [(&'a str, &'a str)];

/// The tools backlog c2dbcf27 moved out of `claims:write`, and to what.
const MOVED: &[(&str, &str)] = &[
    ("batch_link_epistemic", "edges:write"),
    ("link_alternative", "edges:write"),
    ("link_epistemic", "edges:write"),
    ("link_hierarchical", "edges:write"),
    ("patch_edge", "edges:write"),
    ("retract_bba", "evidence:write"),
    ("submit_ds_evidence", "evidence:write"),
    ("unretract_bba", "evidence:write"),
    ("update_with_evidence", "evidence:write"),
];

/// Whether `scope` is what `twin` says its tool asks for.
fn agrees(twin: &Twin, scope: &str) -> bool {
    match (twin.rule, twin.http) {
        (Tool::Set(exactly, _), _) => scope == exactly,
        (Tool::AsRoute, Http::AnyOf(accepted)) => accepted.contains(&scope),
        (Tool::AsRoute, Http::ForAct(this, _) | Http::AndForSome(this, _)) => scope == this,
        (Tool::AsRoute, Http::SignedIn) => scope == "claims:read",
    }
}

/// Every way `map` disagrees with the table, one line each.
fn violations(map: &Map<'_>) -> Vec<String> {
    let mut out = Vec::new();
    for (tool, scope) in map {
        let twin = TWINS.iter().find(|t| t.tool == *tool);
        let alone = MCP_ONLY.iter().find(|(t, ..)| t == tool);
        match (twin, alone) {
            (Some(t), None) => {
                if !agrees(t, scope) {
                    out.push(format!(
                        "{tool} asks for {scope}; its row says {:?} for {} ({:?})",
                        t.rule, t.route, t.http
                    ));
                }
            }
            (None, Some((_, expected, why))) => {
                if scope != expected {
                    out.push(format!(
                        "{tool} asks for {scope}; its MCP_ONLY row says {expected} ({why})"
                    ));
                }
            }
            (None, None) => out.push(format!(
                "{tool} has no row: add it to TWINS with its HTTP route, or to MCP_ONLY with \
                 its scope and the reason (tests/support/scope_twins.rs)"
            )),
            (Some(_), Some(_)) => out.push(format!("{tool} is in both TWINS and MCP_ONLY")),
        }
    }
    for tool in table_tools() {
        if !map.iter().any(|(t, _)| *t == tool) {
            out.push(format!("{tool} has a row but no scope in the map"));
        }
    }
    out
}

fn table_tools() -> impl Iterator<Item = &'static str> {
    TWINS
        .iter()
        .map(|t| t.tool)
        .chain(MCP_ONLY.iter().map(|(t, ..)| *t))
}

/// `SCOPE_MAP` with `tool`'s scope replaced, or its row removed.
fn damaged(tool: &str, scope: Option<&'static str>) -> Vec<(&'static str, &'static str)> {
    SCOPE_MAP
        .iter()
        .filter_map(|(t, s)| {
            if *t == tool {
                scope.map(|new| (*t, new))
            } else {
                Some((*t, *s))
            }
        })
        .collect()
}

#[test]
fn every_tool_asks_for_the_scope_of_its_http_twin() {
    let wrong = violations(SCOPE_MAP);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_table_lists_each_tool_once_and_gives_its_reasons() {
    let tools: Vec<&str> = table_tools().collect();
    let distinct: BTreeSet<&str> = tools.iter().copied().collect();
    assert_eq!(tools.len(), distinct.len(), "a tool is listed twice");
    let set = TWINS.iter().filter_map(|t| match t.rule {
        Tool::Set(scope, why) => Some((t, scope, why)),
        Tool::AsRoute => None,
    });
    for (twin, scope, why) in set {
        assert!(
            why.split_whitespace().count() >= 6,
            "{}: a scope set on purpose needs a reason, got {why:?}",
            twin.tool
        );
        if let Http::AnyOf(accepted) = twin.http {
            assert!(
                !accepted.contains(&scope),
                "{}: {scope} is a scope its route accepts; the row should be `same`",
                twin.tool
            );
        }
    }
    for (tool, _, why) in MCP_ONLY {
        assert!(
            why.split_whitespace().count() >= 4,
            "{tool}: say why it asks for that scope, got {why:?}"
        );
    }
}

/// The tools that ask for a second scope inside the call are the four whose
/// behaviour `link_workflow_routed_scope.rs` and
/// `update_with_evidence_claim_row_scope.rs` pin, and each says so to its
/// callers.
#[test]
fn a_second_scope_is_in_the_table_and_in_the_description() {
    let also: Vec<(&str, &str)> = TWINS
        .iter()
        .filter_map(|t| t.also.map(|(scope, _)| (t.tool, scope)))
        .collect();
    assert_eq!(
        also,
        [
            ("link_alternative", "claims:write"),
            ("link_hierarchical", "claims:write"),
            ("patch_edge", "claims:write"),
            ("update_with_evidence", "claims:write"),
        ]
    );
    let tools = EpiGraphMcpFull::all_tools_json();
    for (tool, scope) in also {
        assert_ne!(
            required_scope(tool),
            Some(scope),
            "{tool}: not a second one"
        );
        let description = tools
            .as_array()
            .expect("an array")
            .iter()
            .find(|t| t["name"] == tool)
            .and_then(|t| t["description"].as_str())
            .unwrap_or_default();
        assert!(
            description.contains(&format!("{scope} as well")),
            "{tool} must say when it asks for {scope}: {description}"
        );
    }
}

/// Putting any moved tool back to `claims:write` is a violation, and so is
/// removing any tool's row, or adding a tool the table does not know.
#[test]
fn a_reverted_a_missing_or_an_unlisted_row_is_a_violation() {
    for (tool, _) in MOVED {
        let wrong = violations(&damaged(tool, Some("claims:write")));
        assert!(
            wrong
                .iter()
                .any(|w| w.starts_with(&format!("{tool} asks for claims:write"))),
            "{tool} at claims:write must be a violation: {wrong:?}"
        );
    }
    for (tool, scope, _) in MCP_ONLY {
        let other = if *scope == "claims:write" {
            "claims:read"
        } else {
            "claims:write"
        };
        let wrong = violations(&damaged(tool, Some(other)));
        assert!(
            wrong
                .iter()
                .any(|w| w.starts_with(&format!("{tool} asks for {other}"))),
            "{tool} at {other} must be a violation: {wrong:?}"
        );
    }
    for tool in table_tools() {
        let wrong = violations(&damaged(tool, None));
        assert!(
            wrong.contains(&format!("{tool} has a row but no scope in the map")),
            "{tool} without a scope must be a violation: {wrong:?}"
        );
    }
    // A tool whose route asks for no scope stays at claims:read exactly.
    for twin in TWINS.iter().filter(|t| t.http == Http::SignedIn) {
        let wrong = violations(&damaged(twin.tool, Some("agents:read")));
        assert!(
            wrong
                .iter()
                .any(|w| w.starts_with(&format!("{} asks for agents:read", twin.tool))),
            "{} at agents:read must be a violation: {wrong:?}",
            twin.tool
        );
    }
    let mut map = SCOPE_MAP.to_vec();
    map.push(("a_new_tool_7f3a", "claims:write"));
    let wrong = violations(&map);
    assert!(
        wrong
            .iter()
            .any(|w| w.starts_with("a_new_tool_7f3a has no row")),
        "{wrong:?}"
    );
}

#[test]
fn the_moved_tools_ask_for_their_family_scope() {
    for (tool, scope) in MOVED {
        assert_eq!(required_scope(tool), Some(*scope), "{tool}");
    }
}

fn agent(scopes: &[&str]) -> epigraph_auth::AuthContext {
    epigraph_auth::AuthContext {
        client_id: uuid::Uuid::new_v4(),
        agent_id: Some(uuid::Uuid::new_v4()),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: uuid::Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// An agent provisioned with `AGENT_PROVISION_SCOPES` reaches every tool it
/// reached before the move: every one except the admin tools and the group
/// tools, which that set never covered.
#[test]
fn a_provisioned_agent_reaches_every_tool_it_reached_before() {
    let provisioned = agent(epigraph_core::canonical_scopes::AGENT_PROVISION_SCOPES);
    let mut refused = BTreeSet::new();
    for (tool, scope) in SCOPE_MAP {
        if EpiGraphMcpFull::enforce_tool_scope(Some(&provisioned), tool).is_err() {
            refused.insert((*tool, *scope));
        }
    }
    let expected: BTreeSet<(&str, &str)> = SCOPE_MAP
        .iter()
        .copied()
        .filter(|(_, scope)| scope.starts_with("groups:") || *scope == "claims:admin")
        .collect();
    assert_eq!(refused, expected);
    assert!(expected.len() < 20, "CALIBRATION: {expected:?}");
    for (tool, _) in MOVED {
        assert!(!refused.contains(&(*tool, "claims:write")), "{tool}");
    }
}

/// `claims:write` alone no longer covers a moved tool; the family scope does.
#[test]
fn a_moved_tool_refuses_a_token_with_the_claims_scopes_only() {
    for (tool, scope) in MOVED {
        let refused = EpiGraphMcpFull::enforce_tool_scope(
            Some(&agent(&["claims:read", "claims:write"])),
            tool,
        )
        .expect_err(tool);
        assert!(
            refused
                .message
                .contains(&format!("requires scope '{scope}'")),
            "{tool}: {refused:?}"
        );
        EpiGraphMcpFull::enforce_tool_scope(Some(&agent(&["claims:read", scope])), tool)
            .unwrap_or_else(|e| panic!("CALIBRATION: {tool} with {scope}: {e:?}"));
    }
}
