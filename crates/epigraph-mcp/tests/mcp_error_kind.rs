//! Every tool error names its kind in `data` (backlog 63e7fa8d).
//!
//! A tool error is a JSON-RPC error whose `code` says little (a denial and a
//! missing row both read `-32600` / `-32602` here), so a client used to parse
//! the message's prefix ("Forbidden:", "Unauthorized:", "... not found") to
//! tell them apart. Every error a helper in `errors` builds now carries
//! `data: {kind, code}`: `kind` one of forbidden, not_found, conflict,
//! invalid, unavailable, internal, and `code` the message's refusal code
//! (`OPL02`, `SR09`) or null. The code and the message are unchanged.
//!
//! No database: the gates are pure functions.

use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::ErrorCode;
use serde_json::json;

/// A bearer context holding `scopes`, as the middleware builds it.
fn bearer(scopes: &[&str]) -> epigraph_auth::AuthContext {
    epigraph_auth::AuthContext {
        client_id: uuid::Uuid::new_v4(),
        agent_id: Some(uuid::Uuid::new_v4()),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Service,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: uuid::Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Armed,
        delegated_by: None,
    }
}

fn data(e: &rmcp::ErrorData) -> serde_json::Value {
    e.data.clone().unwrap_or(serde_json::Value::Null)
}

/// The dispatcher's authorization gates: "Unauthorized:" and "Forbidden:" are
/// `forbidden`, a name nothing routes is `not_found`, each with its old code
/// and message.
///
/// Red on the old code: every one answered `data: None`.
#[test]
fn the_dispatch_gates_name_their_kind() {
    let forbidden = json!({ "kind": "forbidden", "code": null });

    let e = EpiGraphMcpFull::enforce_tool_scope(None, "get_claim").expect_err("no auth");
    assert_eq!(e.code, ErrorCode::INVALID_REQUEST);
    assert!(e.message.starts_with("Unauthorized:"), "{e:?}");
    assert_eq!(data(&e), forbidden, "{e:?}");

    let reader = bearer(&["claims:read"]);
    let e = EpiGraphMcpFull::enforce_tool_scope(Some(&reader), "submit_claim")
        .expect_err("a reader may not write");
    assert!(e.message.starts_with("Forbidden:"), "{e:?}");
    assert_eq!(data(&e), forbidden, "{e:?}");

    let e = EpiGraphMcpFull::enforce_tool_scope(Some(&reader), "no_such_tool_7f3a")
        .expect_err("no scope mapping");
    assert!(e.message.starts_with("Forbidden:"), "{e:?}");
    assert_eq!(data(&e), forbidden, "{e:?}");

    let e = EpiGraphMcpFull::enforce_federated_scope(None, "ext_tool", "ext:tools")
        .expect_err("no auth");
    assert!(e.message.starts_with("Unauthorized:"), "{e:?}");
    assert_eq!(data(&e), forbidden, "{e:?}");

    let e = EpiGraphMcpFull::enforce_federated_scope(Some(&reader), "ext_tool", "ext:tools")
        .expect_err("missing the extension's scope");
    assert!(e.message.starts_with("Forbidden:"), "{e:?}");
    assert_eq!(data(&e), forbidden, "{e:?}");

    let e = EpiGraphMcpFull::refuse_elevated_federated(true, "ext_tool").expect_err("elevated");
    assert_eq!(e.code, ErrorCode::INVALID_REQUEST);
    assert_eq!(data(&e), forbidden, "{e:?}");

    let e = EpiGraphMcpFull::unknown_tool_error("no_such_tool_7f3a", &[]);
    assert_eq!(e.code, ErrorCode::INVALID_REQUEST);
    assert!(e.message.contains("ROUTING failure"), "{e:?}");
    assert_eq!(
        data(&e),
        json!({ "kind": "not_found", "code": null }),
        "{e:?}"
    );
}
