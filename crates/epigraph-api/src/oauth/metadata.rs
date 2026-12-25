//! OAuth 2.0 discovery documents: RFC 8414 (authorization server metadata),
//! RFC 9728 (protected resource metadata) and the RFC 7517 JWK Set of the
//! kernel's token-signing key. Pure functions of public_base_url and the
//! JWT config.

use axum::{extract::State, response::Json};
use jsonwebtoken::jwk::JwkSet;
use serde_json::{json, Value};

use crate::state::AppState;

/// This authorization server's issuer identifier: `public_base_url` without a
/// trailing slash. The ONE source for the metadata document's `issuer`, the
/// protected resource's `authorization_servers` entry (RFC 9728 section 3
/// requires the two to match) and the RFC 9207 `iss` on every authorization
/// response, which a client compares byte for byte (RFC 9207 section 2.4).
#[must_use]
pub fn issuer(state: &AppState) -> &str {
    state.config.public_base_url.trim_end_matches('/')
}

/// RFC 8414 — GET /.well-known/oauth-authorization-server
pub async fn authorization_server_metadata(State(state): State<AppState>) -> Json<Value> {
    let base = issuer(&state);
    let mut doc = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "introspection_endpoint": format!("{base}/oauth/introspect"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        // RFC 9207: every authorization response (`/oauth/authorize/consent`'s
        // redirect, code or error) carries `iss`, so a client talking to more
        // than one authorization server can refuse a mix-up. ChatGPT registers
        // its exact `connector_platform_oauth_redirect` callback only against a
        // server that says so (`oauth::redirect`).
        "authorization_response_iss_parameter_supported": true,
        "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
        // RFC 8414 `scopes_supported` is a statement about what an APPROVED
        // client may hold, not about what registration hands out. Since PR-02
        // `/oauth/register` grants NONE of the write scopes below without an
        // admin approval: the DCR arm grants
        // `canonical_scopes::PUBLIC_CLIENT_READ_SCOPES` (read/analysis only) and
        // the `client_type:"agent"` arm grants an EMPTY set.
        //
        // This list started as the scope set that arm used to auto-activate,
        // which is why it looks like a grant list. It is not one. Every entry
        // must be known to `epigraph_core::canonical_scopes`: a scope
        // advertised here and unknown there is decorative. No retired scope
        // (`canonical_scopes::RETIRED_SCOPES`) is listed: none is issued.
        //
        // It also lists every scope an MCP tool requires (the tool scope
        // table, `epigraph_service::catalog::SCOPE_MAP`) less the admin-only
        // ones and `groups:write`, so the protected resource's list below
        // stays a subset of it. `groups:write` is withheld from both lists: it
        // carries the group membership acts (create a team group, invite,
        // accept an invitation), which are the Person's own decision, and a
        // connector that asks for every advertised scope would otherwise hold
        // them. This is not a boundary: the consent (`authorize.rs::
        // consent_scopes`) still grants it to a client that names it, or that
        // names no scope at all, when the Person's grant holds it.
        "scopes_supported": [
            "claims:read", "claims:write", "evidence:write",
            "edges:read", "edges:write", "agents:read", "groups:read",
            "analysis:belief", "analysis:propagation"
        ]
    });
    // Only a kernel that signs EdDSA has a key to publish; an HS256 kernel's
    // shared secret never is.
    if !state.jwt_config.jwks().keys.is_empty() {
        doc["jwks_uri"] = json!(format!("{base}/.well-known/jwks.json"));
    }
    Json(doc)
}

/// RFC 7517 — GET /.well-known/jwks.json: the PUBLIC half of the kernel's
/// Ed25519 token-signing key (and any other key it verifies with), so a
/// federation extension verifies kernel tokens without holding anything that
/// can mint one (`epigraph_auth::JwtConfig::verifier_from_jwks`). Empty
/// `keys` while the kernel still signs HS256.
pub async fn jwks_document(State(state): State<AppState>) -> Json<JwkSet> {
    Json(state.jwt_config.jwks())
}

/// RFC 9728 — GET /.well-known/oauth-protected-resource
pub async fn protected_resource_metadata(State(state): State<AppState>) -> Json<Value> {
    let base = issuer(&state);
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        // Advertise exactly the /mcp scopes a connector authorizing through THIS AS
        // can both obtain and use: the tool scope table's codomain
        // (`epigraph_service::catalog::SCOPE_MAP`: claims:read, claims:write,
        // edges:write, evidence:write, groups:read, groups:write,
        // claims:admin) less the admin-only scopes
        // and groups:write (withheld from connectors: see the AS doc above). A
        // connector asks for what this list names and the consent grants only
        // that, so a tool scope missing here (groups:read was) is one no connector
        // token carries. claims:admin is unreachable here: no register.rs grant
        // path (agent/service/human) issues it — it is provisioned only to the
        // separate epigraph-admin client out-of-band. Advertising it would name a
        // scope this AS's clients can never get AND break RFC 8414/9728 subset
        // coherence (the AS doc's scopes_supported omits claims:admin). No MCP
        // tool requires analysis:belief. Pinned by
        // tests/oauth_authorization_code.rs.
        "scopes_supported": [
            "claims:read", "claims:write", "edges:write", "evidence:write",
            "groups:read"
        ],
        "bearer_methods_supported": ["header"]
    }))
}
