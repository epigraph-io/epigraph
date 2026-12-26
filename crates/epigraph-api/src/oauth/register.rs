//! POST /oauth/register — Dynamic client registration (RFC 7591).

// UNSCOPED-POOL-EXEMPT: Pre-authentication. RFC 7591 dynamic client registration CREATES the client;
// no principal exists until it succeeds.

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};

use crate::errors::ApiError;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    /// RFC 7591 section 2: OPTIONAL for a dynamic registration, which gets
    /// [`DCR_DEFAULT_CLIENT_NAME`] without one (the consent page names a client
    /// by its validated redirect, never by this self-chosen field). Required
    /// for a legacy registration that names a `client_type`.
    #[serde(default)]
    pub client_name: Option<String>,
    /// EpiGraph-native client class. Optional so RFC 7591 DCR clients (claude.ai)
    /// that send only redirect_uris + response_types=["code"] are accepted as a
    /// public authorization_code 'human' client.
    #[serde(default)]
    pub client_type: Option<String>,
    /// For agents: hex-encoded Ed25519 public key (used as client_id).
    /// Omit for human/service (auto-generated).
    pub client_id: Option<String>,
    /// Required for authorization_code flow
    pub redirect_uris: Option<Vec<String>>,
    /// Requested scopes
    pub scope: Option<String>,
    /// RFC 7591: defaults to ["code"] when omitted.
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    /// RFC 7591: e.g. ["authorization_code","refresh_token"].
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    /// RFC 7591: "none" (public + PKCE) or "client_secret_post".
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Required for 'service' type
    pub legal_entity_name: Option<String>,
    pub legal_entity_id: Option<String>,
    pub legal_contact_email: Option<String>,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_name: String,
    pub client_type: String,
    pub status: String,
    pub allowed_scopes: Vec<String>,
    /// RFC 7591: the locked redirect URIs, echoed back for DCR clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    pub message: String,
}

impl std::fmt::Debug for RegisterResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterResponse")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("client_name", &self.client_name)
            .field("client_type", &self.client_type)
            .field("status", &self.status)
            .field("allowed_scopes", &self.allowed_scopes)
            .field("redirect_uris", &self.redirect_uris)
            .finish_non_exhaustive()
    }
}

/// The name a dynamic registration without `client_name` is stored under.
pub const DCR_DEFAULT_CLIENT_NAME: &str = "Dynamically registered client";

/// Default read-only scopes for DCR public clients and pending service clients.
///
/// Re-exported from `epigraph_core::canonical_scopes` (identical contents) so
/// this is no longer a private fourth copy of a grant list. It is NOT
/// `read_only_scopes()`: that set additionally carries `audit:read` and
/// `tasks:read`, which no dynamically registered client should hold. See the
/// doc comment on `PUBLIC_CLIENT_READ_SCOPES`.
const PENDING_SERVICE_SCOPES: &[&str] = epigraph_core::canonical_scopes::PUBLIC_CLIENT_READ_SCOPES;

#[cfg(feature = "db")]
pub async fn register_endpoint(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    // RFC 7591 DCR detection: a request with NO client_type is an OAuth-native
    // dynamic registration (claude.ai sends redirect_uris + response_types=["code"]).
    // It becomes a PUBLIC authorization_code 'human' client. Requests that DO carry
    // client_type keep the legacy EpiGraph human/service/agent semantics unchanged.
    let is_dcr = req.client_type.is_none();

    // Enforce the redirect-host allowlist FIRST, before any client_id generation or
    // DB access, so an abusive registration is rejected DB-free (and so the negative
    // test needs no database). This closes the open-redirect / open-registration gap
    // flagged in recon: a redirect_uri that is neither a hosted MCP client's callback
    // (claude.ai/claude.com, ChatGPT's exact chatgpt.com callbacks, or Antigravity's
    // exact antigravity.google callback), nor on an origin the operator configured
    // (EPIGRAPH_OAUTH_REDIRECT_ORIGINS), nor an RFC 8252 loopback listener (native
    // clients such as OpenAI Codex and Claude Code) is refused regardless of
    // client_type. See `oauth::redirect`.
    if let Some(uris) = req.redirect_uris.as_deref() {
        for u in uris {
            if crate::oauth::redirect::classify(u, &state.oauth_redirect_origins).is_none() {
                // The configured origins are not listed in this anonymous
                // answer: the allowlist is the operator's, not the caller's.
                return Err(ApiError::BadRequest {
                    message: "redirect_uri must be https://claude.ai/, https://claude.com/, \
                              ChatGPT's https://chatgpt.com/connector_platform_oauth_redirect or \
                              https://chatgpt.com/connector/oauth/<id>, Antigravity's \
                              https://antigravity.google/oauth-callback, an https origin this \
                              server is configured to accept, or a loopback http://127.0.0.1, \
                              http://[::1] or http://localhost callback"
                        .to_string(),
                });
            }
        }
    }

    // A DCR (no client_type) for the authorization_code flow MUST carry redirect_uris;
    // a typeless body without one is not a valid registration.
    if is_dcr
        && req
            .redirect_uris
            .as_ref()
            .map(|u| u.is_empty())
            .unwrap_or(true)
    {
        return Err(ApiError::BadRequest {
            message: "redirect_uris is required for dynamic client registration".to_string(),
        });
    }

    let client_name = match req.client_name.clone() {
        Some(name) => name,
        None if is_dcr => DCR_DEFAULT_CLIENT_NAME.to_string(),
        None => {
            return Err(ApiError::BadRequest {
                message: "client_name is required when client_type is given".to_string(),
            })
        }
    };

    // The canonical service-client names are `bootstrap_clients`' own.
    if epigraph_core::canonical_scopes::is_reserved_client_name(&client_name) {
        return Err(ApiError::BadRequest {
            message: format!(
                "client_name {client_name:?} is reserved for a client the operator provisions; \
                 choose another name"
            ),
        });
    }

    // Admin-only scopes (elevation plan EL-9). Registration grants a fixed
    // set (never one of these) whatever `scope` asks for; a request that NAMES
    // one is refused while migration 128's switch is armed (or unreadable),
    // and logged while it is unarmed, so a client written to expect a
    // standing admin scope learns at registration that it will not get one.
    if let Some(requested) = req.scope.as_deref() {
        let requested: Vec<String> = requested.split_whitespace().map(str::to_string).collect();
        match crate::oauth::scopes::hand_out(&state.db_pool, &requested).await {
            crate::oauth::scopes::HandOut::Allowed => {}
            crate::oauth::scopes::HandOut::Warned(admin) => tracing::warn!(
                scopes = ?admin,
                "a client registration asked for admin-only scopes (not granted; admin-scope \
                 enforcement is unarmed)"
            ),
            crate::oauth::scopes::HandOut::Refused(admin) => {
                return Err(ApiError::BadRequest {
                    message: format!(
                        "invalid_scope: admin-only scopes {admin:?} are not granted to any \
                         registered client; admin acts need an elevation"
                    ),
                })
            }
        }
    }

    // Resolve the effective EpiGraph client_type. DCR maps to a 'human' client.
    let client_type: &str = match req.client_type.as_deref() {
        None => "human",
        Some(t) if ["human", "service", "agent"].contains(&t) => t,
        Some(_) => {
            return Err(ApiError::BadRequest {
                message: "client_type must be 'human', 'service', or 'agent'".to_string(),
            });
        }
    };

    // Validate legal entity for services
    if client_type == "service"
        && (req.legal_entity_name.is_none() || req.legal_contact_email.is_none())
    {
        return Err(ApiError::BadRequest {
            message: "Services require legal_entity_name and legal_contact_email".to_string(),
        });
    }

    // Agents must provide their own client_id (hex-encoded Ed25519 public key)
    if client_type == "agent" && req.client_id.is_none() {
        return Err(ApiError::BadRequest {
            message: "Agents must provide client_id (hex-encoded Ed25519 public key)".to_string(),
        });
    }

    // Generate or use provided client_id and secret.
    let (client_id, client_secret, secret_hash_bytes) = if client_type == "agent" {
        // Agent: client_id is the hex pubkey, no secret needed (Ed25519 assertion auth)
        (req.client_id.clone().unwrap(), None, None)
    } else if is_dcr {
        // DCR public client: PKCE-only (token_endpoint_auth_method "none"), so issue NO
        // client_secret — claude.ai authenticates the code exchange with the PKCE
        // verifier, and a secret on a public client would be a credential to leak.
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let cid = format!("epigraph_{}", hex::encode(rng.gen::<[u8; 16]>()));
        (cid, None, None)
    } else {
        // Legacy human/service: auto-generate client_id + secret
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let cid = format!("epigraph_{}", hex::encode(rng.gen::<[u8; 16]>()));
        let secret_bytes: [u8; 32] = rng.gen();
        let cs = hex::encode(secret_bytes);
        let hash = blake3::hash(&secret_bytes);
        (cid, Some(cs), Some(hash))
    };

    let redirect_uris = req.redirect_uris.clone();

    // Check for existing client (idempotent for agents).
    //
    // STATUS-AGNOSTIC (PR-02). This used `get_by_client_id`, which filters
    // `status = 'active'`. That was harmless while the agent arm below
    // auto-activated; now that it registers `pending`, an active-only lookup
    // cannot see the row it just created, so a re-registering agent fell through
    // to `create` and raised a duplicate-`client_id` 500 instead of the
    // documented idempotent 200. The reported `status` is the row's real one for
    // the same reason — a hardcoded "active" would now be a lie.
    {
        use epigraph_db::repos::oauth_client::OAuthClientRepository;
        if let Ok(Some(row)) =
            OAuthClientRepository::get_by_client_id_any_status(&state.db_pool, &client_id).await
        {
            let message = if row.status == "pending" {
                "Client already registered and still awaiting admin approval."
            } else {
                "Client already registered."
            };
            return Ok((
                StatusCode::OK,
                Json(RegisterResponse {
                    client_id,
                    client_secret: None,
                    client_name,
                    client_type: row.client_type.clone(),
                    status: row.status.clone(),
                    allowed_scopes: row.allowed_scopes.clone(),
                    redirect_uris,
                    message: message.to_string(),
                }),
            ));
        }
    }

    // Determine initial scopes and status.
    let dcr_scopes = || {
        PENDING_SERVICE_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
    };
    let (status, allowed_scopes, granted_scopes) = if is_dcr {
        // Active public client for the authorization_code flow: BOTH allowed and
        // granted are the safe read/analysis default set, because the token is minted
        // from granted_scopes (an empty granted set would yield empty tokens). Write
        // scopes still require an explicit admin grant later.
        ("active", dcr_scopes(), dcr_scopes())
    } else {
        match client_type {
            "agent" => {
                // AUTO-ACTIVATION KILL (PR-02). This arm previously returned
                // ("active", scopes, scopes) with eleven scopes including
                // write scopes (claims:write among them) — i.e. an unauthenticated POST
                // to this endpoint yielded a usable write credential. It now
                // registers PENDING with an EMPTY granted set: `allowed_scopes`
                // records what an admin MAY approve (a maintenance session,
                // through `epigraph_oauth_client_approve`, migration 188, which
                // since 348 must also name the agent's owner; the REST approve
                // route answers 501 MOVED), `granted_scopes` is
                // what the client actually holds, and the client_credentials
                // grant refuses it entirely until then because
                // `OAuthClientRepository::get_by_client_id` filters
                // status='active'.
                //
                // routes/agents.rs (POST /api/v1/agents) provisions a client
                // only on an explicit `login: true`, and ACTIVE only for a
                // `claims:admin` caller; otherwise it writes this same pending
                // shape (backlog 2f87eb08: `agents:write` is not an approval).
                (
                    "pending",
                    epigraph_core::canonical_scopes::AGENT_PROVISION_SCOPES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect::<Vec<_>>(),
                    vec![],
                )
            }
            "service" => ("pending", dcr_scopes(), vec![]),
            "human" => ("pending", vec![], vec![]),
            _ => unreachable!(),
        }
    };

    {
        use epigraph_db::repos::oauth_client::OAuthClientRepository;
        OAuthClientRepository::create(
            &state.db_pool,
            &client_id,
            secret_hash_bytes
                .as_ref()
                .map(|h: &blake3::Hash| h.as_bytes() as &[u8]),
            &client_name,
            client_type,
            &allowed_scopes,
            &granted_scopes,
            status,
            // agent_id is linked at TOKEN-MINT time, not here, by
            // AgentRepository::ensure_for_client (oauth/token.rs::principal_agent_id).
            // Doing it here would materialise a principal for a client that may
            // never be approved. (The comment this replaces promised the link
            // would happen later, and named a function that never existed —
            // which is why oauth_clients.agent_id was NULL for every client
            // this endpoint ever created.)
            None,
            // owner_id: NONE, for every client type (backlog be024524). The
            // request is unauthenticated, so nothing in it names who answers
            // for the client. The agent arm used to stamp the OLDEST ACTIVE
            // HUMAN client here, so the agent's token carried that human as
            // its `owner_id` (and `OAuthClientRepository::suspend_by_owner`
            // on that human, which nothing calls today, would have suspended
            // every approved self-registered agent). The operator names the owner at
            // approval instead: migration 348's
            // `epigraph_oauth_client_approve(id, scopes, approved_by, owner)`
            // refuses an agent approval without one, and 348's
            // `agents_must_have_owner` admits a NULL owner only while the
            // agent is not active.
            None,
            req.legal_entity_name.as_deref(),
            req.legal_contact_email.as_deref(),
            redirect_uris.as_deref(),
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?;
    }

    let message = if is_dcr {
        "Client registered. Use the authorization_code flow with PKCE.".to_string()
    } else {
        match status {
            "pending" => "Registration received. An admin must approve this client before any \
                 scopes are granted and before it can obtain a token."
                .to_string(),
            // Unreachable for the agent path since PR-02 (it registers
            // "pending"); retained for any future arm that returns "active".
            "active" => "Client registered and activated.".to_string(),
            _ => "Client registered successfully.".to_string(),
        }
    };

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            client_id,
            client_secret,
            client_name,
            client_type: client_type.to_string(),
            status: status.to_string(),
            allowed_scopes,
            redirect_uris,
            message,
        }),
    ))
}

#[cfg(not(feature = "db"))]
pub async fn register_endpoint(
    State(_state): State<AppState>,
    Json(_req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "database required for OAuth2".to_string(),
    })
}

#[cfg(test)]
mod debug_tests {
    use super::RegisterResponse;

    #[test]
    fn debug_leaves_out_the_client_secret() {
        let shown = format!(
            "{:?}",
            RegisterResponse {
                client_id: "client-1".into(),
                client_secret: Some("marker-value".into()),
                client_name: "name".into(),
                client_type: "service".into(),
                status: "pending".into(),
                allowed_scopes: vec![],
                redirect_uris: None,
                message: String::new()
            }
        );
        assert!(shown.contains("client-1"), "{shown}");
        assert!(!shown.contains("marker-value"), "{shown}");
    }
}
